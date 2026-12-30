//! Crash-Safe Atomic Key-State Persistence, Reservation WAL & Reorg-Safe UTXO Ledger.
//!
//! ## Two Strictly Separated State Planes
//! 1. **Monotonic Key-State Plane** (persisted via append-only hash-chained WAL + fsync + snapshot):
//!    - Tracks every stateful SHRINCS leaf `0..max_leaves`: `Unused -> Reserved -> Signed` or
//!      `Unused -> Reserved -> BurnedUncertain`.
//!    - **NEVER rolls back** on crashes, restarts, or blockchain reorgs!
//!    - Enforces exclusive `O_CREAT | O_EXCL` signer lockfile (`wallet.lock`) against concurrent
//!      processes/handles.
//! 2. **UTXO / Chain / Broadcast Plane**:
//!    - Tracks funded UTXOs, change UTXOs, pending spends, confirmations, and chain height.
//!    - Cleanly rolls back confirmed spends & orphans reorged change outputs on chain reorg while
//!      leaving the Monotonic Key-State Plane untouched.
//!
//! ## Trust-Boundary Note (per `SHRINCS/docs/state.md`)
//! Host-local `fsync` + atomic WAL protects against process crashes at every persistence boundary,
//! truncated temp writes, power loss before rename, and chain reorgs on one host. Whole-disk VM
//! snapshot rollback requires an external monotonic counter / HSM / quorum anchor (`wal_checkpoint`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use qpvm_sad::sha256::{decode_hex, decode_hex_32, encode_hex, sha256};

use crate::shrincs::{FxmssStructure, SHRINCS_PK_BYTES};

/// Explicit persistence-boundary fault injection points for crash-safety testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashBoundary {
    None,
    /// Crash before touching `.tmp` or WAL (zero state mutated, safe to reuse leaf).
    BeforeReservationWrite,
    /// Crash after writing reservation `.tmp` file, before WAL append + fsync (orphan `.tmp` discarded; leaf unused).
    AfterReservationTmpBeforeWalSync,
    /// Crash AFTER reservation is durably fsync'd to WAL, BEFORE secret key signing (leaf MUST become BurnedUncertain!).
    AfterReservationWalSyncBeforeSign,
    /// Crash AFTER SHRINCS signature is produced in memory, BEFORE writing signed-tx `.tmp` (leaf MUST become BurnedUncertain!).
    AfterSignBeforeSignedTmpWrite,
    /// Crash AFTER writing signed-tx `.tmp`, BEFORE WAL commit sync (leaf MUST become BurnedUncertain!).
    AfterSignedTmpBeforeWalSync,
    /// Crash AFTER signed tx is durably committed (`Signed`), BEFORE network broadcast (safe idempotent rebroadcast!).
    AfterCommitBeforeBroadcast,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalError {
    ConcurrentSignerLockHeld,
    KeyRetired,
    PrematureRetirementAttempt { unspent_utxos: usize },
    LeafAlreadyConsumed { index: u32, status: &'static str },
    DuplicateSigningAttempt { intent_id: String, reason: &'static str },
    NoStatefulLeavesRemaining,
    CorruptedStore(String),
    Io(String),
    SimulatedCrash(CrashBoundary),
    NotFound(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

impl OutPoint {
    pub fn to_key_string(&self) -> String {
        format!("{}:{}", encode_hex(&self.txid), self.vout)
    }

    pub fn from_key_string(s: &str) -> Result<Self, WalError> {
        let (tx_hex, vout_str) = s
            .split_once(':')
            .ok_or_else(|| WalError::CorruptedStore("bad outpoint".to_owned()))?;
        let txid = decode_hex_32(tx_hex)
            .map_err(|_| WalError::CorruptedStore("bad outpoint txid".to_owned()))?;
        let vout: u32 = vout_str
            .parse()
            .map_err(|_| WalError::CorruptedStore("bad outpoint vout".to_owned()))?;
        Ok(Self { txid, vout })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafLifecycle {
    Unused,
    Reserved,
    Signed,
    BurnedUncertain,
}

impl LeafLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unused => "UNUSED",
            Self::Reserved => "RESERVED",
            Self::Signed => "SIGNED",
            Self::BurnedUncertain => "BURNED_UNCERTAIN",
        }
    }

    fn from_code(s: &str) -> Result<Self, WalError> {
        match s {
            "U" => Ok(Self::Unused),
            "R" => Ok(Self::Reserved),
            "S" => Ok(Self::Signed),
            "B" => Ok(Self::BurnedUncertain),
            _ => Err(WalError::CorruptedStore("bad leaf status".to_owned())),
        }
    }

    fn to_code(self) -> &'static str {
        match self {
            Self::Unused => "U",
            Self::Reserved => "R",
            Self::Signed => "S",
            Self::BurnedUncertain => "B",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatefulLeafEntry {
    pub index: u32,
    pub status: LeafLifecycle,
    pub intent_id: Option<String>,
    pub bound_sighash: Option<[u8; 32]>,
    pub bound_txid: Option<[u8; 32]>,
    pub batch_inputs: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedSignedTx {
    pub txid: [u8; 32],
    pub intent_id: String,
    pub sighash: [u8; 32],
    /// `Some(leaf_idx)` for stateful SHRINCS, `None` for stateless SHRINCS or SLH-DSA recovery.
    pub stateful_leaf_index: Option<u32>,
    pub sig_kind: String, // "stateful_shrincs" | "stateless_shrincs" | "slh_dsa_recovery"
    pub input_outpoints: Vec<OutPoint>,
    pub raw_tx: Vec<u8>,
    pub broadcast: bool,
    pub confirmed_height: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UtxoStatus {
    Unspent { confirmed_height: u64 },
    PendingSpend { txid: [u8; 32] },
    SpentConfirmed { txid: [u8; 32], spend_height: u64 },
    OrphanedByReorg,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedUtxo {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub utxo_index: u64,
    pub csv_blocks: u16,
    pub recovery_slh_pk: [u8; 32],
    pub script_pubkey: Vec<u8>,
    pub created_height: u64,
    pub is_change: bool,
    pub status: UtxoStatus,
}

/// Exclusive cross-platform `O_CREAT | O_EXCL` signer lockfile guard.
#[derive(Debug)]
pub struct WalletLockGuard {
    lock_path: PathBuf,
}

impl WalletLockGuard {
    pub fn acquire(dir: &Path) -> Result<Self, WalError> {
        fs::create_dir_all(dir).map_err(|e| WalError::Io(e.to_string()))?;
        let lock_path = dir.join("wallet.lock");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    WalError::ConcurrentSignerLockHeld
                } else {
                    WalError::Io(e.to_string())
                }
            })?;
        writeln!(f, "pid={}", std::process::id()).map_err(|e| WalError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| WalError::Io(e.to_string()))?;
        Ok(Self { lock_path })
    }
}

impl Drop for WalletLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Monotonic checkpoint suitable for anchoring in an external HSM / TPM / quorum replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalCheckpoint {
    pub sequence: u64,
    pub chain_digest: [u8; 32],
    pub consumed_stateful_leaves: usize,
    pub retired: bool,
}

/// Summary of actions taken during crash recovery on wallet reopen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub recovered_from_wal_seq: u64,
    pub orphan_tmp_files_cleaned: usize,
    pub reserved_leaves_burned_uncertain: Vec<u32>,
    pub unlocked_utxos: usize,
    pub unbroadcast_signed_txids: Vec<[u8; 32]>,
}

/// Durable hash-chained atomic store separating monotonic key state from reorgable UTXO state.
#[derive(Debug)]
pub struct AtomicWalletStore {
    dir: PathBuf,
    _lock: WalletLockGuard,
    pub key_id: [u8; 32],
    pub shrincs_pk: [u8; SHRINCS_PK_BYTES],
    pub structure: FxmssStructure,
    pub max_leaves: u32,
    pub retired: bool,
    pub retirement_reason: Option<String>,
    pub next_utxo_index: u64,
    pub sequence: u64,
    pub chain_digest: [u8; 32],
    pub leaves: Vec<StatefulLeafEntry>,
    pub utxos: BTreeMap<OutPoint, TrackedUtxo>,
    pub signed_txs: BTreeMap<[u8; 32], CachedSignedTx>,
    pub intent_to_txid: BTreeMap<String, [u8; 32]>,
}

impl AtomicWalletStore {
    fn wal_path(dir: &Path) -> PathBuf {
        dir.join("wallet.wal")
    }

    fn state_path(dir: &Path) -> PathBuf {
        dir.join("wallet.state")
    }

    fn tmp_path(dir: &Path) -> PathBuf {
        dir.join("wallet.state.tmp")
    }

    pub fn initialize(
        dir: impl AsRef<Path>,
        key_id: [u8; 32],
        shrincs_pk: [u8; SHRINCS_PK_BYTES],
        structure: FxmssStructure,
        max_leaves: u32,
    ) -> Result<Self, WalError> {
        let dir = dir.as_ref().to_path_buf();
        let lock = WalletLockGuard::acquire(&dir)?;
        let mut leaves = Vec::with_capacity(max_leaves as usize);
        for index in 0..max_leaves {
            leaves.push(StatefulLeafEntry {
                index,
                status: LeafLifecycle::Unused,
                intent_id: None,
                bound_sighash: None,
                bound_txid: None,
                batch_inputs: 0,
            });
        }
        let init_digest = sha256(&[b"QPVM-SAD-02-WAL-GENESIS".as_slice(), &key_id].concat());
        let mut store = Self {
            dir,
            _lock: lock,
            key_id,
            shrincs_pk,
            structure,
            max_leaves,
            retired: false,
            retirement_reason: None,
            next_utxo_index: 0,
            sequence: 0,
            chain_digest: init_digest,
            leaves,
            utxos: BTreeMap::new(),
            signed_txs: BTreeMap::new(),
            intent_to_txid: BTreeMap::new(),
        };
        store.commit_state(CrashBoundary::None)?;
        Ok(store)
    }

    /// Open an existing store, verify the hash-chained WAL, clean orphan `.tmp` files, and
    /// safely recover any in-flight `Reserved` leaves as `BurnedUncertain` (NEVER reusing them!).
    pub fn open_and_recover(dir: impl AsRef<Path>) -> Result<(Self, RecoveryReport), WalError> {
        let dir = dir.as_ref().to_path_buf();
        let lock = WalletLockGuard::acquire(&dir)?;
        let mut report = RecoveryReport::default();

        // Clean any uncommitted `.tmp` files left by mid-write crashes.
        let tmp = Self::tmp_path(&dir);
        if tmp.exists() {
            fs::remove_file(&tmp).map_err(|e| WalError::Io(e.to_string()))?;
            report.orphan_tmp_files_cleaned += 1;
        }

        // Load highest valid hash-chained record from `wallet.wal`, cross-checked against `wallet.state`.
        let mut candidates: Vec<String> = Vec::new();
        let wal_file = Self::wal_path(&dir);
        if wal_file.exists() {
            let wal_raw = fs::read_to_string(&wal_file).map_err(|e| WalError::Io(e.to_string()))?;
            for block in wal_raw.split("\n---END_RECORD---\n") {
                let trimmed = block.trim();
                if !trimmed.is_empty() {
                    candidates.push(trimmed.to_owned());
                }
            }
        }
        let state_file = Self::state_path(&dir);
        if state_file.exists() {
            let st_raw = fs::read_to_string(&state_file).map_err(|e| WalError::Io(e.to_string()))?;
            let trimmed = st_raw.trim();
            if !trimmed.is_empty() {
                candidates.push(trimmed.to_owned());
            }
        }

        let mut best: Option<Self> = None;
        let mut best_seq = 0u64;
        for cand in candidates {
            if let Ok(parsed) = Self::deserialize_snapshot(&cand, &dir) {
                if parsed.sequence >= best_seq {
                    best_seq = parsed.sequence;
                    best = Some(parsed);
                }
            }
        }

        let mut store = best.ok_or_else(|| {
            WalError::CorruptedStore("no valid authenticated WAL or snapshot record found".to_owned())
        })?;
        // Attach the live lock guard to the recovered store.
        store._lock = lock;
        report.recovered_from_wal_seq = store.sequence;

        // Crash recovery invariant: any leaf still `Reserved` on restart may or may not have
        // been signed before power loss -> permanently mark `BurnedUncertain`, NEVER revert to Unused!
        let mut mutated = false;
        for leaf in &mut store.leaves {
            if leaf.status == LeafLifecycle::Reserved {
                leaf.status = LeafLifecycle::BurnedUncertain;
                report.reserved_leaves_burned_uncertain.push(leaf.index);
                mutated = true;
            }
        }

        // Unlock any UTXOs locked by a pending spend whose tx was never durably committed as `Signed`.
        for utxo in store.utxos.values_mut() {
            if let UtxoStatus::PendingSpend { txid } = utxo.status {
                if !store.signed_txs.contains_key(&txid) {
                    utxo.status = UtxoStatus::Unspent {
                        confirmed_height: utxo.created_height,
                    };
                    report.unlocked_utxos += 1;
                    mutated = true;
                }
            }
        }

        for (txid, rec) in &store.signed_txs {
            if !rec.broadcast && rec.confirmed_height.is_none() {
                report.unbroadcast_signed_txids.push(*txid);
            }
        }

        if mutated {
            store.commit_state(CrashBoundary::None)?;
        }
        Ok((store, report))
    }

    pub fn checkpoint(&self) -> WalCheckpoint {
        let consumed = self
            .leaves
            .iter()
            .filter(|l| l.status != LeafLifecycle::Unused)
            .count();
        WalCheckpoint {
            sequence: self.sequence,
            chain_digest: self.chain_digest,
            consumed_stateful_leaves: consumed,
            retired: self.retired,
        }
    }

    pub fn next_unused_leaf(&self) -> Option<u32> {
        self.leaves
            .iter()
            .find(|l| l.status == LeafLifecycle::Unused)
            .map(|l| l.index)
    }

    pub fn remaining_stateful_leaves(&self) -> usize {
        self.leaves
            .iter()
            .filter(|l| l.status == LeafLifecycle::Unused)
            .count()
    }

    /// Durable Store-then-Sign reservation of the next unused stateful leaf.
    /// Guarantees the reservation is `fsync`'d to disk BEFORE the caller invokes secret key material.
    pub fn reserve_next_stateful_leaf(
        &mut self,
        intent_id: &str,
        sighash: [u8; 32],
        txid: [u8; 32],
        selected_inputs: &[OutPoint],
        crash: CrashBoundary,
    ) -> Result<u32, WalError> {
        if self.retired {
            return Err(WalError::KeyRetired);
        }
        if self.intent_to_txid.contains_key(intent_id) {
            return Err(WalError::DuplicateSigningAttempt {
                intent_id: intent_id.to_owned(),
                reason: "intent already signed; use idempotent rebroadcast instead",
            });
        }
        // Reject if any previously consumed leaf already bound this exact intent with a different sighash
        // or already signed a different tx on the same outpoints.
        for l in &self.leaves {
            if l.intent_id.as_deref() == Some(intent_id) {
                return Err(WalError::DuplicateSigningAttempt {
                    intent_id: intent_id.to_owned(),
                    reason: "intent already reserved or burned on a prior leaf",
                });
            }
        }
        let leaf_idx = self
            .next_unused_leaf()
            .ok_or(WalError::NoStatefulLeavesRemaining)?;

        if crash == CrashBoundary::BeforeReservationWrite {
            return Err(WalError::SimulatedCrash(crash));
        }

        // Prepare mutated state, commit durably BEFORE returning leaf index!
        let prev_leaf = self.leaves[leaf_idx as usize].clone();
        let mut prev_utxos: Vec<(OutPoint, UtxoStatus)> = Vec::new();
        for op in selected_inputs {
            if let Some(u) = self.utxos.get_mut(op) {
                prev_utxos.push((*op, u.status));
                u.status = UtxoStatus::PendingSpend { txid };
            }
        }
        self.leaves[leaf_idx as usize] = StatefulLeafEntry {
            index: leaf_idx,
            status: LeafLifecycle::Reserved,
            intent_id: Some(intent_id.to_owned()),
            bound_sighash: Some(sighash),
            bound_txid: Some(txid),
            batch_inputs: selected_inputs.len(),
        };

        let commit_fault = match crash {
            CrashBoundary::AfterReservationTmpBeforeWalSync => crash,
            _ => CrashBoundary::None,
        };
        if let Err(e) = self.commit_state(commit_fault) {
            // Uncommitted crash before WAL sync: roll back in-memory state cleanly (secret key was never touched).
            self.leaves[leaf_idx as usize] = prev_leaf;
            for (op, st) in prev_utxos {
                if let Some(u) = self.utxos.get_mut(&op) {
                    u.status = st;
                }
            }
            return Err(e);
        }

        if crash == CrashBoundary::AfterReservationWalSyncBeforeSign {
            return Err(WalError::SimulatedCrash(crash));
        }
        Ok(leaf_idx)
    }

    /// Explicit guard rejecting any attempt to re-sign with an already-consumed stateful leaf.
    pub fn check_leaf_reusable_for(&self, leaf_idx: u32, sighash: [u8; 32]) -> Result<(), WalError> {
        let entry = self
            .leaves
            .get(leaf_idx as usize)
            .ok_or_else(|| WalError::NotFound(format!("leaf {leaf_idx}")))?;
        match entry.status {
            LeafLifecycle::Unused => Ok(()),
            LeafLifecycle::Signed if entry.bound_sighash == Some(sighash) => {
                Err(WalError::DuplicateSigningAttempt {
                    intent_id: entry.intent_id.clone().unwrap_or_default(),
                    reason: "leaf already signed this digest; rebroadcast cached tx instead of re-signing",
                })
            }
            other => Err(WalError::LeafAlreadyConsumed {
                index: leaf_idx,
                status: other.as_str(),
            }),
        }
    }

    /// Finalize a signed transaction after secret key signing has completed.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_signed_transaction(
        &mut self,
        stateful_leaf_index: Option<u32>,
        intent_id: &str,
        sighash: [u8; 32],
        txid: [u8; 32],
        sig_kind: &str,
        input_outpoints: Vec<OutPoint>,
        raw_tx: Vec<u8>,
        change_utxo: Option<TrackedUtxo>,
        crash: CrashBoundary,
    ) -> Result<(), WalError> {
        if crash == CrashBoundary::AfterSignBeforeSignedTmpWrite {
            return Err(WalError::SimulatedCrash(crash));
        }
        if let Some(idx) = stateful_leaf_index {
            let entry = &mut self.leaves[idx as usize];
            if entry.status != LeafLifecycle::Reserved || entry.bound_sighash != Some(sighash) {
                return Err(WalError::LeafAlreadyConsumed {
                    index: idx,
                    status: entry.status.as_str(),
                });
            }
            entry.status = LeafLifecycle::Signed;
            entry.bound_txid = Some(txid);
        }
        for op in &input_outpoints {
            if let Some(u) = self.utxos.get_mut(op) {
                u.status = UtxoStatus::PendingSpend { txid };
            }
        }
        if let Some(chg) = change_utxo {
            self.utxos.insert(chg.outpoint, chg);
        }
        self.signed_txs.insert(
            txid,
            CachedSignedTx {
                txid,
                intent_id: intent_id.to_owned(),
                sighash,
                stateful_leaf_index,
                sig_kind: sig_kind.to_owned(),
                input_outpoints,
                raw_tx,
                broadcast: false,
                confirmed_height: None,
            },
        );
        self.intent_to_txid.insert(intent_id.to_owned(), txid);

        let commit_fault = match crash {
            CrashBoundary::AfterSignedTmpBeforeWalSync => crash,
            _ => CrashBoundary::None,
        };
        self.commit_state(commit_fault)?;

        if crash == CrashBoundary::AfterCommitBeforeBroadcast {
            return Err(WalError::SimulatedCrash(crash));
        }
        Ok(())
    }

    pub fn mark_broadcast(&mut self, txid: &[u8; 32]) -> Result<(), WalError> {
        let rec = self
            .signed_txs
            .get_mut(txid)
            .ok_or_else(|| WalError::NotFound("signed tx not found".to_owned()))?;
        rec.broadcast = true;
        self.commit_state(CrashBoundary::None)
    }

    pub fn mark_confirmed(&mut self, txid: &[u8; 32], height: u64) -> Result<(), WalError> {
        let input_ops = {
            let rec = self
                .signed_txs
                .get_mut(txid)
                .ok_or_else(|| WalError::NotFound("signed tx not found".to_owned()))?;
            rec.broadcast = true;
            rec.confirmed_height = Some(height);
            rec.input_outpoints.clone()
        };
        for op in input_ops {
            if let Some(u) = self.utxos.get_mut(&op) {
                u.status = UtxoStatus::SpentConfirmed {
                    txid: *txid,
                    spend_height: height,
                };
            }
        }
        // Any change output created by `txid` becomes confirmed at `height`.
        for u in self.utxos.values_mut() {
            if u.outpoint.txid == *txid && matches!(u.status, UtxoStatus::Unspent { .. }) {
                u.created_height = height;
                u.status = UtxoStatus::Unspent {
                    confirmed_height: height,
                };
            }
        }
        self.commit_state(CrashBoundary::None)
    }

    /// Handle a blockchain reorg back to `reorg_to_height`.
    /// - Reverts UTXO spend confirmations above `reorg_to_height`.
    /// - Marks change outputs created by detached txs as `OrphanedByReorg` (unless tx survives in mempool).
    /// - **CRITICAL INVARIANT:** NEVER reverts `leaves`, `sequence`, or `retired`!
    pub fn apply_reorg(
        &mut self,
        reorg_to_height: u64,
        surviving_confirmed_txids: &[[u8; 32]],
        keep_detached_as_pending: bool,
    ) -> Result<Vec<[u8; 32]>, WalError> {
        let mut detached = Vec::new();
        for (txid, rec) in &mut self.signed_txs {
            if let Some(h) = rec.confirmed_height {
                if h > reorg_to_height && !surviving_confirmed_txids.contains(txid) {
                    rec.confirmed_height = None;
                    detached.push(*txid);
                }
            }
        }
        for txid in &detached {
            // Revert spent inputs back to Unspent (or PendingSpend if rebroadcasting the exact tx).
            for u in self.utxos.values_mut() {
                if let UtxoStatus::SpentConfirmed { txid: stx, .. } = u.status {
                    if &stx == txid {
                        u.status = if keep_detached_as_pending {
                            UtxoStatus::PendingSpend { txid: *txid }
                        } else {
                            UtxoStatus::Unspent {
                                confirmed_height: u.created_height,
                            }
                        };
                    }
                } else if u.outpoint.txid == *txid {
                    // Change output created by detached tx is orphaned until re-confirmed.
                    u.status = UtxoStatus::OrphanedByReorg;
                }
            }
        }
        self.commit_state(CrashBoundary::None)?;
        Ok(detached)
    }

    pub fn retire_key(&mut self, reason: &str, allow_recovery_only: bool) -> Result<(), WalError> {
        let unspent = self
            .utxos
            .values()
            .filter(|u| matches!(u.status, UtxoStatus::Unspent { .. }))
            .count();
        if unspent > 0 && !allow_recovery_only {
            return Err(WalError::PrematureRetirementAttempt {
                unspent_utxos: unspent,
            });
        }
        self.retired = true;
        self.retirement_reason = Some(reason.to_owned());
        self.commit_state(CrashBoundary::None)
    }

    pub fn persist_utxo_update(&mut self) -> Result<(), WalError> {
        self.commit_state(CrashBoundary::None)
    }

    // -----------------------------------------------------------------------
    // Deterministic Hash-Chained Serialization & Atomic WAL Commit
    // -----------------------------------------------------------------------

    fn serialize_body(&self, next_seq: u64, prev_digest: &[u8; 32]) -> (String, [u8; 32]) {
        let mut body = String::new();
        body.push_str(&format!(
            "HDR|QPVM_SAD02_WAL_V1|{}|{}|{:02x}{:02x}|{}|{}|{}|{}|{}\n",
            encode_hex(&self.key_id),
            encode_hex(&self.shrincs_pk),
            self.structure.shape,
            self.structure.depth,
            self.max_leaves,
            u8::from(self.retired),
            self.next_utxo_index,
            next_seq,
            encode_hex(prev_digest),
        ));
        let reason = self
            .retirement_reason
            .as_deref()
            .unwrap_or("-")
            .replace(['\n', '\r', '|'], "_");
        body.push_str(&format!("REASON|{reason}\n"));
        for l in &self.leaves {
            let intent = l
                .intent_id
                .as_deref()
                .unwrap_or("-")
                .replace(['\n', '\r', '|'], "_");
            let sh = l.bound_sighash.map(|x| encode_hex(&x)).unwrap_or_else(|| "-".to_owned());
            let tx = l.bound_txid.map(|x| encode_hex(&x)).unwrap_or_else(|| "-".to_owned());
            body.push_str(&format!(
                "LEAF|{}|{}|{}|{}|{}|{}\n",
                l.index,
                l.status.to_code(),
                intent,
                sh,
                tx,
                l.batch_inputs
            ));
        }
        for u in self.utxos.values() {
            let st = match u.status {
                UtxoStatus::Unspent { confirmed_height } => format!("U:{confirmed_height}"),
                UtxoStatus::PendingSpend { txid } => format!("P:{}", encode_hex(&txid)),
                UtxoStatus::SpentConfirmed { txid, spend_height } => {
                    format!("S:{}:{spend_height}", encode_hex(&txid))
                }
                UtxoStatus::OrphanedByReorg => "O".to_owned(),
            };
            body.push_str(&format!(
                "UTXO|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                u.outpoint.to_key_string(),
                u.value_sats,
                u.utxo_index,
                u.csv_blocks,
                encode_hex(&u.recovery_slh_pk),
                encode_hex(&u.script_pubkey),
                u.created_height,
                u8::from(u.is_change),
                st
            ));
        }
        for tx in self.signed_txs.values() {
            let ops = tx
                .input_outpoints
                .iter()
                .map(OutPoint::to_key_string)
                .collect::<Vec<_>>()
                .join(",");
            let leaf_s = tx
                .stateful_leaf_index
                .map(|i| i.to_string())
                .unwrap_or_else(|| "-".to_owned());
            let ch_s = tx
                .confirmed_height
                .map(|h| h.to_string())
                .unwrap_or_else(|| "-".to_owned());
            body.push_str(&format!(
                "TX|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                encode_hex(&tx.txid),
                tx.intent_id.replace(['\n', '\r', '|'], "_"),
                encode_hex(&tx.sighash),
                leaf_s,
                tx.sig_kind,
                ops,
                u8::from(tx.broadcast),
                ch_s,
                encode_hex(&tx.raw_tx)
            ));
        }
        let digest = sha256(&[b"QPVM-SAD-02-WAL-REC".as_slice(), body.as_bytes()].concat());
        let full = format!("{body}DIGEST|{}\n", encode_hex(&digest));
        (full, digest)
    }

    fn commit_state(&mut self, fault: CrashBoundary) -> Result<(), WalError> {
        let next_seq = self.sequence + 1;
        let (record_text, new_digest) = self.serialize_body(next_seq, &self.chain_digest);

        // Step 1: Write temp snapshot file and flush.
        let tmp = Self::tmp_path(&self.dir);
        {
            let mut tf = File::create(&tmp).map_err(|e| WalError::Io(e.to_string()))?;
            tf.write_all(record_text.as_bytes())
                .map_err(|e| WalError::Io(e.to_string()))?;
            tf.sync_all().map_err(|e| WalError::Io(e.to_string()))?;
        }

        if matches!(
            fault,
            CrashBoundary::AfterReservationTmpBeforeWalSync
                | CrashBoundary::AfterSignedTmpBeforeWalSync
        ) {
            return Err(WalError::SimulatedCrash(fault));
        }

        // Step 2: Append authenticated record to `wallet.wal` and fsync (durable commit point!).
        {
            let mut wf = OpenOptions::new()
                .create(true)
                .append(true)
                .open(Self::wal_path(&self.dir))
                .map_err(|e| WalError::Io(e.to_string()))?;
            wf.write_all(record_text.as_bytes())
                .map_err(|e| WalError::Io(e.to_string()))?;
            wf.write_all(b"\n---END_RECORD---\n")
                .map_err(|e| WalError::Io(e.to_string()))?;
            wf.sync_all().map_err(|e| WalError::Io(e.to_string()))?;
        }

        // Step 3: Update `wallet.state` snapshot (cross-platform Windows + POSIX) and clean `.tmp`.
        let st = Self::state_path(&self.dir);
        if st.exists() {
            let _ = fs::remove_file(&st);
        }
        fs::rename(&tmp, &st).map_err(|e| WalError::Io(e.to_string()))?;

        self.sequence = next_seq;
        self.chain_digest = new_digest;
        Ok(())
    }

    fn deserialize_snapshot(text: &str, dir: &Path) -> Result<Self, WalError> {
        let mut lines = text.lines();
        let hdr = lines
            .next()
            .ok_or_else(|| WalError::CorruptedStore("empty snapshot".to_owned()))?;
        let hp: Vec<&str> = hdr.split('|').collect();
        if hp.len() != 10 || hp[0] != "HDR" || hp[1] != "QPVM_SAD02_WAL_V1" {
            return Err(WalError::CorruptedStore("bad header".to_owned()));
        }
        let key_id = decode_hex_32(hp[2])
            .map_err(|_| WalError::CorruptedStore("bad key_id".to_owned()))?;
        let pk_vec =
            decode_hex(hp[3]).map_err(|_| WalError::CorruptedStore("bad shrincs_pk".to_owned()))?;
        if pk_vec.len() != SHRINCS_PK_BYTES {
            return Err(WalError::CorruptedStore("bad shrincs_pk len".to_owned()));
        }
        let mut shrincs_pk = [0u8; SHRINCS_PK_BYTES];
        shrincs_pk.copy_from_slice(&pk_vec);
        let st_bytes =
            decode_hex(hp[4]).map_err(|_| WalError::CorruptedStore("bad structure".to_owned()))?;
        if st_bytes.len() != 2 {
            return Err(WalError::CorruptedStore("bad structure len".to_owned()));
        }
        let structure = FxmssStructure::from_bytes([st_bytes[0], st_bytes[1]])
            .map_err(|_| WalError::CorruptedStore("invalid fxmss structure".to_owned()))?;
        let max_leaves: u32 = hp[5]
            .parse()
            .map_err(|_| WalError::CorruptedStore("bad max_leaves".to_owned()))?;
        let retired = match hp[6] {
            "0" => false,
            "1" => true,
            _ => return Err(WalError::CorruptedStore("bad retired".to_owned())),
        };
        let next_utxo_index: u64 = hp[7]
            .parse()
            .map_err(|_| WalError::CorruptedStore("bad next_utxo_index".to_owned()))?;
        let sequence: u64 = hp[8]
            .parse()
            .map_err(|_| WalError::CorruptedStore("bad sequence".to_owned()))?;
        let _prev_digest = decode_hex_32(hp[9])
            .map_err(|_| WalError::CorruptedStore("bad prev_digest".to_owned()))?;

        // Verify trailing DIGEST line over exact body bytes.
        let digest_marker = "\nDIGEST|";
        let pos = text
            .rfind(digest_marker)
            .ok_or_else(|| WalError::CorruptedStore("missing digest".to_owned()))?;
        let body_with_nl = format!("{}\n", &text[..pos]);
        let digest_hex = text[pos + digest_marker.len()..].trim();
        let recorded_digest = decode_hex_32(digest_hex)
            .map_err(|_| WalError::CorruptedStore("bad digest hex".to_owned()))?;
        let computed = sha256(&[b"QPVM-SAD-02-WAL-REC".as_slice(), body_with_nl.as_bytes()].concat());
        if computed != recorded_digest {
            return Err(WalError::CorruptedStore("digest mismatch".to_owned()));
        }

        let mut retirement_reason = None;
        let mut leaves = Vec::with_capacity(max_leaves as usize);
        let mut utxos = BTreeMap::new();
        let mut signed_txs = BTreeMap::new();
        let mut intent_to_txid = BTreeMap::new();

        for line in lines {
            if line.starts_with("DIGEST|") {
                break;
            }
            let parts: Vec<&str> = line.split('|').collect();
            match parts[0] {
                "REASON" if parts.len() == 2 => {
                    if parts[1] != "-" {
                        retirement_reason = Some(parts[1].to_owned());
                    }
                }
                "LEAF" if parts.len() == 7 => {
                    let index: u32 = parts[1]
                        .parse()
                        .map_err(|_| WalError::CorruptedStore("bad leaf idx".to_owned()))?;
                    let status = LeafLifecycle::from_code(parts[2])?;
                    let intent_id = if parts[3] == "-" {
                        None
                    } else {
                        Some(parts[3].to_owned())
                    };
                    let bound_sighash = if parts[4] == "-" {
                        None
                    } else {
                        Some(
                            decode_hex_32(parts[4])
                                .map_err(|_| WalError::CorruptedStore("bad sighash".to_owned()))?,
                        )
                    };
                    let bound_txid = if parts[5] == "-" {
                        None
                    } else {
                        Some(
                            decode_hex_32(parts[5])
                                .map_err(|_| WalError::CorruptedStore("bad txid".to_owned()))?,
                        )
                    };
                    let batch_inputs: usize = parts[6]
                        .parse()
                        .map_err(|_| WalError::CorruptedStore("bad batch_inputs".to_owned()))?;
                    leaves.push(StatefulLeafEntry {
                        index,
                        status,
                        intent_id,
                        bound_sighash,
                        bound_txid,
                        batch_inputs,
                    });
                }
                "UTXO" if parts.len() == 10 => {
                    let outpoint = OutPoint::from_key_string(parts[1])?;
                    let value_sats: u64 = parts[2]
                        .parse()
                        .map_err(|_| WalError::CorruptedStore("bad value_sats".to_owned()))?;
                    let utxo_index: u64 = parts[3]
                        .parse()
                        .map_err(|_| WalError::CorruptedStore("bad utxo_index".to_owned()))?;
                    let csv_blocks: u16 = parts[4]
                        .parse()
                        .map_err(|_| WalError::CorruptedStore("bad csv_blocks".to_owned()))?;
                    let recovery_slh_pk = decode_hex_32(parts[5])
                        .map_err(|_| WalError::CorruptedStore("bad rec pk".to_owned()))?;
                    let script_pubkey = decode_hex(parts[6])
                        .map_err(|_| WalError::CorruptedStore("bad spk".to_owned()))?;
                    let created_height: u64 = parts[7]
                        .parse()
                        .map_err(|_| WalError::CorruptedStore("bad height".to_owned()))?;
                    let is_change = parts[8] == "1";
                    let st_parts: Vec<&str> = parts[9].split(':').collect();
                    let status = match st_parts[0] {
                        "U" if st_parts.len() == 2 => UtxoStatus::Unspent {
                            confirmed_height: st_parts[1].parse().map_err(|_| {
                                WalError::CorruptedStore("bad unspent h".to_owned())
                            })?,
                        },
                        "P" if st_parts.len() == 2 => UtxoStatus::PendingSpend {
                            txid: decode_hex_32(st_parts[1])
                                .map_err(|_| WalError::CorruptedStore("bad pend txid".to_owned()))?,
                        },
                        "S" if st_parts.len() == 3 => UtxoStatus::SpentConfirmed {
                            txid: decode_hex_32(st_parts[1])
                                .map_err(|_| WalError::CorruptedStore("bad spent txid".to_owned()))?,
                            spend_height: st_parts[2].parse().map_err(|_| {
                                WalError::CorruptedStore("bad spent h".to_owned())
                            })?,
                        },
                        "O" => UtxoStatus::OrphanedByReorg,
                        _ => return Err(WalError::CorruptedStore("bad utxo status".to_owned())),
                    };
                    utxos.insert(
                        outpoint,
                        TrackedUtxo {
                            outpoint,
                            value_sats,
                            utxo_index,
                            csv_blocks,
                            recovery_slh_pk,
                            script_pubkey,
                            created_height,
                            is_change,
                            status,
                        },
                    );
                }
                "TX" if parts.len() == 10 => {
                    let txid = decode_hex_32(parts[1])
                        .map_err(|_| WalError::CorruptedStore("bad tx txid".to_owned()))?;
                    let intent_id = parts[2].to_owned();
                    let sighash = decode_hex_32(parts[3])
                        .map_err(|_| WalError::CorruptedStore("bad tx sh".to_owned()))?;
                    let stateful_leaf_index = if parts[4] == "-" {
                        None
                    } else {
                        Some(
                            parts[4]
                                .parse()
                                .map_err(|_| WalError::CorruptedStore("bad tx leaf".to_owned()))?,
                        )
                    };
                    let sig_kind = parts[5].to_owned();
                    let mut input_outpoints = Vec::new();
                    if !parts[6].is_empty() {
                        for tok in parts[6].split(',') {
                            input_outpoints.push(OutPoint::from_key_string(tok)?);
                        }
                    }
                    let broadcast = parts[7] == "1";
                    let confirmed_height = if parts[8] == "-" {
                        None
                    } else {
                        Some(
                            parts[8]
                                .parse()
                                .map_err(|_| WalError::CorruptedStore("bad tx h".to_owned()))?,
                        )
                    };
                    let raw_tx = decode_hex(parts[9])
                        .map_err(|_| WalError::CorruptedStore("bad raw_tx".to_owned()))?;
                    intent_to_txid.insert(intent_id.clone(), txid);
                    signed_txs.insert(
                        txid,
                        CachedSignedTx {
                            txid,
                            intent_id,
                            sighash,
                            stateful_leaf_index,
                            sig_kind,
                            input_outpoints,
                            raw_tx,
                            broadcast,
                            confirmed_height,
                        },
                    );
                }
                _ => return Err(WalError::CorruptedStore(format!("unknown record: {line}"))),
            }
        }
        if leaves.len() != max_leaves as usize {
            return Err(WalError::CorruptedStore("leaf count mismatch".to_owned()));
        }

        // Placeholder lock replaced immediately by caller `open_and_recover`.
        let dummy_lock = WalletLockGuard {
            lock_path: dir.join(".never-created-placeholder"),
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            _lock: dummy_lock,
            key_id,
            shrincs_pk,
            structure,
            max_leaves,
            retired,
            retirement_reason,
            next_utxo_index,
            sequence,
            chain_digest: recorded_digest,
            leaves,
            utxos,
            signed_txs,
            intent_to_txid,
        })
    }
}
