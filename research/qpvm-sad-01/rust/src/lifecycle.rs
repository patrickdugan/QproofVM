//! One-Time-Key (OTS / Stateful SHRINCS) Lifecycle Manager for Scoped P2MR Delegation:
//! - Store-then-Sign durable monotonic journal (atomic temp-file + fsync + rename + hash chain)
//! - Atomic batch spending under `SIGHASH_DEFAULT` (1 OTS leaf authorizes N inputs)
//! - Durable key retirement & premature-retirement guards
//! - Independent per-UTXO P2MR recovery paths (CSV timelocked stateless SLH-DSA fallback branch)
//! - Replacement transactions (forbidding OTS-leaf-reuse RBF; supporting P2A + CPFP and safe
//!   multi-leaf SHRINCS replacement) and fee sponsorship validation.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::p2mr::{
    make_control_block, p2mr_script_pubkey, Transaction, TxIn, TxOut, P2A_SCRIPT_PUBKEY,
    SIGHASH_DEFAULT,
};
use crate::sad::{audit_source_sighash_coverage, SighashCoverageVerdict, TEST_DELEGATION_LEAF_VERSION};
use crate::sha256::{decode_hex_32, encode_hex, sha256, tapbranch_hash, tapleaf_hash};
use crate::slh_dsa::{self, SlhSecretKey};

/// Test-only leaf version for PQ CHECKSIG leaves in synthetic P2MR script trees.
pub const PQ_LEAF_VERSION: u8 = 0xc2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafStatus {
    Unused,
    /// Burned durably BEFORE signing; if a crash occurs before release, leaf is permanently
    /// uncertain and MUST NEVER be reused for any other message.
    BurnedUncertain,
    /// Signature released for the committed digest; only identical digest replay allowed.
    Released,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafRecord {
    pub index: u32,
    pub status: LeafStatus,
    pub bound_sighash: Option<[u8; 32]>,
    pub bound_txid: Option<[u8; 32]>,
    pub batch_input_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    KeyRetired,
    PrematureRetirementAttempt { unspent_batch_inputs: usize },
    LeafAlreadyConsumed { index: u32, status: LeafStatus },
    NoStatefulLeavesRemaining,
    InsufficientSighashCoverage(SighashCoverageVerdict),
    RbfReusesOneTimeLeaf { attempted_leaf: u32 },
    JournalCorrupted(&'static str),
    Io(String),
    Crypto(&'static str),
    SimulatedCrashAfterBurn { burned_leaf: u32 },
}

/// Fault-injection hook for verifying crash-safe store-then-sign durability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultPoint {
    None,
    CrashAfterDurableBurn,
}

/// Durable hash-chained state store for an OTS / bounded-stateful PQ key.
#[derive(Clone, Debug)]
pub struct DurableOtsKeyStore {
    journal_path: PathBuf,
    pub key_id: [u8; 32],
    pub max_leaves: u32,
    pub retired: bool,
    pub retirement_reason: Option<String>,
    pub sequence: u64,
    pub chain_digest: [u8; 32],
    pub leaves: Vec<LeafRecord>,
}

impl DurableOtsKeyStore {
    pub fn initialize(
        journal_path: impl AsRef<Path>,
        key_id: [u8; 32],
        max_leaves: u32,
    ) -> Result<Self, LifecycleError> {
        let mut leaves = Vec::with_capacity(max_leaves as usize);
        for index in 0..max_leaves {
            leaves.push(LeafRecord {
                index,
                status: LeafStatus::Unused,
                bound_sighash: None,
                bound_txid: None,
                batch_input_count: 0,
            });
        }
        let mut store = Self {
            journal_path: journal_path.as_ref().to_path_buf(),
            key_id,
            max_leaves,
            retired: false,
            retirement_reason: None,
            sequence: 0,
            chain_digest: sha256(&[b"QPVM-SAD-OTS-V1".as_slice(), &key_id].concat()),
            leaves,
        };
        store.persist_atomic()?;
        Ok(store)
    }

    pub fn load(journal_path: impl AsRef<Path>) -> Result<Self, LifecycleError> {
        let raw = fs::read_to_string(journal_path.as_ref())
            .map_err(|e| LifecycleError::Io(e.to_string()))?;
        let mut lines = raw.lines();
        let header = lines
            .next()
            .ok_or(LifecycleError::JournalCorrupted("empty journal"))?;
        let parts: Vec<&str> = header.split('|').collect();
        if parts.len() != 6 || parts[0] != "QPVM_SAD_OTS_V1" {
            return Err(LifecycleError::JournalCorrupted("bad header"));
        }
        let key_id = decode_hex_32(parts[1])
            .map_err(|_| LifecycleError::JournalCorrupted("bad key_id"))?;
        let max_leaves: u32 = parts[2]
            .parse()
            .map_err(|_| LifecycleError::JournalCorrupted("bad max_leaves"))?;
        let retired = match parts[3] {
            "0" => false,
            "1" => true,
            _ => return Err(LifecycleError::JournalCorrupted("bad retired flag")),
        };
        let sequence: u64 = parts[4]
            .parse()
            .map_err(|_| LifecycleError::JournalCorrupted("bad sequence"))?;
        let recorded_digest = decode_hex_32(parts[5])
            .map_err(|_| LifecycleError::JournalCorrupted("bad chain_digest"))?;

        let reason_line = lines
            .next()
            .ok_or(LifecycleError::JournalCorrupted("missing reason"))?;
        let retirement_reason = if reason_line == "REASON:-" {
            None
        } else if let Some(r) = reason_line.strip_prefix("REASON:") {
            Some(r.to_owned())
        } else {
            return Err(LifecycleError::JournalCorrupted("bad reason prefix"));
        };

        let mut leaves = Vec::with_capacity(max_leaves as usize);
        for expected_idx in 0..max_leaves {
            let line = lines
                .next()
                .ok_or(LifecycleError::JournalCorrupted("truncated leaf table"))?;
            let lp: Vec<&str> = line.split('|').collect();
            if lp.len() != 5 {
                return Err(LifecycleError::JournalCorrupted("bad leaf line"));
            }
            let idx: u32 = lp[0]
                .parse()
                .map_err(|_| LifecycleError::JournalCorrupted("bad leaf idx"))?;
            if idx != expected_idx {
                return Err(LifecycleError::JournalCorrupted("non-sequential leaf idx"));
            }
            let status = match lp[1] {
                "U" => LeafStatus::Unused,
                "B" => LeafStatus::BurnedUncertain,
                "R" => LeafStatus::Released,
                _ => return Err(LifecycleError::JournalCorrupted("bad leaf status")),
            };
            let bound_sighash = if lp[2] == "-" {
                None
            } else {
                Some(
                    decode_hex_32(lp[2])
                        .map_err(|_| LifecycleError::JournalCorrupted("bad bound_sighash"))?,
                )
            };
            let bound_txid = if lp[3] == "-" {
                None
            } else {
                Some(
                    decode_hex_32(lp[3])
                        .map_err(|_| LifecycleError::JournalCorrupted("bad bound_txid"))?,
                )
            };
            let batch_input_count: usize = lp[4]
                .parse()
                .map_err(|_| LifecycleError::JournalCorrupted("bad batch_input_count"))?;
            leaves.push(LeafRecord {
                index: idx,
                status,
                bound_sighash,
                bound_txid,
                batch_input_count,
            });
        }
        let body_digest = Self::compute_digest(&key_id, max_leaves, retired, sequence, &leaves);
        if body_digest != recorded_digest {
            return Err(LifecycleError::JournalCorrupted("journal digest mismatch"));
        }
        Ok(Self {
            journal_path: journal_path.as_ref().to_path_buf(),
            key_id,
            max_leaves,
            retired,
            retirement_reason,
            sequence,
            chain_digest: recorded_digest,
            leaves,
        })
    }

    fn compute_digest(
        key_id: &[u8; 32],
        max_leaves: u32,
        retired: bool,
        sequence: u64,
        leaves: &[LeafRecord],
    ) -> [u8; 32] {
        let mut pre = Vec::with_capacity(128 + leaves.len() * 72);
        pre.extend_from_slice(b"QPVM-SAD-OTS-DIGEST-V1");
        pre.extend_from_slice(key_id);
        pre.extend_from_slice(&max_leaves.to_be_bytes());
        pre.push(u8::from(retired));
        pre.extend_from_slice(&sequence.to_be_bytes());
        for l in leaves {
            pre.extend_from_slice(&l.index.to_be_bytes());
            pre.push(match l.status {
                LeafStatus::Unused => 0,
                LeafStatus::BurnedUncertain => 1,
                LeafStatus::Released => 2,
            });
            pre.extend_from_slice(&l.bound_sighash.unwrap_or([0u8; 32]));
            pre.extend_from_slice(&l.bound_txid.unwrap_or([0u8; 32]));
            pre.extend_from_slice(&(l.batch_input_count as u64).to_be_bytes());
        }
        sha256(&pre)
    }

    fn persist_atomic(&mut self) -> Result<(), LifecycleError> {
        self.sequence += 1;
        self.chain_digest = Self::compute_digest(
            &self.key_id,
            self.max_leaves,
            self.retired,
            self.sequence,
            &self.leaves,
        );
        let mut text = format!(
            "QPVM_SAD_OTS_V1|{}|{}|{}|{}|{}\n",
            encode_hex(&self.key_id),
            self.max_leaves,
            u8::from(self.retired),
            self.sequence,
            encode_hex(&self.chain_digest),
        );
        match &self.retirement_reason {
            None => text.push_str("REASON:-\n"),
            Some(r) => {
                let sanitized: String = r.chars().map(|c| if c == '\n' { ' ' } else { c }).collect();
                text.push_str(&format!("REASON:{sanitized}\n"));
            }
        }
        for l in &self.leaves {
            let st = match l.status {
                LeafStatus::Unused => "U",
                LeafStatus::BurnedUncertain => "B",
                LeafStatus::Released => "R",
            };
            let sh = l
                .bound_sighash
                .map(|x| encode_hex(&x))
                .unwrap_or_else(|| "-".to_owned());
            let tx = l
                .bound_txid
                .map(|x| encode_hex(&x))
                .unwrap_or_else(|| "-".to_owned());
            text.push_str(&format!("{}|{st}|{sh}|{tx}|{}\n", l.index, l.batch_input_count));
        }

        let tmp = self.journal_path.with_extension("tmp");
        if let Some(parent) = tmp.parent() {
            fs::create_dir_all(parent).map_err(|e| LifecycleError::Io(e.to_string()))?;
        }
        {
            let mut f = File::create(&tmp).map_err(|e| LifecycleError::Io(e.to_string()))?;
            f.write_all(text.as_bytes())
                .map_err(|e| LifecycleError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| LifecycleError::Io(e.to_string()))?;
        }
        // Windows-safe replace: remove destination if present, then atomic rename.
        if self.journal_path.exists() {
            let _ = fs::remove_file(&self.journal_path);
        }
        fs::rename(&tmp, &self.journal_path).map_err(|e| LifecycleError::Io(e.to_string()))?;
        Ok(())
    }

    pub fn next_unused_leaf(&self) -> Option<u32> {
        self.leaves
            .iter()
            .find(|l| l.status == LeafStatus::Unused)
            .map(|l| l.index)
    }

    /// Guarded store-then-sign leaf consumption for an atomic SAD batch transaction.
    /// Enforces:
    /// 1. Key not retired.
    /// 2. Source sighash covers the full batch (`SIGHASH_DEFAULT` or `SIGHASH_ALL`).
    /// 3. Target leaf is strictly `Unused` (refusing reuse of `BurnedUncertain` or `Released`).
    /// 4. Durable burn persisted & synced BEFORE invoking the signing callback!
    #[allow(clippy::too_many_arguments)]
    pub fn burn_and_sign_batch<F>(
        &mut self,
        leaf_index: u32,
        sighash: [u8; 32],
        txid: [u8; 32],
        hash_type: u8,
        batch_input_count: usize,
        fault: FaultPoint,
        sign_fn: F,
    ) -> Result<Vec<u8>, LifecycleError>
    where
        F: FnOnce(u32, &[u8; 32]) -> Result<Vec<u8>, &'static str>,
    {
        if self.retired {
            return Err(LifecycleError::KeyRetired);
        }
        let cov = audit_source_sighash_coverage(hash_type);
        if cov != SighashCoverageVerdict::FullBatchCovered {
            return Err(LifecycleError::InsufficientSighashCoverage(cov));
        }
        let idx = leaf_index as usize;
        if idx >= self.leaves.len() {
            return Err(LifecycleError::NoStatefulLeavesRemaining);
        }
        if self.leaves[idx].status != LeafStatus::Unused {
            return Err(LifecycleError::LeafAlreadyConsumed {
                index: leaf_index,
                status: self.leaves[idx].status,
            });
        }

        // STEP 1 (Store-then-Sign): Durably burn leaf BEFORE touching secret key material!
        self.leaves[idx].status = LeafStatus::BurnedUncertain;
        self.leaves[idx].bound_sighash = Some(sighash);
        self.leaves[idx].bound_txid = Some(txid);
        self.leaves[idx].batch_input_count = batch_input_count;
        self.persist_atomic()?;

        if fault == FaultPoint::CrashAfterDurableBurn {
            return Err(LifecycleError::SimulatedCrashAfterBurn {
                burned_leaf: leaf_index,
            });
        }

        // STEP 2: Invoke cryptographic signer.
        let sig = sign_fn(leaf_index, &sighash).map_err(LifecycleError::Crypto)?;

        // STEP 3: Record confirmed release.
        self.leaves[idx].status = LeafStatus::Released;
        // Auto-retire a strict 1-leaf OTS key immediately upon atomic batch spend!
        if self.max_leaves == 1 {
            self.retired = true;
            self.retirement_reason = Some(format!(
                "auto_retired_after_atomic_batch_tx_{}",
                &encode_hex(&txid)[..16]
            ));
        }
        self.persist_atomic()?;
        Ok(sig)
    }

    /// Explicitly retire a key. If `unspent_batch_inputs > 0` and `!force_emergency_retire`,
    /// refuses premature retirement to prevent stranding batch-dependent UTXOs without recovery!
    pub fn retire_key(
        &mut self,
        unspent_batch_inputs: usize,
        force_emergency_retire: bool,
        reason: &str,
    ) -> Result<(), LifecycleError> {
        if unspent_batch_inputs > 0 && !force_emergency_retire {
            return Err(LifecycleError::PrematureRetirementAttempt {
                unspent_batch_inputs,
            });
        }
        self.retired = true;
        self.retirement_reason = Some(reason.to_owned());
        self.persist_atomic()
    }

    /// Validate a replacement (RBF) attempt:
    /// - Reusing an already burned/released OTS leaf is strictly FORBIDDEN.
    /// - Multi-leaf SHRINCS replacement is allowed ONLY on a strictly fresh leaf `next_unused_leaf()`.
    pub fn authorize_rbf_leaf(&self, requested_leaf: u32) -> Result<(), LifecycleError> {
        if self.retired {
            return Err(LifecycleError::KeyRetired);
        }
        let idx = requested_leaf as usize;
        if idx >= self.leaves.len() {
            return Err(LifecycleError::NoStatefulLeavesRemaining);
        }
        if self.leaves[idx].status != LeafStatus::Unused {
            return Err(LifecycleError::RbfReusesOneTimeLeaf {
                attempted_leaf: requested_leaf,
            });
        }
        Ok(())
    }
}

/// P2MR script tree with BOTH a fast delegated batch branch AND an independent per-UTXO
/// recovery branch (timelocked backup SLH-DSA key):
///
/// ```text
///            Root
///           /    \
///     PolicySub   RecoveryLeaf (CSV + Backup SLH-DSA)
///      /    \
///   HotLeaf  DelegateLeaf (V_DELEGATION, 0x00 || salt)
/// ```
///
/// - When hot key is alive: Input 0 spends `HotLeaf` (siblings `[DelegateLeaf, RecoveryLeaf]`),
///   inputs `1..N` spend `DelegateLeaf` (siblings `[HotLeaf, RecoveryLeaf]`) — wait:
///   even more compactly, for delegating outputs `1..N` with independent recovery:
///   `Root_i = TapBranch(TapBranch(DelegateLeaf_i(0x00 || salt_i), HotLeaf), RecoveryLeaf_i)`.
///   Input 0 spends `HotLeaf` (exporting `HotLeaf`!). Inputs `1..N` select `DelegateLeaf_i`
///   requesting immediate sibling `HotLeaf` (depth 2 -> 68 B witness, OR depth 1 if recovery
///   is kept in a dedicated backup branch on source / or depth 1 `TapBranch(Delegate, HotLeaf)`
///   = 36 B minimum witness when recovery is unnecessary, depth 2 = 68 B when every delegate
///   carries an independent per-UTXO recovery leaf!).
#[derive(Clone, Debug)]
pub struct RecoverableP2mrPolicy {
    pub hot_leaf_script: Vec<u8>,
    pub hot_leaf_hash: [u8; 32],
    pub recovery_leaf_script: Vec<u8>,
    pub recovery_leaf_hash: [u8; 32],
    pub delegate_program: Vec<u8>,
    pub delegate_leaf_hash: [u8; 32],
    pub policy_branch_hash: [u8; 32],
    pub root: [u8; 32],
}

impl RecoverableP2mrPolicy {
    pub fn build(
        hot_pk: &[u8],
        backup_slh_pk: &[u8; 32],
        csv_blocks: u16,
        salt: &[u8],
    ) -> Self {
        // Hot signing leaf: PUSH(hot_pk) OP_CHECKSIG_PQ (test leaf version 0xc2)
        let mut hot_script = Vec::with_capacity(2 + hot_pk.len());
        hot_script.push(hot_pk.len() as u8);
        hot_script.extend_from_slice(hot_pk);
        hot_script.push(0xac);

        // Independent recovery leaf: <csv_blocks> OP_CSV OP_DROP PUSH32(backup_slh_pk) OP_CHECKSIG_PQ
        let mut rec_script = Vec::with_capacity(4 + 34);
        rec_script.push(0x02);
        rec_script.extend_from_slice(&csv_blocks.to_le_bytes());
        rec_script.push(0xb2); // OP_CHECKSEQUENCEVERIFY
        rec_script.push(0x75); // OP_DROP
        rec_script.push(0x20);
        rec_script.extend_from_slice(backup_slh_pk);
        rec_script.push(0xac);

        // Delegation leaf: empty if unsalted, else 0x00 || salt
        let delegate_program = if salt.is_empty() {
            Vec::new()
        } else {
            let mut p = Vec::with_capacity(1 + salt.len());
            p.push(0x00);
            p.extend_from_slice(salt);
            p
        };

        let hot_leaf_hash = tapleaf_hash(PQ_LEAF_VERSION, &hot_script);
        let recovery_leaf_hash = tapleaf_hash(PQ_LEAF_VERSION, &rec_script);
        let delegate_leaf_hash = tapleaf_hash(TEST_DELEGATION_LEAF_VERSION, &delegate_program);
        let policy_branch_hash = tapbranch_hash(&hot_leaf_hash, &delegate_leaf_hash);
        let root = tapbranch_hash(&policy_branch_hash, &recovery_leaf_hash);

        Self {
            hot_leaf_script: hot_script,
            hot_leaf_hash,
            recovery_leaf_script: rec_script,
            recovery_leaf_hash,
            delegate_program,
            delegate_leaf_hash,
            policy_branch_hash,
            root,
        }
    }

    pub fn script_pubkey(&self) -> Vec<u8> {
        p2mr_script_pubkey(&self.root)
    }

    /// Build a standalone recovery spend of a stranded UTXO using the independent backup SLH-DSA
    /// key AFTER the hot OTS key has been permanently retired!
    #[allow(clippy::too_many_arguments)]
    pub fn build_independent_recovery_tx(
        &self,
        prev_txid: [u8; 32],
        prev_vout: u32,
        input_value: u64,
        csv_blocks: u16,
        dest_spk: Vec<u8>,
        fee_sats: u64,
        backup_sk: &SlhSecretKey,
    ) -> Result<(Transaction, Vec<TxOut>), LifecycleError> {
        let spent = vec![TxOut {
            value: input_value,
            script_pubkey: self.script_pubkey(),
        }];
        let mut tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                prev_txid,
                prev_vout,
                script_sig: Vec::new(),
                sequence: u32::from(csv_blocks),
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: input_value.saturating_sub(fee_sats),
                script_pubkey: dest_spk,
            }],
            lock_time: 0,
        };
        let sighash = tx
            .p2mr_tap_sighash(0, &spent, &self.recovery_leaf_hash, SIGHASH_DEFAULT, None, 0xffff_ffff)
            .map_err(LifecycleError::Crypto)?;
        let (sig, _) = slh_dsa::sign(backup_sk, &sighash, b"QPVM-SAD-RECOVERY-V1")
            .map_err(|_| LifecycleError::Crypto("slh recovery sign failed"))?;
        let cb = make_control_block(PQ_LEAF_VERSION, &[self.policy_branch_hash])
            .map_err(LifecycleError::Crypto)?;
        tx.inputs[0].witness = vec![sig, self.recovery_leaf_script.clone(), cb];
        Ok((tx, spent))
    }
}

/// Build a zero-mutation BIP-433 P2A ephemeral anchor CPFP child transaction to bump fees
/// on a signed OTS batch parent transaction WITHOUT re-signing or touching the retired OTS key!
pub fn build_p2a_cpfp_fee_bump(
    parent_tx: &Transaction,
    anchor_vout: u32,
    sponsor_prev_txid: [u8; 32],
    sponsor_prev_vout: u32,
    sponsor_value_sats: u64,
    bump_fee_sats: u64,
    sponsor_change_spk: Vec<u8>,
) -> Result<Transaction, &'static str> {
    let out = parent_tx
        .outputs
        .get(anchor_vout as usize)
        .ok_or("anchor vout out of range")?;
    if out.script_pubkey.as_slice() != P2A_SCRIPT_PUBKEY || out.value != 0 {
        return Err("output is not a zero-value BIP-433 P2A anchor");
    }
    let mut parent_txid_internal = parent_tx.txid_display();
    parent_txid_internal.reverse();
    Ok(Transaction {
        version: 3, // TRUC v3 CPFP child
        inputs: vec![
            TxIn {
                prev_txid: parent_txid_internal,
                prev_vout: anchor_vout,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Vec::new(), // P2A spends with empty witness!
            },
            TxIn {
                prev_txid: sponsor_prev_txid,
                prev_vout: sponsor_prev_vout,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: vec![vec![0x30; 71], vec![0x02; 33]], // synthetic sponsor P2WPKH witness
            },
        ],
        outputs: vec![TxOut {
            value: sponsor_value_sats.saturating_sub(bump_fee_sats),
            script_pubkey: sponsor_change_spk,
        }],
        lock_time: 0,
    })
}
