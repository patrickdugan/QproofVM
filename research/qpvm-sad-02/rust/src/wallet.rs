//! Complete Recoverable SHRINCS Wallet & Transaction Builder.
//!
//! Combines:
//! - Stateful SHRINCS hot signing leaf (`0xc2`, 564 B sig at balanced d=2),
//! - BIP draft #2435 SAD delegation witnesses (`0xea`, 68 B depth-2 witness per delegating input),
//! - Independent per-UTXO CSV + stateless FIPS 205 SLH-DSA-128f recovery leaves (`0xc4`),
//! - Crash-safe atomic Store-then-Sign WAL (`AtomicWalletStore`),
//! - Partial spends, change outputs routed to fresh per-UTXO recovery policies, BIP-433 P2A
//!   CPFP anchors, reorg handling without monotonic counter rollback, and idempotent rebroadcast.

#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Instant;

use qpvm_sad::p2mr::{
    Transaction, TxIn, TxOut, P2A_SCRIPT_PUBKEY, SIGHASH_DEFAULT,
};
use qpvm_sad::sad::{audit_source_sighash_coverage, SighashCoverageVerdict};
use qpvm_sad::sha256::sha256;
use qpvm_sad::slh_dsa;

use crate::policy::{
    derive_per_utxo_recovery_key, txid_internal, wtxid_internal, RecoverableUtxoPolicy,
    DEFAULT_RECOVERY_CSV_BLOCKS, SHRINCS_WALLET_CTX, SLH_RECOVERY_CTX,
};
use crate::shrincs::{
    derive_seed48, shrincs_keygen, shrincs_sign, FxmssStructure, ShrincsError, ShrincsSecretKey,
    SHRINCS_PK_BYTES,
};
use crate::wal::{
    AtomicWalletStore, CrashBoundary, LeafLifecycle, OutPoint, RecoveryReport, TrackedUtxo,
    UtxoStatus, WalCheckpoint, WalError,
};

pub const DUST_LIMIT_SATS: u64 = 546;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletError {
    Wal(WalError),
    Shrincs(ShrincsError),
    Policy(&'static str),
    InsufficientFunds { have: u64, need: u64 },
    NoSpendableUtxos,
    UtxoNotSpendable(OutPoint),
    InsufficientSighashCoverage(SighashCoverageVerdict),
    CsvTimelockNotReached { age: u64, required: u16 },
    StatelessFallbackDisabled,
    Crypto(&'static str),
}

impl From<WalError> for WalletError {
    fn from(e: WalError) -> Self {
        Self::Wal(e)
    }
}

impl From<ShrincsError> for WalletError {
    fn from(e: ShrincsError) -> Self {
        Self::Shrincs(e)
    }
}

/// Request to construct & sign a SAD-batched spend (full sweep or partial spend with change).
#[derive(Clone, Debug)]
pub struct SadSpendRequest {
    pub intent_id: String,
    pub recipients: Vec<(Vec<u8>, u64)>,
    /// If `Some`, spends exactly those outpoints in order (index 0 becomes hot source).
    /// If `None`, automatically selects minimal unspent UTXOs covering recipients + fee.
    pub explicit_inputs: Option<Vec<OutPoint>>,
    pub fee_rate_sat_vb: u64,
    /// Optional fixed fee override (useful for deterministic fixtures).
    pub fixed_fee_sats: Option<u64>,
    pub include_p2a_anchor: bool,
    pub op_return_payload: Option<Vec<u8>>,
    pub allow_stateless_fallback: bool,
    pub change_csv_blocks: u16,
    pub sighash_type: u8,
}

impl SadSpendRequest {
    pub fn simple(intent_id: impl Into<String>, dest_spk: Vec<u8>, amount_sats: u64) -> Self {
        Self {
            intent_id: intent_id.into(),
            recipients: vec![(dest_spk, amount_sats)],
            explicit_inputs: None,
            fee_rate_sat_vb: 2,
            fixed_fee_sats: None,
            include_p2a_anchor: true,
            op_return_payload: None,
            allow_stateless_fallback: false,
            change_csv_blocks: DEFAULT_RECOVERY_CSV_BLOCKS,
            sighash_type: SIGHASH_DEFAULT,
        }
    }
}

#[derive(Clone, Debug)]
pub struct BuiltSpend {
    pub tx: Transaction,
    pub raw_tx: Vec<u8>,
    pub txid: [u8; 32],
    pub wtxid: [u8; 32],
    pub sighash: [u8; 32],
    pub spent_outputs: Vec<TxOut>,
    pub spent_outpoints: Vec<OutPoint>,
    pub stateful_leaf_index: Option<u32>,
    pub sig_kind: String,
    pub total_in_sats: u64,
    pub total_out_sats: u64,
    pub fee_sats: u64,
    pub change_outpoint: Option<OutPoint>,
    pub change_sats: u64,
    pub sign_ms: f64,
    pub checkpoint: WalCheckpoint,
}

/// Complete Recoverable SHRINCS Wallet with durable atomic key-state persistence.
pub struct RecoverableShrincsWallet {
    master_seed: [u8; 32],
    shrincs_sk: ShrincsSecretKey,
    pub shrincs_pk: [u8; SHRINCS_PK_BYTES],
    pub structure: FxmssStructure,
    pub default_csv_blocks: u16,
    pub store: AtomicWalletStore,
}

impl RecoverableShrincsWallet {
    pub fn create(
        store_dir: impl AsRef<Path>,
        master_seed: [u8; 32],
        structure: FxmssStructure,
        default_csv_blocks: u16,
    ) -> Result<Self, WalletError> {
        let hot_seed = derive_seed48(&master_seed, b"QPVM-SAD-02:SHRINCS-HOT-KEY", 0);
        let (shrincs_sk, shrincs_pk) = shrincs_keygen(&hot_seed, structure)?;
        let key_id = sha256(&[b"QPVM-SAD-02:KEY-ID".as_slice(), &shrincs_pk].concat());
        let max_leaves = u32::try_from(structure.max_stateful_leaves().min(1024))
            .unwrap_or(1024);
        let store =
            AtomicWalletStore::initialize(store_dir, key_id, shrincs_pk, structure, max_leaves)?;
        Ok(Self {
            master_seed,
            shrincs_sk,
            shrincs_pk,
            structure,
            default_csv_blocks,
            store,
        })
    }

    pub fn reopen_and_recover(
        store_dir: impl AsRef<Path>,
        master_seed: [u8; 32],
    ) -> Result<(Self, RecoveryReport), WalletError> {
        let (store, report) = AtomicWalletStore::open_and_recover(store_dir)?;
        let hot_seed = derive_seed48(&master_seed, b"QPVM-SAD-02:SHRINCS-HOT-KEY", 0);
        let (shrincs_sk, shrincs_pk) = shrincs_keygen(&hot_seed, store.structure)?;
        if shrincs_pk != store.shrincs_pk {
            return Err(WalletError::Wal(WalError::CorruptedStore(
                "master_seed does not match stored SHRINCS public key".to_owned(),
            )));
        }
        let structure = store.structure;
        Ok((
            Self {
                master_seed,
                shrincs_sk,
                shrincs_pk,
                structure,
                default_csv_blocks: DEFAULT_RECOVERY_CSV_BLOCKS,
                store,
            },
            report,
        ))
    }

    /// Derive a fresh receive UTXO policy with its own independent per-UTXO SLH-DSA recovery key.
    pub fn derive_next_receive_policy(
        &mut self,
        csv_blocks: Option<u16>,
    ) -> Result<RecoverableUtxoPolicy, WalletError> {
        let idx = self.store.next_utxo_index;
        self.store.next_utxo_index += 1;
        self.store.persist_utxo_update()?;
        self.policy_for_index(idx, csv_blocks.unwrap_or(self.default_csv_blocks))
    }

    /// Reconstruct the exact `RecoverableUtxoPolicy` for a known `utxo_index`.
    pub fn policy_for_index(
        &self,
        utxo_index: u64,
        csv_blocks: u16,
    ) -> Result<RecoverableUtxoPolicy, WalletError> {
        let rec_sk = derive_per_utxo_recovery_key(&self.master_seed, utxo_index);
        let rec_pk = rec_sk.public_key_bytes();
        RecoverableUtxoPolicy::build(utxo_index, self.shrincs_pk, rec_pk, csv_blocks, &[])
            .map_err(WalletError::Policy)
    }

    /// Reconstruct the `RecoverableUtxoPolicy` from a tracked UTXO record (without re-running SLH-DSA keygen).
    pub fn policy_for_tracked(&self, u: &TrackedUtxo) -> Result<RecoverableUtxoPolicy, WalletError> {
        RecoverableUtxoPolicy::build(
            u.utxo_index,
            self.shrincs_pk,
            u.recovery_slh_pk,
            u.csv_blocks,
            &[],
        )
        .map_err(WalletError::Policy)
    }

    /// Register a funded UTXO received under `policy`.
    pub fn register_funded_utxo(
        &mut self,
        outpoint: OutPoint,
        value_sats: u64,
        policy: &RecoverableUtxoPolicy,
        confirmed_height: u64,
    ) -> Result<(), WalletError> {
        self.store.utxos.insert(
            outpoint,
            TrackedUtxo {
                outpoint,
                value_sats,
                utxo_index: policy.utxo_index,
                csv_blocks: policy.csv_blocks,
                recovery_slh_pk: policy.recovery_slh_pk,
                script_pubkey: policy.script_pubkey.clone(),
                created_height: confirmed_height,
                is_change: false,
                status: UtxoStatus::Unspent { confirmed_height },
            },
        );
        self.store.persist_utxo_update()?;
        Ok(())
    }

    /// Batch-register `count` synthetic receive policies & UTXOs (fast path using deterministic pre-derived recovery keys).
    pub fn derive_and_register_utxo_batch(
        &mut self,
        count: usize,
        value_each_sats: u64,
        funding_txid: [u8; 32],
        confirmed_height: u64,
        csv_blocks: u16,
    ) -> Result<Vec<(OutPoint, RecoverableUtxoPolicy)>, WalletError> {
        let mut out = Vec::with_capacity(count);
        for vout in 0..count {
            let idx = self.store.next_utxo_index;
            self.store.next_utxo_index += 1;
            let pol = self.policy_for_index(idx, csv_blocks)?;
            let op = OutPoint {
                txid: funding_txid,
                vout: vout as u32,
            };
            self.store.utxos.insert(
                op,
                TrackedUtxo {
                    outpoint: op,
                    value_sats: value_each_sats,
                    utxo_index: pol.utxo_index,
                    csv_blocks: pol.csv_blocks,
                    recovery_slh_pk: pol.recovery_slh_pk,
                    script_pubkey: pol.script_pubkey.clone(),
                    created_height: confirmed_height,
                    is_change: false,
                    status: UtxoStatus::Unspent { confirmed_height },
                },
            );
            out.push((op, pol));
        }
        self.store.persist_utxo_update()?;
        Ok(out)
    }

    pub fn unspent_utxos(&self) -> Vec<TrackedUtxo> {
        self.store
            .utxos
            .values()
            .filter(|u| matches!(u.status, UtxoStatus::Unspent { .. }))
            .cloned()
            .collect()
    }

    pub fn unspent_balance_sats(&self) -> u64 {
        self.store
            .utxos
            .values()
            .filter(|u| matches!(u.status, UtxoStatus::Unspent { .. }))
            .map(|u| u.value_sats)
            .sum()
    }

    /// Estimate exact post-SAD virtual bytes for fee selection before signing.
    fn estimate_sad_vbytes(
        n_inputs: usize,
        outputs: &[TxOut],
        stateful_sig_len: usize,
    ) -> u64 {
        // Base bytes: 4 ver + 1 vin_cnt + 41*N + 1 vout_cnt + outputs + 4 locktime
        let out_bytes: usize = outputs.iter().map(|o| 8 + 1 + o.script_pubkey.len()).sum();
        let base_bytes = 10 + 41 * n_inputs + out_bytes;
        // Source witness: 1 cnt + 3 (sig len) + sig + 1 + 50 (script) + 1 + 65 (cb)
        let src_wit = 1 + 3 + stateful_sig_len + 51 + 66;
        // Delegate witness: 68 B each
        let del_wit = 68 * n_inputs.saturating_sub(1);
        let wit_bytes = 2 + src_wit + del_wit;
        let wu = 4 * base_bytes + wit_bytes;
        wu.div_ceil(4) as u64
    }

    /// Build, reserve durably, and sign a SAD-batched SHRINCS transaction.
    /// Enforces `SIGHASH_DEFAULT` / `SIGHASH_ALL` (rejecting `ANYONECANPAY` / `NONE` / `SINGLE`),
    /// Store-then-Sign leaf reservation, optional change output with fresh per-UTXO recovery key,
    /// and injectable crash boundaries at every persistence step.
    pub fn build_and_sign_sad_spend(
        &mut self,
        req: &SadSpendRequest,
        crash: CrashBoundary,
    ) -> Result<BuiltSpend, WalletError> {
        let verdict = audit_source_sighash_coverage(req.sighash_type);
        if verdict != SighashCoverageVerdict::FullBatchCovered {
            return Err(WalletError::InsufficientSighashCoverage(verdict));
        }
        if self.store.intent_to_txid.contains_key(&req.intent_id) {
            return Err(WalletError::Wal(WalError::DuplicateSigningAttempt {
                intent_id: req.intent_id.clone(),
                reason: "intent already signed; use idempotent rebroadcast instead",
            }));
        }

        // Check whether stateful leaf is available or stateless fallback is required.
        let use_stateful = match self.store.next_unused_leaf() {
            Some(_) => {
                if self.store.retired {
                    return Err(WalletError::Wal(WalError::KeyRetired));
                }
                true
            }
            None => {
                if self.store.retired {
                    return Err(WalletError::Wal(WalError::KeyRetired));
                }
                if req.allow_stateless_fallback {
                    false
                } else {
                    return Err(WalletError::StatelessFallbackDisabled);
                }
            }
        };

        // Select inputs (either explicit or deterministic greedy selection for partial spends).
        let target_send: u64 = req.recipients.iter().map(|(_, v)| *v).sum();
        let selected: Vec<TrackedUtxo> = if let Some(explicit) = &req.explicit_inputs {
            if explicit.is_empty() {
                return Err(WalletError::NoSpendableUtxos);
            }
            let mut out = Vec::with_capacity(explicit.len());
            for op in explicit {
                let u = self
                    .store
                    .utxos
                    .get(op)
                    .ok_or(WalletError::UtxoNotSpendable(*op))?;
                if !matches!(u.status, UtxoStatus::Unspent { .. }) {
                    return Err(WalletError::UtxoNotSpendable(*op));
                }
                out.push(u.clone());
            }
            out
        } else {
            let mut avail = self.unspent_utxos();
            if avail.is_empty() {
                return Err(WalletError::NoSpendableUtxos);
            }
            // Deterministic ordering by utxo_index for reproducible fixtures.
            avail.sort_by_key(|u| u.utxo_index);
            let mut chosen = Vec::new();
            let mut acc = 0u64;
            let est_sig_len = if use_stateful { 564 } else { 5777 };
            for u in avail {
                chosen.push(u.clone());
                acc = acc.saturating_add(u.value_sats);
                let mut draft_outs: Vec<TxOut> = req
                    .recipients
                    .iter()
                    .map(|(spk, v)| TxOut {
                        value: *v,
                        script_pubkey: spk.clone(),
                    })
                    .collect();
                // Reserve space for potential change + P2A + OP_RETURN in fee estimate.
                draft_outs.push(TxOut {
                    value: 0,
                    script_pubkey: vec![0u8; 34],
                });
                if req.include_p2a_anchor {
                    draft_outs.push(TxOut {
                        value: 0,
                        script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
                    });
                }
                if let Some(op_ret) = &req.op_return_payload {
                    draft_outs.push(TxOut {
                        value: 0,
                        script_pubkey: op_ret.clone(),
                    });
                }
                let fee = req.fixed_fee_sats.unwrap_or_else(|| {
                    Self::estimate_sad_vbytes(chosen.len(), &draft_outs, est_sig_len)
                        * req.fee_rate_sat_vb
                });
                if acc >= target_send.saturating_add(fee) {
                    break;
                }
            }
            chosen
        };

        let total_in: u64 = selected.iter().map(|u| u.value_sats).sum();
        let est_sig_len = if use_stateful { 564 } else { 5777 };

        // Construct outputs (recipients + optional change + optional P2A + optional OP_RETURN).
        let mut base_outputs: Vec<TxOut> = req
            .recipients
            .iter()
            .map(|(spk, v)| TxOut {
                value: *v,
                script_pubkey: spk.clone(),
            })
            .collect();
        if let Some(op_ret) = &req.op_return_payload {
            base_outputs.push(TxOut {
                value: 0,
                script_pubkey: op_ret.clone(),
            });
        }
        if req.include_p2a_anchor {
            base_outputs.push(TxOut {
                value: 0,
                script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
            });
        }

        let fee_no_change = req.fixed_fee_sats.unwrap_or_else(|| {
            Self::estimate_sad_vbytes(selected.len(), &base_outputs, est_sig_len)
                * req.fee_rate_sat_vb
        });
        if total_in < target_send.saturating_add(fee_no_change) {
            return Err(WalletError::InsufficientFunds {
                have: total_in,
                need: target_send.saturating_add(fee_no_change),
            });
        }

        let mut outputs_with_change = base_outputs.clone();
        let mut change_policy: Option<RecoverableUtxoPolicy> = None;
        let mut change_sats = 0u64;
        let mut change_vout_idx: Option<u32> = None;

        // Check if leftover exceeds dust after adding a 34-byte P2MR change output.
        let fee_with_change = req.fixed_fee_sats.unwrap_or_else(|| {
            let mut probe = base_outputs.clone();
            probe.push(TxOut {
                value: 0,
                script_pubkey: vec![0u8; 34],
            });
            Self::estimate_sad_vbytes(selected.len(), &probe, est_sig_len) * req.fee_rate_sat_vb
        });
        let candidate_change = total_in.saturating_sub(target_send.saturating_add(fee_with_change));
        let final_outputs = if candidate_change >= DUST_LIMIT_SATS {
            // Route change to a fresh recoverable policy with its own independent per-UTXO SLH-DSA recovery key!
            let chg_idx = self.store.next_utxo_index;
            self.store.next_utxo_index += 1;
            let chg_pol = self.policy_for_index(chg_idx, req.change_csv_blocks)?;
            change_vout_idx = Some(req.recipients.len() as u32);
            outputs_with_change.insert(
                req.recipients.len(),
                TxOut {
                    value: candidate_change,
                    script_pubkey: chg_pol.script_pubkey.clone(),
                },
            );
            change_policy = Some(chg_pol);
            change_sats = candidate_change;
            outputs_with_change
        } else {
            base_outputs
        };

        let total_out: u64 = final_outputs.iter().map(|o| o.value).sum();
        let actual_fee = total_in - total_out;

        let spent_outputs: Vec<TxOut> = selected
            .iter()
            .map(|u| TxOut {
                value: u.value_sats,
                script_pubkey: u.script_pubkey.clone(),
            })
            .collect();
        let spent_outpoints: Vec<OutPoint> = selected.iter().map(|u| u.outpoint).collect();

        let inputs: Vec<TxIn> = selected
            .iter()
            .map(|u| TxIn {
                prev_txid: u.outpoint.txid,
                prev_vout: u.outpoint.vout,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Vec::new(),
            })
            .collect();

        let mut tx = Transaction {
            version: 2,
            inputs,
            outputs: final_outputs,
            lock_time: 0,
        };

        let source_policy = self.policy_for_tracked(&selected[0])?;
        let sighash = tx
            .p2mr_tap_sighash(
                0,
                &spent_outputs,
                &source_policy.hot_leaf_hash,
                req.sighash_type,
                None,
                0xffff_ffff,
            )
            .map_err(WalletError::Policy)?;
        let txid = txid_internal(&tx);

        // STEP A (Store-then-Sign): Durably reserve the stateful leaf BEFORE touching secret key material!
        let reserved_leaf = if use_stateful {
            Some(self.store.reserve_next_stateful_leaf(
                &req.intent_id,
                sighash,
                txid,
                &spent_outpoints,
                crash,
            )?)
        } else {
            if crash == CrashBoundary::BeforeReservationWrite
                || crash == CrashBoundary::AfterReservationTmpBeforeWalSync
                || crash == CrashBoundary::AfterReservationWalSyncBeforeSign
            {
                return Err(WalletError::Wal(WalError::SimulatedCrash(crash)));
            }
            None
        };

        // STEP B (Cryptographic Sign): Produce real SHRINCS signature on Input 0 + 68 B SAD delegates on 1..N-1.
        let t0 = Instant::now();
        let sig0 = shrincs_sign(
            &sighash,
            SHRINCS_WALLET_CTX,
            &self.shrincs_sk,
            reserved_leaf.map(u64::from),
            None,
        )?;
        tx.inputs[0].witness = source_policy.hot_source_witness(sig0);
        for (inp, utxo) in tx.inputs.iter_mut().skip(1).zip(selected.iter().skip(1)) {
            let pol = self.policy_for_tracked(utxo)?;
            inp.witness = pol.delegate_witness();
        }
        let sign_ms = t0.elapsed().as_secs_f64() * 1e3;

        let raw_tx = tx.serialize_bip141();
        let wtxid = wtxid_internal(&tx);
        let sig_kind = if use_stateful {
            "stateful_shrincs"
        } else {
            "stateless_shrincs"
        };

        let (change_outpoint, change_utxo) = match (change_policy, change_vout_idx) {
            (Some(pol), Some(vout)) => {
                let op = OutPoint { txid, vout };
                let u = TrackedUtxo {
                    outpoint: op,
                    value_sats: change_sats,
                    utxo_index: pol.utxo_index,
                    csv_blocks: pol.csv_blocks,
                    recovery_slh_pk: pol.recovery_slh_pk,
                    script_pubkey: pol.script_pubkey,
                    created_height: 0,
                    is_change: true,
                    status: UtxoStatus::Unspent { confirmed_height: 0 },
                };
                (Some(op), Some(u))
            }
            _ => (None, None),
        };

        // STEP C (Durable Commit): Persist Signed leaf status + cached tx + change UTXO atomically!
        self.store.commit_signed_transaction(
            reserved_leaf,
            &req.intent_id,
            sighash,
            txid,
            sig_kind,
            spent_outpoints.clone(),
            raw_tx.clone(),
            change_utxo,
            crash,
        )?;

        Ok(BuiltSpend {
            tx,
            raw_tx,
            txid,
            wtxid,
            sighash,
            spent_outputs,
            spent_outpoints,
            stateful_leaf_index: reserved_leaf,
            sig_kind: sig_kind.to_owned(),
            total_in_sats: total_in,
            total_out_sats: total_out,
            fee_sats: actual_fee,
            change_outpoint,
            change_sats,
            sign_ms,
            checkpoint: self.store.checkpoint(),
        })
    }

    /// Independent per-UTXO CSV + stateless FIPS 205 SLH-DSA emergency recovery spend.
    /// Works even if the hot SHRINCS key is retired, exhausted, or lost; consumes ZERO stateful leaves.
    pub fn build_and_sign_recovery_spend(
        &mut self,
        intent_id: &str,
        outpoint: OutPoint,
        dest_spk: Vec<u8>,
        fee_sats: u64,
        current_height: u64,
        enforce_local_csv_check: bool,
    ) -> Result<BuiltSpend, WalletError> {
        let u = self
            .store
            .utxos
            .get(&outpoint)
            .ok_or(WalletError::UtxoNotSpendable(outpoint))?
            .clone();
        if !matches!(u.status, UtxoStatus::Unspent { .. }) {
            return Err(WalletError::UtxoNotSpendable(outpoint));
        }
        let age = current_height.saturating_sub(u.created_height);
        if enforce_local_csv_check && age < u64::from(u.csv_blocks) {
            return Err(WalletError::CsvTimelockNotReached {
                age,
                required: u.csv_blocks,
            });
        }
        if u.value_sats <= fee_sats + DUST_LIMIT_SATS {
            return Err(WalletError::InsufficientFunds {
                have: u.value_sats,
                need: fee_sats + DUST_LIMIT_SATS,
            });
        }

        let pol = self.policy_for_tracked(&u)?;
        let spent_outputs = vec![TxOut {
            value: u.value_sats,
            script_pubkey: u.script_pubkey.clone(),
        }];
        let mut tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                prev_txid: outpoint.txid,
                prev_vout: outpoint.vout,
                script_sig: Vec::new(),
                // BIP 68 block-based relative timelock (bit 31 clear, type flag bit 22 clear).
                sequence: u32::from(u.csv_blocks),
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOut {
                    value: u.value_sats - fee_sats,
                    script_pubkey: dest_spk,
                },
                TxOut {
                    value: 0,
                    script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
                },
            ],
            lock_time: 0,
        };
        let sighash = tx
            .p2mr_tap_sighash(
                0,
                &spent_outputs,
                &pol.recovery_leaf_hash,
                SIGHASH_DEFAULT,
                None,
                0xffff_ffff,
            )
            .map_err(WalletError::Policy)?;
        let txid = txid_internal(&tx);

        let t0 = Instant::now();
        let rec_sk = derive_per_utxo_recovery_key(&self.master_seed, u.utxo_index);
        let (slh_sig, _) = slh_dsa::sign(&rec_sk, &sighash, SLH_RECOVERY_CTX)
            .map_err(|_| WalletError::Crypto("slh_dsa signing failed"))?;
        tx.inputs[0].witness = pol.recovery_witness(slh_sig);
        let sign_ms = t0.elapsed().as_secs_f64() * 1e3;

        let raw_tx = tx.serialize_bip141();
        let wtxid = wtxid_internal(&tx);
        self.store.commit_signed_transaction(
            None,
            intent_id,
            sighash,
            txid,
            "slh_dsa_recovery",
            vec![outpoint],
            raw_tx.clone(),
            None,
            CrashBoundary::None,
        )?;

        Ok(BuiltSpend {
            tx,
            raw_tx,
            txid,
            wtxid,
            sighash,
            spent_outputs,
            spent_outpoints: vec![outpoint],
            stateful_leaf_index: None,
            sig_kind: "slh_dsa_recovery".to_owned(),
            total_in_sats: u.value_sats,
            total_out_sats: u.value_sats - fee_sats,
            fee_sats,
            change_outpoint: None,
            change_sats: 0,
            sign_ms,
            checkpoint: self.store.checkpoint(),
        })
    }

    /// Idempotent rebroadcast of an already-committed signed transaction (zero extra leaf burn).
    pub fn rebroadcast_cached_tx(&mut self, txid: &[u8; 32]) -> Result<Vec<u8>, WalletError> {
        let raw = self
            .store
            .signed_txs
            .get(txid)
            .ok_or_else(|| WalletError::Wal(WalError::NotFound("cached tx".to_owned())))?
            .raw_tx
            .clone();
        self.store.mark_broadcast(txid)?;
        Ok(raw)
    }

    /// Verify that an explicit duplicate signing attempt on a consumed leaf is strictly rejected.
    pub fn attempt_sign_on_explicit_leaf(
        &self,
        leaf_index: u32,
        sighash: [u8; 32],
    ) -> Result<(), WalletError> {
        self.store.check_leaf_reusable_for(leaf_index, sighash)?;
        Ok(())
    }

    pub fn leaf_statuses(&self) -> Vec<(u32, LeafLifecycle)> {
        self.store
            .leaves
            .iter()
            .map(|l| (l.index, l.status))
            .collect()
    }
}
