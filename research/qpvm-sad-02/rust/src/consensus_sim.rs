//! Proposal-Aware Local Bitcoin Consensus Simulator (CPU-only, regtest-style).
//!
//! Enforces BOTH:
//! - **Existing Bitcoin Consensus Rules** (BIP 141/144 wire framing, UTXO existence & anti-double-spend,
//!   value conservation, BIP 68/112 CSV relative timelocks, BIP-433 P2A ephemeral anchor CPFP packages), AND
//! - **Proposed Consensus Rules** (explicitly tagged in every verification receipt):
//!   1. `PROPOSED_BIP360_P2MR_WITNESS_V2` — witness v2 (`0x52 0x20 <32 B>`) Merkle-root-only execution,
//!      control-block parity `c[0] & 1 == 1`, depth <= 128.
//!   2. `PROPOSED_BIP2435_SAD_DELEGATION` — single-pass backward scan + declarative cross-check,
//!      strict ordering `j < i`, 2-item witness / no annex on active delegates, pending-key weight cap.
//!   3. `PROPOSED_PQ_LEAF_0XC2_SHRINCS` — real `shrincs_verify` on BIP 341/360 `p2mr_tap_sighash`.
//!   4. `PROPOSED_PQ_LEAF_0XC4_CSV_SLH_DSA` — BIP 68/112 CSV + real FIPS 205 `slh_dsa::verify`.
//!
//! Includes a deterministic block chain with explicit `reorg_to_height` support for testing
//! reorg resilience alongside monotonic wallet key-state persistence.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use qpvm_sad::p2mr::{
    compute_selected_path, is_native_p2mr, p2mr_root_from_spk, parse_p2mr_witness, Transaction,
    TxOut, TxWeightBreakdown, P2A_SCRIPT_PUBKEY, SIGHASH_DEFAULT,
};
use qpvm_sad::sad::{
    check_delegations_backward, check_delegations_declarative, SadError, ScanTelemetry, SpendInput,
};
use qpvm_sad::sha256::sha256;
use qpvm_sad::slh_dsa;

use crate::policy::{
    parse_recovery_leaf_script, parse_shrincs_hot_script, txid_internal, wtxid_internal,
    DELEGATION_LEAF_VERSION, SHRINCS_LEAF_VERSION, SHRINCS_WALLET_CTX, SLH_RECOVERY_CTX,
    SLH_RECOVERY_LEAF_VERSION,
};
use crate::shrincs::{inspect_signature_component, shrincs_verify, SignatureComponent};
use crate::wal::OutPoint;

/// Synthetic test-only sponsor scriptPubKey (`OP_1 OP_PUSHBYTES_2 0x5350`, non-P2MR) for CPFP child fee tests.
pub const TEST_SPONSOR_SPK: [u8; 4] = [0x51, 0x02, 0x53, 0x50];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProposedRuleTag {
    Bip360P2mrWitnessV2,
    Bip2435ScopedDelegation,
    PqLeaf0xc2Shrincs,
    PqLeaf0xc4CsvSlhDsa,
}

impl ProposedRuleTag {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bip360P2mrWitnessV2 => "PROPOSED_BIP360_P2MR_WITNESS_V2",
            Self::Bip2435ScopedDelegation => "PROPOSED_BIP2435_SAD_DELEGATION",
            Self::PqLeaf0xc2Shrincs => "PROPOSED_PQ_LEAF_0XC2_SHRINCS",
            Self::PqLeaf0xc4CsvSlhDsa => "PROPOSED_PQ_LEAF_0XC4_CSV_SLH_DSA",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusError {
    WireParse(&'static str),
    EmptyInputsOrOutputs,
    DuplicateInput(OutPoint),
    MissingUtxo(OutPoint),
    NegativeFee { total_in: u64, total_out: u64 },
    SadRejected(SadError),
    SadResolverDivergence,
    UnsupportedLeafVersion { input_index: usize, version: u8 },
    MalformedHotScript(usize),
    MalformedRecoveryScript(usize),
    InvalidShrincsSignature(usize),
    InvalidSlhDsaSignature(usize),
    CsvRequiresVersion2(usize),
    CsvSequenceDisabledOrTimeBased { input_index: usize, sequence: u32 },
    CsvSequenceBelowScript { input_index: usize, sequence: u32, required: u16 },
    CsvTimelockNotSatisfied { input_index: usize, age_blocks: u64, required: u16 },
    MissingSignatureWitnessItem(usize),
    RootMismatch(usize),
    UnsupportedNonP2mrScript(usize),
    ReorgHeightAboveTip { target: u64, tip: u64 },
    CpfpMissingAnchorSpend,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainUtxo {
    pub outpoint: OutPoint,
    pub output: TxOut,
    pub confirmed_height: u64,
}

#[derive(Clone, Debug)]
pub struct VerifiedTxReceipt {
    pub txid: [u8; 32],
    pub wtxid: [u8; 32],
    pub raw_tx_sha256: [u8; 32],
    pub mined_height: Option<u64>,
    pub input_count: usize,
    pub output_count: usize,
    pub total_in_sats: u64,
    pub total_out_sats: u64,
    pub fee_sats: u64,
    pub weight: TxWeightBreakdown,
    pub fee_rate_sat_vb: f64,
    pub shrincs_stateful_sigs_verified: usize,
    pub shrincs_stateless_sigs_verified: usize,
    pub slh_dsa_recovery_sigs_verified: usize,
    pub sad_delegated_inputs: usize,
    pub sad_telemetry: ScanTelemetry,
    pub verify_ms: f64,
    pub existing_rules_checked: Vec<&'static str>,
    pub proposed_rules_exercised: Vec<ProposedRuleTag>,
}

#[derive(Clone, Debug)]
pub struct CpfpPackageReceipt {
    pub parent: VerifiedTxReceipt,
    pub child: VerifiedTxReceipt,
    pub package_weight_units: usize,
    pub package_vbytes: usize,
    pub package_fee_sats: u64,
    pub effective_package_sat_vb: f64,
}

#[derive(Clone, Debug)]
struct MinedBlock {
    height: u64,
    txids: Vec<[u8; 32]>,
    /// Exact UTXOs consumed in this block (saved for clean reorg rollback).
    spent_utxos: Vec<ChainUtxo>,
    /// Exact outpoints created in this block (removed on reorg rollback).
    created_outpoints: Vec<OutPoint>,
}

/// Deterministic proposal-aware local Bitcoin consensus simulator with reorg support.
#[derive(Clone, Debug)]
pub struct ProposalConsensusSim {
    pub tip_height: u64,
    pub utxos: BTreeMap<OutPoint, ChainUtxo>,
    blocks: Vec<MinedBlock>,
}

impl ProposalConsensusSim {
    pub fn new(initial_height: u64) -> Self {
        Self {
            tip_height: initial_height,
            utxos: BTreeMap::new(),
            blocks: Vec::new(),
        }
    }

    /// Mine `count` empty blocks (e.g., to advance relative CSV block age).
    pub fn advance_blocks(&mut self, count: u64) {
        for _ in 0..count {
            self.tip_height += 1;
            self.blocks.push(MinedBlock {
                height: self.tip_height,
                txids: Vec::new(),
                spent_utxos: Vec::new(),
                created_outpoints: Vec::new(),
            });
        }
    }

    /// Mint a confirmed funding transaction into a new block at `tip_height + 1`.
    pub fn mine_funding_outputs(
        &mut self,
        funding_txid: [u8; 32],
        outputs: Vec<TxOut>,
    ) -> (u64, Vec<OutPoint>) {
        self.tip_height += 1;
        let h = self.tip_height;
        let mut created = Vec::with_capacity(outputs.len());
        for (vout, output) in outputs.into_iter().enumerate() {
            let op = OutPoint {
                txid: funding_txid,
                vout: vout as u32,
            };
            self.utxos.insert(
                op,
                ChainUtxo {
                    outpoint: op,
                    output,
                    confirmed_height: h,
                },
            );
            created.push(op);
        }
        self.blocks.push(MinedBlock {
            height: h,
            txids: vec![funding_txid],
            spent_utxos: Vec::new(),
            created_outpoints: created.clone(),
        });
        (h, created)
    }

    /// Validate a raw BIP 141/144 serialized transaction against the current UTXO set and
    /// `next_block_height = self.tip_height + 1` WITHOUT mutating chain state.
    pub fn validate_raw_tx(&self, raw_tx: &[u8]) -> Result<VerifiedTxReceipt, ConsensusError> {
        self.validate_raw_tx_against_utxos(raw_tx, &self.utxos, self.tip_height + 1)
    }

    /// Validate and mine a raw transaction into a new block at `tip_height + 1`.
    pub fn mine_raw_tx(&mut self, raw_tx: &[u8]) -> Result<VerifiedTxReceipt, ConsensusError> {
        let mut receipt = self.validate_raw_tx(raw_tx)?;
        let tx = Transaction::deserialize_bip141(raw_tx).map_err(ConsensusError::WireParse)?;
        let next_h = self.tip_height + 1;
        let mut spent_utxos = Vec::with_capacity(tx.inputs.len());
        for inp in &tx.inputs {
            let op = OutPoint {
                txid: inp.prev_txid,
                vout: inp.prev_vout,
            };
            if let Some(u) = self.utxos.remove(&op) {
                spent_utxos.push(u);
            }
        }
        let mut created_outpoints = Vec::with_capacity(tx.outputs.len());
        for (vout, out) in tx.outputs.into_iter().enumerate() {
            let op = OutPoint {
                txid: receipt.txid,
                vout: vout as u32,
            };
            self.utxos.insert(
                op,
                ChainUtxo {
                    outpoint: op,
                    output: out,
                    confirmed_height: next_h,
                },
            );
            created_outpoints.push(op);
        }
        self.tip_height = next_h;
        self.blocks.push(MinedBlock {
            height: next_h,
            txids: vec![receipt.txid],
            spent_utxos,
            created_outpoints,
        });
        receipt.mined_height = Some(next_h);
        Ok(receipt)
    }

    /// Validate and mine an atomic 2-tx CPFP package `(parent, child)` in one block,
    /// where `child` spends `parent`'s zero-value BIP-433 P2A (`0x51024e73`) anchor output.
    pub fn mine_cpfp_package(
        &mut self,
        parent_raw: &[u8],
        child_raw: &[u8],
    ) -> Result<CpfpPackageReceipt, ConsensusError> {
        let next_h = self.tip_height + 1;
        let mut parent_rcpt =
            self.validate_raw_tx_against_utxos(parent_raw, &self.utxos, next_h)?;
        let parent_tx =
            Transaction::deserialize_bip141(parent_raw).map_err(ConsensusError::WireParse)?;
        let child_tx =
            Transaction::deserialize_bip141(child_raw).map_err(ConsensusError::WireParse)?;

        // Build provisional UTXO set after parent executes inside the same block.
        let mut stage_utxos = self.utxos.clone();
        let mut spent_all = Vec::new();
        let mut created_all = Vec::new();

        for inp in &parent_tx.inputs {
            let op = OutPoint {
                txid: inp.prev_txid,
                vout: inp.prev_vout,
            };
            if let Some(u) = stage_utxos.remove(&op) {
                spent_all.push(u);
            }
        }
        let mut p2a_outpoints = BTreeSet::new();
        for (vout, out) in parent_tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid: parent_rcpt.txid,
                vout: vout as u32,
            };
            if out.script_pubkey.as_slice() == P2A_SCRIPT_PUBKEY {
                p2a_outpoints.insert(op);
            }
            stage_utxos.insert(
                op,
                ChainUtxo {
                    outpoint: op,
                    output: out.clone(),
                    confirmed_height: next_h,
                },
            );
            created_all.push(op);
        }

        // Verify child spends parent's P2A anchor.
        let spends_p2a = child_tx.inputs.iter().any(|inp| {
            p2a_outpoints.contains(&OutPoint {
                txid: inp.prev_txid,
                vout: inp.prev_vout,
            })
        });
        if !spends_p2a {
            return Err(ConsensusError::CpfpMissingAnchorSpend);
        }

        let mut child_rcpt =
            self.validate_raw_tx_against_utxos(child_raw, &stage_utxos, next_h)?;

        for inp in &child_tx.inputs {
            let op = OutPoint {
                txid: inp.prev_txid,
                vout: inp.prev_vout,
            };
            if let Some(u) = stage_utxos.remove(&op) {
                // Only record UTXOs that pre-existed before this block in `spent_all`.
                if u.outpoint.txid != parent_rcpt.txid {
                    spent_all.push(u);
                }
            }
        }
        for (vout, out) in child_tx.outputs.into_iter().enumerate() {
            let op = OutPoint {
                txid: child_rcpt.txid,
                vout: vout as u32,
            };
            stage_utxos.insert(
                op,
                ChainUtxo {
                    outpoint: op,
                    output: out,
                    confirmed_height: next_h,
                },
            );
            created_all.push(op);
        }

        // Commit atomic block.
        self.utxos = stage_utxos;
        self.tip_height = next_h;
        parent_rcpt.mined_height = Some(next_h);
        child_rcpt.mined_height = Some(next_h);
        self.blocks.push(MinedBlock {
            height: next_h,
            txids: vec![parent_rcpt.txid, child_rcpt.txid],
            spent_utxos: spent_all,
            created_outpoints: created_all,
        });

        let package_wu = parent_rcpt.weight.weight_units + child_rcpt.weight.weight_units;
        let package_vb = package_wu.div_ceil(4);
        let package_fee = parent_rcpt.fee_sats + child_rcpt.fee_sats;
        let eff_rate = (package_fee as f64) / (package_vb as f64);

        Ok(CpfpPackageReceipt {
            parent: parent_rcpt,
            child: child_rcpt,
            package_weight_units: package_wu,
            package_vbytes: package_vb,
            package_fee_sats: package_fee,
            effective_package_sat_vb: eff_rate,
        })
    }

    /// Reorg the local chain back to `target_height`, restoring spent UTXOs and removing
    /// outputs created in detached blocks. Returns the detached transaction IDs.
    pub fn reorg_to_height(&mut self, target_height: u64) -> Result<Vec<[u8; 32]>, ConsensusError> {
        if target_height > self.tip_height {
            return Err(ConsensusError::ReorgHeightAboveTip {
                target: target_height,
                tip: self.tip_height,
            });
        }
        let mut detached_txids = Vec::new();
        while self.tip_height > target_height {
            let Some(blk) = self.blocks.pop() else {
                break;
            };
            detached_txids.extend(blk.txids);
            for op in blk.created_outpoints {
                self.utxos.remove(&op);
            }
            for u in blk.spent_utxos {
                self.utxos.insert(u.outpoint, u);
            }
            self.tip_height = blk.height.saturating_sub(1);
        }
        Ok(detached_txids)
    }

    fn validate_raw_tx_against_utxos(
        &self,
        raw_tx: &[u8],
        utxo_view: &BTreeMap<OutPoint, ChainUtxo>,
        eval_height: u64,
    ) -> Result<VerifiedTxReceipt, ConsensusError> {
        let t0 = Instant::now();
        let tx = Transaction::deserialize_bip141(raw_tx).map_err(ConsensusError::WireParse)?;
        if tx.inputs.is_empty() || tx.outputs.is_empty() {
            return Err(ConsensusError::EmptyInputsOrOutputs);
        }

        let mut existing_rules = vec![
            "EXISTING_BIP141_144_WIRE_SERIALIZATION",
            "EXISTING_UTXO_EXISTENCE_AND_NO_DOUBLE_SPEND",
            "EXISTING_VALUE_CONSERVATION",
        ];
        let mut proposed_rules: BTreeSet<ProposedRuleTag> = BTreeSet::new();

        // 1. Resolve inputs, check duplicate outpoints & value conservation.
        let mut seen = BTreeSet::new();
        let mut spent_chain_utxos = Vec::with_capacity(tx.inputs.len());
        let mut spent_outputs = Vec::with_capacity(tx.inputs.len());
        let mut total_in = 0u64;
        for inp in &tx.inputs {
            let op = OutPoint {
                txid: inp.prev_txid,
                vout: inp.prev_vout,
            };
            if !seen.insert(op) {
                return Err(ConsensusError::DuplicateInput(op));
            }
            let cu = utxo_view.get(&op).ok_or(ConsensusError::MissingUtxo(op))?;
            total_in = total_in
                .checked_add(cu.output.value)
                .ok_or(ConsensusError::NegativeFee {
                    total_in: u64::MAX,
                    total_out: 0,
                })?;
            spent_chain_utxos.push(cu.clone());
            spent_outputs.push(cu.output.clone());
        }
        let mut total_out = 0u64;
        for out in &tx.outputs {
            total_out = total_out
                .checked_add(out.value)
                .ok_or(ConsensusError::NegativeFee {
                    total_in,
                    total_out: u64::MAX,
                })?;
        }
        if total_in < total_out {
            return Err(ConsensusError::NegativeFee {
                total_in,
                total_out,
            });
        }
        let fee_sats = total_in - total_out;

        // 2. Weight breakdown & BIP #2435 SAD delegation resolution (backward + declarative parity).
        let weight = tx.weight_breakdown(DELEGATION_LEAF_VERSION);
        let spend_inputs: Vec<SpendInput<'_>> = spent_outputs
            .iter()
            .zip(tx.inputs.iter())
            .map(|(o, i)| SpendInput {
                spent_script_pubkey: o.script_pubkey.as_slice(),
                witness: i.witness.as_slice(),
            })
            .collect();

        let sad_tel = check_delegations_backward(
            &spend_inputs,
            DELEGATION_LEAF_VERSION,
            Some(weight.weight_units),
        )
        .map_err(ConsensusError::SadRejected)?;
        if check_delegations_declarative(&spend_inputs, DELEGATION_LEAF_VERSION).is_err() {
            return Err(ConsensusError::SadResolverDivergence);
        }
        if sad_tel.p2mr_inputs > 0 {
            proposed_rules.insert(ProposedRuleTag::Bip360P2mrWitnessV2);
        }
        if sad_tel.active_delegations > 0 {
            proposed_rules.insert(ProposedRuleTag::Bip2435ScopedDelegation);
        }

        // 3. Per-input script & cryptographic signature verification.
        let mut shrincs_sf_verified = 0usize;
        let mut shrincs_sl_verified = 0usize;
        let mut slh_rec_verified = 0usize;
        let mut saw_csv = false;
        let mut saw_p2a = false;

        for (idx, (inp, cu)) in tx.inputs.iter().zip(spent_chain_utxos.iter()).enumerate() {
            let spk = cu.output.script_pubkey.as_slice();
            if spk == P2A_SCRIPT_PUBKEY {
                // BIP-433 P2A ephemeral anchor: anyone-can-spend empty witness in CPFP child.
                saw_p2a = true;
                continue;
            }
            if spk == TEST_SPONSOR_SPK {
                // Synthetic test-only CPFP fee-sponsor input.
                continue;
            }
            if !is_native_p2mr(spk) {
                return Err(ConsensusError::UnsupportedNonP2mrScript(idx));
            }
            let expected_root = p2mr_root_from_spk(spk).expect("native p2mr");
            let parsed = parse_p2mr_witness(&inp.witness)
                .map_err(|e| ConsensusError::SadRejected(SadError::P2mrParse(idx, e)))?;
            let path = compute_selected_path(
                parsed.leaf_version,
                parsed.leaf_program,
                &parsed.siblings,
            );
            if path.last().copied() != Some(expected_root) {
                return Err(ConsensusError::RootMismatch(idx));
            }

            if parsed.leaf_version == DELEGATION_LEAF_VERSION {
                // Already verified by both backward & declarative BIP #2435 SAD resolvers above!
                continue;
            }

            let leaf_hash = path[0];
            match parsed.leaf_version {
                SHRINCS_LEAF_VERSION => {
                    proposed_rules.insert(ProposedRuleTag::PqLeaf0xc2Shrincs);
                    let pk = parse_shrincs_hot_script(parsed.leaf_program)
                        .ok_or(ConsensusError::MalformedHotScript(idx))?;
                    if parsed.stack_args_len != 1 {
                        return Err(ConsensusError::MissingSignatureWitnessItem(idx));
                    }
                    let sig = &inp.witness[0];
                    let sighash = tx
                        .p2mr_tap_sighash(
                            idx,
                            &spent_outputs,
                            &leaf_hash,
                            SIGHASH_DEFAULT,
                            None,
                            0xffff_ffff,
                        )
                        .map_err(ConsensusError::WireParse)?;
                    if !shrincs_verify(&sighash, sig, SHRINCS_WALLET_CTX, &pk) {
                        return Err(ConsensusError::InvalidShrincsSignature(idx));
                    }
                    match inspect_signature_component(sig) {
                        Some(SignatureComponent::Stateful { .. }) => shrincs_sf_verified += 1,
                        Some(SignatureComponent::Stateless) => shrincs_sl_verified += 1,
                        None => return Err(ConsensusError::InvalidShrincsSignature(idx)),
                    }
                }
                SLH_RECOVERY_LEAF_VERSION => {
                    proposed_rules.insert(ProposedRuleTag::PqLeaf0xc4CsvSlhDsa);
                    saw_csv = true;
                    let (csv_blocks, slh_pk) = parse_recovery_leaf_script(parsed.leaf_program)
                        .ok_or(ConsensusError::MalformedRecoveryScript(idx))?;
                    // Enforce existing BIP 68 / BIP 112 relative block timelock.
                    if tx.version < 2 {
                        return Err(ConsensusError::CsvRequiresVersion2(idx));
                    }
                    if (inp.sequence & (1 << 31)) != 0 || (inp.sequence & (1 << 22)) != 0 {
                        return Err(ConsensusError::CsvSequenceDisabledOrTimeBased {
                            input_index: idx,
                            sequence: inp.sequence,
                        });
                    }
                    let seq_blocks = (inp.sequence & 0xffff) as u16;
                    if seq_blocks < csv_blocks {
                        return Err(ConsensusError::CsvSequenceBelowScript {
                            input_index: idx,
                            sequence: inp.sequence,
                            required: csv_blocks,
                        });
                    }
                    let age_blocks = eval_height.saturating_sub(cu.confirmed_height);
                    if age_blocks < u64::from(csv_blocks) {
                        return Err(ConsensusError::CsvTimelockNotSatisfied {
                            input_index: idx,
                            age_blocks,
                            required: csv_blocks,
                        });
                    }
                    if parsed.stack_args_len != 1 {
                        return Err(ConsensusError::MissingSignatureWitnessItem(idx));
                    }
                    let sig = &inp.witness[0];
                    let sighash = tx
                        .p2mr_tap_sighash(
                            idx,
                            &spent_outputs,
                            &leaf_hash,
                            SIGHASH_DEFAULT,
                            None,
                            0xffff_ffff,
                        )
                        .map_err(ConsensusError::WireParse)?;
                    slh_dsa::verify(&slh_pk, &sighash, SLH_RECOVERY_CTX, sig)
                        .map_err(|_| ConsensusError::InvalidSlhDsaSignature(idx))?;
                    slh_rec_verified += 1;
                }
                other => {
                    return Err(ConsensusError::UnsupportedLeafVersion {
                        input_index: idx,
                        version: other,
                    });
                }
            }
        }

        if saw_csv {
            existing_rules.push("EXISTING_BIP68_BIP112_CSV_RELATIVE_TIMELOCK");
        }
        if saw_p2a || tx.outputs.iter().any(|o| o.script_pubkey.as_slice() == P2A_SCRIPT_PUBKEY) {
            existing_rules.push("EXISTING_BIP433_P2A_EPHEMERAL_ANCHOR");
        }

        let verify_ms = t0.elapsed().as_secs_f64() * 1e3;
        let fee_rate = (fee_sats as f64) / (weight.vbytes_ceil as f64);

        Ok(VerifiedTxReceipt {
            txid: txid_internal(&tx),
            wtxid: wtxid_internal(&tx),
            raw_tx_sha256: sha256(raw_tx),
            mined_height: None,
            input_count: tx.inputs.len(),
            output_count: tx.outputs.len(),
            total_in_sats: total_in,
            total_out_sats: total_out,
            fee_sats,
            weight,
            fee_rate_sat_vb: fee_rate,
            shrincs_stateful_sigs_verified: shrincs_sf_verified,
            shrincs_stateless_sigs_verified: shrincs_sl_verified,
            slh_dsa_recovery_sigs_verified: slh_rec_verified,
            sad_delegated_inputs: sad_tel.active_delegations,
            sad_telemetry: sad_tel,
            verify_ms,
            existing_rules_checked: existing_rules,
            proposed_rules_exercised: proposed_rules.into_iter().collect(),
        })
    }
}
