//! Multi-Batch Recovery Lifecycle & Signer-Restart Qualification Harness (`QPVM-SAD-03`).
//!
//! Exercises the real `RecoverableShrincsWallet` across:
//! - Multiple receive batches with staggered confirmation heights (`Batch 1 @ h=101`, `Batch 2 @ h=111`)
//! - Partial spends generating fresh recoverable change UTXOs (`C1`, `C2`, `C3`) with distinct per-UTXO SLH-DSA keys
//! - Multiple real on-disk signer restarts (`drop` + `reopen_and_recover`)
//! - Persistence crash injection (`AfterReservationWalSyncBeforeSign`) burning Leaf 1 permanently
//! - Chain reorg + signer restart preserving monotonic key state across leaves `0..=3`
//! - Hot-key exhaustion & retirement into recovery-only mode
//! - Staggered BIP 68/112 CSV maturity (`h=244` premature check @ `243`, Batch 1 @ `245`, Batch 2 @ `255`, Change C3 @ `257`)
//! - Mid-recovery crash/restart + idempotent recovery rebroadcast
//! - Zero-leakage cross-batch recovery isolation (Batch 1 recovery CANNOT delegate Batch 2!)
//! - Full Epoch-2 Recoverable SHRINCS Wallet sweep consolidating ALL recovered UTXOs via 68 B SAD delegates!

#![forbid(unsafe_code)]

use std::path::Path;

use qpvm_sad::p2mr::{p2mr_script_pubkey, TxIn, TxOut};
use qpvm_sad::sad::SadError;
use qpvm_sad::sha256::{encode_hex, sha256};

use qpvm_sad_wallet::consensus_sim::{ConsensusError, ProposalConsensusSim};
use qpvm_sad_wallet::policy::{display_hash, DEFAULT_RECOVERY_CSV_BLOCKS};
use qpvm_sad_wallet::shrincs::FxmssStructure;
use qpvm_sad_wallet::wal::{CrashBoundary, LeafLifecycle, OutPoint, UtxoStatus, WalError};
use qpvm_sad_wallet::wallet::{RecoverableShrincsWallet, SadSpendRequest, WalletError};

#[derive(Clone, Debug)]
pub struct RecoveryTxRecord {
    pub label: String,
    pub batch_tag: String,
    pub outpoint_txid: String,
    pub outpoint_vout: u32,
    pub confirm_height: u64,
    pub recovered_at_height: u64,
    pub csv_blocks: u16,
    pub value_in_sats: u64,
    pub value_out_sats: u64,
    pub fee_sats: u64,
    pub weight_units: usize,
    pub vbytes_ceil: usize,
    pub txid_display: String,
    pub wtxid_display: String,
    pub raw_tx_sha256: String,
    pub sign_ms: f64,
    pub verify_ms: f64,
}

#[derive(Clone, Debug)]
pub struct MultiBatchRecoveryQualification {
    pub status: &'static str,
    pub signer_restarts_completed: usize,
    pub total_funded_sats: u64,
    pub total_hot_sent_to_external_sats: u64,
    pub total_hot_fees_sats: u64,
    pub total_recovered_input_sats: u64,
    pub total_recovered_output_sats: u64,
    pub total_recovery_fees_sats: u64,
    pub stranded_sats: u64,
    pub epoch1_leaf_statuses: Vec<(u32, &'static str)>,
    pub batch1_confirm_height: u64,
    pub batch2_confirm_height: u64,
    pub change_c3_confirm_height: u64,
    pub premature_csv_rejections: usize,
    pub staggered_batch2_locked_at_batch1_unlock: bool,
    pub staggered_c3_locked_at_batch2_unlock: bool,
    pub cross_batch_recovery_delegation_rejected: bool,
    pub mid_recovery_restart_rebroadcast_ok: bool,
    pub recovered_utxos_count: usize,
    pub recovery_records: Vec<RecoveryTxRecord>,
    pub epoch2_consolidation_inputs: usize,
    pub epoch2_consolidation_weight_units: usize,
    pub epoch2_consolidation_vbytes: usize,
    pub epoch2_consolidation_txid: String,
    pub epoch2_consolidation_raw_tx_hex: String,
    pub epoch2_consolidation_spent_spks_hex: Vec<String>,
    pub epoch2_shrincs_pk_hex: String,
    pub epoch2_source_sighash_hex: String,
    pub epoch2_source_sig_hex: String,
}

fn synth_seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(37).wrapping_add(i as u8);
    }
    s
}

fn ext_dest(label: &str) -> Vec<u8> {
    p2mr_script_pubkey(&sha256(label.as_bytes()))
}

/// Execute the full multi-batch, multi-restart recovery lifecycle qualification against a
/// real on-disk WAL directory (`work_dir`) and local `ProposalConsensusSim`.
pub fn run_multi_batch_recovery_qualification(
    work_dir: &Path,
) -> Result<MultiBatchRecoveryQualification, String> {
    let epoch1_dir = work_dir.join("epoch1_wallet");
    let epoch2_dir = work_dir.join("epoch2_wallet");
    let seed1 = synth_seed(17);
    let seed2 = synth_seed(23);

    let mut sim = ProposalConsensusSim::new(100);
    let mut w1 = RecoverableShrincsWallet::create(
        &epoch1_dir,
        seed1,
        FxmssStructure::balanced(2).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .map_err(|e| format!("create epoch1: {e:?}"))?;

    let mut w2 = RecoverableShrincsWallet::create(
        &epoch2_dir,
        seed2,
        FxmssStructure::balanced(2).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .map_err(|e| format!("create epoch2: {e:?}"))?;

    let mut restarts = 0usize;
    let mut total_funded_sats = 0u64;
    let mut total_hot_sent = 0u64;
    let mut total_hot_fees = 0u64;

    // -----------------------------------------------------------------------
    // Stage 1: Receive Batch 1 (12 UTXOs @ 100,000 sats = 1,200,000 sats) at h=101
    // -----------------------------------------------------------------------
    let fund1_id = sha256(b"QPVM-SAD-03:BATCH-1-FUND");
    let b1_batch = w1
        .derive_and_register_utxo_batch(12, 100_000, fund1_id, sim.tip_height + 1, 144)
        .map_err(|e| format!("batch1 derive: {e:?}"))?;
    let (h_b1, b1_ops) = sim.mine_funding_outputs(
        fund1_id,
        b1_batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );
    total_funded_sats += 12 * 100_000;
    for op in &b1_ops {
        if let Some(u) = w1.store.utxos.get_mut(op) {
            u.created_height = h_b1;
            u.status = UtxoStatus::Unspent {
                confirmed_height: h_b1,
            };
        }
    }
    w1.store.persist_utxo_update().map_err(|e| format!("{e:?}"))?;

    // Partial spend 4 UTXOs of Batch 1 (400,000 sats) -> send 320,000 external + change C1 (~77k sats) on Leaf 0!
    let mut req0 = SadSpendRequest::simple("mb-leaf0-partial", ext_dest("ext-merchant-1"), 320_000);
    req0.explicit_inputs = Some(b1_ops[0..4].to_vec());
    req0.fixed_fee_sats = Some(2_000);
    let sp0 = w1
        .build_and_sign_sad_spend(&req0, CrashBoundary::None)
        .map_err(|e| format!("leaf0 spend: {e:?}"))?;
    assert_eq!(sp0.stateful_leaf_index, Some(0));
    let c1_op = sp0.change_outpoint.ok_or("expected change C1")?;
    let r0 = sim.mine_raw_tx(&sp0.raw_tx).map_err(|e| format!("{e:?}"))?;
    let h_c1 = r0.mined_height.unwrap();
    w1.store.mark_confirmed(&sp0.txid, h_c1).map_err(|e| format!("{e:?}"))?;
    total_hot_sent += 320_000;
    total_hot_fees += sp0.fee_sats;

    // Signer Restart #1: Verify clean persistence of Leaf 0, 8 Batch 1 UTXOs, and Change C1.
    drop(w1);
    let (mut w1, rep1) = RecoverableShrincsWallet::reopen_and_recover(&epoch1_dir, seed1)
        .map_err(|e| format!("restart 1: {e:?}"))?;
    restarts += 1;
    assert!(rep1.reserved_leaves_burned_uncertain.is_empty());
    assert_eq!(w1.store.leaves[0].status, LeafLifecycle::Signed);
    assert_eq!(w1.unspent_utxos().len(), 9); // 8 Batch 1 + C1

    // -----------------------------------------------------------------------
    // Stage 2: Advance blocks, Receive Batch 2 (10 UTXOs @ 100,000 sats) at h=111
    // -----------------------------------------------------------------------
    sim.advance_blocks(8);
    let fund2_id = sha256(b"QPVM-SAD-03:BATCH-2-FUND");
    let b2_batch = w1
        .derive_and_register_utxo_batch(10, 100_000, fund2_id, sim.tip_height + 1, 144)
        .map_err(|e| format!("batch2 derive: {e:?}"))?;
    let (h_b2, b2_ops) = sim.mine_funding_outputs(
        fund2_id,
        b2_batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );
    total_funded_sats += 10 * 100_000;
    for op in &b2_ops {
        if let Some(u) = w1.store.utxos.get_mut(op) {
            u.created_height = h_b2;
            u.status = UtxoStatus::Unspent {
                confirmed_height: h_b2,
            };
        }
    }
    w1.store.persist_utxo_update().map_err(|e| format!("{e:?}"))?;
    assert!(h_b2 > h_b1);

    // Crash on Leaf 1 AFTER durable WAL reservation, BEFORE signing -> Restart #2 MUST burn Leaf 1!
    let mut req_crash = SadSpendRequest::simple("mb-leaf1-crash", ext_dest("ext-merchant-2"), 450_000);
    req_crash.explicit_inputs = Some(vec![
        b1_ops[4], b1_ops[5], b1_ops[6], c1_op, b2_ops[0], b2_ops[1],
    ]);
    req_crash.fixed_fee_sats = Some(2_000);
    let err_crash = w1
        .build_and_sign_sad_spend(&req_crash, CrashBoundary::AfterReservationWalSyncBeforeSign)
        .unwrap_err();
    assert_eq!(
        err_crash,
        WalletError::Wal(WalError::SimulatedCrash(
            CrashBoundary::AfterReservationWalSyncBeforeSign
        ))
    );

    // Signer Restart #2: Leaf 1 becomes BurnedUncertain; all 6 inputs unlocked cleanly!
    drop(w1);
    let (mut w1, rep2) = RecoverableShrincsWallet::reopen_and_recover(&epoch1_dir, seed1)
        .map_err(|e| format!("restart 2: {e:?}"))?;
    restarts += 1;
    assert_eq!(rep2.reserved_leaves_burned_uncertain, vec![1]);
    assert_eq!(rep2.unlocked_utxos, 6);
    assert_eq!(w1.store.leaves[1].status, LeafLifecycle::BurnedUncertain);

    // Retry mixed spend (Batch 1 + C1 + Batch 2 = 6 inputs) -> advances strictly to Leaf 2, creates C2!
    let mut req2 = req_crash.clone();
    req2.intent_id = "mb-leaf2-mixed".to_owned();
    let sp2 = w1
        .build_and_sign_sad_spend(&req2, CrashBoundary::None)
        .map_err(|e| format!("leaf2 spend: {e:?}"))?;
    assert_eq!(sp2.stateful_leaf_index, Some(2));
    let r2 = sim.mine_raw_tx(&sp2.raw_tx).map_err(|e| format!("{e:?}"))?;
    w1.store
        .mark_confirmed(&sp2.txid, r2.mined_height.unwrap())
        .map_err(|e| format!("{e:?}"))?;

    // -----------------------------------------------------------------------
    // Stage 3: Chain Reorg back to `h_b2` + Signer Restart #3 -> Leaf 2 stays SIGNED!
    // -----------------------------------------------------------------------
    let detached = sim.reorg_to_height(h_b2).map_err(|e| format!("{e:?}"))?;
    assert_eq!(detached, vec![sp2.txid]);
    w1.store
        .apply_reorg(h_b2, &[], false)
        .map_err(|e| format!("{e:?}"))?;
    drop(w1);
    let (mut w1, rep3) = RecoverableShrincsWallet::reopen_and_recover(&epoch1_dir, seed1)
        .map_err(|e| format!("restart 3: {e:?}"))?;
    restarts += 1;
    assert!(rep3.reserved_leaves_burned_uncertain.is_empty());
    assert_eq!(w1.store.leaves[0].status, LeafLifecycle::Signed);
    assert_eq!(w1.store.leaves[1].status, LeafLifecycle::BurnedUncertain);
    assert_eq!(w1.store.leaves[2].status, LeafLifecycle::Signed);
    assert_eq!(w1.store.leaves[3].status, LeafLifecycle::Unused);

    // Spend 8 UTXOs (Batch 1[4..8] + C1 + Batch 2[0..3] = 778,000 sats) on FINAL Leaf 3 -> external 600,000 + Change C3!
    let mut req3 = SadSpendRequest::simple("mb-leaf3-final", ext_dest("ext-merchant-3"), 600_000);
    req3.explicit_inputs = Some(vec![
        b1_ops[4], b1_ops[5], b1_ops[6], b1_ops[7], c1_op, b2_ops[0], b2_ops[1], b2_ops[2],
    ]);
    req3.fixed_fee_sats = Some(3_000);
    let sp3 = w1
        .build_and_sign_sad_spend(&req3, CrashBoundary::None)
        .map_err(|e| format!("leaf3 spend: {e:?}"))?;
    assert_eq!(sp3.stateful_leaf_index, Some(3));
    let c3_op = sp3.change_outpoint.ok_or("expected change C3")?;
    let r3 = sim.mine_raw_tx(&sp3.raw_tx).map_err(|e| format!("{e:?}"))?;
    let h_c3 = r3.mined_height.unwrap();
    w1.store.mark_confirmed(&sp3.txid, h_c3).map_err(|e| format!("{e:?}"))?;
    total_hot_sent += 600_000;
    total_hot_fees += sp3.fee_sats;

    // Signer Restart #4: All 4 stateful leaves consumed (0 remaining)! Retire hot key into recovery-only mode.
    drop(w1);
    let (mut w1, _) = RecoverableShrincsWallet::reopen_and_recover(&epoch1_dir, seed1)
        .map_err(|e| format!("restart 4: {e:?}"))?;
    restarts += 1;
    assert_eq!(w1.store.remaining_stateful_leaves(), 0);
    w1.store
        .retire_key("all-stateful-leaves-exhausted-entering-recovery", true)
        .map_err(|e| format!("{e:?}"))?;

    // Remaining unspent UTXOs across 3 staggered confirmation heights:
    // - Batch 1 remaining: b1_ops[8..12] (4 UTXOs @ h_b1)
    // - Batch 2 remaining: b2_ops[3..10] (7 UTXOs @ h_b2)
    // - Change C3: c3_op (1 UTXO @ h_c3 = h_b2 + 1)
    let rem_b1: Vec<OutPoint> = b1_ops[8..12].to_vec();
    let rem_b2: Vec<OutPoint> = b2_ops[3..10].to_vec();
    assert_eq!(w1.unspent_utxos().len(), rem_b1.len() + rem_b2.len() + 1);

    // -----------------------------------------------------------------------
    // Stage 4: Staggered Multi-Batch CSV + SLH-DSA Recovery + Mid-Recovery Restart #5
    // -----------------------------------------------------------------------
    let mut premature_rejections = 0usize;
    let mut recovery_records = Vec::new();
    let mut total_rec_in = 0u64;
    let mut total_rec_out = 0u64;
    let mut total_rec_fees = 0u64;
    let mut epoch2_ops: Vec<OutPoint> = Vec::new();

    // Advance so next mined block height == h_b1 + 143 (age 143 < 144 for Batch 1!)
    let target_tip_pre = h_b1 + 142;
    sim.advance_blocks(target_tip_pre.saturating_sub(sim.tip_height));

    // Verify ALL three cohorts (Batch 1, Batch 2, C3) are REJECTED at h_b1 + 143!
    for (tag, &op) in [
        ("pre-b1", &rem_b1[0]),
        ("pre-b2", &rem_b2[0]),
        ("pre-c3", &c3_op),
    ] {
        let probe = w1
            .build_and_sign_recovery_spend(
                &format!("probe-{tag}"),
                op,
                ext_dest("probe-dest"),
                5_000,
                sim.tip_height + 1,
                false,
            )
            .map_err(|e| format!("probe build {tag}: {e:?}"))?;
        // Reset UTXO from PendingSpend back to Unspent since probe was never broadcast
        if let Some(u) = w1.store.utxos.get_mut(&op) {
            u.status = UtxoStatus::Unspent {
                confirmed_height: u.created_height,
            };
        }
        w1.store.signed_txs.remove(&probe.txid);
        w1.store.intent_to_txid.remove(&format!("probe-{tag}"));
        w1.store.persist_utxo_update().map_err(|e| format!("{e:?}"))?;
        assert!(matches!(
            sim.validate_raw_tx(&probe.raw_tx),
            Err(ConsensusError::CsvTimelockNotSatisfied { .. })
        ));
        premature_rejections += 1;
    }

    // Advance 1 block -> next mined block == h_b1 + 144 (Batch 1 mature; Batch 2 & C3 still locked!)
    sim.advance_blocks(1);
    assert_eq!(sim.tip_height + 1, h_b1 + 144);

    // Check staggered isolation: Batch 2 MUST still reject at Batch 1's unlock height!
    let probe_b2_locked = w1
        .build_and_sign_recovery_spend(
            "probe-b2-at-b1-unlock",
            rem_b2[0],
            ext_dest("probe-b2"),
            5_000,
            sim.tip_height + 1,
            false,
        )
        .map_err(|e| format!("{e:?}"))?;
    if let Some(u) = w1.store.utxos.get_mut(&rem_b2[0]) {
        u.status = UtxoStatus::Unspent {
            confirmed_height: u.created_height,
        };
    }
    w1.store.signed_txs.remove(&probe_b2_locked.txid);
    w1.store.intent_to_txid.remove("probe-b2-at-b1-unlock");
    w1.store.persist_utxo_update().map_err(|e| format!("{e:?}"))?;
    let staggered_b2_locked = matches!(
        sim.validate_raw_tx(&probe_b2_locked.raw_tx),
        Err(ConsensusError::CsvTimelockNotSatisfied { .. })
    );
    assert!(staggered_b2_locked);
    premature_rejections += 1;

    // Recover Batch 1 UTXOs directly into Epoch-2 Recoverable SHRINCS Wallet addresses!
    let mut cross_batch_recovery_delegation_rejected = false;
    let mut mid_recovery_restart_rebroadcast_ok = false;

    for (idx, &op) in rem_b1.iter().enumerate() {
        let e2_pol = w2
            .derive_next_receive_policy(Some(144))
            .map_err(|e| format!("e2 derive: {e:?}"))?;
        let built = w1
            .build_and_sign_recovery_spend(
                &format!("rec-b1-{idx}"),
                op,
                e2_pol.script_pubkey.clone(),
                5_000,
                sim.tip_height + 1,
                true,
            )
            .map_err(|e| format!("rec b1[{idx}]: {e:?}"))?;

        if idx == 0 {
            // Negative control: Batch 1 recovery spend MUST NOT delegate an unspent Batch 2 UTXO!
            let b2_pol = w1
                .policy_for_tracked(&w1.store.utxos[&rem_b2[0]])
                .map_err(|e| format!("{e:?}"))?;
            let mut piggy = built.tx.clone();
            piggy.inputs.push(TxIn {
                prev_txid: rem_b2[0].txid,
                prev_vout: rem_b2[0].vout,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: b2_pol.delegate_witness(),
            });
            piggy.outputs[0].value += 100_000;
            cross_batch_recovery_delegation_rejected = matches!(
                sim.validate_raw_tx(&piggy.serialize_bip141()),
                Err(ConsensusError::SadRejected(SadError::UnsatisfiedTargets(_)))
            );
            assert!(cross_batch_recovery_delegation_rejected);
        }

        let raw_to_mine = if idx == 1 {
            // Mid-recovery crash before broadcast -> Signer Restart #5 -> idempotent rebroadcast!
            let cached_id = built.txid;
            drop(w1);
            let (mut reopened, rep5) = RecoverableShrincsWallet::reopen_and_recover(&epoch1_dir, seed1)
                .map_err(|e| format!("restart 5: {e:?}"))?;
            restarts += 1;
            assert!(rep5.unbroadcast_signed_txids.contains(&cached_id));
            let raw_again = reopened
                .rebroadcast_cached_tx(&cached_id)
                .map_err(|e| format!("rebroadcast rec: {e:?}"))?;
            assert_eq!(raw_again, built.raw_tx);
            mid_recovery_restart_rebroadcast_ok = true;
            w1 = reopened;
            raw_again
        } else {
            built.raw_tx.clone()
        };

        let ver = sim.mine_raw_tx(&raw_to_mine).map_err(|e| format!("{e:?}"))?;
        let mh = ver.mined_height.unwrap();
        w1.store.mark_confirmed(&built.txid, mh).map_err(|e| format!("{e:?}"))?;
        let e2_op = OutPoint {
            txid: built.txid,
            vout: 0,
        };
        w2.register_funded_utxo(e2_op, built.total_out_sats, &e2_pol, mh)
            .map_err(|e| format!("{e:?}"))?;
        epoch2_ops.push(e2_op);

        total_rec_in += built.total_in_sats;
        total_rec_out += built.total_out_sats;
        total_rec_fees += built.fee_sats;
        recovery_records.push(RecoveryTxRecord {
            label: format!("batch1_recovery_{idx}"),
            batch_tag: "batch_1".to_owned(),
            outpoint_txid: encode_hex(&display_hash(&op.txid)),
            outpoint_vout: op.vout,
            confirm_height: h_b1,
            recovered_at_height: mh,
            csv_blocks: 144,
            value_in_sats: built.total_in_sats,
            value_out_sats: built.total_out_sats,
            fee_sats: built.fee_sats,
            weight_units: ver.weight.weight_units,
            vbytes_ceil: ver.weight.vbytes_ceil,
            txid_display: encode_hex(&display_hash(&ver.txid)),
            wtxid_display: encode_hex(&display_hash(&ver.wtxid)),
            raw_tx_sha256: encode_hex(&ver.raw_tx_sha256),
            sign_ms: built.sign_ms,
            verify_ms: ver.verify_ms,
        });
    }

    // Advance chain so next mined block == h_b2 + 144 (Batch 2 mature; Change C3 confirmed at h_c3 > h_b2 still locked!)
    let target_tip_b2 = h_b2 + 143;
    if sim.tip_height < target_tip_b2 {
        sim.advance_blocks(target_tip_b2 - sim.tip_height);
    }

    // Verify Change C3 is STILL locked when Batch 2 unlocks!
    let probe_c3_locked = w1
        .build_and_sign_recovery_spend(
            "probe-c3-at-b2-unlock",
            c3_op,
            ext_dest("probe-c3"),
            5_000,
            sim.tip_height + 1,
            false,
        )
        .map_err(|e| format!("{e:?}"))?;
    if let Some(u) = w1.store.utxos.get_mut(&c3_op) {
        u.status = UtxoStatus::Unspent {
            confirmed_height: u.created_height,
        };
    }
    w1.store.signed_txs.remove(&probe_c3_locked.txid);
    w1.store.intent_to_txid.remove("probe-c3-at-b2-unlock");
    w1.store.persist_utxo_update().map_err(|e| format!("{e:?}"))?;
    let staggered_c3_locked = matches!(
        sim.validate_raw_tx(&probe_c3_locked.raw_tx),
        Err(ConsensusError::CsvTimelockNotSatisfied { .. })
    );
    assert!(staggered_c3_locked);
    premature_rejections += 1;

    // Recover all 7 remaining Batch 2 UTXOs into Epoch-2 Wallet!
    for (idx, &op) in rem_b2.iter().enumerate() {
        let e2_pol = w2
            .derive_next_receive_policy(Some(144))
            .map_err(|e| format!("{e:?}"))?;
        let built = w1
            .build_and_sign_recovery_spend(
                &format!("rec-b2-{idx}"),
                op,
                e2_pol.script_pubkey.clone(),
                5_000,
                sim.tip_height + 1,
                true,
            )
            .map_err(|e| format!("rec b2[{idx}]: {e:?}"))?;
        let ver = sim.mine_raw_tx(&built.raw_tx).map_err(|e| format!("{e:?}"))?;
        let mh = ver.mined_height.unwrap();
        w1.store.mark_confirmed(&built.txid, mh).map_err(|e| format!("{e:?}"))?;
        let e2_op = OutPoint {
            txid: built.txid,
            vout: 0,
        };
        w2.register_funded_utxo(e2_op, built.total_out_sats, &e2_pol, mh)
            .map_err(|e| format!("{e:?}"))?;
        epoch2_ops.push(e2_op);

        total_rec_in += built.total_in_sats;
        total_rec_out += built.total_out_sats;
        total_rec_fees += built.fee_sats;
        recovery_records.push(RecoveryTxRecord {
            label: format!("batch2_recovery_{idx}"),
            batch_tag: "batch_2".to_owned(),
            outpoint_txid: encode_hex(&display_hash(&op.txid)),
            outpoint_vout: op.vout,
            confirm_height: h_b2,
            recovered_at_height: mh,
            csv_blocks: 144,
            value_in_sats: built.total_in_sats,
            value_out_sats: built.total_out_sats,
            fee_sats: built.fee_sats,
            weight_units: ver.weight.weight_units,
            vbytes_ceil: ver.weight.vbytes_ceil,
            txid_display: encode_hex(&display_hash(&ver.txid)),
            wtxid_display: encode_hex(&display_hash(&ver.wtxid)),
            raw_tx_sha256: encode_hex(&ver.raw_tx_sha256),
            sign_ms: built.sign_ms,
            verify_ms: ver.verify_ms,
        });
    }

    // Now tip >= h_c3 + 143 -> Change UTXO C3 is mature! Recover C3 into Epoch-2 Wallet!
    if sim.tip_height + 1 < h_c3 + 144 {
        sim.advance_blocks((h_c3 + 144) - (sim.tip_height + 1));
    }
    let e2_c3_pol = w2
        .derive_next_receive_policy(Some(144))
        .map_err(|e| format!("{e:?}"))?;
    let c3_built = w1
        .build_and_sign_recovery_spend(
            "rec-change-c3",
            c3_op,
            e2_c3_pol.script_pubkey.clone(),
            5_000,
            sim.tip_height + 1,
            true,
        )
        .map_err(|e| format!("rec c3: {e:?}"))?;
    let c3_ver = sim
        .mine_raw_tx(&c3_built.raw_tx)
        .map_err(|e| format!("{e:?}"))?;
    let c3_mh = c3_ver.mined_height.unwrap();
    w1.store
        .mark_confirmed(&c3_built.txid, c3_mh)
        .map_err(|e| format!("{e:?}"))?;
    let e2_c3_op = OutPoint {
        txid: c3_built.txid,
        vout: 0,
    };
    w2.register_funded_utxo(e2_c3_op, c3_built.total_out_sats, &e2_c3_pol, c3_mh)
        .map_err(|e| format!("{e:?}"))?;
    epoch2_ops.push(e2_c3_op);

    total_rec_in += c3_built.total_in_sats;
    total_rec_out += c3_built.total_out_sats;
    total_rec_fees += c3_built.fee_sats;
    recovery_records.push(RecoveryTxRecord {
        label: "change_c3_recovery".to_owned(),
        batch_tag: "change_c3".to_owned(),
        outpoint_txid: encode_hex(&display_hash(&c3_op.txid)),
        outpoint_vout: c3_op.vout,
        confirm_height: h_c3,
        recovered_at_height: c3_mh,
        csv_blocks: 144,
        value_in_sats: c3_built.total_in_sats,
        value_out_sats: c3_built.total_out_sats,
        fee_sats: c3_built.fee_sats,
        weight_units: c3_ver.weight.weight_units,
        vbytes_ceil: c3_ver.weight.vbytes_ceil,
        txid_display: encode_hex(&display_hash(&c3_ver.txid)),
        wtxid_display: encode_hex(&display_hash(&c3_ver.wtxid)),
        raw_tx_sha256: encode_hex(&c3_ver.raw_tx_sha256),
        sign_ms: c3_built.sign_ms,
        verify_ms: c3_ver.verify_ms,
    });

    // Verify 100% satoshi conservation & zero stranded balance in Epoch-1 Wallet!
    let stranded_sats = w1.unspent_balance_sats();
    assert_eq!(stranded_sats, 0);
    assert_eq!(
        total_funded_sats,
        total_hot_sent + total_hot_fees + total_rec_out + total_rec_fees
    );

    // -----------------------------------------------------------------------
    // Stage 5: Epoch-2 Wallet seamlessly consolidates ALL 12 recovered UTXOs in ONE SAD batch!
    // -----------------------------------------------------------------------
    assert_eq!(epoch2_ops.len(), 12);
    let e2_total = w2.unspent_balance_sats();
    assert_eq!(e2_total, total_rec_out);
    let mut e2_req = SadSpendRequest::simple(
        "epoch2-consolidate-recovered",
        ext_dest("epoch2-vault-consolidated"),
        e2_total - 2_000,
    );
    e2_req.explicit_inputs = Some(epoch2_ops);
    e2_req.fixed_fee_sats = Some(2_000);
    let e2_built = w2
        .build_and_sign_sad_spend(&e2_req, CrashBoundary::None)
        .map_err(|e| format!("epoch2 consolidate: {e:?}"))?;
    assert_eq!(e2_built.stateful_leaf_index, Some(0));
    let e2_ver = sim
        .mine_raw_tx(&e2_built.raw_tx)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(e2_ver.shrincs_stateful_sigs_verified, 1);
    assert_eq!(e2_ver.sad_delegated_inputs, 11);

    let epoch1_leaf_statuses = w1
        .store
        .leaves
        .iter()
        .map(|l| (l.index, l.status.as_str()))
        .collect();

    Ok(MultiBatchRecoveryQualification {
        status: "PASS",
        signer_restarts_completed: restarts,
        total_funded_sats,
        total_hot_sent_to_external_sats: total_hot_sent,
        total_hot_fees_sats: total_hot_fees,
        total_recovered_input_sats: total_rec_in,
        total_recovered_output_sats: total_rec_out,
        total_recovery_fees_sats: total_rec_fees,
        stranded_sats,
        epoch1_leaf_statuses,
        batch1_confirm_height: h_b1,
        batch2_confirm_height: h_b2,
        change_c3_confirm_height: h_c3,
        premature_csv_rejections: premature_rejections,
        staggered_batch2_locked_at_batch1_unlock: staggered_b2_locked,
        staggered_c3_locked_at_batch2_unlock: staggered_c3_locked,
        cross_batch_recovery_delegation_rejected,
        mid_recovery_restart_rebroadcast_ok,
        recovered_utxos_count: recovery_records.len(),
        recovery_records,
        epoch2_consolidation_inputs: 12,
        epoch2_consolidation_weight_units: e2_ver.weight.weight_units,
        epoch2_consolidation_vbytes: e2_ver.weight.vbytes_ceil,
        epoch2_consolidation_txid: encode_hex(&display_hash(&e2_ver.txid)),
        epoch2_consolidation_raw_tx_hex: encode_hex(&e2_built.raw_tx),
        epoch2_consolidation_spent_spks_hex: e2_built
            .spent_outputs
            .iter()
            .map(|o| encode_hex(&o.script_pubkey))
            .collect(),
        epoch2_shrincs_pk_hex: encode_hex(&w2.shrincs_pk),
        epoch2_source_sighash_hex: encode_hex(&e2_built.sighash),
        epoch2_source_sig_hex: encode_hex(&e2_built.tx.inputs[0].witness[0]),
    })
}
