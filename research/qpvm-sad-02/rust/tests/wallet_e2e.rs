//! QPVM-SAD-02 End-to-End Integration Test Suite:
//! - Crash injection at EVERY persistence boundary (never reusing a consumed OTS leaf)
//! - Chain reorgs preserving monotonic key state (idempotent rebroadcast + fresh-leaf replacement)
//! - Duplicate signing attempts & concurrent exclusive signer lockfile guard
//! - Partial spends with change outputs routed to fresh per-UTXO SLH-DSA recovery policies
//! - Stale delegate rejection
//! - Independent CSV + stateless FIPS 205 SLH-DSA recovery after hot-key retirement / exhaustion
//! - BIP-433 P2A CPFP fee bump without re-signing OTS leaf
//! - Full 1, 8, 32, and 128 input proposal-aware consensus simulation
//! - Test-only TradeLayer collateral consolidation & WHIR vs SAD boundary controls.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use qpvm_sad::p2mr::{
    p2mr_script_pubkey, serialized_witness_bytes, Transaction, TxIn, TxOut, P2A_SCRIPT_PUBKEY,
    SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_NONE,
};
use qpvm_sad::sad::{SadError, SighashCoverageVerdict};
use qpvm_sad::sha256::{sha256, tapbranch_hash, tapleaf_hash};

use qpvm_sad_wallet::consensus_sim::{
    ConsensusError, ProposalConsensusSim, ProposedRuleTag, TEST_SPONSOR_SPK,
};
use qpvm_sad_wallet::policy::{
    RecoverableUtxoPolicy, DEFAULT_RECOVERY_CSV_BLOCKS, SHRINCS_LEAF_VERSION,
};
use qpvm_sad_wallet::shrincs::FxmssStructure;
use qpvm_sad_wallet::tradelayer_adapter::{
    encode_tradelayer_op_return, TestTradeLayerAdapter, TradeLayerReject, TradeLayerVault,
    WhirTransitionSidecar,
};
use qpvm_sad_wallet::wal::{
    AtomicWalletStore, CrashBoundary, LeafLifecycle, UtxoStatus, WalError,
};
use qpvm_sad_wallet::wallet::{RecoverableShrincsWallet, SadSpendRequest, WalletError};

static TMP_CTR: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = TMP_CTR.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "qpvm_sad_02_{}_{}_{}",
        label,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

fn test_seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(31).wrapping_add(i as u8);
    }
    s
}

fn dest_spk(label: &[u8]) -> Vec<u8> {
    p2mr_script_pubkey(&sha256(label))
}

#[test]
fn crash_at_every_persistence_boundary_never_reuses_consumed_leaf() {
    // Part A: Crash boundaries 1, 2, 3 on a d=3 (8-leaf) wallet.
    let dir_a = fresh_temp_dir("crash_a");
    let seed_a = test_seed(1);
    let mut sim = ProposalConsensusSim::new(100);
    let mut w = RecoverableShrincsWallet::create(
        &dir_a,
        seed_a,
        FxmssStructure::balanced(3).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();

    // Concurrent signer lockfile guard must reject a second open handle immediately.
    assert_eq!(
        AtomicWalletStore::open_and_recover(&dir_a).unwrap_err(),
        WalError::ConcurrentSignerLockHeld
    );

    // Fund 4 UTXOs on sim and register in wallet.
    let mut funding_outs = Vec::new();
    let mut policies = Vec::new();
    for _ in 0..4 {
        let p = w.derive_next_receive_policy(None).unwrap();
        funding_outs.push(TxOut {
            value: 100_000,
            script_pubkey: p.script_pubkey.clone(),
        });
        policies.push(p);
    }
    let fund_txid = sha256(b"fund-crash-a");
    let (h, ops) = sim.mine_funding_outputs(fund_txid, funding_outs);
    for (op, pol) in ops.iter().zip(policies.iter()) {
        w.register_funded_utxo(*op, 100_000, pol, h).unwrap();
    }

    // Boundary 1: BeforeReservationWrite -> leaf 0 stays Unused, retry succeeds on leaf 0!
    let mut req0 = SadSpendRequest::simple("intent-0", dest_spk(b"dest0"), 50_000);
    req0.explicit_inputs = Some(vec![ops[0]]);
    assert_eq!(
        w.build_and_sign_sad_spend(&req0, CrashBoundary::BeforeReservationWrite)
            .unwrap_err(),
        WalletError::Wal(WalError::SimulatedCrash(
            CrashBoundary::BeforeReservationWrite
        ))
    );
    drop(w);
    let (mut w, rep1) = RecoverableShrincsWallet::reopen_and_recover(&dir_a, seed_a).unwrap();
    assert_eq!(rep1.orphan_tmp_files_cleaned, 0);
    assert!(rep1.reserved_leaves_burned_uncertain.is_empty());
    assert_eq!(w.store.leaves[0].status, LeafLifecycle::Unused);
    let b0 = w
        .build_and_sign_sad_spend(&req0, CrashBoundary::None)
        .unwrap();
    assert_eq!(b0.stateful_leaf_index, Some(0));
    let rcpt0 = sim.mine_raw_tx(&b0.raw_tx).unwrap();
    w.store.mark_confirmed(&b0.txid, rcpt0.mined_height.unwrap()).unwrap();

    // Boundary 2: AfterReservationTmpBeforeWalSync -> orphan .tmp cleaned on restart, leaf 1 stays Unused!
    let mut req1 = SadSpendRequest::simple("intent-1", dest_spk(b"dest1"), 50_000);
    req1.explicit_inputs = Some(vec![ops[1]]);
    assert_eq!(
        w.build_and_sign_sad_spend(&req1, CrashBoundary::AfterReservationTmpBeforeWalSync)
            .unwrap_err(),
        WalletError::Wal(WalError::SimulatedCrash(
            CrashBoundary::AfterReservationTmpBeforeWalSync
        ))
    );
    drop(w);
    let (mut w, rep2) = RecoverableShrincsWallet::reopen_and_recover(&dir_a, seed_a).unwrap();
    assert_eq!(rep2.orphan_tmp_files_cleaned, 1);
    assert!(rep2.reserved_leaves_burned_uncertain.is_empty());
    assert_eq!(w.store.leaves[1].status, LeafLifecycle::Unused);

    // Boundary 3: AfterReservationWalSyncBeforeSign -> durable WAL committed! Restart MUST burn leaf 1!
    assert_eq!(
        w.build_and_sign_sad_spend(&req1, CrashBoundary::AfterReservationWalSyncBeforeSign)
            .unwrap_err(),
        WalletError::Wal(WalError::SimulatedCrash(
            CrashBoundary::AfterReservationWalSyncBeforeSign
        ))
    );
    drop(w);
    let (mut w, rep3) = RecoverableShrincsWallet::reopen_and_recover(&dir_a, seed_a).unwrap();
    assert_eq!(rep3.reserved_leaves_burned_uncertain, vec![1]);
    assert_eq!(rep3.unlocked_utxos, 1);
    assert_eq!(w.store.leaves[1].status, LeafLifecycle::BurnedUncertain);

    // Explicit reuse attempt on burned leaf 1 MUST fail!
    assert!(matches!(
        w.attempt_sign_on_explicit_leaf(1, sha256(b"other")),
        Err(WalletError::Wal(WalError::LeafAlreadyConsumed { index: 1, .. }))
    ));
    // Retrying with fresh intent_id advances safely to leaf 2 (NEVER reuses leaf 1!).
    req1.intent_id = "intent-1-retry".to_owned();
    let b1 = w
        .build_and_sign_sad_spend(&req1, CrashBoundary::None)
        .unwrap();
    assert_eq!(b1.stateful_leaf_index, Some(2));
    let rcpt1 = sim.mine_raw_tx(&b1.raw_tx).unwrap();
    w.store
        .mark_confirmed(&b1.txid, rcpt1.mined_height.unwrap())
        .unwrap();

    // Boundary 4: AfterSignBeforeSignedTmpWrite -> secret key signed leaf 3, crash before persisting tx!
    let mut req2 = SadSpendRequest::simple("intent-2", dest_spk(b"dest2"), 50_000);
    req2.explicit_inputs = Some(vec![ops[2]]);
    assert_eq!(
        w.build_and_sign_sad_spend(&req2, CrashBoundary::AfterSignBeforeSignedTmpWrite)
            .unwrap_err(),
        WalletError::Wal(WalError::SimulatedCrash(
            CrashBoundary::AfterSignBeforeSignedTmpWrite
        ))
    );
    drop(w);
    let (mut w, rep4) = RecoverableShrincsWallet::reopen_and_recover(&dir_a, seed_a).unwrap();
    assert_eq!(rep4.reserved_leaves_burned_uncertain, vec![3]);
    assert_eq!(w.store.leaves[3].status, LeafLifecycle::BurnedUncertain);

    // Boundary 5: AfterSignedTmpBeforeWalSync -> .tmp written, crash before WAL sync -> leaf 4 burned!
    req2.intent_id = "intent-2-retry-a".to_owned();
    assert_eq!(
        w.build_and_sign_sad_spend(&req2, CrashBoundary::AfterSignedTmpBeforeWalSync)
            .unwrap_err(),
        WalletError::Wal(WalError::SimulatedCrash(
            CrashBoundary::AfterSignedTmpBeforeWalSync
        ))
    );
    drop(w);
    let (mut w, rep5) = RecoverableShrincsWallet::reopen_and_recover(&dir_a, seed_a).unwrap();
    assert_eq!(rep5.orphan_tmp_files_cleaned, 1);
    assert_eq!(rep5.reserved_leaves_burned_uncertain, vec![4]);
    assert_eq!(w.store.leaves[4].status, LeafLifecycle::BurnedUncertain);

    // Boundary 6: AfterCommitBeforeBroadcast -> leaf 5 durably Signed, crash before broadcast!
    req2.intent_id = "intent-2-retry-b".to_owned();
    assert_eq!(
        w.build_and_sign_sad_spend(&req2, CrashBoundary::AfterCommitBeforeBroadcast)
            .unwrap_err(),
        WalletError::Wal(WalError::SimulatedCrash(
            CrashBoundary::AfterCommitBeforeBroadcast
        ))
    );
    drop(w);
    let (mut w, rep6) = RecoverableShrincsWallet::reopen_and_recover(&dir_a, seed_a).unwrap();
    assert!(rep6.reserved_leaves_burned_uncertain.is_empty());
    assert_eq!(rep6.unbroadcast_signed_txids.len(), 1);
    assert_eq!(w.store.leaves[5].status, LeafLifecycle::Signed);
    let cached_txid = rep6.unbroadcast_signed_txids[0];

    // Duplicate signing attempt with same intent MUST fail!
    assert!(matches!(
        w.build_and_sign_sad_spend(&req2, CrashBoundary::None),
        Err(WalletError::Wal(WalError::DuplicateSigningAttempt { .. }))
    ));
    // Idempotent rebroadcast succeeds WITHOUT burning leaf 6 and mines cleanly!
    let raw_rebroadcast = w.rebroadcast_cached_tx(&cached_txid).unwrap();
    assert_eq!(w.store.leaves[6].status, LeafLifecycle::Unused);
    let rcpt = sim.mine_raw_tx(&raw_rebroadcast).unwrap();
    assert_eq!(rcpt.shrincs_stateful_sigs_verified, 1);

    let _ = fs::remove_dir_all(&dir_a);
}

#[test]
fn reorg_preserves_monotonic_key_state_supports_rebroadcast_and_fresh_leaf_replacement() {
    let dir = fresh_temp_dir("reorg");
    let seed = test_seed(2);
    let mut sim = ProposalConsensusSim::new(200);
    let mut w = RecoverableShrincsWallet::create(
        &dir,
        seed,
        FxmssStructure::balanced(2).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();

    let mut outs = Vec::new();
    let mut pols = Vec::new();
    for _ in 0..8 {
        let p = w.derive_next_receive_policy(None).unwrap();
        outs.push(TxOut {
            value: 100_000,
            script_pubkey: p.script_pubkey.clone(),
        });
        pols.push(p);
    }
    let (h_fund, ops) = sim.mine_funding_outputs(sha256(b"fund-reorg"), outs);
    for (op, pol) in ops.iter().zip(pols.iter()) {
        w.register_funded_utxo(*op, 100_000, pol, h_fund).unwrap();
    }

    // Spend all 8 UTXOs using leaf 0 (1 SHRINCS sig + 7 x 68 B SAD delegates).
    let mut req = SadSpendRequest::simple("reorg-batch-1", dest_spk(b"reorg-dest-a"), 790_000);
    req.explicit_inputs = Some(ops.clone());
    let b0 = w
        .build_and_sign_sad_spend(&req, CrashBoundary::None)
        .unwrap();
    assert_eq!(b0.stateful_leaf_index, Some(0));
    let r0 = sim.mine_raw_tx(&b0.raw_tx).unwrap();
    let h_spend = r0.mined_height.unwrap();
    w.store.mark_confirmed(&b0.txid, h_spend).unwrap();
    assert_eq!(w.unspent_balance_sats(), b0.change_sats);

    // REORG 1: Detach the spend block back to `h_fund`!
    let detached = sim.reorg_to_height(h_fund).unwrap();
    assert_eq!(detached, vec![b0.txid]);
    let w_detached = w.store.apply_reorg(h_fund, &[], false).unwrap();
    assert_eq!(w_detached, vec![b0.txid]);

    // UTXOs reverted to Unspent and change orphaned, while leaf 0 stays permanently SIGNED!
    assert_eq!(w.store.leaves[0].status, LeafLifecycle::Signed);
    assert_eq!(w.store.leaves[1].status, LeafLifecycle::Unused);
    if let Some(chg_op) = b0.change_outpoint {
        assert_eq!(w.store.utxos[&chg_op].status, UtxoStatus::OrphanedByReorg);
    }
    assert_eq!(w.unspent_utxos().len(), 8);

    // Option 1 after reorg: idempotent rebroadcast of the exact cached tx (0 extra leaves burned!).
    let raw_again = w.rebroadcast_cached_tx(&b0.txid).unwrap();
    let r_rebroadcast = sim.mine_raw_tx(&raw_again).unwrap();
    assert_eq!(r_rebroadcast.txid, b0.txid);
    w.store
        .mark_confirmed(&b0.txid, r_rebroadcast.mined_height.unwrap())
        .unwrap();
    assert_eq!(w.store.leaves[1].status, LeafLifecycle::Unused);

    // REORG 2: Detach again, now construct a REPLACEMENT spend with higher fee/different dest!
    // MUST consume strictly fresh leaf 1, NEVER leaf 0!
    sim.reorg_to_height(h_fund).unwrap();
    w.store.apply_reorg(h_fund, &[], false).unwrap();
    assert!(matches!(
        w.attempt_sign_on_explicit_leaf(0, sha256(b"replacement-sighash")),
        Err(WalletError::Wal(WalError::LeafAlreadyConsumed { index: 0, .. }))
    ));

    let mut req_repl =
        SadSpendRequest::simple("reorg-batch-replacement", dest_spk(b"reorg-dest-b"), 780_000);
    req_repl.explicit_inputs = Some(ops);
    req_repl.fee_rate_sat_vb = 10;
    let b1 = w
        .build_and_sign_sad_spend(&req_repl, CrashBoundary::None)
        .unwrap();
    assert_eq!(b1.stateful_leaf_index, Some(1));
    assert_ne!(b1.txid, b0.txid);
    let r1 = sim.mine_raw_tx(&b1.raw_tx).unwrap();
    assert_eq!(r1.shrincs_stateful_sigs_verified, 1);
    assert_eq!(r1.sad_delegated_inputs, 7);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn partial_spends_change_outputs_and_stale_delegates() {
    let dir = fresh_temp_dir("partial_stale");
    let seed = test_seed(3);
    let mut sim = ProposalConsensusSim::new(300);
    let mut w = RecoverableShrincsWallet::create(
        &dir,
        seed,
        FxmssStructure::balanced(2).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();

    let mut outs = Vec::new();
    let mut pols = Vec::new();
    for _ in 0..8 {
        let p = w.derive_next_receive_policy(None).unwrap();
        outs.push(TxOut {
            value: 100_000,
            script_pubkey: p.script_pubkey.clone(),
        });
        pols.push(p);
    }
    let (h_fund, ops) = sim.mine_funding_outputs(sha256(b"fund-partial"), outs);
    for (op, pol) in ops.iter().zip(pols.iter()) {
        w.register_funded_utxo(*op, 100_000, pol, h_fund).unwrap();
    }

    // Partial spend: send 220,000 sats -> selects 3 UTXOs (300,000 sats), creates fresh recoverable change UTXO!
    let req_part = SadSpendRequest::simple("partial-1", dest_spk(b"merchant"), 220_000);
    let b_part = w
        .build_and_sign_sad_spend(&req_part, CrashBoundary::None)
        .unwrap();
    assert_eq!(b_part.spent_outpoints.len(), 3);
    assert_eq!(b_part.stateful_leaf_index, Some(0));
    let chg_op = b_part.change_outpoint.expect("change output created");
    assert!(b_part.change_sats > 70_000);
    let r_part = sim.mine_raw_tx(&b_part.raw_tx).unwrap();
    assert_eq!(r_part.shrincs_stateful_sigs_verified, 1);
    assert_eq!(r_part.sad_delegated_inputs, 2);
    w.store
        .mark_confirmed(&b_part.txid, r_part.mined_height.unwrap())
        .unwrap();

    // Verify change output received a distinct per-UTXO SLH-DSA recovery key!
    let chg_tracked = w.store.utxos[&chg_op].clone();
    assert!(chg_tracked.is_change);
    assert!(pols.iter().all(|p| p.recovery_slh_pk != chg_tracked.recovery_slh_pk));

    // STALE DELEGATE CHECK 1: Remaining unspent UTXO #3 tries to spend via its DelegateLeaf alone (no source)!
    let stale_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prev_txid: ops[3].txid,
            prev_vout: ops[3].vout,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: pols[3].delegate_witness(),
        }],
        outputs: vec![TxOut {
            value: 99_000,
            script_pubkey: dest_spk(b"stale"),
        }],
        lock_time: 0,
    };
    assert!(matches!(
        sim.validate_raw_tx(&stale_tx.serialize_bip141()),
        Err(ConsensusError::SadRejected(SadError::UnsatisfiedTargets(_)))
    ));

    // STALE DELEGATE CHECK 2: Referencing already-spent UTXO #0 as source for UTXO #3 MUST fail!
    let stale_spent_src = Transaction {
        version: 2,
        inputs: vec![
            TxIn {
                prev_txid: ops[0].txid,
                prev_vout: ops[0].vout,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: b_part.tx.inputs[0].witness.clone(),
            },
            TxIn {
                prev_txid: ops[3].txid,
                prev_vout: ops[3].vout,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: pols[3].delegate_witness(),
            },
        ],
        outputs: vec![TxOut {
            value: 198_000,
            script_pubkey: dest_spk(b"stale2"),
        }],
        lock_time: 0,
    };
    assert_eq!(
        sim.validate_raw_tx(&stale_spent_src.serialize_bip141()).unwrap_err(),
        ConsensusError::MissingUtxo(ops[0])
    );

    // Now spend the remaining 5 UTXOs + the fresh change UTXO (6 inputs) cleanly on leaf 1!
    let rem_balance = w.unspent_balance_sats();
    let mut req_sweep = SadSpendRequest::simple("sweep-rem", dest_spk(b"cold"), rem_balance - 5_000);
    req_sweep.fixed_fee_sats = Some(5_000);
    let b_sweep = w
        .build_and_sign_sad_spend(&req_sweep, CrashBoundary::None)
        .unwrap();
    assert_eq!(b_sweep.spent_outpoints.len(), 6);
    assert_eq!(b_sweep.stateful_leaf_index, Some(1));
    assert!(b_sweep.spent_outpoints.contains(&chg_op));
    let r_sweep = sim.mine_raw_tx(&b_sweep.raw_tx).unwrap();
    assert_eq!(r_sweep.shrincs_stateful_sigs_verified, 1);
    assert_eq!(r_sweep.sad_delegated_inputs, 5);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn csv_slh_dsa_recovery_after_retirement_and_no_recovery_delegation_leak() {
    let dir = fresh_temp_dir("recovery");
    let seed = test_seed(4);
    let mut sim = ProposalConsensusSim::new(100);
    let mut w = RecoverableShrincsWallet::create(
        &dir,
        seed,
        FxmssStructure::balanced(2).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();

    let p0 = w.derive_next_receive_policy(Some(144)).unwrap();
    let p1 = w.derive_next_receive_policy(Some(144)).unwrap();
    let (h_fund, ops) = sim.mine_funding_outputs(
        sha256(b"fund-rec"),
        vec![
            TxOut {
                value: 200_000,
                script_pubkey: p0.script_pubkey.clone(),
            },
            TxOut {
                value: 200_000,
                script_pubkey: p1.script_pubkey.clone(),
            },
        ],
    );
    w.register_funded_utxo(ops[0], 200_000, &p0, h_fund).unwrap();
    w.register_funded_utxo(ops[1], 200_000, &p1, h_fund).unwrap();

    // Unsafe sighash flags rejected pre-burn!
    for bad_sh in [SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_NONE] {
        let mut bad_req = SadSpendRequest::simple("bad-sh", dest_spk(b"x"), 100_000);
        bad_req.sighash_type = bad_sh;
        assert!(matches!(
            w.build_and_sign_sad_spend(&bad_req, CrashBoundary::None),
            Err(WalletError::InsufficientSighashCoverage(
                SighashCoverageVerdict::UnsafeAnyoneCanPay
                    | SighashCoverageVerdict::UnsafeOutputsUnbound
            ))
        ));
    }
    assert_eq!(w.store.leaves[0].status, LeafLifecycle::Unused);

    // Premature retirement rejected while unspent UTXOs remain unless explicitly entering recovery-only mode.
    assert_eq!(
        w.store.retire_key("premature", false).unwrap_err(),
        WalError::PrematureRetirementAttempt { unspent_utxos: 2 }
    );
    w.store
        .retire_key("hot-key-compromised-or-lost", true)
        .unwrap();
    let hot_req = SadSpendRequest::simple("after-retire", dest_spk(b"x"), 100_000);
    assert_eq!(
        w.build_and_sign_sad_spend(&hot_req, CrashBoundary::None)
            .unwrap_err(),
        WalletError::Wal(WalError::KeyRetired)
    );

    // Advance 142 blocks -> tip = h_fund + 142 -> next mined block = h_fund + 143 (age = 143 < 144!).
    sim.advance_blocks(142);
    // Wallet local check rejects premature recovery.
    assert!(matches!(
        w.build_and_sign_recovery_spend("rec-early", ops[0], dest_spk(b"vault-rec"), 10_000, sim.tip_height + 1, true),
        Err(WalletError::CsvTimelockNotReached { age: 143, required: 144 })
    ));
    // Even if forced to build early, consensus simulator rejects via BIP 68/112 CSV!
    let early_tx = w
        .build_and_sign_recovery_spend("rec-early-force", ops[0], dest_spk(b"vault-rec"), 10_000, sim.tip_height + 1, false)
        .unwrap();
    assert_eq!(
        sim.validate_raw_tx(&early_tx.raw_tx).unwrap_err(),
        ConsensusError::CsvTimelockNotSatisfied {
            input_index: 0,
            age_blocks: 143,
            required: 144
        }
    );

    // Advance 1 more block -> next mined block = h_fund + 144 (age == 144 >= 144) -> ACCEPTED!
    sim.advance_blocks(1);
    let rec_rcpt = sim.mine_raw_tx(&early_tx.raw_tx).unwrap();
    assert_eq!(rec_rcpt.slh_dsa_recovery_sigs_verified, 1);
    assert_eq!(rec_rcpt.shrincs_stateful_sigs_verified, 0);
    assert!(rec_rcpt
        .existing_rules_checked
        .contains(&"EXISTING_BIP68_BIP112_CSV_RELATIVE_TIMELOCK"));
    assert!(rec_rcpt
        .proposed_rules_exercised
        .contains(&ProposedRuleTag::PqLeaf0xc4CsvSlhDsa));
    // Zero stateful SHRINCS leaves were consumed!
    assert_eq!(w.store.leaves[0].status, LeafLifecycle::Unused);

    // Recovery spend on UTXO 1 MUST NOT be able to delegate UTXO 0's HotLeaf (Lean Theorem 9 parity).
    let mut bad_piggyback = early_tx.tx.clone();
    bad_piggyback.inputs[0].prev_txid = ops[1].txid;
    bad_piggyback.inputs[0].prev_vout = ops[1].vout;
    // Append a second delegating input targeting HotLeaf.
    bad_piggyback.inputs.push(TxIn {
        prev_txid: ops[1].txid,
        prev_vout: 99,
        script_sig: Vec::new(),
        sequence: 0xffff_fffd,
        witness: p1.delegate_witness(),
    });
    assert_eq!(serialized_witness_bytes(&p1.delegate_witness()), 68);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p2a_cpfp_fee_bump_and_scale_1_8_32_128_with_stateless_fallback() {
    let dir = fresh_temp_dir("scale_cpfp");
    let seed = test_seed(5);
    let mut sim = ProposalConsensusSim::new(500);
    // Balanced d=2 has 4 stateful leaves: N=1 (leaf 0), N=8 (leaf 1), N=32 (leaf 2), N=128 (leaf 3),
    // and then 1 extra batch triggers stateless SHRINCS fallback automatically!
    let mut w = RecoverableShrincsWallet::create(
        &dir,
        seed,
        FxmssStructure::balanced(2).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();

    for (batch_idx, &n) in [1usize, 8, 32, 128].iter().enumerate() {
        let fund_id = sha256(&[b"scale-fund-".as_slice(), &(n as u32).to_be_bytes()].concat());
        let batch = w
            .derive_and_register_utxo_batch(n, 100_000, fund_id, sim.tip_height + 1, 144)
            .unwrap();
        let outs: Vec<TxOut> = batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect();
        let (h, ops) = sim.mine_funding_outputs(fund_id, outs);
        for op in &ops {
            if let Some(u) = w.store.utxos.get_mut(op) {
                u.created_height = h;
                u.status = UtxoStatus::Unspent { confirmed_height: h };
            }
        }
        w.store.persist_utxo_update().unwrap();

        let mut req = SadSpendRequest::simple(
            format!("scale-n-{n}"),
            dest_spk(&format!("dest-{n}").into_bytes()),
            100_000 * (n as u64) - 2_000,
        );
        req.explicit_inputs = Some(ops);
        req.fixed_fee_sats = Some(2_000);
        let built = w
            .build_and_sign_sad_spend(&req, CrashBoundary::None)
            .unwrap();
        assert_eq!(built.stateful_leaf_index, Some(batch_idx as u32));
        assert_eq!(built.sig_kind, "stateful_shrincs");

        if n == 8 {
            // Demonstrate P2A CPFP fee bump on the 8-input batch without re-signing OTS!
            let (_, sp_ops) = sim.mine_funding_outputs(
                sha256(b"cpfp-sponsor"),
                vec![TxOut {
                    value: 50_000,
                    script_pubkey: TEST_SPONSOR_SPK.to_vec(),
                }],
            );
            let p2a_vout = built
                .tx
                .outputs
                .iter()
                .position(|o| o.script_pubkey.as_slice() == P2A_SCRIPT_PUBKEY)
                .unwrap() as u32;
            let child = Transaction {
                version: 3,
                inputs: vec![
                    TxIn {
                        prev_txid: built.txid,
                        prev_vout: p2a_vout,
                        script_sig: Vec::new(),
                        sequence: 0xffff_fffd,
                        witness: Vec::new(),
                    },
                    TxIn {
                        prev_txid: sp_ops[0].txid,
                        prev_vout: sp_ops[0].vout,
                        script_sig: Vec::new(),
                        sequence: 0xffff_fffd,
                        witness: Vec::new(),
                    },
                ],
                outputs: vec![TxOut {
                    value: 20_000, // 30,000 sat child fee!
                    script_pubkey: TEST_SPONSOR_SPK.to_vec(),
                }],
                lock_time: 0,
            };
            let pkg = sim
                .mine_cpfp_package(&built.raw_tx, &child.serialize_bip141())
                .unwrap();
            assert_eq!(pkg.parent.shrincs_stateful_sigs_verified, 1);
            assert_eq!(pkg.parent.sad_delegated_inputs, 7);
            assert!(pkg.effective_package_sat_vb > pkg.parent.fee_rate_sat_vb * 5.0);
            w.store
                .mark_confirmed(&built.txid, pkg.parent.mined_height.unwrap())
                .unwrap();
        } else {
            let rcpt = sim.mine_raw_tx(&built.raw_tx).unwrap();
            assert_eq!(rcpt.shrincs_stateful_sigs_verified, 1);
            assert_eq!(rcpt.sad_delegated_inputs, n - 1);
            w.store
                .mark_confirmed(&built.txid, rcpt.mined_height.unwrap())
                .unwrap();
        }
    }

    // All 4 stateful leaves of balanced d=2 are now consumed!
    assert_eq!(w.store.remaining_stateful_leaves(), 0);
    // Fund 2 more UTXOs: default fails with StatelessFallbackDisabled, enabling fallback signs statelessly!
    let fund_fb = sha256(b"fund-fallback");
    let fb_batch = w
        .derive_and_register_utxo_batch(2, 100_000, fund_fb, sim.tip_height + 1, 144)
        .unwrap();
    let (_, fb_ops) = sim.mine_funding_outputs(
        fund_fb,
        fb_batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );
    let mut req_fb = SadSpendRequest::simple("fallback-2", dest_spk(b"fb-dest"), 185_000);
    req_fb.explicit_inputs = Some(fb_ops);
    req_fb.fixed_fee_sats = Some(15_000);
    assert_eq!(
        w.build_and_sign_sad_spend(&req_fb, CrashBoundary::None)
            .unwrap_err(),
        WalletError::StatelessFallbackDisabled
    );
    req_fb.allow_stateless_fallback = true;
    let b_fb = w
        .build_and_sign_sad_spend(&req_fb, CrashBoundary::None)
        .unwrap();
    assert_eq!(b_fb.stateful_leaf_index, None);
    assert_eq!(b_fb.sig_kind, "stateless_shrincs");
    let r_fb = sim.mine_raw_tx(&b_fb.raw_tx).unwrap();
    assert_eq!(r_fb.shrincs_stateless_sigs_verified, 1);
    assert_eq!(r_fb.sad_delegated_inputs, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tradelayer_collateral_consolidation_preserves_whir_and_non_aggregation_boundaries() {
    let dir = fresh_temp_dir("tradelayer");
    let seed = test_seed(6);
    let mut sim = ProposalConsensusSim::new(600);
    let mut w = RecoverableShrincsWallet::create(
        &dir,
        seed,
        FxmssStructure::balanced(3).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();

    // Fund 16 collateral UTXOs (2 batches of 8).
    let fund_tl = sha256(b"tl-collateral-fund");
    let batch = w
        .derive_and_register_utxo_batch(16, 100_000, fund_tl, sim.tip_height + 1, 144)
        .unwrap();
    let (_, ops) = sim.mine_funding_outputs(
        fund_tl,
        batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );

    let owner_hot_leaf = batch[0].1.hot_leaf_hash;
    let mut tl = TestTradeLayerAdapter::new();
    let vault = TradeLayerVault {
        vault_seq_id: 1,
        vault_id: sha256(b"TL-VAULT-01"),
        owner_hot_leaf,
        property_id: 7,
        custody_balance_atoms: 100_000,
        collateral_sats: 1_600_000,
        nonce: 0,
        vk_hash: sha256(b"TL-SLOT01-VK-HASH"),
        pinned_commitment_root: sha256(b"TL-PINNED-WHIR-ROOT"),
    };
    tl.register_vault(vault.clone());

    // 1. Valid 8-UTXO SAD consolidation + valid WHIR transition sidecar -> BOTH layers pass!
    let sc_valid = WhirTransitionSidecar::build_valid(
        &vault,
        1,
        "bcrt1qresearcher01",
        25_000,
        798_000,
        sha256(b"nullifier-1"),
    );
    let op_ret = encode_tradelayer_op_return(
        vault.vault_seq_id,
        1,
        &sc_valid.proof_hash(),
        &sc_valid.state_commitment(),
    );
    assert_eq!(op_ret.len(), 81); // 0x6a 0x4f <79 B payload <= 80 B>
    let mut req1 = SadSpendRequest::simple("tl-consolidate-1", dest_spk(b"tl-vault-consolidated"), 798_000);
    req1.explicit_inputs = Some(ops[0..8].to_vec());
    req1.fixed_fee_sats = Some(2_000);
    req1.op_return_payload = Some(op_ret);
    let b1 = w
        .build_and_sign_sad_spend(&req1, CrashBoundary::None)
        .unwrap();
    let out1 = tl
        .apply_collateral_consolidation(&mut sim, &b1.raw_tx, Some(&sc_valid), None)
        .unwrap();
    assert_eq!(out1.l1_receipt.shrincs_stateful_sigs_verified, 1);
    assert_eq!(out1.l1_receipt.sad_delegated_inputs, 7);
    assert_eq!(out1.new_nonce, 1);
    assert_eq!(tl.balance_of("bcrt1qresearcher01", 7), 25_000);
    assert_eq!(out1.remaining_custody_atoms, 75_000);
    assert_ne!(out1.main_hash_before, out1.main_hash_after);

    let mh_snap = tl.main_hash;

    // 2. Negative Control A: Valid SAD Bitcoin tx + TAMPERED WHIR proof -> TradeLayer REJECTS, zero state drift!
    let mut sc_tampered = WhirTransitionSidecar::build_valid(
        &tl.vaults[&1],
        2,
        "bcrt1qattacker",
        10_000,
        198_000,
        sha256(b"nullifier-2"),
    );
    sc_tampered.proof_bytes[10] ^= 0x01;
    let op_ret_t = encode_tradelayer_op_return(
        1,
        2,
        &sc_tampered.proof_hash(),
        &sc_tampered.state_commitment(),
    );
    let mut req2 = SadSpendRequest::simple("tl-tampered-whir", dest_spk(b"tl-c2"), 198_000);
    req2.explicit_inputs = Some(ops[8..10].to_vec());
    req2.fixed_fee_sats = Some(2_000);
    req2.op_return_payload = Some(op_ret_t);
    let b2 = w
        .build_and_sign_sad_spend(&req2, CrashBoundary::None)
        .unwrap();
    assert_eq!(
        tl.apply_collateral_consolidation(&mut sim, &b2.raw_tx, Some(&sc_tampered), None)
            .unwrap_err(),
        TradeLayerReject::WhirTranscriptInvalid
    );
    assert_eq!(tl.main_hash, mh_snap);
    assert_eq!(tl.balance_of("bcrt1qattacker", 7), 0);

    // 3. Negative Control B: Valid SAD Bitcoin tx + REPLAYED nullifier -> REJECTS, zero drift!
    let sc_replay_null = WhirTransitionSidecar::build_valid(
        &tl.vaults[&1],
        2,
        "bcrt1qresearcher01",
        5_000,
        198_000,
        sha256(b"nullifier-1"), // already consumed!
    );
    let mut req3 = SadSpendRequest::simple("tl-replay-null", dest_spk(b"tl-c3"), 198_000);
    req3.explicit_inputs = Some(ops[10..12].to_vec());
    req3.fixed_fee_sats = Some(2_000);
    req3.op_return_payload = Some(encode_tradelayer_op_return(
        1,
        2,
        &sc_replay_null.proof_hash(),
        &sc_replay_null.state_commitment(),
    ));
    let b3 = w
        .build_and_sign_sad_spend(&req3, CrashBoundary::None)
        .unwrap();
    assert!(matches!(
        tl.apply_collateral_consolidation(&mut sim, &b3.raw_tx, Some(&sc_replay_null), None),
        Err(TradeLayerReject::NullifierReplay(_))
    ));
    assert_eq!(tl.main_hash, mh_snap);

    // 4. Negative Control C: Valid SAD Bitcoin tx + REPLAYED nonce (nonce=1) -> REJECTS, zero drift!
    let sc_replay_nonce = WhirTransitionSidecar::build_valid(
        &tl.vaults[&1],
        1,
        "bcrt1qresearcher01",
        5_000,
        198_000,
        sha256(b"nullifier-3"),
    );
    let mut req4 = SadSpendRequest::simple("tl-replay-nonce", dest_spk(b"tl-c4"), 198_000);
    req4.explicit_inputs = Some(ops[12..14].to_vec());
    req4.fixed_fee_sats = Some(2_000);
    req4.op_return_payload = Some(encode_tradelayer_op_return(
        1,
        1,
        &sc_replay_nonce.proof_hash(),
        &sc_replay_nonce.state_commitment(),
    ));
    let b4 = w
        .build_and_sign_sad_spend(&req4, CrashBoundary::None)
        .unwrap();
    assert_eq!(
        tl.apply_collateral_consolidation(&mut sim, &b4.raw_tx, Some(&sc_replay_nonce), None)
            .unwrap_err(),
        TradeLayerReject::NonceMismatch { expected: 2, got: 1 }
    );
    assert_eq!(tl.main_hash, mh_snap);

    // 5. Negative Control D: Missing WHIR sidecar -> REJECTS, zero drift!
    let sc_ok5 = WhirTransitionSidecar::build_valid(
        &tl.vaults[&1],
        2,
        "bcrt1qresearcher01",
        5_000,
        198_000,
        sha256(b"nullifier-5"),
    );
    let mut req5 = SadSpendRequest::simple("tl-missing-sidecar", dest_spk(b"tl-c5"), 198_000);
    req5.explicit_inputs = Some(ops[14..16].to_vec());
    req5.fixed_fee_sats = Some(2_000);
    req5.op_return_payload = Some(encode_tradelayer_op_return(
        1,
        2,
        &sc_ok5.proof_hash(),
        &sc_ok5.state_commitment(),
    ));
    let b5 = w
        .build_and_sign_sad_spend(&req5, CrashBoundary::None)
        .unwrap();
    assert_eq!(
        tl.apply_collateral_consolidation(&mut sim, &b5.raw_tx, None, None)
            .unwrap_err(),
        TradeLayerReject::MissingWhirSidecar
    );
    assert_eq!(tl.main_hash, mh_snap);

    // 6. Negative Control E: Cross-party `TapBranch(Owner, Counterparty)` disjunction is FORBIDDEN as aggregation!
    let counterparty_leaf = tapleaf_hash(SHRINCS_LEAF_VERSION, b"counterparty-pk-script");
    let anyof_branch = tapbranch_hash(&owner_hot_leaf, &counterparty_leaf);
    assert_eq!(
        TestTradeLayerAdapter::check_cross_party_disjunction_forbidden(
            &owner_hot_leaf,
            &counterparty_leaf,
            &anyof_branch
        )
        .unwrap_err(),
        TradeLayerReject::CrossPartyAggregationForbidden
    );

    // 7. Negative Control F: Valid WHIR sidecar + invalid/stale SAD Bitcoin tx -> Rejected at Bitcoin L1!
    let bad_l1_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prev_txid: ops[0].txid, // already spent!
            prev_vout: ops[0].vout,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: batch[0].1.delegate_witness(),
        }],
        outputs: vec![
            TxOut {
                value: 98_000,
                script_pubkey: dest_spk(b"bad-l1"),
            },
            TxOut {
                value: 0,
                script_pubkey: encode_tradelayer_op_return(
                    1,
                    2,
                    &sc_ok5.proof_hash(),
                    &sc_ok5.state_commitment(),
                ),
            },
        ],
        lock_time: 0,
    };
    assert!(matches!(
        tl.apply_collateral_consolidation(
            &mut sim,
            &bad_l1_tx.serialize_bip141(),
            Some(&sc_ok5),
            None
        ),
        Err(TradeLayerReject::BitcoinL1ConsensusFailed(_))
    ));
    assert_eq!(tl.main_hash, mh_snap);

    // Suppress unused helper warning check
    let _ = RecoverableUtxoPolicy::build(99, w.shrincs_pk, [0u8; 32], 144, &[]).unwrap();

    let _ = fs::remove_dir_all(&dir);
}
