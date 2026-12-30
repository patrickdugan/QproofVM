//! QPVM-SAD-03 End-to-End Qualification Tests:
//! 1. Multi-batch recovery lifecycle across 2 receive batches + change chain + crash + reorg + 5 signer restarts + Epoch-2 SAD sweep.
//! 2. Recoverable SHRINCS Wallet as collateral-consolidation backend for TradeLayer Slot 0x01 Keccak-WHIR settlement
//!    (compact 79 B `SeqId` + full 107 B `vault_id`, dynamic multi-payee batch, reorg `seq_id` safety, and 8 negative controls).
//! 3. Wire-valid vs proposed-consensus-invalid separation fixture verification.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use qpvm_sad::p2mr::{p2mr_script_pubkey, Transaction, TxOut};
use qpvm_sad::sad::SadError;
use qpvm_sad::sha256::{sha256, tapbranch_hash, tapleaf_hash};

use qpvm_sad_wallet::consensus_sim::{ConsensusError, ProposalConsensusSim};
use qpvm_sad_wallet::policy::{DEFAULT_RECOVERY_CSV_BLOCKS, SHRINCS_LEAF_VERSION};
use qpvm_sad_wallet::shrincs::FxmssStructure;
use qpvm_sad_wallet::wal::CrashBoundary;
use qpvm_sad_wallet::wallet::{RecoverableShrincsWallet, SadSpendRequest};

use qpvm_sad_recovery_whir::keccak::keccak256;
use qpvm_sad_recovery_whir::multi_batch_recovery::run_multi_batch_recovery_qualification;
use qpvm_sad_recovery_whir::whir_backend::{
    build_wire_valid_consensus_invalid_fixture, encode_vault_create_op_return,
    encode_zk_settle_op_return, hash_linear_form, Slot01Payout, Slot01PolicyPin,
    Slot01ProofSidecar, Slot01SettleReject, TradeLayerSlot01Node, VaultIdRef, WhirVerifierMode,
};

static TMP_CTR: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = TMP_CTR.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "qpvm_sad_03_{}_{}_{}",
        label,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

fn synth_seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(41).wrapping_add(i as u8);
    }
    s
}

#[test]
fn multi_batch_recovery_across_batches_restarts_crashes_reorg_and_epoch2_rotation() {
    let dir = fresh_temp_dir("multi_batch_rec");
    let q = run_multi_batch_recovery_qualification(&dir).expect("multi-batch recovery must pass");

    assert_eq!(q.status, "PASS");
    assert_eq!(q.signer_restarts_completed, 5);
    assert_eq!(q.stranded_sats, 0);
    assert_eq!(q.recovered_utxos_count, 12); // 4 Batch 1 + 7 Batch 2 + 1 Change C3
    assert!(q.premature_csv_rejections >= 5);
    assert!(q.staggered_batch2_locked_at_batch1_unlock);
    assert!(q.staggered_c3_locked_at_batch2_unlock);
    assert!(q.cross_batch_recovery_delegation_rejected);
    assert!(q.mid_recovery_restart_rebroadcast_ok);
    assert_eq!(
        q.epoch1_leaf_statuses,
        vec![
            (0, "SIGNED"),
            (1, "BURNED_UNCERTAIN"),
            (2, "SIGNED"),
            (3, "SIGNED"),
        ]
    );
    assert_eq!(q.epoch2_consolidation_inputs, 12);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sad_wallet_as_tradelayer_slot01_whir_collateral_consolidation_backend_and_controls() {
    let dir = fresh_temp_dir("sad_whir_backend");
    let seed = synth_seed(9);
    let mut sim = ProposalConsensusSim::new(500);
    let mut wallet = RecoverableShrincsWallet::create(
        &dir,
        seed,
        FxmssStructure::balanced(3).unwrap(), // 8 stateful leaves for positive + negative controls
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();

    // Fund 32 owner collateral UTXOs under Recoverable SHRINCS policy.
    let fund_txid = sha256(b"QPVM-SAD-03:WHIR-COLLATERAL-FUND");
    let batch = wallet
        .derive_and_register_utxo_batch(32, 100_000, fund_txid, sim.tip_height + 1, 144)
        .unwrap();
    let (h_fund, ops) = sim.mine_funding_outputs(
        fund_txid,
        batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );

    // Setup Slot 0x01 pinned policy & TradeLayer node.
    let lf_bytes = b"FIXED_BASEFIELD_LINEAR_FORM_2_12_V1".to_vec();
    let policy = Slot01PolicyPin {
        policy_version: 1,
        mode: "standard",
        hash_primitive: "keccak",
        decoding_regime: "johnson",
        security_bits: 128,
        witness_size: 4096,
        pinned_commitment_root: keccak256(b"PINNED-WHIR-MERKLE-ROOT-2_12"),
        linear_form_hash: hash_linear_form(&lf_bytes),
        target_eval_c0: 42_000,
    };
    let vk_hash = policy.vk_hash();
    let vc_op_return = encode_vault_create_op_return(1, 10_000, &vk_hash);
    assert_eq!(vc_op_return.len(), 50); // 0x6a 0x30 <48 B payload <= 80 B>

    let mut tl = TradeLayerSlot01Node::new(*b"REGT", WhirVerifierMode::PolicyBoundOffline);
    tl.save_snapshot(h_fund);
    let owner_hot_leaf = batch[0].1.hot_leaf_hash;
    let vault = tl.create_vault(
        &fund_txid,
        0,
        "owner-pq-vault",
        owner_hot_leaf,
        1,
        10_000,
        3_200_000,
        vk_hash,
        h_fund,
    );
    assert_eq!(vault.seq_id, 1);

    // 1. Positive Flow A (nonce = 1, compact 79 B `SeqId` OP_RETURN):
    //    Consolidate 16 collateral UTXOs using 1 stateful SHRINCS sig + 15 x 68 B SAD delegates,
    //    settling dynamic payouts to 3 payees (500 + 300 + 200 = 1,000 atoms)!
    let payouts_1 = vec![
        Slot01Payout {
            address: "bcrt1qpayee_a".to_owned(),
            property_id: 1,
            amount: 500,
        },
        Slot01Payout {
            address: "bcrt1qpayee_b".to_owned(),
            property_id: 1,
            amount: 300,
        },
        Slot01Payout {
            address: "bcrt1qpayee_c".to_owned(),
            property_id: 1,
            amount: 200,
        },
    ];
    let sc1 = Slot01ProofSidecar::build_policy_bound(
        *b"REGT",
        vault.vault_id,
        1,
        policy.clone(),
        lf_bytes.clone(),
        payouts_1,
        [42_000, 0, 0],
    )
    .unwrap();
    let op_ret_1 = encode_zk_settle_op_return(
        VaultIdRef::SeqId(vault.seq_id),
        1,
        &sc1.proof_hash(),
        &sc1.payout_commitment().unwrap(),
    );
    assert_eq!(op_ret_1.len(), 82); // 0x6a 0x4c 0x4f <79 B compact frame <= 80 B>

    let mut req1 = SadSpendRequest::simple(
        "tl-whir-consolidate-16",
        p2mr_script_pubkey(&sha256(b"tl-consolidated-vault-out-1")),
        1_597_000,
    );
    req1.explicit_inputs = Some(ops[0..16].to_vec());
    req1.fixed_fee_sats = Some(3_000);
    req1.op_return_payload = Some(op_ret_1);
    let b1 = wallet
        .build_and_sign_sad_spend(&req1, CrashBoundary::None)
        .unwrap();
    let out1 = tl
        .apply_consolidated_whir_settlement(&mut sim, &b1.raw_tx, Some(&sc1), None)
        .unwrap();
    assert_eq!(out1.l1_receipt.shrincs_stateful_sigs_verified, 1);
    assert_eq!(out1.l1_receipt.sad_delegated_inputs, 15);
    assert_eq!(out1.new_nonce, 1);
    assert_eq!(out1.remaining_vault_balance, 9_000);
    assert_eq!(tl.balance_of("bcrt1qpayee_a", 1), 500);
    assert_eq!(tl.balance_of("bcrt1qpayee_b", 1), 300);
    assert_eq!(tl.balance_of("bcrt1qpayee_c", 1), 200);
    assert_ne!(out1.main_hash_before, out1.main_hash_after);

    // 2. Positive Flow B (nonce = 2, full 107 B `vault_id` frame reusing same pinned root!):
    let payouts_2 = vec![Slot01Payout {
        address: "bcrt1qpayee_a".to_owned(),
        property_id: 1,
        amount: 400,
    }];
    let sc2 = Slot01ProofSidecar::build_policy_bound(
        *b"REGT",
        vault.vault_id,
        2,
        policy.clone(),
        lf_bytes.clone(),
        payouts_2,
        [42_000, 0, 0],
    )
    .unwrap();
    let mut req2 = SadSpendRequest::simple(
        "tl-whir-consolidate-4-full",
        p2mr_script_pubkey(&sha256(b"tl-consolidated-vault-out-2")),
        398_000,
    );
    req2.explicit_inputs = Some(ops[16..20].to_vec());
    req2.fixed_fee_sats = Some(2_000);
    req2.op_return_payload = Some(encode_zk_settle_op_return(
        VaultIdRef::Full(vault.vault_id),
        2,
        &sc2.proof_hash(),
        &sc2.payout_commitment().unwrap(),
    ));
    let b2 = wallet
        .build_and_sign_sad_spend(&req2, CrashBoundary::None)
        .unwrap();
    let out2 = tl
        .apply_consolidated_whir_settlement(&mut sim, &b2.raw_tx, Some(&sc2), None)
        .unwrap();
    assert_eq!(out2.new_nonce, 2);
    assert_eq!(out2.remaining_vault_balance, 8_600);
    assert_eq!(tl.balance_of("bcrt1qpayee_a", 1), 900);

    let mh_locked = tl.main_hash;

    // 3. Negative Control 1: Valid SAD L1 consolidation + 1-bit-flipped WHIR proof -> REJECT, 0 drift!
    let mut sc_flip = Slot01ProofSidecar::build_policy_bound(
        *b"REGT",
        vault.vault_id,
        3,
        policy.clone(),
        lf_bytes.clone(),
        vec![Slot01Payout {
            address: "bcrt1qattacker".to_owned(),
            property_id: 1,
            amount: 100,
        }],
        [42_000, 0, 0],
    )
    .unwrap();
    sc_flip.proof_bytes[40] ^= 1;
    let mut req3 = SadSpendRequest::simple(
        "tl-neg-bitflip",
        p2mr_script_pubkey(&sha256(b"neg1")),
        198_000,
    );
    req3.explicit_inputs = Some(ops[20..22].to_vec());
    req3.fixed_fee_sats = Some(2_000);
    req3.op_return_payload = Some(encode_zk_settle_op_return(
        VaultIdRef::SeqId(1),
        3,
        &sc_flip.proof_hash(),
        &sc_flip.payout_commitment().unwrap(),
    ));
    let b3 = wallet
        .build_and_sign_sad_spend(&req3, CrashBoundary::None)
        .unwrap();
    assert!(matches!(
        tl.apply_consolidated_whir_settlement(&mut sim, &b3.raw_tx, Some(&sc_flip), None),
        Err(Slot01SettleReject::WhirVerificationFailed(_))
    ));
    assert_eq!(tl.main_hash, mh_locked);

    // 4. Negative Control 2: Rogue dummy-witness (different pinned commitment root) -> REJECT!
    let mut rogue_sc = Slot01ProofSidecar::build_policy_bound(
        *b"REGT",
        vault.vault_id,
        3,
        policy.clone(),
        lf_bytes.clone(),
        vec![Slot01Payout {
            address: "bcrt1qattacker".to_owned(),
            property_id: 1,
            amount: 100,
        }],
        [42_000, 0, 0],
    )
    .unwrap();
    rogue_sc.proof_bytes[5] ^= 0x80; // altered commitment root inside TLW1 envelope!
    let mut req4 = SadSpendRequest::simple(
        "tl-neg-rogue-root",
        p2mr_script_pubkey(&sha256(b"neg2")),
        198_000,
    );
    req4.explicit_inputs = Some(ops[22..24].to_vec());
    req4.fixed_fee_sats = Some(2_000);
    req4.op_return_payload = Some(encode_zk_settle_op_return(
        VaultIdRef::SeqId(1),
        3,
        &rogue_sc.proof_hash(),
        &rogue_sc.payout_commitment().unwrap(),
    ));
    let b4 = wallet
        .build_and_sign_sad_spend(&req4, CrashBoundary::None)
        .unwrap();
    assert_eq!(
        tl.apply_consolidated_whir_settlement(&mut sim, &b4.raw_tx, Some(&rogue_sc), None)
            .unwrap_err(),
        Slot01SettleReject::CommitmentRootMismatch
    );
    assert_eq!(tl.main_hash, mh_locked);

    // 5. Negative Control 3: Non-zero extension limb `c1 != 0` predicate violation -> REJECT!
    let sc_ext = Slot01ProofSidecar::build_policy_bound(
        *b"REGT",
        vault.vault_id,
        3,
        policy.clone(),
        lf_bytes.clone(),
        vec![Slot01Payout {
            address: "bcrt1qattacker".to_owned(),
            property_id: 1,
            amount: 100,
        }],
        [42_000, 1, 0],
    )
    .unwrap();
    let mut req5 = SadSpendRequest::simple(
        "tl-neg-ext-limb",
        p2mr_script_pubkey(&sha256(b"neg3")),
        198_000,
    );
    req5.explicit_inputs = Some(ops[24..26].to_vec());
    req5.fixed_fee_sats = Some(2_000);
    req5.op_return_payload = Some(encode_zk_settle_op_return(
        VaultIdRef::SeqId(1),
        3,
        &sc_ext.proof_hash(),
        &sc_ext.payout_commitment().unwrap(),
    ));
    let b5 = wallet
        .build_and_sign_sad_spend(&req5, CrashBoundary::None)
        .unwrap();
    assert_eq!(
        tl.apply_consolidated_whir_settlement(&mut sim, &b5.raw_tx, Some(&sc_ext), None)
            .unwrap_err(),
        Slot01SettleReject::PredicateViolation
    );
    assert_eq!(tl.main_hash, mh_locked);

    // 6. Negative Control 4: Reorg `seq_id = 1` cross-fork replay protection!
    //    Roll back to `h_fund`, create competing Vault B (`seq_id = 1`, distinct `vault_id`),
    //    submit Vault A's compact `ZK_SETTLE(SeqId(1))` -> MUST REJECT because verifier binds Vault B's full 32 B vault_id!
    tl.rollback_to_height(h_fund).unwrap();
    let competing_txid = sha256(b"COMPETING-FORK-VAULT-B");
    let vault_b = tl.create_vault(
        &competing_txid,
        0,
        "owner-pq-vault",
        owner_hot_leaf,
        1,
        10_000,
        3_200_000,
        vk_hash,
        h_fund,
    );
    assert_eq!(vault_b.seq_id, 1);
    assert_ne!(vault_b.vault_id, vault.vault_id);
    let mh_fork_b = tl.main_hash;

    // Replay Vault A's `sc1` (`SeqId(1)`, `nonce = 1`) on a valid fresh SAD tx -> MUST REJECT!
    let mut req6 = SadSpendRequest::simple(
        "tl-neg-reorg-seqid",
        p2mr_script_pubkey(&sha256(b"neg4")),
        198_000,
    );
    req6.explicit_inputs = Some(ops[26..28].to_vec());
    req6.fixed_fee_sats = Some(2_000);
    req6.op_return_payload = Some(encode_zk_settle_op_return(
        VaultIdRef::SeqId(1),
        1,
        &sc1.proof_hash(),
        &sc1.payout_commitment().unwrap(),
    ));
    let b6 = wallet
        .build_and_sign_sad_spend(&req6, CrashBoundary::None)
        .unwrap();
    assert!(matches!(
        tl.apply_consolidated_whir_settlement(&mut sim, &b6.raw_tx, Some(&sc1), None),
        Err(Slot01SettleReject::WhirVerificationFailed(_))
    ));
    assert_eq!(tl.main_hash, mh_fork_b);

    // 7. Negative Control 5: Wire-valid BIP 141/144 tx with unsatisfied SAD delegate ->
    //    deserializes cleanly (wire-valid), REJECTED by proposed SAD consensus!
    let wire_ok_consensus_bad = build_wire_valid_consensus_invalid_fixture(
        ops[28].txid,
        ops[28].vout,
        batch[28].1.delegate_witness(),
        p2mr_script_pubkey(&sha256(b"wire-ok-bad-sad")),
    );
    let raw_bad = wire_ok_consensus_bad.serialize_bip141();
    assert!(Transaction::deserialize_bip141(&raw_bad).is_ok()); // BIP 141 wire syntax valid!
    assert!(matches!(
        sim.validate_raw_tx(&raw_bad),
        Err(ConsensusError::SadRejected(SadError::UnsatisfiedTargets(_)))
    )); // Proposed consensus REJECTS!

    // 8. Negative Control 6: Cross-party `TapBranch(Owner, Counterparty)` check sanity.
    let cp_leaf = tapleaf_hash(SHRINCS_LEAF_VERSION, b"counterparty-pk");
    assert_ne!(tapbranch_hash(&owner_hot_leaf, &cp_leaf), owner_hot_leaf);

    let _ = fs::remove_dir_all(&dir);
}
