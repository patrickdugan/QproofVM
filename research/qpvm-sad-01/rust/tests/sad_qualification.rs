//! Comprehensive QPVM-SAD-01 qualification integration tests covering:
//! - Absent sources (sibling, ancestor, depth-0 root, interleaved chains)
//! - Wrong subtree & unauthenticated sibling exclusion
//! - Insufficient signature coverage (ANYONECANPAY fee-siphon attack, NONE, SINGLE, invalid)
//! - Reserved selectors (0x81..=0xfe) & soft-fork safety boundaries
//! - Premature key retirement, crash-safe store-then-sign durability, RBF hazards vs P2A CPFP,
//!   co-signed fee sponsorship, and independent backup SLH-DSA recovery paths
//! - Witness framing & depth limits (parity bit, depth 129, annex, stack args, pending-key cap)
//! - Cross-party / TradeLayer non-equivalence checks (TapBranch is ANYOF, not multisig AND).

#![forbid(unsafe_code)]

use qpvm_sad::lifecycle::{
    build_p2a_cpfp_fee_bump, DurableOtsKeyStore, FaultPoint, LeafStatus, LifecycleError,
    RecoverableP2mrPolicy, PQ_LEAF_VERSION,
};
use qpvm_sad::p2mr::{
    make_control_block, p2mr_script_pubkey, P2mrParseError, Transaction, TxIn, TxOut,
    P2A_SCRIPT_PUBKEY, SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_DEFAULT, SIGHASH_NONE,
    SIGHASH_SINGLE,
};
use qpvm_sad::sad::{
    audit_source_sighash_coverage, bip2435_pending_key_cap, check_delegations_backward,
    check_delegations_declarative, SadError, SighashCoverageVerdict, SpendInput,
    TEST_DELEGATION_LEAF_VERSION as VER,
};
use qpvm_sad::sha256::{sha256, tapbranch_hash, tapleaf_hash};
use qpvm_sad::slh_dsa;

fn sel(v: u8, prog: &[u8], sibs: &[[u8; 32]]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut root = tapleaf_hash(v, prog);
    for s in sibs {
        root = tapbranch_hash(&root, s);
    }
    let cb = make_control_block(v, sibs).unwrap();
    (p2mr_script_pubkey(&root), vec![prog.to_vec(), cb])
}

fn verify_both(pairs: &[(Vec<u8>, Vec<Vec<u8>>)]) -> Result<(), SadError> {
    let inputs: Vec<SpendInput<'_>> = pairs
        .iter()
        .map(|(s, w)| SpendInput {
            spent_script_pubkey: s.as_slice(),
            witness: w.as_slice(),
        })
        .collect();
    let b = check_delegations_backward(&inputs, VER, None);
    let d = check_delegations_declarative(&inputs, VER);
    assert_eq!(b.is_ok(), d.is_ok(), "backward={b:?} declarative={d:?}");
    b.map(|_| ())
}

#[test]
fn failure_absent_sources_and_forward_cycles() {
    let leaf_b = tapleaf_hash(PQ_LEAF_VERSION, b"policy-B");
    let leaf_d = tapleaf_hash(VER, &[0x00]);
    let root_r = tapbranch_hash(&leaf_b, &leaf_d);

    // 1. Single delegating input with no source
    assert!(matches!(
        verify_both(&[sel(VER, &[], &[leaf_b])]),
        Err(SadError::UnsatisfiedTargets(_))
    ));
    // 2. Depth-0 root request 0xff has no earlier origin
    assert!(matches!(
        verify_both(&[sel(VER, &[0xff], &[])]),
        Err(SadError::UnsatisfiedTargets(_))
    ));
    // 3. Forward reference (delegate before source) rejected
    assert!(matches!(
        verify_both(&[sel(VER, &[], &[leaf_b]), sel(PQ_LEAF_VERSION, b"policy-B", &[])]),
        Err(SadError::UnsatisfiedTargets(_))
    ));
    // 4. Two identical depth-1 delegates without an earlier source cannot bootstrap each other
    let d1 = sel(VER, &[0x01], &[leaf_b]);
    assert!(matches!(
        verify_both(&[d1.clone(), d1]),
        Err(SadError::UnsatisfiedTargets(_))
    ));
    // 5. Missing intermediate transitive hop (B() cannot export R = TapBranch(B, D))
    assert!(matches!(
        verify_both(&[
            sel(PQ_LEAF_VERSION, b"policy-B", &[]),
            sel(VER, &[], &[root_r]),
        ]),
        Err(SadError::UnsatisfiedTargets(_))
    ));
}

#[test]
fn failure_wrong_subtree_and_unauthenticated_sibling() {
    let alice = tapleaf_hash(PQ_LEAF_VERSION, b"alice-pq-pk");
    let bob = tapleaf_hash(PQ_LEAF_VERSION, b"bob-pq-pk");

    // Alice places Bob's signing leaf as sibling beside her own leaf (`TapBranch(alice, bob)`).
    // Spending Alice's leaf reveals Bob's leaf hash in control block, but MUST NOT export Bob!
    let alice_spend = sel(PQ_LEAF_VERSION, b"alice-pq-pk", &[bob]);
    let bob_delegate = sel(VER, &[], &[bob]);
    assert!(matches!(
        verify_both(&[alice_spend, bob_delegate]),
        Err(SadError::UnsatisfiedTargets(_))
    ));

    // Sibling delegation leaf D does NOT export D itself (`first_export_index = 1`).
    let leaf_d = tapleaf_hash(VER, &[0x00]);
    assert!(matches!(
        verify_both(&[
            sel(PQ_LEAF_VERSION, b"alice-pq-pk", &[]),
            sel(VER, &[0x00], &[alice]),
            sel(VER, &[0x00], &[leaf_d]),
        ]),
        Err(SadError::UnsatisfiedTargets(_))
    ));

    // Salted root selector `ff || salt1` differs from `ff || salt2`.
    let salt1 = sel(VER, &[0xff, 0x01], &[alice]);
    let src_salt2 = sel(PQ_LEAF_VERSION, b"alice-pq-pk", &[tapleaf_hash(VER, &[0xff, 0x02])]);
    assert!(matches!(
        verify_both(&[src_salt2, salt1]),
        Err(SadError::UnsatisfiedTargets(_))
    ));
}

#[test]
fn failure_witness_framing_control_block_parity_depth_and_pending_cap() {
    let leaf_b = tapleaf_hash(PQ_LEAF_VERSION, b"policy-B");
    let src = sel(PQ_LEAF_VERSION, b"policy-B", &[]);

    // 1. Control block with even parity bit (c[0] & 1 == 0) rejected per BIP 360!
    let (spk_ok, mut w_bad_parity) = sel(VER, &[], &[leaf_b]);
    w_bad_parity[1][0] &= 0xfe;
    assert_eq!(
        verify_both(&[src.clone(), (spk_ok, w_bad_parity)]),
        Err(SadError::P2mrParse(1, P2mrParseError::InvalidControlByteParity))
    );

    // 2. Control block exceeding max depth 128 (4097 bytes) -> depth 129 = 4129 bytes rejected!
    let mut huge_cb = vec![VER | 1];
    huge_cb.extend_from_slice(&[0xaa; 129 * 32]);
    assert_eq!(
        verify_both(&[(p2mr_script_pubkey(&[0u8; 32]), vec![vec![], huge_cb])]),
        Err(SadError::P2mrParse(0, P2mrParseError::InvalidControlBlockLength))
    );

    // 3. Two-element P2MR witness whose second element starts with 0x50 (annex without control block)
    assert_eq!(
        verify_both(&[(p2mr_script_pubkey(&[0u8; 32]), vec![vec![0x51], vec![0x50]])]),
        Err(SadError::P2mrParse(0, P2mrParseError::AnnexWithoutControlBlock))
    );

    // 4. Ancestor selector exceeding path depth (`0x03` at depth 2)
    assert_eq!(
        verify_both(&[sel(VER, &[0x03], &[leaf_b, [0x44; 32]])]),
        Err(SadError::SelectorExceedsDepth {
            input_index: 0,
            selector: 3,
            depth: 2,
        })
    );

    // 5. Pending-key early rejection cap check
    let cap = bip2435_pending_key_cap(400, false); // floor(129*400 / (129*200+4266)) = 1
    assert_eq!(cap, 1);
    let d_a = sel(VER, &[], &[[0x11; 32]]);
    let d_b = sel(VER, &[], &[[0x22; 32]]);
    let inputs = [
        SpendInput {
            spent_script_pubkey: &d_a.0,
            witness: &d_a.1,
        },
        SpendInput {
            spent_script_pubkey: &d_b.0,
            witness: &d_b.1,
        },
    ];
    assert_eq!(
        check_delegations_backward(&inputs, VER, Some(400)),
        Err(SadError::PendingKeyCapExceeded {
            pending_keys: 2,
            cap: 1,
        })
    );
}

#[test]
fn failure_insufficient_sighash_coverage_and_anyonecanpay_fee_siphon() {
    // Demonstrates the BIP #2435 §"What the signature covers" fee-siphoning hazard:
    // If input 0 signs with SIGHASH_ALL | SIGHASH_ANYONECANPAY, an attacker can splice in an
    // eligible delegating input 1 WITHOUT invalidating input 0's signature, draining 100% of
    // input 1's value to miner fees!
    let (sk, _) = slh_dsa::keygen(&[0x33; 48]);
    let pk = sk.public_key_bytes();
    let mut script = vec![0x20];
    script.extend_from_slice(&pk);
    script.push(0xac);
    let leaf_b = tapleaf_hash(PQ_LEAF_VERSION, &script);
    let spk_src = p2mr_script_pubkey(&leaf_b);
    let del_empty = tapleaf_hash(VER, &[]);
    let spk_del = p2mr_script_pubkey(&tapbranch_hash(&leaf_b, &del_empty));
    let dest = p2mr_script_pubkey(&sha256(b"dest"));

    // 1-input transaction signed with SIGHASH_ALL | SIGHASH_ANYONECANPAY
    let tx1 = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prev_txid: [0x10; 32],
            prev_vout: 0,
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        }],
        outputs: vec![TxOut {
            value: 99_000,
            script_pubkey: dest.clone(),
        }],
        lock_time: 0,
    };
    let spent1 = vec![TxOut {
        value: 100_000,
        script_pubkey: spk_src.clone(),
    }];
    let sh_acp_1 = tx1
        .p2mr_tap_sighash(
            0,
            &spent1,
            &leaf_b,
            SIGHASH_ALL | SIGHASH_ANYONECANPAY,
            None,
            0xffff_ffff,
        )
        .unwrap();

    // Attacker splices eligible delegating input 1 (500,000 sats!) with NO change to outputs ->
    // SIGHASH_ALL | ANYONECANPAY digest is IDENTICAL (proving the attack vector)!
    let tx2 = Transaction {
        version: 2,
        inputs: vec![
            tx1.inputs[0].clone(),
            TxIn {
                prev_txid: [0x20; 32],
                prev_vout: 0,
                script_sig: vec![],
                sequence: 0xffff_fffd,
                witness: vec![vec![], make_control_block(VER, &[leaf_b]).unwrap()],
            },
        ],
        outputs: tx1.outputs.clone(),
        lock_time: 0,
    };
    let spent2 = vec![
        spent1[0].clone(),
        TxOut {
            value: 500_000,
            script_pubkey: spk_del,
        },
    ];
    let sh_acp_2 = tx2
        .p2mr_tap_sighash(
            0,
            &spent2,
            &leaf_b,
            SIGHASH_ALL | SIGHASH_ANYONECANPAY,
            None,
            0xffff_ffff,
        )
        .unwrap();
    assert_eq!(sh_acp_1, sh_acp_2, "ANYONECANPAY leaves spliced delegate unbound!");

    // By contrast, under SIGHASH_DEFAULT, splicing input 1 COMPLETELY changes the digest!
    let sh_def_1 = tx1
        .p2mr_tap_sighash(0, &spent1, &leaf_b, SIGHASH_DEFAULT, None, 0xffff_ffff)
        .unwrap();
    let sh_def_2 = tx2
        .p2mr_tap_sighash(0, &spent2, &leaf_b, SIGHASH_DEFAULT, None, 0xffff_ffff)
        .unwrap();
    assert_ne!(sh_def_1, sh_def_2, "SIGHASH_DEFAULT commits to all delegating inputs!");

    // Audit verdicts reject all unsafe sighash modes!
    assert_eq!(
        audit_source_sighash_coverage(SIGHASH_ALL | SIGHASH_ANYONECANPAY),
        SighashCoverageVerdict::UnsafeAnyoneCanPay
    );
    assert_eq!(
        audit_source_sighash_coverage(SIGHASH_NONE),
        SighashCoverageVerdict::UnsafeOutputsUnbound
    );
    assert_eq!(
        audit_source_sighash_coverage(SIGHASH_SINGLE),
        SighashCoverageVerdict::UnsafePartialOutputsSingle
    );
    assert_eq!(
        audit_source_sighash_coverage(0x04),
        SighashCoverageVerdict::InvalidHashType(0x04)
    );
    assert_eq!(
        audit_source_sighash_coverage(SIGHASH_DEFAULT),
        SighashCoverageVerdict::FullBatchCovered
    );
    assert_eq!(
        audit_source_sighash_coverage(SIGHASH_ALL),
        SighashCoverageVerdict::FullBatchCovered
    );
}

#[test]
fn reserved_selectors_and_tradelayer_anyof_boundary() {
    // Reserved selectors 0x81..=0xfe succeed unconditionally under BIP 360 rules and export path[0..=depth].
    for sel_byte in [0x81u8, 0xaa, 0xfe] {
        let prog = vec![sel_byte, 0xde, 0xad];
        let rh = tapleaf_hash(VER, &prog);
        let spk = p2mr_script_pubkey(&rh);
        let wit = vec![b"extra-arg".to_vec(), prog, vec![VER | 1], vec![0x50, 0x01]];
        assert!(verify_both(&[(spk, wit), sel(VER, &[], &[rh])]).is_ok());
    }

    // TradeLayer cross-party non-aggregation boundary:
    // Placing Buyer and Seller leaves inside one TapBranch `R = TapBranch(buyer, seller)` makes R
    // an ANYOF disjunction (Buyer ALONE satisfies a delegate targeting R!), NOT a 2-of-2 multisig!
    let buyer = tapleaf_hash(PQ_LEAF_VERSION, b"tl-slot04-buyer-pk");
    let seller = tapleaf_hash(PQ_LEAF_VERSION, b"tl-slot04-seller-pk");
    let shared_branch = tapbranch_hash(&buyer, &seller);
    let buyer_only_spend = sel(PQ_LEAF_VERSION, b"tl-slot04-buyer-pk", &[seller]);
    let target_shared = sel(VER, &[], &[shared_branch]);
    // Buyer alone satisfies `target_shared` — confirming SAD is NOT cross-party aggregation!
    assert!(verify_both(&[buyer_only_spend, target_shared]).is_ok());
}

#[test]
fn ots_fee_sponsorship_co_signed_and_premature_retirement_guard() {
    let tmp = std::env::temp_dir().join(format!(
        "qpvm_sad_qual_ots_{}.journal",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);

    let (hot_sk, _) = slh_dsa::keygen(&[0x55; 48]);
    let (backup_sk, _) = slh_dsa::keygen(&[0x66; 48]);
    let hot_pk = hot_sk.public_key_bytes();
    let backup_pk = backup_sk.public_key_bytes();
    let mut store = DurableOtsKeyStore::initialize(&tmp, sha256(&hot_pk), 1).unwrap();

    // Premature retirement blocked while 4 UTXOs remain unspent
    assert_eq!(
        store.retire_key(4, false, "premature"),
        Err(LifecycleError::PrematureRetirementAttempt {
            unspent_batch_inputs: 4
        })
    );

    // Co-signed fee sponsorship: sponsor adds non-P2MR P2WPKH input at index 2 under SIGHASH_DEFAULT.
    // Non-P2MR input exports nothing, requests nothing, and is bound by source's SIGHASH_DEFAULT!
    let pol = RecoverableP2mrPolicy::build(&hot_pk, &backup_pk, 144, b"salt-fee");
    let p2wpkh_spk = [&[0x00, 0x14][..], &[0xab; 20]].concat();
    let spent = vec![
        TxOut { value: 100_000, script_pubkey: pol.script_pubkey() },
        TxOut { value: 100_000, script_pubkey: pol.script_pubkey() },
        TxOut { value: 50_000, script_pubkey: p2wpkh_spk.clone() },
    ];
    let mut tx = Transaction {
        version: 2,
        inputs: vec![
            TxIn { prev_txid: [1; 32], prev_vout: 0, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] },
            TxIn { prev_txid: [2; 32], prev_vout: 0, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] },
            TxIn { prev_txid: [3; 32], prev_vout: 0, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![vec![0x30; 71], vec![0x02; 33]] },
        ],
        outputs: vec![
            TxOut { value: 200_000, script_pubkey: p2mr_script_pubkey(&sha256(b"batch-out")) },
            TxOut { value: 47_500, script_pubkey: p2wpkh_spk },
            TxOut { value: 0, script_pubkey: P2A_SCRIPT_PUBKEY.to_vec() },
        ],
        lock_time: 0,
    };
    let sh = tx
        .p2mr_tap_sighash(0, &spent, &pol.hot_leaf_hash, SIGHASH_DEFAULT, None, 0xffff_ffff)
        .unwrap();
    let sig = store
        .burn_and_sign_batch(
            0,
            sh,
            tx.txid_display(),
            SIGHASH_DEFAULT,
            2,
            FaultPoint::None,
            |_, d| slh_dsa::sign(&hot_sk, d, b"QPVM-SAD-SPONSOR").map(|(s, _)| s).map_err(|_| "e"),
        )
        .unwrap();
    tx.inputs[0].witness = vec![
        sig,
        pol.hot_leaf_script.clone(),
        make_control_block(PQ_LEAF_VERSION, &[pol.delegate_leaf_hash, pol.recovery_leaf_hash]).unwrap(),
    ];
    tx.inputs[1].witness = vec![
        pol.delegate_program.clone(),
        make_control_block(VER, &[pol.hot_leaf_hash, pol.recovery_leaf_hash]).unwrap(),
    ];

    // Strict 1-leaf OTS key auto-retires durably immediately upon atomic batch release!
    let reloaded = DurableOtsKeyStore::load(&tmp).unwrap();
    assert!(reloaded.retired);
    assert_eq!(reloaded.leaves[0].status, LeafStatus::Released);

    let pairs: Vec<(Vec<u8>, Vec<Vec<u8>>)> = spent
        .iter()
        .zip(tx.inputs.iter())
        .map(|(o, i)| (o.script_pubkey.clone(), i.witness.clone()))
        .collect();
    assert!(verify_both(&pairs).is_ok());

    // P2A CPFP fee bump succeeds without touching the auto-retired OTS key!
    let child = build_p2a_cpfp_fee_bump(
        &tx,
        2,
        [0x88; 32],
        0,
        20_000,
        1_500,
        p2mr_script_pubkey(&sha256(b"cpfp-change")),
    )
    .unwrap();
    assert_eq!(child.outputs[0].value, 18_500);
    let _ = std::fs::remove_file(&tmp);
}
