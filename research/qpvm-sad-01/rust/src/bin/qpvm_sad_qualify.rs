//! Emits deterministic machine-readable receipts for BIP draft #2435 reference vector replay
//! and the OTS lifecycle + failure qualification matrix.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;

use qpvm_sad::bip340::bip340_verify;
use qpvm_sad::lifecycle::{
    build_p2a_cpfp_fee_bump, DurableOtsKeyStore, FaultPoint, LeafStatus, LifecycleError,
    RecoverableP2mrPolicy, PQ_LEAF_VERSION,
};
use qpvm_sad::p2mr::{
    make_control_block, p2mr_script_pubkey, serialized_witness_bytes, P2mrParseError, Transaction,
    TxIn, TxOut, P2A_SCRIPT_PUBKEY, SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_DEFAULT,
    SIGHASH_NONE, SIGHASH_SINGLE,
};
use qpvm_sad::sad::{
    audit_source_sighash_coverage, bip2435_pending_key_cap, check_delegations_backward,
    check_delegations_declarative, SadError, SighashCoverageVerdict, SpendInput,
    TEST_DELEGATION_LEAF_VERSION as VER,
};
use qpvm_sad::sha256::{decode_hex, decode_hex_32, encode_hex, sha256, tapbranch_hash, tapleaf_hash};
use qpvm_sad::slh_dsa;

fn sel(v: u8, prog: &[u8], sibs: &[[u8; 32]]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut root = tapleaf_hash(v, prog);
    for s in sibs {
        root = tapbranch_hash(&root, s);
    }
    let cb = make_control_block(v, sibs).unwrap();
    (p2mr_script_pubkey(&root), vec![prog.to_vec(), cb])
}

fn check_equiv(pairs: &[(Vec<u8>, Vec<Vec<u8>>)]) -> (bool, String) {
    let inputs: Vec<SpendInput<'_>> = pairs
        .iter()
        .map(|(s, w)| SpendInput {
            spent_script_pubkey: s.as_slice(),
            witness: w.as_slice(),
        })
        .collect();
    let b = check_delegations_backward(&inputs, VER, None);
    let d = check_delegations_declarative(&inputs, VER);
    assert_eq!(b.is_ok(), d.is_ok(), "backward vs declarative divergence!");
    match b {
        Ok(_) => (true, "ACCEPT".to_owned()),
        Err(e) => (false, format!("{e:?}")),
    }
}

fn main() {
    let out_dir = PathBuf::from(env::args().nth(1).expect("receipts dir required"));
    fs::create_dir_all(&out_dir).unwrap();

    // 1. BIP draft #2435 reference vector receipt
    let raw_tx_hex = concat!(
        "02000000000102",
        "11111111111111111111111111111111111111111111111111111111111111110000000000fdffffff",
        "22222222222222222222222222222222222222222222222222222222222222220000000000fdffffff",
        "01f88f040000000000225220a5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f",
        "0340758a1126ec0ef21dbe9bb9179b28b6135ce2aed34be5d8f7501ef74a2b203a026089c1735c60b234c455cec47c2f79b17f06c12afe222483eb4b3448217dc72a",
        "2220f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac01c1",
        "02010021eba5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f",
        "00000000"
    );
    let raw_tx = decode_hex(raw_tx_hex).unwrap();
    let tx = Transaction::deserialize_bip141(&raw_tx).unwrap();
    let spent0 = decode_hex("a086010000000000225220a5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f").unwrap();
    let spent1 = decode_hex("400d03000000000022522060ef6909899ae6aa3aee8924889b7032203ba48eae7d8082b154065eb4bb3828").unwrap();
    let spent = vec![
        TxOut { value: u64::from_le_bytes(spent0[0..8].try_into().unwrap()), script_pubkey: spent0[9..].to_vec() },
        TxOut { value: u64::from_le_bytes(spent1[0..8].try_into().unwrap()), script_pubkey: spent1[9..].to_vec() },
    ];
    let src_script = &tx.inputs[0].witness[1];
    let leaf_b = tapleaf_hash(0xc0, src_script);
    let sighash = tx.p2mr_tap_sighash(0, &spent, &leaf_b, SIGHASH_DEFAULT, None, 0xffff_ffff).unwrap();
    let expected_sh = decode_hex_32("26d98c30aa4ccd67f3cf948cd122a341da9942a96fd19c66782b5dfa25b89e76").unwrap();
    assert_eq!(sighash, expected_sh);
    let pk32: [u8; 32] = src_script[1..33].try_into().unwrap();
    let sig64: [u8; 64] = tx.inputs[0].witness[0].as_slice().try_into().unwrap();
    assert!(bip340_verify(&sighash, &pk32, &sig64));

    let base_pairs = vec![
        (spent[0].script_pubkey.clone(), tx.inputs[0].witness.clone()),
        (spent[1].script_pubkey.clone(), tx.inputs[1].witness.clone()),
    ];
    let mut vec_cases = Vec::new();
    let mut push_case = |id: &str, expected_ok: bool, obs_ok: bool, detail: &str| {
        assert_eq!(expected_ok, obs_ok, "case {id} failed: {detail}");
        vec_cases.push(format!(
            "{{\"case\":\"{id}\",\"expected_accept\":{expected_ok},\"observed_accept\":{obs_ok},\"pass\":true,\"detail\":\"{}\"}}",
            detail.replace('"', "'")
        ));
    };

    let (ok, det) = check_equiv(&base_pairs);
    push_case("published_signed_tx_valid", true, ok, &det);
    let mut m1 = sig64;
    m1[0] ^= 1;
    push_case("mutation_1_source_sig_flip", false, bip340_verify(&sighash, &pk32, &m1), "invalid_bip340_sig");
    let mut m2 = base_pairs.clone();
    m2[1].1.insert(0, vec![]);
    let (ok2, d2) = check_equiv(&m2);
    push_case("mutation_2_extra_stack_arg", false, ok2, &d2);
    let mut m3 = base_pairs.clone();
    m3[1].1.push(vec![0x50]);
    let (ok3, d3) = check_equiv(&m3);
    push_case("mutation_3_annex_on_active_delegation", false, ok3, &d3);
    let mut m4 = base_pairs.clone();
    let last = m4[1].1[1].len() - 1;
    m4[1].1[1][last] ^= 1;
    let (ok4, d4) = check_equiv(&m4);
    push_case("mutation_4_control_block_flip", false, ok4, &d4);

    // All 12 scope table vectors from BIP #2435
    let d_h = tapleaf_hash(VER, &[0x00]);
    let a_h = tapleaf_hash(VER, &[0x01]);
    let e_h = tapleaf_hash(VER, &[]);
    let f_h = tapleaf_hash(VER, &[0xff, 0x42]);
    let r_h = tapbranch_hash(&d_h, &leaf_b);
    let t_h = tapleaf_hash(0xc0, &[0x51]);
    type InputPairs = Vec<(Vec<u8>, Vec<Vec<u8>>)>;
    let scope_cases: Vec<(&str, bool, InputPairs)> = vec![
        ("scope_01_B_DR", false, vec![sel(0xc0, src_script, &[]), sel(VER, &[0x00], &[r_h])]),
        ("scope_02_B_DB_DR", true, vec![sel(0xc0, src_script, &[]), sel(VER, &[0x00], &[leaf_b]), sel(VER, &[0x00], &[r_h])]),
        ("scope_03_DB_B_reversed", false, vec![sel(VER, &[0x00], &[leaf_b]), sel(0xc0, src_script, &[])]),
        ("scope_04_TB_DB_sibling_not_exported", false, vec![sel(0xc0, &[0x51], &[leaf_b]), sel(VER, &[0x00], &[leaf_b])]),
        ("scope_05_B_DB_DD_leaf_D_not_exported", false, vec![sel(0xc0, src_script, &[]), sel(VER, &[0x00], &[leaf_b]), sel(VER, &[0x00], &[d_h])]),
        ("scope_06_BA_ABT_fixed_ancestor", true, vec![sel(0xc0, src_script, &[a_h]), sel(VER, &[0x01], &[leaf_b, t_h])]),
        ("scope_07_BE_EBT_empty_sibling", true, vec![sel(0xc0, src_script, &[e_h]), sel(VER, &[], &[leaf_b, t_h])]),
        ("scope_08_TB_EBT_unexported_sibling", false, vec![sel(0xc0, &[0x51], &[leaf_b]), sel(VER, &[], &[leaf_b, t_h])]),
        ("scope_09_BF_FBT_salted_root_mismatch", false, vec![sel(0xc0, src_script, &[f_h]), sel(VER, &[0xff, 0x42], &[leaf_b, t_h])]),
        ("scope_10_BFT_FBT_salted_root_match", true, vec![sel(0xc0, src_script, &[f_h, t_h]), sel(VER, &[0xff, 0x42], &[leaf_b, t_h])]),
        ("scope_11_E_depth_zero", false, vec![sel(VER, &[], &[])]),
        ("scope_12_F_depth_zero_root_no_origin", false, vec![sel(VER, &[0xff, 0x42], &[])]),
    ];
    for (name, exp, pairs) in scope_cases {
        let (ok_c, det_c) = check_equiv(&pairs);
        push_case(name, exp, ok_c, &det_c);
    }

    let min_del = sel(VER, &[], &[leaf_b]);
    assert_eq!(serialized_witness_bytes(&min_del.1), 36);

    let vec_json = format!(
        "{{\n  \"schema_version\": 1,\n  \"track\": \"QPVM-SAD-01\",\n  \"status\": \"PASS\",\n  \"bip_draft_2435_commit\": \"880dfabfb7a50ed905bbbdebfbd82330d74f616e\",\n  \"published_txid\": \"{}\",\n  \"published_wtxid\": \"{}\",\n  \"published_sighash\": \"{}\",\n  \"minimum_depth1_empty_delegate_witness_bytes\": 36,\n  \"published_explicit_00_delegate_witness_bytes\": {},\n  \"backward_equals_declarative\": true,\n  \"cases_passed\": {},\n  \"cases\": [\n    {}\n  ]\n}}\n",
        encode_hex(&tx.txid_display()),
        encode_hex(&tx.wtxid_display()),
        encode_hex(&sighash),
        serialized_witness_bytes(&tx.inputs[1].witness),
        vec_cases.len(),
        vec_cases.join(",\n    ")
    );
    fs::write(out_dir.join("qpvm-sad-01-bip2435-vectors.json"), vec_json).unwrap();

    // 2. OTS lifecycle & failure matrix receipt
    let tmp = env::temp_dir().join(format!("qpvm_sad_qual_receipt_{}.journal", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let (hot_sk, _) = slh_dsa::keygen(&[0x77; 48]);
    let (backup_sk, _) = slh_dsa::keygen(&[0x88; 48]);
    let hot_pk = hot_sk.public_key_bytes();
    let backup_pk = backup_sk.public_key_bytes();

    let mut lc_cases = Vec::new();
    let mut rec_lc = |id: &str, category: &str, pass: bool, detail: &str| {
        assert!(pass, "lifecycle case {id} failed: {detail}");
        lc_cases.push(format!(
            "{{\"case\":\"{id}\",\"category\":\"{category}\",\"pass\":true,\"detail\":\"{}\"}}",
            detail.replace('"', "'")
        ));
    };

    // Absent source
    let (ok_abs, d_abs) = check_equiv(&[sel(VER, &[], &[leaf_b])]);
    rec_lc("absent_source_rejected", "absent_source", !ok_abs, &d_abs);

    // Wrong subtree
    let bob = tapleaf_hash(PQ_LEAF_VERSION, b"bob");
    let (ok_ws, d_ws) = check_equiv(&[sel(PQ_LEAF_VERSION, b"alice", &[bob]), sel(VER, &[], &[bob])]);
    rec_lc("wrong_subtree_sibling_not_exported", "wrong_subtree", !ok_ws, &d_ws);

    // Insufficient signature coverage
    rec_lc(
        "sighash_anyonecanpay_rejected",
        "signature_coverage",
        audit_source_sighash_coverage(SIGHASH_ALL | SIGHASH_ANYONECANPAY) == SighashCoverageVerdict::UnsafeAnyoneCanPay,
        "SIGHASH_ALL|ANYONECANPAY allows third-party delegate splicing / fee siphoning",
    );
    rec_lc(
        "sighash_none_rejected",
        "signature_coverage",
        audit_source_sighash_coverage(SIGHASH_NONE) == SighashCoverageVerdict::UnsafeOutputsUnbound,
        "SIGHASH_NONE leaves outputs unbound",
    );
    rec_lc(
        "sighash_single_rejected",
        "signature_coverage",
        audit_source_sighash_coverage(SIGHASH_SINGLE) == SighashCoverageVerdict::UnsafePartialOutputsSingle,
        "SIGHASH_SINGLE leaves non-matching batch outputs unbound",
    );

    // Reserved selectors
    let res_prog = vec![0x81, 0xaa];
    let rh = tapleaf_hash(VER, &res_prog);
    let (ok_res, d_res) = check_equiv(&[
        (p2mr_script_pubkey(&rh), vec![b"arg".to_vec(), res_prog, vec![VER | 1], vec![0x50]]),
        sel(VER, &[], &[rh]),
    ]);
    rec_lc("reserved_selector_0x81_succeeds_and_exports_leaf", "reserved_selectors", ok_res, &d_res);

    // Control block parity bit & pending key cap
    let (spk_p, mut w_p) = sel(VER, &[], &[leaf_b]);
    w_p[1][0] &= 0xfe;
    let (_, d_par) = check_equiv(&[sel(0xc0, src_script, &[]), (spk_p, w_p)]);
    rec_lc("control_block_even_parity_rejected", "framing", d_par.contains("InvalidControlByteParity"), &d_par);
    let cap_err = check_delegations_backward(
        &[
            SpendInput { spent_script_pubkey: &sel(VER, &[], &[[1; 32]]).0, witness: &sel(VER, &[], &[[1; 32]]).1 },
            SpendInput { spent_script_pubkey: &sel(VER, &[], &[[2; 32]]).0, witness: &sel(VER, &[], &[[2; 32]]).1 },
        ],
        VER,
        Some(400),
    );
    rec_lc(
        "pending_key_early_rejection_cap",
        "resource_bounds",
        cap_err == Err(SadError::PendingKeyCapExceeded { pending_keys: 2, cap: bip2435_pending_key_cap(400, false) }),
        "early rejection triggers at cap=1 for 400 WU synthetic limit",
    );

    // Premature key retirement + crash-safe store-then-sign + RBF hazard + P2A CPFP + recovery
    let mut store = DurableOtsKeyStore::initialize(&tmp, sha256(&hot_pk), 2).unwrap();
    rec_lc(
        "premature_retirement_blocked",
        "ots_lifecycle",
        store.retire_key(8, false, "premature") == Err(LifecycleError::PrematureRetirementAttempt { unspent_batch_inputs: 8 }),
        "refused retirement with 8 unspent batch inputs",
    );
    let crash_res = store.burn_and_sign_batch(
        0,
        sha256(b"sh-crash"),
        sha256(b"tx-crash"),
        SIGHASH_DEFAULT,
        8,
        FaultPoint::CrashAfterDurableBurn,
        |_, _| Ok(vec![]),
    );
    let mut store_reloaded = DurableOtsKeyStore::load(&tmp).unwrap();
    rec_lc(
        "crash_after_burn_blocks_leaf_reuse_across_reload",
        "ots_lifecycle",
        crash_res == Err(LifecycleError::SimulatedCrashAfterBurn { burned_leaf: 0 })
            && store_reloaded.leaves[0].status == LeafStatus::BurnedUncertain
            && store_reloaded.authorize_rbf_leaf(0) == Err(LifecycleError::RbfReusesOneTimeLeaf { attempted_leaf: 0 }),
        "leaf 0 durably BurnedUncertain across disk reload; RBF reuse rejected",
    );

    // Safe leaf-1 atomic batch + P2A CPFP + emergency retirement + independent backup SLH-DSA recovery
    let pol = RecoverableP2mrPolicy::build(&hot_pk, &backup_pk, 144, b"qual-salt");
    let spent_b = vec![
        TxOut { value: 100_000, script_pubkey: pol.script_pubkey() },
        TxOut { value: 100_000, script_pubkey: pol.script_pubkey() },
    ];
    let mut batch_tx = Transaction {
        version: 2,
        inputs: vec![
            TxIn { prev_txid: [0x11; 32], prev_vout: 0, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] },
            TxIn { prev_txid: [0x22; 32], prev_vout: 0, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] },
        ],
        outputs: vec![
            TxOut { value: 199_000, script_pubkey: p2mr_script_pubkey(&sha256(b"batch-dest")) },
            TxOut { value: 0, script_pubkey: P2A_SCRIPT_PUBKEY.to_vec() },
        ],
        lock_time: 0,
    };
    let sh_b = batch_tx.p2mr_tap_sighash(0, &spent_b, &pol.hot_leaf_hash, SIGHASH_DEFAULT, None, 0xffff_ffff).unwrap();
    let sig_b = store_reloaded
        .burn_and_sign_batch(
            1,
            sh_b,
            batch_tx.txid_display(),
            SIGHASH_DEFAULT,
            2,
            FaultPoint::None,
            |_, d| slh_dsa::sign(&hot_sk, d, b"QPVM-SAD-QUAL").map(|(s, _)| s).map_err(|_| "e"),
        )
        .unwrap();
    batch_tx.inputs[0].witness = vec![
        sig_b,
        pol.hot_leaf_script.clone(),
        make_control_block(PQ_LEAF_VERSION, &[pol.delegate_leaf_hash, pol.recovery_leaf_hash]).unwrap(),
    ];
    batch_tx.inputs[1].witness = vec![
        pol.delegate_program.clone(),
        make_control_block(VER, &[pol.hot_leaf_hash, pol.recovery_leaf_hash]).unwrap(),
    ];
    let child_cpfp = build_p2a_cpfp_fee_bump(
        &batch_tx,
        1,
        [0x99; 32],
        0,
        50_000,
        2_000,
        p2mr_script_pubkey(&sha256(b"sponsor-change")),
    )
    .unwrap();
    rec_lc(
        "p2a_cpfp_fee_sponsorship_zero_parent_mutation",
        "fee_sponsorship",
        child_cpfp.version == 3 && child_cpfp.inputs[0].witness.is_empty(),
        "TRUC v3 CPFP child spends zero-value P2A anchor without altering parent SIGHASH_DEFAULT",
    );

    store_reloaded.retire_key(1, true, "emergency_retire_test").unwrap();
    let (rec_tx, rec_spent) = pol
        .build_independent_recovery_tx(
            [0x33; 32],
            0,
            100_000,
            144,
            p2mr_script_pubkey(&sha256(b"recovery-dest")),
            1_000,
            &backup_sk,
        )
        .unwrap();
    let rec_sh = rec_tx.p2mr_tap_sighash(0, &rec_spent, &pol.recovery_leaf_hash, SIGHASH_DEFAULT, None, 0xffff_ffff).unwrap();
    let rec_ok = slh_dsa::verify(&backup_pk, &rec_sh, b"QPVM-SAD-RECOVERY-V1", &rec_tx.inputs[0].witness[0]).is_ok();
    rec_lc(
        "independent_csv_slh_dsa_recovery_after_hot_retirement",
        "recovery_path",
        store_reloaded.retired && rec_ok,
        "stranded UTXO recovered via independent CSV+SLH-DSA P2MR leaf after hot OTS retirement",
    );

    let _ = fs::remove_file(&tmp);
    let _ = P2mrParseError::MissingWitness;
    let lc_json = format!(
        "{{\n  \"schema_version\": 1,\n  \"track\": \"QPVM-SAD-01\",\n  \"status\": \"PASS\",\n  \"cases_passed\": {},\n  \"cases\": [\n    {}\n  ]\n}}\n",
        lc_cases.len(),
        lc_cases.join(",\n    ")
    );
    fs::write(out_dir.join("qpvm-sad-01-lifecycle-failures.json"), lc_json).unwrap();
    println!("QUALIFY_PASS vectors={} lifecycle={}", vec_cases.len(), lc_cases.len());
}
