//! Unit & Live 4-Node Regtest E2E Tests for QPVM-SAD-07.

#![forbid(unsafe_code)]

use std::fs;

use qpvm_sad_withholding_da::quorum_da::{
    DaAttestationStatement, QuorumDaCertificate, SimulatedDaCommittee,
};
use qpvm_sad_withholding_da::suite::run_sad07_withholding_comparison;
use qpvm_sad_withholding_da::taproot_carrier::{
    build_tlda_envelope_script, derive_nums_taproot_commit, parse_tlda_envelope_script,
    InBandCompleteBundle, TLDA_KIND_COMPLETE_BUNDLE,
};

#[test]
fn tlda_envelope_and_nums_taproot_commit_roundtrip() {
    let payload = vec![0xABu8; 45_000];
    let tag_hash = [0x42u8; 32];
    let script = build_tlda_envelope_script(TLDA_KIND_COMPLETE_BUNDLE, &tag_hash, &payload);
    let parsed = parse_tlda_envelope_script(&script).expect("parse envelope");
    assert_eq!(parsed.kind, TLDA_KIND_COMPLETE_BUNDLE);
    assert_eq!(parsed.tag_hash, tag_hash);
    assert_eq!(parsed.payload, payload);

    let commit = derive_nums_taproot_commit(script).expect("taproot commit");
    assert_eq!(commit.script_pubkey.len(), 34);
    assert_eq!(commit.script_pubkey[0], 0x51);
    assert_eq!(commit.script_pubkey[1], 0x20);
    assert_eq!(commit.control_block.len(), 33);
    assert!(commit.regtest_bech32m_addr.starts_with("bcrt1p"));

    let b = InBandCompleteBundle {
        proof_bytes: vec![1, 2, 3, 4],
        manifest_bytes: b"{}".to_vec(),
        policy_bytes: b"{\"vk_hash\":\"00\"}".to_vec(),
        lf_bytes: b"[]".to_vec(),
    };
    assert_eq!(InBandCompleteBundle::decode(&b.encode()), Some(b));
}

#[test]
fn pq_3of5_quorum_cert_verify_and_forgery_rejection() {
    let mut comm = SimulatedDaCommittee::new(&[0x77u8; 32], 5, 3, 2);
    let stmt = DaAttestationStatement {
        chain_id: *b"REGT",
        vault_id: [0x11u8; 32],
        nonce: 1,
        proof_hash: [0x22u8; 32],
        raw_payout_commitment: [0x33u8; 32],
        publish_height: 120,
        deadline_height: 122,
        anchor_block_hash: [0x44u8; 32],
        payload_bytes_len: 44_000,
    };
    let cert = comm
        .sign_certificate(stmt.clone(), &[0, 2, 4], None)
        .expect("sign 3-of-5");
    let decoded = QuorumDaCertificate::decode(&cert.encode()).expect("decode cert");
    let signers = decoded
        .verify_against(&comm.config, &stmt)
        .expect("verify 3-of-5");
    assert_eq!(signers, vec![0, 2, 4]);

    // 2-of-5 MUST fail!
    let mut two_only = decoded.clone();
    two_only.signatures.pop();
    assert_eq!(
        two_only.verify_against(&comm.config, &stmt),
        Err("insufficient_da_quorum")
    );

    // 1-bit flipped signature MUST fail!
    let mut tampered = decoded;
    *tampered.signatures[0].shrincs_sig.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        tampered.verify_against(&comm.config, &stmt),
        Err("invalid_da_shrincs_signature")
    );
}

#[test]
fn live_four_node_regtest_scheme_a_vs_scheme_b_withholding_qualification() {
    let tmp = std::env::temp_dir().join(format!("qpvm_sad07_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir tmp");

    let report = run_sad07_withholding_comparison(&tmp)
        .expect("QPVM-SAD-07 live regtest qualification must pass");
    let _ = fs::remove_dir_all(&tmp);

    assert_eq!(report.status, "PASS");
    assert!(report.baseline_withholding_stalled_indefinitely);
    assert!(report.scheme_a_missing_witness_attack_zero_stall);
    assert!(report.scheme_a_std_measured.mempool_standard_accepted);
    assert!(report.scheme_a_zk_measured.mempool_standard_accepted);
    assert_eq!(report.scheme_a_cold_node_d_empty_sidecar_files, 0);
    assert!(report.scheme_a_four_nodes_identical_main_hash);
    assert!(report.scheme_a_four_nodes_identical_chain_head);

    assert!(report.scheme_b_std_measured.mempool_standard_accepted);
    assert!(report.scheme_b_uncertified_0of5_zero_stall);
    assert!(report.scheme_b_insufficient_2of5_zero_stall);
    assert!(report.scheme_b_minority_2of5_offline_survived);
    assert!(report.scheme_b_collusion_stalled_before_rescue);
    assert!(report.scheme_b_collusion_rescued_via_l1_fallback_zero_slash);
    assert_eq!(report.scheme_b_permanent_collusion_slashed_signers, vec![0, 1, 2]);
    assert_eq!(report.scheme_b_permanent_collusion_total_slashed, 150_000);
    assert!(report.scheme_b_late_offchain_leak_ignored_by_cold_node_d);
    assert!(report.scheme_b_post_slash_liveness_restored);
    assert!(report.scheme_b_four_nodes_identical_main_hash);
    assert!(report.scheme_b_four_nodes_identical_chain_head);
    assert!(report.scheme_b_four_nodes_identical_bonds);
}
