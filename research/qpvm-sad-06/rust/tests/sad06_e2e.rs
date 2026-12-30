//! End-to-End Integration & Unit Tests for QPVM-SAD-06 Deterministic Proof Availability.

#![forbid(unsafe_code)]

use std::fs;

use qpvm_sad_deterministic_da::suite::run_sad06_deterministic_availability_qualification;
use qpvm_sad_deterministic_da::window::compute_windowed_commitment;

#[test]
fn windowed_commitment_is_collision_sensitive_to_every_window_field() {
    let anchor_a = [0x11u8; 32];
    let anchor_b = [0x22u8; 32];
    let raw_pc_a = [0x33u8; 32];
    let raw_pc_b = [0x44u8; 32];

    let base = compute_windowed_commitment(120, 122, &anchor_a, &raw_pc_a);
    let diff_publish = compute_windowed_commitment(121, 122, &anchor_a, &raw_pc_a);
    let diff_deadline = compute_windowed_commitment(120, 123, &anchor_a, &raw_pc_a);
    let diff_anchor = compute_windowed_commitment(120, 122, &anchor_b, &raw_pc_a);
    let diff_payout = compute_windowed_commitment(120, 122, &anchor_a, &raw_pc_b);

    assert_ne!(base, diff_publish);
    assert_ne!(base, diff_deadline);
    assert_ne!(base, diff_anchor);
    assert_ne!(base, diff_payout);
    assert_eq!(base, compute_windowed_commitment(120, 122, &anchor_a, &raw_pc_a));
}

#[test]
fn live_four_node_regtest_deterministic_availability_converges_main_hash_and_head() {
    let tmp = std::env::temp_dir().join(format!("qpvm_sad06_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir tmp");

    let report = run_sad06_deterministic_availability_qualification(&tmp)
        .expect("QPVM-SAD-06 4-node regtest qualification must pass");
    let _ = fs::remove_dir_all(&tmp);

    assert_eq!(report.status, "PASS");
    assert_eq!(report.s2_node_b_rollbacks_needed, 0);
    assert_eq!(report.s3_node_c_rollbacks_needed, 0);
    assert!(report.s2_node_b_exact_main_hash_and_head_after_delivery);
    assert!(report.s3_node_c_exact_main_hash_and_head_after_heal);
    assert!(report.s4_retry_attempt2_stalled_node_b_then_settled);
    assert!(report.s4_zk_vault2_nonce2_reused_pinned_root);
    assert_eq!(report.s4_sad_leaf_retry, report.s4_sad_leaf_expired + 1);
    assert!(report.s5_node_b_auto_reorged_off_fork_a_without_fork_a_sidecar);
    assert!(report.s5_vault3b_settled_after_reorg);
    assert!(report.s5_sad_fork_a_leaf_preserved_signed_after_reorg);
    assert!(report.four_nodes_identical_main_hash);
    assert!(
        report.four_nodes_identical_chain_head_commitment,
        "ALL 4 NODES MUST CONVERGE ON chain_head_commitment TOO!"
    );
}
