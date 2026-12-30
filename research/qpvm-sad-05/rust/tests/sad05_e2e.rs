//! End-to-End Integration Test for QPVM-SAD-05:
//! Live `bitcoind -regtest` + 4 independent real `tradelayer-slot01` CLI nodes +
//! real `tl-whir-slot01` (Standard & `--zk`) + simulated proposed P2MR/SAD wallet.

#![forbid(unsafe_code)]

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use qpvm_sad_availability::regtest_suite::run_sad05_live_node_qualification;

static CTR: AtomicU64 = AtomicU64::new(0);

#[test]
fn live_regtest_tradelayer_slot01_proof_availability_delayed_corrupt_restart_and_reorg() {
    let seq = CTR.fetch_add(1, Ordering::SeqCst);
    let tmp = std::env::temp_dir().join(format!("qpvm_sad05_e2e_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir tmp");

    let rep = run_sad05_live_node_qualification(&tmp).expect("QPVM-SAD-05 live regtest suite");
    assert_eq!(rep.status, "PASS");
    assert_eq!(rep.total_settlement_batches_settled, 6);
    assert!(rep.node_process_invocations >= 25);

    // Scenario 2: Delayed proof -> divergence + head-of-line stall -> rollback-replay convergence.
    assert!(rep.s2_asymmetric_divergence_observed);
    assert!(rep.s2_node_b_missing_reason.contains("missing_proof_blob"));
    assert!(rep.s2_node_b_hol_stall_reason.contains("InvalidZkVaultNonce"));
    assert!(rep.s2_node_b_recovered_via_rollback_replay);
    assert!(rep.s2_node_b_converged_main_hash);
    assert!(rep.s2_node_b_converged_head_commitment);

    // Scenario 3: 4 distinct corrupt/partial sidecar failures -> 0 drift -> heal & converge.
    assert!(rep.s3_corrupt_proof_reason.contains("proof_hash_mismatch"));
    assert!(rep.s3_missing_manifest_reason.contains("missing_manifest"));
    assert!(rep.s3_missing_policy_reason.contains("missing_policy"));
    assert!(rep.s3_missing_lf_reason.contains("missing_linear_form"));
    assert!(rep.s3_node_c_zero_drift_across_all_4_faults);
    assert!(rep.s3_node_c_healed_and_converged);

    // Scenario 4: Consensus-wide missing proof -> forward retry without rollback + monotonic OTS leaf.
    assert!(rep.s4_all_nodes_agreed_on_miss_noop);
    assert!(rep.s4_forward_retry_settled_without_rollback);
    assert!(rep.s4_zk_vault2_nonce2_reused_pinned_root);
    assert_eq!(rep.s4_sad_leaf_retry, rep.s4_sad_leaf_miss + 1);

    // Scenario 6: Live bitcoind invalidateblock reorg + automatic tradelayer-slot01 reorg detection + 4-node convergence.
    assert_ne!(rep.s6_vault3a_id, rep.s6_vault3b_id);
    assert!(rep.s6_fork_a_settled_before_reorg);
    assert!(rep.s6_auto_reorg_detected_without_manual_rollback);
    assert!(rep.s6_stale_vault3a_compact_replay_reason.contains("invalid_proof"));
    assert!(rep.s6_vault3b_settled_after_reorg);
    assert!(rep.s6_sad_fork_a_leaf_preserved_signed_after_reorg);
    assert!(rep.s6_four_nodes_identical_main_hash);

    let _ = fs::remove_dir_all(&tmp);
}
