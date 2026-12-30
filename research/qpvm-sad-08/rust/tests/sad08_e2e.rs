//! Unit & Live 4-Node Regtest E2E Tests for QPVM-SAD-08.

#![forbid(unsafe_code)]

use std::fs;

use qpvm_sad_bonded_flashprove::bond_economics::{DynamicBondParams, RequiredBondSchedule};
use qpvm_sad_bonded_flashprove::suite::run_sad08_bonded_flashprove_qualification;

#[test]
fn dynamic_bond_closes_sad07_150k_vs_564k_incentive_gap() {
    // Reproduce SAD-07's exact 28,208 vB `--zk` fallback at 20 sat/vB:
    let sched = RequiredBondSchedule::compute(110_704, Some(28_208), DynamicBondParams::default());
    assert_eq!(sched.fallback_cost_sats, 564_160);
    assert!(150_000 < sched.fallback_cost_sats, "SAD-07 flat 150k failed coverage");
    assert_eq!(sched.rescuer_net_profit_sats, 141_040);
    assert_eq!(sched.rescuer_bounty_sats, 705_200);
    assert_eq!(sched.challenge_cost_sats, 3_600);
    assert_eq!(sched.funded_reserve_need_sats, 708_800);
    assert_eq!(sched.burn_penalty_sats, 614_160);
    assert_eq!(sched.required_total_bond_sats, 1_322_960);
    assert!(sched.required_total_bond_sats > sched.fallback_cost_sats * 2);
    assert!(sched.colluder_self_rescue_min_loss_sats >= sched.fallback_cost_sats + sched.burn_penalty_sats);
}

#[test]
fn live_regtest_real_flashprove_dynamic_bonds_reserve_and_committee_free_controls() {
    let tmp = std::env::temp_dir().join(format!("qpvm_sad08_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir tmp");

    let rep = run_sad08_bonded_flashprove_qualification(&tmp)
        .expect("QPVM-SAD-08 live qualification must pass");
    let _ = fs::remove_dir_all(&tmp);

    assert_eq!(rep.status, "PASS");
    assert!(rep.fp_amortized_l1_reassembled_verified);
    assert!(rep.fp_full_l1_reassembled_verified);
    assert_eq!(rep.fp_amortized_verified_reply_tokens, 4);
    assert!(rep.fp_unanimous_5of5_tampered_reply_rejected_by_fv);
    assert_eq!(rep.fp_unanimous_5of5_tampered_exit_code, 1);

    assert!(rep.b1_under_bonded_3_35mib_rejected_zero_stall);
    assert!(rep.b2_under_reported_payload_size_rejected);
    assert!(rep.b3_rescuer_paid_sats > rep.b3_zk_fallback_cost_20_sat_vb);
    assert!(rep.b3_rescuer_net_profit_sats > 0);
    assert!(rep.b3_burned_sats > rep.b3_zk_fallback_cost_20_sat_vb);
    assert!(rep.b3_reserve_remained_solvent);
    assert!(rep.b4_permanent_collusion_slashed_and_late_leak_ignored);
    assert!(rep.c1_unanimous_5of5_tampered_whir_rejected_by_slot01);
    assert!(rep.four_nodes_identical_main_hash);
    assert!(rep.four_nodes_identical_chain_head);
    assert!(rep.four_nodes_identical_bonds_and_reserve);
    assert_eq!(rep.real_workload_matrices.len(), 4);
}
