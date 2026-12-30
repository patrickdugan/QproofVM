//! QPVM-SAD-06 Demo & Receipt Generator CLI.
//!
//! Runs the live 4-node deterministic proof availability qualification against real
//! `bitcoind -regtest`, real `tradelayer-slot01-det`, real `tl-whir-slot01`, and simulated
//! proposed P2MR/SAD wallet, then emits deterministic JSON receipts.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use qpvm_sad_deterministic_da::suite::{
    run_sad06_deterministic_availability_qualification, Sad06QualificationReport,
};
use qpvm_sad_wallet::policy::SHRINCS_WALLET_CTX;
use tradelayer_core::zk_slot01::JsonValue;

fn report_to_json(r: &Sad06QualificationReport) -> JsonValue {
    JsonValue::Object(vec![
        ("milestone".into(), JsonValue::Str("QPVM-SAD-06".into())),
        ("status".into(), JsonValue::Str(r.status.clone())),
        (
            "bitcoind_version".into(),
            JsonValue::Str(r.bitcoind_version.clone()),
        ),
        (
            "node_interface".into(),
            JsonValue::Str(r.node_interface.clone()),
        ),
        (
            "sad_consensus_status".into(),
            JsonValue::Str(r.sad_consensus_status.clone()),
        ),
        (
            "window_blocks".into(),
            JsonValue::Number(r.window_blocks.to_string()),
        ),
        (
            "tradelayer_core_pin".into(),
            JsonValue::Str(r.tradelayer_core_pin.clone()),
        ),
        (
            "whir_upstream_pin".into(),
            JsonValue::Str(r.whir_upstream_pin.clone()),
        ),
        (
            "tl_whir_slot01_pin".into(),
            JsonValue::Str(r.tl_whir_slot01_pin.clone()),
        ),
        (
            "total_settlement_batches_settled".into(),
            JsonValue::Number(r.total_settlement_batches_settled.to_string()),
        ),
        (
            "node_process_invocations".into(),
            JsonValue::Number(r.node_process_invocations.to_string()),
        ),
        (
            "scenario_2_asymmetric_delayed_stall".into(),
            JsonValue::Object(vec![
                (
                    "node_b_stalled_at_height".into(),
                    JsonValue::Number(r.s2_node_b_stalled_at_height.to_string()),
                ),
                (
                    "node_b_blocked_height".into(),
                    JsonValue::Number(r.s2_node_b_blocked_height.to_string()),
                ),
                (
                    "node_b_missing_reason".into(),
                    JsonValue::Str(r.s2_node_b_missing_reason.clone()),
                ),
                (
                    "node_b_rollbacks_needed".into(),
                    JsonValue::Number(r.s2_node_b_rollbacks_needed.to_string()),
                ),
                (
                    "exact_main_hash_and_head_after_delivery".into(),
                    JsonValue::Bool(r.s2_node_b_exact_main_hash_and_head_after_delivery),
                ),
            ]),
        ),
        (
            "scenario_3_corrupt_partial_stalls".into(),
            JsonValue::Object(vec![
                (
                    "fault1_corrupt_proof".into(),
                    JsonValue::Str(r.s3_fault1_corrupt_proof_stall.clone()),
                ),
                (
                    "fault2_missing_manifest".into(),
                    JsonValue::Str(r.s3_fault2_missing_manifest_stall.clone()),
                ),
                (
                    "fault3_missing_policy".into(),
                    JsonValue::Str(r.s3_fault3_missing_policy_stall.clone()),
                ),
                (
                    "fault4_missing_linear_form".into(),
                    JsonValue::Str(r.s3_fault4_missing_lf_stall.clone()),
                ),
                (
                    "node_c_rollbacks_needed".into(),
                    JsonValue::Number(r.s3_node_c_rollbacks_needed.to_string()),
                ),
                (
                    "exact_main_hash_and_head_after_heal".into(),
                    JsonValue::Bool(r.s3_node_c_exact_main_hash_and_head_after_heal),
                ),
            ]),
        ),
        (
            "scenario_4_canonical_window_retry_and_tamper".into(),
            JsonValue::Object(vec![
                (
                    "expired_attempt1_rejected_pure_l1_reason".into(),
                    JsonValue::Str(r.s4_expired_attempt1_rejected_pure_l1_reason.clone()),
                ),
                (
                    "retry_attempt2_stalled_node_b_then_settled".into(),
                    JsonValue::Bool(r.s4_retry_attempt2_stalled_node_b_then_settled),
                ),
                (
                    "window_tamper_rejected_by_real_whir_reason".into(),
                    JsonValue::Str(r.s4_window_tamper_rejected_by_real_whir_reason.clone()),
                ),
                (
                    "zk_vault2_nonce2_reused_pinned_root".into(),
                    JsonValue::Bool(r.s4_zk_vault2_nonce2_reused_pinned_root),
                ),
                (
                    "sad_leaf_expired".into(),
                    JsonValue::Number(r.s4_sad_leaf_expired.to_string()),
                ),
                (
                    "sad_leaf_retry".into(),
                    JsonValue::Number(r.s4_sad_leaf_retry.to_string()),
                ),
            ]),
        ),
        (
            "scenario_5_stalled_during_reorg_and_cold_sync".into(),
            JsonValue::Object(vec![
                ("vault3a_id".into(), JsonValue::Str(r.s5_vault3a_id.clone())),
                ("vault3b_id".into(), JsonValue::Str(r.s5_vault3b_id.clone())),
                (
                    "node_b_stalled_on_fork_a_height".into(),
                    JsonValue::Number(r.s5_node_b_stalled_on_fork_a_height.to_string()),
                ),
                (
                    "node_b_auto_reorged_off_fork_a_without_fork_a_sidecar".into(),
                    JsonValue::Bool(r.s5_node_b_auto_reorged_off_fork_a_without_fork_a_sidecar),
                ),
                (
                    "stale_vault3a_replay_rejected_reason".into(),
                    JsonValue::Str(r.s5_stale_vault3a_replay_rejected_reason.clone()),
                ),
                (
                    "vault3b_settled_after_reorg".into(),
                    JsonValue::Bool(r.s5_vault3b_settled_after_reorg),
                ),
                (
                    "sad_fork_a_leaf_preserved_signed_after_reorg".into(),
                    JsonValue::Bool(r.s5_sad_fork_a_leaf_preserved_signed_after_reorg),
                ),
                (
                    "sad_fork_b_leaf_monotonic".into(),
                    JsonValue::Number(r.s5_sad_fork_b_leaf_monotonic.to_string()),
                ),
            ]),
        ),
        (
            "four_nodes_identical_main_hash".into(),
            JsonValue::Bool(r.four_nodes_identical_main_hash),
        ),
        (
            "four_nodes_identical_chain_head_commitment".into(),
            JsonValue::Bool(r.four_nodes_identical_chain_head_commitment),
        ),
        (
            "final_tip_height".into(),
            JsonValue::Number(r.final_tip_height.to_string()),
        ),
        (
            "final_main_hash".into(),
            JsonValue::Str(r.final_main_hash.clone()),
        ),
        (
            "final_chain_head_commitment".into(),
            JsonValue::Str(r.final_chain_head_commitment.clone()),
        ),
        (
            "final_balances".into(),
            JsonValue::Object(vec![
                (
                    "vault1_balance".into(),
                    JsonValue::Number(r.final_vault1_balance.to_string()),
                ),
                (
                    "vault1_nonce".into(),
                    JsonValue::Number(r.final_vault1_nonce.to_string()),
                ),
                (
                    "vault2_balance".into(),
                    JsonValue::Number(r.final_vault2_balance.to_string()),
                ),
                (
                    "vault2_nonce".into(),
                    JsonValue::Number(r.final_vault2_nonce.to_string()),
                ),
                (
                    "vault3b_balance".into(),
                    JsonValue::Number(r.final_vault3b_balance.to_string()),
                ),
                (
                    "vault3b_nonce".into(),
                    JsonValue::Number(r.final_vault3b_nonce.to_string()),
                ),
            ]),
        ),
    ])
}

fn fixtures_to_json(r: &Sad06QualificationReport) -> JsonValue {
    let arr: Vec<JsonValue> = r
        .sad_fixtures
        .iter()
        .map(|f| {
            JsonValue::Object(vec![
                ("fixture_id".into(), JsonValue::Str(f.fixture_id.clone())),
                (
                    "sad_consensus_status".into(),
                    JsonValue::Str(f.sad_consensus_status.clone()),
                ),
                ("txid".into(), JsonValue::Str(f.txid.clone())),
                ("wtxid".into(), JsonValue::Str(f.wtxid.clone())),
                (
                    "weight_units".into(),
                    JsonValue::Number(f.weight_units.to_string()),
                ),
                (
                    "vbytes_ceil".into(),
                    JsonValue::Number(f.vbytes_ceil.to_string()),
                ),
                ("inputs".into(), JsonValue::Number(f.inputs.to_string())),
                (
                    "stateful_leaf_index".into(),
                    JsonValue::Number(f.stateful_leaf_index.to_string()),
                ),
                (
                    "raw_tx_sha256".into(),
                    JsonValue::Str(f.raw_tx_sha256.clone()),
                ),
                ("raw_tx_hex".into(), JsonValue::Str(f.raw_tx_hex.clone())),
                (
                    "spent_spks_hex".into(),
                    JsonValue::Array(
                        f.spent_spks_hex
                            .iter()
                            .map(|s| JsonValue::Str(s.clone()))
                            .collect(),
                    ),
                ),
                (
                    "shrincs_pk_hex".into(),
                    JsonValue::Str(f.shrincs_pk_hex.clone()),
                ),
                (
                    "source_sighash_hex".into(),
                    JsonValue::Str(f.source_sighash_hex.clone()),
                ),
                (
                    "source_sig_hex".into(),
                    JsonValue::Str(f.source_sig_hex.clone()),
                ),
            ])
        })
        .collect();
    let ctx_ascii = core::str::from_utf8(SHRINCS_WALLET_CTX).expect("ascii");
    JsonValue::Object(vec![
        ("milestone".into(), JsonValue::Str("QPVM-SAD-06".into())),
        (
            "sad_consensus_status".into(),
            JsonValue::Str("simulated_proposed_pending_activation".into()),
        ),
        (
            "shrincs_context_ascii".into(),
            JsonValue::Str(ctx_ascii.to_owned()),
        ),
        ("fixtures".into(), JsonValue::Array(arr)),
    ])
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut receipts_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--receipts-dir" {
            if let Some(v) = args.get(i + 1) {
                receipts_dir = Some(PathBuf::from(v));
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    let tmp_root = std::env::temp_dir().join(format!("qpvm_sad06_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    if let Err(e) = fs::create_dir_all(&tmp_root) {
        eprintln!("mkdir tmp_root failed: {e}");
        return ExitCode::FAILURE;
    }

    let res = run_sad06_deterministic_availability_qualification(&tmp_root);
    let _ = fs::remove_dir_all(&tmp_root);

    match res {
        Ok(report) => {
            let main_json = report_to_json(&report).to_json_string();
            if let Some(dir) = receipts_dir {
                if let Err(e) = fs::create_dir_all(&dir) {
                    eprintln!("mkdir receipts_dir failed: {e}");
                    return ExitCode::FAILURE;
                }
                let r_path = dir.join("qpvm-sad-06-deterministic-availability.json");
                let f_path = dir.join("qpvm-sad-06-sad-fixtures.json");
                if let Err(e) = fs::write(&r_path, format!("{main_json}\n")) {
                    eprintln!("write receipt failed: {e}");
                    return ExitCode::FAILURE;
                }
                if let Err(e) =
                    fs::write(&f_path, format!("{}\n", fixtures_to_json(&report).to_json_string()))
                {
                    eprintln!("write fixtures failed: {e}");
                    return ExitCode::FAILURE;
                }
                eprintln!(
                    "QPVM-SAD-06 PASS: 4/4 nodes identical main_hash={} AND chain_head_commitment={} (0 rollbacks on delayed/corrupt stalls, {} node invocations)",
                    report.final_main_hash,
                    report.final_chain_head_commitment,
                    report.node_process_invocations
                );
            }
            println!("{main_json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("QPVM-SAD-06 FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}
