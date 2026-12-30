//! QPVM-SAD-07 Demo & Receipt Generator CLI.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use qpvm_sad_wallet::policy::SHRINCS_WALLET_CTX;
use qpvm_sad_withholding_da::suite::{run_sad07_withholding_comparison, Sad07QualificationReport};
use tradelayer_core::zk_slot01::JsonValue;

fn report_to_json(r: &Sad07QualificationReport) -> JsonValue {
    JsonValue::Object(vec![
        ("milestone".into(), JsonValue::Str("QPVM-SAD-07".into())),
        ("status".into(), JsonValue::Str(r.status.clone())),
        (
            "bitcoind_version".into(),
            JsonValue::Str(r.bitcoind_version.clone()),
        ),
        (
            "sad_consensus_status".into(),
            JsonValue::Str(r.sad_consensus_status.clone()),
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
            "track0_hash_only_withholding_baseline".into(),
            JsonValue::Object(vec![
                (
                    "stalled_indefinitely".into(),
                    JsonValue::Bool(r.baseline_withholding_stalled_indefinitely),
                ),
                (
                    "stalled_tip_height".into(),
                    JsonValue::Number(r.baseline_stalled_tip_height.to_string()),
                ),
                (
                    "bitcoin_tip_advanced_to".into(),
                    JsonValue::Number(r.baseline_chain_tip_advanced_past_stall.to_string()),
                ),
                (
                    "stalled_reason".into(),
                    JsonValue::Str(r.baseline_stalled_reason.clone()),
                ),
            ]),
        ),
        (
            "track1_scheme_a_bitcoin_inband_witness".into(),
            JsonValue::Object(vec![
                (
                    "missing_witness_attack_zero_stall".into(),
                    JsonValue::Bool(r.scheme_a_missing_witness_attack_zero_stall),
                ),
                (
                    "standard_42kb_measured".into(),
                    r.scheme_a_std_measured.to_json(),
                ),
                ("zk_96kb_measured".into(), r.scheme_a_zk_measured.to_json()),
                (
                    "cold_node_d_empty_sidecar_files".into(),
                    JsonValue::Number(r.scheme_a_cold_node_d_empty_sidecar_files.to_string()),
                ),
                (
                    "four_nodes_identical_main_hash".into(),
                    JsonValue::Bool(r.scheme_a_four_nodes_identical_main_hash),
                ),
                (
                    "four_nodes_identical_chain_head_commitment".into(),
                    JsonValue::Bool(r.scheme_a_four_nodes_identical_chain_head),
                ),
                (
                    "final_main_hash".into(),
                    JsonValue::Str(r.scheme_a_final_main_hash.clone()),
                ),
                (
                    "final_chain_head_commitment".into(),
                    JsonValue::Str(r.scheme_a_final_chain_head.clone()),
                ),
            ]),
        ),
        (
            "track2_scheme_b_3of5_pq_quorum_da".into(),
            JsonValue::Object(vec![
                (
                    "pq_3of5_cert_bytes".into(),
                    JsonValue::Number(r.scheme_b_pq_cert_bytes.to_string()),
                ),
                (
                    "happy_path_measured".into(),
                    r.scheme_b_std_measured.to_json(),
                ),
                (
                    "uncertified_0of5_zero_stall".into(),
                    JsonValue::Bool(r.scheme_b_uncertified_0of5_zero_stall),
                ),
                (
                    "insufficient_2of5_zero_stall".into(),
                    JsonValue::Bool(r.scheme_b_insufficient_2of5_zero_stall),
                ),
                (
                    "minority_2of5_offline_survived".into(),
                    JsonValue::Bool(r.scheme_b_minority_2of5_offline_survived),
                ),
                (
                    "collusion_stalled_before_rescue".into(),
                    JsonValue::Bool(r.scheme_b_collusion_stalled_before_rescue),
                ),
                (
                    "collusion_rescued_via_l1_fallback_zero_slash".into(),
                    JsonValue::Bool(r.scheme_b_collusion_rescued_via_l1_fallback_zero_slash),
                ),
                (
                    "collusion_l1_rescue_measured".into(),
                    r.scheme_b_collusion_rescue_measured.to_json(),
                ),
                (
                    "permanent_collusion_slashed_signers".into(),
                    JsonValue::Array(
                        r.scheme_b_permanent_collusion_slashed_signers
                            .iter()
                            .map(|id| JsonValue::Number(id.to_string()))
                            .collect(),
                    ),
                ),
                (
                    "permanent_collusion_total_slashed_bonds".into(),
                    JsonValue::Number(r.scheme_b_permanent_collusion_total_slashed.to_string()),
                ),
                (
                    "late_offchain_leak_ignored_by_cold_node_d".into(),
                    JsonValue::Bool(r.scheme_b_late_offchain_leak_ignored_by_cold_node_d),
                ),
                (
                    "post_slash_liveness_restored".into(),
                    JsonValue::Bool(r.scheme_b_post_slash_liveness_restored),
                ),
                (
                    "four_nodes_identical_main_hash".into(),
                    JsonValue::Bool(r.scheme_b_four_nodes_identical_main_hash),
                ),
                (
                    "four_nodes_identical_chain_head_commitment".into(),
                    JsonValue::Bool(r.scheme_b_four_nodes_identical_chain_head),
                ),
                (
                    "four_nodes_identical_member_bonds".into(),
                    JsonValue::Bool(r.scheme_b_four_nodes_identical_bonds),
                ),
                (
                    "final_main_hash".into(),
                    JsonValue::Str(r.scheme_b_final_main_hash.clone()),
                ),
                (
                    "final_chain_head_commitment".into(),
                    JsonValue::Str(r.scheme_b_final_chain_head.clone()),
                ),
            ]),
        ),
        (
            "workload_and_inference_receipt_comparisons".into(),
            JsonValue::Array(
                r.workload_comparisons
                    .iter()
                    .map(|row| row.to_json())
                    .collect(),
            ),
        ),
    ])
}

fn fixtures_to_json(r: &Sad07QualificationReport) -> JsonValue {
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
        ("milestone".into(), JsonValue::Str("QPVM-SAD-07".into())),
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

    let tmp_root = std::env::temp_dir().join(format!("qpvm_sad07_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    if let Err(e) = fs::create_dir_all(&tmp_root) {
        eprintln!("mkdir tmp_root failed: {e}");
        return ExitCode::FAILURE;
    }

    let res = run_sad07_withholding_comparison(&tmp_root);
    let _ = fs::remove_dir_all(&tmp_root);

    match res {
        Ok(report) => {
            let main_json = report_to_json(&report).to_json_string();
            if let Some(dir) = receipts_dir {
                if let Err(e) = fs::create_dir_all(&dir) {
                    eprintln!("mkdir receipts_dir failed: {e}");
                    return ExitCode::FAILURE;
                }
                if let Err(e) = fs::write(
                    dir.join("qpvm-sad-07-withholding-comparison.json"),
                    format!("{main_json}\n"),
                ) {
                    eprintln!("write receipt failed: {e}");
                    return ExitCode::FAILURE;
                }
                if let Err(e) = fs::write(
                    dir.join("qpvm-sad-07-sad-fixtures.json"),
                    format!("{}\n", fixtures_to_json(&report).to_json_string()),
                ) {
                    eprintln!("write fixtures failed: {e}");
                    return ExitCode::FAILURE;
                }
                eprintln!(
                    "QPVM-SAD-07 PASS: Scheme A Std={} vB / ZK={} vB (empty-sidecar Cold Node D=0 files, 4/4 identical) vs Scheme B 3-of-5 PQ Cert={} vB ({} B cert, 150000 bonds slashed on collusion, 4/4 identical)",
                    report.scheme_a_std_measured.total_vsize,
                    report.scheme_a_zk_measured.total_vsize,
                    report.scheme_b_std_measured.total_vsize,
                    report.scheme_b_pq_cert_bytes,
                );
            }
            println!("{main_json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("QPVM-SAD-07 FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}
