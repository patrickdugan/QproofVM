//! QPVM-SAD-08 Demo & Receipt Generator CLI.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use qpvm_sad_bonded_flashprove::suite::{
    run_sad08_bonded_flashprove_qualification, Sad08QualificationReport,
};
use qpvm_sad_wallet::policy::SHRINCS_WALLET_CTX;
use tradelayer_core::zk_slot01::JsonValue;

fn report_to_json(r: &Sad08QualificationReport) -> JsonValue {
    JsonValue::Object(vec![
        ("milestone".into(), JsonValue::Str("QPVM-SAD-08".into())),
        ("status".into(), JsonValue::Str(r.status.clone())),
        (
            "bitcoind_version".into(),
            JsonValue::Str(r.bitcoind_version.clone()),
        ),
        (
            "sad_consensus_status".into(),
            JsonValue::Str("simulated_proposed_pending_activation".into()),
        ),
        (
            "pinned_commits".into(),
            JsonValue::Object(vec![
                (
                    "qpvm_sad07_pin".into(),
                    JsonValue::Str("5eb9fe0b02a45183b535f18a0703d8be5c3ec90f".into()),
                ),
                (
                    "flashprove_upstream_commit".into(),
                    JsonValue::Str("c0b901329435f3060a9b98720529ef1d5575ae69".into()),
                ),
                (
                    "flashprove_fv_sha256".into(),
                    JsonValue::Str(r.flashprove_fv_sha256.clone()),
                ),
                (
                    "tradelayer_slot02_commit".into(),
                    JsonValue::Str("b99b3845d97b228b39c4856c57d196790f665d3d".into()),
                ),
                (
                    "tradelayer_core_pin".into(),
                    JsonValue::Str("8e179c7c463680baa2ee1cd612de5a43075d2b4b".into()),
                ),
                (
                    "whir_upstream_pin".into(),
                    JsonValue::Str("933192ec2f24bff41a6fd7712e367e98137c324a".into()),
                ),
            ]),
        ),
        (
            "track_a_real_slot02_flashprove_receipts".into(),
            JsonValue::Object(vec![
                (
                    "bundle_hash".into(),
                    JsonValue::Str(r.flashprove_bundle_hash.clone()),
                ),
                (
                    "amortized_batch_bytes".into(),
                    JsonValue::Number(r.fp_amortized_bytes.to_string()),
                ),
                (
                    "amortized_live_tx_pairs".into(),
                    JsonValue::Number(r.fp_amortized_tx_pairs.to_string()),
                ),
                (
                    "amortized_live_vsize".into(),
                    JsonValue::Number(r.fp_amortized_live_vsize.to_string()),
                ),
                (
                    "amortized_live_weight_wu".into(),
                    JsonValue::Number(r.fp_amortized_live_weight_wu.to_string()),
                ),
                (
                    "amortized_l1_reassembled_and_fv_verified".into(),
                    JsonValue::Bool(r.fp_amortized_l1_reassembled_verified),
                ),
                (
                    "amortized_fv_verify_ms".into(),
                    JsonValue::Str(format!("{:.2}", r.fp_amortized_fv_verify_ms)),
                ),
                (
                    "amortized_verified_reply_tokens".into(),
                    JsonValue::Number(r.fp_amortized_verified_reply_tokens.to_string()),
                ),
                (
                    "full_self_contained_bytes".into(),
                    JsonValue::Number(r.fp_full_bytes.to_string()),
                ),
                (
                    "full_live_tx_pairs".into(),
                    JsonValue::Number(r.fp_full_tx_pairs.to_string()),
                ),
                (
                    "full_live_vsize".into(),
                    JsonValue::Number(r.fp_full_live_vsize.to_string()),
                ),
                (
                    "full_live_weight_wu".into(),
                    JsonValue::Number(r.fp_full_live_weight_wu.to_string()),
                ),
                (
                    "full_l1_reassembled_and_fv_verified".into(),
                    JsonValue::Bool(r.fp_full_l1_reassembled_verified),
                ),
                (
                    "full_fv_verify_ms".into(),
                    JsonValue::Str(format!("{:.2}", r.fp_full_fv_verify_ms)),
                ),
                (
                    "scheme_b_pq_3of5_cert_vsize".into(),
                    JsonValue::Number(r.fp_scheme_b_cert_vsize.to_string()),
                ),
                (
                    "committee_free_5of5_tampered_reply_rejected_by_fv".into(),
                    JsonValue::Bool(r.fp_unanimous_5of5_tampered_reply_rejected_by_fv),
                ),
                (
                    "committee_free_5of5_tampered_exit_code".into(),
                    JsonValue::Number(r.fp_unanimous_5of5_tampered_exit_code.to_string()),
                ),
            ]),
        ),
        (
            "track_b_dynamic_bonds_funded_reserve_and_committee_free_whir".into(),
            JsonValue::Object(vec![
                (
                    "b1_under_bonded_3_35mib_rejected_zero_stall".into(),
                    JsonValue::Bool(r.b1_under_bonded_3_35mib_rejected_zero_stall),
                ),
                (
                    "b2_under_reported_payload_size_rejected".into(),
                    JsonValue::Bool(r.b2_under_reported_payload_size_rejected),
                ),
                (
                    "b3_zk_fallback_live_vsize".into(),
                    JsonValue::Number(r.b3_zk_fallback_live_vsize.to_string()),
                ),
                (
                    "b3_zk_fallback_cost_20_sat_vb".into(),
                    JsonValue::Number(r.b3_zk_fallback_cost_20_sat_vb.to_string()),
                ),
                (
                    "b3_rescuer_paid_sats".into(),
                    JsonValue::Number(r.b3_rescuer_paid_sats.to_string()),
                ),
                (
                    "b3_rescuer_net_profit_sats".into(),
                    JsonValue::Number(r.b3_rescuer_net_profit_sats.to_string()),
                ),
                (
                    "b3_challenger_paid_sats".into(),
                    JsonValue::Number(r.b3_challenger_paid_sats.to_string()),
                ),
                (
                    "b3_burned_sats".into(),
                    JsonValue::Number(r.b3_burned_sats.to_string()),
                ),
                (
                    "b3_reserve_remained_solvent".into(),
                    JsonValue::Bool(r.b3_reserve_remained_solvent),
                ),
                (
                    "b4_permanent_collusion_slashed_and_late_leak_ignored".into(),
                    JsonValue::Bool(r.b4_permanent_collusion_slashed_and_late_leak_ignored),
                ),
                (
                    "b4_final_recovery_reserve_sats".into(),
                    JsonValue::Number(r.b4_final_recovery_reserve_sats.to_string()),
                ),
                (
                    "b4_final_total_burned_sats".into(),
                    JsonValue::Number(r.b4_final_total_burned_sats.to_string()),
                ),
                (
                    "b4_final_total_rescuer_payouts_sats".into(),
                    JsonValue::Number(r.b4_final_total_rescuer_payouts_sats.to_string()),
                ),
                (
                    "c1_unanimous_5of5_tampered_whir_rejected_by_slot01".into(),
                    JsonValue::Bool(r.c1_unanimous_5of5_tampered_whir_rejected_by_slot01),
                ),
                (
                    "c1_unanimous_5of5_tampered_whir_reason".into(),
                    JsonValue::Str(r.c1_unanimous_5of5_tampered_whir_reason.clone()),
                ),
                (
                    "four_nodes_identical_main_hash".into(),
                    JsonValue::Bool(r.four_nodes_identical_main_hash),
                ),
                (
                    "four_nodes_identical_chain_head_commitment".into(),
                    JsonValue::Bool(r.four_nodes_identical_chain_head),
                ),
                (
                    "four_nodes_identical_bonds_and_reserve".into(),
                    JsonValue::Bool(r.four_nodes_identical_bonds_and_reserve),
                ),
                ("final_main_hash".into(), JsonValue::Str(r.final_main_hash.clone())),
                (
                    "final_chain_head_commitment".into(),
                    JsonValue::Str(r.final_chain_head.clone()),
                ),
            ]),
        ),
        (
            "real_workload_dynamic_bond_matrices".into(),
            JsonValue::Array(
                r.real_workload_matrices
                    .iter()
                    .map(|m| m.to_json())
                    .collect(),
            ),
        ),
    ])
}

fn fixtures_to_json(r: &Sad08QualificationReport) -> JsonValue {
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
        ("milestone".into(), JsonValue::Str("QPVM-SAD-08".into())),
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

    let tmp_root = std::env::temp_dir().join(format!("qpvm_sad08_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    if let Err(e) = fs::create_dir_all(&tmp_root) {
        eprintln!("mkdir failed: {e}");
        return ExitCode::FAILURE;
    }
    let res = run_sad08_bonded_flashprove_qualification(&tmp_root);
    let _ = fs::remove_dir_all(&tmp_root);

    match res {
        Ok(report) => {
            let main_json = report_to_json(&report).to_json_string();
            if let Some(dir) = receipts_dir {
                if let Err(e) = fs::create_dir_all(&dir) {
                    eprintln!("mkdir receipts failed: {e}");
                    return ExitCode::FAILURE;
                }
                if let Err(e) = fs::write(
                    dir.join("qpvm-sad-08-bonded-flashprove-receipt.json"),
                    format!("{main_json}\n"),
                ) {
                    eprintln!("write receipt failed: {e}");
                    return ExitCode::FAILURE;
                }
                if let Err(e) = fs::write(
                    dir.join("qpvm-sad-08-sad-fixtures.json"),
                    format!("{}\n", fixtures_to_json(&report).to_json_string()),
                ) {
                    eprintln!("write fixtures failed: {e}");
                    return ExitCode::FAILURE;
                }
                eprintln!(
                    "QPVM-SAD-08 PASS: Real FlashProve Amort={} B ({} pairs, {} vB) / Full={} B ({} pairs, {} vB) vs Scheme B Cert={} vB | Rescuer paid {} sats (+{} net profit above {} sat L1 cost, {} burned) | 5/5 unanimous tampered WHIR & FlashProve BOTH REJECTED",
                    report.fp_amortized_bytes,
                    report.fp_amortized_tx_pairs,
                    report.fp_amortized_live_vsize,
                    report.fp_full_bytes,
                    report.fp_full_tx_pairs,
                    report.fp_full_live_vsize,
                    report.fp_scheme_b_cert_vsize,
                    report.b3_rescuer_paid_sats,
                    report.b3_rescuer_net_profit_sats,
                    report.b3_zk_fallback_cost_20_sat_vb,
                    report.b3_burned_sats,
                );
            }
            println!("{main_json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("QPVM-SAD-08 FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}
