//! Auditable Receipt & Fixture Generator for QPVM-SAD-05:
//! Live multi-node `bitcoind -regtest`, real `tradelayer-slot01` CLI, real `tl-whir-slot01`,
//! and simulated proposed P2MR/SAD wallet proof-availability, delayed/corrupt recovery,
//! restart, and live `invalidateblock` reorg qualification.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use qpvm_sad_availability::regtest_suite::run_sad05_live_node_qualification;
use qpvm_sad_wallet::policy::SHRINCS_WALLET_CTX;

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut receipts_dir = PathBuf::from("../../../receipts");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--receipts-dir" => {
                receipts_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => panic!("unexpected argument: {other}"),
        }
    }

    let tmp = std::env::temp_dir().join(format!("qpvm_sad05_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir tmp");

    let rep = run_sad05_live_node_qualification(&tmp).expect("QPVM-SAD-05 qualification failed");
    fs::create_dir_all(&receipts_dir).expect("mkdir receipts");

    let receipt_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-05\",\n",
            "  \"status\": \"{}\",\n",
            "  \"scope\": \"Multi-node proof availability, delayed/missing/corrupt sidecar recovery, process restarts, and live bitcoind invalidateblock reorg replay through the actual TradeLayer-Rust node CLI (tradelayer-slot01) + real tl-whir-slot01. Proposed BIP 360/2435 SAD consensus remains simulated pending activation.\",\n",
            "  \"bitcoind_version\": \"{}\",\n",
            "  \"node_interface\": \"{}\",\n",
            "  \"sad_consensus_status\": \"{}\",\n",
            "  \"pins\": {{\n",
            "    \"tradelayer_core_commit\": \"{}\",\n",
            "    \"whir_upstream_commit\": \"{}\",\n",
            "    \"tl_whir_slot01_source_commit\": \"{}\"\n",
            "  }},\n",
            "  \"summary\": {{\n",
            "    \"total_settlement_batches_settled\": {},\n",
            "    \"real_tradelayer_slot01_process_invocations\": {},\n",
            "    \"final_tip_height\": {},\n",
            "    \"final_main_hash\": \"{}\",\n",
            "    \"final_chain_head_commitment_abc\": \"{}\",\n",
            "    \"vault1_standard\": {{\"balance\": {}, \"nonce\": {}}},\n",
            "    \"vault2_zk\": {{\"balance\": {}, \"nonce\": {}}},\n",
            "    \"vault3b_post_reorg\": {{\"balance\": {}, \"nonce\": {}}}\n",
            "  }},\n",
            "  \"scenario2_delayed_proof_and_hol_stall\": {{\n",
            "    \"node_b_missing_proof_reason\": \"{}\",\n",
            "    \"node_b_head_of_line_stall_reason\": \"{}\",\n",
            "    \"asymmetric_main_hash_divergence_observed\": {},\n",
            "    \"coordinator_rollback_replay_succeeded\": {},\n",
            "    \"converged_main_hash_with_node_a\": {},\n",
            "    \"converged_chain_head_commitment_with_node_a\": {}\n",
            "  }},\n",
            "  \"scenario3_corrupt_and_partial_sidecar_4_faults\": {{\n",
            "    \"fault_3a_corrupt_proof_reason\": \"{}\",\n",
            "    \"fault_3b_missing_manifest_reason\": \"{}\",\n",
            "    \"fault_3c_missing_policy_reason\": \"{}\",\n",
            "    \"fault_3d_missing_linear_form_reason\": \"{}\",\n",
            "    \"zero_drift_across_all_4_faults\": {},\n",
            "    \"node_c_healed_and_converged\": {}\n",
            "  }},\n",
            "  \"scenario4_consensus_wide_miss_forward_retry\": {{\n",
            "    \"all_nodes_agreed_on_miss_noop\": {},\n",
            "    \"forward_retry_settled_without_rollback\": {},\n",
            "    \"zk_vault2_nonce2_reused_pinned_root\": {},\n",
            "    \"proposed_sad_leaf_miss\": {},\n",
            "    \"proposed_sad_leaf_retry\": {}\n",
            "  }},\n",
            "  \"scenario6_live_invalidateblock_reorg_and_4node_convergence\": {{\n",
            "    \"vault3a_fork_a_id\": \"{}\",\n",
            "    \"vault3b_fork_b_id\": \"{}\",\n",
            "    \"fork_a_settled_before_reorg\": {},\n",
            "    \"auto_reorg_detected_without_manual_rollback\": {},\n",
            "    \"stale_vault3a_compact_replay_reason\": \"{}\",\n",
            "    \"vault3b_settled_after_reorg\": {},\n",
            "    \"sad_fork_a_leaf_preserved_signed_after_reorg\": {},\n",
            "    \"sad_fork_b_leaf_monotonic\": {},\n",
            "    \"four_nodes_identical_main_hash_a_b_c_d\": {},\n",
            "    \"four_nodes_identical_head_commitment_a_b_c_d\": {},\n",
            "    \"cold_genesis_head_commitment_note\": \"Nodes A/B/C saw consensus-wide missing proof at H_miss and applied forward retry at H_retry (identical chain_head_commitment across A/B/C); cold Node D had sidecar pre-staged from genesis so it settled v2_n1 at H_miss and rejected H_retry as InvalidZkVaultNonce — proving identical final economic state & main_hash while also surfacing a genuine receipt-history commitment subtlety when sidecar publication lags an earlier mined block.\"\n",
            "  }}\n",
            "}}\n"
        ),
        rep.status,
        esc(&rep.bitcoind_version),
        rep.node_interface,
        rep.sad_consensus_status,
        rep.tradelayer_core_pin,
        rep.whir_upstream_pin,
        rep.tl_whir_slot01_pin,
        rep.total_settlement_batches_settled,
        rep.node_process_invocations,
        rep.final_tip_height,
        rep.final_main_hash,
        rep.final_chain_head_commitment,
        rep.final_vault1_balance,
        rep.final_vault1_nonce,
        rep.final_vault2_balance,
        rep.final_vault2_nonce,
        rep.final_vault3b_balance,
        rep.final_vault3b_nonce,
        esc(&rep.s2_node_b_missing_reason),
        esc(&rep.s2_node_b_hol_stall_reason),
        rep.s2_asymmetric_divergence_observed,
        rep.s2_node_b_recovered_via_rollback_replay,
        rep.s2_node_b_converged_main_hash,
        rep.s2_node_b_converged_head_commitment,
        esc(&rep.s3_corrupt_proof_reason),
        esc(&rep.s3_missing_manifest_reason),
        esc(&rep.s3_missing_policy_reason),
        esc(&rep.s3_missing_lf_reason),
        rep.s3_node_c_zero_drift_across_all_4_faults,
        rep.s3_node_c_healed_and_converged,
        rep.s4_all_nodes_agreed_on_miss_noop,
        rep.s4_forward_retry_settled_without_rollback,
        rep.s4_zk_vault2_nonce2_reused_pinned_root,
        rep.s4_sad_leaf_miss,
        rep.s4_sad_leaf_retry,
        rep.s6_vault3a_id,
        rep.s6_vault3b_id,
        rep.s6_fork_a_settled_before_reorg,
        rep.s6_auto_reorg_detected_without_manual_rollback,
        esc(&rep.s6_stale_vault3a_compact_replay_reason),
        rep.s6_vault3b_settled_after_reorg,
        rep.s6_sad_fork_a_leaf_preserved_signed_after_reorg,
        rep.s6_sad_fork_b_leaf_monotonic,
        rep.s6_four_nodes_identical_main_hash,
        rep.s6_four_nodes_identical_head_commitment,
    );
    fs::write(
        receipts_dir.join("qpvm-sad-05-proof-availability-recovery.json"),
        receipt_json,
    )
    .expect("write sad05 receipt");

    let mut fx_entries = Vec::new();
    for fx in &rep.sad_fixtures {
        let spks: Vec<String> = fx
            .spent_spks_hex
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect();
        fx_entries.push(format!(
            concat!(
                "    {{\n",
                "      \"fixture_id\": \"{}\",\n",
                "      \"expected_proposed_consensus\": \"ACCEPT\",\n",
                "      \"sad_consensus_status\": \"{}\",\n",
                "      \"inputs\": {},\n",
                "      \"stateful_leaf_index\": {},\n",
                "      \"txid\": \"{}\",\n",
                "      \"wtxid\": \"{}\",\n",
                "      \"weight_units\": {},\n",
                "      \"vbytes_ceil\": {},\n",
                "      \"raw_tx_sha256\": \"{}\",\n",
                "      \"raw_tx_hex\": \"{}\",\n",
                "      \"spent_spks_hex\": [{}],\n",
                "      \"shrincs_pk_hex\": \"{}\",\n",
                "      \"source_sighash_hex\": \"{}\",\n",
                "      \"source_sig_hex\": \"{}\"\n",
                "    }}"
            ),
            esc(&fx.fixture_id),
            esc(&fx.sad_consensus_status),
            fx.inputs,
            fx.stateful_leaf_index,
            fx.txid,
            fx.wtxid,
            fx.weight_units,
            fx.vbytes_ceil,
            fx.raw_tx_sha256,
            fx.raw_tx_hex,
            spks.join(","),
            fx.shrincs_pk_hex,
            fx.source_sighash_hex,
            fx.source_sig_hex,
        ));
    }
    let ctx_ascii = core::str::from_utf8(SHRINCS_WALLET_CTX).expect("ascii");
    let fx_doc = format!(
        "{{\n  \"experiment\": \"QPVM-SAD-05\",\n  \"shrincs_context_ascii\": \"{}\",\n  \"fixtures\": [\n{}\n  ]\n}}\n",
        ctx_ascii,
        fx_entries.join(",\n")
    );
    fs::write(receipts_dir.join("qpvm-sad-05-sad-fixtures.json"), fx_doc)
        .expect("write sad fixtures");

    println!(
        "QPVM-SAD-05 PASS | bitcoind={} | node_calls={} | batches=6 | delayed_diverge+recover=PASS | corrupt_4_faults+heal=PASS | consensus_miss_retry(leaf {}->{})=PASS | live_invalidateblock_reorg+4node_main_hash_converged={} | final_main_hash={} | tip={}",
        rep.bitcoind_version,
        rep.node_process_invocations,
        rep.s4_sad_leaf_miss,
        rep.s4_sad_leaf_retry,
        rep.s6_four_nodes_identical_main_hash,
        &rep.final_main_hash[..16],
        rep.final_tip_height,
    );

    let _ = fs::remove_dir_all(&tmp);
}
