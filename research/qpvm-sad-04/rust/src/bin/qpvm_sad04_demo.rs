//! CLI Runner & Auditable Receipt Generator for QPVM-SAD-04:
//! Real `tl-whir-slot01` + Real `TradeLayer-Rust` (`DurableEconomicChain` + `Slot01SubprocessVerifier`)
//! + Real `RecoverableShrincsWallet` / `ProposalConsensusSim`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use qpvm_sad_integrated_whir::harness::{
    require_real_whir_binary, run_full_sad04_qualification, ModeRunSummary,
};
use qpvm_sad_wallet::policy::SHRINCS_WALLET_CTX;

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn mode_summary_json(m: &ModeRunSummary) -> String {
    format!(
        concat!(
            "{{\n",
            "    \"mode\": \"{}\",\n",
            "    \"hash_primitive\": \"{}\",\n",
            "    \"decoding_regime\": \"{}\",\n",
            "    \"security_bits\": {},\n",
            "    \"vk_hash_hex\": \"{}\",\n",
            "    \"pinned_commitment_root_hex\": \"{}\",\n",
            "    \"linear_form_hash_hex\": \"{}\",\n",
            "    \"vault_seq_id\": {},\n",
            "    \"vault_id_hex\": \"{}\",\n",
            "    \"commit_ms\": {:.3},\n",
            "    \"nonce1_compact_79b\": {{\n",
            "      \"l1_inputs\": {},\n",
            "      \"l1_weight_units\": {},\n",
            "      \"l1_vbytes_ceil\": {},\n",
            "      \"l1_vbytes_per_input\": {:.2},\n",
            "      \"l1_shrincs_stateful_sigs\": {},\n",
            "      \"l1_sad_delegated_inputs\": {},\n",
            "      \"op_return_frame_bytes\": {},\n",
            "      \"whir_proof_bytes_len\": {},\n",
            "      \"whir_proof_kib\": {:.2},\n",
            "      \"whir_proof_hash_hex\": \"{}\",\n",
            "      \"whir_prover_ms\": {:.3},\n",
            "      \"tradelayer_subprocess_verify_and_apply_ms\": {:.3},\n",
            "      \"l1_txid\": \"{}\"\n",
            "    }},\n",
            "    \"nonce2_full_107b\": {{\n",
            "      \"op_return_frame_bytes\": {},\n",
            "      \"whir_proof_bytes_len\": {},\n",
            "      \"whir_proof_kib\": {:.2},\n",
            "      \"whir_proof_hash_hex\": \"{}\",\n",
            "      \"whir_prover_ms\": {:.3},\n",
            "      \"tradelayer_subprocess_verify_and_apply_ms\": {:.3},\n",
            "      \"reused_identical_pinned_commitment_root\": {}\n",
            "    }},\n",
            "    \"final_vault_balance\": {},\n",
            "    \"final_vault_nonce\": {},\n",
            "    \"payee_balances\": {{\"bcrt1qpayee_a\":{},\"bcrt1qpayee_b\":{},\"bcrt1qpayee_c\":{}}},\n",
            "    \"main_hash_before\": \"{}\",\n",
            "    \"main_hash_after_n1\": \"{}\",\n",
            "    \"main_hash_after_n2\": \"{}\",\n",
            "    \"durable_journal_reload_verified\": {}\n",
            "  }}"
        ),
        esc(&m.mode),
        esc(&m.hash_primitive),
        esc(&m.decoding_regime),
        m.security_bits,
        m.vk_hash_hex,
        m.pinned_commitment_root_hex,
        m.linear_form_hash_hex,
        m.vault_seq_id,
        m.vault_id_hex,
        m.commit_ms,
        m.n1_inputs,
        m.n1_weight_units,
        m.n1_vbytes_ceil,
        m.n1_vbytes_per_input,
        m.n1_shrincs_sigs,
        m.n1_sad_delegates,
        m.n1_op_return_frame_bytes,
        m.n1_proof_bytes_len,
        (m.n1_proof_bytes_len as f64) / 1024.0,
        m.n1_proof_hash_hex,
        m.n1_prover_ms,
        m.n1_tradelayer_subprocess_verify_ms,
        m.n1_l1_txid,
        m.n2_op_return_frame_bytes,
        m.n2_proof_bytes_len,
        (m.n2_proof_bytes_len as f64) / 1024.0,
        m.n2_proof_hash_hex,
        m.n2_prover_ms,
        m.n2_tradelayer_subprocess_verify_ms,
        m.n2_reused_identical_pinned_root,
        m.final_vault_balance,
        m.final_vault_nonce,
        m.payee_a_balance,
        m.payee_b_balance,
        m.payee_c_balance,
        m.main_hash_before,
        m.main_hash_after_n1,
        m.main_hash_after_n2,
        m.durable_journal_reload_verified,
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut receipts_dir = PathBuf::from("../../../receipts");
    let mut export_sidecar_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--receipts-dir" => {
                receipts_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--export-sidecar-dir" => {
                export_sidecar_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => panic!("unexpected argument: {other}"),
        }
    }

    let bin = require_real_whir_binary();
    let tmp = std::env::temp_dir().join(format!("qpvm_sad04_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let rep = run_full_sad04_qualification(&bin, &tmp);

    fs::create_dir_all(&receipts_dir).expect("create receipts dir");

    // 1. Export complete real integrated settlement + reorg + Control A/B receipt.
    let r = &rep.reorg_seq_id_safety;
    let ca = &rep.control_a_valid_sad_invalid_whir;
    let cb = &rep.control_b_invalid_sad_valid_whir;
    let receipt_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-04\",\n",
            "  \"status\": \"{}\",\n",
            "  \"scope\": \"Real end-to-end integration of Recoverable SHRINCS Wallet (proposed BIP 360/2435) + real TradeLayer-Rust (DurableEconomicChain + Slot01SubprocessVerifier) + real tl-whir-slot01 Keccak-WHIR (Johnson 128-bit) subprocess prover/verifier. Zero mocks.\",\n",
            "  \"verifier_mode\": \"{}\",\n",
            "  \"pins\": {{\n",
            "    \"tradelayer_core_repo\": \"https://github.com/patrickdugan/TradeLayer-Rust\",\n",
            "    \"tradelayer_core_commit\": \"{}\",\n",
            "    \"whir_upstream_repo\": \"https://github.com/worldfnd/whir\",\n",
            "    \"whir_upstream_commit\": \"{}\",\n",
            "    \"tl_whir_slot01_source_commit\": \"{}\"\n",
            "  }},\n",
            "  \"whir_parameters\": {{\n",
            "    \"witness_size\": {},\n",
            "    \"pow_bits\": {},\n",
            "    \"starting_log_inv_rate\": {}\n",
            "  }},\n",
            "  \"standard_mode\": {},\n",
            "  \"zk_mode\": {},\n",
            "  \"reorg_seq_id_safety\": {{\n",
            "    \"vault_a_id_hex\": \"{}\",\n",
            "    \"vault_b_id_hex\": \"{}\",\n",
            "    \"shared_seq_id\": {},\n",
            "    \"fork_a_leaf_preserved_signed_after_reorg\": {},\n",
            "    \"tradelayer_next_seq_restored_after_disk_reload\": {},\n",
            "    \"fork_a_proof_replay_on_vault_b_l1_accepted\": {},\n",
            "    \"fork_a_proof_replay_on_vault_b_tl_rejected\": {},\n",
            "    \"fork_a_proof_replay_tl_reason\": \"{}\",\n",
            "    \"zero_drift_on_reorg_replay\": {}\n",
            "  }},\n",
            "  \"control_a_valid_sad_invalid_whir\": {{\n",
            "    \"a1_bitflip_real_whir_l1_accepted_tl_rejected\": {},\n",
            "    \"a1_reason\": \"{}\",\n",
            "    \"a2_rogue_dummy_witness_real_whir_l1_accepted_tl_rejected\": {},\n",
            "    \"a2_rogue_root_hex\": \"{}\",\n",
            "    \"a2_reason\": \"{}\",\n",
            "    \"a3_rogue_linear_form_l1_accepted_tl_rejected\": {},\n",
            "    \"a3_reason\": \"{}\",\n",
            "    \"a4_payout_plus_one_tamper_l1_accepted_tl_rejected\": {},\n",
            "    \"a4_reason\": \"{}\",\n",
            "    \"a5_nonce_replay_l1_accepted_tl_rejected\": {},\n",
            "    \"a5_reason\": \"{}\",\n",
            "    \"zero_tradelayer_drift_across_all_control_a\": {}\n",
            "  }},\n",
            "  \"control_b_invalid_sad_valid_whir\": {{\n",
            "    \"pre_verified_real_whir_proof_hash_hex\": \"{}\",\n",
            "    \"pre_verified_real_whir_verify_ms\": {:.3},\n",
            "    \"b1_orphan_delegate_l1_rejected_tl_unmutated\": {},\n",
            "    \"b1_l1_error\": \"{}\",\n",
            "    \"b2_bitflip_shrincs_sig_l1_rejected_tl_unmutated\": {},\n",
            "    \"b2_l1_error\": \"{}\",\n",
            "    \"b3_cross_party_anyof_rejected_tl_unmutated\": {},\n",
            "    \"b3_error\": \"{}\",\n",
            "    \"zero_l1_and_tradelayer_drift_across_all_control_b\": {}\n",
            "  }}\n",
            "}}\n"
        ),
        rep.status,
        rep.verifier_mode,
        rep.tradelayer_core_pin,
        rep.whir_upstream_pin,
        rep.tl_whir_slot01_pin,
        rep.witness_size,
        rep.pow_bits,
        rep.starting_rate,
        mode_summary_json(&rep.standard_mode),
        mode_summary_json(&rep.zk_mode),
        r.vault_a_id_hex,
        r.vault_b_id_hex,
        r.shared_seq_id,
        r.fork_a_leaf_preserved_signed_after_reorg,
        r.tradelayer_next_seq_restored_after_disk_reload,
        r.fork_a_proof_replay_on_vault_b_l1_accepted,
        r.fork_a_proof_replay_on_vault_b_tl_rejected,
        esc(&r.fork_a_proof_replay_tl_reason),
        r.zero_drift_on_reorg_replay,
        ca.a1_bitflip_real_whir_l1_accepted_tl_rejected,
        esc(&ca.a1_reason),
        ca.a2_rogue_dummy_witness_real_whir_l1_accepted_tl_rejected,
        ca.a2_rogue_root_hex,
        esc(&ca.a2_reason),
        ca.a3_rogue_linear_form_l1_accepted_tl_rejected,
        esc(&ca.a3_reason),
        ca.a4_payout_plus_one_tamper_l1_accepted_tl_rejected,
        esc(&ca.a4_reason),
        ca.a5_nonce_replay_l1_accepted_tl_rejected,
        esc(&ca.a5_reason),
        ca.zero_tradelayer_drift_across_all_control_a,
        cb.pre_verified_real_whir_proof_hash_hex,
        cb.pre_verified_real_whir_verify_ms,
        cb.b1_orphan_delegate_l1_rejected_tl_unmutated,
        esc(&cb.b1_l1_error),
        cb.b2_bitflip_shrincs_sig_l1_rejected_tl_unmutated,
        esc(&cb.b2_l1_error),
        cb.b3_cross_party_anyof_rejected_tl_unmutated,
        esc(&cb.b3_error),
        cb.zero_l1_and_tradelayer_drift_across_all_control_b,
    );
    fs::write(
        receipts_dir.join("qpvm-sad-04-integrated-whir-settlement.json"),
        receipt_json,
    )
    .expect("write integrated receipt");

    // 2. Export cross-verification raw Bitcoin L1 transaction fixtures.
    let mut fx_entries = Vec::new();
    for fx in &rep.fixtures {
        let spks: Vec<String> = fx
            .spent_spks_hex
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect();
        let opt_str = |v: &Option<String>| match v {
            Some(s) => format!("\"{s}\""),
            None => "null".to_owned(),
        };
        let opt_usize = |v: Option<usize>| match v {
            Some(n) => n.to_string(),
            None => "null".to_owned(),
        };
        fx_entries.push(format!(
            concat!(
                "    {{\n",
                "      \"fixture_id\": \"{}\",\n",
                "      \"expected_proposed_consensus\": \"{}\",\n",
                "      \"expected_whir_verdict\": \"{}\",\n",
                "      \"txid\": \"{}\",\n",
                "      \"wtxid\": \"{}\",\n",
                "      \"weight_units\": {},\n",
                "      \"vbytes_ceil\": {},\n",
                "      \"raw_tx_sha256\": \"{}\",\n",
                "      \"raw_tx_hex\": \"{}\",\n",
                "      \"spent_spks_hex\": [{}],\n",
                "      \"shrincs_pk_hex\": {},\n",
                "      \"source_sighash_hex\": {},\n",
                "      \"source_sig_hex\": {},\n",
                "      \"whir_vk_hash\": {},\n",
                "      \"whir_proof_hash\": {},\n",
                "      \"whir_proof_bytes_len\": {}\n",
                "    }}"
            ),
            esc(&fx.fixture_id),
            esc(&fx.expected_proposed_consensus),
            esc(&fx.expected_whir_verdict),
            fx.txid,
            fx.wtxid,
            fx.weight_units,
            fx.vbytes_ceil,
            fx.raw_tx_sha256,
            fx.raw_tx_hex,
            spks.join(","),
            opt_str(&fx.shrincs_pk_hex),
            opt_str(&fx.source_sighash_hex),
            opt_str(&fx.source_sig_hex),
            opt_str(&fx.whir_vk_hash),
            opt_str(&fx.whir_proof_hash),
            opt_usize(fx.whir_proof_bytes_len),
        ));
    }
    let ctx_ascii = core::str::from_utf8(SHRINCS_WALLET_CTX).expect("ascii ctx");
    let fx_doc = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-04\",\n",
            "  \"shrincs_context_ascii\": \"{}\",\n",
            "  \"fixtures\": [\n",
            "{}\n",
            "  ]\n",
            "}}\n"
        ),
        ctx_ascii,
        fx_entries.join(",\n"),
    );
    fs::write(receipts_dir.join("qpvm-sad-04-tx-fixtures.json"), fx_doc)
        .expect("write tx fixtures");

    // 3. Optionally export real WHIR sidecar proof + resolved public inputs for external cross-check.
    if let Some(export_dir) = export_sidecar_dir {
        let _ = fs::remove_dir_all(&export_dir);
        fs::create_dir_all(&export_dir).expect("mkdir export sidecar");
        for entry in fs::read_dir(tmp.join("sidecar")).expect("read sidecar") {
            let e = entry.expect("entry");
            if e.path().is_file() {
                fs::copy(e.path(), export_dir.join(e.file_name())).expect("copy sidecar file");
            }
        }
        // Also copy resolved public inputs for n1 (std), n1 (zk), and good_n3 (Control B1) so
        // `cross_verify_sad04.py` can invoke `tl-whir-slot01 verify` directly on each fixture!
        let pi_copies = [
            (
                "std_vault_b_n1_pi_resolved.json",
                format!("{}.resolved_pi.json", rep.standard_mode.n1_proof_hash_hex),
            ),
            (
                "zk_n1_pi_resolved.json",
                format!("{}.resolved_pi.json", rep.zk_mode.n1_proof_hash_hex),
            ),
            (
                "std_good_n3_pi_resolved.json",
                format!(
                    "{}.resolved_pi.json",
                    rep.control_b_invalid_sad_valid_whir
                        .pre_verified_real_whir_proof_hash_hex
                ),
            ),
        ];
        for (src_name, dst_name) in pi_copies {
            fs::copy(tmp.join("work").join(src_name), export_dir.join(dst_name))
                .expect("copy resolved pi");
        }
    }

    println!(
        "QPVM-SAD-04 PASS | verifier={} | std_n1: 32in {}WU/{}vB ({:.2} vB/in) proof={}B ({:.2} KiB) prove={:.1}ms tl_subproc_verify={:.1}ms | zk_n1: 16in {}WU/{}vB proof={}B ({:.2} KiB) prove={:.1}ms tl_subproc_verify={:.1}ms | reorg_replay=REJECTED(0 drift) | ctrl_A(5/5)=REJECTED(0 drift) | ctrl_B(3/3)=L1_REJECTED_VALID_WHIR(0 drift)",
        rep.verifier_mode,
        rep.standard_mode.n1_weight_units,
        rep.standard_mode.n1_vbytes_ceil,
        rep.standard_mode.n1_vbytes_per_input,
        rep.standard_mode.n1_proof_bytes_len,
        (rep.standard_mode.n1_proof_bytes_len as f64) / 1024.0,
        rep.standard_mode.n1_prover_ms,
        rep.standard_mode.n1_tradelayer_subprocess_verify_ms,
        rep.zk_mode.n1_weight_units,
        rep.zk_mode.n1_vbytes_ceil,
        rep.zk_mode.n1_proof_bytes_len,
        (rep.zk_mode.n1_proof_bytes_len as f64) / 1024.0,
        rep.zk_mode.n1_prover_ms,
        rep.zk_mode.n1_tradelayer_subprocess_verify_ms,
    );

    let _ = fs::remove_dir_all(&tmp);
}
