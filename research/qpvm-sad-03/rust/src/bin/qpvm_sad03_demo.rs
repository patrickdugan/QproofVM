//! QPVM-SAD-03 Reproducible Demo & Receipt Exporter:
//! 1. Multi-batch recovery lifecycle qualification across 2 receive batches + change chain +
//!    crash + reorg + 5 signer restarts + Epoch-2 SAD sweep (`receipts/qpvm-sad-03-multi-batch-recovery.json`).
//! 2. TradeLayer Slot 0x01 Keccak-WHIR settlement demo using Recoverable SHRINCS Wallet as the
//!    L1 collateral-consolidation backend (`receipts/qpvm-sad-03-whir-settlement.json`).
//! 3. Reproducible raw transaction fixtures including an explicit wire-valid / proposed-consensus-invalid
//!    negative control proving Bitcoin Core wire decode != proposed consensus acceptance
//!    (`receipts/qpvm-sad-03-tx-fixtures.json`).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;

use qpvm_sad::p2mr::{p2mr_script_pubkey, TxOut};
use qpvm_sad::sha256::{encode_hex, sha256};

use qpvm_sad_wallet::consensus_sim::ProposalConsensusSim;
use qpvm_sad_wallet::policy::{display_hash, DEFAULT_RECOVERY_CSV_BLOCKS};
use qpvm_sad_wallet::shrincs::FxmssStructure;
use qpvm_sad_wallet::wal::CrashBoundary;
use qpvm_sad_wallet::wallet::{RecoverableShrincsWallet, SadSpendRequest};

use qpvm_sad_recovery_whir::keccak::keccak256;
use qpvm_sad_recovery_whir::multi_batch_recovery::run_multi_batch_recovery_qualification;
use qpvm_sad_recovery_whir::whir_backend::{
    build_wire_valid_consensus_invalid_fixture, detect_whir_verifier_from_env,
    encode_zk_settle_op_return, hash_linear_form, Slot01Payout, Slot01PolicyPin,
    Slot01ProofSidecar, Slot01SettleReject, TradeLayerSlot01Node, VaultIdRef,
};

fn synth_seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(43).wrapping_add(i as u8);
    }
    s
}

fn main() {
    let out_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("../../../receipts"));
    fs::create_dir_all(&out_dir).expect("create receipts dir");

    let run_dir = env::temp_dir().join(format!("qpvm_sad_03_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&run_dir);
    fs::create_dir_all(&run_dir).expect("create temp dir");

    // -----------------------------------------------------------------------
    // 1. Multi-Batch Recovery Lifecycle Across Signer Restarts
    // -----------------------------------------------------------------------
    let mbr = run_multi_batch_recovery_qualification(&run_dir.join("mbr"))
        .expect("multi-batch recovery qualification");

    let rec_rows: Vec<String> = mbr
        .recovery_records
        .iter()
        .map(|r| {
            format!(
                concat!(
                    "{{\"label\":\"{}\",\"batch\":\"{}\",\"outpoint\":\"{}:{}\",",
                    "\"confirm_height\":{},\"recovered_at_height\":{},\"csv_blocks\":{},",
                    "\"value_in_sats\":{},\"value_out_sats\":{},\"fee_sats\":{},",
                    "\"weight_units\":{},\"vbytes_ceil\":{},\"txid\":\"{}\",\"wtxid\":\"{}\",",
                    "\"raw_tx_sha256\":\"{}\",\"sign_ms\":{:.3},\"verify_ms\":{:.3}}}"
                ),
                r.label,
                r.batch_tag,
                r.outpoint_txid,
                r.outpoint_vout,
                r.confirm_height,
                r.recovered_at_height,
                r.csv_blocks,
                r.value_in_sats,
                r.value_out_sats,
                r.fee_sats,
                r.weight_units,
                r.vbytes_ceil,
                r.txid_display,
                r.wtxid_display,
                r.raw_tx_sha256,
                r.sign_ms,
                r.verify_ms
            )
        })
        .collect();
    let leaf_st: Vec<String> = mbr
        .epoch1_leaf_statuses
        .iter()
        .map(|(i, s)| format!("{{\"leaf\":{i},\"status\":\"{s}\"}}"))
        .collect();

    let mbr_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-03\",\n",
            "  \"status\": \"{}\",\n",
            "  \"signer_restarts_completed\": {},\n",
            "  \"total_funded_sats\": {},\n",
            "  \"total_hot_sent_to_external_sats\": {},\n",
            "  \"total_hot_fees_sats\": {},\n",
            "  \"total_recovered_input_sats\": {},\n",
            "  \"total_recovered_output_sats\": {},\n",
            "  \"total_recovery_fees_sats\": {},\n",
            "  \"stranded_sats\": {},\n",
            "  \"batch1_confirm_height\": {},\n",
            "  \"batch2_confirm_height\": {},\n",
            "  \"change_c3_confirm_height\": {},\n",
            "  \"premature_csv_rejections\": {},\n",
            "  \"staggered_batch2_locked_at_batch1_unlock\": {},\n",
            "  \"staggered_c3_locked_at_batch2_unlock\": {},\n",
            "  \"cross_batch_recovery_delegation_rejected\": {},\n",
            "  \"mid_recovery_restart_rebroadcast_ok\": {},\n",
            "  \"epoch1_leaf_statuses\": [{}],\n",
            "  \"recovered_utxos_count\": {},\n",
            "  \"epoch2_consolidation\": {{\"inputs\":{},\"weight_units\":{},\"vbytes_ceil\":{},\"vbytes_per_input\":{:.2},\"txid\":\"{}\"}},\n",
            "  \"recovery_transactions\": [\n    {}\n  ]\n",
            "}}\n"
        ),
        mbr.status,
        mbr.signer_restarts_completed,
        mbr.total_funded_sats,
        mbr.total_hot_sent_to_external_sats,
        mbr.total_hot_fees_sats,
        mbr.total_recovered_input_sats,
        mbr.total_recovered_output_sats,
        mbr.total_recovery_fees_sats,
        mbr.stranded_sats,
        mbr.batch1_confirm_height,
        mbr.batch2_confirm_height,
        mbr.change_c3_confirm_height,
        mbr.premature_csv_rejections,
        mbr.staggered_batch2_locked_at_batch1_unlock,
        mbr.staggered_c3_locked_at_batch2_unlock,
        mbr.cross_batch_recovery_delegation_rejected,
        mbr.mid_recovery_restart_rebroadcast_ok,
        leaf_st.join(", "),
        mbr.recovered_utxos_count,
        mbr.epoch2_consolidation_inputs,
        mbr.epoch2_consolidation_weight_units,
        mbr.epoch2_consolidation_vbytes,
        (mbr.epoch2_consolidation_vbytes as f64) / (mbr.epoch2_consolidation_inputs as f64),
        mbr.epoch2_consolidation_txid,
        rec_rows.join(",\n    "),
    );
    fs::write(out_dir.join("qpvm-sad-03-multi-batch-recovery.json"), mbr_json)
        .expect("write mbr json");

    // -----------------------------------------------------------------------
    // 2. TradeLayer Slot 0x01 Keccak-WHIR Settlement Demo using SAD Wallet Backend
    // -----------------------------------------------------------------------
    let tl_dir = run_dir.join("tl_whir_wallet");
    let mut sim = ProposalConsensusSim::new(2000);
    let mut wallet = RecoverableShrincsWallet::create(
        &tl_dir,
        synth_seed(31),
        FxmssStructure::balanced(2).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();
    let fund_id = sha256(b"QPVM-SAD-03:TL-WHIR-DEMO-FUND");
    let batch = wallet
        .derive_and_register_utxo_batch(36, 100_000, fund_id, sim.tip_height + 1, 144)
        .unwrap();
    let (h_fund, ops) = sim.mine_funding_outputs(
        fund_id,
        batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );

    let lf_bytes = b"TL_SLOT01_LOOPED_NET_LINEAR_FORM_2_12_V1".to_vec();
    let policy = Slot01PolicyPin {
        policy_version: 1,
        mode: "standard",
        hash_primitive: "keccak",
        decoding_regime: "johnson",
        security_bits: 128,
        witness_size: 4096,
        pinned_commitment_root: keccak256(b"TL_SLOT01_PINNED_WHIR_ROOT_DEMO"),
        linear_form_hash: hash_linear_form(&lf_bytes),
        target_eval_c0: 42_000,
    };
    let vk_hash = policy.vk_hash();
    let verifier_mode = detect_whir_verifier_from_env();
    let mut tl = TradeLayerSlot01Node::new(*b"REGT", verifier_mode);
    tl.save_snapshot(h_fund);
    let vault = tl.create_vault(
        &fund_id,
        0,
        "owner-recoverable-shrincs-vault",
        batch[0].1.hot_leaf_hash,
        1,
        10_000,
        3_600_000,
        vk_hash,
        h_fund,
    );

    // 32-input SAD collateral consolidation + compact 79 B Slot 0x01 ZK_SETTLE(SeqId(1))!
    let payouts = vec![
        Slot01Payout {
            address: "bcrt1qpayee_a".to_owned(),
            property_id: 1,
            amount: 500,
        },
        Slot01Payout {
            address: "bcrt1qpayee_b".to_owned(),
            property_id: 1,
            amount: 300,
        },
        Slot01Payout {
            address: "bcrt1qpayee_c".to_owned(),
            property_id: 1,
            amount: 200,
        },
    ];
    let sc1 = Slot01ProofSidecar::build_policy_bound(
        *b"REGT",
        vault.vault_id,
        1,
        policy.clone(),
        lf_bytes.clone(),
        payouts,
        [42_000, 0, 0],
    )
    .unwrap();
    let mut req1 = SadSpendRequest::simple(
        "sad03-whir-consolidate-32",
        p2mr_script_pubkey(&sha256(b"QPVM-SAD-03:consolidated-vault-dest")),
        3_196_000,
    );
    req1.explicit_inputs = Some(ops[0..32].to_vec());
    req1.fixed_fee_sats = Some(4_000);
    req1.op_return_payload = Some(encode_zk_settle_op_return(
        VaultIdRef::SeqId(vault.seq_id),
        1,
        &sc1.proof_hash(),
        &sc1.payout_commitment().unwrap(),
    ));
    let b1 = wallet
        .build_and_sign_sad_spend(&req1, CrashBoundary::None)
        .unwrap();
    let out1 = tl
        .apply_consolidated_whir_settlement(&mut sim, &b1.raw_tx, Some(&sc1), None)
        .unwrap();

    // Negative control: valid 2-input SAD consolidation + 1-bit-flipped WHIR proof -> REJECT, 0 drift!
    let mh_snap = tl.main_hash;
    let mut sc_bad = Slot01ProofSidecar::build_policy_bound(
        *b"REGT",
        vault.vault_id,
        2,
        policy.clone(),
        lf_bytes,
        vec![Slot01Payout {
            address: "bcrt1qattacker".to_owned(),
            property_id: 1,
            amount: 100,
        }],
        [42_000, 0, 0],
    )
    .unwrap();
    sc_bad.proof_bytes[40] ^= 1;
    let mut req_bad = SadSpendRequest::simple(
        "sad03-whir-neg-bitflip",
        p2mr_script_pubkey(&sha256(b"QPVM-SAD-03:neg-dest")),
        198_000,
    );
    req_bad.explicit_inputs = Some(ops[32..34].to_vec());
    req_bad.fixed_fee_sats = Some(2_000);
    req_bad.op_return_payload = Some(encode_zk_settle_op_return(
        VaultIdRef::SeqId(vault.seq_id),
        2,
        &sc_bad.proof_hash(),
        &sc_bad.payout_commitment().unwrap(),
    ));
    let b_bad = wallet
        .build_and_sign_sad_spend(&req_bad, CrashBoundary::None)
        .unwrap();
    let rej_bad = tl
        .apply_consolidated_whir_settlement(&mut sim, &b_bad.raw_tx, Some(&sc_bad), None)
        .unwrap_err();
    assert!(matches!(rej_bad, Slot01SettleReject::WhirVerificationFailed(_)));
    assert_eq!(tl.main_hash, mh_snap);

    // Build explicit wire-valid / proposed-consensus-invalid negative control fixture!
    let bad_consensus_tx = build_wire_valid_consensus_invalid_fixture(
        ops[34].txid,
        ops[34].vout,
        batch[34].1.delegate_witness(),
        p2mr_script_pubkey(&sha256(b"QPVM-SAD-03:wire-valid-sad-invalid")),
    );
    let bad_raw = bad_consensus_tx.serialize_bip141();
    let bad_wb = bad_consensus_tx.weight_breakdown(qpvm_sad_wallet::policy::DELEGATION_LEAF_VERSION);
    assert!(sim.validate_raw_tx(&bad_raw).is_err());

    let whir_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-03\",\n",
            "  \"scope\": \"Recoverable SHRINCS Wallet as L1 collateral-consolidation backend for TradeLayer Slot 0x01 Keccak-WHIR settlement. SAD and WHIR are independently verified; neither implies the other.\",\n",
            "  \"verifier_mode\": \"{}\",\n",
            "  \"vault_seq_id\": {},\n",
            "  \"vault_id_hex\": \"{}\",\n",
            "  \"vk_hash_hex\": \"{}\",\n",
            "  \"pinned_commitment_root_hex\": \"{}\",\n",
            "  \"proof_hash_hex\": \"{}\",\n",
            "  \"payout_commitment_hex\": \"{}\",\n",
            "  \"l1_consolidation_inputs\": 32,\n",
            "  \"l1_weight_units\": {},\n",
            "  \"l1_vbytes_ceil\": {},\n",
            "  \"l1_vbytes_per_input\": {:.2},\n",
            "  \"l1_shrincs_stateful_sigs\": {},\n",
            "  \"l1_sad_delegated_inputs\": {},\n",
            "  \"l1_txid\": \"{}\",\n",
            "  \"op_return_payload_bytes\": 79,\n",
            "  \"whir_verify_ms\": {:.4},\n",
            "  \"nonce_after\": {},\n",
            "  \"total_payout_atoms\": {},\n",
            "  \"remaining_vault_balance\": {},\n",
            "  \"payee_balances\": {{\"bcrt1qpayee_a\":{},\"bcrt1qpayee_b\":{},\"bcrt1qpayee_c\":{}}},\n",
            "  \"main_hash_before\": \"{}\",\n",
            "  \"main_hash_after\": \"{}\",\n",
            "  \"tampered_whir_rejected_zero_drift\": true,\n",
            "  \"wire_valid_consensus_invalid_negative_control_rejected\": true\n",
            "}}\n"
        ),
        out1.verifier_mode,
        out1.vault_seq_id,
        encode_hex(&out1.vault_id),
        encode_hex(&vk_hash),
        encode_hex(&policy.pinned_commitment_root),
        encode_hex(&sc1.proof_hash()),
        encode_hex(&sc1.payout_commitment().unwrap()),
        out1.l1_receipt.weight.weight_units,
        out1.l1_receipt.weight.vbytes_ceil,
        (out1.l1_receipt.weight.vbytes_ceil as f64) / 32.0,
        out1.l1_receipt.shrincs_stateful_sigs_verified,
        out1.l1_receipt.sad_delegated_inputs,
        encode_hex(&display_hash(&out1.l1_receipt.txid)),
        out1.whir_verify_ms,
        out1.new_nonce,
        out1.total_payout_atoms,
        out1.remaining_vault_balance,
        tl.balance_of("bcrt1qpayee_a", 1),
        tl.balance_of("bcrt1qpayee_b", 1),
        tl.balance_of("bcrt1qpayee_c", 1),
        encode_hex(&out1.main_hash_before),
        encode_hex(&out1.main_hash_after),
    );
    fs::write(out_dir.join("qpvm-sad-03-whir-settlement.json"), whir_json)
        .expect("write whir json");

    let e2_spks: Vec<String> = mbr
        .epoch2_consolidation_spent_spks_hex
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect();
    let tl_spks: Vec<String> = b1
        .spent_outputs
        .iter()
        .map(|o| format!("\"{}\"", encode_hex(&o.script_pubkey)))
        .collect();

    let fixtures_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-03\",\n",
            "  \"scope\": \"Reproducible BIP 141/144 fixtures explicitly separating wire-syntax decoding from proposed BIP 360 / BIP 2435 / PQ consensus acceptance.\",\n",
            "  \"shrincs_context_ascii\": \"QPVM-SAD-02:P2MR:SHRINCS\",\n",
            "  \"fixtures\": [\n",
            "    {{\"fixture_id\":\"epoch2_post_recovery_consolidation_12inputs\",\"expected_proposed_consensus\":\"ACCEPT\",\"inputs\":12,\"txid\":\"{}\",\"wtxid\":\"{}\",\"raw_tx_sha256\":\"{}\",\"weight_units\":{},\"vbytes_ceil\":{},\"shrincs_pk_hex\":\"{}\",\"source_sighash_hex\":\"{}\",\"source_sig_hex\":\"{}\",\"raw_tx_hex\":\"{}\",\"spent_spks_hex\":[{}]}},\n",
            "    {{\"fixture_id\":\"tradelayer_slot01_whir_consolidation_32inputs\",\"expected_proposed_consensus\":\"ACCEPT\",\"inputs\":32,\"txid\":\"{}\",\"wtxid\":\"{}\",\"raw_tx_sha256\":\"{}\",\"weight_units\":{},\"vbytes_ceil\":{},\"shrincs_pk_hex\":\"{}\",\"source_sighash_hex\":\"{}\",\"source_sig_hex\":\"{}\",\"raw_tx_hex\":\"{}\",\"spent_spks_hex\":[{}]}},\n",
            "    {{\"fixture_id\":\"wire_valid_proposed_consensus_invalid_orphan_delegate\",\"expected_proposed_consensus\":\"REJECT_UNSATISFIED_DELEGATE\",\"inputs\":1,\"txid\":\"{}\",\"wtxid\":\"{}\",\"raw_tx_sha256\":\"{}\",\"weight_units\":{},\"vbytes_ceil\":{},\"shrincs_pk_hex\":\"\",\"source_sighash_hex\":\"\",\"source_sig_hex\":\"\",\"raw_tx_hex\":\"{}\",\"spent_spks_hex\":[\"{}\"]}}\n",
            "  ]\n",
            "}}\n"
        ),
        mbr.epoch2_consolidation_txid,
        encode_hex(&qpvm_sad::p2mr::Transaction::deserialize_bip141(&qpvm_sad::sha256::decode_hex(&mbr.epoch2_consolidation_raw_tx_hex).unwrap()).unwrap().wtxid_display()),
        encode_hex(&sha256(&qpvm_sad::sha256::decode_hex(&mbr.epoch2_consolidation_raw_tx_hex).unwrap())),
        mbr.epoch2_consolidation_weight_units,
        mbr.epoch2_consolidation_vbytes,
        mbr.epoch2_shrincs_pk_hex,
        mbr.epoch2_source_sighash_hex,
        mbr.epoch2_source_sig_hex,
        mbr.epoch2_consolidation_raw_tx_hex,
        e2_spks.join(","),
        encode_hex(&display_hash(&out1.l1_receipt.txid)),
        encode_hex(&display_hash(&out1.l1_receipt.wtxid)),
        encode_hex(&out1.l1_receipt.raw_tx_sha256),
        out1.l1_receipt.weight.weight_units,
        out1.l1_receipt.weight.vbytes_ceil,
        encode_hex(&wallet.shrincs_pk),
        encode_hex(&b1.sighash),
        encode_hex(&b1.tx.inputs[0].witness[0]),
        encode_hex(&b1.raw_tx),
        tl_spks.join(","),
        encode_hex(&bad_consensus_tx.txid_display()),
        encode_hex(&bad_consensus_tx.wtxid_display()),
        encode_hex(&sha256(&bad_raw)),
        bad_wb.weight_units,
        bad_wb.vbytes_ceil,
        encode_hex(&bad_raw),
        encode_hex(&batch[34].1.script_pubkey),
    );
    fs::write(out_dir.join("qpvm-sad-03-tx-fixtures.json"), fixtures_json)
        .expect("write fixtures json");

    let _ = fs::remove_dir_all(&run_dir);
    println!("QPVM-SAD-03_DEMO_OK receipts={}", out_dir.display());
}
