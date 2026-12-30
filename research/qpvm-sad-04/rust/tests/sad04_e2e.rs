//! QPVM-SAD-04 End-to-End Integration Tests:
//! Real `tl-whir-slot01` (2^12 Keccak-WHIR, Johnson 128-bit, Standard + `--zk`) +
//! Real `TradeLayer-Rust` (`DurableEconomicChain` + `Slot01SubprocessVerifier` + `TLRG\x05`) +
//! Real `RecoverableShrincsWallet` / `ProposalConsensusSim`. Zero mocks.

#![forbid(unsafe_code)]

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use qpvm_sad_integrated_whir::harness::{
    require_real_whir_binary, run_full_sad04_qualification,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn real_tl_whir_slot01_tradelayer_rust_sad_integration_reorg_and_cross_layer_controls() {
    let bin = require_real_whir_binary();
    let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp = std::env::temp_dir().join(format!("qpvm_sad04_e2e_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir tmp");

    let rep = run_full_sad04_qualification(&bin, &tmp);

    assert_eq!(rep.status, "PASS");
    assert_eq!(
        rep.verifier_mode,
        "real_tl_whir_slot01_subprocess_via_tradelayer_rust"
    );

    // 1. Standard mode (2^12 Keccak-WHIR Johnson 128-bit): 32-input compact n1 + full n2 + journal reload.
    assert_eq!(rep.standard_mode.mode, "Standard");
    assert_eq!(rep.standard_mode.hash_primitive, "Keccak");
    assert_eq!(rep.standard_mode.decoding_regime, "Johnson");
    assert_eq!(rep.standard_mode.security_bits, 128);
    assert_eq!(rep.standard_mode.n1_inputs, 32);
    assert_eq!(rep.standard_mode.n1_shrincs_sigs, 1);
    assert_eq!(rep.standard_mode.n1_sad_delegates, 31);
    assert_eq!(rep.standard_mode.n1_op_return_frame_bytes, 79);
    assert_eq!(rep.standard_mode.n2_op_return_frame_bytes, 107);
    assert!(rep.standard_mode.n1_proof_bytes_len > 10_000);
    assert!(rep.standard_mode.n2_proof_bytes_len > 10_000);
    assert!(rep.standard_mode.n2_reused_identical_pinned_root);
    assert_eq!(rep.standard_mode.final_vault_balance, 8_800);
    assert_eq!(rep.standard_mode.final_vault_nonce, 2);
    assert_eq!(rep.standard_mode.payee_a_balance, 600);
    assert_eq!(rep.standard_mode.payee_b_balance, 350);
    assert_eq!(rep.standard_mode.payee_c_balance, 250);
    assert!(rep.standard_mode.durable_journal_reload_verified);

    // 2. Zero-Knowledge mode (`--zk`): 16-input compact n1 + full n2 reusing identical pinned root.
    assert_eq!(rep.zk_mode.mode, "ZeroKnowledge");
    assert_eq!(rep.zk_mode.hash_primitive, "Keccak");
    assert_eq!(rep.zk_mode.decoding_regime, "Johnson");
    assert_eq!(rep.zk_mode.security_bits, 128);
    assert_eq!(rep.zk_mode.n1_inputs, 16);
    assert!(rep.zk_mode.n1_proof_bytes_len > 10_000);
    assert!(rep.zk_mode.n2_reused_identical_pinned_root);
    assert_eq!(rep.zk_mode.final_vault_balance, 8_800);
    assert_eq!(rep.zk_mode.final_vault_nonce, 2);
    assert!(rep.zk_mode.durable_journal_reload_verified);

    // 3. Joint two-layer reorg + seq_id reassignment safety + monotonic OTS non-reuse.
    let r = &rep.reorg_seq_id_safety;
    assert_ne!(r.vault_a_id_hex, r.vault_b_id_hex);
    assert_eq!(r.shared_seq_id, 1);
    assert!(r.fork_a_leaf_preserved_signed_after_reorg);
    assert!(r.tradelayer_next_seq_restored_after_disk_reload);
    assert!(r.fork_a_proof_replay_on_vault_b_l1_accepted);
    assert!(r.fork_a_proof_replay_on_vault_b_tl_rejected);
    assert!(r.zero_drift_on_reorg_replay);

    // 4. Control A (VALID_SAD + INVALID_WHIR -> 5 real subprocess attacks rejected with 0 drift).
    let ca = &rep.control_a_valid_sad_invalid_whir;
    assert!(ca.a1_bitflip_real_whir_l1_accepted_tl_rejected);
    assert!(ca.a2_rogue_dummy_witness_real_whir_l1_accepted_tl_rejected);
    assert!(ca.a3_rogue_linear_form_l1_accepted_tl_rejected);
    assert!(ca.a4_payout_plus_one_tamper_l1_accepted_tl_rejected);
    assert!(ca.a5_nonce_replay_l1_accepted_tl_rejected);
    assert!(ca.zero_tradelayer_drift_across_all_control_a);

    // 5. Control B (INVALID_SAD + VALID_WHIR -> pre-verified real WHIR, 3 L1 attacks rejected before TradeLayer).
    let cb = &rep.control_b_invalid_sad_valid_whir;
    assert_eq!(cb.pre_verified_real_whir_proof_hash_hex.len(), 64);
    assert!(cb.b1_orphan_delegate_l1_rejected_tl_unmutated);
    assert!(cb.b2_bitflip_shrincs_sig_l1_rejected_tl_unmutated);
    assert!(cb.b3_cross_party_anyof_rejected_tl_unmutated);
    assert!(cb.zero_l1_and_tradelayer_drift_across_all_control_b);

    let _ = fs::remove_dir_all(&tmp);
}
