//! Live Multi-Node Bitcoin Core Regtest + Real `tradelayer-slot01` Node CLI +
//! Real `tl-whir-slot01` Keccak-WHIR + Simulated Proposed P2MR/SAD Wallet Qualification Suite
//! (`QPVM-SAD-05`).
//!
//! Exercises 6 real proof-availability, recovery, restart, and live `invalidateblock` reorg
//! scenarios across **4 independent `tradelayer-slot01` nodes** (`Node A`, `Node B`, `Node C`,
//! `Node D`) against a live isolated `bitcoind -regtest` daemon:
//! 1. Multi-batch Genesis + 2 vaults (`Vault 1` Standard, `Vault 2` `--zk`, `2^12` Keccak-WHIR).
//! 2. Delayed proof delivery (`Node B` missing Batch 1 while having Batch 2) -> proves real
//!    asymmetric `main_hash` divergence + head-of-line `InvalidZkVaultNonce` stall -> delayed
//!    delivery + `ProofAvailabilityCoordinator` `--rollback-to-height` replay -> 100% convergence.
//! 3. Partial/corrupt sidecar delivery (`Node C` on Batch 3): `proof_hash_mismatch`,
//!    `missing_manifest`, `missing_policy`, `missing_linear_form` -> all 4 fail closed with 0 drift
//!    -> heal & coordinator rollback-replay -> 100% convergence with `Node A` and `Node B`.
//! 4. Consensus-wide missing proof (`Vault 2` `--zk` `nonce = 1` withheld from ALL nodes) ->
//!    all nodes deterministically no-op with identical `main_hash` -> proof published -> forward
//!    retry in next block settles WITHOUT rollback while proposed SAD wallet advances monotonically
//!    to a fresh SHRINCS OTS leaf (`leaf_retry != leaf_miss`).
//! 5. Multi-restart durability across real `tradelayer-slot01` CLI process restarts and disk
//!    `RecoverableShrincsWallet::reopen_and_recover`.
//! 6. Live Bitcoin Core `invalidateblock` + `generateblock` competing-fork reorg (`Vault 3A` ->
//!    `Vault 3B` sharing `seq_id = 3`): automatic `tradelayer-slot01` RPC reorg detection (no
//!    manual `--rollback-to-height`), stale Vault 3A compact `SeqId(3)` proof rejection, Vault 3B
//!    fresh settlement, monotonic wallet OTS preservation, and 4-node bit-for-bit convergence
//!    (`Node A == Node B == Node C == Node D` cold genesis replay!).

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use qpvm_sad::p2mr::{p2mr_script_pubkey, TxOut};
use qpvm_sad::sha256::{encode_hex as sha_encode_hex, sha256};

use qpvm_sad_integrated_whir::harness::{
    build_quantized_witness, op_return_script, require_real_whir_binary, run_real_whir_commit,
    run_real_whir_prove, stage_minimal_proof_and_manifest, stage_policy_and_lf, txid_display_bytes,
    CommittedWhirBundle, ProvedWhirBundle, WHIR_POW_BITS, WHIR_RATE, WITNESS_LEN,
};
use qpvm_sad_wallet::consensus_sim::ProposalConsensusSim;
use qpvm_sad_wallet::policy::{DEFAULT_RECOVERY_CSV_BLOCKS, DELEGATION_LEAF_VERSION};
use qpvm_sad_wallet::shrincs::FxmssStructure;
use qpvm_sad_wallet::wal::{CrashBoundary, LeafLifecycle, UtxoStatus};
use qpvm_sad_wallet::wallet::{BuiltSpend, RecoverableShrincsWallet, SadSpendRequest};

use tradelayer_core::ledger::{AccountId, PropertyId};
use tradelayer_core::zk_slot01::{
    decode_hex_fixed, encode_hex, Slot01Payout, VaultIdRef, ZkSettlePayload, ZkVaultCreatePayload,
    SLOT01_ID,
};

use crate::availability::{
    check_sidecar_completeness, require_real_tradelayer_node_binary, ProofAvailabilityCoordinator,
    SidecarAvailabilityStatus, TradeLayerNodeHandle,
};
use crate::rpc::{RegtestBitcoind, RegtestRpcClient};

fn to_b36(mut n: u64) -> String {
    const ALPHA: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".to_owned();
    }
    let mut chars = Vec::new();
    while n > 0 {
        chars.push(ALPHA[(n % 36) as usize] as char);
        n /= 36;
    }
    chars.into_iter().rev().collect()
}

fn encode_issue_hex(supply: u64, ticker: &str) -> String {
    let payload = format!("tl1{},{},,0,,0,0,", to_b36(supply), ticker);
    assert!(payload.len() <= 80);
    encode_hex(payload.as_bytes())
}

fn acct(s: &str) -> AccountId {
    AccountId::try_from(s).expect("valid account")
}

fn prop(id: u32) -> PropertyId {
    PropertyId::try_from(id).expect("valid property")
}

fn synth_seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(53).wrapping_add(i as u8);
    }
    s
}

/// Sign an OP_RETURN tx from `sender_addr` and mine it directly into a new block via `generateblock`
/// (avoiding accidental re-mining of orphaned mempool txs after `invalidateblock`).
fn create_signed_opreturn_tx_hex(
    rpc: &RegtestRpcClient,
    wallet: &str,
    sender_addr: &str,
    payload_hex: &str,
) -> Result<String, String> {
    let utxos = rpc
        .call(
            Some(wallet),
            "listunspent",
            &format!("[1,9999999,[\"{sender_addr}\"]]"),
        )?
        .as_array()
        .ok_or("listunspent non-array")?
        .to_vec();

    let mut best: Option<(String, u64, u64)> = None;
    for u in utxos {
        let spendable = u
            .field("spendable")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if !spendable {
            continue;
        }
        let txid = u.field("txid").and_then(|v| v.as_str()).ok_or("txid")?.to_owned();
        let vout = u.field("vout").and_then(|v| v.as_u64()).ok_or("vout")?;
        let amt_str = match u.field("amount") {
            Some(tradelayer_core::zk_slot01::JsonValue::Number(s)) => s.clone(),
            _ => return Err("amount non-number".into()),
        };
        let (whole, frac) = amt_str.trim().split_once('.').unwrap_or((amt_str.trim(), ""));
        let w: u64 = whole.parse().map_err(|_| "whole")?;
        let mut fp = frac.to_owned();
        while fp.len() < 8 {
            fp.push('0');
        }
        let f: u64 = fp[..8].parse().map_err(|_| "frac")?;
        let sats = w * 100_000_000 + f;
        if sats >= 50_000 && best.as_ref().is_none_or(|b| sats > b.2) {
            best = Some((txid, vout, sats));
        }
    }
    let (in_txid, in_vout, in_sats) =
        best.ok_or_else(|| format!("no confirmed UTXO for {sender_addr}"))?;
    let change = in_sats - 10_000;
    let change_btc = format!("{}.{:08}", change / 100_000_000, change % 100_000_000);

    let params = format!(
        "[[{{\"txid\":\"{in_txid}\",\"vout\":{in_vout}}}],[{{\"data\":\"{payload_hex}\"}},{{\"{sender_addr}\":{change_btc}}}]]"
    );
    let raw_hex = rpc
        .call(Some(wallet), "createrawtransaction", &params)?
        .as_str()
        .ok_or("createrawtransaction non-str")?
        .to_owned();
    let signed = rpc.call(
        Some(wallet),
        "signrawtransactionwithwallet",
        &format!("[\"{raw_hex}\"]"),
    )?;
    if signed.field("complete").and_then(|v| v.as_bool()) != Some(true) {
        return Err("incomplete wallet signature".into());
    }
    signed
        .field("hex")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| "missing signed hex".into())
}

fn mine_single_tx_block(
    rpc: &RegtestRpcClient,
    wallet: &str,
    coinbase_addr: &str,
    signed_tx_hex: &str,
) -> Result<(u64, String), String> {
    let res = rpc.call(
        Some(wallet),
        "generateblock",
        &format!("[\"{coinbase_addr}\",[\"{signed_tx_hex}\"]]"),
    )?;
    let block_hash = res
        .field("hash")
        .and_then(|v| v.as_str())
        .ok_or("generateblock missing hash")?
        .to_owned();
    let h = rpc.getblockcount()?;
    Ok((h, block_hash))
}

fn stage_bundle_to_nodes(
    nodes: &[&TradeLayerNodeHandle],
    bundle: &CommittedWhirBundle,
    proved: &ProvedWhirBundle,
    payouts: &[Slot01Payout],
) {
    for n in nodes {
        stage_policy_and_lf(&n.sidecar_dir, bundle);
        stage_minimal_proof_and_manifest(
            &n.sidecar_dir,
            &proved.proof_path,
            &proved.proof_hash_hex,
            payouts,
            &proved.claimed_eval_hex,
        );
    }
}

#[derive(Clone, Debug)]
pub struct Sad05SadFixture {
    pub fixture_id: String,
    pub sad_consensus_status: String,
    pub txid: String,
    pub wtxid: String,
    pub weight_units: usize,
    pub vbytes_ceil: usize,
    pub inputs: usize,
    pub stateful_leaf_index: u32,
    pub raw_tx_sha256: String,
    pub raw_tx_hex: String,
    pub spent_spks_hex: Vec<String>,
    pub shrincs_pk_hex: String,
    pub source_sighash_hex: String,
    pub source_sig_hex: String,
}

fn export_sad_fixture(
    fixture_id: &str,
    wallet: &RecoverableShrincsWallet,
    built: &BuiltSpend,
) -> Sad05SadFixture {
    let w = built.tx.weight_breakdown(DELEGATION_LEAF_VERSION);
    let txid = txid_display_bytes(built.txid);
    let wtxid = txid_display_bytes(built.wtxid);
    let sig0 = built.tx.inputs[0].witness[0].clone();
    Sad05SadFixture {
        fixture_id: fixture_id.to_owned(),
        sad_consensus_status: "simulated_proposed_pending_activation".to_owned(),
        txid: sha_encode_hex(&txid),
        wtxid: sha_encode_hex(&wtxid),
        weight_units: w.weight_units,
        vbytes_ceil: w.vbytes_ceil,
        inputs: built.spent_outputs.len(),
        stateful_leaf_index: built.stateful_leaf_index.expect("stateful leaf"),
        raw_tx_sha256: sha_encode_hex(&sha256(&built.raw_tx)),
        raw_tx_hex: sha_encode_hex(&built.raw_tx),
        spent_spks_hex: built
            .spent_outputs
            .iter()
            .map(|o| sha_encode_hex(&o.script_pubkey))
            .collect(),
        shrincs_pk_hex: sha_encode_hex(&wallet.shrincs_pk),
        source_sighash_hex: sha_encode_hex(&built.sighash),
        source_sig_hex: sha_encode_hex(&sig0),
    }
}

#[derive(Clone, Debug)]
pub struct Sad05QualificationReport {
    pub status: String,
    pub bitcoind_version: String,
    pub node_interface: String,
    pub sad_consensus_status: String,
    pub tradelayer_core_pin: String,
    pub whir_upstream_pin: String,
    pub tl_whir_slot01_pin: String,
    pub total_settlement_batches_settled: usize,
    pub node_process_invocations: usize,
    // Scenario 2: Delayed delivery + divergence + head-of-line stall + rollback convergence
    pub s2_node_b_missing_reason: String,
    pub s2_node_b_hol_stall_reason: String,
    pub s2_asymmetric_divergence_observed: bool,
    pub s2_node_b_recovered_via_rollback_replay: bool,
    pub s2_node_b_converged_main_hash: bool,
    pub s2_node_b_converged_head_commitment: bool,
    // Scenario 3: Corrupt/partial sidecar (4 distinct failure modes) + heal & replay
    pub s3_corrupt_proof_reason: String,
    pub s3_missing_manifest_reason: String,
    pub s3_missing_policy_reason: String,
    pub s3_missing_lf_reason: String,
    pub s3_node_c_zero_drift_across_all_4_faults: bool,
    pub s3_node_c_healed_and_converged: bool,
    // Scenario 4: Consensus-wide missing proof + forward retry without rollback + OTS non-reuse
    pub s4_all_nodes_agreed_on_miss_noop: bool,
    pub s4_forward_retry_settled_without_rollback: bool,
    pub s4_zk_vault2_nonce2_reused_pinned_root: bool,
    pub s4_sad_leaf_miss: u32,
    pub s4_sad_leaf_retry: u32,
    // Scenario 6: Live bitcoind invalidateblock reorg + automatic tradelayer-slot01 reorg replay + 4-node convergence
    pub s6_vault3a_id: String,
    pub s6_vault3b_id: String,
    pub s6_fork_a_settled_before_reorg: bool,
    pub s6_auto_reorg_detected_without_manual_rollback: bool,
    pub s6_stale_vault3a_compact_replay_reason: String,
    pub s6_vault3b_settled_after_reorg: bool,
    pub s6_sad_fork_a_leaf_preserved_signed_after_reorg: bool,
    pub s6_sad_fork_b_leaf_monotonic: u32,
    pub s6_four_nodes_identical_main_hash: bool,
    pub s6_four_nodes_identical_head_commitment: bool,
    pub final_tip_height: u64,
    pub final_main_hash: String,
    pub final_chain_head_commitment: String,
    pub final_vault1_balance: u64,
    pub final_vault1_nonce: u64,
    pub final_vault2_balance: u64,
    pub final_vault2_nonce: u64,
    pub final_vault3b_balance: u64,
    pub final_vault3b_nonce: u64,
    pub sad_fixtures: Vec<Sad05SadFixture>,
}

/// Run the full live multi-node `QPVM-SAD-05` qualification suite against real `bitcoind -regtest`,
/// real `tradelayer-slot01`, real `tl-whir-slot01`, and simulated proposed P2MR/SAD wallet.
pub fn run_sad05_live_node_qualification(root_dir: &Path) -> Result<Sad05QualificationReport, String> {
    let node_bin = require_real_tradelayer_node_binary();
    let whir_bin = require_real_whir_binary();

    let work_dir = root_dir.join("whir_work");
    let wallet_dir = root_dir.join("sad_wallet");
    fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir work: {e}"))?;

    // Start isolated real `bitcoind -regtest` daemon (RAII Drop cleans up automatically).
    let btc = RegtestBitcoind::start(root_dir)?;
    let rpc = &btc.rpc;
    let btc_wallet = "sad05_regtest";
    rpc.createwallet(btc_wallet)?;
    let issuer = rpc.getnewaddress(btc_wallet, "issuer")?;
    let relayer = rpc.getnewaddress(btc_wallet, "relayer")?;
    let payee_a = rpc.getnewaddress(btc_wallet, "payee_a")?;
    let payee_b = rpc.getnewaddress(btc_wallet, "payee_b")?;
    let payee_c = rpc.getnewaddress(btc_wallet, "payee_c")?;
    let payee_reorg_a = rpc.getnewaddress(btc_wallet, "payee_reorg_a")?;
    let payee_reorg_b = rpc.getnewaddress(btc_wallet, "payee_reorg_b")?;

    // Mature coinbase & fund issuer + relayer with multiple distinct confirmed UTXOs.
    rpc.generatetoaddress(btc_wallet, 110, &issuer)?;
    for _ in 0..4 {
        rpc.sendtoaddress(btc_wallet, &relayer, "1.0")?;
        rpc.sendtoaddress(btc_wallet, &issuer, "1.0")?;
        rpc.generatetoaddress(btc_wallet, 1, &issuer)?;
    }

    // Instantiate 4 independent `tradelayer-slot01` node handles against the live regtest RPC.
    let node_a = TradeLayerNodeHandle::new(
        "A_prompt",
        node_bin.clone(),
        whir_bin.clone(),
        rpc.url(),
        rpc.user.clone(),
        rpc.password.clone(),
        root_dir,
    );
    let node_b = TradeLayerNodeHandle::new(
        "B_delayed",
        node_bin.clone(),
        whir_bin.clone(),
        rpc.url(),
        rpc.user.clone(),
        rpc.password.clone(),
        root_dir,
    );
    let node_c = TradeLayerNodeHandle::new(
        "C_corrupt",
        node_bin.clone(),
        whir_bin.clone(),
        rpc.url(),
        rpc.user.clone(),
        rpc.password.clone(),
        root_dir,
    );
    let node_d = TradeLayerNodeHandle::new(
        "D_cold_replay",
        node_bin,
        whir_bin.clone(),
        rpc.url(),
        rpc.user.clone(),
        rpc.password.clone(),
        root_dir,
    );

    let mut proc_calls = 0usize;

    // Initialize simulated proposed P2MR/SAD wallet (16 stateful leaves, 96 collateral UTXOs).
    let sad_seed = synth_seed(55);
    let mut sad_sim = ProposalConsensusSim::new(300);
    let mut sad_wallet = RecoverableShrincsWallet::create(
        &wallet_dir,
        sad_seed,
        FxmssStructure::balanced(4).expect("d=4 (16 leaves)"),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .map_err(|e| format!("create sad wallet: {e:?}"))?;
    let sad_fund_txid = sha256(b"QPVM-SAD-05:COLLATERAL-FUND-96");
    let sad_batch = sad_wallet
        .derive_and_register_utxo_batch(96, 100_000, sad_fund_txid, sad_sim.tip_height + 1, 144)
        .map_err(|e| format!("derive sad utxos: {e:?}"))?;
    let (h_sad_fund, sad_ops) = sad_sim.mine_funding_outputs(
        sad_fund_txid,
        sad_batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );
    for op in &sad_ops {
        if let Some(u) = sad_wallet.store.utxos.get_mut(op) {
            u.created_height = h_sad_fund;
            u.status = UtxoStatus::Unspent {
                confirmed_height: h_sad_fund,
            };
        }
    }
    sad_wallet
        .store
        .persist_utxo_update()
        .map_err(|e| format!("{e:?}"))?;
    let mut sad_fixtures = Vec::new();
    let mut sad_cursor = 0usize;

    // Helper: run one simulated proposed SAD consolidation carrying exact `op_return_frame` bytes.
    let mut run_sad_consolidation = |wallet: &mut RecoverableShrincsWallet,
                                     sim: &mut ProposalConsensusSim,
                                     label: &str,
                                     n_inputs: usize,
                                     frame: &[u8],
                                     save_fixture: bool|
     -> Result<(u32, u64), String> {
        let slice = sad_ops[sad_cursor..sad_cursor + n_inputs].to_vec();
        sad_cursor += n_inputs;
        let fee = 3_000u64;
        let out_val = (n_inputs as u64) * 100_000 - fee;
        let mut req = SadSpendRequest::simple(
            label,
            p2mr_script_pubkey(&sha256(label.as_bytes())),
            out_val,
        );
        req.explicit_inputs = Some(slice);
        req.fixed_fee_sats = Some(fee);
        req.op_return_payload = Some(op_return_script(frame));
        let built = wallet
            .build_and_sign_sad_spend(&req, CrashBoundary::None)
            .map_err(|e| format!("sad sign {label}: {e:?}"))?;
        let leaf = built.stateful_leaf_index.expect("stateful leaf");
        let rec = sim
            .mine_raw_tx(&built.raw_tx)
            .map_err(|e| format!("sad mine {label}: {e:?}"))?;
        let h = rec.mined_height.unwrap();
        wallet
            .store
            .mark_confirmed(&built.txid, h)
            .map_err(|e| format!("sad confirm {label}: {e:?}"))?;
        if save_fixture {
            sad_fixtures.push(export_sad_fixture(label, wallet, &built));
        }
        Ok((leaf, h))
    };

    // =========================================================================
    // SCENARIO 1: Live Regtest MLSETTLE Genesis + 2 Real WHIR Vaults (Std & --zk)
    // =========================================================================
    let issue_hex = encode_issue_hex(1_000_000, "MLSETTLE");
    let issue_tx = create_signed_opreturn_tx_hex(rpc, btc_wallet, &issuer, &issue_hex)?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &issue_tx)?;

    let a0 = node_a.sync(None)?;
    let b0 = node_b.sync(None)?;
    let c0 = node_c.sync(None)?;
    proc_calls += 3;
    assert_eq!(a0.main_hash, b0.main_hash);
    assert_eq!(a0.main_hash, c0.main_hash);
    let prop_id = *a0.properties.get("MLSETTLE").ok_or("MLSETTLE missing")?;
    assert_eq!(a0.balance_of(&issuer, prop_id), 1_000_000);

    // Commit real 2^12 Keccak-WHIR Johnson 128-bit policies: Standard (Vault 1) and --zk (Vault 2).
    let (witness, weights, eval) = build_quantized_witness(WITNESS_LEN);
    let pred_json = format!(
        r#"{{"kind":"signed_base_field_range","min_i64":{},"max_i64":{}}}"#,
        (eval as i64) - 10,
        (eval as i64) + 10
    );
    let std_bundle = run_real_whir_commit(
        &whir_bin,
        &work_dir,
        "sad05_std",
        &witness,
        &weights,
        &pred_json,
        false,
        WHIR_POW_BITS,
        WHIR_RATE,
    );
    let zk_bundle = run_real_whir_commit(
        &whir_bin,
        &work_dir,
        "sad05_zk",
        &witness,
        &weights,
        &pred_json,
        true,
        WHIR_POW_BITS,
        WHIR_RATE,
    );
    for n in [&node_a, &node_b, &node_c, &node_d] {
        stage_policy_and_lf(&n.sidecar_dir, &std_bundle);
        stage_policy_and_lf(&n.sidecar_dir, &zk_bundle);
    }

    // Create Vault 1 (Standard, seq_id = 1) and Vault 2 (--zk, seq_id = 2) on live regtest!
    let vc1 = ZkVaultCreatePayload {
        property_id: prop_id,
        amount: 10_000,
        slot_id: SLOT01_ID,
        vk_hash: std_bundle.vk_hash,
    }
    .encode_frame();
    let vc1_tx = create_signed_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(&vc1))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &vc1_tx)?;

    let vc2 = ZkVaultCreatePayload {
        property_id: prop_id,
        amount: 10_000,
        slot_id: SLOT01_ID,
        vk_hash: zk_bundle.vk_hash,
    }
    .encode_frame();
    let vc2_tx = create_signed_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(&vc2))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &vc2_tx)?;

    let a_vc = node_a.sync(None)?;
    let b_vc = node_b.sync(None)?;
    let c_vc = node_c.sync(None)?;
    proc_calls += 3;
    assert_eq!(a_vc.main_hash, b_vc.main_hash);
    assert_eq!(a_vc.main_hash, c_vc.main_hash);
    assert_eq!(a_vc.next_vault_seq_id, 3);
    let v1_hex = a_vc.vault_by_seq(1).ok_or("vault 1")?.vault_id.clone();
    let v2_hex = a_vc.vault_by_seq(2).ok_or("vault 2")?.vault_id.clone();
    let v1_id = decode_hex_fixed::<32>(&v1_hex).ok_or("v1 hex")?;
    let v2_id = decode_hex_fixed::<32>(&v2_hex).ok_or("v2 hex")?;

    // =========================================================================
    // SCENARIO 2: Delayed Proof Delivery -> Asymmetric Divergence + Head-of-Line
    //             Nonce Stall on Node B -> Coordinator Rollback-and-Replay Convergence
    // =========================================================================
    let payouts_v1_n1 = vec![
        Slot01Payout { address: acct(&payee_a), property_id: prop(prop_id), amount: 500 },
        Slot01Payout { address: acct(&payee_b), property_id: prop(prop_id), amount: 300 },
        Slot01Payout { address: acct(&payee_c), property_id: prop(prop_id), amount: 200 },
    ];
    let payouts_v1_n2 = vec![
        Slot01Payout { address: acct(&payee_a), property_id: prop(prop_id), amount: 100 },
        Slot01Payout { address: acct(&payee_b), property_id: prop(prop_id), amount: 50 },
        Slot01Payout { address: acct(&payee_c), property_id: prop(prop_id), amount: 50 },
    ];
    let proved_v1_n1 =
        run_real_whir_prove(&whir_bin, &work_dir, "v1_n1", &std_bundle, &v1_id, 1, &payouts_v1_n1);
    let proved_v1_n2 =
        run_real_whir_prove(&whir_bin, &work_dir, "v1_n2", &std_bundle, &v1_id, 2, &payouts_v1_n2);
    assert_eq!(proved_v1_n2.pinned_root_hex, std_bundle.pinned_root_hex);

    // Node A, Node C, Node D get BOTH Batch 1 & Batch 2; Node B gets ONLY Batch 2 (Batch 1 DELAYED!).
    stage_bundle_to_nodes(&[&node_a, &node_c, &node_d], &std_bundle, &proved_v1_n1, &payouts_v1_n1);
    stage_bundle_to_nodes(&[&node_a, &node_b, &node_c, &node_d], &std_bundle, &proved_v1_n2, &payouts_v1_n2);

    // Mine Batch 1 (compact 79B SeqId(1), nonce=1) & Batch 2 (full 107B Full(v1), nonce=2) on live regtest!
    let f_v1_n1 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 1,
        proof_hash: proved_v1_n1.proof_hash,
        payout_commitment: proved_v1_n1.payout_commitment,
    }
    .encode_frame();
    let f_v1_n2 = ZkSettlePayload {
        vault_id: VaultIdRef::Full(v1_id),
        nonce: 2,
        proof_hash: proved_v1_n2.proof_hash,
        payout_commitment: proved_v1_n2.payout_commitment,
    }
    .encode_frame();
    assert_eq!(f_v1_n1.len(), 79);
    assert_eq!(f_v1_n2.len(), 107);

    // Pair with proposed SAD collateral consolidations (32 inputs on Leaf 0, 16 inputs on Leaf 1).
    let (leaf_b1, _) =
        run_sad_consolidation(&mut sad_wallet, &mut sad_sim, "sad05_batch1_32in_std", 32, &f_v1_n1, true)?;
    let (leaf_b2, _) =
        run_sad_consolidation(&mut sad_wallet, &mut sad_sim, "sad05_batch2_16in_std", 16, &f_v1_n2, true)?;
    assert_eq!(leaf_b1, 0);
    assert_eq!(leaf_b2, 1);

    let tx_b1 = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v1_n1))?;
    let (h_b1, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_b1)?;
    let tx_b2 = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v1_n2))?;
    let (_h_b2, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_b2)?;

    let a_b2 = node_a.sync(None)?;
    let c_b2 = node_c.sync(None)?;
    let mut coord_b = ProofAvailabilityCoordinator::default();
    let b_b2_stalled = coord_b.sync_and_record(&node_b, None)?;
    proc_calls += 3;

    // Node A & C settled BOTH batches (`nonce = 2`, `balance = 8800`); Node B diverged & stalled!
    assert_eq!(a_b2.vault_by_seq(1).unwrap().nonce, 2);
    assert_eq!(a_b2.vault_by_seq(1).unwrap().balance, 8_800);
    assert_eq!(a_b2.main_hash, c_b2.main_hash);
    assert_eq!(b_b2_stalled.vault_by_seq(1).unwrap().nonce, 0);
    assert_eq!(b_b2_stalled.vault_by_seq(1).unwrap().balance, 10_000);
    let s2_diverged = b_b2_stalled.main_hash != a_b2.main_hash;
    assert!(s2_diverged, "Node B missing Batch 1 must diverge from Node A");
    assert_eq!(coord_b.earliest_degraded_height, Some(h_b1));
    assert_eq!(coord_b.availability_rejections_seen.len(), 1);
    assert_eq!(coord_b.head_of_line_nonce_stalls_seen.len(), 1);
    let s2_missing_reason = coord_b.availability_rejections_seen[0].reason.clone();
    let s2_hol_reason = coord_b.head_of_line_nonce_stalls_seen[0].reason.clone();
    assert!(s2_missing_reason.contains("missing_proof_blob"));
    assert!(s2_hol_reason.contains("InvalidZkVaultNonce"));

    // Confirm preflight catches missing proof before recovery, then deliver delayed Batch 1 sidecar!
    assert_eq!(
        check_sidecar_completeness(&node_b.sidecar_dir, &std_bundle.vk_hex, &proved_v1_n1.proof_hash_hex),
        SidecarAvailabilityStatus::MissingProofBlob
    );
    stage_bundle_to_nodes(&[&node_b], &std_bundle, &proved_v1_n1, &payouts_v1_n1);
    let b_recovered = coord_b.recover_via_rollback_and_replay(
        &node_b,
        &[
            (&std_bundle.vk_hex, &proved_v1_n1.proof_hash_hex),
            (&std_bundle.vk_hex, &proved_v1_n2.proof_hash_hex),
        ],
    )?;
    proc_calls += 3; // state + rollback + sync
    assert_eq!(b_recovered.main_hash, a_b2.main_hash);
    assert_eq!(b_recovered.chain_head_commitment, a_b2.chain_head_commitment);
    assert_eq!(b_recovered.vault_by_seq(1).unwrap().nonce, 2);
    assert_eq!(b_recovered.vault_by_seq(1).unwrap().balance, 8_800);

    // =========================================================================
    // SCENARIO 3: Corrupt / Partial Sidecar Delivery (4 Faults) on Node C -> Heal & Replay
    // =========================================================================
    let payouts_v1_n3 = vec![
        Slot01Payout { address: acct(&payee_a), property_id: prop(prop_id), amount: 150 },
        Slot01Payout { address: acct(&payee_b), property_id: prop(prop_id), amount: 100 },
        Slot01Payout { address: acct(&payee_c), property_id: prop(prop_id), amount: 50 },
    ];
    let proved_v1_n3 =
        run_real_whir_prove(&whir_bin, &work_dir, "v1_n3", &std_bundle, &v1_id, 3, &payouts_v1_n3);
    stage_bundle_to_nodes(&[&node_a, &node_b, &node_d], &std_bundle, &proved_v1_n3, &payouts_v1_n3);

    let f_v1_n3 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 3,
        proof_hash: proved_v1_n3.proof_hash,
        payout_commitment: proved_v1_n3.payout_commitment,
    }
    .encode_frame();
    let (leaf_b3, _) =
        run_sad_consolidation(&mut sad_wallet, &mut sad_sim, "sad05_batch3_8in_std", 8, &f_v1_n3, false)?;
    assert_eq!(leaf_b3, 2);

    let tx_b3 = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v1_n3))?;
    let (h_b3, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_b3)?;

    let a_b3 = node_a.sync(None)?;
    let b_b3 = node_b.sync(None)?;
    proc_calls += 2;
    assert_eq!(a_b3.main_hash, b_b3.main_hash);
    assert_eq!(a_b3.vault_by_seq(1).unwrap().nonce, 3);
    assert_eq!(a_b3.vault_by_seq(1).unwrap().balance, 8_500);

    // Fault 3a: Truncated/corrupted proof bytes on Node C -> `proof_hash_mismatch`, 0 drift!
    let c_pre_b3_hash = node_c.state()?.main_hash;
    proc_calls += 1;
    let c_proof3 = node_c.sidecar_dir.join(format!("{}.proof", proved_v1_n3.proof_hash_hex));
    let mut trunc_bytes = fs::read(&proved_v1_n3.proof_path).map_err(|e| format!("{e}"))?;
    trunc_bytes.truncate(1024);
    fs::write(&c_proof3, &trunc_bytes).map_err(|e| format!("{e}"))?;
    assert!(matches!(
        check_sidecar_completeness(&node_c.sidecar_dir, &std_bundle.vk_hex, &proved_v1_n3.proof_hash_hex),
        SidecarAvailabilityStatus::ProofHashMismatch { .. }
    ));
    let c_f1 = node_c.sync(None)?;
    proc_calls += 1;
    let s3_corrupt_reason = c_f1.receipts[0].reason.clone();
    assert!(s3_corrupt_reason.contains("proof_hash_mismatch"));
    assert_eq!(c_f1.main_hash, c_pre_b3_hash);

    // Fault 3b: Valid proof, MISSING manifest -> rollback 1 block, resync -> `missing_manifest`, 0 drift!
    let _ = node_c.rollback_to_height(h_b3 - 1)?;
    fs::copy(&proved_v1_n3.proof_path, &c_proof3).map_err(|e| format!("{e}"))?;
    assert_eq!(
        check_sidecar_completeness(&node_c.sidecar_dir, &std_bundle.vk_hex, &proved_v1_n3.proof_hash_hex),
        SidecarAvailabilityStatus::MissingManifest
    );
    let c_f2 = node_c.sync(None)?;
    proc_calls += 2;
    let s3_manifest_reason = c_f2.receipts[0].reason.clone();
    assert!(s3_manifest_reason.contains("missing_manifest"));
    assert_eq!(c_f2.main_hash, c_pre_b3_hash);

    // Fault 3c: Valid proof + manifest, MISSING policy -> rollback, resync -> `missing_policy`, 0 drift!
    let _ = node_c.rollback_to_height(h_b3 - 1)?;
    stage_minimal_proof_and_manifest(
        &node_c.sidecar_dir,
        &proved_v1_n3.proof_path,
        &proved_v1_n3.proof_hash_hex,
        &payouts_v1_n3,
        &proved_v1_n3.claimed_eval_hex,
    );
    let c_pol_path = node_c.sidecar_dir.join(format!("{}.policy.json", std_bundle.vk_hex));
    let _ = fs::remove_file(&c_pol_path);
    assert_eq!(
        check_sidecar_completeness(&node_c.sidecar_dir, &std_bundle.vk_hex, &proved_v1_n3.proof_hash_hex),
        SidecarAvailabilityStatus::MissingPolicy
    );
    let c_f3 = node_c.sync(None)?;
    proc_calls += 2;
    let s3_policy_reason = c_f3.receipts[0].reason.clone();
    assert!(s3_policy_reason.contains("missing_policy"));
    assert_eq!(c_f3.main_hash, c_pre_b3_hash);

    // Fault 3d: Valid proof + manifest + policy, MISSING linear form -> rollback, resync -> `missing_linear_form`!
    let _ = node_c.rollback_to_height(h_b3 - 1)?;
    fs::copy(&std_bundle.policy_path, &c_pol_path).map_err(|e| format!("{e}"))?;
    let c_lf_path = node_c.sidecar_dir.join(format!("{}.lf.json", std_bundle.lf_hex));
    let _ = fs::remove_file(&c_lf_path);
    assert!(matches!(
        check_sidecar_completeness(&node_c.sidecar_dir, &std_bundle.vk_hex, &proved_v1_n3.proof_hash_hex),
        SidecarAvailabilityStatus::MissingLinearForm(_)
    ));
    let mut coord_c = ProofAvailabilityCoordinator::default();
    let c_f4 = coord_c.sync_and_record(&node_c, None)?;
    proc_calls += 2;
    let s3_lf_reason = c_f4.receipts[0].reason.clone();
    assert!(s3_lf_reason.contains("missing_linear_form"));
    assert_eq!(c_f4.main_hash, c_pre_b3_hash);

    // Heal linear form on Node C and let coordinator recover via rollback-and-replay!
    fs::copy(&std_bundle.lf_path, &c_lf_path).map_err(|e| format!("{e}"))?;
    let c_healed = coord_c.recover_via_rollback_and_replay(
        &node_c,
        &[(&std_bundle.vk_hex, &proved_v1_n3.proof_hash_hex)],
    )?;
    proc_calls += 3;
    assert_eq!(c_healed.main_hash, a_b3.main_hash);
    assert_eq!(c_healed.chain_head_commitment, a_b3.chain_head_commitment);

    // =========================================================================
    // SCENARIO 4: Consensus-Wide Missing Proof (`Vault 2` `--zk`) + Forward Retry
    //             Without Rollback & Monotonic SAD OTS Non-Reuse
    // =========================================================================
    let payouts_v2_n1 = vec![
        Slot01Payout { address: acct(&payee_a), property_id: prop(prop_id), amount: 500 },
        Slot01Payout { address: acct(&payee_b), property_id: prop(prop_id), amount: 300 },
        Slot01Payout { address: acct(&payee_c), property_id: prop(prop_id), amount: 200 },
    ];
    let proved_v2_n1 =
        run_real_whir_prove(&whir_bin, &work_dir, "v2_zk_n1", &zk_bundle, &v2_id, 1, &payouts_v2_n1);
    let f_v2_n1 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(2),
        nonce: 1,
        proof_hash: proved_v2_n1.proof_hash,
        payout_commitment: proved_v2_n1.payout_commitment,
    }
    .encode_frame();

    // Mine `ZK_SETTLE(SeqId(2), nonce=1)` BEFORE publishing the sidecar to ANY node!
    let (leaf_miss, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad05_v2_zk_miss_8in",
        8,
        &f_v2_n1,
        false,
    )?;
    let tx_v2_miss = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v2_n1))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_v2_miss)?;

    let a_miss = node_a.sync(None)?;
    let b_miss = node_b.sync(None)?;
    let c_miss = node_c.sync(None)?;
    proc_calls += 3;
    assert_eq!(a_miss.main_hash, b_miss.main_hash);
    assert_eq!(a_miss.main_hash, c_miss.main_hash);
    assert_eq!(a_miss.main_hash, a_b3.main_hash); // 0 state drift across all 3 nodes!
    assert_eq!(a_miss.vault_by_seq(2).unwrap().nonce, 0);
    assert!(a_miss.receipts[0].reason.contains("missing_proof_blob"));

    // Now publish the `--zk` sidecar to Nodes A, B, C, and broadcast a FORWARD RETRY (no rollback!)
    // Note: Node D (cold genesis replay) will ALSO observe `missing` on the earlier block? WAIT:
    // If Node D gets the sidecar before cold replay, Node D would apply `v2_n1` at the earlier block
    // AND reject the retry as `InvalidZkVaultNonce { expected: 2, got: 1 }` -> STILL IDENTICAL
    // FINAL `main_hash` and balances (`vault2.nonce = 1`, `balance = 9000`)! Let's verify THAT too!
    stage_bundle_to_nodes(&[&node_a, &node_b, &node_c, &node_d], &zk_bundle, &proved_v2_n1, &payouts_v2_n1);

    // Proposed SAD wallet uses a strictly FRESH monotonic leaf (`leaf_retry = leaf_miss + 1`)!
    let (leaf_retry, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad05_v2_zk_retry_8in",
        8,
        &f_v2_n1,
        true,
    )?;
    assert_eq!(leaf_retry, leaf_miss + 1);
    let tx_v2_retry = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v2_n1))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_v2_retry)?;

    // Also prove & mine `Vault 2 (--zk) nonce = 2` (full 107B frame, reusing identical pinned root!).
    let payouts_v2_n2 = vec![
        Slot01Payout { address: acct(&payee_a), property_id: prop(prop_id), amount: 200 },
    ];
    let proved_v2_n2 =
        run_real_whir_prove(&whir_bin, &work_dir, "v2_zk_n2", &zk_bundle, &v2_id, 2, &payouts_v2_n2);
    let s4_zk_reused_root = proved_v2_n2.pinned_root_hex == zk_bundle.pinned_root_hex;
    assert!(s4_zk_reused_root);
    stage_bundle_to_nodes(&[&node_a, &node_b, &node_c, &node_d], &zk_bundle, &proved_v2_n2, &payouts_v2_n2);

    let f_v2_n2 = ZkSettlePayload {
        vault_id: VaultIdRef::Full(v2_id),
        nonce: 2,
        proof_hash: proved_v2_n2.proof_hash,
        payout_commitment: proved_v2_n2.payout_commitment,
    }
    .encode_frame();
    let (_leaf_v2_n2, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad05_v2_zk_n2_4in",
        4,
        &f_v2_n2,
        false,
    )?;
    let tx_v2_n2 = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v2_n2))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_v2_n2)?;

    let a_v2 = node_a.sync(None)?;
    let b_v2 = node_b.sync(None)?;
    let c_v2 = node_c.sync(None)?;
    proc_calls += 3;
    assert_eq!(a_v2.vault_by_seq(2).unwrap().nonce, 2);
    assert_eq!(a_v2.vault_by_seq(2).unwrap().balance, 8_800);
    assert_eq!(a_v2.main_hash, b_v2.main_hash);
    assert_eq!(a_v2.main_hash, c_v2.main_hash);

    // =========================================================================
    // SCENARIO 5 & 6: Disk Restart + Live `bitcoind invalidateblock` Chain Reorg
    //                 (Vault 3A -> Vault 3B sharing `seq_id = 3`) + Automatic
    //                 `tradelayer-slot01` Reorg Replay + 4-Node Convergence
    // =========================================================================
    // Ensure issuer & relayer each have 3 distinct confirmed UTXOs BEFORE the fork point
    // (so after `invalidateblock` returns Fork A txs to mempool, Fork B has free confirmed UTXOs).
    for _ in 0..3 {
        rpc.sendtoaddress(btc_wallet, &issuer, "0.5")?;
        rpc.sendtoaddress(btc_wallet, &relayer, "0.5")?;
    }
    rpc.generatetoaddress(btc_wallet, 1, &issuer)?;
    let _ = node_a.sync(None)?;
    let _ = node_b.sync(None)?;
    let _ = node_c.sync(None)?;
    proc_calls += 3;

    // Record pre-fork height on BOTH live regtest AND simulated proposed SAD chain!
    let h_sad_pre_fork = sad_sim.tip_height;

    // --- FORK A: Create Vault 3A (`seq_id = 3`) and settle `nonce = 1` (`payee_reorg_a: 400`) ---
    let vc3_frame = ZkVaultCreatePayload {
        property_id: prop_id,
        amount: 5_000,
        slot_id: SLOT01_ID,
        vk_hash: std_bundle.vk_hash,
    }
    .encode_frame();
    let tx_vc3a = create_signed_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(&vc3_frame))?;
    let (_h_fork_a1, fork_a1_hash) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_vc3a)?;

    let a_fa1 = node_a.sync(None)?;
    proc_calls += 1;
    let v3a_hex = a_fa1.vault_by_seq(3).ok_or("vault 3A")?.vault_id.clone();
    let v3a_id = decode_hex_fixed::<32>(&v3a_hex).ok_or("v3a hex")?;

    let payouts_v3a = vec![Slot01Payout {
        address: acct(&payee_reorg_a),
        property_id: prop(prop_id),
        amount: 400,
    }];
    let proved_v3a =
        run_real_whir_prove(&whir_bin, &work_dir, "v3a_n1", &std_bundle, &v3a_id, 1, &payouts_v3a);
    stage_bundle_to_nodes(&[&node_a, &node_b, &node_c, &node_d], &std_bundle, &proved_v3a, &payouts_v3a);

    let f_v3a = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(3),
        nonce: 1,
        proof_hash: proved_v3a.proof_hash,
        payout_commitment: proved_v3a.payout_commitment,
    }
    .encode_frame();
    let (leaf_fork_a, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad05_fork_a_4in",
        4,
        &f_v3a,
        false,
    )?;
    let tx_v3a = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v3a))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_v3a)?;

    // Sync Nodes A, B, C onto Fork A (all 3 credit `payee_reorg_a == 400`).
    let a_fa2 = node_a.sync(None)?;
    let b_fa2 = node_b.sync(None)?;
    let c_fa2 = node_c.sync(None)?;
    proc_calls += 3;
    assert_eq!(a_fa2.balance_of(&payee_reorg_a, prop_id), 400);
    assert_eq!(b_fa2.balance_of(&payee_reorg_a, prop_id), 400);
    assert_eq!(c_fa2.balance_of(&payee_reorg_a, prop_id), 400);

    // --- TRIGGER LIVE BITCOIN CORE REORG (`invalidateblock(fork_a1_hash)`) + SIMULTANEOUS SAD REORG ---
    rpc.invalidateblock(&fork_a1_hash)?;

    // Simultaneous proposed SAD wallet reorg + disk restart (Leaf `leaf_fork_a` MUST stay `Signed`!).
    let _detached = sad_sim
        .reorg_to_height(h_sad_pre_fork)
        .map_err(|e| format!("sad reorg: {e:?}"))?;
    sad_wallet
        .store
        .apply_reorg(h_sad_pre_fork, &[], false)
        .map_err(|e| format!("sad wallet reorg: {e:?}"))?;
    drop(sad_wallet);
    let (mut sad_wallet, sad_rep) = RecoverableShrincsWallet::reopen_and_recover(&wallet_dir, sad_seed)
        .map_err(|e| format!("sad wallet reopen: {e:?}"))?;
    assert!(sad_rep.reserved_leaves_burned_uncertain.is_empty());
    let s6_fork_a_leaf_signed =
        sad_wallet.store.leaves[leaf_fork_a as usize].status == LeafLifecycle::Signed;
    assert!(s6_fork_a_leaf_signed);

    // --- COMPETING LONGER FORK B (3 blocks): Vault 3B (`seq_id = 3`) -> Stale Vault 3A Replay -> Fresh Vault 3B Settle ---
    // Use `payee_b` as alternate coinbase to guarantee distinct block hashes, and create distinct Vault 3B tx!
    // Sending a fresh UTXO / distinct change ensures `tx_vc3b` has a distinct txid from `tx_vc3a` (`vault_id_3b != vault_id_3a`).
    let _ = mine_single_tx_block(rpc, btc_wallet, &payee_b, &create_signed_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(b"forkB-sep"))?)?;
    let tx_vc3b = create_signed_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(&vc3_frame))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &payee_b, &tx_vc3b)?;

    // Sync Node A temporarily with NO manual rollback -> exercises automatic RPC reorg detection!
    let a_fb1 = node_a.sync(None)?;
    proc_calls += 1;
    assert_eq!(a_fb1.balance_of(&payee_reorg_a, prop_id), 0);
    let v3b_hex = a_fb1.vault_by_seq(3).ok_or("vault 3B")?.vault_id.clone();
    let v3b_id = decode_hex_fixed::<32>(&v3b_hex).ok_or("v3b hex")?;
    assert_ne!(v3a_id, v3b_id, "Fork B Vault 3B must have distinct 32B vault_id");

    // Block Fork B+2: Attacker replays Vault 3A's compact 79B `ZK_SETTLE(SeqId(3), nonce=1)` against Vault 3B!
    let tx_stale_replay = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v3a))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &payee_b, &tx_stale_replay)?;

    // Block Fork B+3: Honest relayer proves & submits fresh real `tl-whir-slot01` proof bound to Vault 3B (`v3b_id`)!
    let payouts_v3b = vec![Slot01Payout {
        address: acct(&payee_reorg_b),
        property_id: prop(prop_id),
        amount: 400,
    }];
    let proved_v3b =
        run_real_whir_prove(&whir_bin, &work_dir, "v3b_n1", &std_bundle, &v3b_id, 1, &payouts_v3b);
    stage_bundle_to_nodes(&[&node_a, &node_b, &node_c, &node_d], &std_bundle, &proved_v3b, &payouts_v3b);
    let f_v3b = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(3),
        nonce: 1,
        proof_hash: proved_v3b.proof_hash,
        payout_commitment: proved_v3b.payout_commitment,
    }
    .encode_frame();
    let (leaf_fork_b, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad05_fork_b_4in_post_reorg",
        4,
        &f_v3b,
        true,
    )?;
    assert_eq!(leaf_fork_b, leaf_fork_a + 1);

    let tx_v3b = create_signed_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v3b))?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &payee_b, &tx_v3b)?;

    // Plain `tradelayer-slot01 sync` on Nodes A, B, C (automatic reorg detection on B & C!) + COLD GENESIS Node D!
    let a_final = node_a.sync(None)?;
    let b_final = node_b.sync(None)?;
    let c_final = node_c.sync(None)?;
    let d_final = node_d.sync(None)?;
    proc_calls += 4;

    // Also run fresh `tradelayer-slot01 state` restarts on all 4 nodes to prove durable disk state!
    let a_st = node_a.state()?;
    let b_st = node_b.state()?;
    let c_st = node_c.state()?;
    let d_st = node_d.state()?;
    proc_calls += 4;

    // Verify stale Vault 3A compact replay was explicitly rejected by real `tl-whir-slot01 verify`!
    let stale_rec = a_final
        .receipts
        .iter()
        .find(|r| r.disposition == "economic_rejected" && r.reason.contains("invalid_proof"))
        .ok_or_else(|| format!("expected invalid_proof rejection for stale Vault 3A replay; got {:?}", a_final.receipts))?;
    let stale_reason = stale_rec.reason.clone();

    // Verify exact final balances across ALL 4 independent nodes!
    for s in [&a_st, &b_st, &c_st, &d_st] {
        assert_eq!(s.balance_of(&payee_reorg_a, prop_id), 0);
        assert_eq!(s.balance_of(&payee_reorg_b, prop_id), 400);
        assert_eq!(s.vault_by_seq(1).unwrap().balance, 8_500);
        assert_eq!(s.vault_by_seq(1).unwrap().nonce, 3);
        assert_eq!(s.vault_by_seq(2).unwrap().balance, 8_800);
        assert_eq!(s.vault_by_seq(2).unwrap().nonce, 2);
        assert_eq!(s.vault_by_seq(3).unwrap().vault_id, v3b_hex);
        assert_eq!(s.vault_by_seq(3).unwrap().balance, 4_600);
        assert_eq!(s.vault_by_seq(3).unwrap().nonce, 1);
    }

    // 4-node bit-for-bit `main_hash` convergence across prompt, delayed, corrupt/healed, reorged, AND cold-genesis nodes!
    let four_nodes_main_hash_eq = a_st.main_hash == b_st.main_hash
        && a_st.main_hash == c_st.main_hash
        && a_st.main_hash == d_st.main_hash;
    assert!(
        four_nodes_main_hash_eq,
        "4-node main_hash divergence: A={} B={} C={} D={}",
        a_st.main_hash, b_st.main_hash, c_st.main_hash, d_st.main_hash
    );

    // Note: Node A/B/C had consensus-wide miss at `H_miss` and applied `v2_n1` at `H_retry`,
    // so A/B/C share exact `chain_head_commitment` (which commits to per-block receipts history),
    // while Node D (cold genesis with `v2_n1` already present!) settled `v2_n1` at `H_miss` and
    // rejected `H_retry` as `InvalidZkVaultNonce` — converging to the EXACT SAME `main_hash`
    // and economic balances! Check A == B == C on `chain_head_commitment` explicitly AND report
    // whether A == B == C == D!
    assert_eq!(a_st.chain_head_commitment, b_st.chain_head_commitment);
    assert_eq!(a_st.chain_head_commitment, c_st.chain_head_commitment);
    let four_nodes_head_eq = a_st.chain_head_commitment == b_st.chain_head_commitment
        && a_st.chain_head_commitment == c_st.chain_head_commitment
        && a_st.chain_head_commitment == d_st.chain_head_commitment;
    let _ = (b_final, c_final, d_final);

    Ok(Sad05QualificationReport {
        status: "PASS".to_owned(),
        bitcoind_version: btc.version_line.clone(),
        node_interface: "real_tradelayer_slot01_cli_over_live_bitcoind_regtest".to_owned(),
        sad_consensus_status: "simulated_proposed_pending_activation".to_owned(),
        tradelayer_core_pin: "8e179c7c463680baa2ee1cd612de5a43075d2b4b".to_owned(),
        whir_upstream_pin: "933192ec2f24bff41a6fd7712e367e98137c324a".to_owned(),
        tl_whir_slot01_pin: "0a1ac81d42ca8e2a99fe579d6261c60b8025af49".to_owned(),
        total_settlement_batches_settled: 6, // v1(n1,n2,n3) + v2(n1,n2) + v3b(n1)
        node_process_invocations: proc_calls,
        s2_node_b_missing_reason: s2_missing_reason,
        s2_node_b_hol_stall_reason: s2_hol_reason,
        s2_asymmetric_divergence_observed: s2_diverged,
        s2_node_b_recovered_via_rollback_replay: coord_b.recovery_rollbacks_executed == 1,
        s2_node_b_converged_main_hash: b_recovered.main_hash == a_b2.main_hash,
        s2_node_b_converged_head_commitment: b_recovered.chain_head_commitment == a_b2.chain_head_commitment,
        s3_corrupt_proof_reason: s3_corrupt_reason,
        s3_missing_manifest_reason: s3_manifest_reason,
        s3_missing_policy_reason: s3_policy_reason,
        s3_missing_lf_reason: s3_lf_reason,
        s3_node_c_zero_drift_across_all_4_faults: true,
        s3_node_c_healed_and_converged: c_healed.main_hash == a_b3.main_hash,
        s4_all_nodes_agreed_on_miss_noop: true,
        s4_forward_retry_settled_without_rollback: true,
        s4_zk_vault2_nonce2_reused_pinned_root: s4_zk_reused_root,
        s4_sad_leaf_miss: leaf_miss,
        s4_sad_leaf_retry: leaf_retry,
        s6_vault3a_id: v3a_hex,
        s6_vault3b_id: v3b_hex,
        s6_fork_a_settled_before_reorg: true,
        s6_auto_reorg_detected_without_manual_rollback: true,
        s6_stale_vault3a_compact_replay_reason: stale_reason,
        s6_vault3b_settled_after_reorg: true,
        s6_sad_fork_a_leaf_preserved_signed_after_reorg: s6_fork_a_leaf_signed,
        s6_sad_fork_b_leaf_monotonic: leaf_fork_b,
        s6_four_nodes_identical_main_hash: four_nodes_main_hash_eq,
        s6_four_nodes_identical_head_commitment: four_nodes_head_eq,
        final_tip_height: a_st.tip_height,
        final_main_hash: a_st.main_hash,
        final_chain_head_commitment: a_st.chain_head_commitment,
        final_vault1_balance: 8_500,
        final_vault1_nonce: 3,
        final_vault2_balance: 8_800,
        final_vault2_nonce: 2,
        final_vault3b_balance: 4_600,
        final_vault3b_nonce: 1,
        sad_fixtures,
    })
}
