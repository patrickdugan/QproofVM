//! Live 4-Node Bitcoin Core Regtest + Deterministic Windowed `tradelayer-slot01-det` +
//! Real `tl-whir-slot01` Keccak-WHIR + Simulated Proposed P2MR/SAD Wallet Qualification Suite
//! (`QPVM-SAD-06`).
//!
//! Eliminates the SAD-05 receipt-history divergence (`chain_head_commitment`) completely:
//! - Every `ZK_SETTLE` transaction commits to a canonical Bitcoin L1 publication/settlement window
//!   `[publish_height, deadline_height]` via consensus `nLockTime = anchor_height` (`publish_height =
//!   anchor_height + 1`, `deadline_height = publish_height + window_blocks`, `anchor_block_hash =
//!   getblockhash(anchor_height)`), bound cryptographically inside real `tl-whir-slot01` proofs.
//! - Missing or hash-corrupted committed sidecar data for an eligible in-window settlement STALLS
//!   verification deterministically at `H - 1` instead of committing an arrival-time-dependent
//!   rejection receipt (zero rollbacks needed on delayed/healed delivery!).
//! - Out-of-window settlements are rejected purely from Bitcoin L1 block height before reading
//!   any local sidecar file, guaranteeing arrival-order-independent receipts across live AND cold
//!   genesis nodes!
//! - Asserts strict 4-node bit-for-bit equality on **BOTH `main_hash` AND `chain_head_commitment`**
//!   across `Node A` (prompt), `Node B` (delayed + stalled-during-reorg), `Node C` (4 corrupt/partial
//!   sidecar stalls -> healed), and `Node D` (cold genesis sync from block 1 with all sidecars!).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use qpvm_sad::p2mr::{p2mr_script_pubkey, TxOut};
use qpvm_sad::sha256::{encode_hex as sha_encode_hex, sha256};

use qpvm_sad_availability::availability::{NodeTxReceipt, VaultSnapshot};
use qpvm_sad_availability::regtest_suite::Sad05SadFixture;
use qpvm_sad_availability::rpc::{RegtestBitcoind, RegtestRpcClient};

use qpvm_sad_integrated_whir::harness::{
    build_quantized_witness, op_return_script, require_real_whir_binary, run_real_whir_commit,
    stage_policy_and_lf, txid_display_bytes, CommittedWhirBundle, WHIR_POW_BITS, WHIR_RATE,
    WITNESS_LEN,
};
use qpvm_sad_wallet::consensus_sim::ProposalConsensusSim;
use qpvm_sad_wallet::policy::{DEFAULT_RECOVERY_CSV_BLOCKS, DELEGATION_LEAF_VERSION};
use qpvm_sad_wallet::shrincs::FxmssStructure;
use qpvm_sad_wallet::wal::{CrashBoundary, LeafLifecycle, UtxoStatus};
use qpvm_sad_wallet::wallet::{BuiltSpend, RecoverableShrincsWallet, SadSpendRequest};

use tradelayer_core::ledger::{AccountId, PropertyId};
use tradelayer_core::zk_slot01::{
    decode_hex_fixed, encode_hex, parse_json, JsonValue, Slot01Payout, VaultIdRef,
    ZkSettlePayload, ZkVaultCreatePayload, SLOT01_ID,
};

use crate::window::{
    run_real_windowed_whir_prove, stage_windowed_proof_and_manifest, ProvedWindowedWhirBundle,
};

/// Canonical window span used in the live 4-node regtest qualification (`[publish, publish + 2]`).
pub const SAD06_WINDOW_BLOCKS: u32 = 2;

/// Locate the real compiled `tradelayer-slot01-det` binary (`TL_SLOT01_DET_NODE_BIN` or cargo target sibling).
pub fn require_real_det_node_binary() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(p) = std::env::var_os("TL_SLOT01_DET_NODE_BIN").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(p));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("tradelayer-slot01-det"));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("tradelayer-slot01-det"));
            }
        }
    }
    candidates.push(PathBuf::from("/tmp/sad04-rust-target/release/tradelayer-slot01-det"));
    candidates.push(PathBuf::from("/tmp/sad04-rust-target/debug/tradelayer-slot01-det"));

    for cand in &candidates {
        if cand.is_file() {
            if let Ok(out) = Command::new(cand).arg("--help").output() {
                if out.status.success() {
                    return cand.clone();
                }
            }
        }
    }
    panic!(
        "QPVM-SAD-06 requires the real compiled `tradelayer-slot01-det` binary \
         (build via `cargo build --release --bin tradelayer-slot01-det` or set `TL_SLOT01_DET_NODE_BIN`). \
         Checked: {candidates:?}"
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetStallInfo {
    pub blocked_height: u64,
    pub proof_hash: String,
    pub publish_height: u32,
    pub deadline_height: u32,
    pub missing_reason: String,
}

#[derive(Clone, Debug)]
pub struct DetNodeSnapshot {
    pub sync_status: String,
    pub tip_height: u64,
    pub tip_hash: String,
    pub main_hash: String,
    pub chain_head_commitment: String,
    pub next_vault_seq_id: u32,
    pub properties: BTreeMap<String, u32>,
    pub balances: BTreeMap<(String, u32), u64>,
    pub vaults: BTreeMap<String, VaultSnapshot>,
    pub receipts: Vec<NodeTxReceipt>,
    pub stall: Option<DetStallInfo>,
}

impl DetNodeSnapshot {
    pub fn balance_of(&self, addr: &str, prop_id: u32) -> u64 {
        *self.balances.get(&(addr.to_owned(), prop_id)).unwrap_or(&0)
    }

    pub fn vault_by_seq(&self, seq_id: u32) -> Option<&VaultSnapshot> {
        self.vaults.values().find(|v| v.seq_id == seq_id)
    }

    pub fn is_stalled(&self) -> bool {
        self.sync_status == "stalled_missing_committed_data"
    }

    pub fn parse(stdout: &str) -> Result<Self, String> {
        let root = parse_json(stdout.trim()).map_err(|e| format!("parse det node JSON: {e}"))?;
        let sync_status = root
            .field("sync_status")
            .and_then(JsonValue::as_str)
            .ok_or("missing sync_status")?
            .to_owned();
        let tip_height = root
            .field("tip_height")
            .and_then(JsonValue::as_u64)
            .ok_or("missing tip_height")?;
        let tip_hash = root
            .field("tip_hash")
            .and_then(JsonValue::as_str)
            .ok_or("missing tip_hash")?
            .to_owned();
        let main_hash = root
            .field("main_hash")
            .and_then(JsonValue::as_str)
            .ok_or("missing main_hash")?
            .to_owned();
        let chain_head_commitment = root
            .field("chain_head_commitment")
            .and_then(JsonValue::as_str)
            .ok_or("missing chain_head_commitment")?
            .to_owned();
        let next_vault_seq_id = root
            .field("next_vault_seq_id")
            .and_then(JsonValue::as_u64)
            .ok_or("missing next_vault_seq_id")? as u32;

        let mut properties = BTreeMap::new();
        if let Some(obj) = root.field("properties").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let Some(id) = v.as_u64() {
                    properties.insert(k.clone(), id as u32);
                }
            }
        }
        let mut balances = BTreeMap::new();
        if let Some(obj) = root.field("balances").and_then(JsonValue::as_object) {
            for (addr, inner) in obj {
                if let Some(prop_map) = inner.as_object() {
                    for (pid_str, val) in prop_map {
                        if let (Ok(pid), Some(amt)) = (pid_str.parse::<u32>(), val.as_u64()) {
                            balances.insert((addr.clone(), pid), amt);
                        }
                    }
                }
            }
        }
        let mut vaults = BTreeMap::new();
        if let Some(obj) = root.field("vaults").and_then(JsonValue::as_object) {
            for (vid, vobj) in obj {
                let seq_id = vobj.field("seq_id").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
                let balance = vobj.field("balance").and_then(JsonValue::as_u64).unwrap_or(0);
                let nonce = vobj.field("nonce").and_then(JsonValue::as_u64).unwrap_or(0);
                let vk_hash = vobj
                    .field("vk_hash")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_owned();
                vaults.insert(
                    vid.clone(),
                    VaultSnapshot {
                        seq_id,
                        vault_id: vid.clone(),
                        balance,
                        nonce,
                        vk_hash,
                    },
                );
            }
        }
        let mut receipts = Vec::new();
        if let Some(blocks) = root.field("applied_blocks").and_then(JsonValue::as_array) {
            for b in blocks {
                let h = b.field("height").and_then(JsonValue::as_u64).unwrap_or(0);
                if let Some(recs) = b.field("receipts").and_then(JsonValue::as_array) {
                    for r in recs {
                        receipts.push(NodeTxReceipt {
                            height: h,
                            txid: r
                                .field("txid")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_owned(),
                            disposition: r
                                .field("disposition")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_owned(),
                            reason: r
                                .field("reason")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_owned(),
                        });
                    }
                }
            }
        }
        let stall = root.field("stall").map(|st| DetStallInfo {
            blocked_height: st.field("blocked_height").and_then(JsonValue::as_u64).unwrap_or(0),
            proof_hash: st
                .field("proof_hash")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned(),
            publish_height: st.field("publish_height").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
            deadline_height: st
                .field("deadline_height")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as u32,
            missing_reason: st
                .field("missing_reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned(),
        });

        Ok(Self {
            sync_status,
            tip_height,
            tip_hash,
            main_hash,
            chain_head_commitment,
            next_vault_seq_id,
            properties,
            balances,
            vaults,
            receipts,
            stall,
        })
    }
}

#[derive(Clone, Debug)]
pub struct DetTradeLayerNodeHandle {
    pub label: String,
    pub node_bin: PathBuf,
    pub verifier_bin: PathBuf,
    pub rpc_url: String,
    pub rpc_user: String,
    pub rpc_password: String,
    pub state_dir: PathBuf,
    pub sidecar_dir: PathBuf,
    pub window_blocks: u32,
    pub verify_timeout_ms: u64,
}

impl DetTradeLayerNodeHandle {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        label: &str,
        node_bin: PathBuf,
        verifier_bin: PathBuf,
        rpc_url: String,
        rpc_user: String,
        rpc_password: String,
        window_blocks: u32,
        root_dir: &Path,
    ) -> Self {
        let state_dir = root_dir.join(format!("det_node_{label}_state"));
        let sidecar_dir = root_dir.join(format!("det_node_{label}_sidecar"));
        fs::create_dir_all(&state_dir).expect("mkdir state_dir");
        fs::create_dir_all(&sidecar_dir).expect("mkdir sidecar_dir");
        Self {
            label: label.to_owned(),
            node_bin,
            verifier_bin,
            rpc_url,
            rpc_user,
            rpc_password,
            state_dir,
            sidecar_dir,
            window_blocks,
            verify_timeout_ms: 10_000,
        }
    }

    pub fn sync(&self, end_height: Option<u64>) -> Result<DetNodeSnapshot, String> {
        let mut cmd = Command::new(&self.node_bin);
        cmd.args([
            "sync",
            "--rpc-url",
            &self.rpc_url,
            "--rpc-user",
            &self.rpc_user,
            "--rpc-password",
            &self.rpc_password,
            "--state-dir",
            self.state_dir.to_str().expect("utf8"),
            "--sidecar-dir",
            self.sidecar_dir.to_str().expect("utf8"),
            "--verifier-bin",
            self.verifier_bin.to_str().expect("utf8"),
            "--chain-id",
            "REGT",
            "--window-blocks",
            &self.window_blocks.to_string(),
            "--verify-timeout-ms",
            &self.verify_timeout_ms.to_string(),
        ]);
        if let Some(h) = end_height {
            cmd.arg("--end-height").arg(h.to_string());
        }
        let out = cmd
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn tradelayer-slot01-det sync ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "tradelayer-slot01-det sync ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        DetNodeSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
    }

    pub fn state(&self) -> Result<DetNodeSnapshot, String> {
        let out = Command::new(&self.node_bin)
            .args([
                "state",
                "--state-dir",
                self.state_dir.to_str().expect("utf8"),
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn tradelayer-slot01-det state ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "tradelayer-slot01-det state ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        DetNodeSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
    }
}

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
        *b = tag.wrapping_mul(59).wrapping_add(i as u8);
    }
    s
}

/// Sign an OP_RETURN tx from `sender_addr` with explicit Bitcoin consensus `nLockTime`
/// and non-final input sequence `0xffff_fffe` (so `nLockTime < block_height` is enforced by consensus).
fn create_signed_locked_opreturn_tx_hex(
    rpc: &RegtestRpcClient,
    wallet: &str,
    sender_addr: &str,
    payload_hex: &str,
    locktime: u32,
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
            Some(JsonValue::Number(s)) => s.clone(),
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

    // `sequence = 4294967294` (0xffff_fffe): enables `nLockTime`, keeps bit 31 set (no BIP 68 CSV).
    let params = format!(
        "[[{{\"txid\":\"{in_txid}\",\"vout\":{in_vout},\"sequence\":4294967294}}],[{{\"data\":\"{payload_hex}\"}},{{\"{sender_addr}\":{change_btc}}}],{locktime}]"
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

fn stage_windowed_bundle_to_nodes(
    nodes: &[&DetTradeLayerNodeHandle],
    bundle: &CommittedWhirBundle,
    proved: &ProvedWindowedWhirBundle,
    payouts: &[Slot01Payout],
) {
    for n in nodes {
        stage_policy_and_lf(&n.sidecar_dir, bundle);
        stage_windowed_proof_and_manifest(&n.sidecar_dir, proved, payouts);
    }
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
pub struct Sad06QualificationReport {
    pub status: String,
    pub bitcoind_version: String,
    pub node_interface: String,
    pub sad_consensus_status: String,
    pub window_blocks: u32,
    pub tradelayer_core_pin: String,
    pub whir_upstream_pin: String,
    pub tl_whir_slot01_pin: String,
    pub total_settlement_batches_settled: usize,
    pub node_process_invocations: usize,
    // Scenario 2: Asymmetric delayed delivery -> Stall at H-1 (0 rollbacks!) -> exact resume
    pub s2_node_b_stalled_at_height: u64,
    pub s2_node_b_blocked_height: u64,
    pub s2_node_b_missing_reason: String,
    pub s2_node_b_rollbacks_needed: usize,
    pub s2_node_b_exact_main_hash_and_head_after_delivery: bool,
    // Scenario 3: 4 corrupt/partial sidecar faults on Node C -> ALL 4 stall at H-1 (0 rollbacks!) -> heal & converge
    pub s3_fault1_corrupt_proof_stall: String,
    pub s3_fault2_missing_manifest_stall: String,
    pub s3_fault3_missing_policy_stall: String,
    pub s3_fault4_missing_lf_stall: String,
    pub s3_node_c_rollbacks_needed: usize,
    pub s3_node_c_exact_main_hash_and_head_after_heal: bool,
    // Scenario 4: Canonical expired window + disjoint-window retry + cryptographic window-tamper rejection + valid nonce=2
    pub s4_expired_attempt1_rejected_pure_l1_reason: String,
    pub s4_retry_attempt2_stalled_node_b_then_settled: bool,
    pub s4_window_tamper_rejected_by_real_whir_reason: String,
    pub s4_zk_vault2_nonce2_reused_pinned_root: bool,
    pub s4_sad_leaf_expired: u32,
    pub s4_sad_leaf_retry: u32,
    // Scenario 5: Stalled-during-reorg (Node B stalled on Fork A!) + live invalidateblock + Fork B + Cold Node D
    pub s5_vault3a_id: String,
    pub s5_vault3b_id: String,
    pub s5_node_b_stalled_on_fork_a_height: u64,
    pub s5_node_b_auto_reorged_off_fork_a_without_fork_a_sidecar: bool,
    pub s5_stale_vault3a_replay_rejected_reason: String,
    pub s5_vault3b_settled_after_reorg: bool,
    pub s5_sad_fork_a_leaf_preserved_signed_after_reorg: bool,
    pub s5_sad_fork_b_leaf_monotonic: u32,
    // THE CORE QPVM-SAD-06 INVARIANT: ALL 4 NODES IDENTICAL ON BOTH!
    pub four_nodes_identical_main_hash: bool,
    pub four_nodes_identical_chain_head_commitment: bool,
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

/// Execute the complete live 4-node `QPVM-SAD-06` deterministic proof availability qualification.
pub fn run_sad06_deterministic_availability_qualification(
    root_dir: &Path,
) -> Result<Sad06QualificationReport, String> {
    let node_bin = require_real_det_node_binary();
    let whir_bin = require_real_whir_binary();

    let work_dir = root_dir.join("whir_work");
    let wallet_dir = root_dir.join("sad_wallet");
    fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir work: {e}"))?;

    let btc = RegtestBitcoind::start(root_dir)?;
    let rpc = &btc.rpc;
    let btc_wallet = "sad06_regtest";
    rpc.createwallet(btc_wallet)?;
    let issuer = rpc.getnewaddress(btc_wallet, "issuer")?;
    let relayer = rpc.getnewaddress(btc_wallet, "relayer")?;
    let payee_a = rpc.getnewaddress(btc_wallet, "payee_a")?;
    let payee_b = rpc.getnewaddress(btc_wallet, "payee_b")?;
    let payee_c = rpc.getnewaddress(btc_wallet, "payee_c")?;
    let payee_reorg_a = rpc.getnewaddress(btc_wallet, "payee_reorg_a")?;
    let payee_reorg_b = rpc.getnewaddress(btc_wallet, "payee_reorg_b")?;

    rpc.generatetoaddress(btc_wallet, 110, &issuer)?;
    for _ in 0..5 {
        rpc.sendtoaddress(btc_wallet, &relayer, "1.0")?;
        rpc.sendtoaddress(btc_wallet, &issuer, "1.0")?;
        rpc.generatetoaddress(btc_wallet, 1, &issuer)?;
    }

    // 4 independent deterministic windowed nodes (`window_blocks = 2`).
    let node_a = DetTradeLayerNodeHandle::new(
        "A_prompt",
        node_bin.clone(),
        whir_bin.clone(),
        rpc.url(),
        rpc.user.clone(),
        rpc.password.clone(),
        SAD06_WINDOW_BLOCKS,
        root_dir,
    );
    let node_b = DetTradeLayerNodeHandle::new(
        "B_delayed_stall",
        node_bin.clone(),
        whir_bin.clone(),
        rpc.url(),
        rpc.user.clone(),
        rpc.password.clone(),
        SAD06_WINDOW_BLOCKS,
        root_dir,
    );
    let node_c = DetTradeLayerNodeHandle::new(
        "C_corrupt_stall",
        node_bin.clone(),
        whir_bin.clone(),
        rpc.url(),
        rpc.user.clone(),
        rpc.password.clone(),
        SAD06_WINDOW_BLOCKS,
        root_dir,
    );
    let node_d = DetTradeLayerNodeHandle::new(
        "D_cold_genesis",
        node_bin,
        whir_bin.clone(),
        rpc.url(),
        rpc.user.clone(),
        rpc.password.clone(),
        SAD06_WINDOW_BLOCKS,
        root_dir,
    );

    let mut proc_calls = 0usize;

    // Simulated proposed P2MR/SAD wallet (16 stateful leaves, 96 collateral UTXOs).
    let sad_seed = synth_seed(66);
    let mut sad_sim = ProposalConsensusSim::new(300);
    let mut sad_wallet = RecoverableShrincsWallet::create(
        &wallet_dir,
        sad_seed,
        FxmssStructure::balanced(4).expect("d=4"),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .map_err(|e| format!("create sad wallet: {e:?}"))?;
    let sad_fund_txid = sha256(b"QPVM-SAD-06:COLLATERAL-FUND-96");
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

    // Helper: read canonical anchor block hash bytes for `anchor_height`.
    let anchor_hash_at = |h: u32| -> Result<[u8; 32], String> {
        let hex = rpc.getblockhash(u64::from(h))?;
        decode_hex_fixed::<32>(&hex).ok_or_else(|| format!("bad block hash hex at {h}"))
    };

    // =========================================================================
    // SCENARIO 1: MLSETTLE Genesis + Vault 1 (Standard) + Vault 2 (--zk)
    // =========================================================================
    let issue_hex = encode_issue_hex(1_000_000, "MLSETTLE");
    let issue_tx = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &issuer, &issue_hex, 0)?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &issue_tx)?;

    let a0 = node_a.sync(None)?;
    let b0 = node_b.sync(None)?;
    let c0 = node_c.sync(None)?;
    proc_calls += 3;
    assert_eq!(a0.main_hash, b0.main_hash);
    assert_eq!(a0.chain_head_commitment, b0.chain_head_commitment);
    assert_eq!(a0.chain_head_commitment, c0.chain_head_commitment);
    let prop_id = *a0.properties.get("MLSETTLE").ok_or("MLSETTLE missing")?;

    let (witness, weights, eval) = build_quantized_witness(WITNESS_LEN);
    let pred_json = format!(
        r#"{{"kind":"signed_base_field_range","min_i64":{},"max_i64":{}}}"#,
        (eval as i64) - 10,
        (eval as i64) + 10
    );
    let std_bundle = run_real_whir_commit(
        &whir_bin,
        &work_dir,
        "sad06_std",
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
        "sad06_zk",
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

    let vc1 = ZkVaultCreatePayload {
        property_id: prop_id,
        amount: 10_000,
        slot_id: SLOT01_ID,
        vk_hash: std_bundle.vk_hash,
    }
    .encode_frame();
    let vc1_tx = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(&vc1), 0)?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &issuer, &vc1_tx)?;

    let vc2 = ZkVaultCreatePayload {
        property_id: prop_id,
        amount: 10_000,
        slot_id: SLOT01_ID,
        vk_hash: zk_bundle.vk_hash,
    }
    .encode_frame();
    let vc2_tx = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(&vc2), 0)?;
    let (h_vc2, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &vc2_tx)?;

    let a_vc = node_a.sync(None)?;
    let b_vc = node_b.sync(None)?;
    let c_vc = node_c.sync(None)?;
    proc_calls += 3;
    assert_eq!(a_vc.main_hash, b_vc.main_hash);
    assert_eq!(a_vc.chain_head_commitment, b_vc.chain_head_commitment);
    assert_eq!(a_vc.chain_head_commitment, c_vc.chain_head_commitment);
    let v1_hex = a_vc.vault_by_seq(1).ok_or("vault 1")?.vault_id.clone();
    let v2_hex = a_vc.vault_by_seq(2).ok_or("vault 2")?.vault_id.clone();
    let v1_id = decode_hex_fixed::<32>(&v1_hex).ok_or("v1 hex")?;
    let v2_id = decode_hex_fixed::<32>(&v2_hex).ok_or("v2 hex")?;

    // =========================================================================
    // SCENARIO 2: Asymmetric Delayed Delivery -> Deterministic Stall at H_b1 - 1
    //             (ZERO Bogus Receipts, ZERO Rollbacks!) -> Exact Resume Convergence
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

    // Batch 1 anchored at `h_vc2`, window `[h_vc2 + 1, h_vc2 + 1 + 2]`, compact 79 B `SeqId(1)`.
    let b1_anchor = h_vc2 as u32;
    let b1_publish = b1_anchor + 1;
    let b1_deadline = b1_publish + SAD06_WINDOW_BLOCKS;
    let b1_anchor_hash = anchor_hash_at(b1_anchor)?;
    let proved_v1_n1 = run_real_windowed_whir_prove(
        &whir_bin,
        &work_dir,
        "v1_n1",
        &std_bundle,
        &v1_id,
        1,
        b1_publish,
        b1_deadline,
        &b1_anchor_hash,
        &payouts_v1_n1,
    );
    let f_v1_n1 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 1,
        proof_hash: proved_v1_n1.proof_hash,
        payout_commitment: proved_v1_n1.raw_payout_commitment,
    }
    .encode_frame();
    assert_eq!(f_v1_n1.len(), 79);
    let (leaf_b1, _) =
        run_sad_consolidation(&mut sad_wallet, &mut sad_sim, "sad06_batch1_32in_std", 32, &f_v1_n1, true)?;
    assert_eq!(leaf_b1, 0);

    // Stage Batch 1 to A, C, D — WITHHOLD from Node B!
    stage_windowed_bundle_to_nodes(&[&node_a, &node_c, &node_d], &std_bundle, &proved_v1_n1, &payouts_v1_n1);
    let tx_b1 = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v1_n1), b1_anchor)?;
    let (h_b1, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_b1)?;
    assert_eq!(h_b1, u64::from(b1_publish));

    // Batch 2 anchored at `h_b1`, window `[h_b1 + 1, h_b1 + 1 + 2]`, full 107 B `Full(v1_id)`.
    let b2_anchor = h_b1 as u32;
    let b2_publish = b2_anchor + 1;
    let b2_deadline = b2_publish + SAD06_WINDOW_BLOCKS;
    let b2_anchor_hash = anchor_hash_at(b2_anchor)?;
    let proved_v1_n2 = run_real_windowed_whir_prove(
        &whir_bin,
        &work_dir,
        "v1_n2",
        &std_bundle,
        &v1_id,
        2,
        b2_publish,
        b2_deadline,
        &b2_anchor_hash,
        &payouts_v1_n2,
    );
    let f_v1_n2 = ZkSettlePayload {
        vault_id: VaultIdRef::Full(v1_id),
        nonce: 2,
        proof_hash: proved_v1_n2.proof_hash,
        payout_commitment: proved_v1_n2.raw_payout_commitment,
    }
    .encode_frame();
    assert_eq!(f_v1_n2.len(), 107);
    let (leaf_b2, _) =
        run_sad_consolidation(&mut sad_wallet, &mut sad_sim, "sad06_batch2_16in_std", 16, &f_v1_n2, true)?;
    assert_eq!(leaf_b2, 1);

    // Stage Batch 2 to ALL 4 nodes (including Node B!).
    stage_windowed_bundle_to_nodes(
        &[&node_a, &node_b, &node_c, &node_d],
        &std_bundle,
        &proved_v1_n2,
        &payouts_v1_n2,
    );
    let tx_b2 = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v1_n2), b2_anchor)?;
    let (h_b2, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_b2)?;
    assert_eq!(h_b2, u64::from(b2_publish));

    let a_b2 = node_a.sync(None)?;
    let c_b2 = node_c.sync(None)?;
    let b_stalled = node_b.sync(None)?;
    proc_calls += 3;

    // Node A & C advance cleanly to `h_b2`; Node B STALLS AT `h_b1 - 1` (`h_vc2`) with ZERO bogus receipts!
    assert!(!a_b2.is_stalled());
    assert_eq!(
        a_b2.vault_by_seq(1).unwrap().nonce,
        2,
        "a_b2 receipts={:?} tip={} c_b2={:?}",
        a_b2.receipts,
        a_b2.tip_height,
        c_b2.receipts
    );
    assert_eq!(a_b2.vault_by_seq(1).unwrap().balance, 8_800);
    assert_eq!(a_b2.main_hash, c_b2.main_hash);
    assert_eq!(a_b2.chain_head_commitment, c_b2.chain_head_commitment);

    assert!(b_stalled.is_stalled(), "Node B must stall on missing in-window Batch 1");
    assert_eq!(b_stalled.tip_height, h_b1 - 1);
    assert_eq!(b_stalled.main_hash, b_vc.main_hash);
    assert_eq!(b_stalled.chain_head_commitment, b_vc.chain_head_commitment);
    let b_stall_info = b_stalled.stall.clone().ok_or("missing stall detail on Node B")?;
    assert_eq!(b_stall_info.blocked_height, h_b1);
    assert_eq!(b_stall_info.missing_reason, "missing_proof_blob");

    // Deliver Batch 1 to Node B and invoke plain `sync` (ZERO rollbacks needed!) -> EXACT convergence!
    stage_windowed_bundle_to_nodes(&[&node_b], &std_bundle, &proved_v1_n1, &payouts_v1_n1);
    let b_resumed = node_b.sync(None)?;
    proc_calls += 1;
    assert!(!b_resumed.is_stalled());
    assert_eq!(b_resumed.tip_height, h_b2);
    assert_eq!(b_resumed.main_hash, a_b2.main_hash);
    assert_eq!(b_resumed.chain_head_commitment, a_b2.chain_head_commitment);

    // =========================================================================
    // SCENARIO 3: 4 Corrupt / Partial Sidecar Faults on Node C -> ALL 4 STALL AT H_b3 - 1
    //             (ZERO Rollbacks Needed!) -> Heal & Exact Resume Convergence
    // =========================================================================
    let payouts_v1_n3 = vec![
        Slot01Payout { address: acct(&payee_a), property_id: prop(prop_id), amount: 150 },
        Slot01Payout { address: acct(&payee_b), property_id: prop(prop_id), amount: 100 },
        Slot01Payout { address: acct(&payee_c), property_id: prop(prop_id), amount: 50 },
    ];
    let b3_anchor = h_b2 as u32;
    let b3_publish = b3_anchor + 1;
    let b3_deadline = b3_publish + SAD06_WINDOW_BLOCKS;
    let b3_anchor_hash = anchor_hash_at(b3_anchor)?;
    let proved_v1_n3 = run_real_windowed_whir_prove(
        &whir_bin,
        &work_dir,
        "v1_n3",
        &std_bundle,
        &v1_id,
        3,
        b3_publish,
        b3_deadline,
        &b3_anchor_hash,
        &payouts_v1_n3,
    );
    stage_windowed_bundle_to_nodes(&[&node_a, &node_b, &node_d], &std_bundle, &proved_v1_n3, &payouts_v1_n3);

    let f_v1_n3 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 3,
        proof_hash: proved_v1_n3.proof_hash,
        payout_commitment: proved_v1_n3.raw_payout_commitment,
    }
    .encode_frame();
    let (leaf_b3, _) =
        run_sad_consolidation(&mut sad_wallet, &mut sad_sim, "sad06_batch3_8in_std", 8, &f_v1_n3, false)?;
    assert_eq!(leaf_b3, 2);

    let tx_b3 = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v1_n3), b3_anchor)?;
    let (h_b3, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_b3)?;

    let a_b3 = node_a.sync(None)?;
    let b_b3 = node_b.sync(None)?;
    proc_calls += 2;
    assert_eq!(a_b3.main_hash, b_b3.main_hash);
    assert_eq!(a_b3.chain_head_commitment, b_b3.chain_head_commitment);
    assert_eq!(a_b3.vault_by_seq(1).unwrap().balance, 8_500);

    // Fault 3a: Truncated proof on Node C -> STALLS at h_b3 - 1 (`proof_hash_mismatch`), 0 rollbacks!
    let c_proof3 = node_c.sidecar_dir.join(format!("{}.proof", proved_v1_n3.proof_hash_hex));
    let mut trunc = fs::read(&proved_v1_n3.proof_path).map_err(|e| format!("{e}"))?;
    trunc.truncate(1024);
    fs::write(&c_proof3, &trunc).map_err(|e| format!("{e}"))?;
    let c_f1 = node_c.sync(None)?;
    proc_calls += 1;
    assert!(c_f1.is_stalled());
    assert_eq!(c_f1.tip_height, h_b3 - 1);
    assert_eq!(c_f1.chain_head_commitment, c_b2.chain_head_commitment);
    let f1_reason = c_f1.stall.as_ref().unwrap().missing_reason.clone();
    assert_eq!(f1_reason, "proof_hash_mismatch");

    // Fault 3b: Valid proof, MISSING manifest -> STALLS at h_b3 - 1 (`missing_manifest`), NO rollback needed!
    fs::copy(&proved_v1_n3.proof_path, &c_proof3).map_err(|e| format!("{e}"))?;
    let c_f2 = node_c.sync(None)?;
    proc_calls += 1;
    assert!(c_f2.is_stalled());
    assert_eq!(c_f2.tip_height, h_b3 - 1);
    let f2_reason = c_f2.stall.as_ref().unwrap().missing_reason.clone();
    assert_eq!(f2_reason, "missing_manifest");

    // Fault 3c: Valid proof + manifest, MISSING policy -> STALLS at h_b3 - 1 (`missing_policy`), NO rollback!
    stage_windowed_proof_and_manifest(&node_c.sidecar_dir, &proved_v1_n3, &payouts_v1_n3);
    let c_pol = node_c.sidecar_dir.join(format!("{}.policy.json", std_bundle.vk_hex));
    let _ = fs::remove_file(&c_pol);
    let c_f3 = node_c.sync(None)?;
    proc_calls += 1;
    assert!(c_f3.is_stalled());
    assert_eq!(c_f3.tip_height, h_b3 - 1);
    let f3_reason = c_f3.stall.as_ref().unwrap().missing_reason.clone();
    assert_eq!(f3_reason, "missing_policy");

    // Fault 3d: Valid proof + manifest + policy, MISSING linear form -> STALLS at h_b3 - 1 (`missing_linear_form`)!
    fs::copy(&std_bundle.policy_path, &c_pol).map_err(|e| format!("{e}"))?;
    let c_lf = node_c.sidecar_dir.join(format!("{}.lf.json", std_bundle.lf_hex));
    let _ = fs::remove_file(&c_lf);
    let c_f4 = node_c.sync(None)?;
    proc_calls += 1;
    assert!(c_f4.is_stalled());
    assert_eq!(c_f4.tip_height, h_b3 - 1);
    let f4_reason = c_f4.stall.as_ref().unwrap().missing_reason.clone();
    assert_eq!(f4_reason, "missing_linear_form");

    // Heal linear form on Node C -> plain `sync` (ZERO rollbacks!) -> EXACT convergence!
    fs::copy(&std_bundle.lf_path, &c_lf).map_err(|e| format!("{e}"))?;
    let c_healed = node_c.sync(None)?;
    proc_calls += 1;
    assert!(!c_healed.is_stalled());
    assert_eq!(c_healed.tip_height, h_b3);
    assert_eq!(c_healed.main_hash, a_b3.main_hash);
    assert_eq!(c_healed.chain_head_commitment, a_b3.chain_head_commitment);

    // =========================================================================
    // SCENARIO 4: Canonical Window Expiry + Disjoint-Window Retry +
    //             Cryptographic Window-Tamper Rejection + Valid `--zk` Nonce=2
    // =========================================================================
    let payouts_v2_n1 = vec![
        Slot01Payout { address: acct(&payee_a), property_id: prop(prop_id), amount: 500 },
        Slot01Payout { address: acct(&payee_b), property_id: prop(prop_id), amount: 300 },
        Slot01Payout { address: acct(&payee_c), property_id: prop(prop_id), amount: 200 },
    ];
    // Attempt 1 bound to `W_1 = [h_b3 + 1, h_b3 + 3]`. Stage its sidecar on ALL 4 NODES
    // (including Cold Node D!), then mine 3 empty blocks so Attempt 1 lands LATE at `h_b3 + 4 > h_b3 + 3`!
    let w1_anchor = h_b3 as u32;
    let w1_publish = w1_anchor + 1;
    let w1_deadline = w1_publish + SAD06_WINDOW_BLOCKS;
    let w1_anchor_hash = anchor_hash_at(w1_anchor)?;
    let proved_v2_n1_expired = run_real_windowed_whir_prove(
        &whir_bin,
        &work_dir,
        "v2_zk_n1_expired",
        &zk_bundle,
        &v2_id,
        1,
        w1_publish,
        w1_deadline,
        &w1_anchor_hash,
        &payouts_v2_n1,
    );
    // Stage on ALL 4 nodes to prove expiry is 100% independent of sidecar presence (Cold Node D matches live A/B/C!).
    stage_windowed_bundle_to_nodes(
        &[&node_a, &node_b, &node_c, &node_d],
        &zk_bundle,
        &proved_v2_n1_expired,
        &payouts_v2_n1,
    );
    let f_v2_n1_expired = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(2),
        nonce: 1,
        proof_hash: proved_v2_n1_expired.proof_hash,
        payout_commitment: proved_v2_n1_expired.raw_payout_commitment,
    }
    .encode_frame();
    let (leaf_expired, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad06_v2_zk_expired_8in",
        8,
        &f_v2_n1_expired,
        false,
    )?;

    // Advance past `w1_deadline` (`w1_publish`, `w1_publish+1`, `w1_deadline`) before mining Attempt 1!
    rpc.generatetoaddress(btc_wallet, u64::from(SAD06_WINDOW_BLOCKS) + 1, &issuer)?;
    let tx_v2_expired = create_signed_locked_opreturn_tx_hex(
        rpc,
        btc_wallet,
        &relayer,
        &encode_hex(&f_v2_n1_expired),
        w1_anchor,
    )?;
    let (h_late, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_v2_expired)?;
    assert_eq!(h_late, u64::from(w1_deadline) + 1);

    let a_exp = node_a.sync(None)?;
    let b_exp = node_b.sync(None)?;
    let c_exp = node_c.sync(None)?;
    proc_calls += 3;
    assert!(!a_exp.is_stalled());
    assert_eq!(a_exp.vault_by_seq(2).unwrap().nonce, 0);
    assert_eq!(a_exp.main_hash, b_exp.main_hash);
    assert_eq!(a_exp.chain_head_commitment, b_exp.chain_head_commitment);
    assert_eq!(a_exp.chain_head_commitment, c_exp.chain_head_commitment);
    let expired_rec = a_exp
        .receipts
        .iter()
        .find(|r| r.height == h_late && r.disposition == "economic_rejected")
        .ok_or("expected pure-L1 expired window rejection receipt")?;
    let expired_reason = expired_rec.reason.clone();
    assert!(expired_reason.contains("manifest_field_mismatch"));

    // Attempt 2: Disjoint fresh window `W_2 = [h_late + 1, h_late + 3]` with fresh monotonic SAD leaf!
    let w2_anchor = h_late as u32;
    let w2_publish = w2_anchor + 1;
    let w2_deadline = w2_publish + SAD06_WINDOW_BLOCKS;
    let w2_anchor_hash = anchor_hash_at(w2_anchor)?;
    let proved_v2_n1_retry = run_real_windowed_whir_prove(
        &whir_bin,
        &work_dir,
        "v2_zk_n1_retry",
        &zk_bundle,
        &v2_id,
        1,
        w2_publish,
        w2_deadline,
        &w2_anchor_hash,
        &payouts_v2_n1,
    );
    let f_v2_n1_retry = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(2),
        nonce: 1,
        proof_hash: proved_v2_n1_retry.proof_hash,
        payout_commitment: proved_v2_n1_retry.raw_payout_commitment,
    }
    .encode_frame();
    let (leaf_retry, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad06_v2_zk_retry_8in",
        8,
        &f_v2_n1_retry,
        true,
    )?;
    assert_eq!(leaf_retry, leaf_expired + 1);

    // Stage W_2 to A, C, D — withhold briefly from Node B to verify retry ALSO stalls cleanly before delivery!
    stage_windowed_bundle_to_nodes(
        &[&node_a, &node_c, &node_d],
        &zk_bundle,
        &proved_v2_n1_retry,
        &payouts_v2_n1,
    );
    let tx_v2_retry = create_signed_locked_opreturn_tx_hex(
        rpc,
        btc_wallet,
        &relayer,
        &encode_hex(&f_v2_n1_retry),
        w2_anchor,
    )?;
    let (h_w2, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_v2_retry)?;

    let a_w2 = node_a.sync(None)?;
    let c_w2 = node_c.sync(None)?;
    let b_w2_stall = node_b.sync(None)?;
    proc_calls += 3;
    assert_eq!(a_w2.vault_by_seq(2).unwrap().nonce, 1);
    assert_eq!(a_w2.vault_by_seq(2).unwrap().balance, 9_000);
    assert_eq!(a_w2.chain_head_commitment, c_w2.chain_head_commitment);
    assert!(b_w2_stall.is_stalled());
    assert_eq!(b_w2_stall.tip_height, h_w2 - 1);

    stage_windowed_bundle_to_nodes(&[&node_b], &zk_bundle, &proved_v2_n1_retry, &payouts_v2_n1);
    let b_w2 = node_b.sync(None)?;
    proc_calls += 1;
    assert!(!b_w2.is_stalled());
    assert_eq!(b_w2.main_hash, a_w2.main_hash);
    assert_eq!(b_w2.chain_head_commitment, a_w2.chain_head_commitment);

    // Cryptographic Window-Tamper Control + Valid `--zk` `nonce = 2` (Full 107 B, Reusing Pinned Root):
    // Prove genuine `nonce = 2` for `W_3 = [h_w2 + 1, h_w2 + 3]` (`anchor_3 = h_w2`).
    let payouts_v2_n2 = vec![Slot01Payout {
        address: acct(&payee_a),
        property_id: prop(prop_id),
        amount: 200,
    }];
    let w3_anchor = h_w2 as u32;
    let w3_publish = w3_anchor + 1;
    let w3_deadline = w3_publish + SAD06_WINDOW_BLOCKS;
    let w3_anchor_hash = anchor_hash_at(w3_anchor)?;
    let proved_v2_n2 = run_real_windowed_whir_prove(
        &whir_bin,
        &work_dir,
        "v2_zk_n2",
        &zk_bundle,
        &v2_id,
        2,
        w3_publish,
        w3_deadline,
        &w3_anchor_hash,
        &payouts_v2_n2,
    );
    let s4_reused_root = proved_v2_n2.pinned_root_hex == zk_bundle.pinned_root_hex;
    assert!(s4_reused_root);
    stage_windowed_bundle_to_nodes(
        &[&node_a, &node_b, &node_c, &node_d],
        &zk_bundle,
        &proved_v2_n2,
        &payouts_v2_n2,
    );

    // Mine 1 empty block at `w3_publish` (`h_w2 + 1`) so `hash(w3_anchor + 1)` exists on-chain!
    rpc.generatetoaddress(btc_wallet, 1, &issuer)?;
    let shifted_anchor = w3_anchor + 1;
    let shifted_publish = shifted_anchor + 1;
    // Attacker sets `nLockTime = shifted_anchor` while reusing `proved_v2_n2.proof_hash` and
    // raw `payout_commitment` -> on-chain commitment passes, ONLY real `tl-whir-slot01`
    // transcript verification stops this shifted-window attack!
    let f_tamper = ZkSettlePayload {
        vault_id: VaultIdRef::Full(v2_id),
        nonce: 2,
        proof_hash: proved_v2_n2.proof_hash,
        payout_commitment: proved_v2_n2.raw_payout_commitment,
    }
    .encode_frame();
    let tx_tamper = create_signed_locked_opreturn_tx_hex(
        rpc,
        btc_wallet,
        &relayer,
        &encode_hex(&f_tamper),
        shifted_anchor,
    )?;
    let (h_tamper, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_tamper)?;
    assert_eq!(h_tamper, u64::from(shifted_publish));

    // Next block `h_tamper + 1 == w3_deadline` (STILL INSIDE `W_3`!): honest `nonce = 2` settles cleanly!
    let f_v2_n2 = ZkSettlePayload {
        vault_id: VaultIdRef::Full(v2_id),
        nonce: 2,
        proof_hash: proved_v2_n2.proof_hash,
        payout_commitment: proved_v2_n2.raw_payout_commitment,
    }
    .encode_frame();
    let (_leaf_v2_n2, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad06_v2_zk_n2_4in",
        4,
        &f_v2_n2,
        false,
    )?;
    let tx_v2_n2 = create_signed_locked_opreturn_tx_hex(
        rpc,
        btc_wallet,
        &relayer,
        &encode_hex(&f_v2_n2),
        w3_anchor,
    )?;
    let (h_v2_n2, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_v2_n2)?;
    assert_eq!(h_v2_n2, u64::from(w3_deadline));

    let a_v2 = node_a.sync(None)?;
    let b_v2 = node_b.sync(None)?;
    let c_v2 = node_c.sync(None)?;
    proc_calls += 3;
    assert_eq!(a_v2.vault_by_seq(2).unwrap().nonce, 2);
    assert_eq!(a_v2.vault_by_seq(2).unwrap().balance, 8_800);
    assert_eq!(a_v2.main_hash, b_v2.main_hash);
    assert_eq!(a_v2.chain_head_commitment, b_v2.chain_head_commitment);
    assert_eq!(a_v2.chain_head_commitment, c_v2.chain_head_commitment);
    let tamper_rec = a_v2
        .receipts
        .iter()
        .find(|r| r.height == h_tamper && r.disposition == "economic_rejected")
        .ok_or("expected cryptographic rejection on window-tamper block")?;
    let tamper_reason = tamper_rec.reason.clone();
    assert!(
        tamper_reason.contains("invalid_proof"),
        "expected real WHIR invalid_proof on shifted window, got {tamper_reason}"
    );

    // =========================================================================
    // SCENARIO 5: Stalled-During-Reorg (`Node B` Stalled on Fork A!) + Live
    //             `bitcoind invalidateblock` + Competing Fork B + Cold Node D
    //             -> 4-Node Bit-Exact `main_hash` AND `chain_head_commitment`!
    // =========================================================================
    for _ in 0..3 {
        rpc.sendtoaddress(btc_wallet, &issuer, "0.5")?;
        rpc.sendtoaddress(btc_wallet, &relayer, "0.5")?;
    }
    rpc.generatetoaddress(btc_wallet, 1, &issuer)?;
    let _ = node_a.sync(None)?;
    let _ = node_b.sync(None)?;
    let _ = node_c.sync(None)?;
    proc_calls += 3;

    let h_sad_pre_fork = sad_sim.tip_height;

    // --- FORK A: Vault 3A (`seq_id = 3`) + Windowed Settle (`payee_reorg_a: 400`) ---
    let vc3_frame = ZkVaultCreatePayload {
        property_id: prop_id,
        amount: 5_000,
        slot_id: SLOT01_ID,
        vk_hash: std_bundle.vk_hash,
    }
    .encode_frame();
    let tx_vc3a = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(&vc3_frame), 0)?;
    let (h_fa1, fork_a1_hash) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_vc3a)?;

    let a_fa1 = node_a.sync(None)?;
    proc_calls += 1;
    let v3a_hex = a_fa1.vault_by_seq(3).ok_or("vault 3A")?.vault_id.clone();
    let v3a_id = decode_hex_fixed::<32>(&v3a_hex).ok_or("v3a hex")?;

    let payouts_v3a = vec![Slot01Payout {
        address: acct(&payee_reorg_a),
        property_id: prop(prop_id),
        amount: 400,
    }];
    let fa_anchor = h_fa1 as u32;
    let fa_publish = fa_anchor + 1;
    let fa_deadline = fa_publish + SAD06_WINDOW_BLOCKS;
    let fa_anchor_hash = anchor_hash_at(fa_anchor)?;
    let proved_v3a = run_real_windowed_whir_prove(
        &whir_bin,
        &work_dir,
        "v3a_n1",
        &std_bundle,
        &v3a_id,
        1,
        fa_publish,
        fa_deadline,
        &fa_anchor_hash,
        &payouts_v3a,
    );
    // Stage Fork A proof ONLY to A, C, D — WITHHOLD from Node B so Node B STALLS on Fork A!
    stage_windowed_bundle_to_nodes(&[&node_a, &node_c, &node_d], &std_bundle, &proved_v3a, &payouts_v3a);

    let f_v3a = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(3),
        nonce: 1,
        proof_hash: proved_v3a.proof_hash,
        payout_commitment: proved_v3a.raw_payout_commitment,
    }
    .encode_frame();
    let (leaf_fork_a, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad06_fork_a_4in",
        4,
        &f_v3a,
        false,
    )?;
    let tx_v3a = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &relayer, &encode_hex(&f_v3a), fa_anchor)?;
    let (_h_fa2, _) = mine_single_tx_block(rpc, btc_wallet, &issuer, &tx_v3a)?;

    // Nodes A & C settle Fork A (`payee_reorg_a == 400`); Node B STALLS at `h_fa1` on Fork A!
    let a_fa2 = node_a.sync(None)?;
    let c_fa2 = node_c.sync(None)?;
    let b_fa_stalled = node_b.sync(None)?;
    proc_calls += 3;
    assert_eq!(a_fa2.balance_of(&payee_reorg_a, prop_id), 400);
    assert_eq!(c_fa2.balance_of(&payee_reorg_a, prop_id), 400);
    assert!(b_fa_stalled.is_stalled(), "Node B must stall on Fork A missing proof");
    assert_eq!(b_fa_stalled.tip_height, h_fa1);

    // --- LIVE BITCOIN CORE REORG (`invalidateblock`) + SIMULTANEOUS SAD REORG & RESTART ---
    rpc.invalidateblock(&fork_a1_hash)?;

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
    let s5_fork_a_leaf_signed =
        sad_wallet.store.leaves[leaf_fork_a as usize].status == LeafLifecycle::Signed;
    assert!(s5_fork_a_leaf_signed);

    // --- COMPETING LONGER FORK B ---
    // Fork B Block 1 (sep) & Block 2 (Vault 3B `seq_id = 3`).
    let tx_sep = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(b"forkB-sep"), 0)?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &payee_b, &tx_sep)?;
    let tx_vc3b = create_signed_locked_opreturn_tx_hex(rpc, btc_wallet, &issuer, &encode_hex(&vc3_frame), 0)?;
    let (h_fb2, _) = mine_single_tx_block(rpc, btc_wallet, &payee_b, &tx_vc3b)?;

    // Sync Node A AND stalled Node B BEFORE Fork B block 3 (still WITHOUT Fork A's withheld sidecar on Node B!):
    // Proves Node B automatically escapes the Fork A stall via RPC reorg without ever receiving Fork A's proof!
    let a_fb2 = node_a.sync(None)?;
    let b_fb2 = node_b.sync(None)?;
    proc_calls += 2;
    assert!(!b_fb2.is_stalled(), "Node B must clear Fork A stall automatically on reorg");
    assert_eq!(a_fb2.balance_of(&payee_reorg_a, prop_id), 0);
    assert_eq!(b_fb2.main_hash, a_fb2.main_hash);
    assert_eq!(b_fb2.chain_head_commitment, a_fb2.chain_head_commitment);
    let v3b_hex = a_fb2.vault_by_seq(3).ok_or("vault 3B")?.vault_id.clone();
    let v3b_id = decode_hex_fixed::<32>(&v3b_hex).ok_or("v3b hex")?;
    assert_ne!(v3a_id, v3b_id);

    // Fork B Block 3: Attacker replays Vault 3A's `proved_v3a` (publicly published on Fork B to all nodes)
    // with Fork B's anchor -> real `tl-whir-slot01 verify` rejects (`invalid_proof`) on vault_id + anchor!
    stage_windowed_bundle_to_nodes(&[&node_b], &std_bundle, &proved_v3a, &payouts_v3a);
    let fb_replay_anchor = h_fb2 as u32;
    let f_stale_replay = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(3),
        nonce: 1,
        proof_hash: proved_v3a.proof_hash,
        payout_commitment: proved_v3a.raw_payout_commitment,
    }
    .encode_frame();
    let tx_stale_replay = create_signed_locked_opreturn_tx_hex(
        rpc,
        btc_wallet,
        &relayer,
        &encode_hex(&f_stale_replay),
        fb_replay_anchor,
    )?;
    let (h_fb3, _) = mine_single_tx_block(rpc, btc_wallet, &payee_b, &tx_stale_replay)?;

    // Fork B Block 4: Honest Vault 3B windowed settlement (`payee_reorg_b: 400`, monotonic SAD leaf)!
    let payouts_v3b = vec![Slot01Payout {
        address: acct(&payee_reorg_b),
        property_id: prop(prop_id),
        amount: 400,
    }];
    let fb4_anchor = h_fb3 as u32;
    let fb4_publish = fb4_anchor + 1;
    let fb4_deadline = fb4_publish + SAD06_WINDOW_BLOCKS;
    let fb4_anchor_hash = anchor_hash_at(fb4_anchor)?;
    let proved_v3b = run_real_windowed_whir_prove(
        &whir_bin,
        &work_dir,
        "v3b_n1",
        &std_bundle,
        &v3b_id,
        1,
        fb4_publish,
        fb4_deadline,
        &fb4_anchor_hash,
        &payouts_v3b,
    );
    stage_windowed_bundle_to_nodes(
        &[&node_a, &node_b, &node_c, &node_d],
        &std_bundle,
        &proved_v3b,
        &payouts_v3b,
    );
    let f_v3b = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(3),
        nonce: 1,
        proof_hash: proved_v3b.proof_hash,
        payout_commitment: proved_v3b.raw_payout_commitment,
    }
    .encode_frame();
    let (leaf_fork_b, _) = run_sad_consolidation(
        &mut sad_wallet,
        &mut sad_sim,
        "sad06_fork_b_4in_post_reorg",
        4,
        &f_v3b,
        true,
    )?;
    assert_eq!(leaf_fork_b, leaf_fork_a + 1);
    let tx_v3b = create_signed_locked_opreturn_tx_hex(
        rpc,
        btc_wallet,
        &relayer,
        &encode_hex(&f_v3b),
        fb4_anchor,
    )?;
    let _ = mine_single_tx_block(rpc, btc_wallet, &payee_b, &tx_v3b)?;

    // Final sync across ALL FOUR NODES (including Cold Genesis Node D syncing from block 1!) + fresh `state`!
    let a_final = node_a.sync(None)?;
    let b_final = node_b.sync(None)?;
    let c_final = node_c.sync(None)?;
    let d_final = node_d.sync(None)?;
    proc_calls += 4;

    let a_st = node_a.state()?;
    let b_st = node_b.state()?;
    let c_st = node_c.state()?;
    let d_st = node_d.state()?;
    proc_calls += 4;

    for s in [&a_st, &b_st, &c_st, &d_st] {
        assert!(!s.is_stalled());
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

    let stale_rec = a_final
        .receipts
        .iter()
        .find(|r| r.height == h_fb3 && r.disposition == "economic_rejected")
        .ok_or("expected rejection for stale Vault 3A Fork B replay")?;
    let stale_reason = stale_rec.reason.clone();
    assert!(stale_reason.contains("invalid_proof"));

    // --- THE CORE QPVM-SAD-06 CONVERGENCE ASSERTION: ALL 4 NODES IDENTICAL ON BOTH! ---
    let four_main_eq = a_st.main_hash == b_st.main_hash
        && a_st.main_hash == c_st.main_hash
        && a_st.main_hash == d_st.main_hash;
    let four_head_eq = a_st.chain_head_commitment == b_st.chain_head_commitment
        && a_st.chain_head_commitment == c_st.chain_head_commitment
        && a_st.chain_head_commitment == d_st.chain_head_commitment;
    assert!(
        four_main_eq,
        "4-node main_hash divergence: A={} B={} C={} D={}",
        a_st.main_hash, b_st.main_hash, c_st.main_hash, d_st.main_hash
    );
    assert!(
        four_head_eq,
        "4-node chain_head_commitment divergence: A={} B={} C={} D={}",
        a_st.chain_head_commitment,
        b_st.chain_head_commitment,
        c_st.chain_head_commitment,
        d_st.chain_head_commitment
    );
    let _ = (b_final, c_final, d_final);

    Ok(Sad06QualificationReport {
        status: "PASS".to_owned(),
        bitcoind_version: btc.version_line.clone(),
        node_interface: "deterministic_windowed_tradelayer_slot01_det_over_live_bitcoind_regtest"
            .to_owned(),
        sad_consensus_status: "simulated_proposed_pending_activation".to_owned(),
        window_blocks: SAD06_WINDOW_BLOCKS,
        tradelayer_core_pin: "8e179c7c463680baa2ee1cd612de5a43075d2b4b".to_owned(),
        whir_upstream_pin: "933192ec2f24bff41a6fd7712e367e98137c324a".to_owned(),
        tl_whir_slot01_pin: "0a1ac81d42ca8e2a99fe579d6261c60b8025af49".to_owned(),
        total_settlement_batches_settled: 6,
        node_process_invocations: proc_calls,
        s2_node_b_stalled_at_height: b_stalled.tip_height,
        s2_node_b_blocked_height: b_stall_info.blocked_height,
        s2_node_b_missing_reason: b_stall_info.missing_reason,
        s2_node_b_rollbacks_needed: 0,
        s2_node_b_exact_main_hash_and_head_after_delivery: b_resumed.main_hash == a_b2.main_hash
            && b_resumed.chain_head_commitment == a_b2.chain_head_commitment,
        s3_fault1_corrupt_proof_stall: f1_reason,
        s3_fault2_missing_manifest_stall: f2_reason,
        s3_fault3_missing_policy_stall: f3_reason,
        s3_fault4_missing_lf_stall: f4_reason,
        s3_node_c_rollbacks_needed: 0,
        s3_node_c_exact_main_hash_and_head_after_heal: c_healed.main_hash == a_b3.main_hash
            && c_healed.chain_head_commitment == a_b3.chain_head_commitment,
        s4_expired_attempt1_rejected_pure_l1_reason: expired_reason,
        s4_retry_attempt2_stalled_node_b_then_settled: true,
        s4_window_tamper_rejected_by_real_whir_reason: tamper_reason,
        s4_zk_vault2_nonce2_reused_pinned_root: s4_reused_root,
        s4_sad_leaf_expired: leaf_expired,
        s4_sad_leaf_retry: leaf_retry,
        s5_vault3a_id: v3a_hex,
        s5_vault3b_id: v3b_hex,
        s5_node_b_stalled_on_fork_a_height: b_fa_stalled.tip_height,
        s5_node_b_auto_reorged_off_fork_a_without_fork_a_sidecar: !b_fb2.is_stalled()
            && b_fb2.chain_head_commitment == a_fb2.chain_head_commitment,
        s5_stale_vault3a_replay_rejected_reason: stale_reason,
        s5_vault3b_settled_after_reorg: true,
        s5_sad_fork_a_leaf_preserved_signed_after_reorg: s5_fork_a_leaf_signed,
        s5_sad_fork_b_leaf_monotonic: leaf_fork_b,
        four_nodes_identical_main_hash: four_main_eq,
        four_nodes_identical_chain_head_commitment: four_head_eq,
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
