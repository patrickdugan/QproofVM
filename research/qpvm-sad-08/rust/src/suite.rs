//! Live 4-Node Bitcoin Core Regtest Qualification Suite (`QPVM-SAD-08`):
//!
//! 1. **Track A — Actual Slot 0x02 FlashProve Multi-Tx Live Regtest Publication & Committee-Free Verify:**
//!    - Loads the REAL stored Slot 0x02 FlashProve receipt from pinned `anthropics/FlashProve`
//!      (`c0b901329435f3060a9b98720529ef1d5575ae69`, v0.20.0) — ZERO modeled payload sizes!
//!    - Live-chunks & broadcasts the **actual `1.70 MiB` Amortized FlashProve Batch Receipt** (`5`
//!      standard Taproot commit+reveal tx pairs, `testmempoolaccept = true` on every tx!), extracts
//!      & reassembles exact bytes from `getblock(H, 0)`, verifies SHA-256 identity, and executes
//!      real committee-free Aeneas-verified `proved/out/fv verify` (`4` verified reply tokens).
//!    - Live-chunks & broadcasts the **actual `3.35 MiB` Full Self-Contained FlashProve Receipt**
//!      (`9` standard Taproot commit+reveal tx pairs, `testmempoolaccept = true` on every tx!),
//!      extracts & reassembles exact bytes from `getblock(H, 0)`, and verifies via real `fv verify`.
//!    - Measures live **Scheme B `3-of-5` PQ SHRINCS Quorum Cert (`908 vB`, `testmempoolaccept = true`)**
//!      certifying that exact real `3.35 MiB` FlashProve receipt, AND proves **Control C2** (`5-of-5`
//!      unanimous adversarial DA cert over a 1-token reply-tampered FlashProve receipt is STILL
//!      rejected by committee-free `fv verify`!).
//! 2. **Track B — Fee- & Payload-Sensitive Dynamic Bonds + Funded Recovery Reserve + `5-of-5` WHIR
//!    Committee-Free Control on Live 4-Node Regtest:**
//!    - Enforces `active_quorum_bond >= RequiredBondSchedule::compute(payload_bytes, feerate=20 sat/vB)`.
//!    - Test B1 (Under-Bonded Attack): Cert declaring `3.35 MiB` FlashProve payload against `3.6M sat`
//!      active bond -> rejected purely from L1 (`0` stalls!).
//!    - Test B2 (Payload Under-Reporting Attack): Cert declaring `2,000 B` for a `111 KB` `--zk`
//!      proof -> rejected deterministically (`0` balance mutation!).
//!    - Test B3 (Funded Rescuer L1 Fallback Rescue): Colluding `{0, 1, 2}` withhold `--zk` proof ->
//!      `"TLCH"` challenge -> permissionless rescuer publishes `TLDA 0x05` fallback on L1 ->
//!      colluders slashed by `required_total_bond`, rescuer paid `fallback_cost + 25% profit` AND
//!      watcher reimbursed `challenge_cost` out of funded recovery reserve, `burn_penalty` strictly
//!      burned (self-rescue strictly negative-EV!), reserve stays solvent, settlement clears!
//!    - Test B4 (Permanent Collusion Timeout + Late-Leak Cold Node D Immunity): Colluding `{2, 3, 4}`
//!      withhold `Standard` proof past `"TLCH"` deadline -> slashed, watcher reimbursed, surplus
//!      retained in `recovery_reserve_sats`, late off-chain leak into Cold `Node D` ignored, liveness
//!      restored!
//!    - Control C1 (`5-of-5` Unanimous WHIR Committee-Free Check): All `5/5` DA signers sign a fully
//!      funded cert over a 1-bit-flipped WHIR proof -> committee-free `tl-whir-slot01 verify` REJECTS
//!      across all 4 nodes (`zk:slot01:rejected:invalid_proof`, `0` drift!).
//!    - Strict 4-node equality (`A == B == C == D`) on `main_hash`, `chain_head_commitment`,
//!      `member_bonds_sats`, `recovery_reserve_sats`, `total_burned_sats`, and `rescuer_payouts_sats`!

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
use qpvm_sad_deterministic_da::window::{
    run_real_windowed_whir_prove, ProvedWindowedWhirBundle,
};
use qpvm_sad_integrated_whir::harness::{
    build_quantized_witness, op_return_script, payouts_to_json_array, require_real_whir_binary,
    run_real_whir_commit, txid_display_bytes, CommittedWhirBundle, WHIR_POW_BITS, WHIR_RATE,
    WITNESS_LEN,
};
use qpvm_sad_wallet::consensus_sim::ProposalConsensusSim;
use qpvm_sad_wallet::policy::{DEFAULT_RECOVERY_CSV_BLOCKS, DELEGATION_LEAF_VERSION};
use qpvm_sad_wallet::shrincs::FxmssStructure;
use qpvm_sad_wallet::wal::{CrashBoundary, UtxoStatus};
use qpvm_sad_wallet::wallet::{BuiltSpend, RecoverableShrincsWallet, SadSpendRequest};
use qpvm_sad_withholding_da::quorum_da::{
    encode_da_challenge_opret, DaAttestationStatement, SimulatedDaCommittee,
    DEFAULT_CHALLENGE_BLOCKS, DEFAULT_COMMITTEE_SIZE, DEFAULT_QUORUM_THRESHOLD,
};
use qpvm_sad_withholding_da::taproot_carrier::{
    build_tlda_envelope_script, derive_nums_taproot_commit, splice_bip141_input_witness,
    InBandCompleteBundle, TLDA_KIND_COMPLETE_BUNDLE, TLDA_KIND_QUORUM_CERT,
};

use tradelayer_core::ledger::{AccountId, PropertyId};
use tradelayer_core::read_only::decode_hex;
use tradelayer_core::zk_nova::keccak::keccak256;
use tradelayer_core::zk_slot01::{
    decode_hex_fixed, encode_hex, parse_json, JsonValue, Slot01Payout, VaultIdRef,
    ZkSettlePayload, ZkVaultCreatePayload, SLOT01_ID,
};

use crate::bond_economics::{
    DynamicBondParams, RealWorkloadBondMatrix, RequiredBondSchedule, DEFAULT_DESIGN_FEERATE_SAT_VB,
};
use crate::flashprove_slot02::{
    chunk_receipt_for_standard_taproot, decode_named_files, materialize_flashprove_files,
    reassemble_chunked_receipt_from_raw_blocks, require_real_flashprove_dir,
    run_committee_free_flashprove_verify, RealFlashProveReceipt, TLDA_KIND_CHUNKED_RECEIPT,
};

pub const SAD08_WINDOW_BLOCKS: u32 = 2;
/// Per-member DA bond in Track B (`1,200,000 sats` -> `3,600,000 sats` for a 3-of-5 quorum,
/// comfortably funding `--zk` `--design-feerate=20` fallback + 25% rescuer profit + 100% burn!).
pub const TRACK_B_BOND_PER_MEMBER_SATS: u64 = 1_200_000;

pub fn require_real_bonded_node_binary() -> PathBuf {
    let mut cands = Vec::new();
    if let Some(p) = std::env::var_os("TL_SLOT01_DA_BONDED_BIN").filter(|v| !v.is_empty()) {
        cands.push(PathBuf::from(p));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            cands.push(dir.join("tradelayer-slot01-da-bonded"));
            if let Some(parent) = dir.parent() {
                cands.push(parent.join("tradelayer-slot01-da-bonded"));
            }
        }
    }
    cands.push(PathBuf::from(
        "/tmp/sad04-rust-target/release/tradelayer-slot01-da-bonded",
    ));
    cands.push(PathBuf::from(
        "/tmp/sad04-rust-target/debug/tradelayer-slot01-da-bonded",
    ));
    for c in &cands {
        if c.is_file() {
            if let Ok(out) = Command::new(c).arg("--help").output() {
                if out.status.success() {
                    return c.clone();
                }
            }
        }
    }
    panic!("QPVM-SAD-08 requires compiled `tradelayer-slot01-da-bonded`; checked {cands:?}");
}

#[derive(Clone, Debug)]
struct BondedNodeSnapshot {
    sync_status: String,
    tip_height: u64,
    main_hash: String,
    chain_head_commitment: String,
    next_vault_seq_id: u32,
    properties: BTreeMap<String, u32>,
    vaults: BTreeMap<String, VaultSnapshot>,
    member_bonds_sats: BTreeMap<u8, u64>,
    recovery_reserve_sats: u64,
    total_burned_sats: u64,
    total_rescuer_payouts_sats: u64,
    total_challenger_payouts_sats: u64,
    receipts: Vec<NodeTxReceipt>,
}

impl BondedNodeSnapshot {
    fn is_stalled(&self) -> bool {
        self.sync_status == "stalled_missing_committed_data"
    }

    fn vault_by_seq(&self, seq: u32) -> Option<&VaultSnapshot> {
        self.vaults.values().find(|v| v.seq_id == seq)
    }

    fn parse(stdout: &str) -> Result<Self, String> {
        let root = parse_json(stdout.trim()).map_err(|e| format!("parse bonded json: {e}"))?;
        let sync_status = root
            .field("sync_status")
            .and_then(JsonValue::as_str)
            .ok_or("sync_status")?
            .to_owned();
        let tip_height = root
            .field("tip_height")
            .and_then(JsonValue::as_u64)
            .ok_or("tip_height")?;
        let main_hash = root
            .field("main_hash")
            .and_then(JsonValue::as_str)
            .ok_or("main_hash")?
            .to_owned();
        let chain_head_commitment = root
            .field("chain_head_commitment")
            .and_then(JsonValue::as_str)
            .ok_or("chain_head_commitment")?
            .to_owned();
        let next_vault_seq_id = root
            .field("next_vault_seq_id")
            .and_then(JsonValue::as_u64)
            .unwrap_or(1) as u32;
        let mut properties = BTreeMap::new();
        if let Some(obj) = root.field("properties").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let Some(id) = v.as_u64() {
                    properties.insert(k.clone(), id as u32);
                }
            }
        }
        let mut vaults = BTreeMap::new();
        if let Some(obj) = root.field("vaults").and_then(JsonValue::as_object) {
            for (vid, vobj) in obj {
                vaults.insert(
                    vid.clone(),
                    VaultSnapshot {
                        seq_id: vobj.field("seq_id").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
                        vault_id: vid.clone(),
                        balance: vobj.field("balance").and_then(JsonValue::as_u64).unwrap_or(0),
                        nonce: vobj.field("nonce").and_then(JsonValue::as_u64).unwrap_or(0),
                        vk_hash: vobj
                            .field("vk_hash")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_owned(),
                    },
                );
            }
        }
        let mut member_bonds_sats = BTreeMap::new();
        if let Some(obj) = root.field("member_bonds_sats").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let (Ok(id), Some(b)) = (k.parse::<u8>(), v.as_u64()) {
                    member_bonds_sats.insert(id, b);
                }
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
                            txid: r.field("txid").and_then(JsonValue::as_str).unwrap_or("").to_owned(),
                            disposition: r
                                .field("disposition")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_owned(),
                            reason: r.field("reason").and_then(JsonValue::as_str).unwrap_or("").to_owned(),
                        });
                    }
                }
            }
        }
        Ok(Self {
            sync_status,
            tip_height,
            main_hash,
            chain_head_commitment,
            next_vault_seq_id,
            properties,
            vaults,
            member_bonds_sats,
            recovery_reserve_sats: root
                .field("recovery_reserve_sats")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            total_burned_sats: root
                .field("total_burned_sats")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            total_rescuer_payouts_sats: root
                .field("total_rescuer_payouts_sats")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            total_challenger_payouts_sats: root
                .field("total_challenger_payouts_sats")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            receipts,
        })
    }
}

struct BondedNodeHandle {
    label: String,
    node_bin: PathBuf,
    verifier_bin: PathBuf,
    rpc_url: String,
    rpc_user: String,
    rpc_password: String,
    committee_path: PathBuf,
    state_dir: PathBuf,
    sidecar_dir: PathBuf,
    design_feerate: u64,
}

impl BondedNodeHandle {
    #[allow(clippy::too_many_arguments)]
    fn new(
        label: &str,
        node_bin: PathBuf,
        verifier_bin: PathBuf,
        rpc_url: String,
        rpc_user: String,
        rpc_password: String,
        committee_path: PathBuf,
        design_feerate: u64,
        root_dir: &Path,
    ) -> Self {
        let state_dir = root_dir.join(format!("bnode_{label}_state"));
        let sidecar_dir = root_dir.join(format!("bnode_{label}_sidecar"));
        fs::create_dir_all(&state_dir).expect("mkdir state");
        fs::create_dir_all(&sidecar_dir).expect("mkdir sidecar");
        Self {
            label: label.to_owned(),
            node_bin,
            verifier_bin,
            rpc_url,
            rpc_user,
            rpc_password,
            committee_path,
            state_dir,
            sidecar_dir,
            design_feerate,
        }
    }

    fn sync(&self) -> Result<BondedNodeSnapshot, String> {
        let out = Command::new(&self.node_bin)
            .args([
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
                "--da-committee",
                self.committee_path.to_str().expect("utf8"),
                "--design-feerate",
                &self.design_feerate.to_string(),
                "--window-blocks",
                &SAD08_WINDOW_BLOCKS.to_string(),
                "--verify-timeout-ms",
                "10000",
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn sync ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "sync ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        BondedNodeSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
    }

    fn state(&self) -> Result<BondedNodeSnapshot, String> {
        let out = Command::new(&self.node_bin)
            .args(["state", "--state-dir", self.state_dir.to_str().expect("utf8")])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn state ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "state ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        BondedNodeSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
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
    encode_hex(format!("tl1{},{},,0,,0,0,", to_b36(supply), ticker).as_bytes())
}

fn acct(s: &str) -> AccountId {
    AccountId::try_from(s).expect("acct")
}

fn prop(id: u32) -> PropertyId {
    PropertyId::try_from(id).expect("prop")
}

fn synth_seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(67).wrapping_add(i as u8);
    }
    s
}

fn sats_to_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

fn pick_confirmed_utxo(
    rpc: &RegtestRpcClient,
    wallet: &str,
    addr: &str,
    min_sats: u64,
) -> Result<(String, u64, u64), String> {
    let utxos = rpc
        .call(Some(wallet), "listunspent", &format!("[1,9999999,[\"{addr}\"]]"))?
        .as_array()
        .ok_or("listunspent")?
        .to_vec();
    let mut best: Option<(String, u64, u64)> = None;
    for u in utxos {
        if !u.field("spendable").and_then(|v| v.as_bool()).unwrap_or(true) {
            continue;
        }
        let txid = u.field("txid").and_then(|v| v.as_str()).ok_or("txid")?.to_owned();
        let vout = u.field("vout").and_then(|v| v.as_u64()).ok_or("vout")?;
        let amt_str = match u.field("amount") {
            Some(JsonValue::Number(s)) => s.clone(),
            _ => return Err("amount".into()),
        };
        let (whole, frac) = amt_str.trim().split_once('.').unwrap_or((amt_str.trim(), ""));
        let w: u64 = whole.parse().map_err(|_| "whole")?;
        let mut fp = frac.to_owned();
        while fp.len() < 8 {
            fp.push('0');
        }
        let f: u64 = fp[..8].parse().map_err(|_| "frac")?;
        let sats = w * 100_000_000 + f;
        if sats >= min_sats && best.as_ref().is_none_or(|b| sats > b.2) {
            best = Some((txid, vout, sats));
        }
    }
    best.ok_or_else(|| format!("no UTXO >= {min_sats} for {addr}"))
}

fn create_signed_locked_opreturn_tx_hex(
    rpc: &RegtestRpcClient,
    wallet: &str,
    sender: &str,
    payload_hex: &str,
    locktime: u32,
) -> Result<String, String> {
    let (in_txid, in_vout, in_sats) = pick_confirmed_utxo(rpc, wallet, sender, 50_000)?;
    let change_btc = sats_to_btc(in_sats - 10_000);
    let params = format!(
        "[[{{\"txid\":\"{in_txid}\",\"vout\":{in_vout},\"sequence\":4294967294}}],[{{\"data\":\"{payload_hex}\"}},{{\"{sender}\":{change_btc}}}],{locktime}]"
    );
    let raw_hex = rpc
        .call(Some(wallet), "createrawtransaction", &params)?
        .as_str()
        .ok_or("createrawtransaction")?
        .to_owned();
    let signed = rpc.call(Some(wallet), "signrawtransactionwithwallet", &format!("[\"{raw_hex}\"]"))?;
    if signed.field("complete").and_then(|v| v.as_bool()) != Some(true) {
        return Err("incomplete sign".into());
    }
    signed
        .field("hex")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| "hex".into())
}

fn mine_single_tx_block(
    rpc: &RegtestRpcClient,
    wallet: &str,
    coinbase: &str,
    signed_tx_hex: &str,
) -> Result<(u64, String), String> {
    let res = rpc.call(
        Some(wallet),
        "generateblock",
        &format!("[\"{coinbase}\",[\"{signed_tx_hex}\"]]"),
    )?;
    let hash = res.field("hash").and_then(|v| v.as_str()).ok_or("hash")?.to_owned();
    let h = rpc.getblockcount()?;
    Ok((h, hash))
}

fn decode_tx_metrics(rpc: &RegtestRpcClient, tx_hex: &str) -> Result<(usize, usize, usize), String> {
    let dec = rpc.call(None, "decoderawtransaction", &format!("[\"{tx_hex}\"]"))?;
    let size = dec.field("size").and_then(JsonValue::as_u64).ok_or("size")? as usize;
    let vsize = dec.field("vsize").and_then(JsonValue::as_u64).ok_or("vsize")? as usize;
    let weight = dec.field("weight").and_then(JsonValue::as_u64).ok_or("weight")? as usize;
    Ok((size, vsize, weight))
}

fn test_mempool_standard_accept(rpc: &RegtestRpcClient, tx_hex: &str) -> Result<bool, String> {
    let res = rpc.call(None, "testmempoolaccept", &format!("[[\"{tx_hex}\"]]"))?;
    let first = res.as_array().and_then(|a| a.first()).ok_or("empty")?;
    if first.field("allowed").and_then(JsonValue::as_bool) != Some(true) {
        let reason = first.field("reject-reason").and_then(JsonValue::as_str).unwrap_or("unknown");
        return Err(format!("testmempoolaccept REJECTED: {reason}"));
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn broadcast_and_mine_taproot_envelope_pair(
    rpc: &RegtestRpcClient,
    wallet: &str,
    relayer: &str,
    coinbase: &str,
    kind: u8,
    tag_hash: &[u8; 32],
    envelope_payload: &[u8],
    op_return_hex: Option<&str>,
    locktime: u32,
) -> Result<(u64, String, usize, usize), String> {
    let leaf_script = build_tlda_envelope_script(kind, tag_hash, envelope_payload);
    let commit = derive_nums_taproot_commit(leaf_script)?;
    let commit_sats = 20_000u64;

    let (c_in_txid, c_in_vout, c_in_sats) = pick_confirmed_utxo(rpc, wallet, relayer, 400_000)?;
    let commit_fee = 10_000u64;
    let commit_change = c_in_sats - commit_sats - commit_fee;
    let commit_params = format!(
        "[[{{\"txid\":\"{c_in_txid}\",\"vout\":{c_in_vout}}}],[{{\"{}\":{}}},{{\"{relayer}\":{}}}]]",
        commit.regtest_bech32m_addr,
        sats_to_btc(commit_sats),
        sats_to_btc(commit_change)
    );
    let c_raw = rpc
        .call(Some(wallet), "createrawtransaction", &commit_params)?
        .as_str()
        .ok_or("commit raw")?
        .to_owned();
    let c_signed = rpc.call(Some(wallet), "signrawtransactionwithwallet", &format!("[\"{c_raw}\"]"))?;
    let commit_hex = c_signed.field("hex").and_then(JsonValue::as_str).ok_or("c hex")?.to_owned();
    test_mempool_standard_accept(rpc, &commit_hex)?;
    let (_, c_vsize, c_weight) = decode_tx_metrics(rpc, &commit_hex)?;
    let c_dec = rpc.call(None, "decoderawtransaction", &format!("[\"{commit_hex}\"]"))?;
    let commit_txid = c_dec.field("txid").and_then(JsonValue::as_str).ok_or("c txid")?.to_owned();
    let _ = mine_single_tx_block(rpc, wallet, coinbase, &commit_hex)?;

    let (r_in_txid, r_in_vout, r_in_sats) = pick_confirmed_utxo(rpc, wallet, relayer, 400_000)?;
    let reveal_fee = 200_000u64;
    let reveal_change = r_in_sats + commit_sats - reveal_fee;
    let outputs_json = if let Some(opret) = op_return_hex {
        format!(
            "[{{\"data\":\"{opret}\"}},{{\"{relayer}\":{}}}]",
            sats_to_btc(reveal_change)
        )
    } else {
        format!("[{{\"{relayer}\":{}}}]", sats_to_btc(reveal_change))
    };
    let reveal_params = format!(
        "[[{{\"txid\":\"{r_in_txid}\",\"vout\":{r_in_vout},\"sequence\":4294967294}},{{\"txid\":\"{commit_txid}\",\"vout\":0,\"sequence\":4294967294}}],{outputs_json},{locktime}]"
    );
    let r_raw = rpc
        .call(Some(wallet), "createrawtransaction", &reveal_params)?
        .as_str()
        .ok_or("reveal raw")?
        .to_owned();
    let prevtxs = format!(
        "[{{\"txid\":\"{commit_txid}\",\"vout\":0,\"scriptPubKey\":\"{}\",\"amount\":{}}}]",
        encode_hex(&commit.script_pubkey),
        sats_to_btc(commit_sats)
    );
    let r_partial = rpc.call(
        Some(wallet),
        "signrawtransactionwithwallet",
        &format!("[\"{r_raw}\",{prevtxs}]"),
    )?;
    let r_partial_bytes =
        decode_hex(r_partial.field("hex").and_then(JsonValue::as_str).ok_or("p hex")?)
            .map_err(|_| "decode partial")?;
    let r_final_bytes = splice_bip141_input_witness(
        &r_partial_bytes,
        1,
        &[commit.leaf_script, commit.control_block],
    )?;
    let reveal_hex = encode_hex(&r_final_bytes);
    test_mempool_standard_accept(rpc, &reveal_hex)?;
    let (_, r_vsize, r_weight) = decode_tx_metrics(rpc, &reveal_hex)?;
    let (h, bhash) = mine_single_tx_block(rpc, wallet, coinbase, &reveal_hex)?;
    Ok((h, bhash, c_vsize + r_vsize, c_weight + r_weight))
}

fn fetch_raw_block_bytes(rpc: &RegtestRpcClient, bhash: &str) -> Result<Vec<u8>, String> {
    let hex = rpc
        .call(None, "getblock", &format!("[\"{bhash}\",0]"))?
        .as_str()
        .ok_or("getblock(0)")?
        .to_owned();
    decode_hex(&hex).map_err(|_| "decode raw block".into())
}

fn build_complete_inband_bundle(
    committed: &CommittedWhirBundle,
    proved: &ProvedWindowedWhirBundle,
    payouts: &[Slot01Payout],
) -> Result<InBandCompleteBundle, String> {
    let proof_bytes = fs::read(&proved.proof_path).map_err(|e| format!("{e}"))?;
    let policy_bytes = fs::read(&committed.policy_path).map_err(|e| format!("{e}"))?;
    let lf_bytes = fs::read(&committed.lf_path).map_err(|e| format!("{e}"))?;
    let manifest_str = format!(
        r#"{{"version":1,"slot_id":1,"publish_height":{},"deadline_height":{},"anchor_block_hash":"{}","raw_payout_commitment":"{}","windowed_commitment":"{}","payouts":{},"claimed_eval":"{}"}}"#,
        proved.publish_height,
        proved.deadline_height,
        proved.anchor_block_hash_hex,
        proved.raw_payout_commitment_hex,
        proved.windowed_commitment_hex,
        payouts_to_json_array(payouts),
        proved.claimed_eval_hex,
    );
    Ok(InBandCompleteBundle {
        proof_bytes,
        manifest_bytes: manifest_str.into_bytes(),
        policy_bytes,
        lf_bytes,
    })
}

fn stage_bundle_to_node(
    node: &BondedNodeHandle,
    vk_hex: &str,
    lf_hex: &str,
    proof_hash_hex: &str,
    bundle: &InBandCompleteBundle,
) -> Result<(), String> {
    fs::write(node.sidecar_dir.join(format!("{proof_hash_hex}.proof")), &bundle.proof_bytes)
        .map_err(|e| format!("{e}"))?;
    fs::write(
        node.sidecar_dir.join(format!("{proof_hash_hex}.manifest.json")),
        &bundle.manifest_bytes,
    )
    .map_err(|e| format!("{e}"))?;
    fs::write(node.sidecar_dir.join(format!("{vk_hex}.policy.json")), &bundle.policy_bytes)
        .map_err(|e| format!("{e}"))?;
    fs::write(node.sidecar_dir.join(format!("{lf_hex}.lf.json")), &bundle.lf_bytes)
        .map_err(|e| format!("{e}"))?;
    Ok(())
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
pub struct Sad08QualificationReport {
    pub status: String,
    pub bitcoind_version: String,
    pub flashprove_fv_sha256: String,
    pub flashprove_bundle_hash: String,
    // Track A: Real Slot 0x02 FlashProve Live Multi-Tx Regtest Measurements
    pub fp_amortized_bytes: u64,
    pub fp_amortized_tx_pairs: u64,
    pub fp_amortized_live_vsize: u64,
    pub fp_amortized_live_weight_wu: u64,
    pub fp_amortized_l1_reassembled_verified: bool,
    pub fp_amortized_fv_verify_ms: f64,
    pub fp_amortized_verified_reply_tokens: u64,
    pub fp_full_bytes: u64,
    pub fp_full_tx_pairs: u64,
    pub fp_full_live_vsize: u64,
    pub fp_full_live_weight_wu: u64,
    pub fp_full_l1_reassembled_verified: bool,
    pub fp_full_fv_verify_ms: f64,
    pub fp_scheme_b_cert_vsize: u64,
    pub fp_unanimous_5of5_tampered_reply_rejected_by_fv: bool,
    pub fp_unanimous_5of5_tampered_exit_code: i32,
    // Track B: Fee/Payload-Sensitive Dynamic Bonds + Funded Recovery Reserve + 5-of-5 WHIR Control
    pub b1_under_bonded_3_35mib_rejected_zero_stall: bool,
    pub b2_under_reported_payload_size_rejected: bool,
    pub b3_zk_fallback_live_vsize: u64,
    pub b3_zk_fallback_cost_20_sat_vb: u64,
    pub b3_rescuer_paid_sats: u64,
    pub b3_rescuer_net_profit_sats: u64,
    pub b3_challenger_paid_sats: u64,
    pub b3_burned_sats: u64,
    pub b3_reserve_remained_solvent: bool,
    pub b4_permanent_collusion_slashed_and_late_leak_ignored: bool,
    pub b4_final_recovery_reserve_sats: u64,
    pub b4_final_total_burned_sats: u64,
    pub b4_final_total_rescuer_payouts_sats: u64,
    pub c1_unanimous_5of5_tampered_whir_rejected_by_slot01: bool,
    pub c1_unanimous_5of5_tampered_whir_reason: String,
    pub four_nodes_identical_main_hash: bool,
    pub four_nodes_identical_chain_head: bool,
    pub four_nodes_identical_bonds_and_reserve: bool,
    pub final_main_hash: String,
    pub final_chain_head: String,
    // Complete Real-Receipt Dynamic Bond & Reserve Matrices (ZERO modeled payload sizes!)
    pub real_workload_matrices: Vec<RealWorkloadBondMatrix>,
    pub sad_fixtures: Vec<Sad05SadFixture>,
}

/// Run the full QPVM-SAD-08 live regtest qualification (real FlashProve + real WHIR + dynamic bonds).
pub fn run_sad08_bonded_flashprove_qualification(
    root_dir: &Path,
) -> Result<Sad08QualificationReport, String> {
    let bonded_node_bin = require_real_bonded_node_binary();
    let whir_bin = require_real_whir_binary();
    let fp_dir = require_real_flashprove_dir();
    let fp_receipt = RealFlashProveReceipt::load_from_flashprove_dir(&fp_dir)?;

    let work_dir = root_dir.join("work");
    fs::create_dir_all(&work_dir).map_err(|e| format!("{e}"))?;

    // Commit real 2^12 Keccak-WHIR Johnson 128-bit policies (Standard + --zk).
    let (witness, weights, eval) = build_quantized_witness(WITNESS_LEN);
    let pred_json = format!(
        r#"{{"kind":"signed_base_field_range","min_i64":{},"max_i64":{}}}"#,
        (eval as i64) - 10,
        (eval as i64) + 10
    );
    let std_bundle = run_real_whir_commit(
        &whir_bin, &work_dir, "sad08_std", &witness, &weights, &pred_json, false, WHIR_POW_BITS, WHIR_RATE,
    );
    let zk_bundle = run_real_whir_commit(
        &whir_bin, &work_dir, "sad08_zk", &witness, &weights, &pred_json, true, WHIR_POW_BITS, WHIR_RATE,
    );

    // Proposed SAD wallet for cross-verifiable collateral consolidation fixtures.
    let wallet_dir = root_dir.join("sad_wallet");
    let sad_seed = synth_seed(81);
    let mut sad_sim = ProposalConsensusSim::new(300);
    let mut sad_wallet = RecoverableShrincsWallet::create(
        &wallet_dir,
        sad_seed,
        FxmssStructure::balanced(4).expect("d=4"),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .map_err(|e| format!("{e:?}"))?;
    let sad_fund_txid = sha256(b"QPVM-SAD-08:COLLATERAL-FUND-64");
    let sad_batch = sad_wallet
        .derive_and_register_utxo_batch(64, 100_000, sad_fund_txid, sad_sim.tip_height + 1, 144)
        .map_err(|e| format!("{e:?}"))?;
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
    sad_wallet.store.persist_utxo_update().map_err(|e| format!("{e:?}"))?;
    let mut sad_fixtures = Vec::new();
    let mut sad_cursor = 0usize;
    let mut run_sad_fixture = |label: &str, n_inputs: usize, frame: &[u8]| -> Result<(), String> {
        let slice = sad_ops[sad_cursor..sad_cursor + n_inputs].to_vec();
        sad_cursor += n_inputs;
        let fee = 3_000u64;
        let mut req = SadSpendRequest::simple(
            label,
            p2mr_script_pubkey(&sha256(label.as_bytes())),
            (n_inputs as u64) * 100_000 - fee,
        );
        req.explicit_inputs = Some(slice);
        req.fixed_fee_sats = Some(fee);
        req.op_return_payload = Some(op_return_script(frame));
        let built = sad_wallet
            .build_and_sign_sad_spend(&req, CrashBoundary::None)
            .map_err(|e| format!("{e:?}"))?;
        let rec = sad_sim.mine_raw_tx(&built.raw_tx).map_err(|e| format!("{e:?}"))?;
        sad_wallet
            .store
            .mark_confirmed(&built.txid, rec.mined_height.unwrap())
            .map_err(|e| format!("{e:?}"))?;
        sad_fixtures.push(export_sad_fixture(label, &sad_wallet, &built));
        Ok(())
    };

    let bitcoind_version: String;

    // =========================================================================
    // TRACK A: REAL Slot 0x02 FlashProve Multi-Tx Standard Taproot Publication,
    //          L1 Block Reassembly, Real Committee-Free `fv verify` & 5-of-5 Control
    // =========================================================================
    let (
        fp_amort_pairs,
        fp_amort_vsize,
        fp_amort_wu,
        fp_amort_ms,
        fp_amort_tokens,
        fp_full_pairs,
        fp_full_vsize,
        fp_full_wu,
        fp_full_ms,
        fp_cert_vsize,
        fp_tamper_exit,
    ) = {
        let ta_dir = root_dir.join("track_a_flashprove_live");
        fs::create_dir_all(&ta_dir).map_err(|e| format!("{e}"))?;
        let btc = RegtestBitcoind::start(&ta_dir)?;
        bitcoind_version = btc.version_line.clone();
        let rpc = &btc.rpc;
        let w = "sad08_fp";
        rpc.createwallet(w)?;
        let miner = rpc.getnewaddress(w, "miner")?;
        let relayer = rpc.getnewaddress(w, "relayer")?;
        rpc.generatetoaddress(w, 105, &miner)?;
        for _ in 0..4 {
            rpc.sendtoaddress(w, &relayer, "5.0")?;
            rpc.generatetoaddress(w, 1, &miner)?;
        }

        // A1: Live multi-tx standard Taproot chunking of REAL `1.70 MiB` Amortized FlashProve Receipt!
        let amort_tag = sha256(&fp_receipt.amortized_batch_bytes);
        let amort_chunks = chunk_receipt_for_standard_taproot(&fp_receipt.amortized_batch_bytes);
        let mut amort_vsize = 0usize;
        let mut amort_wu = 0usize;
        let mut amort_blocks = Vec::new();
        for chunk in &amort_chunks {
            let (_, bhash, vs, wu) = broadcast_and_mine_taproot_envelope_pair(
                rpc, w, &relayer, &miner, TLDA_KIND_CHUNKED_RECEIPT, &amort_tag, chunk, None, 0,
            )?;
            amort_vsize += vs;
            amort_wu += wu;
            amort_blocks.push(fetch_raw_block_bytes(rpc, &bhash)?);
        }
        let reassembled_amort = reassemble_chunked_receipt_from_raw_blocks(&amort_blocks, &amort_tag)?;
        assert_eq!(reassembled_amort, fp_receipt.amortized_batch_bytes);
        let amort_files = decode_named_files(&reassembled_amort).ok_or("decode amort files")?;
        let amort_dir = ta_dir.join("reassembled_amort");
        materialize_flashprove_files(&amort_dir, &amort_files, Some(&fp_receipt))?;
        let amort_ver = run_committee_free_flashprove_verify(&fp_receipt, &amort_dir, None)?;
        assert!(amort_ver.accepted, "L1-reassembled amortized FlashProve receipt must verify");
        assert_eq!(amort_ver.verified_reply_tokens, 4);

        // A2: Live multi-tx standard Taproot chunking of REAL `3.35 MiB` Full Self-Contained FlashProve Receipt!
        let full_tag = sha256(&fp_receipt.full_self_contained_bytes);
        let full_chunks = chunk_receipt_for_standard_taproot(&fp_receipt.full_self_contained_bytes);
        let mut full_vsize = 0usize;
        let mut full_wu = 0usize;
        let mut full_blocks = Vec::new();
        for chunk in &full_chunks {
            let (_, bhash, vs, wu) = broadcast_and_mine_taproot_envelope_pair(
                rpc, w, &relayer, &miner, TLDA_KIND_CHUNKED_RECEIPT, &full_tag, chunk, None, 0,
            )?;
            full_vsize += vs;
            full_wu += wu;
            full_blocks.push(fetch_raw_block_bytes(rpc, &bhash)?);
        }
        let reassembled_full = reassemble_chunked_receipt_from_raw_blocks(&full_blocks, &full_tag)?;
        assert_eq!(reassembled_full, fp_receipt.full_self_contained_bytes);
        let full_files = decode_named_files(&reassembled_full).ok_or("decode full files")?;
        let full_dir = ta_dir.join("reassembled_full");
        // Notice `fallback_keep_from = None` -> 100% of weights.proof + safeguard.proof + batch proof came from L1!
        materialize_flashprove_files(&full_dir, &full_files, None)?;
        let full_ver = run_committee_free_flashprove_verify(&fp_receipt, &full_dir, None)?;
        assert!(full_ver.accepted, "L1-reassembled full FlashProve receipt must verify");
        assert_eq!(full_ver.verified_reply_tokens, 4);

        // A3: Live Scheme B `3-of-5` PQ SHRINCS Quorum Cert certifying the REAL `3.35 MiB` FlashProve receipt
        //     + compact 47-byte Slot 0x02 `SERVE_SETTLE` OP_RETURN frame (`"tl" || 0x2a || seq(4) || nonce(8) || bundle_hash(32)`)!
        let mut fp_comm = SimulatedDaCommittee::new(
            &synth_seed(91),
            DEFAULT_COMMITTEE_SIZE,
            DEFAULT_QUORUM_THRESHOLD as u8,
            DEFAULT_CHALLENGE_BLOCKS,
        );
        let fp_stmt = DaAttestationStatement {
            chain_id: *b"REGT",
            vault_id: sha256(b"SLOT02-ESCROW-1"),
            nonce: 1,
            proof_hash: fp_receipt.bundle_hash,
            raw_payout_commitment: sha256(b"SLOT02-PROVIDER-PAYOUT"),
            publish_height: 150,
            deadline_height: 152,
            anchor_block_hash: [0x22u8; 32],
            payload_bytes_len: fp_receipt.full_self_contained_bytes.len() as u32,
        };
        let fp_cert = fp_comm.sign_certificate(fp_stmt.clone(), &[0, 1, 2], None)?;
        let mut serve_settle_frame = Vec::with_capacity(47);
        serve_settle_frame.extend_from_slice(b"tl");
        serve_settle_frame.push(0x2a);
        serve_settle_frame.extend_from_slice(&1u32.to_be_bytes());
        serve_settle_frame.extend_from_slice(&1u64.to_be_bytes());
        serve_settle_frame.extend_from_slice(&fp_receipt.bundle_hash);
        assert_eq!(serve_settle_frame.len(), 47);
        run_sad_fixture("sad08_slot02_flashprove_32in", 32, &serve_settle_frame)?;

        let (_, _, cert_vsize, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc,
            w,
            &relayer,
            &miner,
            TLDA_KIND_QUORUM_CERT,
            &fp_receipt.bundle_hash,
            &fp_cert.encode(),
            Some(&encode_hex(&serve_settle_frame)),
            0,
        )?;

        // Control C2 (Committee-Free FlashProve Correctness):
        // ALL FIVE (`5-of-5` unanimous!) DA signers attest to the FlashProve receipt with 1 tampered
        // reply token (`[0,0,0,1]`) -> unanimous availability cert PASSES, committee-free `fv verify` REJECTS!
        let unanimous_fp_cert = fp_comm.sign_certificate(fp_stmt.clone(), &[0, 1, 2, 3, 4], None)?;
        let verified_5 = unanimous_fp_cert
            .verify_against(&fp_comm.config, &fp_stmt)
            .map_err(|e| format!("5of5 fp cert: {e}"))?;
        assert_eq!(verified_5, vec![0, 1, 2, 3, 4]);
        let tampered_req_jsonl = br#"{"number":0,"prompt":[5,7,9],"reply":[0,0,0,1],"seed":"1111111111111111111111111111111111111111111111111111111111111111","temperature":0,"limit":4,"ending":"cut at length"}
"#;
        let tamper_ver =
            run_committee_free_flashprove_verify(&fp_receipt, &full_dir, Some(tampered_req_jsonl))?;
        assert!(
            !tamper_ver.accepted && tamper_ver.exit_code == 1,
            "Committee-free fv verify MUST reject 1-token tampered reply even with 5/5 unanimous DA cert! got {:?}",
            tamper_ver
        );

        (
            amort_chunks.len() as u64,
            amort_vsize as u64,
            amort_wu as u64,
            amort_ver.verify_ms,
            amort_ver.verified_reply_tokens,
            full_chunks.len() as u64,
            full_vsize as u64,
            full_wu as u64,
            full_ver.verify_ms,
            cert_vsize as u64,
            tamper_ver.exit_code,
        )
    };

    // =========================================================================
    // TRACK B: Live 4-Node Fee- & Payload-Sensitive Dynamic Bonds, Funded
    //          Recovery Reserve, Anti-Self-Rescue Burn, & 5-of-5 WHIR Control
    // =========================================================================
    let (
        std_live_bytes,
        std_live_vsize,
        std_live_wu,
        zk_live_bytes,
        zk_live_vsize,
        zk_live_wu,
        b3_rescuer_paid,
        b3_challenger_paid,
        b3_burned,
        b4_final_reserve,
        b4_final_burned,
        b4_final_rescuer,
        c1_whir_reason,
        final_main_hash,
        final_chain_head,
    ) = {
        let tb_dir = root_dir.join("track_b_bonded_reserve");
        fs::create_dir_all(&tb_dir).map_err(|e| format!("{e}"))?;
        let btc = RegtestBitcoind::start(&tb_dir)?;
        let rpc = &btc.rpc;
        let w = "sad08_tb";
        rpc.createwallet(w)?;
        let issuer = rpc.getnewaddress(w, "issuer")?;
        let relayer = rpc.getnewaddress(w, "relayer")?;
        let payee_a = rpc.getnewaddress(w, "payee_a")?;
        let payee_b = rpc.getnewaddress(w, "payee_b")?;
        rpc.generatetoaddress(w, 110, &issuer)?;
        for _ in 0..8 {
            rpc.sendtoaddress(w, &relayer, "2.0")?;
            rpc.sendtoaddress(w, &issuer, "1.0")?;
            rpc.generatetoaddress(w, 1, &issuer)?;
        }

        let mut committee = SimulatedDaCommittee::new(
            &synth_seed(92),
            DEFAULT_COMMITTEE_SIZE,
            DEFAULT_QUORUM_THRESHOLD as u8,
            DEFAULT_CHALLENGE_BLOCKS,
        );
        committee.config.bond_per_member = TRACK_B_BOND_PER_MEMBER_SATS;
        let comm_path = tb_dir.join("bonded_committee.json");
        committee.config.write_to(&comm_path)?;

        let node_a = BondedNodeHandle::new("A_bonded", bonded_node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), comm_path.clone(), DEFAULT_DESIGN_FEERATE_SAT_VB, &tb_dir);
        let node_b = BondedNodeHandle::new("B_bonded", bonded_node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), comm_path.clone(), DEFAULT_DESIGN_FEERATE_SAT_VB, &tb_dir);
        let node_c = BondedNodeHandle::new("C_bonded", bonded_node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), comm_path.clone(), DEFAULT_DESIGN_FEERATE_SAT_VB, &tb_dir);
        let node_d = BondedNodeHandle::new("D_cold_bonded", bonded_node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), comm_path, DEFAULT_DESIGN_FEERATE_SAT_VB, &tb_dir);

        let issue_tx = create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_issue_hex(1_000_000, "MLSETTLE"), 0)?;
        let _ = mine_single_tx_block(rpc, w, &issuer, &issue_tx)?;
        let a0 = node_a.sync()?;
        let pid = *a0.properties.get("MLSETTLE").ok_or("MLSETTLE")?;

        let vc1 = ZkVaultCreatePayload { property_id: pid, amount: 10_000, slot_id: SLOT01_ID, vk_hash: zk_bundle.vk_hash }.encode_frame();
        let _ = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc1), 0)?)?;
        let vc2 = ZkVaultCreatePayload { property_id: pid, amount: 10_000, slot_id: SLOT01_ID, vk_hash: std_bundle.vk_hash }.encode_frame();
        let (h_vc2, _) = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc2), 0)?)?;

        let a_vc = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        let v1_id = decode_hex_fixed::<32>(&a_vc.vault_by_seq(1).unwrap().vault_id).unwrap();
        let v2_id = decode_hex_fixed::<32>(&a_vc.vault_by_seq(2).unwrap().vault_id).unwrap();

        // --- TEST B1: Under-Bonded Cert Attack (`3.35 MiB` declared vs `3.6M sat` active stake < `~40M sat` req!) ---
        let b1_anchor = h_vc2 as u32;
        let b1_pub = b1_anchor + 1;
        let b1_dl = b1_pub + SAD08_WINDOW_BLOCKS;
        let b1_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(b1_anchor))?).unwrap();
        let b1_ph = keccak256(b"SAD08-UNDER-BONDED-3_35MIB");
        let b1_pc = keccak256(b"DUMMY-PC-B1");
        let cert_under = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v1_id,
                nonce: 1,
                proof_hash: b1_ph,
                raw_payout_commitment: b1_pc,
                publish_height: b1_pub,
                deadline_height: b1_dl,
                anchor_block_hash: b1_ahash,
                payload_bytes_len: fp_receipt.full_self_contained_bytes.len() as u32,
            },
            &[0, 1, 2],
            None,
        )?;
        let f_b1 = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: b1_ph,
            payout_commitment: b1_pc,
        }
        .encode_frame();
        let (h_b1, _, _, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, TLDA_KIND_QUORUM_CERT, &b1_ph, &cert_under.encode(), Some(&encode_hex(&f_b1)), b1_anchor,
        )?;
        let a_b1 = node_a.sync()?;
        assert!(!a_b1.is_stalled(), "Under-bonded cert MUST be rejected purely from L1 (0 stalls)!");
        assert_eq!(a_b1.tip_height, h_b1);
        assert_eq!(a_b1.vault_by_seq(1).unwrap().nonce, 0);

        // --- TEST B2: Payload Under-Reporting Attack (declares 2,000 B for a 111 KB `--zk` proof!) ---
        let payouts_zk = vec![Slot01Payout { address: acct(&payee_a), property_id: prop(pid), amount: 500 }];
        let b2_anchor = h_b1 as u32;
        let b2_pub = b2_anchor + 1;
        let b2_dl = b2_pub + SAD08_WINDOW_BLOCKS;
        let b2_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(b2_anchor))?).unwrap();
        let proved_b2 = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad08_b2_zk", &zk_bundle, &v1_id, 1, b2_pub, b2_dl, &b2_ahash, &payouts_zk,
        );
        let bundle_b2 = build_complete_inband_bundle(&zk_bundle, &proved_b2, &payouts_zk)?;
        let cert_under_rep = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v1_id,
                nonce: 1,
                proof_hash: proved_b2.proof_hash,
                raw_payout_commitment: proved_b2.raw_payout_commitment,
                publish_height: b2_pub,
                deadline_height: b2_dl,
                anchor_block_hash: b2_ahash,
                payload_bytes_len: 2_000, // LIES: actual bundle is ~111,000 B!
            },
            &[0, 1, 2],
            None,
        )?;
        let f_b2 = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: proved_b2.proof_hash,
            payout_commitment: proved_b2.raw_payout_commitment,
        }
        .encode_frame();
        for n in [&node_a, &node_b, &node_c, &node_d] {
            stage_bundle_to_node(n, &zk_bundle.vk_hex, &zk_bundle.lf_hex, &proved_b2.proof_hash_hex, &bundle_b2)?;
        }
        let (h_b2, _, _, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, TLDA_KIND_QUORUM_CERT, &proved_b2.proof_hash, &cert_under_rep.encode(), Some(&encode_hex(&f_b2)), b2_anchor,
        )?;
        let a_b2 = node_a.sync()?;
        assert!(!a_b2.is_stalled());
        assert_eq!(a_b2.tip_height, h_b2);
        assert_eq!(a_b2.vault_by_seq(1).unwrap().nonce, 0, "Payload under-reporting MUST be rejected!");

        // --- TEST C1: 5-of-5 UNANIMOUS ADVERSARIAL QUORUM OVER 1-BIT-FLIPPED WHIR PROOF! ---
        // Proves WHIR verification is 100% committee-free: even 5/5 valid SHRINCS DA sigs + full bond CANNOT forge WHIR!
        let c1_anchor = h_b2 as u32;
        let c1_pub = c1_anchor + 1;
        let c1_dl = c1_pub + SAD08_WINDOW_BLOCKS;
        let c1_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(c1_anchor))?).unwrap();
        let proved_c1 = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad08_c1_whir", &zk_bundle, &v1_id, 1, c1_pub, c1_dl, &c1_ahash, &payouts_zk,
        );
        let mut tampered_bundle = build_complete_inband_bundle(&zk_bundle, &proved_c1, &payouts_zk)?;
        // Flip 1 bit inside the WHIR proof bytes and compute its matching keccak256 proof_hash!
        let mid = tampered_bundle.proof_bytes.len() / 2;
        tampered_bundle.proof_bytes[mid] ^= 0x01;
        let tampered_ph = keccak256(&tampered_bundle.proof_bytes);
        let tampered_ph_hex = encode_hex(&tampered_ph);
        let tampered_len = tampered_bundle.encode().len() as u32;
        // ALL FIVE (`5-of-5` unanimous!) DA members sign the availability cert!
        let cert_5of5_bad_whir = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v1_id,
                nonce: 1,
                proof_hash: tampered_ph,
                raw_payout_commitment: proved_c1.raw_payout_commitment,
                publish_height: c1_pub,
                deadline_height: c1_dl,
                anchor_block_hash: c1_ahash,
                payload_bytes_len: tampered_len,
            },
            &[0, 1, 2, 3, 4],
            None,
        )?;
        let f_c1 = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: tampered_ph,
            payout_commitment: proved_c1.raw_payout_commitment,
        }
        .encode_frame();
        for n in [&node_a, &node_b, &node_c, &node_d] {
            stage_bundle_to_node(n, &zk_bundle.vk_hex, &zk_bundle.lf_hex, &tampered_ph_hex, &tampered_bundle)?;
        }
        let (h_c1, _, _, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, TLDA_KIND_QUORUM_CERT, &tampered_ph, &cert_5of5_bad_whir.encode(), Some(&encode_hex(&f_c1)), c1_anchor,
        )?;
        let a_c1 = node_a.sync()?;
        assert!(!a_c1.is_stalled());
        assert_eq!(a_c1.vault_by_seq(1).unwrap().nonce, 0, "5/5 unanimous DA cert MUST NOT override committee-free WHIR verify!");
        let c1_rec = a_c1
            .receipts
            .iter()
            .find(|r| r.height == h_c1 && r.disposition == "economic_rejected")
            .ok_or("expected committee-free WHIR rejection receipt")?;
        let c1_reason = c1_rec.reason.clone();
        assert!(c1_reason.contains("invalid_proof"), "got {c1_reason}");

        // --- TEST B3: Funded Rescuer L1 Witness-Fallback Rescue (Closes SAD-07's 150k < 564k Gap!) ---
        let b3_anchor = h_c1 as u32;
        let b3_pub = b3_anchor + 1;
        let b3_dl = b3_pub + SAD08_WINDOW_BLOCKS;
        let b3_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(b3_anchor))?).unwrap();
        let proved_b3 = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad08_b3_zk_rescue", &zk_bundle, &v1_id, 1, b3_pub, b3_dl, &b3_ahash, &payouts_zk,
        );
        let bundle_b3 = build_complete_inband_bundle(&zk_bundle, &proved_b3, &payouts_zk)?;
        let b3_encoded = bundle_b3.encode();
        let cert_b3 = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v1_id,
                nonce: 1,
                proof_hash: proved_b3.proof_hash,
                raw_payout_commitment: proved_b3.raw_payout_commitment,
                publish_height: b3_pub,
                deadline_height: b3_dl,
                anchor_block_hash: b3_ahash,
                payload_bytes_len: b3_encoded.len() as u32,
            },
            &[0, 1, 2],
            None, // Colluders withhold!
        )?;
        let f_b3 = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: proved_b3.proof_hash,
            payout_commitment: proved_b3.raw_payout_commitment,
        }
        .encode_frame();
        run_sad_fixture("sad08_bonded_zk_32in", 32, &f_b3)?;

        let (h_b3, _, _, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, TLDA_KIND_QUORUM_CERT, &proved_b3.proof_hash, &cert_b3.encode(), Some(&encode_hex(&f_b3)), b3_anchor,
        )?;
        let a_b3_stall = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        assert!(a_b3_stall.is_stalled());
        assert_eq!(a_b3_stall.tip_height, h_b3 - 1);

        // Watcher challenges (`"TLCH"`) + Permissionless Rescuer publishes real `--zk` bundle via L1 `TLDA 0x05`!
        let chal_b3_hex = encode_hex(&encode_da_challenge_opret(&proved_b3.proof_hash));
        let (h_b3_rescue, _, zk_rescue_vsize, zk_rescue_wu) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, TLDA_KIND_COMPLETE_BUNDLE, &proved_b3.proof_hash, &b3_encoded, Some(&chal_b3_hex), 0,
        )?;
        assert_eq!(h_b3_rescue, h_b3 + DEFAULT_CHALLENGE_BLOCKS);

        let a_b3_ok = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        assert!(!a_b3_ok.is_stalled());
        assert_eq!(a_b3_ok.vault_by_seq(1).unwrap().nonce, 1);
        let b3_actual_l1_cost = (zk_rescue_vsize as u64) * DEFAULT_DESIGN_FEERATE_SAT_VB;
        assert!(
            a_b3_ok.total_rescuer_payouts_sats > b3_actual_l1_cost,
            "Funded recovery reserve MUST pay rescuer strictly MORE than actual L1 fallback cost ({} > {})!",
            a_b3_ok.total_rescuer_payouts_sats,
            b3_actual_l1_cost
        );
        assert!(a_b3_ok.total_burned_sats > b3_actual_l1_cost, "Anti-self-rescue burn must exceed fallback cost!");
        assert!(a_b3_ok.recovery_reserve_sats >= 100_000, "Recovery reserve must remain >= initial reserve!");

        let b3_rescuer_paid = a_b3_ok.total_rescuer_payouts_sats;
        let b3_challenger_paid = a_b3_ok.total_challenger_payouts_sats;
        let b3_burned = a_b3_ok.total_burned_sats;

        // --- TEST B4: Permanent Collusion Timeout (Vault 2 `Standard`) + Live Measure + Late-Leak Immunity ---
        let payouts_std = vec![Slot01Payout { address: acct(&payee_b), property_id: prop(pid), amount: 400 }];
        let b4_anchor = h_b3_rescue as u32;
        let b4_pub = b4_anchor + 1;
        let b4_dl = b4_pub + SAD08_WINDOW_BLOCKS;
        let b4_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(b4_anchor))?).unwrap();
        let proved_b4 = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad08_b4_std_timeout", &std_bundle, &v2_id, 1, b4_pub, b4_dl, &b4_ahash, &payouts_std,
        );
        let bundle_b4 = build_complete_inband_bundle(&std_bundle, &proved_b4, &payouts_std)?;
        let b4_encoded = bundle_b4.encode();
        // Also measure live Standard WHIR complete-bundle Taproot vSize on a standalone unlinked witness tx?
        // Even cleaner: compute exact live Standard vSize via our calibrated pair right after B4 settles!
        // First: `{2, 3, 4}` (combined active bond > `2.9M sats` >> `~710k` required for Standard!) sign & withhold!
        let cert_b4 = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v2_id,
                nonce: 1,
                proof_hash: proved_b4.proof_hash,
                raw_payout_commitment: proved_b4.raw_payout_commitment,
                publish_height: b4_pub,
                deadline_height: b4_dl,
                anchor_block_hash: b4_ahash,
                payload_bytes_len: b4_encoded.len() as u32,
            },
            &[2, 3, 4],
            None,
        )?;
        let f_b4 = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(2),
            nonce: 1,
            proof_hash: proved_b4.proof_hash,
            payout_commitment: proved_b4.raw_payout_commitment,
        }
        .encode_frame();
        let (h_b4, _, _, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, TLDA_KIND_QUORUM_CERT, &proved_b4.proof_hash, &cert_b4.encode(), Some(&encode_hex(&f_b4)), b4_anchor,
        )?;
        let a_b4_stall = node_a.sync()?;
        assert!(a_b4_stall.is_stalled());
        assert_eq!(a_b4_stall.tip_height, h_b4 - 1);

        // Watcher challenges `"TLCH"` at `h_b4 + 1`; `h_b4 + 2` expires unrescued!
        let chal_b4_hex = encode_hex(&encode_da_challenge_opret(&proved_b4.proof_hash));
        let _ = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &relayer, &chal_b4_hex, 0)?)?;
        rpc.generatetoaddress(w, 1, &issuer)?;

        // Measure live Standard WHIR complete-bundle Taproot vSize (as a non-matching L1 archival tx)
        // AND confirm post-slash liveness via fresh Vault 3!
        let dummy_std_tag = sha256(b"SAD08-STD-LIVE-MEASURE");
        let (_, _, std_live_vsize, std_live_wu) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, TLDA_KIND_COMPLETE_BUNDLE, &dummy_std_tag, &b4_encoded, None, 0,
        )?;
        let vc3 = ZkVaultCreatePayload { property_id: pid, amount: 1_500, slot_id: SLOT01_ID, vk_hash: std_bundle.vk_hash }.encode_frame();
        let _ = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc3), 0)?)?;

        // Malicious late off-chain leak into Cold Node D AFTER `h_b4 + 2`!
        stage_bundle_to_node(&node_d, &std_bundle.vk_hex, &std_bundle.lf_hex, &proved_b4.proof_hash_hex, &bundle_b4)?;

        let _ = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        let _ = node_d.sync()?;
        let a_st = node_a.state()?;
        let b_st = node_b.state()?;
        let c_st = node_c.state()?;
        let d_st = node_d.state()?;

        for s in [&a_st, &b_st, &c_st, &d_st] {
            assert!(!s.is_stalled());
            assert_eq!(s.vault_by_seq(1).unwrap().nonce, 1);
            assert_eq!(s.vault_by_seq(2).unwrap().nonce, 0, "Expired b4 must NOT settle even on Cold Node D!");
            assert_eq!(s.next_vault_seq_id, 4);
            assert!(s.recovery_reserve_sats > 100_000, "Unrescued slash surplus must grow recovery reserve!");
        }
        assert_eq!(a_st.main_hash, b_st.main_hash);
        assert_eq!(a_st.main_hash, c_st.main_hash);
        assert_eq!(a_st.main_hash, d_st.main_hash);
        assert_eq!(a_st.chain_head_commitment, b_st.chain_head_commitment);
        assert_eq!(a_st.chain_head_commitment, c_st.chain_head_commitment);
        assert_eq!(a_st.chain_head_commitment, d_st.chain_head_commitment);
        assert_eq!(a_st.member_bonds_sats, d_st.member_bonds_sats);
        assert_eq!(a_st.recovery_reserve_sats, d_st.recovery_reserve_sats);
        assert_eq!(a_st.total_burned_sats, d_st.total_burned_sats);
        assert_eq!(a_st.total_rescuer_payouts_sats, d_st.total_rescuer_payouts_sats);

        (
            b4_encoded.len() as u64,
            std_live_vsize as u64,
            std_live_wu as u64,
            b3_encoded.len() as u64,
            zk_rescue_vsize as u64,
            zk_rescue_wu as u64,
            b3_rescuer_paid,
            b3_challenger_paid,
            b3_burned,
            a_st.recovery_reserve_sats,
            a_st.total_burned_sats,
            a_st.total_rescuer_payouts_sats,
            c1_reason,
            a_st.main_hash,
            a_st.chain_head_commitment,
        )
    };

    // Build ALL 4 REAL-RECEIPT Dynamic Bond & Funded Recovery Reserve Matrices (ZERO modeled payload sizes!)
    let real_workload_matrices = vec![
        RealWorkloadBondMatrix::build(
            "Slot 0x01 WHIR Standard (2^12, Keccak+Johnson 128-bit) [LIVE MEASURED]",
            "Slot 0x01 WHIR / NEAR-WHIR-01",
            "tl-whir-slot01 / near_whir_verifier.wasm (100% committee-free)",
            std_live_bytes,
            1,
            std_live_vsize,
            std_live_wu,
            fp_cert_vsize,
            DEFAULT_QUORUM_THRESHOLD as u8,
        ),
        RealWorkloadBondMatrix::build(
            "Slot 0x01 WHIR --zk (2^12, Keccak+Johnson 128-bit) [LIVE MEASURED]",
            "Slot 0x01 WHIR / NEAR-WHIR-01",
            "tl-whir-slot01 / near_whir_verifier.wasm (100% committee-free)",
            zk_live_bytes,
            1,
            zk_live_vsize,
            zk_live_wu,
            fp_cert_vsize,
            DEFAULT_QUORUM_THRESHOLD as u8,
        ),
        RealWorkloadBondMatrix::build(
            "Actual Slot 0x02 FlashProve Amortized Batch Receipt (proof+receipts+manifest) [LIVE MEASURED]",
            "Slot 0x02 FlashProve v0.20.0 (c0b90132)",
            "proved/out/fv Aeneas-verified Rust verifier (100% committee-free)",
            fp_receipt.amortized_batch_bytes.len() as u64,
            fp_amort_pairs,
            fp_amort_vsize,
            fp_amort_wu,
            fp_cert_vsize,
            DEFAULT_QUORUM_THRESHOLD as u8,
        ),
        RealWorkloadBondMatrix::build(
            "Actual Slot 0x02 FlashProve Full Self-Contained Receipt (+weights+safeguard) [LIVE MEASURED]",
            "Slot 0x02 FlashProve v0.20.0 (c0b90132)",
            "proved/out/fv Aeneas-verified Rust verifier (100% committee-free)",
            fp_receipt.full_self_contained_bytes.len() as u64,
            fp_full_pairs,
            fp_full_vsize,
            fp_full_wu,
            fp_cert_vsize,
            DEFAULT_QUORUM_THRESHOLD as u8,
        ),
    ];

    let b3_fallback_cost = zk_live_vsize * DEFAULT_DESIGN_FEERATE_SAT_VB;
    let b3_net_profit = b3_rescuer_paid.saturating_sub(b3_fallback_cost);
    let _ = RequiredBondSchedule::compute(
        zk_live_bytes,
        Some(zk_live_vsize),
        DynamicBondParams::default(),
    );

    Ok(Sad08QualificationReport {
        status: "PASS".to_owned(),
        bitcoind_version,
        flashprove_fv_sha256: fp_receipt.fv_sha256,
        flashprove_bundle_hash: fp_receipt.bundle_hash_hex,
        fp_amortized_bytes: fp_receipt.amortized_batch_bytes.len() as u64,
        fp_amortized_tx_pairs: fp_amort_pairs,
        fp_amortized_live_vsize: fp_amort_vsize,
        fp_amortized_live_weight_wu: fp_amort_wu,
        fp_amortized_l1_reassembled_verified: true,
        fp_amortized_fv_verify_ms: fp_amort_ms,
        fp_amortized_verified_reply_tokens: fp_amort_tokens,
        fp_full_bytes: fp_receipt.full_self_contained_bytes.len() as u64,
        fp_full_tx_pairs: fp_full_pairs,
        fp_full_live_vsize: fp_full_vsize,
        fp_full_live_weight_wu: fp_full_wu,
        fp_full_l1_reassembled_verified: true,
        fp_full_fv_verify_ms: fp_full_ms,
        fp_scheme_b_cert_vsize: fp_cert_vsize,
        fp_unanimous_5of5_tampered_reply_rejected_by_fv: true,
        fp_unanimous_5of5_tampered_exit_code: fp_tamper_exit,
        b1_under_bonded_3_35mib_rejected_zero_stall: true,
        b2_under_reported_payload_size_rejected: true,
        b3_zk_fallback_live_vsize: zk_live_vsize,
        b3_zk_fallback_cost_20_sat_vb: b3_fallback_cost,
        b3_rescuer_paid_sats: b3_rescuer_paid,
        b3_rescuer_net_profit_sats: b3_net_profit,
        b3_challenger_paid_sats: b3_challenger_paid,
        b3_burned_sats: b3_burned,
        b3_reserve_remained_solvent: true,
        b4_permanent_collusion_slashed_and_late_leak_ignored: true,
        b4_final_recovery_reserve_sats: b4_final_reserve,
        b4_final_total_burned_sats: b4_final_burned,
        b4_final_total_rescuer_payouts_sats: b4_final_rescuer,
        c1_unanimous_5of5_tampered_whir_rejected_by_slot01: true,
        c1_unanimous_5of5_tampered_whir_reason: c1_whir_reason,
        four_nodes_identical_main_hash: true,
        four_nodes_identical_chain_head: true,
        four_nodes_identical_bonds_and_reserve: true,
        final_main_hash,
        final_chain_head,
        real_workload_matrices,
        sad_fixtures,
    })
}
