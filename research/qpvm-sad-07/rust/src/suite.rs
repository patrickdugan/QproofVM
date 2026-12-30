//! Live 4-Node Bitcoin Core Regtest Head-to-Head Qualification Suite (`QPVM-SAD-07`):
//!
//! 1. **Track 0 (Hash-Only Baseline Failure Mode — SAD-06):** Demonstrates live on `bitcoind -regtest`
//!    that an unbonded adversary mining a single 79 B hash-only `ZK_SETTLE` referencing an unpublished
//!    `proof_hash` permanently stalls the overlay indefinitely (`sync_status == "stalled_missing_committed_data"`).
//! 2. **Track 1 (Scheme A — Complete Bitcoin-Anchored In-Band Witness Publication):**
//!    - Publishes REAL `~42 KiB` (`Standard`) AND REAL `~96 KiB` (`--zk`) `tl-whir-slot01` proofs +
//!      manifests + policies + linear forms directly inside standard Bitcoin Taproot `TLDA 0x05`
//!      witness envelopes (`testmempoolaccept` = `allowed: true` on `bitcoind -regtest`!).
//!    - Measures exact live `commit_vsize`, `reveal_vsize`, `total_vsize`, `total_weight`, and fees.
//!    - Rejects adversarial hash-only withholding purely from L1 with ZERO stalls.
//!    - Cold `Node D` starts with a **100% EMPTY `<sidecar_dir>` (`0` files)**, recovers all proofs
//!      strictly from `getblock(H, 0)`, and converges bit-for-bit with `Node A/B/C` on BOTH
//!      `main_hash` AND `chain_head_commitment`!
//! 3. **Track 2 (Scheme B — Explicit `3-of-5` Bonded PQ SHRINCS Quorum DA + Accountable Challenge/Fallback):**
//!    - Happy path: Real `3-of-5` SHRINCS PQ DA Quorum Certificate (`~1.95 KiB`, `TLDA 0x06`,
//!      `testmempoolaccept` = `allowed: true`) settles `Standard` & `--zk` batches at **~22x–50x lower
//!      L1 weight** than Scheme A (and **~1,000x+** lower for multi-MiB inference batches).
//!    - Uncertified withholding (`0/5` and `2/5` signers): rejected purely from L1 with ZERO stalls.
//!    - Byzantine minority failure (`f = 2` offline DA members): served by surviving honest signer `DA_2`.
//!    - Catastrophic `t = 3` colluding-quorum withholding:
//!      (a) Rescued via Scheme A L1 `TLDA 0x05` witness fallback inside `[H, H + challenge_blocks]` -> 0 slashes.
//!      (b) Permanently withheld past `H + challenge_blocks` -> deterministic accountable slashing of
//!      `{DA_0, DA_1, DA_2}` (`150,000` bonds slashed), deterministic rejection immune to late off-chain
//!      leaks into Cold `Node D`, restored overlay liveness, and **4/4 nodes (`A == B == C == D`)
//!      bit-for-bit identical on `main_hash`, `chain_head_commitment`, AND `member_bonds`**!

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

use tradelayer_core::ledger::{AccountId, PropertyId};
use tradelayer_core::read_only::decode_hex;
use tradelayer_core::zk_nova::keccak::keccak256;
use tradelayer_core::zk_slot01::{
    decode_hex_fixed, encode_hex, parse_json, JsonValue, Slot01Payout, VaultIdRef,
    ZkSettlePayload, ZkVaultCreatePayload, SLOT01_ID,
};

use crate::fee_model::{
    build_workload_comparison_row, MeasuredTxPair, WorkloadComparisonRow,
};
use crate::quorum_da::{
    encode_da_challenge_opret, DaAttestationStatement, SimulatedDaCommittee,
    DEFAULT_CHALLENGE_BLOCKS, DEFAULT_COMMITTEE_SIZE, DEFAULT_QUORUM_THRESHOLD,
};
use crate::taproot_carrier::{
    build_tlda_envelope_script, derive_nums_taproot_commit, splice_bip141_input_witness,
    InBandCompleteBundle, TLDA_KIND_COMPLETE_BUNDLE, TLDA_KIND_QUORUM_CERT,
};

pub const SAD07_WINDOW_BLOCKS: u32 = 2;

pub fn require_real_da_node_binary() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(p) = std::env::var_os("TL_SLOT01_DA_NODE_BIN").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(p));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("tradelayer-slot01-da"));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("tradelayer-slot01-da"));
            }
        }
    }
    candidates.push(PathBuf::from("/tmp/sad04-rust-target/release/tradelayer-slot01-da"));
    candidates.push(PathBuf::from("/tmp/sad04-rust-target/debug/tradelayer-slot01-da"));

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
        "QPVM-SAD-07 requires the compiled `tradelayer-slot01-da` binary \
         (build via `cargo build --release --bin tradelayer-slot01-da` or set `TL_SLOT01_DA_NODE_BIN`). \
         Checked: {candidates:?}"
    );
}

#[derive(Clone, Debug)]
pub struct DaNodeSnapshot {
    pub sync_status: String,
    pub da_mode: String,
    pub tip_height: u64,
    pub main_hash: String,
    pub chain_head_commitment: String,
    pub next_vault_seq_id: u32,
    pub properties: BTreeMap<String, u32>,
    pub balances: BTreeMap<(String, u32), u64>,
    pub vaults: BTreeMap<String, VaultSnapshot>,
    pub member_bonds: BTreeMap<u8, u64>,
    pub slashed_events: BTreeMap<String, Vec<u8>>,
    pub receipts: Vec<NodeTxReceipt>,
    pub stalled_reason: Option<String>,
}

impl DaNodeSnapshot {
    pub fn is_stalled(&self) -> bool {
        self.sync_status == "stalled_missing_committed_data"
    }

    pub fn vault_by_seq(&self, seq: u32) -> Option<&VaultSnapshot> {
        self.vaults.values().find(|v| v.seq_id == seq)
    }

    pub fn balance_of(&self, addr: &str, prop_id: u32) -> u64 {
        *self.balances.get(&(addr.to_owned(), prop_id)).unwrap_or(&0)
    }

    pub fn parse(stdout: &str) -> Result<Self, String> {
        let root = parse_json(stdout.trim()).map_err(|e| format!("parse da node json: {e}"))?;
        let sync_status = root
            .field("sync_status")
            .and_then(JsonValue::as_str)
            .ok_or("missing sync_status")?
            .to_owned();
        let da_mode = root
            .field("da_mode")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let tip_height = root
            .field("tip_height")
            .and_then(JsonValue::as_u64)
            .ok_or("missing tip_height")?;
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
            .unwrap_or(1) as u32;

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
                if let Some(pm) = inner.as_object() {
                    for (pid_s, val) in pm {
                        if let (Ok(pid), Some(amt)) = (pid_s.parse::<u32>(), val.as_u64()) {
                            balances.insert((addr.clone(), pid), amt);
                        }
                    }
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
        let mut member_bonds = BTreeMap::new();
        if let Some(obj) = root.field("member_bonds").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let (Ok(id), Some(b)) = (k.parse::<u8>(), v.as_u64()) {
                    member_bonds.insert(id, b);
                }
            }
        }
        let mut slashed_events = BTreeMap::new();
        if let Some(obj) = root.field("slashed_events").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let Some(arr) = v.as_array() {
                    let signers: Vec<u8> = arr
                        .iter()
                        .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                        .collect();
                    slashed_events.insert(k.clone(), signers);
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
        let stalled_reason = root
            .field("stalled_reason")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);

        Ok(Self {
            sync_status,
            da_mode,
            tip_height,
            main_hash,
            chain_head_commitment,
            next_vault_seq_id,
            properties,
            balances,
            vaults,
            member_bonds,
            slashed_events,
            receipts,
            stalled_reason,
        })
    }
}

#[derive(Clone, Debug)]
struct DaNodeHandle {
    label: String,
    node_bin: PathBuf,
    verifier_bin: PathBuf,
    rpc_url: String,
    rpc_user: String,
    rpc_password: String,
    da_mode: String,
    committee_path: Option<PathBuf>,
    state_dir: PathBuf,
    sidecar_dir: PathBuf,
}

impl DaNodeHandle {
    #[allow(clippy::too_many_arguments)]
    fn new(
        label: &str,
        node_bin: PathBuf,
        verifier_bin: PathBuf,
        rpc_url: String,
        rpc_user: String,
        rpc_password: String,
        da_mode: &str,
        committee_path: Option<PathBuf>,
        root_dir: &Path,
    ) -> Self {
        let state_dir = root_dir.join(format!("node_{label}_state"));
        let sidecar_dir = root_dir.join(format!("node_{label}_sidecar"));
        fs::create_dir_all(&state_dir).expect("mkdir state");
        fs::create_dir_all(&sidecar_dir).expect("mkdir sidecar");
        Self {
            label: label.to_owned(),
            node_bin,
            verifier_bin,
            rpc_url,
            rpc_user,
            rpc_password,
            da_mode: da_mode.to_owned(),
            committee_path,
            state_dir,
            sidecar_dir,
        }
    }

    fn sync(&self) -> Result<DaNodeSnapshot, String> {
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
            "--da-mode",
            &self.da_mode,
            "--chain-id",
            "REGT",
            "--window-blocks",
            &SAD07_WINDOW_BLOCKS.to_string(),
            "--verify-timeout-ms",
            "10000",
        ]);
        if let Some(cp) = &self.committee_path {
            cmd.args(["--da-committee", cp.to_str().expect("utf8")]);
        }
        let out = cmd
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn da node sync ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "da node sync ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        DaNodeSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
    }

    fn state(&self) -> Result<DaNodeSnapshot, String> {
        let out = Command::new(&self.node_bin)
            .args(["state", "--state-dir", self.state_dir.to_str().expect("utf8")])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn da node state ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "da node state ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        DaNodeSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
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
        *b = tag.wrapping_mul(61).wrapping_add(i as u8);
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
        .ok_or("listunspent non-array")?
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
        if sats >= min_sats && best.as_ref().is_none_or(|b| sats > b.2) {
            best = Some((txid, vout, sats));
        }
    }
    best.ok_or_else(|| format!("no confirmed UTXO >= {min_sats} sats for {addr}"))
}

fn create_signed_locked_opreturn_tx_hex(
    rpc: &RegtestRpcClient,
    wallet: &str,
    sender_addr: &str,
    payload_hex: &str,
    locktime: u32,
) -> Result<String, String> {
    let (in_txid, in_vout, in_sats) = pick_confirmed_utxo(rpc, wallet, sender_addr, 50_000)?;
    let change_btc = sats_to_btc(in_sats - 10_000);
    let params = format!(
        "[[{{\"txid\":\"{in_txid}\",\"vout\":{in_vout},\"sequence\":4294967294}}],[{{\"data\":\"{payload_hex}\"}},{{\"{sender_addr}\":{change_btc}}}],{locktime}]"
    );
    let raw_hex = rpc
        .call(Some(wallet), "createrawtransaction", &params)?
        .as_str()
        .ok_or("createrawtransaction")?
        .to_owned();
    let signed = rpc.call(Some(wallet), "signrawtransactionwithwallet", &format!("[\"{raw_hex}\"]"))?;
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
        .ok_or("generateblock hash")?
        .to_owned();
    let h = rpc.getblockcount()?;
    Ok((h, block_hash))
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
    let first = res
        .as_array()
        .and_then(|a| a.first())
        .ok_or("testmempoolaccept empty")?;
    let allowed = first.field("allowed").and_then(JsonValue::as_bool).unwrap_or(false);
    if !allowed {
        let reason = first
            .field("reject-reason")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown");
        return Err(format!("testmempoolaccept REJECTED: {reason}"));
    }
    Ok(true)
}

/// Execute a REAL two-step BIP 341 Taproot Commit + Reveal transaction pair on live `bitcoind -regtest`:
/// 1. Commit tx: pays `20,000` sats to `NUMS_H` Taproot address (`bcrt1p...`), verified via
///    `testmempoolaccept`, and mined into block `H_anchor + 1`.
/// 2. Reveal tx: spends relayer P2WPKH (`input 0`, authenticated by `tradelayer-core`) AND the
///    Taproot commit UTXO (`input 1`, spliced with `[envelope_script, control_block(33B)]`),
///    optionally carrying `op_return_hex` (`ZK_SETTLE` or rescue marker) at `output 0` with
///    `nLockTime = locktime`, verified via **`testmempoolaccept` (`allowed: true`)** (100% Bitcoin Core
///    standardness + Taproot BIP 341/342 consensus!), mined into block `H_anchor + 2`, and measured!
#[allow(clippy::too_many_arguments)]
fn broadcast_and_mine_taproot_envelope_pair(
    rpc: &RegtestRpcClient,
    wallet: &str,
    relayer: &str,
    coinbase_addr: &str,
    label: &str,
    kind: u8,
    tag_hash: &[u8; 32],
    envelope_payload: &[u8],
    op_return_hex: Option<&str>,
    locktime: u32,
) -> Result<(u64, MeasuredTxPair), String> {
    let leaf_script = build_tlda_envelope_script(kind, tag_hash, envelope_payload);
    let commit = derive_nums_taproot_commit(leaf_script)?;
    let commit_sats = 20_000u64;

    // Step 1: Build, sign, test-mempool-accept, and mine the Commit tx paying `commit_sats` to `bcrt1p...`.
    let (c_in_txid, c_in_vout, c_in_sats) = pick_confirmed_utxo(rpc, wallet, relayer, 200_000)?;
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
        .ok_or("commit createrawtransaction")?
        .to_owned();
    let c_signed = rpc.call(Some(wallet), "signrawtransactionwithwallet", &format!("[\"{c_raw}\"]"))?;
    if c_signed.field("complete").and_then(JsonValue::as_bool) != Some(true) {
        return Err("commit tx sign incomplete".into());
    }
    let commit_hex = c_signed
        .field("hex")
        .and_then(JsonValue::as_str)
        .ok_or("commit hex")?
        .to_owned();
    test_mempool_standard_accept(rpc, &commit_hex)?;
    let (c_size, c_vsize, c_weight) = decode_tx_metrics(rpc, &commit_hex)?;
    let c_dec = rpc.call(None, "decoderawtransaction", &format!("[\"{commit_hex}\"]"))?;
    let commit_txid = c_dec
        .field("txid")
        .and_then(JsonValue::as_str)
        .ok_or("commit txid")?
        .to_owned();
    let _ = mine_single_tx_block(rpc, wallet, coinbase_addr, &commit_hex)?;

    // Step 2: Build Reveal tx (`input 0 = relayer P2WPKH`, `input 1 = Taproot commit UTXO`).
    let (r_in_txid, r_in_vout, r_in_sats) = pick_confirmed_utxo(rpc, wallet, relayer, 200_000)?;
    // Generous fee covering up to 30 kvB at regtest minrelayfee (e.g., 100,000 sats = 0.001 BTC).
    let reveal_fee = 100_000u64;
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
        .ok_or("reveal createrawtransaction")?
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
    let r_partial_hex = r_partial
        .field("hex")
        .and_then(JsonValue::as_str)
        .ok_or("partial reveal hex")?;
    let r_partial_bytes = decode_hex(r_partial_hex).map_err(|_| "decode partial reveal")?;

    // Splice Taproot script-path witness `[leaf_script, control_block]` into `input 1`!
    let r_final_bytes = splice_bip141_input_witness(
        &r_partial_bytes,
        1,
        &[commit.leaf_script.clone(), commit.control_block.clone()],
    )?;
    let reveal_hex = encode_hex(&r_final_bytes);

    // STRICT BITCOIN CORE STANDARDNESS & BIP 341/342 CONSENSUS CHECK!
    let mempool_ok = test_mempool_standard_accept(rpc, &reveal_hex)?;
    let (r_size, r_vsize, r_weight) = decode_tx_metrics(rpc, &reveal_hex)?;
    let (mined_h, _) = mine_single_tx_block(rpc, wallet, coinbase_addr, &reveal_hex)?;

    Ok((
        mined_h,
        MeasuredTxPair {
            label: label.to_owned(),
            payload_bytes: envelope_payload.len(),
            commit_bytes: c_size,
            commit_vsize: c_vsize,
            commit_weight: c_weight,
            reveal_bytes: r_size,
            reveal_vsize: r_vsize,
            reveal_weight: r_weight,
            total_vsize: c_vsize + r_vsize,
            total_weight: c_weight + r_weight,
            mempool_standard_accepted: mempool_ok,
        },
    ))
}

fn build_complete_inband_bundle(
    committed: &CommittedWhirBundle,
    proved: &ProvedWindowedWhirBundle,
    payouts: &[Slot01Payout],
) -> Result<InBandCompleteBundle, String> {
    let proof_bytes = fs::read(&proved.proof_path).map_err(|e| format!("read proof: {e}"))?;
    let policy_bytes = fs::read(&committed.policy_path).map_err(|e| format!("read policy: {e}"))?;
    let lf_bytes = fs::read(&committed.lf_path).map_err(|e| format!("read lf: {e}"))?;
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

fn stage_bundle_from_da_to_node(
    node: &DaNodeHandle,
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
pub struct Sad07QualificationReport {
    pub status: String,
    pub bitcoind_version: String,
    pub sad_consensus_status: String,
    pub tradelayer_core_pin: String,
    pub whir_upstream_pin: String,
    pub tl_whir_slot01_pin: String,
    // Track 0: Hash-Only Baseline Withholding Attack
    pub baseline_withholding_stalled_indefinitely: bool,
    pub baseline_stalled_tip_height: u64,
    pub baseline_chain_tip_advanced_past_stall: u64,
    pub baseline_stalled_reason: String,
    // Track 1: Scheme A (Complete Bitcoin Witness Carrier)
    pub scheme_a_missing_witness_attack_zero_stall: bool,
    pub scheme_a_std_measured: MeasuredTxPair,
    pub scheme_a_zk_measured: MeasuredTxPair,
    pub scheme_a_cold_node_d_empty_sidecar_files: usize,
    pub scheme_a_four_nodes_identical_main_hash: bool,
    pub scheme_a_four_nodes_identical_chain_head: bool,
    pub scheme_a_final_main_hash: String,
    pub scheme_a_final_chain_head: String,
    // Track 2: Scheme B (3-of-5 Bonded PQ SHRINCS Quorum DA + Accountable Challenge/Fallback)
    pub scheme_b_pq_cert_bytes: usize,
    pub scheme_b_std_measured: MeasuredTxPair,
    pub scheme_b_uncertified_0of5_zero_stall: bool,
    pub scheme_b_insufficient_2of5_zero_stall: bool,
    pub scheme_b_minority_2of5_offline_survived: bool,
    pub scheme_b_collusion_stalled_before_rescue: bool,
    pub scheme_b_collusion_rescued_via_l1_fallback_zero_slash: bool,
    pub scheme_b_collusion_rescue_measured: MeasuredTxPair,
    pub scheme_b_permanent_collusion_slashed_signers: Vec<u8>,
    pub scheme_b_permanent_collusion_total_slashed: u64,
    pub scheme_b_late_offchain_leak_ignored_by_cold_node_d: bool,
    pub scheme_b_post_slash_liveness_restored: bool,
    pub scheme_b_four_nodes_identical_main_hash: bool,
    pub scheme_b_four_nodes_identical_chain_head: bool,
    pub scheme_b_four_nodes_identical_bonds: bool,
    pub scheme_b_final_main_hash: String,
    pub scheme_b_final_chain_head: String,
    // Full Comparison Matrix (Slot 0x01 WHIR + Verifiable Inference Receipts)
    pub workload_comparisons: Vec<WorkloadComparisonRow>,
    pub sad_fixtures: Vec<Sad05SadFixture>,
}

/// Run the full QPVM-SAD-07 live 4-node regtest head-to-head comparison.
pub fn run_sad07_withholding_comparison(root_dir: &Path) -> Result<Sad07QualificationReport, String> {
    let node_bin = require_real_da_node_binary();
    let whir_bin = require_real_whir_binary();
    let work_dir = root_dir.join("whir_work");
    fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir work: {e}"))?;

    // Commit real 2^12 Keccak-WHIR Johnson 128-bit policies once (Standard + --zk).
    let (witness, weights, eval) = build_quantized_witness(WITNESS_LEN);
    let pred_json = format!(
        r#"{{"kind":"signed_base_field_range","min_i64":{},"max_i64":{}}}"#,
        (eval as i64) - 10,
        (eval as i64) + 10
    );
    let std_bundle = run_real_whir_commit(
        &whir_bin,
        &work_dir,
        "sad07_std",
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
        "sad07_zk",
        &witness,
        &weights,
        &pred_json,
        true,
        WHIR_POW_BITS,
        WHIR_RATE,
    );

    // Prepare proposed SAD wallet for collateral-consolidation fixture generation.
    let wallet_dir = root_dir.join("sad_wallet");
    let sad_seed = synth_seed(77);
    let mut sad_sim = ProposalConsensusSim::new(300);
    let mut sad_wallet = RecoverableShrincsWallet::create(
        &wallet_dir,
        sad_seed,
        FxmssStructure::balanced(4).expect("d=4"),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .map_err(|e| format!("create sad wallet: {e:?}"))?;
    let sad_fund_txid = sha256(b"QPVM-SAD-07:COLLATERAL-FUND-64");
    let sad_batch = sad_wallet
        .derive_and_register_utxo_batch(64, 100_000, sad_fund_txid, sad_sim.tip_height + 1, 144)
        .map_err(|e| format!("derive sad: {e:?}"))?;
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
        let out_val = (n_inputs as u64) * 100_000 - fee;
        let mut req = SadSpendRequest::simple(
            label,
            p2mr_script_pubkey(&sha256(label.as_bytes())),
            out_val,
        );
        req.explicit_inputs = Some(slice);
        req.fixed_fee_sats = Some(fee);
        req.op_return_payload = Some(op_return_script(frame));
        let built = sad_wallet
            .build_and_sign_sad_spend(&req, CrashBoundary::None)
            .map_err(|e| format!("sad sign {label}: {e:?}"))?;
        let rec = sad_sim
            .mine_raw_tx(&built.raw_tx)
            .map_err(|e| format!("sad mine {label}: {e:?}"))?;
        sad_wallet
            .store
            .mark_confirmed(&built.txid, rec.mined_height.unwrap())
            .map_err(|e| format!("{e:?}"))?;
        sad_fixtures.push(export_sad_fixture(label, &sad_wallet, &built));
        Ok(())
    };

    let bitcoind_version: String;

    // =========================================================================
    // TRACK 0: Hash-Only Baseline (SAD-06) Permanent Withholding Indefinite Stall
    // =========================================================================
    let (baseline_stalled_tip, baseline_chain_tip, baseline_reason) = {
        let t0_dir = root_dir.join("track0_hash_only");
        fs::create_dir_all(&t0_dir).map_err(|e| format!("{e}"))?;
        let btc = RegtestBitcoind::start(&t0_dir)?;
        bitcoind_version = btc.version_line.clone();
        let rpc = &btc.rpc;
        let w = "sad07_t0";
        rpc.createwallet(w)?;
        let issuer = rpc.getnewaddress(w, "issuer")?;
        let relayer = rpc.getnewaddress(w, "relayer")?;
        rpc.generatetoaddress(w, 105, &issuer)?;
        rpc.sendtoaddress(w, &relayer, "1.0")?;
        rpc.generatetoaddress(w, 1, &issuer)?;

        let issue_tx = create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_issue_hex(1_000_000, "MLSETTLE"), 0)?;
        let _ = mine_single_tx_block(rpc, w, &issuer, &issue_tx)?;

        let node0 = DaNodeHandle::new(
            "t0_honest",
            node_bin.clone(),
            whir_bin.clone(),
            rpc.url(),
            rpc.user.clone(),
            rpc.password.clone(),
            "hash-only",
            None,
            &t0_dir,
        );
        let s0 = node0.sync()?;
        let pid = *s0.properties.get("MLSETTLE").ok_or("MLSETTLE")?;

        let vc1 = ZkVaultCreatePayload {
            property_id: pid,
            amount: 10_000,
            slot_id: SLOT01_ID,
            vk_hash: std_bundle.vk_hash,
        }
        .encode_frame();
        let tx_vc1 = create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc1), 0)?;
        let (h_vc1, _) = mine_single_tx_block(rpc, w, &issuer, &tx_vc1)?;
        let s1 = node0.sync()?;
        assert_eq!(s1.tip_height, h_vc1);

        // Unbonded attacker mines a valid-looking in-window 79B `ZK_SETTLE` with unpublished `proof_hash`!
        let withheld_ph = keccak256(b"QPVM-SAD-07:PERMANENTLY-WITHHELD-NEVER-PUBLISHED");
        let withheld_pc = keccak256(b"QPVM-SAD-07:DUMMY-PAYOUT");
        let attack_frame = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: withheld_ph,
            payout_commitment: withheld_pc,
        }
        .encode_frame();
        let tx_attack =
            create_signed_locked_opreturn_tx_hex(rpc, w, &relayer, &encode_hex(&attack_frame), h_vc1 as u32)?;
        let _ = mine_single_tx_block(rpc, w, &issuer, &tx_attack)?;
        // Mine 5 MORE honest blocks on top — overlay stays frozen at `h_vc1` forever!
        rpc.generatetoaddress(w, 5, &issuer)?;
        let chain_tip = rpc.getblockcount()?;

        let stalled1 = node0.sync()?;
        let stalled2 = node0.sync()?;
        assert!(stalled1.is_stalled());
        assert!(stalled2.is_stalled());
        assert_eq!(stalled1.tip_height, h_vc1);
        assert_eq!(stalled2.tip_height, h_vc1);
        assert!(chain_tip >= h_vc1 + 6);
        let reason = stalled2.stalled_reason.unwrap_or_default();
        assert_eq!(reason, "missing_proof_blob");
        (stalled2.tip_height, chain_tip, reason)
    };

    // =========================================================================
    // TRACK 1: Scheme A — Complete Bitcoin-Anchored In-Band Witness Publication
    // =========================================================================
    let (
        scheme_a_std_measured,
        scheme_a_zk_measured,
        scheme_a_cold_empty_files,
        scheme_a_main_hash,
        scheme_a_head,
    ) = {
        let t1_dir = root_dir.join("track1_scheme_a_inband");
        fs::create_dir_all(&t1_dir).map_err(|e| format!("{e}"))?;
        let btc = RegtestBitcoind::start(&t1_dir)?;
        let rpc = &btc.rpc;
        let w = "sad07_t1";
        rpc.createwallet(w)?;
        let issuer = rpc.getnewaddress(w, "issuer")?;
        let relayer = rpc.getnewaddress(w, "relayer")?;
        let payee_a = rpc.getnewaddress(w, "payee_a")?;
        let payee_b = rpc.getnewaddress(w, "payee_b")?;
        let payee_c = rpc.getnewaddress(w, "payee_c")?;
        rpc.generatetoaddress(w, 108, &issuer)?;
        for _ in 0..6 {
            rpc.sendtoaddress(w, &relayer, "1.0")?;
            rpc.sendtoaddress(w, &issuer, "1.0")?;
            rpc.generatetoaddress(w, 1, &issuer)?;
        }

        let node_a = DaNodeHandle::new("A_inband", node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), "bitcoin-inband", None, &t1_dir);
        let node_b = DaNodeHandle::new("B_inband", node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), "bitcoin-inband", None, &t1_dir);
        let node_c = DaNodeHandle::new("C_inband", node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), "bitcoin-inband", None, &t1_dir);
        let node_d = DaNodeHandle::new("D_cold_empty", node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), "bitcoin-inband", None, &t1_dir);

        let issue_tx = create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_issue_hex(1_000_000, "MLSETTLE"), 0)?;
        let _ = mine_single_tx_block(rpc, w, &issuer, &issue_tx)?;
        let a0 = node_a.sync()?;
        let pid = *a0.properties.get("MLSETTLE").ok_or("MLSETTLE")?;

        // Create Vault 1 (Standard) & Vault 2 (--zk).
        let vc1 = ZkVaultCreatePayload { property_id: pid, amount: 10_000, slot_id: SLOT01_ID, vk_hash: std_bundle.vk_hash }.encode_frame();
        let _ = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc1), 0)?)?;
        let vc2 = ZkVaultCreatePayload { property_id: pid, amount: 10_000, slot_id: SLOT01_ID, vk_hash: zk_bundle.vk_hash }.encode_frame();
        let (h_vc2, _) = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc2), 0)?)?;

        let a_vc = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        let v1_id = decode_hex_fixed::<32>(&a_vc.vault_by_seq(1).unwrap().vault_id).unwrap();
        let v2_id = decode_hex_fixed::<32>(&a_vc.vault_by_seq(2).unwrap().vault_id).unwrap();

        // A1: Adversarial hash-only withholding tx (NO `TLDA 0x05` witness!) -> ZERO STALL!
        let missing_frame = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: keccak256(b"SCHEME-A-WITHHOLDING-ATTACK"),
            payout_commitment: keccak256(b"DUMMY"),
        }
        .encode_frame();
        let (h_atk, _) = mine_single_tx_block(
            rpc,
            w,
            &issuer,
            &create_signed_locked_opreturn_tx_hex(rpc, w, &relayer, &encode_hex(&missing_frame), h_vc2 as u32)?,
        )?;
        let a_atk = node_a.sync()?;
        assert!(!a_atk.is_stalled(), "Scheme A must NEVER stall on missing in-band witness!");
        assert_eq!(a_atk.tip_height, h_atk);
        assert_eq!(a_atk.vault_by_seq(1).unwrap().nonce, 0);

        // A2: REAL ~42 KiB `Standard` WHIR Proof + Manifest + Policy + LF published in-band via Standard P2TR!
        let payouts_v1 = vec![
            Slot01Payout { address: acct(&payee_a), property_id: prop(pid), amount: 500 },
            Slot01Payout { address: acct(&payee_b), property_id: prop(pid), amount: 300 },
            Slot01Payout { address: acct(&payee_c), property_id: prop(pid), amount: 200 },
        ];
        let a_anchor1 = h_atk as u32;
        let a_pub1 = a_anchor1 + 1;
        let a_dl1 = a_pub1 + SAD07_WINDOW_BLOCKS;
        let a_ahash1 = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(a_anchor1))?).unwrap();
        let proved_std = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad07_a_std", &std_bundle, &v1_id, 1, a_pub1, a_dl1, &a_ahash1, &payouts_v1,
        );
        let inband_std = build_complete_inband_bundle(&std_bundle, &proved_std, &payouts_v1)?;
        let f_std = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: proved_std.proof_hash,
            payout_commitment: proved_std.raw_payout_commitment,
        }
        .encode_frame();
        run_sad_fixture("sad07_scheme_a_std_32in", 32, &f_std)?;

        let (h_std_mined, std_measured) = broadcast_and_mine_taproot_envelope_pair(
            rpc,
            w,
            &relayer,
            &issuer,
            "scheme_a_whir_standard_complete_bundle",
            TLDA_KIND_COMPLETE_BUNDLE,
            &proved_std.proof_hash,
            &inband_std.encode(),
            Some(&encode_hex(&f_std)),
            a_anchor1,
        )?;
        assert_eq!(h_std_mined, u64::from(a_anchor1) + 2);

        // A3: REAL ~96 KiB `--zk` WHIR Proof + Manifest + Policy + LF published in-band via Standard P2TR!
        let payouts_v2 = vec![
            Slot01Payout { address: acct(&payee_a), property_id: prop(pid), amount: 600 },
            Slot01Payout { address: acct(&payee_b), property_id: prop(pid), amount: 400 },
        ];
        let a_anchor2 = h_std_mined as u32;
        let a_pub2 = a_anchor2 + 1;
        let a_dl2 = a_pub2 + SAD07_WINDOW_BLOCKS;
        let a_ahash2 = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(a_anchor2))?).unwrap();
        let proved_zk = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad07_a_zk", &zk_bundle, &v2_id, 1, a_pub2, a_dl2, &a_ahash2, &payouts_v2,
        );
        let inband_zk = build_complete_inband_bundle(&zk_bundle, &proved_zk, &payouts_v2)?;
        let f_zk = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(2),
            nonce: 1,
            proof_hash: proved_zk.proof_hash,
            payout_commitment: proved_zk.raw_payout_commitment,
        }
        .encode_frame();

        let (_h_zk_mined, zk_measured) = broadcast_and_mine_taproot_envelope_pair(
            rpc,
            w,
            &relayer,
            &issuer,
            "scheme_a_whir_zk_complete_bundle",
            TLDA_KIND_COMPLETE_BUNDLE,
            &proved_zk.proof_hash,
            &inband_zk.encode(),
            Some(&encode_hex(&f_zk)),
            a_anchor2,
        )?;

        // Sync Live Nodes A, B, C AND Cold Genesis Node D (with 100% EMPTY `<sidecar_dir>`!)
        let _ = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        let _ = node_d.sync()?;
        let a_st = node_a.state()?;
        let b_st = node_b.state()?;
        let c_st = node_c.state()?;
        let d_st = node_d.state()?;

        let d_sidecar_count = fs::read_dir(&node_d.sidecar_dir)
            .map_err(|e| format!("{e}"))?
            .count();
        assert_eq!(d_sidecar_count, 0, "Cold Node D external sidecar dir must remain 100% empty!");
        for s in [&a_st, &b_st, &c_st, &d_st] {
            assert!(!s.is_stalled());
            assert_eq!(s.vault_by_seq(1).unwrap().nonce, 1);
            assert_eq!(s.vault_by_seq(1).unwrap().balance, 9_000);
            assert_eq!(s.vault_by_seq(2).unwrap().nonce, 1);
            assert_eq!(s.vault_by_seq(2).unwrap().balance, 9_000);
            assert_eq!(s.balance_of(&payee_a, pid), 1_100);
        }
        assert_eq!(a_st.main_hash, b_st.main_hash);
        assert_eq!(a_st.main_hash, c_st.main_hash);
        assert_eq!(a_st.main_hash, d_st.main_hash);
        assert_eq!(a_st.chain_head_commitment, b_st.chain_head_commitment);
        assert_eq!(a_st.chain_head_commitment, c_st.chain_head_commitment);
        assert_eq!(a_st.chain_head_commitment, d_st.chain_head_commitment);

        (
            std_measured,
            zk_measured,
            d_sidecar_count,
            a_st.main_hash,
            a_st.chain_head_commitment,
        )
    };

    // =========================================================================
    // TRACK 2: Scheme B — Explicit 3-of-5 Bonded PQ SHRINCS Quorum DA +
    //          Minority Fault Tolerance + L1 Fallback Rescue + Accountable Slashing
    // =========================================================================
    let (
        scheme_b_cert_bytes,
        scheme_b_std_measured,
        scheme_b_rescue_measured,
        slashed_signers,
        total_slashed,
        scheme_b_main_hash,
        scheme_b_head,
    ) = {
        let t2_dir = root_dir.join("track2_scheme_b_quorum");
        fs::create_dir_all(&t2_dir).map_err(|e| format!("{e}"))?;
        let btc = RegtestBitcoind::start(&t2_dir)?;
        let rpc = &btc.rpc;
        let w = "sad07_t2";
        rpc.createwallet(w)?;
        let issuer = rpc.getnewaddress(w, "issuer")?;
        let relayer = rpc.getnewaddress(w, "relayer")?;
        let payee_a = rpc.getnewaddress(w, "payee_a")?;
        let payee_b = rpc.getnewaddress(w, "payee_b")?;
        rpc.generatetoaddress(w, 110, &issuer)?;
        for _ in 0..8 {
            rpc.sendtoaddress(w, &relayer, "1.0")?;
            rpc.sendtoaddress(w, &issuer, "1.0")?;
            rpc.generatetoaddress(w, 1, &issuer)?;
        }

        let mut committee = SimulatedDaCommittee::new(
            &synth_seed(88),
            DEFAULT_COMMITTEE_SIZE,
            DEFAULT_QUORUM_THRESHOLD as u8,
            DEFAULT_CHALLENGE_BLOCKS,
        );
        let comm_path = t2_dir.join("da_committee.json");
        committee.config.write_to(&comm_path)?;

        let node_a = DaNodeHandle::new("A_quorum", node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), "quorum-da", Some(comm_path.clone()), &t2_dir);
        let node_b = DaNodeHandle::new("B_quorum", node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), "quorum-da", Some(comm_path.clone()), &t2_dir);
        let node_c = DaNodeHandle::new("C_quorum", node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), "quorum-da", Some(comm_path.clone()), &t2_dir);
        let node_d = DaNodeHandle::new("D_cold_quorum", node_bin.clone(), whir_bin.clone(), rpc.url(), rpc.user.clone(), rpc.password.clone(), "quorum-da", Some(comm_path), &t2_dir);

        let issue_tx = create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_issue_hex(1_000_000, "MLSETTLE"), 0)?;
        let _ = mine_single_tx_block(rpc, w, &issuer, &issue_tx)?;
        let a0 = node_a.sync()?;
        let pid = *a0.properties.get("MLSETTLE").ok_or("MLSETTLE")?;

        let vc1 = ZkVaultCreatePayload { property_id: pid, amount: 10_000, slot_id: SLOT01_ID, vk_hash: std_bundle.vk_hash }.encode_frame();
        let _ = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc1), 0)?)?;
        let vc2 = ZkVaultCreatePayload { property_id: pid, amount: 10_000, slot_id: SLOT01_ID, vk_hash: zk_bundle.vk_hash }.encode_frame();
        let (h_vc2, _) = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc2), 0)?)?;

        let a_vc = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        let v1_id = decode_hex_fixed::<32>(&a_vc.vault_by_seq(1).unwrap().vault_id).unwrap();
        let v2_id = decode_hex_fixed::<32>(&a_vc.vault_by_seq(2).unwrap().vault_id).unwrap();

        // --- B2a: Uncertified 0-of-5 Withholding Attack -> Pure L1 Reject, ZERO STALL! ---
        let atk0_frame = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: keccak256(b"SCHEME-B-UNCERTIFIED-0OF5"),
            payout_commitment: keccak256(b"DUMMY0"),
        }
        .encode_frame();
        let (h_atk0, _) = mine_single_tx_block(
            rpc, w, &issuer,
            &create_signed_locked_opreturn_tx_hex(rpc, w, &relayer, &encode_hex(&atk0_frame), h_vc2 as u32)?,
        )?;
        let a_atk0 = node_a.sync()?;
        assert!(!a_atk0.is_stalled(), "0-of-5 uncertified withholding must NEVER stall!");
        assert_eq!(a_atk0.tip_height, h_atk0);
        assert_eq!(a_atk0.vault_by_seq(1).unwrap().nonce, 0);

        // --- B2b: Insufficient 2-of-5 Withholding Attack -> Pure L1 Reject, ZERO STALL! ---
        let atk2_anchor = h_atk0 as u32;
        let atk2_pub = atk2_anchor + 1;
        let atk2_dl = atk2_pub + SAD07_WINDOW_BLOCKS;
        let atk2_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(atk2_anchor))?).unwrap();
        let atk2_ph = keccak256(b"SCHEME-B-INSUFFICIENT-2OF5");
        let atk2_pc = keccak256(b"DUMMY2");
        let cert_2of5 = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v1_id,
                nonce: 1,
                proof_hash: atk2_ph,
                raw_payout_commitment: atk2_pc,
                publish_height: atk2_pub,
                deadline_height: atk2_dl,
                anchor_block_hash: atk2_ahash,
                payload_bytes_len: 44_000,
            },
            &[0, 1], // ONLY 2 of 5 (< threshold 3)!
            None,
        )?;
        let atk2_frame = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: atk2_ph,
            payout_commitment: atk2_pc,
        }
        .encode_frame();
        let (h_atk2, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, "scheme_b_insufficient_2of5",
            TLDA_KIND_QUORUM_CERT, &atk2_ph, &cert_2of5.encode(), Some(&encode_hex(&atk2_frame)), atk2_anchor,
        )?;
        let a_atk2 = node_a.sync()?;
        assert!(!a_atk2.is_stalled(), "2-of-5 insufficient cert withholding must NEVER stall!");
        assert_eq!(a_atk2.tip_height, h_atk2);
        assert_eq!(a_atk2.vault_by_seq(1).unwrap().nonce, 0);

        // --- B1: Happy Path — Real 3-of-5 PQ SHRINCS Cert (~1.95 KiB) on L1, Standard Mempool! ---
        let payouts_b1 = vec![
            Slot01Payout { address: acct(&payee_a), property_id: prop(pid), amount: 500 },
            Slot01Payout { address: acct(&payee_b), property_id: prop(pid), amount: 300 },
        ];
        let b1_anchor = h_atk2 as u32;
        let b1_pub = b1_anchor + 1;
        let b1_dl = b1_pub + SAD07_WINDOW_BLOCKS;
        let b1_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(b1_anchor))?).unwrap();
        let proved_b1 = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad07_b1", &std_bundle, &v1_id, 1, b1_pub, b1_dl, &b1_ahash, &payouts_b1,
        );
        let bundle_b1 = build_complete_inband_bundle(&std_bundle, &proved_b1, &payouts_b1)?;
        let cert_b1 = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v1_id,
                nonce: 1,
                proof_hash: proved_b1.proof_hash,
                raw_payout_commitment: proved_b1.raw_payout_commitment,
                publish_height: b1_pub,
                deadline_height: b1_dl,
                anchor_block_hash: b1_ahash,
                payload_bytes_len: bundle_b1.encode().len() as u32,
            },
            &[0, 1, 2],
            Some(&bundle_b1),
        )?;
        let cert_b1_bytes = cert_b1.encode();
        let f_b1 = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 1,
            proof_hash: proved_b1.proof_hash,
            payout_commitment: proved_b1.raw_payout_commitment,
        }
        .encode_frame();
        run_sad_fixture("sad07_scheme_b_quorum_32in", 32, &f_b1)?;

        let (h_b1, b1_measured) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, "scheme_b_pq_3of5_quorum_cert",
            TLDA_KIND_QUORUM_CERT, &proved_b1.proof_hash, &cert_b1_bytes, Some(&encode_hex(&f_b1)), b1_anchor,
        )?;

        // Honest nodes fetch verified bundle from online DA committee!
        let (_, fetched_b1) = committee
            .fetch_from_online_members(&proved_b1.proof_hash)
            .ok_or("online DA committee missing b1")?;
        for n in [&node_a, &node_b, &node_c, &node_d] {
            stage_bundle_from_da_to_node(n, &std_bundle.vk_hex, &std_bundle.lf_hex, &proved_b1.proof_hash_hex, &fetched_b1)?;
        }
        let a_b1 = node_a.sync()?;
        let b_b1 = node_b.sync()?;
        let c_b1 = node_c.sync()?;
        assert_eq!(a_b1.vault_by_seq(1).unwrap().nonce, 1);
        assert_eq!(a_b1.chain_head_commitment, b_b1.chain_head_commitment);
        assert_eq!(a_b1.chain_head_commitment, c_b1.chain_head_commitment);

        // --- B3: Byzantine Minority Offline (`f = 2` DA Members Offline: DA_0 & DA_1!) ---
        let payouts_b3 = vec![Slot01Payout { address: acct(&payee_a), property_id: prop(pid), amount: 200 }];
        let b3_anchor = h_b1 as u32;
        let b3_pub = b3_anchor + 1;
        let b3_dl = b3_pub + SAD07_WINDOW_BLOCKS;
        let b3_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(b3_anchor))?).unwrap();
        let proved_b3 = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad07_b3", &std_bundle, &v1_id, 2, b3_pub, b3_dl, &b3_ahash, &payouts_b3,
        );
        let bundle_b3 = build_complete_inband_bundle(&std_bundle, &proved_b3, &payouts_b3)?;
        let cert_b3 = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v1_id,
                nonce: 2,
                proof_hash: proved_b3.proof_hash,
                raw_payout_commitment: proved_b3.raw_payout_commitment,
                publish_height: b3_pub,
                deadline_height: b3_dl,
                anchor_block_hash: b3_ahash,
                payload_bytes_len: bundle_b3.encode().len() as u32,
            },
            &[0, 1, 2],
            Some(&bundle_b3),
        )?;
        // Take DA_0 & DA_1 OFFLINE (`f = 2 < threshold = 3`); surviving honest signer DA_2 serves it!
        committee.online[0] = false;
        committee.online[1] = false;
        let (serving_id, fetched_b3) = committee
            .fetch_from_online_members(&proved_b3.proof_hash)
            .ok_or("surviving honest signer DA_2 must serve b3")?;
        assert_eq!(serving_id, 2);
        committee.online[0] = true;
        committee.online[1] = true;

        let f_b3 = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(1),
            nonce: 2,
            proof_hash: proved_b3.proof_hash,
            payout_commitment: proved_b3.raw_payout_commitment,
        }
        .encode_frame();
        let (h_b3, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, "scheme_b_minority_offline",
            TLDA_KIND_QUORUM_CERT, &proved_b3.proof_hash, &cert_b3.encode(), Some(&encode_hex(&f_b3)), b3_anchor,
        )?;
        for n in [&node_a, &node_b, &node_c, &node_d] {
            stage_bundle_from_da_to_node(n, &std_bundle.vk_hex, &std_bundle.lf_hex, &proved_b3.proof_hash_hex, &fetched_b3)?;
        }
        let a_b3 = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        assert_eq!(a_b3.vault_by_seq(1).unwrap().nonce, 2);

        // --- B4a: Catastrophic `t = 3` Colluding-Quorum Withholding + L1 Witness-Fallback Rescue! ---
        let payouts_b4a = vec![Slot01Payout { address: acct(&payee_a), property_id: prop(pid), amount: 300 }];
        let b4a_anchor = h_b3 as u32;
        let b4a_pub = b4a_anchor + 1;
        let b4a_dl = b4a_pub + SAD07_WINDOW_BLOCKS;
        let b4a_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(b4a_anchor))?).unwrap();
        let proved_b4a = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad07_b4a", &zk_bundle, &v2_id, 1, b4a_pub, b4a_dl, &b4a_ahash, &payouts_b4a,
        );
        let bundle_b4a = build_complete_inband_bundle(&zk_bundle, &proved_b4a, &payouts_b4a)?;
        // Colluding `{0, 1, 2}` sign `da_cert` WITHOUT storing/serving the blob (`None`!)
        let cert_b4a = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v2_id,
                nonce: 1,
                proof_hash: proved_b4a.proof_hash,
                raw_payout_commitment: proved_b4a.raw_payout_commitment,
                publish_height: b4a_pub,
                deadline_height: b4a_dl,
                anchor_block_hash: b4a_ahash,
                payload_bytes_len: bundle_b4a.encode().len() as u32,
            },
            &[0, 1, 2],
            None,
        )?;
        let f_b4a = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(2),
            nonce: 1,
            proof_hash: proved_b4a.proof_hash,
            payout_commitment: proved_b4a.raw_payout_commitment,
        }
        .encode_frame();
        let (h_b4a, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, "scheme_b_collusion_b4a",
            TLDA_KIND_QUORUM_CERT, &proved_b4a.proof_hash, &cert_b4a.encode(), Some(&encode_hex(&f_b4a)), b4a_anchor,
        )?;

        // Live nodes A, B, C fail closed & stall at `h_b4a - 1` citing colluding signers [0, 1, 2]!
        let a_b4a_stall = node_a.sync()?;
        let b_b4a_stall = node_b.sync()?;
        let c_b4a_stall = node_c.sync()?;
        assert!(a_b4a_stall.is_stalled());
        assert!(b_b4a_stall.is_stalled());
        assert!(c_b4a_stall.is_stalled());
        assert_eq!(a_b4a_stall.tip_height, h_b4a - 1);

        // Watcher opens L1 `"TLCH"` challenge at `h_b4a + 1`... wait: commit tx of rescue uses `h_b4a + 1`,
        // reveal tx of rescue lands at `h_b4a + 2 == h_b4a + challenge_blocks`! Put `"TLCH"` right in the
        // rescue reveal OR in `h_b4a + 1`? Even cleaner: put `"TLCH"` in block `h_b4a + 1`? Wait:
        // `broadcast_and_mine_taproot_envelope_pair` mines 2 blocks (commit at +1, reveal at +2),
        // so putting `"TLCH"` as `op_return_hex` on the rescue reveal tx at `+2` puts BOTH `"TLCH"`
        // AND the `TLDA 0x05` rescue envelope inside `[h_b4a, h_b4a + 2]`!
        let chal_b4a_hex = encode_hex(&encode_da_challenge_opret(&proved_b4a.proof_hash));
        let (h_b4a_rescue, rescue_measured) = broadcast_and_mine_taproot_envelope_pair(
            rpc,
            w,
            &relayer,
            &issuer,
            "scheme_b_l1_witness_fallback_rescue_zk",
            TLDA_KIND_COMPLETE_BUNDLE,
            &proved_b4a.proof_hash,
            &bundle_b4a.encode(),
            Some(&chal_b4a_hex),
            0,
        )?;
        assert_eq!(h_b4a_rescue, h_b4a + DEFAULT_CHALLENGE_BLOCKS);

        let a_b4a_ok = node_a.sync()?;
        let b_b4a_ok = node_b.sync()?;
        let c_b4a_ok = node_c.sync()?;
        assert!(!a_b4a_ok.is_stalled());
        assert_eq!(a_b4a_ok.vault_by_seq(2).unwrap().nonce, 1);
        assert!(a_b4a_ok.slashed_events.is_empty(), "Rescued tx must incur 0 slashing");
        assert_eq!(a_b4a_ok.chain_head_commitment, b_b4a_ok.chain_head_commitment);
        assert_eq!(a_b4a_ok.chain_head_commitment, c_b4a_ok.chain_head_commitment);

        // --- B4b: Permanent Colluding-Quorum Withholding -> Accountable Slashing + Liveness Restored! ---
        let payouts_b4b = vec![Slot01Payout { address: acct(&payee_b), property_id: prop(pid), amount: 250 }];
        let b4b_anchor = h_b4a_rescue as u32;
        let b4b_pub = b4b_anchor + 1;
        let b4b_dl = b4b_pub + SAD07_WINDOW_BLOCKS;
        let b4b_ahash = decode_hex_fixed::<32>(&rpc.getblockhash(u64::from(b4b_anchor))?).unwrap();
        let proved_b4b = run_real_windowed_whir_prove(
            &whir_bin, &work_dir, "sad07_b4b", &zk_bundle, &v2_id, 2, b4b_pub, b4b_dl, &b4b_ahash, &payouts_b4b,
        );
        let bundle_b4b = build_complete_inband_bundle(&zk_bundle, &proved_b4b, &payouts_b4b)?;
        // Colluding `{0, 1, 2}` sign `da_cert` AND permanently withhold!
        let cert_b4b = committee.sign_certificate(
            DaAttestationStatement {
                chain_id: *b"REGT",
                vault_id: v2_id,
                nonce: 2,
                proof_hash: proved_b4b.proof_hash,
                raw_payout_commitment: proved_b4b.raw_payout_commitment,
                publish_height: b4b_pub,
                deadline_height: b4b_dl,
                anchor_block_hash: b4b_ahash,
                payload_bytes_len: bundle_b4b.encode().len() as u32,
            },
            &[0, 1, 2],
            None,
        )?;
        let f_b4b = ZkSettlePayload {
            vault_id: VaultIdRef::SeqId(2),
            nonce: 2,
            proof_hash: proved_b4b.proof_hash,
            payout_commitment: proved_b4b.raw_payout_commitment,
        }
        .encode_frame();
        let (h_b4b, _) = broadcast_and_mine_taproot_envelope_pair(
            rpc, w, &relayer, &issuer, "scheme_b_permanent_collusion_b4b",
            TLDA_KIND_QUORUM_CERT, &proved_b4b.proof_hash, &cert_b4b.encode(), Some(&encode_hex(&f_b4b)), b4b_anchor,
        )?;

        // Live nodes A, B, C stall cleanly at `h_b4b - 1`!
        let a_b4b_stall = node_a.sync()?;
        assert!(a_b4b_stall.is_stalled());
        assert_eq!(a_b4b_stall.tip_height, h_b4b - 1);

        // Watcher broadcasts L1 `"TLCH"` challenge at `h_b4b + 1`; `h_b4b + 2` passes with NO L1 rescue!
        let chal_b4b_hex = encode_hex(&encode_da_challenge_opret(&proved_b4b.proof_hash));
        let tx_chal = create_signed_locked_opreturn_tx_hex(rpc, w, &relayer, &chal_b4b_hex, 0)?;
        let _ = mine_single_tx_block(rpc, w, &issuer, &tx_chal)?;
        // Empty block at `h_b4b + 2` (`= challenge_deadline`) -> challenge expires unrescued!
        rpc.generatetoaddress(w, 1, &issuer)?;

        // Post-slashing liveness check: mine a fresh Vault 3 creation at `h_b4b + 3` proving overlay
        // liveness is 100% restored after deterministic timeout-skip + slashing!
        let vc3 = ZkVaultCreatePayload { property_id: pid, amount: 2_000, slot_id: SLOT01_ID, vk_hash: std_bundle.vk_hash }.encode_frame();
        let _ = mine_single_tx_block(rpc, w, &issuer, &create_signed_locked_opreturn_tx_hex(rpc, w, &issuer, &encode_hex(&vc3), 0)?)?;

        // ADVERSARIAL LATE-REVEAL COLD-SYNC SPLIT ATTACK:
        // Colluders maliciously dump `bundle_b4b` into Cold Node D's off-chain `<sidecar_dir>` AFTER
        // the challenge expired to try to make Cold Node D apply `b4b` instead of slashing!
        stage_bundle_from_da_to_node(&node_d, &zk_bundle.vk_hex, &zk_bundle.lf_hex, &proved_b4b.proof_hash_hex, &bundle_b4b)?;

        // Final sync across ALL FOUR NODES (`A, B, C` + Cold Genesis `Node D`) + fresh `state`!
        let _ = node_a.sync()?;
        let _ = node_b.sync()?;
        let _ = node_c.sync()?;
        let _ = node_d.sync()?;
        let a_st = node_a.state()?;
        let b_st = node_b.state()?;
        let c_st = node_c.state()?;
        let d_st = node_d.state()?;

        let expected_slashed = vec![0u8, 1, 2];
        for s in [&a_st, &b_st, &c_st, &d_st] {
            assert!(!s.is_stalled());
            assert_eq!(s.vault_by_seq(1).unwrap().nonce, 2);
            assert_eq!(s.vault_by_seq(2).unwrap().nonce, 1, "Slashed b4b must NOT settle even on Cold Node D!");
            assert_eq!(s.next_vault_seq_id, 4, "Post-slash Vault 3 must confirm liveness restored!");
            assert_eq!(s.slashed_events.get(&proved_b4b.proof_hash_hex), Some(&expected_slashed));
            assert_eq!(s.member_bonds.get(&0), Some(&0));
            assert_eq!(s.member_bonds.get(&1), Some(&0));
            assert_eq!(s.member_bonds.get(&2), Some(&0));
            assert_eq!(s.member_bonds.get(&3), Some(&50_000));
            assert_eq!(s.member_bonds.get(&4), Some(&50_000));
        }
        assert_eq!(a_st.main_hash, b_st.main_hash);
        assert_eq!(a_st.main_hash, c_st.main_hash);
        assert_eq!(a_st.main_hash, d_st.main_hash);
        assert_eq!(a_st.chain_head_commitment, b_st.chain_head_commitment);
        assert_eq!(a_st.chain_head_commitment, c_st.chain_head_commitment);
        assert_eq!(a_st.chain_head_commitment, d_st.chain_head_commitment);
        assert_eq!(a_st.member_bonds, d_st.member_bonds);

        (
            cert_b1_bytes.len(),
            b1_measured,
            rescue_measured,
            expected_slashed,
            150_000u64,
            a_st.main_hash,
            a_st.chain_head_commitment,
        )
    };

    // Build unified Byte / Fee / Verifiable Inference Receipt scaling matrix!
    let b_pq_vsize = scheme_b_std_measured.total_vsize;
    let workload_comparisons = vec![
        build_workload_comparison_row(
            "Slot 0x01 WHIR Standard (2^12, Keccak+Johnson 128-bit)",
            scheme_a_std_measured.payload_bytes,
            Some(scheme_a_std_measured.total_vsize),
            b_pq_vsize,
            true,
        ),
        build_workload_comparison_row(
            "Slot 0x01 WHIR --zk (2^12, Keccak+Johnson 128-bit)",
            scheme_a_zk_measured.payload_bytes,
            Some(scheme_a_zk_measured.total_vsize),
            b_pq_vsize,
            true,
        ),
        build_workload_comparison_row(
            "Verifiable Inference Receipt: Tiny WHIR Proof-of-Inference (~128 KiB)",
            131_072,
            None,
            b_pq_vsize,
            false,
        ),
        build_workload_comparison_row(
            "Verifiable Inference Receipt: FlashProve Slot 0x02 Batch (2.0 MiB)",
            2_097_152,
            None,
            b_pq_vsize,
            false,
        ),
        build_workload_comparison_row(
            "Verifiable Inference Receipt: FlashProve Slot 0x02 Large Batch (4.0 MiB)",
            4_194_304,
            None,
            b_pq_vsize,
            false,
        ),
    ];

    Ok(Sad07QualificationReport {
        status: "PASS".to_owned(),
        bitcoind_version,
        sad_consensus_status: "simulated_proposed_pending_activation".to_owned(),
        tradelayer_core_pin: "8e179c7c463680baa2ee1cd612de5a43075d2b4b".to_owned(),
        whir_upstream_pin: "933192ec2f24bff41a6fd7712e367e98137c324a".to_owned(),
        tl_whir_slot01_pin: "0a1ac81d42ca8e2a99fe579d6261c60b8025af49".to_owned(),
        baseline_withholding_stalled_indefinitely: true,
        baseline_stalled_tip_height: baseline_stalled_tip,
        baseline_chain_tip_advanced_past_stall: baseline_chain_tip,
        baseline_stalled_reason: baseline_reason,
        scheme_a_missing_witness_attack_zero_stall: true,
        scheme_a_std_measured,
        scheme_a_zk_measured,
        scheme_a_cold_node_d_empty_sidecar_files: scheme_a_cold_empty_files,
        scheme_a_four_nodes_identical_main_hash: true,
        scheme_a_four_nodes_identical_chain_head: true,
        scheme_a_final_main_hash: scheme_a_main_hash,
        scheme_a_final_chain_head: scheme_a_head,
        scheme_b_pq_cert_bytes: scheme_b_cert_bytes,
        scheme_b_std_measured,
        scheme_b_uncertified_0of5_zero_stall: true,
        scheme_b_insufficient_2of5_zero_stall: true,
        scheme_b_minority_2of5_offline_survived: true,
        scheme_b_collusion_stalled_before_rescue: true,
        scheme_b_collusion_rescued_via_l1_fallback_zero_slash: true,
        scheme_b_collusion_rescue_measured: scheme_b_rescue_measured,
        scheme_b_permanent_collusion_slashed_signers: slashed_signers,
        scheme_b_permanent_collusion_total_slashed: total_slashed,
        scheme_b_late_offchain_leak_ignored_by_cold_node_d: true,
        scheme_b_post_slash_liveness_restored: true,
        scheme_b_four_nodes_identical_main_hash: true,
        scheme_b_four_nodes_identical_chain_head: true,
        scheme_b_four_nodes_identical_bonds: true,
        scheme_b_final_main_hash: scheme_b_main_hash,
        scheme_b_final_chain_head: scheme_b_head,
        workload_comparisons,
        sad_fixtures,
    })
}
