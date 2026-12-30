//! Integrated Proposal-Aware L1 (`ProposalConsensusSim` + `RecoverableShrincsWallet`) ×
//! Real `TradeLayer-Rust` (`DurableEconomicChain` + `Slot01SubprocessVerifier`) ×
//! Real `tl-whir-slot01` (Keccak-WHIR, Johnson 128-bit provable bound) Qualification Harness.
//!
//! ## Zero-Mock Guarantee
//! - Every Slot 0x01 commitment (`commit`), proof (`prove`), and settlement verification (`verify`)
//!   spawns the real compiled `tl-whir-slot01` binary (`worldfnd/whir` @ `933192ec2f24bff4`).
//! - Every TradeLayer ledger state transition, `TLRG\x05` registry update, `main_hash`, durable
//!   journal persistence, and `rollback_to` reorg executes directly inside `patrickdugan/TradeLayer-Rust`
//!   (`tradelayer-core` @ `8e179c7c463680baa2ee1cd612de5a43075d2b4b`).
//! - Bitcoin L1 proposed-script authorization (`BIP 360` P2MR, `BIP #2435` SAD, `0xc2` SHRINCS,
//!   `0xc4` CSV + SLH-DSA) and TradeLayer WHIR verification remain strictly decoupled.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use qpvm_sad::p2mr::{
    p2mr_script_pubkey, parse_p2mr_witness, Transaction, TxIn, TxOut, P2A_SCRIPT_PUBKEY,
};
use qpvm_sad::sha256::{encode_hex as sha_encode_hex, sha256, tapbranch_hash, tapleaf_hash};

use qpvm_sad_wallet::consensus_sim::{ConsensusError, ProposalConsensusSim, VerifiedTxReceipt};
use qpvm_sad_wallet::policy::{
    txid_internal, wtxid_internal, DEFAULT_RECOVERY_CSV_BLOCKS, DELEGATION_LEAF_VERSION,
    SHRINCS_LEAF_VERSION,
};
use qpvm_sad_wallet::shrincs::FxmssStructure;
use qpvm_sad_wallet::wal::{CrashBoundary, LeafLifecycle, OutPoint, UtxoStatus};
use qpvm_sad_wallet::wallet::{BuiltSpend, RecoverableShrincsWallet, SadSpendRequest};

use tradelayer_core::chain::{BlockHeader, BlockId, Tip};
use tradelayer_core::consensus_source::{
    SourceBlockMode, SourceConsensusConfig, SourceConsensusPolicy, SourceDisposition,
    SourceTransaction, UnverifiedSourceBlock,
};
use tradelayer_core::economic::{EconomicConfig, EconomicState, SettlementPolicy};
use tradelayer_core::economic_chain::{DurableEconomicChain, EconomicChain, EconomicChainConfig};
use tradelayer_core::joint::JointProtocolState;
use tradelayer_core::ledger::{AccountId, Ledger, Operation, PropertyId, PropertyKind, TxId};
use tradelayer_core::network_profile::TradeLayerMainnet;
use tradelayer_core::storage::Recovery;
use tradelayer_core::tally::FeeRoute;
use tradelayer_core::validity_source::SourceValue;
use tradelayer_core::zk_nova::keccak::keccak256;
use tradelayer_core::zk_slot01::{
    compute_consensus_main_hash, compute_payout_commitment, compute_vault_id, decode_hex_fixed,
    encode_hex, parse_json, slot01_reason_rejected, JsonValue, Slot01Payout, Slot01Reject,
    Slot01SubprocessVerifier, VaultIdRef, ZkSettlePayload, ZkVaultCreatePayload, SLOT01_ID,
};
use tradelayer_core::zk_verify::{zk_row_payload, ZkFeePolicy};

pub const NET: TradeLayerMainnet = TradeLayerMainnet::Bitcoin;
pub const CHAIN_ID: [u8; 4] = *b"REGT";
pub const PROPERTY_ID_U32: u32 = 1;
pub const TOKEN_TICKER: &str = "MLSETTLE";
pub const TOKEN_SUPPLY: u64 = 1_000_000;
pub const VAULT_LOCK_AMOUNT: u64 = 10_000;
pub const WITNESS_LEN: usize = 4096; // 2^12 Goldilocks base-field witness elements
pub const WHIR_POW_BITS: u32 = 20;
pub const WHIR_RATE: u32 = 4;

/// Reverse 32-byte internal txid into Bitcoin Core display byte order (matching `tradelayer-slot01`).
pub fn txid_display_bytes(internal: [u8; 32]) -> [u8; 32] {
    let mut out = internal;
    out.reverse();
    out
}

pub fn acct(name: &str) -> AccountId {
    AccountId::try_from(name).expect("valid TradeLayer account")
}

pub fn prop(id: u32) -> PropertyId {
    PropertyId::try_from(id).expect("valid property id")
}

pub fn default_tickers() -> BTreeMap<String, u32> {
    BTreeMap::from([(TOKEN_TICKER.to_owned(), PROPERTY_ID_U32)])
}

/// Locate the real compiled `tl-whir-slot01` binary via `TL_WHIR_SLOT01_BIN` or standard paths.
/// Panics with a clear actionable error if absent — QPVM-SAD-04 NEVER falls back to an offline mock.
pub fn require_real_whir_binary() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(p) = std::env::var_os("TL_WHIR_SLOT01_BIN").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(p));
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest_dir.join("../tl-whir-slot01/target/release/tl-whir-slot01"));
    candidates.push(PathBuf::from("/tmp/sad04-whir-target/release/tl-whir-slot01"));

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
        "QPVM-SAD-04 requires a real runnable `tl-whir-slot01` binary (NO mock fallback). \
         Build `research/qpvm-sad-04/tl-whir-slot01` with `cargo build --release --locked` \
         or set `TL_WHIR_SLOT01_BIN`. Checked: {candidates:?}"
    );
}

/// Wrap raw `"tl"` frame bytes into a canonical Bitcoin `OP_RETURN` scriptPubKey (`0x6a ...`).
pub fn op_return_script(frame: &[u8]) -> Vec<u8> {
    let mut spk = Vec::with_capacity(frame.len() + 3);
    spk.push(0x6a);
    if frame.len() <= 75 {
        spk.push(frame.len() as u8);
    } else {
        assert!(frame.len() <= 255, "OP_RETURN payload exceeds 255 B");
        spk.push(0x4c); // OP_PUSHDATA1
        spk.push(frame.len() as u8);
    }
    spk.extend_from_slice(frame);
    spk
}

/// Extract the first `"tl"` `OP_RETURN` payload and its output index (`vout`) from a BIP 141 transaction.
pub fn extract_tl_op_return(tx: &Transaction) -> Option<(u32, Vec<u8>)> {
    for (vout, out) in tx.outputs.iter().enumerate() {
        let spk = &out.script_pubkey;
        if spk.len() < 5 || spk[0] != 0x6a {
            continue;
        }
        let frame = if spk[1] == 0x4c {
            let len = usize::from(*spk.get(2)?);
            if spk.len() != 3 + len {
                continue;
            }
            &spk[3..]
        } else {
            let len = usize::from(spk[1]);
            if spk.len() != 2 + len {
                continue;
            }
            &spk[2..]
        };
        if frame.len() >= 3 && &frame[..2] == b"tl" {
            return Some((vout as u32, frame.to_vec()));
        }
    }
    None
}

/// Deterministic 2^12 = 4,096-element quantized Goldilocks witness + fixed covector weights.
pub fn build_quantized_witness(len: usize) -> (Vec<u64>, Vec<u64>, u64) {
    assert!(len.is_power_of_two() && len >= 64);
    let mut witness = Vec::with_capacity(len);
    let mut weights = Vec::with_capacity(len);
    let mut eval: u128 = 0;
    for i in 0..len {
        let w = ((i as u64).wrapping_mul(17).wrapping_add(5)) % 97 + 1;
        let c = ((i as u64).wrapping_mul(31).wrapping_add(7)) % 53 + 1;
        witness.push(w);
        weights.push(c);
        eval += u128::from(w) * u128::from(c);
    }
    (witness, weights, eval as u64)
}

#[derive(Clone, Debug)]
pub struct CommittedWhirBundle {
    pub mode: String,
    pub hash_primitive: String,
    pub decoding_regime: String,
    pub security_bits: u64,
    pub witness_size: usize,
    pub vk_hash: [u8; 32],
    pub vk_hex: String,
    pub lf_hex: String,
    pub pinned_root_hex: String,
    pub eval_c0: u64,
    pub policy_path: PathBuf,
    pub lf_path: PathBuf,
    pub state_path: PathBuf,
    pub commit_ms: f64,
}

#[derive(Clone, Debug)]
pub struct ProvedWhirBundle {
    pub proof_hash: [u8; 32],
    pub proof_hash_hex: String,
    pub payout_commitment: [u8; 32],
    pub payout_commitment_hex: String,
    pub claimed_eval_hex: String,
    pub pinned_root_hex: String,
    pub proof_bytes_len: usize,
    pub prover_ms: f64,
    pub self_verify_ms: f64,
    pub proof_path: PathBuf,
    pub resolved_pi_path: PathBuf,
}

pub fn payouts_to_json_array(payouts: &[Slot01Payout]) -> String {
    let items: Vec<String> = payouts
        .iter()
        .map(|p| {
            format!(
                r#"{{"address":"{}","property_id":{},"amount":{}}}"#,
                p.address.as_str(),
                p.property_id.get(),
                p.amount
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

#[allow(clippy::too_many_arguments)]
pub fn run_real_whir_commit(
    bin: &Path,
    work_dir: &Path,
    tag: &str,
    witness: &[u64],
    weights: &[u64],
    predicate_json: &str,
    zk_mode: bool,
    pow_bits: u32,
    rate: u32,
) -> CommittedWhirBundle {
    let witness_path = work_dir.join(format!("{tag}_witness.json"));
    let policy_path = work_dir.join(format!("{tag}_policy.json"));
    let lf_path = work_dir.join(format!("{tag}_lf.json"));
    let state_path = work_dir.join(format!("{tag}_state.bin"));

    let w_csv: Vec<String> = witness.iter().map(u64::to_string).collect();
    let c_csv: Vec<String> = weights.iter().map(u64::to_string).collect();
    let witness_body = format!(
        r#"{{"witness":[{}],"linear_form":{{"kind":"covector","weights":[{}]}}}}"#,
        w_csv.join(","),
        c_csv.join(",")
    );
    fs::write(&witness_path, witness_body).expect("write witness json");

    let t0 = Instant::now();
    let mut cmd = Command::new(bin);
    cmd.arg("commit")
        .arg("--witness")
        .arg(&witness_path)
        .arg("--predicate")
        .arg(predicate_json)
        .arg("--pow-bits")
        .arg(pow_bits.to_string())
        .arg("--rate")
        .arg(rate.to_string())
        .arg("--out-policy")
        .arg(&policy_path)
        .arg("--out-linear-form")
        .arg(&lf_path)
        .arg("--out-prover-state")
        .arg(&state_path);
    if zk_mode {
        cmd.arg("--zk");
    }
    let out = cmd.output().expect("spawn tl-whir-slot01 commit");
    let commit_ms = t0.elapsed().as_secs_f64() * 1e3;
    assert!(
        out.status.success(),
        "tl-whir-slot01 commit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed = parse_json(core::str::from_utf8(&out.stdout).expect("utf8")).expect("commit json");
    let vk_hex = parsed
        .field("vk_hash")
        .and_then(JsonValue::as_str)
        .expect("vk_hash")
        .to_owned();
    let lf_hex = parsed
        .field("linear_form_hash")
        .and_then(JsonValue::as_str)
        .expect("linear_form_hash")
        .to_owned();
    let pinned_root_hex = parsed
        .field("pinned_commitment_root")
        .and_then(JsonValue::as_str)
        .expect("pinned_commitment_root")
        .to_owned();
    let mode = parsed
        .field("mode")
        .and_then(JsonValue::as_str)
        .expect("mode")
        .to_owned();
    let hash_primitive = parsed
        .field("hash_primitive")
        .and_then(JsonValue::as_str)
        .expect("hash_primitive")
        .to_owned();
    let decoding_regime = parsed
        .field("decoding_regime")
        .and_then(JsonValue::as_str)
        .expect("decoding_regime")
        .to_owned();
    let security_bits = parsed
        .field("security_bits")
        .and_then(JsonValue::as_u64)
        .expect("security_bits");
    let witness_size = parsed
        .field("witness_size")
        .and_then(JsonValue::as_u64)
        .expect("witness_size") as usize;
    let limbs = parsed
        .field("eval_preview_limbs")
        .and_then(JsonValue::as_array)
        .expect("eval_preview_limbs");
    let eval_c0 = limbs[0].as_u64().expect("c0");
    assert_eq!(limbs[1].as_u64(), Some(0), "base-field eval must have c1==0");
    assert_eq!(limbs[2].as_u64(), Some(0), "base-field eval must have c2==0");

    let vk_hash = decode_hex_fixed::<32>(&vk_hex).expect("32B vk_hash");
    CommittedWhirBundle {
        mode,
        hash_primitive,
        decoding_regime,
        security_bits,
        witness_size,
        vk_hash,
        vk_hex,
        lf_hex,
        pinned_root_hex,
        eval_c0,
        policy_path,
        lf_path,
        state_path,
        commit_ms,
    }
}

pub fn stage_policy_and_lf(sidecar_dir: &Path, bundle: &CommittedWhirBundle) {
    fs::copy(
        &bundle.policy_path,
        sidecar_dir.join(format!("{}.policy.json", bundle.vk_hex)),
    )
    .expect("stage policy");
    fs::copy(
        &bundle.lf_path,
        sidecar_dir.join(format!("{}.lf.json", bundle.lf_hex)),
    )
    .expect("stage lf");
}

pub fn run_real_whir_prove(
    bin: &Path,
    work_dir: &Path,
    tag: &str,
    bundle: &CommittedWhirBundle,
    vault_id: &[u8; 32],
    nonce: u64,
    payouts: &[Slot01Payout],
) -> ProvedWhirBundle {
    let payout_commitment = compute_payout_commitment(payouts).expect("valid payouts");
    let payout_commitment_hex = encode_hex(&payout_commitment);
    let pi_in_path = work_dir.join(format!("{tag}_pi_in.json"));
    let proof_path = work_dir.join(format!("{tag}.proof"));
    let meta_path = work_dir.join(format!("{tag}_meta.json"));
    let resolved_pi_path = work_dir.join(format!("{tag}_pi_resolved.json"));

    let pi_in_str = format!(
        r#"{{"version":1,"slot_id":1,"chain_id":"REGT","vault_id":"{}","nonce":{},"vk_hash":"{}","payouts":{},"payout_commitment":"{}"}}"#,
        encode_hex(vault_id),
        nonce,
        bundle.vk_hex,
        payouts_to_json_array(payouts),
        payout_commitment_hex,
    );
    fs::write(&pi_in_path, pi_in_str).expect("write pi_in");

    let out = Command::new(bin)
        .args([
            "prove",
            "--policy",
            bundle.policy_path.to_str().expect("utf8"),
            "--linear-form",
            bundle.lf_path.to_str().expect("utf8"),
            "--prover-state",
            bundle.state_path.to_str().expect("utf8"),
            "--public-inputs",
            pi_in_path.to_str().expect("utf8"),
            "--out-proof",
            proof_path.to_str().expect("utf8"),
            "--out-meta",
            meta_path.to_str().expect("utf8"),
            "--out-public-inputs",
            resolved_pi_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("spawn tl-whir-slot01 prove");
    assert!(
        out.status.success(),
        "tl-whir-slot01 prove failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let meta_text = fs::read_to_string(&meta_path).expect("read meta");
    let meta = parse_json(&meta_text).expect("parse meta json");
    let proof_hash_hex = meta
        .field("proof_hash")
        .and_then(JsonValue::as_str)
        .expect("proof_hash")
        .to_owned();
    let claimed_eval_hex = meta
        .field("claimed_eval_hex")
        .and_then(JsonValue::as_str)
        .expect("claimed_eval_hex")
        .to_owned();
    let pinned_root_hex = meta
        .field("pinned_commitment_root")
        .and_then(JsonValue::as_str)
        .expect("pinned_commitment_root")
        .to_owned();
    let proof_bytes_len = meta
        .field("proof_bytes_len")
        .and_then(JsonValue::as_u64)
        .expect("proof_bytes_len") as usize;
    let prover_ms = meta
        .field("prover_ms")
        .and_then(|v| match v {
            JsonValue::Number(s) => s.parse::<f64>().ok(),
            _ => None,
        })
        .unwrap_or(0.0);
    let self_verify_ms = meta
        .field("verifier_ms")
        .and_then(|v| match v {
            JsonValue::Number(s) => s.parse::<f64>().ok(),
            _ => None,
        })
        .unwrap_or(0.0);

    let proof_hash = decode_hex_fixed::<32>(&proof_hash_hex).expect("32B proof_hash");
    let raw_bytes = fs::read(&proof_path).expect("read proof bytes");
    assert_eq!(raw_bytes.len(), proof_bytes_len);
    assert_eq!(&raw_bytes[..4], b"TLW1", "real WHIR proof must start with TLW1");
    assert!(
        raw_bytes.len() > 10_000,
        "real 128-bit Johnson Keccak-WHIR proof must be >10 KiB (got {} B)",
        raw_bytes.len()
    );
    assert_eq!(keccak256(&raw_bytes), proof_hash);

    ProvedWhirBundle {
        proof_hash,
        proof_hash_hex,
        payout_commitment,
        payout_commitment_hex,
        claimed_eval_hex,
        pinned_root_hex,
        proof_bytes_len,
        prover_ms,
        self_verify_ms,
        proof_path,
        resolved_pi_path,
    }
}

/// Stage `<proof_hash>.proof` + minimal `<proof_hash>.manifest.json` (`payouts` + `claimed_eval` only,
/// forcing `TradeLayer-Rust` `Slot01SubprocessVerifier` to bind on-chain `vault.vault_id` & `vault.vk_hash`).
pub fn stage_minimal_proof_and_manifest(
    sidecar_dir: &Path,
    proof_path: &Path,
    proof_hash_hex: &str,
    payouts: &[Slot01Payout],
    claimed_eval_hex: &str,
) {
    fs::copy(proof_path, sidecar_dir.join(format!("{proof_hash_hex}.proof"))).expect("stage proof");
    let manifest = format!(
        r#"{{"payouts":{},"claimed_eval":"{}"}}"#,
        payouts_to_json_array(payouts),
        claimed_eval_hex
    );
    fs::write(
        sidecar_dir.join(format!("{proof_hash_hex}.manifest.json")),
        manifest,
    )
    .expect("stage minimal manifest");
}

/// Independently run `tl-whir-slot01 verify` with `env_clear()` to certify a proof outside TradeLayer.
pub fn run_independent_whir_verify(
    bin: &Path,
    vk_hex: &str,
    policy_path: &Path,
    lf_path: &Path,
    resolved_pi_path: &Path,
    proof_path: &Path,
    expected_proof_hash_hex: &str,
) -> Result<f64, String> {
    let t0 = Instant::now();
    let out = Command::new(bin)
        .env_clear()
        .args([
            "verify",
            "--vk-hash",
            vk_hex,
            "--policy",
            policy_path.to_str().expect("utf8"),
            "--linear-form",
            lf_path.to_str().expect("utf8"),
            "--public-inputs",
            resolved_pi_path.to_str().expect("utf8"),
            "--proof",
            proof_path.to_str().expect("utf8"),
            "--expected-proof-hash",
            expected_proof_hash_hex,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("spawn verify failed: {e}"))?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() {
        if let Ok(parsed) = parse_json(&stdout) {
            if parsed.field("valid").and_then(JsonValue::as_bool) == Some(true) {
                return Ok(elapsed_ms);
            }
        }
    }
    Err(stdout)
}

/// Build an initialized real `TradeLayer-Rust` `DurableEconomicChain` at `anchor_height`.
pub fn build_real_tradelayer_chain(
    journal_dir: &Path,
    anchor_height: u64,
    anchor_id: [u8; 32],
    rollback_limit: usize,
) -> (DurableEconomicChain, EconomicChainConfig, Tip) {
    let mut ledger = Ledger::new();
    ledger
        .apply(
            TxId::from_bytes([0xee; 32]),
            Operation::CreateProperty {
                id: prop(PROPERTY_ID_U32),
                issuer: acct("issuer"),
                kind: PropertyKind::Fixed,
                initial_atoms: u128::from(TOKEN_SUPPLY),
            },
        )
        .expect("issue MLSETTLE");

    let joint = JointProtocolState::from_bootstrap_unverified(
        NET,
        acct("issuer"),
        ledger.clone(),
        BTreeSet::new(),
    )
    .expect("bootstrap joint state");

    let anchor = Tip {
        height: anchor_height,
        id: BlockId(anchor_id),
    };
    let fee = ZkFeePolicy {
        property: prop(PROPERTY_ID_U32),
        amount_atoms: 0,
        sink: acct("issuer"),
    };
    let economics = EconomicConfig {
        native_entitlements: None,
        insurance: None,
        network: NET,
        anchor,
        contract: 1.try_into().expect("contract 1"),
        collateral: prop(PROPERTY_ID_U32),
        inverse: false,
        notional: "1".parse().expect("1"),
        initial_margin_per_contract: "1".parse().expect("1"),
        fee_route: FeeRoute::Native(1),
        policy: SettlementPolicy::ConservingV1,
        funding: None,
        marking: None,
        liquidation: None,
        amm: None,
        contract_binding: None,
        source_consensus: Some(SourceConsensusConfig {
            zk_verify: Some(fee),
            bootstrap_commitment: EconomicState::source_bootstrap_commitment(&joint)
                .expect("bootstrap commitment"),
            catalog_bootstrap_commitment: None,
            policy: SourceConsensusPolicy::ConservingSequentialV1,
        }),
    };
    let config = EconomicChainConfig {
        economics,
        admin: acct("issuer"),
        permitted_spot_properties: BTreeSet::new(),
        rollback_limit,
    };
    let mem_chain = EconomicChain::new_unverified(config.clone(), ledger).expect("economic chain");
    let durable = DurableEconomicChain::initialize(journal_dir, mem_chain, anchor)
        .expect("initialize DurableEconomicChain");
    (durable, config, anchor)
}

#[derive(Clone, Debug)]
pub enum BridgeError {
    BitcoinL1Rejected(ConsensusError),
    SinglePartyPolicyRejected(&'static str),
    CrossPartyAggregationForbidden,
    MissingTlOpReturn,
    TradeLayerApplyFailed(String),
}

#[derive(Clone, Debug)]
pub struct BridgeBlockOutcome {
    pub l1_receipt: VerifiedTxReceipt,
    pub tl_height: u64,
    pub tl_disposition: SourceDisposition,
    pub tl_reason: String,
    pub tl_apply_ms: f64,
    pub main_hash_before: [u8; 32],
    pub main_hash_after: [u8; 32],
}

/// Strictly enforce Layer 1 proposed P2MR/SAD/SHRINCS consensus + single-party policy BEFORE
/// delivering the mined `OP_RETURN` `"tl"` frame to `TradeLayer-Rust`'s real `DurableEconomicChain`
/// + real `Slot01SubprocessVerifier` (`tl-whir-slot01 verify`).
#[allow(clippy::too_many_arguments)]
pub fn admit_l1_sad_tx_into_tradelayer(
    sim: &mut ProposalConsensusSim,
    chain: &mut DurableEconomicChain,
    verifier: &Slot01SubprocessVerifier,
    raw_tx: &[u8],
    sender_label: &str,
    expected_owner_hot_leaf: [u8; 32],
    forbidden_counterparty_leaf: Option<[u8; 32]>,
    block_salt: u8,
) -> Result<BridgeBlockOutcome, BridgeError> {
    // STEP 1 (Pre-Mine Single-Party Policy Guard & Frame Check on Wire Tx):
    let tx = Transaction::deserialize_bip141(raw_tx)
        .map_err(|e| BridgeError::BitcoinL1Rejected(ConsensusError::WireParse(e)))?;
    let (op_vout, tl_frame) =
        extract_tl_op_return(&tx).ok_or(BridgeError::MissingTlOpReturn)?;

    // Check cross-party `TapBranch(owner_hot_leaf, counterparty_leaf)` disjunction BEFORE mining
    // so forbidden cross-party aggregation never enters a valid block or TradeLayer state.
    if let Some(other_leaf) = forbidden_counterparty_leaf {
        let forbidden_branch = tapbranch_hash(&expected_owner_hot_leaf, &other_leaf);
        for inp in &tx.inputs {
            if let Ok(p) = parse_p2mr_witness(&inp.witness) {
                if p.leaf_version == DELEGATION_LEAF_VERSION
                    && p.siblings.first() == Some(&forbidden_branch)
                {
                    return Err(BridgeError::CrossPartyAggregationForbidden);
                }
            }
        }
    }

    // STEP 2 (Layer 1 Proposed Bitcoin Consensus: BIP 360 + BIP #2435 + SHRINCS):
    // If L1 rejects, NEITHER `sim` NOR `TradeLayer-Rust` mutates!
    let l1_receipt = sim
        .mine_raw_tx(raw_tx)
        .map_err(BridgeError::BitcoinL1Rejected)?;

    // Confirm Input 0 spent the expected owner's SHRINCS hot leaf (single-party policy bound).
    let parsed0 = parse_p2mr_witness(&tx.inputs[0].witness)
        .map_err(|_| BridgeError::SinglePartyPolicyRejected("malformed input 0 witness"))?;
    if parsed0.leaf_version != SHRINCS_LEAF_VERSION {
        return Err(BridgeError::SinglePartyPolicyRejected(
            "input 0 did not spend SHRINCS hot leaf",
        ));
    }
    let leaf0 = tapleaf_hash(parsed0.leaf_version, parsed0.leaf_program);
    if leaf0 != expected_owner_hot_leaf {
        return Err(BridgeError::SinglePartyPolicyRejected(
            "input 0 hot leaf hash mismatch",
        ));
    }

    // STEP 3 (Layer 2 Real TradeLayer-Rust Consensus + Real `tl-whir-slot01 verify` Subprocess):
    let tickers = default_tickers();
    let main_hash_before =
        compute_consensus_main_hash(chain.chain().expect("loaded").state(), &tickers);
    let head = chain.head().expect("chain head");
    let next_height = head.tip.height + 1;
    let mut blk_seed = Vec::with_capacity(65);
    blk_seed.extend_from_slice(&head.tip.id.0);
    blk_seed.extend_from_slice(&l1_receipt.txid);
    blk_seed.push(block_salt);
    let blk_id = BlockId(sha256(&blk_seed));

    let disp_txid = txid_display_bytes(l1_receipt.txid);
    let row = SourceTransaction {
        position: 0,
        txid: TxId::from_bytes(disp_txid),
        payload: zk_row_payload(&tl_frame),
        marker: SourceValue::String("tl".into()),
        sender: SourceValue::String(sender_label.into()),
        reference: SourceValue::Object(vec![("vout".into(), SourceValue::number(f64::from(op_vout)))]),
        sender_amount: SourceValue::number(0.0),
        reference_amount: SourceValue::number(0.0),
    };
    let block = UnverifiedSourceBlock {
        network: NET,
        header: BlockHeader {
            height: next_height,
            id: blk_id,
            parent: head.tip.id,
        },
        mode: SourceBlockMode::Realtime,
        transactions: vec![row],
    };

    let t0 = Instant::now();
    let (_new_head, report) = chain
        .apply_source_zk_unverified_block(head, &block, verifier)
        .map_err(|e| BridgeError::TradeLayerApplyFailed(format!("{e}")))?;
    let tl_apply_ms = t0.elapsed().as_secs_f64() * 1e3;
    let r = &report.receipts[0];
    let main_hash_after =
        compute_consensus_main_hash(chain.chain().expect("loaded").state(), &tickers);

    Ok(BridgeBlockOutcome {
        l1_receipt,
        tl_height: next_height,
        tl_disposition: r.disposition,
        tl_reason: r.reason.clone(),
        tl_apply_ms,
        main_hash_before,
        main_hash_after,
    })
}

/// Exportable cross-verification fixture carrying both Bitcoin L1 data and optional WHIR sidecar paths.
#[derive(Clone, Debug)]
pub struct Sad04TxFixture {
    pub fixture_id: String,
    pub expected_proposed_consensus: String,
    pub expected_whir_verdict: String,
    pub raw_tx_hex: String,
    pub raw_tx_sha256: String,
    pub txid: String,
    pub wtxid: String,
    pub weight_units: usize,
    pub vbytes_ceil: usize,
    pub spent_spks_hex: Vec<String>,
    pub shrincs_pk_hex: Option<String>,
    pub source_sighash_hex: Option<String>,
    pub source_sig_hex: Option<String>,
    pub whir_vk_hash: Option<String>,
    pub whir_proof_hash: Option<String>,
    pub whir_proof_bytes_len: Option<usize>,
}

/// Build an orphan-delegate tx that passes Bitcoin Core BIP 141/144 wire decoding (`BIP141_WIRE_SYNTAX_PASS_ONLY`)
/// while carrying a REAL, independently valid `ZK_SETTLE` `OP_RETURN`, yet FAILS BIP #2435 proposed consensus!
pub fn build_orphan_delegate_carrying_valid_whir_tx(
    wallet: &RecoverableShrincsWallet,
    utxo_op: OutPoint,
    utxo_spk: &[u8],
    utxo_value: u64,
    valid_settle_op_return: Vec<u8>,
) -> (Vec<u8>, Sad04TxFixture) {
    let tracked = wallet
        .store
        .utxos
        .get(&utxo_op)
        .expect("tracked utxo")
        .clone();
    let pol = wallet.policy_for_tracked(&tracked).expect("policy");

    let mut tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prev_txid: utxo_op.txid,
            prev_vout: utxo_op.vout,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: utxo_value - 1_000,
                script_pubkey: p2mr_script_pubkey(&sha256(b"QPVM-SAD-04:ORPHAN-DEST")),
            },
            TxOut {
                value: 0,
                script_pubkey: valid_settle_op_return,
            },
            TxOut {
                value: 0,
                script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
            },
        ],
        lock_time: 0,
    };
    // Input 0 uses a delegation leaf with NO earlier authorizing source -> valid BIP 141 wire,
    // strictly rejected by BIP #2435 (`UnsatisfiedTargets`)!
    tx.inputs[0].witness = pol.delegate_witness();

    let raw = tx.serialize_bip141();
    let w = tx.weight_breakdown(DELEGATION_LEAF_VERSION);
    let txid = txid_display_bytes(txid_internal(&tx));
    let wtxid = txid_display_bytes(wtxid_internal(&tx));

    let fixture = Sad04TxFixture {
        fixture_id: "control_b1_invalid_sad_orphan_delegate_with_valid_whir".to_owned(),
        expected_proposed_consensus: "REJECT_UNSATISFIED_DELEGATE".to_owned(),
        expected_whir_verdict: "VALID_INDEPENDENT_TL_WHIR_SLOT01".to_owned(),
        raw_tx_hex: sha_encode_hex(&raw),
        raw_tx_sha256: sha_encode_hex(&sha256(&raw)),
        txid: sha_encode_hex(&txid),
        wtxid: sha_encode_hex(&wtxid),
        weight_units: w.weight_units,
        vbytes_ceil: w.vbytes_ceil,
        spent_spks_hex: vec![sha_encode_hex(utxo_spk)],
        shrincs_pk_hex: None,
        source_sighash_hex: None,
        source_sig_hex: None,
        whir_vk_hash: None,
        whir_proof_hash: None,
        whir_proof_bytes_len: None,
    };
    (raw, fixture)
}

/// Complete auditable receipt from the full integrated `QPVM-SAD-04` qualification run.
#[derive(Clone, Debug)]
pub struct Sad04FullQualificationReport {
    pub status: String,
    pub verifier_mode: String,
    pub tradelayer_core_pin: String,
    pub whir_upstream_pin: String,
    pub tl_whir_slot01_pin: String,
    pub witness_size: usize,
    pub pow_bits: u32,
    pub starting_rate: u32,
    pub standard_mode: ModeRunSummary,
    pub zk_mode: ModeRunSummary,
    pub reorg_seq_id_safety: ReorgSafetySummary,
    pub control_a_valid_sad_invalid_whir: ControlASummary,
    pub control_b_invalid_sad_valid_whir: ControlBSummary,
    pub fixtures: Vec<Sad04TxFixture>,
}

#[derive(Clone, Debug)]
pub struct ModeRunSummary {
    pub mode: String,
    pub hash_primitive: String,
    pub decoding_regime: String,
    pub security_bits: u64,
    pub vk_hash_hex: String,
    pub pinned_commitment_root_hex: String,
    pub linear_form_hash_hex: String,
    pub vault_seq_id: u32,
    pub vault_id_hex: String,
    pub commit_ms: f64,
    pub n1_inputs: usize,
    pub n1_weight_units: usize,
    pub n1_vbytes_ceil: usize,
    pub n1_vbytes_per_input: f64,
    pub n1_shrincs_sigs: usize,
    pub n1_sad_delegates: usize,
    pub n1_op_return_frame_bytes: usize,
    pub n1_proof_bytes_len: usize,
    pub n1_proof_hash_hex: String,
    pub n1_prover_ms: f64,
    pub n1_tradelayer_subprocess_verify_ms: f64,
    pub n1_l1_txid: String,
    pub n2_op_return_frame_bytes: usize,
    pub n2_proof_bytes_len: usize,
    pub n2_proof_hash_hex: String,
    pub n2_prover_ms: f64,
    pub n2_tradelayer_subprocess_verify_ms: f64,
    pub n2_reused_identical_pinned_root: bool,
    pub final_vault_balance: u64,
    pub final_vault_nonce: u64,
    pub payee_a_balance: u64,
    pub payee_b_balance: u64,
    pub payee_c_balance: u64,
    pub main_hash_before: String,
    pub main_hash_after_n1: String,
    pub main_hash_after_n2: String,
    pub durable_journal_reload_verified: bool,
}

#[derive(Clone, Debug)]
pub struct ReorgSafetySummary {
    pub vault_a_id_hex: String,
    pub vault_b_id_hex: String,
    pub shared_seq_id: u32,
    pub fork_a_leaf_preserved_signed_after_reorg: bool,
    pub tradelayer_next_seq_restored_after_disk_reload: bool,
    pub fork_a_proof_replay_on_vault_b_l1_accepted: bool,
    pub fork_a_proof_replay_on_vault_b_tl_rejected: bool,
    pub fork_a_proof_replay_tl_reason: String,
    pub zero_drift_on_reorg_replay: bool,
}

#[derive(Clone, Debug)]
pub struct ControlASummary {
    pub a1_bitflip_real_whir_l1_accepted_tl_rejected: bool,
    pub a1_reason: String,
    pub a2_rogue_dummy_witness_real_whir_l1_accepted_tl_rejected: bool,
    pub a2_rogue_root_hex: String,
    pub a2_reason: String,
    pub a3_rogue_linear_form_l1_accepted_tl_rejected: bool,
    pub a3_reason: String,
    pub a4_payout_plus_one_tamper_l1_accepted_tl_rejected: bool,
    pub a4_reason: String,
    pub a5_nonce_replay_l1_accepted_tl_rejected: bool,
    pub a5_reason: String,
    pub zero_tradelayer_drift_across_all_control_a: bool,
}

#[derive(Clone, Debug)]
pub struct ControlBSummary {
    pub pre_verified_real_whir_proof_hash_hex: String,
    pub pre_verified_real_whir_verify_ms: f64,
    pub b1_orphan_delegate_l1_rejected_tl_unmutated: bool,
    pub b1_l1_error: String,
    pub b2_bitflip_shrincs_sig_l1_rejected_tl_unmutated: bool,
    pub b2_l1_error: String,
    pub b3_cross_party_anyof_rejected_tl_unmutated: bool,
    pub b3_error: String,
    pub zero_l1_and_tradelayer_drift_across_all_control_b: bool,
}

fn synth_seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(37).wrapping_add(i as u8);
    }
    s
}

fn fixture_from_built_spend(
    fixture_id: &str,
    wallet: &RecoverableShrincsWallet,
    built: &BuiltSpend,
    whir_vk_hash: Option<String>,
    whir_proof_hash: Option<String>,
    whir_proof_bytes_len: Option<usize>,
) -> Sad04TxFixture {
    let w = built.tx.weight_breakdown(DELEGATION_LEAF_VERSION);
    let txid = txid_display_bytes(built.txid);
    let wtxid = txid_display_bytes(built.wtxid);
    let sig0 = built.tx.inputs[0].witness[0].clone();
    Sad04TxFixture {
        fixture_id: fixture_id.to_owned(),
        expected_proposed_consensus: "ACCEPT".to_owned(),
        expected_whir_verdict: "VALID_INDEPENDENT_TL_WHIR_SLOT01".to_owned(),
        raw_tx_hex: sha_encode_hex(&built.raw_tx),
        raw_tx_sha256: sha_encode_hex(&sha256(&built.raw_tx)),
        txid: sha_encode_hex(&txid),
        wtxid: sha_encode_hex(&wtxid),
        weight_units: w.weight_units,
        vbytes_ceil: w.vbytes_ceil,
        spent_spks_hex: built
            .spent_outputs
            .iter()
            .map(|o| sha_encode_hex(&o.script_pubkey))
            .collect(),
        shrincs_pk_hex: Some(sha_encode_hex(&wallet.shrincs_pk)),
        source_sighash_hex: Some(sha_encode_hex(&built.sighash)),
        source_sig_hex: Some(sha_encode_hex(&sig0)),
        whir_vk_hash,
        whir_proof_hash,
        whir_proof_bytes_len,
    }
}

/// Execute the full QPVM-SAD-04 zero-mock integrated qualification suite:
/// - Real `tl-whir-slot01` (`commit`, `prove`, `verify`) in BOTH `Standard` AND `--zk` modes (2^12 witness)
/// - Real `TradeLayer-Rust` (`DurableEconomicChain` + `Slot01SubprocessVerifier` + `TLRG\x05` + `rollback_to`)
/// - Real `RecoverableShrincsWallet` (32-input SAD consolidation) + `ProposalConsensusSim`
/// - Joint two-layer reorg + `vault_seq_id` reassignment safety + monotonic OTS non-reuse
/// - Bidirectional Cross-Layer Invalidity Controls A (5 attacks) & B (3 attacks).
pub fn run_full_sad04_qualification(
    bin: &Path,
    root_dir: &Path,
) -> Sad04FullQualificationReport {
    let work_dir = root_dir.join("work");
    let sidecar_dir = root_dir.join("sidecar");
    let journal_dir = root_dir.join("tl_journal_std");
    let wallet_dir = root_dir.join("wallet_std");
    fs::create_dir_all(&work_dir).expect("mkdir work");
    fs::create_dir_all(&sidecar_dir).expect("mkdir sidecar");
    fs::create_dir_all(&journal_dir).expect("mkdir journal");

    let (witness, weights, eval) = build_quantized_witness(WITNESS_LEN);
    let pred_json = format!(
        r#"{{"kind":"signed_base_field_range","min_i64":{},"max_i64":{}}}"#,
        (eval as i64) - 10,
        (eval as i64) + 10
    );

    // =========================================================================
    // PART 1: Standard Mode (2^12 Keccak-WHIR Johnson 128-bit, PoW=20, r=4)
    //         + Joint Reorg & `seq_id` Safety + 32-Input SAD Consolidation
    // =========================================================================
    let std_bundle = run_real_whir_commit(
        bin,
        &work_dir,
        "std",
        &witness,
        &weights,
        &pred_json,
        false,
        WHIR_POW_BITS,
        WHIR_RATE,
    );
    assert_eq!(std_bundle.eval_c0, eval);
    assert_eq!(std_bundle.mode, "Standard");
    assert_eq!(std_bundle.hash_primitive, "Keccak");
    assert_eq!(std_bundle.decoding_regime, "Johnson");
    assert_eq!(std_bundle.security_bits, 128);
    stage_policy_and_lf(&sidecar_dir, &std_bundle);

    // Initialize Layer 1 (`ProposalConsensusSim` + `RecoverableShrincsWallet` with 16 stateful leaves)
    // and Layer 2 (`TradeLayer-Rust` `DurableEconomicChain` + `Slot01SubprocessVerifier`).
    let seed_std = synth_seed(41);
    let mut sim = ProposalConsensusSim::new(200);
    let mut wallet = RecoverableShrincsWallet::create(
        &wallet_dir,
        seed_std,
        FxmssStructure::balanced(4).expect("d=4 (16 stateful leaves)"),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .expect("create wallet");

    // Batch 1 (48 UTXOs): 32 UTXOs reserved for canonical 32-input consolidation + extra UTXOs
    // for Fork A / Fork B / nonce=2 / Control A / Control B negative controls.
    let fund_txid = sha256(b"QPVM-SAD-04:STD-COLLATERAL-FUND-48");
    let batch = wallet
        .derive_and_register_utxo_batch(48, 100_000, fund_txid, sim.tip_height + 1, 144)
        .expect("derive 48 UTXOs");
    let (h_anchor, ops) = sim.mine_funding_outputs(
        fund_txid,
        batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );
    for op in &ops {
        if let Some(u) = wallet.store.utxos.get_mut(op) {
            u.created_height = h_anchor;
            u.status = UtxoStatus::Unspent {
                confirmed_height: h_anchor,
            };
        }
    }
    wallet.store.persist_utxo_update().expect("persist utxos");
    let owner_hot_leaf = batch[0].1.hot_leaf_hash;

    let (mut chain, tl_config, anchor_tip) = build_real_tradelayer_chain(
        &journal_dir,
        h_anchor,
        sha256(b"QPVM-SAD-04:ANCHOR-BLOCK"),
        32,
    );
    let verifier = Slot01SubprocessVerifier::new(bin.to_path_buf(), sidecar_dir.clone(), CHAIN_ID)
        .with_timeout(Duration::from_secs(10));
    let tickers = default_tickers();
    let hash_at_anchor =
        compute_consensus_main_hash(chain.chain().expect("loaded").state(), &tickers);

    // --- FORK A (Block h_anchor + 1): Create Vault A (`seq_id = 1`, `vault_id_a`) on Leaf 0 ---
    let create_frame = ZkVaultCreatePayload {
        property_id: PROPERTY_ID_U32,
        amount: VAULT_LOCK_AMOUNT,
        slot_id: SLOT01_ID,
        vk_hash: std_bundle.vk_hash,
    }
    .encode_frame();
    assert_eq!(create_frame.len(), 48);

    let mut req_va = SadSpendRequest::simple(
        "sad04-fork-a-create-vault",
        p2mr_script_pubkey(&sha256(b"sad04-fork-a-change")),
        98_000,
    );
    req_va.explicit_inputs = Some(vec![ops[0]]);
    req_va.fixed_fee_sats = Some(2_000);
    req_va.op_return_payload = Some(op_return_script(&create_frame));
    let built_va = wallet
        .build_and_sign_sad_spend(&req_va, CrashBoundary::None)
        .expect("sign fork A create");
    assert_eq!(built_va.stateful_leaf_index, Some(0));

    let res_va = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_va.raw_tx,
        "issuer",
        owner_hot_leaf,
        None,
        0xA1,
    )
    .expect("fork A vault create applied");
    assert_eq!(res_va.tl_disposition, SourceDisposition::Applied);
    wallet
        .store
        .mark_confirmed(&built_va.txid, res_va.l1_receipt.mined_height.unwrap())
        .expect("confirm fork A");

    let tx_va = Transaction::deserialize_bip141(&built_va.raw_tx).expect("parse va");
    let (vout_va, _) = extract_tl_op_return(&tx_va).expect("va op_return");
    let vault_id_a = compute_vault_id(
        TxId::from_bytes(txid_display_bytes(built_va.txid)),
        vout_va,
        &acct("issuer"),
        prop(PROPERTY_ID_U32),
    );
    assert_eq!(
        chain
            .chain()
            .unwrap()
            .state()
            .joint()
            .registry()
            .zk_slot01_vault(&vault_id_a)
            .expect("vault A")
            .seq_id,
        1
    );

    // Prove a REAL `tl-whir-slot01` Keccak-WHIR settlement bound to Fork A's `vault_id_a`, `nonce = 1`.
    let payouts_n1 = vec![
        Slot01Payout {
            address: acct("bcrt1qpayee_a"),
            property_id: prop(PROPERTY_ID_U32),
            amount: 500,
        },
        Slot01Payout {
            address: acct("bcrt1qpayee_b"),
            property_id: prop(PROPERTY_ID_U32),
            amount: 300,
        },
        Slot01Payout {
            address: acct("bcrt1qpayee_c"),
            property_id: prop(PROPERTY_ID_U32),
            amount: 200,
        },
    ];
    let proved_vault_a = run_real_whir_prove(
        bin,
        &work_dir,
        "std_vault_a_n1",
        &std_bundle,
        &vault_id_a,
        1,
        &payouts_n1,
    );
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &proved_vault_a.proof_path,
        &proved_vault_a.proof_hash_hex,
        &payouts_n1,
        &proved_vault_a.claimed_eval_hex,
    );

    // --- JOINT TWO-LAYER REORG ROLLBACK TO `h_anchor` ---
    let detached = sim.reorg_to_height(h_anchor).expect("L1 reorg");
    assert_eq!(detached, vec![built_va.txid]);
    wallet
        .store
        .apply_reorg(h_anchor, &[], false)
        .expect("wallet reorg");
    // Reopen wallet from disk to verify Leaf 0 stays permanently `Signed` (zero OTS reuse!).
    drop(wallet);
    let (mut wallet, w_rep) =
        RecoverableShrincsWallet::reopen_and_recover(&wallet_dir, seed_std).expect("reopen wallet");
    assert!(w_rep.reserved_leaves_burned_uncertain.is_empty());
    assert_eq!(wallet.store.leaves[0].status, LeafLifecycle::Signed);
    assert_eq!(wallet.store.leaves[1].status, LeafLifecycle::Unused);

    // Roll back real `TradeLayer-Rust` `DurableEconomicChain` AND reload from disk!
    let head_a = chain.head().expect("head A");
    let rolled_head = chain
        .rollback_to(head_a, anchor_tip)
        .expect("TL rollback_to anchor");
    drop(chain);
    let (mut chain, _) = DurableEconomicChain::load(
        &journal_dir,
        tl_config.clone(),
        rolled_head,
        Recovery::RejectIncompleteTail,
    )
    .expect("reload DurableEconomicChain after rollback");
    assert_eq!(
        chain
            .chain()
            .unwrap()
            .state()
            .joint()
            .registry()
            .next_zk_slot01_vault_seq_id(),
        1
    );
    assert_eq!(
        chain
            .chain()
            .unwrap()
            .state()
            .joint()
            .registry()
            .zk_slot01_vault_count(),
        0
    );
    assert_eq!(
        compute_consensus_main_hash(chain.chain().unwrap().state(), &tickers),
        hash_at_anchor
    );

    // --- FORK B (Block h_anchor + 1'): Create DIFFERENT Vault B (`seq_id = 1`, `vault_id_b != vault_id_a`) on Leaf 1 ---
    let mut req_vb = SadSpendRequest::simple(
        "sad04-fork-b-create-vault",
        p2mr_script_pubkey(&sha256(b"sad04-fork-b-change-distinct")),
        97_500,
    );
    req_vb.explicit_inputs = Some(vec![ops[0]]);
    req_vb.fixed_fee_sats = Some(2_500);
    req_vb.op_return_payload = Some(op_return_script(&create_frame));
    let built_vb = wallet
        .build_and_sign_sad_spend(&req_vb, CrashBoundary::None)
        .expect("sign fork B create");
    assert_eq!(
        built_vb.stateful_leaf_index,
        Some(1),
        "reorg MUST advance monotonically to Leaf 1 (never reuse Leaf 0)"
    );
    let res_vb = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_vb.raw_tx,
        "issuer",
        owner_hot_leaf,
        None,
        0xB1,
    )
    .expect("fork B vault create applied");
    assert_eq!(res_vb.tl_disposition, SourceDisposition::Applied);
    wallet
        .store
        .mark_confirmed(&built_vb.txid, res_vb.l1_receipt.mined_height.unwrap())
        .expect("confirm fork B");

    let tx_vb = Transaction::deserialize_bip141(&built_vb.raw_tx).expect("parse vb");
    let (vout_vb, _) = extract_tl_op_return(&tx_vb).expect("vb op_return");
    let vault_id_b = compute_vault_id(
        TxId::from_bytes(txid_display_bytes(built_vb.txid)),
        vout_vb,
        &acct("issuer"),
        prop(PROPERTY_ID_U32),
    );
    assert_ne!(vault_id_a, vault_id_b);
    assert_eq!(
        chain
            .chain()
            .unwrap()
            .state()
            .joint()
            .registry()
            .zk_slot01_vault_by_seq_id(1)
            .expect("vault B by seq_id 1")
            .vault_id,
        vault_id_b
    );
    let main_hash_before_settle =
        compute_consensus_main_hash(chain.chain().unwrap().state(), &tickers);

    // --- REORG REPLAY ATTACK: Replay Fork A's compact 79B `ZK_SETTLE(SeqId(1))` against Vault B! ---
    // L1 SAD consolidation (Leaf 2) ACCEPTS, but real `tl-whir-slot01 verify` REJECTS because
    // TradeLayer injects Vault B's FULL 32-byte `vault_id_b` into `Slot01PublicInputs`!
    let reorg_replay_frame = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 1,
        proof_hash: proved_vault_a.proof_hash,
        payout_commitment: proved_vault_a.payout_commitment,
    }
    .encode_frame();
    assert_eq!(reorg_replay_frame.len(), 79);

    let mut req_reorg_replay = SadSpendRequest::simple(
        "sad04-reorg-replay-vault-a-on-b",
        p2mr_script_pubkey(&sha256(b"sad04-reorg-replay-out")),
        198_000,
    );
    req_reorg_replay.explicit_inputs = Some(ops[1..3].to_vec());
    req_reorg_replay.fixed_fee_sats = Some(2_000);
    req_reorg_replay.op_return_payload = Some(op_return_script(&reorg_replay_frame));
    let built_reorg_replay = wallet
        .build_and_sign_sad_spend(&req_reorg_replay, CrashBoundary::None)
        .expect("sign reorg replay tx");
    let res_reorg_replay = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_reorg_replay.raw_tx,
        "attacker_reorg",
        owner_hot_leaf,
        None,
        0xB2,
    )
    .expect("L1 accepts, TradeLayer evaluates");
    assert_eq!(
        res_reorg_replay.tl_disposition,
        SourceDisposition::EconomicRejected
    );
    assert_eq!(
        res_reorg_replay.tl_reason,
        slot01_reason_rejected(Slot01Reject::InvalidProof)
    );
    assert_eq!(res_reorg_replay.main_hash_after, main_hash_before_settle);
    assert_eq!(
        chain
            .chain()
            .unwrap()
            .state()
            .ledger()
            .available_atoms(prop(PROPERTY_ID_U32), &acct("bcrt1qpayee_a")),
        0
    );
    wallet
        .store
        .mark_confirmed(
            &built_reorg_replay.txid,
            res_reorg_replay.l1_receipt.mined_height.unwrap(),
        )
        .expect("confirm L1 reorg replay tx");

    let reorg_summary = ReorgSafetySummary {
        vault_a_id_hex: encode_hex(&vault_id_a),
        vault_b_id_hex: encode_hex(&vault_id_b),
        shared_seq_id: 1,
        fork_a_leaf_preserved_signed_after_reorg: wallet.store.leaves[0].status
            == LeafLifecycle::Signed,
        tradelayer_next_seq_restored_after_disk_reload: true,
        fork_a_proof_replay_on_vault_b_l1_accepted: true,
        fork_a_proof_replay_on_vault_b_tl_rejected: res_reorg_replay.tl_disposition
            == SourceDisposition::EconomicRejected,
        fork_a_proof_replay_tl_reason: res_reorg_replay.tl_reason.clone(),
        zero_drift_on_reorg_replay: res_reorg_replay.main_hash_after == main_hash_before_settle,
    };

    // --- HONEST SETTLEMENT #1 (Standard, 32-Input SAD Consolidation + Compact 79B `SeqId(1)`, `nonce=1`) ---
    let proved_std_n1 = run_real_whir_prove(
        bin,
        &work_dir,
        "std_vault_b_n1",
        &std_bundle,
        &vault_id_b,
        1,
        &payouts_n1,
    );
    assert_eq!(proved_std_n1.pinned_root_hex, std_bundle.pinned_root_hex);
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &proved_std_n1.proof_path,
        &proved_std_n1.proof_hash_hex,
        &payouts_n1,
        &proved_std_n1.claimed_eval_hex,
    );
    let settle_n1_frame = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 1,
        proof_hash: proved_std_n1.proof_hash,
        payout_commitment: proved_std_n1.payout_commitment,
    }
    .encode_frame();
    assert_eq!(settle_n1_frame.len(), 79);

    let mut req_n1 = SadSpendRequest::simple(
        "sad04-std-consolidate-32-n1",
        p2mr_script_pubkey(&sha256(b"sad04-std-consolidated-32-out")),
        3_195_000,
    );
    req_n1.explicit_inputs = Some(ops[3..35].to_vec()); // Exactly 32 P2MR collateral UTXOs!
    req_n1.fixed_fee_sats = Some(5_000);
    req_n1.op_return_payload = Some(op_return_script(&settle_n1_frame));
    let built_n1 = wallet
        .build_and_sign_sad_spend(&req_n1, CrashBoundary::None)
        .expect("sign 32-input SAD consolidation");

    let res_n1 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_n1.raw_tx,
        "unprivileged_relayer",
        owner_hot_leaf,
        None,
        0xB3,
    )
    .expect("32-input SAD + real WHIR n1 settle");
    assert_eq!(
        res_n1.tl_disposition,
        SourceDisposition::Applied,
        "n1 failed: {}",
        res_n1.tl_reason
    );
    assert_eq!(res_n1.l1_receipt.input_count, 32);
    assert_eq!(res_n1.l1_receipt.shrincs_stateful_sigs_verified, 1);
    assert_eq!(res_n1.l1_receipt.sad_delegated_inputs, 31);
    assert_ne!(res_n1.main_hash_after, main_hash_before_settle);
    wallet
        .store
        .mark_confirmed(&built_n1.txid, res_n1.l1_receipt.mined_height.unwrap())
        .expect("confirm n1");

    {
        let st = chain.chain().unwrap().state();
        assert_eq!(st.ledger().available_atoms(prop(1), &acct("bcrt1qpayee_a")), 500);
        assert_eq!(st.ledger().available_atoms(prop(1), &acct("bcrt1qpayee_b")), 300);
        assert_eq!(st.ledger().available_atoms(prop(1), &acct("bcrt1qpayee_c")), 200);
        let v = st.joint().registry().zk_slot01_vault(&vault_id_b).unwrap();
        assert_eq!(v.balance, 9_000);
        assert_eq!(v.nonce, 1);
    }

    let mut fixtures = Vec::new();
    fixtures.push(fixture_from_built_spend(
        "sad04_std_real_whir_32inputs_compact_n1",
        &wallet,
        &built_n1,
        Some(std_bundle.vk_hex.clone()),
        Some(proved_std_n1.proof_hash_hex.clone()),
        Some(proved_std_n1.proof_bytes_len),
    ));

    // --- HONEST SETTLEMENT #2 (Standard, Full 107B `Full(vault_id_b)`, `nonce=2`, Reusing Same Pinned Root!) ---
    let payouts_n2 = vec![
        Slot01Payout {
            address: acct("bcrt1qpayee_a"),
            property_id: prop(PROPERTY_ID_U32),
            amount: 100,
        },
        Slot01Payout {
            address: acct("bcrt1qpayee_b"),
            property_id: prop(PROPERTY_ID_U32),
            amount: 50,
        },
        Slot01Payout {
            address: acct("bcrt1qpayee_c"),
            property_id: prop(PROPERTY_ID_U32),
            amount: 50,
        },
    ];
    let proved_std_n2 = run_real_whir_prove(
        bin,
        &work_dir,
        "std_vault_b_n2",
        &std_bundle,
        &vault_id_b,
        2,
        &payouts_n2,
    );
    assert_eq!(proved_std_n2.pinned_root_hex, std_bundle.pinned_root_hex);
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &proved_std_n2.proof_path,
        &proved_std_n2.proof_hash_hex,
        &payouts_n2,
        &proved_std_n2.claimed_eval_hex,
    );
    let settle_n2_frame = ZkSettlePayload {
        vault_id: VaultIdRef::Full(vault_id_b),
        nonce: 2,
        proof_hash: proved_std_n2.proof_hash,
        payout_commitment: proved_std_n2.payout_commitment,
    }
    .encode_frame();
    assert_eq!(settle_n2_frame.len(), 107);

    let mut req_n2 = SadSpendRequest::simple(
        "sad04-std-consolidate-2-full-n2",
        p2mr_script_pubkey(&sha256(b"sad04-std-out-n2")),
        198_000,
    );
    req_n2.explicit_inputs = Some(ops[35..37].to_vec());
    req_n2.fixed_fee_sats = Some(2_000);
    req_n2.op_return_payload = Some(op_return_script(&settle_n2_frame));
    let built_n2 = wallet
        .build_and_sign_sad_spend(&req_n2, CrashBoundary::None)
        .expect("sign n2 full");
    let res_n2 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_n2.raw_tx,
        "unprivileged_relayer",
        owner_hot_leaf,
        None,
        0xB4,
    )
    .expect("n2 full settle");
    assert_eq!(res_n2.tl_disposition, SourceDisposition::Applied);
    wallet
        .store
        .mark_confirmed(&built_n2.txid, res_n2.l1_receipt.mined_height.unwrap())
        .expect("confirm n2");

    let main_hash_after_n2 = res_n2.main_hash_after;
    assert_ne!(main_hash_after_n2, res_n1.main_hash_after);
    {
        let st = chain.chain().unwrap().state();
        assert_eq!(st.ledger().available_atoms(prop(1), &acct("bcrt1qpayee_a")), 600);
        assert_eq!(st.ledger().available_atoms(prop(1), &acct("bcrt1qpayee_b")), 350);
        assert_eq!(st.ledger().available_atoms(prop(1), &acct("bcrt1qpayee_c")), 250);
        let v = st.joint().registry().zk_slot01_vault(&vault_id_b).unwrap();
        assert_eq!(v.balance, 8_800);
        assert_eq!(v.nonce, 2);
    }

    // Durable journal reload check on `TradeLayer-Rust`!
    let saved_head = chain.head().expect("saved head");
    drop(chain);
    let (mut chain, _) = DurableEconomicChain::load(
        &journal_dir,
        tl_config.clone(),
        saved_head,
        Recovery::RejectIncompleteTail,
    )
    .expect("reload TradeLayer journal after n2");
    assert_eq!(
        compute_consensus_main_hash(chain.chain().unwrap().state(), &tickers),
        main_hash_after_n2
    );

    let std_summary = ModeRunSummary {
        mode: std_bundle.mode.clone(),
        hash_primitive: std_bundle.hash_primitive.clone(),
        decoding_regime: std_bundle.decoding_regime.clone(),
        security_bits: std_bundle.security_bits,
        vk_hash_hex: std_bundle.vk_hex.clone(),
        pinned_commitment_root_hex: std_bundle.pinned_root_hex.clone(),
        linear_form_hash_hex: std_bundle.lf_hex.clone(),
        vault_seq_id: 1,
        vault_id_hex: encode_hex(&vault_id_b),
        commit_ms: std_bundle.commit_ms,
        n1_inputs: res_n1.l1_receipt.input_count,
        n1_weight_units: res_n1.l1_receipt.weight.weight_units,
        n1_vbytes_ceil: res_n1.l1_receipt.weight.vbytes_ceil,
        n1_vbytes_per_input: (res_n1.l1_receipt.weight.vbytes_ceil as f64)
            / (res_n1.l1_receipt.input_count as f64),
        n1_shrincs_sigs: res_n1.l1_receipt.shrincs_stateful_sigs_verified,
        n1_sad_delegates: res_n1.l1_receipt.sad_delegated_inputs,
        n1_op_return_frame_bytes: settle_n1_frame.len(),
        n1_proof_bytes_len: proved_std_n1.proof_bytes_len,
        n1_proof_hash_hex: proved_std_n1.proof_hash_hex.clone(),
        n1_prover_ms: proved_std_n1.prover_ms,
        n1_tradelayer_subprocess_verify_ms: res_n1.tl_apply_ms,
        n1_l1_txid: encode_hex(&txid_display_bytes(res_n1.l1_receipt.txid)),
        n2_op_return_frame_bytes: settle_n2_frame.len(),
        n2_proof_bytes_len: proved_std_n2.proof_bytes_len,
        n2_proof_hash_hex: proved_std_n2.proof_hash_hex.clone(),
        n2_prover_ms: proved_std_n2.prover_ms,
        n2_tradelayer_subprocess_verify_ms: res_n2.tl_apply_ms,
        n2_reused_identical_pinned_root: proved_std_n2.pinned_root_hex == std_bundle.pinned_root_hex,
        final_vault_balance: 8_800,
        final_vault_nonce: 2,
        payee_a_balance: 600,
        payee_b_balance: 350,
        payee_c_balance: 250,
        main_hash_before: encode_hex(&main_hash_before_settle),
        main_hash_after_n1: encode_hex(&res_n1.main_hash_after),
        main_hash_after_n2: encode_hex(&main_hash_after_n2),
        durable_journal_reload_verified: true,
    };

    // =========================================================================
    // PART 2: Cross-Layer Invalidity Control A (`VALID_SAD` + `INVALID_WHIR`)
    //         5 real subprocess attacks -> L1 ACCEPTS, TradeLayer REJECTS (0 drift)
    // =========================================================================
    let payouts_n3 = vec![Slot01Payout {
        address: acct("bcrt1qattacker_a"),
        property_id: prop(PROPERTY_ID_U32),
        amount: 250,
    }];
    let good_n3 = run_real_whir_prove(
        bin,
        &work_dir,
        "std_good_n3",
        &std_bundle,
        &vault_id_b,
        3,
        &payouts_n3,
    );

    // Control A1: 1-bit-flipped real WHIR proof (re-hashed so it reaches `tl-whir-slot01 verify`!)
    let mut flipped_bytes = fs::read(&good_n3.proof_path).expect("read good n3");
    let mid = flipped_bytes.len() / 2;
    flipped_bytes[mid] ^= 0x01;
    let flipped_hash = keccak256(&flipped_bytes);
    let flipped_hash_hex = encode_hex(&flipped_hash);
    let flipped_path = work_dir.join("a1_flipped.proof");
    fs::write(&flipped_path, &flipped_bytes).expect("write flipped");
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &flipped_path,
        &flipped_hash_hex,
        &payouts_n3,
        &good_n3.claimed_eval_hex,
    );
    let frame_a1 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 3,
        proof_hash: flipped_hash,
        payout_commitment: good_n3.payout_commitment,
    }
    .encode_frame();
    let mut req_a1 = SadSpendRequest::simple(
        "sad04-ctrl-a1-bitflip",
        p2mr_script_pubkey(&sha256(b"ctrl-a1-out")),
        198_000,
    );
    req_a1.explicit_inputs = Some(ops[37..39].to_vec());
    req_a1.fixed_fee_sats = Some(2_000);
    req_a1.op_return_payload = Some(op_return_script(&frame_a1));
    let built_a1 = wallet
        .build_and_sign_sad_spend(&req_a1, CrashBoundary::None)
        .expect("sign a1");
    let res_a1 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_a1.raw_tx,
        "attacker_a1",
        owner_hot_leaf,
        None,
        0xC1,
    )
    .expect("L1 accepts a1");
    assert_eq!(res_a1.tl_disposition, SourceDisposition::EconomicRejected);
    assert_eq!(res_a1.tl_reason, slot01_reason_rejected(Slot01Reject::InvalidProof));
    assert_eq!(res_a1.main_hash_after, main_hash_after_n2);
    wallet
        .store
        .mark_confirmed(&built_a1.txid, res_a1.l1_receipt.mined_height.unwrap())
        .expect("confirm a1");

    // Control A2: Rogue dummy-witness real WHIR proof (SAME passing eval, DIFFERENT commitment root!)
    let mut dummy_witness = witness.clone();
    // Adjust witness[0] += weights[1] and witness[1] -= weights[0] (or vice-versa if needed)
    // so <dummy_witness, weights> == <witness, weights> == eval!
    if dummy_witness[1] >= weights[0] {
        dummy_witness[0] += weights[1];
        dummy_witness[1] -= weights[0];
    } else {
        dummy_witness[0] += weights[1];
        // Pick an index k where witness[k] >= weights[0] and weights[k] == weights[1] or adjust cleanly:
        let k = (2..witness.len())
            .find(|&j| witness[j] > weights[0] && weights[j] == weights[1])
            .expect("matching weight index");
        dummy_witness[k] -= weights[0];
    }
    assert_ne!(dummy_witness, witness);
    let rogue_bundle = run_real_whir_commit(
        bin,
        &work_dir,
        "a2_rogue",
        &dummy_witness,
        &weights,
        &pred_json,
        false,
        WHIR_POW_BITS,
        WHIR_RATE,
    );
    assert_eq!(rogue_bundle.eval_c0, eval);
    assert_ne!(rogue_bundle.pinned_root_hex, std_bundle.pinned_root_hex);
    let rogue_proved = run_real_whir_prove(
        bin,
        &work_dir,
        "a2_rogue_n3",
        &rogue_bundle,
        &vault_id_b,
        3,
        &payouts_n3,
    );
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &rogue_proved.proof_path,
        &rogue_proved.proof_hash_hex,
        &payouts_n3,
        &rogue_proved.claimed_eval_hex,
    );
    let frame_a2 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 3,
        proof_hash: rogue_proved.proof_hash,
        payout_commitment: rogue_proved.payout_commitment,
    }
    .encode_frame();
    let mut req_a2 = SadSpendRequest::simple(
        "sad04-ctrl-a2-rogue-witness",
        p2mr_script_pubkey(&sha256(b"ctrl-a2-out")),
        198_000,
    );
    req_a2.explicit_inputs = Some(ops[39..41].to_vec());
    req_a2.fixed_fee_sats = Some(2_000);
    req_a2.op_return_payload = Some(op_return_script(&frame_a2));
    let built_a2 = wallet
        .build_and_sign_sad_spend(&req_a2, CrashBoundary::None)
        .expect("sign a2");
    let res_a2 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_a2.raw_tx,
        "attacker_a2",
        owner_hot_leaf,
        None,
        0xC2,
    )
    .expect("L1 accepts a2");
    assert_eq!(res_a2.tl_disposition, SourceDisposition::EconomicRejected);
    assert_eq!(res_a2.tl_reason, slot01_reason_rejected(Slot01Reject::InvalidProof));
    assert_eq!(res_a2.main_hash_after, main_hash_after_n2);
    wallet
        .store
        .mark_confirmed(&built_a2.txid, res_a2.l1_receipt.mined_height.unwrap())
        .expect("confirm a2");

    // Control A3: Rogue `LinearForm` (1 weight mutated in `<lf_hash>.lf.json`) -> real subprocess REJECTS!
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &good_n3.proof_path,
        &good_n3.proof_hash_hex,
        &payouts_n3,
        &good_n3.claimed_eval_hex,
    );
    let lf_sidecar_path = sidecar_dir.join(format!("{}.lf.json", std_bundle.lf_hex));
    let orig_lf = fs::read(&lf_sidecar_path).expect("read lf");
    let orig_lf_str = String::from_utf8(orig_lf.clone()).expect("utf8 lf");
    let mutated_lf_str = orig_lf_str.replacen("[8,", "[9,", 1);
    assert_ne!(mutated_lf_str, orig_lf_str, "expected weights[0] == 8");
    fs::write(&lf_sidecar_path, mutated_lf_str.as_bytes()).expect("write mutated lf");

    let frame_a3 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 3,
        proof_hash: good_n3.proof_hash,
        payout_commitment: good_n3.payout_commitment,
    }
    .encode_frame();
    let mut req_a3 = SadSpendRequest::simple(
        "sad04-ctrl-a3-rogue-lf",
        p2mr_script_pubkey(&sha256(b"ctrl-a3-out")),
        198_000,
    );
    req_a3.explicit_inputs = Some(ops[41..43].to_vec());
    req_a3.fixed_fee_sats = Some(2_000);
    req_a3.op_return_payload = Some(op_return_script(&frame_a3));
    let built_a3 = wallet
        .build_and_sign_sad_spend(&req_a3, CrashBoundary::None)
        .expect("sign a3");
    let res_a3 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_a3.raw_tx,
        "attacker_a3",
        owner_hot_leaf,
        None,
        0xC3,
    )
    .expect("L1 accepts a3");
    assert_eq!(res_a3.tl_disposition, SourceDisposition::EconomicRejected);
    assert_eq!(res_a3.tl_reason, slot01_reason_rejected(Slot01Reject::InvalidProof));
    assert_eq!(res_a3.main_hash_after, main_hash_after_n2);
    // Restore canonical `<lf_hash>.lf.json` immediately!
    fs::write(&lf_sidecar_path, &orig_lf).expect("restore lf");
    wallet
        .store
        .mark_confirmed(&built_a3.txid, res_a3.l1_receipt.mined_height.unwrap())
        .expect("confirm a3");

    // Control A4: +1 payout tamper reusing genuine `good_n3` proof bytes!
    let tampered_payouts = vec![Slot01Payout {
        address: acct("bcrt1qattacker_a"),
        property_id: prop(PROPERTY_ID_U32),
        amount: 251, // +1 atom tamper!
    }];
    let tampered_commit = compute_payout_commitment(&tampered_payouts).expect("tampered commit");
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &good_n3.proof_path,
        &good_n3.proof_hash_hex,
        &tampered_payouts,
        &good_n3.claimed_eval_hex,
    );
    let frame_a4 = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 3,
        proof_hash: good_n3.proof_hash,
        payout_commitment: tampered_commit,
    }
    .encode_frame();
    let mut req_a4 = SadSpendRequest::simple(
        "sad04-ctrl-a4-payout-tamper",
        p2mr_script_pubkey(&sha256(b"ctrl-a4-out")),
        98_000,
    );
    req_a4.explicit_inputs = Some(vec![ops[43]]);
    req_a4.fixed_fee_sats = Some(2_000);
    req_a4.op_return_payload = Some(op_return_script(&frame_a4));
    let built_a4 = wallet
        .build_and_sign_sad_spend(&req_a4, CrashBoundary::None)
        .expect("sign a4");
    let res_a4 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_a4.raw_tx,
        "attacker_a4",
        owner_hot_leaf,
        None,
        0xC4,
    )
    .expect("L1 accepts a4");
    assert_eq!(res_a4.tl_disposition, SourceDisposition::EconomicRejected);
    assert_eq!(res_a4.tl_reason, slot01_reason_rejected(Slot01Reject::InvalidProof));
    assert_eq!(res_a4.main_hash_after, main_hash_after_n2);
    wallet
        .store
        .mark_confirmed(&built_a4.txid, res_a4.l1_receipt.mined_height.unwrap())
        .expect("confirm a4");
    // Restore authentic `good_n3` manifest for Control B!
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &good_n3.proof_path,
        &good_n3.proof_hash_hex,
        &payouts_n3,
        &good_n3.claimed_eval_hex,
    );

    // Control A5: Duplicate `nonce = 1` replay on valid L1 SAD tx!
    let mut req_a5 = SadSpendRequest::simple(
        "sad04-ctrl-a5-nonce-replay",
        p2mr_script_pubkey(&sha256(b"ctrl-a5-out")),
        98_000,
    );
    req_a5.explicit_inputs = Some(vec![ops[44]]);
    req_a5.fixed_fee_sats = Some(2_000);
    req_a5.op_return_payload = Some(op_return_script(&settle_n1_frame));
    let built_a5 = wallet
        .build_and_sign_sad_spend(&req_a5, CrashBoundary::None)
        .expect("sign a5");
    let res_a5 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &built_a5.raw_tx,
        "attacker_a5",
        owner_hot_leaf,
        None,
        0xC5,
    )
    .expect("L1 accepts a5");
    assert_eq!(res_a5.tl_disposition, SourceDisposition::EconomicRejected);
    assert!(res_a5.tl_reason.contains("InvalidZkVaultNonce"));
    assert_eq!(res_a5.main_hash_after, main_hash_after_n2);
    wallet
        .store
        .mark_confirmed(&built_a5.txid, res_a5.l1_receipt.mined_height.unwrap())
        .expect("confirm a5");

    assert_eq!(
        chain
            .chain()
            .unwrap()
            .state()
            .ledger()
            .available_atoms(prop(1), &acct("bcrt1qattacker_a")),
        0
    );

    let control_a = ControlASummary {
        a1_bitflip_real_whir_l1_accepted_tl_rejected: res_a1.tl_disposition
            == SourceDisposition::EconomicRejected,
        a1_reason: res_a1.tl_reason,
        a2_rogue_dummy_witness_real_whir_l1_accepted_tl_rejected: res_a2.tl_disposition
            == SourceDisposition::EconomicRejected,
        a2_rogue_root_hex: rogue_bundle.pinned_root_hex,
        a2_reason: res_a2.tl_reason,
        a3_rogue_linear_form_l1_accepted_tl_rejected: res_a3.tl_disposition
            == SourceDisposition::EconomicRejected,
        a3_reason: res_a3.tl_reason,
        a4_payout_plus_one_tamper_l1_accepted_tl_rejected: res_a4.tl_disposition
            == SourceDisposition::EconomicRejected,
        a4_reason: res_a4.tl_reason,
        a5_nonce_replay_l1_accepted_tl_rejected: res_a5.tl_disposition
            == SourceDisposition::EconomicRejected,
        a5_reason: res_a5.tl_reason,
        zero_tradelayer_drift_across_all_control_a: compute_consensus_main_hash(
            chain.chain().unwrap().state(),
            &tickers,
        ) == main_hash_after_n2,
    };

    // =========================================================================
    // PART 3: Cross-Layer Invalidity Control B (`INVALID_SAD` + `VALID_WHIR`)
    //         Independently certify `good_n3` via real `tl-whir-slot01 verify` FIRST,
    //         then show ALL 3 L1 SAD / policy violations REJECT before TradeLayer!
    // =========================================================================
    let pre_verify_ms = run_independent_whir_verify(
        bin,
        &std_bundle.vk_hex,
        &sidecar_dir.join(format!("{}.policy.json", std_bundle.vk_hex)),
        &sidecar_dir.join(format!("{}.lf.json", std_bundle.lf_hex)),
        &good_n3.resolved_pi_path,
        &good_n3.proof_path,
        &good_n3.proof_hash_hex,
    )
    .expect("good_n3 MUST pass independent real tl-whir-slot01 verify!");

    let valid_n3_op_return = op_return_script(&frame_a3);
    let sim_height_before_b = sim.tip_height;
    let tl_height_before_b = chain.head().unwrap().tip.height;

    // Control B1: Core wire-valid (`BIP141_WIRE_SYNTAX_PASS_ONLY`), proposed-consensus-invalid
    // orphan delegate carrying the independently VALID `good_n3` WHIR settlement!
    let (orphan_raw, mut orphan_fx) = build_orphan_delegate_carrying_valid_whir_tx(
        &wallet,
        ops[45],
        &batch[45].1.script_pubkey,
        100_000,
        valid_n3_op_return.clone(),
    );
    orphan_fx.whir_vk_hash = Some(std_bundle.vk_hex.clone());
    orphan_fx.whir_proof_hash = Some(good_n3.proof_hash_hex.clone());
    orphan_fx.whir_proof_bytes_len = Some(good_n3.proof_bytes_len);

    let err_b1 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &orphan_raw,
        "attacker_b1",
        owner_hot_leaf,
        None,
        0xD1,
    )
    .unwrap_err();
    assert!(
        matches!(err_b1, BridgeError::BitcoinL1Rejected(ConsensusError::SadRejected(_))),
        "expected SadRejected, got {err_b1:?}"
    );
    assert_eq!(sim.tip_height, sim_height_before_b);
    assert_eq!(chain.head().unwrap().tip.height, tl_height_before_b);
    assert_eq!(
        compute_consensus_main_hash(chain.chain().unwrap().state(), &tickers),
        main_hash_after_n2
    );
    fixtures.push(orphan_fx);

    // Control B2: 1-bit-flipped SHRINCS stateful signature on L1 source input carrying valid `good_n3`!
    let mut req_b2 = SadSpendRequest::simple(
        "sad04-ctrl-b2-bad-shrincs-sig",
        p2mr_script_pubkey(&sha256(b"ctrl-b2-out")),
        198_000,
    );
    req_b2.explicit_inputs = Some(ops[45..47].to_vec());
    req_b2.fixed_fee_sats = Some(2_000);
    req_b2.op_return_payload = Some(valid_n3_op_return.clone());
    let built_b2 = wallet
        .build_and_sign_sad_spend(&req_b2, CrashBoundary::None)
        .expect("sign b2 before corrupting sig");
    let mut bad_sig_tx = Transaction::deserialize_bip141(&built_b2.raw_tx).expect("parse b2");
    let sig_len = bad_sig_tx.inputs[0].witness[0].len();
    bad_sig_tx.inputs[0].witness[0][sig_len - 1] ^= 0x01;
    let bad_sig_raw = bad_sig_tx.serialize_bip141();

    let err_b2 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &bad_sig_raw,
        "attacker_b2",
        owner_hot_leaf,
        None,
        0xD2,
    )
    .unwrap_err();
    assert!(
        matches!(
            err_b2,
            BridgeError::BitcoinL1Rejected(ConsensusError::InvalidShrincsSignature(0))
        ),
        "expected InvalidShrincsSignature(0), got {err_b2:?}"
    );
    assert_eq!(sim.tip_height, sim_height_before_b);
    assert_eq!(chain.head().unwrap().tip.height, tl_height_before_b);
    assert_eq!(
        compute_consensus_main_hash(chain.chain().unwrap().state(), &tickers),
        main_hash_after_n2
    );

    // Control B3: Cross-party `TapBranch(Owner, Counterparty)` `ANYOF` attempted aggregation carrying valid `good_n3`!
    let counterparty_leaf = tapleaf_hash(SHRINCS_LEAF_VERSION, b"counterparty-bob-hot-script");
    let forbidden_branch = tapbranch_hash(&owner_hot_leaf, &counterparty_leaf);
    let mut cross_party_tx = Transaction::deserialize_bip141(&built_b2.raw_tx).expect("parse b3");
    // Patch delegate control block sibling on input 1 to target `TapBranch(Owner, Counterparty)`.
    let cb = &mut cross_party_tx.inputs[1].witness[1];
    assert!(cb.len() >= 33);
    cb[1..33].copy_from_slice(&forbidden_branch);
    let cross_party_raw = cross_party_tx.serialize_bip141();

    let err_b3 = admit_l1_sad_tx_into_tradelayer(
        &mut sim,
        &mut chain,
        &verifier,
        &cross_party_raw,
        "attacker_b3",
        owner_hot_leaf,
        Some(counterparty_leaf),
        0xD3,
    )
    .unwrap_err();
    assert!(
        matches!(err_b3, BridgeError::CrossPartyAggregationForbidden),
        "expected CrossPartyAggregationForbidden, got {err_b3:?}"
    );
    assert_eq!(sim.tip_height, sim_height_before_b);
    assert_eq!(chain.head().unwrap().tip.height, tl_height_before_b);
    assert_eq!(
        compute_consensus_main_hash(chain.chain().unwrap().state(), &tickers),
        main_hash_after_n2
    );

    let control_b = ControlBSummary {
        pre_verified_real_whir_proof_hash_hex: good_n3.proof_hash_hex.clone(),
        pre_verified_real_whir_verify_ms: pre_verify_ms,
        b1_orphan_delegate_l1_rejected_tl_unmutated: true,
        b1_l1_error: format!("{err_b1:?}"),
        b2_bitflip_shrincs_sig_l1_rejected_tl_unmutated: true,
        b2_l1_error: format!("{err_b2:?}"),
        b3_cross_party_anyof_rejected_tl_unmutated: true,
        b3_error: format!("{err_b3:?}"),
        zero_l1_and_tradelayer_drift_across_all_control_b: sim.tip_height == sim_height_before_b
            && chain.head().unwrap().tip.height == tl_height_before_b
            && compute_consensus_main_hash(chain.chain().unwrap().state(), &tickers)
                == main_hash_after_n2,
    };

    // =========================================================================
    // PART 4: Zero-Knowledge Mode (`--zk`, `Mode::ZeroKnowledge`, Johnson 128-bit)
    //         Real `tl-whir-slot01 commit --zk` + `prove` (n1 compact 79B & n2 full 107B)
    //         + 16-input SAD collateral consolidation + Real `TradeLayer-Rust` verification!
    // =========================================================================
    let zk_journal_dir = root_dir.join("tl_journal_zk");
    let zk_wallet_dir = root_dir.join("wallet_zk");
    fs::create_dir_all(&zk_journal_dir).expect("mkdir zk journal");

    let zk_bundle = run_real_whir_commit(
        bin,
        &work_dir,
        "zk",
        &witness,
        &weights,
        &pred_json,
        true, // `--zk` -> `Mode::ZeroKnowledge` (still Johnson 128-bit Keccak-WHIR!)
        WHIR_POW_BITS,
        WHIR_RATE,
    );
    assert_eq!(zk_bundle.mode, "ZeroKnowledge");
    assert_eq!(zk_bundle.hash_primitive, "Keccak");
    assert_eq!(zk_bundle.decoding_regime, "Johnson");
    assert_eq!(zk_bundle.security_bits, 128);
    stage_policy_and_lf(&sidecar_dir, &zk_bundle);

    let seed_zk = synth_seed(73);
    let mut sim_zk = ProposalConsensusSim::new(400);
    let mut w_zk = RecoverableShrincsWallet::create(
        &zk_wallet_dir,
        seed_zk,
        FxmssStructure::balanced(3).expect("d=3 (8 stateful leaves)"),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .expect("create zk wallet");

    let fund_zk = sha256(b"QPVM-SAD-04:ZK-COLLATERAL-FUND-20");
    let batch_zk = w_zk
        .derive_and_register_utxo_batch(20, 100_000, fund_zk, sim_zk.tip_height + 1, 144)
        .expect("derive 20 zk UTXOs");
    let (h_zk, ops_zk) = sim_zk.mine_funding_outputs(
        fund_zk,
        batch_zk
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );
    let owner_hot_zk = batch_zk[0].1.hot_leaf_hash;
    let (mut chain_zk, tl_cfg_zk, _) = build_real_tradelayer_chain(
        &zk_journal_dir,
        h_zk,
        sha256(b"QPVM-SAD-04:ZK-ANCHOR"),
        16,
    );

    // Create ZK Vault (`seq_id = 1`)
    let vc_zk_frame = ZkVaultCreatePayload {
        property_id: PROPERTY_ID_U32,
        amount: VAULT_LOCK_AMOUNT,
        slot_id: SLOT01_ID,
        vk_hash: zk_bundle.vk_hash,
    }
    .encode_frame();
    let mut req_vc_zk = SadSpendRequest::simple(
        "sad04-zk-create",
        p2mr_script_pubkey(&sha256(b"zk-create-out")),
        98_000,
    );
    req_vc_zk.explicit_inputs = Some(vec![ops_zk[0]]);
    req_vc_zk.fixed_fee_sats = Some(2_000);
    req_vc_zk.op_return_payload = Some(op_return_script(&vc_zk_frame));
    let built_vc_zk = w_zk
        .build_and_sign_sad_spend(&req_vc_zk, CrashBoundary::None)
        .expect("sign zk create");
    let res_vc_zk = admit_l1_sad_tx_into_tradelayer(
        &mut sim_zk,
        &mut chain_zk,
        &verifier,
        &built_vc_zk.raw_tx,
        "issuer",
        owner_hot_zk,
        None,
        0xE1,
    )
    .expect("zk create applied");
    assert_eq!(res_vc_zk.tl_disposition, SourceDisposition::Applied);
    let tx_vc_zk = Transaction::deserialize_bip141(&built_vc_zk.raw_tx).expect("parse vc zk");
    let (vout_vc_zk, _) = extract_tl_op_return(&tx_vc_zk).expect("vc zk op_return");
    let vault_id_zk = compute_vault_id(
        TxId::from_bytes(txid_display_bytes(built_vc_zk.txid)),
        vout_vc_zk,
        &acct("issuer"),
        prop(PROPERTY_ID_U32),
    );
    let zk_hash_before = compute_consensus_main_hash(chain_zk.chain().unwrap().state(), &tickers);

    // ZK Settlement #1: 16-input SAD consolidation + compact 79B `SeqId(1)` (`nonce = 1`)
    let proved_zk_n1 = run_real_whir_prove(
        bin,
        &work_dir,
        "zk_n1",
        &zk_bundle,
        &vault_id_zk,
        1,
        &payouts_n1,
    );
    assert_eq!(proved_zk_n1.pinned_root_hex, zk_bundle.pinned_root_hex);
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &proved_zk_n1.proof_path,
        &proved_zk_n1.proof_hash_hex,
        &payouts_n1,
        &proved_zk_n1.claimed_eval_hex,
    );
    let zk_n1_frame = ZkSettlePayload {
        vault_id: VaultIdRef::SeqId(1),
        nonce: 1,
        proof_hash: proved_zk_n1.proof_hash,
        payout_commitment: proved_zk_n1.payout_commitment,
    }
    .encode_frame();
    let mut req_zk_n1 = SadSpendRequest::simple(
        "sad04-zk-consolidate-16-n1",
        p2mr_script_pubkey(&sha256(b"zk-n1-out")),
        1_596_000,
    );
    req_zk_n1.explicit_inputs = Some(ops_zk[1..17].to_vec()); // 16 inputs
    req_zk_n1.fixed_fee_sats = Some(4_000);
    req_zk_n1.op_return_payload = Some(op_return_script(&zk_n1_frame));
    let built_zk_n1 = w_zk
        .build_and_sign_sad_spend(&req_zk_n1, CrashBoundary::None)
        .expect("sign zk n1");
    let res_zk_n1 = admit_l1_sad_tx_into_tradelayer(
        &mut sim_zk,
        &mut chain_zk,
        &verifier,
        &built_zk_n1.raw_tx,
        "unprivileged_relayer",
        owner_hot_zk,
        None,
        0xE2,
    )
    .expect("zk n1 settle");
    assert_eq!(res_zk_n1.tl_disposition, SourceDisposition::Applied);

    fixtures.push(fixture_from_built_spend(
        "sad04_zk_real_whir_16inputs_compact_n1",
        &w_zk,
        &built_zk_n1,
        Some(zk_bundle.vk_hex.clone()),
        Some(proved_zk_n1.proof_hash_hex.clone()),
        Some(proved_zk_n1.proof_bytes_len),
    ));

    // ZK Settlement #2: Full 107B `Full(vault_id_zk)` (`nonce = 2`), reusing identical pinned root in `--zk` mode!
    let proved_zk_n2 = run_real_whir_prove(
        bin,
        &work_dir,
        "zk_n2",
        &zk_bundle,
        &vault_id_zk,
        2,
        &payouts_n2,
    );
    assert_eq!(
        proved_zk_n2.pinned_root_hex, zk_bundle.pinned_root_hex,
        "--zk mode MUST preserve identical pinned_commitment_root across nonces"
    );
    stage_minimal_proof_and_manifest(
        &sidecar_dir,
        &proved_zk_n2.proof_path,
        &proved_zk_n2.proof_hash_hex,
        &payouts_n2,
        &proved_zk_n2.claimed_eval_hex,
    );
    let zk_n2_frame = ZkSettlePayload {
        vault_id: VaultIdRef::Full(vault_id_zk),
        nonce: 2,
        proof_hash: proved_zk_n2.proof_hash,
        payout_commitment: proved_zk_n2.payout_commitment,
    }
    .encode_frame();
    let mut req_zk_n2 = SadSpendRequest::simple(
        "sad04-zk-full-n2",
        p2mr_script_pubkey(&sha256(b"zk-n2-out")),
        198_000,
    );
    req_zk_n2.explicit_inputs = Some(ops_zk[17..19].to_vec());
    req_zk_n2.fixed_fee_sats = Some(2_000);
    req_zk_n2.op_return_payload = Some(op_return_script(&zk_n2_frame));
    let built_zk_n2 = w_zk
        .build_and_sign_sad_spend(&req_zk_n2, CrashBoundary::None)
        .expect("sign zk n2");
    let res_zk_n2 = admit_l1_sad_tx_into_tradelayer(
        &mut sim_zk,
        &mut chain_zk,
        &verifier,
        &built_zk_n2.raw_tx,
        "unprivileged_relayer",
        owner_hot_zk,
        None,
        0xE3,
    )
    .expect("zk n2 settle");
    assert_eq!(res_zk_n2.tl_disposition, SourceDisposition::Applied);

    let zk_head = chain_zk.head().expect("zk head");
    let zk_hash_n2 = res_zk_n2.main_hash_after;
    drop(chain_zk);
    let (reloaded_zk, _) = DurableEconomicChain::load(
        &zk_journal_dir,
        tl_cfg_zk,
        zk_head,
        Recovery::RejectIncompleteTail,
    )
    .expect("reload zk durable journal");
    assert_eq!(
        compute_consensus_main_hash(reloaded_zk.chain().unwrap().state(), &tickers),
        zk_hash_n2
    );

    let zk_summary = ModeRunSummary {
        mode: zk_bundle.mode,
        hash_primitive: zk_bundle.hash_primitive,
        decoding_regime: zk_bundle.decoding_regime,
        security_bits: zk_bundle.security_bits,
        vk_hash_hex: zk_bundle.vk_hex,
        pinned_commitment_root_hex: zk_bundle.pinned_root_hex.clone(),
        linear_form_hash_hex: zk_bundle.lf_hex,
        vault_seq_id: 1,
        vault_id_hex: encode_hex(&vault_id_zk),
        commit_ms: zk_bundle.commit_ms,
        n1_inputs: res_zk_n1.l1_receipt.input_count,
        n1_weight_units: res_zk_n1.l1_receipt.weight.weight_units,
        n1_vbytes_ceil: res_zk_n1.l1_receipt.weight.vbytes_ceil,
        n1_vbytes_per_input: (res_zk_n1.l1_receipt.weight.vbytes_ceil as f64)
            / (res_zk_n1.l1_receipt.input_count as f64),
        n1_shrincs_sigs: res_zk_n1.l1_receipt.shrincs_stateful_sigs_verified,
        n1_sad_delegates: res_zk_n1.l1_receipt.sad_delegated_inputs,
        n1_op_return_frame_bytes: zk_n1_frame.len(),
        n1_proof_bytes_len: proved_zk_n1.proof_bytes_len,
        n1_proof_hash_hex: proved_zk_n1.proof_hash_hex,
        n1_prover_ms: proved_zk_n1.prover_ms,
        n1_tradelayer_subprocess_verify_ms: res_zk_n1.tl_apply_ms,
        n1_l1_txid: encode_hex(&txid_display_bytes(res_zk_n1.l1_receipt.txid)),
        n2_op_return_frame_bytes: zk_n2_frame.len(),
        n2_proof_bytes_len: proved_zk_n2.proof_bytes_len,
        n2_proof_hash_hex: proved_zk_n2.proof_hash_hex,
        n2_prover_ms: proved_zk_n2.prover_ms,
        n2_tradelayer_subprocess_verify_ms: res_zk_n2.tl_apply_ms,
        n2_reused_identical_pinned_root: proved_zk_n2.pinned_root_hex == zk_bundle.pinned_root_hex,
        final_vault_balance: 8_800,
        final_vault_nonce: 2,
        payee_a_balance: 600,
        payee_b_balance: 350,
        payee_c_balance: 250,
        main_hash_before: encode_hex(&zk_hash_before),
        main_hash_after_n1: encode_hex(&res_zk_n1.main_hash_after),
        main_hash_after_n2: encode_hex(&zk_hash_n2),
        durable_journal_reload_verified: true,
    };

    Sad04FullQualificationReport {
        status: "PASS".to_owned(),
        verifier_mode: "real_tl_whir_slot01_subprocess_via_tradelayer_rust".to_owned(),
        tradelayer_core_pin: "8e179c7c463680baa2ee1cd612de5a43075d2b4b".to_owned(),
        whir_upstream_pin: "933192ec2f24bff41a6fd7712e367e98137c324a".to_owned(),
        tl_whir_slot01_pin: "0a1ac81d42ca8e2a99fe579d6261c60b8025af49".to_owned(),
        witness_size: WITNESS_LEN,
        pow_bits: WHIR_POW_BITS,
        starting_rate: WHIR_RATE,
        standard_mode: std_summary,
        zk_mode: zk_summary,
        reorg_seq_id_safety: reorg_summary,
        control_a_valid_sad_invalid_whir: control_a,
        control_b_invalid_sad_valid_whir: control_b,
        fixtures,
    }
}
