//! Unified Deterministic Proof-Availability TradeLayer Node CLI (`tradelayer-slot01-da`).
//!
//! Supports all three QPVM-SAD-07 publication/availability architectures over the exact same
//! unmodified `tradelayer-core` (`8e179c7c463680baa2ee1cd612de5a43075d2b4b`), real `tl-whir-slot01`,
//! and live `bitcoind -regtest`:
//!
//! - `--da-mode hash-only` (SAD-06 Baseline): commits only `proof_hash` on L1, stalling on missing
//!   committed sidecars (used to demonstrate the permanent-withholding liveness attack).
//! - `--da-mode bitcoin-inband` (Scheme A): extracts complete 4-artifact bundles (`TLDA 0x05`)
//!   directly from raw Bitcoin block witnesses (`getblock(H, 0)`), never consulting external sidecars
//!   and rejecting missing/corrupt witnesses purely from L1 with ZERO stalls.
//! - `--da-mode quorum-da --da-committee <committee.json>` (Scheme B): requires a valid `t`-of-`n`
//!   PQ SHRINCS DA Quorum Certificate (`TLDA 0x06`) in the Bitcoin block; rejects uncertified
//!   withholding purely from L1 (ZERO stall); fetches certified bundles from DA storage or L1
//!   witness fallback (`TLDA 0x05`); resolves catastrophic `>= t` colluding-quorum withholding
//!   deterministically via L1 `"TLCH"` challenge window `[H, H + challenge_blocks]` (either L1
//!   witness rescue or accountable slashing of all `>= t` colluding signers + deterministic skip).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use qpvm_sad_deterministic_da::window::{
    extract_block_tx_locktimes, preflight_block_availability, DeterministicWindowedSlot01Verifier,
    StallDetail, DEFAULT_WINDOW_BLOCKS, MAX_BLOCK_HEIGHT_LOCKTIME,
};
use qpvm_sad_withholding_da::quorum_da::{
    extract_da_challenges_from_raw_block, DaAttestationStatement, DaCommitteeConfig,
    QuorumDaCertificate,
};
use qpvm_sad_withholding_da::taproot_carrier::{
    extract_tlda_envelopes_from_raw_block, InBandCompleteBundle, TLDA_KIND_COMPLETE_BUNDLE,
    TLDA_KIND_QUORUM_CERT,
};

use tradelayer_core::admission::{
    AdmissionContext, AdmissionNetwork, ParentOutpoint, ParentOutput, ParentOutputSource,
    ParentSourceError,
};
use tradelayer_core::admission_rpc::RpcPrevoutSource;
use tradelayer_core::bitcoin_inclusion::BitcoinPowProfile;
use tradelayer_core::bitcoin_witness_binding::BitcoinWitnessRules;
use tradelayer_core::chain::{BlockHeader, BlockId, Tip};
use tradelayer_core::client::{RpcAuth, RpcClient, RpcValue};
use tradelayer_core::consensus_source::{
    SourceBlockMode, SourceConsensusConfig, SourceConsensusPolicy, SourceDisposition,
    UnverifiedSourceBlock,
};
use tradelayer_core::economic::{EconomicConfig, EconomicState, SettlementPolicy};
use tradelayer_core::economic_chain::{
    DurableEconomicChain, EconomicChain, EconomicChainConfig, EconomicHead,
};
use tradelayer_core::joint::JointProtocolState;
use tradelayer_core::ledger::{AccountId, Ledger, Operation, PropertyId, PropertyKind, TxId};
use tradelayer_core::network_profile::TradeLayerMainnet;
use tradelayer_core::node_ingest::admit_raw_block_source_transactions;
use tradelayer_core::read_only::decode_hex;
use tradelayer_core::runtime::{block_id_text, parse_block_id};
use tradelayer_core::storage::Recovery;
use tradelayer_core::tally::FeeRoute;
use tradelayer_core::wire::{self, ParsedTransaction};
use tradelayer_core::zk_nova::keccak::keccak256;
use tradelayer_core::zk_slot01::{
    compute_consensus_main_hash, decode_hex_fixed, encode_hex, parse_json, vault_escrow_account,
    JsonValue, Slot01Payout, Slot01Reject, Slot01VerifyRequest, VaultIdRef,
    DEFAULT_SLOT01_VERIFY_TIMEOUT_MS, SLOT01_BIN_ENV, SLOT01_SIDECAR_DIR_ENV,
};
use tradelayer_core::zk_verify::{
    parse_zk_row_payload, VerifiedStatement, ZkFeePolicy, ZkNodeFrame, ZkNovaAdapter, ZkReject,
    ZkSystem, ZkVerifier,
};

const META_FILE: &str = "slot01_da_meta.json";
const JOURNAL_SUBDIR: &str = "journal";
const L1_CACHE_SUBDIR: &str = "l1_extracted";
const ROLLBACK_LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DaMode {
    HashOnly,
    BitcoinInBand,
    QuorumDa,
}

impl DaMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::HashOnly => "hash-only",
            Self::BitcoinInBand => "bitcoin-inband",
            Self::QuorumDa => "quorum-da",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "hash-only" => Ok(Self::HashOnly),
            "bitcoin-inband" => Ok(Self::BitcoinInBand),
            "quorum-da" => Ok(Self::QuorumDa),
            other => Err(format!(
                "invalid --da-mode '{other}' (expected hash-only | bitcoin-inband | quorum-da)"
            )),
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("tradelayer-slot01-da error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".into());
    };
    let rest = &args[1..];
    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        "sync" => cmd_sync(rest),
        "state" | "status" => cmd_state(rest),
        other => {
            print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         tradelayer-slot01-da sync --rpc-url <URL> --rpc-user <U> --rpc-password <P> --state-dir <DIR> --sidecar-dir <DIR> --da-mode <hash-only|bitcoin-inband|quorum-da> [--da-committee <JSON>] [--verifier-bin <BIN>] [--chain-id REGT] [--window-blocks 2] [--verify-timeout-ms 10000]\n  \
         tradelayer-slot01-da state --state-dir <DIR>"
    );
}

struct FlagMap(BTreeMap<String, String>);

impl FlagMap {
    fn parse(args: &[String], bool_flags: &[&str]) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        let mut i = 0usize;
        while i < args.len() {
            let key = &args[i];
            if !key.starts_with("--") {
                return Err(format!("unexpected positional argument '{key}'"));
            }
            if bool_flags.contains(&key.as_str()) {
                map.insert(key.clone(), "true".to_owned());
                i += 1;
            } else {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| format!("missing value for flag '{key}'"))?;
                map.insert(key.clone(), val.clone());
                i += 1;
            }
        }
        Ok(Self(map))
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    fn get_any(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| self.get(k))
    }
}

// ---------------------------------------------------------------------------
// Verifier Wrapper Supporting Forced Deterministic L1 Rejects & Per-Tx Sidecar Override
// ---------------------------------------------------------------------------

struct ModeAwareSlot01Verifier {
    inner: DeterministicWindowedSlot01Verifier,
    /// Proof hashes forced to deterministically reject (e.g., missing in-band witness under Scheme A,
    /// missing quorum cert or expired slashed challenge under Scheme B).
    forced_rejects: BTreeMap<[u8; 32], Slot01Reject>,
    /// Optional per-proof override directory (e.g. L1-extracted witness bundle under Scheme A or
    /// Scheme B witness-fallback rescue!).
    per_proof_sidecar_override: BTreeMap<[u8; 32], PathBuf>,
}

impl ZkVerifier for ModeAwareSlot01Verifier {
    fn verify(
        &self,
        system: ZkSystem,
        key_bytes: &[u8],
        num_steps: u32,
        public_inputs: &[[u8; 32]],
        proof: &[u8],
    ) -> Result<VerifiedStatement, ZkReject> {
        ZkNovaAdapter.verify(system, key_bytes, num_steps, public_inputs, proof)
    }

    fn verify_slot01(
        &self,
        request: &Slot01VerifyRequest,
    ) -> Result<Vec<Slot01Payout>, Slot01Reject> {
        if let Some(&rej) = self.forced_rejects.get(&request.proof_hash) {
            return Err(rej);
        }
        if let Some(override_dir) = self.per_proof_sidecar_override.get(&request.proof_hash) {
            let delegated = DeterministicWindowedSlot01Verifier {
                bin_path: self.inner.bin_path.clone(),
                sidecar_dir: override_dir.clone(),
                chain_id: self.inner.chain_id,
                timeout: self.inner.timeout,
                block_height: self.inner.block_height,
                window_blocks: self.inner.window_blocks,
                tx_anchor_heights: self.inner.tx_anchor_heights.clone(),
                anchor_hashes: self.inner.anchor_hashes.clone(),
            };
            return delegated.verify_slot01(request);
        }
        self.inner.verify_slot01(request)
    }
}

// ---------------------------------------------------------------------------
// Persisted Metadata (Including DA Mode, Stall State, and Accountable Slashed Bonds)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PersistedMeta {
    chain_id: String,
    da_mode: String,
    window_blocks: u32,
    last_scanned_height: u64,
    initialized: bool,
    anchor_height: u64,
    anchor_hash: BlockId,
    admin: AccountId,
    collateral_property: u32,
    bootstrap_commitment: [u8; 32],
    head_sequence: u64,
    head_height: u64,
    head_hash: BlockId,
    head_commitment: [u8; 32],
    properties: BTreeMap<String, u32>,
    stalled_height: Option<u64>,
    stalled_reason: Option<String>,
    /// Remaining bond per DA committee member (`member_id -> remaining_bond`).
    member_bonds: BTreeMap<u8, u64>,
    /// Deterministic record of slashed proof hashes (`proof_hash_hex -> sorted signer IDs`).
    slashed_events: BTreeMap<String, Vec<u8>>,
}

impl PersistedMeta {
    fn uninitialized(chain_id: String, da_mode: DaMode, window_blocks: u32) -> Self {
        Self {
            chain_id,
            da_mode: da_mode.as_str().to_owned(),
            window_blocks,
            last_scanned_height: 0,
            initialized: false,
            anchor_height: 0,
            anchor_hash: BlockId([0; 32]),
            admin: AccountId::try_from("admin").expect("valid"),
            collateral_property: 1,
            bootstrap_commitment: [0; 32],
            head_sequence: 0,
            head_height: 0,
            head_hash: BlockId([0; 32]),
            head_commitment: [0; 32],
            properties: BTreeMap::new(),
            stalled_height: None,
            stalled_reason: None,
            member_bonds: BTreeMap::new(),
            slashed_events: BTreeMap::new(),
        }
    }

    fn init_bonds_if_empty(&mut self, cfg: &DaCommitteeConfig) {
        if self.member_bonds.is_empty() {
            for i in 0..cfg.member_pks.len() {
                self.member_bonds.insert(i as u8, cfg.bond_per_member);
            }
        }
    }

    fn economic_chain_config(&self) -> Result<EconomicChainConfig, String> {
        let collateral = PropertyId::try_from(self.collateral_property)
            .map_err(|_| "invalid collateral property in metadata")?;
        let anchor = Tip {
            height: self.anchor_height,
            id: self.anchor_hash,
        };
        let fee = ZkFeePolicy {
            property: collateral,
            amount_atoms: 0,
            sink: self.admin.clone(),
        };
        let economics = EconomicConfig {
            native_entitlements: None,
            insurance: None,
            network: TradeLayerMainnet::Bitcoin,
            anchor,
            contract: 1.try_into().expect("1"),
            collateral,
            inverse: false,
            notional: "1".parse().expect("decimal"),
            initial_margin_per_contract: "1".parse().expect("decimal"),
            fee_route: FeeRoute::Native(1),
            policy: SettlementPolicy::ConservingV1,
            funding: None,
            marking: None,
            liquidation: None,
            amm: None,
            contract_binding: None,
            source_consensus: Some(SourceConsensusConfig {
                zk_verify: Some(fee),
                bootstrap_commitment: self.bootstrap_commitment,
                catalog_bootstrap_commitment: None,
                policy: SourceConsensusPolicy::ConservingSequentialV1,
            }),
        };
        Ok(EconomicChainConfig {
            economics,
            admin: self.admin.clone(),
            permitted_spot_properties: BTreeSet::new(),
            rollback_limit: ROLLBACK_LIMIT,
        })
    }

    fn expected_head(&self) -> EconomicHead {
        EconomicHead {
            sequence: self.head_sequence,
            tip: Tip {
                height: self.head_height,
                id: self.head_hash,
            },
            commitment: self.head_commitment,
        }
    }

    fn update_head(&mut self, head: EconomicHead) {
        self.head_sequence = head.sequence;
        self.head_height = head.tip.height;
        self.head_hash = head.tip.id;
        self.head_commitment = head.commitment;
        self.last_scanned_height = head.tip.height;
        self.stalled_height = None;
        self.stalled_reason = None;
    }

    fn save(&self, state_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(state_dir).map_err(|e| format!("create state-dir: {e}"))?;
        let props: Vec<(String, JsonValue)> = self
            .properties
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Number(v.to_string())))
            .collect();
        let bonds: Vec<(String, JsonValue)> = self
            .member_bonds
            .iter()
            .map(|(k, v)| (k.to_string(), JsonValue::Number(v.to_string())))
            .collect();
        let slashes: Vec<(String, JsonValue)> = self
            .slashed_events
            .iter()
            .map(|(k, signers)| {
                let arr = signers
                    .iter()
                    .map(|id| JsonValue::Number(id.to_string()))
                    .collect();
                (k.clone(), JsonValue::Array(arr))
            })
            .collect();
        let mut fields = vec![
            ("chain_id".into(), JsonValue::Str(self.chain_id.clone())),
            ("da_mode".into(), JsonValue::Str(self.da_mode.clone())),
            (
                "window_blocks".into(),
                JsonValue::Number(self.window_blocks.to_string()),
            ),
            (
                "last_scanned_height".into(),
                JsonValue::Number(self.last_scanned_height.to_string()),
            ),
            ("initialized".into(), JsonValue::Bool(self.initialized)),
            (
                "anchor_height".into(),
                JsonValue::Number(self.anchor_height.to_string()),
            ),
            (
                "anchor_hash".into(),
                JsonValue::Str(block_id_text(self.anchor_hash)),
            ),
            (
                "admin".into(),
                JsonValue::Str(self.admin.as_str().to_owned()),
            ),
            (
                "collateral_property".into(),
                JsonValue::Number(self.collateral_property.to_string()),
            ),
            (
                "bootstrap_commitment".into(),
                JsonValue::Str(encode_hex(&self.bootstrap_commitment)),
            ),
            (
                "head_sequence".into(),
                JsonValue::Number(self.head_sequence.to_string()),
            ),
            (
                "head_height".into(),
                JsonValue::Number(self.head_height.to_string()),
            ),
            (
                "head_hash".into(),
                JsonValue::Str(block_id_text(self.head_hash)),
            ),
            (
                "head_commitment".into(),
                JsonValue::Str(encode_hex(&self.head_commitment)),
            ),
            ("properties".into(), JsonValue::Object(props)),
            ("member_bonds".into(), JsonValue::Object(bonds)),
            ("slashed_events".into(), JsonValue::Object(slashes)),
        ];
        if let Some(sh) = self.stalled_height {
            fields.push(("stalled_height".into(), JsonValue::Number(sh.to_string())));
        } else {
            fields.push(("stalled_height".into(), JsonValue::Null));
        }
        if let Some(sr) = &self.stalled_reason {
            fields.push(("stalled_reason".into(), JsonValue::Str(sr.clone())));
        } else {
            fields.push(("stalled_reason".into(), JsonValue::Null));
        }
        let dst = state_dir.join(META_FILE);
        let tmp = state_dir.join(format!("{META_FILE}.tmp"));
        fs::write(&tmp, JsonValue::Object(fields).to_json_string())
            .map_err(|e| format!("write meta tmp: {e}"))?;
        fs::rename(&tmp, &dst).map_err(|e| format!("rename meta: {e}"))?;
        Ok(())
    }

    fn load(state_dir: &Path) -> Result<Option<Self>, String> {
        let path = state_dir.join(META_FILE);
        if !path.is_file() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path).map_err(|e| format!("read meta: {e}"))?;
        let root = parse_json(&text).map_err(|e| format!("parse meta JSON: {e}"))?;
        let str_field = |name: &str| -> Result<String, String> {
            root.field(name)
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("missing string field '{name}' in meta"))
        };
        let u64_field = |name: &str| -> Result<u64, String> {
            root.field(name)
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| format!("missing u64 field '{name}' in meta"))
        };
        let chain_id = str_field("chain_id")?;
        let da_mode = str_field("da_mode")?;
        let window_blocks = root
            .field("window_blocks")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(DEFAULT_WINDOW_BLOCKS);
        let last_scanned_height = u64_field("last_scanned_height")?;
        let initialized = root
            .field("initialized")
            .and_then(JsonValue::as_bool)
            .ok_or("missing 'initialized' in meta")?;
        let anchor_height = u64_field("anchor_height")?;
        let anchor_hash =
            parse_block_id(&str_field("anchor_hash")?).map_err(|_| "invalid anchor_hash")?;
        let admin = AccountId::try_from(str_field("admin")?.as_str())
            .map_err(|_| "invalid admin in meta")?;
        let collateral_property = u32::try_from(u64_field("collateral_property")?)
            .map_err(|_| "invalid collateral_property")?;
        let bootstrap_commitment = decode_hex_fixed::<32>(&str_field("bootstrap_commitment")?)
            .ok_or("invalid bootstrap_commitment")?;
        let head_sequence = u64_field("head_sequence")?;
        let head_height = u64_field("head_height")?;
        let head_hash =
            parse_block_id(&str_field("head_hash")?).map_err(|_| "invalid head_hash")?;
        let head_commitment = decode_hex_fixed::<32>(&str_field("head_commitment")?)
            .ok_or("invalid head_commitment")?;
        let mut properties = BTreeMap::new();
        if let Some(obj) = root.field("properties").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let Some(id) = v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                    properties.insert(k.clone(), id);
                }
            }
        }
        let mut member_bonds = BTreeMap::new();
        if let Some(obj) = root.field("member_bonds").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let (Ok(id), Some(amt)) = (k.parse::<u8>(), v.as_u64()) {
                    member_bonds.insert(id, amt);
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
        let stalled_height = root.field("stalled_height").and_then(JsonValue::as_u64);
        let stalled_reason = root
            .field("stalled_reason")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        Ok(Some(Self {
            chain_id,
            da_mode,
            window_blocks,
            last_scanned_height,
            initialized,
            anchor_height,
            anchor_hash,
            admin,
            collateral_property,
            bootstrap_commitment,
            head_sequence,
            head_height,
            head_hash,
            head_commitment,
            properties,
            stalled_height,
            stalled_reason,
            member_bonds,
            slashed_events,
        }))
    }
}

// ---------------------------------------------------------------------------
// Bitcoin RPC & Helper Functions
// ---------------------------------------------------------------------------

fn parse_rpc_endpoint(url_or_addr: &str) -> Result<SocketAddr, String> {
    let trimmed = url_or_addr
        .trim()
        .strip_prefix("http://")
        .unwrap_or(url_or_addr.trim());
    let host_port = trimmed.split('/').next().unwrap_or(trimmed);
    if let Ok(sock) = host_port.parse::<SocketAddr>() {
        return Ok(sock);
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            let port: u16 = port_str.parse().map_err(|_| "invalid RPC port")?;
            return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
    }
    Err(format!("invalid RPC address '{url_or_addr}'"))
}

fn rpc_block_count(client: &mut RpcClient) -> Result<u64, String> {
    client
        .call("getblockcount", &[], false)
        .map_err(|e| format!("getblockcount failed: {e}"))?
        .as_u64()
        .map_err(|_| "getblockcount returned non-integer".into())
}

fn rpc_block_hash_hex(client: &mut RpcClient, height: u64) -> Result<String, String> {
    client
        .call("getblockhash", &[RpcValue::unsigned(height)], false)
        .map_err(|e| format!("getblockhash({height}) failed: {e}"))?
        .as_string()
        .map_err(|_| "getblockhash returned non-string".into())
}

fn rpc_block_hash(client: &mut RpcClient, height: u64) -> Result<BlockId, String> {
    let val = rpc_block_hash_hex(client, height)?;
    parse_block_id(&val).map_err(|_| format!("invalid block hash '{val}'"))
}

fn rpc_block_hash_display_bytes(client: &mut RpcClient, height: u64) -> Result<[u8; 32], String> {
    let val = rpc_block_hash_hex(client, height)?;
    decode_hex_fixed::<32>(&val).ok_or_else(|| format!("invalid 32B block hash hex '{val}'"))
}

fn rpc_raw_block(client: &mut RpcClient, hash: BlockId) -> Result<Vec<u8>, String> {
    let hex = client
        .call(
            "getblock",
            &[
                RpcValue::string(&block_id_text(hash)).map_err(|e| e.to_string())?,
                RpcValue::unsigned(0),
            ],
            false,
        )
        .map_err(|e| format!("getblock({}, 0) failed: {e}", block_id_text(hash)))?
        .as_string()
        .map_err(|_| "getblock(0) returned non-string")?;
    decode_hex(&hex).map_err(|_| "invalid raw block hex".into())
}

struct LazyRpcPrevouts<'a> {
    client: &'a mut RpcClient,
    block: BlockId,
    loaded: Option<RpcPrevoutSource>,
    error: Option<String>,
}

impl ParentOutputSource for LazyRpcPrevouts<'_> {
    fn parent_output(
        &mut self,
        outpoint: &ParentOutpoint,
    ) -> Result<Option<ParentOutput>, ParentSourceError> {
        if self.error.is_some() {
            return Err(ParentSourceError::Unavailable);
        }
        if self.loaded.is_none() {
            match RpcPrevoutSource::fetch(self.client, self.block) {
                Ok(src) => self.loaded = Some(src),
                Err(err) => {
                    self.error = Some(err.to_string());
                    return Err(ParentSourceError::Unavailable);
                }
            }
        }
        self.loaded
            .as_mut()
            .expect("loaded")
            .parent_output(outpoint)
    }
}

fn parse_parent_hash_from_raw_block(raw_block: &[u8]) -> Result<BlockId, String> {
    if raw_block.len() < 80 {
        return Err("raw block shorter than 80-byte header".into());
    }
    let mut parent = [0u8; 32];
    parent.copy_from_slice(&raw_block[4..36]);
    parent.reverse();
    Ok(BlockId(parent))
}

/// Materialize an L1-extracted `InBandCompleteBundle` into `dst_dir` after verifying
/// `keccak256(proof_bytes) == expected_proof_hash` and policy `vk_hash` + `linear_form_hash`.
fn materialize_verified_inband_bundle(
    dst_dir: &Path,
    expected_proof_hash: &[u8; 32],
    expected_vk_hash: &[u8; 32],
    bundle: &InBandCompleteBundle,
) -> Result<(), &'static str> {
    if keccak256(&bundle.proof_bytes) != *expected_proof_hash {
        return Err("inband_proof_hash_mismatch");
    }
    let pol_str = core::str::from_utf8(&bundle.policy_bytes).map_err(|_| "malformed_policy")?;
    let pol_json = parse_json(pol_str).map_err(|_| "malformed_policy")?;
    let vk_hex = encode_hex(expected_vk_hash);
    if pol_json.field("vk_hash").and_then(JsonValue::as_str) != Some(vk_hex.as_str()) {
        return Err("inband_policy_vk_mismatch");
    }
    let lf_hex = pol_json
        .field("linear_form_hash")
        .and_then(JsonValue::as_str)
        .ok_or("malformed_policy")?;
    let _ = decode_hex_fixed::<32>(lf_hex).ok_or("malformed_policy")?;

    let ph_hex = encode_hex(expected_proof_hash);
    fs::create_dir_all(dst_dir).map_err(|_| "mkdir_l1_cache_failed")?;
    fs::write(dst_dir.join(format!("{ph_hex}.proof")), &bundle.proof_bytes)
        .map_err(|_| "write_proof_failed")?;
    fs::write(
        dst_dir.join(format!("{ph_hex}.manifest.json")),
        &bundle.manifest_bytes,
    )
    .map_err(|_| "write_manifest_failed")?;
    fs::write(dst_dir.join(format!("{vk_hex}.policy.json")), &bundle.policy_bytes)
        .map_err(|_| "write_policy_failed")?;
    fs::write(dst_dir.join(format!("{lf_hex}.lf.json")), &bundle.lf_bytes)
        .map_err(|_| "write_lf_failed")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// State JSON Projection
// ---------------------------------------------------------------------------

fn stall_to_json(s: &StallDetail) -> JsonValue {
    JsonValue::Object(vec![
        (
            "blocked_height".into(),
            JsonValue::Number(s.blocked_height.to_string()),
        ),
        ("txid".into(), JsonValue::Str(s.txid_hex.clone())),
        ("vault_id".into(), JsonValue::Str(s.vault_id_hex.clone())),
        ("vk_hash".into(), JsonValue::Str(s.vk_hash_hex.clone())),
        (
            "proof_hash".into(),
            JsonValue::Str(s.proof_hash_hex.clone()),
        ),
        (
            "publish_height".into(),
            JsonValue::Number(s.publish_height.to_string()),
        ),
        (
            "deadline_height".into(),
            JsonValue::Number(s.deadline_height.to_string()),
        ),
        (
            "missing_reason".into(),
            JsonValue::Str(s.missing_reason.clone()),
        ),
    ])
}

fn build_state_json(
    meta: &PersistedMeta,
    durable: Option<&DurableEconomicChain>,
    applied_blocks: Option<Vec<JsonValue>>,
    stall: Option<&StallDetail>,
) -> Result<JsonValue, String> {
    let mut props_entries = Vec::new();
    for (ticker, &prop_id) in &meta.properties {
        props_entries.push((ticker.clone(), JsonValue::Number(prop_id.to_string())));
    }
    let bonds_entries: Vec<(String, JsonValue)> = meta
        .member_bonds
        .iter()
        .map(|(id, b)| (id.to_string(), JsonValue::Number(b.to_string())))
        .collect();
    let slashes_entries: Vec<(String, JsonValue)> = meta
        .slashed_events
        .iter()
        .map(|(ph, signers)| {
            (
                ph.clone(),
                JsonValue::Array(
                    signers
                        .iter()
                        .map(|s| JsonValue::Number(s.to_string()))
                        .collect(),
                ),
            )
        })
        .collect();

    let (
        tip_height,
        tip_hash,
        main_hash_hex,
        chain_head_hex,
        next_vault_seq_id,
        balances_json,
        vaults_json,
    ) = if let Some(durable) = durable {
        let chain = durable.chain().map_err(|e| format!("chain read: {e}"))?;
        let head = durable.head().map_err(|e| format!("head read: {e}"))?;
        let state = chain.state();
        let main_hash = compute_consensus_main_hash(state, &meta.properties);
        let next_seq = state.joint().registry().next_zk_slot01_vault_seq_id();

        let mut per_addr: BTreeMap<String, BTreeMap<u32, u128>> = BTreeMap::new();
        for (prop_id, _) in state.ledger().properties() {
            for (account, atoms) in state.ledger().holders_of(prop_id) {
                if account.as_str().starts_with('~') {
                    continue;
                }
                per_addr
                    .entry(account.as_str().to_owned())
                    .or_default()
                    .insert(prop_id.get(), atoms);
            }
        }
        let balances_entries: Vec<(String, JsonValue)> = per_addr
            .into_iter()
            .map(|(addr, by_prop)| {
                let inner: Vec<(String, JsonValue)> = by_prop
                    .into_iter()
                    .map(|(pid, atoms)| (pid.to_string(), JsonValue::Number(atoms.to_string())))
                    .collect();
                (addr, JsonValue::Object(inner))
            })
            .collect();

        let vaults_entries: Vec<(String, JsonValue)> = state
            .joint()
            .registry()
            .zk_slot01_vaults()
            .values()
            .map(|v| {
                let vid_hex = encode_hex(&v.vault_id);
                let escrow = vault_escrow_account(&v.vault_id)
                    .map(|a| a.as_str().to_owned())
                    .unwrap_or_default();
                let obj = JsonValue::Object(vec![
                    ("seq_id".into(), JsonValue::Number(v.seq_id.to_string())),
                    ("vault_id".into(), JsonValue::Str(vid_hex.clone())),
                    (
                        "creator".into(),
                        JsonValue::Str(v.creator.as_str().to_owned()),
                    ),
                    (
                        "property_id".into(),
                        JsonValue::Number(v.property_id.get().to_string()),
                    ),
                    ("balance".into(), JsonValue::Number(v.balance.to_string())),
                    ("nonce".into(), JsonValue::Number(v.nonce.to_string())),
                    ("slot_id".into(), JsonValue::Number(v.slot_id.to_string())),
                    ("vk_hash".into(), JsonValue::Str(encode_hex(&v.vk_hash))),
                    ("escrow_account".into(), JsonValue::Str(escrow)),
                ]);
                (vid_hex, obj)
            })
            .collect();

        (
            head.tip.height,
            block_id_text(head.tip.id),
            encode_hex(&main_hash),
            encode_hex(&head.commitment),
            next_seq,
            JsonValue::Object(balances_entries),
            JsonValue::Object(vaults_entries),
        )
    } else {
        (
            meta.last_scanned_height,
            block_id_text(BlockId([0; 32])),
            encode_hex(&[0u8; 32]),
            encode_hex(&[0u8; 32]),
            1u32,
            JsonValue::Object(Vec::new()),
            JsonValue::Object(Vec::new()),
        )
    };

    let is_stalled = stall.is_some() || meta.stalled_height.is_some();
    let sync_status = if is_stalled {
        "stalled_missing_committed_data"
    } else {
        "synced"
    };

    let mut fields = vec![
        ("chain_id".into(), JsonValue::Str(meta.chain_id.clone())),
        ("da_mode".into(), JsonValue::Str(meta.da_mode.clone())),
        ("sync_status".into(), JsonValue::Str(sync_status.to_owned())),
        (
            "window_blocks".into(),
            JsonValue::Number(meta.window_blocks.to_string()),
        ),
        (
            "tip_height".into(),
            JsonValue::Number(tip_height.to_string()),
        ),
        ("tip_hash".into(), JsonValue::Str(tip_hash)),
        ("main_hash".into(), JsonValue::Str(main_hash_hex)),
        (
            "chain_head_commitment".into(),
            JsonValue::Str(chain_head_hex),
        ),
        (
            "next_vault_seq_id".into(),
            JsonValue::Number(next_vault_seq_id.to_string()),
        ),
        ("properties".into(), JsonValue::Object(props_entries)),
        ("balances".into(), balances_json),
        ("vaults".into(), vaults_json),
        ("member_bonds".into(), JsonValue::Object(bonds_entries)),
        ("slashed_events".into(), JsonValue::Object(slashes_entries)),
    ];
    if let Some(sh) = meta.stalled_height {
        fields.push(("stalled_height".into(), JsonValue::Number(sh.to_string())));
    }
    if let Some(sr) = &meta.stalled_reason {
        fields.push(("stalled_reason".into(), JsonValue::Str(sr.clone())));
    }
    if let Some(st) = stall {
        fields.push(("stall".into(), stall_to_json(st)));
    }
    if let Some(blocks) = applied_blocks {
        fields.push(("applied_blocks".into(), JsonValue::Array(blocks)));
    }
    Ok(JsonValue::Object(fields))
}

fn cmd_state(args: &[String]) -> Result<(), String> {
    let flags = FlagMap::parse(args, &[])?;
    let state_dir = PathBuf::from(
        flags
            .get_any(&["--state-dir", "--data-dir"])
            .ok_or("missing required option '--state-dir'")?,
    );
    let Some(meta) = PersistedMeta::load(&state_dir)? else {
        return Err(format!(
            "state directory '{}' is not initialized",
            state_dir.display()
        ));
    };
    let durable = if meta.initialized {
        let cfg = meta.economic_chain_config()?;
        let (chain, _) = DurableEconomicChain::load(
            &state_dir.join(JOURNAL_SUBDIR),
            cfg,
            meta.expected_head(),
            Recovery::RejectIncompleteTail,
        )
        .map_err(|e| format!("failed to load durable chain: {e}"))?;
        Some(chain)
    } else {
        None
    };
    let json = build_state_json(&meta, durable.as_ref(), None, None)?;
    println!("{}", json.to_json_string());
    Ok(())
}

fn cmd_sync(args: &[String]) -> Result<(), String> {
    let flags = FlagMap::parse(args, &[])?;
    let rpc_str = flags
        .get_any(&["--rpc-url", "--rpc-addr"])
        .unwrap_or("http://127.0.0.1:18443/");
    let endpoint = parse_rpc_endpoint(rpc_str)?;

    let auth = if let Some(cookie) = flags.get("--cookie-file") {
        RpcAuth::Cookie(PathBuf::from(cookie))
    } else {
        let user = flags
            .get("--rpc-user")
            .map(str::to_owned)
            .ok_or("missing --rpc-user")?;
        let password = flags
            .get("--rpc-password")
            .map(str::to_owned)
            .ok_or("missing --rpc-password")?;
        RpcAuth::Basic {
            username: user,
            password,
        }
    };

    let state_dir = PathBuf::from(
        flags
            .get_any(&["--state-dir", "--data-dir"])
            .ok_or("missing required option '--state-dir'")?,
    );
    let sidecar_dir = flags
        .get("--sidecar-dir")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os(SLOT01_SIDECAR_DIR_ENV).map(PathBuf::from))
        .ok_or("missing --sidecar-dir")?;
    let verifier_bin = flags
        .get("--verifier-bin")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os(SLOT01_BIN_ENV).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("tl-whir-slot01"));
    let da_mode = DaMode::parse(flags.get("--da-mode").unwrap_or("bitcoin-inband"))?;
    let committee_cfg = match (da_mode, flags.get("--da-committee")) {
        (DaMode::QuorumDa, Some(p)) => Some(DaCommitteeConfig::load_from(Path::new(p))?),
        (DaMode::QuorumDa, None) => {
            return Err("--da-committee <JSON> is required for --da-mode quorum-da".into());
        }
        _ => None,
    };
    let timeout_ms: u64 = flags
        .get("--verify-timeout-ms")
        .map(|s| s.parse::<u64>().map_err(|_| "invalid --verify-timeout-ms"))
        .transpose()?
        .unwrap_or(DEFAULT_SLOT01_VERIFY_TIMEOUT_MS);
    let window_blocks: u32 = flags
        .get("--window-blocks")
        .map(|s| s.parse::<u32>().map_err(|_| "invalid --window-blocks"))
        .transpose()?
        .unwrap_or(DEFAULT_WINDOW_BLOCKS);
    let chain_id_str = flags.get("--chain-id").unwrap_or("REGT");
    if chain_id_str.len() != 4 || !chain_id_str.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("--chain-id must be 4 printable ASCII bytes".into());
    }
    let mut chain_id = [0u8; 4];
    chain_id.copy_from_slice(chain_id_str.as_bytes());

    let mut client = RpcClient::new(
        endpoint,
        auth,
        None,
        Duration::from_secs(30),
        TradeLayerMainnet::Bitcoin,
    )
    .map_err(|e| format!("invalid RPC client config: {e}"))?;

    let mut meta = PersistedMeta::load(&state_dir)?
        .unwrap_or_else(|| PersistedMeta::uninitialized(chain_id_str.to_owned(), da_mode, window_blocks));
    meta.window_blocks = window_blocks;
    meta.da_mode = da_mode.as_str().to_owned();
    if let Some(cfg) = &committee_cfg {
        meta.init_bonds_if_empty(cfg);
    }

    let journal_root = state_dir.join(JOURNAL_SUBDIR);
    let l1_cache_dir = state_dir.join(L1_CACHE_SUBDIR);

    let mut durable: Option<DurableEconomicChain> = if meta.initialized {
        let cfg = meta.economic_chain_config()?;
        let (chain, _) = DurableEconomicChain::load(
            &journal_root,
            cfg,
            meta.expected_head(),
            Recovery::RejectIncompleteTail,
        )
        .map_err(|e| format!("failed to load durable chain: {e}"))?;
        Some(chain)
    } else {
        None
    };

    let best_height = match flags.get("--end-height") {
        Some(s) => s.parse::<u64>().map_err(|_| "invalid --end-height")?,
        None => rpc_block_count(&mut client)?,
    };

    // Automatic RPC reorg detection.
    if let Some(d) = durable.as_mut() {
        let current_tip = d.chain().map_err(|e| format!("chain: {e}"))?.tip();
        if current_tip.height > best_height
            || rpc_block_hash(&mut client, current_tip.height)? != current_tip.id
        {
            let floor = d
                .chain()
                .map_err(|e| format!("chain: {e}"))?
                .rollback_floor();
            let mut h = current_tip.height.min(best_height);
            let mut common = None;
            while h >= floor.height {
                let chain_hash = if h == floor.height {
                    floor.id
                } else {
                    let frames = &d
                        .chain()
                        .map_err(|e| format!("chain: {e}"))?
                        .state()
                        .source_consensus_state()
                        .frames;
                    let idx = (h - meta.anchor_height - 1) as usize;
                    frames
                        .get(idx)
                        .map(|f| f.header.id)
                        .ok_or("reorg rollback window corrupted")?
                };
                if rpc_block_hash(&mut client, h)? == chain_hash {
                    common = Some(Tip {
                        height: h,
                        id: chain_hash,
                    });
                    break;
                }
                if h == 0 {
                    break;
                }
                h -= 1;
            }
            let target = common.ok_or("reorg exceeds rollback window")?;
            let head = d.head().map_err(|e| format!("head: {e}"))?;
            let new_head = d
                .rollback_to(head, target)
                .map_err(|e| format!("reorg rollback failed: {e}"))?;
            meta.update_head(new_head);
            meta.save(&state_dir)?;
        }
    }

    let start_height = if let Some(d) = durable.as_ref() {
        d.chain().map_err(|e| format!("chain: {e}"))?.tip().height + 1
    } else {
        meta.last_scanned_height + 1
    };

    let mut applied_blocks = Vec::new();
    let mut stalled_detail: Option<StallDetail> = None;

    for height in start_height..=best_height {
        let block_id = rpc_block_hash(&mut client, height)?;
        let raw_block = rpc_raw_block(&mut client, block_id)?;
        let parent_id = parse_parent_hash_from_raw_block(&raw_block)?;

        let admission_ctx = AdmissionContext {
            height,
            block: block_id,
            parent: parent_id,
            pow: BitcoinPowProfile::RegtestLike,
            rules: BitcoinWitnessRules::SegwitActive,
            network: AdmissionNetwork::Regtest,
        };
        let mut prevouts = LazyRpcPrevouts {
            client: &mut client,
            block: block_id,
            loaded: None,
            error: None,
        };
        let (rows, outcomes) =
            admit_raw_block_source_transactions(&raw_block, &admission_ctx, &mut prevouts, true)
                .map_err(|e| format!("admission failed at height {height}: {e}"))?;
        if let Some(err) = prevouts.error {
            return Err(format!("prevout fetch failed at height {height}: {err}"));
        }

        if durable.is_none() {
            let mut issued: Vec<(TxId, AccountId, String, u128, PropertyKind)> = Vec::new();
            for row in &rows {
                if row
                    .payload
                    .starts_with(tradelayer_core::zk_verify::ZK_ROW_PREFIX)
                {
                    continue;
                }
                let raw_tl = format!("tl{}", row.payload);
                if let Ok(ParsedTransaction::Issue {
                    initial_tokens,
                    ticker,
                    managed,
                    ..
                }) = wire::parse_typed(&raw_tl)
                {
                    if let tradelayer_core::validity_source::SourceValue::String(addr) = &row.sender
                    {
                        if let Ok(issuer) = AccountId::try_from(addr.as_str()) {
                            if initial_tokens > 0 && !ticker.is_empty() {
                                let kind = if managed {
                                    PropertyKind::Managed
                                } else {
                                    PropertyKind::Fixed
                                };
                                issued.push((row.txid, issuer, ticker, initial_tokens, kind));
                            }
                        }
                    }
                }
            }
            if issued.is_empty() {
                meta.last_scanned_height = height;
                continue;
            }
            let mut ledger = Ledger::new();
            let first_admin = issued[0].1.clone();
            for (next_prop, (txid, issuer, ticker, initial_atoms, kind)) in
                (1_u32..).zip(issued.iter())
            {
                let prop_id =
                    PropertyId::try_from(next_prop).map_err(|_| "property id overflow")?;
                ledger
                    .apply(
                        *txid,
                        Operation::CreateProperty {
                            id: prop_id,
                            issuer: issuer.clone(),
                            kind: *kind,
                            initial_atoms: *initial_atoms,
                        },
                    )
                    .map_err(|e| format!("bootstrap CreateProperty failed: {e}"))?;
                meta.properties.insert(ticker.clone(), next_prop);
            }
            let joint = JointProtocolState::from_bootstrap_unverified(
                TradeLayerMainnet::Bitcoin,
                first_admin.clone(),
                ledger.clone(),
                BTreeSet::new(),
            )
            .map_err(|e| format!("bootstrap joint failed: {e}"))?;
            let bootstrap_commitment = EconomicState::source_bootstrap_commitment(&joint)
                .map_err(|e| format!("bootstrap commitment failed: {e}"))?;

            meta.initialized = true;
            meta.anchor_height = height;
            meta.anchor_hash = block_id;
            meta.admin = first_admin;
            meta.collateral_property = 1;
            meta.bootstrap_commitment = bootstrap_commitment;

            let cfg = meta.economic_chain_config()?;
            let economic_chain = EconomicChain::new_unverified(cfg, ledger)
                .map_err(|e| format!("bootstrap EconomicChain failed: {e}"))?;
            let anchor_tip = Tip {
                height,
                id: block_id,
            };
            fs::create_dir_all(&journal_root).map_err(|e| format!("mkdir journal: {e}"))?;
            let d = DurableEconomicChain::initialize(&journal_root, economic_chain, anchor_tip)
                .map_err(|e| format!("DurableEconomicChain::initialize failed: {e}"))?;
            let head = d.head().map_err(|e| format!("head: {e}"))?;
            meta.update_head(head);
            meta.save(&state_dir)?;

            applied_blocks.push(JsonValue::Object(vec![
                ("height".into(), JsonValue::Number(height.to_string())),
                ("hash".into(), JsonValue::Str(block_id_text(block_id))),
                (
                    "bootstrap_issuances".into(),
                    JsonValue::Number(issued.len().to_string()),
                ),
            ]));
            durable = Some(d);
            continue;
        }

        let tx_locktimes = extract_block_tx_locktimes(&raw_block)?;
        let envelopes = extract_tlda_envelopes_from_raw_block(&raw_block)?;
        let mut inband_bundles: BTreeMap<[u8; 32], InBandCompleteBundle> = BTreeMap::new();
        let mut quorum_certs: BTreeMap<[u8; 32], QuorumDaCertificate> = BTreeMap::new();
        for env in envelopes {
            if env.kind == TLDA_KIND_COMPLETE_BUNDLE {
                if let Some(bundle) = InBandCompleteBundle::decode(&env.payload) {
                    if keccak256(&bundle.proof_bytes) == env.tag_hash {
                        inband_bundles.insert(env.tag_hash, bundle);
                    }
                }
            } else if env.kind == TLDA_KIND_QUORUM_CERT {
                if let Some(cert) = QuorumDaCertificate::decode(&env.payload) {
                    if cert.statement.proof_hash == env.tag_hash {
                        quorum_certs.insert(env.tag_hash, cert);
                    }
                }
            }
        }

        let d = durable.as_mut().expect("initialized");
        let mut forced_rejects: BTreeMap<[u8; 32], Slot01Reject> = BTreeMap::new();
        let mut per_proof_override: BTreeMap<[u8; 32], PathBuf> = BTreeMap::new();
        let mut anchor_hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
        let mut tx_anchor_heights: BTreeMap<([u8; 32], u64, [u8; 32]), u32> = BTreeMap::new();
        let mut pending_slashes: Vec<(String, Vec<u8>)> = Vec::new();

        for row in &rows {
            if let Some(frame_bytes) = parse_zk_row_payload(&row.payload) {
                if let Ok(ZkNodeFrame::Settle(settle)) = ZkNodeFrame::decode(&frame_bytes) {
                    let ah = tx_locktimes.get(&row.txid).copied().unwrap_or(0);
                    tx_anchor_heights
                        .insert((settle.proof_hash, settle.nonce, settle.payout_commitment), ah);
                    if ah > 0 && ah < MAX_BLOCK_HEIGHT_LOCKTIME {
                        let ah_u64 = u64::from(ah);
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            anchor_hashes.entry(ah_u64)
                        {
                            e.insert(rpc_block_hash_display_bytes(&mut client, ah_u64)?);
                        }
                    }
                }
            }
        }

        match da_mode {
            DaMode::HashOnly => {
                let current_state = d.chain().map_err(|e| format!("chain: {e}"))?.state();
                if let Err(stall) = preflight_block_availability(
                    current_state,
                    height,
                    window_blocks,
                    &rows,
                    &tx_locktimes,
                    &sidecar_dir,
                ) {
                    meta.stalled_height = Some(stall.blocked_height);
                    meta.stalled_reason = Some(stall.missing_reason.clone());
                    meta.save(&state_dir)?;
                    stalled_detail = Some(*stall);
                    break;
                }
            }
            DaMode::BitcoinInBand => {
                // Scheme A: ZERO stall states! Every eligible in-window settlement MUST carry its
                // complete 4-artifact bundle inside the Bitcoin block's `TLDA 0x05` witness envelope.
                let current_state = d.chain().map_err(|e| format!("chain: {e}"))?.state();
                let registry = current_state.joint().registry();
                for row in &rows {
                    let Some(frame_bytes) = parse_zk_row_payload(&row.payload) else {
                        continue;
                    };
                    let Ok(ZkNodeFrame::Settle(settle)) = ZkNodeFrame::decode(&frame_bytes) else {
                        continue;
                    };
                    let vault_opt = match settle.vault_id {
                        VaultIdRef::SeqId(seq) => registry.zk_slot01_vault_by_seq_id(seq),
                        VaultIdRef::Full(full) => registry.zk_slot01_vault(&full),
                    };
                    let Some(vault) = vault_opt else {
                        continue;
                    };
                    if settle.nonce != vault.nonce + 1 {
                        continue;
                    }
                    let ah = tx_locktimes.get(&row.txid).copied().unwrap_or(0);
                    if ah == 0 || ah >= MAX_BLOCK_HEIGHT_LOCKTIME {
                        continue;
                    }
                    let ph = ah + 1;
                    let dl = ph.saturating_add(window_blocks);
                    if height < u64::from(ph) || height > u64::from(dl) {
                        continue;
                    }
                    // Pure L1 check: extract ONLY from this block's `TLDA 0x05` witness envelope!
                    if let Some(bundle) = inband_bundles.get(&settle.proof_hash) {
                        if materialize_verified_inband_bundle(
                            &l1_cache_dir,
                            &settle.proof_hash,
                            &vault.vk_hash,
                            bundle,
                        )
                        .is_ok()
                        {
                            per_proof_override.insert(settle.proof_hash, l1_cache_dir.clone());
                        } else {
                            forced_rejects.insert(settle.proof_hash, Slot01Reject::ProofHashMismatch);
                        }
                    } else {
                        // Missing in-band witness -> deterministic L1 reject, ZERO STALL!
                        forced_rejects.insert(settle.proof_hash, Slot01Reject::MissingProofBlob);
                    }
                }
            }
            DaMode::QuorumDa => {
                // Scheme B: Certificate-gated admission + minority-fault off-chain fetch +
                // bounded L1 challenge/witness-fallback/slashing recovery!
                let cfg = committee_cfg.as_ref().expect("quorum committee");
                let current_state = d.chain().map_err(|e| format!("chain: {e}"))?.state();
                let registry = current_state.joint().registry();
                let mut stall_opt: Option<StallDetail> = None;

                for row in &rows {
                    let Some(frame_bytes) = parse_zk_row_payload(&row.payload) else {
                        continue;
                    };
                    let Ok(ZkNodeFrame::Settle(settle)) = ZkNodeFrame::decode(&frame_bytes) else {
                        continue;
                    };
                    let vault_opt = match settle.vault_id {
                        VaultIdRef::SeqId(seq) => registry.zk_slot01_vault_by_seq_id(seq),
                        VaultIdRef::Full(full) => registry.zk_slot01_vault(&full),
                    };
                    let Some(vault) = vault_opt else {
                        continue;
                    };
                    if settle.nonce != vault.nonce + 1 {
                        continue;
                    }
                    let ah = tx_locktimes.get(&row.txid).copied().unwrap_or(0);
                    if ah == 0 || ah >= MAX_BLOCK_HEIGHT_LOCKTIME {
                        continue;
                    }
                    let ph = ah + 1;
                    let dl = ph.saturating_add(window_blocks);
                    if height < u64::from(ph) || height > u64::from(dl) {
                        continue;
                    }
                    let anchor_hash = *anchor_hashes
                        .get(&u64::from(ah))
                        .ok_or("missing anchor hash")?;

                    // 1. Check L1 `3-of-5` PQ SHRINCS DA Quorum Certificate in block `H`!
                    let expected_stmt = DaAttestationStatement {
                        chain_id,
                        vault_id: vault.vault_id,
                        nonce: settle.nonce,
                        proof_hash: settle.proof_hash,
                        raw_payout_commitment: settle.payout_commitment,
                        publish_height: ph,
                        deadline_height: dl,
                        anchor_block_hash: anchor_hash,
                        payload_bytes_len: 0,
                    };
                    let verified_signers = match quorum_certs.get(&settle.proof_hash) {
                        Some(cert) => match cert.verify_against(cfg, &expected_stmt) {
                            Ok(signers) => signers,
                            Err(_) => {
                                // Invalid/insufficient cert -> pure L1 reject, ZERO STALL!
                                forced_rejects
                                    .insert(settle.proof_hash, Slot01Reject::ManifestFieldMismatch);
                                continue;
                            }
                        },
                        None => {
                            // Uncertified withholding attack -> pure L1 reject, ZERO STALL!
                            forced_rejects
                                .insert(settle.proof_hash, Slot01Reject::ManifestFieldMismatch);
                            continue;
                        }
                    };

                    // 2. Scan Bitcoin L1 window `[height, min(best_height, height + challenge_blocks)]`
                    //    for either an explicit `"TLCH"` availability challenge OR a Scheme A `0x05` rescue!
                    let chal_deadline = height.saturating_add(cfg.challenge_blocks);
                    let scan_end = best_height.min(chal_deadline);
                    let mut challenged_on_l1 = false;
                    let mut l1_rescue_bundle: Option<InBandCompleteBundle> =
                        inband_bundles.get(&settle.proof_hash).cloned();

                    for fh in (height + 1)..=scan_end {
                        let f_bid = rpc_block_hash(&mut client, fh)?;
                        let f_raw = rpc_raw_block(&mut client, f_bid)?;
                        if extract_da_challenges_from_raw_block(&f_raw)?
                            .contains(&settle.proof_hash)
                        {
                            challenged_on_l1 = true;
                        }
                        if l1_rescue_bundle.is_none() {
                            for env in extract_tlda_envelopes_from_raw_block(&f_raw)? {
                                if env.kind == TLDA_KIND_COMPLETE_BUNDLE
                                    && env.tag_hash == settle.proof_hash
                                {
                                    if let Some(b) = InBandCompleteBundle::decode(&env.payload) {
                                        if keccak256(&b.proof_bytes) == settle.proof_hash {
                                            l1_rescue_bundle = Some(b);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 3. Deterministic L1-first resolution when challenged on L1 (guarantees
                    //    Cold Node D matches Live Nodes A/B/C even if colluders leak late!):
                    if challenged_on_l1 {
                        if let Some(rescue) = &l1_rescue_bundle {
                            if materialize_verified_inband_bundle(
                                &l1_cache_dir,
                                &settle.proof_hash,
                                &vault.vk_hash,
                                rescue,
                            )
                            .is_ok()
                            {
                                per_proof_override.insert(settle.proof_hash, l1_cache_dir.clone());
                                continue;
                            }
                        }
                        if best_height < chal_deadline {
                            stall_opt = Some(StallDetail {
                                blocked_height: height,
                                txid_hex: encode_hex(&row.txid.as_bytes()),
                                vault_id_hex: encode_hex(&vault.vault_id),
                                vk_hash_hex: encode_hex(&vault.vk_hash),
                                proof_hash_hex: encode_hex(&settle.proof_hash),
                                publish_height: ph,
                                deadline_height: dl,
                                missing_reason: "quorum_challenge_window_open".to_owned(),
                            });
                            break;
                        }
                        // Challenge window expired with NO L1 rescue -> SLASH all `>= t` colluding
                        // signers deterministically & reject settlement cleanly (restores liveness!).
                        pending_slashes.push((encode_hex(&settle.proof_hash), verified_signers));
                        forced_rejects.insert(settle.proof_hash, Slot01Reject::MissingProofBlob);
                        continue;
                    }

                    // 4. Unchallenged certified settlement: check L1 rescue OR off-chain DA sidecar.
                    if let Some(rescue) = &l1_rescue_bundle {
                        if materialize_verified_inband_bundle(
                            &l1_cache_dir,
                            &settle.proof_hash,
                            &vault.vk_hash,
                            rescue,
                        )
                        .is_ok()
                        {
                            per_proof_override.insert(settle.proof_hash, l1_cache_dir.clone());
                            continue;
                        }
                    }

                    // Check off-chain DA sidecar completeness via SAD-06 preflight check.
                    let single_row = [row.clone()];
                    if let Err(mut st) = preflight_block_availability(
                        current_state,
                        height,
                        window_blocks,
                        &single_row,
                        &tx_locktimes,
                        &sidecar_dir,
                    ) {
                        st.missing_reason = format!(
                            "quorum_withholding_signers_{:?}:{}",
                            verified_signers, st.missing_reason
                        );
                        stall_opt = Some(*st);
                        break;
                    }
                }

                if let Some(stall) = stall_opt {
                    meta.stalled_height = Some(stall.blocked_height);
                    meta.stalled_reason = Some(stall.missing_reason.clone());
                    meta.save(&state_dir)?;
                    stalled_detail = Some(stall);
                    break;
                }
            }
        }

        // Apply deterministic bond slashes (Scheme B expired challenge only).
        for (ph_hex, signers) in pending_slashes {
            if !meta.slashed_events.contains_key(&ph_hex) {
                for &id in &signers {
                    meta.member_bonds.insert(id, 0);
                }
                meta.slashed_events.insert(ph_hex, signers);
            }
        }

        let verifier = ModeAwareSlot01Verifier {
            inner: DeterministicWindowedSlot01Verifier {
                bin_path: verifier_bin.clone(),
                sidecar_dir: sidecar_dir.clone(),
                chain_id,
                timeout: Duration::from_millis(timeout_ms),
                block_height: height,
                window_blocks,
                tx_anchor_heights,
                anchor_hashes,
            },
            forced_rejects,
            per_proof_sidecar_override: per_proof_override,
        };

        let head = d.head().map_err(|e| format!("head: {e}"))?;
        let block = UnverifiedSourceBlock {
            network: TradeLayerMainnet::Bitcoin,
            header: BlockHeader {
                height,
                id: block_id,
                parent: parent_id,
            },
            mode: SourceBlockMode::Realtime,
            transactions: rows,
        };
        let (new_head, report) = d
            .apply_source_zk_unverified_block(head, &block, &verifier)
            .map_err(|e| format!("apply block {height} failed: {e}"))?;
        meta.update_head(new_head);
        meta.save(&state_dir)?;

        let receipts_json: Vec<JsonValue> = report
            .receipts
            .iter()
            .map(|r| {
                let disp = match r.disposition {
                    SourceDisposition::Applied => "applied",
                    SourceDisposition::Invalid => "invalid",
                    SourceDisposition::ReturnedError => "returned_error",
                    SourceDisposition::Thrown => "thrown",
                    SourceDisposition::UnsupportedMapping => "unsupported_mapping",
                    SourceDisposition::EconomicRejected => "economic_rejected",
                    SourceDisposition::AlreadyProcessed => "already_processed",
                    SourceDisposition::DependencyUnavailable => "dependency_unavailable",
                };
                JsonValue::Object(vec![
                    ("txid".into(), JsonValue::Str(encode_hex(&r.txid.as_bytes()))),
                    ("position".into(), JsonValue::Number(r.position.to_string())),
                    ("disposition".into(), JsonValue::Str(disp.into())),
                    ("reason".into(), JsonValue::Str(r.reason.clone())),
                ])
            })
            .collect();
        let refused_count = outcomes.iter().filter(|o| !o.is_authenticated()).count();
        applied_blocks.push(JsonValue::Object(vec![
            ("height".into(), JsonValue::Number(height.to_string())),
            ("hash".into(), JsonValue::Str(block_id_text(block_id))),
            (
                "accepted".into(),
                JsonValue::Number(report.accepted.to_string()),
            ),
            (
                "rejected".into(),
                JsonValue::Number(report.rejected.to_string()),
            ),
            (
                "refused_admission".into(),
                JsonValue::Number(refused_count.to_string()),
            ),
            ("receipts".into(), JsonValue::Array(receipts_json)),
        ]));
    }

    if durable.is_none() || stalled_detail.is_none() {
        if stalled_detail.is_none() {
            meta.stalled_height = None;
            meta.stalled_reason = None;
        }
        meta.save(&state_dir)?;
    }

    let json = build_state_json(
        &meta,
        durable.as_ref(),
        Some(applied_blocks),
        stalled_detail.as_ref(),
    )?;
    println!("{}", json.to_json_string());
    Ok(())
}
