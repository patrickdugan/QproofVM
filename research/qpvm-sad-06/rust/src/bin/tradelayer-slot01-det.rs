//! Deterministic Windowed TradeLayer Slot 0x01 Node CLI (`tradelayer-slot01-det`).
//!
//! Wraps the REAL `TradeLayer-Rust` (`tradelayer-core`) admission pipeline
//! (`admit_raw_block_source_transactions`), durable journaled economic chain
//! (`DurableEconomicChain`, `TLRG\x05`, automatic RPC reorg rollback), and real
//! `tl-whir-slot01 verify`, adding QPVM-SAD-06's deterministic availability protocol:
//!
//! 1. **Canonical On-Chain Publication/Settlement Window:** Each `ZK_SETTLE` transaction binds
//!    `anchor_height = tx.nLockTime`, `publish_height = anchor_height + 1`, and
//!    `deadline_height = publish_height + window_blocks` (inclusive), anchored to
//!    `getblockhash(anchor_height)`. Out-of-window transactions are deterministically rejected
//!    purely from Bitcoin L1 block height before reading any sidecar file.
//! 2. **Stall-on-Missing-Committed-Data:** Before applying block `H` to `DurableEconomicChain`,
//!    `preflight_block_availability` verifies that every eligible in-window settlement in block `H`
//!    has all 4 digest-verified committed sidecar artifacts on disk. If any artifact is missing or
//!    hash-mismatched, the node **stalls deterministically at `H - 1`** without advancing tip or
//!    committing an arrival-time-dependent rejection receipt.
//! 3. **Automatic Reorg Recovery (Including While Stalled):** On every `sync`, if the persisted
//!    tip hash disagrees with `bitcoind` (even when stalled on an orphaned fork), the node rolls
//!    back to the canonical common ancestor, clears the stale stall state, and replays cleanly.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use qpvm_sad_deterministic_da::window::{
    extract_block_tx_locktimes, preflight_block_availability, DeterministicWindowedSlot01Verifier,
    StallDetail, DEFAULT_WINDOW_BLOCKS,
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
use tradelayer_core::zk_slot01::{
    compute_consensus_main_hash, decode_hex_fixed, encode_hex, parse_json, vault_escrow_account,
    JsonValue, DEFAULT_SLOT01_VERIFY_TIMEOUT_MS, SLOT01_BIN_ENV, SLOT01_SIDECAR_DIR_ENV,
};
use tradelayer_core::zk_verify::{parse_zk_row_payload, ZkFeePolicy, ZkNodeFrame};

const META_FILE: &str = "slot01_det_meta.json";
const JOURNAL_SUBDIR: &str = "journal";
const ROLLBACK_LIMIT: usize = 64;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("tradelayer-slot01-det error: {err}");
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
         tradelayer-slot01-det sync --rpc-url <URL> [--rpc-user <U> --rpc-password <P> | --cookie-file <PATH>] --state-dir <DIR> --sidecar-dir <DIR> [--verifier-bin <BIN>] [--chain-id REGT] [--window-blocks 4] [--verify-timeout-ms 2000] [--end-height <H>] [--rollback-to-height <H>]\n  \
         tradelayer-slot01-det state --state-dir <DIR>"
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
// Persisted Metadata (Including Explicit Stall State)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PersistedMeta {
    chain_id: String,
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
}

impl PersistedMeta {
    fn uninitialized(chain_id: String, window_blocks: u32) -> Self {
        Self {
            chain_id,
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
        let mut fields = vec![
            ("chain_id".into(), JsonValue::Str(self.chain_id.clone())),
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
        let json = JsonValue::Object(fields);
        let dst = state_dir.join(META_FILE);
        let tmp = state_dir.join(format!("{META_FILE}.tmp"));
        fs::write(&tmp, json.to_json_string()).map_err(|e| format!("write meta tmp: {e}"))?;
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
                let id = v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("invalid property id in meta")?;
                properties.insert(k.clone(), id);
            }
        }
        let stalled_height = root.field("stalled_height").and_then(JsonValue::as_u64);
        let stalled_reason = root
            .field("stalled_reason")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        Ok(Some(Self {
            chain_id,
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
        }))
    }
}

// ---------------------------------------------------------------------------
// Bitcoin Core JSON-RPC & Lazy Prevout Adapter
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
            "state directory '{}' is not initialized (run `sync` first)",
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
            .or_else(|| std::env::var("RPC_USER").ok())
            .or_else(|| std::env::var("TRADELAYER_RPC_USER").ok())
            .ok_or("missing --rpc-user (or --cookie-file / RPC_USER)")?;
        let password = flags
            .get("--rpc-password")
            .map(str::to_owned)
            .or_else(|| std::env::var("RPC_PASS").ok())
            .or_else(|| std::env::var("TRADELAYER_RPC_PASSWORD").ok())
            .ok_or("missing --rpc-password (or --cookie-file / RPC_PASS)")?;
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
        .ok_or("missing --sidecar-dir (or TL_SLOT01_SIDECAR_DIR)")?;
    let verifier_bin = flags
        .get("--verifier-bin")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os(SLOT01_BIN_ENV).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("tl-whir-slot01"));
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
        return Err("--chain-id must be exactly 4 printable ASCII bytes (e.g. REGT)".into());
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
        .unwrap_or_else(|| PersistedMeta::uninitialized(chain_id_str.to_owned(), window_blocks));
    meta.window_blocks = window_blocks;
    let journal_root = state_dir.join(JOURNAL_SUBDIR);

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

    if let Some(rb_str) = flags.get("--rollback-to-height") {
        let target_height: u64 = rb_str
            .parse()
            .map_err(|_| "invalid --rollback-to-height")?;
        let d = durable
            .as_mut()
            .ok_or("cannot rollback an uninitialized chain")?;
        let target_hash = rpc_block_hash(&mut client, target_height)?;
        let head = d.head().map_err(|e| format!("head: {e}"))?;
        let new_head = d
            .rollback_to(
                head,
                Tip {
                    height: target_height,
                    id: target_hash,
                },
            )
            .map_err(|e| format!("rollback failed: {e}"))?;
        meta.update_head(new_head);
        meta.save(&state_dir)?;
        let json = build_state_json(&meta, durable.as_ref(), Some(Vec::new()), None)?;
        println!("{}", json.to_json_string());
        return Ok(());
    }

    let best_height = match flags.get("--end-height") {
        Some(s) => s.parse::<u64>().map_err(|_| "invalid --end-height")?,
        None => rpc_block_count(&mut client)?,
    };

    // Automatic Bitcoin RPC reorg detection (also recovers cleanly if node was stalled on an orphaned fork!).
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

        // --- QPVM-SAD-06 DETERMINISTIC AVAILABILITY PRE-APPLY STALL GATE ---
        let tx_locktimes = extract_block_tx_locktimes(&raw_block)?;
        let d = durable.as_mut().expect("initialized");
        let current_state = d.chain().map_err(|e| format!("chain: {e}"))?.state();
        let publish_heights_needed = match preflight_block_availability(
            current_state,
            height,
            window_blocks,
            &rows,
            &tx_locktimes,
            &sidecar_dir,
        ) {
            Ok(phs) => phs,
            Err(stall) => {
                meta.stalled_height = Some(stall.blocked_height);
                meta.stalled_reason = Some(stall.missing_reason.clone());
                meta.save(&state_dir)?;
                stalled_detail = Some(*stall);
                break;
            }
        };

        // Populate exact per-tx anchor heights (`nLockTime`) and canonical anchor block hashes.
        let mut tx_anchor_heights = BTreeMap::new();
        for row in &rows {
            if let Some(frame_bytes) = parse_zk_row_payload(&row.payload) {
                if let Ok(ZkNodeFrame::Settle(settle)) = ZkNodeFrame::decode(&frame_bytes) {
                    let ah = tx_locktimes.get(&row.txid).copied().unwrap_or(0);
                    tx_anchor_heights
                        .insert((settle.proof_hash, settle.nonce, settle.payout_commitment), ah);
                }
            }
        }
        let mut anchor_hashes = BTreeMap::new();
        for ph in publish_heights_needed {
            let ah = u64::from(ph - 1);
            if let std::collections::btree_map::Entry::Vacant(e) = anchor_hashes.entry(ah) {
                let h_bytes = rpc_block_hash_display_bytes(&mut client, ah)?;
                e.insert(h_bytes);
            }
        }

        let verifier = DeterministicWindowedSlot01Verifier {
            bin_path: verifier_bin.clone(),
            sidecar_dir: sidecar_dir.clone(),
            chain_id,
            timeout: Duration::from_millis(timeout_ms),
            block_height: height,
            window_blocks,
            tx_anchor_heights,
            anchor_hashes,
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
