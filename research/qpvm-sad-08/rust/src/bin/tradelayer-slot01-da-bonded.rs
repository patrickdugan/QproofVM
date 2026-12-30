//! Fee- and Payload-Sensitive Bonded DA TradeLayer Node CLI (`tradelayer-slot01-da-bonded`).
//!
//! Upgrades `QPVM-SAD-07`'s `quorum-da` node to close the flat-bond incentive gap (`150k < 564k`):
//! 1. **Dynamic Fee- & Payload-Sensitive Bond Gate:** Every `QuorumDaCertificate` MUST have
//!    combined active signer bond `>= RequiredBondSchedule::compute(cert.payload_bytes_len, ...)`
//!    at the configured `--design-feerate` (sat/vB). Under-bonded certs are rejected purely from L1
//!    with ZERO stall.
//! 2. **Payload Under-Reporting Defense:** Rejects any bundle whose serialized size exceeds
//!    `cert.statement.payload_bytes_len` (`payload_size_exceeds_cert`), preventing colluders from
//!    declaring a small payload to evade bond scaling.
//! 3. **Funded Recovery Reserve & Anti-Self-Rescue Burn:**
//!    - On `"TLCH"` challenge -> L1 witness rescue: slashes `required_total_bond` across the `t`
//!      attesting colluders, burns `burn_penalty`, reimburses the permissionless rescuer
//!      `rescuer_bounty = C_fallback + alpha%` and watcher `challenge_cost` out of the funded
//!      recovery reserve, and settles cleanly.
//!    - On `"TLCH"` challenge -> timeout expiry: slashes `required_total_bond`, burns `burn_penalty`,
//!      reimburses watcher `challenge_cost`, retains surplus in `recovery_reserve_sats`, skips tx
//!      deterministically across ALL nodes (immune to late off-chain leaks), and restores liveness.
//! 4. **Committee-Free Correctness Invariant:** Even a `5-of-5` (100% unanimous!) valid PQ SHRINCS
//!    DA certificate NEVER bypasses real committee-free `tl-whir-slot01 verify`!

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use qpvm_sad_bonded_flashprove::bond_economics::{
    DynamicBondParams, RequiredBondSchedule, DEFAULT_ALPHA_BPS, DEFAULT_BETA_BPS,
    DEFAULT_CHALLENGE_VSIZE, DEFAULT_DESIGN_FEERATE_SAT_VB, DEFAULT_GRIEF_VALUE_SATS,
};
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

const META_FILE: &str = "slot01_da_bonded_meta.json";
const JOURNAL_SUBDIR: &str = "journal";
const L1_CACHE_SUBDIR: &str = "l1_extracted";
const ROLLBACK_LIMIT: usize = 64;
const INITIAL_RECOVERY_RESERVE_SATS: u64 = 100_000;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("tradelayer-slot01-da-bonded error: {err}");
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
    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        "sync" => cmd_sync(&args[1..]),
        "state" | "status" => cmd_state(&args[1..]),
        other => {
            print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         tradelayer-slot01-da-bonded sync --rpc-url <URL> --rpc-user <U> --rpc-password <P> --state-dir <DIR> --sidecar-dir <DIR> --da-committee <JSON> [--verifier-bin <BIN>] [--design-feerate 20] [--alpha-bps 2500] [--beta-bps 10000] [--grief-sats 50000] [--window-blocks 2]\n  \
         tradelayer-slot01-da-bonded state --state-dir <DIR>"
    );
}

struct FlagMap(BTreeMap<String, String>);

impl FlagMap {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        let mut i = 0usize;
        while i < args.len() {
            let key = &args[i];
            if !key.starts_with("--") {
                return Err(format!("unexpected positional arg '{key}'"));
            }
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for '{key}'"))?;
            map.insert(key.clone(), val.clone());
            i += 2;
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

struct BondedSlot01Verifier {
    inner: DeterministicWindowedSlot01Verifier,
    forced_rejects: BTreeMap<[u8; 32], Slot01Reject>,
    per_proof_sidecar_override: BTreeMap<[u8; 32], PathBuf>,
}

impl ZkVerifier for BondedSlot01Verifier {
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

#[derive(Debug, Clone)]
struct SlashRecord {
    signers: Vec<u8>,
    slashed_total_sats: u64,
    rescued_on_l1: bool,
    rescuer_paid_sats: u64,
    challenger_paid_sats: u64,
    burned_sats: u64,
}

#[derive(Debug, Clone)]
struct PersistedMeta {
    chain_id: String,
    window_blocks: u32,
    design_feerate_sat_vb: u64,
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
    member_bonds_sats: BTreeMap<u8, u64>,
    recovery_reserve_sats: u64,
    total_burned_sats: u64,
    total_rescuer_payouts_sats: u64,
    total_challenger_payouts_sats: u64,
    slash_records: BTreeMap<String, SlashRecord>,
}

impl PersistedMeta {
    fn uninitialized(chain_id: String, window_blocks: u32, design_feerate: u64) -> Self {
        Self {
            chain_id,
            window_blocks,
            design_feerate_sat_vb: design_feerate,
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
            member_bonds_sats: BTreeMap::new(),
            recovery_reserve_sats: INITIAL_RECOVERY_RESERVE_SATS,
            total_burned_sats: 0,
            total_rescuer_payouts_sats: 0,
            total_challenger_payouts_sats: 0,
            slash_records: BTreeMap::new(),
        }
    }

    fn init_bonds_if_empty(&mut self, cfg: &DaCommitteeConfig) {
        if self.member_bonds_sats.is_empty() {
            for i in 0..cfg.member_pks.len() {
                self.member_bonds_sats.insert(i as u8, cfg.bond_per_member);
            }
        }
    }

    /// Slash `sched.required_total_bond_sats` across `signers`, credit funded recovery reserve,
    /// burn `sched.burn_penalty_sats`, and reimburse rescuer (if `rescued_on_l1`) + challenger!
    fn apply_funded_slash(
        &mut self,
        ph_hex: &str,
        signers: &[u8],
        sched: &RequiredBondSchedule,
        rescued_on_l1: bool,
    ) {
        if self.slash_records.contains_key(ph_hex) || signers.is_empty() {
            return;
        }
        let target_slash = sched.required_total_bond_sats;
        let n = signers.len() as u64;
        let base_share = target_slash / n;
        let rem = target_slash % n;
        let mut actual_slashed = 0u64;
        for (idx, &id) in signers.iter().enumerate() {
            let take = base_share + if (idx as u64) < rem { 1 } else { 0 };
            let entry = self.member_bonds_sats.entry(id).or_insert(0);
            let deducted = (*entry).min(take);
            *entry -= deducted;
            actual_slashed += deducted;
        }
        let burned = sched.burn_penalty_sats.min(actual_slashed);
        let to_reserve = actual_slashed.saturating_sub(burned);
        self.total_burned_sats = self.total_burned_sats.saturating_add(burned);
        self.recovery_reserve_sats = self.recovery_reserve_sats.saturating_add(to_reserve);

        let challenger_paid = sched.challenge_cost_sats.min(self.recovery_reserve_sats);
        self.recovery_reserve_sats -= challenger_paid;
        self.total_challenger_payouts_sats = self
            .total_challenger_payouts_sats
            .saturating_add(challenger_paid);

        let rescuer_paid = if rescued_on_l1 {
            let pay = sched.rescuer_bounty_sats.min(self.recovery_reserve_sats);
            self.recovery_reserve_sats -= pay;
            self.total_rescuer_payouts_sats =
                self.total_rescuer_payouts_sats.saturating_add(pay);
            pay
        } else {
            0
        };

        self.slash_records.insert(
            ph_hex.to_owned(),
            SlashRecord {
                signers: signers.to_vec(),
                slashed_total_sats: actual_slashed,
                rescued_on_l1,
                rescuer_paid_sats: rescuer_paid,
                challenger_paid_sats: challenger_paid,
                burned_sats: burned,
            },
        );
    }

    fn economic_chain_config(&self) -> Result<EconomicChainConfig, String> {
        let collateral = PropertyId::try_from(self.collateral_property)
            .map_err(|_| "invalid collateral property")?;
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
        let props = self
            .properties
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Number(v.to_string())))
            .collect();
        let bonds = self
            .member_bonds_sats
            .iter()
            .map(|(k, v)| (k.to_string(), JsonValue::Number(v.to_string())))
            .collect();
        let slashes = self
            .slash_records
            .iter()
            .map(|(k, r)| {
                let obj = JsonValue::Object(vec![
                    (
                        "signers".into(),
                        JsonValue::Array(
                            r.signers
                                .iter()
                                .map(|s| JsonValue::Number(s.to_string()))
                                .collect(),
                        ),
                    ),
                    (
                        "slashed_total_sats".into(),
                        JsonValue::Number(r.slashed_total_sats.to_string()),
                    ),
                    ("rescued_on_l1".into(), JsonValue::Bool(r.rescued_on_l1)),
                    (
                        "rescuer_paid_sats".into(),
                        JsonValue::Number(r.rescuer_paid_sats.to_string()),
                    ),
                    (
                        "challenger_paid_sats".into(),
                        JsonValue::Number(r.challenger_paid_sats.to_string()),
                    ),
                    (
                        "burned_sats".into(),
                        JsonValue::Number(r.burned_sats.to_string()),
                    ),
                ]);
                (k.clone(), obj)
            })
            .collect();

        let mut fields = vec![
            ("chain_id".into(), JsonValue::Str(self.chain_id.clone())),
            (
                "window_blocks".into(),
                JsonValue::Number(self.window_blocks.to_string()),
            ),
            (
                "design_feerate_sat_vb".into(),
                JsonValue::Number(self.design_feerate_sat_vb.to_string()),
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
            ("member_bonds_sats".into(), JsonValue::Object(bonds)),
            (
                "recovery_reserve_sats".into(),
                JsonValue::Number(self.recovery_reserve_sats.to_string()),
            ),
            (
                "total_burned_sats".into(),
                JsonValue::Number(self.total_burned_sats.to_string()),
            ),
            (
                "total_rescuer_payouts_sats".into(),
                JsonValue::Number(self.total_rescuer_payouts_sats.to_string()),
            ),
            (
                "total_challenger_payouts_sats".into(),
                JsonValue::Number(self.total_challenger_payouts_sats.to_string()),
            ),
            ("slash_records".into(), JsonValue::Object(slashes)),
        ];
        fields.push((
            "stalled_height".into(),
            self.stalled_height
                .map(|h| JsonValue::Number(h.to_string()))
                .unwrap_or(JsonValue::Null),
        ));
        fields.push((
            "stalled_reason".into(),
            self.stalled_reason
                .as_ref()
                .map(|s| JsonValue::Str(s.clone()))
                .unwrap_or(JsonValue::Null),
        ));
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
        let str_f = |k: &str| -> Result<String, String> {
            root.field(k)
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("missing '{k}'"))
        };
        let u64_f = |k: &str| -> Result<u64, String> {
            root.field(k)
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| format!("missing u64 '{k}'"))
        };
        let mut properties = BTreeMap::new();
        if let Some(obj) = root.field("properties").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let Some(id) = v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                    properties.insert(k.clone(), id);
                }
            }
        }
        let mut member_bonds_sats = BTreeMap::new();
        if let Some(obj) = root.field("member_bonds_sats").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let (Ok(id), Some(amt)) = (k.parse::<u8>(), v.as_u64()) {
                    member_bonds_sats.insert(id, amt);
                }
            }
        }
        let mut slash_records = BTreeMap::new();
        if let Some(obj) = root.field("slash_records").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                let signers = v
                    .field("signers")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                            .collect()
                    })
                    .unwrap_or_default();
                slash_records.insert(
                    k.clone(),
                    SlashRecord {
                        signers,
                        slashed_total_sats: v
                            .field("slashed_total_sats")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        rescued_on_l1: v
                            .field("rescued_on_l1")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(false),
                        rescuer_paid_sats: v
                            .field("rescuer_paid_sats")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        challenger_paid_sats: v
                            .field("challenger_paid_sats")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        burned_sats: v
                            .field("burned_sats")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                    },
                );
            }
        }
        Ok(Some(Self {
            chain_id: str_f("chain_id")?,
            window_blocks: u64_f("window_blocks")? as u32,
            design_feerate_sat_vb: u64_f("design_feerate_sat_vb")?,
            last_scanned_height: u64_f("last_scanned_height")?,
            initialized: root
                .field("initialized")
                .and_then(JsonValue::as_bool)
                .ok_or("missing initialized")?,
            anchor_height: u64_f("anchor_height")?,
            anchor_hash: parse_block_id(&str_f("anchor_hash")?).map_err(|_| "anchor_hash")?,
            admin: AccountId::try_from(str_f("admin")?.as_str()).map_err(|_| "admin")?,
            collateral_property: u64_f("collateral_property")? as u32,
            bootstrap_commitment: decode_hex_fixed::<32>(&str_f("bootstrap_commitment")?)
                .ok_or("bootstrap_commitment")?,
            head_sequence: u64_f("head_sequence")?,
            head_height: u64_f("head_height")?,
            head_hash: parse_block_id(&str_f("head_hash")?).map_err(|_| "head_hash")?,
            head_commitment: decode_hex_fixed::<32>(&str_f("head_commitment")?)
                .ok_or("head_commitment")?,
            properties,
            stalled_height: root.field("stalled_height").and_then(JsonValue::as_u64),
            stalled_reason: root
                .field("stalled_reason")
                .and_then(JsonValue::as_str)
                .map(str::to_owned),
            member_bonds_sats,
            recovery_reserve_sats: u64_f("recovery_reserve_sats")?,
            total_burned_sats: u64_f("total_burned_sats")?,
            total_rescuer_payouts_sats: u64_f("total_rescuer_payouts_sats")?,
            total_challenger_payouts_sats: u64_f("total_challenger_payouts_sats")?,
            slash_records,
        }))
    }
}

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
        .map_err(|e| format!("getblockcount: {e}"))?
        .as_u64()
        .map_err(|_| "non-u64".into())
}

fn rpc_block_hash_hex(client: &mut RpcClient, height: u64) -> Result<String, String> {
    client
        .call("getblockhash", &[RpcValue::unsigned(height)], false)
        .map_err(|e| format!("getblockhash({height}): {e}"))?
        .as_string()
        .map_err(|_| "non-str".into())
}

fn rpc_block_hash(client: &mut RpcClient, height: u64) -> Result<BlockId, String> {
    let val = rpc_block_hash_hex(client, height)?;
    parse_block_id(&val).map_err(|_| format!("invalid block hash '{val}'"))
}

fn rpc_block_hash_display_bytes(client: &mut RpcClient, height: u64) -> Result<[u8; 32], String> {
    let val = rpc_block_hash_hex(client, height)?;
    decode_hex_fixed::<32>(&val).ok_or_else(|| format!("bad block hash hex '{val}'"))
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
        .map_err(|e| format!("getblock: {e}"))?
        .as_string()
        .map_err(|_| "non-str".to_string())?;
    decode_hex(&hex).map_err(|_| "invalid block hex".to_string())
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
        return Err("raw block < 80B".into());
    }
    let mut parent = [0u8; 32];
    parent.copy_from_slice(&raw_block[4..36]);
    parent.reverse();
    Ok(BlockId(parent))
}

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
    fs::create_dir_all(dst_dir).map_err(|_| "mkdir_failed")?;
    fs::write(dst_dir.join(format!("{ph_hex}.proof")), &bundle.proof_bytes)
        .map_err(|_| "write_proof")?;
    fs::write(
        dst_dir.join(format!("{ph_hex}.manifest.json")),
        &bundle.manifest_bytes,
    )
    .map_err(|_| "write_manifest")?;
    fs::write(dst_dir.join(format!("{vk_hex}.policy.json")), &bundle.policy_bytes)
        .map_err(|_| "write_policy")?;
    fs::write(dst_dir.join(format!("{lf_hex}.lf.json")), &bundle.lf_bytes)
        .map_err(|_| "write_lf")?;
    Ok(())
}

/// Measure total serialized sidecar size (`proof + manifest + policy + lf + 16B header`) on disk
/// so we enforce `actual_bundle_bytes <= cert.statement.payload_bytes_len` (blocking under-reporting!).
fn measure_sidecar_bundle_bytes(
    sidecar_dir: &Path,
    vk_hash: &[u8; 32],
    proof_hash: &[u8; 32],
) -> Option<u64> {
    let ph_hex = encode_hex(proof_hash);
    let vk_hex = encode_hex(vk_hash);
    let p_len = fs::metadata(sidecar_dir.join(format!("{ph_hex}.proof"))).ok()?.len();
    let m_len = fs::metadata(sidecar_dir.join(format!("{ph_hex}.manifest.json")))
        .ok()?
        .len();
    let pol_path = sidecar_dir.join(format!("{vk_hex}.policy.json"));
    let pol_bytes = fs::read(&pol_path).ok()?;
    let pol_json = parse_json(core::str::from_utf8(&pol_bytes).ok()?).ok()?;
    let lf_hex = pol_json.field("linear_form_hash")?.as_str()?;
    let lf_len = fs::metadata(sidecar_dir.join(format!("{lf_hex}.lf.json")))
        .ok()?
        .len();
    Some(16 + p_len + m_len + (pol_bytes.len() as u64) + lf_len)
}

fn build_state_json(
    meta: &PersistedMeta,
    durable: Option<&DurableEconomicChain>,
    applied_blocks: Option<Vec<JsonValue>>,
    stall: Option<&StallDetail>,
) -> Result<JsonValue, String> {
    let props_entries = meta
        .properties
        .iter()
        .map(|(t, id)| (t.clone(), JsonValue::Number(id.to_string())))
        .collect();
    let bonds_entries = meta
        .member_bonds_sats
        .iter()
        .map(|(id, b)| (id.to_string(), JsonValue::Number(b.to_string())))
        .collect();
    let slashes_entries = meta
        .slash_records
        .iter()
        .map(|(ph, r)| {
            let obj = JsonValue::Object(vec![
                (
                    "signers".into(),
                    JsonValue::Array(
                        r.signers
                            .iter()
                            .map(|s| JsonValue::Number(s.to_string()))
                            .collect(),
                    ),
                ),
                (
                    "slashed_total_sats".into(),
                    JsonValue::Number(r.slashed_total_sats.to_string()),
                ),
                ("rescued_on_l1".into(), JsonValue::Bool(r.rescued_on_l1)),
                (
                    "rescuer_paid_sats".into(),
                    JsonValue::Number(r.rescuer_paid_sats.to_string()),
                ),
                (
                    "challenger_paid_sats".into(),
                    JsonValue::Number(r.challenger_paid_sats.to_string()),
                ),
                (
                    "burned_sats".into(),
                    JsonValue::Number(r.burned_sats.to_string()),
                ),
            ]);
            (ph.clone(), obj)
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
        let chain = durable.chain().map_err(|e| format!("chain: {e}"))?;
        let head = durable.head().map_err(|e| format!("head: {e}"))?;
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
                    ("balance".into(), JsonValue::Number(v.balance.to_string())),
                    ("nonce".into(), JsonValue::Number(v.nonce.to_string())),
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

    let sync_status = if stall.is_some() || meta.stalled_height.is_some() {
        "stalled_missing_committed_data"
    } else {
        "synced"
    };

    let mut fields = vec![
        ("chain_id".into(), JsonValue::Str(meta.chain_id.clone())),
        ("sync_status".into(), JsonValue::Str(sync_status.to_owned())),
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
        ("member_bonds_sats".into(), JsonValue::Object(bonds_entries)),
        (
            "recovery_reserve_sats".into(),
            JsonValue::Number(meta.recovery_reserve_sats.to_string()),
        ),
        (
            "total_burned_sats".into(),
            JsonValue::Number(meta.total_burned_sats.to_string()),
        ),
        (
            "total_rescuer_payouts_sats".into(),
            JsonValue::Number(meta.total_rescuer_payouts_sats.to_string()),
        ),
        (
            "total_challenger_payouts_sats".into(),
            JsonValue::Number(meta.total_challenger_payouts_sats.to_string()),
        ),
        ("slash_records".into(), JsonValue::Object(slashes_entries)),
    ];
    if let Some(sr) = &meta.stalled_reason {
        fields.push(("stalled_reason".into(), JsonValue::Str(sr.clone())));
    }
    if let Some(blocks) = applied_blocks {
        fields.push(("applied_blocks".into(), JsonValue::Array(blocks)));
    }
    Ok(JsonValue::Object(fields))
}

fn cmd_state(args: &[String]) -> Result<(), String> {
    let flags = FlagMap::parse(args)?;
    let state_dir = PathBuf::from(
        flags
            .get_any(&["--state-dir", "--data-dir"])
            .ok_or("missing --state-dir")?,
    );
    let Some(meta) = PersistedMeta::load(&state_dir)? else {
        return Err("state directory not initialized".into());
    };
    let durable = if meta.initialized {
        let cfg = meta.economic_chain_config()?;
        let (chain, _) = DurableEconomicChain::load(
            &state_dir.join(JOURNAL_SUBDIR),
            cfg,
            meta.expected_head(),
            Recovery::RejectIncompleteTail,
        )
        .map_err(|e| format!("load chain: {e}"))?;
        Some(chain)
    } else {
        None
    };
    let json = build_state_json(&meta, durable.as_ref(), None, None)?;
    println!("{}", json.to_json_string());
    Ok(())
}

fn cmd_sync(args: &[String]) -> Result<(), String> {
    let flags = FlagMap::parse(args)?;
    let endpoint = parse_rpc_endpoint(
        flags
            .get_any(&["--rpc-url", "--rpc-addr"])
            .unwrap_or("http://127.0.0.1:18443/"),
    )?;
    let auth = RpcAuth::Basic {
        username: flags.get("--rpc-user").ok_or("missing --rpc-user")?.to_owned(),
        password: flags
            .get("--rpc-password")
            .ok_or("missing --rpc-password")?
            .to_owned(),
    };
    let state_dir = PathBuf::from(
        flags
            .get_any(&["--state-dir", "--data-dir"])
            .ok_or("missing --state-dir")?,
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
    let comm_path = flags
        .get("--da-committee")
        .ok_or("missing --da-committee")?;
    let cfg = DaCommitteeConfig::load_from(Path::new(comm_path))?;

    let design_feerate: u64 = flags
        .get("--design-feerate")
        .map(|s| s.parse().map_err(|_| "bad --design-feerate"))
        .transpose()?
        .unwrap_or(DEFAULT_DESIGN_FEERATE_SAT_VB);
    let alpha_bps: u64 = flags
        .get("--alpha-bps")
        .map(|s| s.parse().map_err(|_| "bad --alpha-bps"))
        .transpose()?
        .unwrap_or(DEFAULT_ALPHA_BPS);
    let beta_bps: u64 = flags
        .get("--beta-bps")
        .map(|s| s.parse().map_err(|_| "bad --beta-bps"))
        .transpose()?
        .unwrap_or(DEFAULT_BETA_BPS);
    let grief_sats: u64 = flags
        .get("--grief-sats")
        .map(|s| s.parse().map_err(|_| "bad --grief-sats"))
        .transpose()?
        .unwrap_or(DEFAULT_GRIEF_VALUE_SATS);
    let window_blocks: u32 = flags
        .get("--window-blocks")
        .map(|s| s.parse().map_err(|_| "bad --window-blocks"))
        .transpose()?
        .unwrap_or(DEFAULT_WINDOW_BLOCKS);
    let timeout_ms: u64 = flags
        .get("--verify-timeout-ms")
        .map(|s| s.parse().map_err(|_| "bad --verify-timeout-ms"))
        .transpose()?
        .unwrap_or(DEFAULT_SLOT01_VERIFY_TIMEOUT_MS);
    let chain_id_str = flags.get("--chain-id").unwrap_or("REGT");
    let mut chain_id = [0u8; 4];
    chain_id.copy_from_slice(chain_id_str.as_bytes());

    let bond_params = DynamicBondParams {
        design_feerate_sat_vb: design_feerate,
        challenge_vsize: DEFAULT_CHALLENGE_VSIZE,
        alpha_bps,
        beta_bps,
        grief_value_sats: grief_sats,
        quorum_threshold: cfg.threshold,
    };

    let mut client = RpcClient::new(
        endpoint,
        auth,
        None,
        Duration::from_secs(30),
        TradeLayerMainnet::Bitcoin,
    )
    .map_err(|e| format!("rpc config: {e}"))?;

    let mut meta = PersistedMeta::load(&state_dir)?
        .unwrap_or_else(|| PersistedMeta::uninitialized(chain_id_str.to_owned(), window_blocks, design_feerate));
    meta.window_blocks = window_blocks;
    meta.design_feerate_sat_vb = design_feerate;
    meta.init_bonds_if_empty(&cfg);

    let journal_root = state_dir.join(JOURNAL_SUBDIR);
    let l1_cache_dir = state_dir.join(L1_CACHE_SUBDIR);

    let mut durable: Option<DurableEconomicChain> = if meta.initialized {
        let ecfg = meta.economic_chain_config()?;
        let (chain, _) = DurableEconomicChain::load(
            &journal_root,
            ecfg,
            meta.expected_head(),
            Recovery::RejectIncompleteTail,
        )
        .map_err(|e| format!("load chain: {e}"))?;
        Some(chain)
    } else {
        None
    };

    let best_height = rpc_block_count(&mut client)?;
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
                .map_err(|e| format!("admission at {height}: {e}"))?;
        if let Some(err) = prevouts.error {
            return Err(format!("prevout at {height}: {err}"));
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
                let prop_id = PropertyId::try_from(next_prop).map_err(|_| "prop overflow")?;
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
                    .map_err(|e| format!("bootstrap: {e}"))?;
                meta.properties.insert(ticker.clone(), next_prop);
            }
            let joint = JointProtocolState::from_bootstrap_unverified(
                TradeLayerMainnet::Bitcoin,
                first_admin.clone(),
                ledger.clone(),
                BTreeSet::new(),
            )
            .map_err(|e| format!("joint: {e}"))?;
            let bootstrap_commitment = EconomicState::source_bootstrap_commitment(&joint)
                .map_err(|e| format!("commit: {e}"))?;
            meta.initialized = true;
            meta.anchor_height = height;
            meta.anchor_hash = block_id;
            meta.admin = first_admin;
            meta.collateral_property = 1;
            meta.bootstrap_commitment = bootstrap_commitment;
            let ecfg = meta.economic_chain_config()?;
            let echain = EconomicChain::new_unverified(ecfg, ledger)
                .map_err(|e| format!("echain: {e}"))?;
            fs::create_dir_all(&journal_root).map_err(|e| format!("mkdir: {e}"))?;
            let d = DurableEconomicChain::initialize(
                &journal_root,
                echain,
                Tip {
                    height,
                    id: block_id,
                },
            )
            .map_err(|e| format!("init durable: {e}"))?;
            let head = d.head().map_err(|e| format!("head: {e}"))?;
            meta.update_head(head);
            meta.save(&state_dir)?;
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
        let mut pending_slashes: Vec<(String, Vec<u8>, RequiredBondSchedule, bool)> = Vec::new();
        let mut stall_opt: Option<StallDetail> = None;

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
            let anchor_hash = *anchor_hashes.get(&u64::from(ah)).ok_or("missing anchor")?;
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

            // 1. Verify PQ SHRINCS `t`-of-`n` DA Quorum Certificate on L1!
            let Some(cert) = quorum_certs.get(&settle.proof_hash) else {
                forced_rejects.insert(settle.proof_hash, Slot01Reject::ManifestFieldMismatch);
                continue;
            };
            let Ok(verified_signers) = cert.verify_against(&cfg, &expected_stmt) else {
                forced_rejects.insert(settle.proof_hash, Slot01Reject::ManifestFieldMismatch);
                continue;
            };

            // 2. DYNAMIC FEE- & PAYLOAD-SENSITIVE BOND SUFFICIENCY CHECK (pure L1, ZERO stall!):
            let certified_len = u64::from(cert.statement.payload_bytes_len);
            let sched = RequiredBondSchedule::compute(certified_len, None, bond_params);
            let active_quorum_bond: u64 = verified_signers
                .iter()
                .map(|id| *meta.member_bonds_sats.get(id).unwrap_or(&0))
                .fold(0u64, u64::saturating_add);
            if certified_len == 0 || active_quorum_bond < sched.required_total_bond_sats {
                // Under-bonded certificate -> pure L1 reject, ZERO STALL!
                forced_rejects.insert(settle.proof_hash, Slot01Reject::ManifestFieldMismatch);
                continue;
            }

            // 3. Scan Bitcoin L1 challenge window `[height + 1, min(best_height, height + challenge_blocks)]`!
            let chal_deadline = height.saturating_add(cfg.challenge_blocks);
            let scan_end = best_height.min(chal_deadline);
            let mut challenged_on_l1 = false;
            let mut l1_rescue_bundle: Option<InBandCompleteBundle> =
                inband_bundles.get(&settle.proof_hash).cloned();

            for fh in (height + 1)..=scan_end {
                let f_bid = rpc_block_hash(&mut client, fh)?;
                let f_raw = rpc_raw_block(&mut client, f_bid)?;
                if extract_da_challenges_from_raw_block(&f_raw)?.contains(&settle.proof_hash) {
                    challenged_on_l1 = true;
                }
                if l1_rescue_bundle.is_none() {
                    for env in extract_tlda_envelopes_from_raw_block(&f_raw)? {
                        if env.kind == TLDA_KIND_COMPLETE_BUNDLE && env.tag_hash == settle.proof_hash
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

            if challenged_on_l1 {
                if let Some(rescue) = &l1_rescue_bundle {
                    // Enforce payload under-reporting defense!
                    let actual_len = rescue.encode().len() as u64;
                    if actual_len > certified_len {
                        pending_slashes.push((
                            encode_hex(&settle.proof_hash),
                            verified_signers,
                            sched,
                            false,
                        ));
                        forced_rejects
                            .insert(settle.proof_hash, Slot01Reject::ManifestFieldMismatch);
                        continue;
                    }
                    if materialize_verified_inband_bundle(
                        &l1_cache_dir,
                        &settle.proof_hash,
                        &vault.vk_hash,
                        rescue,
                    )
                    .is_ok()
                    {
                        // FUNDED RECOVERY RESERVE RESCUE:
                        // Slash colluding signers -> pay permissionless rescuer `C_fallback + alpha%`
                        // + watcher `C_challenge` + burn `beta% + grief`!
                        pending_slashes.push((
                            encode_hex(&settle.proof_hash),
                            verified_signers,
                            sched,
                            true,
                        ));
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
                        missing_reason: "bonded_quorum_challenge_open".to_owned(),
                    });
                    break;
                }
                // Unrescued timeout -> slash colluders, reimburse challenger, retain reserve surplus, burn!
                pending_slashes.push((
                    encode_hex(&settle.proof_hash),
                    verified_signers,
                    sched,
                    false,
                ));
                forced_rejects.insert(settle.proof_hash, Slot01Reject::MissingProofBlob);
                continue;
            }

            // Unchallenged certified settlement: check off-chain sidecar & enforce `actual_len <= certified_len`!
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
                    "bonded_quorum_withholding_signers_{:?}:{}",
                    verified_signers, st.missing_reason
                );
                stall_opt = Some(*st);
                break;
            }
            if let Some(actual_len) =
                measure_sidecar_bundle_bytes(&sidecar_dir, &vault.vk_hash, &settle.proof_hash)
            {
                if actual_len > certified_len {
                    // Payload under-reporting attack deterministically rejected!
                    forced_rejects.insert(settle.proof_hash, Slot01Reject::ManifestFieldMismatch);
                    continue;
                }
            }
        }

        if let Some(stall) = stall_opt {
            meta.stalled_height = Some(stall.blocked_height);
            meta.stalled_reason = Some(stall.missing_reason.clone());
            meta.save(&state_dir)?;
            stalled_detail = Some(stall);
            break;
        }

        for (ph_hex, signers, sched, rescued_on_l1) in pending_slashes {
            meta.apply_funded_slash(&ph_hex, &signers, &sched, rescued_on_l1);
        }

        let verifier = BondedSlot01Verifier {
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
            .map_err(|e| format!("apply block {height}: {e}"))?;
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
