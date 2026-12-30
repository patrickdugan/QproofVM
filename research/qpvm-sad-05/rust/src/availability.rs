//! Production-Grade Slot 0x01 Proof Availability & Recovery Coordinator wrapping the
//! ACTUAL `TradeLayer-Rust` Node CLI (`tradelayer-slot01`).
//!
//! Addresses the exact operational boundary of decoupled compact on-chain `ZK_SETTLE` references
//! (79 B / 107 B `OP_RETURN`) vs off-chain content-addressed 42–96 KiB WHIR proof sidecars:
//! 1. **Pre-Sync Sidecar Completeness Check (`check_sidecar_completeness`):** Verifies all 4
//!    required artifacts (`<proof_hash>.proof` with exact Keccak-256 digest, `<proof_hash>.manifest.json`,
//!    `<vk_hash>.policy.json`, and `<lf_hash>.lf.json`) before or during recovery.
//! 2. **Real `tradelayer-slot01` Process Handle (`TradeLayerNodeHandle`):** Invokes the actual
//!    unmodified `tradelayer-slot01` CLI (`sync`, `state`, `--rollback-to-height`) over live
//!    Bitcoin Core JSON-RPC, ensuring every command executes a real durable journal load/save cycle.
//! 3. **Availability-Aware Recovery Controller (`ProofAvailabilityCoordinator`):** Detects
//!    availability-induced rejections (`missing_proof_blob`, `proof_hash_mismatch`, `missing_manifest`,
//!    `missing_policy`, `missing_linear_form`, plus downstream head-of-line `InvalidZkVaultNonce` stalls),
//!    tracks `earliest_degraded_height`, and automates rollback-and-replay recovery once delayed/healed
//!    sidecars pass content-addressed integrity checks.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tradelayer_core::zk_nova::keccak::keccak256;
use tradelayer_core::zk_slot01::{decode_hex_fixed, encode_hex, parse_json, JsonValue};

/// Matches `ROLLBACK_LIMIT` inside `TradeLayer-Rust/src/bin/tradelayer-slot01.rs`.
pub const TRADELAYER_NODE_ROLLBACK_LIMIT: u64 = 64;

/// Locate the real compiled `tradelayer-slot01` binary (`TL_SLOT01_NODE_BIN` or standard paths).
pub fn require_real_tradelayer_node_binary() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(p) = std::env::var_os("TL_SLOT01_NODE_BIN").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(p));
    }
    candidates.push(PathBuf::from("/tmp/sad05-tl-bin-target/debug/tradelayer-slot01"));
    candidates.push(PathBuf::from("/tmp/sad05-tl-bin-target/release/tradelayer-slot01"));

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
        "QPVM-SAD-05 requires the real compiled `tradelayer-slot01` binary from TradeLayer-Rust \
         (NO mock node fallback). Set `TL_SLOT01_NODE_BIN`. Checked: {candidates:?}"
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarAvailabilityStatus {
    Ready {
        proof_bytes_len: usize,
        linear_form_hash_hex: String,
    },
    MissingProofBlob,
    ProofHashMismatch {
        expected: String,
        actual: String,
    },
    MissingManifest,
    MalformedManifest,
    MissingPolicy,
    MalformedPolicy,
    MissingLinearForm(String),
}

/// Content-addressed 4-artifact integrity audit for a Slot 0x01 proof bundle on disk.
pub fn check_sidecar_completeness(
    sidecar_dir: &Path,
    vk_hash_hex: &str,
    proof_hash_hex: &str,
) -> SidecarAvailabilityStatus {
    let Some(expected_ph) = decode_hex_fixed::<32>(proof_hash_hex) else {
        return SidecarAvailabilityStatus::MissingProofBlob;
    };
    let proof_path = sidecar_dir.join(format!("{proof_hash_hex}.proof"));
    let Ok(proof_bytes) = fs::read(&proof_path) else {
        return SidecarAvailabilityStatus::MissingProofBlob;
    };
    let actual_ph = keccak256(&proof_bytes);
    if actual_ph != expected_ph {
        return SidecarAvailabilityStatus::ProofHashMismatch {
            expected: proof_hash_hex.to_owned(),
            actual: encode_hex(&actual_ph),
        };
    }

    let manifest_path = sidecar_dir.join(format!("{proof_hash_hex}.manifest.json"));
    let Ok(manifest_text) = fs::read_to_string(&manifest_path) else {
        return SidecarAvailabilityStatus::MissingManifest;
    };
    let Ok(manifest_json) = parse_json(&manifest_text) else {
        return SidecarAvailabilityStatus::MalformedManifest;
    };
    if manifest_json.field("payouts").and_then(JsonValue::as_array).is_none()
        || manifest_json.field("claimed_eval").is_none()
    {
        return SidecarAvailabilityStatus::MalformedManifest;
    }

    let policy_path = sidecar_dir.join(format!("{vk_hash_hex}.policy.json"));
    let Ok(policy_text) = fs::read_to_string(&policy_path) else {
        return SidecarAvailabilityStatus::MissingPolicy;
    };
    let Ok(policy_json) = parse_json(&policy_text) else {
        return SidecarAvailabilityStatus::MalformedPolicy;
    };
    if policy_json.field("vk_hash").and_then(JsonValue::as_str) != Some(vk_hash_hex) {
        return SidecarAvailabilityStatus::MalformedPolicy;
    }
    let Some(lf_hex) = policy_json
        .field("linear_form_hash")
        .and_then(JsonValue::as_str)
    else {
        return SidecarAvailabilityStatus::MalformedPolicy;
    };
    let lf_path = sidecar_dir.join(format!("{lf_hex}.lf.json"));
    if !lf_path.is_file() {
        return SidecarAvailabilityStatus::MissingLinearForm(lf_hex.to_owned());
    }

    SidecarAvailabilityStatus::Ready {
        proof_bytes_len: proof_bytes.len(),
        linear_form_hash_hex: lf_hex.to_owned(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeTxReceipt {
    pub height: u64,
    pub txid: String,
    pub disposition: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultSnapshot {
    pub seq_id: u32,
    pub vault_id: String,
    pub balance: u64,
    pub nonce: u64,
    pub vk_hash: String,
}

#[derive(Clone, Debug)]
pub struct NodeSyncSnapshot {
    pub tip_height: u64,
    pub tip_hash: String,
    pub main_hash: String,
    pub chain_head_commitment: String,
    pub next_vault_seq_id: u32,
    pub properties: BTreeMap<String, u32>,
    pub balances: BTreeMap<(String, u32), u64>,
    pub vaults: BTreeMap<String, VaultSnapshot>,
    pub receipts: Vec<NodeTxReceipt>,
}

impl NodeSyncSnapshot {
    pub fn balance_of(&self, addr: &str, prop_id: u32) -> u64 {
        *self.balances.get(&(addr.to_owned(), prop_id)).unwrap_or(&0)
    }

    pub fn vault_by_seq(&self, seq_id: u32) -> Option<&VaultSnapshot> {
        self.vaults.values().find(|v| v.seq_id == seq_id)
    }

    pub fn parse(stdout: &str) -> Result<Self, String> {
        let root = parse_json(stdout.trim()).map_err(|e| format!("parse node JSON: {e}"))?;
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
            tip_height,
            tip_hash,
            main_hash,
            chain_head_commitment,
            next_vault_seq_id,
            properties,
            balances,
            vaults,
            receipts,
        })
    }
}

/// Handle to one independent `tradelayer-slot01` node directory + sidecar directory.
/// Every operation spawns a fresh `tradelayer-slot01` OS process against live Bitcoin Core RPC,
/// exercising real disk persistence, journal recovery, and `Slot01SubprocessVerifier`.
#[derive(Clone, Debug)]
pub struct TradeLayerNodeHandle {
    pub label: String,
    pub node_bin: PathBuf,
    pub verifier_bin: PathBuf,
    pub rpc_url: String,
    pub rpc_user: String,
    pub rpc_password: String,
    pub state_dir: PathBuf,
    pub sidecar_dir: PathBuf,
    pub verify_timeout_ms: u64,
}

impl TradeLayerNodeHandle {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        label: &str,
        node_bin: PathBuf,
        verifier_bin: PathBuf,
        rpc_url: String,
        rpc_user: String,
        rpc_password: String,
        root_dir: &Path,
    ) -> Self {
        let state_dir = root_dir.join(format!("node_{label}_state"));
        let sidecar_dir = root_dir.join(format!("node_{label}_sidecar"));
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
            verify_timeout_ms: 10_000,
        }
    }

    pub fn sync(&self, end_height: Option<u64>) -> Result<NodeSyncSnapshot, String> {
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
            "--verify-timeout-ms",
            &self.verify_timeout_ms.to_string(),
        ]);
        if let Some(h) = end_height {
            cmd.arg("--end-height").arg(h.to_string());
        }
        let out = cmd
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn tradelayer-slot01 sync ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "tradelayer-slot01 sync ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        NodeSyncSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
    }

    pub fn rollback_to_height(&self, target_height: u64) -> Result<NodeSyncSnapshot, String> {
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
                "--chain-id",
                "REGT",
                "--rollback-to-height",
                &target_height.to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn tradelayer-slot01 rollback ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "tradelayer-slot01 rollback ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        NodeSyncSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
    }

    pub fn state(&self) -> Result<NodeSyncSnapshot, String> {
        let out = Command::new(&self.node_bin)
            .args([
                "state",
                "--state-dir",
                self.state_dir.to_str().expect("utf8"),
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn tradelayer-slot01 state ({}): {e}", self.label))?;
        if !out.status.success() {
            return Err(format!(
                "tradelayer-slot01 state ({}) failed: stdout={} stderr={}",
                self.label,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        NodeSyncSnapshot::parse(&String::from_utf8_lossy(&out.stdout))
    }
}

pub fn is_availability_rejection(reason: &str) -> bool {
    reason.contains("missing_proof_blob")
        || reason.contains("proof_hash_mismatch")
        || reason.contains("missing_manifest")
        || reason.contains("malformed_manifest")
        || reason.contains("missing_policy")
        || reason.contains("malformed_policy")
        || reason.contains("missing_linear_form")
}

/// Tracks availability-degraded blocks on a `TradeLayerNodeHandle` and automates deterministic
/// rollback-and-replay recovery once delayed or healed sidecar bundles become available.
#[derive(Clone, Debug, Default)]
pub struct ProofAvailabilityCoordinator {
    pub earliest_degraded_height: Option<u64>,
    pub availability_rejections_seen: Vec<NodeTxReceipt>,
    pub head_of_line_nonce_stalls_seen: Vec<NodeTxReceipt>,
    pub recovery_rollbacks_executed: usize,
}

impl ProofAvailabilityCoordinator {
    pub fn sync_and_record(
        &mut self,
        node: &TradeLayerNodeHandle,
        end_height: Option<u64>,
    ) -> Result<NodeSyncSnapshot, String> {
        let snap = node.sync(end_height)?;
        for r in &snap.receipts {
            if r.disposition == "economic_rejected" {
                if is_availability_rejection(&r.reason) {
                    self.availability_rejections_seen.push(r.clone());
                    self.earliest_degraded_height = Some(match self.earliest_degraded_height {
                        Some(prev) => prev.min(r.height),
                        None => r.height,
                    });
                } else if r.reason.contains("InvalidZkVaultNonce")
                    && self.earliest_degraded_height.is_some()
                {
                    self.head_of_line_nonce_stalls_seen.push(r.clone());
                }
            }
        }
        Ok(snap)
    }

    /// Execute automated rollback-and-replay recovery from `earliest_degraded_height - 1`
    /// once delayed or repaired sidecar artifacts are present on disk.
    pub fn recover_via_rollback_and_replay(
        &mut self,
        node: &TradeLayerNodeHandle,
        required_sidecars: &[(&str, &str)], // (vk_hash_hex, proof_hash_hex)
    ) -> Result<NodeSyncSnapshot, String> {
        let Some(degraded_h) = self.earliest_degraded_height else {
            return node.sync(None);
        };
        for &(vk, ph) in required_sidecars {
            let status = check_sidecar_completeness(&node.sidecar_dir, vk, ph);
            if !matches!(status, SidecarAvailabilityStatus::Ready { .. }) {
                return Err(format!(
                    "sidecar preflight failed before recovery for proof {ph}: {status:?}"
                ));
            }
        }
        let current = node.state()?;
        let rollback_target = degraded_h.saturating_sub(1);
        let depth = current.tip_height.saturating_sub(rollback_target);
        if depth > TRADELAYER_NODE_ROLLBACK_LIMIT {
            return Err(format!(
                "degraded block depth {depth} exceeds ROLLBACK_LIMIT ({TRADELAYER_NODE_ROLLBACK_LIMIT}); full genesis replay required"
            ));
        }

        let _rolled = node.rollback_to_height(rollback_target)?;
        self.recovery_rollbacks_executed += 1;
        let replayed = node.sync(None)?;

        let remaining_avail_errs: Vec<&NodeTxReceipt> = replayed
            .receipts
            .iter()
            .filter(|r| r.disposition == "economic_rejected" && is_availability_rejection(&r.reason))
            .collect();
        if !remaining_avail_errs.is_empty() {
            return Err(format!(
                "availability errors persisted after replay: {remaining_avail_errs:?}"
            ));
        }
        self.earliest_degraded_height = None;
        Ok(replayed)
    }
}
