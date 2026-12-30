//! Canonical Publication/Settlement Window Binding, Raw Bitcoin Block `nLockTime` Extraction,
//! Pre-Apply Deterministic Availability Stall Gate, and `DeterministicWindowedSlot01Verifier`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use qpvm_sad::sha256::sha256;
use qpvm_sad_integrated_whir::harness::{payouts_to_json_array, CommittedWhirBundle};

use tradelayer_core::consensus_source::SourceTransaction;
use tradelayer_core::economic::EconomicState;
use tradelayer_core::ledger::{AccountId, PropertyId, TxId};
use tradelayer_core::zk_nova::keccak::keccak256;
use tradelayer_core::zk_slot01::{
    canonical_sort_payouts, checked_payout_total, compute_payout_commitment, decode_hex_fixed,
    encode_hex, encode_settled_reason, parse_json, JsonValue, Slot01Payout, Slot01Reject,
    Slot01VerifyRequest, VaultIdRef, MAX_SLOT01_LINEAR_FORM_BYTES, MAX_SLOT01_MANIFEST_BYTES,
    MAX_SLOT01_PAYOUTS, MAX_SLOT01_POLICY_BYTES, MAX_SLOT01_PROOF_BYTES, SLOT01_ID, SLOT01_VERSION,
};
use tradelayer_core::zk_verify::{
    parse_zk_row_payload, VerifiedStatement, ZkNodeFrame, ZkNovaAdapter, ZkReject, ZkSystem,
    ZkVerifier,
};

/// Domain separator binding canonical publication/settlement window + chain anchor into
/// the 32-byte commitment passed to unmodified `tl-whir-slot01` and the 79B/107B `0x28` frame.
pub const SLOT01_WINDOW_DOMAIN: &[u8] = b"TL-SLOT01-WINDOW-V1\0";

/// Upper bound on Bitcoin block-height `nLockTime` (values `>= 500_000_000` are Unix timestamps).
pub const MAX_BLOCK_HEIGHT_LOCKTIME: u32 = 499_999_999;

/// Default deterministic settlement window span in blocks (`deadline = publish_height + span`).
pub const DEFAULT_WINDOW_BLOCKS: u32 = 4;

/// Compute the deterministic 32-byte window-bound statement commitment:
/// `keccak256("TL-SLOT01-WINDOW-V1\0" || publish_height(u32 BE) || deadline_height(u32 BE) || anchor_block_hash(32 B) || raw_payout_commitment(32 B))`.
pub fn compute_windowed_commitment(
    publish_height: u32,
    deadline_height: u32,
    anchor_block_hash: &[u8; 32],
    raw_payout_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(SLOT01_WINDOW_DOMAIN.len() + 72);
    pre.extend_from_slice(SLOT01_WINDOW_DOMAIN);
    pre.extend_from_slice(&publish_height.to_be_bytes());
    pre.extend_from_slice(&deadline_height.to_be_bytes());
    pre.extend_from_slice(anchor_block_hash);
    pre.extend_from_slice(raw_payout_commitment);
    keccak256(&pre)
}

#[derive(Clone, Debug)]
pub struct ProvedWindowedWhirBundle {
    pub proof_hash: [u8; 32],
    pub proof_hash_hex: String,
    pub raw_payout_commitment: [u8; 32],
    pub raw_payout_commitment_hex: String,
    pub windowed_commitment: [u8; 32],
    pub windowed_commitment_hex: String,
    pub publish_height: u32,
    pub deadline_height: u32,
    pub anchor_block_hash: [u8; 32],
    pub anchor_block_hash_hex: String,
    pub claimed_eval_hex: String,
    pub pinned_root_hex: String,
    pub proof_bytes_len: usize,
    pub prover_ms: f64,
    pub proof_path: PathBuf,
}

/// Generate a REAL `tl-whir-slot01` Keccak-WHIR proof whose transcript cryptographically binds
/// `(vault_id, nonce, vk_hash, publish_height, deadline_height, anchor_block_hash, raw_payout_commitment)`.
#[allow(clippy::too_many_arguments)]
pub fn run_real_windowed_whir_prove(
    bin: &Path,
    work_dir: &Path,
    tag: &str,
    bundle: &CommittedWhirBundle,
    vault_id: &[u8; 32],
    nonce: u64,
    publish_height: u32,
    deadline_height: u32,
    anchor_block_hash: &[u8; 32],
    payouts: &[Slot01Payout],
) -> ProvedWindowedWhirBundle {
    let raw_payout_commitment = compute_payout_commitment(payouts).expect("valid payouts");
    let raw_payout_commitment_hex = encode_hex(&raw_payout_commitment);
    let windowed_commitment = compute_windowed_commitment(
        publish_height,
        deadline_height,
        anchor_block_hash,
        &raw_payout_commitment,
    );
    let windowed_commitment_hex = encode_hex(&windowed_commitment);
    let anchor_block_hash_hex = encode_hex(anchor_block_hash);

    let pi_in_path = work_dir.join(format!("{tag}_win_pi_in.json"));
    let proof_path = work_dir.join(format!("{tag}_win.proof"));
    let meta_path = work_dir.join(format!("{tag}_win_meta.json"));

    // Omit `payouts` in `pi_in` so unmodified `tl-whir-slot01` absorbs our exact
    // `windowed_commitment` into `Slot01PublicInputs` -> `DomainSeparator::instance`!
    let pi_in_str = format!(
        r#"{{"version":1,"slot_id":1,"chain_id":"REGT","vault_id":"{}","nonce":{},"vk_hash":"{}","payout_commitment":"{}"}}"#,
        encode_hex(vault_id),
        nonce,
        bundle.vk_hex,
        windowed_commitment_hex,
    );
    fs::write(&pi_in_path, pi_in_str).expect("write windowed pi_in");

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
    let meta = parse_json(&meta_text).expect("parse meta");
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

    let proof_hash = decode_hex_fixed::<32>(&proof_hash_hex).expect("32B proof_hash");
    let raw_bytes = fs::read(&proof_path).expect("read proof bytes");
    assert_eq!(raw_bytes.len(), proof_bytes_len);
    assert_eq!(&raw_bytes[..4], b"TLW1");
    assert!(raw_bytes.len() > 10_000);
    assert_eq!(keccak256(&raw_bytes), proof_hash);

    ProvedWindowedWhirBundle {
        proof_hash,
        proof_hash_hex,
        raw_payout_commitment,
        raw_payout_commitment_hex,
        windowed_commitment,
        windowed_commitment_hex,
        publish_height,
        deadline_height,
        anchor_block_hash: *anchor_block_hash,
        anchor_block_hash_hex,
        claimed_eval_hex,
        pinned_root_hex,
        proof_bytes_len,
        prover_ms,
        proof_path,
    }
}

/// Stage a windowed proof & manifest into a node's content-addressed sidecar directory.
pub fn stage_windowed_proof_and_manifest(
    sidecar_dir: &Path,
    proved: &ProvedWindowedWhirBundle,
    payouts: &[Slot01Payout],
) {
    fs::copy(
        &proved.proof_path,
        sidecar_dir.join(format!("{}.proof", proved.proof_hash_hex)),
    )
    .expect("stage proof");
    let manifest = format!(
        r#"{{"version":1,"slot_id":1,"publish_height":{},"deadline_height":{},"anchor_block_hash":"{}","raw_payout_commitment":"{}","windowed_commitment":"{}","payouts":{},"claimed_eval":"{}"}}"#,
        proved.publish_height,
        proved.deadline_height,
        proved.anchor_block_hash_hex,
        proved.raw_payout_commitment_hex,
        proved.windowed_commitment_hex,
        payouts_to_json_array(payouts),
        proved.claimed_eval_hex,
    );
    fs::write(
        sidecar_dir.join(format!("{}.manifest.json", proved.proof_hash_hex)),
        manifest,
    )
    .expect("stage windowed manifest");
}

// ---------------------------------------------------------------------------
// Raw Bitcoin Block Transaction `nLockTime` & `TxId` Parser (Zero Unsafe)
// ---------------------------------------------------------------------------

fn read_compact_size(buf: &[u8], off: &mut usize) -> Result<u64, &'static str> {
    let first = *buf.get(*off).ok_or("eof reading compact size")?;
    *off += 1;
    match first {
        0..=0xfc => Ok(u64::from(first)),
        0xfd => {
            let b: [u8; 2] = buf
                .get(*off..*off + 2)
                .ok_or("eof u16")?
                .try_into()
                .map_err(|_| "u16")?;
            *off += 2;
            Ok(u64::from(u16::from_le_bytes(b)))
        }
        0xfe => {
            let b: [u8; 4] = buf
                .get(*off..*off + 4)
                .ok_or("eof u32")?
                .try_into()
                .map_err(|_| "u32")?;
            *off += 4;
            Ok(u64::from(u32::from_le_bytes(b)))
        }
        0xff => {
            let b: [u8; 8] = buf
                .get(*off..*off + 8)
                .ok_or("eof u64")?
                .try_into()
                .map_err(|_| "u64")?;
            *off += 8;
            Ok(u64::from_le_bytes(b))
        }
    }
}

/// Parse every transaction in a raw serialized Bitcoin block, returning a map from
/// display-order `TxId` (matching `tradelayer_core::node_ingest`) to its consensus `nLockTime`.
pub fn extract_block_tx_locktimes(raw_block: &[u8]) -> Result<BTreeMap<TxId, u32>, String> {
    if raw_block.len() < 81 {
        return Err("raw block shorter than 81 bytes".into());
    }
    let mut off = 80usize;
    let tx_count = read_compact_size(raw_block, &mut off).map_err(str::to_owned)?;
    let mut out = BTreeMap::new();

    for _ in 0..tx_count {
        let tx_start = off;
        let ver_slice = raw_block
            .get(off..off + 4)
            .ok_or("eof tx version")?;
        off += 4;

        let segwit = raw_block.get(off..off + 2) == Some(&[0x00, 0x01]);
        if segwit {
            off += 2;
        }
        let body_start = off;

        let n_in = read_compact_size(raw_block, &mut off).map_err(str::to_owned)?;
        for _ in 0..n_in {
            off = off.checked_add(36).ok_or("overflow")?;
            let script_len = read_compact_size(raw_block, &mut off).map_err(str::to_owned)? as usize;
            off = off.checked_add(script_len + 4).ok_or("overflow")?;
            if off > raw_block.len() {
                return Err("eof reading tx input".into());
            }
        }
        let n_out = read_compact_size(raw_block, &mut off).map_err(str::to_owned)?;
        for _ in 0..n_out {
            off = off.checked_add(8).ok_or("overflow")?;
            let spk_len = read_compact_size(raw_block, &mut off).map_err(str::to_owned)? as usize;
            off = off.checked_add(spk_len).ok_or("overflow")?;
            if off > raw_block.len() {
                return Err("eof reading tx output".into());
            }
        }
        let body_end = off;

        if segwit {
            for _ in 0..n_in {
                let n_items = read_compact_size(raw_block, &mut off).map_err(str::to_owned)?;
                for _ in 0..n_items {
                    let item_len =
                        read_compact_size(raw_block, &mut off).map_err(str::to_owned)? as usize;
                    off = off.checked_add(item_len).ok_or("overflow")?;
                    if off > raw_block.len() {
                        return Err("eof reading witness item".into());
                    }
                }
            }
        }

        let lock_slice = raw_block.get(off..off + 4).ok_or("eof locktime")?;
        let locktime = u32::from_le_bytes(lock_slice.try_into().expect("4 bytes"));
        off += 4;

        // Compute standard BIP 141 stripped txid (dsha256 of version || inputs || outputs || locktime, reversed).
        let stripped = if segwit {
            let mut buf = Vec::with_capacity(8 + (body_end - body_start));
            buf.extend_from_slice(ver_slice);
            buf.extend_from_slice(&raw_block[body_start..body_end]);
            buf.extend_from_slice(lock_slice);
            buf
        } else {
            raw_block[tx_start..off].to_vec()
        };
        let mut txid_disp = sha256(&sha256(&stripped));
        txid_disp.reverse();
        out.insert(TxId::from_bytes(txid_disp), locktime);
    }

    if off != raw_block.len() {
        return Err("trailing bytes after raw block transactions".into());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Deterministic Pre-Apply Stall Gate (Never Advances Past Missing Committed Data)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StallDetail {
    pub blocked_height: u64,
    pub txid_hex: String,
    pub vault_id_hex: String,
    pub vk_hash_hex: String,
    pub proof_hash_hex: String,
    pub publish_height: u32,
    pub deadline_height: u32,
    pub missing_reason: String,
}

/// Check 4-artifact content-addressed sidecar presence & integrity for one eligible in-window tx.
fn check_four_artifacts_present(
    sidecar_dir: &Path,
    vk_hash: &[u8; 32],
    proof_hash: &[u8; 32],
) -> Result<(), &'static str> {
    let ph_hex = encode_hex(proof_hash);
    let vk_hex = encode_hex(vk_hash);

    let proof_path = sidecar_dir.join(format!("{ph_hex}.proof"));
    let proof_bytes = read_bounded(&proof_path, MAX_SLOT01_PROOF_BYTES).ok_or("missing_proof_blob")?;
    if keccak256(&proof_bytes) != *proof_hash {
        return Err("proof_hash_mismatch");
    }

    let manifest_path = sidecar_dir.join(format!("{ph_hex}.manifest.json"));
    let manifest_bytes =
        read_bounded(&manifest_path, MAX_SLOT01_MANIFEST_BYTES).ok_or("missing_manifest")?;
    let manifest_str = core::str::from_utf8(&manifest_bytes).map_err(|_| "malformed_manifest")?;
    let manifest_root = parse_json(manifest_str).map_err(|_| "malformed_manifest")?;
    if manifest_root.field("payouts").and_then(JsonValue::as_array).is_none()
        || manifest_root.field("claimed_eval").is_none()
    {
        return Err("malformed_manifest");
    }

    let policy_path = sidecar_dir.join(format!("{vk_hex}.policy.json"));
    let policy_bytes =
        read_bounded(&policy_path, MAX_SLOT01_POLICY_BYTES).ok_or("missing_policy")?;
    let policy_str = core::str::from_utf8(&policy_bytes).map_err(|_| "malformed_policy")?;
    let policy_root = parse_json(policy_str).map_err(|_| "malformed_policy")?;
    if let Some(vk_val) = policy_root.field("vk_hash") {
        let s = vk_val.as_str().ok_or("malformed_policy")?;
        if decode_hex_fixed::<32>(s) != Some(*vk_hash) {
            return Err("malformed_policy");
        }
    }
    let lf_hex = policy_root
        .field("linear_form_hash")
        .and_then(JsonValue::as_str)
        .ok_or("malformed_policy")?;
    let _ = decode_hex_fixed::<32>(lf_hex).ok_or("malformed_policy")?;

    let lf_path = sidecar_dir.join(format!("{lf_hex}.lf.json"));
    let meta = fs::metadata(&lf_path).map_err(|_| "missing_linear_form")?;
    if !meta.is_file() || meta.len() > MAX_SLOT01_LINEAR_FORM_BYTES as u64 {
        return Err("missing_linear_form");
    }
    Ok(())
}

/// Inspect EVERY admitted `ZK_SETTLE` row in block `height` BEFORE applying the block to
/// `DurableEconomicChain`:
/// - Out-of-window (`H < publish_height` or `H > deadline_height` or invalid locktime),
///   unknown vault, or bad nonce are pure L1 deterministic rejections -> DO NOT stall!
/// - Eligible in-window settlements (`publish_height <= H <= deadline_height`) whose committed
///   4-artifact sidecar is missing or hash-corrupted -> STALL at `height - 1`!
pub fn preflight_block_availability(
    state: &EconomicState,
    height: u64,
    window_blocks: u32,
    rows: &[SourceTransaction],
    tx_locktimes: &BTreeMap<TxId, u32>,
    sidecar_dir: &Path,
) -> Result<Vec<u32>, Box<StallDetail>> {
    let registry = state.joint().registry();
    let mut nonces: BTreeMap<[u8; 32], u64> = registry
        .zk_slot01_vaults()
        .iter()
        .map(|(&vid, v)| (vid, v.nonce))
        .collect();
    let mut publish_heights_needed = Vec::new();

    for row in rows {
        let Some(frame_bytes) = parse_zk_row_payload(&row.payload) else {
            continue;
        };
        let Ok(ZkNodeFrame::Settle(settle)) = ZkNodeFrame::decode(&frame_bytes) else {
            continue;
        };

        // 1. Resolve vault (pure deterministic on-chain state check).
        let vault_opt = match settle.vault_id {
            VaultIdRef::SeqId(seq) => registry.zk_slot01_vault_by_seq_id(seq),
            VaultIdRef::Full(full) => registry.zk_slot01_vault(&full),
        };
        let Some(vault) = vault_opt else {
            continue; // Deterministically rejected on-chain (UnknownVault)
        };
        let expected_nonce = nonces.get(&vault.vault_id).copied().unwrap_or(vault.nonce) + 1;
        if settle.nonce != expected_nonce {
            continue; // Deterministically rejected on-chain (InvalidZkVaultNonce)
        }

        // 2. Derive canonical on-chain window from Bitcoin consensus `nLockTime`:
        //    Bitcoin Core `IsFinalTx` requires `tx.nLockTime < block_height` (with non-final sequence),
        //    so `anchor_height = tx.nLockTime`, `publish_height = anchor_height + 1`, and
        //    `deadline_height = publish_height + window_blocks` (inclusive).
        let anchor_height = tx_locktimes.get(&row.txid).copied().unwrap_or(0);
        if anchor_height == 0 || anchor_height >= MAX_BLOCK_HEIGHT_LOCKTIME {
            continue; // Deterministically rejected on-chain (invalid window locktime)
        }
        let publish_height = anchor_height + 1;
        let deadline_height = publish_height.saturating_add(window_blocks);
        if height < u64::from(publish_height) || height > u64::from(deadline_height) {
            continue; // Deterministically rejected on-chain (window_not_open / window_expired)
        }

        // 3. Eligible in-window settlement -> MUST have complete digest-verified committed sidecar!
        if let Err(missing_reason) =
            check_four_artifacts_present(sidecar_dir, &vault.vk_hash, &settle.proof_hash)
        {
            return Err(Box::new(StallDetail {
                blocked_height: height,
                txid_hex: encode_hex(&row.txid.as_bytes()),
                vault_id_hex: encode_hex(&vault.vault_id),
                vk_hash_hex: encode_hex(&vault.vk_hash),
                proof_hash_hex: encode_hex(&settle.proof_hash),
                publish_height,
                deadline_height,
                missing_reason: missing_reason.to_owned(),
            }));
        }

        publish_heights_needed.push(publish_height);
        // Optimistically track nonce progression within same block if valid.
        nonces.insert(vault.vault_id, settle.nonce);
    }

    Ok(publish_heights_needed)
}

// ---------------------------------------------------------------------------
// Deterministic Windowed Slot 0x01 Verifier (Implements `tradelayer_core::ZkVerifier`)
// ---------------------------------------------------------------------------

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn create(prefix: &str, contents: &[u8], fallback_dir: &Path) -> Result<Self, Slot01Reject> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let filename = format!(".tl_det_{prefix}_{}_{}.tmp.json", std::process::id(), id);
        for dir in [std::env::temp_dir(), fallback_dir.to_path_buf()] {
            let path = dir.join(&filename);
            if let Ok(mut f) = File::create(&path) {
                if f.write_all(contents).is_ok() && f.flush().is_ok() {
                    return Ok(Self { path });
                }
                let _ = fs::remove_file(&path);
            }
        }
        Err(Slot01Reject::VerifierSpawnFailed)
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn read_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let f = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take((max_bytes as u64) + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

/// Deterministic `ZkVerifier` adapter enforcing:
/// 1. Pure L1 on-chain window bounds (`publish_height <= block_height <= publish_height + window_blocks`)
///    BEFORE reading any local sidecar file.
/// 2. Canonical chain anchor hash (`block_hash(publish_height - 1)` from live Bitcoin RPC).
/// 3. Windowed commitment binding (`TL-SLOT01-WINDOW-V1`) inside real unmodified `tl-whir-slot01 verify`
///    (`Command::env_clear()`).
pub struct DeterministicWindowedSlot01Verifier {
    pub bin_path: PathBuf,
    pub sidecar_dir: PathBuf,
    pub chain_id: [u8; 4],
    pub timeout: Duration,
    pub block_height: u64,
    pub window_blocks: u32,
    /// Maps `(proof_hash, nonce, payout_commitment)` from the current block's admitted txs to
    /// that transaction's on-chain `nLockTime` (`anchor_height = publish_height - 1`).
    pub tx_anchor_heights: BTreeMap<([u8; 32], u64, [u8; 32]), u32>,
    /// Canonical Bitcoin block hashes at `anchor_height = publish_height - 1` (display-order bytes).
    pub anchor_hashes: BTreeMap<u64, [u8; 32]>,
}

impl DeterministicWindowedSlot01Verifier {
    fn verify_windowed_slot01(
        &self,
        req: &Slot01VerifyRequest,
    ) -> Result<Vec<Slot01Payout>, Slot01Reject> {
        // 1. PURE ON-CHAIN WINDOW CHECK FIRST (zero dependence on sidecar files!).
        let anchor_height = self
            .tx_anchor_heights
            .get(&(req.proof_hash, req.nonce, req.payout_commitment))
            .copied()
            .unwrap_or(0);
        if anchor_height == 0 || anchor_height >= MAX_BLOCK_HEIGHT_LOCKTIME {
            return Err(Slot01Reject::ManifestFieldMismatch);
        }
        let publish_height = anchor_height + 1;
        let deadline_height = publish_height.saturating_add(self.window_blocks);
        if self.block_height < u64::from(publish_height)
            || self.block_height > u64::from(deadline_height)
        {
            return Err(Slot01Reject::ManifestFieldMismatch);
        }
        let anchor_block_hash = *self
            .anchor_hashes
            .get(&u64::from(anchor_height))
            .ok_or(Slot01Reject::ManifestFieldMismatch)?;

        // 2. Load content-addressed sidecar files (guaranteed present by preflight stall gate!).
        let ph_hex = encode_hex(&req.proof_hash);
        let vk_hex = encode_hex(&req.vk_hash);
        let proof_path = self.sidecar_dir.join(format!("{ph_hex}.proof"));
        let proof_bytes = read_bounded(&proof_path, MAX_SLOT01_PROOF_BYTES)
            .ok_or(Slot01Reject::MissingProofBlob)?;
        if keccak256(&proof_bytes) != req.proof_hash {
            return Err(Slot01Reject::ProofHashMismatch);
        }

        let manifest_path = self.sidecar_dir.join(format!("{ph_hex}.manifest.json"));
        let manifest_bytes = read_bounded(&manifest_path, MAX_SLOT01_MANIFEST_BYTES)
            .ok_or(Slot01Reject::MissingManifest)?;
        let manifest_str =
            core::str::from_utf8(&manifest_bytes).map_err(|_| Slot01Reject::MalformedManifest)?;
        let root = parse_json(manifest_str).map_err(|_| Slot01Reject::MalformedManifest)?;

        let payouts_arr = root
            .field("payouts")
            .and_then(JsonValue::as_array)
            .ok_or(Slot01Reject::MalformedManifest)?;
        if payouts_arr.is_empty() || payouts_arr.len() > MAX_SLOT01_PAYOUTS {
            return Err(Slot01Reject::EmptyPayouts);
        }
        let mut payouts = Vec::with_capacity(payouts_arr.len());
        for item in payouts_arr {
            let addr_str = item
                .field("address")
                .and_then(JsonValue::as_str)
                .ok_or(Slot01Reject::MalformedManifest)?;
            let address =
                AccountId::try_from(addr_str).map_err(|_| Slot01Reject::InvalidPayoutAccount)?;
            if address.as_str().starts_with('~') {
                return Err(Slot01Reject::InvalidPayoutAccount);
            }
            let prop_u32 = item
                .field("property_id")
                .and_then(JsonValue::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or(Slot01Reject::MalformedManifest)?;
            let property_id =
                PropertyId::try_from(prop_u32).map_err(|_| Slot01Reject::PropertyMismatch)?;
            let amount = item
                .field("amount")
                .and_then(JsonValue::as_u64)
                .ok_or(Slot01Reject::MalformedManifest)?;
            if amount == 0 {
                return Err(Slot01Reject::ZeroPayoutAmount);
            }
            payouts.push(Slot01Payout {
                address,
                property_id,
                amount,
            });
        }
        checked_payout_total(&payouts, req.property_id, req.vault_balance)?;
        canonical_sort_payouts(&mut payouts);
        let _ = encode_settled_reason(&payouts)?;

        // 3. Verify raw payout commitment against on-chain `0x28` frame (matching `tradelayer-core`
        //    `joint.rs`), then derive the canonical `windowed_commitment` strictly from on-chain
        //    window bounds & Bitcoin chain anchor hash for real `tl-whir-slot01 verify` transcript binding!
        let raw_payout_commit = compute_payout_commitment(&payouts)?;
        if raw_payout_commit != req.payout_commitment {
            return Err(Slot01Reject::PayoutCommitmentMismatch);
        }
        let expected_windowed_commit = compute_windowed_commitment(
            publish_height,
            deadline_height,
            &anchor_block_hash,
            &raw_payout_commit,
        );

        let claimed_eval = root
            .field("claimed_eval")
            .cloned()
            .filter(|v| !matches!(v, JsonValue::Null))
            .ok_or(Slot01Reject::MalformedManifest)?;

        // 4. Resolve policy & fixed linear form.
        let policy_path = self.sidecar_dir.join(format!("{vk_hex}.policy.json"));
        let policy_bytes =
            read_bounded(&policy_path, MAX_SLOT01_POLICY_BYTES).ok_or(Slot01Reject::MissingPolicy)?;
        let policy_str =
            core::str::from_utf8(&policy_bytes).map_err(|_| Slot01Reject::MalformedPolicy)?;
        let pol_root = parse_json(policy_str).map_err(|_| Slot01Reject::MalformedPolicy)?;
        let lf_hex = pol_root
            .field("linear_form_hash")
            .and_then(JsonValue::as_str)
            .ok_or(Slot01Reject::MalformedPolicy)?;
        let lf_path = self.sidecar_dir.join(format!("{lf_hex}.lf.json"));
        if !lf_path.is_file() {
            return Err(Slot01Reject::MissingLinearForm);
        }

        // 5. Materialize authoritative PublicInputsJson (omitting `payouts` so `tl-whir-slot01`
        //    verifies exact `windowed_commitment` binding!) and spawn real `tl-whir-slot01 verify`.
        let chain_str =
            core::str::from_utf8(&self.chain_id).map_err(|_| Slot01Reject::ManifestFieldMismatch)?;
        let pi_json = JsonValue::Object(vec![
            ("version".into(), JsonValue::Number(SLOT01_VERSION.to_string())),
            ("slot_id".into(), JsonValue::Number(SLOT01_ID.to_string())),
            ("chain_id".into(), JsonValue::Str(chain_str.to_owned())),
            ("vault_id".into(), JsonValue::Str(encode_hex(&req.vault_id))),
            ("nonce".into(), JsonValue::Number(req.nonce.to_string())),
            ("vk_hash".into(), JsonValue::Str(vk_hex.clone())),
            (
                "payout_commitment".into(),
                JsonValue::Str(encode_hex(&expected_windowed_commit)),
            ),
            ("claimed_eval".into(), claimed_eval),
        ])
        .to_json_string();
        let tmp_pi = TempFileGuard::create(&ph_hex[..12], pi_json.as_bytes(), &self.sidecar_dir)?;

        let mut child = Command::new(&self.bin_path)
            .env_clear()
            .args([
                "verify",
                "--vk-hash",
                &vk_hex,
                "--policy",
                policy_path.to_str().ok_or(Slot01Reject::VerifierSpawnFailed)?,
                "--linear-form",
                lf_path.to_str().ok_or(Slot01Reject::VerifierSpawnFailed)?,
                "--public-inputs",
                tmp_pi.path.to_str().ok_or(Slot01Reject::VerifierSpawnFailed)?,
                "--proof",
                proof_path.to_str().ok_or(Slot01Reject::VerifierSpawnFailed)?,
                "--expected-proof-hash",
                &ph_hex,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Slot01Reject::VerifierSpawnFailed)?;

        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(Slot01Reject::VerifierTimeout);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return Err(Slot01Reject::VerifierSpawnFailed),
            }
        };
        if !status.success() {
            return Err(Slot01Reject::InvalidProof);
        }
        let mut stdout_bytes = Vec::new();
        if let Some(mut out) = child.stdout.take() {
            let _ = out.read_to_end(&mut stdout_bytes);
        }
        let stdout_str =
            core::str::from_utf8(&stdout_bytes).map_err(|_| Slot01Reject::InvalidProof)?;
        let parsed = parse_json(stdout_str.trim()).map_err(|_| Slot01Reject::InvalidProof)?;
        if parsed.field("valid").and_then(JsonValue::as_bool) != Some(true) {
            return Err(Slot01Reject::InvalidProof);
        }

        Ok(payouts)
    }
}

impl ZkVerifier for DeterministicWindowedSlot01Verifier {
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
        self.verify_windowed_slot01(request)
    }
}
