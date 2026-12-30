//! Real Slot 0x02 FlashProve Receipt Loader, Multi-Tx Standard Bitcoin Taproot Chunking &
//! Raw-Block Reassembly, and Committee-Free Aeneas-Verified `proved/out/fv` Subprocess Runner.
//!
//! Uses ACTUAL stored Slot 0x02 receipts from pinned `anthropics/FlashProve`
//! (`c0b901329435f3060a9b98720529ef1d5575ae69`, v0.20.0) — ZERO modeled payload sizes!

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use qpvm_sad::sha256::sha256;
use qpvm_sad_withholding_da::fee_model::MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES;
use qpvm_sad_withholding_da::taproot_carrier::{
    extract_tlda_envelopes_from_raw_block, ParsedTldaEnvelope,
};
use tradelayer_core::zk_slot01::{encode_hex, parse_json, JsonValue};

/// Envelope kind (`0x07`) for multi-tx chunked Bitcoin Taproot witness publication of large
/// receipts (e.g., actual `1.70 MiB` amortized or `3.35 MiB` full FlashProve Slot 0x02 receipts!).
pub const TLDA_KIND_CHUNKED_RECEIPT: u8 = 0x07;

pub const EXPECTED_FLASHPROVE_COMMIT: &str = "c0b901329435f3060a9b98720529ef1d5575ae69";
pub const EXPECTED_FV_LINUX_V4_SHA256: &str =
    "04d74cf7e9397f9060bf26be84e6af8be22f0d3b30f1dc5701f564df007fd465";
pub const STORED_PROGRAM_HEX: &str =
    "a768f90d7e54447d76ca2cb218faa63f6e8ec1365c93c9f208c85f4b754ff096";
pub const STORED_PLAN_HEX: &str =
    "61598a72a6b229eff0b5fc5332385fcee0fac8e9a4962eebda24eeb8cdd0501a";
pub const STORED_MODEL_HEX: &str =
    "47f8ddcd5d4fec83fe0179cac82f5b2f11efdd228891264f368da990545f861a";
pub const STORED_SAFEGUARDS_HEX: &str =
    "3d3489d9c9d811a946958b486e235e842deb5dae80543efbe34fc07633135634";

/// Locate built `anthropics/FlashProve` directory containing `proved/out/fv` and `examples/stored`.
pub fn require_real_flashprove_dir() -> PathBuf {
    let mut cands = Vec::new();
    for env_key in ["FLASHPROVE_DIR", "FLASHPROVE_REPO_DIR"] {
        if let Some(p) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            cands.push(PathBuf::from(p));
        }
    }
    cands.push(PathBuf::from("deps/FlashProve"));
    cands.push(PathBuf::from("/tmp/FlashProve"));
    for c in &cands {
        if c.join("proved/out/fv").is_file() && c.join("examples/stored/given/proof").is_file() {
            return c.clone();
        }
    }
    panic!(
        "QPVM-SAD-08 requires the real built `anthropics/FlashProve` checkout (`proved/out/fv` + \
         `examples/stored`). Set `FLASHPROVE_DIR`. Checked: {cands:?}"
    );
}

/// Real Slot 0x02 FlashProve inference receipt payload (exact bytes from `examples/stored/given/`).
#[derive(Clone, Debug)]
pub struct RealFlashProveReceipt {
    pub fv_bin: PathBuf,
    pub fv_sha256: String,
    pub plan_dir: PathBuf,
    pub kit_spec_path: PathBuf,
    pub batch_proof: Vec<u8>,
    pub receipts_file: Vec<u8>,
    pub weights_proof: Vec<u8>,
    pub weights_names: Vec<u8>,
    pub safeguard_proof: Vec<u8>,
    pub safeguard_names: Vec<u8>,
    pub canonical_request_jsonl: Vec<u8>,
    pub slot02_manifest_json: Vec<u8>,
    pub bundle_hash: [u8; 32],
    pub bundle_hash_hex: String,
    pub amortized_batch_bytes: Vec<u8>,
    pub full_self_contained_bytes: Vec<u8>,
}

impl RealFlashProveReceipt {
    pub fn load_from_flashprove_dir(fp_dir: &Path) -> Result<Self, String> {
        let fv_bin = fp_dir.join("proved/out/fv");
        let fv_bytes = fs::read(&fv_bin).map_err(|e| format!("read fv: {e}"))?;
        let fv_sha256 = encode_hex(&sha256(&fv_bytes));

        let ex = fp_dir.join("examples/stored");
        let given = ex.join("given");
        let batch_proof = fs::read(given.join("proof")).map_err(|e| format!("read proof: {e}"))?;
        let receipts_file =
            fs::read(given.join("receipts")).map_err(|e| format!("read receipts: {e}"))?;
        let weights_proof = fs::read(given.join("keep/weights.proof"))
            .map_err(|e| format!("read weights.proof: {e}"))?;
        let weights_names = fs::read(given.join("keep/weights.names"))
            .map_err(|e| format!("read weights.names: {e}"))?;
        let safeguard_proof = fs::read(given.join("keep/safeguard.proof"))
            .map_err(|e| format!("read safeguard.proof: {e}"))?;
        let safeguard_names = fs::read(given.join("keep/safeguard.names"))
            .map_err(|e| format!("read safeguard.names: {e}"))?;

        let canonical_request_jsonl = br#"{"number":0,"prompt":[5,7,9],"reply":[0,0,0,0],"seed":"1111111111111111111111111111111111111111111111111111111111111111","temperature":0,"limit":4,"ending":"cut at length"}
"#
        .to_vec();

        // Construct canonical Slot 0x02 `manifest.json` matching `TradeLayer-Rust/src/zk_slot02.rs`.
        let manifest_val = JsonValue::Object(vec![
            (
                "files".into(),
                JsonValue::Object(vec![
                    (
                        "keep/safeguard.names".into(),
                        JsonValue::Str(encode_hex(&sha256(&safeguard_names))),
                    ),
                    (
                        "keep/safeguard.proof".into(),
                        JsonValue::Str(encode_hex(&sha256(&safeguard_proof))),
                    ),
                    (
                        "keep/weights.names".into(),
                        JsonValue::Str(encode_hex(&sha256(&weights_names))),
                    ),
                    (
                        "keep/weights.proof".into(),
                        JsonValue::Str(encode_hex(&sha256(&weights_proof))),
                    ),
                    (
                        "proof".into(),
                        JsonValue::Str(encode_hex(&sha256(&batch_proof))),
                    ),
                    (
                        "receipts".into(),
                        JsonValue::Str(encode_hex(&sha256(&receipts_file))),
                    ),
                ]),
            ),
            (
                "requests".into(),
                JsonValue::Array(vec![JsonValue::Object(vec![
                    ("ending".into(), JsonValue::Str("cut at length".into())),
                    ("limit".into(), JsonValue::Number("4".into())),
                    ("merkle_proof".into(), JsonValue::Array(Vec::new())),
                    ("number".into(), JsonValue::Number("0".into())),
                    (
                        "prompt".into(),
                        JsonValue::Array(vec![
                            JsonValue::Number("5".into()),
                            JsonValue::Number("7".into()),
                            JsonValue::Number("9".into()),
                        ]),
                    ),
                    (
                        "reply".into(),
                        JsonValue::Array(vec![
                            JsonValue::Number("0".into()),
                            JsonValue::Number("0".into()),
                            JsonValue::Number("0".into()),
                            JsonValue::Number("0".into()),
                        ]),
                    ),
                    (
                        "seed".into(),
                        JsonValue::Str(
                            "1111111111111111111111111111111111111111111111111111111111111111"
                                .into(),
                        ),
                    ),
                    ("temperature".into(), JsonValue::Number("0".into())),
                ])]),
            ),
        ]);
        let slot02_manifest_json = manifest_val.to_json_string().into_bytes();
        let bundle_hash = sha256(&slot02_manifest_json);
        let bundle_hash_hex = encode_hex(&bundle_hash);

        // 1. Amortized per-batch wire archive (`fv hold` weights/safeguards cached once per model):
        //    `batch_proof || receipts || canonical_request_jsonl || slot02_manifest_json`.
        let amortized_batch_bytes = encode_named_files(&[
            ("proof", &batch_proof),
            ("receipts", &receipts_file),
            ("requests", &canonical_request_jsonl),
            ("manifest.json", &slot02_manifest_json),
        ]);

        // 2. Full self-contained cold-sync archive (includes one-time `weights.proof` + `safeguard.proof`).
        let full_self_contained_bytes = encode_named_files(&[
            ("proof", &batch_proof),
            ("receipts", &receipts_file),
            ("keep/weights.proof", &weights_proof),
            ("keep/weights.names", &weights_names),
            ("keep/safeguard.proof", &safeguard_proof),
            ("keep/safeguard.names", &safeguard_names),
            ("requests", &canonical_request_jsonl),
            ("manifest.json", &slot02_manifest_json),
        ]);

        Ok(Self {
            fv_bin,
            fv_sha256,
            plan_dir: fp_dir.join("proved/out").join(STORED_PROGRAM_HEX),
            kit_spec_path: ex.join("kit/spec"),
            batch_proof,
            receipts_file,
            weights_proof,
            weights_names,
            safeguard_proof,
            safeguard_names,
            canonical_request_jsonl,
            slot02_manifest_json,
            bundle_hash,
            bundle_hash_hex,
            amortized_batch_bytes,
            full_self_contained_bytes,
        })
    }
}

pub fn encode_named_files(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(files.len() as u32).to_be_bytes());
    for &(name, data) in files {
        let nb = name.as_bytes();
        out.extend_from_slice(&(nb.len() as u16).to_be_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

pub fn decode_named_files(raw: &[u8]) -> Option<BTreeMap<String, Vec<u8>>> {
    if raw.len() < 4 {
        return None;
    }
    let count = u32::from_be_bytes(raw[0..4].try_into().ok()?) as usize;
    let mut off = 4usize;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let nlen = u16::from_be_bytes(raw.get(off..off + 2)?.try_into().ok()?) as usize;
        off += 2;
        let name = core::str::from_utf8(raw.get(off..off + nlen)?).ok()?.to_owned();
        off += nlen;
        let dlen = u32::from_be_bytes(raw.get(off..off + 4)?.try_into().ok()?) as usize;
        off += 4;
        let data = raw.get(off..off + dlen)?.to_vec();
        off += dlen;
        map.insert(name, data);
    }
    if off != raw.len() {
        return None;
    }
    Some(map)
}

/// Split a multi-MiB receipt into standard-sized Taproot chunks (`<= MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES - 8`),
/// each prefixed with `chunk_idx(u16 BE) || chunk_count(u16 BE) || total_len(u32 BE)`.
pub fn chunk_receipt_for_standard_taproot(full_bytes: &[u8]) -> Vec<Vec<u8>> {
    let max_data = MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES - 8;
    let parts: Vec<&[u8]> = full_bytes.chunks(max_data).collect();
    let count = parts.len() as u16;
    let total_len = full_bytes.len() as u32;
    parts
        .into_iter()
        .enumerate()
        .map(|(idx, slice)| {
            let mut buf = Vec::with_capacity(8 + slice.len());
            buf.extend_from_slice(&(idx as u16).to_be_bytes());
            buf.extend_from_slice(&count.to_be_bytes());
            buf.extend_from_slice(&total_len.to_be_bytes());
            buf.extend_from_slice(slice);
            buf
        })
        .collect()
}

/// Reassemble a multi-tx chunked receipt directly from raw Bitcoin L1 blocks (`getblock(H, 0)`).
pub fn reassemble_chunked_receipt_from_raw_blocks(
    raw_blocks: &[Vec<u8>],
    expected_tag_hash: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let mut chunks: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    let mut expected_count: Option<u16> = None;
    let mut expected_total: Option<usize> = None;

    for raw_block in raw_blocks {
        let envs: Vec<ParsedTldaEnvelope> = extract_tlda_envelopes_from_raw_block(raw_block)?;
        for env in envs {
            if env.kind != TLDA_KIND_CHUNKED_RECEIPT || env.tag_hash != *expected_tag_hash {
                continue;
            }
            if env.payload.len() < 8 {
                return Err("truncated chunked receipt header".into());
            }
            let idx = u16::from_be_bytes(env.payload[0..2].try_into().expect("2"));
            let cnt = u16::from_be_bytes(env.payload[2..4].try_into().expect("2"));
            let tot = u32::from_be_bytes(env.payload[4..8].try_into().expect("4")) as usize;
            expected_count = Some(cnt);
            expected_total = Some(tot);
            chunks.insert(idx, env.payload[8..].to_vec());
        }
    }
    let cnt = expected_count.ok_or("no TLDA chunked envelopes found in L1 blocks")?;
    let tot = expected_total.ok_or("missing total length")?;
    if chunks.len() != usize::from(cnt) {
        return Err(format!(
            "incomplete L1 chunks: found {} of {}",
            chunks.len(),
            cnt
        ));
    }
    let mut out = Vec::with_capacity(tot);
    for i in 0..cnt {
        out.extend_from_slice(chunks.get(&i).ok_or("missing chunk index")?);
    }
    if out.len() != tot {
        return Err(format!("reassembled length {} != expected {}", out.len(), tot));
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct FlashProveVerifyOutcome {
    pub accepted: bool,
    pub exit_code: i32,
    pub verify_ms: f64,
    pub verified_reply_tokens: u64,
    pub stdout_summary: String,
}

/// Run the REAL committee-free Aeneas-verified FlashProve Rust verifier (`proved/out/fv verify`,
/// `Command::env_clear()`, zero model weight access) on a materialized bundle directory.
pub fn run_committee_free_flashprove_verify(
    receipt: &RealFlashProveReceipt,
    bundle_dir: &Path,
    override_requests_jsonl: Option<&[u8]>,
) -> Result<FlashProveVerifyOutcome, String> {
    let req_path = bundle_dir.join("fv_requests.jsonl");
    if let Some(ov) = override_requests_jsonl {
        fs::write(&req_path, ov).map_err(|e| format!("write override reqs: {e}"))?;
    } else {
        fs::write(&req_path, &receipt.canonical_request_jsonl)
            .map_err(|e| format!("write reqs: {e}"))?;
    }
    let t0 = Instant::now();
    let out = Command::new(&receipt.fv_bin)
        .env_clear()
        .args([
            "verify",
            receipt.plan_dir.to_str().expect("utf8"),
            &format!("plan={STORED_PLAN_HEX}"),
            &format!("spec={}", receipt.kit_spec_path.to_str().expect("utf8")),
            "toy=yes",
            &format!("id={STORED_MODEL_HEX}"),
            &format!("gid={STORED_SAFEGUARDS_HEX}"),
            &format!(
                "weights={}",
                bundle_dir.join("keep/weights.proof").to_str().expect("utf8")
            ),
            &format!(
                "names={}",
                bundle_dir.join("keep/weights.names").to_str().expect("utf8")
            ),
            &format!(
                "gweights={}",
                bundle_dir.join("keep/safeguard.proof").to_str().expect("utf8")
            ),
            &format!(
                "gnames={}",
                bundle_dir.join("keep/safeguard.names").to_str().expect("utf8")
            ),
            &format!("batch={}", bundle_dir.join("proof").to_str().expect("utf8")),
            &format!(
                "receipts={}",
                bundle_dir.join("receipts").to_str().expect("utf8")
            ),
            &format!("requests={}", req_path.to_str().expect("utf8")),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("spawn fv verify: {e}"))?;
    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let summary = stdout
        .lines()
        .rev()
        .find(|l| l.starts_with("YES:") || l.starts_with("NO"))
        .unwrap_or("")
        .to_owned();

    // Parse `slot 0: YES, m <tokens>, ... passed` when exit code is 0 (prod) or 4 (regtest toy).
    let mut verified_tokens = 0u64;
    if code == 0 || code == 4 {
        for line in stdout.lines() {
            if line.starts_with("slot ") && line.contains("YES, m ") && line.contains("passed") {
                if let Some(after) = line.split("YES, m ").nth(1) {
                    if let Some(tok_str) = after.split(',').next() {
                        if let Ok(m) = tok_str.trim().parse::<u64>() {
                            verified_tokens += m;
                        }
                    }
                }
            }
        }
    }
    let accepted = (code == 0 || code == 4) && verified_tokens > 0;
    let _ = parse_json; // keep import clean if needed
    Ok(FlashProveVerifyOutcome {
        accepted,
        exit_code: code,
        verify_ms,
        verified_reply_tokens: verified_tokens,
        stdout_summary: summary,
    })
}

/// Materialize decoded FlashProve archive files onto disk for committee-free `fv verify`.
pub fn materialize_flashprove_files(
    dir: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    fallback_keep_from: Option<&RealFlashProveReceipt>,
) -> Result<(), String> {
    fs::create_dir_all(dir.join("keep")).map_err(|e| format!("{e}"))?;
    for (rel, data) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{e}"))?;
        }
        fs::write(&p, data).map_err(|e| format!("write {rel}: {e}"))?;
    }
    if let Some(base) = fallback_keep_from {
        if !dir.join("keep/weights.proof").is_file() {
            fs::write(dir.join("keep/weights.proof"), &base.weights_proof)
                .map_err(|e| format!("{e}"))?;
            fs::write(dir.join("keep/weights.names"), &base.weights_names)
                .map_err(|e| format!("{e}"))?;
            fs::write(dir.join("keep/safeguard.proof"), &base.safeguard_proof)
                .map_err(|e| format!("{e}"))?;
            fs::write(dir.join("keep/safeguard.names"), &base.safeguard_names)
                .map_err(|e| format!("{e}"))?;
        }
    }
    Ok(())
}
