//! Scheme B: Explicit `t`-of-`n` Bonded Post-Quantum (SHRINCS) External DA Quorum Committee
//! with L1 Certificate Admission Gating, Minority-Fault Tolerance, and Accountable
//! L1 Challenge / Witness-Fallback / Bond-Slashing Recovery.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use qpvm_sad::sha256::sha256;
use qpvm_sad_wallet::shrincs::{
    derive_seed48, shrincs_keygen, shrincs_sign, shrincs_verify, FxmssStructure, ShrincsSecretKey,
    SHRINCS_PK_BYTES,
};
use tradelayer_core::zk_slot01::{decode_hex_fixed, encode_hex, parse_json, JsonValue};

use crate::taproot_carrier::InBandCompleteBundle;

pub const DA_CERT_MAGIC: &[u8; 4] = b"TLDQ";
pub const DA_CERT_VERSION: u8 = 0x01;
pub const DA_CERT_DOMAIN: &[u8] = b"TL-DA-QUORUM-CERT-V1\0";
pub const DA_SHRINCS_CTX: &[u8] = b"QPVM-SAD-07:DA-QUORUM-V1";
pub const DA_CHALLENGE_OPRET_PREFIX: &[u8; 4] = b"TLCH";

pub const DEFAULT_COMMITTEE_SIZE: usize = 5;
pub const DEFAULT_QUORUM_THRESHOLD: usize = 3;
pub const DEFAULT_BOND_PER_MEMBER: u64 = 50_000;
pub const DEFAULT_CHALLENGE_BLOCKS: u64 = 2;

/// Public on-chain DA committee registry (shared identically by all TradeLayer nodes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaCommitteeConfig {
    pub threshold: u8,
    pub challenge_blocks: u64,
    pub bond_per_member: u64,
    /// Ordered committee members (`id = 0..n`), each holding a 48-byte SHRINCS PQ public key.
    pub member_pks: Vec<[u8; SHRINCS_PK_BYTES]>,
}

impl DaCommitteeConfig {
    pub fn to_json(&self) -> JsonValue {
        let pks = self
            .member_pks
            .iter()
            .map(|pk| JsonValue::Str(encode_hex(pk)))
            .collect();
        JsonValue::Object(vec![
            (
                "threshold".into(),
                JsonValue::Number(self.threshold.to_string()),
            ),
            (
                "challenge_blocks".into(),
                JsonValue::Number(self.challenge_blocks.to_string()),
            ),
            (
                "bond_per_member".into(),
                JsonValue::Number(self.bond_per_member.to_string()),
            ),
            ("member_pks".into(), JsonValue::Array(pks)),
        ])
    }

    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let root = parse_json(s).map_err(|e| format!("parse committee json: {e}"))?;
        let threshold = root
            .field("threshold")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .ok_or("missing threshold")?;
        let challenge_blocks = root
            .field("challenge_blocks")
            .and_then(JsonValue::as_u64)
            .ok_or("missing challenge_blocks")?;
        let bond_per_member = root
            .field("bond_per_member")
            .and_then(JsonValue::as_u64)
            .ok_or("missing bond_per_member")?;
        let arr = root
            .field("member_pks")
            .and_then(JsonValue::as_array)
            .ok_or("missing member_pks")?;
        let mut member_pks = Vec::with_capacity(arr.len());
        for item in arr {
            let hex = item.as_str().ok_or("pk non-str")?;
            let pk = decode_hex_fixed::<SHRINCS_PK_BYTES>(hex)
                .ok_or("invalid 48-byte SHRINCS pk hex")?;
            member_pks.push(pk);
        }
        Ok(Self {
            threshold,
            challenge_blocks,
            bond_per_member,
            member_pks,
        })
    }

    pub fn write_to(&self, path: &Path) -> Result<(), String> {
        fs::write(path, self.to_json().to_json_string())
            .map_err(|e| format!("write committee json: {e}"))
    }

    pub fn load_from(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("read committee json: {e}"))?;
        Self::from_json_str(&text)
    }
}

/// Statement attested by each DA committee signer before `ZK_SETTLE` is broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaAttestationStatement {
    pub chain_id: [u8; 4],
    pub vault_id: [u8; 32],
    pub nonce: u64,
    pub proof_hash: [u8; 32],
    pub raw_payout_commitment: [u8; 32],
    pub publish_height: u32,
    pub deadline_height: u32,
    pub anchor_block_hash: [u8; 32],
    pub payload_bytes_len: u32,
}

impl DaAttestationStatement {
    pub fn digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(DA_CERT_DOMAIN.len() + 152);
        pre.extend_from_slice(DA_CERT_DOMAIN);
        pre.extend_from_slice(&self.chain_id);
        pre.extend_from_slice(&self.vault_id);
        pre.extend_from_slice(&self.nonce.to_be_bytes());
        pre.extend_from_slice(&self.proof_hash);
        pre.extend_from_slice(&self.raw_payout_commitment);
        pre.extend_from_slice(&self.publish_height.to_be_bytes());
        pre.extend_from_slice(&self.deadline_height.to_be_bytes());
        pre.extend_from_slice(&self.anchor_block_hash);
        pre.extend_from_slice(&self.payload_bytes_len.to_be_bytes());
        sha256(&pre)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaMemberSignature {
    pub member_id: u8,
    pub shrincs_sig: Vec<u8>,
}

/// Compact serialized `t`-of-`n` PQ SHRINCS DA Quorum Availability Certificate carried on Bitcoin L1
/// inside a `TLDA` (`kind = 0x06`) witness envelope (~1.95 KB for 3-of-5 stateful SHRINCS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumDaCertificate {
    pub statement: DaAttestationStatement,
    pub signatures: Vec<DaMemberSignature>,
}

impl QuorumDaCertificate {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(200 + self.signatures.len() * 610);
        out.extend_from_slice(DA_CERT_MAGIC);
        out.push(DA_CERT_VERSION);
        out.push(self.signatures.len() as u8);
        out.extend_from_slice(&self.statement.chain_id);
        out.extend_from_slice(&self.statement.vault_id);
        out.extend_from_slice(&self.statement.nonce.to_be_bytes());
        out.extend_from_slice(&self.statement.proof_hash);
        out.extend_from_slice(&self.statement.raw_payout_commitment);
        out.extend_from_slice(&self.statement.publish_height.to_be_bytes());
        out.extend_from_slice(&self.statement.deadline_height.to_be_bytes());
        out.extend_from_slice(&self.statement.anchor_block_hash);
        out.extend_from_slice(&self.statement.payload_bytes_len.to_be_bytes());
        for sig in &self.signatures {
            out.push(sig.member_id);
            out.extend_from_slice(&(sig.shrincs_sig.len() as u16).to_be_bytes());
            out.extend_from_slice(&sig.shrincs_sig);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 158 || &bytes[0..4] != DA_CERT_MAGIC || bytes[4] != DA_CERT_VERSION {
            return None;
        }
        let sig_count = usize::from(bytes[5]);
        let mut off = 6usize;
        let chain_id: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        off += 4;
        let vault_id: [u8; 32] = bytes.get(off..off + 32)?.try_into().ok()?;
        off += 32;
        let nonce = u64::from_be_bytes(bytes.get(off..off + 8)?.try_into().ok()?);
        off += 8;
        let proof_hash: [u8; 32] = bytes.get(off..off + 32)?.try_into().ok()?;
        off += 32;
        let raw_payout_commitment: [u8; 32] = bytes.get(off..off + 32)?.try_into().ok()?;
        off += 32;
        let publish_height = u32::from_be_bytes(bytes.get(off..off + 4)?.try_into().ok()?);
        off += 4;
        let deadline_height = u32::from_be_bytes(bytes.get(off..off + 4)?.try_into().ok()?);
        off += 4;
        let anchor_block_hash: [u8; 32] = bytes.get(off..off + 32)?.try_into().ok()?;
        off += 32;
        let payload_bytes_len = u32::from_be_bytes(bytes.get(off..off + 4)?.try_into().ok()?);
        off += 4;

        let mut signatures = Vec::with_capacity(sig_count);
        for _ in 0..sig_count {
            let member_id = *bytes.get(off)?;
            off += 1;
            let slen = u16::from_be_bytes(bytes.get(off..off + 2)?.try_into().ok()?) as usize;
            off += 2;
            let shrincs_sig = bytes.get(off..off + slen)?.to_vec();
            off += slen;
            signatures.push(DaMemberSignature {
                member_id,
                shrincs_sig,
            });
        }
        if off != bytes.len() {
            return None;
        }
        Some(Self {
            statement: DaAttestationStatement {
                chain_id,
                vault_id,
                nonce,
                proof_hash,
                raw_payout_commitment,
                publish_height,
                deadline_height,
                anchor_block_hash,
                payload_bytes_len,
            },
            signatures,
        })
    }

    /// Cryptographically verify that `self` carries at least `cfg.threshold` DISTINCT valid
    /// SHRINCS PQ signatures from registered committee members over `expected_stmt`, returning
    /// the sorted list of verified accountable signer IDs.
    pub fn verify_against(
        &self,
        cfg: &DaCommitteeConfig,
        expected_stmt: &DaAttestationStatement,
    ) -> Result<Vec<u8>, &'static str> {
        if self.statement.chain_id != expected_stmt.chain_id
            || self.statement.vault_id != expected_stmt.vault_id
            || self.statement.nonce != expected_stmt.nonce
            || self.statement.proof_hash != expected_stmt.proof_hash
            || self.statement.raw_payout_commitment != expected_stmt.raw_payout_commitment
            || self.statement.publish_height != expected_stmt.publish_height
            || self.statement.deadline_height != expected_stmt.deadline_height
            || self.statement.anchor_block_hash != expected_stmt.anchor_block_hash
        {
            return Err("da_cert_statement_mismatch");
        }
        if cfg.threshold == 0 || usize::from(cfg.threshold) > cfg.member_pks.len() {
            return Err("invalid_committee_threshold");
        }
        let digest = self.statement.digest();
        let mut seen = BTreeSet::new();
        for sig in &self.signatures {
            let idx = usize::from(sig.member_id);
            let Some(pk) = cfg.member_pks.get(idx) else {
                return Err("unknown_da_member");
            };
            if !seen.insert(sig.member_id) {
                return Err("duplicate_da_signer");
            }
            if !shrincs_verify(&digest, &sig.shrincs_sig, DA_SHRINCS_CTX, pk) {
                return Err("invalid_da_shrincs_signature");
            }
        }
        if seen.len() < usize::from(cfg.threshold) {
            return Err("insufficient_da_quorum");
        }
        Ok(seen.into_iter().collect())
    }
}

/// Live simulated 5-member PQ DA Committee (holding real SHRINCS secret keys, monotonic stateful
/// counters, per-member online/offline flags, and stored content-addressed bundles).
pub struct SimulatedDaCommittee {
    pub config: DaCommitteeConfig,
    sks: Vec<ShrincsSecretKey>,
    next_leaf: Vec<u64>,
    pub online: Vec<bool>,
    /// Per-member stored bundles: `member_id -> (proof_hash -> InBandCompleteBundle)`.
    stores: Vec<BTreeMap<[u8; 32], InBandCompleteBundle>>,
}

impl SimulatedDaCommittee {
    pub fn new(master_seed: &[u8; 32], n: usize, threshold: u8, challenge_blocks: u64) -> Self {
        let structure = FxmssStructure::balanced(4).expect("d=4 (16 attestations/epoch)");
        let mut member_pks = Vec::with_capacity(n);
        let mut sks = Vec::with_capacity(n);
        for i in 0..n {
            let seed48 = derive_seed48(master_seed, b"QPVM-SAD-07:DA-MEMBER", i as u64);
            let (sk, pk) = shrincs_keygen(&seed48, structure).expect("shrincs keygen");
            sks.push(sk);
            member_pks.push(pk);
        }
        Self {
            config: DaCommitteeConfig {
                threshold,
                challenge_blocks,
                bond_per_member: DEFAULT_BOND_PER_MEMBER,
                member_pks,
            },
            sks,
            next_leaf: vec![0; n],
            online: vec![true; n],
            stores: vec![BTreeMap::new(); n],
        }
    }

    /// Have `signer_ids` attest to `stmt`. If `store_blob_on_signers` is `true`, each signer stores
    /// the complete bundle (honest DA); if `false`, signers collude to sign WITHOUT storing/serving
    /// (catastrophic `>= t` colluding-quorum withholding attack!).
    pub fn sign_certificate(
        &mut self,
        stmt: DaAttestationStatement,
        signer_ids: &[u8],
        bundle_opt: Option<&InBandCompleteBundle>,
    ) -> Result<QuorumDaCertificate, String> {
        let digest = stmt.digest();
        let mut signatures = Vec::with_capacity(signer_ids.len());
        for &id in signer_ids {
            let idx = usize::from(id);
            if idx >= self.sks.len() {
                return Err(format!("invalid member id {id}"));
            }
            let ctr = self.next_leaf[idx];
            self.next_leaf[idx] += 1;
            let sig = shrincs_sign(&digest, DA_SHRINCS_CTX, &self.sks[idx], Some(ctr), None)
                .map_err(|e| format!("shrincs sign member {id}: {e:?}"))?;
            if let Some(bundle) = bundle_opt {
                self.stores[idx].insert(stmt.proof_hash, bundle.clone());
            }
            signatures.push(DaMemberSignature {
                member_id: id,
                shrincs_sig: sig,
            });
        }
        Ok(QuorumDaCertificate {
            statement: stmt,
            signatures,
        })
    }

    /// Honest node fetch from any currently-online DA committee member holding `proof_hash`.
    pub fn fetch_from_online_members(&self, proof_hash: &[u8; 32]) -> Option<(u8, InBandCompleteBundle)> {
        for (i, is_up) in self.online.iter().enumerate() {
            if *is_up {
                if let Some(bundle) = self.stores[i].get(proof_hash) {
                    return Some((i as u8, bundle.clone()));
                }
            }
        }
        None
    }
}

/// Encode the compact 36-byte L1 DA availability challenge `OP_RETURN` payload (`"TLCH" || proof_hash`).
pub fn encode_da_challenge_opret(proof_hash: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(DA_CHALLENGE_OPRET_PREFIX);
    out.extend_from_slice(proof_hash);
    out
}

/// Scan a raw Bitcoin block for `"TLCH" || proof_hash(32B)` `OP_RETURN` outputs (zero-unsafe).
pub fn extract_da_challenges_from_raw_block(raw_block: &[u8]) -> Result<Vec<[u8; 32]>, String> {
    if raw_block.len() < 81 {
        return Err("raw block shorter than 81 bytes".into());
    }
    let mut off = 80usize;
    let tx_count = read_cs(raw_block, &mut off)?;
    let mut found = Vec::new();
    for _ in 0..tx_count {
        off = off.checked_add(4).ok_or("overflow")?;
        let segwit = raw_block.get(off..off + 2) == Some(&[0x00, 0x01]);
        if segwit {
            off += 2;
        }
        let n_in = read_cs(raw_block, &mut off)? as usize;
        for _ in 0..n_in {
            off = off.checked_add(36).ok_or("overflow")?;
            let slen = read_cs(raw_block, &mut off)? as usize;
            off = off.checked_add(slen + 4).ok_or("overflow")?;
        }
        let n_out = read_cs(raw_block, &mut off)? as usize;
        for _ in 0..n_out {
            off = off.checked_add(8).ok_or("overflow")?;
            let plen = read_cs(raw_block, &mut off)? as usize;
            let spk = raw_block.get(off..off + plen).ok_or("eof spk")?;
            off += plen;
            // OP_RETURN (0x6a) PUSH36 (0x24) "TLCH" <32B proof_hash>
            if spk.len() == 38 && spk[0] == 0x6a && spk[1] == 36 && &spk[2..6] == DA_CHALLENGE_OPRET_PREFIX {
                let mut ph = [0u8; 32];
                ph.copy_from_slice(&spk[6..38]);
                found.push(ph);
            }
        }
        if segwit {
            for _ in 0..n_in {
                let n_items = read_cs(raw_block, &mut off)? as usize;
                for _ in 0..n_items {
                    let ilen = read_cs(raw_block, &mut off)? as usize;
                    off = off.checked_add(ilen).ok_or("overflow")?;
                }
            }
        }
        off = off.checked_add(4).ok_or("overflow")?;
    }
    if off != raw_block.len() {
        return Err("trailing bytes in raw block".into());
    }
    Ok(found)
}

fn read_cs(buf: &[u8], off: &mut usize) -> Result<u64, String> {
    let first = *buf.get(*off).ok_or("eof cs")?;
    *off += 1;
    match first {
        0..=0xfc => Ok(u64::from(first)),
        0xfd => {
            let b: [u8; 2] = buf.get(*off..*off + 2).ok_or("eof u16")?.try_into().map_err(|_| "u16")?;
            *off += 2;
            Ok(u64::from(u16::from_le_bytes(b)))
        }
        0xfe => {
            let b: [u8; 4] = buf.get(*off..*off + 4).ok_or("eof u32")?.try_into().map_err(|_| "u32")?;
            *off += 4;
            Ok(u64::from(u32::from_le_bytes(b)))
        }
        0xff => {
            let b: [u8; 8] = buf.get(*off..*off + 8).ok_or("eof u64")?.try_into().map_err(|_| "u64")?;
            *off += 8;
            Ok(u64::from_le_bytes(b))
        }
    }
}
