//! TradeLayer Slot 0x01: Hardened Post-Quantum Keccak-WHIR (Johnson Decoding, 128-bit)
//! Policy-Pinned Commitment, Prover, and Zero-Panic Verifier Library.
//!
//! Hard-locked protocol invariants for Slot 0x01:
//! - Hash primitive: `whir::hash::KECCAK` (never Poseidon/Poseidon2/BLAKE3/SHA2)
//! - Decoding regime: `whir::DecodingRegime::Johnson` (provable Johnson bound; never Capacity)
//! - Security level: 128-bit (`bits = 128`), configurable PoW grinding (default 20), starting log inverse rate `r = 4`
//! - Field / Embedding: Goldilocks base witness (`Field64`) embedded in cubic extension (`Field64_3`, 192-bit)
//! - Mode: `Mode::Standard` by default, optional `Mode::ZeroKnowledge` (`--zk`, also Johnson decoding)
//! - Policy-pinned `vk_hash`: commits to `whir_config`, `pinned_commitment_root`, `linear_form_hash`, and `predicate`
//! - Zero WASM runtime; zero panics on untrusted proof bytes.

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use thiserror::Error;
use whir::{
    algebra::{
        embedding::Basefield,
        fields::{goldilocks::MODULUS as GOLDILOCKS_MODULUS, Field64, Field64_3},
        linear_form::{Covector, Evaluate, LinearForm, MultilinearExtension},
    },
    buffer::Buffer,
    hash::KECCAK,
    transcript::{
        DefaultHash, DomainSeparator, DuplexSpongeInit, DuplexSpongeInterface, Encoding, Proof,
        ProverState, VerifierState,
    },
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

// ---------------------------------------------------------------------------
// Hard-Locked Slot 0x01 Constants
// ---------------------------------------------------------------------------

pub const SLOT01_VERSION: u8 = 0x01;
pub const SLOT01_ID: u8 = 0x01;
pub const SLOT01_POLICY_VERSION: u8 = 0x01;
pub const SLOT01_SECURITY_BITS: u32 = 128;
pub const SLOT01_DEFAULT_POW_BITS: u32 = 20;
pub const SLOT01_DEFAULT_RATE: u32 = 4;
pub const SLOT01_FOLDS: [usize; 2] = [4, 4];
pub const SLOT01_PROOF_MAGIC: [u8; 4] = *b"TLW1";
pub const SLOT01_PROVER_STATE_MAGIC: [u8; 4] = *b"TLPS";
pub const SLOT01_PROVER_STATE_VERSION: u8 = 0x01;
pub const SLOT01_CANONICAL_PUBLIC_INPUTS_LEN: usize = 134;
pub const SLOT01_FIELD_BYTES: usize = 24; // 3 x 8-byte canonical Goldilocks limbs

/// Canonical `(p - 1) / 2` for Goldilocks `p = 2^64 - 2^32 + 1`.
/// Positive representatives are `[0, HALF_MODULUS]`; negative representatives are `(HALF_MODULUS, p)`.
pub const GOLDILOCKS_HALF_MODULUS: u64 = (GOLDILOCKS_MODULUS - 1) / 2;

/// Exact byte offsets of the witness IRS Merkle root inside `Proof::narg_string`.
/// - `Mode::Standard`: `receive_commitment` reads 1 `Hash` (32B) at `0..32`.
/// - `Mode::ZeroKnowledge`: `receive_commitment` reads `joint_masks` root (32B, `0..32`),
///   `mask_binding` (`evaluation` 24B + `membership` 24B, `32..80`), and witness `irs` root (32B, `80..112`).
pub const STANDARD_COMMITMENT_ROOT_OFFSET: usize = 0;
pub const ZK_COMMITMENT_ROOT_OFFSET: usize = 80;

const POLICY_VK_HASH_DOMAIN: &[u8] = b"TL_SLOT01_POLICY_V1";
const LINEAR_FORM_HASH_DOMAIN: &[u8] = b"TL_SLOT01_LINEAR_FORM_V1";
const PAYOUT_COMMIT_DOMAIN: &[u8] = b"TL-SLOT01-PAYOUTS-V1\0";
const SEEDED_COVECTOR_DOMAIN: &[u8] = b"TL-SLOT01-COVECTOR-V1\0";
const TRANSCRIPT_SESSION_TAG: &str = "tradelayer/slot01/keccak-whir-johnson/v1";

pub type BaseField = Field64;
pub type ExtField = Field64_3;
pub type Slot01Embedding = Basefield<ExtField>;
pub type Slot01WhirConfig = ProtocolConfig<Slot01Embedding>;

// ---------------------------------------------------------------------------
// Typed Error Handling (Zero Panics on Untrusted Input)
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum Slot01Error {
    #[error("invalid protocol version: expected 0x01, got 0x{0:02x}")]
    InvalidVersion(u8),

    #[error("invalid slot_id: expected 0x01, got 0x{0:02x}")]
    InvalidSlotId(u8),

    #[error("invalid policy version: expected 0x01, got 0x{0:02x}")]
    InvalidPolicyVersion(u8),

    #[error("invalid chain_id: must be exactly 4 ASCII bytes")]
    InvalidChainId,

    #[error("invalid hex for {field}: {reason}")]
    InvalidHex { field: &'static str, reason: String },

    #[error("invalid witness size {0}: must be a power of two >= 16")]
    InvalidWitnessSize(usize),

    #[error("non-canonical Goldilocks field element: {0} >= modulus")]
    NonCanonicalFieldElement(u64),

    #[error("invalid serialized Field64_3 element")]
    InvalidFieldElementEncoding,

    #[error("linear form dimension mismatch: expected {expected}, got {got}")]
    LinearFormDimensionMismatch { expected: usize, got: usize },

    #[error("linear_form_hash mismatch: expected {expected}, computed {computed}")]
    LinearFormHashMismatch { expected: String, computed: String },

    #[error("pinned_commitment_root mismatch: expected {expected}, got {got}")]
    CommitmentRootMismatch { expected: String, got: String },

    #[error("invalid predicate configuration: {0}")]
    InvalidPredicate(String),

    #[error("predicate check failed: {0}")]
    PredicateViolation(String),

    #[error("policy invariant violation: {0}")]
    InvalidPolicy(String),

    #[error("invalid prover state: {0}")]
    InvalidProverState(String),

    #[error("invalid payout entry: {0}")]
    InvalidPayout(&'static str),

    #[error("payout commitment mismatch: computed {computed}, provided {provided}")]
    PayoutCommitmentMismatch { computed: String, provided: String },

    #[error("vk_hash mismatch: expected {expected}, computed {computed}")]
    VkHashMismatch { expected: String, computed: String },

    #[error("proof hash mismatch: expected {expected}, computed {computed}")]
    ProofHashMismatch { expected: String, computed: String },

    #[error("claimed evaluation mismatch with witness")]
    ClaimedEvalMismatch,

    #[error("missing required field: {0}")]
    MissingField(&'static str),

    #[error("WHIR parameter derivation failed: {0}")]
    WhirDerive(String),

    #[error("malformed proof envelope: {0}")]
    MalformedProof(&'static str),

    #[error("trailing unconsumed proof bytes")]
    TrailingProofBytes,

    #[error("WHIR verification failed")]
    VerificationFailed,

    #[error("internal verifier panic caught safely")]
    VerifierPanicCaught,

    #[error("serialization error: {0}")]
    Serialization(String),
}

// ---------------------------------------------------------------------------
// Keccak-256 & Field Codec Helpers
// ---------------------------------------------------------------------------

/// Standard Ethereum/Keccak-256 digest (NOT SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Converts a `u64` into a canonical Goldilocks base field element, rejecting `>= p`.
pub fn u64_to_base_field(v: u64) -> Result<BaseField, Slot01Error> {
    if v >= GOLDILOCKS_MODULUS {
        return Err(Slot01Error::NonCanonicalFieldElement(v));
    }
    Ok(BaseField::new(v))
}

/// Converts three `u64` limbs into a canonical `Field64_3` extension element.
pub fn limbs_to_ext_field(limbs: [u64; 3]) -> Result<ExtField, Slot01Error> {
    let f0 = u64_to_base_field(limbs[0])?;
    let f1 = u64_to_base_field(limbs[1])?;
    let f2 = u64_to_base_field(limbs[2])?;
    ExtField::from_base_prime_field_elems([f0, f1, f2])
        .ok_or(Slot01Error::InvalidFieldElementEncoding)
}

/// Extracts canonical `[c0, c1, c2]` Goldilocks limbs (`each < p`) from `Field64_3`.
pub fn ext_field_to_limbs(value: &ExtField) -> [u64; 3] {
    let mut out = [0u64; 3];
    for (dst, base) in out.iter_mut().zip(value.to_base_prime_field_elements()) {
        *dst = base.into_bigint().0[0];
    }
    out
}

/// Serializes `Field64_3` into its exact 24-byte canonical compressed form (3x 8B LE limbs).
pub fn encode_ext_field(value: &ExtField) -> [u8; SLOT01_FIELD_BYTES] {
    let mut buf = Vec::with_capacity(SLOT01_FIELD_BYTES);
    value
        .serialize_compressed(&mut buf)
        .expect("writing 24 bytes to Vec cannot fail");
    let mut out = [0u8; SLOT01_FIELD_BYTES];
    out.copy_from_slice(&buf);
    out
}

/// Deserializes a 24-byte canonical `Field64_3`, strictly rejecting non-canonical limbs `>= p`.
pub fn decode_ext_field(bytes: &[u8]) -> Result<ExtField, Slot01Error> {
    if bytes.len() != SLOT01_FIELD_BYTES {
        return Err(Slot01Error::InvalidFieldElementEncoding);
    }
    ExtField::deserialize_compressed(bytes).map_err(|_| Slot01Error::InvalidFieldElementEncoding)
}

/// Canonical signed Goldilocks decoding:
/// - `0 <= c0 <= (p - 1) / 2`  -> `+(c0 as i64)`
/// - `(p - 1) / 2 < c0 < p`    -> `-((p - c0) as i64)`
/// Both halves fit strictly within `[-(p-1)/2, +(p-1)/2] ⊂ [i64::MIN, i64::MAX]` with zero overflow.
pub fn goldilocks_to_signed_i64(c0: u64) -> Result<i64, Slot01Error> {
    if c0 >= GOLDILOCKS_MODULUS {
        return Err(Slot01Error::NonCanonicalFieldElement(c0));
    }
    if c0 <= GOLDILOCKS_HALF_MODULUS {
        Ok(c0 as i64)
    } else {
        let neg_mag = GOLDILOCKS_MODULUS - c0;
        Ok(-(neg_mag as i64))
    }
}

pub fn decode_hex_32(field: &'static str, s: &str) -> Result<[u8; 32], Slot01Error> {
    let trimmed = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let raw = hex::decode(trimmed).map_err(|e| Slot01Error::InvalidHex {
        field,
        reason: e.to_string(),
    })?;
    if raw.len() != 32 {
        return Err(Slot01Error::InvalidHex {
            field,
            reason: format!("expected 32 bytes (64 hex chars), got {} bytes", raw.len()),
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

pub fn decode_hex_24(field: &'static str, s: &str) -> Result<[u8; 24], Slot01Error> {
    let trimmed = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let raw = hex::decode(trimmed).map_err(|e| Slot01Error::InvalidHex {
        field,
        reason: e.to_string(),
    })?;
    if raw.len() != 24 {
        return Err(Slot01Error::InvalidHex {
            field,
            reason: format!("expected 24 bytes (48 hex chars), got {} bytes", raw.len()),
        });
    }
    let mut arr = [0u8; 24];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

// ---------------------------------------------------------------------------
// Evaluation Predicates (Enforced Inside Policy & Verifier)
// ---------------------------------------------------------------------------

/// Tagged evaluation predicate pinned inside `Slot01Policy` and enforced on `claimed_eval`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Slot01Predicate {
    /// Tag `0x01`: requires `c1 == 0 && c2 == 0 && c0 == target` (exact Goldilocks base field).
    ExactBaseField { target: u64 },
    /// Tag `0x02`: requires `c1 == 0 && c2 == 0` and `min_i64 <= signed_goldilocks(c0) <= max_i64`.
    SignedBaseFieldRange { min_i64: i64, max_i64: i64 },
}

impl Slot01Predicate {
    pub fn validate(&self) -> Result<(), Slot01Error> {
        match *self {
            Self::ExactBaseField { target } => {
                if target >= GOLDILOCKS_MODULUS {
                    return Err(Slot01Error::InvalidPredicate(format!(
                        "ExactBaseField target {target} >= Goldilocks modulus"
                    )));
                }
                Ok(())
            }
            Self::SignedBaseFieldRange { min_i64, max_i64 } => {
                if min_i64 > max_i64 {
                    return Err(Slot01Error::InvalidPredicate(format!(
                        "SignedBaseFieldRange min_i64 ({min_i64}) > max_i64 ({max_i64})"
                    )));
                }
                Ok(())
            }
        }
    }

    pub fn canonical_encode(&self, out: &mut Vec<u8>) -> Result<(), Slot01Error> {
        self.validate()?;
        match *self {
            Self::ExactBaseField { target } => {
                out.push(0x01);
                out.extend_from_slice(&target.to_be_bytes());
            }
            Self::SignedBaseFieldRange { min_i64, max_i64 } => {
                out.push(0x02);
                out.extend_from_slice(&min_i64.to_be_bytes());
                out.extend_from_slice(&max_i64.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Checks `claimed_eval` against the predicate, strictly rejecting non-zero extension limbs `c1, c2`.
    pub fn check(&self, claimed_eval: &ExtField) -> Result<(), Slot01Error> {
        self.validate()?;
        let [c0, c1, c2] = ext_field_to_limbs(claimed_eval);
        if c1 != 0 || c2 != 0 {
            return Err(Slot01Error::PredicateViolation(format!(
                "claimed_eval is not in base field: non-zero extension limbs c1={c1}, c2={c2}"
            )));
        }
        match *self {
            Self::ExactBaseField { target } => {
                if c0 != target {
                    return Err(Slot01Error::PredicateViolation(format!(
                        "ExactBaseField mismatch: expected {target}, got {c0}"
                    )));
                }
                Ok(())
            }
            Self::SignedBaseFieldRange { min_i64, max_i64 } => {
                let signed = goldilocks_to_signed_i64(c0)?;
                if signed < min_i64 || signed > max_i64 {
                    return Err(Slot01Error::PredicateViolation(format!(
                        "SignedBaseFieldRange violation: signed value {signed} outside [{min_i64}, {max_i64}]"
                    )));
                }
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Slot 0x01 WHIR Config & Canonical Policy (`vk_hash`)
// ---------------------------------------------------------------------------

/// Slot 0x01 WHIR configuration parameters (Keccak + Johnson + 128-bit hard-locked).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot01Config {
    /// Power-of-two witness length `2^d` (e.g., 4096 for `2^12`).
    pub witness_size: usize,
    /// PoW grinding difficulty bits (default 20; receives no credit in `--zk` mode).
    #[serde(default = "default_pow_bits")]
    pub pow_bits: u32,
    /// Starting log2 inverse rate `r` (default 4 -> rate 1/16).
    #[serde(default = "default_rate")]
    pub starting_rate: u32,
    /// `false` => `Mode::Standard`, `true` => `Mode::ZeroKnowledge` (both use Johnson decoding).
    #[serde(default)]
    pub zk: bool,
}

const fn default_pow_bits() -> u32 {
    SLOT01_DEFAULT_POW_BITS
}

const fn default_rate() -> u32 {
    SLOT01_DEFAULT_RATE
}

impl Slot01Config {
    pub fn new(witness_size: usize, zk: bool) -> Self {
        Self {
            witness_size,
            pow_bits: SLOT01_DEFAULT_POW_BITS,
            starting_rate: SLOT01_DEFAULT_RATE,
            zk,
        }
    }

    pub fn mode(&self) -> Mode {
        if self.zk {
            Mode::ZeroKnowledge
        } else {
            Mode::Standard
        }
    }

    /// Derives the hard-locked `whir::ProtocolConfig` (Keccak, Johnson, 128-bit, Stepping).
    pub fn derive_whir_config(&self) -> Result<Slot01WhirConfig, Slot01Error> {
        if !self.witness_size.is_power_of_two() || self.witness_size < 16 {
            return Err(Slot01Error::InvalidWitnessSize(self.witness_size));
        }
        if self.starting_rate == 0 {
            return Err(Slot01Error::WhirDerive("starting_rate must be >= 1".into()));
        }
        let params = Params {
            mode: self.mode(),
            regime: DecodingRegime::Johnson, // Hard-locked: provable Johnson bound only
            bits: SLOT01_SECURITY_BITS,      // Hard-locked: 128-bit security
            pow: self.pow_bits,
            hash: KECCAK,                    // Hard-locked: Keccak only
            size: self.witness_size,
            rate: self.starting_rate,
            folds: SLOT01_FOLDS,
            schedule: RateSchedule::Stepping,
        };
        Slot01WhirConfig::derive(params).map_err(|e| Slot01Error::WhirDerive(e.to_string()))
    }

    pub fn canonical_whir_config_bytes(&self) -> Result<Vec<u8>, Slot01Error> {
        let whir_cfg = self.derive_whir_config()?;
        encode_whir_config_cbor(&whir_cfg)
    }

    pub fn commitment_root_offset(&self) -> usize {
        if self.zk {
            ZK_COMMITMENT_ROOT_OFFSET
        } else {
            STANDARD_COMMITMENT_ROOT_OFFSET
        }
    }
}

pub fn encode_whir_config_cbor(whir_config: &Slot01WhirConfig) -> Result<Vec<u8>, Slot01Error> {
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(whir_config, &mut cbor_bytes)
        .map_err(|e| Slot01Error::Serialization(e.to_string()))?;
    Ok(cbor_bytes)
}

/// Validates that deserialized WHIR config bytes strictly satisfy hard-locked Slot 0x01 invariants
/// (Keccak, Johnson, 128-bit, Stepping, canonical CBOR encoding) and returns `(Slot01Config, Slot01WhirConfig)`.
pub fn decode_and_validate_whir_config(
    whir_config_bytes: &[u8],
) -> Result<(Slot01Config, Slot01WhirConfig), Slot01Error> {
    let whir_cfg: Slot01WhirConfig = ciborium::from_reader(whir_config_bytes)
        .map_err(|e| Slot01Error::InvalidPolicy(format!("invalid whir_config CBOR: {e}")))?;
    let p = whir_cfg.params();
    if p.hash != KECCAK {
        return Err(Slot01Error::InvalidPolicy(
            "WHIR hash primitive must be Keccak".into(),
        ));
    }
    if p.regime != DecodingRegime::Johnson {
        return Err(Slot01Error::InvalidPolicy(
            "WHIR decoding regime must be Johnson".into(),
        ));
    }
    if p.bits != SLOT01_SECURITY_BITS {
        return Err(Slot01Error::InvalidPolicy(format!(
            "WHIR security bits must be {}, got {}",
            SLOT01_SECURITY_BITS, p.bits
        )));
    }
    if p.folds != SLOT01_FOLDS {
        return Err(Slot01Error::InvalidPolicy(format!(
            "WHIR folds must be {:?}, got {:?}",
            SLOT01_FOLDS, p.folds
        )));
    }
    if p.schedule != RateSchedule::Stepping {
        return Err(Slot01Error::InvalidPolicy(
            "WHIR rate schedule must be Stepping".into(),
        ));
    }
    if !p.size.is_power_of_two() || p.size < 16 {
        return Err(Slot01Error::InvalidWitnessSize(p.size));
    }
    if p.rate == 0 {
        return Err(Slot01Error::InvalidPolicy(
            "WHIR starting rate must be >= 1".into(),
        ));
    }
    let canonical = encode_whir_config_cbor(&whir_cfg)?;
    if canonical != whir_config_bytes {
        return Err(Slot01Error::InvalidPolicy(
            "non-canonical whir_config_bytes encoding".into(),
        ));
    }
    let cfg = Slot01Config {
        witness_size: p.size,
        pow_bits: p.pow,
        starting_rate: p.rate,
        zk: p.mode.is_zk(),
    };
    Ok((cfg, whir_cfg))
}

/// Hardened Slot 0x01 Policy whose Keccak-256 hash defines `vk_hash`:
/// `vk_hash = keccak256(b"TL_SLOT01_POLICY_V1" || canonical_encode(Slot01Policy))`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot01Policy {
    pub policy_version: u8,
    pub whir_config_bytes: Vec<u8>,
    pub pinned_commitment_root: [u8; 32],
    pub linear_form_hash: [u8; 32],
    pub predicate: Slot01Predicate,
}

impl Slot01Policy {
    pub fn new(
        config: &Slot01Config,
        pinned_commitment_root: [u8; 32],
        linear_form_hash: [u8; 32],
        predicate: Slot01Predicate,
    ) -> Result<Self, Slot01Error> {
        predicate.validate()?;
        let whir_config_bytes = config.canonical_whir_config_bytes()?;
        Ok(Self {
            policy_version: SLOT01_POLICY_VERSION,
            whir_config_bytes,
            pinned_commitment_root,
            linear_form_hash,
            predicate,
        })
    }

    /// Strict deterministic binary encoding:
    /// `policy_version(1B) || len(whir_config_bytes)(u32 BE) || whir_config_bytes ||
    ///  pinned_commitment_root(32B) || linear_form_hash(32B) || predicate_tag(1B) || predicate_body`.
    pub fn canonical_encode(&self) -> Result<Vec<u8>, Slot01Error> {
        if self.policy_version != SLOT01_POLICY_VERSION {
            return Err(Slot01Error::InvalidPolicyVersion(self.policy_version));
        }
        let _ = decode_and_validate_whir_config(&self.whir_config_bytes)?;
        let cfg_len = u32::try_from(self.whir_config_bytes.len())
            .map_err(|_| Slot01Error::InvalidPolicy("whir_config_bytes exceeds u32::MAX".into()))?;
        let mut out = Vec::with_capacity(1 + 4 + self.whir_config_bytes.len() + 32 + 32 + 17);
        out.push(self.policy_version);
        out.extend_from_slice(&cfg_len.to_be_bytes());
        out.extend_from_slice(&self.whir_config_bytes);
        out.extend_from_slice(&self.pinned_commitment_root);
        out.extend_from_slice(&self.linear_form_hash);
        self.predicate.canonical_encode(&mut out)?;
        Ok(out)
    }

    /// Computes hardened `vk_hash = keccak256(b"TL_SLOT01_POLICY_V1" || canonical_encode(self))`.
    pub fn compute_vk_hash(&self) -> Result<[u8; 32], Slot01Error> {
        let encoded = self.canonical_encode()?;
        let mut hasher = Keccak256::new();
        hasher.update(POLICY_VK_HASH_DOMAIN);
        hasher.update(&encoded);
        Ok(hasher.finalize().into())
    }

    /// Reconstructs and validates the underlying `(Slot01Config, Slot01WhirConfig)`.
    pub fn resolve_whir_config(&self) -> Result<(Slot01Config, Slot01WhirConfig), Slot01Error> {
        if self.policy_version != SLOT01_POLICY_VERSION {
            return Err(Slot01Error::InvalidPolicyVersion(self.policy_version));
        }
        self.predicate.validate()?;
        decode_and_validate_whir_config(&self.whir_config_bytes)
    }
}

/// JSON file format for `--out-policy` / `--policy <policy.json>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyJson {
    pub policy_version: u8,
    pub mode: String,
    pub hash_primitive: String,
    pub decoding_regime: String,
    pub security_bits: u32,
    pub witness_size: usize,
    pub pow_bits: u32,
    pub starting_rate: u32,
    pub folds: [usize; 2],
    pub whir_config_cbor_hex: String,
    pub pinned_commitment_root: String,
    pub linear_form_hash: String,
    pub predicate: Slot01Predicate,
    pub vk_hash: String,
}

impl PolicyJson {
    pub fn from_policy(policy: &Slot01Policy) -> Result<Self, Slot01Error> {
        let (cfg, _) = policy.resolve_whir_config()?;
        let vk_hash = policy.compute_vk_hash()?;
        Ok(Self {
            policy_version: policy.policy_version,
            mode: if cfg.zk {
                "ZeroKnowledge".to_owned()
            } else {
                "Standard".to_owned()
            },
            hash_primitive: "Keccak".to_owned(),
            decoding_regime: "Johnson".to_owned(),
            security_bits: SLOT01_SECURITY_BITS,
            witness_size: cfg.witness_size,
            pow_bits: cfg.pow_bits,
            starting_rate: cfg.starting_rate,
            folds: SLOT01_FOLDS,
            whir_config_cbor_hex: hex::encode(&policy.whir_config_bytes),
            pinned_commitment_root: hex::encode(policy.pinned_commitment_root),
            linear_form_hash: hex::encode(policy.linear_form_hash),
            predicate: policy.predicate.clone(),
            vk_hash: hex::encode(vk_hash),
        })
    }

    /// Parses and strictly validates every metadata field against the canonical `Slot01Policy` & `vk_hash`.
    pub fn to_policy(&self) -> Result<(Slot01Policy, [u8; 32]), Slot01Error> {
        if self.policy_version != SLOT01_POLICY_VERSION {
            return Err(Slot01Error::InvalidPolicyVersion(self.policy_version));
        }
        let whir_config_bytes = hex::decode(
            self.whir_config_cbor_hex
                .trim()
                .strip_prefix("0x")
                .unwrap_or(self.whir_config_cbor_hex.trim()),
        )
        .map_err(|e| Slot01Error::InvalidHex {
            field: "whir_config_cbor_hex",
            reason: e.to_string(),
        })?;
        let (cfg, _) = decode_and_validate_whir_config(&whir_config_bytes)?;
        let expected_mode = if cfg.zk { "ZeroKnowledge" } else { "Standard" };
        if self.mode != expected_mode {
            return Err(Slot01Error::InvalidPolicy(format!(
                "policy mode mismatch: json={}, config={expected_mode}",
                self.mode
            )));
        }
        if self.hash_primitive != "Keccak" {
            return Err(Slot01Error::InvalidPolicy(
                "policy hash_primitive must be Keccak".into(),
            ));
        }
        if self.decoding_regime != "Johnson" {
            return Err(Slot01Error::InvalidPolicy(
                "policy decoding_regime must be Johnson".into(),
            ));
        }
        if self.security_bits != SLOT01_SECURITY_BITS {
            return Err(Slot01Error::InvalidPolicy(
                "policy security_bits must be 128".into(),
            ));
        }
        if self.witness_size != cfg.witness_size
            || self.pow_bits != cfg.pow_bits
            || self.starting_rate != cfg.starting_rate
            || self.folds != SLOT01_FOLDS
        {
            return Err(Slot01Error::InvalidPolicy(
                "policy summary fields disagree with whir_config_cbor_hex".into(),
            ));
        }
        let pinned_commitment_root =
            decode_hex_32("pinned_commitment_root", &self.pinned_commitment_root)?;
        let linear_form_hash = decode_hex_32("linear_form_hash", &self.linear_form_hash)?;
        self.predicate.validate()?;

        let policy = Slot01Policy {
            policy_version: self.policy_version,
            whir_config_bytes,
            pinned_commitment_root,
            linear_form_hash,
            predicate: self.predicate.clone(),
        };
        let computed_vk = policy.compute_vk_hash()?;
        let claimed_vk = decode_hex_32("policy.vk_hash", &self.vk_hash)?;
        if computed_vk != claimed_vk {
            return Err(Slot01Error::VkHashMismatch {
                expected: hex::encode(claimed_vk),
                computed: hex::encode(computed_vk),
            });
        }
        Ok((policy, computed_vk))
    }
}

// ---------------------------------------------------------------------------
// Canonical Payout Commitment & Public Inputs ABI
// ---------------------------------------------------------------------------

/// One recipient payout in a TradeLayer Slot 0x01 settlement batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutEntry {
    pub address: String,
    pub property_id: u32,
    pub amount: u64,
}

/// Computes canonical Keccak-256 commitment over a deterministically sorted
/// `(address, property_id, amount)` payout vector.
pub fn compute_payout_commitment(payouts: &[PayoutEntry]) -> Result<[u8; 32], Slot01Error> {
    if payouts.is_empty() {
        return Err(Slot01Error::InvalidPayout("payout list must not be empty"));
    }
    let mut sorted: Vec<&PayoutEntry> = payouts.iter().collect();
    for p in &sorted {
        if p.address.is_empty() {
            return Err(Slot01Error::InvalidPayout("empty recipient address"));
        }
        if p.amount == 0 {
            return Err(Slot01Error::InvalidPayout("payout amount must be > 0"));
        }
    }
    sorted.sort_by(|a, b| {
        a.address
            .as_bytes()
            .cmp(b.address.as_bytes())
            .then_with(|| a.property_id.cmp(&b.property_id))
            .then_with(|| a.amount.cmp(&b.amount))
    });

    let mut hasher = Keccak256::new();
    hasher.update(PAYOUT_COMMIT_DOMAIN);
    hasher.update((sorted.len() as u32).to_be_bytes());
    for p in sorted {
        let addr_bytes = p.address.as_bytes();
        hasher.update((addr_bytes.len() as u32).to_be_bytes());
        hasher.update(addr_bytes);
        hasher.update(p.property_id.to_be_bytes());
        hasher.update(p.amount.to_be_bytes());
    }
    Ok(hasher.finalize().into())
}

/// Strict, deterministic Slot 0x01 Public Inputs ABI (134 canonical bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot01PublicInputs {
    pub version: u8,
    pub slot_id: u8,
    pub chain_id: [u8; 4],
    pub vault_id: [u8; 32],
    pub nonce: u64,
    pub vk_hash: [u8; 32],
    pub payout_commitment: [u8; 32],
    pub claimed_eval: ExtField,
}

impl Slot01PublicInputs {
    /// Strict canonical 134-byte binary encoding bound into the WHIR transcript.
    pub fn to_canonical_bytes(
        &self,
    ) -> Result<[u8; SLOT01_CANONICAL_PUBLIC_INPUTS_LEN], Slot01Error> {
        if self.version != SLOT01_VERSION {
            return Err(Slot01Error::InvalidVersion(self.version));
        }
        if self.slot_id != SLOT01_ID {
            return Err(Slot01Error::InvalidSlotId(self.slot_id));
        }
        let mut out = [0u8; SLOT01_CANONICAL_PUBLIC_INPUTS_LEN];
        out[0] = self.version;
        out[1] = self.slot_id;
        out[2..6].copy_from_slice(&self.chain_id);
        out[6..38].copy_from_slice(&self.vault_id);
        out[38..46].copy_from_slice(&self.nonce.to_be_bytes());
        out[46..78].copy_from_slice(&self.vk_hash);
        out[78..110].copy_from_slice(&self.payout_commitment);
        out[110..134].copy_from_slice(&encode_ext_field(&self.claimed_eval));
        Ok(out)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Slot01Error> {
        if bytes.len() != SLOT01_CANONICAL_PUBLIC_INPUTS_LEN {
            return Err(Slot01Error::MalformedProof(
                "public inputs canonical byte length must be 134",
            ));
        }
        let version = bytes[0];
        if version != SLOT01_VERSION {
            return Err(Slot01Error::InvalidVersion(version));
        }
        let slot_id = bytes[1];
        if slot_id != SLOT01_ID {
            return Err(Slot01Error::InvalidSlotId(slot_id));
        }
        let mut chain_id = [0u8; 4];
        chain_id.copy_from_slice(&bytes[2..6]);
        let mut vault_id = [0u8; 32];
        vault_id.copy_from_slice(&bytes[6..38]);
        let nonce = u64::from_be_bytes(bytes[38..46].try_into().expect("8 bytes"));
        let mut vk_hash = [0u8; 32];
        vk_hash.copy_from_slice(&bytes[46..78]);
        let mut payout_commitment = [0u8; 32];
        payout_commitment.copy_from_slice(&bytes[78..110]);
        let claimed_eval = decode_ext_field(&bytes[110..134])?;
        Ok(Self {
            version,
            slot_id,
            chain_id,
            vault_id,
            nonce,
            vk_hash,
            payout_commitment,
            claimed_eval,
        })
    }
}

/// Wrapper implementing `whir::transcript::Encoding` for `DomainSeparator::instance`.
struct CanonicalPublicInputsInstance([u8; SLOT01_CANONICAL_PUBLIC_INPUTS_LEN]);

impl Encoding for CanonicalPublicInputsInstance {
    type Encoded = [u8; SLOT01_CANONICAL_PUBLIC_INPUTS_LEN];

    fn encode(&self) -> Self::Encoded {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Fixed LinearForm Canonical Encoding & Hashing
// ---------------------------------------------------------------------------

/// Flexible JSON representation for an extension field element (`Field64_3`):
/// - single `u64` (base field element embedded as `[v, 0, 0]`),
/// - `[u64; 3]` explicit Goldilocks limbs, or
/// - 48-char hex string of canonical 24-byte compressed encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldElemJson {
    Base(u64),
    Limbs([u64; 3]),
    Hex(String),
}

impl FieldElemJson {
    pub fn to_ext_field(&self) -> Result<ExtField, Slot01Error> {
        match self {
            Self::Base(v) => limbs_to_ext_field([*v, 0, 0]),
            Self::Limbs(limbs) => limbs_to_ext_field(*limbs),
            Self::Hex(s) => {
                let bytes = decode_hex_24("field_element", s)?;
                decode_ext_field(&bytes)
            }
        }
    }

    pub fn from_ext_field_compact(value: &ExtField) -> Self {
        let [c0, c1, c2] = ext_field_to_limbs(value);
        if c1 == 0 && c2 == 0 {
            Self::Base(c0)
        } else {
            Self::Limbs([c0, c1, c2])
        }
    }

    pub fn from_ext_field_hex(value: &ExtField) -> Self {
        Self::Hex(hex::encode(encode_ext_field(value)))
    }
}

/// Supported linear form specifications for Slot 0x01 evaluation claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LinearFormSpec {
    /// Explicit coefficient covector of length `2^d`.
    Covector { weights: Vec<FieldElemJson> },
    /// Multilinear extension evaluation at `point` of length `d = log2(witness_size)`.
    Multilinear { point: Vec<FieldElemJson> },
    /// Compact deterministic Keccak-expanded covector of length `2^d`.
    SeededCovector {
        seed_hex: String,
        size: usize,
        /// When true, expands base-field-only weights `[c0, 0, 0]` so `<w, x>` stays in `Field64`.
        #[serde(default)]
        base_field_only: bool,
    },
}

pub enum CompiledLinearForm {
    Covector(Covector<ExtField>),
    Multilinear(MultilinearExtension<ExtField>),
}

impl CompiledLinearForm {
    pub fn evaluate_base(&self, witness: &[BaseField]) -> ExtField {
        let emb = Slot01Embedding::new();
        match self {
            Self::Covector(c) => c.evaluate(&emb, witness),
            Self::Multilinear(m) => m.evaluate(&emb, witness),
        }
    }

    pub fn as_linear_form(&self) -> &dyn LinearForm<ExtField> {
        match self {
            Self::Covector(c) => c,
            Self::Multilinear(m) => m,
        }
    }
}

impl LinearFormSpec {
    /// Expands any supported `LinearFormSpec` into its exact length-`witness_size` query vector `x`.
    pub fn to_query_vector(&self, witness_size: usize) -> Result<Vec<ExtField>, Slot01Error> {
        if !witness_size.is_power_of_two() || witness_size < 16 {
            return Err(Slot01Error::InvalidWitnessSize(witness_size));
        }
        let num_vars = witness_size.trailing_zeros() as usize;
        match self {
            Self::Covector { weights } => {
                if weights.len() != witness_size {
                    return Err(Slot01Error::LinearFormDimensionMismatch {
                        expected: witness_size,
                        got: weights.len(),
                    });
                }
                let mut vec = Vec::with_capacity(witness_size);
                for w in weights {
                    vec.push(w.to_ext_field()?);
                }
                Ok(vec)
            }
            Self::Multilinear { point } => {
                if point.len() != num_vars {
                    return Err(Slot01Error::LinearFormDimensionMismatch {
                        expected: num_vars,
                        got: point.len(),
                    });
                }
                let mut pts = Vec::with_capacity(num_vars);
                for p in point {
                    pts.push(p.to_ext_field()?);
                }
                let mle = MultilinearExtension::new(pts);
                let mut weights = vec![ExtField::ZERO; witness_size];
                mle.accumulate(&mut weights, ExtField::ONE);
                Ok(weights)
            }
            Self::SeededCovector {
                seed_hex,
                size,
                base_field_only,
            } => {
                if *size != witness_size {
                    return Err(Slot01Error::LinearFormDimensionMismatch {
                        expected: witness_size,
                        got: *size,
                    });
                }
                let seed = decode_hex_32("linear_form.seed_hex", seed_hex)?;
                let mut vec = Vec::with_capacity(witness_size);
                for idx in 0..witness_size {
                    let mut h = Keccak256::new();
                    h.update(SEEDED_COVECTOR_DOMAIN);
                    h.update(seed);
                    h.update((idx as u64).to_be_bytes());
                    let digest: [u8; 32] = h.finalize().into();
                    let c0 = u64::from_le_bytes(digest[0..8].try_into().expect("8B"))
                        % GOLDILOCKS_MODULUS;
                    let (c1, c2) = if *base_field_only {
                        (0u64, 0u64)
                    } else {
                        (
                            u64::from_le_bytes(digest[8..16].try_into().expect("8B"))
                                % GOLDILOCKS_MODULUS,
                            u64::from_le_bytes(digest[16..24].try_into().expect("8B"))
                                % GOLDILOCKS_MODULUS,
                        )
                    };
                    vec.push(limbs_to_ext_field([c0, c1, c2])?);
                }
                Ok(vec)
            }
        }
    }

    /// Canonicalizes any `LinearFormSpec` into an explicit `Covector` JSON specification.
    pub fn to_canonical_covector_spec(&self, witness_size: usize) -> Result<Self, Slot01Error> {
        let vec = self.to_query_vector(witness_size)?;
        let weights = vec
            .iter()
            .map(FieldElemJson::from_ext_field_compact)
            .collect();
        Ok(Self::Covector { weights })
    }

    /// Computes canonical `linear_form_hash = keccak256("TL_SLOT01_LINEAR_FORM_V1" || len(u32 BE) || concat(c0_BE || c1_BE || c2_BE))`.
    pub fn compute_linear_form_hash(&self, witness_size: usize) -> Result<[u8; 32], Slot01Error> {
        let vec = self.to_query_vector(witness_size)?;
        Ok(hash_query_vector(&vec))
    }

    pub fn compile(&self, witness_size: usize) -> Result<CompiledLinearForm, Slot01Error> {
        if !witness_size.is_power_of_two() || witness_size < 16 {
            return Err(Slot01Error::InvalidWitnessSize(witness_size));
        }
        let num_vars = witness_size.trailing_zeros() as usize;
        match self {
            Self::Multilinear { point } => {
                if point.len() != num_vars {
                    return Err(Slot01Error::LinearFormDimensionMismatch {
                        expected: num_vars,
                        got: point.len(),
                    });
                }
                let mut pts = Vec::with_capacity(num_vars);
                for p in point {
                    pts.push(p.to_ext_field()?);
                }
                Ok(CompiledLinearForm::Multilinear(MultilinearExtension::new(
                    pts,
                )))
            }
            _ => Ok(CompiledLinearForm::Covector(Covector::new(
                self.to_query_vector(witness_size)?,
            ))),
        }
    }
}

/// Hashes an explicit length-`N` `Field64_3` query vector in canonical big-endian order.
pub fn hash_query_vector(query: &[ExtField]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(LINEAR_FORM_HASH_DOMAIN);
    hasher.update((query.len() as u32).to_be_bytes());
    for elem in query {
        let [c0, c1, c2] = ext_field_to_limbs(elem);
        hasher.update(c0.to_be_bytes());
        hasher.update(c1.to_be_bytes());
        hasher.update(c2.to_be_bytes());
    }
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// JSON Schemas for Witness, Public Inputs, Commit Output, and Proof Metadata
// ---------------------------------------------------------------------------

/// JSON input file for `tl-whir-slot01 commit --witness <json>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessJson {
    /// Power-of-two witness vector of quantized Goldilocks field elements (`< 2^64 - 2^32 + 1`).
    pub witness: Vec<u64>,
    /// Optional model/circuit layer dimensions (metadata only).
    #[serde(default)]
    pub layer_dims: Vec<u32>,
    /// Fixed linear form query vector (can also be supplied via `--linear-form`).
    #[serde(default)]
    pub linear_form: Option<LinearFormSpec>,
}

/// JSON file for `--public-inputs <json>` used by both `prove` and `verify`.
/// Note: `verify` NEVER trusts any `linear_form` field in `public-inputs`; it strictly uses `--linear-form`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicInputsJson {
    #[serde(default = "default_version")]
    pub version: u8,
    #[serde(default = "default_slot_id")]
    pub slot_id: u8,
    /// 4-character ASCII chain identifier (e.g. `"REGT"`, `"BTC1"`).
    pub chain_id: String,
    /// Full 32-byte vault identifier (64 hex chars).
    pub vault_id: String,
    /// Monotonic replay-protection nonce.
    pub nonce: u64,
    /// Optional 32-byte hardened `vk_hash` hex (checked against policy/CLI when present).
    #[serde(default)]
    pub vk_hash: Option<String>,
    /// Optional explicit payout list; if present, `payout_commitment` is recomputed and checked.
    #[serde(default)]
    pub payouts: Option<Vec<PayoutEntry>>,
    /// Optional 32-byte `payout_commitment` hex (required if `payouts` is omitted).
    #[serde(default)]
    pub payout_commitment: Option<String>,
    /// Optional `claimed_eval` (computed from committed witness during `prove` if omitted; required in `verify`).
    #[serde(default)]
    pub claimed_eval: Option<FieldElemJson>,
}

const fn default_version() -> u8 {
    SLOT01_VERSION
}

const fn default_slot_id() -> u8 {
    SLOT01_ID
}

impl PublicInputsJson {
    pub fn parse_chain_id(&self) -> Result<[u8; 4], Slot01Error> {
        let bytes = self.chain_id.as_bytes();
        if bytes.len() != 4 || !bytes.iter().all(|b| b.is_ascii_graphic()) {
            return Err(Slot01Error::InvalidChainId);
        }
        let mut out = [0u8; 4];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    pub fn resolve_payout_commitment(&self) -> Result<[u8; 32], Slot01Error> {
        match (&self.payouts, &self.payout_commitment) {
            (Some(payouts), Some(provided_hex)) => {
                let computed = compute_payout_commitment(payouts)?;
                let provided = decode_hex_32("payout_commitment", provided_hex)?;
                if computed != provided {
                    return Err(Slot01Error::PayoutCommitmentMismatch {
                        computed: hex::encode(computed),
                        provided: hex::encode(provided),
                    });
                }
                Ok(computed)
            }
            (Some(payouts), None) => compute_payout_commitment(payouts),
            (None, Some(provided_hex)) => decode_hex_32("payout_commitment", provided_hex),
            (None, None) => Err(Slot01Error::MissingField("payouts or payout_commitment")),
        }
    }
}

/// Proof metadata emitted by `tl-whir-slot01 prove --out-meta <json>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofMetadata {
    pub version: u8,
    pub slot_id: u8,
    pub mode: String,
    pub hash_primitive: String,
    pub decoding_regime: String,
    pub security_bits: u32,
    pub pow_bits: u32,
    pub starting_rate: u32,
    pub witness_size: usize,
    pub pinned_commitment_root: String,
    pub linear_form_hash: String,
    pub vk_hash: String,
    pub proof_hash: String,
    pub payout_commitment: String,
    pub claimed_eval_hex: String,
    pub proof_bytes_len: usize,
    pub prover_ms: f64,
    pub verifier_ms: f64,
}

// ---------------------------------------------------------------------------
// Prover-Only Persisted Commitment State (`state.bin`) & ZK Pinning RNG
// ---------------------------------------------------------------------------

/// Local prover-only artifact persisted at `commit` time and reloaded by `prove`.
/// In `Mode::ZeroKnowledge`, stores the single-time CSPRNG `initial_mask` so every subsequent
/// `prove` call produces the EXACT same `pinned_commitment_root` while sampling fresh OS CSPRNG
/// for every per-proof mask (`sumcheck_masks`, `witness_masks[1..]`, `blinder`, `basefield_blinder`,
/// `opening_blinder`, `witness_blinder`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot01ProverState {
    pub config: Slot01Config,
    pub pinned_commitment_root: [u8; 32],
    pub witness_u64: Vec<u64>,
    pub zk_prefix_u64_count: u32,
    pub zk_initial_mask_u64: Vec<u64>,
}

impl Slot01ProverState {
    pub fn to_bytes(&self) -> Result<Vec<u8>, Slot01Error> {
        let cfg_cbor = self.config.canonical_whir_config_bytes()?;
        let cfg_len = u32::try_from(cfg_cbor.len())
            .map_err(|_| Slot01Error::InvalidProverState("config exceeds u32::MAX".into()))?;
        let wit_len = u32::try_from(self.witness_u64.len())
            .map_err(|_| Slot01Error::InvalidProverState("witness exceeds u32::MAX".into()))?;
        let mask_len = u32::try_from(self.zk_initial_mask_u64.len())
            .map_err(|_| Slot01Error::InvalidProverState("initial_mask exceeds u32::MAX".into()))?;

        let mut out = Vec::with_capacity(
            4 + 1 + 1 + 4 + cfg_cbor.len() + 32 + 4 + self.witness_u64.len() * 8 + 4 + 4
                + self.zk_initial_mask_u64.len() * 8
                + 32,
        );
        out.extend_from_slice(&SLOT01_PROVER_STATE_MAGIC);
        out.push(SLOT01_PROVER_STATE_VERSION);
        out.push(u8::from(self.config.zk));
        out.extend_from_slice(&cfg_len.to_be_bytes());
        out.extend_from_slice(&cfg_cbor);
        out.extend_from_slice(&self.pinned_commitment_root);
        out.extend_from_slice(&wit_len.to_be_bytes());
        for &w in &self.witness_u64 {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out.extend_from_slice(&self.zk_prefix_u64_count.to_be_bytes());
        out.extend_from_slice(&mask_len.to_be_bytes());
        for &m in &self.zk_initial_mask_u64 {
            out.extend_from_slice(&m.to_be_bytes());
        }
        let checksum = keccak256(&out);
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, Slot01Error> {
        if raw.len() < 4 + 1 + 1 + 4 + 32 + 4 + 4 + 4 + 32 {
            return Err(Slot01Error::InvalidProverState("truncated state.bin".into()));
        }
        let (body, checksum) = raw.split_at(raw.len() - 32);
        if keccak256(body) != checksum {
            return Err(Slot01Error::InvalidProverState(
                "state.bin checksum mismatch".into(),
            ));
        }
        if &body[0..4] != &SLOT01_PROVER_STATE_MAGIC {
            return Err(Slot01Error::InvalidProverState(
                "invalid magic (expected TLPS)".into(),
            ));
        }
        if body[4] != SLOT01_PROVER_STATE_VERSION {
            return Err(Slot01Error::InvalidProverState(format!(
                "unsupported prover state version 0x{:02x}",
                body[4]
            )));
        }
        let mode_flag = body[5];
        if mode_flag > 1 {
            return Err(Slot01Error::InvalidProverState("invalid mode flag".into()));
        }
        let mut cursor = 6usize;
        let read_u32 = |c: &mut usize| -> Result<u32, Slot01Error> {
            let end = c
                .checked_add(4)
                .ok_or_else(|| Slot01Error::InvalidProverState("offset overflow".into()))?;
            if end > body.len() {
                return Err(Slot01Error::InvalidProverState("unexpected EOF".into()));
            }
            let v = u32::from_be_bytes(body[*c..end].try_into().expect("4B"));
            *c = end;
            Ok(v)
        };
        let cfg_len = read_u32(&mut cursor)? as usize;
        let cfg_end = cursor
            .checked_add(cfg_len)
            .ok_or_else(|| Slot01Error::InvalidProverState("cfg_len overflow".into()))?;
        if cfg_end + 32 > body.len() {
            return Err(Slot01Error::InvalidProverState("truncated config".into()));
        }
        let (config, _) = decode_and_validate_whir_config(&body[cursor..cfg_end])?;
        if config.zk != (mode_flag == 1) {
            return Err(Slot01Error::InvalidProverState(
                "mode flag disagrees with config".into(),
            ));
        }
        cursor = cfg_end;
        let mut pinned_commitment_root = [0u8; 32];
        pinned_commitment_root.copy_from_slice(&body[cursor..cursor + 32]);
        cursor += 32;

        let wit_len = read_u32(&mut cursor)? as usize;
        if wit_len != config.witness_size {
            return Err(Slot01Error::InvalidProverState(
                "witness_len disagrees with config.witness_size".into(),
            ));
        }
        let wit_bytes_end = cursor
            .checked_add(wit_len.saturating_mul(8))
            .ok_or_else(|| Slot01Error::InvalidProverState("witness overflow".into()))?;
        if wit_bytes_end > body.len() {
            return Err(Slot01Error::InvalidProverState("truncated witness".into()));
        }
        let mut witness_u64 = Vec::with_capacity(wit_len);
        for chunk in body[cursor..wit_bytes_end].chunks_exact(8) {
            let v = u64::from_be_bytes(chunk.try_into().expect("8B"));
            if v >= GOLDILOCKS_MODULUS {
                return Err(Slot01Error::NonCanonicalFieldElement(v));
            }
            witness_u64.push(v);
        }
        cursor = wit_bytes_end;

        let zk_prefix_u64_count = read_u32(&mut cursor)?;
        let mask_len = read_u32(&mut cursor)? as usize;
        let mask_bytes_end = cursor
            .checked_add(mask_len.saturating_mul(8))
            .ok_or_else(|| Slot01Error::InvalidProverState("mask overflow".into()))?;
        if mask_bytes_end != body.len() {
            return Err(Slot01Error::InvalidProverState(
                "trailing or truncated bytes in state.bin".into(),
            ));
        }
        let mut zk_initial_mask_u64 = Vec::with_capacity(mask_len);
        for chunk in body[cursor..mask_bytes_end].chunks_exact(8) {
            let v = u64::from_be_bytes(chunk.try_into().expect("8B"));
            if v >= GOLDILOCKS_MODULUS {
                return Err(Slot01Error::NonCanonicalFieldElement(v));
            }
            zk_initial_mask_u64.push(v);
        }
        if !config.zk && (!zk_initial_mask_u64.is_empty() || zk_prefix_u64_count != 0) {
            return Err(Slot01Error::InvalidProverState(
                "Standard mode state must not carry ZK masks".into(),
            ));
        }
        if config.zk && zk_initial_mask_u64.is_empty() {
            return Err(Slot01Error::InvalidProverState(
                "ZeroKnowledge mode state requires pinned initial_mask".into(),
            ));
        }

        Ok(Self {
            config,
            pinned_commitment_root,
            witness_u64,
            zk_prefix_u64_count,
            zk_initial_mask_u64,
        })
    }
}

// ---------------------------------------------------------------------------
// Custom `DuplexSpongeInit` for Pinned-Initial-Mask ZK Proving (Zero Fork!)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct PinnedZkRngSpec {
    prefix_u64_count: usize,
    initial_mask: Vec<u64>,
}

thread_local! {
    static PENDING_ZK_RNG: RefCell<Option<PinnedZkRngSpec>> = const { RefCell::new(None) };
    static CAPTURED_OS_SEED: RefCell<Option<[u8; 32]>> = const { RefCell::new(None) };
}

/// Captures 32 bytes of OS CSPRNG entropy directly from `spongefish::PrivateRng::from_os_entropy()`
/// without adding extra crate dependencies to `Cargo.toml` / `Cargo.lock`.
#[derive(Clone)]
struct OsSeedCaptureSponge(DefaultHash);

impl DuplexSpongeInterface for OsSeedCaptureSponge {
    type U = u8;

    fn absorb(&mut self, input: &[u8]) -> &mut Self {
        self.0.absorb(input);
        self
    }

    fn squeeze(&mut self, output: &mut [u8]) -> &mut Self {
        self.0.squeeze(output);
        self
    }
}

impl DuplexSpongeInit for OsSeedCaptureSponge {
    fn init(session_id: &[u8; 32]) -> Self {
        CAPTURED_OS_SEED.with(|cell| {
            *cell.borrow_mut() = Some(*session_id);
        });
        Self(DefaultHash::init(session_id))
    }
}

/// Generates `count` uniform Goldilocks elements (`< GOLDILOCKS_MODULUS`) from fresh OS CSPRNG.
fn sample_uniform_goldilocks_os(count: usize) -> Vec<u64> {
    let ds = DomainSeparator::protocol(&"tl-slot01-os-entropy")
        .session(&"initial-mask")
        .instance(&[0u8; 1]);
    let _ps = ProverState::<DefaultHash, OsSeedCaptureSponge>::new(&ds);
    let seed = CAPTURED_OS_SEED
        .with(|cell| cell.borrow_mut().take())
        .expect("OsSeedCaptureSponge::init must run inside ProverState::new");
    let mut sponge = DefaultHash::init(&seed);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(squeeze_uniform_goldilocks(&mut sponge));
    }
    out
}

fn squeeze_uniform_goldilocks(sponge: &mut DefaultHash) -> u64 {
    loop {
        let mut buf = [0u8; 8];
        sponge.squeeze(&mut buf);
        let v = u64::from_le_bytes(buf);
        if v < GOLDILOCKS_MODULUS {
            return v;
        }
    }
}

/// Private RNG sponge for `Mode::ZeroKnowledge`:
/// - Phase 1 (`0..prefix_u64_count`): fresh OS CSPRNG uniform `< GOLDILOCKS_MODULUS` `u64`s
///   (for `sumcheck_masks`, `witness_masks[1..]`, `blinder`) with zero rejection-sampling drift.
/// - Phase 2 (`prefix_u64_count..prefix_u64_count + initial_mask.len()`): persisted single-time
///   CSPRNG `initial_mask` so `MerkleRoot(IRS(witness + initial_mask))` matches `pinned_commitment_root`.
/// - Phase 3 (`>= prefix_u64_count + initial_mask.len()`): fresh OS CSPRNG for `basefield_blinder`,
///   `opening_blinder`, `witness_blinder`, and all remaining proof draws — preserving ZK hiding across nonces!
#[derive(Clone)]
struct PinnedZkSponge {
    os_sponge: DefaultHash,
    prefix_u64_count: usize,
    initial_mask: Vec<u64>,
    u64_index: usize,
}

impl DuplexSpongeInterface for PinnedZkSponge {
    type U = u8;

    fn absorb(&mut self, input: &[u8]) -> &mut Self {
        self.os_sponge.absorb(input);
        self
    }

    fn squeeze(&mut self, output: &mut [u8]) -> &mut Self {
        let end = self.prefix_u64_count + self.initial_mask.len();
        if self.u64_index < end && output.len() == 8 {
            let v = if self.u64_index < self.prefix_u64_count {
                squeeze_uniform_goldilocks(&mut self.os_sponge)
            } else {
                self.initial_mask[self.u64_index - self.prefix_u64_count]
            };
            output.copy_from_slice(&v.to_le_bytes());
            self.u64_index += 1;
            return self;
        }
        self.os_sponge.squeeze(output);
        self
    }
}

impl DuplexSpongeInit for PinnedZkSponge {
    fn init(session_id: &[u8; 32]) -> Self {
        let spec = PENDING_ZK_RNG
            .with(|cell| cell.borrow_mut().take())
            .expect("PinnedZkSponge requires active thread-local spec");
        Self {
            os_sponge: DefaultHash::init(session_id),
            prefix_u64_count: spec.prefix_u64_count,
            initial_mask: spec.initial_mask,
            u64_index: 0,
        }
    }
}

fn new_pinned_zk_prover_state<I: Encoding>(
    ds: &DomainSeparator<'_, I>,
    prefix_u64_count: usize,
    initial_mask: &[u64],
) -> ProverState<DefaultHash, PinnedZkSponge> {
    struct ClearGuard;
    impl Drop for ClearGuard {
        fn drop(&mut self) {
            PENDING_ZK_RNG.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    }
    PENDING_ZK_RNG.with(|cell| {
        *cell.borrow_mut() = Some(PinnedZkRngSpec {
            prefix_u64_count,
            initial_mask: initial_mask.to_vec(),
        });
    });
    let _guard = ClearGuard;
    ProverState::<DefaultHash, PinnedZkSponge>::new(ds)
}

/// Computes the exact `(prefix_u64_count, initial_mask_u64_len)` slice inside `sample_masks`
/// from `ProtocolConfig::Display` (`whir/src/whir/params/masks.rs` + `whir/src/whir/zk/mod.rs`).
pub fn derive_zk_initial_mask_slice(whir_cfg: &Slot01WhirConfig) -> Result<(usize, usize), Slot01Error> {
    if !whir_cfg.params().mode.is_zk() {
        return Ok((0, 0));
    }
    let desc = format!("{whir_cfg}");
    #[derive(Clone, Copy)]
    enum Section {
        None,
        Round,
        Final,
        Masks,
    }
    let mut section = Section::None;
    let mut round_commits: Vec<(usize, usize)> = Vec::new(); // (interleaving_depth, in_domain_samples)
    let mut final_commit: Option<(usize, usize)> = None;
    let mut masks_samples: Option<usize> = None;

    for line in desc.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Round ") {
            let _idx: usize = rest
                .trim_end_matches(':')
                .parse()
                .map_err(|_| Slot01Error::WhirDerive(format!("unparseable round line: {trimmed}")))?;
            section = Section::Round;
        } else if trimmed == "Final:" {
            section = Section::Final;
        } else if trimmed == "Masks:" {
            section = Section::Masks;
        } else if let Some(rest) = trimmed.strip_prefix("commit") {
            let rest = rest.trim();
            // Format: "size 1×4096/16 rate 2⁻... samples 34 in-domain"
            let size_tok = rest
                .split_whitespace()
                .nth(1)
                .ok_or_else(|| Slot01Error::WhirDerive(format!("missing size in: {rest}")))?;
            let depth: usize = size_tok
                .split('/')
                .nth(1)
                .ok_or_else(|| Slot01Error::WhirDerive(format!("missing depth in: {size_tok}")))?
                .parse()
                .map_err(|_| Slot01Error::WhirDerive(format!("bad depth in: {size_tok}")))?;
            let samples_pos = rest
                .split_whitespace()
                .position(|t| t == "samples")
                .ok_or_else(|| Slot01Error::WhirDerive(format!("missing samples in: {rest}")))?;
            let samples: usize = rest
                .split_whitespace()
                .nth(samples_pos + 1)
                .ok_or_else(|| Slot01Error::WhirDerive(format!("missing sample count in: {rest}")))?
                .parse()
                .map_err(|_| Slot01Error::WhirDerive(format!("bad sample count in: {rest}")))?;
            match section {
                Section::Round => round_commits.push((depth, samples)),
                Section::Final => final_commit = Some((depth, samples)),
                Section::Masks => masks_samples = Some(samples),
                Section::None => {}
            }
        }
    }

    let (final_depth, final_samples) =
        final_commit.ok_or_else(|| Slot01Error::WhirDerive("missing Final commit layout".into()))?;
    let blinder_samples =
        masks_samples.ok_or_else(|| Slot01Error::WhirDerive("missing Masks commit layout".into()))?;

    let has_rounds = whir_cfg.has_rounds();
    if has_rounds {
        if round_commits.len() != whir_cfg.num_rounds() {
            return Err(Slot01Error::WhirDerive(format!(
                "round commit count mismatch: parsed {}, expected {}",
                round_commits.len(),
                whir_cfg.num_rounds()
            )));
        }
        // Phase 1 (`Field64_3`, 3 u64s each):
        //   sumcheck_masks[0..num_rounds] + witness_masks[1..=num_rounds] + blinder
        let sumchecks: usize = round_commits
            .iter()
            .map(|&(depth, _)| 2 * (depth.ilog2() as usize) + 1)
            .sum();
        let tail_witness_masks: usize = round_commits
            .iter()
            .skip(1)
            .map(|&(depth, samples)| depth * (samples + 1))
            .sum::<usize>()
            + final_depth * (final_samples + 1);
        let blinder = blinder_samples + 1;
        let prefix_ext_elems = sumchecks + tail_witness_masks + blinder;
        let prefix_u64_count = prefix_ext_elems * 3;
        // Phase 2 (`Field64`, 1 u64 each): witness_masks[0]
        let (r0_depth, r0_samples) = round_commits[0];
        let initial_mask_len = r0_depth * r0_samples;
        Ok((prefix_u64_count, initial_mask_len))
    } else {
        // Basecase-only: witness_masks[0] is drawn FIRST as Field64_3 (3 u64s per elem).
        let initial_mask_u64_len = (final_depth * final_samples) * 3;
        Ok((0, initial_mask_u64_len))
    }
}

/// Extracts the exact 32-byte witness Merkle root committed inside `Proof::narg_string`.
pub fn extract_commitment_root_from_narg(
    narg_string: &[u8],
    zk: bool,
) -> Result<[u8; 32], Slot01Error> {
    let offset = if zk {
        ZK_COMMITMENT_ROOT_OFFSET
    } else {
        STANDARD_COMMITMENT_ROOT_OFFSET
    };
    let end = offset + 32;
    if narg_string.len() < end {
        return Err(Slot01Error::MalformedProof(
            "narg_string too short to contain witness commitment root",
        ));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&narg_string[offset..end]);
    Ok(root)
}

// ---------------------------------------------------------------------------
// Deterministic Proof Wire Encoding (No Panics, Exact-EOF Checked)
// ---------------------------------------------------------------------------

/// Encodes a WHIR `Proof` into deterministic Slot 0x01 raw proof bytes:
/// `b"TLW1" || version(0x01) || slot_id(0x01) || narg_len(u32 BE) || narg_string || hints_len(u32 BE) || hints`.
pub fn encode_proof_bytes(proof: &Proof) -> Result<Vec<u8>, Slot01Error> {
    let narg_len = u32::try_from(proof.narg_string.len())
        .map_err(|_| Slot01Error::MalformedProof("narg_string exceeds u32::MAX"))?;
    let hints_len = u32::try_from(proof.hints.len())
        .map_err(|_| Slot01Error::MalformedProof("hints exceeds u32::MAX"))?;
    let total = 4 + 1 + 1 + 4 + proof.narg_string.len() + 4 + proof.hints.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&SLOT01_PROOF_MAGIC);
    out.push(SLOT01_VERSION);
    out.push(SLOT01_ID);
    out.extend_from_slice(&narg_len.to_be_bytes());
    out.extend_from_slice(&proof.narg_string);
    out.extend_from_slice(&hints_len.to_be_bytes());
    out.extend_from_slice(&proof.hints);
    Ok(out)
}

/// Strictly decodes Slot 0x01 raw proof bytes, rejecting truncated or trailing bytes.
pub fn decode_proof_bytes(raw: &[u8]) -> Result<Proof, Slot01Error> {
    if raw.len() < 14 {
        return Err(Slot01Error::MalformedProof(
            "proof shorter than 14-byte header",
        ));
    }
    if raw[0..4] != SLOT01_PROOF_MAGIC {
        return Err(Slot01Error::MalformedProof("invalid magic (expected TLW1)"));
    }
    if raw[4] != SLOT01_VERSION {
        return Err(Slot01Error::InvalidVersion(raw[4]));
    }
    if raw[5] != SLOT01_ID {
        return Err(Slot01Error::InvalidSlotId(raw[5]));
    }
    let narg_len = u32::from_be_bytes(raw[6..10].try_into().expect("4 bytes")) as usize;
    let narg_end = 10usize
        .checked_add(narg_len)
        .ok_or(Slot01Error::MalformedProof("narg_len overflow"))?;
    let hints_len_end = narg_end
        .checked_add(4)
        .ok_or(Slot01Error::MalformedProof("hints header overflow"))?;
    if hints_len_end > raw.len() {
        return Err(Slot01Error::MalformedProof("truncated narg_string"));
    }
    let hints_len =
        u32::from_be_bytes(raw[narg_end..hints_len_end].try_into().expect("4 bytes")) as usize;
    let hints_end = hints_len_end
        .checked_add(hints_len)
        .ok_or(Slot01Error::MalformedProof("hints_len overflow"))?;
    if hints_end > raw.len() {
        return Err(Slot01Error::MalformedProof("truncated hints"));
    }
    if hints_end < raw.len() {
        return Err(Slot01Error::TrailingProofBytes);
    }
    Ok(Proof {
        narg_string: raw[10..narg_end].to_vec(),
        hints: raw[hints_len_end..hints_end].to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Core Commit, Prover, and Verifier Entry Points
// ---------------------------------------------------------------------------

/// Output of `commit_slot01`: public policy, canonical fixed linear form, `vk_hash`, and prover state.
#[derive(Debug, Clone)]
pub struct CommitOutput {
    pub policy: Slot01Policy,
    pub vk_hash: [u8; 32],
    pub canonical_linear_form: LinearFormSpec,
    pub prover_state: Slot01ProverState,
    pub eval_preview: ExtField,
}

/// Output of `prove_slot01`: raw proof bytes, resolved public inputs, and metadata.
#[derive(Debug, Clone)]
pub struct ProveOutput {
    pub proof_bytes: Vec<u8>,
    pub public_inputs: Slot01PublicInputs,
    pub metadata: ProofMetadata,
}

/// Commits once to a power-of-two Goldilocks witness polynomial + fixed `LinearForm` + `Slot01Predicate`,
/// producing the pinned Keccak Merkle commitment root, hardened `Slot01Policy`, `vk_hash`, and
/// prover-only `Slot01ProverState`.
pub fn commit_slot01(
    config: &Slot01Config,
    witness_u64: &[u64],
    linear_form_spec: &LinearFormSpec,
    predicate: Slot01Predicate,
) -> Result<CommitOutput, Slot01Error> {
    if witness_u64.len() != config.witness_size {
        return Err(Slot01Error::InvalidWitnessSize(witness_u64.len()));
    }
    predicate.validate()?;
    let whir_cfg = config.derive_whir_config()?;

    let mut witness = Vec::with_capacity(witness_u64.len());
    for &v in witness_u64 {
        witness.push(u64_to_base_field(v)?);
    }

    let canonical_linear_form = linear_form_spec.to_canonical_covector_spec(config.witness_size)?;
    let linear_form_hash = canonical_linear_form.compute_linear_form_hash(config.witness_size)?;
    let compiled_form = canonical_linear_form.compile(config.witness_size)?;
    let eval_preview = compiled_form.evaluate_base(&witness);

    let commit_ds = DomainSeparator::protocol(&whir_cfg)
        .session(&(TRANSCRIPT_SESSION_TAG, "commit-root-extract"))
        .instance(&[0u8; 1]);

    let (pinned_commitment_root, zk_prefix_u64_count, zk_initial_mask_u64) = if config.zk {
        let (prefix_u64, mask_len) = derive_zk_initial_mask_slice(&whir_cfg)?;
        let initial_mask = sample_uniform_goldilocks_os(mask_len);

        // Run commitment twice with independent OS CSPRNG for all per-proof masks while pinning
        // `initial_mask`, asserting joint_masks_root randomizes while witness_root is 100% invariant.
        let mut ps1 = new_pinned_zk_prover_state(&commit_ds, prefix_u64, &initial_mask);
        let _c1 = whir_cfg.commit(&mut ps1, Buffer::from(witness.as_slice()));
        let narg1 = ps1.proof().narg_string;
        let root1 = extract_commitment_root_from_narg(&narg1, true)?;

        let mut ps2 = new_pinned_zk_prover_state(&commit_ds, prefix_u64, &initial_mask);
        let _c2 = whir_cfg.commit(&mut ps2, Buffer::from(witness.as_slice()));
        let narg2 = ps2.proof().narg_string;
        let root2 = extract_commitment_root_from_narg(&narg2, true)?;

        if root1 != root2 {
            return Err(Slot01Error::WhirDerive(
                "ZK initial_mask pin invariance self-check failed".into(),
            ));
        }
        if narg1[0..32] == narg2[0..32] {
            return Err(Slot01Error::WhirDerive(
                "ZK per-proof joint_masks failed to randomize".into(),
            ));
        }
        let prefix_u32 = u32::try_from(prefix_u64)
            .map_err(|_| Slot01Error::WhirDerive("zk prefix_u64 overflows u32".into()))?;
        (root1, prefix_u32, initial_mask)
    } else {
        let mut ps = ProverState::new_std(&commit_ds);
        let _c = whir_cfg.commit(&mut ps, Buffer::from(witness.as_slice()));
        let narg = ps.proof().narg_string;
        if narg.len() != 32 {
            return Err(Slot01Error::WhirDerive(format!(
                "expected 32-byte Standard commitment message, got {}",
                narg.len()
            )));
        }
        let root = extract_commitment_root_from_narg(&narg, false)?;
        (root, 0u32, Vec::new())
    };

    let policy = Slot01Policy::new(config, pinned_commitment_root, linear_form_hash, predicate)?;
    let vk_hash = policy.compute_vk_hash()?;
    let prover_state = Slot01ProverState {
        config: config.clone(),
        pinned_commitment_root,
        witness_u64: witness_u64.to_vec(),
        zk_prefix_u64_count,
        zk_initial_mask_u64,
    };

    Ok(CommitOutput {
        policy,
        vk_hash,
        canonical_linear_form,
        prover_state,
        eval_preview,
    })
}

/// Proves a fixed `LinearForm` evaluation against a pinned `Slot01Policy` + `Slot01ProverState`,
/// enforces the policy predicate locally, and immediately self-verifies the proof.
pub fn prove_slot01(
    policy: &Slot01Policy,
    linear_form_spec: &LinearFormSpec,
    prover_state: &Slot01ProverState,
    chain_id: [u8; 4],
    vault_id: [u8; 32],
    nonce: u64,
    payout_commitment: [u8; 32],
) -> Result<ProveOutput, Slot01Error> {
    let (config, whir_cfg) = policy.resolve_whir_config()?;
    let vk_hash = policy.compute_vk_hash()?;

    if prover_state.config != config {
        return Err(Slot01Error::InvalidProverState(
            "prover_state config disagrees with policy".into(),
        ));
    }
    if prover_state.pinned_commitment_root != policy.pinned_commitment_root {
        return Err(Slot01Error::CommitmentRootMismatch {
            expected: hex::encode(policy.pinned_commitment_root),
            got: hex::encode(prover_state.pinned_commitment_root),
        });
    }
    if prover_state.witness_u64.len() != config.witness_size {
        return Err(Slot01Error::InvalidWitnessSize(
            prover_state.witness_u64.len(),
        ));
    }

    let computed_lf_hash = linear_form_spec.compute_linear_form_hash(config.witness_size)?;
    if computed_lf_hash != policy.linear_form_hash {
        return Err(Slot01Error::LinearFormHashMismatch {
            expected: hex::encode(policy.linear_form_hash),
            computed: hex::encode(computed_lf_hash),
        });
    }

    let mut witness = Vec::with_capacity(prover_state.witness_u64.len());
    for &v in &prover_state.witness_u64 {
        witness.push(u64_to_base_field(v)?);
    }

    let compiled_form = linear_form_spec.compile(config.witness_size)?;
    let claimed_eval = compiled_form.evaluate_base(&witness);
    policy.predicate.check(&claimed_eval)?;

    let public_inputs = Slot01PublicInputs {
        version: SLOT01_VERSION,
        slot_id: SLOT01_ID,
        chain_id,
        vault_id,
        nonce,
        vk_hash,
        payout_commitment,
        claimed_eval,
    };

    let prove_start = Instant::now();
    let proof = generate_raw_whir_proof(
        &config,
        &whir_cfg,
        &witness,
        prover_state,
        &compiled_form,
        &public_inputs,
    )?;
    let prover_ms = prove_start.elapsed().as_secs_f64() * 1_000.0;

    let actual_root = extract_commitment_root_from_narg(&proof.narg_string, config.zk)?;
    if actual_root != policy.pinned_commitment_root {
        return Err(Slot01Error::CommitmentRootMismatch {
            expected: hex::encode(policy.pinned_commitment_root),
            got: hex::encode(actual_root),
        });
    }

    let proof_bytes = encode_proof_bytes(&proof)?;
    let proof_hash = keccak256(&proof_bytes);

    // Immediate self-verification check
    let verifier_ms = verify_slot01(
        policy,
        &vk_hash,
        linear_form_spec,
        &public_inputs,
        &proof_bytes,
        Some(&proof_hash),
    )?;

    let metadata = ProofMetadata {
        version: SLOT01_VERSION,
        slot_id: SLOT01_ID,
        mode: if config.zk {
            "ZeroKnowledge".to_owned()
        } else {
            "Standard".to_owned()
        },
        hash_primitive: "Keccak".to_owned(),
        decoding_regime: "Johnson".to_owned(),
        security_bits: SLOT01_SECURITY_BITS,
        pow_bits: config.pow_bits,
        starting_rate: config.starting_rate,
        witness_size: config.witness_size,
        pinned_commitment_root: hex::encode(policy.pinned_commitment_root),
        linear_form_hash: hex::encode(policy.linear_form_hash),
        vk_hash: hex::encode(vk_hash),
        proof_hash: hex::encode(proof_hash),
        payout_commitment: hex::encode(payout_commitment),
        claimed_eval_hex: hex::encode(encode_ext_field(&claimed_eval)),
        proof_bytes_len: proof_bytes.len(),
        prover_ms,
        verifier_ms,
    };

    Ok(ProveOutput {
        proof_bytes,
        public_inputs,
        metadata,
    })
}

/// Low-level WHIR proof generation (shared by `prove_slot01` and adversarial unit tests).
pub fn generate_raw_whir_proof(
    config: &Slot01Config,
    whir_cfg: &Slot01WhirConfig,
    witness: &[BaseField],
    prover_state: &Slot01ProverState,
    compiled_form: &CompiledLinearForm,
    public_inputs: &Slot01PublicInputs,
) -> Result<Proof, Slot01Error> {
    let canonical_pi = CanonicalPublicInputsInstance(public_inputs.to_canonical_bytes()?);
    let session = (TRANSCRIPT_SESSION_TAG, public_inputs.vk_hash);
    let ds = DomainSeparator::protocol(whir_cfg)
        .session(&session)
        .instance(&canonical_pi);

    let forms: [&dyn LinearForm<ExtField>; 1] = [compiled_form.as_linear_form()];
    let evals = [public_inputs.claimed_eval];
    let witness_buf = Buffer::from(witness);

    if config.zk {
        let mut ps = new_pinned_zk_prover_state(
            &ds,
            prover_state.zk_prefix_u64_count as usize,
            &prover_state.zk_initial_mask_u64,
        );
        let committed = whir_cfg.commit(&mut ps, witness_buf);
        let _claim = whir_cfg.prove(&mut ps, committed, &forms, &evals);
        Ok(ps.proof())
    } else {
        let mut ps = ProverState::new_std(&ds);
        let committed = whir_cfg.commit(&mut ps, witness_buf);
        let _claim = whir_cfg.prove(&mut ps, committed, &forms, &evals);
        Ok(ps.proof())
    }
}

/// Deterministically verifies a Slot 0x01 proof against hardened `Slot01Policy`, `expected_vk_hash`,
/// fixed `linear_form_spec`, and `public_inputs` without panicking on any untrusted input.
/// Returns verifier latency in milliseconds on success.
pub fn verify_slot01(
    policy: &Slot01Policy,
    expected_vk_hash: &[u8; 32],
    linear_form_spec: &LinearFormSpec,
    public_inputs: &Slot01PublicInputs,
    proof_bytes: &[u8],
    expected_proof_hash: Option<&[u8; 32]>,
) -> Result<f64, Slot01Error> {
    let start = Instant::now();

    if let Some(exp_ph) = expected_proof_hash {
        let actual_ph = keccak256(proof_bytes);
        if &actual_ph != exp_ph {
            return Err(Slot01Error::ProofHashMismatch {
                expected: hex::encode(exp_ph),
                computed: hex::encode(actual_ph),
            });
        }
    }

    // 1. Validate policy invariants & recompute hardened vk_hash
    let (config, whir_cfg) = policy.resolve_whir_config()?;
    let computed_vk = policy.compute_vk_hash()?;
    if &computed_vk != expected_vk_hash {
        return Err(Slot01Error::VkHashMismatch {
            expected: hex::encode(expected_vk_hash),
            computed: hex::encode(computed_vk),
        });
    }
    if &public_inputs.vk_hash != expected_vk_hash {
        return Err(Slot01Error::VkHashMismatch {
            expected: hex::encode(expected_vk_hash),
            computed: hex::encode(public_inputs.vk_hash),
        });
    }

    // 2. Recompute linear_form_hash from fixed lf.json and enforce match with policy
    let computed_lf_hash = linear_form_spec.compute_linear_form_hash(config.witness_size)?;
    if computed_lf_hash != policy.linear_form_hash {
        return Err(Slot01Error::LinearFormHashMismatch {
            expected: hex::encode(policy.linear_form_hash),
            computed: hex::encode(computed_lf_hash),
        });
    }

    // 3. Enforce policy predicate on public_inputs.claimed_eval (including c1 == 0 && c2 == 0)
    policy.predicate.check(&public_inputs.claimed_eval)?;

    // 4. Decode proof envelope (exact length, no outer trailing bytes) & pin witness Merkle root
    let canonical_pi = CanonicalPublicInputsInstance(public_inputs.to_canonical_bytes()?);
    let compiled_form = linear_form_spec.compile(config.witness_size)?;
    let proof = decode_proof_bytes(proof_bytes)?;

    let received_root = extract_commitment_root_from_narg(&proof.narg_string, config.zk)?;
    if received_root != policy.pinned_commitment_root {
        return Err(Slot01Error::CommitmentRootMismatch {
            expected: hex::encode(policy.pinned_commitment_root),
            got: hex::encode(received_root),
        });
    }

    // 5. Reconstruct DomainSeparator & verify WHIR commitment + fixed LinearForm opening + check_eof
    let session = (TRANSCRIPT_SESSION_TAG, computed_vk);
    let ds = DomainSeparator::protocol(&whir_cfg)
        .session(&session)
        .instance(&canonical_pi);

    let forms: [&dyn LinearForm<ExtField>; 1] = [compiled_form.as_linear_form()];
    let evals = [public_inputs.claimed_eval];

    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<(), Slot01Error> {
        let mut vs = VerifierState::new_std(&ds, &proof);
        let commitment = whir_cfg
            .receive_commitment(&mut vs)
            .map_err(|_| Slot01Error::VerificationFailed)?;
        whir_cfg
            .verify(&mut vs, commitment, &forms, &evals)
            .map_err(|_| Slot01Error::VerificationFailed)?;
        vs.check_eof()
            .map_err(|_| Slot01Error::TrailingProofBytes)?;
        Ok(())
    }));

    match outcome {
        Ok(Ok(())) => Ok(start.elapsed().as_secs_f64() * 1_000.0),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Slot01Error::VerifierPanicCaught),
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests (Step 1.4: Standard + ZeroKnowledge)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payouts_1() -> Vec<PayoutEntry> {
        vec![
            PayoutEntry {
                address: "bcrt1qpayee_a_000000000000000000000000000001".to_owned(),
                property_id: 1,
                amount: 500,
            },
            PayoutEntry {
                address: "bcrt1qpayee_b_000000000000000000000000000002".to_owned(),
                property_id: 1,
                amount: 300,
            },
            PayoutEntry {
                address: "bcrt1qpayee_c_000000000000000000000000000003".to_owned(),
                property_id: 1,
                amount: 200,
            },
        ]
    }

    fn sample_payouts_2() -> Vec<PayoutEntry> {
        vec![
            PayoutEntry {
                address: "bcrt1qpayee_a_000000000000000000000000000001".to_owned(),
                property_id: 1,
                amount: 250,
            },
            PayoutEntry {
                address: "bcrt1qpayee_d_000000000000000000000000000004".to_owned(),
                property_id: 1,
                amount: 150,
            },
        ]
    }

    fn sample_witness_and_base_covector_2_12() -> (Vec<u64>, LinearFormSpec, u64) {
        let n = 1usize << 12; // 4096
        let witness: Vec<u64> = (0..n as u64)
            .map(|i| (i.wrapping_mul(2654435761) ^ (i >> 3)) % 10_000)
            .collect();
        let weights: Vec<FieldElemJson> = (0..n as u64)
            .map(|i| FieldElemJson::Base((i.wrapping_mul(31) + 7) % 1_000))
            .collect();
        let form = LinearFormSpec::Covector { weights };
        let compiled = form.compile(n).unwrap();
        let base_wit: Vec<BaseField> = witness
            .iter()
            .map(|&v| u64_to_base_field(v).unwrap())
            .collect();
        let eval = compiled.evaluate_base(&base_wit);
        let [c0, c1, c2] = ext_field_to_limbs(&eval);
        assert_eq!(c1, 0);
        assert_eq!(c2, 0);
        (witness, form, c0)
    }

    #[test]
    fn canonical_payout_commitment_and_signed_goldilocks_mapping() {
        let p1 = sample_payouts_1();
        let mut p2 = p1.clone();
        p2.reverse();
        assert_eq!(
            compute_payout_commitment(&p1).unwrap(),
            compute_payout_commitment(&p2).unwrap()
        );
        let mut p3 = p1.clone();
        p3[0].amount += 1;
        assert_ne!(
            compute_payout_commitment(&p1).unwrap(),
            compute_payout_commitment(&p3).unwrap()
        );

        // Signed Goldilocks boundary checks
        assert_eq!(goldilocks_to_signed_i64(0).unwrap(), 0);
        assert_eq!(goldilocks_to_signed_i64(42).unwrap(), 42);
        assert_eq!(
            goldilocks_to_signed_i64(GOLDILOCKS_HALF_MODULUS).unwrap(),
            GOLDILOCKS_HALF_MODULUS as i64
        );
        assert_eq!(goldilocks_to_signed_i64(GOLDILOCKS_MODULUS - 1).unwrap(), -1);
        assert_eq!(
            goldilocks_to_signed_i64(GOLDILOCKS_HALF_MODULUS + 1).unwrap(),
            -(GOLDILOCKS_HALF_MODULUS as i64)
        );
        assert!(goldilocks_to_signed_i64(GOLDILOCKS_MODULUS).is_err());
    }

    #[test]
    fn zk_initial_mask_slice_boundaries_are_exact() {
        let cfg = Slot01Config::new(1 << 12, true);
        let whir_cfg = cfg.derive_whir_config().unwrap();
        let (prefix_u64, mask_len) = derive_zk_initial_mask_slice(&whir_cfg).unwrap();
        assert!(prefix_u64 > 0);
        assert!(mask_len > 0);

        let witness: Vec<BaseField> = (0..cfg.witness_size as u64)
            .map(|i| BaseField::new(i + 1))
            .collect();
        let mask = sample_uniform_goldilocks_os(mask_len);
        let ds = DomainSeparator::protocol(&whir_cfg)
            .session(&"boundary-test")
            .instance(&[0u8; 1]);

        let commit_with = |m: &[u64]| -> [u8; 32] {
            let mut ps = new_pinned_zk_prover_state(&ds, prefix_u64, m);
            let _ = whir_cfg.commit(&mut ps, Buffer::from(witness.as_slice()));
            extract_commitment_root_from_narg(&ps.proof().narg_string, true).unwrap()
        };

        let baseline = commit_with(&mask);
        // Same mask + fresh OS CSPRNG outside [prefix, prefix+mask_len) => identical root
        assert_eq!(baseline, commit_with(&mask));

        // Flip first element of initial_mask => root MUST change
        let mut m_first = mask.clone();
        m_first[0] = (m_first[0] + 1) % GOLDILOCKS_MODULUS;
        assert_ne!(baseline, commit_with(&m_first));

        // Flip last element of initial_mask => root MUST change
        let mut m_last = mask.clone();
        let last = m_last.len() - 1;
        m_last[last] = (m_last[last] + 1) % GOLDILOCKS_MODULUS;
        assert_ne!(baseline, commit_with(&m_last));
    }

    fn run_full_hardened_suite(zk: bool) {
        let cfg = Slot01Config::new(1 << 12, zk);
        let (witness, form, eval_c0) = sample_witness_and_base_covector_2_12();
        let eval_signed = goldilocks_to_signed_i64(eval_c0).unwrap();
        let predicate = Slot01Predicate::SignedBaseFieldRange {
            min_i64: eval_signed - 10,
            max_i64: eval_signed + 10,
        };

        // 1. Honest commit -> state.bin round-trip -> prove(nonce=1) -> verify AND prove(nonce=2, new payout) -> verify
        let committed = commit_slot01(&cfg, &witness, &form, predicate.clone())
            .expect("commit_slot01 must succeed");
        let state_bytes = committed.prover_state.to_bytes().unwrap();
        let reloaded_state = Slot01ProverState::from_bytes(&state_bytes).unwrap();
        assert_eq!(reloaded_state, committed.prover_state);

        // Policy JSON round-trip
        let policy_json = PolicyJson::from_policy(&committed.policy).unwrap();
        let (reloaded_policy, reloaded_vk) = policy_json.to_policy().unwrap();
        assert_eq!(reloaded_policy, committed.policy);
        assert_eq!(reloaded_vk, committed.vk_hash);

        let chain_id = *b"REGT";
        let vault_id = keccak256(if zk { b"vault-zk-1" } else { b"vault-std-1" });
        let payouts_1 = sample_payouts_1();
        let payout_commit_1 = compute_payout_commitment(&payouts_1).unwrap();

        let out1 = prove_slot01(
            &reloaded_policy,
            &committed.canonical_linear_form,
            &reloaded_state,
            chain_id,
            vault_id,
            1,
            payout_commit_1,
        )
        .expect("prove nonce=1 must succeed");
        let proof_hash_1 = keccak256(&out1.proof_bytes);
        let ms1 = verify_slot01(
            &reloaded_policy,
            &committed.vk_hash,
            &committed.canonical_linear_form,
            &out1.public_inputs,
            &out1.proof_bytes,
            Some(&proof_hash_1),
        )
        .expect("verify nonce=1 must succeed");
        assert!(ms1 >= 0.0);

        // Nonce=2 with DIFFERENT payouts reusing the EXACT SAME pinned commitment root!
        let payouts_2 = sample_payouts_2();
        let payout_commit_2 = compute_payout_commitment(&payouts_2).unwrap();
        let out2 = prove_slot01(
            &reloaded_policy,
            &committed.canonical_linear_form,
            &reloaded_state,
            chain_id,
            vault_id,
            2,
            payout_commit_2,
        )
        .expect("prove nonce=2 reusing pinned root must succeed");
        let proof_hash_2 = keccak256(&out2.proof_bytes);
        assert_ne!(proof_hash_1, proof_hash_2);
        let root1 = extract_commitment_root_from_narg(
            &decode_proof_bytes(&out1.proof_bytes).unwrap().narg_string,
            zk,
        )
        .unwrap();
        let root2 = extract_commitment_root_from_narg(
            &decode_proof_bytes(&out2.proof_bytes).unwrap().narg_string,
            zk,
        )
        .unwrap();
        assert_eq!(root1, committed.policy.pinned_commitment_root);
        assert_eq!(root2, committed.policy.pinned_commitment_root);
        if zk {
            // Confirm joint_masks_root changed between nonce=1 and nonce=2 (fresh ZK masks!)
            let narg1 = decode_proof_bytes(&out1.proof_bytes).unwrap().narg_string;
            let narg2 = decode_proof_bytes(&out2.proof_bytes).unwrap().narg_string;
            assert_ne!(narg1[0..32], narg2[0..32]);
        }
        verify_slot01(
            &reloaded_policy,
            &committed.vk_hash,
            &committed.canonical_linear_form,
            &out2.public_inputs,
            &out2.proof_bytes,
            Some(&proof_hash_2),
        )
        .expect("verify nonce=2 must succeed");

        // 2. Rogue-commitment / dummy-witness attack:
        //    Attacker fabricates a different dummy witness that satisfies the predicate, generates
        //    a cryptographically valid WHIR proof under the vault's vk_hash transcript, and submits
        //    it against the vault's policy.json + vk_hash => MUST REJECT on CommitmentRootMismatch!
        let mut dummy_witness = vec![0u64; cfg.witness_size];
        // Pick dummy_witness[0] so <dummy, form> == eval_c0 (exact same passing evaluation!)
        // form.weights[0] == 7; compute dummy[0] = eval_c0 * inv(7) mod p
        let w0_inv = BaseField::new(7).inverse().unwrap();
        let dummy0 = (BaseField::new(eval_c0) * w0_inv).into_bigint().0[0];
        dummy_witness[0] = dummy0;
        let dummy_commit = commit_slot01(&cfg, &dummy_witness, &form, predicate.clone()).unwrap();
        assert_ne!(
            dummy_commit.policy.pinned_commitment_root,
            committed.policy.pinned_commitment_root
        );
        let (_, whir_cfg) = committed.policy.resolve_whir_config().unwrap();
        let compiled_form = committed
            .canonical_linear_form
            .compile(cfg.witness_size)
            .unwrap();
        let dummy_base: Vec<BaseField> = dummy_witness
            .iter()
            .map(|&v| u64_to_base_field(v).unwrap())
            .collect();
        assert_eq!(
            compiled_form.evaluate_base(&dummy_base),
            out1.public_inputs.claimed_eval
        );
        let rogue_raw_proof = generate_raw_whir_proof(
            &cfg,
            &whir_cfg,
            &dummy_base,
            &dummy_commit.prover_state,
            &compiled_form,
            &out1.public_inputs,
        )
        .unwrap();
        let rogue_proof_bytes = encode_proof_bytes(&rogue_raw_proof).unwrap();
        assert!(matches!(
            verify_slot01(
                &reloaded_policy,
                &committed.vk_hash,
                &committed.canonical_linear_form,
                &out1.public_inputs,
                &rogue_proof_bytes,
                None,
            ),
            Err(Slot01Error::CommitmentRootMismatch { .. })
        ));

        // 3. Rogue LinearForm attack: alter 1 element of lf.json => MUST REJECT on LinearFormHashMismatch
        let mut rogue_lf = committed.canonical_linear_form.clone();
        if let LinearFormSpec::Covector { ref mut weights } = rogue_lf {
            weights[0] = match weights[0] {
                FieldElemJson::Base(v) => FieldElemJson::Base((v + 1) % GOLDILOCKS_MODULUS),
                _ => FieldElemJson::Base(1),
            };
        }
        assert!(matches!(
            verify_slot01(
                &reloaded_policy,
                &committed.vk_hash,
                &rogue_lf,
                &out1.public_inputs,
                &out1.proof_bytes,
                None,
            ),
            Err(Slot01Error::LinearFormHashMismatch { .. })
        ));

        // 4a. Predicate violation: honest witness + honest lf, but ExactBaseField target differs
        let strict_wrong_pred = Slot01Predicate::ExactBaseField {
            target: (eval_c0 + 1) % GOLDILOCKS_MODULUS,
        };
        let wrong_pred_commit =
            commit_slot01(&cfg, &witness, &form, strict_wrong_pred).unwrap();
        assert!(matches!(
            prove_slot01(
                &wrong_pred_commit.policy,
                &wrong_pred_commit.canonical_linear_form,
                &wrong_pred_commit.prover_state,
                chain_id,
                vault_id,
                1,
                payout_commit_1,
            ),
            Err(Slot01Error::PredicateViolation(_))
        ));
        // Even if attacker crafts a raw WHIR proof bypassing prover's predicate check, verifier rejects!
        let bad_pred_pi = Slot01PublicInputs {
            version: SLOT01_VERSION,
            slot_id: SLOT01_ID,
            chain_id,
            vault_id,
            nonce: 1,
            vk_hash: wrong_pred_commit.vk_hash,
            payout_commitment: payout_commit_1,
            claimed_eval: wrong_pred_commit.eval_preview,
        };
        let (_, bad_whir_cfg) = wrong_pred_commit.policy.resolve_whir_config().unwrap();
        let base_wit: Vec<BaseField> = witness.iter().map(|&v| BaseField::new(v)).collect();
        let bad_pred_proof = encode_proof_bytes(
            &generate_raw_whir_proof(
                &cfg,
                &bad_whir_cfg,
                &base_wit,
                &wrong_pred_commit.prover_state,
                &compiled_form,
                &bad_pred_pi,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            verify_slot01(
                &wrong_pred_commit.policy,
                &wrong_pred_commit.vk_hash,
                &wrong_pred_commit.canonical_linear_form,
                &bad_pred_pi,
                &bad_pred_proof,
                None,
            ),
            Err(Slot01Error::PredicateViolation(_))
        ));

        // 4b. Predicate violation: SignedBaseFieldRange out-of-range
        let oob_range = Slot01Predicate::SignedBaseFieldRange {
            min_i64: eval_signed + 1,
            max_i64: eval_signed + 100,
        };
        let oob_commit = commit_slot01(&cfg, &witness, &form, oob_range).unwrap();
        let oob_pi = Slot01PublicInputs {
            vk_hash: oob_commit.vk_hash,
            ..bad_pred_pi.clone()
        };
        assert!(matches!(
            verify_slot01(
                &oob_commit.policy,
                &oob_commit.vk_hash,
                &oob_commit.canonical_linear_form,
                &oob_pi,
                &bad_pred_proof,
                None,
            ),
            Err(Slot01Error::PredicateViolation(_))
        ));

        // 4c. Predicate violation: non-zero cubic extension limb (c1 != 0 or c2 != 0)
        let mut ext_pi = out1.public_inputs.clone();
        ext_pi.claimed_eval = limbs_to_ext_field([eval_c0, 1, 0]).unwrap();
        assert!(matches!(
            verify_slot01(
                &reloaded_policy,
                &committed.vk_hash,
                &committed.canonical_linear_form,
                &ext_pi,
                &out1.proof_bytes,
                None,
            ),
            Err(Slot01Error::PredicateViolation(_))
        ));
        ext_pi.claimed_eval = limbs_to_ext_field([eval_c0, 0, 7]).unwrap();
        assert!(matches!(
            verify_slot01(
                &reloaded_policy,
                &committed.vk_hash,
                &committed.canonical_linear_form,
                &ext_pi,
                &out1.proof_bytes,
                None,
            ),
            Err(Slot01Error::PredicateViolation(_))
        ));

        // 5. Existing tamper checks: payout +1, address 1-byte flip, nonce replay, vault_id mismatch,
        //    truncated, 1-bit flipped, trailing bytes
        let mut bad_amt = payouts_1.clone();
        bad_amt[0].amount += 1;
        let mut pi_bad_amt = out1.public_inputs.clone();
        pi_bad_amt.payout_commitment = compute_payout_commitment(&bad_amt).unwrap();
        assert!(verify_slot01(
            &reloaded_policy,
            &committed.vk_hash,
            &committed.canonical_linear_form,
            &pi_bad_amt,
            &out1.proof_bytes,
            None,
        )
        .is_err());

        let mut bad_addr = payouts_1.clone();
        let mut b = bad_addr[1].address.clone().into_bytes();
        let last = b.len() - 1;
        b[last] = if b[last] == b'2' { b'9' } else { b'2' };
        bad_addr[1].address = String::from_utf8(b).unwrap();
        let mut pi_bad_addr = out1.public_inputs.clone();
        pi_bad_addr.payout_commitment = compute_payout_commitment(&bad_addr).unwrap();
        assert!(verify_slot01(
            &reloaded_policy,
            &committed.vk_hash,
            &committed.canonical_linear_form,
            &pi_bad_addr,
            &out1.proof_bytes,
            None,
        )
        .is_err());

        let mut pi_bad_nonce = out1.public_inputs.clone();
        pi_bad_nonce.nonce += 1;
        assert!(verify_slot01(
            &reloaded_policy,
            &committed.vk_hash,
            &committed.canonical_linear_form,
            &pi_bad_nonce,
            &out1.proof_bytes,
            None,
        )
        .is_err());

        let mut pi_bad_vault = out1.public_inputs.clone();
        pi_bad_vault.vault_id[0] ^= 0x01;
        assert!(verify_slot01(
            &reloaded_policy,
            &committed.vk_hash,
            &committed.canonical_linear_form,
            &pi_bad_vault,
            &out1.proof_bytes,
            None,
        )
        .is_err());

        for cut in [
            0usize,
            5,
            13,
            20,
            out1.proof_bytes.len() / 2,
            out1.proof_bytes.len() - 1,
        ] {
            assert!(verify_slot01(
                &reloaded_policy,
                &committed.vk_hash,
                &committed.canonical_linear_form,
                &out1.public_inputs,
                &out1.proof_bytes[..cut],
                None,
            )
            .is_err());
        }

        for pos in [
            0,
            4,
            5,
            10,
            out1.proof_bytes.len() / 4,
            out1.proof_bytes.len() / 2,
            (out1.proof_bytes.len() * 3) / 4,
            out1.proof_bytes.len() - 1,
        ] {
            let mut flipped = out1.proof_bytes.clone();
            flipped[pos] ^= 0x01;
            assert!(verify_slot01(
                &reloaded_policy,
                &committed.vk_hash,
                &committed.canonical_linear_form,
                &out1.public_inputs,
                &flipped,
                None,
            )
            .is_err());
        }

        let mut trailing_outer = out1.proof_bytes.clone();
        trailing_outer.push(0x00);
        assert!(matches!(
            verify_slot01(
                &reloaded_policy,
                &committed.vk_hash,
                &committed.canonical_linear_form,
                &out1.public_inputs,
                &trailing_outer,
                None,
            ),
            Err(Slot01Error::TrailingProofBytes)
        ));

        let mut inner = decode_proof_bytes(&out1.proof_bytes).unwrap();
        inner.hints.push(0x00);
        let trailing_hints = encode_proof_bytes(&inner).unwrap();
        assert!(matches!(
            verify_slot01(
                &reloaded_policy,
                &committed.vk_hash,
                &committed.canonical_linear_form,
                &out1.public_inputs,
                &trailing_hints,
                None,
            ),
            Err(Slot01Error::TrailingProofBytes)
        ));
    }

    #[test]
    fn hardened_policy_roundtrip_and_attacks_standard_mode() {
        run_full_hardened_suite(false);
    }

    #[test]
    fn hardened_policy_roundtrip_and_attacks_zero_knowledge_mode() {
        run_full_hardened_suite(true);
    }

    #[test]
    fn exact_base_field_predicate_roundtrip() {
        let cfg = Slot01Config::new(1 << 12, false);
        let (witness, form, eval_c0) = sample_witness_and_base_covector_2_12();
        let pred = Slot01Predicate::ExactBaseField { target: eval_c0 };
        let committed = commit_slot01(&cfg, &witness, &form, pred).unwrap();
        let payout_commit = compute_payout_commitment(&sample_payouts_1()).unwrap();
        let out = prove_slot01(
            &committed.policy,
            &committed.canonical_linear_form,
            &committed.prover_state,
            *b"REGT",
            keccak256(b"vault-exact-1"),
            1,
            payout_commit,
        )
        .unwrap();
        verify_slot01(
            &committed.policy,
            &committed.vk_hash,
            &committed.canonical_linear_form,
            &out.public_inputs,
            &out.proof_bytes,
            None,
        )
        .unwrap();
    }
}
