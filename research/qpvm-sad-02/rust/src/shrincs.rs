//! Pure-Rust bit-for-bit implementation of SHRINCS (`SHRINCS/shrincs-bip` commit
//! `9a04e765197b8699ba694a9e4be7e29d257aae34`, `impl/shrincs.py` SHA-256
//! `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`).
//!
//! Zero external crates, `#![forbid(unsafe_code)]`.
//! Supports both:
//! - Stateful FXMSS path (WOTS+C constant-sum grinding + balanced/unbalanced FXMSS tree, e.g. 564 B at balanced d=2), and
//! - Stateless SLH-DSA fallback path (5,777 B signature bound to `sf_root`).
//!
//! Verified bit-for-bit against `SHRINCVM/research/shrincvm01/fixtures/reference_vectors.json`.

#![forbid(unsafe_code)]

use qpvm_sad::sha256::{sha256, Sha256};

// ---------------------------------------------------------------------------
// SHRINCS Parameters (matching impl/shrincs.py exactly)
// ---------------------------------------------------------------------------

pub const WOTS_C_CHAIN_BITS: usize = 4;
pub const WOTS_TW_CHAIN_BITS: usize = 4;
pub const SPHX_LAYER_COUNT: usize = 5;
pub const SPHX_XMSS_HEIGHT: usize = 9;
pub const SPHX_FORS_HEIGHT: usize = 13;
pub const SPHX_FORS_COUNT: usize = 10;
pub const FXMSS_HEIGHT: u8 = 255;
pub const BXMSS_MAX_DEPTH: u8 = 64;
pub const FXMSS_INDEX_BITS: usize = 64;

pub const WOTS_TW_CHAIN_COUNT1: usize = 32; // ceildiv(128, 4)
pub const WOTS_TW_CHECKSUM_MAX: usize = 32 * 15; // 480
pub const WOTS_TW_CHAIN_COUNT2: usize = 3; // 16^1=16<=480, 16^2=256<=480 -> 1 + 2 = 3
pub const WOTS_TW_CHAIN_COUNT: usize = 35;
pub const WOTS_TW_CHAINS_SIZE: usize = 35 * 16; // 560

pub const WOTS_C_CHAIN_COUNT: usize = 32;
pub const WOTS_C_CHAINS_SIZE: usize = 32 * 16; // 512
pub const WOTS_C_CONSTANT_SUM: u32 = 240; // ceildiv(31*15 + 16 - 1, 2) = 240

pub const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + 16 * SPHX_XMSS_HEIGHT; // 704
pub const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE; // 3520
pub const FXMSS_SIGNATURE_SIZE_MIN: usize = 2 + WOTS_C_CHAINS_SIZE + 16; // 530
pub const FXMSS_SIGNATURE_SIZE_MAX: usize = 2 + WOTS_C_CHAINS_SIZE + 16 * (FXMSS_HEIGHT as usize); // 4594
pub const SHRINCS_SF_SIGNATURE_SIZE_MIN: usize = 1 + 16 + 1 + FXMSS_SIGNATURE_SIZE_MIN; // 548
pub const SHRINCS_SF_SIGNATURE_SIZE_MAX: usize = 1 + 16 + 8 + FXMSS_SIGNATURE_SIZE_MAX; // 4619

pub const FORS_DIGEST_SIZE: usize = 17; // ceildiv(130, 8)
pub const FORS_SIGNATURE_SIZE: usize = 16 * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1); // 2240
pub const SPHX_TREE_INDEX_BITS: usize = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1); // 36
pub const SPHX_DIGEST_TREE_INDEX_SIZE: usize = 5; // ceildiv(36, 8)
pub const SPHX_DIGEST_LEAF_INDEX_SIZE: usize = 2; // ceildiv(9, 8)
pub const SPHX_DIGEST_PREFIX_SIZE: usize = 24; // 17 + 5 + 2
pub const SPHX_SIGNATURE_SIZE: usize = 16 + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE; // 5776
pub const SHRINCS_SL_SIGNATURE_SIZE: usize = 1 + SPHX_SIGNATURE_SIZE; // 5777

pub const SHRINCS_PK_BYTES: usize = 48;
pub const SHRINCS_SK_BYTES: usize = 82;

pub const FXMSS_SHAPE_UNBALANCED: u8 = 0;
pub const FXMSS_SHAPE_BALANCED: u8 = 1;

// ADRS type flags
const SL_WOTS_TW_HASH: u8 = 0;
const SL_WOTS_TW_PK: u8 = 1;
const SL_XMSS_TREE: u8 = 2;
const SL_FORS_TREE: u8 = 3;
const SL_FORS_ROOTS: u8 = 4;
const SL_WOTS_TW_PRF: u8 = 5;
const SL_FORS_PRF: u8 = 6;
const SF_WOTS_C_HASH: u8 = 16;
const SF_WOTS_C_PK: u8 = 17;
const SF_FXMSS_TREE: u8 = 18;
const SF_WOTS_C_PRF: u8 = 21;
const SF_WOTS_C_GRIND: u8 = 22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShrincsError {
    InvalidFxmssStructure,
    WotsCGrindExhausted,
    ContextTooLong,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FxmssStructure {
    pub shape: u8,
    pub depth: u8,
}

impl FxmssStructure {
    pub fn balanced(depth: u8) -> Result<Self, ShrincsError> {
        let s = Self {
            shape: FXMSS_SHAPE_BALANCED,
            depth,
        };
        s.validate()?;
        Ok(s)
    }

    pub fn unbalanced(depth: u8) -> Result<Self, ShrincsError> {
        let s = Self {
            shape: FXMSS_SHAPE_UNBALANCED,
            depth,
        };
        s.validate()?;
        Ok(s)
    }

    pub fn from_bytes(bytes: [u8; 2]) -> Result<Self, ShrincsError> {
        let s = Self {
            shape: bytes[0],
            depth: bytes[1],
        };
        s.validate()?;
        Ok(s)
    }

    pub fn to_bytes(self) -> [u8; 2] {
        [self.shape, self.depth]
    }

    pub fn validate(self) -> Result<(), ShrincsError> {
        if self.shape != FXMSS_SHAPE_UNBALANCED && self.shape != FXMSS_SHAPE_BALANCED {
            return Err(ShrincsError::InvalidFxmssStructure);
        }
        if self.depth == 0 {
            return Err(ShrincsError::InvalidFxmssStructure);
        }
        if self.shape == FXMSS_SHAPE_BALANCED && self.depth > BXMSS_MAX_DEPTH {
            return Err(ShrincsError::InvalidFxmssStructure);
        }
        Ok(())
    }

    /// Number of usable stateful leaves in this FXMSS tree (saturating to `u64::MAX` at balanced d=64).
    pub fn max_stateful_leaves(self) -> u64 {
        match self.shape {
            FXMSS_SHAPE_UNBALANCED => (self.depth as u64) + 1,
            FXMSS_SHAPE_BALANCED => {
                if self.depth >= 64 {
                    u64::MAX
                } else {
                    1u64 << self.depth
                }
            }
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShrincsSecretKey {
    pub raw: [u8; SHRINCS_SK_BYTES],
}

impl ShrincsSecretKey {
    pub fn sk_seed(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.raw[0..16]);
        out
    }

    pub fn sk_prf(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.raw[16..32]);
        out
    }

    pub fn pk_seed(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.raw[32..48]);
        out
    }

    pub fn sl_root(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.raw[48..64]);
        out
    }

    pub fn sf_structure(&self) -> Result<FxmssStructure, ShrincsError> {
        FxmssStructure::from_bytes([self.raw[64], self.raw[65]])
    }

    pub fn sf_root(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.raw[66..82]);
        out
    }

    pub fn public_key_bytes(&self) -> [u8; SHRINCS_PK_BYTES] {
        let mut pk = [0u8; SHRINCS_PK_BYTES];
        pk[0..16].copy_from_slice(&self.raw[32..48]);
        pk[16..32].copy_from_slice(&self.raw[48..64]);
        pk[32..48].copy_from_slice(&self.raw[66..82]);
        pk
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureComponent {
    Stateful { leaf_height: u8, leaf_index: u64 },
    Stateless,
}

pub fn inspect_signature_component(signature: &[u8]) -> Option<SignatureComponent> {
    let &indicator = signature.first()?;
    if indicator == FXMSS_HEIGHT {
        if signature.len() == SHRINCS_SL_SIGNATURE_SIZE {
            return Some(SignatureComponent::Stateless);
        }
        return None;
    }
    if signature.len() < SHRINCS_SF_SIGNATURE_SIZE_MIN
        || signature.len() > SHRINCS_SF_SIGNATURE_SIZE_MAX
    {
        return None;
    }
    let leaf_height = indicator;
    let leaf_depth = usize::from(FXMSS_HEIGHT - leaf_height);
    let idx_bytes = leaf_depth.min(FXMSS_INDEX_BITS).div_ceil(8);
    let expected_len = 17 + idx_bytes + 2 + WOTS_C_CHAINS_SIZE + leaf_depth * 16;
    if signature.len() != expected_len {
        return None;
    }
    let mut leaf_index = 0u64;
    for &b in &signature[17..17 + idx_bytes] {
        leaf_index = (leaf_index << 8) | u64::from(b);
    }
    if leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (1u64 << leaf_depth) {
        return None;
    }
    Some(SignatureComponent::Stateful {
        leaf_height,
        leaf_index,
    })
}

// ---------------------------------------------------------------------------
// Helpers & Tweakable Hash Primitives (Midstate-Accelerated SHA-256)
// ---------------------------------------------------------------------------

#[inline]
fn pack_adrs(height: u8, index: u64, adrs_type: u8, w1: u32, w2: u32, w3: u32) -> [u8; 22] {
    let mut out = [0u8; 22];
    out[0] = height;
    out[1..9].copy_from_slice(&index.to_be_bytes());
    out[9] = adrs_type;
    out[10..14].copy_from_slice(&w1.to_be_bytes());
    out[14..18].copy_from_slice(&w2.to_be_bytes());
    out[18..22].copy_from_slice(&w3.to_be_bytes());
    out
}

#[inline]
fn pk_seed_midstate(pk_seed: &[u8; 16]) -> Sha256 {
    let mut block = [0u8; 64];
    block[..16].copy_from_slice(pk_seed);
    let mut h = Sha256::new();
    h.update(&block);
    h
}

#[inline]
fn trunc16(digest: [u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

#[inline]
fn tweaked_hash(mid: &Sha256, adrs: &[u8; 22], payload: &[u8]) -> [u8; 16] {
    let mut h = mid.clone();
    h.update(adrs);
    h.update(payload);
    trunc16(h.finalize())
}

#[inline]
fn tweaked_hash2(mid: &Sha256, adrs: &[u8; 22], left: &[u8; 16], right: &[u8; 16]) -> [u8; 16] {
    let mut h = mid.clone();
    h.update(adrs);
    h.update(left);
    h.update(right);
    trunc16(h.finalize())
}

#[inline]
fn h_grind(
    mid: &Sha256,
    node_height: u8,
    node_index: u64,
    digest: &[u8; 32],
    counter: u16,
) -> [u8; 16] {
    let mut adrs10 = [0u8; 10];
    adrs10[0] = node_height;
    adrs10[1..9].copy_from_slice(&node_index.to_be_bytes());
    adrs10[9] = SF_WOTS_C_GRIND;
    let mut h = mid.clone();
    h.update(&adrs10);
    h.update(digest);
    h.update(&[0u8; 8]);
    h.update(&counter.to_be_bytes());
    trunc16(h.finalize())
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    assert!(key.len() <= 64);
    let mut padded = [0u8; 64];
    padded[..key.len()].copy_from_slice(key);
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = padded[i] ^ 0x36;
        opad[i] = padded[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

fn h_msg_sl(r: &[u8; 16], pk_seed: &[u8; 16], sl_root: &[u8; 16], m: &[u8]) -> [u8; 32] {
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(sl_root);
    inner.update(m);
    let inner_d = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(r);
    outer.update(pk_seed);
    outer.update(&inner_d);
    outer.update(&[0u8; 4]);
    outer.finalize()
}

fn h_msg_sf(
    r: &[u8; 16],
    pk_seed: &[u8; 16],
    sf_root: &[u8; 16],
    leaf_height: u8,
    leaf_index: u64,
    m: &[u8],
) -> [u8; 32] {
    let mut leaf = [0u8; 9];
    leaf[0] = leaf_height;
    leaf[1..9].copy_from_slice(&leaf_index.to_be_bytes());

    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(sf_root);
    inner.update(&leaf);
    inner.update(m);
    let inner_d = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(r);
    outer.update(pk_seed);
    outer.update(&inner_d);
    outer.update(&leaf);
    outer.finalize()
}

fn prf_msg_sl(sk_prf: &[u8; 16], opt_rand: &[u8; 16], m: &[u8]) -> [u8; 16] {
    trunc16(hmac_sha256(sk_prf, &[opt_rand, m]))
}

fn prf_msg_sf(
    sk_prf: &[u8; 16],
    pk_seed: &[u8; 16],
    leaf_height: u8,
    leaf_index: u64,
    m: &[u8],
) -> [u8; 16] {
    let mut key = [0xffu8; 64];
    key[..16].copy_from_slice(sk_prf);
    let mut leaf = [0u8; 9];
    leaf[0] = leaf_height;
    leaf[1..9].copy_from_slice(&leaf_index.to_be_bytes());
    trunc16(hmac_sha256(&key, &[pk_seed, &leaf, m]))
}

fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut out = vec![0u32; out_len];
    let mut j = 0usize;
    let mut bits = 0usize;
    let mut total = 0u64;
    for slot in &mut out {
        while bits < b {
            let byte = if j < x.len() { x[j] } else { 0 };
            total = (total << 8) | u64::from(byte);
            j += 1;
            bits += 8;
        }
        bits -= b;
        *slot = (total >> bits) as u32;
        total &= (1u64 << bits) - 1;
    }
    out
}

#[inline]
fn nibbles_16(x: &[u8; 16]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &byte) in x.iter().enumerate() {
        out[2 * i] = byte >> 4;
        out[2 * i + 1] = byte & 0x0f;
    }
    out
}

// ---------------------------------------------------------------------------
// WOTS-TW (Stateless Path)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn wots_tw_chain_iter(
    mut node: [u8; 16],
    start: u32,
    stop: u32,
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    chain_index: u32,
) -> [u8; 16] {
    for j in start..stop {
        let adrs = pack_adrs(layer, tree_address, SL_WOTS_TW_HASH, keypair_index, chain_index, j);
        node = tweaked_hash(mid, &adrs, &node);
    }
    node
}

fn wots_tw_message_to_indexes(message: &[u8; 16]) -> [u32; WOTS_TW_CHAIN_COUNT] {
    let nibs = nibbles_16(message);
    let mut out = [0u32; WOTS_TW_CHAIN_COUNT];
    let mut sum = 0u32;
    for (i, &n) in nibs.iter().enumerate() {
        out[i] = u32::from(n);
        sum += u32::from(n);
    }
    let checksum = (WOTS_TW_CHECKSUM_MAX as u32) - sum;
    for i in 0..WOTS_TW_CHAIN_COUNT2 {
        out[WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2 - 1 - i] = (checksum >> (4 * i)) & 0x0f;
    }
    out
}

fn wots_tw_pubkey_gen(
    sk_seed: &[u8; 16],
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; 16] {
    let mut tips = [0u8; WOTS_TW_CHAINS_SIZE];
    for i in 0..WOTS_TW_CHAIN_COUNT {
        let prf_adrs = pack_adrs(layer, tree_address, SL_WOTS_TW_PRF, keypair_index, i as u32, 0);
        let sk = tweaked_hash(mid, &prf_adrs, sk_seed);
        let tip = wots_tw_chain_iter(sk, 0, 15, mid, layer, tree_address, keypair_index, i as u32);
        tips[i * 16..(i + 1) * 16].copy_from_slice(&tip);
    }
    let pk_adrs = pack_adrs(layer, tree_address, SL_WOTS_TW_PK, keypair_index, 0, 0);
    tweaked_hash(mid, &pk_adrs, &tips)
}

fn wots_tw_sign(
    message: &[u8; 16],
    sk_seed: &[u8; 16],
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; WOTS_TW_CHAINS_SIZE] {
    let indexes = wots_tw_message_to_indexes(message);
    let mut sig = [0u8; WOTS_TW_CHAINS_SIZE];
    for (i, &idx) in indexes.iter().enumerate() {
        let prf_adrs = pack_adrs(layer, tree_address, SL_WOTS_TW_PRF, keypair_index, i as u32, 0);
        let sk = tweaked_hash(mid, &prf_adrs, sk_seed);
        let node = wots_tw_chain_iter(sk, 0, idx, mid, layer, tree_address, keypair_index, i as u32);
        sig[i * 16..(i + 1) * 16].copy_from_slice(&node);
    }
    sig
}

fn wots_tw_pubkey_from_sig(
    sig: &[u8],
    message: &[u8; 16],
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; 16] {
    let indexes = wots_tw_message_to_indexes(message);
    let mut tips = [0u8; WOTS_TW_CHAINS_SIZE];
    for (i, &idx) in indexes.iter().enumerate() {
        let mut node = [0u8; 16];
        node.copy_from_slice(&sig[i * 16..(i + 1) * 16]);
        let tip = wots_tw_chain_iter(node, idx, 15, mid, layer, tree_address, keypair_index, i as u32);
        tips[i * 16..(i + 1) * 16].copy_from_slice(&tip);
    }
    let pk_adrs = pack_adrs(layer, tree_address, SL_WOTS_TW_PK, keypair_index, 0, 0);
    tweaked_hash(mid, &pk_adrs, &tips)
}

// ---------------------------------------------------------------------------
// WOTS+C (Stateful Path)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn wots_c_chain_iter(
    mut node: [u8; 16],
    start: u32,
    stop: u32,
    mid: &Sha256,
    node_height: u8,
    node_index: u64,
    chain_index: u32,
) -> [u8; 16] {
    for j in start..stop {
        let adrs = pack_adrs(node_height, node_index, SF_WOTS_C_HASH, 0, chain_index, j);
        node = tweaked_hash(mid, &adrs, &node);
    }
    node
}

fn wots_c_map_digest(
    mid: &Sha256,
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
    counter: u16,
) -> Option<[u8; WOTS_C_CHAIN_COUNT]> {
    let hashed = h_grind(mid, node_height, node_index, message_digest, counter);
    let nibs = nibbles_16(&hashed);
    let sum: u32 = nibs.iter().map(|&n| u32::from(n)).sum();
    if sum == WOTS_C_CONSTANT_SUM {
        Some(nibs)
    } else {
        None
    }
}

fn wots_c_grind(
    mid: &Sha256,
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
) -> Result<(u16, [u8; WOTS_C_CHAIN_COUNT]), ShrincsError> {
    for c in 0u32..65536 {
        let counter = c as u16;
        if let Some(nibs) = wots_c_map_digest(mid, message_digest, node_height, node_index, counter)
        {
            return Ok((counter, nibs));
        }
    }
    Err(ShrincsError::WotsCGrindExhausted)
}

fn wots_c_pubkey_gen(
    sk_seed: &[u8; 16],
    mid: &Sha256,
    node_height: u8,
    node_index: u64,
    structure: FxmssStructure,
) -> [u8; 16] {
    let mut tips = [0u8; WOTS_C_CHAINS_SIZE];
    let w1 = (u32::from(structure.shape) << 24) | (u32::from(structure.depth) << 16);
    for i in 0..WOTS_C_CHAIN_COUNT {
        let prf_adrs = pack_adrs(node_height, node_index, SF_WOTS_C_PRF, w1, i as u32, 0);
        let sk = tweaked_hash(mid, &prf_adrs, sk_seed);
        let tip = wots_c_chain_iter(sk, 0, 15, mid, node_height, node_index, i as u32);
        tips[i * 16..(i + 1) * 16].copy_from_slice(&tip);
    }
    let pk_adrs = pack_adrs(node_height, node_index, SF_WOTS_C_PK, 0, 0, 0);
    tweaked_hash(mid, &pk_adrs, &tips)
}

fn wots_c_sign(
    message_digest: &[u8; 32],
    sk_seed: &[u8; 16],
    mid: &Sha256,
    node_height: u8,
    node_index: u64,
    structure: FxmssStructure,
) -> Result<[u8; 2 + WOTS_C_CHAINS_SIZE], ShrincsError> {
    let (counter, indexes) = wots_c_grind(mid, message_digest, node_height, node_index)?;
    let mut sig = [0u8; 2 + WOTS_C_CHAINS_SIZE];
    sig[0..2].copy_from_slice(&counter.to_be_bytes());
    let w1 = (u32::from(structure.shape) << 24) | (u32::from(structure.depth) << 16);
    for (i, &idx) in indexes.iter().enumerate() {
        let prf_adrs = pack_adrs(node_height, node_index, SF_WOTS_C_PRF, w1, i as u32, 0);
        let sk = tweaked_hash(mid, &prf_adrs, sk_seed);
        let node = wots_c_chain_iter(
            sk,
            0,
            u32::from(idx),
            mid,
            node_height,
            node_index,
            i as u32,
        );
        sig[2 + i * 16..2 + (i + 1) * 16].copy_from_slice(&node);
    }
    Ok(sig)
}

fn wots_c_pubkey_from_sig(
    sig: &[u8],
    message_digest: &[u8; 32],
    mid: &Sha256,
    node_height: u8,
    node_index: u64,
) -> Option<[u8; 16]> {
    let counter = u16::from_be_bytes([sig[0], sig[1]]);
    let indexes = wots_c_map_digest(mid, message_digest, node_height, node_index, counter)?;
    let mut tips = [0u8; WOTS_C_CHAINS_SIZE];
    for (i, &idx) in indexes.iter().enumerate() {
        let mut node = [0u8; 16];
        node.copy_from_slice(&sig[2 + i * 16..2 + (i + 1) * 16]);
        let tip = wots_c_chain_iter(
            node,
            u32::from(idx),
            15,
            mid,
            node_height,
            node_index,
            i as u32,
        );
        tips[i * 16..(i + 1) * 16].copy_from_slice(&tip);
    }
    let pk_adrs = pack_adrs(node_height, node_index, SF_WOTS_C_PK, 0, 0, 0);
    Some(tweaked_hash(mid, &pk_adrs, &tips))
}

// ---------------------------------------------------------------------------
// XMSS & Hypertree (Stateless Path)
// ---------------------------------------------------------------------------

fn xmss_node(
    sk_seed: &[u8; 16],
    node_index: u32,
    node_height: u32,
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
) -> [u8; 16] {
    if node_height == 0 {
        return wots_tw_pubkey_gen(sk_seed, mid, layer, tree_address, node_index);
    }
    let lchild = xmss_node(sk_seed, node_index << 1, node_height - 1, mid, layer, tree_address);
    let rchild = xmss_node(
        sk_seed,
        (node_index << 1) + 1,
        node_height - 1,
        mid,
        layer,
        tree_address,
    );
    let adrs = pack_adrs(layer, tree_address, SL_XMSS_TREE, 0, node_height, node_index);
    tweaked_hash2(mid, &adrs, &lchild, &rchild)
}

fn xmss_sign(
    message: &[u8; 16],
    sk_seed: &[u8; 16],
    keypair_index: u32,
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
) -> [u8; SPHX_XMSS_SIGNATURE_SIZE] {
    // Bottom-up full XMSS tree computation (single pass over 2^9 = 512 leaves).
    let leaf_count = 1usize << SPHX_XMSS_HEIGHT;
    let mut level: Vec<[u8; 16]> = (0..leaf_count)
        .map(|i| wots_tw_pubkey_gen(sk_seed, mid, layer, tree_address, i as u32))
        .collect();

    let wots_sig = wots_tw_sign(message, sk_seed, mid, layer, tree_address, keypair_index);
    let mut out = [0u8; SPHX_XMSS_SIGNATURE_SIZE];
    out[..WOTS_TW_CHAINS_SIZE].copy_from_slice(&wots_sig);

    for h in 0..SPHX_XMSS_HEIGHT {
        let sib_idx = ((keypair_index as usize) >> h) ^ 1;
        out[WOTS_TW_CHAINS_SIZE + h * 16..WOTS_TW_CHAINS_SIZE + (h + 1) * 16]
            .copy_from_slice(&level[sib_idx]);
        let next_len = level.len() / 2;
        let mut next = Vec::with_capacity(next_len);
        for p in 0..next_len {
            let adrs = pack_adrs(layer, tree_address, SL_XMSS_TREE, 0, (h + 1) as u32, p as u32);
            next.push(tweaked_hash2(mid, &adrs, &level[2 * p], &level[2 * p + 1]));
        }
        level = next;
    }
    out
}

fn xmss_pubkey_from_sig(
    keypair_index: u32,
    sig: &[u8],
    message: &[u8; 16],
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
) -> [u8; 16] {
    let mut node = wots_tw_pubkey_from_sig(
        &sig[..WOTS_TW_CHAINS_SIZE],
        message,
        mid,
        layer,
        tree_address,
        keypair_index,
    );
    let auth = &sig[WOTS_TW_CHAINS_SIZE..SPHX_XMSS_SIGNATURE_SIZE];
    for k in 0..SPHX_XMSS_HEIGHT {
        let adrs = pack_adrs(
            layer,
            tree_address,
            SL_XMSS_TREE,
            0,
            (k + 1) as u32,
            keypair_index >> (k + 1),
        );
        let mut sibling = [0u8; 16];
        sibling.copy_from_slice(&auth[k * 16..(k + 1) * 16]);
        if ((keypair_index >> k) & 1) == 1 {
            node = tweaked_hash2(mid, &adrs, &sibling, &node);
        } else {
            node = tweaked_hash2(mid, &adrs, &node, &sibling);
        }
    }
    node
}

fn hypertree_sign(
    mut message: [u8; 16],
    sk_seed: &[u8; 16],
    mid: &Sha256,
    mut tree_index: u64,
    mut leaf_index: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HYPERTREE_SIGNATURE_SIZE);
    for j in 0..SPHX_LAYER_COUNT {
        let layer_sig = xmss_sign(&message, sk_seed, leaf_index, mid, j as u8, tree_index);
        message = xmss_pubkey_from_sig(leaf_index, &layer_sig, &message, mid, j as u8, tree_index);
        leaf_index = (tree_index & ((1u64 << SPHX_XMSS_HEIGHT) - 1)) as u32;
        tree_index >>= SPHX_XMSS_HEIGHT;
        out.extend_from_slice(&layer_sig);
    }
    out
}

fn hypertree_verify(
    mut message: [u8; 16],
    sig: &[u8],
    mid: &Sha256,
    mut tree_index: u64,
    mut leaf_index: u32,
    sl_root: &[u8; 16],
) -> bool {
    for j in 0..SPHX_LAYER_COUNT {
        let layer_sig = &sig[j * SPHX_XMSS_SIGNATURE_SIZE..(j + 1) * SPHX_XMSS_SIGNATURE_SIZE];
        message = xmss_pubkey_from_sig(leaf_index, layer_sig, &message, mid, j as u8, tree_index);
        leaf_index = (tree_index & ((1u64 << SPHX_XMSS_HEIGHT) - 1)) as u32;
        tree_index >>= SPHX_XMSS_HEIGHT;
    }
    &message == sl_root
}

// ---------------------------------------------------------------------------
// FXMSS (Stateful Path)
// ---------------------------------------------------------------------------

fn fxmss_node(
    sk_seed: &[u8; 16],
    node_index: u64,
    node_height: u8,
    mid: &Sha256,
    structure: FxmssStructure,
) -> [u8; 16] {
    let node_depth = FXMSS_HEIGHT - node_height;
    if node_depth == structure.depth
        || (structure.shape == FXMSS_SHAPE_UNBALANCED && node_index == 1)
    {
        return wots_c_pubkey_gen(sk_seed, mid, node_height, node_index, structure);
    }
    let lchild = fxmss_node(sk_seed, node_index << 1, node_height - 1, mid, structure);
    let rchild = fxmss_node(sk_seed, (node_index << 1) + 1, node_height - 1, mid, structure);
    let adrs = pack_adrs(node_height, node_index, SF_FXMSS_TREE, 0, 0, 0);
    tweaked_hash2(mid, &adrs, &lchild, &rchild)
}

fn fxmss_sign(
    message_digest: &[u8; 32],
    sk_seed: &[u8; 16],
    leaf_index: u64,
    leaf_height: u8,
    mid: &Sha256,
    structure: FxmssStructure,
) -> Result<Vec<u8>, ShrincsError> {
    let leaf_depth = usize::from(FXMSS_HEIGHT - leaf_height);
    let wots_sig = wots_c_sign(message_digest, sk_seed, mid, leaf_height, leaf_index, structure)?;
    let mut out = Vec::with_capacity(wots_sig.len() + leaf_depth * 16);
    out.extend_from_slice(&wots_sig);
    for level in 0..leaf_depth {
        let sibling_index = (leaf_index >> level) ^ 1;
        let sibling_height = leaf_height + (level as u8);
        let sib = fxmss_node(sk_seed, sibling_index, sibling_height, mid, structure);
        out.extend_from_slice(&sib);
    }
    Ok(out)
}

fn fxmss_pubkey_from_sig(
    leaf_index: u64,
    leaf_height: u8,
    sig: &[u8],
    message_digest: &[u8; 32],
    mid: &Sha256,
) -> Option<[u8; 16]> {
    let leaf_depth = usize::from(FXMSS_HEIGHT - leaf_height);
    let mut node = wots_c_pubkey_from_sig(
        &sig[..2 + WOTS_C_CHAINS_SIZE],
        message_digest,
        mid,
        leaf_height,
        leaf_index,
    )?;
    let auth = &sig[2 + WOTS_C_CHAINS_SIZE..];
    for level in 0..leaf_depth {
        let ancestor_index = leaf_index >> level;
        let parent_adrs = pack_adrs(
            leaf_height + (level as u8) + 1,
            ancestor_index >> 1,
            SF_FXMSS_TREE,
            0,
            0,
            0,
        );
        let mut sibling = [0u8; 16];
        sibling.copy_from_slice(&auth[level * 16..(level + 1) * 16]);
        if (ancestor_index & 1) == 0 {
            node = tweaked_hash2(mid, &parent_adrs, &node, &sibling);
        } else {
            node = tweaked_hash2(mid, &parent_adrs, &sibling, &node);
        }
    }
    Some(node)
}

// ---------------------------------------------------------------------------
// FORS (Stateless Path)
// ---------------------------------------------------------------------------

fn fors_sk_gen(
    sk_seed: &[u8; 16],
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    node_index: u32,
) -> [u8; 16] {
    let adrs = pack_adrs(layer, tree_address, SL_FORS_PRF, keypair_index, 0, node_index);
    tweaked_hash(mid, &adrs, sk_seed)
}

fn fors_sign(
    message_digest: &[u8],
    sk_seed: &[u8; 16],
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Vec<u8> {
    let index_set = base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT);
    let tree_leaves = 1usize << SPHX_FORS_HEIGHT;
    let mut out = Vec::with_capacity(FORS_SIGNATURE_SIZE);

    for (i, &idx) in index_set.iter().enumerate() {
        let base_leaf = (i * tree_leaves) as u32;
        let target_leaf = base_leaf + idx;
        let preimage = fors_sk_gen(sk_seed, mid, layer, tree_address, keypair_index, target_leaf);
        out.extend_from_slice(&preimage);

        // Single bottom-up pass for FORS tree `i` (2^13 = 8192 leaves).
        let mut level: Vec<[u8; 16]> = (0..tree_leaves)
            .map(|l| {
                let leaf_idx = base_leaf + (l as u32);
                let sk = fors_sk_gen(sk_seed, mid, layer, tree_address, keypair_index, leaf_idx);
                let adrs = pack_adrs(layer, tree_address, SL_FORS_TREE, keypair_index, 0, leaf_idx);
                tweaked_hash(mid, &adrs, &sk)
            })
            .collect();

        for h in 0..SPHX_FORS_HEIGHT {
            let local_sib = ((idx as usize) >> h) ^ 1;
            out.extend_from_slice(&level[local_sib]);
            let next_len = level.len() / 2;
            let base_parent = (i * next_len) as u32;
            let mut next = Vec::with_capacity(next_len);
            for p in 0..next_len {
                let adrs = pack_adrs(
                    layer,
                    tree_address,
                    SL_FORS_TREE,
                    keypair_index,
                    (h + 1) as u32,
                    base_parent + (p as u32),
                );
                next.push(tweaked_hash2(mid, &adrs, &level[2 * p], &level[2 * p + 1]));
            }
            level = next;
        }
    }
    out
}

fn fors_pubkey_from_sig(
    sig: &[u8],
    message_digest: &[u8],
    mid: &Sha256,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; 16] {
    let index_set = base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT);
    let mut roots = [0u8; SPHX_FORS_COUNT * 16];
    let stride = 16 * (SPHX_FORS_HEIGHT + 1);
    for (i, &idx) in index_set.iter().enumerate() {
        let off = i * stride;
        let mut preimage = [0u8; 16];
        preimage.copy_from_slice(&sig[off..off + 16]);
        let tree_index = ((i as u32) << SPHX_FORS_HEIGHT) + idx;
        let leaf_adrs = pack_adrs(layer, tree_address, SL_FORS_TREE, keypair_index, 0, tree_index);
        let mut node = tweaked_hash(mid, &leaf_adrs, &preimage);
        for j in 0..SPHX_FORS_HEIGHT {
            let parent_adrs = pack_adrs(
                layer,
                tree_address,
                SL_FORS_TREE,
                keypair_index,
                (j + 1) as u32,
                tree_index >> (j + 1),
            );
            let mut sibling = [0u8; 16];
            let sib_off = off + 16 * (j + 1);
            sibling.copy_from_slice(&sig[sib_off..sib_off + 16]);
            if ((tree_index >> j) & 1) == 1 {
                node = tweaked_hash2(mid, &parent_adrs, &sibling, &node);
            } else {
                node = tweaked_hash2(mid, &parent_adrs, &node, &sibling);
            }
        }
        roots[i * 16..(i + 1) * 16].copy_from_slice(&node);
    }
    let adrs = pack_adrs(layer, tree_address, SL_FORS_ROOTS, keypair_index, 0, 0);
    tweaked_hash(mid, &adrs, &roots)
}

// ---------------------------------------------------------------------------
// SLH-DSA Stateless Core (SHRINCS Variant)
// ---------------------------------------------------------------------------

fn slh_dsa_digest_message(
    r: &[u8; 16],
    pk_seed: &[u8; 16],
    sl_root: &[u8; 16],
    message: &[u8],
) -> ([u8; FORS_DIGEST_SIZE], u64, u32) {
    let digest = h_msg_sl(r, pk_seed, sl_root, message);
    let mut fors_digest = [0u8; FORS_DIGEST_SIZE];
    fors_digest.copy_from_slice(&digest[..FORS_DIGEST_SIZE]);

    let mut tree_idx = 0u64;
    for &b in &digest[FORS_DIGEST_SIZE..FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE] {
        tree_idx = (tree_idx << 8) | u64::from(b);
    }
    tree_idx &= (1u64 << SPHX_TREE_INDEX_BITS) - 1;

    let mut leaf_idx = 0u32;
    for &b in &digest[FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE..SPHX_DIGEST_PREFIX_SIZE] {
        leaf_idx = (leaf_idx << 8) | u32::from(b);
    }
    leaf_idx &= (1u32 << SPHX_XMSS_HEIGHT) - 1;

    (fors_digest, tree_idx, leaf_idx)
}

fn slh_dsa_sign(
    message: &[u8],
    ctx: &[u8],
    sk_seed: &[u8; 16],
    sk_prf: &[u8; 16],
    pk_seed: &[u8; 16],
    sl_root: &[u8; 16],
    opt_rand: Option<[u8; 16]>,
) -> Vec<u8> {
    let mut cmsg = Vec::with_capacity(2 + ctx.len() + message.len());
    cmsg.push(0);
    cmsg.push(ctx.len() as u8);
    cmsg.extend_from_slice(ctx);
    cmsg.extend_from_slice(message);

    let rand = opt_rand.unwrap_or(*pk_seed);
    let r = prf_msg_sl(sk_prf, &rand, &cmsg);
    let (fors_digest, tree_index, leaf_index) = slh_dsa_digest_message(&r, pk_seed, sl_root, &cmsg);

    let mid = pk_seed_midstate(pk_seed);
    let fors_sig = fors_sign(&fors_digest, sk_seed, &mid, 0, tree_index, leaf_index);
    let fors_pk = fors_pubkey_from_sig(&fors_sig, &fors_digest, &mid, 0, tree_index, leaf_index);
    let ht_sig = hypertree_sign(fors_pk, sk_seed, &mid, tree_index, leaf_index);

    let mut out = Vec::with_capacity(SPHX_SIGNATURE_SIZE);
    out.extend_from_slice(&r);
    out.extend_from_slice(&fors_sig);
    out.extend_from_slice(&ht_sig);
    out
}

fn slh_dsa_verify(
    message: &[u8],
    sig: &[u8],
    ctx: &[u8],
    pk_seed: &[u8; 16],
    sl_root: &[u8; 16],
) -> bool {
    if sig.len() != SPHX_SIGNATURE_SIZE {
        return false;
    }
    let mut cmsg = Vec::with_capacity(2 + ctx.len() + message.len());
    cmsg.push(0);
    cmsg.push(ctx.len() as u8);
    cmsg.extend_from_slice(ctx);
    cmsg.extend_from_slice(message);

    let mut r = [0u8; 16];
    r.copy_from_slice(&sig[0..16]);
    let fors_sig = &sig[16..16 + FORS_SIGNATURE_SIZE];
    let ht_sig = &sig[16 + FORS_SIGNATURE_SIZE..SPHX_SIGNATURE_SIZE];

    let (fors_digest, tree_index, leaf_index) = slh_dsa_digest_message(&r, pk_seed, sl_root, &cmsg);
    let mid = pk_seed_midstate(pk_seed);
    let fors_pk = fors_pubkey_from_sig(fors_sig, &fors_digest, &mid, 0, tree_index, leaf_index);
    hypertree_verify(fors_pk, ht_sig, &mid, tree_index, leaf_index, sl_root)
}

// ---------------------------------------------------------------------------
// Public SHRINCS API
// ---------------------------------------------------------------------------

pub fn shrincs_sf_leaf_select(structure: FxmssStructure, state_ctr: Option<u64>) -> Option<(u64, u8)> {
    structure.validate().ok()?;
    let ctr = state_ctr?;
    if structure.shape == FXMSS_SHAPE_UNBALANCED {
        let d = u64::from(structure.depth);
        if ctr == d {
            return Some((0, FXMSS_HEIGHT - structure.depth));
        } else if ctr < d {
            return Some((1, FXMSS_HEIGHT - 1 - (ctr as u8)));
        }
    } else if structure.shape == FXMSS_SHAPE_BALANCED
        && (usize::from(structure.depth) >= FXMSS_INDEX_BITS || ctr < (1u64 << structure.depth))
    {
        return Some((ctr, FXMSS_HEIGHT - structure.depth));
    }
    None
}

pub fn shrincs_keygen(
    seed48: &[u8; 48],
    structure: FxmssStructure,
) -> Result<(ShrincsSecretKey, [u8; SHRINCS_PK_BYTES]), ShrincsError> {
    structure.validate()?;
    let mut sk_seed = [0u8; 16];
    let mut sk_prf = [0u8; 16];
    let mut pk_seed = [0u8; 16];
    sk_seed.copy_from_slice(&seed48[0..16]);
    sk_prf.copy_from_slice(&seed48[16..32]);
    pk_seed.copy_from_slice(&seed48[32..48]);

    let mid = pk_seed_midstate(&pk_seed);
    let sl_root = xmss_node(
        &sk_seed,
        0,
        SPHX_XMSS_HEIGHT as u32,
        &mid,
        (SPHX_LAYER_COUNT - 1) as u8,
        0,
    );
    let sf_root = fxmss_node(&sk_seed, 0, FXMSS_HEIGHT, &mid, structure);

    let mut raw = [0u8; SHRINCS_SK_BYTES];
    raw[0..16].copy_from_slice(&sk_seed);
    raw[16..32].copy_from_slice(&sk_prf);
    raw[32..48].copy_from_slice(&pk_seed);
    raw[48..64].copy_from_slice(&sl_root);
    raw[64..66].copy_from_slice(&structure.to_bytes());
    raw[66..82].copy_from_slice(&sf_root);

    let sk = ShrincsSecretKey { raw };
    let pk = sk.public_key_bytes();
    Ok((sk, pk))
}

pub fn shrincs_sign(
    message: &[u8],
    ctx: &[u8],
    sk: &ShrincsSecretKey,
    state_ctr: Option<u64>,
    opt_rand: Option<[u8; 16]>,
) -> Result<Vec<u8>, ShrincsError> {
    if ctx.len() > 255 {
        return Err(ShrincsError::ContextTooLong);
    }
    let structure = sk.sf_structure()?;
    let sk_seed = sk.sk_seed();
    let sk_prf = sk.sk_prf();
    let pk_seed = sk.pk_seed();
    let sl_root = sk.sl_root();
    let sf_root = sk.sf_root();

    let Some((leaf_index, leaf_height)) = shrincs_sf_leaf_select(structure, state_ctr) else {
        let mut bound = Vec::with_capacity(16 + message.len());
        bound.extend_from_slice(&sf_root);
        bound.extend_from_slice(message);
        let sl_sig = slh_dsa_sign(&bound, ctx, &sk_seed, &sk_prf, &pk_seed, &sl_root, opt_rand);
        let mut out = Vec::with_capacity(SHRINCS_SL_SIGNATURE_SIZE);
        out.push(FXMSS_HEIGHT);
        out.extend_from_slice(&sl_sig);
        return Ok(out);
    };

    let mut bound_msg = Vec::with_capacity(2 + ctx.len() + 16 + message.len());
    bound_msg.push(0);
    bound_msg.push(ctx.len() as u8);
    bound_msg.extend_from_slice(ctx);
    bound_msg.extend_from_slice(&sl_root);
    bound_msg.extend_from_slice(message);

    let r = prf_msg_sf(&sk_prf, &pk_seed, leaf_height, leaf_index, &bound_msg);
    let msg_digest = h_msg_sf(&r, &pk_seed, &sf_root, leaf_height, leaf_index, &bound_msg);
    let mid = pk_seed_midstate(&pk_seed);
    let fxmss_sig = fxmss_sign(&msg_digest, &sk_seed, leaf_index, leaf_height, &mid, structure)?;

    let leaf_depth = usize::from(FXMSS_HEIGHT - leaf_height);
    let idx_bytes = leaf_depth.min(FXMSS_INDEX_BITS).div_ceil(8);
    let be8 = leaf_index.to_be_bytes();

    let mut out = Vec::with_capacity(1 + 16 + idx_bytes + fxmss_sig.len());
    out.push(leaf_height);
    out.extend_from_slice(&r);
    out.extend_from_slice(&be8[8 - idx_bytes..]);
    out.extend_from_slice(&fxmss_sig);
    Ok(out)
}

pub fn shrincs_verify(message: &[u8], signature: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
    if ctx.len() > 255 || pk.len() != SHRINCS_PK_BYTES || signature.is_empty() {
        return false;
    }
    let mut pk_seed = [0u8; 16];
    let mut sl_root = [0u8; 16];
    let mut sf_root = [0u8; 16];
    pk_seed.copy_from_slice(&pk[0..16]);
    sl_root.copy_from_slice(&pk[16..32]);
    sf_root.copy_from_slice(&pk[32..48]);

    let indicator = signature[0];
    if indicator == FXMSS_HEIGHT {
        let mut bound = Vec::with_capacity(16 + message.len());
        bound.extend_from_slice(&sf_root);
        bound.extend_from_slice(message);
        return slh_dsa_verify(&bound, &signature[1..], ctx, &pk_seed, &sl_root);
    }

    if signature.len() < SHRINCS_SF_SIGNATURE_SIZE_MIN
        || signature.len() > SHRINCS_SF_SIGNATURE_SIZE_MAX
    {
        return false;
    }

    let mut r = [0u8; 16];
    r.copy_from_slice(&signature[1..17]);
    let leaf_height = indicator;
    let leaf_depth = usize::from(FXMSS_HEIGHT - leaf_height);
    let idx_bytes = leaf_depth.min(FXMSS_INDEX_BITS).div_ceil(8);
    if signature.len() < 17 + idx_bytes {
        return false;
    }
    let mut leaf_index = 0u64;
    for &b in &signature[17..17 + idx_bytes] {
        leaf_index = (leaf_index << 8) | u64::from(b);
    }
    if leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (1u64 << leaf_depth) {
        return false;
    }
    let fxmss_sig = &signature[17 + idx_bytes..];
    if fxmss_sig.len() != 2 + WOTS_C_CHAINS_SIZE + leaf_depth * 16 {
        return false;
    }

    let mut bound_msg = Vec::with_capacity(2 + ctx.len() + 16 + message.len());
    bound_msg.push(0);
    bound_msg.push(ctx.len() as u8);
    bound_msg.extend_from_slice(ctx);
    bound_msg.extend_from_slice(&sl_root);
    bound_msg.extend_from_slice(message);

    let msg_digest = h_msg_sf(&r, &pk_seed, &sf_root, leaf_height, leaf_index, &bound_msg);
    let mid = pk_seed_midstate(&pk_seed);
    let Some(root) = fxmss_pubkey_from_sig(leaf_index, leaf_height, fxmss_sig, &msg_digest, &mid)
    else {
        return false;
    };
    root == sf_root
}

/// Derive a deterministic 48-byte synthetic test seed from a domain tag and index.
pub fn derive_seed48(master_seed: &[u8; 32], domain: &[u8], index: u64) -> [u8; 48] {
    let mut pre0 = Vec::with_capacity(domain.len() + 41);
    pre0.extend_from_slice(domain);
    pre0.push(0x00);
    pre0.extend_from_slice(master_seed);
    pre0.extend_from_slice(&index.to_be_bytes());
    let h0 = sha256(&pre0);

    let mut pre1 = Vec::with_capacity(domain.len() + 41);
    pre1.extend_from_slice(domain);
    pre1.push(0x01);
    pre1.extend_from_slice(master_seed);
    pre1.extend_from_slice(&index.to_be_bytes());
    let h1 = sha256(&pre1);

    let mut out = [0u8; 48];
    out[0..32].copy_from_slice(&h0);
    out[32..48].copy_from_slice(&h1[..16]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use qpvm_sad::sha256::encode_hex;

    /// Exact byte-for-byte parity test against `SHRINCVM/research/shrincvm01/fixtures/reference_vectors.json`
    /// generated from pinned `SHRINCS/shrincs-bip@9a04e765197b8699ba694a9e4be7e29d257aae34`.
    #[test]
    fn shrincs_bit_for_bit_parity_with_shrincvm_reference_vectors() {
        let mut seed = [0u8; 48];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let structure = FxmssStructure::balanced(2).unwrap();
        let (sk, pk) = shrincs_keygen(&seed, structure).unwrap();
        assert_eq!(
            encode_hex(&pk),
            "202122232425262728292a2b2c2d2e2f017bd5a63a0ec4689a6e7ab02a58182b8e7b6a57ebe3777abd445f6979333456"
        );

        let ctx = b"SHRINCVM:reference:v1";
        let expected_sha256 = [
            (
                0u64,
                564usize,
                "28b325e4b0b3428bdd2643f72c3188950ed95563c21af85204dc5c312588b159",
            ),
            (
                1u64,
                564usize,
                "1bffdda47592bd94b22e3786c487b3390c4662d9ceb70d9cf87ef666e3b921a9",
            ),
            (
                2u64,
                564usize,
                "35d1ad0cc283b728fb13330c71fb23654d43f5197a92a68e02b6f12ebd7513e6",
            ),
            (
                3u64,
                564usize,
                "966f1254b0f11080b3e04de37abf677db14ea708f567f6ee8e4d0318c8fb5a81",
            ),
            (
                4u64,
                5777usize,
                "ad2050879934f06cb1e9d383bd91ac06f02f47042ec2f9ac993f32e3cb08f16e",
            ),
        ];

        for (ctr, expected_len, expected_hash) in expected_sha256 {
            let msg = format!(
                "{{\"counter\":{ctr},\"domain\":\"SHRINCVM/curriculum/v1\",\"network\":\"synthetic\",\"session\":\"public-fixture-01\",\"statement\":\"reference-signature-roundtrip\"}}"
            );
            let sig = shrincs_sign(msg.as_bytes(), ctx, &sk, Some(ctr), None).unwrap();
            assert_eq!(sig.len(), expected_len, "counter {ctr} sig len");
            assert_eq!(
                encode_hex(&sha256(&sig)),
                expected_hash,
                "counter {ctr} bit-for-bit signature SHA-256 parity with SHRINCVM"
            );
            assert!(shrincs_verify(msg.as_bytes(), &sig, ctx, &pk));

            // Negative tamper controls
            let mut bad_msg = msg.as_bytes().to_vec();
            bad_msg.push(b'!');
            assert!(!shrincs_verify(&bad_msg, &sig, ctx, &pk));
            assert!(!shrincs_verify(msg.as_bytes(), &sig, b"SHRINCVM:other:v1", &pk));
            let mut flipped = sig.clone();
            let last = flipped.len() - 1;
            flipped[last] ^= 1;
            assert!(!shrincs_verify(msg.as_bytes(), &flipped, ctx, &pk));
            assert!(!shrincs_verify(msg.as_bytes(), &sig[..last], ctx, &pk));
            let mut pk_mut = pk;
            pk_mut[32] ^= 1;
            assert!(!shrincs_verify(msg.as_bytes(), &sig, ctx, &pk_mut));
        }

        // Unbalanced structure smoke check
        let unbal = FxmssStructure::unbalanced(3).unwrap();
        let (sk_u, pk_u) = shrincs_keygen(&seed, unbal).unwrap();
        assert_eq!(unbal.max_stateful_leaves(), 4);
        for ctr in 0..4u64 {
            let sig_u = shrincs_sign(b"unbalanced-check", ctx, &sk_u, Some(ctr), None).unwrap();
            assert!(shrincs_verify(b"unbalanced-check", &sig_u, ctx, &pk_u));
        }
        assert!(FxmssStructure::balanced(0).is_err());
        assert_eq!(
            shrincs_sign(b"x", &[0u8; 256], &sk, Some(0), None),
            Err(ShrincsError::ContextTooLong)
        );
    }
}
