//! Pure-Rust FIPS 205 SLH-DSA-SHA2-128f keygen, deterministic signing, and verification.
//! Verification logic and `Stats` counters match QproofVM's `research/qproof-10/core/src/lib.rs`
//! (`qproof-slh-core`) verbatim. Zero third-party crates, `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use crate::sha256::sha256;

pub const SIG_BYTES: usize = 17_088;
pub const PK_BYTES: usize = 32;
pub const SK_BYTES: usize = 64;
pub const MAX_MESSAGE: usize = 65_536;
pub const DER_PREFIX: [u8; 18] = [
    0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15,
    0x03, 0x21, 0x00,
];

const N: usize = 16;
const K: usize = 33;
const A: usize = 6;
const D: usize = 22;
const HP: usize = 3;
const WLEN: usize = 35;

type Node = [u8; N];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlhStats {
    pub hash_calls: u64,
    pub padded_sha256_blocks: u64,
    pub fors_leaves: u64,
    pub fors_auth: u64,
    pub wots_chains: u64,
    pub wots_steps: u64,
    pub xmss_auth: u64,
    pub layers: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhError {
    Encoding,
    Length,
    Root,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhSecretKey {
    pub sk_seed: Node,
    pub sk_prf: Node,
    pub pk_seed: Node,
    pub pk_root: Node,
}

impl SlhSecretKey {
    pub fn public_key_bytes(&self) -> [u8; PK_BYTES] {
        let mut out = [0u8; PK_BYTES];
        out[..N].copy_from_slice(&self.pk_seed);
        out[N..].copy_from_slice(&self.pk_root);
        out
    }

    pub fn to_bytes(&self) -> [u8; SK_BYTES] {
        let mut out = [0u8; SK_BYTES];
        out[0..16].copy_from_slice(&self.sk_seed);
        out[16..32].copy_from_slice(&self.sk_prf);
        out[32..48].copy_from_slice(&self.pk_seed);
        out[48..64].copy_from_slice(&self.pk_root);
        out
    }
}

impl SlhStats {
    #[inline]
    fn hash(&mut self, x: &[u8]) -> [u8; 32] {
        self.hash_calls += 1;
        self.padded_sha256_blocks += (x.len() + 9).div_ceil(64) as u64;
        sha256(x)
    }
}

#[inline]
fn addr(layer: u8, tree: u64, kind: u8, keypair: u32, word1: u32, word2: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = kind;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&word1.to_be_bytes());
    a[18..22].copy_from_slice(&word2.to_be_bytes());
    a
}

#[inline]
fn tweak(stats: &mut SlhStats, seed: &Node, address: &[u8; 22], msg: &[u8]) -> Node {
    let mut buf = [0u8; 64 + 22 + WLEN * N];
    buf[..N].copy_from_slice(seed);
    buf[64..86].copy_from_slice(address);
    buf[86..86 + msg.len()].copy_from_slice(msg);
    stats.hash(&buf[..86 + msg.len()])[..N].try_into().unwrap()
}

#[inline]
fn prf(stats: &mut SlhStats, pk_seed: &Node, sk_seed: &Node, address: &[u8; 22]) -> Node {
    tweak(stats, pk_seed, address, sk_seed)
}

fn hmac_sha256(stats: &mut SlhStats, key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner_buf = Vec::with_capacity(64 + msg.len());
    inner_buf.extend_from_slice(&ipad);
    inner_buf.extend_from_slice(msg);
    let inner = stats.hash(&inner_buf);
    let mut outer_buf = [0u8; 96];
    outer_buf[..64].copy_from_slice(&opad);
    outer_buf[64..].copy_from_slice(&inner);
    stats.hash(&outer_buf)
}

#[inline]
fn parent(
    stats: &mut SlhStats,
    seed: &Node,
    address: &[u8; 22],
    node: &Node,
    sibling: &Node,
    right: bool,
) -> Node {
    let mut b = [0u8; 2 * N];
    if right {
        b[..N].copy_from_slice(sibling);
        b[N..].copy_from_slice(node);
    } else {
        b[..N].copy_from_slice(node);
        b[N..].copy_from_slice(sibling);
    }
    tweak(stats, seed, address, &b)
}

#[inline]
fn digit(bytes: &[u8], start: usize, width: usize) -> u32 {
    let mut out = 0u32;
    for k in start..start + width {
        out = (out << 1) | u32::from((bytes[k / 8] >> (7 - k % 8)) & 1);
    }
    out
}

fn wots_digits(msg: &Node) -> [u32; WLEN] {
    let mut d = [0u32; WLEN];
    let mut c = 0u32;
    for (i, slot) in d.iter_mut().enumerate().take(32) {
        *slot = digit(msg, 4 * i, 4);
        c += 15 - *slot;
    }
    d[32] = (c >> 8) & 15;
    d[33] = (c >> 4) & 15;
    d[34] = c & 15;
    d
}

fn wots_pk_gen(
    stats: &mut SlhStats,
    pk_seed: &Node,
    sk_seed: &Node,
    layer: u8,
    tree: u64,
    keypair: u32,
) -> Node {
    let mut wots_pk = [0u8; WLEN * N];
    for chain in 0..WLEN {
        let mut x = prf(stats, pk_seed, sk_seed, &addr(layer, tree, 5, keypair, chain as u32, 0));
        for step in 0..15u32 {
            x = tweak(stats, pk_seed, &addr(layer, tree, 0, keypair, chain as u32, step), &x);
            stats.wots_steps += 1;
        }
        stats.wots_chains += 1;
        wots_pk[chain * N..(chain + 1) * N].copy_from_slice(&x);
    }
    tweak(stats, pk_seed, &addr(layer, tree, 1, keypair, 0, 0), &wots_pk)
}

#[allow(clippy::too_many_arguments)]
fn wots_sign(
    stats: &mut SlhStats,
    pk_seed: &Node,
    sk_seed: &Node,
    layer: u8,
    tree: u64,
    keypair: u32,
    msg: &Node,
    out: &mut Vec<u8>,
) {
    let digits = wots_digits(msg);
    for (chain, &steps) in digits.iter().enumerate() {
        let mut x = prf(stats, pk_seed, sk_seed, &addr(layer, tree, 5, keypair, chain as u32, 0));
        for step in 0..steps {
            x = tweak(stats, pk_seed, &addr(layer, tree, 0, keypair, chain as u32, step), &x);
            stats.wots_steps += 1;
        }
        stats.wots_chains += 1;
        out.extend_from_slice(&x);
    }
}

/// Build an entire height-`HP` (8-leaf) XMSS subtree and return `(root, levels)` where
/// `levels[0]` has 8 leaves, `levels[1]` has 4 nodes, `levels[2]` has 2 nodes, `levels[3]` has 1 root.
fn xmss_build_tree(
    stats: &mut SlhStats,
    pk_seed: &Node,
    sk_seed: &Node,
    layer: u8,
    tree: u64,
) -> (Node, Vec<Vec<Node>>) {
    let leaves_count = 1usize << HP;
    let mut cur = Vec::with_capacity(leaves_count);
    for kp in 0..leaves_count {
        cur.push(wots_pk_gen(stats, pk_seed, sk_seed, layer, tree, kp as u32));
    }
    let mut levels = vec![cur];
    for height in 1..=HP {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for idx in 0..(prev.len() / 2) {
            let adrs = addr(layer, tree, 2, 0, height as u32, idx as u32);
            next.push(parent(stats, pk_seed, &adrs, &prev[2 * idx], &prev[2 * idx + 1], false));
            stats.xmss_auth += 1;
        }
        levels.push(next);
    }
    let root = levels[HP][0];
    (root, levels)
}

/// Deterministic FIPS 205 SLH-DSA-SHA2-128f key generation from a 48-byte seed
/// (`sk_seed(16) || sk_prf(16) || pk_seed(16)`).
pub fn keygen(seed48: &[u8; 48]) -> (SlhSecretKey, SlhStats) {
    let sk_seed: Node = seed48[0..16].try_into().unwrap();
    let sk_prf: Node = seed48[16..32].try_into().unwrap();
    let pk_seed: Node = seed48[32..48].try_into().unwrap();
    let mut stats = SlhStats::default();
    let (pk_root, _) = xmss_build_tree(&mut stats, &pk_seed, &sk_seed, (D - 1) as u8, 0);
    (
        SlhSecretKey {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        },
        stats,
    )
}

/// Deterministic pure-mode FIPS 205 SLH-DSA-SHA2-128f signing (`opt_rand = pk_seed`).
pub fn sign(
    sk: &SlhSecretKey,
    message: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, SlhStats), SlhError> {
    if message.len() > MAX_MESSAGE || context.len() > 255 {
        return Err(SlhError::Length);
    }
    let mut stats = SlhStats::default();

    // Pure mode M' = 0x00 || len(ctx) || ctx || M
    let mut m_prime = Vec::with_capacity(2 + context.len() + message.len());
    m_prime.push(0x00);
    m_prime.push(context.len() as u8);
    m_prime.extend_from_slice(context);
    m_prime.extend_from_slice(message);

    // Deterministic randomizer R = PRF_msg(SK.prf, PK.seed, M')
    let mut prf_in = Vec::with_capacity(N + m_prime.len());
    prf_in.extend_from_slice(&sk.pk_seed);
    prf_in.extend_from_slice(&m_prime);
    let r: Node = hmac_sha256(&mut stats, &sk.sk_prf, &prf_in)[..N]
        .try_into()
        .unwrap();

    // H_msg = MGF1-SHA256(R || PK.seed || SHA256(R || PK.seed || PK.root || M'), 34)
    let mut b = Vec::with_capacity(3 * N + m_prime.len());
    b.extend_from_slice(&r);
    b.extend_from_slice(&sk.pk_seed);
    b.extend_from_slice(&sk.pk_root);
    b.extend_from_slice(&m_prime);
    let inner = stats.hash(&b);

    let mut mgf = [0u8; 68];
    mgf[..16].copy_from_slice(&r);
    mgf[16..32].copy_from_slice(&sk.pk_seed);
    mgf[32..64].copy_from_slice(&inner);
    let mut digest = [0u8; 34];
    for i in 0..2u32 {
        mgf[64..].copy_from_slice(&i.to_be_bytes());
        let h = stats.hash(&mgf);
        let j = (i as usize) * 32;
        let len = (34 - j).min(32);
        digest[j..j + len].copy_from_slice(&h[..len]);
    }

    let mut tree = u64::from_be_bytes(digest[25..33].try_into().unwrap()) & ((1u64 << 63) - 1);
    let mut leaf = u32::from(digest[33] & 7);

    let mut sig = Vec::with_capacity(SIG_BYTES);
    sig.extend_from_slice(&r);

    // FORS signing: 33 trees of height A = 6 (64 leaves each).
    let mut fors_roots = [0u8; K * N];
    let fors_tree_size = 1usize << A;
    for i in 0..K {
        let target_idx = digit(&digest[..25], i * A, A) as usize;
        let base_off = (i as u32) * (fors_tree_size as u32);
        let mut level0 = Vec::with_capacity(fors_tree_size);
        let mut target_sk = [0u8; N];
        for idx in 0..fors_tree_size {
            let abs = base_off + (idx as u32);
            let f_sk = prf(&mut stats, &sk.pk_seed, &sk.sk_seed, &addr(0, tree, 6, leaf, 0, abs));
            if idx == target_idx {
                target_sk = f_sk;
            }
            let f_leaf = tweak(&mut stats, &sk.pk_seed, &addr(0, tree, 3, leaf, 0, abs), &f_sk);
            stats.fors_leaves += 1;
            level0.push(f_leaf);
        }
        sig.extend_from_slice(&target_sk);
        let mut levels = vec![level0];
        let mut cur_abs = base_off + (target_idx as u32);
        for height in 1..=A {
            let prev = levels.last().unwrap();
            let sib_local = (target_idx >> (height - 1)) ^ 1;
            sig.extend_from_slice(&prev[sib_local]);
            let mut next = Vec::with_capacity(prev.len() / 2);
            let level_base = base_off >> height;
            for p_idx in 0..(prev.len() / 2) {
                let adrs = addr(0, tree, 3, leaf, height as u32, level_base + (p_idx as u32));
                next.push(parent(
                    &mut stats,
                    &sk.pk_seed,
                    &adrs,
                    &prev[2 * p_idx],
                    &prev[2 * p_idx + 1],
                    false,
                ));
                stats.fors_auth += 1;
            }
            levels.push(next);
            cur_abs >>= 1;
        }
        let _ = cur_abs;
        fors_roots[i * N..(i + 1) * N].copy_from_slice(&levels[A][0]);
    }
    let mut node = tweak(&mut stats, &sk.pk_seed, &addr(0, tree, 4, leaf, 0, 0), &fors_roots);

    // Hypertree signing: 22 XMSS layers of height HP = 3 (8 leaves each).
    for layer in 0..D {
        wots_sign(
            &mut stats,
            &sk.pk_seed,
            &sk.sk_seed,
            layer as u8,
            tree,
            leaf,
            &node,
            &mut sig,
        );
        let (xmss_root, levels) = xmss_build_tree(&mut stats, &sk.pk_seed, &sk.sk_seed, layer as u8, tree);
        let mut idx = leaf as usize;
        for level in levels.iter().take(HP) {
            sig.extend_from_slice(&level[idx ^ 1]);
            idx >>= 1;
        }
        stats.layers += 1;
        node = xmss_root;
        leaf = (tree & 7) as u32;
        tree >>= HP;
    }

    debug_assert_eq!(sig.len(), SIG_BYTES);
    debug_assert_eq!(node, sk.pk_root);
    Ok((sig, stats))
}

struct Cursor<'a> {
    sig: &'a [u8],
    at: usize,
}
impl Cursor<'_> {
    fn node(&mut self) -> Node {
        let n = self.sig[self.at..self.at + N].try_into().unwrap();
        self.at += N;
        n
    }
}

/// Exact pure-mode FIPS 205 SLH-DSA-SHA2-128f verification matching QproofVM's `qproof-slh-core`.
pub fn verify(pk: &[u8], message: &[u8], context: &[u8], sig: &[u8]) -> Result<SlhStats, SlhError> {
    if pk.len() != PK_BYTES || sig.len() != SIG_BYTES || message.len() > MAX_MESSAGE || context.len() > 255 {
        return Err(SlhError::Length);
    }
    let seed: Node = pk[..N].try_into().unwrap();
    let root: Node = pk[N..].try_into().unwrap();
    let mut stats = SlhStats::default();
    let mut cursor = Cursor { sig, at: 0 };
    let r = cursor.node();

    let mut b = Vec::with_capacity(50 + context.len() + message.len());
    b.extend_from_slice(&r);
    b.extend_from_slice(&seed);
    b.extend_from_slice(&root);
    b.extend_from_slice(&[0, context.len() as u8]);
    b.extend_from_slice(context);
    b.extend_from_slice(message);
    let inner = stats.hash(&b);

    let mut mgf = [0u8; 68];
    mgf[..16].copy_from_slice(&r);
    mgf[16..32].copy_from_slice(&seed);
    mgf[32..64].copy_from_slice(&inner);
    let mut digest = [0u8; 34];
    for i in 0..2u32 {
        mgf[64..].copy_from_slice(&i.to_be_bytes());
        let h = stats.hash(&mgf);
        let j = (i as usize) * 32;
        let len = (34 - j).min(32);
        digest[j..j + len].copy_from_slice(&h[..len]);
    }
    let mut tree = u64::from_be_bytes(digest[25..33].try_into().unwrap()) & ((1u64 << 63) - 1);
    let mut leaf = u32::from(digest[33] & 7);

    let mut roots = [0u8; K * N];
    for i in 0..K {
        let index = digit(&digest[..25], i * A, A);
        let mut absolute = (i as u32) * (1u32 << A) + index;
        let sk = cursor.node();
        let mut node = tweak(&mut stats, &seed, &addr(0, tree, 3, leaf, 0, absolute), &sk);
        stats.fors_leaves += 1;
        for height in 1..=A {
            let sibling = cursor.node();
            let right = (absolute & 1) != 0;
            absolute >>= 1;
            node = parent(
                &mut stats,
                &seed,
                &addr(0, tree, 3, leaf, height as u32, absolute),
                &node,
                &sibling,
                right,
            );
            stats.fors_auth += 1;
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    let mut node = tweak(&mut stats, &seed, &addr(0, tree, 4, leaf, 0, 0), &roots);

    for layer in 0..D {
        let digits = wots_digits(&node);
        let mut wots_pk = [0u8; WLEN * N];
        for (chain, &start) in digits.iter().enumerate() {
            let mut x = cursor.node();
            for step in start..15 {
                x = tweak(
                    &mut stats,
                    &seed,
                    &addr(layer as u8, tree, 0, leaf, chain as u32, step),
                    &x,
                );
                stats.wots_steps += 1;
            }
            stats.wots_chains += 1;
            wots_pk[chain * N..(chain + 1) * N].copy_from_slice(&x);
        }
        node = tweak(&mut stats, &seed, &addr(layer as u8, tree, 1, leaf, 0, 0), &wots_pk);
        let mut index = leaf;
        for height in 1..=HP {
            let sibling = cursor.node();
            let right = (index & 1) != 0;
            index >>= 1;
            node = parent(
                &mut stats,
                &seed,
                &addr(layer as u8, tree, 2, 0, height as u32, index),
                &node,
                &sibling,
                right,
            );
            stats.xmss_auth += 1;
        }
        stats.layers += 1;
        leaf = (tree & 7) as u32;
        tree >>= HP;
    }
    if cursor.at != sig.len() || tree != 0 || leaf != 0 {
        return Err(SlhError::Length);
    }
    if node != root {
        return Err(SlhError::Root);
    }
    Ok(stats)
}
