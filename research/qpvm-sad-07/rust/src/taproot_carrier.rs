//! Scheme A (Complete Bitcoin-Anchored In-Band Witness Publication) & Shared `TLDA` Witness
//! Envelope Carrier (`OP_FALSE OP_IF <"TLDA" || header || 520B chunks> OP_ENDIF OP_TRUE`).
//!
//! Implements:
//! 1. Zero-unsafe, zero-dependency secp256k1 BIP 341 Taproot key tweaking (`Q = NUMS_H + t*G`)
//!    and BIP 350 regtest bech32m address encoding (`bcrt1p...`) — verified directly against live
//!    `bitcoind -regtest` standard mempool policy (`testmempoolaccept`) and block consensus!
//! 2. `TLDA` Taproot witness envelope encoding/decoding supporting both:
//!    - **Scheme A (`TLDA_KIND_COMPLETE_BUNDLE = 0x05`)**: complete 4-artifact Slot 0x01 bundle
//!      (42 KB `Standard` or 96 KB `--zk` WHIR proof + manifest + policy + linear form) published
//!      directly inside Bitcoin L1 witness bytes (zero external DA servers, zero withholding surface).
//!    - **Scheme B (`TLDA_KIND_QUORUM_CERT = 0x06`)**: compact `t`-of-`n` PQ DA Quorum Availability
//!      Certificate (~1.1 KB) embedded on L1 to gate admission and eliminate uncertified withholding.
//! 3. Zero-unsafe BIP 141 raw transaction witness splicer & raw Bitcoin block witness extractor
//!    (allowing cold-syncing nodes with an EMPTY `<sidecar_dir>` to recover proofs directly from
//!    `getblock(hash, 0)`!).

#![forbid(unsafe_code)]

use qpvm_sad::sha256::sha256;

/// 4-byte protocol magic for TradeLayer Data Availability Taproot witness envelopes.
pub const TLDA_MAGIC: &[u8; 4] = b"TLDA";
/// Envelope wire format version.
pub const TLDA_VERSION: u8 = 0x01;
/// Scheme A complete 4-artifact Slot 0x01 bundle (proof + manifest + policy + linear form).
pub const TLDA_KIND_COMPLETE_BUNDLE: u8 = 0x05;
/// Scheme B `t`-of-`n` PQ DA Quorum Availability Certificate.
pub const TLDA_KIND_QUORUM_CERT: u8 = 0x06;
/// Bitcoin consensus `MAX_SCRIPT_ELEMENT_SIZE`.
pub const MAX_TAPROOT_PUSH_BYTES: usize = 520;
/// Tapscript leaf version (`BIP 342`).
pub const TAPSCRIPT_LEAF_VERSION: u8 = 0xc0;

/// BIP 341 provably unspendable NUMS internal key `H` (x-coordinate, big-endian).
/// `H = lift_x(0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)`
pub const BIP341_NUMS_H_X: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

// ---------------------------------------------------------------------------
// Pure Safe Rust secp256k1 Field (`F_p`) & Curve Arithmetic for BIP 341 Tweak
// ---------------------------------------------------------------------------

/// `p = 2^256 - 2^32 - 977` (little-endian 64-bit limbs).
const SECP_P: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];
/// `2^256 mod p = 2^32 + 977 = 0x1_0000_03D1`.
const SECP_C: u128 = 0x0000_0001_0000_03D1;

/// secp256k1 generator `G` (big-endian coordinates).
const SECP_G_X: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];
const SECP_G_Y: [u8; 32] = [
    0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
    0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fe([u64; 4]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_be_bytes(b: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        limbs[3] = u64::from_be_bytes(b[0..8].try_into().expect("8"));
        limbs[2] = u64::from_be_bytes(b[8..16].try_into().expect("8"));
        limbs[1] = u64::from_be_bytes(b[16..24].try_into().expect("8"));
        limbs[0] = u64::from_be_bytes(b[24..32].try_into().expect("8"));
        Self(limbs).reduce_once()
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let v = self.reduce_once();
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&v.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&v.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&v.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&v.0[0].to_be_bytes());
        out
    }

    fn is_zero(self) -> bool {
        let v = self.reduce_once();
        v.0 == [0, 0, 0, 0]
    }

    fn is_odd(self) -> bool {
        (self.reduce_once().0[0] & 1) == 1
    }

    fn gte_p(a: [u64; 4]) -> bool {
        for i in (0..4).rev() {
            if a[i] > SECP_P[i] {
                return true;
            }
            if a[i] < SECP_P[i] {
                return false;
            }
        }
        true
    }

    fn sub_p(a: [u64; 4]) -> [u64; 4] {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs = u128::from(a[i]);
            let rhs = u128::from(SECP_P[i]) + borrow;
            if lhs >= rhs {
                out[i] = (lhs - rhs) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - rhs) as u64;
                borrow = 1;
            }
        }
        out
    }

    fn reduce_once(self) -> Self {
        if Self::gte_p(self.0) {
            Self(Self::sub_p(self.0))
        } else {
            self
        }
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        if carry != 0 || Self::gte_p(out) {
            out = Self::sub_p(out);
        }
        Self(out)
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs = u128::from(self.0[i]);
            let sub = u128::from(rhs.0[i]) + borrow;
            if lhs >= sub {
                out[i] = (lhs - sub) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - sub) as u64;
                borrow = 1;
            }
        }
        if borrow != 0 {
            let mut carry = 0u128;
            for i in 0..4 {
                let s = u128::from(out[i]) + u128::from(SECP_P[i]) + carry;
                out[i] = s as u64;
                carry = s >> 64;
            }
        }
        Self(out).reduce_once()
    }

    fn neg(self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            Self(SECP_P).sub(self.reduce_once())
        }
    }

    fn mul(self, rhs: Self) -> Self {
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = u128::from(self.0[i]) * u128::from(rhs.0[j])
                    + u128::from(t[i + j])
                    + carry;
                t[i + j] = prod as u64;
                carry = prod >> 64;
            }
            t[i + 4] = carry as u64;
        }
        // Reduce high 256 bits `t[4..8]` using `2^256 ≡ SECP_C (mod p)`.
        let mut u = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = u128::from(t[i]) + u128::from(t[i + 4]) * SECP_C + carry;
            u[i] = s as u64;
            carry = s >> 64;
        }
        u[4] = carry as u64;

        // Reduce `u[4] * SECP_C` (fits in u128: `u[4] <= 2^34`, `SECP_C < 2^33`).
        let hi_fold = u128::from(u[4]) * SECP_C;
        let mut r = [u[0], u[1], u[2], u[3]];
        let s0 = u128::from(r[0]) + (hi_fold & 0xFFFF_FFFF_FFFF_FFFF);
        r[0] = s0 as u64;
        let s1 = u128::from(r[1]) + (hi_fold >> 64) + (s0 >> 64);
        r[1] = s1 as u64;
        let s2 = u128::from(r[2]) + (s1 >> 64);
        r[2] = s2 as u64;
        let s3 = u128::from(r[3]) + (s2 >> 64);
        r[3] = s3 as u64;
        let c2 = s3 >> 64;
        if c2 != 0 {
            let f2 = c2 * SECP_C;
            let z0 = u128::from(r[0]) + (f2 & 0xFFFF_FFFF_FFFF_FFFF);
            r[0] = z0 as u64;
            let z1 = u128::from(r[1]) + (f2 >> 64) + (z0 >> 64);
            r[1] = z1 as u64;
            let z2 = u128::from(r[2]) + (z1 >> 64);
            r[2] = z2 as u64;
            let z3 = u128::from(r[3]) + (z2 >> 64);
            r[3] = z3 as u64;
        }
        let mut out = Self(r).reduce_once();
        out = out.reduce_once();
        out
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow(self, exp: [u64; 4]) -> Self {
        let mut res = Self::ONE;
        let mut base = self;
        for limb in exp {
            for bit in 0..64 {
                if ((limb >> bit) & 1) == 1 {
                    res = res.mul(base);
                }
                base = base.sq();
            }
        }
        res
    }

    fn inv(self) -> Self {
        // `p - 2`
        let p_minus_2 = [
            0xFFFF_FFFE_FFFF_FC2D,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
        ];
        self.pow(p_minus_2)
    }

    fn sqrt_even(self) -> Option<Self> {
        // Since `p ≡ 3 (mod 4)`, `sqrt(a) = a^((p+1)/4) mod p`.
        let p_plus_1_div_4 = [
            0xFFFF_FFFF_BFFF_FF0C,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0x3FFF_FFFF_FFFF_FFFF,
        ];
        let y = self.pow(p_plus_1_div_4);
        if y.sq() != self.reduce_once() {
            return None;
        }
        Some(if y.is_odd() { y.neg() } else { y })
    }
}

#[derive(Clone, Copy, Debug)]
struct JacPoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl JacPoint {
    const INFINITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    fn from_affine(x: Fe, y: Fe) -> Self {
        Self { x, y, z: Fe::ONE }
    }

    fn to_affine(self) -> Option<(Fe, Fe)> {
        if self.z.is_zero() {
            return None;
        }
        let z_inv = self.z.inv();
        let z_inv2 = z_inv.sq();
        let z_inv3 = z_inv2.mul(z_inv);
        Some((self.x.mul(z_inv2), self.y.mul(z_inv3)))
    }

    fn double(self) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self::INFINITY;
        }
        // Standard secp256k1 (`a = 0`) Jacobian doubling (`dbl-2009-l`).
        let a = self.x.sq();
        let b = self.y.sq();
        let c = b.sq();
        let xb = self.x.add(b).sq().sub(a).sub(c);
        let d = xb.add(xb); // 2 * ((X1+B)^2 - A - C)
        let e = a.add(a).add(a); // 3 * A
        let f = e.sq();
        let x3 = f.sub(d.add(d));
        let c2 = c.add(c);
        let c4 = c2.add(c2);
        let c8 = c4.add(c4);
        let y3 = e.mul(d.sub(x3)).sub(c8);
        let yz = self.y.mul(self.z);
        let z3 = yz.add(yz);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(self, rhs: Self) -> Self {
        if self.z.is_zero() {
            return rhs;
        }
        if rhs.z.is_zero() {
            return self;
        }
        let z1z1 = self.z.sq();
        let z2z2 = rhs.z.sq();
        let u1 = self.x.mul(z2z2);
        let u2 = rhs.x.mul(z1z1);
        let s1 = self.y.mul(rhs.z).mul(z2z2);
        let s2 = rhs.y.mul(self.z).mul(z1z1);
        let h = u2.sub(u1);
        let r = s2.sub(s1);
        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            }
            return Self::INFINITY;
        }
        let hh = h.sq();
        let hhh = hh.mul(h);
        let v = u1.mul(hh);
        let x3 = r.sq().sub(hhh).sub(v.add(v));
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(hhh));
        let z3 = self.z.mul(rhs.z).mul(h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn scalar_mul(self, scalar_be: &[u8; 32]) -> Self {
        let mut acc = Self::INFINITY;
        for &byte in scalar_be {
            for bit in (0..8).rev() {
                acc = acc.double();
                if ((byte >> bit) & 1) == 1 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }
}

/// BIP 340/341 tagged SHA-256: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let t = sha256(tag);
    let mut pre = Vec::with_capacity(64 + msg.len());
    pre.extend_from_slice(&t);
    pre.extend_from_slice(&t);
    pre.extend_from_slice(msg);
    sha256(&pre)
}

fn push_compact_size(out: &mut Vec<u8>, n: usize) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&(n as u64).to_le_bytes());
    }
}

fn read_compact_size(buf: &[u8], off: &mut usize) -> Result<u64, String> {
    let first = *buf.get(*off).ok_or("eof compact size")?;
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

/// Compute single-leaf BIP 341 Taproot output key `Q = NUMS_H + t*G`, `scriptPubKey` (`34 B`),
/// and `control_block` (`33 B`) for a Tapscript `leaf_script` (`leaf_version = 0xc0`).
#[derive(Clone, Debug)]
pub struct TaprootEnvelopeCommit {
    pub leaf_script: Vec<u8>,
    pub leaf_hash: [u8; 32],
    pub output_key_x: [u8; 32],
    pub output_parity: u8,
    pub script_pubkey: Vec<u8>,
    pub control_block: Vec<u8>,
    pub regtest_bech32m_addr: String,
}

pub fn derive_nums_taproot_commit(leaf_script: Vec<u8>) -> Result<TaprootEnvelopeCommit, String> {
    let mut leaf_pre = Vec::with_capacity(1 + 9 + leaf_script.len());
    leaf_pre.push(TAPSCRIPT_LEAF_VERSION);
    push_compact_size(&mut leaf_pre, leaf_script.len());
    leaf_pre.extend_from_slice(&leaf_script);
    let leaf_hash = tagged_hash(b"TapLeaf", &leaf_pre);

    let mut tweak_pre = [0u8; 64];
    tweak_pre[..32].copy_from_slice(&BIP341_NUMS_H_X);
    tweak_pre[32..].copy_from_slice(&leaf_hash);
    let tweak = tagged_hash(b"TapTweak", &tweak_pre);

    let hx = Fe::from_be_bytes(&BIP341_NUMS_H_X);
    let rhs = hx.sq().mul(hx).add(Fe([7, 0, 0, 0]));
    let hy = rhs.sqrt_even().ok_or("NUMS_H not on secp256k1")?;
    let p_pt = JacPoint::from_affine(hx, hy);

    let g_pt = JacPoint::from_affine(Fe::from_be_bytes(&SECP_G_X), Fe::from_be_bytes(&SECP_G_Y));
    let q_pt = p_pt.add(g_pt.scalar_mul(&tweak));
    let (qx, qy) = q_pt.to_affine().ok_or("TapTweak produced point at infinity")?;
    let output_key_x = qx.to_be_bytes();
    let output_parity = if qy.is_odd() { 1u8 } else { 0u8 };

    let mut script_pubkey = Vec::with_capacity(34);
    script_pubkey.push(0x51); // OP_1
    script_pubkey.push(0x20); // PUSH32
    script_pubkey.extend_from_slice(&output_key_x);

    let mut control_block = Vec::with_capacity(33);
    control_block.push(TAPSCRIPT_LEAF_VERSION | output_parity);
    control_block.extend_from_slice(&BIP341_NUMS_H_X);

    let regtest_bech32m_addr = encode_bech32m_segwit("bcrt", 1, &output_key_x)?;

    Ok(TaprootEnvelopeCommit {
        leaf_script,
        leaf_hash,
        output_key_x,
        output_parity,
        script_pubkey,
        control_block,
        regtest_bech32m_addr,
    })
}

// ---------------------------------------------------------------------------
// BIP 350 Bech32m Witness v1 Encoder (for Live `bitcoind -regtest` RPC)
// ---------------------------------------------------------------------------

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        ret.push(b >> 5);
    }
    ret.push(0);
    for b in hrp.bytes() {
        ret.push(b & 31);
    }
    ret
}

pub fn encode_bech32m_segwit(hrp: &str, witver: u8, program: &[u8]) -> Result<String, String> {
    if witver == 0 || witver > 16 {
        return Err("bech32m requires witness version 1..=16".into());
    }
    let mut data = vec![witver];
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in program {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
    for i in 0..6 {
        data.push(((polymod >> (5 * (5 - i))) & 31) as u8);
    }
    let mut out = String::with_capacity(hrp.len() + 1 + data.len());
    out.push_str(hrp);
    out.push('1');
    for d in data {
        out.push(BECH32_CHARSET[usize::from(d)] as char);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// `TLDA` Witness Envelope Builder, Bundle Codec, and Raw Block Extractor
// ---------------------------------------------------------------------------

fn push_script_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    assert!(n <= MAX_TAPROOT_PUSH_BYTES);
    if n == 0 {
        out.push(0x00);
    } else if n <= 75 {
        out.push(n as u8);
        out.extend_from_slice(data);
    } else if n <= 255 {
        out.push(0x4c);
        out.push(n as u8);
        out.extend_from_slice(data);
    } else {
        out.push(0x4d);
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out.extend_from_slice(data);
    }
}

fn read_script_push<'a>(script: &'a [u8], off: &mut usize) -> Option<&'a [u8]> {
    let op = *script.get(*off)?;
    *off += 1;
    let len = match op {
        0x00 => 0usize,
        1..=75 => usize::from(op),
        0x4c => {
            let l = *script.get(*off)?;
            *off += 1;
            usize::from(l)
        }
        0x4d => {
            let b: [u8; 2] = script.get(*off..*off + 2)?.try_into().ok()?;
            *off += 2;
            usize::from(u16::from_le_bytes(b))
        }
        _ => return None,
    };
    let slice = script.get(*off..*off + len)?;
    *off += len;
    Some(slice)
}

/// Build `OP_FALSE OP_IF PUSH("TLDA") PUSH(header) PUSH(chunk_0)..PUSH(chunk_k) OP_ENDIF OP_TRUE`.
pub fn build_tlda_envelope_script(kind: u8, tag_hash: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut script = Vec::with_capacity(payload.len() + (payload.len() / 520 + 4) * 4 + 64);
    script.push(0x00); // OP_FALSE
    script.push(0x63); // OP_IF
    push_script_bytes(&mut script, TLDA_MAGIC);

    let mut header = Vec::with_capacity(38);
    header.push(TLDA_VERSION);
    header.push(kind);
    header.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    header.extend_from_slice(tag_hash);
    push_script_bytes(&mut script, &header);

    for chunk in payload.chunks(MAX_TAPROOT_PUSH_BYTES) {
        push_script_bytes(&mut script, chunk);
    }
    script.push(0x68); // OP_ENDIF
    script.push(0x51); // OP_TRUE
    script
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTldaEnvelope {
    pub version: u8,
    pub kind: u8,
    pub tag_hash: [u8; 32],
    pub payload: Vec<u8>,
}

/// Parse a `TLDA` Taproot witness envelope script, returning `None` if not a valid `TLDA` script.
pub fn parse_tlda_envelope_script(script: &[u8]) -> Option<ParsedTldaEnvelope> {
    if script.len() < 48 || script[0] != 0x00 || script[1] != 0x63 {
        return None;
    }
    let mut off = 2usize;
    let magic = read_script_push(script, &mut off)?;
    if magic != TLDA_MAGIC {
        return None;
    }
    let header = read_script_push(script, &mut off)?;
    if header.len() != 38 || header[0] != TLDA_VERSION {
        return None;
    }
    let kind = header[1];
    let expected_len = u32::from_be_bytes(header[2..6].try_into().ok()?) as usize;
    let tag_hash: [u8; 32] = header[6..38].try_into().ok()?;

    let mut payload = Vec::with_capacity(expected_len.min(512 * 1024));
    while off < script.len() && script[off] != 0x68 {
        let chunk = read_script_push(script, &mut off)?;
        payload.extend_from_slice(chunk);
        if payload.len() > expected_len {
            return None;
        }
    }
    if script.get(off..off + 2) != Some(&[0x68, 0x51]) || off + 2 != script.len() {
        return None;
    }
    if payload.len() != expected_len {
        return None;
    }
    Some(ParsedTldaEnvelope {
        version: TLDA_VERSION,
        kind,
        tag_hash,
        payload,
    })
}

/// Complete 4-artifact Slot 0x01 bundle packed inside a Scheme A (`0x05`) Bitcoin L1 witness envelope:
/// `proof_bytes || manifest_json || policy_json || linear_form_json` with explicit length headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InBandCompleteBundle {
    pub proof_bytes: Vec<u8>,
    pub manifest_bytes: Vec<u8>,
    pub policy_bytes: Vec<u8>,
    pub lf_bytes: Vec<u8>,
}

impl InBandCompleteBundle {
    pub fn encode(&self) -> Vec<u8> {
        let total = 16
            + self.proof_bytes.len()
            + self.manifest_bytes.len()
            + self.policy_bytes.len()
            + self.lf_bytes.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(self.proof_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&(self.manifest_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&(self.policy_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&(self.lf_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.proof_bytes);
        out.extend_from_slice(&self.manifest_bytes);
        out.extend_from_slice(&self.policy_bytes);
        out.extend_from_slice(&self.lf_bytes);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let l0 = u32::from_be_bytes(bytes[0..4].try_into().ok()?) as usize;
        let l1 = u32::from_be_bytes(bytes[4..8].try_into().ok()?) as usize;
        let l2 = u32::from_be_bytes(bytes[8..12].try_into().ok()?) as usize;
        let l3 = u32::from_be_bytes(bytes[12..16].try_into().ok()?) as usize;
        let total = 16usize
            .checked_add(l0)?
            .checked_add(l1)?
            .checked_add(l2)?
            .checked_add(l3)?;
        if bytes.len() != total {
            return None;
        }
        let mut off = 16;
        let proof_bytes = bytes[off..off + l0].to_vec();
        off += l0;
        let manifest_bytes = bytes[off..off + l1].to_vec();
        off += l1;
        let policy_bytes = bytes[off..off + l2].to_vec();
        off += l2;
        let lf_bytes = bytes[off..off + l3].to_vec();
        Some(Self {
            proof_bytes,
            manifest_bytes,
            policy_bytes,
            lf_bytes,
        })
    }
}

/// Splice witness stack items into `target_input_index` of an already-SegWit-encoded Bitcoin tx
/// (preserving all other inputs' witnesses, e.g. `input 0`'s P2WPKH `SIGHASH_ALL` signature!).
pub fn splice_bip141_input_witness(
    raw_tx: &[u8],
    target_input_index: usize,
    new_witness_stack: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    if raw_tx.len() < 10 {
        return Err("raw tx too short".into());
    }
    let mut off = 4usize; // version
    let has_segwit = raw_tx.get(off..off + 2) == Some(&[0x00, 0x01]);
    if !has_segwit {
        return Err("expected BIP 141 segwit transaction (marker 0x00 0x01)".into());
    }
    off += 2;
    let n_in = read_compact_size(raw_tx, &mut off)? as usize;
    if target_input_index >= n_in {
        return Err(format!("target input {target_input_index} >= n_in {n_in}"));
    }
    for _ in 0..n_in {
        off = off.checked_add(36).ok_or("overflow")?;
        let slen = read_compact_size(raw_tx, &mut off)? as usize;
        off = off.checked_add(slen + 4).ok_or("overflow")?;
    }
    let n_out = read_compact_size(raw_tx, &mut off)? as usize;
    for _ in 0..n_out {
        off = off.checked_add(8).ok_or("overflow")?;
        let plen = read_compact_size(raw_tx, &mut off)? as usize;
        off = off.checked_add(plen).ok_or("overflow")?;
    }
    let witness_start = off;

    let mut existing_witnesses: Vec<Vec<Vec<u8>>> = Vec::with_capacity(n_in);
    for _ in 0..n_in {
        let n_items = read_compact_size(raw_tx, &mut off)? as usize;
        let mut stack = Vec::with_capacity(n_items);
        for _ in 0..n_items {
            let ilen = read_compact_size(raw_tx, &mut off)? as usize;
            let item = raw_tx.get(off..off + ilen).ok_or("eof witness item")?;
            stack.push(item.to_vec());
            off += ilen;
        }
        existing_witnesses.push(stack);
    }
    let locktime = raw_tx.get(off..off + 4).ok_or("eof locktime")?;
    if off + 4 != raw_tx.len() {
        return Err("trailing bytes in raw tx".into());
    }

    existing_witnesses[target_input_index] = new_witness_stack.to_vec();

    let mut out = Vec::with_capacity(raw_tx.len() + 1024);
    out.extend_from_slice(&raw_tx[..witness_start]);
    for stack in &existing_witnesses {
        push_compact_size(&mut out, stack.len());
        for item in stack {
            push_compact_size(&mut out, item.len());
            out.extend_from_slice(item);
        }
    }
    out.extend_from_slice(locktime);
    Ok(out)
}

/// Extract ALL `TLDA` witness envelopes carried inside a raw serialized Bitcoin block
/// (`getblock(hash, 0)`). Allows any cold-syncing node with an EMPTY `<sidecar_dir>` to
/// recover complete proofs (Scheme A) or DA quorum certificates (Scheme B) strictly from L1!
pub fn extract_tlda_envelopes_from_raw_block(
    raw_block: &[u8],
) -> Result<Vec<ParsedTldaEnvelope>, String> {
    if raw_block.len() < 81 {
        return Err("raw block shorter than 81 bytes".into());
    }
    let mut off = 80usize;
    let tx_count = read_compact_size(raw_block, &mut off)?;
    let mut found = Vec::new();

    for _ in 0..tx_count {
        off = off.checked_add(4).ok_or("overflow")?;
        let segwit = raw_block.get(off..off + 2) == Some(&[0x00, 0x01]);
        if segwit {
            off += 2;
        }
        let n_in = read_compact_size(raw_block, &mut off)? as usize;
        for _ in 0..n_in {
            off = off.checked_add(36).ok_or("overflow")?;
            let slen = read_compact_size(raw_block, &mut off)? as usize;
            off = off.checked_add(slen + 4).ok_or("overflow")?;
        }
        let n_out = read_compact_size(raw_block, &mut off)? as usize;
        for _ in 0..n_out {
            off = off.checked_add(8).ok_or("overflow")?;
            let plen = read_compact_size(raw_block, &mut off)? as usize;
            off = off.checked_add(plen).ok_or("overflow")?;
        }
        if segwit {
            for _ in 0..n_in {
                let n_items = read_compact_size(raw_block, &mut off)? as usize;
                for _ in 0..n_items {
                    let ilen = read_compact_size(raw_block, &mut off)? as usize;
                    let item = raw_block.get(off..off + ilen).ok_or("eof witness")?;
                    off += ilen;
                    if let Some(env) = parse_tlda_envelope_script(item) {
                        found.push(env);
                    }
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
