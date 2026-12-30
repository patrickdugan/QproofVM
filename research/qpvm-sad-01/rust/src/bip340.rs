//! Pure-Rust BIP 340 Schnorr signature verifier over secp256k1.
//! Used exclusively to replay the published reference transaction vector from BIP draft #2435
//! (commit 880dfabfb7a50ed905bbbdebfbd82330d74f616e). Not used as a post-quantum primitive.

#![forbid(unsafe_code)]

use crate::sha256::tagged_hash;

/// 256-bit unsigned integer stored in 4 little-endian u64 limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

/// secp256k1 field prime p = 2^256 - 2^32 - 977
const P: U256 = U256([
    0xffff_fffe_ffff_fc2f,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
]);

/// secp256k1 group order n
const N: U256 = U256([
    0xbfd2_5e8c_d036_4141,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
]);

/// (p + 1) / 4 for square root mod p (since p ≡ 3 mod 4)
const P_PLUS_1_DIV_4: U256 = U256([
    0xffff_ffff_bfff_ff0c,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
]);

/// Generator G_x, G_y
const GX: U256 = U256([
    0x59f2_815b_16f8_1798,
    0x029b_fcdb_2dce_28d9,
    0x55a0_6295_ce87_0b07,
    0x79be_667e_f9dc_bbac,
]);
const GY: U256 = U256([
    0x9c47_d08f_fb10_d4b8,
    0xfd17_b448_a685_5419,
    0x5da4_fbfc_0e11_08a8,
    0x483a_da77_26a3_c465,
]);

const ZERO: U256 = U256([0, 0, 0, 0]);
const ONE: U256 = U256([1, 0, 0, 0]);
const SEVEN: U256 = U256([7, 0, 0, 0]);

impl U256 {
    fn from_be_bytes(b: &[u8; 32]) -> Self {
        Self([
            u64::from_be_bytes(b[24..32].try_into().unwrap()),
            u64::from_be_bytes(b[16..24].try_into().unwrap()),
            u64::from_be_bytes(b[8..16].try_into().unwrap()),
            u64::from_be_bytes(b[0..8].try_into().unwrap()),
        ])
    }

    fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
        for i in (0..4).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        core::cmp::Ordering::Equal
    }

    fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn is_even(&self) -> bool {
        (self.0[0] & 1) == 0
    }

    fn bit(&self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) != 0
    }

    fn add_with_carry(&self, other: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = u128::from(self.0[i]) + u128::from(other.0[i]) + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    fn sub_with_borrow(&self, other: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let a = u128::from(self.0[i]);
            let b = u128::from(other.0[i]) + borrow;
            if a >= b {
                *slot = (a - b) as u64;
                borrow = 0;
            } else {
                *slot = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }
}

fn mod_add(a: U256, b: U256, m: U256) -> U256 {
    let (s, carry) = a.add_with_carry(&b);
    if carry || s.cmp_val(&m) != core::cmp::Ordering::Less {
        s.sub_with_borrow(&m).0
    } else {
        s
    }
}

fn mod_sub(a: U256, b: U256, m: U256) -> U256 {
    let (d, borrow) = a.sub_with_borrow(&b);
    if borrow {
        d.add_with_carry(&m).0
    } else {
        d
    }
}

/// Exact double-and-add modular multiplication (small, auditable, zero overflow).
fn mod_mul(a: U256, b: U256, m: U256) -> U256 {
    let mut res = ZERO;
    let mut acc = a;
    if acc.cmp_val(&m) != core::cmp::Ordering::Less {
        acc = acc.sub_with_borrow(&m).0;
    }
    for i in 0..256 {
        if b.bit(i) {
            res = mod_add(res, acc, m);
        }
        acc = mod_add(acc, acc, m);
    }
    res
}

fn mod_pow(mut base: U256, exp: U256, m: U256) -> U256 {
    let mut res = ONE;
    for i in 0..256 {
        if exp.bit(i) {
            res = mod_mul(res, base, m);
        }
        base = mod_mul(base, base, m);
    }
    res
}

fn fe_add(a: U256, b: U256) -> U256 {
    mod_add(a, b, P)
}
fn fe_sub(a: U256, b: U256) -> U256 {
    mod_sub(a, b, P)
}
fn fe_mul(a: U256, b: U256) -> U256 {
    mod_mul(a, b, P)
}
fn fe_inv(a: U256) -> U256 {
    let p_minus_2 = P.sub_with_borrow(&U256([2, 0, 0, 0])).0;
    mod_pow(a, p_minus_2, P)
}

#[derive(Clone, Copy, Debug)]
struct Point {
    x: U256,
    y: U256,
    inf: bool,
}

impl Point {
    fn infinity() -> Self {
        Self {
            x: ZERO,
            y: ZERO,
            inf: true,
        }
    }

    fn generator() -> Self {
        Self {
            x: GX,
            y: GY,
            inf: false,
        }
    }

    fn neg(&self) -> Self {
        if self.inf {
            *self
        } else {
            Self {
                x: self.x,
                y: if self.y.is_zero() {
                    ZERO
                } else {
                    fe_sub(P, self.y)
                },
                inf: false,
            }
        }
    }

    fn add(&self, other: &Self) -> Self {
        if self.inf {
            return *other;
        }
        if other.inf {
            return *self;
        }
        if self.x == other.x {
            if self.y != other.y || self.y.is_zero() {
                return Self::infinity();
            }
            // Point doubling: lambda = (3 * x^2) / (2 * y)
            let x2 = fe_mul(self.x, self.x);
            let num = fe_add(fe_add(x2, x2), x2);
            let den = fe_add(self.y, self.y);
            let lam = fe_mul(num, fe_inv(den));
            let x3 = fe_sub(fe_sub(fe_mul(lam, lam), self.x), self.x);
            let y3 = fe_sub(fe_mul(lam, fe_sub(self.x, x3)), self.y);
            Self {
                x: x3,
                y: y3,
                inf: false,
            }
        } else {
            let num = fe_sub(other.y, self.y);
            let den = fe_sub(other.x, self.x);
            let lam = fe_mul(num, fe_inv(den));
            let x3 = fe_sub(fe_sub(fe_mul(lam, lam), self.x), other.x);
            let y3 = fe_sub(fe_mul(lam, fe_sub(self.x, x3)), self.y);
            Self {
                x: x3,
                y: y3,
                inf: false,
            }
        }
    }

    fn scalar_mul(&self, k: U256) -> Self {
        let mut res = Self::infinity();
        let mut addend = *self;
        for i in 0..256 {
            if k.bit(i) {
                res = res.add(&addend);
            }
            addend = addend.add(&addend);
        }
        res
    }
}

fn lift_x(x_bytes: &[u8; 32]) -> Option<Point> {
    let x = U256::from_be_bytes(x_bytes);
    if x.cmp_val(&P) != core::cmp::Ordering::Less {
        return None;
    }
    let c = fe_add(fe_mul(fe_mul(x, x), x), SEVEN);
    let mut y = mod_pow(c, P_PLUS_1_DIV_4, P);
    if fe_mul(y, y) != c {
        return None;
    }
    if !y.is_even() {
        y = fe_sub(P, y);
    }
    Some(Point { x, y, inf: false })
}

/// Verify a 64-byte BIP 340 Schnorr signature over a 32-byte message and 32-byte x-only pubkey.
pub fn bip340_verify(msg: &[u8; 32], pubkey: &[u8; 32], sig: &[u8; 64]) -> bool {
    let Some(p_pt) = lift_x(pubkey) else {
        return false;
    };
    let r_bytes: [u8; 32] = sig[0..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig[32..64].try_into().unwrap();
    let r = U256::from_be_bytes(&r_bytes);
    let s = U256::from_be_bytes(&s_bytes);
    if r.cmp_val(&P) != core::cmp::Ordering::Less || s.cmp_val(&N) != core::cmp::Ordering::Less {
        return false;
    }
    let e_hash = tagged_hash(b"BIP0340/challenge", &[&r_bytes, pubkey, msg]);
    let mut e = U256::from_be_bytes(&e_hash);
    while e.cmp_val(&N) != core::cmp::Ordering::Less {
        e = e.sub_with_borrow(&N).0;
    }
    let sg = Point::generator().scalar_mul(s);
    let ep = p_pt.scalar_mul(e);
    let r_pt = sg.add(&ep.neg());
    if r_pt.inf || !r_pt.y.is_even() {
        return false;
    }
    r_pt.x == r
}
