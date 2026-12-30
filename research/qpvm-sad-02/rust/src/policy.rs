//! Proposed Recoverable P2MR Policy for SHRINCS + Per-UTXO CSV/SLH-DSA Recovery + BIP #2435 SAD.
//!
//! ## Policy Merkle Tree per UTXO `i`
//! ```text
//!                     Root_i = TapBranch(HotGroup_i, RecoveryLeaf_i)
//!                    /                                              \
//!      HotGroup_i = TapBranch(HotLeaf, DelegateLeaf_i)        RecoveryLeaf_i (depth 1)
//!      /                                       \              <csv> OP_CSV OP_DROP <slh_pk_i> OP_CHECKSIG
//! HotLeaf (depth 2, 0xc2)              DelegateLeaf_i (depth 2, 0xea)
//! <48 B shrincs_pk> OP_CHECKSIG        "" (selector 0x00 -> sibling HotLeaf)
//! ```
//!
//! ## Authorization Geometry & Recovery Overhead
//! - **Hot Source Spend (Input 0):** spends `HotLeaf` at depth 2 (`[DelegateLeaf_i, RecoveryLeaf_i]`),
//!   control block = `65 B` (`+32 B` vs non-recoverable depth-1/depth-0). Exports `[HotLeaf, HotGroup_i, Root_i]`.
//! - **Delegated Batch Spend (Inputs `1..N-1`):** spends `DelegateLeaf_j` (`""`) at depth 2
//!   (`[HotLeaf, RecoveryLeaf_j]`), control block = `65 B`, total witness = **68 B** (`+32 B` vs
//!   the **36 B** non-recoverable depth-1 delegate). Targets `siblings[0] = HotLeaf`, satisfied by
//!   Input 0 even though every UTXO `j` has an **independent** per-UTXO `RecoveryLeaf_j` and distinct `Root_j`.
//! - **Independent Per-UTXO Emergency Recovery Spend:** spends `RecoveryLeaf_j` at depth 1
//!   (`[HotGroup_j]`, control block = `33 B`, `nSequence = csv_blocks`, stateless FIPS 205
//!   `SLH-DSA-SHA2-128f` signature `17,088 B`). Exports `[RecoveryLeaf_j, Root_j]` — NEVER exports
//!   `HotLeaf`, so recovering one UTXO cannot accidentally delegate unrelated hot UTXOs!

#![forbid(unsafe_code)]

use qpvm_sad::p2mr::{make_control_block, p2mr_script_pubkey, Transaction};
use qpvm_sad::sad::TEST_DELEGATION_LEAF_VERSION;
use qpvm_sad::sha256::{sha256d, tapbranch_hash, tapleaf_hash};
use qpvm_sad::slh_dsa::{self, SlhSecretKey};

/// Internal wire-order transaction ID (double-SHA256 of non-witness serialization).
pub fn txid_internal(tx: &Transaction) -> [u8; 32] {
    sha256d(&tx.serialize_no_witness())
}

/// Internal wire-order witness transaction ID (double-SHA256 of full BIP 141 serialization).
pub fn wtxid_internal(tx: &Transaction) -> [u8; 32] {
    sha256d(&tx.serialize_bip141())
}

/// Display-order (byte-reversed) 32-byte Bitcoin hash.
pub fn display_hash(internal: &[u8; 32]) -> [u8; 32] {
    let mut out = *internal;
    out.reverse();
    out
}

use crate::shrincs::{derive_seed48, SHRINCS_PK_BYTES};

/// Test/proposal leaf version for SHRINCS (`48 B` pk) OP_CHECKSIG leaf.
pub const SHRINCS_LEAF_VERSION: u8 = 0xc2;

/// Test/proposal leaf version for CSV + stateless FIPS 205 SLH-DSA-SHA2-128f (`32 B` pk) recovery leaf.
pub const SLH_RECOVERY_LEAF_VERSION: u8 = 0xc4;

/// Test/proposal BIP draft #2435 delegation leaf version (mirrors `qpvm_sad::sad::TEST_DELEGATION_LEAF_VERSION`).
pub const DELEGATION_LEAF_VERSION: u8 = TEST_DELEGATION_LEAF_VERSION;

/// Context string domain-separating SHRINCS signatures inside the proposed P2MR wallet.
pub const SHRINCS_WALLET_CTX: &[u8] = b"QPVM-SAD-02:P2MR:SHRINCS";

/// Context string domain-separating stateless SLH-DSA emergency recovery signatures.
pub const SLH_RECOVERY_CTX: &[u8] = b"QPVM-SAD-02:P2MR:SLH-RECOVERY";

/// Default relative timelock for independent recovery (~24 hours = 144 blocks).
pub const DEFAULT_RECOVERY_CSV_BLOCKS: u16 = 144;

const OP_PUSHBYTES_32: u8 = 0x20;
const OP_PUSHBYTES_48: u8 = 0x30;
const OP_DROP: u8 = 0x75;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;

/// Encode a non-negative integer `1..=65535` as a minimal Bitcoin Script push (OP_1..OP_16 or minimal CScriptNum push).
pub fn push_minimal_csv_blocks(blocks: u16) -> Result<Vec<u8>, &'static str> {
    if blocks == 0 {
        return Err("CSV relative timelock must be >= 1 block");
    }
    if blocks <= 16 {
        return Ok(vec![0x50 + (blocks as u8)]);
    }
    let mut num = Vec::with_capacity(3);
    let mut v = u32::from(blocks);
    while v > 0 {
        num.push((v & 0xff) as u8);
        v >>= 8;
    }
    if (num[num.len() - 1] & 0x80) != 0 {
        num.push(0x00);
    }
    let mut out = Vec::with_capacity(1 + num.len());
    out.push(num.len() as u8);
    out.extend_from_slice(&num);
    Ok(out)
}

/// Parse a minimal Bitcoin Script positive CSV block count push (`1..=65535`), returning `(blocks, bytes_consumed)`.
pub fn parse_minimal_csv_blocks(script: &[u8]) -> Option<(u16, usize)> {
    let &first = script.first()?;
    if (0x51..=0x60).contains(&first) {
        return Some((u16::from(first - 0x50), 1));
    }
    if first == 0 || first > 3 || script.len() < 1 + usize::from(first) {
        return None;
    }
    let data = &script[1..1 + usize::from(first)];
    // Reject negative sign bit or non-minimal trailing zero padding.
    let last = *data.last()?;
    if (last & 0x80) != 0 {
        return None;
    }
    if last == 0 && (data.len() == 1 || (data[data.len() - 2] & 0x80) == 0) {
        return None;
    }
    let mut val = 0u32;
    for (i, &b) in data.iter().enumerate() {
        val |= u32::from(b) << (8 * i);
    }
    if val == 0 || val > u32::from(u16::MAX) {
        return None;
    }
    Some((val as u16, 1 + usize::from(first)))
}

/// Build the SHRINCS hot-leaf script: `<48 B pk> OP_CHECKSIG`.
pub fn make_shrincs_hot_script(shrincs_pk: &[u8; SHRINCS_PK_BYTES]) -> Vec<u8> {
    let mut s = Vec::with_capacity(50);
    s.push(OP_PUSHBYTES_48);
    s.extend_from_slice(shrincs_pk);
    s.push(OP_CHECKSIG);
    s
}

/// Parse `<48 B pk> OP_CHECKSIG`.
pub fn parse_shrincs_hot_script(script: &[u8]) -> Option<[u8; SHRINCS_PK_BYTES]> {
    if script.len() != 50 || script[0] != OP_PUSHBYTES_48 || script[49] != OP_CHECKSIG {
        return None;
    }
    let mut pk = [0u8; SHRINCS_PK_BYTES];
    pk.copy_from_slice(&script[1..49]);
    Some(pk)
}

/// Build the per-UTXO CSV + stateless SLH-DSA recovery leaf script:
/// `<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <32 B slh_pk> OP_CHECKSIG`.
pub fn make_recovery_leaf_script(
    csv_blocks: u16,
    slh_pk: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let csv_push = push_minimal_csv_blocks(csv_blocks)?;
    let mut s = Vec::with_capacity(csv_push.len() + 36);
    s.extend_from_slice(&csv_push);
    s.push(OP_CHECKSEQUENCEVERIFY);
    s.push(OP_DROP);
    s.push(OP_PUSHBYTES_32);
    s.extend_from_slice(slh_pk);
    s.push(OP_CHECKSIG);
    Ok(s)
}

/// Parse `<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <32 B slh_pk> OP_CHECKSIG`.
pub fn parse_recovery_leaf_script(script: &[u8]) -> Option<(u16, [u8; 32])> {
    let (csv_blocks, off) = parse_minimal_csv_blocks(script)?;
    let rem = &script[off..];
    if rem.len() != 36
        || rem[0] != OP_CHECKSEQUENCEVERIFY
        || rem[1] != OP_DROP
        || rem[2] != OP_PUSHBYTES_32
        || rem[35] != OP_CHECKSIG
    {
        return None;
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&rem[3..35]);
    Some((csv_blocks, pk))
}

/// Derive a deterministic per-UTXO stateless FIPS 205 SLH-DSA-SHA2-128f recovery keypair.
pub fn derive_per_utxo_recovery_key(master_seed: &[u8; 32], utxo_index: u64) -> SlhSecretKey {
    let seed48 = derive_seed48(master_seed, b"QPVM-SAD-02:SLH-RECOVERY-KEY", utxo_index);
    let (sk, _) = slh_dsa::keygen(&seed48);
    sk
}

/// Full P2MR recoverable policy descriptor for a single UTXO `i`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverableUtxoPolicy {
    pub utxo_index: u64,
    pub shrincs_pk: [u8; SHRINCS_PK_BYTES],
    pub recovery_slh_pk: [u8; 32],
    pub csv_blocks: u16,
    pub delegate_salt: Vec<u8>,
    pub hot_script: Vec<u8>,
    pub hot_leaf_hash: [u8; 32],
    pub delegate_program: Vec<u8>,
    pub delegate_leaf_hash: [u8; 32],
    pub hot_group_hash: [u8; 32],
    pub recovery_script: Vec<u8>,
    pub recovery_leaf_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub script_pubkey: Vec<u8>,
}

impl RecoverableUtxoPolicy {
    /// Construct the proposed P2MR policy for UTXO `utxo_index`.
    /// Passing an empty `delegate_salt` yields BIP #2435's minimal empty program `""` (68 B delegate witness).
    pub fn build(
        utxo_index: u64,
        shrincs_pk: [u8; SHRINCS_PK_BYTES],
        recovery_slh_pk: [u8; 32],
        csv_blocks: u16,
        delegate_salt: &[u8],
    ) -> Result<Self, &'static str> {
        let hot_script = make_shrincs_hot_script(&shrincs_pk);
        let hot_leaf_hash = tapleaf_hash(SHRINCS_LEAF_VERSION, &hot_script);

        let delegate_program = if delegate_salt.is_empty() {
            Vec::new()
        } else {
            let mut prog = Vec::with_capacity(1 + delegate_salt.len());
            prog.push(0x00); // explicit sibling selector + salt
            prog.extend_from_slice(delegate_salt);
            prog
        };
        let delegate_leaf_hash = tapleaf_hash(DELEGATION_LEAF_VERSION, &delegate_program);
        let hot_group_hash = tapbranch_hash(&hot_leaf_hash, &delegate_leaf_hash);

        let recovery_script = make_recovery_leaf_script(csv_blocks, &recovery_slh_pk)?;
        let recovery_leaf_hash = tapleaf_hash(SLH_RECOVERY_LEAF_VERSION, &recovery_script);

        let merkle_root = tapbranch_hash(&hot_group_hash, &recovery_leaf_hash);
        let script_pubkey = p2mr_script_pubkey(&merkle_root);

        Ok(Self {
            utxo_index,
            shrincs_pk,
            recovery_slh_pk,
            csv_blocks,
            delegate_salt: delegate_salt.to_vec(),
            hot_script,
            hot_leaf_hash,
            delegate_program,
            delegate_leaf_hash,
            hot_group_hash,
            recovery_script,
            recovery_leaf_hash,
            merkle_root,
            script_pubkey,
        })
    }

    /// Control block for spending the SHRINCS hot leaf at depth 2: `[0xc3, delegate_leaf, recovery_leaf]` (65 B).
    pub fn hot_source_control_block(&self) -> Vec<u8> {
        make_control_block(
            SHRINCS_LEAF_VERSION,
            &[self.delegate_leaf_hash, self.recovery_leaf_hash],
        )
        .expect("valid depth-2 hot control block")
    }

    /// Complete witness stack for spending Input 0 via the SHRINCS hot leaf.
    pub fn hot_source_witness(&self, shrincs_signature: Vec<u8>) -> Vec<Vec<u8>> {
        vec![
            shrincs_signature,
            self.hot_script.clone(),
            self.hot_source_control_block(),
        ]
    }

    /// Control block for spending the SAD delegate leaf at depth 2: `[0xeb, hot_leaf, recovery_leaf]` (65 B).
    pub fn delegate_control_block(&self) -> Vec<u8> {
        make_control_block(
            DELEGATION_LEAF_VERSION,
            &[self.hot_leaf_hash, self.recovery_leaf_hash],
        )
        .expect("valid depth-2 delegate control block")
    }

    /// Complete witness stack for a delegating input targeting `HotLeaf` (`68 B` when `delegate_salt` is empty).
    pub fn delegate_witness(&self) -> Vec<Vec<u8>> {
        vec![self.delegate_program.clone(), self.delegate_control_block()]
    }

    /// Control block for independent CSV + SLH-DSA emergency recovery at depth 1: `[0xc5, hot_group]` (33 B).
    pub fn recovery_control_block(&self) -> Vec<u8> {
        make_control_block(SLH_RECOVERY_LEAF_VERSION, &[self.hot_group_hash])
            .expect("valid depth-1 recovery control block")
    }

    /// Complete witness stack for independent per-UTXO CSV + SLH-DSA recovery.
    pub fn recovery_witness(&self, slh_signature: Vec<u8>) -> Vec<Vec<u8>> {
        vec![
            slh_signature,
            self.recovery_script.clone(),
            self.recovery_control_block(),
        ]
    }
}

/// Baseline non-recoverable P2MR SAD policy (no CSV+SLH-DSA recovery branch) for overhead comparison.
#[derive(Clone, Debug)]
pub struct NonRecoverablePolicy {
    pub hot_script: Vec<u8>,
    pub hot_leaf_hash: [u8; 32],
    pub delegate_leaf_hash: [u8; 32],
    pub source_spk_depth0: Vec<u8>,
    pub delegate_spk_depth1: Vec<u8>,
}

impl NonRecoverablePolicy {
    pub fn build(shrincs_pk: &[u8; SHRINCS_PK_BYTES]) -> Self {
        let hot_script = make_shrincs_hot_script(shrincs_pk);
        let hot_leaf_hash = tapleaf_hash(SHRINCS_LEAF_VERSION, &hot_script);
        let delegate_leaf_hash = tapleaf_hash(DELEGATION_LEAF_VERSION, &[]);
        let root_del = tapbranch_hash(&hot_leaf_hash, &delegate_leaf_hash);
        Self {
            hot_script,
            hot_leaf_hash,
            delegate_leaf_hash,
            source_spk_depth0: p2mr_script_pubkey(&hot_leaf_hash),
            delegate_spk_depth1: p2mr_script_pubkey(&root_del),
        }
    }

    pub fn hot_source_witness(&self, shrincs_signature: Vec<u8>) -> Vec<Vec<u8>> {
        let cb = make_control_block(SHRINCS_LEAF_VERSION, &[]).expect("depth-0 cb");
        vec![shrincs_signature, self.hot_script.clone(), cb]
    }

    pub fn delegate_witness(&self) -> Vec<Vec<u8>> {
        let cb =
            make_control_block(DELEGATION_LEAF_VERSION, &[self.hot_leaf_hash]).expect("depth-1 cb");
        vec![Vec::new(), cb]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qpvm_sad::p2mr::serialized_witness_bytes;
    use qpvm_sad::sad::{check_delegations_backward, check_delegations_declarative, SpendInput};

    #[test]
    fn recoverable_policy_geometry_and_exact_overhead() {
        let pk = [0x42u8; SHRINCS_PK_BYTES];
        let rec0 = [0x11u8; 32];
        let rec1 = [0x22u8; 32];
        let p0 = RecoverableUtxoPolicy::build(0, pk, rec0, 144, &[]).unwrap();
        let p1 = RecoverableUtxoPolicy::build(1, pk, rec1, 144, &[]).unwrap();

        // Distinct per-UTXO recovery keys produce distinct roots, yet share identical HotLeaf.
        assert_eq!(p0.hot_leaf_hash, p1.hot_leaf_hash);
        assert_ne!(p0.recovery_leaf_hash, p1.recovery_leaf_hash);
        assert_ne!(p0.merkle_root, p1.merkle_root);

        // Exact witness sizes: 68 B recoverable delegate vs 36 B non-recoverable (+32 B overhead).
        let del_wit = p1.delegate_witness();
        assert_eq!(serialized_witness_bytes(&del_wit), 68);
        let base = NonRecoverablePolicy::build(&pk);
        assert_eq!(serialized_witness_bytes(&base.delegate_witness()), 36);

        // Script round-trips.
        assert_eq!(parse_shrincs_hot_script(&p0.hot_script), Some(pk));
        assert_eq!(parse_recovery_leaf_script(&p0.recovery_script), Some((144, rec0)));

        // SAD resolves across distinct UTXO roots when Input 0 spends HotLeaf.
        let hot_wit = p0.hot_source_witness(vec![0u8; 564]);
        let spend = [
            SpendInput {
                spent_script_pubkey: &p0.script_pubkey,
                witness: &hot_wit,
            },
            SpendInput {
                spent_script_pubkey: &p1.script_pubkey,
                witness: &del_wit,
            },
        ];
        assert!(check_delegations_backward(&spend, DELEGATION_LEAF_VERSION, None).is_ok());
        assert!(check_delegations_declarative(&spend, DELEGATION_LEAF_VERSION).is_ok());

        // Recovery leaf on Input 0 NEVER exports HotLeaf, so delegate Input 1 MUST fail.
        let rec_wit = p0.recovery_witness(vec![0u8; 17_088]);
        let bad_spend = [
            SpendInput {
                spent_script_pubkey: &p0.script_pubkey,
                witness: &rec_wit,
            },
            SpendInput {
                spent_script_pubkey: &p1.script_pubkey,
                witness: &del_wit,
            },
        ];
        assert!(check_delegations_backward(&bad_spend, DELEGATION_LEAF_VERSION, None).is_err());
    }
}
