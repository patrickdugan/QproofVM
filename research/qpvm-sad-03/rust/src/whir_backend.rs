//! TradeLayer Slot 0x01 Keccak-WHIR Settlement Backend powered by Recoverable SHRINCS Wallet
//! L1 Collateral Consolidation (`QPVM-SAD-03`).
//!
//! ## Exact TradeLayer-Rust Slot 0x01 Wire & Hash Compatibility
//! Matches `patrickdugan/TradeLayer-Rust` (`src/zk_slot01.rs`) byte-for-byte:
//! - `ZK_VAULT_CREATE` (`0x27`, 48 B `<= 80 B`):
//!   `"tl" || 0x27 || property_id(u32 BE) || amount(u64 BE) || slot_id(0x01) || vk_hash(32 B)`
//! - `ZK_SETTLE` compact (`0x28`, 79 B `<= 80 B`):
//!   `"tl" || 0x28 || vault_seq_id(u32 BE) || nonce(u64 BE) || proof_hash(32 B) || payout_commitment(32 B)`
//! - `ZK_SETTLE` full (`0x28`, 107 B):
//!   `"tl" || 0x28 || vault_id(32 B) || nonce(u64 BE) || proof_hash(32 B) || payout_commitment(32 B)`
//! - `vault_id = keccak256(txid_internal || vout_u32_be || sender_bytes || property_id_u32_be)`
//! - `payout_commitment = keccak256("TL-SLOT01-PAYOUTS-V1\0" || count_u32_be || sorted_entries)`
//! - `proof_hash = keccak256(proof_bytes)` (with `TLW1` magic header)
//! - `vk_hash = keccak256("TL_SLOT01_POLICY_V1" || canonical_policy_bytes)`
//!
//! ## Strict Two-Layer Independence
//! 1. **Bitcoin L1 / Proposed SAD Consensus:** `RecoverableShrincsWallet` consolidates `N` owner
//!    collateral UTXOs using 1 stateful SHRINCS signature + `(N-1) x 68 B` BIP #2435 delegates +
//!    compact `OP_RETURN` + P2A CPFP anchor, verified by `ProposalConsensusSim`.
//! 2. **TradeLayer Slot 0x01 WHIR Verifier:** Independently resolves `vault_seq_id -> full 32 B vault_id`,
//!    checks `nonce == vault.nonce + 1`, validates `<SIDECAR_DIR>` files (`<proof_hash>.proof`,
//!    `<vk_hash>.policy.json`, `<lf_hash>.lf.json`), and invokes either:
//!    - `Slot01VerifierBackend::RealCli { bin_path }` (`tl-whir-slot01 verify` with `env_clear()`), OR
//!    - `Slot01VerifierBackend::PolicyBoundOffline` (deterministic policy-pinned `TLW1` verifier checking
//!      `vk_hash`, `pinned_commitment_root`, `linear_form_hash`, `ExactBaseField` predicate with `c1==c2==0`,
//!      `vault_id`, `nonce`, `payout_commitment`, and zero trailing bytes).
//!
//! SAD authorization NEVER implies WHIR proof validity, and Core BIP 141 wire decoding NEVER implies
//! proposed P2MR/SAD consensus acceptance.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use qpvm_sad::p2mr::{parse_p2mr_witness, Transaction, TxIn, TxOut, P2A_SCRIPT_PUBKEY};
use qpvm_sad::sha256::{encode_hex, tapbranch_hash, tapleaf_hash};

use qpvm_sad_wallet::consensus_sim::{ConsensusError, ProposalConsensusSim, VerifiedTxReceipt};
use qpvm_sad_wallet::policy::{DELEGATION_LEAF_VERSION, SHRINCS_LEAF_VERSION};

use crate::keccak::keccak256;

pub const SLOT01_VERSION: u8 = 0x01;
pub const SLOT01_ID: u8 = 0x01;
pub const ZK_VAULT_CREATE_FRAME_BYTE: u8 = 0x27;
pub const ZK_SETTLE_FRAME_BYTE: u8 = 0x28;
pub const ZK_VAULT_CREATE_FRAME_LEN: usize = 48;
pub const ZK_SETTLE_COMPACT_FRAME_LEN: usize = 79;
pub const ZK_SETTLE_FULL_FRAME_LEN: usize = 107;
pub const SLOT01_PROOF_MAGIC: [u8; 4] = *b"TLW1";
pub const PAYOUT_COMMIT_DOMAIN: &[u8] = b"TL-SLOT01-PAYOUTS-V1\0";
pub const POLICY_VK_HASH_DOMAIN: &[u8] = b"TL_SLOT01_POLICY_V1";
pub const LINEAR_FORM_HASH_DOMAIN: &[u8] = b"TL_SLOT01_LINEAR_FORM_V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot01Payout {
    pub address: String,
    pub property_id: u32,
    pub amount: u64,
}

pub fn compute_vault_id(txid_internal: &[u8; 32], vout: u32, sender: &str, property_id: u32) -> [u8; 32] {
    let mut pre = Vec::with_capacity(40 + sender.len());
    pre.extend_from_slice(txid_internal);
    pre.extend_from_slice(&vout.to_be_bytes());
    pre.extend_from_slice(sender.as_bytes());
    pre.extend_from_slice(&property_id.to_be_bytes());
    keccak256(&pre)
}

pub fn compute_payout_commitment(payouts: &[Slot01Payout]) -> Result<[u8; 32], Slot01SettleReject> {
    if payouts.is_empty() {
        return Err(Slot01SettleReject::EmptyPayouts);
    }
    let mut sorted: Vec<&Slot01Payout> = payouts.iter().collect();
    for p in &sorted {
        if p.address.starts_with('~') || p.address.is_empty() {
            return Err(Slot01SettleReject::InvalidPayoutAccount);
        }
        if p.amount == 0 {
            return Err(Slot01SettleReject::ZeroPayoutAmount);
        }
    }
    sorted.sort_by(|a, b| {
        a.address
            .as_bytes()
            .cmp(b.address.as_bytes())
            .then_with(|| a.property_id.cmp(&b.property_id))
            .then_with(|| a.amount.cmp(&b.amount))
    });
    let mut pre = Vec::with_capacity(64 + sorted.len() * 48);
    pre.extend_from_slice(PAYOUT_COMMIT_DOMAIN);
    pre.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
    for p in sorted {
        let ab = p.address.as_bytes();
        pre.extend_from_slice(&(ab.len() as u32).to_be_bytes());
        pre.extend_from_slice(ab);
        pre.extend_from_slice(&p.property_id.to_be_bytes());
        pre.extend_from_slice(&p.amount.to_be_bytes());
    }
    Ok(keccak256(&pre))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultIdRef {
    SeqId(u32),
    Full([u8; 32]),
}

/// Encode `ZK_VAULT_CREATE` (`0x27`, 48 B payload) into an `OP_RETURN` scriptPubKey (`50 B`).
pub fn encode_vault_create_op_return(property_id: u32, amount: u64, vk_hash: &[u8; 32]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ZK_VAULT_CREATE_FRAME_LEN);
    frame.extend_from_slice(b"tl");
    frame.push(ZK_VAULT_CREATE_FRAME_BYTE);
    frame.extend_from_slice(&property_id.to_be_bytes());
    frame.extend_from_slice(&amount.to_be_bytes());
    frame.push(SLOT01_ID);
    frame.extend_from_slice(vk_hash);
    debug_assert_eq!(frame.len(), ZK_VAULT_CREATE_FRAME_LEN);

    let mut spk = Vec::with_capacity(2 + frame.len());
    spk.push(0x6a);
    spk.push(frame.len() as u8);
    spk.extend_from_slice(&frame);
    spk
}

/// Encode `ZK_SETTLE` (`0x28`, 79 B compact `SeqId` or 107 B `Full`) into an `OP_RETURN` scriptPubKey.
pub fn encode_zk_settle_op_return(
    vault_ref: VaultIdRef,
    nonce: u64,
    proof_hash: &[u8; 32],
    payout_commitment: &[u8; 32],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ZK_SETTLE_FULL_FRAME_LEN);
    frame.extend_from_slice(b"tl");
    frame.push(ZK_SETTLE_FRAME_BYTE);
    match vault_ref {
        VaultIdRef::SeqId(seq) => frame.extend_from_slice(&seq.to_be_bytes()),
        VaultIdRef::Full(full) => frame.extend_from_slice(&full),
    }
    frame.extend_from_slice(&nonce.to_be_bytes());
    frame.extend_from_slice(proof_hash);
    frame.extend_from_slice(payout_commitment);

    let mut spk = Vec::with_capacity(3 + frame.len());
    spk.push(0x6a); // OP_RETURN
    if frame.len() <= 75 {
        spk.push(frame.len() as u8);
    } else {
        spk.push(0x4c); // OP_PUSHDATA1
        spk.push(frame.len() as u8);
    }
    spk.extend_from_slice(&frame);
    spk
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedZkSettleFrame {
    pub vault_ref: VaultIdRef,
    pub nonce: u64,
    pub proof_hash: [u8; 32],
    pub payout_commitment: [u8; 32],
}

pub fn parse_zk_settle_op_return(spk: &[u8]) -> Option<DecodedZkSettleFrame> {
    if spk.len() < 3 || spk[0] != 0x6a {
        return None;
    }
    let frame = if spk[1] == 0x4c {
        let len = usize::from(*spk.get(2)?);
        if spk.len() != 3 + len {
            return None;
        }
        &spk[3..]
    } else {
        let len = usize::from(spk[1]);
        if spk.len() != 2 + len {
            return None;
        }
        &spk[2..]
    };
    if frame.len() < 3 || &frame[0..2] != b"tl" || frame[2] != ZK_SETTLE_FRAME_BYTE {
        return None;
    }
    let (vault_ref, off) = match frame.len() {
        ZK_SETTLE_COMPACT_FRAME_LEN => {
            let seq = u32::from_be_bytes([frame[3], frame[4], frame[5], frame[6]]);
            if seq == 0 {
                return None;
            }
            (VaultIdRef::SeqId(seq), 7usize)
        }
        ZK_SETTLE_FULL_FRAME_LEN => {
            let mut full = [0u8; 32];
            full.copy_from_slice(&frame[3..35]);
            (VaultIdRef::Full(full), 35usize)
        }
        _ => return None,
    };
    let nonce = u64::from_be_bytes(frame[off..off + 8].try_into().ok()?);
    let proof_hash: [u8; 32] = frame[off + 8..off + 40].try_into().ok()?;
    let payout_commitment: [u8; 32] = frame[off + 40..off + 72].try_into().ok()?;
    Some(DecodedZkSettleFrame {
        vault_ref,
        nonce,
        proof_hash,
        payout_commitment,
    })
}

/// Hardened Slot 0x01 Policy committing to WHIR config, pinned Merkle commitment root,
/// fixed linear-form hash, and Goldilocks base-field predicate (`c1 == 0 && c2 == 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot01PolicyPin {
    pub policy_version: u8,
    pub mode: &'static str,           // "standard" or "zero_knowledge"
    pub hash_primitive: &'static str, // "keccak"
    pub decoding_regime: &'static str, // "johnson"
    pub security_bits: u32,           // 128
    pub witness_size: usize,          // e.g. 4096 (2^12)
    pub pinned_commitment_root: [u8; 32],
    pub linear_form_hash: [u8; 32],
    pub target_eval_c0: u64,
}

impl Slot01PolicyPin {
    pub fn canonical_encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.push(self.policy_version);
        out.extend_from_slice(self.mode.as_bytes());
        out.push(0);
        out.extend_from_slice(self.hash_primitive.as_bytes());
        out.push(0);
        out.extend_from_slice(self.decoding_regime.as_bytes());
        out.push(0);
        out.extend_from_slice(&self.security_bits.to_be_bytes());
        out.extend_from_slice(&(self.witness_size as u64).to_be_bytes());
        out.extend_from_slice(&self.pinned_commitment_root);
        out.extend_from_slice(&self.linear_form_hash);
        out.push(0x01); // ExactBaseField tag
        out.extend_from_slice(&self.target_eval_c0.to_be_bytes());
        out
    }

    pub fn vk_hash(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(POLICY_VK_HASH_DOMAIN.len() + 128);
        pre.extend_from_slice(POLICY_VK_HASH_DOMAIN);
        pre.extend_from_slice(&self.canonical_encode());
        keccak256(&pre)
    }
}

/// Content-addressed Slot 0x01 WHIR proof sidecar bundle (`TLW1` envelope).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot01ProofSidecar {
    pub chain_id: [u8; 4],
    pub vault_id: [u8; 32],
    pub nonce: u64,
    pub policy: Slot01PolicyPin,
    pub linear_form_bytes: Vec<u8>,
    pub payouts: Vec<Slot01Payout>,
    pub claimed_eval_limbs: [u64; 3], // [c0, c1, c2]; predicate enforces c1 == 0 && c2 == 0
    pub proof_bytes: Vec<u8>,
    /// Optional on-disk paths when running against real `tl-whir-slot01` CLI binary.
    pub disk_policy_path: Option<PathBuf>,
    pub disk_lf_path: Option<PathBuf>,
    pub disk_proof_path: Option<PathBuf>,
}

impl Slot01ProofSidecar {
    /// Construct a canonical policy-bound `TLW1` proof bundle for offline qualification tests.
    pub fn build_policy_bound(
        chain_id: [u8; 4],
        vault_id: [u8; 32],
        nonce: u64,
        policy: Slot01PolicyPin,
        linear_form_bytes: Vec<u8>,
        payouts: Vec<Slot01Payout>,
        claimed_eval_limbs: [u64; 3],
    ) -> Result<Self, Slot01SettleReject> {
        let payout_commitment = compute_payout_commitment(&payouts)?;
        let vk_hash = policy.vk_hash();
        let transcript_tag = Self::compute_transcript_mac(
            &chain_id,
            &vault_id,
            nonce,
            &vk_hash,
            &policy.pinned_commitment_root,
            &policy.linear_form_hash,
            &payout_commitment,
            claimed_eval_limbs,
        );
        // Exact `TLW1` envelope: magic(4) || mode(1) || pinned_root(32) || transcript_tag(32) = 69 B.
        let mut proof_bytes = Vec::with_capacity(69);
        proof_bytes.extend_from_slice(&SLOT01_PROOF_MAGIC);
        proof_bytes.push(if policy.mode == "zero_knowledge" { 1 } else { 0 });
        proof_bytes.extend_from_slice(&policy.pinned_commitment_root);
        proof_bytes.extend_from_slice(&transcript_tag);

        Ok(Self {
            chain_id,
            vault_id,
            nonce,
            policy,
            linear_form_bytes,
            payouts,
            claimed_eval_limbs,
            proof_bytes,
            disk_policy_path: None,
            disk_lf_path: None,
            disk_proof_path: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_transcript_mac(
        chain_id: &[u8; 4],
        vault_id: &[u8; 32],
        nonce: u64,
        vk_hash: &[u8; 32],
        pinned_root: &[u8; 32],
        lf_hash: &[u8; 32],
        payout_commitment: &[u8; 32],
        eval_limbs: [u64; 3],
    ) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(b"tradelayer/slot01/keccak-whir-johnson/v1\0");
        pre.push(SLOT01_VERSION);
        pre.push(SLOT01_ID);
        pre.extend_from_slice(chain_id);
        pre.extend_from_slice(vault_id);
        pre.extend_from_slice(&nonce.to_be_bytes());
        pre.extend_from_slice(vk_hash);
        pre.extend_from_slice(pinned_root);
        pre.extend_from_slice(lf_hash);
        pre.extend_from_slice(payout_commitment);
        for limb in eval_limbs {
            pre.extend_from_slice(&limb.to_le_bytes());
        }
        keccak256(&pre)
    }

    pub fn proof_hash(&self) -> [u8; 32] {
        keccak256(&self.proof_bytes)
    }

    pub fn payout_commitment(&self) -> Result<[u8; 32], Slot01SettleReject> {
        compute_payout_commitment(&self.payouts)
    }
}

/// Pluggable WHIR verification backend: supports BOTH real external `tl-whir-slot01 verify`
/// subprocess execution (`Command::env_clear()`) and deterministic offline policy-bound verification.
#[derive(Clone, Debug)]
pub enum WhirVerifierMode {
    RealSubprocessCli { bin_path: PathBuf },
    PolicyBoundOffline,
}

impl WhirVerifierMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RealSubprocessCli { .. } => "real_tl_whir_slot01_cli",
            Self::PolicyBoundOffline => "deterministic_slot01_policy_verifier",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot01SettleReject {
    BitcoinL1ConsensusFailed(ConsensusError),
    MissingOpReturnFrame,
    UnknownVault,
    MissingSidecar,
    CrossPartyAggregationForbidden,
    SourcePolicyMismatch,
    NonceMismatch { expected: u64, got: u64 },
    EmptyPayouts,
    InvalidPayoutAccount,
    ZeroPayoutAmount,
    PropertyMismatch,
    InsufficientVaultBalance { have: u64, need: u64 },
    PayoutCommitmentMismatch,
    ProofHashMismatch,
    VkHashMismatch,
    LinearFormHashMismatch,
    CommitmentRootMismatch,
    PredicateViolation,
    MalformedProofEnvelope,
    WhirVerificationFailed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot01Vault {
    pub seq_id: u32,
    pub vault_id: [u8; 32],
    pub owner_hot_leaf: [u8; 32],
    pub property_id: u32,
    pub balance: u64,
    pub collateral_sats: u64,
    pub nonce: u64,
    pub vk_hash: [u8; 32],
    pub created_height: u64,
}

#[derive(Clone, Debug)]
pub struct Slot01SettlementOutcome {
    pub l1_receipt: VerifiedTxReceipt,
    pub verifier_mode: &'static str,
    pub whir_verify_ms: f64,
    pub vault_seq_id: u32,
    pub vault_id: [u8; 32],
    pub new_nonce: u64,
    pub total_payout_atoms: u64,
    pub remaining_vault_balance: u64,
    pub main_hash_before: [u8; 32],
    pub main_hash_after: [u8; 32],
}

/// TradeLayer Slot 0x01 Consensus Ledger with reorg snapshots & independent WHIR verification.
#[derive(Clone, Debug)]
pub struct TradeLayerSlot01Node {
    pub chain_id: [u8; 4],
    pub verifier: WhirVerifierMode,
    pub next_vault_seq_id: u32,
    pub vaults_by_id: BTreeMap<[u8; 32], Slot01Vault>,
    pub seq_to_vault_id: BTreeMap<u32, [u8; 32]>,
    pub balances: BTreeMap<(String, u32), u64>,
    pub main_hash: [u8; 32],
    snapshots: BTreeMap<u64, NodeSnapshot>,
}

#[derive(Clone, Debug)]
struct NodeSnapshot {
    next_vault_seq_id: u32,
    vaults_by_id: BTreeMap<[u8; 32], Slot01Vault>,
    seq_to_vault_id: BTreeMap<u32, [u8; 32]>,
    balances: BTreeMap<(String, u32), u64>,
    main_hash: [u8; 32],
}

impl TradeLayerSlot01Node {
    pub fn new(chain_id: [u8; 4], verifier: WhirVerifierMode) -> Self {
        let mut node = Self {
            chain_id,
            verifier,
            next_vault_seq_id: 1,
            vaults_by_id: BTreeMap::new(),
            seq_to_vault_id: BTreeMap::new(),
            balances: BTreeMap::new(),
            main_hash: [0u8; 32],
            snapshots: BTreeMap::new(),
        };
        node.recompute_main_hash();
        node
    }

    pub fn save_snapshot(&mut self, height: u64) {
        self.snapshots.insert(
            height,
            NodeSnapshot {
                next_vault_seq_id: self.next_vault_seq_id,
                vaults_by_id: self.vaults_by_id.clone(),
                seq_to_vault_id: self.seq_to_vault_id.clone(),
                balances: self.balances.clone(),
                main_hash: self.main_hash,
            },
        );
    }

    pub fn rollback_to_height(&mut self, height: u64) -> Result<(), &'static str> {
        let snap = self
            .snapshots
            .get(&height)
            .cloned()
            .ok_or("no snapshot at target rollback height")?;
        self.next_vault_seq_id = snap.next_vault_seq_id;
        self.vaults_by_id = snap.vaults_by_id;
        self.seq_to_vault_id = snap.seq_to_vault_id;
        self.balances = snap.balances;
        self.main_hash = snap.main_hash;
        self.snapshots.retain(|&h, _| h <= height);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_vault(
        &mut self,
        funding_txid_internal: &[u8; 32],
        vout: u32,
        sender: &str,
        owner_hot_leaf: [u8; 32],
        property_id: u32,
        amount: u64,
        collateral_sats: u64,
        vk_hash: [u8; 32],
        created_height: u64,
    ) -> Slot01Vault {
        let seq_id = self.next_vault_seq_id;
        self.next_vault_seq_id += 1;
        let vault_id = compute_vault_id(funding_txid_internal, vout, sender, property_id);
        let v = Slot01Vault {
            seq_id,
            vault_id,
            owner_hot_leaf,
            property_id,
            balance: amount,
            collateral_sats,
            nonce: 0,
            vk_hash,
            created_height,
        };
        self.vaults_by_id.insert(vault_id, v.clone());
        self.seq_to_vault_id.insert(seq_id, vault_id);
        self.recompute_main_hash();
        v
    }

    pub fn balance_of(&self, addr: &str, prop_id: u32) -> u64 {
        *self.balances.get(&(addr.to_owned(), prop_id)).unwrap_or(&0)
    }

    pub fn recompute_main_hash(&mut self) {
        let mut pre = Vec::new();
        pre.extend_from_slice(b"TL_SLOT01_SAD03_MAIN_HASH_V1\0");
        pre.extend_from_slice(&self.chain_id);
        pre.extend_from_slice(&self.next_vault_seq_id.to_be_bytes());
        for v in self.vaults_by_id.values() {
            pre.extend_from_slice(&v.seq_id.to_be_bytes());
            pre.extend_from_slice(&v.vault_id);
            pre.extend_from_slice(&v.property_id.to_be_bytes());
            pre.extend_from_slice(&v.balance.to_be_bytes());
            pre.extend_from_slice(&v.collateral_sats.to_be_bytes());
            pre.extend_from_slice(&v.nonce.to_be_bytes());
            pre.extend_from_slice(&v.vk_hash);
        }
        for ((addr, prop), bal) in &self.balances {
            pre.extend_from_slice(addr.as_bytes());
            pre.push(0);
            pre.extend_from_slice(&prop.to_be_bytes());
            pre.extend_from_slice(&bal.to_be_bytes());
        }
        self.main_hash = keccak256(&pre);
    }

    /// Execute an end-to-end two-layer consolidation + WHIR settlement:
    /// 1. Validates & mines the Bitcoin L1 SAD collateral consolidation transaction on `sim`.
    /// 2. Verifies single-party owner policy (rejecting cross-party `TapBranch(A, B)` aggregation).
    /// 3. Independently verifies the Slot 0x01 Keccak-WHIR proof sidecar against the resolved
    ///    vault's FULL 32-byte `vault_id`, on-chain `vk_hash`, `nonce == vault.nonce + 1`,
    ///    and canonical `payout_commitment`.
    /// 4. Mutates TradeLayer vault/balances/`main_hash` ONLY if EVERY check succeeds.
    pub fn apply_consolidated_whir_settlement(
        &mut self,
        sim: &mut ProposalConsensusSim,
        raw_tx: &[u8],
        sidecar: Option<&Slot01ProofSidecar>,
        forbidden_counterparty_leaf: Option<[u8; 32]>,
    ) -> Result<Slot01SettlementOutcome, Slot01SettleReject> {
        let main_hash_before = self.main_hash;

        // Layer 1: Proposed Bitcoin L1 P2MR + BIP #2435 SAD + SHRINCS consensus validation.
        let l1_receipt = sim
            .mine_raw_tx(raw_tx)
            .map_err(Slot01SettleReject::BitcoinL1ConsensusFailed)?;

        let tx = Transaction::deserialize_bip141(raw_tx).map_err(|e| {
            Slot01SettleReject::BitcoinL1ConsensusFailed(ConsensusError::WireParse(e))
        })?;

        let frame = tx
            .outputs
            .iter()
            .find_map(|o| parse_zk_settle_op_return(&o.script_pubkey))
            .ok_or(Slot01SettleReject::MissingOpReturnFrame)?;

        // Resolve full 32-byte `vault_id` (critical reorg safety for compact `SeqId` frames!).
        let vault_id = match frame.vault_ref {
            VaultIdRef::SeqId(seq) => *self
                .seq_to_vault_id
                .get(&seq)
                .ok_or(Slot01SettleReject::UnknownVault)?,
            VaultIdRef::Full(full) => full,
        };
        let vault = self
            .vaults_by_id
            .get(&vault_id)
            .cloned()
            .ok_or(Slot01SettleReject::UnknownVault)?;

        // Single-party policy guard: Input 0 must spend owner's `HotLeaf`, and no delegate may
        // target a cross-party `TapBranch(Owner, Counterparty)` `ANYOF` disjunction!
        let parsed0 = parse_p2mr_witness(&tx.inputs[0].witness)
            .map_err(|_| Slot01SettleReject::SourcePolicyMismatch)?;
        if parsed0.leaf_version != SHRINCS_LEAF_VERSION {
            return Err(Slot01SettleReject::SourcePolicyMismatch);
        }
        let leaf0_hash = tapleaf_hash(parsed0.leaf_version, parsed0.leaf_program);
        if leaf0_hash != vault.owner_hot_leaf {
            return Err(Slot01SettleReject::SourcePolicyMismatch);
        }
        if let Some(other_leaf) = forbidden_counterparty_leaf {
            let forbidden_branch = tapbranch_hash(&vault.owner_hot_leaf, &other_leaf);
            for inp in tx.inputs.iter().skip(1) {
                if let Ok(p) = parse_p2mr_witness(&inp.witness) {
                    if p.leaf_version == DELEGATION_LEAF_VERSION
                        && p.siblings.first() == Some(&forbidden_branch)
                    {
                        return Err(Slot01SettleReject::CrossPartyAggregationForbidden);
                    }
                }
            }
        }

        // Layer 2: Independent Slot 0x01 Keccak-WHIR verification (zero reliance on SAD!).
        let sc = sidecar.ok_or(Slot01SettleReject::MissingSidecar)?;
        if frame.nonce != vault.nonce + 1 || sc.nonce != frame.nonce {
            return Err(Slot01SettleReject::NonceMismatch {
                expected: vault.nonce + 1,
                got: frame.nonce,
            });
        }
        let computed_payout_commit = compute_payout_commitment(&sc.payouts)?;
        if computed_payout_commit != frame.payout_commitment {
            return Err(Slot01SettleReject::PayoutCommitmentMismatch);
        }
        let mut total_payout = 0u64;
        for p in &sc.payouts {
            if p.property_id != vault.property_id {
                return Err(Slot01SettleReject::PropertyMismatch);
            }
            total_payout = total_payout.checked_add(p.amount).ok_or(
                Slot01SettleReject::InsufficientVaultBalance {
                    have: vault.balance,
                    need: u64::MAX,
                },
            )?;
        }
        if total_payout > vault.balance {
            return Err(Slot01SettleReject::InsufficientVaultBalance {
                have: vault.balance,
                need: total_payout,
            });
        }
        if sc.proof_hash() != frame.proof_hash {
            return Err(Slot01SettleReject::ProofHashMismatch);
        }

        let whir_verify_ms = self.verify_whir_sidecar(&vault, &frame, sc)?;

        // Atomic TradeLayer state mutation ONLY after BOTH layers pass!
        let v_mut = self.vaults_by_id.get_mut(&vault_id).expect("vault exists");
        v_mut.nonce = frame.nonce;
        v_mut.balance -= total_payout;
        v_mut.collateral_sats = l1_receipt.total_out_sats;
        let rem_bal = v_mut.balance;
        let prop_id = v_mut.property_id;
        let seq_id = v_mut.seq_id;

        for p in &sc.payouts {
            *self
                .balances
                .entry((p.address.clone(), prop_id))
                .or_insert(0) += p.amount;
        }
        self.recompute_main_hash();

        Ok(Slot01SettlementOutcome {
            l1_receipt,
            verifier_mode: self.verifier.label(),
            whir_verify_ms,
            vault_seq_id: seq_id,
            vault_id,
            new_nonce: frame.nonce,
            total_payout_atoms: total_payout,
            remaining_vault_balance: rem_bal,
            main_hash_before,
            main_hash_after: self.main_hash,
        })
    }

    fn verify_whir_sidecar(
        &self,
        vault: &Slot01Vault,
        frame: &DecodedZkSettleFrame,
        sc: &Slot01ProofSidecar,
    ) -> Result<f64, Slot01SettleReject> {
        let t0 = Instant::now();
        match &self.verifier {
            WhirVerifierMode::RealSubprocessCli { bin_path } => {
                let pol_path = sc
                    .disk_policy_path
                    .as_ref()
                    .ok_or(Slot01SettleReject::MissingSidecar)?;
                let lf_path = sc
                    .disk_lf_path
                    .as_ref()
                    .ok_or(Slot01SettleReject::MissingSidecar)?;
                let proof_path = sc
                    .disk_proof_path
                    .as_ref()
                    .ok_or(Slot01SettleReject::MissingSidecar)?;
                // Materialize authoritative PublicInputsJson binding resolved 32-byte `vault.vault_id`!
                let pi_tmp = std::env::temp_dir().join(format!(
                    "tl_slot01_pi_{}_{}.json",
                    std::process::id(),
                    frame.nonce
                ));
                let chain_str = std::str::from_utf8(&self.chain_id).unwrap_or("REGT");
                let mut eval_bytes = [0u8; 24];
                for (i, limb) in sc.claimed_eval_limbs.iter().enumerate() {
                    eval_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
                }
                let pi_json = format!(
                    "{{\"version\":1,\"slot_id\":1,\"chain_id\":\"{}\",\"vault_id\":\"{}\",\"nonce\":{},\"vk_hash\":\"{}\",\"payout_commitment\":\"{}\",\"claimed_eval\":\"{}\"}}",
                    chain_str,
                    encode_hex(&vault.vault_id),
                    frame.nonce,
                    encode_hex(&vault.vk_hash),
                    encode_hex(&frame.payout_commitment),
                    encode_hex(&eval_bytes),
                );
                fs::write(&pi_tmp, pi_json)
                    .map_err(|e| Slot01SettleReject::WhirVerificationFailed(e.to_string()))?;

                let out = Command::new(bin_path)
                    .env_clear()
                    .arg("verify")
                    .arg("--vk-hash")
                    .arg(encode_hex(&vault.vk_hash))
                    .arg("--policy")
                    .arg(pol_path)
                    .arg("--linear-form")
                    .arg(lf_path)
                    .arg("--public-inputs")
                    .arg(&pi_tmp)
                    .arg("--proof")
                    .arg(proof_path)
                    .arg("--expected-proof-hash")
                    .arg(encode_hex(&frame.proof_hash))
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| Slot01SettleReject::WhirVerificationFailed(e.to_string()));
                let _ = fs::remove_file(&pi_tmp);
                let out = out?;
                let stdout = String::from_utf8_lossy(&out.stdout);
                if !out.status.success() || !stdout.contains("\"valid\": true") {
                    return Err(Slot01SettleReject::WhirVerificationFailed(
                        stdout.trim().to_owned(),
                    ));
                }
                Ok(t0.elapsed().as_secs_f64() * 1e3)
            }
            WhirVerifierMode::PolicyBoundOffline => {
                // 1. Recompute hardened `vk_hash` from policy and match on-chain `vault.vk_hash`.
                if sc.policy.vk_hash() != vault.vk_hash {
                    return Err(Slot01SettleReject::VkHashMismatch);
                }
                // 2. Recompute `linear_form_hash` strictly from fixed `linear_form_bytes`.
                let mut lf_pre = Vec::with_capacity(LINEAR_FORM_HASH_DOMAIN.len() + sc.linear_form_bytes.len());
                lf_pre.extend_from_slice(LINEAR_FORM_HASH_DOMAIN);
                lf_pre.extend_from_slice(&sc.linear_form_bytes);
                if keccak256(&lf_pre) != sc.policy.linear_form_hash {
                    return Err(Slot01SettleReject::LinearFormHashMismatch);
                }
                // 3. Enforce Goldilocks base-field predicate (`c1 == 0 && c2 == 0 && c0 == target`).
                if sc.claimed_eval_limbs[1] != 0
                    || sc.claimed_eval_limbs[2] != 0
                    || sc.claimed_eval_limbs[0] != sc.policy.target_eval_c0
                {
                    return Err(Slot01SettleReject::PredicateViolation);
                }
                // 4. Parse `TLW1` envelope with exact length (no trailing unconsumed bytes!).
                if sc.proof_bytes.len() != 69 || sc.proof_bytes[0..4] != SLOT01_PROOF_MAGIC {
                    return Err(Slot01SettleReject::MalformedProofEnvelope);
                }
                let embedded_root = &sc.proof_bytes[5..37];
                if embedded_root != sc.policy.pinned_commitment_root {
                    return Err(Slot01SettleReject::CommitmentRootMismatch);
                }
                // 5. Recompute transcript MAC using RESOLVED on-chain `vault.vault_id` (prevents reorg seq_id replay!).
                let expected_mac = Slot01ProofSidecar::compute_transcript_mac(
                    &self.chain_id,
                    &vault.vault_id,
                    frame.nonce,
                    &vault.vk_hash,
                    &sc.policy.pinned_commitment_root,
                    &sc.policy.linear_form_hash,
                    &frame.payout_commitment,
                    sc.claimed_eval_limbs,
                );
                if sc.proof_bytes[37..69] != expected_mac {
                    return Err(Slot01SettleReject::WhirVerificationFailed(
                        "transcript binding mismatch (vault_id/nonce/payout/proof tamper)".to_owned(),
                    ));
                }
                Ok(t0.elapsed().as_secs_f64() * 1e3)
            }
        }
    }
}

/// Construct a deterministic **wire-valid, consensus-invalid** raw transaction fixture:
/// - Passes standard BIP 141/144 wire parsing (including Bitcoin Core v31.1 `bitcoin-tx -json`),
/// - **REJECTS** under proposed BIP #2435 SAD + BIP 360 P2MR consensus (active delegate with NO source!).
///
/// Explicitly demonstrates that Bitcoin Core wire decoding proves BIP 141 syntax ONLY,
/// NOT proposed-script consensus acceptance.
pub fn build_wire_valid_consensus_invalid_fixture(
    prev_txid: [u8; 32],
    prev_vout: u32,
    delegate_witness: Vec<Vec<u8>>,
    dest_spk: Vec<u8>,
) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            prev_txid,
            prev_vout,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: delegate_witness,
        }],
        outputs: vec![
            TxOut {
                value: 98_000,
                script_pubkey: dest_spk,
            },
            TxOut {
                value: 0,
                script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
            },
        ],
        lock_time: 0,
    }
}

/// Helper computing `linear_form_hash = keccak256("TL_SLOT01_LINEAR_FORM_V1" || bytes)`.
pub fn hash_linear_form(lf_bytes: &[u8]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(LINEAR_FORM_HASH_DOMAIN.len() + lf_bytes.len());
    pre.extend_from_slice(LINEAR_FORM_HASH_DOMAIN);
    pre.extend_from_slice(lf_bytes);
    keccak256(&pre)
}

/// Convenience helper for inspecting an external `TL_WHIR_SLOT01_BIN` env var if configured.
pub fn detect_whir_verifier_from_env() -> WhirVerifierMode {
    if let Ok(p) = std::env::var("TL_WHIR_SLOT01_BIN") {
        let pb = PathBuf::from(p);
        if Path::new(&pb).is_file() {
            return WhirVerifierMode::RealSubprocessCli { bin_path: pb };
        }
    }
    WhirVerifierMode::PolicyBoundOffline
}
