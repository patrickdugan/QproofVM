//! Test-Only TradeLayer Collateral Consolidation Adapter (strictly isolated from production paths).
//!
//! Cross-references `patrickdugan/TradeLayer-Rust` Slots `0x01`..`0x05` (`src/zk_slot01.rs`,
//! `src/zk_slot02.rs`, `src/zk_slot05.rs`) while preserving EVERY settlement trust boundary:
//!
//! 1. **Bitcoin L1 / SAD Layer:** Supplies ONLY Bitcoin input authorization for consolidating `N`
//!    same-policy P2MR collateral UTXOs under one owner's SHRINCS signing policy.
//! 2. **TradeLayer / WHIR Layer:** Independently verifies the state-transition proof sidecar
//!    (`vk_hash`, `pinned_commitment_root`, `vault_id`, strict monotonic `nonce == vault.nonce + 1`,
//!    custody balance conservation, and replay/dedup `consumed_nullifiers`).
//! 3. **Zero Cross-Party Aggregation:** Explicitly rejects any multi-party `TapBranch(PartyA, PartyB)`
//!    attempt (which is an `ANYOF` disjunction, never `A ∧ B` multisig).
//!
//! A valid SAD Bitcoin tx paired with an invalid/tampered/replayed WHIR proof settles on L1
//! (moving BTC UTXOs) while **TradeLayer deterministically rejects with zero balance, nonce, or
//! `main_hash` mutation**.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use qpvm_sad::p2mr::{parse_p2mr_witness, Transaction};
use qpvm_sad::sha256::{sha256, tapbranch_hash, tapleaf_hash};

use crate::consensus_sim::{ConsensusError, ProposalConsensusSim, VerifiedTxReceipt};
use crate::policy::{DELEGATION_LEAF_VERSION, SHRINCS_LEAF_VERSION};

/// Compact TradeLayer `OP_RETURN` frame marker matching `TradeLayer-Rust` (`"tl"` + `0x28`, 79 B payload <= 80 B).
pub const TL_MARKER: [u8; 2] = *b"tl";
pub const TL_CONSOLIDATE_SETTLE_FRAME_BYTE: u8 = 0x28;
pub const TL_COMPACT_FRAME_LEN: usize = 79;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TradeLayerVault {
    pub vault_seq_id: u32,
    pub vault_id: [u8; 32],
    /// Single-party owner's P2MR `HotLeaf` hash authorized to consolidate collateral UTXOs.
    pub owner_hot_leaf: [u8; 32],
    pub property_id: u32,
    pub custody_balance_atoms: u64,
    pub collateral_sats: u64,
    pub nonce: u64,
    pub vk_hash: [u8; 32],
    pub pinned_commitment_root: [u8; 32],
}

/// Test-only WHIR state-transition sidecar envelope modeling Slot `0x01`..`0x05` transcript bindings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhirTransitionSidecar {
    pub magic: [u8; 4], // b"TLW1" or b"TLRC"
    pub vault_id: [u8; 32],
    pub vk_hash: [u8; 32],
    pub pinned_commitment_root: [u8; 32],
    pub nonce: u64,
    pub payout_recipient: String,
    pub payout_atoms: u64,
    pub consolidated_sats: u64,
    pub nullifier: [u8; 32],
    pub proof_bytes: Vec<u8>,
}

impl WhirTransitionSidecar {
    /// Deterministic test-only WHIR transcript commitment binding all public inputs + vk_hash + root.
    #[allow(clippy::too_many_arguments)]
    pub fn expected_proof_bytes(
        magic: [u8; 4],
        vault_id: &[u8; 32],
        vk_hash: &[u8; 32],
        pinned_commitment_root: &[u8; 32],
        nonce: u64,
        payout_recipient: &str,
        payout_atoms: u64,
        consolidated_sats: u64,
        nullifier: &[u8; 32],
    ) -> Vec<u8> {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(b"TL_WHIR_TEST_ADAPTER_V1\0");
        pre.extend_from_slice(&magic);
        pre.extend_from_slice(vault_id);
        pre.extend_from_slice(vk_hash);
        pre.extend_from_slice(pinned_commitment_root);
        pre.extend_from_slice(&nonce.to_be_bytes());
        pre.extend_from_slice(&(payout_recipient.len() as u32).to_be_bytes());
        pre.extend_from_slice(payout_recipient.as_bytes());
        pre.extend_from_slice(&payout_atoms.to_be_bytes());
        pre.extend_from_slice(&consolidated_sats.to_be_bytes());
        pre.extend_from_slice(nullifier);
        let mac = sha256(&pre);
        let mut proof = Vec::with_capacity(36);
        proof.extend_from_slice(&magic);
        proof.extend_from_slice(&mac);
        proof
    }

    pub fn build_valid(
        vault: &TradeLayerVault,
        nonce: u64,
        payout_recipient: impl Into<String>,
        payout_atoms: u64,
        consolidated_sats: u64,
        nullifier: [u8; 32],
    ) -> Self {
        let payout_recipient = payout_recipient.into();
        let magic = *b"TLW1";
        let proof_bytes = Self::expected_proof_bytes(
            magic,
            &vault.vault_id,
            &vault.vk_hash,
            &vault.pinned_commitment_root,
            nonce,
            &payout_recipient,
            payout_atoms,
            consolidated_sats,
            &nullifier,
        );
        Self {
            magic,
            vault_id: vault.vault_id,
            vk_hash: vault.vk_hash,
            pinned_commitment_root: vault.pinned_commitment_root,
            nonce,
            payout_recipient,
            payout_atoms,
            consolidated_sats,
            nullifier,
            proof_bytes,
        }
    }

    pub fn proof_hash(&self) -> [u8; 32] {
        sha256(&self.proof_bytes)
    }

    pub fn state_commitment(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(128);
        pre.extend_from_slice(b"TL_STATE_COMMIT_V1\0");
        pre.extend_from_slice(&self.vault_id);
        pre.extend_from_slice(&self.nonce.to_be_bytes());
        pre.extend_from_slice(self.payout_recipient.as_bytes());
        pre.push(0);
        pre.extend_from_slice(&self.payout_atoms.to_be_bytes());
        pre.extend_from_slice(&self.consolidated_sats.to_be_bytes());
        pre.extend_from_slice(&self.nullifier);
        sha256(&pre)
    }
}

/// Encode the compact 79-byte TradeLayer `OP_RETURN` scriptPubKey (`0x6a 0x4f <79 B>`).
pub fn encode_tradelayer_op_return(
    vault_seq_id: u32,
    nonce: u64,
    proof_hash: &[u8; 32],
    state_commitment: &[u8; 32],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(TL_COMPACT_FRAME_LEN);
    payload.extend_from_slice(&TL_MARKER);
    payload.push(TL_CONSOLIDATE_SETTLE_FRAME_BYTE);
    payload.extend_from_slice(&vault_seq_id.to_be_bytes());
    payload.extend_from_slice(&nonce.to_be_bytes());
    payload.extend_from_slice(proof_hash);
    payload.extend_from_slice(state_commitment);
    debug_assert_eq!(payload.len(), TL_COMPACT_FRAME_LEN);

    let mut spk = Vec::with_capacity(2 + payload.len());
    spk.push(0x6a); // OP_RETURN
    spk.push(payload.len() as u8); // OP_PUSHBYTES_79 (0x4f)
    spk.extend_from_slice(&payload);
    spk
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTlFrame {
    pub vault_seq_id: u32,
    pub nonce: u64,
    pub proof_hash: [u8; 32],
    pub state_commitment: [u8; 32],
}

pub fn parse_tradelayer_op_return(spk: &[u8]) -> Option<ParsedTlFrame> {
    if spk.len() != 2 + TL_COMPACT_FRAME_LEN || spk[0] != 0x6a || spk[1] != (TL_COMPACT_FRAME_LEN as u8) {
        return None;
    }
    let p = &spk[2..];
    if p[0..2] != TL_MARKER || p[2] != TL_CONSOLIDATE_SETTLE_FRAME_BYTE {
        return None;
    }
    let vault_seq_id = u32::from_be_bytes([p[3], p[4], p[5], p[6]]);
    let nonce = u64::from_be_bytes([p[7], p[8], p[9], p[10], p[11], p[12], p[13], p[14]]);
    let mut proof_hash = [0u8; 32];
    proof_hash.copy_from_slice(&p[15..47]);
    let mut state_commitment = [0u8; 32];
    state_commitment.copy_from_slice(&p[47..79]);
    Some(ParsedTlFrame {
        vault_seq_id,
        nonce,
        proof_hash,
        state_commitment,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TradeLayerReject {
    BitcoinL1ConsensusFailed(ConsensusError),
    MissingOpReturnFrame,
    UnknownVaultSeqId(u32),
    MissingWhirSidecar,
    CrossPartyAggregationForbidden,
    SourcePolicyMismatch,
    NonceMismatch { expected: u64, got: u64 },
    NullifierReplay([u8; 32]),
    VkHashMismatch,
    CommitmentRootMismatch,
    VaultIdMismatch,
    ProofHashMismatch,
    StateCommitmentMismatch,
    WhirTranscriptInvalid,
    InsufficientCustodyBalance { have: u64, need: u64 },
}

#[derive(Clone, Debug)]
pub struct ConsolidationOutcome {
    pub l1_receipt: VerifiedTxReceipt,
    pub vault_seq_id: u32,
    pub new_nonce: u64,
    pub consolidated_sats: u64,
    pub payout_recipient: String,
    pub payout_atoms: u64,
    pub remaining_custody_atoms: u64,
    pub main_hash_before: [u8; 32],
    pub main_hash_after: [u8; 32],
}

/// Test-only TradeLayer consensus state keeping Bitcoin SAD authorization strictly separate
/// from WHIR proof verification, nonce/replay protection, and custody accounting.
#[derive(Clone, Debug, Default)]
pub struct TestTradeLayerAdapter {
    pub vaults: BTreeMap<u32, TradeLayerVault>,
    pub balances: BTreeMap<(String, u32), u64>,
    pub consumed_nullifiers: BTreeSet<[u8; 32]>,
    pub main_hash: [u8; 32],
}

impl TestTradeLayerAdapter {
    pub fn new() -> Self {
        let mut s = Self::default();
        s.recompute_main_hash();
        s
    }

    pub fn register_vault(&mut self, vault: TradeLayerVault) {
        self.vaults.insert(vault.vault_seq_id, vault);
        self.recompute_main_hash();
    }

    pub fn balance_of(&self, addr: &str, prop_id: u32) -> u64 {
        *self.balances.get(&(addr.to_owned(), prop_id)).unwrap_or(&0)
    }

    pub fn recompute_main_hash(&mut self) {
        let mut pre = Vec::new();
        pre.extend_from_slice(b"TL_TEST_MAIN_HASH_V1\0");
        for v in self.vaults.values() {
            pre.extend_from_slice(&v.vault_seq_id.to_be_bytes());
            pre.extend_from_slice(&v.vault_id);
            pre.extend_from_slice(&v.custody_balance_atoms.to_be_bytes());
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
        for n in &self.consumed_nullifiers {
            pre.extend_from_slice(n);
        }
        self.main_hash = sha256(&pre);
    }

    /// Audit that a multi-party `TapBranch(PartyA, PartyB)` policy is NEVER treated as cross-party
    /// signature aggregation (`ANYOF != AND`).
    pub fn check_cross_party_disjunction_forbidden(
        party_a_leaf: &[u8; 32],
        party_b_leaf: &[u8; 32],
        delegate_target: &[u8; 32],
    ) -> Result<(), TradeLayerReject> {
        let anyof_branch = tapbranch_hash(party_a_leaf, party_b_leaf);
        if delegate_target == &anyof_branch {
            return Err(TradeLayerReject::CrossPartyAggregationForbidden);
        }
        Ok(())
    }

    /// Apply a collateral consolidation + WHIR settlement transaction.
    ///
    /// 1. First mines/validates `raw_tx` on `sim` (Bitcoin L1 P2MR + SAD + SHRINCS authorization).
    ///    If L1 fails, rejects immediately with zero TradeLayer state change.
    /// 2. Extracts the compact 79-byte TradeLayer `OP_RETURN` frame and checks `vin[0]` matches
    ///    the single-party `vault.owner_hot_leaf` (never accepting cross-party aggregation).
    /// 3. Independently validates the WHIR transition sidecar (nonce, nullifier dedup, `vk_hash`,
    ///    `pinned_commitment_root`, `proof_hash`, transcript integrity, custody balance).
    /// 4. Atomically mutates TradeLayer state ONLY if ALL checks pass; otherwise zero state drift!
    pub fn apply_collateral_consolidation(
        &mut self,
        sim: &mut ProposalConsensusSim,
        raw_tx: &[u8],
        sidecar: Option<&WhirTransitionSidecar>,
        forbidden_counterparty_leaf: Option<[u8; 32]>,
    ) -> Result<ConsolidationOutcome, TradeLayerReject> {
        let main_hash_before = self.main_hash;

        // Layer 1: Bitcoin L1 consensus validation (P2MR + BIP #2435 SAD + SHRINCS).
        let l1_receipt = sim
            .mine_raw_tx(raw_tx)
            .map_err(TradeLayerReject::BitcoinL1ConsensusFailed)?;

        let tx = Transaction::deserialize_bip141(raw_tx)
            .map_err(|e| TradeLayerReject::BitcoinL1ConsensusFailed(ConsensusError::WireParse(e)))?;

        // Extract TradeLayer OP_RETURN payload.
        let frame = tx
            .outputs
            .iter()
            .find_map(|o| parse_tradelayer_op_return(&o.script_pubkey))
            .ok_or(TradeLayerReject::MissingOpReturnFrame)?;

        let vault = self
            .vaults
            .get(&frame.vault_seq_id)
            .cloned()
            .ok_or(TradeLayerReject::UnknownVaultSeqId(frame.vault_seq_id))?;

        // Verify Input 0 spent the vault's single-party `owner_hot_leaf`, and no delegate targets
        // a forbidden cross-party `TapBranch(owner, counterparty)` disjunction.
        let parsed0 = parse_p2mr_witness(&tx.inputs[0].witness)
            .map_err(|_| TradeLayerReject::SourcePolicyMismatch)?;
        if parsed0.leaf_version != SHRINCS_LEAF_VERSION {
            return Err(TradeLayerReject::SourcePolicyMismatch);
        }
        let leaf0_hash = tapleaf_hash(parsed0.leaf_version, parsed0.leaf_program);
        if leaf0_hash != vault.owner_hot_leaf {
            return Err(TradeLayerReject::SourcePolicyMismatch);
        }
        if let Some(other_leaf) = forbidden_counterparty_leaf {
            for inp in tx.inputs.iter().skip(1) {
                if let Ok(p) = parse_p2mr_witness(&inp.witness) {
                    if p.leaf_version == DELEGATION_LEAF_VERSION {
                        if let Some(sib0) = p.siblings.first() {
                            Self::check_cross_party_disjunction_forbidden(
                                &vault.owner_hot_leaf,
                                &other_leaf,
                                sib0,
                            )?;
                        }
                    }
                }
            }
        }

        // Layer 2: Independent WHIR transition verification (SAD NEVER substitutes for WHIR!).
        let sc = sidecar.ok_or(TradeLayerReject::MissingWhirSidecar)?;
        if frame.nonce != vault.nonce + 1 || sc.nonce != frame.nonce {
            return Err(TradeLayerReject::NonceMismatch {
                expected: vault.nonce + 1,
                got: frame.nonce,
            });
        }
        if self.consumed_nullifiers.contains(&sc.nullifier) {
            return Err(TradeLayerReject::NullifierReplay(sc.nullifier));
        }
        if sc.vault_id != vault.vault_id {
            return Err(TradeLayerReject::VaultIdMismatch);
        }
        if sc.vk_hash != vault.vk_hash {
            return Err(TradeLayerReject::VkHashMismatch);
        }
        if sc.pinned_commitment_root != vault.pinned_commitment_root {
            return Err(TradeLayerReject::CommitmentRootMismatch);
        }
        if sc.proof_hash() != frame.proof_hash {
            return Err(TradeLayerReject::ProofHashMismatch);
        }
        if sc.state_commitment() != frame.state_commitment {
            return Err(TradeLayerReject::StateCommitmentMismatch);
        }
        let expected_proof = WhirTransitionSidecar::expected_proof_bytes(
            sc.magic,
            &sc.vault_id,
            &sc.vk_hash,
            &sc.pinned_commitment_root,
            sc.nonce,
            &sc.payout_recipient,
            sc.payout_atoms,
            sc.consolidated_sats,
            &sc.nullifier,
        );
        if sc.proof_bytes != expected_proof {
            return Err(TradeLayerReject::WhirTranscriptInvalid);
        }
        if sc.payout_atoms > vault.custody_balance_atoms {
            return Err(TradeLayerReject::InsufficientCustodyBalance {
                have: vault.custody_balance_atoms,
                need: sc.payout_atoms,
            });
        }

        // Atomic TradeLayer state transition (only after BOTH L1 SAD and L2 WHIR pass).
        let v_mut = self.vaults.get_mut(&frame.vault_seq_id).expect("vault exists");
        v_mut.nonce = frame.nonce;
        v_mut.custody_balance_atoms -= sc.payout_atoms;
        v_mut.collateral_sats = sc.consolidated_sats;
        let rem_custody = v_mut.custody_balance_atoms;
        let prop_id = v_mut.property_id;

        *self
            .balances
            .entry((sc.payout_recipient.clone(), prop_id))
            .or_insert(0) += sc.payout_atoms;
        self.consumed_nullifiers.insert(sc.nullifier);
        self.recompute_main_hash();

        Ok(ConsolidationOutcome {
            l1_receipt,
            vault_seq_id: frame.vault_seq_id,
            new_nonce: frame.nonce,
            consolidated_sats: sc.consolidated_sats,
            payout_recipient: sc.payout_recipient.clone(),
            payout_atoms: sc.payout_atoms,
            remaining_custody_atoms: rem_custody,
            main_hash_before,
            main_hash_after: self.main_hash,
        })
    }
}
