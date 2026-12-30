//! Independent Rust resolver for Jeremy Rubin's BIP draft #2435
//! ("Scoped Authorization Delegation for P2MR", commit 880dfabfb7a50ed905bbbdebfbd82330d74f616e).
//!
//! Implements BOTH:
//! 1. The single-pass O(D + 1) backward pending-target scan (`check_delegations_backward`), and
//! 2. The independent declarative specification (`check_delegations_declarative`),
//!
//! plus batch sighash-coverage auditing and early-rejection key-cap telemetry.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use crate::p2mr::{
    compute_selected_path, is_native_p2mr, p2mr_root_from_spk, parse_p2mr_witness, P2mrParseError,
    SIGHASH_ALL, SIGHASH_DEFAULT, SIGHASH_NONE, SIGHASH_SINGLE,
};
use crate::sha256::{tapbranch_hash, tapleaf_hash};

/// Test-only delegation leaf version used in BIP draft #2435 reference vectors.
/// Consensus leaf version assignment and activation remain open.
pub const TEST_DELEGATION_LEAF_VERSION: u8 = 0xea;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SadError {
    P2mrParse(usize, P2mrParseError),
    ActiveDelegationWitnessShape(usize),
    SiblingRequiresPositiveDepth(usize),
    SelectorExceedsDepth {
        input_index: usize,
        selector: u8,
        depth: usize,
    },
    RootMismatch(usize),
    UnsatisfiedTargets(Vec<[u8; 32]>),
    PendingKeyCapExceeded {
        pending_keys: usize,
        cap: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorKind {
    /// Non-delegation P2MR leaf version (e.g., 0xc0 tapscript, PQ leaf version).
    NonDelegationLeaf { leaf_version: u8 },
    /// `V_DELEGATION` with reserved selector `0x81..=0xfe` (succeeds unconditionally under current rules).
    ReservedSelector { selector: u8 },
    /// Active delegation: empty program or `0x00 || salt` -> requests immediate sibling `siblings[0]`.
    Sibling { empty_shorthand: bool },
    /// Active delegation: `0x01..=0x80` -> requests ancestor `path[b]`.
    Ancestor { levels: u8 },
    /// Active delegation: `0xff || salt` -> requests outermost root `path[depth]`.
    Root,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputAuthProfile {
    pub input_index: usize,
    pub is_p2mr: bool,
    pub depth: usize,
    pub selector_kind: Option<SelectorKind>,
    pub first_export_index: Option<usize>,
    pub exports: Vec<[u8; 32]>,
    pub target: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanTelemetry {
    pub p2mr_inputs: usize,
    pub active_delegations: usize,
    pub reserved_selector_inputs: usize,
    pub non_delegation_p2mr_inputs: usize,
    pub set_operations: usize,
    pub max_pending_keys: usize,
    pub has_depth_zero_root_request: bool,
}

/// Pair of `(spent_script_pubkey, witness)` matching the BIP draft interface.
pub struct SpendInput<'a> {
    pub spent_script_pubkey: &'a [u8],
    pub witness: &'a [Vec<u8>],
}

/// Compute BIP #2435 pending-key early-rejection cap for transaction weight `tx_weight_wu`:
/// `floor(129 * W / (129 * c + 4266))` where `c = 170` if depth-zero `0xff` exists, else `200`.
pub fn bip2435_pending_key_cap(tx_weight_wu: usize, has_depth_zero_ff: bool) -> usize {
    let c: usize = if has_depth_zero_ff { 170 } else { 200 };
    (129 * tx_weight_wu) / (129 * c + 4266)
}

/// Single-pass backward pending-target scan matching BIP draft #2435 (`delegation.py`) exactly.
pub fn check_delegations_backward(
    inputs: &[SpendInput<'_>],
    delegation_version: u8,
    optional_weight_cap_wu: Option<usize>,
) -> Result<ScanTelemetry, SadError> {
    let mut unsatisfied: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut telemetry = ScanTelemetry::default();

    for (idx, inp) in inputs.iter().enumerate().rev() {
        let Some(expected_root) = p2mr_root_from_spk(inp.spent_script_pubkey) else {
            continue;
        };
        telemetry.p2mr_inputs += 1;
        let parsed = parse_p2mr_witness(inp.witness).map_err(|e| SadError::P2mrParse(idx, e))?;
        let depth = parsed.siblings.len();
        let mut path_hash = tapleaf_hash(parsed.leaf_version, parsed.leaf_program);
        let selector = parsed.leaf_program.first().copied().unwrap_or(0x00);

        let mut sib_idx = 0usize;
        let target_hash: Option<[u8; 32]>;

        if parsed.leaf_version != delegation_version || (0x81..=0xfe).contains(&selector) {
            if parsed.leaf_version == delegation_version {
                telemetry.reserved_selector_inputs += 1;
            } else {
                telemetry.non_delegation_p2mr_inputs += 1;
            }
            target_hash = None;
            if !unsatisfied.is_empty() {
                telemetry.set_operations += 1;
                unsatisfied.remove(&path_hash);
            }
        } else if parsed.has_annex || inp.witness.len() != 2 {
            return Err(SadError::ActiveDelegationWitnessShape(idx));
        } else if selector == 0x00 {
            if depth == 0 {
                return Err(SadError::SiblingRequiresPositiveDepth(idx));
            }
            telemetry.active_delegations += 1;
            target_hash = Some(parsed.siblings[0]);
        } else {
            let levels_to_target = if selector == 0xff {
                if depth == 0 {
                    telemetry.has_depth_zero_root_request = true;
                }
                depth
            } else {
                selector as usize
            };
            if levels_to_target > depth {
                return Err(SadError::SelectorExceedsDepth {
                    input_index: idx,
                    selector,
                    depth,
                });
            }
            telemetry.active_delegations += 1;
            for _ in 0..levels_to_target {
                path_hash = tapbranch_hash(&path_hash, &parsed.siblings[sib_idx]);
                sib_idx += 1;
            }
            target_hash = Some(path_hash);
        }

        while sib_idx < depth {
            path_hash = tapbranch_hash(&path_hash, &parsed.siblings[sib_idx]);
            sib_idx += 1;
            if !unsatisfied.is_empty() {
                telemetry.set_operations += 1;
                unsatisfied.remove(&path_hash);
            }
        }

        // Root mismatch invalidates the entire scan (including provisional removals).
        if path_hash != expected_root {
            return Err(SadError::RootMismatch(idx));
        }

        // Add request strictly AFTER clearing exports so an input can never satisfy itself.
        if let Some(target) = target_hash {
            telemetry.set_operations += 1;
            unsatisfied.insert(target);
            if unsatisfied.len() > telemetry.max_pending_keys {
                telemetry.max_pending_keys = unsatisfied.len();
            }
            if let Some(w_wu) = optional_weight_cap_wu {
                let cap = bip2435_pending_key_cap(w_wu, telemetry.has_depth_zero_root_request);
                if unsatisfied.len() > cap {
                    return Err(SadError::PendingKeyCapExceeded {
                        pending_keys: unsatisfied.len(),
                        cap,
                    });
                }
            }
        }
    }

    if !unsatisfied.is_empty() {
        return Err(SadError::UnsatisfiedTargets(
            unsatisfied.into_iter().collect(),
        ));
    }

    Ok(telemetry)
}

/// Inspect a single input's authenticated path, selector classification, export scope, and target.
pub fn analyze_input(
    idx: usize,
    inp: &SpendInput<'_>,
    delegation_version: u8,
) -> Result<InputAuthProfile, SadError> {
    if !is_native_p2mr(inp.spent_script_pubkey) {
        return Ok(InputAuthProfile {
            input_index: idx,
            is_p2mr: false,
            depth: 0,
            selector_kind: None,
            first_export_index: None,
            exports: Vec::new(),
            target: None,
        });
    }
    let expected_root = p2mr_root_from_spk(inp.spent_script_pubkey).unwrap();
    let parsed = parse_p2mr_witness(inp.witness).map_err(|e| SadError::P2mrParse(idx, e))?;
    let depth = parsed.siblings.len();
    let path = compute_selected_path(parsed.leaf_version, parsed.leaf_program, &parsed.siblings);
    if path[depth] != expected_root {
        return Err(SadError::RootMismatch(idx));
    }

    let selector = parsed.leaf_program.first().copied().unwrap_or(0x00);
    let (selector_kind, first_export_index, target) =
        if parsed.leaf_version != delegation_version {
            (
                SelectorKind::NonDelegationLeaf {
                    leaf_version: parsed.leaf_version,
                },
                0usize,
                None,
            )
        } else if (0x81..=0xfe).contains(&selector) {
            (SelectorKind::ReservedSelector { selector }, 0usize, None)
        } else {
            if parsed.has_annex || inp.witness.len() != 2 {
                return Err(SadError::ActiveDelegationWitnessShape(idx));
            }
            if selector == 0x00 {
                if depth == 0 {
                    return Err(SadError::SiblingRequiresPositiveDepth(idx));
                }
                (
                    SelectorKind::Sibling {
                        empty_shorthand: parsed.leaf_program.is_empty(),
                    },
                    1usize,
                    Some(parsed.siblings[0]),
                )
            } else if selector == 0xff {
                (SelectorKind::Root, depth, Some(path[depth]))
            } else {
                let b = selector as usize;
                if b > depth {
                    return Err(SadError::SelectorExceedsDepth {
                        input_index: idx,
                        selector,
                        depth,
                    });
                }
                (SelectorKind::Ancestor { levels: selector }, b, Some(path[b]))
            }
        };

    let exports = path[first_export_index..=depth].to_vec();
    Ok(InputAuthProfile {
        input_index: idx,
        is_p2mr: true,
        depth,
        selector_kind: Some(selector_kind),
        first_export_index: Some(first_export_index),
        exports,
        target,
    })
}

/// Independent declarative BIP #2435 specification:
/// Every P2MR input passes BIP 360 authentication + witness/depth rules, AND
/// for every active delegation at index `i`, there exists `j < i` with `target(i) ∈ exports(j)`.
pub fn check_delegations_declarative(
    inputs: &[SpendInput<'_>],
    delegation_version: u8,
) -> Result<Vec<InputAuthProfile>, SadError> {
    let mut profiles = Vec::with_capacity(inputs.len());
    for (idx, inp) in inputs.iter().enumerate() {
        profiles.push(analyze_input(idx, inp, delegation_version)?);
    }

    let mut missing: BTreeSet<[u8; 32]> = BTreeSet::new();
    for i in 0..profiles.len() {
        if let Some(target) = profiles[i].target {
            let satisfied = (0..i).any(|j| profiles[j].exports.contains(&target));
            if !satisfied {
                missing.insert(target);
            }
        }
    }

    if !missing.is_empty() {
        return Err(SadError::UnsatisfiedTargets(missing.into_iter().collect()));
    }
    Ok(profiles)
}

/// Sighash coverage verdict for batched PQ delegation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SighashCoverageVerdict {
    /// Safe for atomic batch settlement (`SIGHASH_DEFAULT` or `SIGHASH_ALL`):
    /// commits to ALL input outpoints, amounts, spent scriptPubKeys, sequences, and ALL outputs.
    FullBatchCovered,
    /// UNSAFE: `SIGHASH_ANYONECANPAY` leaves delegating inputs unbound (any eligible delegate
    /// input can be spliced in, siphoning its entire value to miner fees or altering txid).
    UnsafeAnyoneCanPay,
    /// UNSAFE: `SIGHASH_NONE` leaves outputs completely unbound (attacker can redirect funds).
    UnsafeOutputsUnbound,
    /// PARTIAL / RESTRICTED: `SIGHASH_SINGLE` commits to only output[source_idx], leaving
    /// other batch outputs unbound unless an explicit higher-level invariant restricts outputs.
    UnsafePartialOutputsSingle,
    /// Invalid BIP 341 sighash byte.
    InvalidHashType(u8),
}

pub fn audit_source_sighash_coverage(hash_type: u8) -> SighashCoverageVerdict {
    match hash_type {
        SIGHASH_DEFAULT | SIGHASH_ALL => SighashCoverageVerdict::FullBatchCovered,
        SIGHASH_NONE => SighashCoverageVerdict::UnsafeOutputsUnbound,
        SIGHASH_SINGLE => SighashCoverageVerdict::UnsafePartialOutputsSingle,
        0x81..=0x83 => SighashCoverageVerdict::UnsafeAnyoneCanPay,
        other => SighashCoverageVerdict::InvalidHashType(other),
    }
}
