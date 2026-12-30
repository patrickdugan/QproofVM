//! Fee- and Payload-Sensitive Dynamic DA Bond Formula & Funded Recovery Reserve Economics.
//!
//! Closes the exact QPVM-SAD-07 incentive gap (`150,000` flat slash < `564,160` sat L1 fallback cost
//! at `20 sat/vB`) by deriving required attesting stake strictly as a function of:
//! - Certified payload size `P` bytes -> multi-tx standard Taproot fallback vSize `V_fallback(P)`
//! - Design peak L1 feerate `f_max` (sat/vB)
//! - Permissionless rescuer profit margin `alpha_bps` (default `2500` = `+25%` above L1 fee)
//! - Watcher challenge transaction vSize `challenge_vsize` (`180 vB`)
//! - Strict anti-self-rescue protocol burn `beta_bps` (default `10000` = `100%` of fallback cost)
//!   plus explicit griefing deterrence floor `grief_value_sats` (default `50,000 sats`).

#![forbid(unsafe_code)]

use qpvm_sad_withholding_da::fee_model::{
    MAX_BLOCK_WEIGHT, MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES,
};
use tradelayer_core::zk_slot01::JsonValue;

pub const DEFAULT_CHALLENGE_VSIZE: u64 = 180;
pub const DEFAULT_ALPHA_BPS: u64 = 2_500; // +25% rescuer profit above L1 fee
pub const DEFAULT_BETA_BPS: u64 = 10_000; // 100% strict anti-self-rescue burn
pub const DEFAULT_GRIEF_VALUE_SATS: u64 = 50_000;
pub const DEFAULT_DESIGN_FEERATE_SAT_VB: u64 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicBondParams {
    pub design_feerate_sat_vb: u64,
    pub challenge_vsize: u64,
    pub alpha_bps: u64,
    pub beta_bps: u64,
    pub grief_value_sats: u64,
    pub quorum_threshold: u8,
}

impl Default for DynamicBondParams {
    fn default() -> Self {
        Self {
            design_feerate_sat_vb: DEFAULT_DESIGN_FEERATE_SAT_VB,
            challenge_vsize: DEFAULT_CHALLENGE_VSIZE,
            alpha_bps: DEFAULT_ALPHA_BPS,
            beta_bps: DEFAULT_BETA_BPS,
            grief_value_sats: DEFAULT_GRIEF_VALUE_SATS,
            quorum_threshold: 3,
        }
    }
}

/// Deterministic conservative upper bound on multi-tx standard BIP 341 Taproot commit+reveal vSize
/// for `payload_bytes` (chunked across `<= MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES` per tx pair).
/// Calibrated slightly above measured live `bitcoind` `decoderawtransaction` geometry so the bond
/// ALWAYS covers actual L1 fallback publication cost!
pub fn fallback_tx_pairs_and_vsize(payload_bytes: u64) -> (u64, u64) {
    let max_chunk = MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES as u64;
    let tx_pairs = payload_bytes.div_ceil(max_chunk).max(1);
    let mut total_wu = 0u64;
    let mut rem = payload_bytes;
    for _ in 0..tx_pairs {
        let chunk = rem.min(max_chunk);
        rem = rem.saturating_sub(chunk);
        // Push opcodes (3 B per 520 B chunk) + 56 B envelope header + 33 B control block + 16 B slack.
        let wit_bytes = chunk + chunk.div_ceil(520) * 3 + 105;
        // Commit tx (~620 WU) + Reveal base tx (~1,120 WU) + witness (`wit_bytes` WU).
        total_wu += 620 + 1_120 + wit_bytes;
    }
    (tx_pairs, total_wu.div_ceil(4))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredBondSchedule {
    pub payload_bytes: u64,
    pub fallback_tx_pairs: u64,
    pub fallback_vsize: u64,
    pub design_feerate_sat_vb: u64,
    pub fallback_cost_sats: u64,
    pub challenge_cost_sats: u64,
    pub rescuer_bounty_sats: u64,
    pub rescuer_net_profit_sats: u64,
    pub funded_reserve_need_sats: u64,
    pub burn_penalty_sats: u64,
    pub required_total_bond_sats: u64,
    pub min_bond_per_signer_sats: u64,
    pub colluder_self_rescue_min_loss_sats: u64,
}

impl RequiredBondSchedule {
    /// Compute exact fee- and payload-sensitive bond requirements using either an explicitly
    /// measured live L1 fallback vSize or the deterministic conservative `fallback_tx_pairs_and_vsize`.
    pub fn compute(
        payload_bytes: u64,
        measured_fallback_vsize: Option<u64>,
        params: DynamicBondParams,
    ) -> Self {
        let (tx_pairs, est_vsize) = fallback_tx_pairs_and_vsize(payload_bytes);
        let fallback_vsize = measured_fallback_vsize.unwrap_or(est_vsize);
        let fallback_cost_sats = fallback_vsize.saturating_mul(params.design_feerate_sat_vb);
        let challenge_cost_sats = params
            .challenge_vsize
            .saturating_mul(params.design_feerate_sat_vb);
        let rescuer_net_profit_sats =
            fallback_cost_sats.saturating_mul(params.alpha_bps) / 10_000;
        let rescuer_bounty_sats = fallback_cost_sats.saturating_add(rescuer_net_profit_sats);
        let funded_reserve_need_sats = rescuer_bounty_sats.saturating_add(challenge_cost_sats);
        let burn_penalty_sats = (fallback_cost_sats.saturating_mul(params.beta_bps) / 10_000)
            .saturating_add(params.grief_value_sats);
        let required_total_bond_sats = funded_reserve_need_sats.saturating_add(burn_penalty_sats);
        let t = u64::from(params.quorum_threshold.max(1));
        let min_bond_per_signer_sats = required_total_bond_sats.div_ceil(t);
        // Even if colluders self-rescue, they pay `fallback_cost` to miners + lose `required_total_bond`,
        // recovering only `rescuer_bounty` -> net loss >= `fallback_cost + challenge_cost + burn_penalty`.
        let colluder_self_rescue_min_loss_sats = fallback_cost_sats
            .saturating_add(challenge_cost_sats)
            .saturating_add(burn_penalty_sats);

        Self {
            payload_bytes,
            fallback_tx_pairs: tx_pairs,
            fallback_vsize,
            design_feerate_sat_vb: params.design_feerate_sat_vb,
            fallback_cost_sats,
            challenge_cost_sats,
            rescuer_bounty_sats,
            rescuer_net_profit_sats,
            funded_reserve_need_sats,
            burn_penalty_sats,
            required_total_bond_sats,
            min_bond_per_signer_sats,
            colluder_self_rescue_min_loss_sats,
        }
    }

    pub fn block_share_pct(&self) -> f64 {
        (self.fallback_vsize as f64 * 4.0) * 100.0 / (MAX_BLOCK_WEIGHT as f64)
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            (
                "payload_bytes".into(),
                JsonValue::Number(self.payload_bytes.to_string()),
            ),
            (
                "fallback_tx_pairs".into(),
                JsonValue::Number(self.fallback_tx_pairs.to_string()),
            ),
            (
                "fallback_vsize".into(),
                JsonValue::Number(self.fallback_vsize.to_string()),
            ),
            (
                "block_weight_share_pct".into(),
                JsonValue::Str(format!("{:.4}", self.block_share_pct())),
            ),
            (
                "design_feerate_sat_vb".into(),
                JsonValue::Number(self.design_feerate_sat_vb.to_string()),
            ),
            (
                "fallback_cost_sats".into(),
                JsonValue::Number(self.fallback_cost_sats.to_string()),
            ),
            (
                "challenge_cost_sats".into(),
                JsonValue::Number(self.challenge_cost_sats.to_string()),
            ),
            (
                "rescuer_bounty_sats".into(),
                JsonValue::Number(self.rescuer_bounty_sats.to_string()),
            ),
            (
                "rescuer_net_profit_sats".into(),
                JsonValue::Number(self.rescuer_net_profit_sats.to_string()),
            ),
            (
                "funded_reserve_need_sats".into(),
                JsonValue::Number(self.funded_reserve_need_sats.to_string()),
            ),
            (
                "burn_penalty_sats".into(),
                JsonValue::Number(self.burn_penalty_sats.to_string()),
            ),
            (
                "required_total_bond_sats".into(),
                JsonValue::Number(self.required_total_bond_sats.to_string()),
            ),
            (
                "min_bond_per_signer_sats".into(),
                JsonValue::Number(self.min_bond_per_signer_sats.to_string()),
            ),
            (
                "colluder_self_rescue_min_loss_sats".into(),
                JsonValue::Number(self.colluder_self_rescue_min_loss_sats.to_string()),
            ),
        ])
    }
}

/// Complete multi-feerate bond & reserve matrix for one REAL measured receipt workload.
#[derive(Clone, Debug)]
pub struct RealWorkloadBondMatrix {
    pub workload: String,
    pub proof_system: String,
    pub committee_free_verifier: String,
    pub actual_payload_bytes: u64,
    pub measured_live_tx_pairs: u64,
    pub measured_live_fallback_vsize: u64,
    pub measured_live_fallback_weight_wu: u64,
    pub measured_live_scheme_b_cert_vsize: u64,
    pub schedules_by_feerate: Vec<RequiredBondSchedule>,
}

impl RealWorkloadBondMatrix {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        workload: &str,
        proof_system: &str,
        committee_free_verifier: &str,
        actual_payload_bytes: u64,
        measured_live_tx_pairs: u64,
        measured_live_fallback_vsize: u64,
        measured_live_fallback_weight_wu: u64,
        measured_live_scheme_b_cert_vsize: u64,
        quorum_threshold: u8,
    ) -> Self {
        let feerates = [1u64, 5, 20, 50, 100];
        let schedules_by_feerate = feerates
            .iter()
            .map(|&f| {
                RequiredBondSchedule::compute(
                    actual_payload_bytes,
                    Some(measured_live_fallback_vsize),
                    DynamicBondParams {
                        design_feerate_sat_vb: f,
                        quorum_threshold,
                        ..DynamicBondParams::default()
                    },
                )
            })
            .collect();
        Self {
            workload: workload.to_owned(),
            proof_system: proof_system.to_owned(),
            committee_free_verifier: committee_free_verifier.to_owned(),
            actual_payload_bytes,
            measured_live_tx_pairs,
            measured_live_fallback_vsize,
            measured_live_fallback_weight_wu,
            measured_live_scheme_b_cert_vsize,
            schedules_by_feerate,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let ratio = (self.measured_live_fallback_vsize as f64)
            / (self.measured_live_scheme_b_cert_vsize.max(1) as f64);
        JsonValue::Object(vec![
            ("workload".into(), JsonValue::Str(self.workload.clone())),
            (
                "proof_system".into(),
                JsonValue::Str(self.proof_system.clone()),
            ),
            (
                "committee_free_verifier".into(),
                JsonValue::Str(self.committee_free_verifier.clone()),
            ),
            (
                "actual_payload_bytes".into(),
                JsonValue::Number(self.actual_payload_bytes.to_string()),
            ),
            (
                "measured_live_tx_pairs".into(),
                JsonValue::Number(self.measured_live_tx_pairs.to_string()),
            ),
            (
                "measured_live_fallback_vsize".into(),
                JsonValue::Number(self.measured_live_fallback_vsize.to_string()),
            ),
            (
                "measured_live_fallback_weight_wu".into(),
                JsonValue::Number(self.measured_live_fallback_weight_wu.to_string()),
            ),
            (
                "measured_live_scheme_b_cert_vsize".into(),
                JsonValue::Number(self.measured_live_scheme_b_cert_vsize.to_string()),
            ),
            (
                "scheme_b_vs_scheme_a_ratio".into(),
                JsonValue::Str(format!("{ratio:.2}x")),
            ),
            (
                "schedules_by_feerate".into(),
                JsonValue::Array(
                    self.schedules_by_feerate
                        .iter()
                        .map(RequiredBondSchedule::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}
