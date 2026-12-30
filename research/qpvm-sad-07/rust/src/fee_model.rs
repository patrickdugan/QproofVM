//! Exact Bitcoin L1 Byte, Weight Unit (WU), vByte, Fee-Curve, Block-Capacity, and
//! Verifiable Inference Receipt Scaling Model comparing Scheme A (Complete Bitcoin Witness
//! Publication) vs. Scheme B (`3-of-5` Bonded PQ Quorum DA + Accountable Challenge/Fallback).

#![forbid(unsafe_code)]

use tradelayer_core::zk_slot01::JsonValue;

/// Standard Bitcoin Core policy maximum weight per single transaction (`400,000 WU = 100,000 vB`).
pub const MAX_STANDARD_TX_WEIGHT: usize = 400_000;
/// Bitcoin consensus maximum block weight (`4,000,000 WU = 1,000,000 vB`).
pub const MAX_BLOCK_WEIGHT: usize = 4_000_000;
/// Effective max raw payload carried in one standard Taproot `OP_FALSE OP_IF` reveal tx
/// (accounting for 3B push overhead per 520B chunk + base tx + control block).
pub const MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES: usize = 394_000;

/// Measured live regtest transaction geometry from Bitcoin Core `decoderawtransaction`.
#[derive(Clone, Debug)]
pub struct MeasuredTxPair {
    pub label: String,
    pub payload_bytes: usize,
    pub commit_bytes: usize,
    pub commit_vsize: usize,
    pub commit_weight: usize,
    pub reveal_bytes: usize,
    pub reveal_vsize: usize,
    pub reveal_weight: usize,
    pub total_vsize: usize,
    pub total_weight: usize,
    pub mempool_standard_accepted: bool,
}

impl MeasuredTxPair {
    pub fn fee_sats(&self, sat_per_vb: u64) -> u64 {
        (self.total_vsize as u64) * sat_per_vb
    }

    pub fn block_capacity_pct(&self) -> f64 {
        (self.total_weight as f64) * 100.0 / (MAX_BLOCK_WEIGHT as f64)
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("label".into(), JsonValue::Str(self.label.clone())),
            (
                "payload_bytes".into(),
                JsonValue::Number(self.payload_bytes.to_string()),
            ),
            (
                "commit_vsize".into(),
                JsonValue::Number(self.commit_vsize.to_string()),
            ),
            (
                "reveal_vsize".into(),
                JsonValue::Number(self.reveal_vsize.to_string()),
            ),
            (
                "total_vsize".into(),
                JsonValue::Number(self.total_vsize.to_string()),
            ),
            (
                "total_weight_wu".into(),
                JsonValue::Number(self.total_weight.to_string()),
            ),
            (
                "mempool_standard_accepted".into(),
                JsonValue::Bool(self.mempool_standard_accepted),
            ),
            (
                "block_weight_share_pct".into(),
                JsonValue::Str(format!("{:.4}", self.block_capacity_pct())),
            ),
            (
                "fee_sats_at_1_sat_vb".into(),
                JsonValue::Number(self.fee_sats(1).to_string()),
            ),
            (
                "fee_sats_at_5_sat_vb".into(),
                JsonValue::Number(self.fee_sats(5).to_string()),
            ),
            (
                "fee_sats_at_20_sat_vb".into(),
                JsonValue::Number(self.fee_sats(20).to_string()),
            ),
            (
                "fee_sats_at_50_sat_vb".into(),
                JsonValue::Number(self.fee_sats(50).to_string()),
            ),
            (
                "fee_sats_at_100_sat_vb".into(),
                JsonValue::Number(self.fee_sats(100).to_string()),
            ),
        ])
    }
}

/// Parametric comparison entry covering both live-measured Slot 0x01 WHIR proofs AND larger
/// verifiable inference receipts (WHIR Proof-of-Inference & FlashProve Slot 0x02 batches).
#[derive(Clone, Debug)]
pub struct WorkloadComparisonRow {
    pub workload: String,
    pub payload_bytes: usize,
    pub scheme_a_p2tr_tx_pairs: usize,
    pub scheme_a_p2tr_total_vsize: usize,
    pub scheme_a_p2tr_block_share_pct: f64,
    pub scheme_a_p2mr_proposed_total_vsize: usize,
    pub scheme_b_pq_3of5_total_vsize: usize,
    pub scheme_b_classical_64b_ref_vsize: usize,
    pub scheme_b_vs_a_compression_ratio: f64,
    pub scheme_a_fee_20_sat_vb: u64,
    pub scheme_b_pq_fee_20_sat_vb: u64,
    pub measured_live_on_regtest: bool,
}

/// Estimate exact P2TR commit+reveal vSize for an arbitrary payload size (chunked across
/// `<= MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES` standard transactions).
/// Calibrated directly against live Bitcoin Core `decoderawtransaction` geometry:
/// - Commit tx (1 P2WPKH in, 1 P2TR out + 1 P2WPKH change): `~154 vB` (`616 WU`)
/// - Reveal base tx (1 P2WPKH in + 1 P2TR in, 1 OP_RETURN 79B out + 1 P2WPKH change): `~270 vB` (`1,080 WU`)
/// - Envelope witness bytes per tx: `payload_chunk + ceil(payload_chunk / 520) * 3 + 48 + 33`
///   (`1 WU` per witness byte -> `ceil(wit / 4) vB`).
/// - Proposed BIP 360 P2MR eliminates the 32-byte internal key from the control block (`1 B` vs `33 B`,
///   saving `8 vB` per reveal tx while removing the quantum-vulnerable Taproot key path).
pub fn build_workload_comparison_row(
    workload: &str,
    payload_bytes: usize,
    measured_a_vsize: Option<usize>,
    measured_b_pq_vsize: usize,
    measured_live: bool,
) -> WorkloadComparisonRow {
    let tx_pairs = payload_bytes.div_ceil(MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES).max(1);
    let scheme_a_vsize = if let Some(v) = measured_a_vsize {
        v
    } else {
        let mut total_wu = 0usize;
        let mut rem = payload_bytes;
        for _ in 0..tx_pairs {
            let chunk = rem.min(MAX_SINGLE_STANDARD_REVEAL_PAYLOAD_BYTES);
            rem -= chunk;
            let script_push_overhead = chunk.div_ceil(520) * 3 + 48;
            let wit_bytes = chunk + script_push_overhead + 33 + 6;
            // Commit tx (616 WU) + Reveal non-witness base (1080 WU) + witness (wit_bytes WU).
            total_wu += 616 + 1080 + wit_bytes;
        }
        total_wu.div_ceil(4)
    };
    let scheme_a_p2mr_vsize = scheme_a_vsize.saturating_sub(8 * tx_pairs);
    let block_share = (scheme_a_vsize as f64 * 4.0) * 100.0 / (MAX_BLOCK_WEIGHT as f64);
    // Classical MuSig2/FROST 64B threshold reference: single 1-tx reveal (~220B witness) = ~478 vB incl commit+reveal
    // (or ~240 vB if embedded in a single OP_RETURN alongside 79B settle = 158B OP_RETURN on Core v30/31).
    let scheme_b_classical_vsize = 240usize;
    let ratio = (scheme_a_vsize as f64) / (measured_b_pq_vsize.max(1) as f64);

    WorkloadComparisonRow {
        workload: workload.to_owned(),
        payload_bytes,
        scheme_a_p2tr_tx_pairs: tx_pairs,
        scheme_a_p2tr_total_vsize: scheme_a_vsize,
        scheme_a_p2tr_block_share_pct: block_share,
        scheme_a_p2mr_proposed_total_vsize: scheme_a_p2mr_vsize,
        scheme_b_pq_3of5_total_vsize: measured_b_pq_vsize,
        scheme_b_classical_64b_ref_vsize: scheme_b_classical_vsize,
        scheme_b_vs_a_compression_ratio: ratio,
        scheme_a_fee_20_sat_vb: (scheme_a_vsize as u64) * 20,
        scheme_b_pq_fee_20_sat_vb: (measured_b_pq_vsize as u64) * 20,
        measured_live_on_regtest: measured_live,
    }
}

impl WorkloadComparisonRow {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("workload".into(), JsonValue::Str(self.workload.clone())),
            (
                "payload_bytes".into(),
                JsonValue::Number(self.payload_bytes.to_string()),
            ),
            (
                "measured_live_on_regtest".into(),
                JsonValue::Bool(self.measured_live_on_regtest),
            ),
            (
                "scheme_a_p2tr_tx_pairs".into(),
                JsonValue::Number(self.scheme_a_p2tr_tx_pairs.to_string()),
            ),
            (
                "scheme_a_p2tr_total_vsize".into(),
                JsonValue::Number(self.scheme_a_p2tr_total_vsize.to_string()),
            ),
            (
                "scheme_a_p2tr_block_share_pct".into(),
                JsonValue::Str(format!("{:.4}", self.scheme_a_p2tr_block_share_pct)),
            ),
            (
                "scheme_a_p2mr_proposed_total_vsize".into(),
                JsonValue::Number(self.scheme_a_p2mr_proposed_total_vsize.to_string()),
            ),
            (
                "scheme_b_pq_3of5_total_vsize".into(),
                JsonValue::Number(self.scheme_b_pq_3of5_total_vsize.to_string()),
            ),
            (
                "scheme_b_classical_64b_ref_vsize".into(),
                JsonValue::Number(self.scheme_b_classical_64b_ref_vsize.to_string()),
            ),
            (
                "scheme_b_pq_vs_scheme_a_ratio".into(),
                JsonValue::Str(format!("{:.2}x", self.scheme_b_vs_a_compression_ratio)),
            ),
            (
                "scheme_a_fee_20_sat_vb".into(),
                JsonValue::Number(self.scheme_a_fee_20_sat_vb.to_string()),
            ),
            (
                "scheme_b_pq_fee_20_sat_vb".into(),
                JsonValue::Number(self.scheme_b_pq_fee_20_sat_vb.to_string()),
            ),
        ])
    }
}
