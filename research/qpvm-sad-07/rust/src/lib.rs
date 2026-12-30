//! QPVM-SAD-07: Permanent Withholding Resistance — Complete Bitcoin-Anchored Witness Publication
//! (Scheme A) vs. Explicit `t`-of-`n` Bonded PQ Quorum DA + Accountable Challenge/Fallback (Scheme B),
//! Evaluated Live on `bitcoind -regtest` Across 4 Independent TradeLayer Nodes and Extended to
//! Verifiable Inference Receipts.

#![forbid(unsafe_code)]

pub mod fee_model;
pub mod quorum_da;
pub mod suite;
pub mod taproot_carrier;
