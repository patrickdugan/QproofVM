//! QPVM-SAD-02: Recoverable SHRINCS + SLH-DSA P2MR Wallet with BIP draft #2435 SAD Delegation,
//! Crash-Safe Atomic WAL, Proposal-Aware Local Consensus Simulator, and Test-Only TradeLayer Adapter.

#![forbid(unsafe_code)]

pub mod consensus_sim;
pub mod policy;
pub mod shrincs;
pub mod tradelayer_adapter;
pub mod wal;
pub mod wallet;
