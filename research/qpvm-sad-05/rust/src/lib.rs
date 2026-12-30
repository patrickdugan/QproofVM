//! QPVM-SAD-05: Proof Availability, Delayed/Corrupt Sidecar Recovery, Restarts, and Reorg Replay
//! Through the Actual `TradeLayer-Rust` Node CLI (`tradelayer-slot01`), Real `tl-whir-slot01`,
//! Live `bitcoind -regtest`, and Simulated Proposed P2MR/SAD Wallet (`ProposalConsensusSim`).
//!
//! Zero mocks, `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

pub mod availability;
pub mod regtest_suite;
pub mod rpc;
