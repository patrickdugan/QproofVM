//! QPVM-SAD-06: Deterministic Slot 0x01 Proof Availability & Windowed Settlement Engine.
//!
//! Eliminates receipt-history non-determinism by binding every WHIR proof to a canonical
//! publication/settlement window (`tx.nLockTime = publish_height`,
//! `deadline_height = publish_height + window_blocks`, `anchor_block_hash = block_hash(publish_height - 1)`)
//! and stalling block verification whenever committed in-window sidecar data is absent or corrupted.

#![forbid(unsafe_code)]

pub mod suite;
pub mod window;
