# QPVM-SAD-01: Scoped P2MR Delegation for Batched Post-Quantum Settlement

Standalone research qualification of Jeremy Rubin's **BIP draft #2435** (*Scoped Authorization Delegation for P2MR*, pinned commit `880dfabfb7a50ed905bbbdebfbd82330d74f616e`) and its **BIP 360** (`v0.13.0`, Pay-to-Merkle-Root) dependency.

> **Research Notice:** CPU-only synthetic simulation. Neither BIP 360 nor BIP draft #2435 is activated on Bitcoin. No mainnet transactions, real keys, or real funds are used. Existing `QproofVM` production and historical paths remain untouched.

## Layout
- [`../../Lean/ScopedDelegation.lean`](../../Lean/ScopedDelegation.lean): Standalone Lean 4 (`v4.19.0`) formal proof of backward-scan / fused-scan equivalence to the declarative rule, strict ordering, transitivity, authenticated path scope confinement, non-circular grounding, and reserved-selector soft-fork monotonicity (zero `sorry`, zero `admit`, zero custom axioms).
- [`rust/`](rust/): Zero-dependency `#![forbid(unsafe_code)]` Rust crate (`qpvm-sad`) implementing BIP 360 P2MR, BIP draft #2435 backward & declarative resolvers, BIP 340 reference vector replay, FIPS 205 `SLH-DSA-SHA2-128f` (matching `QproofVM`'s `qproof-slh-core`), one-time-key lifecycle & recovery paths, and the disposable regtest-style batch simulator (`qpvm_sad_sim`, `qpvm_sad_qualify`).
- [`run_shrincs_and_ledger.py`](run_shrincs_and_ledger.py): Cross-verification & benchmark runner invoking the byte-pinned upstream `SHRINCS/shrincs-bip@9a04e765` reference implementation (`impl/shrincs.py`) alongside `qpvm_sad_sim verify-raw` and BIP #2435's `delegation.py`.
- [`../../docs/QPVM-SAD-01.md`](../../docs/QPVM-SAD-01.md): Full security boundary report, resource ledger tables, OTS lifecycle design, and TradeLayer vault + WHIR inference-payment batching boundary analysis.
- [`../../receipts/qpvm-sad-01-*.json`](../../receipts/): Machine-readable resource ledger, signed synthetic transaction receipts, BIP #2435 reference vector receipt, and OTS lifecycle/failure matrix receipt.

## Quick Verification
```sh
# 1. Lean 4 formal proof check (pinned v4.19.0, zero sorry/admit/axiom)
grep -nE '(^|[[:space:]])(sorry|admit|axiom)[[:space:]]' Lean/ScopedDelegation.lean && exit 1
lean Lean/ScopedDelegation.lean

# 2. Zero-dependency Rust Clippy + unit/integration tests + qualification receipts
cd research/qpvm-sad-01/rust
cargo clippy --all-targets -- -D warnings
cargo test --release
cargo run --release --bin qpvm_sad_qualify -- ../../../receipts
cargo run --release --bin qpvm_sad_sim -- ../../../receipts/qpvm-sad-01-slh-dsa-bench.json
```
