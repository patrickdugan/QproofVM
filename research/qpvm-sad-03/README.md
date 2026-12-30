# QPVM-SAD-03: Multi-Batch Recovery Lifecycle & TradeLayer Slot 0x01 WHIR Backend

Stacked on [`QproofVM#33`](https://github.com/patrickdugan/QproofVM/pull/33) (`research/qpvm-sad-02` @ `15938f116817396eed5c043dbf42078b48dd9bea`).

## Reproduce Locally (CPU-Only)

```bash
# 1. Lean 4.19.0 formal multi-batch recovery & boundary proofs
lean Lean/MultiBatchRecovery.lean

# 2. Zero-external-dep Rust crate (Clippy + multi-batch recovery + TradeLayer Slot 0x01 WHIR tests)
cd research/qpvm-sad-03/rust
cargo clippy --all-targets -- -D warnings
cargo test --release

# 3. Regenerate receipts (optionally set TL_WHIR_SLOT01_BIN=/path/to/tl-whir-slot01 for real CLI verify)
cargo run --release --bin qpvm_sad03_demo -- ../../../receipts

# 4. Cross-verify positive fixtures AND wire-valid/consensus-invalid negative control
python3 ../cross_verify_sad03.py \
  --shrincs-py /path/to/shrincs-bip/impl/shrincs.py \
  --delegation-py /path/to/bip-scoped-authorization-delegation/delegation.py
```

See [`docs/QPVM-SAD-03.md`](../../docs/QPVM-SAD-03.md) for full qualification results and scope boundaries.
