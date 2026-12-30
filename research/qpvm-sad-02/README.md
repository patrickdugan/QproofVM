# QPVM-SAD-02: Recoverable SHRINCS Wallet (`qpvm-sad-wallet`)

Stacked on [`QproofVM#32`](https://github.com/patrickdugan/QproofVM/pull/32) (`research/qpvm-sad-01` @ `30a42a236a02e39274527e92139abb8fe19f46b4`).

## Reproduce Locally (CPU-Only)

```bash
# 1. Lean 4.19.0 formal lifecycle, P2MR tree, and TradeLayer boundary proofs
lean Lean/RecoverableShrincsWallet.lean

# 2. Zero-external-dep Rust wallet, SHRINCS parity, crash/reorg/partial/CSV/TradeLayer e2e tests
cd research/qpvm-sad-02/rust
cargo clippy --all-targets -- -D warnings
cargo test --release

# 3. Regenerate N ∈ {1, 8, 32, 128} fixtures and auditable weight ledger
cargo run --release --bin qpvm_sad_wallet_demo -- ../../../receipts

# 4. Cross-verify exported fixtures against pinned SHRINCVM impl/shrincs.py & BIP #2435 delegation.py
python3 ../verify_with_shrincvm.py \
  --shrincs-py /path/to/shrincs-bip/impl/shrincs.py \
  --delegation-py /path/to/bip-scoped-authorization-delegation/delegation.py
```

See [`docs/QPVM-SAD-02.md`](../../docs/QPVM-SAD-02.md) for the full policy geometry, consensus boundary classification, weight/fee ledger, and non-activation notice.
