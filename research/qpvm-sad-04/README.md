# QPVM-SAD-04: Integrated Real `tl-whir-slot01` + `TradeLayer-Rust` + Proposed P2MR/SAD Harness

Reproducible end-to-end integration exercising **real `tl-whir-slot01` proof generation and subprocess verification** (`worldfnd/whir` @ `933192ec2f24bff41a6fd7712e367e98137c324a`, Keccak-WHIR Johnson 128-bit, Standard & `--zk`) against **real `patrickdugan/TradeLayer-Rust`** (`tradelayer-core` @ `8e179c7c463680baa2ee1cd612de5a43075d2b4b`, `DurableEconomicChain` + `Slot01SubprocessVerifier`) and the **Recoverable SHRINCS Wallet** (`qpvm-sad` + `qpvm-sad-wallet`).

Zero mocks. CPU-only local test environment. Neither BIP 360, BIP draft #2435, nor proposed PQ leaf versions (`0xc2`/`0xc4`) are activated on Bitcoin.

## Reproducing Locally (Linux / WSL2)

```bash
# 1. Build and test the pinned real `tl-whir-slot01` CLI binary
cd research/qpvm-sad-04/tl-whir-slot01
cargo build --release --locked
cargo test --release --locked
export TL_WHIR_SLOT01_BIN="$PWD/target/release/tl-whir-slot01"

# 2. Run Clippy, full real E2E tests (Standard + --zk + joint reorg + Control A/B), and demo receipt export
cd ../rust
cargo clippy --all-targets -- -D warnings
cargo test --release -- --nocapture
cargo run --release --bin qpvm_sad04_demo -- \
  --receipts-dir ../../../receipts \
  --export-sidecar-dir /tmp/sad04-export-sidecar

# 3. Run 4-way cross-verification (Bitcoin Core wire decode + BIP #2435 + SHRINCVM + standalone tl-whir-slot01 verify)
python3 ../cross_verify_sad04.py \
  --shrincs-py /path/to/shrincs.py \
  --delegation-py /path/to/delegation.py \
  --tl-whir-bin "$TL_WHIR_SLOT01_BIN" \
  --sidecar-dir /tmp/sad04-export-sidecar

# 4. Verify Lean 4 invariants (Lean 4.19.0, 0 sorry, 0 custom axioms)
lean ../../../Lean/IntegratedRealWhirBoundary.lean
```
