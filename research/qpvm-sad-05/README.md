# QPVM-SAD-05: Proof Availability & Recovery Through the Actual TradeLayer Node Interface

Exercises multi-batch Slot `0x01` proof availability, delayed/missing/corrupt sidecar delivery, process restarts, and live `bitcoind -regtest` `invalidateblock` reorg replay across **4 independent `tradelayer-slot01` nodes** (`patrickdugan/TradeLayer-Rust` @ `8e179c7c463680baa2ee1cd612de5a43075d2b4b`) + real `tl-whir-slot01` (`worldfnd/whir` @ `933192ec2f24bff41a6fd7712e367e98137c324a`) + simulated proposed P2MR/SAD wallet (`qpvm-sad-wallet`).

## Reproducing Locally (Linux / WSL2)

```bash
# 1. Build real `tl-whir-slot01` binary
cd research/qpvm-sad-04/tl-whir-slot01
cargo build --release --locked
export TL_WHIR_SLOT01_BIN="$PWD/target/release/tl-whir-slot01"

# 2. Build real unmodified `tradelayer-slot01` node CLI from pinned TradeLayer-Rust @ 8e179c7c
git clone https://github.com/patrickdugan/TradeLayer-Rust /tmp/tradelayer-rust-pinned
git -C /tmp/tradelayer-rust-pinned checkout 8e179c7c463680baa2ee1cd612de5a43075d2b4b
cargo build --manifest-path /tmp/tradelayer-rust-pinned/Cargo.toml --bin tradelayer-slot01
export TL_SLOT01_NODE_BIN="/tmp/tradelayer-rust-pinned/target/debug/tradelayer-slot01"

# 3. Ensure `bitcoind` is on PATH (or set BITCOIND_BIN=/path/to/bitcoind) and run QPVM-SAD-05
cd ../../qpvm-sad-05/rust
cargo clippy --all-targets -- -D warnings
cargo test --release -- --nocapture
cargo run --release --bin qpvm_sad05_demo -- --receipts-dir ../../../receipts

# 4. Cross-verify SAD fixtures + receipt invariants & verify Lean 4 proofs
python3 ../cross_verify_sad05.py --shrincs-py /path/to/shrincs.py --delegation-py /path/to/delegation.py
lean ../../../Lean/ProofAvailabilityRecovery.lean
```
