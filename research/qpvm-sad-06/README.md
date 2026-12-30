# QPVM-SAD-06 — Deterministic Proof Availability & 4-Node Receipt Convergence

This workspace implements and formally qualifies **deterministic proof availability** for TradeLayer Slot 0x01 Keccak-WHIR settlements coupled to simulated proposed P2MR/SAD collateral consolidations (`QPVM-SAD-06`), closing the `chain_head_commitment` receipt-history divergence surfaced in `QPVM-SAD-05`.

## Key Components

- [`../../Lean/DeterministicProofAvailability.lean`](../../Lean/DeterministicProofAvailability.lean) — Lean 4.19.0 formal proofs (`0` errors, `0` warnings, `0` `sorry`/`admit`/custom axioms) proving stall-on-missing-data safety, arrival-order independence of window expiry and advanced steps, multi-block exact `(state, receiptLog)` convergence, stalled-during-reorg Fork B convergence, and commitment domain-separation injectivity.
- [`rust/src/window.rs`](rust/src/window.rs) — Canonical `TL-SLOT01-WINDOW-V1` commitment binding, zero-unsafe raw Bitcoin block `nLockTime` extraction, pre-apply stall gate (`preflight_block_availability`), and `DeterministicWindowedSlot01Verifier` wrapping unmodified `tl-whir-slot01 verify`.
- [`rust/src/bin/tradelayer-slot01-det.rs`](rust/src/bin/tradelayer-slot01-det.rs) — Deterministic windowed TradeLayer Slot 0x01 node CLI driving unmodified `tradelayer-core` (`8e179c7c463680baa2ee1cd612de5a43075d2b4b`) over live Bitcoin Core JSON-RPC with persisted stall state and automatic RPC reorg recovery (including while stalled on an orphaned fork).
- [`rust/src/suite.rs`](rust/src/suite.rs) & [`rust/tests/sad06_e2e.rs`](rust/tests/sad06_e2e.rs) — Live 4-node `bitcoind -regtest` qualification asserting bit-for-bit equality on **BOTH `main_hash` AND `chain_head_commitment`** across prompt (`Node A`), delayed + stalled-during-reorg (`Node B`), 4-fault corrupt/healed (`Node C`), and cold-genesis (`Node D`) nodes.
- [`cross_verify_sad06.py`](cross_verify_sad06.py) — Independent cross-verifier auditing the deterministic availability receipt and verifying all exported simulated proposed-SAD fixtures against Bitcoin Core `bitcoin-tx` (wire syntax only), pinned BIP #2435 `delegation.py`, and pinned SHRINCVM `impl/shrincs.py`.

## Reproducible Verification

```bash
# 1. Verify Lean 4 proofs (pinned Lean 4.19.0)
lean Lean/DeterministicProofAvailability.lean

# 2. Build pinned real tl-whir-slot01 release binary (once)
(cd research/qpvm-sad-04/tl-whir-slot01 && cargo build --release --locked)

# 3. Run Clippy (-D warnings), build tradelayer-slot01-det, run live 4-node regtest E2E & generate receipts
export TL_WHIR_SLOT01_BIN="$PWD/research/qpvm-sad-04/tl-whir-slot01/target/release/tl-whir-slot01"
(
  cd research/qpvm-sad-06/rust
  cargo clippy --all-targets -- -D warnings
  cargo build --release --bin tradelayer-slot01-det --bin qpvm_sad06_demo
  export TL_SLOT01_DET_NODE_BIN="$PWD/target/release/tradelayer-slot01-det"
  cargo test --release -- --nocapture
  "$PWD/target/release/qpvm_sad06_demo" --receipts-dir ../../../receipts
)

# 4. Run independent cross-verification
python3 research/qpvm-sad-06/cross_verify_sad06.py \
  --fixtures receipts/qpvm-sad-06-sad-fixtures.json \
  --receipt receipts/qpvm-sad-06-deterministic-availability.json \
  --shrincs-py /path/to/shrincs.py \
  --delegation-py /path/to/delegation.py \
  --bitcoin-tx "$(command -v bitcoin-tx)" \
  --out receipts/qpvm-sad-06-cross-verify.json
```

> **Note:** Proposed BIP 360 (P2MR) and BIP draft #2435 (SAD) remain unactivated on Bitcoin (`simulated_proposed_pending_activation`).
