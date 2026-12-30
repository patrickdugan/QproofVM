# QPVM-SAD-07 — Permanent Withholding Comparison (Complete Bitcoin Witness Publication vs. Bonded PQ Quorum DA)

Head-to-head live 4-node `bitcoind -regtest` qualification and formal Lean 4 analysis comparing:
- **Track 0 (`hash-only`):** Reproduces the SAD-06 permanent withholding stall when only `proof_hash` is committed on L1.
- **Track 1 (`bitcoin-inband` — Scheme A):** Complete Bitcoin-anchored proof publication via live standard Taproot (`BIP 341/342` NUMS `OP_FALSE OP_IF ... OP_ENDIF`) witness envelopes (`testmempoolaccept = true`), proving `0` stalls and `0`-file empty-sidecar Cold `Node D` convergence across `4/4` nodes on BOTH `main_hash` and `chain_head_commitment`.
- **Track 2 (`quorum-da` — Scheme B):** Explicit `3-of-5` bonded post-quantum (SHRINCS) Quorum DA with L1 certificate admission gating (`1,955 B` cert, `908 vB` total commit+reveal), minority-offline survival (`f = 2`), L1 witness-fallback rescue, and deterministic `"TLCH"` timeout-skip + accountable bond slashing (`150,000` slashed) immune to late off-chain leaks on Cold `Node D`.

## Reproducible Verification

```bash
# 1. Verify Lean 4.19.0 formal proofs (7 theorems, 0 sorry/admit/custom axioms)
lean Lean/WithholdingAndAvailabilitySchemes.lean

# 2. Build pinned real tl-whir-slot01 release binary (once)
(cd research/qpvm-sad-04/tl-whir-slot01 && cargo build --release --locked)

# 3. Run Clippy (-D warnings), build tradelayer-slot01-da, run live 4-node regtest suite & emit receipts
export TL_WHIR_SLOT01_BIN="$PWD/research/qpvm-sad-04/tl-whir-slot01/target/release/tl-whir-slot01"
(
  cd research/qpvm-sad-07/rust
  cargo clippy --all-targets -- -D warnings
  cargo build --release --bin tradelayer-slot01-da --bin qpvm_sad07_demo
  export TL_SLOT01_DA_NODE_BIN="$PWD/target/release/tradelayer-slot01-da"
  cargo test --release -- --nocapture
  "$PWD/target/release/qpvm_sad07_demo" --receipts-dir ../../../receipts
)

# 4. Run independent cross-verification
python3 research/qpvm-sad-07/cross_verify_sad07.py \
  --fixtures receipts/qpvm-sad-07-sad-fixtures.json \
  --receipt receipts/qpvm-sad-07-withholding-comparison.json \
  --shrincs-py /path/to/shrincs.py \
  --delegation-py /path/to/delegation.py \
  --bitcoin-tx "$(command -v bitcoin-tx)" \
  --out receipts/qpvm-sad-07-cross-verify.json
```

> **Note:** Scheme A and Scheme B Taproot witness envelopes execute on standard Bitcoin Core regtest policy (`testmempoolaccept = true`). Proposed BIP 360 (P2MR) and BIP draft #2435 (SAD) remain unactivated (`simulated_proposed_pending_activation`).
