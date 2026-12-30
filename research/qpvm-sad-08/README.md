# QPVM-SAD-08 — Actual Slot 0x02 FlashProve Multi-Tx Receipts, Dynamic Bonds, Funded Recovery Reserve, and Committee-Free Verification

Stacked on `QPVM-SAD-07` (`5eb9fe0b02a45183b535f18a0703d8be5c3ec90f`, PR #38). See [`docs/QPVM-SAD-08.md`](../../docs/QPVM-SAD-08.md) for full measurements, dynamic bond equations, and security boundaries.

## Layout

- `../../Lean/DynamicBondsAndCommitteeFree.lean` — 7 standalone Lean 4.19.0 theorems (`0` `sorry`/`admit`/axioms) proving the SAD-07 flat-bond shortfall, dynamic bond solvency, positive rescuer profit, anti-self-rescue negative EV, payload under-reporting rejection, and committee-free verification across Slot 0x01 WHIR, NEAR-WHIR-01, and Slot 0x02 FlashProve.
- `rust/src/bond_economics.rs` — closed-form fee- & payload-sensitive `DynamicBondParams`, `RequiredBondSchedule`, and 4-workload real-measurement matrix across `1, 5, 20, 50, 100 sat/vB`.
- `rust/src/flashprove_slot02.rs` — loader for unmodified `anthropics/FlashProve` v0.20.0 (`c0b901329435f3060a9b98720529ef1d5575ae69`) stored receipts, `TLDA_KIND_CHUNKED_RECEIPT` (`0x07`) multi-tx Taproot chunking & raw-block reassembly, and committee-free `proved/out/fv verify` subprocess runner.
- `rust/src/bin/tradelayer-slot01-da-bonded.rs` — `tradelayer-slot01-da-bonded` consensus node enforcing fee/payload-sensitive admission, funded `recovery_reserve_sats`, rescuer bounty + challenger reimbursement + strict burn split, payload under-reporting rejection, and committee-free `tl-whir-slot01` verification.
- `rust/src/suite.rs` & `rust/tests/sad08_e2e.rs` — Track A (live regtest `1.70 MiB` & `3.35 MiB` multi-tx FlashProve reassembly + `fv verify` + `5-of-5` tampered reply control) and Track B (4 live syncing nodes testing `B1`–`B4` + `C1` `5-of-5` tampered WHIR control).
- `cross_verify_sad08.py` — independent Python verifier auditing committed/fresh receipts and cross-checking exported `32`-input simulated proposed-SAD fixtures against Bitcoin Core `bitcoin-tx`, `delegation.py`, and `shrincs.py`.

## Reproduce Locally (Linux / WSL2)

```bash
# 1. Verify Lean 4 proofs
lean ../../Lean/DynamicBondsAndCommitteeFree.lean

# 2. Build pinned anthropics/FlashProve (c0b901329435f3060a9b98720529ef1d5575ae69)
git clone https://github.com/anthropics/FlashProve /tmp/FlashProve
(cd /tmp/FlashProve && git checkout c0b901329435f3060a9b98720529ef1d5575ae69 && \
  PIN=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml) && \
  rustup toolchain install "$PIN" --profile minimal --no-self-update --target x86_64-unknown-linux-musl && \
  sh proved/unpack.sh proved/out && sh proved/build.sh native)

# 3. Build pinned tl-whir-slot01
(cd ../qpvm-sad-04/tl-whir-slot01 && cargo build --release --locked)

# 4. Run Clippy, live regtest E2E suite, and receipt generator
export FLASHPROVE_DIR=/tmp/FlashProve
export FLASHPROVE_FV_BIN=/tmp/FlashProve/proved/out/fv
export TL_WHIR_SLOT01_BIN="$PWD/../qpvm-sad-04/tl-whir-slot01/target/release/tl-whir-slot01"
export BITCOIND_BIN="$(command -v bitcoind)"
(
  cd rust
  cargo clippy --all-targets -- -D warnings
  cargo build --release --bin tradelayer-slot01-da-bonded --bin qpvm_sad08_demo
  export TL_SLOT01_DA_BONDED_BIN="$PWD/target/release/tradelayer-slot01-da-bonded"
  cargo test --release -- --nocapture
  ./target/release/qpvm_sad08_demo --receipts-dir ../../../receipts
)
```
