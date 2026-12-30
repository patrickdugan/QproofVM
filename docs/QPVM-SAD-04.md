# QPVM-SAD-04: Integrated Real `tl-whir-slot01` + `TradeLayer-Rust` + Proposed P2MR/SAD Qualification

> **Status:** `REAL_TL_WHIR_SLOT01_SUBPROCESS_PASS` / `REAL_TRADELAYER_RUST_PASS` / `JOINT_REORG_SEQ_ID_PASS` / `CONTROL_A_5_OF_5_PASS` / `CONTROL_B_3_OF_3_PASS` / `LEAN4_PROVED_ZERO_SORRY`
> **Scope & Non-Activation Notice:** CPU-only local test environment stacked on [`QproofVM#34`](https://github.com/patrickdugan/QproofVM/pull/34) (`research/qpvm-sad-03` @ `7ce5e7af5e5fbcdc413b227be00d02cf1c02ab05`). **Neither BIP 360 (P2MR) nor BIP draft #2435 (SAD) nor proposed PQ leaf versions (`0xc2`/`0xc4`) are activated on Bitcoin.** Bitcoin Core `bitcoin-tx` checks verify **BIP 141/144 wire syntax only** and do **NOT** establish proposed-script consensus acceptance.

---

## 1. Zero-Mock Integration Architecture & Exact Pins

`QPVM-SAD-04` replaces the offline deterministic Slot `0x01` verifier from `QPVM-SAD-03` with **real, unmodified execution across all three layers**:

| Layer | Implementation | Exact Pin | Role |
|---|---|---|---|
| **Layer 1 (Proposed Bitcoin P2MR/SAD)** | `qpvm-sad` + `qpvm-sad-wallet` (`RecoverableShrincsWallet` + `ProposalConsensusSim`) | Stacked PR #32 -> #33 -> #34 (`7ce5e7af`) | BIP 360 P2MR, BIP #2435 backward pending-target scan, pure-Rust SHRINCS (`0xc2`, bit-exact to `SHRINCVM`), per-UTXO CSV + SLH-DSA recovery (`0xc4`), atomic WAL crash/reorg store |
| **Layer 2 (Real TradeLayer Consensus)** | `patrickdugan/TradeLayer-Rust` (`tradelayer-core`, zero external crates, `#![forbid(unsafe_code)]`) | `8e179c7c463680baa2ee1cd612de5a43075d2b4b` (`feat/whir-slot01-settlement`) | Real `DurableEconomicChain` (OS-synced journal + `TLRG\x05` registry snapshot + `rollback_to` + `DurableEconomicChain::load`), `Slot01SubprocessVerifier` (`Command::env_clear()`), `compute_consensus_main_hash` |
| **Layer 2 Prover/Verifier Subprocess** | `tl-whir-slot01` (`worldfnd/whir`, Keccak-WHIR, Johnson 128-bit provable bound, Goldilocks `Field64 -> Field64_3`) | `tl-whir-slot01` @ `0a1ac81d42ca8e2a99fe579d6261c60b8025af49` · `worldfnd/whir` @ `933192ec2f24bff41a6fd7712e367e98137c324a` | Real `commit`, `prove`, and isolated `verify` subprocess in BOTH `Mode::Standard` and `Mode::ZeroKnowledge` (`--zk`), `2^12 = 4,096` witness, `pow_bits = 20`, `rate = 4` |

Source file SHA-256 pins for the vendored `research/qpvm-sad-04/tl-whir-slot01/` binary crate:
- `Cargo.toml`: `4ab92a40f1f8c9c17a12425d672ffede0798ac44288a5cb9858d5cfe85312222`
- `Cargo.lock`: `5bf7d07dbc05d2af95200048adf500f2be36a5337c7313c8efa319bdccbee7a8`
- `src/lib.rs`: `215e2eb3b4be99f98fe5ef946476f0113085034a07c1dc1f79ba2e65c75edbc9`
- `src/main.rs`: `a9725cfe77cc71fe0906f1113813149000bd6c4264355bff72dfdb9d35ec2802`

---

## 2. Measured Real-WHIR + TradeLayer-Rust + SAD Settlement Metrics

Auditable receipt: [`receipts/qpvm-sad-04-integrated-whir-settlement.json`](../receipts/qpvm-sad-04-integrated-whir-settlement.json) (`verifier_mode: "real_tl_whir_slot01_subprocess_via_tradelayer_rust"`).

| Metric | `Mode::Standard` (Keccak-WHIR, Johnson 128-bit) | `Mode::ZeroKnowledge` (`--zk`, Johnson 128-bit) |
|---|---|---|
| Witness size / PoW / Rate | `2^12 = 4,096` / `pow_bits = 20` / `r = 4` | `2^12 = 4,096` / `pow_bits = 20` / `r = 4` |
| `tl-whir-slot01 commit` time | `19.76 ms` | `104.37 ms` |
| Nonce 1 L1 consolidation | **32 inputs** (1 SHRINCS + 31 × 68 B SAD delegates) | **16 inputs** (1 SHRINCS + 15 × 68 B SAD delegates) |
| Nonce 1 L1 weight / vSize | **`8,703 WU` / `2,176 vB` (`68.00 vB/input`)** | **`4,975 WU` / `1,244 vB` (`77.75 vB/input`)** |
| Nonce 1 `OP_RETURN` frame | `79 B` compact `ZK_SETTLE(SeqId(1))` (`<= 80 B`) | `79 B` compact `ZK_SETTLE(SeqId(1))` (`<= 80 B`) |
| Nonce 1 real WHIR proof size | **`42,182 B` (`41.19 KiB`)** (`TLW1`) | **`96,534 B` (`94.27 KiB`)** (`TLW1`) |
| Nonce 1 `tl-whir-slot01 prove` | `156.68 ms` | `109.42 ms` |
| Nonce 1 `TradeLayer-Rust` subprocess verify + apply | **`42.92 ms`** (`Slot01SubprocessVerifier`, `env_clear()`) | **`61.12 ms`** (`Slot01SubprocessVerifier`, `env_clear()`) |
| Nonce 2 (`107 B` full `vault_id`) proof size / verify | `41,670 B` (`40.69 KiB`) / `40.93 ms` | `96,758 B` (`94.49 KiB`) / `47.99 ms` |
| Nonce 2 reuses identical `pinned_commitment_root` | **`true`** (`8d894168...7fa046a`) | **`true`** (`65c4d928...d32a9ace`) |
| Final vault / payees / durable journal reload | `8,800` / `600, 350, 250` / `nonce = 2` / **`true`** | `8,800` / `600, 350, 250` / `nonce = 2` / **`true`** |

---

## 3. Joint Two-Layer Reorg & `vault_seq_id` Reassignment Safety

Exercised end-to-end across BOTH `ProposalConsensusSim` + `RecoverableShrincsWallet` AND real `TradeLayer-Rust` `DurableEconomicChain`:

1. **Fork A:** Mined `ZK_VAULT_CREATE` on Leaf `0` -> Vault A (`seq_id = 1`, `vault_id_a = 7ec3c909...278cfa92`). Proved a real 2^12 Keccak-WHIR settlement bound to `vault_id_a`, `nonce = 1`.
2. **Simultaneous Reorg Rollback + Disk Reload:**
   - `ProposalConsensusSim::reorg_to_height(h_anchor)` detached Fork A; `RecoverableShrincsWallet::reopen_and_recover` confirmed **Leaf `0` stays permanently `Signed`** (never reused across reorgs).
   - `TradeLayer-Rust` `DurableEconomicChain::rollback_to` + drop + `DurableEconomicChain::load(..., Recovery::RejectIncompleteTail)` restored `next_zk_slot01_vault_seq_id() == 1`, `zk_slot01_vault_count() == 0`, and `main_hash == hash_at_anchor`.
3. **Competing Fork B:** Mined distinct `ZK_VAULT_CREATE` on Leaf `1` (monotonic OTS advance) -> Vault B assigned the **same `seq_id = 1`** and same `vk_hash`, but distinct 32-byte `vault_id_b = 8edd2d33...81fded98`.
4. **Reorg Replay Rejection:** Submitted a valid L1 SAD consolidation tx carrying Vault A's compact 79-byte `ZK_SETTLE(SeqId(1))` with a minimal manifest (omitting `vault_id`) so `TradeLayer-Rust` injects Vault B's full 32-byte `vault_id_b` into `tl-whir-slot01 verify` -> **L1 SAD ACCEPTED, real `tl-whir-slot01 verify` REJECTED** (`zk:slot01:rejected:invalid_proof`), **0 balance / nonce / `main_hash` drift**.

---

## 4. Bidirectional Cross-Layer Invalidity Controls (8 Real Attacks, Zero Drift)

### Control A (`VALID_SAD` + `INVALID_WHIR` -> L1 Accepted, Real `TradeLayer-Rust` + `tl-whir-slot01 verify` Reject with 0 Drift)
- **A1 (1-bit-flipped real WHIR proof, re-hashed to bypass pre-check):** L1 `ACCEPT` -> `TradeLayer-Rust` `Slot01SubprocessVerifier` (`tl-whir-slot01 verify`) **`REJECT`** (`zk:slot01:rejected:invalid_proof`), 0 drift.
- **A2 (Rogue dummy-witness real WHIR proof — same passing eval, distinct root `5f77c08d...2c3c45`):** L1 `ACCEPT` -> real `tl-whir-slot01 verify` **`REJECT`** (`zk:slot01:rejected:invalid_proof`), 0 drift.
- **A3 (Rogue `LinearForm` — 1 weight altered in `<lf_hash>.lf.json`):** L1 `ACCEPT` -> real `tl-whir-slot01 verify` **`REJECT`** (`zk:slot01:rejected:invalid_proof`), 0 drift.
- **A4 (`+1` payout tamper reusing valid proof bytes):** L1 `ACCEPT` -> real `tl-whir-slot01 verify` **`REJECT`** (`zk:slot01:rejected:invalid_proof`), 0 drift.
- **A5 (Duplicate `nonce = 1` replay):** L1 `ACCEPT` -> `TradeLayer-Rust` Registry **`REJECT`** (`InvalidZkVaultNonce { expected: 3, got: 1 }`), 0 drift.

### Control B (`INVALID_SAD` + `VALID_WHIR` -> Independently Verified Real WHIR Proof, L1 Rejects Before TradeLayer Admission)
First certified `good_n3` (`proof_hash = 63466fe2...747af63a`, `41,766 B`) independently via standalone `tl-whir-slot01 verify` (`{"valid": true}`, `9.98 ms`), then embedded its valid 79-byte `ZK_SETTLE` `OP_RETURN` into 3 invalid Layer 1 transactions:
- **B1 (Core wire-valid, proposed-consensus-invalid orphan SAD delegate):** `ProposalConsensusSim` **`REJECT`** (`SadRejected(UnsatisfiedTargets)`), **0 L1 height advance, 0 TradeLayer admission or drift**.
- **B2 (1-bit-flipped stateful SHRINCS signature on Input 0):** `ProposalConsensusSim` **`REJECT`** (`InvalidShrincsSignature(0)`), **0 L1 / TradeLayer drift**.
- **B3 (Cross-party `TapBranch(Owner, Counterparty)` `ANYOF` delegation attempt):** Single-party policy guard **`REJECT`** (`CrossPartyAggregationForbidden`), **0 L1 / TradeLayer drift**.

---

## 5. Four-Way Independent Cross-Verification

Verified by [`research/qpvm-sad-04/cross_verify_sad04.py`](../research/qpvm-sad-04/cross_verify_sad04.py) ([`receipts/qpvm-sad-04-cross-verify.json`](../receipts/qpvm-sad-04-cross-verify.json)):

| Fixture | Expected Proposed Consensus | Bitcoin Core v31.1 `bitcoin-tx` | BIP #2435 `delegation.py` | SHRINCVM `impl/shrincs.py` | Standalone `tl-whir-slot01 verify` |
|---|---|---|---|---|---|
| `sad04_std_real_whir_32inputs_compact_n1` | `ACCEPT` | `BIP141_WIRE_SYNTAX_PASS_ONLY` | `PASS` | `PASS` | **`PASS_REAL_TL_WHIR_SLOT01 (42182 B)`** |
| `control_b1_invalid_sad_orphan_delegate_with_valid_whir` | `REJECT_UNSATISFIED_DELEGATE` | **`BIP141_WIRE_SYNTAX_PASS_ONLY`** | **`REJECTED_AS_EXPECTED`** | `N/A_ORPHAN_DELEGATE` | **`PASS_REAL_TL_WHIR_SLOT01 (41766 B)`** |
| `sad04_zk_real_whir_16inputs_compact_n1` | `ACCEPT` | `BIP141_WIRE_SYNTAX_PASS_ONLY` | `PASS` | `PASS` | **`PASS_REAL_TL_WHIR_SLOT01 (96534 B)`** |

Row 2 directly proves that **neither Bitcoin Core BIP 141 wire decoding nor an independently valid real `tl-whir-slot01` WHIR proof establishes proposed L1 SAD consensus acceptance**.

---

## 6. Lean 4 Formal Invariants ([`Lean/IntegratedRealWhirBoundary.lean`](../Lean/IntegratedRealWhirBoundary.lean))

Compiled on pinned `leanprover/lean4:v4.19.0` with **0 errors, 0 warnings, 0 `sorry`, 0 `admit`, 0 custom axioms**:
- `valid_sad_invalid_whir_zero_tl_drift` (0 axioms)
- `invalid_sad_valid_whir_never_admitted` (0 axioms)
- `both_layers_required_for_settlement` (`[propext, Classical.choice, Quot.sound]`)
- `reorg_seq_id_reassignment_blocks_stale_proof` (0 axioms)
- `pinned_root_reused_across_nonces_rejects_rogue_root` (0 axioms)
