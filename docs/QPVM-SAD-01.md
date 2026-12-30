# QPVM-SAD-01: Scoped P2MR Delegation for Batched Post-Quantum Settlement

> **Status:** `LEAN4_PROVED_ZERO_SORRY` / `RUST_RESOLVER_AND_VECTORS_PASS` / `REAL_SLH_DSA_AND_SHRINCS_BENCHMARKS_PASS` / `OTS_LIFECYCLE_AND_FAILURES_PASS`
> **Scope & Non-Activation Notice:** CPU-only research qualification using synthetic public keys and disposable regtest-style BIP 141/144 + BIP 360 transactions. **Neither BIP 360 (P2MR) nor BIP draft #2435 (Scoped Authorization Delegation) is activated on Bitcoin.** No mainnet transactions, real funds, or modifications to existing `QproofVM` production paths were made.

---

## 1. Exact Specification & Implementation Pins

| Component | Repository / Source | Exact Pin |
|---|---|---|
| **Scoped Authorization Delegation (SAD)** | [`bitcoin/bips` PR #2435](https://github.com/bitcoin/bips/pull/2435/commits/880dfabfb7a50ed905bbbdebfbd82330d74f616e) | `880dfabfb7a50ed905bbbdebfbd82330d74f616e` (`bip-scoped-authorization-delegation.md`, `delegation.py`, `test_delegation.py`) |
| **Pay-to-Merkle-Root (P2MR)** | `bitcoin/bips` `bip-0360.mediawiki` | Version `0.13.0` (depth-zero execution restored; witness v2 `0x52 0x20 <32 B>`; control block parity bit `c[0] & 1 == 1`) |
| **SHRINCS Reference** | `patrickdugan/SHRINCVM` (`SHRINCS/shrincs-bip`) | `9a04e765197b8699ba694a9e4be7e29d257aae34` (`impl/shrincs.py` SHA-256 `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`) |
| **SLH-DSA-SHA2-128f Reference** | `patrickdugan/QproofVM` (`qproof-slh-core`) | Pure FIPS 205 SHA2-128f (`32 B` pk, `17,088 B` sig, matching `research/qproof-10/core/src/lib.rs`) |
| **TradeLayer Cross-Reference** | `patrickdugan/TradeLayer-Rust` | Slot `0x01` (`src/zk_slot01.rs`), Slot `0x02`/`0x03` WHIR Proof-of-Inference (`src/zk_slot02.rs`, `docs/TL_WHIR_SERVE_01_DEMO.md`), Slot `0x04` (`src/zk_slot04.rs`), Slot `0x05` (`src/zk_slot05.rs`) |
| **Lean 4 Formal Verifier** | [`Lean/ScopedDelegation.lean`](../Lean/ScopedDelegation.lean) | `leanprover/lean4:v4.19.0` (standalone, zero `sorry`, zero `admit`, zero custom axioms) |
| **Independent Rust Resolver** | [`research/qpvm-sad-01/rust/`](../research/qpvm-sad-01/rust/) | Rust `1.90.0`, zero third-party Cargo crates, `#![forbid(unsafe_code)]`, `cargo clippy --all-targets -- -D warnings` clean |

---

## 2. Executive Qualification Results (`N = 10` Target Check)

Target: **>80% reduction in the signature/delegation component** for 10 same-policy P2MR inputs, reporting **actual full-weight savings separately**.

| PQ Signature Scheme | Sig Size | `N=10` Independent Sig/Del Component | `N=10` SAD Sig/Del Component (1 sig + 9 × 36 B) | **Sig/Del Reduction (`N=10`)** | Target (`>80%`) | `N=10` Full Weight (`Ind → SAD`) | **Actual Full-Weight Savings (`N=10`)** |
|---|---:|---:|---:|---:|:---:|---:|---:|
| **SLH-DSA-SHA2-128f** (FIPS 205) | `17,088 B` | `170,910 B` | `17,415 B` | **89.81%** | **PASS** | `173,196 → 19,359 WU` | **88.82%** |
| **SHRINCS-Stateless** (fallback) | `5,777 B` | `57,800 B` | `6,104 B` | **89.44%** | **PASS** | `60,246 → 8,064 WU` | **86.61%** |
| **SHRINCS-Stateful** (balanced `d=2`) | `564 B` | `5,670 B` | `891 B` | **84.29%** | **PASS** | `8,116 → 2,851 WU` | **64.87%** |

*Notes on witness decomposition:*
- Every delegating input at depth 1 using BIP #2435's empty program shorthand (`""`) requires **exactly 36 bytes** of serialized witness: `1 B` (item count `0x02`) + `1 B` (empty program length `0x00`) + `1 B` (control-block length `0x21`) + `1 B` (control byte `V_DELEGATION | 1`) + `32 B` (sibling hash `B`).
- At `N = 10` for **SHRINCS-Stateful**, full-weight savings (`64.87%`) are lower than signature/delegation savings (`84.29%`) because non-witness base input framing (`10 × 41 B × 4 WU/B = 1,640 WU` plus header/outputs `264 WU`) dominates once signatures shrink to `564 B`. Crucially, SAD also reduces **stateful FXMSS leaf consumption from `N` leaves to `1` leaf**, preventing a depth-2 (4-leaf) SHRINCS key from exhausting on input 4 and falling back to `5,777 B` stateless signatures!

---

## 3. Lean 4 Formal Qualification ([`Lean/ScopedDelegation.lean`](../Lean/ScopedDelegation.lean))

Compiled under `leanprover/lean4:v4.19.0` with automated static rejection of `sorry`, `admit`, and custom `axiom`. All 13 exported theorems depend solely on Lean's standard logical kernel (`propext`, `Quot.sound`, `Classical.choice` where classical case-splitting is used; `export_narrowing_is_soft_fork` is completely axiom-free).

| Theorem | Formal Property Established | Axioms |
|---|---|---|
| `mem_backwardPending_iff` | Exact membership characterization: `h ∈ backwardPending ops txs ↔ ∃ i < len, target(i) = some h ∧ ∀ j < i, h ∉ exports(j)` | `[propext, Classical.choice, Quot.sound]` |
| `backwardPending_empty_iff_declarative` | Backward pending-target scan returns `[]` iff declarative BIP #2435 target rule holds | `[propext, Classical.choice, Quot.sound]` |
| `checkDelegationsBackward_iff_declarative` | Full executable verifier (`checkInputWellFormed` + empty backward scan) ↔ `DeclarativeValid` (soundness & completeness) | `[propext, Classical.choice, Quot.sound]` |
| `fused_step_equiv` & `backwardPendingFused_empty_iff_declarative` | Proves BIP #2435's fused single-pass optimization (skipping self-export removal of `path[b]` for ancestor/root selectors before re-adding `target`) is bit-for-bit equivalent across every well-formed transaction | `[propext, Classical.choice, Quot.sound]` |
| `strict_ordering_no_self_satisfy` | No single-input active delegation can satisfy itself (even `0xff` or `0x01` whose `target ∈ exports`) | `[propext, Quot.sound]` |
| `strict_ordering_no_forward_ref` | Reversed `[delegate, source]` is rejected even when `source` exports `delegate`'s target | `[propext, Quot.sound]` |
| `transitive_delegation_valid` | Formalizes multi-hop chains `i < j < k` (`k → j → i`) where intermediate active delegates export enclosing subtrees | `[propext, Quot.sound]` |
| `export_within_authenticated_root` | Authenticated path scope: every exported hash `H ∈ exports(inp)` lies strictly within `Subtree ops inp.spentRoot H` | `[propext]` |
| `non_circular_grounding` | Strong induction on input index `i`: every exported hash `H` at index `i` grounds via a strictly decreasing chain in a non-delegating input `k ≤ i` whose selected leaf lies in `Subtree ops H` | `[propext]` |
| `no_delegation_only_bootstrap` | Rules out all delegation-only authorization cycles of arbitrary length (including depth-0 `0xff` and mutual nested copies) | `[propext]` |
| `export_narrowing_is_soft_fork` | Narrowing exports of reserved selectors (`0x81..=0xfe`) is strictly a soft-fork tightening | **None (0 axioms)** |

---

## 4. Reference Vector Replay & Independent Rust Resolver

Verified via **three independent paths**:
1. Upstream Python `unittest` suite (`python -m unittest discover -s bip-scoped-authorization-delegation -p test_delegation.py`): **9/9 PASS**.
2. Zero-dependency Rust crate `qpvm-sad` (`cargo test --release`): **11/11 PASS** (`5` unit + `6` integration tests), including:
   - Pure-Rust BIP 340 Schnorr + BIP 341/342 `TapSighash` replay of the published BIP draft #2435 transaction (`txid = aff08c39...066756`, `sighash = 26d98c30...25b89e76`) and all **4 published mutations**.
   - All **12 scope-resolution table vectors**, the 6-input interleaved reverse-scan diagram (`5→3→1`, `4→2→0`), depth-128 ancestor delegation under distinct roots, nested sibling delegation (`R2 = TapBranch(R1, D)`), provisional removal rollback on root mismatch, and reserved selectors `0x81..=0xfe`.
   - **200 randomized multi-input P2MR DAG fuzz cases** asserting `check_delegations_backward.is_ok() == check_delegations_declarative.is_ok()` with zero divergences.
3. Receipt: [`receipts/qpvm-sad-01-bip2435-vectors.json`](../receipts/qpvm-sad-01-bip2435-vectors.json) (**17/17 PASS**).

---

## 5. Exact Resource Ledger (1, 2, 8, 10, 32, and 128 Eligible Inputs)

All synthetic transactions are valid BIP 141/144 SegWit v2 (`OP_2 <32 B>`) transactions with 1 P2MR settlement output plus 1 zero-value BIP-433 P2A (`0x51024e73`) CPFP anchor output (`base_bytes = 66 + 41*N` for `N < 253`). Every transaction separates:
- **Base tx bytes** (`4 WU/B`),
- **Script & P2MR control-block witness bytes** (`37 B/source` for 32 B SLH-DSA pk, `53 B/source` for 48 B SHRINCS pk),
- **Signature & delegation witness bytes** (`17,091 B` / `5,780 B` / `567 B` per source signature vs **36 B** per depth-1 delegate).

Machine-readable ledger: [`receipts/qpvm-sad-01-resource-ledger.json`](../receipts/qpvm-sad-01-resource-ledger.json).

### 5.1 FIPS 205 `SLH-DSA-SHA2-128f` (`32 B` pk, `17,088 B` sig — 100% individually signed & verified in Rust `--release`)

| `N` | Mode | Base B | Script+CB B | Sig/Del B | Total B | Weight (WU) | vB | Sign (ms) | Verify (ms) | Verify Hashes | Sig/Del Red. | Full Wt. Red. | Verify Speedup |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **1** | Indep. | 107 | 37 | 17,091 | 17,238 | 17,559 | 4,390 | 92.12 | 4.60 | 6,158 | — | — | — |
| **1** | SAD | 107 | 37 | 17,091 | 17,238 | 17,559 | 4,390 | 89.23 | 5.33 | 6,143 | 0.00% | 0.00% | 0.86× |
| **2** | Indep. | 148 | 74 | 34,182 | 34,408 | 34,852 | 8,713 | 182.36 | 10.31 | 12,451 | — | — | — |
| **2** | SAD | 148 | 37 | 17,127 | 17,315 | 17,759 | 4,440 | 106.44 | 6.26 | 5,903 | **49.89%** | **49.04%** | 1.65× |
| **8** | Indep. | 394 | 296 | 136,728 | 137,428 | 138,610 | 34,653 | 774.07 | 43.05 | 48,904 | — | — | — |
| **8** | SAD | 394 | 37 | 17,343 | 17,777 | 18,959 | 4,740 | 88.62 | 4.94 | 6,143 | **87.32%** | **86.32%** | 8.71× |
| **10** | Indep. | 476 | 370 | 170,910 | 171,768 | 173,196 | 43,299 | 951.31 | 50.78 | 61,865 | — | — | — |
| **10** | SAD | 476 | 37 | 17,415 | 17,931 | 19,359 | 4,840 | 83.98 | 5.06 | 6,098 | **89.81%** | **88.82%** | 10.03× |
| **32** | Indep. | 1,378 | 1,184 | 546,912 | 549,508 | 553,642 | 138,411 | 6,429.95 | 420.92 | 197,596 | — | — | — |
| **32** | SAD | 1,378 | 37 | 18,207 | 19,625 | 23,759 | 5,940 | 218.63 | 15.44 | 6,038 | **96.67%** | **95.71%** | 27.27× |
| **128** | Indep. | 5,314 | 4,736 | 2,187,648 | 2,197,828 | 2,213,770 | 553,443 | 29,712.15 | 1,296.69 | 795,109 | — | — | — |
| **128** | SAD | 5,314 | 37 | 21,663 | 27,017 | 42,959 | 10,740 | 195.16 | 9.42 | 6,023 | **99.01%** | **98.06%** | **137.61×** |

*Block-capacity takeaway:* At `N = 128`, independent `SLH-DSA-SHA2-128f` consumes **`2.214 MWU` (55.3% of an entire 4 MWU Bitcoin block)**; SAD compresses it to **`42,959 WU` (1.07% of a block)** with `sad_max_pending_keys = 1` and `254` set operations (`< 1 ms` resolver overhead).

### 5.2 `SHRINCS-Stateless` (`48 B` pk, `5,777 B` sig — pinned `SHRINCS/shrincs-bip@9a04e765` + dual Rust/Python SAD verify)

| `N` | Mode | Base B | Script+CB B | Sig/Del B | Total B | Weight (WU) | vB | Verify (ms) | Peak Verify Heap | Sig/Del Red. | Full Wt. Red. | Verify Speedup |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **1** | Indep. / SAD | 107 | 53 | 5,780 | 5,943 | 6,264 | 1,566 | 113.05 / 90.24 | 19.9 / 19.7 KB | 0.00% | 0.00% | 1.25× |
| **2** | Indep. → SAD | 148 | 106 → 53 | 11,560 → 5,816 | 11,818 → 6,020 | 12,262 → 6,464 | 3,066 → 1,616 | 232.00 → 98.92 | 19.8 → 19.6 KB | **49.69%** | **47.28%** | 2.35× |
| **8** | Indep. → SAD | 394 | 424 → 53 | 46,240 → 6,032 | 47,068 → 6,482 | 48,250 → 7,664 | 12,063 → 1,916 | 941.96 → 105.52 | 19.6 → 19.6 KB | **86.96%** | **84.12%** | 8.93× |
| **10** | Indep. → SAD | 476 | 530 → 53 | 57,800 → 6,104 | 58,818 → 6,636 | 60,246 → 8,064 | 15,062 → 2,016 | 805.69 → 166.79 | 19.6 → 19.5 KB | **89.44%** | **86.61%** | 4.83× |
| **32**\* | Indep. → SAD | 1,378 | 1,696 → 53 | 184,960 → 6,896 | 188,068 → 8,330 | 192,202 → 12,464 | 48,051 → 3,116 | 4,626.57 → 389.01 | 19.6 → 19.6 KB | **96.27%** | **93.52%** | 11.89× |
| **128**\* | Indep. → SAD | 5,314 | 6,784 → 53 | 739,840 → 10,352 | 752,068 → 15,722 | 768,010 → 31,664 | 192,003 → 7,916 | 11,560.98 → 492.71 | 19.6 → 19.6 KB | **98.60%** | **95.88%** | **23.46×** |

*\*Scope note:* All 6 SAD batches (`N = 1..128`) and independent baselines `N = 1, 2, 8, 10` were 100% individually freshly signed (`mean = 36.26 s/sig` in pure-Python FORS+C/WOTS+C) and cryptographically verified. For `N = 32, 128` independent baselines, exact BIP 141 wire transactions were assembled from the verified `N = 10` `5,777 B` signature pool and verified with `N` full `shrincs_verify` calls plus Rust `qpvm_sad_sim verify-raw` and Python `delegation.py`.

### 5.3 `SHRINCS-Stateful` (`48 B` pk, `564 B` sig, balanced `d=2` — 100% individually signed & verified)

| `N` | Mode | Base B | Script+CB B | Sig/Del B | Total B | Weight (WU) | vB | Sign (ms) | Verify (ms) | Leaves Used | Peak Heap (Verify) | Sig/Del Red. | Full Wt. Red. | Verify Speedup |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **1** | Indep. / SAD | 107 | 53 | 567 | 730 | 1,051 | 263 | 110.17 / 102.28 | 13.04 / 14.51 | 1 / 1 | 7.1 / 7.1 KB | 0.00% | 0.00% | 0.90× |
| **2** | Indep. → SAD | 148 | 106 → 53 | 1,134 → 603 | 1,392 → 807 | 1,836 → 1,251 | 459 → 313 | 203.48 → 96.44 | 21.09 → 11.52 | 2 → 1 | 7.0 → 7.0 KB | **46.83%** | **31.86%** | 1.83× |
| **8** | Indep. → SAD | 394 | 424 → 53 | 4,536 → 819 | 5,364 → 1,269 | 6,546 → 2,451 | 1,637 → 613 | 668.82 → 150.04 | 138.18 → 9.36 | 8 → 1 | 6.9 → 6.9 KB | **81.94%** | **62.56%** | 14.76× |
| **10** | Indep. → SAD | 476 | 530 → 53 | 5,670 → 891 | 6,688 → 1,423 | 8,116 → 2,851 | 2,029 → 713 | 1,013.14 → 93.51 | 107.27 → 9.31 | 10 → 1 | 6.9 → 6.9 KB | **84.29%** | **64.87%** | 11.52× |
| **32** | Indep. → SAD | 1,378 | 1,696 → 53 | 18,144 → 1,683 | 21,252 → 3,117 | 25,386 → 7,251 | 6,347 → 1,813 | 2,789.73 → 82.87 | 333.21 → 9.29 | 32 → 1 | 6.9 → 6.9 KB | **90.72%** | **71.44%** | 35.88× |
| **128** | Indep. → SAD | 5,314 | 6,784 → 53 | 72,576 → 5,139 | 84,804 → 10,509 | 100,746 → 26,451 | 25,187 → 6,613 | 10,641.17 → 83.99 | 1,396.41 → 15.70 | **128 → 1** | 25.1 → 25.0 KB | **92.92%** | **73.74%** | **88.96×** |

*Stateful exhaustion cliff eliminated:* Without SAD, a single depth-2 (4-leaf) SHRINCS key spending `N = 128` inputs exhausts its 4 stateful leaves on inputs `0..3` and falls back to `124` stateless signatures (`124 × 5,780 = 716,720 B`, total weight `749,854 WU`). With SAD, the **same depth-2 key spends all 128 inputs in 1 stateful leaf (`26,451 WU`) — a 96.47% full-weight reduction against single-key stateful exhaustion!**

### 5.4 Signed Synthetic Transaction Receipts ([`receipts/qpvm-sad-01-tx-receipts.json`](../receipts/qpvm-sad-01-tx-receipts.json))

| Scheme | `N` | `txid` | `wtxid` | Weight (WU) | Raw SHA-256 (first 16 hex) | Verifiers |
|---|---:|---|---|---:|---|---|
| `SLH-DSA-SHA2-128f` | 2 | `0072bd28...acf3ef072` | `0147508a...7ddf0b977` | 17,759 | `1d6ab92878d7aa8f` | Rust + SLH-DSA |
| `SLH-DSA-SHA2-128f` | 10 | `6705bdf0...cfbc6f834c6` | `35124db1...5efda092` | 19,359 | `ef58c5d0d8745e2f` | Rust + SLH-DSA |
| `SLH-DSA-SHA2-128f` | 128 | `a73eef04...e37b6bf3cc` | `2e8acbb5...1fe36efa7` | 42,959 | `12c9d3d67a741812` | Rust + SLH-DSA |
| `SHRINCS-Stateful-d2` | 2 | `eddabdb5...fb4390f11c` | `dacb5740...498c79e1a1` | 1,251 | `5d16e86000681e38` | Rust + Py BIP2435 + SHRINCS |
| `SHRINCS-Stateful-d2` | 10 | `6760e7e9...af05755b03` | `56063ce0...aa78780f8d` | 2,851 | `b7c1adbb7c86e37c` | Rust + Py BIP2435 + SHRINCS |
| `SHRINCS-Stateful-d2` | 128 | `28c62ca1...0235d90faf` | `cf1bc2f4...9e5559d65e` | 26,451 | `eb421317e24429ab` | Rust + Py BIP2435 + SHRINCS |
| `SHRINCS-Stateless` | 2 | `6f1a93d8...9b8d530c65` | `3d0a2b38...fb61daba5b` | 6,464 | `618da660ac00960a` | Rust + Py BIP2435 + SHRINCS |
| `SHRINCS-Stateless` | 10 | `866f5814...8f3c3de027` | `52c96700...77ab5a18b` | 8,064 | `05ac1c77975362f6` | Rust + Py BIP2435 + SHRINCS |
| `SHRINCS-Stateless` | 128 | `d39e537f...1309206824` | `9adeb849...de03e74d7` | 31,664 | `3df84cdbd15d6f03` | Rust + Py BIP2435 + SHRINCS |

---

## 6. One-Time-Key (OTS / Stateful SHRINCS) Lifecycle & Failure Qualification

Implemented in [`research/qpvm-sad-01/rust/src/lifecycle.rs`](../research/qpvm-sad-01/rust/src/lifecycle.rs) and verified by [`tests/sad_qualification.rs`](../research/qpvm-sad-01/rust/tests/sad_qualification.rs) + [`receipts/qpvm-sad-01-lifecycle-failures.json`](../receipts/qpvm-sad-01-lifecycle-failures.json) (**12/12 PASS**).

### 6.1 Lifecycle Architecture
1. **Atomic Batch Spending:** All `N` UTXOs sharing a P2MR signing leaf `HotLeaf` are spent in ONE transaction with `SIGHASH_DEFAULT` (committing to all `N` input outpoints, amounts, spent scriptPubKeys, sequences, and all outputs). Input `0` spends `HotLeaf` consuming **1** stateful leaf; inputs `1..N-1` spend `V_DELEGATION` (`0x00 || salt_i` or empty shorthand `""`).
2. **Store-then-Sign Durable Retirement (`DurableOtsKeyStore`):** Before invoking secret key material, the signer writes and `fsync`s an atomic hash-chained journal marking leaf `k` as `BurnedUncertain`. Only after durable persistence does it sign and transition leaf `k` to `Released`. A strict 1-leaf OTS key **auto-retires immediately** upon release. A simulated crash between burn and release (`FaultPoint::CrashAfterDurableBurn`) leaves leaf `k` permanently `BurnedUncertain` across disk reloads, preventing any second signature on leaf `k`.
3. **Premature Retirement Guard:** Voluntary retirement is rejected (`PrematureRetirementAttempt`) if unspent batch UTXOs remain without an explicit emergency override, preventing self-inflicted stranding of subset-delegating outputs (per BIP #2435 §"Wallets and light clients").
4. **Independent Per-UTXO Recovery Paths (`RecoverableP2mrPolicy`):** Every output commits to `Root = TapBranch(TapBranch(HotLeaf, DelegateLeaf_i), RecoveryLeaf)`, where `RecoveryLeaf = <144> OP_CSV OP_DROP <backup_slh_pk> OP_CHECKSIG_PQ` (adds 1 Merkle level = `+32 B` per delegate, `68 B` vs `36 B` minimum). If the hot OTS key is retired prematurely, corrupted, or burned on a partial spend, **every remaining UTXO can be spent independently via its stateless SLH-DSA recovery branch** without ever touching the retired OTS key.
5. **Replacement Transactions (RBF) & Fee Sponsorship:**
   - **Forbidden:** Naive RBF reusing a burned/released OTS leaf (`RbfReusesOneTimeLeaf`) — leaks WOTS+C secret chains!
   - **Safe Fee Bumping (0 extra PQ signatures):** Include a zero-value **BIP-433 P2A ephemeral anchor (`0x51024e73`)** in the `SIGHASH_DEFAULT` parent and attach a **TRUC v3 CPFP child** funded by any third-party fee sponsor. Parent `txid` and `SIGHASH_DEFAULT` digest remain 100% immutable!
   - **Safe Multi-Leaf RBF:** When using a multi-leaf SHRINCS key (`d ≥ 2`), RBF is permitted ONLY on a strictly fresh leaf `counter + 1` after durably retiring `counter`, OR via the stateless fallback branch.
   - **Fee Sponsorship Coverage Rule:** Third-party sponsor inputs are safe either via **P2A + CPFP** OR as a co-signed non-P2MR input bound inside the source's `SIGHASH_DEFAULT`. **`SIGHASH_ANYONECANPAY` is strictly forbidden**: our integration test proves empirically that under `SIGHASH_ALL | SIGHASH_ANYONECANPAY`, an attacker can splice an unrelated `500,000`-sat eligible delegating UTXO into the transaction without invalidating input 0's signature, siphoning 100% of its value to miner fees!

### 6.2 Tested Failure Matrix (12/12 PASS)
- Absent source (sibling, depth-0 `0xff`, forward reference, mutual delegation cycle, missing transitive hop) → `UnsatisfiedTargets`
- Wrong subtree / unauthenticated control-block sibling (`TapBranch(alice, bob)` does not export `bob`; leaf `D` does not export `D`; salted root mismatch) → `UnsatisfiedTargets`
- Insufficient signature coverage (`ANYONECANPAY`, `NONE`, `SINGLE`, invalid hash type `0x04`) → rejected pre-burn
- Reserved selectors (`0x81..=0xfe`): succeed with stack args/annex and export `path[0..=depth]`; wallets MUST NOT treat them as authorization checks
- Control-block framing (`c[0] & 1 == 0`, depth 129 `> 4097 B`, annex without control block, `selector > depth`) → `P2mrParse` / `SelectorExceedsDepth`
- Pending-key early rejection cap (`bip2435_pending_key_cap(400, false) = 1`) → `PendingKeyCapExceeded`
- Premature key retirement & crash-after-burn reload & naive OTS RBF reuse → `PrematureRetirementAttempt` / `LeafAlreadyConsumed` / `RbfReusesOneTimeLeaf`

---

## 7. TradeLayer Security Boundary Model (Vault Settlement & WHIR Inference Batching)

Cross-referencing `patrickdugan/TradeLayer-Rust` (`src/zk_slot01.rs`, `src/zk_slot02.rs`, `src/zk_slot04.rs`, `src/zk_slot05.rs`, and `docs/TL_WHIR_SERVE_01_DEMO.md`), Scoped P2MR Delegation operates **strictly at Bitcoin L1 input authorization** and MUST preserve every existing TradeLayer settlement trust boundary.

| TradeLayer Surface | Safe SAD Reuse Scope | Strict Boundary / What SAD Does **NOT** Provide |
|---|---|---|
| **L1 PQ Vault Custody Consolidation & Unilateral Exits** (batching multiple P2MR collateral UTXOs of one vault owner / operator) | **HIGH VALUE / SAFE:** One owner sweeps `N` same-policy P2MR collateral UTXOs (e.g., 10–128 deposit UTXOs into one consolidated vault or unilateral exit) with **1 PQ signature + `(N-1) × 36 B` delegates** under `SIGHASH_DEFAULT` + P2A CPFP anchor. Cuts 128-input SLH-DSA exit weight by **98.06%** and saves `127` stateful SHRINCS leaves. | **No L2 State Continuity:** SAD is strictly intra-transaction (`j < i` in one tx). TradeLayer's positional `vin[0]`/`vout[0]`/`vout[1]` vault rotation (`V_1 → V_2 → V_3`), 7-block challenge windows, and OTS non-reuse remain enforced independently by TradeLayer consensus and the wallet's `DurableOtsKeyStore`. |
| **Slot `0x01` (`ZK_VAULT_CREATE` `0x27` / `ZK_SETTLE` `0x28`, `TLW1`)** | **SAFE FOR CARRIER FUNDING ONLY:** A vault operator funding multiple `ZK_VAULT_CREATE` UTXOs in one batch, or an unprivileged relayer consolidating multiple fee UTXOs to pay for `ZK_SETTLE` anchor transactions, may reuse one P2MR PQ signature across their own inputs. | **SAD ≠ Proof Validity:** A valid BIP #2435 delegation proves ONLY that an earlier Bitcoin input satisfied a P2MR script subtree. It NEVER validates `Slot01PublicInputs`, `vk_hash`, `pinned_commitment_root`, `linear_form_hash`, `payout_commitment`, or `nonce == vault.nonce + 1`. TradeLayer nodes MUST still execute `tl-whir-slot01 verify` on the content-addressed sidecar. |
| **Slot `0x02`/`0x03` WHIR Proof-of-Inference Metered Serving (`SERVE_ESCROW_CREATE` `0x29` / `SERVE_SETTLE` `0x2a`, `TLWI`)** | **SAFE FOR SAME-PARTY BATCHING:** (a) A single **buyer** funding/topping up multiple P2MR-backed inference escrows or batching carrier UTXOs in one tx; (b) a single **provider** sweeping `N` settled L1 P2MR payout UTXOs across epochs in one batched tx (cutting `N = 10` SLH-DSA sweep weight by **88.82%**); (c) a **relayer** consolidating fee inputs while anchoring compact `47 B` `SERVE_SETTLE` OP_RETURN frames. | **Keyless Settlement Boundary Intact:** In Slot `0x03`, `SERVE_SETTLE` (`0x2a`) is **keyless** — any unprivileged relayer can submit the OP_RETURN frame pointing to `bundle_hash`, and payout release depends solely on `tl-whir-infer verify` (`model_commitment`, `tokenizer_hash`, `authorized_prompt_root`, `output_commitment`, `generated_tokens`, `spent_request_hashes`). Confusing relayer P2MR delegation with buyer/provider escrow authorization would break keyless settlement! |
| **Multi-Party Settlement (Slot `0x04` Buyer/Seller BTC Clearing & Slot `0x05` Multi-Worker CompactRSI Bounties)** | **SAME-PARTY SUB-BATCHES ONLY:** One Seller funding 10 Slot `0x04` orders, or one Sponsor funding 10 Slot `0x05` research challenges, can delegate across their own same-policy inputs. | **SAD ≠ Cross-Party Signature Aggregation:** Putting Party A (`Buyer`) and Party B (`Seller`) as sibling leaves inside `TapBranch(A, B)` creates an **`ANYOF(A, B)` disjunction**, NEVER an `A ∧ B` multisig! As verified in `tests/sad_qualification.rs::reserved_selectors_and_tradelayer_anyof_boundary`, Party A alone satisfies a delegate targeting `TapBranch(A, B)`. Multi-party conjunction still requires a joint signing leaf (e.g., threshold/multisig script inside one leaf) or distinct per-party signing inputs (`Input 0 = Party A`, `Input 1 = Party B`, later inputs delegating to their respective owner's leaf). |

### Non-Claims & Limitations
1. **No Activation Claim:** BIP 360 and BIP draft #2435 are unactivated soft-fork drafts. Leaf version `0xea` (delegation) and `0xc2` (synthetic PQ CHECKSIG) are test-only placeholders.
2. **No Mainnet / Live Core Consensus Enforcement:** Current Bitcoin Core binaries do not enforce P2MR script execution or BIP #2435 delegation rules on regtest/testnet/mainnet; all qualification runs use our independent Rust/Lean/Python verifiers over exact BIP 141/144 + BIP 360 wire serializations.
3. **Host-Level Durability Assumption:** `DurableOtsKeyStore` models atomic local filesystem persistence (`write + fsync + rename`), not hardware rollback-resistant monotonic counters (TPM / secure element). Production stateful SHRINCS signers MUST follow `SHRINCVM`'s `docs/state.md` hardware/redundant storage guidelines.
4. **Pure-Python SHRINCS-Stateless Runtime:** The pinned upstream `shrincs.py` reference takes ~`18–96 s` per stateless signature in pure Python; production C/Rust implementations will scale verification/signing latency down proportionally while preserving identical wire byte/weight reductions.
