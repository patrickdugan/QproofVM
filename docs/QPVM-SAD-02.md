# QPVM-SAD-02: Recoverable SHRINCS Wallet with BIP Draft #2435 Scoped P2MR Delegation

> **Status:** `WALLET_BUILT_AND_QUALIFIED` / `LEAN4_PROVED_ZERO_SORRY` / `SHRINCVM_BIT_EXACT_PARITY` / `BIP2435_AND_CORE31_WIRE_CROSS_VERIFIED`
> **Scope & Non-Activation Notice:** CPU-only local wallet implementation and proposal-aware consensus simulator using synthetic public keys. **Neither BIP 360 (P2MR) nor BIP draft #2435 (Scoped Authorization Delegation) nor proposed PQ script leaf versions (`0xc2` / `0xc4`) are activated on Bitcoin.** No mainnet broadcast, real funds, or modifications to existing `QproofVM` or `TradeLayer-Rust` production paths were made.

---

## 1. Exact Dependency & Implementation Pins

| Component | Repository / Path | Exact Pin |
|---|---|---|
| **Stacked Base PR** | [`patrickdugan/QproofVM#32`](https://github.com/patrickdugan/QproofVM/pull/32) (`research/qpvm-sad-01`) | `30a42a236a02e39274527e92139abb8fe19f46b4` |
| **SAD Proposal** | [`bitcoin/bips` PR #2435](https://github.com/bitcoin/bips/pull/2435/commits/880dfabfb7a50ed905bbbdebfbd82330d74f616e) | `880dfabfb7a50ed905bbbdebfbd82330d74f616e` (`delegation.py`) |
| **SHRINCVM / SHRINCS Reference** | `patrickdugan/SHRINCVM` (`SHRINCS/shrincs-bip`) | `9a04e765197b8699ba694a9e4be7e29d257aae34` (`impl/shrincs.py` SHA-256 `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`) |
| **Rust Wallet Crate (`qpvm-sad-wallet`)** | [`research/qpvm-sad-02/rust/`](../research/qpvm-sad-02/rust/) | Zero external crates (local path dep on `qpvm-sad`), `#![forbid(unsafe_code)]`, Clippy clean on Rust `1.90.0` / `1.99.0` / `1.100.1` |
| **Lean 4 Invariants** | [`Lean/RecoverableShrincsWallet.lean`](../Lean/RecoverableShrincsWallet.lean) | `leanprover/lean4:v4.19.0`, 0 `sorry`, 0 `admit`, 0 custom axioms |
| **External Cross-Verifier** | [`research/qpvm-sad-02/verify_with_shrincvm.py`](../research/qpvm-sad-02/verify_with_shrincvm.py) | Verifies all 6 raw fixtures against `SHRINCVM` `impl/shrincs.py`, BIP #2435 `delegation.py`, and Bitcoin Core `v31.1` `bitcoin-tx` |

---

## 2. Constructed P2MR Wallet Policy & Recovery Geometry

Every receive and change UTXO `i` commits to a native BIP 360 witness v2 (`0x52 0x20 <Root_i>`) P2MR tree with an **independent per-UTXO stateless FIPS 205 `SLH-DSA-SHA2-128f` recovery key** behind a `144`-block relative timelock:

```text
                    Root_i = TapBranch(HotGroup_i, RecoveryLeaf_i)
                   /                                              \
     HotGroup_i = TapBranch(HotLeaf, DelegateLeaf)        RecoveryLeaf_i (depth 1, 0xc4)
     /                                      \             <144> OP_CSV OP_DROP <slh_pk_i> OP_CHECKSIG
HotLeaf (depth 2, 0xc2)             DelegateLeaf (depth 2, 0xea)
<48 B shrincs_pk> OP_CHECKSIG       "" (selector 0x00 -> sibling HotLeaf)
```

- **Hot Source Spend (Input 0):** Spends `HotLeaf` at depth 2 (`[DelegateLeaf, RecoveryLeaf_i]`, `65 B` control block) consuming **1** stateful SHRINCS leaf (`564 B` at balanced `d=2`) and exporting `[HotLeaf, HotGroup_i, Root_i]`.
- **SAD Delegated Spend (Inputs `1..N-1`):** Spends `DelegateLeaf` (`""`) at depth 2 (`[HotLeaf, RecoveryLeaf_j]`, `65 B` control block) -> **exact `68 B` witness per delegating input** (`+32 B` / `+8 vB` vs `36 B` non-recoverable depth-1 delegate). Targets `siblings[0] = HotLeaf`, satisfied by Input 0 even though every UTXO `j` has a distinct `RecoveryLeaf_j` and distinct `Root_j`.
- **Emergency Recovery Spend (Any Single UTXO):** Spends `RecoveryLeaf_i` at depth 1 (`[HotGroup_i]`, `33 B` control block) with `nVersion = 2`, `nSequence = 144`, and a stateless `17,088 B` FIPS 205 `SLH-DSA-SHA2-128f` signature (`17,596 WU` / `4,399 vB`, **0 stateful SHRINCS leaves consumed**). Exports only `[RecoveryLeaf_i, Root_i]`, NEVER `HotLeaf`, so recovering UTXO `i` cannot accidentally delegate unrelated hot UTXOs.
- **Change & Fee Bumping:** Partial spends route change (`>= 546 sats`) to a fresh derived `RecoverableUtxoPolicy` (fresh `utxo_index` and fresh independent SLH-DSA recovery key) and include a zero-value BIP-433 P2A (`0x51024e73`) anchor output for CPFP fee bumping without mutating the signed `SIGHASH_DEFAULT` digest or burning a second OTS leaf.

---

## 3. Explicit Consensus Rule Separation

Our proposal-aware local simulator ([`consensus_sim.rs`](../research/qpvm-sad-02/rust/src/consensus_sim.rs)) tags every check explicitly in every fixture receipt ([`receipts/qpvm-sad-02-tx-fixtures.json`](../receipts/qpvm-sad-02-tx-fixtures.json)):

| Rule Classification | Rules Enforced | Bitcoin Core v31.1 Status |
|---|---|---|
| **Existing Bitcoin Consensus** | `EXISTING_BIP141_144_WIRE_SERIALIZATION`, `EXISTING_UTXO_EXISTENCE_AND_NO_DOUBLE_SPEND`, `EXISTING_VALUE_CONSERVATION`, `EXISTING_BIP68_BIP112_CSV_RELATIVE_TIMELOCK`, `EXISTING_BIP433_P2A_EPHEMERAL_ANCHOR` | Active today (`bitcoin-tx` v31.1 decodes all 6 fixtures with identical `txid`, `wtxid`, `weight`, and `vsize`) |
| **Proposed Consensus Rules (Required for Real Enforcement)** | `PROPOSED_BIP360_P2MR_WITNESS_V2`, `PROPOSED_BIP2435_SAD_DELEGATION`, `PROPOSED_PQ_LEAF_0XC2_SHRINCS`, `PROPOSED_PQ_LEAF_0XC4_CSV_SLH_DSA` | **NOT activated** — unactivated Bitcoin Core treats witness v2 outputs as anyone-can-spend and does not enforce P2MR roots, SAD delegation targets, or SHRINCS/SLH-DSA script verification |

---

## 4. Auditable Weight & Fee Ledger (`N = 1, 8, 32, 128` — 100% Freshly Signed & Verified)

Every transaction in [`receipts/qpvm-sad-02-weight-ledger.json`](../receipts/qpvm-sad-02-weight-ledger.json) was 100% freshly signed and cryptographically verified in pure Rust (`qpvm-sad-wallet::shrincs`, bit-for-bit verified against `SHRINCVM`'s `impl/shrincs.py`) — **zero reused signature geometry**, including all 124 stateless SHRINCS signatures in the `N = 128` single-key exhaustion cliff baseline!

| `N` | Profile (balanced `d=2`, `564 B` stateful / `5,777 B` stateless) | Total B | Weight (WU) | vB | vB / in | Leaves / Stateless | Fee @ 10 sat/vB | Sign (ms) | Verify (ms) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **1** | **SAD Recoverable Wallet** (`68 B`/del) | 794 | **1,115** | 279 | 279.00 | 1 / 0 | 2,790 | 0.74 | 0.20 |
| **1** | SAD No-Recovery Baseline (`36 B`/del) | 730 | 1,051 | 263 | 263.00 | 1 / 0 | 2,630 | 0.71 | 0.13 |
| **8** | **SAD Recoverable Wallet** (`68 B`/del) | 1,557 | **2,739** | **685** | **85.62** | **1 / 0** | **6,850** | **0.80** | **0.41** |
| **8** | SAD No-Recovery Baseline (`36 B`/del) | 1,269 | 2,451 | 613 | 76.62 | 1 / 0 | 6,130 | 0.68 | 0.38 |
| **8** | Independent Stateful Recoverable | 5,876 | 7,058 | 1,765 | 220.62 | 8 / 0 | 17,650 | 9.35 | 1.33 |
| **8** | Single-Key `d=2` Exhaustion Cliff | 26,728 | 27,910 | 6,978 | 872.25 | 4 / 4 | 69,780 | 2,941.98 | 14.62 |
| **32** | **SAD Recoverable Wallet** (`68 B`/del) | 4,173 | **8,307** | **2,077** | **64.91** | **1 / 0** | **20,770** | **1.82** | **1.53** |
| **32** | SAD No-Recovery Baseline (`36 B`/del) | 3,117 | 7,251 | 1,813 | 56.66 | 1 / 0 | 18,130 | 1.92 | 18.76 |
| **32** | Independent Stateful Recoverable | 23,300 | 27,434 | 6,859 | 214.34 | 32 / 0 | 68,590 | 75.09 | 31.81 |
| **32** | Single-Key `d=2` Exhaustion Cliff | 169,264 | 173,398 | 43,350 | 1,354.69 | 4 / 28 | 433,500 | 12,346.16 | 431.44 |
| **128** | **SAD Recoverable Wallet** (`68 B`/del) | 14,637 | **30,579** | **7,645** | **59.73** | **1 / 0** | **76,450** | **2.00** | **2.33** |
| **128** | SAD No-Recovery Baseline (`36 B`/del) | 10,509 | 26,451 | 6,613 | 51.66 | 1 / 0 | 66,130 | 0.78 | 2.00 |
| **128** | Independent Stateful Recoverable | 92,996 | 108,938 | 27,235 | 212.77 | 128 / 0 | 272,350 | 287.70 | 68.68 |
| **128** | Single-Key `d=2` Exhaustion Cliff | 739,408 | 755,350 | 188,838 | 1,475.30 | 4 / 124 | 1,888,380 | 68,363.65 | 265.69 |
| **1** | Emergency CSV + SLH-DSA Recovery | 17,275 | 17,596 | 4,399 | 4,399.00 | **0 / 1** | 43,990 | 250.89 | 8.36 |

### Exact Recovery-Path Overhead & Fee Savings

| `N` | Recovery Overhead (`Rec - NoRec`) | Overhead / Input | Full-Wt. Savings vs Indep. Stateful | Full-Wt. Savings vs `d=2` Exhaustion Cliff | Fee Saved @ 10 sat/vB (vs Indep. / vs Exhaustion) |
|---:|---:|---:|---:|---:|---:|
| **1** | `+64 WU` (`+16.00 vB`) | `+16.00 vB` | 0.00% | 0.00% | `0` / `0` sats |
| **8** | `+288 WU` (`+72.00 vB`) | `+9.00 vB` | **61.19%** | **90.19%** | `10,800` / `62,930` sats |
| **32** | `+1,056 WU` (`+264.00 vB`) | `+8.25 vB` | **69.72%** | **95.21%** | `47,820` / `412,730` sats |
| **128** | `+4,128 WU` (`+1,032.00 vB`) | **`+8.06 vB`** | **71.93%** | **95.95%** | **`195,900` / `1,811,930` sats** |

Formula: exact recovery-path overhead is `64 + 32 * (N - 1)` WU (`+64 WU` on Input 0 going depth `0 → 2` for uniform policy + recovery branch, plus `+32 WU` = `+8 vB` per delegating input `1..N-1` going `36 B → 68 B`).

---

## 5. Atomic Key-State Persistence, Crash Safety & Reorg Qualification

Verified end-to-end in [`tests/wallet_e2e.rs`](../research/qpvm-sad-02/rust/tests/wallet_e2e.rs) (`6/6` integration tests + `2/2` unit tests, [`receipts/qpvm-sad-02-wallet-qualification.json`](../receipts/qpvm-sad-02-wallet-qualification.json)):

1. **Exclusive Signer Lockfile:** `O_CREAT | O_EXCL` (`wallet.lock`) rejects concurrent wallet handles (`ConcurrentSignerLockHeld`).
2. **All 6 Persistence Crash Boundaries Tested (`CrashBoundary`):**
   - `BeforeReservationWrite` & `AfterReservationTmpBeforeWalSync`: secret key untouched; orphan `.tmp` cleaned on reopen; leaf remains `Unused`.
   - `AfterReservationWalSyncBeforeSign`, `AfterSignBeforeSignedTmpWrite`, & `AfterSignedTmpBeforeWalSync`: WAL reservation was durable before crash -> reopen transitions leaf permanently to `BurnedUncertain`, unlocks stranded UTXOs, rejects any reuse on that leaf, and advances cleanly to `leaf + 1`.
   - `AfterCommitBeforeBroadcast`: signed tx durably committed -> reopen surfaces `unbroadcast_signed_txids`, supports idempotent `rebroadcast_cached_tx` with **0 extra leaf burns**, and rejects duplicate `intent_id` signing (`DuplicateSigningAttempt`).
3. **Blockchain Reorgs:** `apply_reorg` restores unspent UTXOs and orphans reorged change outputs while keeping the Monotonic Key-State Plane (`leaves`, `retired`, `sequence`) 100% immutable. Verified both idempotent rebroadcast (0 extra leaves) and conflicting higher-fee replacement (advances strictly to `leaf + 1`, never reuses `leaf`).
4. **Partial Spends, Change Outputs & Stale Delegates:** Spending 3 of 8 UTXOs routes change to a fresh `RecoverableUtxoPolicy` with a new per-UTXO SLH-DSA recovery key; stale delegates without an active source (or referencing an already-spent source) are rejected by consensus; remaining 5 UTXOs + change consolidate cleanly on `leaf + 1`.
5. **Independent CSV + SLH-DSA Recovery & P2A CPFP:** Premature recovery at age `143 < 144` rejected by BIP 68/112 CSV; accepted at age `144` with 0 stateful leaves consumed; P2A CPFP child lifts package feerate from `1.98 → 52.68 sat/vB` without altering parent `txid` or burning another OTS leaf.

---

## 6. Test-Only TradeLayer Collateral Consolidation Adapter

Implemented in [`tradelayer_adapter.rs`](../research/qpvm-sad-02/rust/src/tradelayer_adapter.rs) ([`receipts/qpvm-sad-02-tradelayer-boundary.json`](../receipts/qpvm-sad-02-tradelayer-boundary.json)):
- Consolidates **32 same-policy collateral UTXOs** in **`8,683 WU` (`2,171 vB`, `67.84 vB/in`)** using 1 stateful SHRINCS signature + 31 × 68 B SAD delegates + compact **79-byte `OP_RETURN`** + P2A anchor.
- **Strict boundary verified across 7 negative controls:** tampered WHIR proof, replayed nonce, replayed nullifier, wrong `vk_hash`, missing sidecar, cross-party `TapBranch(Owner, Counterparty)` `ANYOF` aggregation attempt, and invalid/stale Bitcoin L1 SAD witness — all reject with **zero TradeLayer balance, nonce, or `main_hash` drift**.

---

## 7. Lean 4 Formal Invariants ([`Lean/RecoverableShrincsWallet.lean`](../Lean/RecoverableShrincsWallet.lean))

Compiled under `leanprover/lean4:v4.19.0` with **0 errors, 0 warnings, 0 `sorry`, 0 `admit`, 0 custom axioms, 0 `Classical.choice`**:
- `step_consumed_monotone` & `reachable_consumed_monotone`: consumed leaves never revert to `unused` across any transition.
- `ots_non_reuse_across_crashes_and_reorgs`: no reachable execution trace ever signs two distinct messages on the same stateful leaf `k`.
- `crash_then_recover_burns_leaf` & `reorg_preserves_key_plane` (0 axioms): exact crash-burn and reorg key-plane invariance.
- `hot_spend_authenticates_and_exports_hot_leaf`, `delegate_satisfied_across_distinct_recovery_leaves`, `recovery_spend_never_exports_hot_leaf`, & `recovery_rejected_before_csv_maturity`: exact recoverable P2MR authorization & non-leakage proofs.
- `sad_alone_never_implies_tradelayer_accept` (0 axioms) & `tapbranch_anyof_not_cross_party_conjunction` (0 axioms): formal TradeLayer boundary non-interference.

---

## 8. External Cross-Verification Receipt ([`receipts/qpvm-sad-02-shrincvm-cross-verify.json`](../receipts/qpvm-sad-02-shrincvm-cross-verify.json))

All 6 committed raw transaction fixtures (`N = 1, 8, 32, 128`, emergency CSV+SLH-DSA recovery, and 32-input TradeLayer consolidation) independently passed:
- Pinned `SHRINCVM` `impl/shrincs.py` (`shrincs_verify` + 1-bit-flip negative control) on 5/5 SHRINCS fixtures,
- Pinned BIP draft #2435 `delegation.py` (`check_delegations`) on 6/6 fixtures,
- Bitcoin Core `v31.1` `bitcoin-tx -json` wire decoder (`txid`, `wtxid`, `weight`, `vsize` exact match) on 6/6 fixtures.
