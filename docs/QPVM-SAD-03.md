# QPVM-SAD-03: Multi-Batch Recovery Lifecycle Qualification & TradeLayer Slot 0x01 WHIR Consolidation Backend

> **Status:** `MULTI_BATCH_RECOVERY_PASS` / `FIVE_SIGNER_RESTARTS_ZERO_STRANDED` / `TRADELAYER_SLOT01_WHIR_BOUNDARY_PASS` / `LEAN4_PROVED_ZERO_SORRY`
> **Scope & Non-Activation Notice:** CPU-only local qualification stacked on [`QproofVM#33`](https://github.com/patrickdugan/QproofVM/pull/33) (`research/qpvm-sad-02` @ `15938f116817396eed5c043dbf42078b48dd9bea`). **Neither BIP 360 (P2MR) nor BIP draft #2435 (SAD) nor proposed PQ leaf versions (`0xc2`/`0xc4`) are activated on Bitcoin.** Bitcoin Core `bitcoin-tx` checks verify **BIP 141/144 wire syntax only** and do **NOT** establish proposed-script consensus acceptance (demonstrated explicitly via a wire-valid, proposed-consensus-invalid negative control).

---

## 1. Multi-Batch Recovery Lifecycle & Signer-Restart Qualification

Executed end-to-end by [`multi_batch_recovery.rs`](../research/qpvm-sad-03/rust/src/multi_batch_recovery.rs) ([`receipts/qpvm-sad-03-multi-batch-recovery.json`](../receipts/qpvm-sad-03-multi-batch-recovery.json)):

### Full Multi-Epoch Timeline Exercised (5 Real On-Disk Signer Restarts)
1. **Batch 1 Funding (`h = 101`, `12` UTXOs = `1,200,000` sats, `csv = 144`):** Partial spend of 4 UTXOs on **Leaf 0** (`320,000` external + Change **C1** @ `h = 102`, fresh SLH-DSA recovery key) -> **Restart #1** confirms Leaf 0 `SIGNED` + 9 unspent UTXOs (`8` Batch 1 + `C1`).
2. **Batch 2 Funding (`h = 111`, `10` UTXOs = `1,000,000` sats, `csv = 144`):** Inject `AfterReservationWalSyncBeforeSign` crash on **Leaf 1** -> **Restart #2** permanently marks Leaf 1 `BURNED_UNCERTAIN` and unlocks all 6 UTXOs -> mixed spend across Batch 1 + `C1` + Batch 2 on **Leaf 2** confirms.
3. **Chain Reorg (`reorg_to_height(111)`) + Restart #3:** Detached Leaf 2 spend restores UTXOs while keeping Leaf 0 (`SIGNED`), Leaf 1 (`BURNED_UNCERTAIN`), and Leaf 2 (`SIGNED`) strictly monotonic -> replacement spend of 8 UTXOs consumes **Leaf 3 (final stateful leaf of `d=2`)** creating Change **C3** (`175,000` sats @ `h = 112`).
4. **Restart #4 & Hot-Key Exhaustion/Retirement:** `remaining_stateful_leaves == 0`; hot key enters recovery-only mode (`allow_recovery_only = true`), leaving **12 unspent UTXOs across 3 staggered confirmation heights** (`4` Batch 1 @ `101`, `7` Batch 2 @ `111`, `1` Change C3 @ `112`).
5. **Staggered CSV + Per-UTXO SLH-DSA Recovery + Restart #5:**
   - At `h = 244` (age `143 < 144`): all 3 cohorts rejected by BIP 68/112 CSV (`CsvTimelockNotSatisfied`).
   - At `h = 245` (Batch 1 age `144`): all 4 Batch 1 UTXOs recover into **Epoch-2 Wallet** (`17,596 WU` / `4,399 vB` each, **0 stateful leaves**), **Restart #5** verifies mid-recovery crash + idempotent cached recovery rebroadcast, Batch 2 remains CSV-locked, and cross-batch recovery delegation (Batch 1 recovery attempting to delegate Batch 2) is rejected (`UnsatisfiedTargets`).
   - At `h = 255`: all 7 Batch 2 UTXOs recover into Epoch-2 Wallet while Change C3 (`h = 112`, age `143 < 144`) remains CSV-locked.
   - At `h = 262`: Change **C3** recovers via its own independent per-UTXO SLH-DSA recovery key into Epoch-2 Wallet.
6. **Epoch-2 SAD Consolidation (`12` recovered UTXOs):** Epoch-2 Recoverable SHRINCS Wallet consolidates all 12 recovered UTXOs (`1,215,000` sats) in **1 stateful SHRINCS signature + 11 × 68 B SAD delegates** (`3,667 WU` / `917 vB` = **`76.42 vB/input`**).

### Conservation & Invariant Summary
- **Funded:** `2,200,000` sats = `920,000` hot external + `5,000` hot fees + `1,215,000` recovered to Epoch-2 + `60,000` recovery fees -> **`0` stranded satoshis**.
- **Epoch-1 Final Leaf States:** `Leaf 0 = SIGNED`, `Leaf 1 = BURNED_UNCERTAIN`, `Leaf 2 = SIGNED`, `Leaf 3 = SIGNED` (**0 OTS leaf reuse across 5 restarts, 1 crash, 1 reorg, and 12 emergency recoveries**).

---

## 2. TradeLayer Slot 0x01 WHIR Settlement Backend (Independent SAD + Independent WHIR)

Implemented in [`whir_backend.rs`](../research/qpvm-sad-03/rust/src/whir_backend.rs) matching `patrickdugan/TradeLayer-Rust` (`src/zk_slot01.rs`) wire formats (`ZK_VAULT_CREATE` `0x27` 48 B, compact `ZK_SETTLE` `0x28` 79 B `SeqId` and 107 B `Full`) and exact Keccak-256 commitments (`vault_id`, `payout_commitment`, `proof_hash`, `vk_hash`):

- **L1 Collateral Consolidation Backend (`receipts/qpvm-sad-03-whir-settlement.json`):** Consolidates **32 owner P2MR collateral UTXOs** in **`8,671 WU` (`2,168 vB`, `67.75 vB/in`)** using 1 stateful SHRINCS sig + 31 × 68 B SAD delegates + compact **79 B `ZK_SETTLE(SeqId(1))` `OP_RETURN`** + P2A CPFP anchor.
- **Independent WHIR Verification (`WhirVerifierMode`):**
  - Supports **real external `tl-whir-slot01 verify` subprocess execution** (`Command::env_clear()`, passing on-chain `vault.vk_hash`, `<vk_hash>.policy.json`, `<lf_hash>.lf.json`, resolved full 32 B `vault_id` public inputs, and `<proof_hash>.proof`) whenever `TL_WHIR_SLOT01_BIN` is provided.
  - Defaults to `deterministic_slot01_policy_verifier` in offline zero-dep Rust CI (honestly tagged in every receipt; enforces identical `TLW1` magic, `vk_hash`, `pinned_commitment_root`, `linear_form_hash`, `ExactBaseField` `c1 == c2 == 0` predicate, full 32 B `vault_id`, `nonce`, and `payout_commitment` checks).
- **Verified Settlement & 6 Negative Controls (`tests/sad03_e2e.rs`):**
  - Valid compact 79 B `SeqId(1)` (`nonce=1`, dynamic payouts `500/300/200` to `payee_a/b/c`) AND valid full 107 B `vault_id` (`nonce=2`, reusing the same pinned commitment root) both settle cleanly.
  - Rejected with **zero TradeLayer balance, nonce, or `main_hash` drift**: (1) 1-bit-flipped `TLW1` proof, (2) rogue dummy-witness commitment root, (3) non-zero Goldilocks extension limb `c1 = 1`, (4) reorg rollback + competing Vault B reusing `seq_id = 1` (blocked because verifier binds Vault B's full 32 B `vault_id`), (5) cross-party `TapBranch(Owner, Counterparty)` `ANYOF` aggregation, and (6) wire-valid / consensus-invalid orphan delegate.

---

## 3. Core Wire Decoding vs Proposed Consensus Acceptance

Cross-verification receipt [`receipts/qpvm-sad-03-cross-verify.json`](../receipts/qpvm-sad-03-cross-verify.json) explicitly tests **3 raw fixtures**:

| Fixture | Expected Proposed Consensus | Bitcoin Core v31.1 `bitcoin-tx` | BIP #2435 `delegation.py` | SHRINCVM `impl/shrincs.py` |
|---|---|---|---|---|
| `epoch2_post_recovery_consolidation_12inputs` | `ACCEPT` | `BIP141_WIRE_SYNTAX_PASS_ONLY` | `PASS` | `PASS` |
| `tradelayer_slot01_whir_consolidation_32inputs` | `ACCEPT` | `BIP141_WIRE_SYNTAX_PASS_ONLY` | `PASS` | `PASS` |
| `wire_valid_proposed_consensus_invalid_orphan_delegate` | `REJECT_UNSATISFIED_DELEGATE` | **`BIP141_WIRE_SYNTAX_PASS_ONLY`** | **`REJECTED_AS_EXPECTED`** | `N/A_ORPHAN_DELEGATE` |

Row 3 demonstrates directly that passing Bitcoin Core v31.1 wire decoding establishes **BIP 141/144 wire syntax only**, never proposed BIP 360 / BIP #2435 / PQ script consensus acceptance.

---

## 4. Lean 4 Formal Invariants ([`Lean/MultiBatchRecovery.lean`](../Lean/MultiBatchRecovery.lean))

Verified on `leanprover/lean4:v4.19.0` with **0 errors, 0 warnings, 0 `sorry`, 0 `admit`, 0 custom axioms**:
- `multi_batch_total_fund_recoverability` (0 axioms) & `all_unspent_utxos_recoverable_by_max_height` (`[propext]`): finite maturity bound recovering 100% of unspent UTXOs across batches & change chains regardless of hot-key retirement.
- `staggered_csv_isolation` (`[propext, Quot.sound]`): Batch 1 unlocking at `h₁ + csv` never unlocks later Batch 2 (`h₂ > h₁`).
- `multi_recovery_zero_stateful_consumption` (0 axioms): arbitrary recovery spends, restarts, and rebroadcasts consume 0 stateful leaves.
- `core_wire_valid_not_proposed_consensus` (0 axioms) & `sad_and_whir_independently_verified` (0 axioms): formal separation of wire syntax, proposed SAD consensus, single-party policy, and independent WHIR verification.
