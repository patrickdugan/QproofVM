# QPVM-SAD-05: Proof Availability, Delayed/Corrupt Sidecar Recovery, Restarts & Live Regtest Reorg Replay Through the Actual TradeLayer Node Interface

> **Status:** `LIVE_REGTEST_4NODE_PASS` / `REAL_TRADELAYER_SLOT01_CLI_47_CALLS` / `DELAYED_AND_CORRUPT_RECOVERY_PASS` / `LIVE_INVALIDATEBLOCK_REORG_PASS` / `LEAN4_PROVED_ZERO_SORRY`
> **Scope & Non-Activation Notice:** CPU-only local test environment stacked on [`QproofVM#35`](https://github.com/patrickdugan/QproofVM/pull/35) (`research/qpvm-sad-04` @ `57277c397c2ad71971cdeac9e190f804ff9812f3`). TradeLayer settlement, multi-node syncing, restarts, and `invalidateblock` reorgs run through the **actual unmodified `tradelayer-slot01` node CLI** against a **live `bitcoind -regtest`** daemon and **real `tl-whir-slot01`**. **Proposed BIP 360 (P2MR) / BIP draft #2435 (SAD) / PQ leaf (`0xc2`/`0xc4`) consensus remains simulated (`ProposalConsensusSim`) pending activation on Bitcoin.**

---

## 1. Engineering Target: The Decoupled Proof-Payload Availability Boundary

Slot `0x01` separates the compact on-chain `OP_RETURN` settlement reference (`79 B` compact `SeqId` / `107 B` full `vault_id`) from the off-chain content-addressed Keccak-WHIR proof sidecar (`42 KiB` Standard / `96 KiB` `--zk` `.proof` + `.manifest.json` + `.policy.json` + `.lf.json`).

`QPVM-SAD-05` attacks this exact operational boundary through the **actual `TradeLayer-Rust` node CLI (`tradelayer-slot01`, commit `8e179c7c463680baa2ee1cd612de5a43075d2b4b`)** across **4 independent node instances (`Node A`, `Node B`, `Node C`, `Node D`)**, **47 real CLI process invocations**, **6 settled batches across 3 vaults (Standard & `--zk`)**, and a **live `bitcoind -regtest` daemon (`Bitcoin Core v27.0.0`)**.

Implemented in [`research/qpvm-sad-05/rust/src/availability.rs`](../research/qpvm-sad-05/rust/src/availability.rs) and [`regtest_suite.rs`](../research/qpvm-sad-05/rust/src/regtest_suite.rs):
- **`check_sidecar_completeness`**: Content-addressed 4-artifact preflight checking `<proof_hash>.proof` (`keccak256` match), `<proof_hash>.manifest.json`, `<vk_hash>.policy.json`, and `<lf_hash>.lf.json` before rollback/replay.
- **`TradeLayerNodeHandle`**: Wraps real `tradelayer-slot01 sync`, `tradelayer-slot01 state`, and `tradelayer-slot01 sync --rollback-to-height <H>` OS subprocesses (every invocation reloads `slot01_meta.json` and the OS-synced `DurableEconomicChain` journal from disk).
- **`ProofAvailabilityCoordinator`**: Tracks availability-induced rejections and downstream head-of-line `InvalidZkVaultNonce` stalls, records `earliest_degraded_height`, and executes bounded rollback-and-replay recovery (within `ROLLBACK_LIMIT = 64`) once delayed/healed sidecars pass preflight checks.

---

## 2. Live 4-Node Regtest Scenarios & Measured Findings

Auditable receipt: [`receipts/qpvm-sad-05-proof-availability-recovery.json`](../receipts/qpvm-sad-05-proof-availability-recovery.json) (`final_tip_height = 128`, `final_main_hash = 00f71d1cd713648f...fb018303`).

| Scenario | Real `tradelayer-slot01` Observed Behavior | Recovery / Convergence Result |
|---|---|---|
| **1. Multi-Batch Vault Setup** | Issued `MLSETTLE` (`1,000,000`), locked `10,000` in Vault 1 (`Standard`, `seq_id = 1`) and `10,000` in Vault 2 (`--zk`, `seq_id = 2`) on live `bitcoind -regtest`. | Nodes A, B, C converged identically (`next_vault_seq_id = 3`). |
| **2. Delayed Proof Delivery & Head-of-Line Nonce Stall (`Node B`)** | Batch 1 (`Vault 1, nonce = 1`, `79 B`) withheld from `Node B` while Batch 2 (`nonce = 2`, `107 B`) WAS delivered to `Node B`. `Node A/C` settled both (`nonce = 2`, `balance = 8,800`). `Node B` rejected Batch 1 (`zk:slot01:rejected:missing_proof_blob`) AND stalled on Batch 2 (`InvalidZkVaultNonce { expected: 1, got: 2 }`), **diverging on `main_hash`**. | Delivered delayed Batch 1 sidecar -> `ProofAvailabilityCoordinator` ran `tradelayer-slot01 sync --rollback-to-height <H_b1 - 1>` + resync -> **`Node B` converged 100% bit-for-bit with `Node A` on both `main_hash` and `chain_head_commitment`**. |
| **3. Corrupt / Partial Sidecar Delivery (4 Faults on `Node C`, Batch 3)** | Tested 4 separate degraded states on `Vault 1, nonce = 3`: (3a) truncated `.proof` -> `proof_hash_mismatch`; (3b) missing `.manifest.json` -> `missing_manifest`; (3c) missing `.policy.json` -> `missing_policy`; (3d) missing `.lf.json` -> `missing_linear_form`. | **All 4 failed closed with 0 state drift.** Healing all 4 + coordinator rollback-replay converged `Node C` bit-for-bit with `Node A` & `Node B` (`vault1: 8,500`, `nonce = 3`). |
| **4. Consensus-Wide Missing Proof + Forward Retry (`Vault 2` `--zk`)** | Mined `Vault 2 (--zk), nonce = 1` BEFORE publishing sidecar to ANY node (`A/B/C`). All 3 nodes deterministically no-oped (`missing_proof_blob`, `nonce = 0`, identical `main_hash`). Published `--zk` sidecar + broadcast forward retry in next block + mined `nonce = 2` (`107 B`, reusing identical `pinned_commitment_root`). | All 3 nodes settled forward **without rollback** (`vault2: 8,800`, `nonce = 2`). Simulated proposed SAD wallet advanced monotonically across retry (**Leaf `3` -> Leaf `4`**, zero OTS reuse). |
| **5. Multi-Restart Durability** | Executed **47 separate `tradelayer-slot01` CLI process invocations** (fresh journal loads) + disk `RecoverableShrincsWallet::reopen_and_recover`. | Zero corrupted journals, zero lost updates, zero OTS leaf regressions. |
| **6. Live `bitcoind invalidateblock` Reorg + Automatic Reorg Replay + Cold `Node D`** | Mined Fork A creating Vault 3A (`seq_id = 3`, `f5b7c49b...8208ca`) and settling `payee_reorg_a = 400` on Nodes A/B/C. Triggered real `invalidateblock` + competing 3-block Fork B (`generateblock`) creating distinct Vault 3B (`seq_id = 3`, `fc4d91d3...ce1c5d`), replaying stale Vault 3A compact `SeqId(3)` proof, then settling fresh Vault 3B (`payee_reorg_b = 400`). Ran plain `tradelayer-slot01 sync` (NO manual `--rollback-to-height`) on A/B/C + cold-genesis sync on `Node D`. | `tradelayer-slot01` automatically rolled back Fork A (`payee_reorg_a: 400 -> 0`), **rejected stale Vault 3A compact replay (`zk:slot01:rejected:invalid_proof`)**, settled Vault 3B (`4,600`, `nonce = 1`), preserved SAD Fork A Leaf `6` as `Signed` (Fork B used Leaf `7`), and achieved **4-node bit-for-bit `main_hash` convergence (`Node A == Node B == Node C == Node D = 00f71d1c...fb018303`)**. |

---

## 3. Surfaced Protocol Subtlety: `main_hash` vs. `chain_head_commitment` Under Lagged Sidecar Publication

Running real cold-genesis `Node D` against Scenario 4 (consensus-wide missing proof at `H_miss`, forward retry at `H_retry`) exposed a **genuine receipt-history commitment subtlety**:
- **Live Nodes A, B, C** saw `missing_proof_blob` at `H_miss` and `applied` at `H_retry` -> identical `main_hash` AND identical `chain_head_commitment` (`61967773...754953d`) across `A == B == C`.
- **Cold-Genesis Node D** synced from genesis *after* the sidecar was already published -> settled `v2_n1` at `H_miss` and rejected `H_retry` as `InvalidZkVaultNonce`.
- Result: **All 4 nodes converged 100% bit-for-bit on economic `main_hash` (`four_nodes_identical_main_hash_a_b_c_d = true`)**, while `chain_head_commitment` (which hashes per-block receipt history) differed between live `A/B/C` and cold `D` (`four_nodes_identical_head_commitment_a_b_c_d = false`).
- **Engineering implication for production node operators:** To guarantee identical receipt-history commitments between live nodes and future cold-syncing nodes, operators should either (a) enforce pre-broadcast sidecar publication + rollback-and-replay from `H_miss - 1` whenever a proof arrives late within the rollback window, or (b) bind proof statements to an explicit expiration/target height window so an earlier unavailably-mined tx cannot retroactively activate on cold replay.

---

## 4. Independent Cross-Verification & Lean 4 Formal Proofs

- **Simulated Proposed SAD Fixtures (`receipts/qpvm-sad-05-cross-verify.json`):** All 4 exported SAD consolidation fixtures (`32`, `16`, `8`, and `4` inputs across strictly monotonic leaves `[0, 1, 4, 7]`) verified by [`cross_verify_sad05.py`](../research/qpvm-sad-05/cross_verify_sad05.py) against Bitcoin Core v31.1 `bitcoin-tx` (`BIP141_WIRE_SYNTAX_PASS_ONLY`), pinned BIP #2435 `delegation.py` (`PASS`), and pinned `SHRINCVM` `impl/shrincs.py` (`PASS`, `sha256: 37fd6d8a...13020`).
- **Lean 4 Proofs ([`Lean/ProofAvailabilityRecovery.lean`](../Lean/ProofAvailabilityRecovery.lean), `leanprover/lean4:v4.19.0`, 0 `sorry`, 0 `admit`, 0 custom axioms):**
  - `asymmetric_sidecar_causes_divergence` (`[propext, Quot.sound]`)
  - `missing_proof_stalls_subsequent_nonces` (`[propext, Quot.sound]`)
  - `rollback_replay_converges_after_delayed_delivery` (0 axioms)
  - `corrupt_or_incomplete_sidecar_fails_closed` (`[propext]`)
  - `consensus_wide_miss_allows_forward_retry_without_ots_reuse` (`[propext, Quot.sound]`)
  - `reorg_replay_rejects_stale_seq_id_and_converges_with_cold_genesis` (0 axioms)
