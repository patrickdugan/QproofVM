# QPVM-SAD-06: Deterministic Proof Availability, Canonical Settlement Windows, and 4-Node Receipt-History Convergence

- **Branch:** `research/qpvm-sad-06` (stacked on PR #36 `research/qpvm-sad-05` @ `3b2eb3a2e56b7ead98a613370009aa40ed27b94c`)
- **Status:** `PASS` — **4/4 independent live regtest nodes converge bit-for-bit on BOTH `main_hash` AND `chain_head_commitment`**
- **Pinned External / Upstream Artifacts (Zero Modifications):**
  - `patrickdugan/TradeLayer-Rust` (`tradelayer-core`): `8e179c7c463680baa2ee1cd612de5a43075d2b4b`
  - `worldfnd/whir` (Keccak + Johnson 128-bit): `933192ec2f24bff41a6fd7712e367e98137c324a`
  - `tl-whir-slot01` (pinned release binary): `0a1ac81d42ca8e2a99fe579d6261c60b8025af49`
  - BIP draft #2435 (`delegation.py`): `880dfabfb7a50ed905bbbdebfbd82330d74f616e`
  - `SHRINCVM` (`impl/shrincs.py`): `9a04e765197b8699ba694a9e4be7e29d257aae34` (`sha256: 37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`)
  - Lean kernel: `leanprover/lean4:v4.19.0` (`0` errors, `0` warnings, `0` `sorry`/`admit`/custom axioms)
- **Consensus Status Disclosure:** Proposed BIP 360 (P2MR) and BIP draft #2435 (SAD) remain **unactivated on Bitcoin**; all SAD collateral consolidations in this milestone are explicitly tagged `simulated_proposed_pending_activation`. Bitcoin Core `bitcoin-tx` checks verify BIP 141/144 wire syntax only and do not establish proposed-script consensus acceptance.

---

## 1. Problem Closed from QPVM-SAD-05

`QPVM-SAD-05` proved that unmodified `tradelayer-slot01` converges on final economic state (`main_hash` and balances) across prompt, delayed, corrupt/healed, reorged, and cold-genesis nodes, **but surfaced a genuine consensus-critical receipt-history divergence (`chain_head_commitment`)**:

- In SAD-05, when a settlement's off-chain proof was missing at block `H_miss`, live nodes A/B/C wrote `EconomicRejected(missing_proof_blob)` into the block receipt and advanced their tip, later applying a forward retry at `H_retry`.
- A cold-syncing Node D starting from genesis after publication already held the proof for `H_miss`, so Node D committed `Applied` at `H_miss` and `EconomicRejected(InvalidZkVaultNonce)` at `H_retry`.
- Result in SAD-05: `main_hash` matched across all 4 nodes (`A == B == C == D`), but `chain_head_commitment` (which commits to per-block `SourceConsensusState.frames` receipts) matched only across `A == B == C` and **diverged on cold Node D**. Furthermore, delayed/corrupt nodes B and C had to issue explicit `--rollback-to-height` repairs after committing arrival-time-dependent rejection receipts.

**If the receipt commitment (`chain_head_commitment`) is consensus-critical (for light-client receipt proofs, rollup checkpoints, bridge state roots, or metered inference billing ledgers), receipt history MUST NOT depend on when a node observed a sidecar.**

---

## 2. QPVM-SAD-06 Deterministic Proof Availability Protocol

`QPVM-SAD-06` closes this gap with zero modifications to `TradeLayer-Rust` (`tradelayer-core`) or `tl-whir-slot01`:

### 2.1 Canonical On-Chain Publication/Settlement Window via Bitcoin `nLockTime`
Each `ZK_SETTLE` transaction sets non-final input sequence `0xffff_fffe` (bit 31 set so BIP 68 relative locktime never triggers) and Bitcoin consensus `nLockTime = anchor_height` (`1 <= anchor_height < 499_999_999`):
- Bitcoin Core `IsFinalTx` enforces `anchor_height < block_height`, making **`publish_height = anchor_height + 1`** the exact consensus-earliest inclusion height.
- For configured span `window_blocks` (`2` in regtest qualification, `DEFAULT_WINDOW_BLOCKS = 4`), the canonical settlement window is **`[publish_height, publish_height + window_blocks]`** (inclusive), anchored to canonical Bitcoin block hash **`anchor_block_hash = getblockhash(anchor_height)`**.
- On-chain `OP_RETURN` frames remain unchanged (**79 bytes** compact `SeqId` / **107 bytes** full `vault_id`), carrying `raw_payout_commitment = compute_payout_commitment(&payouts)` (100% compatible with `tradelayer-core`'s `joint.rs`).
- Inside the real Keccak-WHIR proof (`tl-whir-slot01`), `Slot01PublicInputs.payout_commitment` binds the domain-separated windowed statement:
  ```text
  windowed_commitment = keccak256(
      "TL-SLOT01-WINDOW-V1\0"
      || publish_height (u32 BE)
      || deadline_height (u32 BE)
      || anchor_block_hash (32 B, display order)
      || raw_payout_commitment (32 B)
  )
  ```
  Every verifier derives `(publish_height, deadline_height, anchor_block_hash)` strictly from the Bitcoin block and RPC chain before spawning `tl-whir-slot01 verify` (`Command::env_clear()`).

### 2.2 Two-Tier Deterministic Decision Rule (Pre-Apply Stall Gate)
Before applying Bitcoin block `H` to `DurableEconomicChain`, `tradelayer-slot01-det` runs `preflight_block_availability`:
1. **Pure L1 Deterministic Rejections (NEVER Stall, NEVER Touch `<sidecar_dir>`):**
   - Unknown vault, wrong sequential nonce, invalid `nLockTime` (`0` or `>= 500_000_000`), or out-of-window block height (`H < publish_height` or `H > deadline_height`).
   - Handled identically by live nodes and cold-genesis nodes regardless of sidecar arrival time.
2. **Eligible In-Window Settlements (`publish_height <= H <= deadline_height`):**
   - All 4 content-addressed artifacts (`<proof_hash>.proof` with exact Keccak-256 digest match, `<proof_hash>.manifest.json`, `<vk_hash>.policy.json`, `<lf_hash>.lf.json`) MUST be locally present and digest-verified.
   - If any artifact is missing or corrupted, the node **STALLS deterministically at `H - 1`** (`sync_status: "stalled_missing_committed_data"`), persisting `stalled_height` and `stalled_reason` without advancing tip or committing a bogus receipt.
   - Once the committed bytes arrive or are repaired, plain `tradelayer-slot01-det sync` resumes cleanly from `H` with **zero rollbacks needed**.
   - If a Bitcoin reorg invalidates the fork on which a node is stalled, plain `tradelayer-slot01-det sync` detects tip hash mismatch via `getblockhash`, rolls back to the common ancestor, clears the stale stall state automatically, and syncs the winning fork without ever needing the orphaned fork's sidecar.

---

## 3. Formal Lean 4 Proofs (`Lean/DeterministicProofAvailability.lean`)

Verified cleanly on `leanprover/lean4:v4.19.0` (`0` errors, `0` warnings, `0` `sorry`/`admit`/custom axioms):

| Theorem | Proven Invariant | Axioms |
|---|---|---|
| `stall_prevents_divergent_receipt_commit` | Missing or digest-mismatched in-window committed data always returns `.stalled`, leaving `(state, receiptLog)` completely unchanged | `[propext]` |
| `window_expiry_independent_of_sidecar_arrival` | For `H > deadline`, the block step advances identically with `.rejectedOutOfWindow` whether the sidecar is present, missing, or corrupted | `[propext]` |
| `advanced_step_is_arrival_order_independent` | Any two nodes that advance through block `H` under arbitrary sidecar stores `store1, store2` produce identical `(state, receiptLog)` | `[propext]` |
| `multi_block_exact_convergence` | By induction across arbitrary multi-block sequences, any two nodes advancing through identical Bitcoin blocks converge bit-for-bit on BOTH economic state AND full receipt history | `[propext]` |
| `stalled_during_reorg_converges_on_fork_b` | A node stalled on orphaned Fork A rolls back to common ancestor and converges bit-for-bit with both a prompt node and a cold-genesis node on Fork B | `[propext]` |
| `window_tamper_changes_commitment_input` | Distinct `(publish, deadline, anchor, rawPayout)` tuples produce distinct domain-separated commitment preimages | *(0 axioms)* |

---

## 4. Live 4-Node Bitcoin Core Regtest Qualification Results

Executed via `research/qpvm-sad-06/rust` (`tradelayer-slot01-det` + real `tl-whir-slot01` + live `bitcoind -regtest` v27.0.0 + `ProposalConsensusSim`) across **44 real node OS process invocations** and **6 settled batches** (`receipts/qpvm-sad-06-deterministic-availability.json`):

| Scenario | Mechanism Tested | SAD-05 Behavior | SAD-06 Measured Result |
|---|---|---|---|
| **S1 — Genesis & Dual Vaults** | `MLSETTLE` + Vault 1 (`Standard`) + Vault 2 (`--zk`), `2^12` Keccak-WHIR Johnson 128-bit | 3 live nodes synced | `A == B == C` identical `main_hash` & `chain_head_commitment` |
| **S2 — Asymmetric Delayed Delivery (`Node B`)** | Batch 1 (compact 79 B `SeqId(1)`) withheld from `Node B`; Batch 2 (full 107 B) present | Diverged + head-of-line nonce stall + manual `--rollback-to-height` | **Stalled at `118`** (`blocked_height: 119`, `missing_proof_blob`), **`0` rollbacks**, resumed cleanly -> exact `main_hash` + `chain_head_commitment` |
| **S3 — 4 Corrupt / Partial Sidecar Faults (`Node C`)** | Truncated `.proof` (`proof_hash_mismatch`), missing `.manifest.json`, missing `.policy.json`, missing `.lf.json` | 4 bogus rejection receipts + 4 manual rollbacks | **All 4 stalled cleanly at `H - 1`**, **`0` rollbacks**, healed -> exact `main_hash` + `chain_head_commitment` |
| **S4 — Canonical Window Expiry, Retry & Window-Tamper (`Vault 2 --zk`)** | Attempt 1 mined late at `deadline + 1` (with sidecar pre-staged on ALL 4 nodes); disjoint retry `W_2` (SAD leaf `3 -> 4`); shifted-window tamper (`nLockTime + 1`); valid `--zk nonce=2` on exact `deadline` | Cold `Node D` diverged from `A/B/C` on `chain_head_commitment` | Late Attempt 1 rejected purely from L1 (`manifest_field_mismatch`); retry settled cleanly; **window-tamper rejected cryptographically by real `tl-whir-slot01` (`invalid_proof`)**; `--zk nonce=2` reused `pinned_commitment_root` (`true`) |
| **S5 — Stalled-During-Reorg (`invalidateblock`) + Cold `Node D`** | `Node B` stalled on Fork A at height `131` -> live `invalidateblock` + Fork B (`Vault 3B`) -> stale Vault 3A replay -> Cold `Node D` from block 1 | `A/B/C` synced on Fork A; `D` diverged on `chain_head_commitment` | **`Node B` auto-reorged off Fork A WITHOUT ever receiving Fork A's sidecar (`true`)**; stale replay rejected by real WHIR (`invalid_proof`); SAD Fork A leaf preserved `Signed`, Fork B leaf monotonic (`7`) |
| **4-Node Final Convergence (`A == B == C == D`)** | Fresh `tradelayer-slot01-det state` across all 4 nodes at tip height `134` | `main_hash`: `true`, `chain_head_commitment`: **`false`** | **`main_hash`: `true`** (`ebe8ea75...7b21`) **AND `chain_head_commitment`: `true`** (`bd5fb24c...4b5f`) |

### Independent Cross-Verification (`receipts/qpvm-sad-06-cross-verify.json`)
All **4 exported proposed-SAD collateral consolidation fixtures** (`32in`, `16in`, `8in`, `4in`, strictly monotonic SHRINCS leaves `[0, 1, 4, 7]`) passed:
- Bitcoin Core v31.1 `bitcoin-tx`: `4/4` `BIP141_WIRE_SYNTAX_PASS_ONLY` (exact `txid`, `wtxid`, `weight`, `vsize`)
- Pinned BIP #2435 `delegation.py`: `4/4` `PASS`
- Pinned SHRINCVM `impl/shrincs.py`: `4/4` `PASS` (including 1-bit flip rejection)
- Deterministic receipt audit: `four_nodes_identical_main_hash == true` AND `four_nodes_identical_chain_head_commitment == true`.

---

## 5. Direct Applicability to the ZK Inference Marketplace (Slot 0x02 / WHIR Serving)

The exact same availability boundary governs TradeLayer's metered ZK inference serving market (`Slot 0x02` FlashProve / WHIR Proof-of-Inference escrows):
1. **Compact L1 Commitment vs. Multi-MiB Proof Bundle:** On-chain `SERVE_SETTLE` carries only a compact `escrow_seq_id || nonce || bundle_hash` (`47 B`), while the full inference proof bundle (prompt/reply transcript, FlashProve/WHIR opening proofs, and batch manifest) lives off-chain.
2. **Receipt History Drives Disputes, Auditing & Metering:** In a metered serving market, the per-block receipt log records which prompt digests were settled, how many verified non-filler output tokens were credited, and whether a claim expired. Arrival-time-dependent `missing_bundle` receipts would break consensus receipt commitments between live market participants and late-joining auditors/buyers.
3. **Drop-In Pattern from SAD-06:** Binding each `SERVE_SETTLE` claim to an on-chain `nLockTime`-derived settlement window `[publish_height, deadline_height]` + `anchor_block_hash`, rejecting expired claims purely from L1 height, and stalling verification on missing in-window committed bundles guarantees identical `(escrow_balances, spent_request_hashes, receipt_history)` across every serving buyer, provider, and cold-syncing auditor.

---

## 6. Remaining Operational Boundary: Permanent Data-Withholding Griefing

Stalling on missing in-window committed data **eliminates consensus receipt divergence completely**, trading silent divergence for an explicit **availability-gated liveness boundary**:
- If a malicious relayer mines a valid-looking in-window `ZK_SETTLE` / `SERVE_SETTLE` referencing a `proof_hash` whose preimage bytes are **permanently withheld from the entire network** (never published anywhere), every honest node deterministically stalls at `H - 1` rather than fabricating a split receipt history.
- **Pre-broadcast publication alone is not a guarantee** because an adversary can always broadcast a transaction directly to a miner without uploading the blob to public mirrors.
- **Production Mitigations (Next Engineering Layer Beyond SAD-06):**
  1. **Bonded Relayer / Provider Availability Escrow (Slashing):** Require the submitter (or serving provider) to post a slashed collateral bond on-chain alongside or prior to `ZK_SETTLE` / `SERVE_SETTLE` and require a quorum DA-committee signature (or Bitcoin-witness blob carrier for compact proofs) before a settlement enters the non-skippable in-window stall class.
  2. **Bitcoin Witness In-Band Fallback (`<= 400 kWU`):** For compact ~42–96 KiB Slot 0x01 WHIR proofs, carrying the proof inside a Bitcoin SegWit/P2MR witness envelope eliminates off-chain DA withholding altogether at the cost of L1 witness fee bytes; SAD's 52–68 vB/input batch compression directly offsets that fee budget.
  3. **Timeout-Bounded Challenge / Unavailability Escalation:** Pair the canonical window with a challengeable DA-attestation timeout if off-chain storage must remain permissionless.
