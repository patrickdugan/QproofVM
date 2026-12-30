# QPVM-SAD-07: Permanent Withholding Resistance — Complete Bitcoin-Anchored Proof Publication vs. Bonded PQ Quorum DA (and Verifiable Inference Receipt Scaling)

- **Branch:** `research/qpvm-sad-07` (stacked on PR #37 `research/qpvm-sad-06` @ `48ed83ee88783e24354d4840efe5ed1bc77c6c7a`)
- **Status:** `PASS` — All 3 live `bitcoind -regtest` tracks verified (`4/4` nodes bit-for-bit identical on `main_hash`, `chain_head_commitment`, and DA committee bonds)
- **Pinned Upstream Dependencies (Zero Modifications):**
  - `patrickdugan/TradeLayer-Rust` (`tradelayer-core`): `8e179c7c463680baa2ee1cd612de5a43075d2b4b`
  - `worldfnd/whir` (Keccak + Johnson 128-bit): `933192ec2f24bff41a6fd7712e367e98137c324a`
  - `tl-whir-slot01` (pinned release binary): `0a1ac81d42ca8e2a99fe579d6261c60b8025af49`
  - BIP draft #2435 (`delegation.py`): `880dfabfb7a50ed905bbbdebfbd82330d74f616e`
  - `SHRINCVM` (`impl/shrincs.py`): `9a04e765197b8699ba694a9e4be7e29d257aae34` (`sha256: 37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`)
  - Lean kernel: `leanprover/lean4:v4.19.0` (`7/7` theorems, `0` errors, `0` warnings, `0` `sorry`/`admit`/custom axioms)
- **Consensus Status Disclosure:** Scheme A's Taproot (`BIP 341/342`) commit+reveal witness envelopes and Scheme B's Taproot certificate envelopes are **live-verified on standard Bitcoin Core regtest mempool policy (`testmempoolaccept` = `allowed: true`, NO `-acceptnonstdtxn`)**. Proposed BIP 360 (P2MR) and BIP draft #2435 (SAD) remain **unactivated on Bitcoin** (`simulated_proposed_pending_activation`); `bitcoin-tx` checks verify BIP 141/144 wire syntax only.

---

## 1. Why a Hash Commitment Alone Is Insufficient (Track 0 Baseline Proof)

`QPVM-SAD-06` eliminated timing-dependent receipt divergence (`chain_head_commitment`) by stalling verification whenever an eligible in-window `ZK_SETTLE` lacks its committed sidecar. However, **a hash commitment alone cannot establish availability**:
- In **Track 0 (`--da-mode hash-only`)**, an unbonded adversary mined a single 79-byte in-window `ZK_SETTLE` referencing `proof_hash = keccak256("QPVM-SAD-07:PERMANENTLY-WITHHELD-NEVER-PUBLISHED")` with zero off-chain publication.
- **Measured Result:** Bitcoin Core advanced `6` blocks past the attack (`108 -> 114`), while every honest `hash-only` node remained permanently frozen at tip `108` (`sync_status: "stalled_missing_committed_data"`, `stalled_reason: "missing_proof_blob"`).
- **Formalized in Lean 4 (`hash_only_permanent_withholding_indefinite_stall`):** Under hash-only commitments, an unbonded adversary can indefinitely halt the overlay at cost `~200 vB` (`1` standard tx).

---

## 2. Two Concrete Architectures Evaluated Live on `bitcoind -regtest`

### Scheme A: Complete Bitcoin-Anchored In-Band Witness Publication (`--da-mode bitcoin-inband`)
- Embeds the complete 4-artifact bundle (`proof_bytes || manifest_json || policy_json || lf_json`) inside a standard BIP 341/342 Taproot `OP_FALSE OP_IF PUSH("TLDA") PUSH(header) PUSH(<=520B chunks)... OP_ENDIF OP_TRUE` witness envelope using the BIP 341 provably unspendable NUMS internal key `H`.
- Reveal tx carries relayer P2WPKH at `input 0` (authenticated unmodified by `tradelayer-core`), the Taproot witness envelope at `input 1`, and the 79-byte `ZK_SETTLE` `OP_RETURN` at `output 0` with `nLockTime = anchor_height`.
- **Availability Guarantee:** If a block omits or corrupts the `TLDA 0x05` witness envelope matching `proof_hash`, every node rejects the tx deterministically from raw Bitcoin block bytes (`getblock(H, 0)`) with **ZERO stall states** (`scheme_a_unconditional_liveness`).
- **Live 4-Node Regtest Verification:**
  - Adversarial missing-witness withholding tx rejected purely from L1 -> **`0` stalls**.
  - Both complete `Standard` (`55,969 B` bundle) and `--zk` (`111,656 B` bundle) proofs passed **`testmempoolaccept` (`allowed: true`)** on live Bitcoin Core v27.0.0 regtest!
  - **Cold `Node D` started with `0` files in `<sidecar_dir>`**, extracted every proof strictly from `getblock(H, 0)`, verified them with real `tl-whir-slot01`, and converged **4/4 (`A == B == C == D`)** on BOTH `main_hash` (`2ea6faa4...338a`) and `chain_head_commitment` (`3c4c30d4...55ff`).
  - *(Note: Anchoring `<vk_hash>.policy.json` + `<lf_hash>.lf.json` (~`14 KB` JSON) once at vault creation amortizes repeat settlements on the same vault down to ~`42.5 KB` (`~11,050 vB`) Standard / ~`98 KB` (`~25,000 vB`) `--zk`.)*

### Scheme B: Explicit `3-of-5` Bonded PQ SHRINCS Quorum DA + Accountable Challenge/Fallback (`--da-mode quorum-da`)
- A registered `N = 5` DA committee (`DA_0 .. DA_4`), each holding a real 48-byte post-quantum SHRINCS public key and posting an accountable `50,000`-unit collateral bond (`250,000` total), signs a compact `t`-of-`n` (`3-of-5`) **`QuorumDaCertificate`** (`1,955 B` serialized = `3 * 596 B` stateful SHRINCS signatures + `158 B` statement header) carried on L1 in a tiny `TLDA 0x06` witness envelope (**`908 vB` total commit+reveal**, `testmempoolaccept` = `allowed: true`).
- **Three-Layer Withholding Defense (All Verified Live on 4-Node Regtest):**
  1. **Uncertified / Insufficient Withholding (`0/5` and `2/5` signers):** Rejected purely from L1 block bytes -> **`0` stalls** (`scheme_b_uncertified_withholding_zero_stall`).
  2. **Byzantine Minority Failure (`f = 2 < t = 3` offline: `DA_0` & `DA_1` offline):** Quorum intersection (`t - f >= 1`) guarantees surviving honest signer `DA_2` serves the digest-verified preimage -> **`0` stalls** (`quorum_intersection_honest_signer_exists`).
  3. **Catastrophic `>= t` (`3/5`) Colluding-Quorum Withholding — Dual Deterministic Recovery:**
     - Nodes fail closed into a clean stall at `H - 1` (zero divergent receipts) while anyone posts a 36-byte L1 `"TLCH" || proof_hash` availability challenge.
     - **Path B4a (L1 Witness-Fallback Rescue):** Rescuer publishes the missing `--zk` bundle via Scheme A's `TLDA 0x05` witness envelope (`28,208 vB`, `testmempoolaccept = true`) within `[H, H + challenge_blocks]` -> all 4 nodes settle cleanly from L1 with **`0` slashing**.
     - **Path B4b (Permanent Collusion -> Timeout-Skip + Accountable Slashing):** When `H + challenge_blocks` expires without L1 rescue, all 4 nodes deterministically slash `{DA_0, DA_1, DA_2}` (**`150,000` bonds slashed**, leaving `{3: 50000, 4: 50000}`), deterministically reject the unprovable tx, and restore overlay liveness (verified by post-slash Vault 3 confirmation).
     - **Late-Reveal Cold-Sync Split Immunity:** Even when colluders maliciously leaked the withheld bundle into Cold `Node D`'s off-chain `<sidecar_dir>` AFTER challenge expiry, Cold `Node D` saw the L1 `"TLCH"` marker, enforced pure-L1 resolution, and converged **4/4 (`A == B == C == D`)** on `main_hash` (`3117883e...7d94`), `chain_head_commitment` (`cde5fc8b...0283`), AND `member_bonds`!

---

## 3. Head-to-Head Byte, Weight, Fee & Verifiable Inference Receipt Comparison

### 3.1 Live Regtest Measurements (`bitcoind` v27.0.0, `testmempoolaccept = true`)

| Metric | Scheme A — WHIR `Standard` (Complete 4-Artifact Bundle) | Scheme A — WHIR `--zk` (Complete 4-Artifact Bundle) | Scheme B — `3-of-5` PQ SHRINCS Quorum Cert (Happy Path) | Scheme B — Collusion L1 Witness Rescue (`--zk`) |
|---|---|---|---|---|
| **L1 Witness Payload** | `55,969 B` | `111,656 B` | **`1,955 B`** | `110,704 B` |
| **Commit Tx vSize** | `153 vB` | `153 vB` | `153 vB` | `153 vB` |
| **Reveal Tx vSize** | `14,336 vB` | `28,339 vB` | **`755 vB`** | `28,055 vB` |
| **Total L1 vSize (WU)** | **`14,489 vB`** (`57,953 WU`) | **`28,492 vB`** (`113,963 WU`) | **`908 vB`** (`3,627 WU`) | `28,208 vB` (`112,829 WU`) |
| **Bitcoin Block Weight Share** | `1.45%` | `2.85%` | **`0.09%`** | `2.82%` |
| **Fee @ 1 sat/vB** | `14,489 sats` | `28,492 sats` | **`908 sats`** | `28,208 sats` |
| **Fee @ 5 sat/vB** | `72,445 sats` | `142,460 sats` | **`4,540 sats`** | `141,040 sats` |
| **Fee @ 20 sat/vB** | `289,780 sats` | `569,840 sats` | **`18,160 sats`** | `564,160 sats` |
| **Fee @ 50 sat/vB** | `724,450 sats` | `1,424,600 sats` | **`45,400 sats`** | `1,410,400 sats` |
| **Fee @ 100 sat/vB** | `1,448,900 sats` | `2,849,200 sats` | **`90,800 sats`** | `2,820,800 sats` |
| **Ratio vs. Scheme B PQ** | `15.96x` larger | `31.38x` larger | `1.00x` | Paid only on `>= t` collusion |

*(Under proposed BIP 360 P2MR, removing the 32-byte internal key from the Taproot control block eliminates the quantum-vulnerable Taproot key-path and saves `8 vB` per reveal tx: `14,481 vB` Std / `28,484 vB` `--zk` / `900 vB` PQ cert. For reference, a non-PQ 64-byte MuSig2/FROST threshold cert requires ~`240 vB` total.)*

### 3.2 Scaling Across Settlement Proofs & Verifiable Inference Receipts

The exact same availability boundary governs **verifiable inference receipts** (`Slot 0x02` FlashProve / WHIR Proof-of-Inference escrows):

| Workload | Payload Size | Scheme A (P2TR Standard Txs) | Scheme A Total vSize | Block Share | Scheme B PQ `3-of-5` vSize | Compression (`B` vs `A`) | Fee @ 20 sat/vB (`A` vs `B`) |
|---|---|---|---|---|---|---|---|
| **Slot 0x01 WHIR `Standard`** *(live)* | `55,969 B` | `1` tx pair | `14,489 vB` | `1.45%` | `908 vB` | **`15.96x`** | `289,780` vs `18,160 sats` |
| **Slot 0x01 WHIR `--zk`** *(live)* | `111,656 B` | `1` tx pair | `28,492 vB` | `2.85%` | `908 vB` | **`31.38x`** | `569,840` vs `18,160 sats` |
| **Tiny WHIR Proof-of-Inference** *(modeled)* | `131,072 B` (`128 KiB`) | `1` tx pair | `33,404 vB` | `3.34%` | `908 vB` | **`36.79x`** | `668,080` vs `18,160 sats` |
| **FlashProve Inference Batch** *(modeled)* | `2,097,152 B` (`2.0 MiB`) | `6` tx pairs | `529,989 vB` | **`53.00%`** | `908 vB` | **`583.69x`** | `10,599,780` vs `18,160 sats` |
| **FlashProve Large Batch** *(modeled)* | `4,194,304 B` (`4.0 MiB`) | `11` tx pairs | `1,059,532 vB` | **`105.95%`** *(> 1 block!)* | `908 vB` | **`1,166.89x`** | `21,190,640` vs `18,160 sats` |

---

## 4. Liveness Assumptions, Trust Boundaries & Recovery Matrix

| Property | Hash-Only (`SAD-06`) | Scheme A (Complete Bitcoin Witness) | Scheme B (`t`-of-`n` Bonded PQ Quorum DA + Challenge/Fallback) |
|---|---|---|---|
| **External Trust / Liveness Assumption** | Assumes relayer publishes preimage (violable by unbonded adversary) | **Bitcoin L1 consensus only (`0` external DA assumptions)** | **Honest minority (`f < t` offline) for instant liveness**; bonded slashing + L1 challenge timeout on `>= t` collusion |
| **Unbonded Withholding Attack** | **Indefinite overlay stall** | **Rejected purely from L1 (`0` stall)** | **Rejected purely from L1 (`0` stall)** |
| **Minority Committee Outage (`f < t`)** | N/A | N/A (`0` committee) | **Survived automatically via quorum intersection (`0` stall)** |
| **Catastrophic Collusion (`>= t` withhold)** | N/A | **Impossible** (blob IS in the Bitcoin block) | Bounded stall (`<= challenge_blocks`) -> resolved by **L1 witness rescue OR deterministic slashing of `>= t` bonds + timeout-skip** |
| **Cold-Sync Recovery (`Node D`)** | Needs external archive | **100% from `bitcoind` RPC (`0` external files!)** | Needs DA archive for unchallenged blocks; **100% L1-deterministic on challenged blocks** (immune to late off-chain leaks) |
| **Best-Fit Production Regime** | Testing only (unsafe against griefing) | **High-value settlements & compact WHIR receipts (`<= 150 KiB`)** where unconditional zero-committee liveness justifies `14–33 kvB` L1 fees | **High-frequency metered inference receipts (`>= 200 KiB` – `4+ MiB`, FlashProve batches)** where `16x–1,167x` L1 fee compression is mandatory and DA bonds strictly exceed expected griefing value |

---

## 5. Formal Lean 4 Proofs & Cross-Verification Summary

- **Lean 4.19.0 (`Lean/WithholdingAndAvailabilitySchemes.lean`):** `7/7` proved theorems (`0` errors, `0` warnings, `0` `sorry`/`admit`/custom axioms):
  1. `hash_only_permanent_withholding_indefinite_stall`
  2. `scheme_a_unconditional_liveness`
  3. `scheme_a_cold_sync_zero_external_da`
  4. `scheme_b_uncertified_withholding_zero_stall`
  5. `quorum_intersection_honest_signer_exists`
  6. `scheme_b_collusion_slashes_at_least_t_and_converges`
  7. `scheme_b_witness_advantage_above_crossover`
- **Cross-Verification (`receipts/qpvm-sad-07-cross-verify.json`):** `2/2` exported simulated proposed-SAD `32`-input consolidation fixtures (`leaves [0, 1]`) verified against Bitcoin Core v31.1 `bitcoin-tx` (`BIP141_WIRE_SYNTAX_PASS_ONLY`), pinned BIP #2435 `delegation.py` (`PASS`), and pinned SHRINCVM `impl/shrincs.py` (`PASS`), alongside full automated audit of `receipts/qpvm-sad-07-withholding-comparison.json`.
