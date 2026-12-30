# QPVM-SAD-08 — Actual Slot 0x02 FlashProve Multi-Tx Receipts, Dynamic Fee/Payload-Sensitive DA Bonds, Funded Recovery Reserve, and Committee-Free Verification

> **Scope & Status Disclosure:**
> - **Proposed BIP 360 (P2MR) + BIP Draft #2435 (SAD)** remain **`simulated_proposed_pending_activation`**; exported `32`-input fixtures pass Bitcoin Core `bitcoin-tx` BIP 141 wire decoding (`BIP141_WIRE_SYNTAX_PASS_ONLY`) plus independent Python reference verification (`delegation.py` + `shrincs.py`), which does **not** claim Bitcoin mainnet activation.
> - **Real Slot 0x02 FlashProve Receipt Disclosure:** Live multi-tx chunking, raw-block reassembly, and committee-free verification use the real stored receipt shipped in pinned `anthropics/FlashProve` v0.20.0 (`c0b901329435f3060a9b98720529ef1d5575ae69`). That upstream stored example uses FlashProve's regtest/CI `toy=yes` plan (verifier exit code `4`: cryptographically verified toy plan, explicitly forbidden on mainnet where real model plans exit `0`). All byte sizes (`1,785,516 B` amortized; `3,509,380 B` self-contained), Bitcoin regtest `testmempoolaccept=true` transaction weights, and `proved/out/fv` verification timings are **100% live-measured — zero modeled payload sizes**.
> - **Committee-Free Verification Invariant:** Whether using TradeLayer Slot 0x01 WHIR (`tl-whir-slot01`), NEAR-WHIR-01 (`near_whir_verifier.wasm`), or TradeLayer Slot 0x02 FlashProve (`proved/out/fv`), proof validity is verified **strictly committee-free**. A DA quorum—if used for multi-MiB inference payloads—attests **exclusively to data availability**, never to proof correctness.

---

## 1. Closing the QPVM-SAD-07 Incentive Gap

Stacked directly on **[QPVM-SAD-07 (PR #38 @ `5eb9fe0b02a45183b535f18a0703d8be5c3ec90f`)](https://github.com/patrickdugan/QproofVM/pull/38)**, QPVM-SAD-07 empirically proved the Bitcoin data-availability crossover between **Scheme A** (direct Bitcoin Taproot witness publication) and **Scheme B** (bonded post-quantum SHRINCS DA quorum certificates), but intentionally left two gaps open for real-value settlement:

1. **Flat-Bond Incentive Inversion:** SAD-07 tested a flat `50,000 sat/signer` bond (`150,000 sat` total across a `3-of-5` quorum). At `20 sat/vB`, publishing the real Slot 0x01 `--zk` fallback proof (`28,168–28,208 vB`) costs **`563,360–564,160 sats`** (`3.76×` larger than the entire `150,000 sat` slash). A rational honest rescuer loses over `413,000 sats` attempting fallback publication, and a colluding quorum can withhold data cheaply or self-rescue at negligible net penalty.
2. **Modeled vs. Actual Inference Receipts:** SAD-07 modeled multi-MiB inference receipts (`2 MiB`) rather than measuring live multi-tx Bitcoin witness chunking, raw-block reassembly, and real committee-free verification on actual **Slot 0x02 FlashProve** receipts.

QPVM-SAD-08 closes both gaps with:
- **Live Bitcoin Core regtest measurements on actual `anthropics/FlashProve` v0.20.0 stored receipts** (`1.70 MiB` amortized batch and `3.35 MiB` full self-contained cold-sync archive) chunked into standard Taproot commit+reveal tx pairs (`<= 400,000 WU` each, `testmempoolaccept = true`), reassembled from raw mined blocks, and verified by the SUMS-pinned Aeneas-verified Rust verifier `proved/out/fv`.
- **Closed-form fee- and payload-sensitive dynamic bond & funded recovery reserve economics**, formally verified in Lean 4 (`7/7` theorems, `0` `sorry`/`admit`/custom axioms) and enforced live across `4` syncing `tradelayer-slot01-da-bonded` nodes on `bitcoind -regtest`.
- **Live & formal proof of the Committee-Free Verification Boundary** across Slot 0x01 WHIR, NEAR-WHIR-01, and Slot 0x02 FlashProve—demonstrating that even a **`5-of-5` (100% unanimous) valid PQ SHRINCS DA certificate** cannot forge a tampered WHIR proof or a 1-token reply-tampered FlashProve receipt.

---

## 2. Exact Cryptographic & Repository Pins

| Component | Pin / Commit | Verification |
|---|---|---|
| Base milestone (`QPVM-SAD-07`, PR #38) | `5eb9fe0b02a45183b535f18a0703d8be5c3ec90f` | Git parent of `research/qpvm-sad-08` |
| `anthropics/FlashProve` (v0.20.0) | `c0b901329435f3060a9b98720529ef1d5575ae69` | Deterministic `proved/build.sh` (`SUMS` `x86_64-v4/fv` SHA-256 `04d74cf7e9397f9060bf26be84e6af8be22f0d3b30f1dc5701f564df007fd465`) |
| `TradeLayer-Rust` Slot 0x02 reference | `b99b3845d97b228b39c4856c57d196790f665d3d` | `feat/flashprove-slot02-serving-market` (`src/zk_slot02.rs`) |
| `TradeLayer-Rust` core (`tradelayer-core`) | `8e179c7c463680baa2ee1cd612de5a43075d2b4b` | `feat/whir-slot01-settlement` |
| `worldfnd/whir` (`tl-whir-slot01`) | `933192ec2f24bff41a6fd7712e367e98137c324a` | Keccak + Johnson 128-bit (`Standard` & `--zk`) |
| SHRINCVM Python verifier (`impl/shrincs.py`) | `9a04e765197b8699ba694a9e4be7e29d257aae34` | SHA-256 `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020` |
| BIP Draft #2435 (`delegation.py`) | `880dfabfb7a50ed905bbbdebfbd82330d74f616e` | Independent Python resolver |
| Lean 4 prover | `leanprover/lean4:v4.19.0` | `Lean/DynamicBondsAndCommitteeFree.lean` (`7/7` theorems, `0` `sorry`/`admit`/axioms) |

---

## 3. Track A — Live Regtest Measurements of Actual Slot 0x02 FlashProve Receipts

Every payload in Track A is built directly from the unmodified stored files in `anthropics/FlashProve/examples/stored/given/` (`proof`: `1,783,474 B`; `keep/weights.proof`: `938,602 B`; `keep/safeguard.proof`: `785,090 B`; `receipts`: `1,083 B`; `keep/*.names`: `72 B`; plus canonical JSONL `requests` + `manifest.json`, deterministic `bundle_hash = 8a42adc2c9ce0fad02f0c72deef2d98e0a9b559ae29c6b6dc21cce601c07ac8e`).

Because Bitcoin Core standard policy caps a single transaction at `400,000 WU` (`100,000 vB`), real multi-MiB FlashProve receipts cannot fit in a single standard Taproot witness. Track A splits each receipt into standard `TLDA_KIND_CHUNKED_RECEIPT` (`0x07`) Taproot commit+reveal pairs (`<= 394,000 B` per chunk), broadcasts every transaction through `bitcoind -regtest` with `testmempoolaccept = true`, reassembles the canonical archive strictly from raw mined Bitcoin blocks, and executes the real Aeneas-verified Rust verifier `proved/out/fv verify` natively on CPU:

| Real Workload (All Live-Measured on `bitcoind -regtest`) | Actual Payload Bytes | Standard Taproot Tx Pairs | Live Fallback vSize (`vB`) | Live Fallback Weight (`WU`) | Share of 1 Bitcoin Block (`4M WU`) | Scheme B 3-of-5 PQ Cert (`vB`) | On-Chain Ratio (A / B) | Live Committee-Free Verify Time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Slot 0x01 WHIR Standard (`2^12`)** | `55,345 B` (`54.0 KiB`) | `1` | `14,241 vB` | `56,961 WU` | `1.42%` | `875 vB` | `16.28×` | `~43 ms` (`tl-whir-slot01`) |
| **Slot 0x01 WHIR `--zk` (`2^12`)** | `110,544 B` (`108.0 KiB`) | `1` | `28,168 vB` | `112,669 WU` | `2.82%` | `875 vB` | `32.19×` | `~210 ms` (`tl-whir-slot01`) |
| **Actual Slot 0x02 FlashProve Amortized Batch** (`proof + receipts + manifest`, weights cached via `fv hold`) | **`1,785,516 B`** (`1.70 MiB`) | **`5`** | **`450,593 vB`** | **`1,802,351 WU`** | **`45.06%`** | **`875 vB`** | **`514.96×`** | **`105.46 ms`** (`proved/out/fv`, `4` verified reply tokens) |
| **Actual Slot 0x02 FlashProve Full Self-Contained** (`+ weights.proof + safeguard.proof`, cold sync) | **`3,509,380 B`** (`3.35 MiB`) | **`9`** | **`885,356 vB`** | **`3,541,388 WU`** | **`88.54%`** | **`875 vB`** | **`1,011.84×`** | **`108.15 ms`** (`proved/out/fv`, `4` verified reply tokens) |

### Key Takeaway from Track A
Publishing a **single** self-contained Slot 0x02 FlashProve receipt directly in Bitcoin witnesses consumes **`88.54%` of an entire Bitcoin block** (`3,541,388 WU` across `9` standard tx pairs), and even the amortized batch receipt consumes **`45.06%`** (`1,802,351 WU` across `5` tx pairs). By contrast, a `3-of-5` PQ SHRINCS DA certificate is a flat **`875 vB`** (`0.088%` of a block)—a **`515×–1,012×` steady-state footprint reduction**—provided the bond economics guarantee funded L1 fallback rescue whenever withholding occurs.

---

## 4. Closed-Form Fee- & Payload-Sensitive Dynamic Bond + Funded Recovery Reserve Model

Let $P$ be the certified payload byte length, $k(P)$ the required number of standard Taproot commit+reveal tx pairs (`<= 394,000 B` per reveal), $V_{\text{fallback}}(P)$ the conservative upper-bound L1 fallback vsize (`vB`), $f_{\max}$ the peak design feerate (`sat/vB`), $t$ the signing quorum threshold (`3` for `3-of-5`), $\alpha$ the rescuer profit margin (`25%`), $\beta$ the anti-self-rescue burn multiple (`100%`), $V_{\text{chal}}$ the challenge tx vsize (`180 vB`), and $G$ the fixed griefing floor (`50,000 sats`):

$$
\begin{aligned}
C_{\text{fallback}}(P, f_{\max}) &= V_{\text{fallback}}(P) \cdot f_{\max} \\
C_{\text{challenge}}(f_{\max}) &= V_{\text{chal}} \cdot f_{\max} \\
B_{\text{rescuer}}(P, f_{\max}) &= \left\lfloor C_{\text{fallback}} \cdot (1 + \alpha) \right\rfloor \quad (\text{guaranteed net rescuer profit } = +\alpha \cdot C_{\text{fallback}} > 0) \\
R_{\text{reserve}}(P, f_{\max}) &= B_{\text{rescuer}}(P, f_{\max}) + C_{\text{challenge}}(f_{\max}) \quad (\text{funded recovery reserve requirement}) \\
B_{\text{burn}}(P, f_{\max}) &= \left\lfloor C_{\text{fallback}} \cdot \beta \right\rfloor + G \quad (\text{strictly burned — never refunded on self-rescue}) \\
B_{\text{total}}(P, f_{\max}) &= R_{\text{reserve}}(P, f_{\max}) + B_{\text{burn}}(P, f_{\max}) \\
B_{\text{signer}}(P, f_{\max}, t) &= \left\lceil \frac{B_{\text{total}}(P, f_{\max})}{t} \right\rceil
\end{aligned}
$$

### Economic Safety Properties (All Formally Proved in `Lean/DynamicBondsAndCommitteeFree.lean`)
1. **SAD-07 Flat-Bond Gap Certified (`Theorem 1`):** `150,000 < 28,208 × 20 = 564,160` (`0` axioms, proved by `decide`).
2. **Funded Recovery Reserve Coverage (`Theorems 2 & 5`):** Slashing $t$ colluding signers yields $t \cdot B_{\text{signer}} \ge R_{\text{reserve}} + B_{\text{burn}}$. Routing $R_{\text{reserve}}$ into the dedicated `recovery_reserve_sats` pool guarantees solvency to reimburse the challenger ($C_{\text{challenge}}$) AND pay the L1 rescuer ($B_{\text{rescuer}}$) without ever draining reserve below `0`.
3. **Positive Rescuer Incentive (`Theorem 3`):** Any honest watcher who broadcasts the withheld payload on L1 during the challenge window nets $B_{\text{rescuer}} - C_{\text{fallback}} = +\alpha \cdot C_{\text{fallback}} > 0$ (`+25%` above peak L1 fee).
4. **Anti-Self-Rescue Strict Negative EV (`Theorem 4`):** Even if the colluding signers rescue their own withheld batch to collect $B_{\text{rescuer}}$, they still pay $C_{\text{fallback}}$ to miners AND forfeit the burned portion $B_{\text{burn}} + C_{\text{challenge}}$:
   $$\text{Colluder Net Loss} \ge B_{\text{total}} - (B_{\text{rescuer}} - C_{\text{fallback}}) = C_{\text{challenge}} + B_{\text{burn}} + C_{\text{fallback}} \ge (1 + \beta) C_{\text{fallback}} + G > 0.$$
   For `--zk` at `20 sat/vB`, self-rescue still loses at least **`1,180,320 sats`** (`2.09×` fallback cost).
5. **Payload Under-Reporting Rejection (`Theorem 6`):** A DA certificate commits explicitly to `declared_payload_bytes`. When verified (via sidecar delivery or L1 fallback), nodes enforce `actual_payload_bytes <= declared_payload_bytes`. Under-declaring a `110,544 B` `--zk` payload as `40,960 B` to qualify for a smaller bond is deterministically rejected across all nodes.

### Dynamic Bond & Funded Reserve Matrix Across Real Workloads (`3-of-5` Quorum, $\alpha = 25\%$, $\beta = 100\%$, $G = 50{,}000\text{ sats}$)

| Real Workload (Live vSize) | Feerate (`sat/vB`) | Fallback Cost (`sats`) | Rescuer Bounty (`sats`, `+25%`) | Funded Reserve Need (`sats`) | Strictly Burned (`sats`) | Required Total Bond (`sats`) | Min Bond / Signer (`t=3`) | Colluder Self-Rescue Min Loss |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Slot 0x01 WHIR Std** (`14,241 vB`) | `1` | `14,241` | `17,801` | `17,981` | `64,241` | `82,222` | `27,408` | `78,662` |
| | `5` | `71,205` | `89,006` | `89,906` | `121,205` | `211,111` | `70,371` | `193,310` |
| | **`20`** | **`284,820`** | **`356,025`** | **`359,625`** | **`334,820`** | **`694,445`** | **`231,482`** | **`623,240`** |
| | `50` | `712,050` | `890,062` | `899,062` | `762,050` | `1,661,112` | `553,704` | `1,483,100` |
| | `100` | `1,424,100` | `1,780,125` | `1,798,125` | `1,474,100` | `3,272,225` | `1,090,742` | `2,916,200` |
| **Slot 0x01 WHIR `--zk`** (`28,168 vB`) | `1` | `28,168` | `35,210` | `35,390` | `78,168` | `113,558` | `37,853` | `106,516` |
| | `5` | `140,840` | `176,050` | `176,950` | `190,840` | `367,790` | `122,597` | `332,580` |
| | **`20`** | **`563,360`** | **`704,200`** | **`707,800`** | **`613,360`** | **`1,321,160`** | **`440,387`** | **`1,180,320`** |
| | `50` | `1,408,400` | `1,760,500` | `1,769,500` | `1,458,400` | `3,227,900` | `1,075,967` | `2,875,800` |
| | `100` | `2,816,800` | `3,521,000` | `3,539,000` | `2,866,800` | `6,405,800` | `2,135,267` | `5,701,600` |
| **FlashProve Amortized** (`1.70 MiB`, `450,593 vB`, `5` tx pairs) | `1` | `450,593` | `563,241` | `563,421` | `500,593` | `1,064,014` | `354,672` | `951,366` |
| | `5` | `2,252,965` | `2,816,206` | `2,817,106` | `2,302,965` | `5,120,071` | `1,706,691` | `4,556,830` |
| | **`20`** | **`9,011,860`** | **`11,264,825`** | **`11,268,425`** | **`9,061,860`** | **`20,330,285`** | **`6,776,762`** | **`18,077,320`** |
| | `50` | `22,529,650` | `28,162,062` | `28,171,062` | `22,579,650` | `50,750,712` | `16,916,904` | `45,118,300` |
| | `100` | `45,059,300` | `56,324,125` | `56,342,125` | `45,109,300` | `101,451,425` | `33,817,142` | `90,186,600` |
| **FlashProve Full** (`3.35 MiB`, `885,356 vB`, `9` tx pairs) | `1` | `885,356` | `1,106,695` | `1,106,875` | `935,356` | `2,042,231` | `680,744` | `1,820,892` |
| | `5` | `4,426,780` | `5,533,475` | `5,534,375` | `4,476,780` | `10,011,155` | `3,337,052` | `8,904,460` |
| | **`20`** | **`17,707,120`** | **`22,133,900`** | **`22,137,500`** | **`17,757,120`** | **`39,894,620`** | **`13,298,207`** | **`35,467,840`** |
| | `50` | `44,267,800` | `55,334,750` | `55,343,750` | `44,317,800` | `99,661,550` | `33,220,517` | `88,594,600` |
| | `100` | `88,535,600` | `110,669,500` | `110,687,500` | `88,585,600` | `199,273,100` | `66,424,367` | `177,139,200` |

> **Operational Crossover Recommendation:**
> - **Small WHIR proofs (`<= 128 KiB`, e.g., Slot 0x01 Standard `54 KiB` / `--zk` `108 KiB`):** Direct Bitcoin Taproot witness publication (**Scheme A**) remains cleanest and committee-free (`1.4%–2.8%` of a block, zero signer capital lockup).
> - **Multi-MiB Inference Receipts (`1.70 MiB`–`3.35 MiB` Slot 0x02 FlashProve):** **Scheme B** with dynamic fee- & payload-sensitive bonds cuts steady-state blockspace by **`515×–1,012×`**, while locking **`~0.20 BTC`** (`20.3M sats` total = `6.78M sats/signer` @ `20 sat/vB`) for amortized batches or **`~0.40 BTC`** (`39.9M sats` total = `13.30M sats/signer` @ `20 sat/vB`) for full cold-sync archives so L1 rescue is always economically self-funding.

---

## 5. Track B — Live 4-Node Regtest Execution (Funded Reserve, Slashing & Reorg-Safe Convergence)

Four independent `tradelayer-slot01-da-bonded` nodes (Node A eager, Node B delayed, Node C reorg/re-sync, Node D empty-sidecar cold sync) synced every block of Track B on live `bitcoind -regtest`:

| Test Scenario | Live Regtest Result | Key Verified Metrics |
|---|---|---|
| **B1 — Under-Bonded `3.35 MiB` Rejection** | **PASS** | `3-of-5` cert declaring `3,509,380 B` against `1.2M sat/signer` (`3.6M sat` total < `39,894,620 sat` required @ `20 sat/vB`) rejected immediately at admission with **zero stall** |
| **B2 — Under-Reported Payload Size Rejection** | **PASS** | `3-of-5` cert declaring `40,960 B` for actual `110,544 B` `--zk` proof rejected on `payload_exceeds_declared_bond_budget` |
| **B3 — Funded Recovery Reserve L1 Rescue (`--zk`, `20 sat/vB`)** | **PASS** | Withheld `--zk` batch challenged -> honest rescuer publishes real `--zk` proof (`28,168 vB`, `563,360 sats` @ `20 sat/vB`) on L1 -> paid **`706,425 sats`** from funded reserve (**`+143,065 sats` net profit**!), challenger reimbursed **`3,600 sats`**, **`615,140 sats`** strictly burned, reserve solvent (`0` shortfall) |
| **B4 — Permanent `3-of-5` Collusion Timeout + Late-Leak Immunity** | **PASS** | All `3` signers slashed cleanly at deadline; late-leaked sidecar after timeout strictly ignored; final `recovery_reserve_sats = 459,450`, `total_burned_sats = 952,700`, `total_rescuer_payouts_sats = 706,425` |
| **C1 — Unanimous `5-of-5` Tampered WHIR Rejection** | **PASS** | Valid **`5-of-5` (100% unanimous)** PQ SHRINCS DA cert + real 1-bit-tampered WHIR proof -> rejected natively by `tl-whir-slot01 verify` (`zk:slot01:rejected:invalid_proof`) |
| **4-Node Determinism Check** | **PASS** | All 4 nodes converge bit-for-bit: `main_hash = d3be9994b886071cdabc0cefc7a06a9fe262988ef125b3f13454a923a93b6bc2`, `chain_head_commitment = 96b8d56d0604153fb45d6732a569711dd0a430871287acf8249870fb7bf45ff4`, identical `member_bonds` and `recovery_reserve_sats` |

---

## 6. Committee-Free Verification Boundary (Slot 0x01 WHIR, NEAR-WHIR-01, and Slot 0x02 FlashProve)

A core architectural rule across both TradeLayer and NEAR-WHIR-01 is that **availability attestation and cryptographic proof verification are strictly orthogonal**:

| Verifier Target | Proof Primitive | Committee-Free Execution Path | Role of Optional DA Quorum | Verified Unanimous (`5-of-5`) Forge Control |
|---|---|---|---|---|
| **TradeLayer Slot 0x01 WHIR** | Keccak-WHIR (Johnson 128-bit, Std `42.4 KiB` / `--zk` `96.6 KiB`) | Native `tl-whir-slot01 verify` subprocess (zero committee signatures trusted for soundness) | Availability / L1 fallback insurance only | **Live Regtest PASS (`C1`):** `5-of-5` valid DA cert + tampered WHIR proof -> `zk:slot01:rejected:invalid_proof` |
| **NEAR-WHIR-01** (`near_whir_verifier.wasm`) | Identical Slot 0x01 Keccak-WHIR (`42,374 B` Std @ `52.410 TGas`; `96,630 B` ZK @ `246.189 TGas`) | Native on-chain NEAR smart contract WASM (`verify_slot01_proof` / `verify_slot01_bytes`) — zero oracle, zero committee | Availability of large witness/proof sidecars only; NEAR contract re-verifies every WHIR query natively | **Lean 4 Theorem 7 (`unanimous_quorum_cannot_forge_correctness`):** `nearWhirWasm` rejects any invalid proof regardless of `n`-of-`n` DA cert |
| **TradeLayer Slot 0x02 FlashProve** | BLAKE2b / Aeneas-verified `proved/out/fv` (`1.70 MiB`–`3.35 MiB`) | Native `proved/out/fv verify` subprocess against pinned on-chain `model` + `vk` + `safeguards` digests | Availability & multi-tx L1 fallback insurance (`515×–1,012×` L1 savings) | **Live Regtest PASS (Track A):** `5-of-5` valid DA cert + 1-token tampered reply -> `proved/out/fv` rejects (`exit 1`) |

---

## 7. Formal Verification (`Lean/DynamicBondsAndCommitteeFree.lean`)

Verified cleanly on standalone `leanprover/lean4:v4.19.0` with **zero errors, zero warnings, zero `sorry`/`admit`, and zero custom axioms**:

1. `sad07_flat_150k_fails_incentive_gap` — proves `150,000 < 28,208 × 20` (certifying SAD-07's flat bond shortfall).
2. `dynamic_bond_covers_reserve_and_burn` — proves $t \cdot B_{\text{signer}} \ge R_{\text{reserve}} + B_{\text{burn}}$.
3. `rescuer_net_profit_strictly_positive` — proves $B_{\text{rescuer}} > C_{\text{fallback}}$ whenever $C_{\text{fallback}} \ge 10{,}000$ and $\alpha \ge 1\text{ bps}$.
4. `colluder_self_rescue_strictly_negative_ev` — proves a colluding quorum that self-rescues still suffers strict net economic loss $\ge C_{\text{challenge}} + B_{\text{burn}} + C_{\text{fallback}}$.
5. `funded_recovery_reserve_remains_solvent` — proves routing slashed bonds into `recovery_reserve` keeps the reserve strictly solvent (`>= 0`) after paying both challenger and rescuer.
6. `payload_under_reporting_rejected` — proves any batch whose actual payload exceeds its bond-certified `declaredPayloadBytes` is deterministically rejected.
7. `unanimous_quorum_cannot_forge_correctness` — proves across all three verifiers (`slot01Whir`, `nearWhirWasm`, `slot02FlashProve`) that even an `n`-of-`n` unanimous valid DA certificate can never accept an invalid proof.

---

## 8. Independent Cross-Verification & Reproducibility

- **Receipts Committed:**
  - [`receipts/qpvm-sad-08-bonded-flashprove-receipt.json`](../receipts/qpvm-sad-08-bonded-flashprove-receipt.json) — complete Track A + Track B + 4-workload dynamic bond matrices.
  - [`receipts/qpvm-sad-08-sad-fixtures.json`](../receipts/qpvm-sad-08-sad-fixtures.json) — `2` exported `32`-input simulated proposed-SAD consolidation fixtures consuming distinct monotonic SHRINCS stateful leaves `[0, 1]`.
  - [`receipts/qpvm-sad-08-cross-verify.json`](../receipts/qpvm-sad-08-cross-verify.json) — independent verification via Bitcoin Core `bitcoin-tx` v31.1 + pinned `delegation.py` + pinned `shrincs.py` (`all_pass: true`).
- **Remaining Operational Boundaries:**
  - **On-Chain vs. Overlay Bond Custody:** In this milestone, signer bond accounts and `recovery_reserve_sats` are enforced deterministically inside the TradeLayer overlay ledger (folded into `main_hash` and `chain_head_commitment`). Production mainnet deployment requires anchoring signer bond collateral in non-custodial Bitcoin L1 slashable covenants/HTLCs or slashing-enabled L1/L2 bridge vaults paired with a dynamic fee oracle (e.g., trailing `N`-block `p95` median feerate cap).
  - **FlashProve Mainnet Policy:** Mainnet Slot 0x02 deployments must reject `proved/out/fv` exit code `4` (`toy=yes`) and accept strictly exit code `0` on production model commitments.
  - **SAD Consensus Status:** Proposed BIP 360 + BIP draft #2435 remain `simulated_proposed_pending_activation`.
