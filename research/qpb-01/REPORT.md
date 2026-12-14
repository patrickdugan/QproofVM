# QPB-01 | Qualified restricted native overlay

**QPB01_RESTRICTED_NATIVE_OVERLAY_PASS.** Native, model and Lean jobs passed in independent push and PR CI at a5c46a097dcdd5d8aa88fc210fbe1b859838e925. [Push](https://github.com/patrickdugan/QproofVM/actions/runs/49272035715) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49272044851). All experiments use ephemeral keys and disposable no-peer Bitcoin Core 31.3 regtest. The original Q-Proof audit is unchanged. The fixed P2WSH comparator is not the entire BitVM bridge.

## Gate status

| Gate | Result and exact boundary |
|---|---|
| G0 exposure | PARTIAL: source-backed audit of pinned BitVM connector, presigning and spend families; no complete downstream variant census |
| G1 enrollment | PASS for 2-of-2 fixed graph, genuine ECC/SLH setup, shared timestamp; general dynamic/threshold enrollment and real calendar operation open |
| G2 settlement | PASS for exact restricted graph and native CSV/hash predicate; real BitVM execution fraud and dynamic payout entitlement open |
| G3 custody | PASS for versioned QPB regtest DAG, mixed input, partial standing, fee burn, conflicts and reorg; v5/v3 interoperability open |
| G4 exchange | PASS for stateless local classifier and sensitivity model; no real exchange credit ledger, market observations or globally complete evidence |
| G5 economics | PARTIAL: matched native A/B graph and historical C/D scoped costs; no matched four-arm deployment benchmark |
| G6 formal | PASS for abstract conditional binding, conservation, quorum and adoption lemmas; no end-to-end refinement or cryptographic security proof |
| G7 native | PASS for restricted P2WSH comparator; full BitVM bridge not run |

The initial run failed TypeScript's Buffer inference before native execution. The corrected source preserves the cryptographic and chain checks, adds the deposit decision API and passes strict TypeScript. See ci-initial.json.

## Native measurements

| Quantity | Push / PR |
|---|---:|
| Named native checks | 52 / 52 |
| Funding batch (3 vaults, zero input and change) | 270 / 270 vB |
| Shared OTS marker | 165 / 165 vB |
| Amortized marker per enrolled contract (3 contracts; 5 records) | 55 / 55 vB |
| Normal presigned native spend | 148 / 149 vB |
| Native hash-predicate dispute spend | 156 / 156 vB |
| Confirmed off-graph spend | 149 / 148 vB |
| Mixed continuation | 209 / 209 vB |
| Merge continuation | 178 / 178 vB |
| Overlay change to original graph | 0 / 0 vB |
| Raw SLH setup per contract | 34,176 / 34,176 B |
| Raw compact ECC approvals per contract | 128 / 128 B |
| Canonical enrollment per contract | 47,460 / 47,460 B |
| Detached OTS proofs (five records) | 337–341 B |
| Normal current verification (single sample, local check included) | 32.05 / 22.76 ms |
| Mixed current verification (single sample) | 56.70 / 41.32 ms |
| Full setup sample (three roots, one rival, one zero) | 868.78 / 600.72 ms |

A and B use the exact same native transactions; their graph byte equality is by construction, not a separately deployed conventional bridge. The one native marker anchors all five complete signed records through actual detached OTS operation paths into Bitcoin's header Merkle root, checked by the upstream parser. The fixture does use one extra shared on-chain transaction. No dedicated per-contract transaction is needed. An existing calendar could amortize the anchor further; no public calendar test or production fee/confirmation distribution was run. With B contracts on an equally sized 165-vB carrier, incremental average is 165/B vB, before per-service fees and variable transaction shape. Delay is a distinct settlement/enrollment prerequisite. The normal check used two ECC and two SLH checks and one OTS evaluation. These timing samples are not a throughput or latency distribution.

## Native outcomes

Normal authorized output has 190,000 sats standing; dispute output 185,000. A deliberately off-graph spend was confirmed by the local node using the same disposable ECC signing authority and classified unauthorized by the overlay. The reference exchange declined this spend, accepted the authorized normal/dispute outputs, quarantined missing/competing evidence and checked its expected script and minimum standing. No crediting or real funds. A hidden conflicting enrollment is accepted by an observer lacking the rival, while a locally retained rival vetoes the same presentation. This is the availability boundary.

The actual mixed transaction carries 190,000 standing and 50,000 explicit zero input value, pays a 5,000-sat fee, and grants 120,000 and 70,000 standing on outputs of 120,000 and 115,000. The merge spends both with both owners' PQ signatures, pays 50,000 in fees and retains 185,000 standing, burning 5,000. Stale current scan, reduced depth and orphaned anchor yield unavailable; restored canonical evidence replays. Spent historical output remains provable but deposit decision declines it. Full custody proof and global discovery remain external.

## Adoption and threshold model

86,004 finite assertions over 28,336 allocation cases, 17,568 quorum pairs and 60 stylized adoption scenarios. The exact committed model executes independently. For n participants and k signatures, worst-case overlap is max(0,2k−n). To guarantee an honest intersection against f equivocators requires 2k>n+f, and signing liveness with f unavailable requires k≤n−f. For f=1, 2-of-3 fails the former, while 3-of-4 passes both under the stated non-equivocation premise. Independent SLH signatures cost k*17,088 raw bytes at runtime; all-member setup consent costs n*17,088. No aggregate signature claimed.

For adopting capacity a, provenance recognition r, policy agreement c and evidence availability q, the simplified matching cohort is arc. Under strict quarantine, unauthorized accessible capacity is 1−arc; with permissive missing-evidence behavior it is 1−arcq. Example a=.5,r=1,c=.8,q=.9 gives 60% or 64% accessible capacity respectively. Under the model's 1% conditional false-positive parameter, honest-deposit friction is 14.36% or 10.36%, including the assumption that recognized disagreeing policies reject honest deposits. These are capacity-weighted one-shot scenarios, not estimates of real-world laundering or price discounts; adversarial rerouting, market depth and correlations are not modeled. No native theft prevention or recovery follows from adoption.

## Formal and source boundary

Lean 4.19.0 compiled all 15 named theorems and two concrete allocation examples in Standing.lean; selected axiom output contains only standard propext and Quot.sound where needed. The abstract enrollment equality and graph membership predicates assume cryptographic authenticity, native validity and the independently selected historical chain/pin. The native experiment validates the actual fixed fixture through the declared full-node trust boundary; no formal correspondence proof. The BitVM source has dynamic challenge and reward branches; the fixed-template approach requires an explicit role-specific adapter there. See AUDIT.md and PROPOSAL.md.

## Reproducibility

ci-final.json retains both exact log-derived results and the tested Git blobs; Actions-reported artifact ZIP digests are recorded, ZIP contents were not independently downloaded. Native run randomness changes txids, signature encodings and some vbytes. Measured standing and check counts agree. Source and comparison reports are pinned. The source code is research-only and uses a regtest namespace. No real wallets, secrets or signed spend transactions committed. Do not label this qualified for full BitVM or native PQ settlement.

## Continuation: dynamic roles and final artifact qualification

At tested source e1f38fcbcedcef173ce072b4d64aaa3d9c115c70, both original native/model/Lean regressions and the new dynamic grant suite passed on independent push and PR runs. The new source-backed dynamic-edge audit identifies real challenge, disprove, disprove-chain and timeout mutations that cannot use unconditional fixed templates. The separate signature subrelation implements actual independent 2-of-3 and 3-of-4 SLH threshold authorization using indexed Merkle membership. 47 controls and six additional Lean declarations passed per run. See [dynamic results](dynamic/RESULTS.md). Unknown future reward entitlement and actual graph/outcome adapter remain unimplemented, so G0/G1/G2/G5/G7 retain their restricted scope. No claim of completed full BitVM integration. Final six downloaded CI ZIPs, ten file hashes and tested source hashes are in [verified-artifacts.json](evidence/verified-artifacts.json). Earlier ci-final.json continues to describe the earlier log-derived runs.
