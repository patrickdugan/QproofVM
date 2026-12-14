# QproofVM

Independent research into a Q-Proof-native optimistic computation protocol on Bitcoin, without consensus changes.

QproofVM explores replacing contract authorization signatures with Chaum's post-quantum shadow keys and using Bitcoin itself as the ordering anchor. Each contract has its own manifest, seal and proof bundle. Participants verify locally. No federation, auxiliary consensus network, shared registry, token, or EspressoVM dependency is part of this design.

## Research status

QPVM-03: compiled P2WSH single-step ADD/XOR fraud predicates using only hash, stack, numeric and flow opcodes. The reference interpreter exhaustively checks byte arithmetic. A real Q-Proof/SLH-DSA fixture demonstrates that the overlay rejects a payout change which the output-independent Script predicate accepts. Bitcoin Core 31.3 regtest passed in GitHub Actions (88 checks); Core mined a payout that the genuine PQ-signed client intent rejected. Both ADD and XOR fraud predicates also settled on regtest. Local Core remains unavailable. See [settlement report](../docs/QPVM-03.md).

QPVM-01: verified-input policy and tiny VM. QPVM-02: real upstream v5 Q-Proof receipt signatures, SLH-DSA domain separation, detached OpenTimestamps proof checks against synthetic headers, independent Bitcoin transaction serialization/intent binding, and authenticated one-step trace proofs. The current verifier still uses full execution replay. It does not establish native PQ collateral safety, validated live-chain finality, or an enforceable optimistic challenge game.

- [Initial protocol sketch](../docs/PROTOCOL.md)
- [QPVM-02 wire format and results](../docs/QPVM-02.md)
- [QPVM-01 results](../docs/RESULTS.md)
- [QPVM-02 reproducibility receipt](../receipts/qpvm02.json)

Run the initial dependency-free policy model with Node.js 18 or newer:

```sh
node model/test.cjs
```

To replay QPVM-02, clone the upstream public repository and check out its pinned commit:

```sh
git clone https://github.com/timechainimmortality/q-proof.git upstream-q-proof
git -C upstream-q-proof checkout 415fe22f85de662fc7afa2a175ae870996ee83dc
node qpvm/test.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

The replay requires no npm install; it checks the exact upstream browser bundle Git blob. This is a research harness tied to that bundle, using synthetic signet-format data only. The stable adapter can be wired to the pinned core exports later.

Run the settlement reference suite (Node 18+):

```sh
node settlement/test.cjs
node settlement/bridge.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
# Requires bitcoind and bitcoin-cli on PATH. Isolated temporary regtest only.
node settlement/regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Upstream inspiration: [David Chaum's Q-Proof](https://github.com/timechainimmortality/q-proof/tree/415fe22f85de662fc7afa2a175ae870996ee83dc). QproofVM is an independent research project, not an official Chaum release. No upstream code is vendored.

## QPVM-04

[Dynamic post-funding slot authentication](../docs/QPVM-04.md): raw and checksum radix-16 one-time commitments, variable-state fraud and equivocation scripts, exhaustive pair/triple recombination analysis, and an isolated regtest campaign. Core 31.3 passed 217 checks with nine selected spends mined. The signed client-side plan and full transcript binding passed 70 actual SLH-DSA checks. Native payout authorization remains unresolved.

## QPVM-05

[Compact checked XOR and authenticated interactive localization](../docs/QPVM-05.md): full-byte checked XOR fits 193 opcodes and passed native Core 31.3. A signed 15-step funded plan localized a fault using six authenticated openings; the identical full-publication fraud witness was mined. All 126,199 new checks passed. Output authorization remains unresolved.

## QPVM-06

[Root-difference localization and canonical publication deadlines](../docs/QPVM-06.md): a signed root audit finds reconvergent errors with logarithmic split queries and at most four authenticated state openings. Full-record chain publication supplies a reorg-sensitive local deadline policy. All 66,217 new checks passed, including a native mined fraud proof for a reconvergent trace and canonical request/response replay through a reorg. The time-only bond counterexample was confirmed on Core 31.3. Native payout and response-dependent penalties remain unresolved.

## QPVM-07

[Canonical plan pins and compact publication](../docs/QPVM-07.md): deterministic selection of the earliest settled SLH-DSA plan certificate and a binary batch codec preserving the existing canonical audit clock. All 8,352 new checks passed, including real SLH-DSA plan publication, reorg-driven pin replacement and a mined fraud witness from the compact audit. The binary carrier cut the observed like-for-like audit payload from 5,812 to 2,048 bytes. Native payout and response-dependent penalties remain unresolved.

## QPVM-08

[Authenticated finite allowlist tickets](../docs/QPVM-08.md): pre-agreed SLH-DSA-signed registration sets permit 69–325-byte authenticated hash carriers while explicitly preserving first-ticket withholding behavior. All 3,806 new checks passed, including native reorg-driven ticket selection and a mined fraud proof; two-member registration measured 235 vB versus a 17,430-vB full-certificate candidate. Native payout and response-dependent penalty remain unresolved.

## QPVM-09

[Scoped LMS delegated registration](../docs/QPVM-09.md): 32 independently usable one-time slots, 1,360-byte authenticated carriers for new candidate bodies, explicit reuse detection and a fixture-only durable reservation ledger. All 674 new checks passed, including external RFC vectors, all 32 slots, eight-process reservation contention, and native registration with observed same-slot reuse detection. LMS registration measured 1,497 vB versus a 17,430-vB full-certificate candidate. Native payout authorization remains unresolved.

## QPVM-10

[Durable LMS retirement and scoped recovery](../docs/QPVM-10.md): public same-slot reuse evidence, branch-independent local archives, signed fresh-key rotation with an explicit unspent-parent guard. All 3,177 new checks passed, including public LMS reuse evidence surviving an orphaned branch, durable retirement, explicit fresh-key recovery, and a mined native fraud witness. No native payout guarantee.

## QPVM-11

[Bounded verified evidence exchange and signed lineage conflicts](../docs/QPVM-11.md): a two-record-per-slot join, authenticated delta packets, durable observed lineage and portable fork evidence. All 36,480 new checks passed, including actual LMS delta exchange across an orphaned branch, durable three-observer convergence, fresh-key recovery and a root-signed lineage conflict latch. Local agreement and evidence delivery are prerequisites; native payout remains unresolved.

## QPVM-12

[Compact signed lineage evidence and approved recovery publication](../docs/QPVM-12.md): exact binary fork proof, deduplicated retirement evidence, authenticated fragments and a 36-byte pre-agreed recovery marker. All 369 new checks passed, including a 169-vB approved-choice publication, actual reorg-gated recovery, and a mined three-fragment 71,288-byte binary fork proof. The historical real-signature roundtrip also passed. Existing local trust and native payout boundaries remain.

## QPVM-13

[QPVM-13: locally verified known-arm fork transport](QPVM-13.md). 112 new checks passed. Conditional QPK3 transmits 34,308 bytes given the verified local arm and 37,080 with separate reuse evidence. Full CI and actual isolated native transport passed; the full signed proof and durable journal remain the authority.

## QPVM-14

[Scoped lifecycle authorization grants](QPVM-14.md): 261 checks passed. Genuine root-authorized 1,388-byte lifecycle candidate carriers, 2,804-byte delegated conflict evidence and independent root revocation. The new authorization relation leaves legacy adoption and native payout constraints unchanged.

## QPVM-15

[Typed delegated successor adoption and registration](QPVM-15.md): 190 new checks passed; an actual scoped grant authorized one successor hop and a distinct LMS registration ID, with real funded plan binding and a mined 994-vB fraud proof. Original root history and local conflict latches are preserved; multi-hop and native payout remain unresolved.
