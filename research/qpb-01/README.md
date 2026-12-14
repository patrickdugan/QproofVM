# QPB-01 | Lightweight contract standing

Separate integration track in QproofVM. Base 1a8600e51e7f414fa20a417c5f658006dc74ecd9. No edits to upstream audit, BitVM, QPVM, EspressoVM or prior custody/proof research. This reference is a restricted presigned P2WSH timeout/hash-predicate graph, not an implementation of an entire BitVM bridge. Native Bitcoin remains the settlement authority.

## Design

Attach one versioned, fully co-signed enrollment receipt to the existing setup ceremony. Once the funding txid is stable and graph templates are finalized, every participant signs the exact claim using their setup ECC key, then signs the claim and ordered ECC approvals using independent SLH-DSA shadow keys. The receipt includes network/genesis, funding outpoint/value/script, exact witness script, contract ID, graph templates (complete nonwitness serialization), native predicate identifiers, ordered output destinations and independent PQ keys, policy and a salt. The contract ID is derived from the claim body. No new on-chain script, commitment vault, transaction edge, coordinator or registry. Do not treat a funded root as protected until its anchor is settled and the local receiver policy accepts its historical cutoff. Since the funding outpoint and graph must already exist, the interval from funding to settled enrollment is exposed to classical/native compromise; the overlay cannot protect an already stolen vault.

The implemented v1 supports exactly two independent participants, both consenting at setup. Both pre-authorize the two mutually exclusive, exact native branches as part of the enrollment, including recipient bindings to their own P2WPKH keys. Both ordinary presigned spends are created before the timestamp. No online PQ cooperation is needed on these exact branches. The exchange verifies the confirmed stripped transaction and native witness predicate against the signed graph. It must use a locally validated chain; full node validity is an external premise. A real BitVM adapter must validate the actual complete peg-in/peg-out graph, exact referenced UTXOs, leaf policy, presigned sighash modes, challenge and timeout deadlines, outcome/proof data, and dynamic recipient authorization. An off-chain output proof cannot repair a native fraud predicate that never bound an output. For dynamic outputs or SINGLE/ANYONECANPAY templates, do not preauthorize a wildcard; require a branch-specific independently checked condition and fresh scoped PQ authorization, with liveness separately analyzed. This dynamic mode is not implemented.

Timestamp each complete signed receipt by SHA-256 over a domain-separated canonical encoding; build a batched SHA256 tree (tagged leaves and interior nodes). The one shared marker is a zero-valued OP_RETURN committing the root in a standard Bitcoin transaction. For each leaf, generate a real detached OpenTimestamps proof using only append, prepend and SHA256: from leaf digest through batch tree, the exact stripped marker transaction and its Bitcoin txid Merkle branch to the active header root. The pinned upstream parser evaluates these paths. The verifier computes its own expected digest, anchor height and depth; no server claimed completeness or height. The demonstration uses a locally constructed batch, no external OTS calendar contact. An existing OTS calendar may amortize the same digest without a dedicated per-contract transaction. Delay, availability, fees, second-preimage/collision assumptions and miner inclusion still matter. A self-hosted batch consumes one shared transaction and its fee. Receipt distribution stays private to authorized peers; publish only fingerprints, especially before spending hash-hidden scripts. A pre-compromise cutoff is an external assumption; OTS cannot determine when quantum recovery occurred. Distinct valid observed enrollments for the same outpoint cause a conservative local conflict. A pinned catalog alone does not establish global completeness.

## Transaction graph

```mermaid
flowchart TD
 F[Existing funding / P2WSH vault] --> N[Presigned normal CSV settlement]
 F --> D[Presigned native dispute settlement]
 F -. ECC authority compromise .-> U[Confirmed off-graph settlement]
 E[Signed contract graph + participant PQ keys] --> O[Shared OTS batch root]
 O --> V[Independent exchange verifier]
 N --> V
 D --> V
 U --> V
 V -->|Authorized historical standing| C[Versioned custody continuation]
 V -->|Off-graph or conflicting evidence| R[Decline / quarantine under local policy]
```

The enrollment is off-chain; one batch anchor may serve many contracts. Normal and dispute edges are alternatives, not equivocation. An observed distinct authorized manifest for the same actual continuation tx and policy is an equivocation veto; incomplete rival verification fails closed. No native fraud predicate is changed by the overlay. The native experiment uses a restricted hash-preimage branch and timeout; it does not establish arbitrary execution fraud or full BitVM integration.

## Acceptance and custody

The receiver selects policy, local enrollment and zero pins, local rival evidence and the chain view independently of deposit evidence. Verify every bound field, both ECC and SLH signatures, exact script policy and graph, root anchor, required depth and cutoff. A confirmed off-graph spend of an enrolled root is unauthorized relative to the fixed v1 graph. Missing roots/links/anchors and insufficient confirmation are unavailable; changed signatures/fields are invalid; two fully verified eligible distinct enrollments or same-transaction links are conflicting. Unrecognized provenance needs separate wallet/index policy. No proof of global absence. Never take a claimed balance as complete standing. Stable tip checks surround a current decision. Historical standing can remain valid on a spent output; only unspent status in the selected view is a current deposit premise. The reference classifies standing and exposes confirmed spentness. Its stateless deposit adapter checks the receiver-selected script and minimum standing, exact output, confirmation and current unspent status. It returns accept, decline or quarantine. Durable credit/replay protection, atomicity with exchange accounting and integration into a real payment processor remain external.

Custody follows QPROOF-07's exact joint allocation and fee rule with a separate domain/namespace. For confirmed inputs with standing s_i and output values v_j, allocate min(remaining,v_j) in transaction order. All positive input shadow owners sign the same recomputed manifest including predecessor proof IDs, txid, recipient bindings, amounts, fee and burn. Explicit zero requires a locally pinned authority signature and timestamp; omission is unknown. Recipient ECC and PQ control is checked against the actual output script in the supported P2WPKH case. The implementation is independent of Q07's particular regtest wire schema; it reuses its bounded full-node scanner and arithmetic, not its original signed domains. Upstream v5 Type B supports single-key scripts and v3 Type C has different sender allocation semantics. No byte-level compatibility is asserted for contract or collaborative links; an explicit bridge/decoder and compatibility suite remain a deployment gate. No replacement of ordinary upstream receipts.

## Participant policy options

Full setup consent from actual controlling participants, even if a later dynamic path uses a smaller authorized quorum. Independent signatures are simple; 2 of 2 uses 34,176 raw SLH bytes per setup, 2 of 3 dynamic authorization uses 34,176 per event and 3 of 3 setup uses 51,264. A domain-separated, length/index-bound Merkle policy can commit member roster, role, threshold, contract/epoch and key ID; disclose each distinct signer with inclusion proof, reject repeated indices/keys. A sparse roster proof is transport, not a threshold SLH scheme, and cannot replace key possession or exact script/role validation. For equal-sized quorums k among n, at least max(0,2k-n) members intersect; honest intersection under f equivocators requires 2k>n+f, liveness with f unavailable requires k<=n-f. Conditional on honest non-equivocation and consistent state; independent SLH signatures alone do not enforce it. Merkle selective proof and general threshold execution are specification/model only. Avoid a new live committee: fixed presigned settlement grants already include full setup consent.

## Reproduction

Read AGENTS.md and the source audit. Workflow installs exact upstream a87198d203ce30a7cd6c1361e1fa200554266688 core lockfile, Node 22.16, verified Core 31.3 archive, Lean 4.19.0. Stage standing.ts and campaign.ts beside upstream core as qpb-standing.ts and qpb-campaign.ts; set QPB_DRIVER to absolute driver.py, BITCOIND to verified isolated binary. Run strict TypeScript and node --import tsx qpb-campaign.ts. Run node model.mjs and lean Standing.lean separately. All test keys are ephemeral and transactions are confined to a disposable no-peer regtest node. Only sanitized counts/metrics survive. No raw signed transaction or private key committed.

## Status

QPB01_RESTRICTED_NATIVE_OVERLAY_PASS. Both CI runs passed 52 named native checks, the 86,004-assertion finite model and Lean compilation. See REPORT.md and ci-final.json. Full BitVM integration and matched four-arm deployment economics remain open.
