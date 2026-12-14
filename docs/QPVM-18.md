# QPVM-18A: bounded accepted lineage and individual continuation revocation

Status: candidate. QPVM-17B source 193d4c8a9b33e44d0361ceae82d4c0c1c8022da1 passed complete CI run 49286326414: 80 continuation model checks, 292 continuation native checks, 402 second-acceptance native checks. Both honest anchors measured 159 vB; second journal 75,713 canonical JSON bytes. Downloaded archive (375,816 bytes) independently SHA-256 verified, ZIP integrity passed, all 44 JSON receipts PASS. See [qualification receipt](../receipts/qpvm17b-ci-summary.json). QPVM-18A isolated model: 171/171 checks. Combined Node SHA-256 model and prior storage CI step passed at aa5ad12db22aab6a6838bfed7bfed9420c29cb6b (run 49290154120). Third native campaign pending.

## Bounded lineage

One qualified base journal followed by at most seven continuation relations. The limit is fixed relative to the base epoch; disjoint exclusive files and LMS archives per later epoch. Original first continuation filenames and hash domains are preserved. Each new scope and cumulative historical LMS key/tree exclusions derive from the exact retained predecessor record. Every descendant operation independently replays its accepted prefix using one shared verified local tip, with ordered unique epoch contexts. The eight-epoch model uses a trusted first-epoch fixture and executes seven continuation relations, verifying actual VM traces with symbolic signature oracles and RAM I/O. Native arm targets three actual mined anchors and distinct funded plans.

## Individual revocation

Root SLH-DSA signs {version:1,permit:permit_id,action:"revoke"} under QPVM/EPOCH-CONTINUATION-REVOKE/v1. QER1 carrier: 4-byte tag, 32-byte permit ID, 17,088 signature bytes (17,124 total). Canonical encoding and exact permit association are checked. Off-chain delivery or a complete canonical local scan retains verified revocation, including while an ancestor is frozen. A retained revocation freezes the affected journal and descendants, preserving earlier unaffected acceptance and historical records. Reorg cannot erase evidence. This is conservative local policy; an authorized root can deny service, and missing delivery can yield observer disagreement.

## Signature amortization

Current raw authority subtotal per additional scope: 17,088 SLH permit bytes + 1,292 LMS link bytes = 18,380. For seven continuations, 128,660 bytes. A hypothetical one-time bounded template permit plus seven links would be 26,132 bytes (79.69% lower). This excludes plan/transition signatures, registration signatures, bodies and publication costs. Existing exact permit IDs depend on future accepted record IDs and canonical blocks, so those exact permits cannot in general be pre-signed. A separate bounded recursive-policy authorization must specify derivation, scope, deadlines, cumulative freshness, local approval and revocation/fork semantics; this hypothetical byte budget is not a security equivalence or implemented feature.

## Reproduce

- node settlement/epoch-continuation-test.cjs (real codec/trace verification, Node SHA-256, symbolic signatures and root replay, RAM archives).
- QPVM18_ACCEPT=1 node settlement/delegated-successor-regtest.cjs /tmp/qpvm-upstream.js (genuine first and second accepted anchors, fresh third funded plan, third anchor/acceptance and reorg checks, root-signed middle-permit revocation and inherited conflict/revocation).
- Earlier complete regression remains separate in CI with pinned Core 31.3 and upstream fixture.

Synthetic isolated regtest only. The depth cap is not a bound on chain-scan length or proof bytes. Trusted local chain adapter, serialized honest nonrollback storage, approval and evidence delivery remain premises. No production custody, portable approval, native PQ payout, response penalties, EspressoVM or extra consensus.
