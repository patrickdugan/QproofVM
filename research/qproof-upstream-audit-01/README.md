# QPA-01 | Independent upstream Q-Proof review

**Status: BOUNDED_ROOT_REPLAY_PASS; formal and end-to-end gates open.** December 14, 2026.

Scope: the actual upstream [Q-Proof](https://github.com/timechainimmortality/q-proof/tree/a87198d203ce30a7cd6c1361e1fa200554266688), not the QproofVM candidate protocol. This work is intended as constructive upstream review material. QproofVM main and existing protocol experiments remain separate. No funds, wallet data or real keys were used.

## Source lock and provenance

- Upstream commit: `a87198d203ce30a7cd6c1361e1fa200554266688`.
- Compared against `415fe22f85de662fc7afa2a175ae870996ee83dc`; the sole changed file is PLEDGE.md, dating the pledge December 13, 2026.
- QproofVM base: `1a8600e51e7f414fa20a417c5f658006dc74ecd9`.
- Pinned standing.ts blob: `c5afff164c19b7d31d60a41fa67de8e7ad246c8d`.
- Read local AGENTS.md, architecture, history and QPROOF-07 replay contract. Upstream AGENTS.md lookup returned 404.
- Source contracts: [README](https://github.com/timechainimmortality/q-proof/blob/a87198d203ce30a7cd6c1361e1fa200554266688/README.md), [CORE](https://github.com/timechainimmortality/q-proof/blob/a87198d203ce30a7cd6c1361e1fa200554266688/core/CORE.md), [standing](https://github.com/timechainimmortality/q-proof/blob/a87198d203ce30a7cd6c1361e1fa200554266688/core/src/standing.ts), [policy](https://github.com/timechainimmortality/q-proof/blob/a87198d203ce30a7cd6c1361e1fa200554266688/core/src/policy.ts), [verification](https://github.com/timechainimmortality/q-proof/blob/a87198d203ce30a7cd6c1361e1fa200554266688/core/VERIFICATION.md).

## Findings and requested maintainer decisions

QPA-S01 (specification inconsistency): README says all pre-Q-Day commitments with valid signatures and settled timestamps are equally valid. CORE INV 11, assumption A5, and standing.ts S3 require a unique earliest shadow key among observed accepted candidates; equal earliest heights leave the keys tied. The bounded replay confirms the implementation. The intended convention needs a maintainer decision. If earliest-key standing is intended, align README and recovery guidance with S3; if all pre-cutoff bindings are intended, specify the new authorization, tie, key-loss and custody semantics before editing code. We recommend documenting the currently implemented rule pending that decision.

Suggested README wording for maintainer review (conditional on earliest-key intent): "A coin may have multiple commitments. Under the current verifier rule, the earliest verified commitment among the observed candidates determines the shadow key with standing. If different keys share the earliest anchor height, neither has standing. A commitment must also meet the verifier's cutoff and evidence requirements. Owners should move funds to a fresh address and recommit before Q-Day when changing shadow keys." This is a proposal, not a statement of author intent.

QPA-S02 (theorem statement needs complete hypotheses): THM 2's informal retention argument should state valid policy, sufficient funding and timestamp depth, checked evidence, resource budget and no unresolved competing earlier anchor. The code has explicit guards and the upstream model P3 already excludes several guard failures. State safety and availability separately. A refusal can be safe while leaving the honest owner without standing.

QPA-S03 (view scope): State INV 11 over the same effective candidate universe, including the submitted root. The code comments and P6 already discuss missing records. Cutoff or authenticated historical observations are conditions for the no-takeover argument; separate verifiers with different views do not obtain a global consensus guarantee from a fingerprint-only registry. Treat this as a theorem quantifier clarification, not a new attack claim.

The proof-of-work/header, timestamp, receipt, canonicalization and custody contracts remain to be independently validated. The patent pledge is dated and explicitly includes open-source development; its separate deployment terms should be reviewed by implementers. No legal opinion is offered.

## Independent bounded replay

`replay.mjs` evaluates the original pinned rootStanding decision body after seven narrow syntax-only translations, replacing imports with deterministic synthetic predicates for receipt validity, identity and anchor results. An independently written declarative oracle evaluates accepted observations. This isolates the selection logic; it cannot validate the predicates, JavaScript parser, cryptographic libraries, actual Bitcoin headers, transport or caller policy admission. Order reversals are paired with a changed completeness flag; a dedicated factorial test remains a next step. The fixture universe covers two and three keys, anchor states, funding and cutoff values, duplicates, and targeted rejection guards.

| Metric | Result |
|---|---:|
| Source-body / oracle comparisons | 6728 |
| Oracle mismatches | 0 |
| Shared candidate view checks | 1792 |
| Shared-view uniqueness violations | 0 |
| Paired order/completeness checks | 2560 |
| Paired mismatches | 0 |
| Same-key duplicate observation cases | 64 |
| Targeted guard cases | 9 |
| Documentation-rule witnesses | 3 |

The audit function executed in an isolated JavaScript runtime using the exact connector-fetched source; RESULTS.json records the result. The standalone Node wrapper verifies the Git blob ID from the local file. Its wrapper and upstream full test suite were not run in this environment (GitHub DNS unavailable from the container). The earlier QproofVM native and regtest receipts are prior evidence for related experiments, not a fresh replay of this upstream checkout.

## Abstract formal contract

Standing.lean provides five candidate declarations: shared-view uniqueness, cutoff exclusion, earlier-rival exclusion, unchecked-rival exclusion, and funding cutoff exclusion. It uses explicit predicates V/U for verified/unchecked observations and no cryptographic assumptions hidden in axioms. Lean compilation and axiom output are **pending**. This relation is deliberately a necessary-condition abstraction of mainnet S2-S4 and the unchecked guard, not an equivalence or an executable-refinement proof.

## Claim ledger (all 23 upstream invariants and three theorems)

| Claims | Evidence in this pass | Required next evidence |
|---|---|---|
| INV 1-4 | Contract inventory | Canonical JSON round-trip and domain/network binding, actual encodings and signatures |
| INV 5 | Contract inventory | Receipt versions, supported address types, signature binding and negative vectors |
| INV 6-9 | Contract inventory | Independent OTS parser, anchor and validated headers replay against Bitcoin Core |
| INV 10 | Contract inventory | SPV differential against local Core; reorg and spentness scope |
| INV 11-12 | Bounded decision-body replay; candidate Lean contract for INV 11 | Kernel check, code refinement, larger views, exact order and completeness tests |
| INV 13-16 | Contract inventory | Independent fan-out and custody DAG proof; resource and output binding |
| INV 17-19 | Contract inventory | Registry pinned key, tree proofs, digest and privacy boundaries |
| INV 20-21 | Contract inventory; synthetic cutoff cases | Policy admission and caller trust/refinement tests |
| INV 22-23 | Contract inventory | Multi-payee and conflicting link model, recipient-script checking, per-view accounting |
| THM 1 | Contract inventory, candidate conditional cutoff/earlier-rival lemmas | Kernel check; crypto/time provenance and root selection refinement |
| THM 2 | Statement qualification and guard replay | Formal safety/liveness decomposition, complete preconditions, code refinement |
| THM 3 | Contract inventory | Induction over verified custody DAG, explicit chain snapshot and root policy |

## Reproduce and continue

From the QproofVM repository root, with Node 22 and Git:
```sh
tmp=$(mktemp -d)
git clone https://github.com/timechainimmortality/q-proof.git "$tmp/upstream"
git -C "$tmp/upstream" checkout --detach a87198d203ce30a7cd6c1361e1fa200554266688
node research/qproof-upstream-audit-01/replay.mjs "$tmp/upstream/core/src/standing.ts"
lean research/qproof-upstream-audit-01/Standing.lean
cd "$tmp/upstream/core"
npm ci --ignore-scripts
npm test
npm run typecheck
npm run model
npm run sim -- 2000 1
```
Use Lean 4.19.0 for the first kernel check. Record commands, versions, all failures, axiom inventory, immutable artifact hashes and CI receipts. Do not run mainnet operations. Extend the independent specification by stages; preserve the upstream wire formats, keep tests and proposed fixes narrowly scoped, and send maintainer-facing changes only after review. The current repo branch is an independent research audit, with no upstream changes or notification.
