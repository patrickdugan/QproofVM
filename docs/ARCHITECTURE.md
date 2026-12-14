# QproofVM | Architecture v0

Independent research into client-side post-quantum Bitcoin standing, inspired by David Chaum's Q-Proof (upstream commit 415fe22f85de662fc7afa2a175ae870996ee83dc).

## Boundary

QproofVM is a local proof-replay engine for Bitcoin ownership evidence. It follows Bitcoin's confirmed transaction graph and applies a verifier-selected policy to signed evidence. Bitcoin alone settles spend validity. This repository has its own code, wire formats, trust contract, tests and research branches. EspressoVM, BitVM dispute games, replicated execution, BFT committees, bridges, collateral and settlement contracts are outside the core architecture. No token, separate consensus chain, or soft fork is assumed.

## Components

* Chain adapter: validate Bitcoin transaction bytes, inclusion, best-work headers and reorgs. Feed a locally pinned chain view to the engine. The prototype accepts only abstract validated snapshots; implement this adapter separately.
* Enrollment: import and verify upstream Q-Proof Type B receipts, with explicit pre-compromise evidence and verifier cutoff. Treat conflicting receipts and missing records as a policy issue. Never infer true compromise time from the timestamp alone.
* Standing VM: consume authenticated input proofs, apply a deterministic transaction-wide allocation, bind recipients to scripts, verify shadow-key authorizations and emit output standing. One state transition per transaction and policy view; every required signer authorizes the same manifest. A proof graph travels between wallets. The VM can report unknown when inputs or evidence cannot be resolved. It does not create spend authority.
* Proof store: content-addressed client-side DAG, encrypted local receipts and selective delivery. Optional independent mirrors may assist availability; they cannot certify that a missing receipt never existed.
* Optional proof compression: research standalone hash-based PQ-sound recursive proofs or locally verified checkpoint certificates. Prove the exact transition relation and the trust assumptions for any checkpoint first. A timestamp on a digest proves existence, not correctness or availability. A compressed certificate must bind the policy, input roots and Bitcoin chain view. No mandatory external validator service.

## Candidate transaction-wide semantics

For an independently validated transaction T, let v_j be output amounts and let s_i be resolved standing on each input. Sum S = sum_i s_i. Allocate y_j = min(v_j,max(0,S-sum_{k<j}v_k)). Then sum_j y_j = min(S,sum_j v_j). The remaining standing is burned as fees, bounded by the fee if standing inputs do not exceed input value. Each output is bounded by its Bitcoin value. Unknown inputs are unresolved, never silently treated as zero. An explicitly resolved zero is different from missing evidence. Conservation is per verified policy view, not a guarantee across inconsistent root evidence.

The transition manifest binds network, policy epoch, confirmed txid, ordered inputs, exact prior proof identifiers, ordered output amounts and recipient shadow-key identifiers, fee and standing burned. Every distinct positive-standing input owner must authorize the same manifest; recipient binding must be checked against the actual output script. Signatures are off-chain. The synthetic implementation uses fixture tokens solely to exercise this relation. It is a candidate v0 extension; upstream Type C compatibility and coordinated multi-sender signing need separate specification and tests.

## Trust and failure modes

The QPROOF-01 theorem gives the exact conditional root acceptance criterion under known anchor ordering and evidence availability. For an output registered before compromise, a sufficiently early cutoff or the authentic earlier receipt blocks late competing standing. A verifier cutoff cannot reconstruct private historical key provenance. In the worst case the feasible shared cutoff interval may be empty. A full proof or certificate cannot repair this historical information gap. Reorgs invalidate affected evidence; any cached results need to be rechecked against the selected chain. Equivocation, replay, proof deletion, wallet rollback, policy disagreement, proof sizes and input resolution are first-class research obligations.

## Milestones

QPROOF-01: imported immutable research evidence, independently replayed in this repository. Historical checkpoint proposal is superseded by the independent architecture defined here.
QPROOF-02: synthetic allocation and authorization kernel; next implement actual upstream receipt adapter and synthetic/regtest fixtures, joint-manifest signing, malicious omission and conflicting views, fee/change and reorg tests.
QPROOF-03: formalize transition invariants and security interface (Lean or Tamarin), independent audit of upstream/candidate correspondence.
QPROOF-04: compare explicit DAGs with optional post-quantum proof compression, including bandwidth and latency. No funded mainnet work until independent review and authorization.

## Status

Research prototype only. No real Bitcoin keys, spending, cryptographic validation or production wire-format claims in QPROOF-02. Upstream has its own implementations and test results. The inherited MIT software license is separate from the upstream Q-Proof patent pledge; review pledge scope before production deployment.
