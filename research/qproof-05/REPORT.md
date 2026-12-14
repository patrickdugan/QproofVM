# QPROOF-05 | Portable projected custody proofs

Base ccb4892036f1e17e34a7ccab9ac2107e5ef5a49e. Independent QproofVM; no funds or production keys. Pinned upstream Q-Proof 415fe22f85de662fc7afa2a175ae870996ee83dc.

## Candidate v1

The previous v0 remains unchanged. The signed scope now commits to stable policy semantics, network, cutoff, confirmation requirements, header trust and named allocation/root rules. It excludes the local catalog, selected tip and resource bounds. The immutable local view separately commits to all of those, including the independently chosen zero-authority set. A recipient verifies every relevant root and link again; moving to a new view is not automatic cache reuse.

Positive root proof IDs commit to exact v5 signed receipt bytes (claim and both signatures) rather than the timestamp attachment or catalog. The verifier still checks the real upstream receipt, timestamp, cutoff, relevant competing receipts, and inclusion before assigning standing. Receiver receipt IDs similarly bind the exact signed v5 receipt. Links commit to the derived joint manifest; output proof IDs also bind the output index. Signatures have a distinct v1 context. No backward-compatibility claim for old signed v0 links. No upstream Type C wire compatibility.

Zero is an explicit scoped local policy decision. A v1 zero statement includes its domain, semantic scope, outpoint, value, reason and authority public key, and is signed with SLH-DSA in the zero domain in the test. The verifier checks a locally trusted key ID, exact statement, signature and transaction. The root must also be selected by the locally pinned catalog. This attestation certifies a policy decision only, never globally proves that an authentic positive receipt does not exist. A different valid zero statement or authority changes the proof ID. Unresolved remains unknown. Local zero authorities are optional verifier trust inputs, not a mandatory network service.

New domain-separated identities use SHA-384 (96 hex characters). For an ideal 384-bit hash the generic quantum collision query exponent is 128; this is a design margin, not a complete post-quantum proof. Bitcoin txids, chain work and upstream timestamp paths still use their original hash primitives and assumptions. The upstream v5 dual fingerprint remains part of its protocol.

## Projection property

For a finite acyclic set of transitions, fix the semantic policy, the confirmed transaction facts and relevant conflict facts, recipient bindings, and authenticated boundary resolutions. If two views agree on these facts and have adequate resources, each successful root has the same semantic ID, and the ordered inputs to each deterministic manifest agree by topological induction. The same manifests and output IDs result. Unknown at a required boundary cannot be silently assigned a zero. Proofs in Lean/Projection.lean model deterministic replay over a topological transcript with optional root and earlier-step reads, including omission propagation and irrelevance of unused root entries. The abstraction assumes the shared facts and transition function; it is not a proof that an arbitrary serialized DAG is authentic or that the TypeScript implementation refines Lean.

The extractor traverses the real parsed input outpoints of every locally verified ancestor, preserves all relevant candidate records, includes whole jointly signed manifests and deduplicates transactions/links. It refuses an unresolved target. This is a proof transport helper, not a certificate of completeness. The receiver has an independently pinned relevant catalog and chain snapshot. It may need extra local conflict evidence not included in a peer bundle. The test deliberately demonstrates the failure of projection if a fake-chain conflicting spend is omitted, so a production consensus/chain adapter and relevant conflict agreement are necessary.

## Test plan

CI runs the pinned upstream 52-test suite, strict TypeScript and real upstream SLH-DSA DAG integration. Tests preserve QPROOF-04 split/merge, fee burn, missing data, omitted signers, reorg, extension and cache checks; add independently pinned catalogs, unrelated confirmed root/link, scope invariance under resource changes, losing candidate and timestamp-hint stability, exact sparse closure, explicit signed zeros, untrusted authority, altered signed reason, different valid zero fact, missing projected record, semantic scope change and the omitted-conflict negative control. Measurements report canonical JSON payload bytes for one full and one sparse bundle in the same synthetic experiment, excluding headers and any independent catalog acquisition; this is deduplication/pruning only. No succinct proof, proof-of-work, real Bitcoin consensus, regtest, or production wire decoding claimed. Test results pending.

## Reproduction

Use .github/workflows/qproof-projection.yml: stage dag.ts as upstream/core/qproofvm-projection.ts and dag.test.ts as upstream/core/qproofvm-projection.test.ts after installing the pinned upstream core and cloud lockfiles. QPROOF_TEST_ALG=SLH-DSA-SHA2-128f node --import tsx --test qproofvm-projection.test.ts. Compile Lean/Projection.lean with Lean 4.19.0. Report real CI status separately.
