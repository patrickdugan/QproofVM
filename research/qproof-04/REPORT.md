# QPROOF-04 | Custody DAG / upstream receipt adapter

Research branch stacked on QPROOF-03. Upstream Q-Proof pinned at 415fe22f85de662fc7afa2a175ae870996ee83dc. Independent client-side architecture. No EspressoVM, committee, bridge, BitVM runtime, live wallet or funds.

## Implemented relation

- Verify upstream Type B v5 roots via the actual upstream receipt, timestamp, confirmation and root-standing routines; require an explicitly pinned local catalog. The candidate set is part of that immutable catalog; it is not a claim of global completeness.
- For every positive output, verify a receiver's genuine Type B receipt against the exact transaction bytes, output index, amount and script. Use it only as a recipient binding (no new root standing and no timestamp requirement). Every input owner signs the identical canonical transition using upstream shadow-key functions and a new QproofVM context. This is a candidate extension, not upstream Type C wire compatibility. Receiver receipts reveal Bitcoin public keys to proof holders; avoid public publication.
- Resolve predecessors recursively, validate inclusion from the selected fixed header snapshot, recompute all amounts and recipient bindings. Reject duplicate inputs and observed confirmed conflicts; require causal order. Missing predecessor, insufficient confirmation or unavailable binding returns unknown. Malformed proofs or missing authorizations fail closed.
- Explicit zero is admitted only by the locally pinned policy catalog or a verified derived zero. Catalog selection is a local trust decision, not a global proof that no receipt exists. A root cannot overlap a custody link in this epoch. Root issuance is outside transfer conservation.
- Signed scope binds policy and pinned catalog; rolling header/proof-store view is distinct. Otherwise a tip extension would require all past owners to re-sign. Scope changes require a new protocol for migration; this experiment deliberately fails closed on them. Each verifier copies its evidence and uses a new instance for a changed chain view. Caches are local. Do not persist results across views without revalidation.

## Verification and limits

The adapter stages beside upstream core in CI. Its header roots come from upstream FakeChain, which generates real transaction Merkle branches and timestamp proofs over synthetic blocks. Neither the fake chain nor the adapter proves full Bitcoin consensus validity, chain selection, proof of work or global non-double-spending. The adapter rejects noncanonical/mismatched transaction bytes and checks observed conflicts among supplied confirmed records. A production chain adapter must authenticate the entire selected chain and transaction validity. A fake header source, even with the mainnet encoding, is expressly test-only. No mainnet connection or actual spend.

The test is designed to exercise real SLH-DSA, secp256k1, v5 receipt binding, OpenTimestamps and Merkle inclusion, split/merge, fee burn, missing data, zero provenance, conflicting roots, omitted signers, wrong recipient, tampered predecessor, reorg and tip extension. The synthetic reorg changes a Merkle root in the chosen test snapshot; it does not simulate Bitcoin fork choice. Fixed bounds: 256 tx records, 256 links, 256 catalog entries, upstream confirmation and receipt bounds, policy depth. No adversarial wire parser, concurrent API, complete work-budget implementation or full formal correspondence. The code uses SHA-256 semantic link IDs and upstream canonical JSON; not a final PQ security parameter choice. No benchmark or compression result claimed. Record CI outcome separately.

## Run

From repo root, clone the exact upstream commit to a disposable directory, npm ci in upstream/core, copy dag.ts as qproofvm-dag.ts and dag.test.ts as qproofvm-dag.test.ts into upstream/core, then run QPROOF_TEST_ALG=SLH-DSA-SHA2-128f node --import tsx --test qproofvm-dag.test.ts. See .github/workflows/qproof-dag.yml. Local environment cannot resolve github.com; CI is the intended integration runner. Tests are pending until the CI job completes.
