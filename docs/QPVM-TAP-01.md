# QPVM-TAP-01: single-leaf Q-Proof standing adjunct

Status: REFERENCE_PASS (188 checks). Native Core, real SLH-DSA authorization, WHIR and Flock integration are untested. This is an independent experimental wire format, not an upstream Q-Proof feature or a production wallet. All fixtures use public data. No real funds, EspressoVM, registry, extra consensus or external runtime.

## Construction

Keep a pre-existing nonempty BIP341 dispute tree T (with maximum depth 127), its internal x-only public key P, and every original script byte. Before funding or signing the transaction graph, compute the following 194-byte setup manifest, with each ID represented by exactly 32 bytes:

    version=1 || network_id || contract_nonce || backend_id ||
    internal_key || base_tree_root || shadow_authority_id || policy_id

Backend byte 1 denotes WHIR and 2 denotes Flock. They are labels in the fixtures, not claims of verified backend execution. For integration, define network ID as the canonical genesis hash bytes and define domain-separated authority and policy IDs over exact canonical encodings, including key algorithms, role assignments, verifier/build versions and the enrollment acceptance policy. The reference uses synthetic IDs and does not verify those encodings or signatures.

Set C = taggedHash("QPVM/TAP/manifest/v1", manifest).
The extra tapscript is exactly OP_RETURN PUSH32 C (34 bytes, leaf version c0). Use TapBranch(TapLeaf(script), root(T)) as the new root. Derive the P2TR output normally. The original leaves have the same scripts; each old control path gains the adjunct leaf hash as its final sibling. Control block parity must be recomputed. The adjunct itself has a depth-one, 65-byte control block.

This leaf is intentionally unspendable. Its inclusion proof is delivered off-chain to a standing verifier, including while the output is unspent. It supplies a commitment, not a PQ signature check, an executable payout path or a way to publish a witness in a valid spending transaction. A verifier must independently authenticate the funding output and its canonical chain view. A valid inclusion proof alone says nothing about the legitimacy of the manifest or shadow key.

## Two-stage authorization without circular commitments

1. Setup: independently authenticate upstream enrollment of the shadow authority (or a separately defined contract enrollment), the parties' role assignments and the exact pre-funding manifest. Pin the internal key and base tree root. Agree on the canonical policy and publish or retain independently timestamped pre-compromise evidence of the manifest digest and authority. The adjunct uses an independent domain; it is not a claim of upstream receipt-wire compatibility. Do not infer pre-compromise authority merely from the Bitcoin timestamp or assume that the ECC-based Taproot opening is independently PQ-binding without a security analysis.
2. Funding and graph: once the adjunct output key is known, construct funding and the actual dispute transaction graph, regenerate applicable transaction IDs, prevouts, sighashes and presignatures, then have the authorized PQ key(s) sign a separate funded-contract statement binding the setup manifest ID, network, exact funding outpoint, amount, output script, and canonical graph/policy IDs. Verify the actual transaction and settled chain view. No final funding txid, self-referential graph digest, or signature over the completed output belongs inside the setup leaf. If pre-funding graph policy is committed, use a precisely specified acyclic template or normalized placeholder. An independently timestamped commitment may require additional publication if no suitable existing evidence is available.

The standing verifier must authenticate subsequent transition intent, proof instance, accepted settlement destination and required role signatures against this pin; recheck canonical inclusion and applicable lifecycle policy. Missing evidence yields unresolved standing. An unauthorized confirmed spend may consume the contract seal without producing a recognized successor. Any subsequent economic recovery requires independent cooperation. There is no automatic legal, exchange, miner or soft-fork remedy.

## Exact incremental size

| Quantity | Top-level adjunct |
|---|---:|
| Added serialized funding script bytes | 0 |
| Added funding outputs required for the leaf itself | 0 |
| Hidden leaf script | 34 B |
| Adjunct inclusion control block | 65 B |
| Off-chain manifest | 194 B |
| Existing script-path control block | +32 B |
| Existing script-path input weight | +32 WU (normally +8 vB) |
| Old control-path depth 6 | +34 WU (+8 or 9 vB depending on rounding) |
| Key-path witness size change, same encoding | 0 |

At old depth 6, control size grows 225 to 257 bytes and CompactSize gains two bytes. Depth 128 cannot be extended by this graft. Weight deltas assume unchanged other witness elements and transaction structure; they exclude off-chain PQ signatures, any independent timestamp publication, changed transaction graph costs and backend-specific witness changes. The adjunct disclosure script + control block occupies 99 raw bytes, excluding framing and manifest. The original output script stays 34 bytes in length but its contents change. Existing funded outputs cannot be retrofitted in place. All affected presignatures must be regenerated. A placement optimized for particular high-frequency paths is a later experiment.

## Evidence and reproduction

Run from repository root with Python 3.13.5 (standard library only):

    python research/qpvm-tap-01/tap_adjunct.py > /tmp/tap-receipt.json
    cmp /tmp/tap-receipt.json research/qpvm-tap-01/receipt.json

The public-data arithmetic reference checks an official BIP341 vector (scriptPubKey[5] of bitcoin/bips bip-0341/wallet-test-vectors.json, blob 11261b00ba24afb90b62109505d9ca5ddd773b3b), the exact graft and mutated manifests/control blocks, preservation of each original leaf for both backend labels, invalid old controls and every admitted depth cost. It is variable-time and must never be used for secret-key arithmetic.

| Check family | Passed |
|---|---:|
| Official BIP341 vector | 6 |
| Adjunct construction | 6 |
| Existing paths | 12 |
| Negative controls | 35 |
| Depth and cost | 129 |
| Total | 188 |

Source SHA-256: 7210af6f4bb95c70a8a1c01e381da9fdbb9f273d0d94cbb97c4b34b657e1e3e2.
Receipt SHA-256: b3b9c20681b643347004343188fb1395372f3c804a88ce663c0fb2cc1c832339.

No Core binaries were available in the local execution environment. This is inclusion and serialization arithmetic, not a consensus spend test. The BIP vector scripts are public test fixtures, not BitVM3 circuits. No actual Qsig, funded graph, backend proof, signature or standing replay was exercised. This branch starts at merged main 1a8600e51e7f414fa20a417c5f658006dc74ecd9, through QPVM-12, and is separate from the later QPVM-15 draft.

## QPVM-TAP-02 acceptance gates

* Native isolated regtest: fund the synthetic adjunct output and exercise unchanged original script-path predicates; reject attempts to use the OP_RETURN adjunct as a spend. Test key-path compatibility under classical authorization with synthetic fixtures. Measure exact per-transaction weight.
* Real standing: bind a verified upstream enrolled SLH-DSA key and verify an actual separately signed funded-contract statement. Reject wrong key, scope, network, graph, outpoint, amount, authorization or policy. Use the existing QPVM lifecycle modes only after explicit integration review. Check pre-compromise evidence ordering, reorgs and data withholding.
* Proof integration: use separately pinned WHIR and Flock fixture verifiers through an optional backend interface; compare exact original and adjunct script trees, honest proof acceptance and invalid proof rejection, with no mandatory external runtime. Benchmark the complete graph, not a synthetic label.
* Keep consensus validity, standing, computation validity, liveness and payout enforcement as independent statuses. Under complete ECC failure the exposed Taproot output key remains a consensus authorization path; standing evidence does not enforce payout safety or prevent loss. No mainnet funds.

Sources: BIP341 and BIP342 (bitcoin/bips); upstream Q-Proof README at 415fe22f85de662fc7afa2a175ae870996ee83dc; QproofVM docs/ARCHITECTURE.md, docs/PROTOCOL.md, docs/QPVM-12.md. The existing conditional output-binding obstruction remains unchanged.
