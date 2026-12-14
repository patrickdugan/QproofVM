# QPVM-12: compact signed lineage evidence and approved recovery publication

## Status

REFERENCE_MODEL_PASS; combined native campaign submitted to CI. QproofVM remains contract-local, independent of EspressoVM, with no shared registry or auxiliary consensus. All keys and funds in the test fixtures are public synthetic data on isolated regtest.

QPVM-11 demonstrated a durable local conflict latch using complete signed rotation histories. Its generation-one fork proof was 104,371 bytes of canonical JSON. This stage retains the exact signed semantics while eliminating textual signature expansion, repeated scope and repeated retirement proofs. It also provides an optional on-chain publication receipt for an exact recovery choice agreed before activation.

## 1. Compact binary fork proof

The QPF2 binary representation is relative to the locally authenticated root SLH-DSA public key, scope, initial delegation and initial pin. These are external trust inputs, not accepted from a peer proof. The header consists of four-byte magic, 32-byte initial pin, one-byte common-prefix count and one-byte evidence-pool count. Common-prefix length is at most 127. Each distinct retirement proof in the pool occupies 2,772 bytes in the existing QPR0 encoding; pool entries are sorted by their domain-separated proof IDs. Each subsequent rotation entry occupies 34,239 bytes:

- 56-byte RFC 8554 successor LMS public key.
- Four-byte activation height, one-byte registration window, one-byte confirmation depth.
- One-byte reference to a pooled retirement proof, or 255 for a voluntary rotation.
- Two original 17,088-byte raw SLH-DSA signatures, one for the delegation and one for the rotation statement.

The decoder reconstructs the original scope, descriptors, generation, predecessor/successor IDs, reason and evidence ID. It restores the exact base64url signature bytes, invokes the existing full fork verifier, and re-encodes to check canonicality. Both final conflicting steps must extend the same validated prefix. The full original signed proof is reconstructed; no signature is replaced by an unauthenticated hash. An unused or reordered evidence pool is rejected by exact re-encoding.

For generation g (common-prefix length g-1) and e distinct pooled reuse proofs, the encoding size is

    B(g,e) = 38 + 34239 (g+1) + 2772 e.

The original root-signed signatures dominate size. The maximum admitted proof at generation 128, with 129 distinct reuse proofs, is 4,774,457 bytes. This is an explicit protocol/resource bound, not a claim that all such histories are achievable or economically publishable. The raw proof is an off-chain binary object; the generation-one shared-proof case is 71,288 bytes, so it does not fit our single-push PUSHDATA2 carrier.

## 2. Authenticated fragmentation

QPG2 carries chunks of at most 24,000 bytes. A domain-separated, length-bound Merkle tree commits indexed data chunks and indexed canonical padding. Each fragment carries a four-byte tag, 32-byte transport root, total length, two-byte index, exact-depth Merkle branch and chunk bytes. The count is derived from total length. The decoder verifies bounds, path and exact encoding. The assembler accepts up to 512 candidate scripts, discards invalid paths, deduplicates identical valid chunks and reconstructs only when every index is present. Recomputing the canonical root checks padding and framing. The fragment root is an untrusted content address: it authenticates consistency of transport relative to the expected root and does not authenticate a root identity, valid lifecycle choice or fork. Full QPF2 decoding and signed verification remain necessary before the journal can latch a conflict.

The three-fragment generation-one shared-proof representation occupies 71,606 total payload bytes, including 318 bytes of transport overhead. The design does not guarantee availability. Missing fragments yield INCOMPLETE, never proof of absence or a fork. Malicious or invalid fragments cannot establish a conflict. An entirely different, consistently hashed but cryptographically invalid proof is rejected after assembly. A verified and durably imported proof remains effective after a carrier is orphaned, under the existing nonrollback storage and serialized local-operation assumptions. Clients must independently obtain the expected transport root and sufficient fragments; no automatic global fragment discovery or gossip is implemented.

## 3. Publication of a pre-agreed exact recovery choice

QPC2 is a 36-byte data carrier (tag and existing rotation statement ID). The actual signed successor descriptor, original rotation signature and any required retirement evidence are already independently validated and locally agreed before publication. The carrier is a bearer relay receipt. It cannot authenticate a new arbitrary choice or resolve two incompatible root-signed choices.

Let F be the preceding delegation's activation height plus its registration window plus its depth minus one, and let A,d be successor activation height and depth. For this publication mode, an eligible marker must occur at height h satisfying

    F < h <= A-d+1,

and be settled at observation depth d before or at A. This requires A-d+1>F. The complete local canonical scan from F determines publication of the exact agreed statement ID. An unrelated marker is ignored; no fallback to an unapproved choice. The gate refuses append once activation has passed. The local approval and signed choice are prerequisites; this policy is an additional local convention and does not turn root-signed alternatives into a Bitcoin consensus fork-choice rule.

The append adapter recomputes this publication result against the same local tip, then calls the existing fork guard and local history append. It retains the checks for unspent parent, no accepted successor, retirement evidence, fresh key, rotation context and agreement. It cannot clear a previously verified fork or retired key. A chain reorg can change publication eligibility before append; local signed history and retained evidence remain independently durable.

## 4. Reference and native campaigns

The reference model passed 136 checks: 45 exact proof/encoding checks, 39 fragment/availability checks, and 52 publication-policy checks (including a 42-case height/tip grid). It tests mixed voluntary/reuse rotations, shared versus distinct evidence pools, a nonempty common prefix, invalid signatures, wrong trust pins, malformed indices, all subsets and permutations of three fragments, duplicates, invalid paths, boundary lengths, a fully hashed invalid proof, no feasible publication window, wrong/absent/stale approval, and delegation to an existing frozen append guard. Signature oracles are symbolic for the model. The native campaign uses real LMS and SLH-DSA.

The new native harness extends the already verified QPVM-11 campaign with actual pre-agreed signed recovery marker publication, an alternative regtest branch containing only an unrelated marker, and the replacement branch containing the valid marker. The fresh-key recovery must use the publication-gated append path before the normal registration and compact audit. After mining the native fraud witness, the synthetic root signs a conflicting rotation as before. The harness independently verifies both the new compact proof and the historical committed QPVM-11 public proof. It mines the new proof fragments in non-index order and checks that a fresh observer can only latch the complete valid proof. Invalidation removes a required fragment from the active chain, while the observer's retained conflict persists through reopening. The native receipt preserves the complete signed synthetic evidence.

All earlier limitations remain. Enrollment is synthetic signet-format evidence associated with isolated regtest. The publication marker requires prior local agreement and available signed material; fragments require delivery and a trusted local context. No global revocation, automatic fork resolution, consensus-enforced payout authorization or response-dependent penalty is claimed.

## Reproduction

```sh
node settlement/lifecycle-wire-test.cjs
node settlement/lifecycle-wire-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the previously pinned upstream fixture and hash-pinned Core 31.3 binary. Native verification requires successful CI.
