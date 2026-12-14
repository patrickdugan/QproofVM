# QPVM-14: scoped lifecycle authorization grants

## Status

REFERENCE_MODEL_PASS (186 checks). Storage and real-signature/native transport are submitted to CI. This is a separate candidate-authorization relation, starting from QPVM-13 at 649acea379b8867639ee5a0401dcda2e448a84cf. It does not change the existing SLH-root-signed rotation or registration verifier. QproofVM remains independent of EspressoVM and auxiliary consensus. All keys and funds used here are public synthetic fixtures on isolated regtest.

## 1. Scope and trust contract

An independently verified QPVM-13 history establishes the exact preceding descriptor, prefix commitment, root public key, initial pin and contract scope. The new root signs a version-one grant under QPVM/LIFECYCLE-GRANT/v1. The grant commits the entire scope, initial pin, verified prefix ID, next generation, preceding descriptor ID, dedicated RFC 8554 LMS public key, bounded publication interval, successor activation bounds, fixed successor window and depth, reason and exact old-key retirement evidence ID (or zero for voluntary rotation). All values are reconstructed against locally verified history, and the exact grant hash must already be locally agreed. This is one authorization mode for one predecessor and one generation, not a general delegated root authority or global grant-discovery mechanism.

The predecessor's settled height F is its activation plus registration window plus depth minus one. The grant's publication interval is (F,E], with 1 <= E-F <= 144. The minimum successor activation is at least E+d-1, where d is the signed depth. The allowed activation range spans at most 144 blocks, and the fixed window and depth are in 1..144. Full prior-history key and tree-identifier exclusions apply to the authority key and candidate successor key. The authority and successor must also have different keys and tree identifiers. These exclusions apply to the locally verified lineage, not to all contracts or all previously issued grants. A dedicated fresh LMS key per grant and correct nonrollback signing state remain setup premises.

The root may fix an independently verifiable old-key reuse proof before issuing the grant; its exact proof ID is signed. For a voluntary grant, the evidence must be null. The candidate's activation and successor public key are chosen after grant authorization. The root does not need to sign each candidate to authorize it under this new relation.

## 2. Candidate, conflict and revocation carriers

QLC4 is a 1,388-byte canonical data carrier: four-byte tag, grant ID (32), successor LMS public key (56), little-endian activation height (4), and one complete RFC 8554 LMS signature (1,292). The signature verifies a domain-separated hash of the grant ID, successor key and activation. Fixed grant fields reconstruct the complete proposed successor descriptor and existing rotation statement, including predecessor, generation and evidence ID. Authenticated malformed/out-of-policy candidate fields are still observations of exposed signing material.

Within one locally pinned grant, two distinct eligible choice IDs constitute a delegated authorization conflict, even when independently signed at different LMS slots. Two distinct authenticated observations using the same slot retire the dedicated lifecycle key conservatively, including different signatures on the same message, a policy-ineligible message or a foreign-grant message verified by the same key. Exact retransmissions are deduplicated. A foreign grant cannot authorize a choice in this session. This does not establish absence of reuse in unobserved data or other signing domains.

QLF4 contains the grant ID and two complete choice observations (without their repeated magic), sorted by observation ID: 2,804 bytes. Retaining each observation's original grant ID permits independently verifiable same-key exposure across grant messages. Both underlying signatures must verify; semantic conflicts and cryptographic slot reuse are distinct failure types. The proof is portable relative to the same verified grant and prior history. The grant itself must be available and authenticated.

The root can independently revoke the exact grant under QPVM/LIFECYCLE-GRANT-REVOKE/v1. QLR4 contains its tag, grant ID and the full original 17,088-byte SLH-DSA signature over the fixed revocation statement, totaling 17,124 bytes. The delegated key cannot revoke or replace a root grant. Root revocation is learned as cryptographic evidence independently of the carrier's block membership. A later reorg cannot erase a retained revocation.

## 3. Local guard and durable evidence

The serialized POSIX archive keeps a canonical set of valid observations until a terminal conflict/reuse status and persists a separately verified root revocation. A nonterminal set contains at most one distinct record per slot, hence at most 32. A 33rd distinct record must expose a reused slot. Once frozen, the archive retains its sufficient proof and ignores additional observations; this is a bounded fail-closed archive, not a complete forensic log. A verified revocation can be added independently. Files are atomically replaced after fsync, and local reopening revalidates observations and revocation. The trust boundary is honest nonrollback storage and serialized local access. No defense against malicious rollback, cloned keys, archive deletion or withheld evidence is established.

The candidate gate rechecks the original root journal and local adopted history, blocks an observed root extension, verifies the previous-key archive matches the exact predecessor and has the appropriate retirement state, and reconstructs a complete local canonical scan from F. It ingests cryptographically valid carriers independently of their eligibility in the publication window. The bounded 128-distinct-carrier scan fails closed on exhaustion. When the entire signed window has the required depth, the exact locally approved eligible choice must have an active-chain publication in (F,E], with the actual parent still unspent, no accepted successor, and activation not passed. The result DELEGATED_CANDIDATE_READY is a typed candidate, not an adopted rotation.

An original LIFECYCLE_FORK blocks this mode and cannot be cleared. A root-signed history extension is also an explicit stop rather than a silent mixed-mode adoption. Neither a delegated signature nor a candidate status can be substituted for the original two root signatures. Existing history append and subsequent registration still need the original complete root-signed successor. Accordingly this stage can reduce candidate/evidence transmission under a separately authorized relation; it makes no claim of end-to-end replacement of the SLH rotation or registration authority. The next integration gate must specify a separate successor-authorization mode and its relationship to root lineage evidence before changing this condition.

With equal verified grant, history and delivered observations, the verifier deterministically identifies eligible choices and conflicts. A participant lacking a conflicting observation or revocation may still approve a candidate. There is no consensus-based revocation or inference of absence from silence. The grant's root signature and any old-key proof are off-chain setup costs, and global dedicated-key uniqueness remains a signer policy.

## 4. Cost and testing

| Carrier | Payload bytes |
|---|---:|
| Scoped delegated choice (QLC4) | 1,388 |
| Two-observation delegated conflict/reuse (QLF4) | 2,804 |
| Independent root revocation (QLR4) | 17,124 |
| Prior full generation-one root fork (QPF2, one pooled reuse proof) | 71,288 |
| Prior known-arm root fork (QPK3, same evidence) | 34,308 |

The first two rows require the independently pinned root grant and old proof. The last two establish original root-level conflicts under a different authority relation. Comparing sizes does not imply equivalence or eliminate the root grant, off-chain evidence, or legacy promotion cost.

The reference model passed 186 symbolic-oracle checks, including 64 subsets of verified observations, malformed/foreign/overlapping grants, key/identifier exclusion, activation bounds, two distinct choices, same-slot reuse, out-of-policy signed exposure, proof/revocation framing and legacy root signature separation. The actual storage suite exercises the previous-key guard, settled publication, withheld and orphaned carrier, stale history, root fork precedence, durable conflict and revocation, wrong approval and corrupt files. The native campaign uses real SLH and LMS, creates a confirmed disposable unspent parent, publishes an approved candidate, and exposes a conflict after the window. It then checks local latches across alternative orphaned branches, separately publishes portable conflict evidence and root revocation, and tests the previous root conflict journal. It compares actual signed QPF2/QPK3 controls, verifies one-time reservation use and counterfactual public-key fixture reuse. No parent is spent and no lifecycle change is adopted.

## Reproduce

```sh
node settlement/lifecycle-grant-test.cjs
node settlement/lifecycle-grant-test.cjs storage
node settlement/lifecycle-grant-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the existing exact upstream bundle and Core 31.3 binary pins. Native payout authorization under complete ECC compromise, response-dependent penalties, production enrollment and protected state custody remain unresolved.
