# QPVM-14: scoped lifecycle authorization grants

## Status

REFERENCE_MODEL_PASS / STORAGE_PASS / NATIVE_GRANT_EVIDENCE_PASS. All 261 new checks and the complete earlier QPVM suite passed. This is a separate candidate-authorization relation, starting from QPVM-13 at 649acea379b8867639ee5a0401dcda2e448a84cf. It does not change the existing SLH-root-signed rotation or registration verifier. QproofVM remains independent of EspressoVM and auxiliary consensus. All keys and funds used here are public synthetic fixtures on isolated regtest.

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

## 5. Verified results

[Full CI run 49234200365](https://github.com/patrickdugan/QproofVM/actions/runs/49234200365) passed at tested source 7316dc59eabd77846bd92fe7a1955d9a2cce7f6f. Every earlier native campaign QPVM-03 through QPVM-13 passed again.

| New gate | Checks |
|---|---:|
| Scoped authorization model | 186 |
| POSIX archive and candidate guard | 23 |
| Real SLH/LMS and native Core 31.3 | 52 |
| Total | 261 |

A genuine SLH-DSA grant pinned one generation and exact old-key retirement proof. Its canonical descriptor occupied 931 bytes and the raw root signature 17,088 bytes; the separate old-key proof was 2,772 bytes. The hot verification of one eligible choice under the already authenticated grant used zero new root signature checks and five LMS verification calls (one delegated choice check plus the old-key proof rechecks). This is not the entire local guard cost or a new root-independent adoption protocol.

| Native carrier | Payload | Mined size |
|---|---:|---:|
| Approved choice | 1,388 B | 1,524 vB |
| Conflicting choice, outside window | 1,388 B | 1,525 vB |
| Portable delegated conflict proof | 2,804 B | 2,941 vB |
| Root revocation | 17,124 B | 17,261 vB |

The native grant's publication window began after height 111 and ended at 113, depth two. The approved candidate appeared at height 112 and became ready at 114. The separate competing choice at 115 (outside the publication window) caused DELEGATED_CHOICE_CONFLICT. Orphaning that block and reopening the archive did not clear the conflict. An independent client missing the observation still accepted the available candidate, then froze upon receipt of the mined portable proof on a replacement branch. A separate root-revocation carrier likewise blocked an initially clean observer, and retained revocation survived orphaning. Actual counterfactual same-slot signatures, including ineligible and foreign-grant records, demonstrated retirement. The original root journal independently blocked this mode after observing a root-signed extension and then a full root-level fork. The original parent remained unspent and the adopted generation remained zero.

The comparison against actual fully root-signed alternatives retained the 71,288-byte QPF2 and 34,308-byte QPK3 measurements. The 2,804-byte delegated proof is 96.07% smaller than the full QPF2 size, conditional on the pre-established grant, prior evidence and distinct candidate-authorization relation. It is not a lossless compression of a root-level fork proof. No legacy signature or native-spend requirement was removed. The proof of old-key reuse and root grant are available off-chain in the synthetic receipt.

The downloaded 36-file artifact 16725349225 matched SHA-256 `2fd05bbdce4fa1033c64b7d6788b716fa79fd77cd1f2aa3fbd34bf64c9467239` (359,674 bytes). ZIP integrity and all PASS statuses were independently checked. Per-file SHA-256 and Git blob IDs are in [qpvm14-ci.json](../receipts/qpvm14-ci.json), with [model](../receipts/qpvm14-model.json), [storage](../receipts/qpvm14-storage.json) and [native](../receipts/qpvm14-core.json) receipts. Previous source and historical receipts are preserved.

## Next gate

QPVM-15 should specify and test a distinct successor-authorization mode under a pinned grant, so that a verified delegated choice can authorize the new registration key without fabricating a legacy root-signed delegation. Require explicit adoption approval, verified canonical parent state, the original root fork latch, monotone retained grant conflicts/revocations and historical key exclusions. Demonstrate that cross-mode and grant-scope conflicts halt safely. Preserve legacy root-signed registration and compare complete setup, adoption and dispute costs. Native payout authorization remains a separate unresolved gate.
