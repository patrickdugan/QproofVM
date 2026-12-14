# QPVM-13: locally verified known-arm fork transport

## Status

REFERENCE_MODEL_PASS / REAL_SIGNATURE_PASS / NATIVE_TRANSPORT_PASS. All 112 new checks passed (75 model, 37 actual-signature and Core-backed native). Research starts from the merged `main` commit 1a8600e51e7f414fa20a417c5f658006dc74ecd9. The QPROOF and QPVM tracks remain independent implementations. All keys and native carrier funds in these experiments are public synthetic fixtures; no production signing or settlement.

## Exact conditional proof

QPVM-12's QPF2 gives a portable complete proof relative to a trusted genesis and root identity. It carries both conflicting arms and the complete common rotation prefix. A participant that has already independently verified a history containing one conflicting arm can reuse its local authenticated material. QPK3 transmits only the other arm.

The 70-byte header consists of four-byte magic QPK3, one-byte common-prefix generation, 32-byte locally verified prefix commitment, 32-byte known rotation statement ID and one-byte retirement-evidence mode. The alternative row consists of its 56-byte LMS public key, activation height (4 bytes), window and confirmation depth (one byte each), and the original two 17,088-byte SLH-DSA signatures. Mode 0 encodes voluntary rotation; mode 1 carries the 2,772-byte QPR0 reuse proof; mode 2 reuses the exact verified retirement evidence from the known arm. Canonical encoding requires mode 2 when the reuse proof is identical to the known arm's proof.

The packet is exactly 34,308 bytes in modes 0 and 2, and 37,080 bytes in mode 1, independently of prefix depth. The receiver must possess the actual locally verified history and known arm, not merely their hashes. The commitment binds scope, root public key, initial pin and an ordered domain-separated chain of rotation statement IDs. The prepared history caches defensive copies of validated prefix states, historical LMS public-key and tree-identifier sets, and signed entries. Both the old replay and the cached successor check use the same validation routine. The cache is not an externally supplied checkpoint, is not persisted as an authority, and never adopts a history. An unavailable, invalid or mismatching known arm produces a null decode, not a fork or an absence claim.

Decoding validates the alternative delegation and rotation signatures, evidence, successor window and historical key/identifier uniqueness against the exact verified common prefix. Distinct statement IDs are required. The result reconstructs the original QPVM-11 logical fork proof using the local prefix and known arm, with both arms canonically ordered. If a receiver retained another valid signature encoding for the same statement, the logical signed proof bytes can differ while the statement-level evidence ID agrees. No signature verification is removed from the trust relation.

### Conditional soundness

Assume the existing rotation verifier is sound for the admitted relation, SLH/LMS signature verification is correct, and the domain-separated commitments bind their inputs. Every prepared prefix is accepted by full replay from the locally pinned genesis. The known arm is part of that accepted history. The alternative is accepted by the same successor-validation routine starting at a defensive copy of the prefix state. Therefore both one-step extensions of the common prefix pass the original full fork verifier, and their distinct statement IDs yield an authentic conflict. There is no implication about unseen histories or signatures.

The existing full fork journal independently revalidates the reconstructed proof before latching. Its durable format and guard remain unchanged; no new choice authority, history-adoption policy, or retirement reset is introduced. An observer that does not have the needed cache must obtain the missing signed history or the full QPF2 proof. A conditional packet cannot clear a freeze.

## Cost model

At generation g with the common prefix already authenticated, cached hot decoding verifies two new root signatures. Existing `fork.validate` verifies 6g+1 root signatures because it separately replays the prefix and the two extensions. Preparing a history of g entries verifies 2g+1 root signatures once. The cache retains the actual history and prefix snapshots; set copying and reconstructing the output history remain depth-dependent. Journal import deliberately performs full verification, so the hot decode count is not an end-to-end constant-time claim.

| Generation | QPF2 bytes (one pooled reuse proof) | QPK3 bytes (cached reuse or voluntary) |
|---:|---:|---:|
| 1 | 71,288 | 34,308 |
| 2 | 105,527 | 34,308 |
| 8 | 310,961 | 34,308 |
| 32 | 1,132,697 | 34,308 |
| 128 | 4,419,641 | 34,308 |

The 128-generation comparison is symbolic scaling, not a real 128-generation signing campaign. If the alternate has a distinct reuse proof, QPK3 must also transmit its 2,772 bytes. There is no general compression of SLH signatures or removal of the full-proof fallback. At generation one the two-fragment QPG2 payload occupies 34,456 bytes; the earlier generation-one QPF2 proof used 71,606 fragment payload bytes.

## Reproduce

```sh
node settlement/known-arm-test.cjs
node settlement/known-arm-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

The model exercises all three modes, both known arms, alternate valid signature encodings, missing and wrong cache, canonical framing, tampered fields, invalid evidence, repeated keys/identifiers, overlapping windows, sparse history, defensive copies, generations 2–128, older conflicts after later history, incomplete and reordered fragments, and full journal import. Signature oracles are symbolic in this suite.

The real campaign uses the exact retained QPVM-12 signed fork (Git blob 37c6b6f242196bdba6744602d2700f45c7f302d9), verifies both SLH signatures on the newly supplied arm, builds an actual signed generation-two conflict using public fixture keys, and measures signature verifier invocations. It publishes two authenticated QPK3 fragments on a fresh isolated Core 31.3 instance solely as an evidence transport test. The historical contract parent is not asserted to exist on that chain. The campaign verifies that partial transport or an absent known arm cannot latch, and that a complete verified proof retains the existing durable freeze and retirement across a reorg and reopening. CI verification passed in full.

## Boundaries

No automatic conflict resolution, production state custody, global evidence delivery, native payout authorization or response-dependent penalty is claimed. The scoped lifecycle key option remains a separate future authorization experiment. This conditional format instead reduces the transmitted root-signature count without changing the legacy signed-rotation relation or trusting a new signing authority.

## Regression log

Initial run 49229692635 reproduced the deterministic receipts including all 75 new model checks and passed QPVM-03 through QPVM-11 native campaigns. QPVM-12 exited during temporary-directory teardown with ENOTEMPTY after Core cookie removal; QPVM-13 native step was skipped. The retry tracks the foreground Core child and awaits its actual exit before removing the datadir in the two lifecycle transport harnesses. No cryptographic or protocol check was weakened.

## Verified QPVM-13 results

The fixed source [ee6c10627ab5e641efb2718ba0c89febbfafe5d2](https://github.com/patrickdugan/QproofVM/tree/ee6c10627ab5e641efb2718ba0c89febbfafe5d2) passed the complete [QPVM reference and isolated Core campaign](https://github.com/patrickdugan/QproofVM/actions/runs/49230202129). All earlier native suites through QPVM-12 passed again. The Core version is 310300 (31.3). Actual signed historical generation-one evidence and freshly signed synthetic generation-two evidence were tested.

| Generation | Full QPF2 | Conditional QPK3 | Full verifier SLH calls | Cache construction SLH calls | Hot decode SLH calls |
|---:|---:|---:|---:|---:|---:|
| 1 | 71,288 B | 34,308 B | 7 | 3 | 2 |
| 2 | 105,527 B | 34,308 B | 13 | 5 | 2 |

Both reconstructed evidence IDs matched the original full proof; cache-free decoding and an altered actual SLH signature were rejected. Two fragments (34,456 payload bytes) were mined in reverse order, totaling 34,719 vB. Incomplete transport did not latch a fork, and a complete transport did not supply an absent known arm. A locally verified complete proof latched the existing durable fork journal. After orphaning and reopening, the fork and LMS retirement persisted; no history was adopted. These are actual native carrier tests on a fresh isolated chain, not a spend of the historical contract parent.

The verified 33-file CI artifact 16725355018 has SHA-256 `97519e10a468d9503dbc35c3f99ffc435da7c2aa72822d41d625eaa38b511c3d`. Its ZIP integrity and all PASS receipts were checked. Per-file blob IDs and SHA-256 digests, including the retained initial teardown failure record, are in [qpvm13-ci.json](../receipts/qpvm13-ci.json). Model and native receipts are [qpvm13-model.json](../receipts/qpvm13-model.json) and [qpvm13-core.json](../receipts/qpvm13-core.json). The full-proof fallback remains necessary when the recipient lacks the authenticated local arm.

## Next gate

QPVM-14 should evaluate a separately scoped root-authorized lifecycle key as an explicit authorization change, compared against QPF2 and QPK3. Require root-signed scope, predecessor, generation and choice binding, independent revocation and fork evidence, and preservation of historical key/identifier exclusions. The experiment must not allow a delegated key to reset the original root conflict latch. Native payout authorization under complete ECC compromise remains unresolved.
