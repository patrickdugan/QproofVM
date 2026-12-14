# QPVM-07: canonical plan pins and compact publication

## Status

REFERENCE_PASS / NATIVE_REGISTRATION_PASS / COMPACT_AUDIT_PASS. The complete workflow passed on hash-pinned Bitcoin Core 31.3. Independent QproofVM, contract-local Bitcoin ordering, no auxiliary registry, federation or EspressoVM. All native tests are disposable isolated regtest with deliberately public fixture keys.

## 1. Canonical plan pin

An epoch needs one plan certificate selected before its transition anchor. QPVM-04 through 06 depended on a locally supplied pin; the new policy derives it from canonical Bitcoin publication order.

The authenticated local scope comprises version, manifest hash, network, chain ID, epoch, parent outpoint and operator role. The client must independently establish the manifest, standing, prior state, activation height, registration window and confirmation depth. Those local policy inputs are not consensus facts or newly signed by this carrier; clients must agree on them independently. In the experiment activation is the settled funding tip. The registration window is fixed and a transition is accepted by the harness only after that complete window settles.

Publish a full existing SLH-DSA plan certificate and its original signature in a QPP7 zero-valued OP_RETURN output. This carrier has 205 bytes of framing/certificate data plus the actual 17,088-byte signature, totaling 17,293 payload bytes. Its canonical binary format is a four-byte tag, one-byte network selector (signet=1/testnet4=2), six 32-byte hashes (manifest, chain, parent transaction, plan, funding transaction, mapping), little-endian epoch and parent vout, and the raw signature. Version 1 and role operator are implicit. It reconstructs the exact existing signed certificate and base64url signature; no new signature primitive. The full plan/mapping remains off-chain and must be checked against canonical funding.

Select against a complete canonical scan beginning at activation height. Eligible records occur strictly after activation and at or before activation+window. The complete interval must be settled at the chosen depth. For the authenticated scope, ignore invalid signatures and deduplicate exact certificate/signature records. Select the first valid certificate in block-height, transaction-index, output-index order; later distinct authenticated pins are reported but do not change the selection. A cap of 128 distinct in-scope signature candidates fails closed on exhaustion. The selected pin is the existing domain-separated plan-certificate hash. The selected certificate and exact signature must match supplied material, and checkedPlan verifies the actual plan and funding mapping.

A missing earlier plan yields PINNED_DATA_REQUIRED, an invalid or spent mapping PINNED_PLAN_REJECTED. A later usable plan cannot silently replace the first authenticated candidate. This deliberately allows operator-caused unavailability/denial of service and does not establish a liveness guarantee. A reorg can revoke settlement and change the first pin; selection must be recomputed, never persisted as an irreversible fact. This is a client convention, not a new Bitcoin consensus rule. The reference suite uses a mock signature oracle, and the native campaign separately exercises real upstream SLH-DSA.

## 2. Compact binary request/response carrier

The QPA7 carrier encodes 1..32 records per canonical minimal data push. It preserves the existing QPVM-06 logical record and request hash exactly. Each record has a 32-byte session, one-byte sequence, one-byte type, then fixed-width coordinates or response data. A response carries the exact 32-byte request hash. Split responses carry two raw hashes; checked state-opening responses carry index, state, branch count, branch hashes and three raw 32-byte preimages. Digit encodings are reconstructed uniquely from the byte and its checksum; mismatched or noncanonical input digits are rejected. Branch depth is limited to 8. Strict decoding and re-encoding reject truncation, trailing bytes, unknown codes and nonminimal pushes.

The expansion adapter recovers ordinary QPVM-06 records at the original block/transaction/output coordinates in deterministic in-batch order. The existing clock is then replayed unchanged. Legacy JSON records remain readable. A same-block response cannot satisfy a strictly later-block request, even if both records share one batch. Batching independent sessions can amortize transaction overhead; it does not reduce dependent rounds or relax deadlines.

Reference results:
- 7,924 codec/clock parity assertions, including all 2,304 byte/depth cases, 2,048 split coordinate cases, 660 timing cases, max batch and malformed controls.
- 299 registration assertions (288 timing grid cases), including duplicate deduplication, wrong scope, missing first plan and no fallback. Mock signature oracle only in this reference model.

## 3. Native campaign

The native harness funds two actual compact seven-step plans and one separate seal. It signs competing plan certificates with the real upstream synthetic Q-Proof identity and publishes both, an invalid-context certificate and a duplicate. The first settled registration binds actual plan A; after invalidation and a replacement canonical branch, plan B is selected for the same scope. The signed transition anchor then follows the settled window. The root audit is published through QPA7, including a same-block response preplay negative control. Replay of complete canonical block data must reconstruct the exact native fraud witness for the selected plan. The harness also measures actual Core transaction vsize for eight independent wire namespaces in one batch versus separate counterfactual publications using the same fee input. Those are wire namespaces, not eight authenticated live contracts.

All publication data and fee inputs are synthetic. Upstream identity remains a synthetic signet enrollment associated with an isolated regtest execution chain ID under the established test-only namespace. Native payout binding and response-dependent penalties remain unresolved. A successful arithmetic witness is still output-independent. Pin availability, funding costs and local execution remain separate from compact transmission.

## Reproduction

```sh
node settlement/compact-wire.cjs
node settlement/plan-pin.cjs
node settlement/pin-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the already pinned Core 31.3 binary and exact upstream fixture. Reference and native receipts and independently checked artifact provenance are committed.

## 4. Verified results

[Actions run 49212804459](https://github.com/patrickdugan/QproofVM/actions/runs/49212804459) passed at tested commit 94e1a78da1c1424bf98fe59234f44cca3abb343f. The previous deterministic suites and all four prior Core regtest campaigns also passed again.

| New gate | Checks |
|---|---:|
| Compact carrier and clock parity | 7,924 |
| Canonical registration policy | 299 |
| Native signed registration, reorg and compact audit | 129 |
| Total | 8,352 |

The native test used two independently funded seven-step plans (15 dispute outputs per plan) sharing one separately funded seal and authenticated epoch scope. The registration activation height was 127; the window ended at 130 and depth was two. A wrong-context signature was ignored. On the first branch the valid certificate for plan A appeared at height 129; the other plan and an exact duplicate appeared later. The first valid settled pin bound actual funding, and missing plan A data did not permit falling through to plan B. Invalidating the first branch revoked the settled result. The replacement branch put plan B first at height 129 and the recomputed pin changed; the same actual funding transaction contained both sets of outputs. The signed transition anchor was mined at height 132, after the replacement window settled.

Each full signed certificate occupied 17,293 payload bytes; the observed registration transaction was 17,430 vB. This is a substantial per-registration cost. It was accepted under the tested Core 31.3 regtest policy, not a claim of compatibility with older or differently configured relay policies. The 128-candidate budget is a fail-closed bound, not a spam-resistance proof.

The compact root audit requested states 0 and 7, three subtree splits, then states 2 and 3. The trace reconverged, with first wrong transition at step 2. It rejected a same-block preplayed response even though the record was well-formed, reconstructed the seven-round transcript and selected the exact funded predicate of plan B. Later audit publication did not change the registered pin. Core mined the native fraud witness (993 vB in this one-payout-output fixture), and the subsequent local funding check rejected reusing the spent plan. The two alternative disposable payout scripts were both accepted before mining, preserving the previously established output-binding obstruction.

| Publication experiment | Baseline | Compact |
|---|---:|---:|
| Identical logical audit records, including duplicate and preplay controls: payload bytes | 5,812 (separate legacy JSON payloads) | 2,048 |
| Eight independent namespace requests: payload bytes | 320 (separate binary payloads) | 285 (batch) |
| Eight independent namespace requests: candidate transaction vsize | 1,384 (sum of separate counterfactual candidates) | 422 (one mined batch) |

The first comparison is a 64.76% reduction in actual encoded payload bytes; the compact fourteen-transaction audit occupied 3,779 vB. The eight-record batching comparison reduces transaction vsize by 69.51%. Each independent candidate in that comparison uses the same confirmed fee input; their summed size is a cost baseline, not eight simultaneously spendable transactions. The batch contains eight distinct synthetic namespaces, not eight funded live contracts. Dependent rounds retain their strict later-block deadline semantics.

### Artifact verification

The downloaded sixteen-file artifact (26,119 bytes) matched SHA-256 89e67e3cf536f4769723a938034c927760aa3d9ba09e2954b45b9f716960ecec. Each of eleven deterministic receipt Git blobs matched the tested commit; all five native receipt blobs matched independently reconstructed successful CI log JSON. The exact archive/file hashes are in receipts/qpvm07-ci.json.

## Next gate

The immediate optimization target is the 17-kB registration signature, with an explicit availability and anti-equivocation contract. Compare fully published certificates with hash-only registrations plus separately authenticated evidence and quantify the fail-closed withholding behavior. Keep plan selection, local chain observation and the native payout gate separate. Neither the compact carrier nor the canonical registration convention supplies an output covenant or response-dependent penalty. No production collateral safety under total ECC compromise has been demonstrated.
