# QPVM-07: canonical plan pins and compact publication

## Status

REFERENCE_PASS (wire and registration models); combined native campaign submitted to CI. Independent QproofVM, contract-local Bitcoin ordering, no auxiliary registry, federation or EspressoVM. All native tests are disposable isolated regtest with deliberately public fixture keys.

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

Use the already pinned Core 31.3 binary and exact upstream fixture. Reference receipts are committed; native results require successful CI.
