# QPVM-06: root-difference localization, canonical publication deadlines, and the timelock boundary

## Status

REFERENCE_PASS. Combined signed-plan native campaign submitted to CI; native execution is pending. Independent QproofVM, no auxiliary consensus service or EspressoVM. All keys, transactions and funds in the harness are disposable synthetic fixtures.

## 1. Detect reconvergent computation errors

QPVM-05's endpoint-disagreement bisection cannot localize an incorrect interior trace when it has the correct final state. This version compares the signed claimed Merkle root with the locally computed canonical honest root, then descends to the first mismatching leaf.

The verifier checks the existing local manifest, enrollment, prior state, funding map and pinned plan. A genuine SLH-DSA certificate under QPVM/DYNAMIC/ROOT-AUDIT/v1 commits to the plan certificate hash, signed transition hash, claimed trace root, exact stripped anchor txid and the agreed request window, response window and observation depth. The verifier checks the signed transition intent as before. The local chain reader separately checks that the actual anchor is in the active chain. No signature or input supplied by a peer substitutes for this local verification.

The responder first provides authenticated initial and final state openings. A mismatch with the corresponding signed state root is an explicit invalid-claim outcome. The verifier computes the honest trace using the initial state, and the tree codec exactly reproduces the QPVM-02 length-bound Merkle root (including its indexed byte leaves, domain-separated internal nodes and padding). If the roots agree, the trace commitment matches the honest trace under the hash-binding assumption. This outcome is TRACE_ROOT_MATCH with availability ENDPOINTS_ONLY; it does not prove that the other one-time slot openings are available.

If roots differ, use the verified final state's branch to recover the claimed top hash. Request the two child hashes of a currently authenticated mismatching subtree. Check the parent hash; descend left if its claimed hash differs from the honest left hash, otherwise descend right. Continue until a leaf is reached.

**First-difference theorem (conditional on hash binding).** For a well-formed claimed tree, maintain that the current subtree contains a difference and all preceding subtrees match the honest tree. Valid child hashes preserve the invariant; choosing left whenever it differs selects the leftmost mismatch. At depth zero, the selected state i is the first difference. Because the authenticated initial state matches, i>=1. The committed state at i-1 equals the honest value while that at i differs. The deterministic transition at step i-1 is therefore wrong. Obtain the two Merkle/slot openings (reuse initial or final if already known) and generate the existing version-2 full-byte native fraud witness. This theorem does not require a monotone error pattern or a terminal mismatch. It does require an honest local execution and responses containing the requested data.

For N steps and D=ceil(log2(N+1)), the response count is at most D split responses plus four state openings (two endpoints and at most two adjacent states). For N=255 this is eight splits and at most four state openings. Verifier work remains O(N) and prefunding remains O(N). A mismatch confined to padding produces NONCANONICAL_PADDING; a leaf hash outside the finite set of 256 possible indexed state encodings produces NONCANONICAL_STATE_LEAF. Such malformed-tree evidence is not a native arithmetic witness. An absent response is UNAVAILABLE; malformed or unauthenticated responses are REJECTED_RESPONSE. The verifier does not infer that an unavailable claimed trace is correct.

Reference localization model: 65,378 assertions over 16,369 arbitrary nonempty agreement/disagreement patterns (lengths 1..13) and 32,640 single-mismatch patterns (lengths 1..255). This is a symbolic equality model, not a cryptographic proof of the hash assumption. Actual SHA256 and SLH-DSA exercise is in the combined harness.

## 2. Authenticated publication clock

The signed audit certificate fixes windows Wq and Wr in blocks and observation depth d (each 1..144). The session ID is the domain-separated hash of that certificate. No challenger registry is required. Any participant can relay an identical deterministic request or valid response. The earliest eligible request in canonical block order starts the response window. A participant has to monitor the chain; the protocol does not prove a signer received a message.

Each record is canonical ASCII JSON prefixed by QPA6 in a zero-valued OP_RETURN output. The record includes session ID, ordinal, kind and the complete request or response body; a response also binds the exact request hash. The parser checks the minimal one-push encoding, canonical JSON, exact record fields and a 4096-byte JSON cap. In this version all bodies are published on chain. An opaque digest or an unavailable off-chain body cannot satisfy a response deadline. Valid response contents are authenticated against the signed Merkle root and the pinned slot commitments; there is no separate identity claim about who relayed the response.

The locally validated chain reader scans all blocks from the anchor to a stable active tip, not merely a peer's list of matching transactions. Use settled horizon H = tip - d + 1. Start at the anchor inclusion height. A request must be included in a strictly later block at or before previous height + Wq; its valid response must be included in a strictly later block at or before request height + Wr. Only settled events count. Invalid submissions and other sessions do not satisfy the deadline. Replay from the start against each new canonical view; an orphaned response disappears from the transcript.

Possible timing outcomes include ANCHOR_UNSETTLED, WAITING_REQUEST, REQUEST_WINDOW_EXPIRED, WAITING_RESPONSE, RESPONSE_WINDOW_EXPIRED, UNKNOWN_VIEW and the authenticated audit's terminal outcome. Request-window expiration is not operator nonresponse. Response-window expiration means no qualifying response was observed in the complete settled interval under the selected policy. It cannot assign responsibility for withholding, censorship, network partition or reorganization. No automatic slash or Bitcoin consensus-level availability guarantee follows. An incomplete local scan yields UNKNOWN_VIEW.

Reference clock: 680 assertions, including a 660-case request/response/tip timing grid, inclusive deadline boundaries, preplay exclusion, invalid submission followed by a valid response, reorg removal, wrong session/round and incomplete scan.

## 3. Native candidate

The combined Core 31.3 harness funds a 14-step version-2 checked XOR plan and separate seal and test bond. It derives the funding map from the actual stable-tip local UTXO snapshot, signs a reconvergent trace, mines its exact transition anchor, and constructs both partial and full-publication witnesses. It also checks signed malformed padding and non-byte leaves, wrong split/slot/certificate/pin controls, and root agreement with incomplete disclosure.

The native clock publishes entire records, reconstructs the transcript using a complete canonical block scan, and deliberately compares two branches at the same height: one missing the first response at its deadline and one containing a valid timely response after a reorg. A third-party invalid response is ignored. The subsequent audit records are published and the localized native witness is submitted to Core. The harness also tests a separate P2WSH hash gate with OP_CHECKLOCKTIMEVERIFY at the deadline. It checks the identical bond spend in both branches and attempts mining it even after a timely complete audit.

**Scoped timelock boundary.** In a fixed spending transaction and unchanged referenced UTXO, a path composed of hash checks and CLTV depends on the witness and locktime/finality context. Independent publication transactions elsewhere in the chain do not enter this predicate. At the same eligible height, such a path cannot distinguish timely publication from nonpublication. This is a negative control for a time-only bond, not a general impossibility proof for every interactive Bitcoin construction. The existing payout-authorization obstruction remains unresolved under complete ECC compromise.

The test uses real SLH-DSA with upstream synthetic signet enrollment and an isolated regtest execution namespace. All publication wallet signatures and preimage fixtures are disposable. Publication and response deadlines depend on canonical inclusion, not real-world time. On-chain full-body publication has extra transaction overhead and consumes blockspace; the partial response bytes alone are not total cost. The audit is a client acceptance protocol, not an on-chain adjudicator or consensus-enforced response penalty.

## Reproduce

```sh
node settlement/root-audit.cjs
node settlement/audit-clock.cjs
node settlement/root-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the pinned upstream browser fixture and verified Core 31.3 binary from previous stages. Reference receipts are retained. Native results require successful CI.
