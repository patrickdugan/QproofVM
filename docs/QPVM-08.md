# QPVM-08: authenticated hash tickets and withholding boundary

## Status

REFERENCE_PASS; native campaign submitted to CI. Independent contract-local QproofVM. The new carrier is conditional on prior agreement on a signed finite allowlist. It does not introduce a registry, committee, sidechain or EspressoVM dependency. All experiments use synthetic keys and isolated regtest only.

## 1. Why an opaque registration hash is insufficient

QPVM-07 publishes the full SLH-DSA plan certificate and signature. It verifies authentication before selecting the first eligible registration. A naked hash of an off-chain certificate lacks this property. Consider two valid bodies A and B with commitments ordered A then B in the same canonical chain view. A client with both bodies can authenticate A first. A client with only B that skips unresolved commitments selects B. If the client blocks on every earlier unresolved commitment, an unrelated unknown digest before B suffices to stop selection. Neither hash timestamping nor the existence of a later valid signature answers whether an earlier opaque commitment is authorized. The reference model retains both negative controls.

A full reveal within a fixed second on-chain window could define a different canonical commit/reveal protocol, at the cost of publishing the large body for every eligible reveal. This stage instead preauthorizes finite candidate bodies, and moves the authentication of their set into the contract setup.

## 2. Finite signed allowlist

Let D(C,s) be SHA256 with the domain QPVM/TICKET/BODY/v1 over the exact existing QPP7 binary plan-certificate body, including the 17,088-byte raw SLH-DSA signature. Each candidate must be determined and signed before it can be included in the set. The allowlist builder sorts unique digests, assigns indices 0..n-1, hashes indexed leaves with distinct domain, pads to a power of two using indexed domain-separated padding, hashes ordered children with an internal-node domain, and commits the count in the final root. Count n is 1..256.

The same SLH-DSA identity signs a separate version-1 delegation descriptor under QPVM/PLAN-ALLOWLIST/v1. It contains the authenticated epoch scope (manifest hash, chain identity, network, parent outpoint, epoch, operator role), the exact activation height, registration window and observation depth, member count and root. The local delegation pin is the domain-separated hash of the descriptor. The verifier requires the descriptor, signature and agreed pin before activation. The scope and policy are checked against independently established local values. Two separately signed delegation roots do not automatically resolve to one canonical root: prior agreement is a necessary premise.

The QPT8 carrier is a minimal single-push OP_RETURN containing tag (4 bytes), delegation ID (32), signed-body digest (32), member index (1), and ceil(log2 n) sibling hashes (32 bytes each). It is 69 bytes for one member, 101 for two members and 325 for 256. The full certificate and membership proof material must be distributed off-chain. Any party holding a valid proof may relay the ticket during the allowed window. A ticket is an authenticated authorization of a digest under this delegation, not proof of who broadcast the transaction.

## 3. Selection and binding

Given a complete canonical scan and a locally pinned, correctly signed delegation, check settlement of the complete registration window as in QPVM-07. Verify each candidate's delegation ID, index, path, count-bound root and encoding. Ignore invalid memberships, deduplicate identical carrier records, and select the earliest valid distinct digest by canonical block/transaction/output order. The selection depends on on-chain data and the already-agreed descriptor, not availability of the underlying signed bodies.

Bind only the selected digest. Require the exact off-chain certificate and signature, recompute D, check the certificate scope and genuine SLH-DSA signature, derive the existing plan-certificate pin and call checkedPlan against independently verified local funding. An unavailable first body yields TICKET_DATA_REQUIRED; a wrong body, signature or invalid/spent plan yields TICKET_REJECTED. Never fall through to later tickets. Recompute selection after a reorg. Do not treat selected results from a peer as trusted local selection.

Conditional claim: with identical pinned delegation and complete canonical view, deterministic verification yields the same selected digest (or the same absence/unsettled status) regardless of which authorized bodies are available. Under hash binding and SLH-DSA authenticity, unlisted digests cannot become eligible. This assumes the correct delegation itself is already agreed and the membership commitment is binding. An authorized but malformed or withheld body can stop progress; the operator may authorize arbitrary opaque digests. Bearer proofs can be relayed by anyone and may be published earlier than intended. The protocol neither guarantees availability nor prevents an authorized party from deliberately blocking the epoch. A divergent delegation pin can yield divergent selection; no global canonical delegation discovery is implemented.

The large signature has moved into off-chain setup, not vanished. The delegation is itself SLH-DSA signed (17,088 raw signature bytes), and every candidate body still has its original signature. This is an on-chain registration-size optimization for pre-agreed finite plans, not signature compression, open-ended delegation, or necessarily total bandwidth savings. Publishing the delegation separately on chain would incur its own large carrier and may eliminate the single-epoch savings. There is no native Bitcoin enforcement of this client-level authorization convention.

## 4. Reference and native campaigns

The reference suite passed 3,671 assertions using the pinned upstream SHA-256 implementation in the JS research runtime. It checks 555 membership proof cases, sampled up to 256 leaves (all leaves for sizes 1..32), exact codec roundtrips, index and sibling substitution, invalid payloads, 288 timing cases, duplicate records, context/pin/policy/scope failures, incomplete views, selected-body withholding and naked-hash negative controls. Reference SLH signatures are mocked. The Node CLI receipt is deterministic.

The native harness derives two genuine plan certificates from actual funded compact seven-step plans, signs their allowlist using the actual upstream SLH-DSA fixture, and verifies the descriptor under its own context. It publishes invalid and valid membership records and a duplicate, compares the 101-byte ticket against the existing 17,293-byte full carrier using the same disposable fee input, and tests actual reorg replacement. The selected body is bound using real off-chain signature verification and the native funding snapshot; body withholding and later-body substitution are tested. The compact root audit is then replayed against the selected plan and the corresponding native arithmetic witness mined. All publication and spending actions remain isolated regtest. The native results require successful CI.

The existing output-independent fraud predicate remains unchanged. Both otherwise valid competing payouts are accepted in the native experiment; the selected mined spend consumes the dispute output. This architecture continues to have no consensus-enforced output covenant or response-dependent penalty. Synthetic upstream signet enrollment is paired with an isolated regtest chain ID under a test-only namespace.

## Reproduce

```sh
node settlement/ticket-pin.cjs
node settlement/ticket-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the pinned upstream fixture and hash-pinned Core 31.3 binary used by earlier stages. The reference receipt is committed.
