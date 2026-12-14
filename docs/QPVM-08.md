# QPVM-08: authenticated hash tickets and withholding boundary

## Status

REFERENCE_PASS / NATIVE_TICKET_PASS / REORG_AUDIT_PASS. Full CI completed on hash-pinned Bitcoin Core 31.3. Independent contract-local QproofVM. The new carrier is conditional on prior agreement on a signed finite allowlist. It does not introduce a registry, committee, sidechain or EspressoVM dependency. All experiments use synthetic keys and isolated regtest only.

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

The native harness derives two genuine plan certificates from actual funded compact seven-step plans, signs their allowlist using the actual upstream SLH-DSA fixture, and verifies the descriptor under its own context. It publishes invalid and valid membership records and a duplicate, compares the 101-byte ticket against the existing 17,293-byte full carrier using the same disposable fee input, and tests actual reorg replacement. The selected body is bound using real off-chain signature verification and the native funding snapshot; body withholding and later-body substitution are tested. The compact root audit is then replayed against the selected plan and the corresponding native arithmetic witness mined. All publication and spending actions remain isolated regtest. The native results passed and are retained below.

The existing output-independent fraud predicate remains unchanged. Both otherwise valid competing payouts are accepted in the native experiment; the selected mined spend consumes the dispute output. This architecture continues to have no consensus-enforced output covenant or response-dependent penalty. Synthetic upstream signet enrollment is paired with an isolated regtest chain ID under a test-only namespace.

## Reproduce

```sh
node settlement/ticket-pin.cjs
node settlement/ticket-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the pinned upstream fixture and hash-pinned Core 31.3 binary used by earlier stages. The reference receipt is committed.

## 5. Verified native results

[Actions run 49214166004](https://github.com/patrickdugan/QproofVM/actions/runs/49214166004) passed at tested commit 35bca39d4df255e4c063519f6c3a99cf611afbdf. All preceding deterministic suites and five prior native campaigns also passed again.

| New gate | Checks |
|---|---:|
| Membership, encoding, timing, withholding controls | 3,671 |
| Native signed allowlist, registration, reorg and audit | 135 |
| Total | 3,806 |

The native fixture pre-agreed an actual SLH-DSA-signed two-member allowlist at activation height 127, with a three-block registration window and depth two. Both seven-step compact plans were funded independently. A malformed membership was ignored and a duplicate deduplicated. The earliest valid ticket selected plan A; withholding its signed body did not allow selection of B. After a reorg, the replacement ordering selected B. The exact selected body, original SLH-DSA plan signature and native funding mapping all verified. The subsequent transition anchor confirmed at height 132.

| Registration measurement | Full QPP7 carrier | Two-member QPT8 ticket |
|---|---:|---:|
| Payload bytes | 17,293 | 101 |
| Transaction vsize | 17,430 vB | 235 vB |
| On-chain payload reduction | | 99.42% |
| Transaction vsize reduction | | 98.65% |

The two candidate transactions used the same confirmed disposable fee input; the full-certificate candidate was accepted by testmempoolaccept but not mined. The ticket carrier was mined. These are on-chain registration costs only. The pre-agreed delegation required 482 canonical JSON bytes and 17,088 raw signature bytes off-chain; the original fully signed plan bodies are also needed to bind the selected ticket. This method does not reduce the SLH-DSA signature size itself or guarantee lower aggregate communication.

The seven-round compact root audit reconstructed the exact first wrong transition at step 2 of a reconvergent trace. Its fourteen publications carried 2,048 payload bytes and occupied 3,779 vB. The 994-vB native fraud witness was mined. Both candidate payout scripts were accepted, and the spent plan could not be rebound afterward. The native output-authorization and response-dependent penalty gates remain failed/open.

The selection claim is conditional on agreement about the signed allowlist descriptor before activation and complete local canonical scans. Off-chain availability can determine whether a selected plan binds, while the selected digest stays fixed for a given view and delegation. Unknown unrelated hashes do not become authorized membership records. An authorized withheld body can still block the epoch; an authorized relay may publish its bearer ticket early. This mode deliberately fixes the finite candidate set before the window and does not replace open-ended plan registration.

### Reproducibility

The downloaded eighteen-file CI artifact (29,291 bytes) matched SHA-256 `4fb7b058abdbbbf3a4571694e6072f3107e2a9a1b0e6c75b47c0a7f6c8135ef5`. The archive integrity check passed, all twelve deterministic receipt Git blobs matched the tested source, and all six native receipt blobs matched the independently reconstructed CI log JSON. Every receipt records PASS. The file hashes and native log receipts are retained under receipts/qpvm08-ci.json and receipts/qpvm08-core.json.

## Next gate

Evaluate a separate open-ended registration mode using a scoped, pre-agreed one-time hash-signature verification key rather than a fixed list of already signed bodies. Compare carrier size, setup, one-time exposure and equivocation behavior with the finite allowlist. Require independently reviewed hash-signature assumptions and domain separation, retain the full SLH-DSA registration control, and preserve the no-fallback rule for unavailable authenticated bodies. Do not claim native Bitcoin payout or timeout enforcement from the client-side registration improvement.
