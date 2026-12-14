# QPVM-15: typed delegated successor adoption and registration

## Status

MODEL_AND_STORAGE_PASS / NATIVE_ADOPTION_REGISTRATION_DISPUTE_PASS. All 190 new checks and the complete earlier QPVM campaign passed. Built on QPVM-14 at cf1f33ea4ee34e858a9445bd591e1149107a3918. This is a deliberately bounded new authorization mode: one terminal delegated hop after a fully verified legacy root-signed prefix. No EspressoVM, external registry or auxiliary consensus. All fixtures are public synthetic identities and isolated regtest funds.

## Authorization relation

The original root-signed history and fork journal remain independently validated. The QPVM-14 exact locally pinned SLH grant authorizes a bounded successor choice. Adoption requires an eligible genuine LMS-signed choice in the complete settled canonical publication window, explicit local approval of the exact grant and choice, an independently checked unspent parent, no accepted successor, and an observation archive for the replacement key. The original root fork or an observed root-signed extension stops this mode. A second distinct correctly root-signed grant applicable to the same verified prefix is explicit portable conflict evidence, and freezes the local store even if the two grants' choice ranges overlap. Invalid, foreign-prefix and identical grants cannot create this conflict.

A locally written exclusive adoption record binds the grant, choice, typed successor identity, original publication location (height, txid, vout), full signed choice observation and the observed adoption height. The new identity is

    H_object("QPVM/DELEGATED-SUCCESSOR/v1",
             {grant: grant_id, choice: choice_id, descriptor: legacy_descriptor_id})

using the existing canonical object codec. The legacy descriptor hash alone is insufficient. The new store is rooted in the exact signed grant and legacy prefix. Configurations pin the distinct local archive paths for history, root journal, old-key archive, grant archive and successor-key archive. A different archive path cannot silently replace retained evidence. This is local association and durability under the existing honest nonrollback serialized filesystem premise, not protection against a malicious local filesystem or a caller fabricating trusted archive implementations.

No legacy descriptor or rotation signature is fabricated. The original root history remains unchanged. There is no recursive/mixed-mode successor rotation API. Low-level legacy functions remain for independent experiments; the delegated mode interlock refuses legacy fallback. An integration must use that interlock and the same pinned stores for all operations.

## Current canonical use

Before registration or binding, revalidate the complete canonical view and stored adoption against the original exact signed choice. The earlier adoption must have occurred within its allowed activation interval. After adoption, later registration checks can occur beyond activation, but the original publication must still be the selected eligible canonical record at its original height and outpoint. Reorganization can temporarily prevent use; it cannot delete the durable adoption or substitute a different publication. No new adoption after activation is permitted. The parent must remain unspent and no successor accepted whenever a new registration is selected or bound.

All observed relevant grant carriers, including out-of-window or unsettled evidence, are ingested through the QPVM-14 durable archive. Root revocation, delegated choice conflict, same-slot authority reuse, an observed incompatible root extension, or the original root fork blocks use. A different verified root grant is retained separately as a durable local conflict. Previously accepted data does not make absent evidence globally knowable.

## Successor registration

Reuse the existing QPL9 canonical 1,360-byte carrier and RFC 8554 message relation with the typed successor ID in its delegation field. It is cryptographically distinct from the legacy descriptor ID and from other grants. Signature verification uses the actual adopted LMS public key. The successor observation archive uses the existing bounded QPVM-11 merge and retirement rules, including same-key exposure under a different ID. Out-of-window observed reuse can block use. A foreign-ID signature does not register a plan.

After the complete successor registration window settles, choose the earliest eligible authenticated signed-body digest. Withholding the earliest body stops binding; no fallback to later registrations. The exact original SLH-signed plan certificate, matching body digest, contract scope, root identity, plan and canonical funding mapping are verified through the existing checkedPlan relation. The delegated key authorizes registration, not root plan signing or a Bitcoin payout.

## Experimental scope

The new test script uses symbolic signature oracles and actual POSIX durable state to exercise approval, adoption, reorg, typed IDs, withheld body, funding boundary, archive substitution, conflicting root grants, late conflict/revocation/reuse, root extension/fork and corruption controls. The native harness establishes a genuine synthetic upstream Q-Proof identity, two real funded compact seven-step plans and a separate seal. It delegates recovery, publishes the signed choice, adopts it, registers two candidate bodies and a legacy-ID negative control, binds the earliest exact root-signed plan to actual funding, and checks canonical reorg recovery. It then mines a signed transition anchor and a native fraud witness derived from the existing selective root audit. The native audit responses in this new suite are exchanged off-chain; earlier full-publication regtest suites remain in regression. After the positive experiment, isolated counterfactual branches exercise late grant conflict, root revocation, grant-scope conflict, successor reuse, and root fork precedence.

The pre-anchor registration guard is not a post-spend lifecycle authorization. After the parent is consumed, the new mode refuses further registration, while the existing root-signed dispute verifier can replay the previously pinned plan. No native payout authorization, response-dependent slashing, production state custody, global revocation, consensus-level grant enforcement or automatic fork resolution is claimed. Directly compare one new signed grant and choice against the legacy two full root signatures, including shared old-key evidence and setup costs; do not describe it as a lossless compression of the previous authority relation.

## Reproduction

```sh
node settlement/delegated-successor-test.cjs
node settlement/delegated-successor-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the pinned upstream browser bundle and verified Bitcoin Core 31.3 binary from prior stages. The final tested source passed full CI.

## Regression log

Initial run 49236364126 failed before the new model could execute because local archive association fields used camel-case keys outside the existing canonical ASCII object grammar. The repair uses snake-case stored names mapped explicitly to the existing local API fields. No protocol or signature check was weakened. The new model now runs before the earlier regression suites. The initial failed artifact is retained under Actions artifact 16727921496.

## Verified results

[CI run 49236679283](https://github.com/patrickdugan/QproofVM/actions/runs/49236679283) passed at tested source d7479ad2788bd99cf8bfec49cd1c3446da217e7f. All earlier QPVM deterministic receipts reproduced and every native campaign through QPVM-14 passed again. The first run failed on the local archive field naming constraint; the corrected config used canonical snake-case names with explicit mapping to the existing local APIs.

| New suite | Checks |
|---|---:|
| Symbolic authorization and actual POSIX adoption/archive tests | 46 |
| Actual SLH/LMS, funded plans and native Core 31.3 | 144 |
| Total | 190 |

The grant was 932 canonical JSON bytes plus its 17,088-byte raw SLH signature and the existing 2,772-byte old-key retirement proof. The genuinely signed choice was mined at height 128 (1,388-byte payload, 1,525 vB); its locally approved adoption was durably recorded at 130, before successor activation 131. The two typed successor registrations (1,360-byte payload, 1,497 vB each) appeared at heights 133 and 134. A valid registration under the legacy descriptor ID appeared at height 132 and remained ineligible for the typed successor. The earliest eligible signed body bound to the exact root-signed plan and actual canonical funding. Withholding that body or presenting the later candidate failed closed. No legacy successor SLH signature was generated for the positive path. The legacy adopted generation remained zero.

| Positive-path publication | Payload bytes | Native vsize |
|---|---:|---:|
| Scoped successor choice | 1,388 | 1,525 |
| One selected successor registration | 1,360 | 1,497 |
| Sum | 2,748 | 3,022 |

This subtotal excludes the off-chain root grant, old-key proof, plan body and its root signature, other test candidates, funding, anchor, and fraud spend. It is an actual measured positive-path subtotal, not an end-to-end protocol transaction count or signature compression. Compared with the two original raw SLH signatures for a successor delegation and rotation (34,176 bytes), this new authorization uses one raw root grant signature plus one LMS choice signature (18,380 bytes). The scope, policy, availability and separate local adoption conditions change the authorization relation; the legacy root-level conflict proof is not compressed by this comparison.

The registration settlement block was orphaned and reconsidered. Removing the original adoption branch and mining an empty replacement prevented registration without deleting the recorded adoption; restoring the original exact canonical publication restored binding. A seven-step signed transition anchor was actually mined at height 136, consuming the seal. Seven authenticated off-chain audit responses occupied 2,342 canonical JSON bytes and produced the exact native fraud witness. Core mined a 994-vB fraud spend; both alternative payout scripts were accepted before mining, preserving the output-binding obstruction. After the positive branch, a counterfactual reorg restored the unspent parent for adverse tests. No new positive spend was accepted after exposing the conflicts.

Late delegated conflict (2,941 vB native proof carrier), root revocation (17,261 vB), a distinct valid root grant for the same predecessor, successor LMS same-slot reuse and the original root-level fork all stopped use. Conflict/revocation survived orphan and reopen; a separate observer lacking the delivered conflict could still bind, demonstrating the evidence-availability premise. The root fork took precedence. The local path association rejected substituting a different archive. These are local safety rules under trusted nonrollback storage; public fixture keys and synthetic upstream enrollment remain mandatory limitations. No general multi-hop delegated history or post-anchor authorization policy is implemented.

### Artifact verification

The downloaded 38-file archive (363,008 bytes) matched SHA-256 `9b99e0e7a40e55e9f5550d4333c66a2cfdd0191150af1a1c106acc5c1cb1c01d`. ZIP integrity and all PASS statuses were checked. GitHub log masking shortened one QPVM-11 repeat's public fixture SLH signature; deterministic replay of the exact public fixture statement restored the original bytes and matched the downloaded Git blob ID. All 38 receipt hashes are retained in [qpvm15-ci.json](../receipts/qpvm15-ci.json). The initial failed archive was separately downloaded and checked. The new model and native results are [qpvm15-model.json](../receipts/qpvm15-model.json) and [qpvm15-core.json](../receipts/qpvm15-core.json).

## Next gate

QPVM-16 should make this one-hop delegated authority an explicit replayable successor evidence relation across the anchor/accepted-transition boundary, with late conflict/revocation and funding-spend semantics specified before further chaining. Independently test absence of legacy-mode fallback, state/current-view consistency, and a fully typed proof of successor authorization with prior history and durable evidence. Keep the native output-covenant and response-penalty gates separate and unresolved under complete ECC compromise. Retain the existing root-signed control.
