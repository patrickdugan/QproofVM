# QPVM-15: typed delegated successor adoption and registration

## Status

Implementation and test harness submitted to CI. Built on QPVM-14 at cf1f33ea4ee34e858a9445bd591e1149107a3918. This is a deliberately bounded new authorization mode: one terminal delegated hop after a fully verified legacy root-signed prefix. No EspressoVM, external registry or auxiliary consensus. All fixtures are public synthetic identities and isolated regtest funds.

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

Use the pinned upstream browser bundle and verified Bitcoin Core 31.3 binary from prior stages. Results are pending CI.

## Regression log

Initial run 49236364126 failed before the new model could execute because local archive association fields used camel-case keys outside the existing canonical ASCII object grammar. The repair uses snake-case stored names mapped explicitly to the existing local API fields. No protocol or signature check was weakened. The new model now runs before the earlier regression suites. The initial failed artifact is retained under Actions artifact 16727921496.
