# QPVM-17A: bounded cross-epoch delegated continuation

Status: QPVM-17A model/storage CI step passed at tested source a2ca1fa0f5a6e4ae25a36bdeeb77e97740778149 (run 49277354780); native run 49277354780 failed in the cross-epoch fixture: a local accepted-state variable shadowed the upstream cryptography bundle, so shadowVerify was undefined. Renamed the variable; rerun pending. All prior regression and honest/fraudulent native steps passed. Isolated model smoke 47/47. Base 33d4ca81663d188ed9989751b9d7889b3043ed47 (QPVM-16B) passed full CI run 49276054102: 32 accepted-model checks, 184 fraudulent-native-arm checks and 175 honest-native-arm checks, along with the earlier regressions. The honest 159-vB anchor yielded a 75,175-byte accepted record. The 366,409-byte QPVM-16B archive was downloaded and independently SHA-256 verified; all 41 JSON receipts report PASS. See [qualification receipt](../receipts/qpvm16b-ci-summary.json).

## Authority and scope

The existing lifecycle grant is restricted to the old parent/epoch and its registration key cannot silently issue a new scope. This new mode requires a root SLH-signed continuation permit naming the exact accepted record, its authorization and typed predecessor authority, complete lineage hash, next epoch, exact successor seal and state root, and bounded publication/activation policy. No new legacy history entry is synthesized. Root signs the next plan as before.

The previous registration LMS key chooses a fresh child descriptor under that permit. Its signature uses the existing QPL9 message relation with a distinct link delegation ID derived from the accepted record and predecessor authority. The body is a domain-separated commitment to the permit ID and child descriptor. The old key archive sees link records even though they are outside its old registration window, so same-slot reuse across registration and continuation can retire that key. A new key and its LMS tree identifier must differ from every legacy key, the grant authority key, and the first adopted registration key. The typed child ID differs from legacy and parent IDs.

Pin the root permit locally at or before publication_from; the window starts no earlier than the settled ancestor anchor. An accepted record must already be current when pinning. The permit/choice publications are bounded and settle before the child registration window. The model does not prove when a private signature was produced or the historical time of local acceptance. The first authenticated canonical link body wins; missing descriptor prevents adoption. Any observed distinct authenticated link body under the same link ID is sticky conflict evidence (including outside the window). Distinct valid root permits for the same ancestor freeze upon delivery. These conservative choices allow denial by an authorized equivocal signer; no automatic branch replacement.

## Current binding

Every pin/adoption/selection/binding independently replays the accepted first transition and its entire root-signed prefix plus delegated authorization at the same local chain tip. Child prior state equals that accepted successor exactly. The child parent must remain unspent and have no accepted successor in the independently verified local view. Both original and child observations are retained locally; a newly observed ancestor revocation, fork, or reuse freezes descendants. The link's original publication location must remain canonical. The child registration archive learns observed reuse even outside the window. The earliest eligible child registration binds the exact root-signed child plan through the existing funding verifier; withholding the first body does not allow fallback.

Only one child continuation per parent journal is supported. The new records use the existing serialized exclusive POSIX store and a pinned child archive directory. A crash between child archive initialization and adoption may leave an archive; reopening with a different key fails closed. This is a bounded client-side authority relation, with local approval, verified local snapshots, nonrollback storage and delivered-evidence premises. No second accepted-transition journal, production custody, general recursion, native payout or penalty claim.

## Reproduction

- node settlement/epoch-continuation-test.cjs: actual canonical codec, SHA-256 and selection logic, symbolic signatures and parent replay, RAM archive.
- QPVM17_CONTINUE=1 node settlement/delegated-successor-regtest.cjs /tmp/qpvm-upstream.js: genuine first accepted anchor, SLH permit, parent LMS link, fresh LMS child registration, actual funded plan in epoch two, depth/reorg controls and inherited revocation/conflict. The native mode uses the pinned upstream fixture and Core 31.3.
- CI retains prior QPVM-16A/B and earlier campaigns separately.

The extra root signature is an explicit scope expansion (17,088 raw bytes); the LMS link adds 1,292 raw bytes. This is not unlimited root-free delegation. The next stage is historical replay and full acceptance of the second actual anchor, then generalized lineage with explicit cross-purpose slot custody and revocation policies.

## Follow-up controls

Cache authenticated carrier bytes separately from their publication eligibility. Exact retransmissions observed outside the window cannot suppress an eligible in-window copy. The model checks this for both the link and child registration. The native campaign also introduces an actual public-fixture LMS same-slot proof spanning the predecessor plan registration and new continuation link; a separate peer must retain retirement and freeze its descendant after reopen. The positive branches do not receive that counterfactual proof.

The failed run and artifact are retained; no authorization gate was relaxed.
