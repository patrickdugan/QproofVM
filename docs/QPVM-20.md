# QPVM-20A: scoped LMS execution authority under one root template

Status: candidate. Isolated 96-check symbolic model passes. Combined Node SHA-256 model and prior storage CI step passed at 80d6d60f8be7ffcf2d6d8c610a2c9cd848ade0c9 (run 49312619185); native qualification pending. QPVM-19A source 745d1a9dc3484164e039d00ccb7df500edc566c4 passed complete CI run 49294331924: 69 model checks, 739 native template checks, all earlier regressions. Native two derived scopes used one root template and 19,672 raw authority signature bytes. All three anchors measured 159 vB. Downloaded 386,548-byte ZIP verified independently against SHA-256, ZIP integrity passed, all 47 JSON receipts PASS. See [qualification receipt](../receipts/qpvm19-ci-summary.json).

## Explicit new authorization mode

Root signs a version-2 execution template in QPVM/EPOCH-EXECUTION-TEMPLATE-PERMIT/v1, with execution_auth=scoped_lms_v1 and the same bounded base/schedule/expiry constraints as QPVM-19. Derived permits have version 3 and distinct IDs. Old exact and ordinary template authorization cannot confer execution delegation. A locally pinned mode excludes either other mode; local files and accepted-record domains are disjoint. The same independently replayed base, cumulative key/tree exclusion, link authentication, earliest canonical registration, local approval, historical chain/funding and full trace gates remain required.

The selected child QPL9 registration now directly authenticates the canonical scoped plan certificate, using the domain QPVM/EPOCH-LMS-PLAN-BODY/v1. Its exact LMS signature is the header's plan_signature. There is no additional plan signature, and no SLH signature is fabricated or substituted. The existing binding compiler independently recomputes certificate scope, manifest standing, program, native funding scripts, values and mapping. The complete actual certificate must match.

The same adopted LMS tree signs a transition in a distinct QPL9 authority and body domain binding child ID, exact plan pin and complete transition statement. The 32-byte anchor payload commits to these two digests and the hash of the actual 1,292-byte LMS signature, under QPVM/EPOCH-LMS-ANCHOR/v1. The original SLH protocol remains a separate entry point. The trusted local execution verifier supplies the LMS signature relation to shared protocol scope/standing/template/intent/full-trace checks; this local function is never peer-provided evidence. The record's signature strings are canonical hex in this mode. The historical authorization and accepted record bind mode and template. Replay independently checks signature and full computation.

All plan, transition and later link records use the existing QPL9 message grammar and one retirement archive per tree. A successfully authenticated off-chain transition observation is retained; the observer can also import authenticated QPL9 records via observeLMS. A distinct valid same-slot signature can retire the tree across purposes and freeze descendants. Exact retransmissions are deduplicated. A valid signature is not proof of correct computation. The fixture uses reserve-before-sign ledgers for positive paths; deliberate same-slot proof uses public synthetic keys on a separate observer. Hidden observations and rollback are outside the guarantee. Template revocation uses QXR1 (17,128 payload bytes), a distinct root context and template ID. Prior modes retain their existing wire identity.

## Raw signature accounting

For k derived continuations after a fully accepted base:

- QPVM-19 template: 17,088 + k*(2*17,088 + 2*1,292).
- QPVM-20 execution template: 17,088 + k*3*1,292 (link, selected registration/plan, transition).

At two continuations: 90,608 versus 24,840 raw bytes. At seven: 274,408 versus 44,220 bytes. These are unique positive signatures; the initial base, root enrollment/manifest, revocations, negative controls, replicated signature copies, bodies and publication overhead are excluded. The anchor payload remains 32 bytes; plan and link publication formats remain QPL9. Transition signatures travel with off-chain execution evidence and can be published using QPL9 for observation. This grants the adopted LMS key more authority than QPVM-19; root explicitly opts into it. The template does not change Bitcoin consensus or enforce payout.

## Reproduce

- node settlement/epoch-execution-test.cjs: 96 checks, symbolic root/LMS and funding/chain/base oracles, real canonical codec and VM computation, two complete continuation executions, schedule bound, genuine modeled matching-root bad execution, domain replay, actual full trace verification and cross-purpose reuse in an independent RAM observer.
- QPVM20_EXECUTION=1 node settlement/delegated-successor-regtest.cjs /tmp/qpvm-upstream.js: three mined honest anchors, one root execution template and two actual LMS plan/transition authorizations, real funded plan recompilation, root signer context accounting, signed matching-root bad trace off-chain check, cross-purpose retirement in an independent observer, reorg, ancestor and middle-epoch revocation. Native campaign pending.
- All prior exact, template and native campaigns remain in CI with the pinned upstream and Core 31.3.

Synthetic isolated regtest only. Full seven-hop execution-mode qualification, production stateful key custody, portable approval, complete evidence delivery, native fraud payout binding and response penalties remain open. This work verifies local client-side authority and computation. It does not enable new native Bitcoin spend conditions.
