# QPVM-16A: authorization replay across a consumed anchor

Status: **candidate, full Node model and native qualification pending**. Base 12699ed7d9b041bba755c2316f036eca8681aad0; QPVM-15's passed CI does not qualify this code.

One locally approved delegated hop, with ordinary adoption, selection and binding guards unchanged. Historical authorization of an already mined parent spend is distinct from new authority, computation correctness, accepted state and payout. The root still signs both plan and transition. No EspressoVM, external registry, legacy promotion or consensus change.

The independently verified local chain/history reader supplies a stable tip hash and height, complete canonical carrier scan, exact parent-spending raw transaction and inclusion block, immediately preceding block, historic unspent parent and funding state, and the local accepted-state record. None of these trusted facts can be peer assertions. Adoption and the fully settled registration window must precede the anchor. Anchor depth is locally specified. A current accepted successor must match the signed transition; live accepted-state flags must agree with the record. Replay creates no acceptance.

After consumption, the live evidence scan can still discover root forks/extensions, conflicting grants, revocation, delegated choice conflict and successor LMS retirement. Current replay/use freezes on retained adverse evidence, including after reorganization. This does not erase receipts or reverse Bitcoin spends. The registration window is closed before the anchor; later carriers cannot replace its selection. Observers with different evidence can disagree. Reorgs removing the original adoption or the anchor disable replay.

A domain-separated local evidence ID binds grant, choice, typed successor, registration location, signed-body digest, plan pin, signed transition hash, exact raw anchor hash and anchor/pre-anchor blocks. Tip growth and later spending of mapped outputs preserve the ID. Anchor relocation changes it. Historic funding is verified using the existing plan checker; current funding is separately ALL_UNSPENT or SOME_SPENT. No native payout claim. A fraudulent anchor can have valid authorization; the result says NOT_VERIFIED for computation.

## Reproduction

- node settlement/delegated-anchor-kernel-test.cjs: isolated symbolic dependency smoke.
- node settlement/delegated-successor-test.cjs: symbolic signature/claim fixtures with existing real POSIX stores and new replay controls.
- QPVM16_REPLAY=1 node settlement/delegated-successor-regtest.cjs /tmp/qpvm-upstream.js: extends the full QPVM-15 native campaign, reconstructing historical UTXOs from Core blocks, replaying before/after fraud, publishing late conflict/revocation on counterfactual branches and checking orphan/reopen. Uses the pinned upstream and Core 31.3 from existing CI.
- Full branch CI emits qpvm16-kernel.json, qpvm16-model.json, qpvm16-core.json and retains previous campaigns.

Remaining gates: production historical reader, portable approval, persistent accepted-state journal, honest accepted native transition case, mixed-mode and multi-hop history, key custody, payout binding, response-dependent penalties. Trusted nonrollback stores and independently verified local chain facts remain premises; synthetic isolated regtest only.
