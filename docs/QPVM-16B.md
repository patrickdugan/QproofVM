# QPVM-16B: full-trace accepted successor and durable journal

Candidate built on QPVM-16A c2c6246020e11fa5e75b873a1dbc2ea681704355, whose full CI passed. First 16B source 3bc8704270cd1041cd209d47eb80bae15c85684f passed the combined model/storage CI step in run 49275716628; full native qualification and qualification of the follow-up controls are pending. Synthetic fixtures and isolated Bitcoin Core regtest only.

## State machine and trust

One terminal, locally approved delegated authority. A new accepted successor requires the exact selected signed plan, canonical parent-consuming anchor, QPVM-16A historical authorization replay and all mapped outputs currently unspent. This first-acceptance funding requirement is a conservative local policy. Anchor depth is fixed to the adopted descriptor minimum for this mode. The existing protocol full-trace verifier independently checks enrollment standing, manifest and transition signatures, exact template/intent/anchor, trace root and endpoints, and every VM step. A successful historical authorization on a fraudulent anchor is insufficient. No extra root signature is introduced; the root already signs the plan and transition.

An exclusive accepted.json record under the pinned delegated store retains the exact signed header, full trace, authorization evidence and successor. The domain-separated record ID covers these bytes and the grant/scope. Reads validate record identity, adopted authority, anchor and trace-root binding; current use independently replays authorization and full computation with local standing. The accepted-state flag and record used by this API come from the journal, not the legacy lifecycle generation or peer flags. The historical pre-anchor state and chain inclusion are still local verified reader premises. The retained record cannot be replaced or used to enable ordinary registration even if the anchor is orphaned. A missing or moved anchor, insufficient depth, late observed revocation/conflict or different replay ID freezes current use. Restoration of the exact view can recover eligibility except for sticky adverse evidence. Subsequent funding spends are reported separately and do not reverse the recorded state. No automatic reorg branch replacement or recovery.

The journal is a single exclusive publication with the existing POSIX fsync/link storage, under the serialized honest nonrollback filesystem assumption. The record hash is a corruption check, not authentication of a malicious local filesystem. The local chain adapter, trusted current standing and local approval remain explicit. The API does not implement multi-hop history, future plan issuance, production custody, native payout binding or response penalties.

## Reproduction

- node settlement/accepted-successor-test.cjs (real protocol trace/codec and SHA-256 in Node; symbolic root signatures and authorization/chain reader, exclusive POSIX test file).
- QPVM16_ACCEPT=1 node settlement/delegated-successor-regtest.cjs /tmp/qpvm-upstream.js (separate honest native counterfactual, same actual enrollment/SLH/LMS/funding and choice/registration setup, full execution replay, actual accepted output, reopen, depth loss, anchor orphan and restoration, late conflict and revocation).
- QPVM16_REPLAY=1 retains the prior fraudulent anchor and mined fraud proof campaign separately. Earlier deterministic/native campaigns remain in CI.

The honest case proves local client acceptance of the toy VM transition. It does not make Bitcoin consensus enforce the PQ standing, state, trace, payout or local journal.

## Follow-up controls

The signed fraudulent native trace is presented to the journal after the pinned depth settles; an execution failure must keep the journal empty. The model independently constructs a signed bad trace with its own matching root and anchor, so the negative control reaches the VM step check. If an anchor is missing, a complete current carrier scan can still ingest adverse evidence before returning a frozen state. Missing or incomplete chain facts cannot confer acceptance.
