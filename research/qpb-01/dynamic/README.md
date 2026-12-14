# QPB-01 continuation: dynamic settlement adapter boundary

## Pinned source audit

BitVM/BitVM commit c620dbfaacebdf778e765a6681985350389973b1. The specific transaction constructors and presigners expose two distinct classes for the lightweight overlay. These are source facts, not a compiled upstream bridge or a claim of an upstream vulnerability.

| Source | Observed native commitment and mutation | QPB admission requirement |
|---|---|---|
| bridge/src/transactions/peg_in_confirm.rs, take_1.rs, take_2.rs | ALL (MuSig2 Taproot, and in take paths ECDSA ALL) | Exact finalized input/output templates, plus canonical graph outcome and leaf check |
| bridge/src/transactions/challenge.rs:65–170 | Operator input SINGLE|ANYONECANPAY; additional crowdfunding inputs with ALL|ANYONECANPAY; optional refund output determined later | Exact initial edge, each added input and previous amount/script, crowdfunding minimum, refund amount/script and recipient; no generic wildcard |
| bridge/src/transactions/disprove.rs:92–215 | Input 0 SINGLE; fixed burn amount/script at output 0; output 1 reward script assigned later; separate fraud witness on input 1 | Verify actual committed fraud predicate, burn/reward partition, complete actual transaction and independent reward entitlement |
| bridge/src/transactions/disprove_chain.rs:88–195 | Input 0 SINGLE, later output 1 script assignment; superblock/start-time witness | Verify actual chain-disproof condition, complete actual payout and reward authorization |
| bridge/src/transactions/start_time_timeout.rs:90–226 | Input 0 SINGLE, input 1 NONE; fixed burn and later reward script | Validate canonical timeout and exact final reward recipient/amount |
| bridge/src/transactions/kick_off_timeout.rs:84–164 | SINGLE, later output 1 script assignment | Validate canonical timeout and exact final reward recipient/amount |

The graph's native flexibility is deliberate. It is not evidence that the exact completed transaction was jointly approved by the shadow keys. The pinned bridge/src/transactions/base.rs validate_transaction (130–160) compares the expected input/output prefix, not exact total lengths, version or locktime. merge_transactions (63–92) can append inputs/outputs and replace witness data with a longer witness. Other upstream checks and native consensus matter. Do not treat these helpers alone as a complete QPB settlement predicate. Do not import a serialized private graph or its signature nonce state into a public proof bundle. The source inspection is read-only; no upstream changes or exploit tests.

## Minimal dynamic authorization extension

Fixed graph: full participant approval of exact normal/dispute grants at setup suffices under the stated chain, predicate, historical and PQ assumptions. No fresh settlement signature for that fixed edge.

Dynamic graph: a pre-enrolled authority role signs the independently reconstructed complete actual transaction statement. The policy commits to network/genesis, contract and enrollment identity, edge, role, threshold, roster count and indexed SHA-384 Merkle root. The statement commits to policy ID, actual txid, full raw-transaction digest, verified outcome digest, ordered input outpoints, exact previous output scripts/values and prior proof IDs, ordered output scripts/values and recipient shadow-key IDs, and fee. No arbitrary peer-selected role or wildcard payout. Distinct signature contexts. The receiver independently selects the trusted policy and expected transaction/outcome; the proof only authenticates this exact statement. Merkle path membership and independent SLH signatures must both pass, with distinct indices and keys. The root is computed and authenticated from a checked setup roster; independent SLH signatures are not a threshold signature scheme. The helper can be used with existing participants, without changing scripts, adding transactions or adding a separate consensus service. It does introduce availability dependence on the authorized role for a dynamic payout.

An unknown future permissionless challenger cannot acquire historical authority by supplying a newly generated PQ key. A fraud proof may prove a predicate without proving who is entitled to its reward. If the available evidence for an honest dynamic claimant and a redirected claimant is identical, a deterministic exchange cannot classify them differently. This is a conditional observation limit, not a universal impossibility theorem. A real adapter must establish output-binding entitlement (e.g. an already authorized independent role or a verified outcome relation that uniquely binds the recipient). A local grant from an existing role may veto settlement standing and weaken permissionless liveness. Do not require the losing participant's fresh PQ approval on a native fraud path as the default. If no independent entitlement is available, preserve unknown/quarantine; native BitVM remains usable. No proof of global completeness.

## Test scope

dynamic.ts and dynamic.test.ts implement and exercise the signature subrelation with genuine SLH-DSA using the pinned upstream cryptographic library; synthetic fully specified statements and public test-only key labels. Check thresholds, context, duplicate members, sparse Merkle paths, mutations and independent expected statement. Compare sparse opening metadata against carrying a full roster, explicitly separating signature bytes. This is an authorization helper; the actual BitVM graph/chain/native outcome adapter and recipient binding remain external. No native outcome verification, dynamic standing allocation, end-to-end threshold custody or production security qualification. In particular, genuine burn/sink outputs and withheld grants need explicit versioned standing accounting rather than silently using v1's left-to-right rule or claiming burn destination control.

Dynamic.lean gives conditional exact statement and authority, threshold arithmetic and observation limit. All are abstract lemmas, not refinement of the TypeScript implementation or upstream cryptographic security. Full BitVM-native demonstration, actual calendar integration, production decoder and equivalent four-arm economics remain open.

## Reproduce

Use the same pinned upstream commit and lockfile as QPB-01. Copy dynamic.ts and dynamic.test.ts into upstream/core as qpb-dynamic.ts and qpb-dynamic.test.ts; strict tsc and node --import tsx qpb-dynamic.test.ts. Compile Dynamic.lean with pinned Lean 4.19.0. See separate workflow .github/workflows/qpb01-dynamic.yml. CPU only, synthetic/offline; no wallets or real funds. Push and independent PR CI passed at e1f38fcbcedcef173ce072b4d64aaa3d9c115c70. See RESULTS.md and ../evidence/verified-artifacts.json.
