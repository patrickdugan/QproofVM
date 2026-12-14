# QPROOF-08 | Lossless compact custody transport

Base 4a2c43aa2e931d50621c841799794c926365a874. QPROOF-07 gates G0-G5 passed at that revision, G6 specified only. Final push and PR Actions runs 49215534957 and 49215540241 confirmed success. Independent QproofVM; regtest only.

## Motivation

The retained baseline carries 336,819 bytes. It verifies seven receipts and seven direct SLH signatures (including the signed zero), for 14 SLH-DSA-SHA2-128f signature occurrences in the normal three-link fixture. Each signature is 17,088 raw bytes and 22,784 base64url characters. Thus 318,976 of the previous wire bytes (94.70%) are PQ signature text, and just removing the base64 expansion has approximately 79,744 bytes of savings before framing. These are arithmetic estimates based on Q07, not new measured results.

Before implementing a succinct proof backend, measure a lossless transport baseline. A compressed proof must be compared against the best explicit witness, not only verbose JSON.

## Experimental envelope

Magic QPVMBIN1, big-endian u32 skeleton length and table count, canonical UTF-8 JSON skeleton, concatenated unique 17,088-byte signature records. Only full-size canonical base64url strings in the pq/signature fields are interned. References are JSON integer tokens assigned in first-occurrence order during sorted-key traversal. All other strings, including malformed short signature controls, are preserved. The existing Q07 schema is the authoritative admitted bundle. Decode reconstructs the original canonical bytes before invoking its existing decoder; re-encoding must match the entire frame.

Both compact and reconstructed data have a 4 MiB cap. Count and length checks precede table access. Explicit expansion accounting rejects reference amplification before serializing the expanded JSON. The signature table is an encoding, not a proof. Every signature and semantic relation is still verified in the existing Q07 DAG. No change to signed bytes, roots, program, scope, bundle digest, conflict semantics or trust. There is no change to upstream Type B compatibility, chain validation or native Bitcoin settlement.

## Test

A staging script instruments a disposable copy of the Q07 campaign, leaving historical files and hashes intact. It runs actual fresh Core 31.3 regtest and real SLH-DSA, compares canonical bytes, current verdict and work for both profiles, measures seven encode/decode samples, and compares size against gzip level 9 as a reference (not a protocol decoder). Negative controls include malformed frame, UTF-8, duplicate keys/table entries, unused entries, malformed references, expansion cap, and corruption of a raw authorization signature. Crypto corruption can decode but must fail unchanged replay. Both push and PR CI passed. See REPORT.md and ci-final.json for exact measured results and tested source hashes.

Reproduce using the Q07 pinned upstream/Core/Lean setup, then run `UPSTREAM=/absolute/path/to/disposable/upstream bash research/qproof-08/run.sh`. The workflow pins the same dependencies and runs all Q07 regressions before the new instrumented campaign. Retain only sanitized metrics. No private keys, raw wallets or datadirs.

## Further research

The G6 recursive relation binds exact regtest claims to funding block hash and full raw transaction digest. If a transaction with the same txid is re-mined in a different block, existing recipient/root claims become invalid under a new scan, and descendants may require fresh binding and authorizations. Distinguish this from the already tested tip extension or replacement by a different txid. A future portable authorization statement could separate stable signed transaction intent and selected-chain inclusion evidence, subject to review of witness binding, epoch, enrollment timing and recipient identity. Do not change the relation silently while compressing it.

A future PQ-sound proof must include all signature checks or explicitly state externally authenticated premises, conflict enumeration, exact cache/work semantics, catalog/timestamp validation, and the receiver-selected chain/evidence view. No proof system or succinctness claim in this milestone.
