# QPB-05 | Batch setup consent qualification

**QPB05_BATCH_CONSENT_PASS.** Independent [push](https://github.com/patrickdugan/QproofVM/actions/runs/49321545523) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49321605536) passed strict TypeScript, 53 named checks, 127 independently signed count-one positive verifications, seven batch sizes and six Lean 4.19.0 declarations at 711e94f25b9e3c87b3823983805a4e6a67e0d815. Genuine upstream ECC and SLH-DSA verification used only public test-key fixtures. Earlier native Disprove witness-generation failure remains recorded; QPB-04P separately qualified actual enrollment and the missing native outcome boundary in both runs.

## Actual cryptographic costs

A common ordered roster of one operator and two verifiers signs the exact batch root, scope and count. Each entry binds the exact descriptor digest, contract identity and ordered funding outpoints. All approvals are required once per batch; membership is proved for each requested entry. The baseline is the same relation evaluated with one contract per certificate, not a measured legacy QPB wire format.

| Contracts | Individual JSON B | Batch JSON B | Opening B | Batch verify ms, push / PR | Individual verify ms, push / PR |
|---:|---:|---:|---:|---:|---:|
| 1 | 70,196 | 70,194 | 408 | 25.65 / 33.48 | 21.28 / 21.74 |
| 2 | 140,391 | 70,799 | 506 | 21.72 / 21.00 | 41.99 / 42.08 |
| 4 | 280,781 | 72,209 | 605 | 20.00 / 20.06 | 83.57 / 77.22 |
| 8 | 561,561 | 75,425 | 704 | 22.14 / 21.67 | 154.35 / 153.24 |
| 16 | 1,123,121 | 82,656 | 803 | 20.96 / 20.01 | 314.80 / 308.76 |
| 32 | 2,246,241 | 98,704 | 902 | 22.10 / 21.66 | 614.18 / 613.23 |
| 64 | 4,492,481 | 133,968 | 1,001 | 22.12 / 22.27 | 1226.37 / 1229.99 |

At 64 entries, the total certificate/opening payload decreases from 4,492,481 to 133,968 bytes (97.02% savings). The exact raw PQ signature cost changes from 192 signatures (3,280,896 bytes) to 3 (51,264 bytes). This is shared signing over one authenticated message, not a signature aggregation primitive or SNARK. The measured batch verification call checks all 64 openings and three ECC/SLH approvals; the individually signed baseline verifies all 64 separate certificates. The observed speed ratios are 55.44 and 55.24; single timing samples, no throughput distribution.

A cold receiver with one entry of the 64-entry batch needs 70,788 bytes of the measured certificate/opening representation. An opening alone is 1,001 bytes if the recipient already holds the common certificate. The receiver still verifies signatures in each API call; persistent verified-cache reuse is unimplemented. The benchmark excludes full descriptor bytes, initial chain evidence and OTS path overhead from both arms. The descriptors are synthetic metadata; native validity and standing issuance are not certified.

## Trust and composition

Setup checks the full list for distinct contract IDs and nonoverlapping funding within the batch. The local receiver must independently select the exact reviewed header. A selective opening cannot establish nonoverlap outside its batch, native graph semantics or prior root history. Existing closed-catalog ancestry rules remain necessary. The anchor digest binds the complete signed certificate but is not an actual timestamp; separate OTS admission must verify its existence before a receiver-selected cutoff. No dynamic entitlement, native payout covenant, production parser, global evidence completeness or quantum security margin is claimed.

Mutated root/scope/role/keys/signatures and altered entry/index/path are rejected. All-member approval, ordered funding, odd count padding, missing evidence and cross-batch controls pass. Lean proves conditional exact-list approval and membership, independent native outcome and entitlement requirements, and the signature-count inequalities. It does not prove hash collision resistance or cryptographic soundness.

## Reproducibility

Both downloaded archives passed independent SHA256 and CRC checks. Their exact JSON receipts and identical Lean log are committed, with file digests, tested source and CI metadata in evidence/ci-final.json. Source and receipt Git blobs are verified before remote update. No secrets, wallet state or transaction signing. The preceding qualified actual native fixtures remain untouched.
