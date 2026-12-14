# QPB-07 | Stable-scope signed lineage subrelation

**QPB07_STABLE_LINEAGE_SUBRELATION_PASS.** Both [push](https://github.com/patrickdugan/QproofVM/actions/runs/49331392157) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49331407179) at d8c5297b3df35409d5a49ec5b06f1c291520c57f completed successfully. Both downloaded archives passed independent SHA-256 and ZIP CRC checks. Extracted JSON and Lean logs are byte-identical and their exact Git blob hashes are retained.

## Qualification and costs

| Measurement | Both runs |
|---|---:|
| Named checks | 41 |
| Lean declarations | 8 |
| Actual catalog epochs / admitted roots | 2 / 3 |
| Abstract accounting events | 3 |
| Stable prior root/output facts after append | 5 |
| Standing after first event | 90,000 |
| Final surviving standing | 220,000 |
| Standing extinguished at designated sinks | 30,000 |
| Standing extinguished by fees | 0 |
| Catalog / custody SLH checks before append | 3 / 1 |
| Catalog / custody SLH checks for final history | 6 / 3 |
| Canonical signed first event | 24,063 B |
| Canonical signed merge | 47,346 B |
| Zero-only link | 661 B |
| Total raw custody signatures | 51,264 B |

Amounts are satoshi-denominated fixture values. The first event combines admitted 100,000 standing and an explicit zero; sink destruction reduces surviving standing to 90,000. Appending the independent 150,000-standing root preserves the original scope, signed manifest and all five earlier fact identities. The second event consumes both old and new positive ownership with two genuine SLH approvals, assigns 20,000 standing to a sink and leaves 220,000. A subsequent zero-only event requires no positive-owner signature. This satisfies the global accounting identity 250,000 = 220,000 + 30,000 across the chosen fixture event sequence.

## Scope and safety boundary

Actual Core 31.3 funding, complete QPB-06 replay, ECC and SLH setup consent, and detached OTS proofs establish the two catalog admissions. The three later events are receiver-selected **abstract accounting records**, not actual Bitcoin transactions. No native spends of the enrolled roots, BitVM fraud predicates, settlement recognition, recipient-script possession proof on continuation or exchange crediting were performed. The code deliberately uses a fixture-only namespace. The prior native-qualified QPB-03 results and QPB-04 native witness-generation failure remain unchanged.

Stable policy ID and exact admission identity, rather than the latest catalog head, enter each root fact. The receiver still independently selects and fully verifies its retained history head, every descriptor, actual funding and anchor eligibility. Existing v3 signatures remain in their original scope. A production migration rule must separately establish equivalence between old and new admitted facts. Missing evidence remains unknown. Repeated input consumption, altered manifest, changed issuance, incorrect signer set, cross-scope reuse, value inflation and old-head mismatch are rejected. Real anchor depth loss makes the selected current catalog unavailable; an explicitly selected historical prefix can remain eligible. Restoring the active chain restores the same fact identities.

Lean verifies retained lookup/input/manifest equality and signature-verifier result stability under explicit retained-prefix and deterministic-function premises, plus conservation and missing-catalog/event lemmas. An initial proof failed because simplifying the induction hypothesis changed its type. Both initial runtime campaigns passed, and the corrected Lean proof passed on the revised source. The first failure is preserved in evidence/ci-initial.json. The Lean results do not certify cryptographic soundness, native consensus or code refinement.

No private material or signed native spends retained. Next: prospective native adapter interface and certificate-size/verification-cost analysis for compact proofs, keeping local chain/source validation and entitlement as explicit separate premises. See README.md and evidence/ci-final.json.
