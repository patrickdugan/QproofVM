# QPB-06 | Qualified append-only batch enrollment admission

**QPB06_CATALOG_ADMISSION_PASS.** Independent push and PR at 5baf7b23113e563624209f302605479a1e9e5c21 completed successfully. [Push CI](https://github.com/patrickdugan/QproofVM/actions/runs/49328096067) and [PR CI](https://github.com/patrickdugan/QproofVM/actions/runs/49328111481). Both used actual pinned upstream ECC/SLH verification and genuine detached OpenTimestamps paths on isolated Bitcoin Core 31.3. The two downloaded archives passed SHA256 and ZIP CRC checks; the extracted admission and Lean receipts are byte-identical. Initial native campaigns also passed, but two Lean eligibility lemmas initially failed because the arithmetic tactic lacked explicit projections. The corrected proofs passed; evidence/ci-initial.json retains that failure.

## Results

| Quantity | Both runs |
|---|---:|
| Named checks | 35 |
| Exhaustive five-node DAG/root subset cases | 32,768 |
| Admissible / inadmissible antichains | 10,976 / 21,792 |
| Lean declarations | 8 |
| Admitted batches / funding outputs | 2 / 3 |
| Funding transaction | 203 vB |
| Actual OTS carrier transactions | 165 / 154 vB |
| Anchor heights | 103 / 105 |
| Signed batch certificate bytes | 69,756 each |
| Detached timestamp path bytes | 227 each |
| SLH checks on first / second append | 3 / 6 |

The receiver independently retained a prior history head and reviewed the full ordered next batch, then checked actual participant signatures, membership, timestamp inclusion, funding depth and root ancestry. Both original admission IDs and the stable policy namespace survived a second append. Omitted or reordered history, changed certificates, incomplete openings and stale views were refused. Removing the second anchor's confirming block made the full history unavailable while the first epoch remained valid. Restoring the block restored exact catalog admission.

The ancestry model independently enumerated every forward graph on five ordered vertices and every root subset, comparing the implementation with transitive closure. It includes valid sibling issuance and rejection of ancestor/descendant roots. The actual native funding experiment used sibling outputs; it did not exercise every abstract graph on-chain.

## Interpretation and limits

The prospective policy namespace is stable while a retained history pin evolves. The admission ID binds the exact policy, batch and entry, and a candidate append cannot delete the old prefix under the receiver-selected previous pin. This makes future custody integration possible without making every prior signature depend on the latest catalog root. Existing QPB-03 signatures use a different scope and are not migrated. Replays currently reverify the entire history, so signature-check cost grows linearly in admitted batches. Local durable compare-and-swap and authenticated policy selection remain caller responsibilities. A different cutoff or namespace requires an explicit migration rule.

The shared consent certificate is real; the contract descriptors are synthetic metadata. The local full-node inventory and independently reviewed descriptor semantics and initial issuance remain premises. The test proves admission, not native settlement, native fraud execution or native post-quantum payout safety. The historical cutoff is fixed; no assertion about when compromise occurred. QPB-04's native witness-generation failure and other qualified terminal experiments remain unchanged. No external calendar, registry or production wallets.

## Reproduce

Use .github/workflows/qpb06.yml and README.md. Source pins and artifact byte hashes are in evidence/ci-final.json. Exact sanitized receipts and all prior negative evidence are retained. No private keys, wallet state or native signed transaction data in this bundle.
