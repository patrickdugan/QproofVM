# Dynamic grant subrelation qualification

**QPB_DYNAMIC_GRANT_SUBRELATION_PASS.** Both [push](https://github.com/patrickdugan/QproofVM/actions/runs/49275282389) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49275289620) passed strict TypeScript and 47 named controls, six Lean declarations and actual SLH-DSA verification at e1f38fcbcedcef173ce072b4d64aaa3d9c115c70. Both [native/model/Lean regression push](https://github.com/patrickdugan/QproofVM/actions/runs/49275282384) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49275289686) passed at the same tested source. The full bridge integration remains open.

Real independent 2-of-3 and 3-of-4 signature certificates occupy 47,572 and 70,668 canonical JSON bytes respectively. The single 2-of-3 verification samples were 20.47 and 15.18 ms; no timing distribution. Missing authority/outcome or insufficient signers returns missing; incorrect membership, altered signatures, duplicate keys even at distinct valid indices, changed expected input/output/outcome/fee and self-selected fresh keys are rejected. A distinct fully signed statement is rejected against the original expected settlement; a different independently selected expected statement has a different authorization question. This module does not implement observed-rival veto or global consensus, and must be connected to the existing local conflict rule before integration.

## Roster transport cost

| n | k | Merkle depth | Merkle metadata JSON B | Full roster metadata JSON B | Raw signature B |
|---:|---:|---:|---:|---:|---:|
| 2 | 2 | 1 | 957 | 713 | 34,176 |
| 3 | 2 | 2 | 1155 | 783 | 34,176 |
| 4 | 3 | 2 | 1452 | 855 | 51,264 |
| 8 | 6 | 3 | 2937 | 1141 | 102,528 |
| 16 | 11 | 4 | 6009 | 1714 | 187,968 |
| 16 | 2 | 4 | 1552 | 1694 | 34,176 |

Metadata includes the policy in both cases and excludes the same signed statement and signatures. For small rosters and dense quorums, full roster is smaller than independent paths. Only the sparse 2-of-16 example saves metadata, 142 B. It lacks honest-intersection safety for one equivocator. For 3-of-4 (f=1), the full roster saves 597 B relative to the Merkle form; the signature payload dominates either. Prefer full pinned rosters for small conventional contracts, optional Merkle openings for selective disclosure or sparse authorized roles. Multiproofs and caching may change this comparison; not tested. Neither encoding is a threshold-signature primitive.

## Implication for native BitVM

The pinned source has five dynamic roles listed in README.md, including SINGLE or NONE sighashes and later reward script assignments. Fixed grants cannot cover these without a real entitlement rule. A permissionless unknown claimant's self-generated shadow key is insufficient. The minimal dynamic helper uses an already enrolled role, thereby adding possible off-chain signing delay/refusal. This tradeoff is explicit. Actual confirmed transaction decoding, verified native outcome, role eligibility, recipient key possession and versioned sink/standing accounting remain external prerequisites. No dynamic native bridge or proof of quantum security.

## Provenance

Six CI ZIPs were downloaded, SHA256 checked and ZIP integrity verified, covering ten entries. See ../evidence/verified-artifacts.json. The two dynamic JSON receipts and two native JSON receipts are committed along with the two Lean axiom logs; the original deterministic model-result.json matches both downloaded model.json files byte-for-byte. No wallet or private material retained.
