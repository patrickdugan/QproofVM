# QPB-04P | Actual enrollment preflight qualified

Both independent runs at d3da3bef5247cb8d5c9de62e5b0763137f6e710f passed: [push](https://github.com/patrickdugan/QproofVM/actions/runs/49313855062), [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49313920726). The actual upstream setup/presigning example compiled with the existing lockfile and generated the full 364-leaf ConnectorC tree with 378 commitment keys. Core 31.3 confirmed the funding and timestamp, and the existing verifier checked the exact enrolled template, participant ECC/SLH consent and historical cutoff.

| Metric | Both runs |
|---|---:|
| Native preflight checks | 29 |
| Funding | 319 vB |
| Shared timestamp carrier | 154 vB |
| Setup receipt | 70,586 B |
| Detached OTS proof | 227 B |
| Accounting regression assertions | 680,081 |
| Lean declarations | 7 |

The native campaign ends at enrollment. A valid independently signed synthetic reward grant passes the grant subrelation while the settlement verifier still returns missing in the absence of native outcome evidence. Missing enrollment or timestamp, altered approval, stale view and depth loss are separately checked; restoration of the anchor does not change the missing settlement verdict. No fraud transaction was constructed, broadcast or mined.

This qualifies the actual setup ceremony and fail-closed evidence boundary. Prior native witness-generation failure remains in QPB-04 evidence, and native Disprove/DisproveChain, assertion publication and permissionless reward entitlement remain open. The selected setup pin and historical cutoff are independent local premises.

All four downloaded archives passed digest/CRC checks, with identical extracted native/model/Lean files in both runs. The evidence directory retains exact sanitized files and source/receipt hashes. No keys or wallet data retained.
