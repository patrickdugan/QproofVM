# QPB-02 | Terminal edge integration, sink kernel qualified

Source 85d902a3d352a3f3bfb25070206d64f654f420e1. The new branch is stacked on QPB-01 and leaves its verified receipts, upstream audit, QPVM and EspressoVM untouched. Both model jobs passed, strict TypeScript passed in both workflows, and both native jobs were at the upstream bridge build stage when this receipt was recorded. No actual upstream Rust constructor execution or new Core native result is claimed. See [push CI](https://github.com/patrickdugan/QproofVM/actions/runs/49289483598) and [PR CI](https://github.com/patrickdugan/QproofVM/actions/runs/49289491079).

## Implemented and verified

The new sink allocation kernel first allocates across ordered capacities, including sinks, using the QPB-01 greedy rule. It then destroys the amount allocated to each independently designated sink. Define retained R, sink destruction D, fee destruction F and initial standing S. The formal relation is R+D+F=S; F is bounded by the actual fee when initial standing is bounded by input value. No reallocation of a sink's share to a later reward. A zero-standing input alone cannot create standing.

Both jobs independently evaluated 113,344 bounded cases and 680,081 assertions each. Seven Lean 4.19.0 declarations and two concrete examples compiled, with only standard propext and Quot.sound where needed. The two downloaded model ZIPs passed SHA256 and CRC checks; their model JSON and Lean logs matched byte-for-byte. Evidence files and hashes are retained.

| Model | Input standing | Sink destruction | Fee destruction | Remaining standing |
|---|---:|---:|---:|---:|
| Full timeout example (200,000 sats value) | 200,000 | 189,827 | 182 | 9,991 |
| Partial timeout, same capacities | 100,000 | 100,000 | 0 | 0 |
| Mixed inputs | 120,000 | 100,000 | 0 | 20,000 |

The timeout examples use the pinned source's 95% sink allocation and nominal 182-sat fee. They are model outputs, not measured native transactions.

Source inspection at BitVM c620dbfaacebdf778e765a6681985350389973b1, bridge/src/scripts.rs: generate_burn_script returns the pay-to-public-key script for the constant UNSPENDABLE_PUBLIC_KEY, then generate_burn_script_address wraps it in P2WSH. SHA256 of the exact 65-byte-key push followed by CHECKSIG yields the output script `00205fd7370835e2e8fdbf7b0ed32ddfebe40491c22876c901f127275711d29ea953`. This is a source-derived public identifier, not proof of consensus unspendability. The receiver uses its locally authenticated template pin, including the exact sink script. The native harness separately compares the output with the source constructor. A production adapter must authenticate the source-derived template and sink designation at setup; a peer-supplied pin is insufficient.

## Native integration implemented, not yet qualified

The Rust example calls the actual pinned upstream Take1 and KickOffTimeout constructors and MuSig2 presigning functions, with generated disposable operator/verifier keys and Winternitz public keys. The Python driver funds the exact connector outputs on an isolated Core node, and the TypeScript receiver enrolls the fixed template and single normalized dynamic reward slot with three ECC and three SLH approvals. A shared OTS marker binds both signed receipts. The receiver reconstructs the expected statement from independently acquired local raw-chain data and pinned policy; checks exact funding, canonical spender, template and selected witness script; uses existing verifier-role PQ grants on the timeout path. The role is 2-of-2 existing verifiers, with recipient restricted to one of them. This is an explicit experimental entitlement policy, not a new threshold-signature primitive or permissionless claimant proof. No fresh operator approval for that dynamic path. No additional graph vbytes by design; actual native costs pending qualification.

The initial CI failed before Rust build on TypeScript's inferred optional result.output. Corrected the discriminated result tag and used exact BigInt timeout split arithmetic. Both corrected typechecks passed. Both native jobs have a bounded 18-minute Rust build and 30-minute overall timeout. At handoff the build steps have not completed; no native pass, vsize, OTS execution, or end-to-end acceptance claim. Current test gate is QPB02_SINK_MODEL_PASS_NATIVE_NOT_QUALIFIED.

## Next gates

1. Collect actual native outcome for this exact source, repair genuine build/runtime blockers if any, preserve failure logs. The direct funding harness qualifies terminal subgraphs only, not a complete bridge history.
2. Extend the source-backed constructor harness to Take2 using actual ConnectorC, and to Disprove/DisproveChain with real independently established assertion/header predicate evidence. Pinned upstream native dispute tests have ignored cases; never replace them with a host validity flag. Native header-predicate execution is not equivalent to a full chain bridge proof.
3. Connect typed sink-zero proof IDs to a custody resolver that prevents re-enrollment within the same policy/lineage. Preserve local equivocation, missing evidence and cutoff rules. Add a complete pin-acquisition/authority adapter and keep the core independent.
4. Maintain conditional standing versus native payout separation, and compare real costs only after observed runs.

Only sanitized receipts and source metadata are committed. No private wallet files or secrets.

## Final native qualification

**QPB02_UPSTREAM_TERMINAL_EDGES_PASS.** Both original in-flight push and PR runs completed successfully at the exact tested source 85d902a3d352a3f3bfb25070206d64f654f420e1. 38 native checks per run; actual upstream bridge builds finished in 4m15s and 4m32s. The complete native JSON receipts matched byte-for-byte on independently generated disposable fixtures. Both native ZIPs and both model ZIPs were downloaded, checked by SHA256 and CRC, and their file hashes verified. See evidence/ci-final.json. This supersedes the historical pending status above.

| Measured metric | Both runs |
|---|---:|
| Take1 native transaction | 380 vB |
| KickOffTimeout native transaction | 181 vB |
| Shared anchor (2 receipts) | 154 vB |
| Extra graph bytes | 0 vB |
| Take1 setup JSON | 71,375 B |
| Timeout setup JSON | 70,289 B |
| Dynamic 2-of-2 verifier grant | 47,471 B |
| Detached timestamp paths | 265 / 263 B |
| Take1 retained standing | 399,620 sats |
| Timeout retained reward standing | 9,991 sats |
| Timeout sink destruction | 189,827 sats |
| Timeout fee destruction | 182 sats |

These are actual Core-confirmed terminal spends constructed and MuSig2-signed by the pinned upstream Rust crate, funded directly at their connectors. The fixed Take1 uses no online shadow approval. The timeout uses two existing verifier shadow signatures and a constrained enrolled reward recipient. The native setup uses one additional shared anchor transaction; amortized anchor is 77 vB per receipt for this two-edge batch. Both immature spends were refused, mature spends mined, missing/altered evidence refused, stale snapshot and depth loss rejected, and reconsideration restored the exact grant. No full PegOut, Take2, Disprove/DisproveChain, permissionless reward entitlement, global conflict completeness or native PQ settlement is qualified. This milestone does not alter either upstream repository.
