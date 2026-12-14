# QPB-03 | Take2 and closed-catalog lineage

Prepared on qualified QPB-02 commit e8390671a4fffb41d71f994987b45a3d17066ad4. QPB-02 actual Take1 and KickOffTimeout both passed 38 native checks in two independent runs; final downloaded evidence is retained there. This new milestone extends the real constructor harness to Take2 and its ConnectorC assertion tree, and connects native terminal standing to a continuation resolver.

## Verified now

Both [push](https://github.com/patrickdugan/QproofVM/actions/runs/49293234432) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49293283858) at be8dd99a0800421e0d2a61ab64b760c24dfe8c78 passed the 680,081-assertion/113,344-case QPB-02 sink regression, all seven new Lean declarations and strict TypeScript. The new Lean results establish antichain exclusion of descendants, exclusion after append, one-step and finite-history nonincrease, zero-only nonissuance, and missing entitlement rejection, under the explicitly stated external ancestor and accounting premises. Axioms are standard Lean propext, Quot.sound, Classical.choice where reported. This is not a refinement proof for the TypeScript code. Two model archives downloaded and checked by SHA256 and CRC; exact file hashes recorded.

The native jobs were compiling the locked upstream bridge at the observation. No new native outcome claimed. The first scaffold commit fired CI before all files were present; the complete revision fixes that setup issue. The new native campaign is bounded to 12 minutes, with an 18-minute build and 35-minute job limit.

## Candidate implemented

Actual upstream Take2 path uses two verifier MuSig2 leaves, a CSV P2WSH operator path and ConnectorC operator key path. Generate the real ConnectorC assertion leaf tree from upstream's full intermediate commitment key roster and default proof VK. Directly fund exact connectors separately (including equal script addresses on Connector0 and Connector5) on the local regtest node. This is terminal subgraph testing only. No assertion execution or fraud verification is implied by the operator key path.

The new v3 scope pins the exact source sink script and a receiver-selected closed catalog of initial enrollment pins and ordered funding outpoints. Its transaction-ancestry antichain forbids reissuing a sink, zero or mixed descendant while the independent old roots remain retained. A new peer-selected pin cannot replace the receiver pin. The local full-node scanner's complete noncoinbase inventory is a trust premise; the procedure conservatively treats all outputs of a transaction as descendants of all its inputs. It rejects some otherwise valid new issuance, and requires a separate epoch migration rule if wallets legitimately acquire new roots. No inference of omitted historical roots.

The resolver replays terminal cryptographic authorization against the local scan before importing its output proof IDs. It requires verified ancestry and actual canonical spender for each continuation, exact recipient ECC and SLH binding and all positive input shadow owners' authorization. Sink allocation followed by standing destruction is unchanged. The zero-only case requires no positive-owner approval and cannot create standing. Local alternatives can veto an otherwise valid manifest; a missing or unexpected verifier failure is not ignored as an invalid alternative. Unknown on missing evidence and stale chain view, bounded per-replay memo, no peer authority flag.

The planned native campaign uses a partially protected timeout (100,000 standing on 200,000 input) so the actual spendable reward carries zero. It spends that reward with disposable verifier authority, combines it with Take2 payout, creates a new policy sink, and merges the positive outputs. It tests sink/zero/mixed re-enrollment, withholding, signer omission, actual independently signed local rival, reorg and exact continuation amounts. No attempt to spend the upstream burn key or recover any real private key. These are test intentions until the native receipt passes.

## Remaining obligations

Full upstream PegOut and genuine Disprove/DisproveChain remain open. QPB-03 uses the existing verifiers for reward authority; permissionless unknown-challenger entitlement requires a separate output-binding rule and cannot be inferred from native fraud success. No full graph, production parser, global evidence completeness, consensus-enforced PQ payout, real exchange credit ledger or certified cryptographic security. Keep architecture independent, with no EspressoVM or external bridge-service dependency.

See README.md, evidence/ci-status.json and the workflow for exact reproduction. Source and downloaded receipt blobs are verified before advancing the branch.

## Final native qualification

**QPB03_TAKE2_LINEAGE_PASS.** Independent push and PR at be8dd99a0800421e0d2a61ab64b760c24dfe8c78 completed with 72 native checks each, using actual pinned upstream Take2 and KickOffTimeout constructors on Core 31.3. All four CI ZIPs were downloaded and verified against their published SHA-256 digests and ZIP CRCs; native receipts, model results and Lean logs are byte-identical across runs. Both source builds passed. See evidence/ci-final.json.

| Metric | Both runs |
|---|---:|
| ConnectorC assertion leaves | 364 |
| Intermediate commitment keys | 378 |
| Take2 native vsize | 347 vB |
| KickOffTimeout native vsize | 181 vB |
| Shared anchor (2 receipts) | 154 vB |
| Additional graph vbytes | 0 |
| Take2 standing | 399,653 sats |
| Timeout input standing destroyed at sink | 100,000 sats |
| Timeout reward value / standing | 9,991 / 0 sats |
| Zero continuation value / standing | 9,491 / 0 sats |
| Mixed continuation sink standing destroyed | 10,000 sats |
| Mixed surviving standing | 389,653 sats |
| Merge fee standing destroyed | 1,509 sats |
| Final merged standing | 388,144 sats |

The closed-catalog resolver replayed the actual native edges, spent the zero-standing reward, and merged protected outputs without issuance. It rejected descendant re-enrollment, missing zero ancestry, omitted positive-owner signatures and an independently retained valid rival. The hidden-rival control still accepts, as expected for incomplete off-chain evidence. Reorganization controls refused stale views and insufficient depth. All keys and funds were disposable regtest fixtures. The original ECC burn key was never recovered or spent. The ConnectorC tree is the upstream assertion tree using the default VK; direct funding and operator key-path spending do not demonstrate a complete assertion or fraud execution. Full PegOut, Disprove and DisproveChain, permissionless reward entitlement and native PQ settlement remain open.
