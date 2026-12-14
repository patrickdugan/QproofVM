# QPROOF-07 | Bitcoin Core regtest custody gym

Baseline QPROOF-06: 7c3a44b6f2891104eef6c090dd787ed2e781fb3d. This is the standing/custody track, independent from the active QPVM computation-contract track and EspressoVM. See [GATES.json](GATES.json) and [PROMPT.md](PROMPT.md).

## Prepared gym

`chain.py` is a dependency-free bounded raw-block reader for isolated Core regtest. It scans every active block from the pinned regtest genesis; recomputes header hash, previous linkage, fixed regtest target, stripped txid, transaction Merkle tree and exact branch; tracks confirmed input spenders and rejects duplicate txids/inputs. Its immutable snapshot records a local view digest and exposes only selected transaction evidence. It requires an unpruned, independently configured **full validating node** and a stable active tip. It is not a standalone consensus implementation or a production SPV trust model. Witness commitments, script validity, coinbase maturity and chain selection are delegated to the local Core node. Historical inclusion is distinct from current unspent status.

`test_chain.py` uses genuine genesis bytes and structurally valid synthetic blocks. Its test transactions are not claimed consensus-valid. `gym.py` creates a fresh isolated temporary regtest node, mines maturity, funds a disposable wallet output, confirms A, rolls back A, confirms competing B on a same-height alternative branch, and extends the tip. It checks exact raw bytes, confirmed spentness against Core, Merkle proof binding and stale snapshot rejection. It never starts an external peer or uses existing wallet data. All transactions are regtest only.

Pin Bitcoin Core 31.3 linux x86_64 archive hash as in GATES.json, consistent with the independent contract-track's already verified Core release. The workflow fetches and checks the archive before execution. Other platforms may use a verified build of 31.3 via BITCOIND. No real funds, secret keys, cookies or wallets are exported.

## Commands

```sh
cd research/qproof-07
python3 -m unittest -v test_chain
BITCOIND=/path/to/verified/bitcoind python3 gym.py
```

CI workflow: `.github/workflows/qproof07-gym.yml`. G0 smoke passed at tested source 7df0715760b102360907b6d9965e77c466dd57e7 on [Actions run 49211987059](https://github.com/patrickdugan/QproofVM/actions/runs/49211987059): 10/10 stdlib tests, verified Core 31.3 archive and 35/35 actual regtest checks. Both competing branches reached height 105; rollback returned to height 102, extension reached 106. See ci-g0.json for exact log-derived receipt and source blob hashes. G1-G5 are NOT_RUN.

## Critical compatibility boundary

Pinned upstream Q-Proof supports mainnet, testnet4 and signet, **not regtest**. The v2 custody adapter currently accepts only test-only mainnet-format synthetic snapshots. Do not relabel actual regtest transactions or receipts as production mainnet, signet or testnet4. Implement an explicit, versioned regtest-only chain/enrollment adapter with the regtest genesis in the signed scope and distinct test-only timestamp semantics. Reusing upstream cryptographic primitives is appropriate; upstream Type B wire compatibility is a separate test gate. QPROOF-06 real upstream cryptographic fixtures remain a regression control.

Local chain facts and off-chain enrollment/conflict facts are independent trust boundaries. A full chain scan does not reveal privately withheld shadow receipts or alternate custody links. Chain evidence can show confirmed spentness and reorgs, not global standing completeness or native PQ payout authority.

## Output contract

G0 is the scaffold smoke. G1-G5 are the actual campaign gates; G6 is optional. Keep each as PASS/FAIL/BLOCKED/NOT_RUN with exact evidence. Return QPROOF07_REGTEST_DAG_PASS only if G0-G5 pass. Never label the smoke alone as complete QPROOF-07. Bound work to 4 CPU-only hours, isolated chains of at most 256 blocks per scenario, 256 adversarial cases and 4 MiB wire admission. Record skipped gates and useful negative results. No changes to the parallel research/qproofvm-01 branch.

Commit and push results to the named branch and verify remote hashes. Keep only scrubbed receipts, exact commands, dependency versions and test status. No wallet files, temporary datadir, RPC cookie, private keys or production records.

### Additional trust notes

`Snapshot.status` reports whether a confirmed spend was observed for a known historical output. It does not classify script-level spendability, OP_RETURN outputs, coinbase maturity or mempool spends. The native smoke cross-checks a normal wallet-funded output with `gettxout(..., false)`. A stable-tip check is a point-in-time check; use a fresh view or recheck immediately before consuming a current-state verdict. All cryptographic/chain conclusions remain scoped to the locally validated chain; the peer cannot provide its own trust pin. Direct local object interfaces require separate admission checks.
