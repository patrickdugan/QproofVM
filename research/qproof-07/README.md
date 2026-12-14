# QPROOF-07 | Core-backed custody replay

**QPROOF07_REGTEST_DAG_PASS** for the isolated regtest contract in
[GATES.json](GATES.json). See the [report](REPORT.md), [gate status](STATUS.json),
[receipts](evidence/), [optional proof specification](PROOF-INTERFACE.md) and
[original research prompt](PROMPT.md). QPROOF-06 remains the separate upstream
compatibility control. Bitcoin Core settles transactions. The local verifier
assigns standing under a policy.

## Reproduce on x86-64 Linux

Run from the repository root with Git, curl, tar, zstd, Python 3.12, Node 22.16.0
or the recorded Node 24 version, and npm. Use absolute paths and a disposable
checkout for upstream because staging adds untracked TypeScript files there.
Both `npm ci` invocations use upstream lockfiles with lifecycle scripts disabled.

```bash
set -euo pipefail
sha256sum -c research/qproof-07/evidence/SOURCES.sha256
sha256sum -c research/qproof-07/evidence/RESULTS.sha256
tmp=$(mktemp -d)
export UPSTREAM="$tmp/upstream" npm_config_cache="$tmp/npm"
git clone https://github.com/timechainimmortality/q-proof.git "$UPSTREAM"
git -C "$UPSTREAM" checkout --detach 415fe22f85de662fc7afa2a175ae870996ee83dc
curl -fsSL --retry 3 https://bitcoincore.org/bin/bitcoin-core-31.3/bitcoin-31.3-x86_64-linux-gnu.tar.gz -o "$tmp/core.tar.gz"
echo "864a06a5106e437a1b87b3c048cd7f14ee6140555262aae9d0e9e3b7bea87568  $tmp/core.tar.gz" | sha256sum -c
tar -xzf "$tmp/core.tar.gz" -C "$tmp" bitcoin-31.3/bin/bitcoind
export BITCOIND="$tmp/bitcoin-31.3/bin/bitcoind"
curl -fsSL --retry 3 https://github.com/leanprover/lean4/releases/download/v4.19.0/lean-4.19.0-linux.tar.zst -o "$tmp/lean.tar.zst"
echo "6fe3ce97a58f44e2b3567d455b994eacec5bfe9ae7774f2a573444480ba813fe  $tmp/lean.tar.zst" | sha256sum -c
tar --zstd -xf "$tmp/lean.tar.zst" -C "$tmp"
export PATH="$tmp/lean-4.19.0-linux/bin:$PATH"
cd research/qproof-07
timeout 4h bash run.sh
```

`run.sh` starts with the two original G0 commands below and then runs the
remaining checks. The historical [G0 CI receipt](ci-g0.json) covers smoke only.

```bash
python3 -m unittest -v test_chain
BITCOIND="$BITCOIND" python3 gym.py
```

The integrated driver starts fresh local, peerless, cookie-authenticated nodes
using temporary datadirs. The smoke and custody scenarios are independent.
Disposable wallets are removed on exit. Never point this harness at a funded
wallet or external RPC. Only `smoke.json`, `replay.json` and `suite.json` from
ignored `run-receipts/` are intended for publication. Fresh keys, txids, blocks,
digests, signature-dependent transaction lengths and timings vary. Compare
gate outcomes, accounting and work with the checked-in receipts. To verify the
retained trace with just Lean and Python, run
`bash formal.sh "$PWD/evidence/replay.json"` here.

## Receiver interface

1. Obtain `Scan` via a trusted local channel as in `scenario.py`. Use
   `scan_active`, `Snapshot.export` and `Snapshot.status` followed by
   `require_current`. Retain the verifier's export pin and supply a callback
   which rechecks that exact snapshot against Core. Never derive a trust
   pin from the peer. The full scanner enforces at most 256 active blocks.
2. Select Policy, catalog and timestamp pins, local rival index and its
   commitment independently. Call `decodeBundle(bytes)` before building
   `new Dag(chain, policy, pins, decoded, local, budget)`. Local object APIs
   are trusted. Catch admission errors with `classify` from `regtest.ts`.
3. Call `historical(outpoint)` to resolve under the frozen scan or
   `current(outpoint)` to recheck the tip and return confirmed spentness
   separately. A stale scan requires a new local view. Use `project(outpoint)`
   for dependency transport after historical verification. It preserves the
   entire timestamped catalog and relevant rivals. `expected` prepares the
   manifest for local signers. Neither helper asserts global availability.
4. Treat an operational failure as a stop. Do not turn unknown standing into
   zero. A current verdict only describes its check instant. Revalidate before use.
