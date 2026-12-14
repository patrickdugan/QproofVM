#!/usr/bin/env bash
# CPU-only, x86_64 Linux. Use the verified Core 31.3 release and a disposable
# upstream checkout. No Git operations against the user's research branches.
set -euo pipefail
cd "$(dirname "$0")"
out="${OUT:-$PWD/run-receipts}"
mkdir -p "$out"
out="$(realpath "$out")"
test "$(git -C "$UPSTREAM" rev-parse HEAD)" = 415fe22f85de662fc7afa2a175ae870996ee83dc
git -C "$UPSTREAM" diff --quiet HEAD -- core cloud
echo "02e4491d63427e7a92a6b52e0686d5cb2ae530f403465027f97568d414fdb6db  $BITCOIND" | sha256sum --check
lean --version | grep 'version 4.19.0,'
python3 -m unittest -v test_chain
python3 gym.py > "$out/smoke.json"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["passed"]==35' "$out/smoke.json"
npm ci --prefix "$UPSTREAM/core" --ignore-scripts --no-audit --no-fund
npm ci --prefix "$UPSTREAM/cloud" --ignore-scripts --no-audit --no-fund
export SCENARIO="$PWD/scenario.py"
export NO_COLOR=1
(
  cd "$UPSTREAM/core"
  node --version
  npm --version
  ./node_modules/.bin/tsc --version
  npm run typecheck
  npm test | tee "$out/upstream.log"
)
bash stage.sh
(
  cd "$UPSTREAM/core"
  QPROOF_TEST_ALG=SLH-DSA-SHA2-128f node --import tsx --test qproofvm-*.test.ts | tee "$out/fixtures.log"
  node --import tsx campaign.ts > "$out/replay.json"
)
bash formal.sh "$out/replay.json" | tee "$out/lean.log"
if grep -q sorryAx "$out/lean.log"; then exit 1; fi
python3 summarize.py "$out"
