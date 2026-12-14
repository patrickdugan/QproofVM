#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"
out="$root/research/qproof-08/run-receipts"
mkdir -p "$out"
# Preserve the Q07 runner, verify all of its original source and results first.
sha256sum -c research/qproof-07/evidence/SOURCES.sha256
sha256sum -c research/qproof-07/evidence/RESULTS.sha256
OUT="$out/q07" bash research/qproof-07/run.sh
python3 research/qproof-08/stage.py "$root" "$UPSTREAM/core"
export SCENARIO="$root/research/qproof-07/scenario.py"
(
 cd "$UPSTREAM/core"
 ./node_modules/.bin/tsc --project tsconfig.qproofvm.json --noEmit
 node --import tsx campaign-compact.ts > "$out/compact-replay.json"
)
python3 -c 'import json,sys; x=json.load(open(sys.argv[1]))["compactStudy"]; assert x["status"]=="QPROOF08_COMPACT_TRANSPORT_PASS"; print(json.dumps(x,indent=2,sort_keys=True))' "$out/compact-replay.json" | tee "$out/compact.json"
