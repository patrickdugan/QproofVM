#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"
out="$root/research/qproof-09/run-receipts"
mkdir -p "$out"
sha256sum -c research/qproof-07/evidence/SOURCES.sha256
sha256sum -c research/qproof-07/evidence/RESULTS.sha256
OUT="$out/q07" bash research/qproof-07/run.sh
python3 research/qproof-09/stage.py "$root" "$UPSTREAM/core"
export SCENARIO="$root/research/qproof-07/scenario.py"
(
 cd "$UPSTREAM/core"
 ./node_modules/.bin/tsc --project tsconfig.qproofvm.json --noEmit
 node --import tsx campaign.ts > "$out/profile-replay.json"
)
python3 -c 'import json,sys; x=json.load(open(sys.argv[1])); print(json.dumps({"status":"QPROOF09_PRIMITIVE_PROFILE_PASS","profiles":x["primitiveProfiles"],"scope":"direct regtest.ts hashes plus noble SLH compression calls; not all library-internal operations"},indent=2,sort_keys=True))' "$out/profile-replay.json" | tee "$out/profile.json"
