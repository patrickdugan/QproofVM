#!/usr/bin/env bash
# UPSTREAM must be a disposable checkout of pinned Q-Proof.
set -euo pipefail
cd "$(dirname "$0")"
test "$(git -C "$UPSTREAM" rev-parse HEAD)" = 415fe22f85de662fc7afa2a175ae870996ee83dc
core="$UPSTREAM/core"
for pair in 04:dag 05:projection 06:bounded; do
  for suffix in ts test.ts; do
    cp "../qproof-${pair%:*}/dag.$suffix" "$core/qproofvm-${pair#*:}.$suffix"
  done
done
cp ../qproof-06/wire.ts "$core/qproofvm-wire.ts"
cp ./*.ts "$core/"
cd "$core"
echo '{"extends":"./tsconfig.json","compilerOptions":{"strict":true},"include":["*.ts"]}' > tsconfig.qproofvm.json
./node_modules/.bin/tsc --project tsconfig.qproofvm.json --noEmit
