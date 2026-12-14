#!/bin/bash
# Requires prepare.sh, pinned WHIR clone and Lean 4.19.0 as "lean".
set -euo pipefail
src=$(realpath "$(dirname "$0")")
out=$src/evidence
lean --version | grep -F 'version 4.19.0'
lean "$src/../qpb-07/Lineage.lean" > "$out/lean.log"
diff --strip-trailing-cr "$src/../qpb-07/evidence/lean.log" "$out/lean.log"
cd "$D"
cp lineage.json native.json "$out/"
test "$(git -C whir rev-parse HEAD)" = 14d6da4211eda59e65cfd0af5e2dcd89d523edc3
cp research/qproof-11/components.rs whir/examples/qproof11.rs
(cd whir && cargo build --locked --release --features parallel --example qproof11 -j 2)
export RAYON_NUM_THREADS=2
for label in fors hmsg; do
  /usr/bin/time -f '%M' -o "$out/$label.rss" whir/target/release/examples/qproof11 fixtures/dag.bin . "$label" > "$out/$label.json"
done
