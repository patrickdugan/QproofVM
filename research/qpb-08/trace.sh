#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "$D/assisted"
export LD_LIBRARY_PATH=$PWD RAYON_NUM_THREADS=2
bin=target/release/examples/qpb08
scratch=$(mktemp -d /dev/shm/qpb08-trace-XXXXXXXX)
for label in ledger fors hmsg; do
  data=$D/fixtures/dag.bin
  if [ "$label" = ledger ]; then data=$D/qp/core/statement.bin; fi
  QPB_TRACE=1 "$bin" "$data" . "$label" > "$label.trace.json" 2> "$scratch/$label.trace"
  cp "$scratch/$label.trace" "$label.trace"
  grep -E 'commit_matrix|dft' "$label.trace" | sed -E 's/^.*INFO +//' > "$src/evidence/$label.spans"
done
QPB_VERIFY=ledger.proof.bin "$bin" ledger.public.bin . ledger
cp ledger.{proof,public}.bin "$src/evidence/"
