#!/bin/bash
# Launch under the host scheduler only after successful CPU runs.
set -euo pipefail
export D=${D:-$(realpath ../qpb08-build)}
src=$(realpath "$(dirname "$0")")
out=$src/evidence
for label in ledger fors hmsg; do test -s "$out/cpu-$label.json"; done
cd "$D"
echo "fc3cf3e8bc02a548eafb07af56e31ddf4c59dc5c9742d6c761478a955adba5c8  fixtures/dag.bin" | sha256sum -c
echo n,repeat,hmsg_pack_ms,h2d_ms,kernel_ms,d2h_ms,total_ms,device_bytes,global_used_bytes > "$out/slh.csv"
/usr/bin/time -f '%M' -o "$out/slh.rss" ./slh fixtures/dag.bin >> "$out/slh.csv"
bash "$src/measure.sh" compare
bash "$src/measure.sh" cuda
