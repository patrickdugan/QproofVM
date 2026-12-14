#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
out=$src/evidence
cd "$D/assisted"
scratch=$(mktemp -d /dev/shm/qpb08-log-XXXXXXXX)
export LD_LIBRARY_PATH=$PWD:/usr/lib/wsl/lib RAYON_NUM_THREADS=2 SHA256_BENCH_PROFILE=1
unset QPB_CUDA QPB_COMPARE QPB_REPEAT
case "$1" in
  cpu) export QPB_REPEAT=1 ;;
  cuda) export QPB_CUDA=1 QPB_REPEAT=1 ;;
  compare) export QPB_CUDA=1 QPB_COMPARE=1 ;;
  *) exit 2 ;;
esac
for label in ledger fors hmsg; do
    f=$D/fixtures/dag.bin
    if [ "$label" = ledger ]; then f=$D/qp/core/statement.bin; fi
    stem=$1-$label
    /usr/bin/time -f 'rss_kib=%M' target/release/examples/qpb08 "$f" . "$label" > "$stem.json" 2> "$scratch/$stem.log"
    cp "$scratch/$stem.log" "$stem.log"
    grep -E '^(pk_bytes|witness_us|warm_prove_us|rss_kib|device_bytes|phase=(witness_pcs_commit|commit_base_plain|outer_sumcheck|inner_sumcheck|r1cs_multiply_vec|pcs_open_plain) )' "$stem.log" > "$out/$stem.log"
    python3 -m json.tool "$stem.json" > "$out/$stem.json"
done
