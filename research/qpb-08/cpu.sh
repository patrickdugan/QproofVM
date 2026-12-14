#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
native=$D/research/qproof-10/native
mkdir -p "$native/examples"
cp "$src/batch.rs" "$native/examples/"
cargo build --release --locked --manifest-path "$native/Cargo.toml" --example batch
/usr/bin/time -f '%M' -o "$src/evidence/batch.rss" "$native/target/release/examples/batch" "$D/fixtures/dag.bin" > "$src/evidence/batch.csv"
bash "$src/measure.sh" cpu
