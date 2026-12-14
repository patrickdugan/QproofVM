#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "$D/binius"
test "$(git rev-parse HEAD)" = 487127b4af96f5d0c0bf2c960fcd0c706ef13b11
cp "$src/Binius.lock" Cargo.lock
export RUSTFLAGS="-Ctarget-cpu=native" RAYON_NUM_THREADS=2
cargo +stable build --release -p binius-examples --locked -j 3
for n in 503 1271; do
  /usr/bin/time -v target/release/binius-examples sha256 prove --message-len "$n" > "$D/binary-$n.log" 2>&1
done
