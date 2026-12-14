#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "$D/assisted"
python3 "$src/assemble.py"
export LIBRARY_PATH=$PWD
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo build --locked --release --features parallel -j 3 --example qpb08
