#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "${D:?}"
test "$(git -C whir rev-parse HEAD)" = 14d6da4211eda59e65cfd0af5e2dcd89d523edc3
mkdir assisted
git -C whir archive HEAD | tar -x -C assisted
cd assisted
python3 "$src/instrument.py"
/usr/local/cuda/bin/nvcc -O3 -arch=sm_120 -shared -Xcompiler -fPIC "$src/spmv.cu" -o libqpb08.so
export LIBRARY_PATH=$PWD
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo build --locked --release --features parallel -j 3
