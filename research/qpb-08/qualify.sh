#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
export QPB_LOCAL_BINARY="$D/assisted/target/release/examples/qpb08"
export LD_LIBRARY_PATH="$D/assisted:/usr/lib/wsl/lib"
bash "$src/fixture.sh"
bash "$src/cpu.sh"
bash "$src/trace.sh"
python3 "$src/check.py"
