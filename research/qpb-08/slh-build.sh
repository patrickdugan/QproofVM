#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "$D"
python3 - <<'PY'
import re
from pathlib import Path
s=Path('research/qproof-11/components.rs').read_text()
with open('constants.h','w') as f:
    for name in ['K','IV']:
        values=re.search(r'const '+name+r':.*?=\[([^]]+)\]',s)[1]
        print('__device__ __constant__ U '+name+'[]={'+values+'};',file=f)
PY
/usr/local/cuda/bin/nvcc -O3 -std=c++17 -arch=sm_120 -I. "$src/slh.cu" -lcrypto -o slh
