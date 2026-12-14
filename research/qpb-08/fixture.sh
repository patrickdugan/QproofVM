#!/bin/bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
export BITCOIND=$D/bitcoin-31.3/bin/bitcoind QPB_DRIVER=$src/../qpb-01/driver.py
cd "$D/qp/core"
cp "$src/compact.ts" qpb07-compact.ts
cp "$src/hybrid.ts" qpb07-hybrid.ts
sed -e '1i import {campaign} from "./qpb07-compact";' \
    -e '/const final=ok/a\ await campaign([p,second.s,ad2.head,hs,ds,[e1,e2,e3],live],[l1,l2,l3],final);' \
    qpb07-custody.test.ts > qpb07-compact.test.ts
./node_modules/.bin/tsc --project tsconfig.qpb07.json --noEmit
TMPDIR=/dev/shm node --import tsx qpb07-compact.test.ts > "$D/extended.json"
cp compact.json "$src/evidence/"
if [ -n "${QPB_LOCAL_BINARY:-}" ]; then cp hybrid.json "$src/evidence/"; fi
