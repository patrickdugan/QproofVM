#!/bin/bash
# From QproofVM root, after extracting Q10 and Q11 into $D.
set -euo pipefail
src=$(realpath "$(dirname "$0")")
test "$(node -v)" = v22.16.0
cd "${D:?}"
git clone https://github.com/timechainimmortality/q-proof qp
git -C qp checkout a87198d203ce30a7cd6c1361e1fa200554266688
git -C qp worktree add ../q10 415fe22f85de662fc7afa2a175ae870996ee83dc
curl -fsSL https://registry.npmjs.org/npm/-/npm-10.9.2.tgz | tar xz
for repo in qp q10; do
  node package/bin/npm-cli.js ci --prefix "$repo/core" --ignore-scripts --no-audit --no-fund
done
mkdir -p fixtures
cp research/qproof-10/fixtures.ts q10/core/qproof10-fixtures.ts
(cd q10/core; node --import tsx qproof10-fixtures.ts "$D/fixtures") > noble.json
echo "fc3cf3e8bc02a548eafb07af56e31ddf4c59dc5c9742d6c761478a955adba5c8  fixtures/dag.bin" | sha256sum -c
cargo run --release --locked --manifest-path research/qproof-10/native/Cargo.toml -- fixtures > native.json
curl -fsSL --retry 3 https://bitcoincore.org/bin/bitcoin-core-31.3/bitcoin-31.3-x86_64-linux-gnu.tar.gz -o core.tgz
echo "864a06a5106e437a1b87b3c048cd7f14ee6140555262aae9d0e9e3b7bea87568  core.tgz" | sha256sum -c
tar xf core.tgz
cd "$src/../.."
export BITCOIND=$D/bitcoin-31.3/bin/bitcoind QPB_DRIVER="$PWD/research/qpb-01/driver.py"
core=$D/qp/core
cp research/qpb-05/batch.ts $core/qpb05-batch.ts
cp research/qpb-01/standing.ts $core/qpb-standing.ts
cp research/qpb-06/catalog.ts $core/qpb06-catalog.ts
cp research/qpb-07/custody.ts $core/qpb07-custody.ts
cp research/qpb-07/custody.test.ts $core/qpb07-custody.test.ts
cp research/qpb-02/sink.mjs $core/qpb02-sink.mjs
cp research/qpb-02/sink.d.mts $core/qpb02-sink.d.mts
cp research/qpb-06/timestamp.ts $core/qpb06-timestamp.ts
cd $core
echo '{"extends":"./tsconfig.json","include":["qpb07-*.ts","qpb06-catalog.ts","qpb06-timestamp.ts","qpb05-batch.ts","qpb-standing.ts","qpb02-sink.d.mts"]}' > tsconfig.qpb07.json
./node_modules/.bin/tsc --project tsconfig.qpb07.json --noEmit
TMPDIR=/dev/shm /usr/bin/time -f '%M' -o "$src/evidence/lineage.rss" node --import tsx qpb07-custody.test.ts > "$D/lineage.json"
diff --strip-trailing-cr "$src/../qpb-07/evidence/lineage.json" "$D/lineage.json"
