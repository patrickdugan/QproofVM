# QPROOF-07 | Core-backed custody and failure semantics

**QPROOF07_REGTEST_DAG_PASS** · CPU only · disposable Bitcoin Core 31.3 regtest.
The campaign started at [6b40ff6](https://github.com/patrickdugan/QproofVM/tree/6b40ff6b4db3991c3a2129bf3e7cc23d270ed754)
on 14 December 2026 at 04:39 UTC. Local qualification and both CI replays
finished by 04:53 UTC, within the four-hour bound.
[Tested implementation](https://github.com/patrickdugan/QproofVM/tree/acade0cdf5df51935fc52e43a0c6eb96646198f2/research/qproof-07)
and [reproduction commands](README.md).

| Gate | Verdict | Evidence |
|---|---|---|
| G0 | PASS | 10/10 Python tests and 35/35 native checks at the requested start and in the full runner. [Smoke](evidence/smoke.json) |
| G1 | PASS | Four failure classes, 14 injected faults, both conflict orientations, cache and exact/short budget tests. [Replay](evidence/replay.json) |
| G2 | PASS | Active raw scans, independently pinned export, Merkle and exact witness checks, separate historical and current APIs |
| G3 | PASS | Native regtest-only owner enrollment and timestamp, two positive roots and signed zero, real joint SLH authorization, four Lean trace rows |
| G4 | PASS | A/B equal-height replacement, depth loss, retained historical proof, stale cache refusal, extension and local conflict controls |
| G5 | PASS | [Suite](evidence/suite.json), [source hashes](evidence/SOURCES.sha256), [artifact hashes](evidence/RESULTS.sha256), [independent CI](evidence/ci.json), 64 seeded negatives |
| G6 | PASS | [Public instance, witness, relation and external premises](PROOF-INTERFACE.md). Specification only |

## What was authenticated

The unchanged Python scanner consumes raw blocks from a private fully validating
Core node. It checks regtest genesis, linkage, fixed target and PoW, stripped
txids, Merkle trees and confirmed input spenders. Core supplies consensus,
scripts, witness commitments, maturity and chain selection. The TypeScript
consumer binds a local export commitment to selected records, headers, the
full scan digest and confirmed spentness. It matches complete records, reparses
raw transactions, recomputes txids and verifies block identity, proof position,
leaf count, odd padding and depth. Altering only a funding witness preserved
the txid and still failed. A mutated branch failed even with a correspondingly
modified test export pin. Current checks call back to the scanner before and
after replay, including cache hits. The confirmed-spender index excludes
mempool spends and does not decide general script spendability.

This is a versioned regtest specialization of the bounded v2 DAG. The original
QPROOF-06 adapter, synthetic headers and upstream fixtures are unchanged.
The regtest contract replaces v5 candidate selection with **one independently
pinned batch catalog per policy**. It makes no claim about competing enrollment
batches. No upstream source patch or regtest Network alias was used.

* The signed scope commits to regtest genesis, cutoff 103, transaction and
  anchor depths of two, the local zero authority, allocation and conflict rules.
  Signatures use distinct `QPROOFVM/REGTEST-ONLY/v1/` contexts. Transport is
  canonical `qproofvm-regtest-only-v1` JSON.
* For each positive root and recipient, Core signs the hex SHA-384 owner
  claim digest with a disposable P2PKH wallet key using Bitcoin Signed Message.
  The verifier checks HASH160 against the actual output script and low-S
  compact secp256k1 ECDSA using the explicit compressed key. The shadow key
  signs the claim, public key and signature with SLH-DSA-SHA2-128f. Claims
  bind role, policy scope, outpoint, amount, script, exact raw transaction
  digest, funding block hash and shadow key.
* At height 103 a real transaction commits the sorted signed catalog digest
  in a zero-value OP_RETURN with a direct 48-byte push. Roots must predate
  that block. The timestamp establishes prior existence under this chain.
  It cannot establish the actual time of key compromise. An authorized
  SLH-signed exclusion gives a 50,000-satoshi input exactly zero standing.
  Missing or unpinned evidence never supplies zero.
* Only post-cutoff links propagate standing. Every distinct positive input
  key signs the same recomputed ordered manifest. Bindings cannot create
  new root standing. The two input owners are distinct shadow identities
  coordinated in one test process. A single disposable Core wallet controls
  the conventional Bitcoin keys. No independent wallet negotiation was tested.

## Native trace and Lean

All amounts are satoshis. A and B are mutually exclusive spends of the same
two merge outputs. The split and merge are common to both branches.

| Step | Input values | Input standing | Output values | Output standing | Fee | Burn |
|---|---|---|---|---|---:|---:|
| Split | 100000,100000,50000 | 100000,100000,0 | 100000,100000,45000 | 100000,100000,0 | 5000 | 0 |
| Merge | 100000,100000,45000 | 100000,100000,0 | 195000,46000 | 195000,5000 | 4000 | 0 |
| A | 195000,46000 | 195000,5000 | 190000 | 190000 | 51000 | 10000 |
| B | 195000,46000 | 195000,5000 | 180000 | 180000 | 61000 | 20000 |

`check_trace.py` reads accepted manifests from the receipt, checks connectivity
and emits 20 closed Lean obligations against the existing QproofVM kernel.
They cover input bounds, ordered allocation, value conservation, standing
conservation and exact burn. Lean 4.19.0 also compiled Projection,
BoundedEvidence and two new lemmas characterizing acceptance over observed
rival outcomes. The 20 printed axiom reports contain no sorryAx. One existing
unused-variable warning remains in QproofVM.lean. These results establish
properties of the definitions and the concrete amounts. They do not establish
TypeScript refinement, cryptographic correctness or Bitcoin consensus.

## Failure and visibility results

Only explicit InvalidEvidence can dismiss a distinct rival. Missing required
bindings yield Unavailable. Omitted authorization or failed signature validation
is invalid. Exhausted stops the whole replay even at the last rival signature.
Unexpected exceptions become InternalError. The regtest path calls the pinned
SLH primitive directly because the upstream convenience verifier maps throws
to false. Operational failures clear parsed transactions, sibling results and
timestamp state, and disable reuse of the instance. Overlapping calls are refused.
The fault matrix injects unavailable and unexpected exceptions at transaction,
root receipt, timestamp, chosen signature, rival receipt, rival signature and
alternative checks. Tests also cover an RPC freshness change during replay and
exhaustion after a successful memoized replay.

A second genuinely authorized recipient binding on the split vetoed either
chosen orientation. A local index supplied the conflict despite peer omission.
**Withholding from both sources allowed acceptance.** This negative control
rules out any claim of global completeness. Duplicate, partial and invalid
rivals alone preserved the chosen result. Missing roots, links, timestamp
records or recipient evidence stopped replay. The suite also rejected changed
amounts, wrong network, scope, txid, block, proof count, duplicate manifest
inputs, wrong keys, omitted signers, unapproved zero and invalid owner or PQ
enrollment signatures.

The custody chain reached A at height 107. Removing its tip left one confirmation
at 106. Invalidation back to the merge and replacement with B restored height
107 with a different hash. A warm A cache failed a current query. Historical
A remained verifiable in its frozen view and unavailable on B. Height 108
required another fresh view and preserved B's result. The scenario mined 110
blocks including orphaned blocks, plus genesis. The separate smoke scenario
mined 109 plus genesis. Neither had external peers.

## Measurements and reproducibility

The local run used Python 3.12.14, Node 24.22.3, npm 11.19.1, TypeScript 7.0.2,
bitcoinjs-lib 7.0.5 and @noble/post-quantum 0.7.1.
Upstream commit `415fe22f85de662fc7afa2a175ae870996ee83dc` passed 52/52
tests. Strict upstream and staged compilation and QPROOF-04/05/06 integrations
passed. The latter exercise actual upstream Type B signatures and timestamp
verification on supported synthetic fixtures. [Push CI](https://github.com/patrickdugan/QproofVM/actions/runs/49215136326)
and [PR CI](https://github.com/patrickdugan/QproofVM/actions/runs/49215141318)
independently reproduced the runner with Node 22.16.0 and fresh ephemeral keys.
All 26 source files in the manifest matched a separate GitHub checkout.

| Fresh A receiver | Raw JSON bytes | Encoded bytes | Work | Median wall ms | Median CPU ms | Peak KiB at samples |
|---|---:|---:|---:|---:|---:|---:|
| Baseline | 336782 | 336819 | 37 | 70.16 | 71.49 | 179192 |
| Duplicate, partial and invalid rivals | 598789 | 598826 | 54 | 99.87 | 99.21 | 179192 |

Three samples per profile cover decoding, local export validation, construction,
two tip checks and target replay. CPU and peak RSS are Node process measurements.
RSS is a cumulative high-water mark including setup. The final peak was 247860
KiB. Python and bitcoind are excluded. A's separate 25423-byte export took
69.76 ms wall and 49.12 ms scanner CPU to acquire including confirmed UTXO
checks. The projected split bundle was 168942 bytes. Raw JSON excludes the
transport version. The wire limit is 4194304 bytes per admitted buffer.
Seed 464135 selected 32 truncations and 32 signature mutations, all rejected.
Keys and chains use fresh randomness. Work counts are invocation charges,
including memo lookups, outside decoding and hashing costs. A receipt charge
covers owner and PQ verification together. Timings are descriptive samples,
with no worst-case cost claim.

Development failures were resolved. npm needed a writable temporary cache.
Unrestricted Lean constructor search hit recursion depth on numeric comparisons,
so the trace uses Fits constructors and decidable arithmetic. Calling Core
for a standalone version string attempted to initialize its default directory
and failed on read-only storage. The runner now reads the isolated node's
RPC version. No wallet or key material is retained.

This research remains independent of the parallel contract branch. It adds
no consensus service or settlement authority. Native PQ Bitcoin settlement,
upstream regtest interoperability, globally complete off-chain evidence and
an implemented succinct proof backend remain open.
