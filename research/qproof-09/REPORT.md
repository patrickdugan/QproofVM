# QPROOF-09 | Restricted STARK frontier and actual signature work

**QPROOF09_RESTRICTED_STARK_AND_PRIMITIVE_PROFILE_PASS.** Two independent CI runs passed at c5c9ec1134dfc4401f4916cebc63001cb6aefe80: [push](https://github.com/patrickdugan/QproofVM/actions/runs/49228997793) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49229002630). Q07 source/result manifests and all prior regtest regressions in the Q07 runner were checked again. Q07 and Q08 remain unchanged. This milestone executes an independent transparent proof backend for the allocation subrelation and separately measures the actual custody cryptography. A full-custody proof remains open.

## 1. Executed STARKs

Winterfell 0.13.1, 161-column AIR, 128-bit base field, BLAKE3-256, 32 queries, blowup 8, no grinding or field extension. Winterfell reports 95 conjectured classical bits for these proofs. This is an experimental parameter choice; no post-quantum security-level guarantee, recursion or zero-knowledge claim.

| Profile | Depth | Proof B | Public JSON B | Prove ms, push / PR | Verify median ms, push / PR | Hypothetical raw signature B |
|---|---:|---:|---:|---:|---:|---:|
| q07-A | 3 | 71,981 | 207 | 1.02 / 0.96 | 0.49 / 0.41 | 239,232 |
| q07-B | 3 | 74,641 | 207 | 0.87 / 0.88 | 0.52 / 0.45 | 239,232 |
| synthetic-linear | 16 | 85,051 | 305 | 3.74 / 3.41 | 0.66 / 0.56 | 615,168 |
| synthetic-split-merge | 16 | 88,347 | 353 | 3.68 / 3.47 | 0.68 / 0.59 | 888,576 |
| synthetic-linear | 64 | 103,498 | 737 | 18.30 / 17.30 | 1.25 / 1.18 | 2,255,616 |
| synthetic-split-merge | 64 | 102,922 | 929 | 19.47 / 19.24 | 1.24 / 1.19 | 3,349,248 |
| synthetic-linear | 256 | 112,687 | 2,466 | 118.37 / 113.94 | 3.64 / 3.77 | 8,817,408 |
| synthetic-split-merge | 256 | 112,524 | 3,234 | 123.32 / 125.54 | 3.63 / 3.88 | 13,191,936 |

All eight serialized proof SHA-384 digests and sizes reproduced exactly. Each proof was successfully verified three times per run. 77 public-input, invalid-value and malformed-proof controls were rejected in each run. Both Q07 A/B accounting transcripts were checked for connected values, standing, allocation, fee and burn against the retained regtest receipt; the STARK establishes their rolling-frontier allocation relation. A ends with 190000 sats after burning 10000; B ends with 180000 after burning 20000. The synthetic linear/split-merge cases use depths 16, 64, 256 and do not change the production Q07 depth cap.

The AIR pins every public capacity and transaction-end flag, and range-checks Y, R and D with 51 boolean bits each. From S=Y+R, V=Y+D, R*D=0 with nonnegative integer representatives, Y=min(S,V); the next-row equations accumulate outputs and carry remaining standing or reset the frontier at a transaction boundary. Initial amounts and final allocations/burn are bound. The nonincrease check on public output value totals is an ordinary Rust verifier-side check. Public capacities remain linear in history length. The restricted topology consumes the whole previous frontier and does not prove arbitrary nonlocal DAG connectivity.

The hypothetical raw-signature column counts distinct owners and one signature per root/zero/recipient/authorization in a model of the same linear/split-merge shape. It does not represent actual encoded histories or signatures verified by these STARKs. The proof does not replace any of the Q08 explicit custody evidence. It omits receipt/SLH/ECDSA, canonical message hashes, exact outpoints and witness identity, chain inclusion, observed rivals and metering. A receiver already holding the public capacity vector can execute this arithmetic cheaply. The purpose of the AIR experiment is to establish a working constrained proof baseline and isolate the much larger cryptographic task.

The first run compiled and verified the first proof through several negative controls, then stopped because the order-mutation test swapped two equal 100000-satoshi capacities. The repaired control swaps unequal capacities. The complete Cargo.lock was recovered from CI and subsequent builds use --locked. Initial failure evidence is in ci-initial-stark.json.

## 2. Measured cryptographic workload on fresh Core regtest

| Counter | Baseline, push / PR | Adversarial, push / PR |
|---|---:|---:|
| Actual SLH verifications | 14 / 14 | 20 / 20 |
| SHA-256 compression calls inside SLH | 90,257 / 90,212 | 128,823 / 128,628 |
| SHA-512-family calls inside SLH | 0 / 0 | 0 / 0 |
| Direct SHA-256 padded-block equivalents | 382 / 382 | 398 / 398 |
| Direct SHA-384 padded-block equivalents | 5038 / 5038 | 7892 / 7892 |
| Direct RIPEMD160 padded-block equivalents | 7 / 7 | 11 / 11 |
| Owner ECDSA calls | 7 / 7 | 11 / 11 |
| SLH elapsed ms (instrumented) | 71.41 / 73.33 | 86.73 / 92.45 |
| Work units | 37 / 37 | 54 / 54 |

The hook counts actual compression-method calls inside noble's SHA-256 implementation, including the variable hash-based signature verification paths. Zero-length and one-block calibration checks passed for SHA-256/SHA-512. The separately counted native hash blocks are inferred from padded input lengths at the directly instrumented regtest.ts calls. They do not count all bitcoinjs/OpenSSL internals, ECDSA curve operations or verifier-generated transcript work. Times include instrumentation overhead and are not uninstrumented latency estimates. Fresh fixture keys and signatures cause the SLH counts to vary. Both native profiles retain 190000 sats standing and the same work as Q07/Q08.

At roughly 6400–6500 observed SHA-256 compression calls per SLH verification, the 516-signature depth-256 linear model would require roughly 3.3 million SHA-256 compression calls before other cryptographic operations. This is an extrapolation, not a circuit measurement or an actual long-history run. The profile establishes why the next proof backend must address the real signature hash computation. The 4 MiB Q07 admission cap is not expanded by this model.

## 3. Next gate: one complete signature proof

Pin a transparent backend that can verify an actual FIPS 205 SLH-DSA-SHA2-128f signature, including exact Q07 canonical bytes and context, all SHA-256/MGF1/FORS/WOTS/hypertree computations, and public-key-root equality. Measure proof bytes and all public inputs, prover/verifier time and memory. Reject mutated signatures, context, message, public key and dropped/incomplete paths. A proof of selected SHA blocks, a host-asserted verification bit or an arithmetic-only proof cannot satisfy this gate. Then connect the proven signature statement to receipt and manifest digests and measure actual aggregation/recursion. G6 still requires chain/evidence binding, all observed alternatives, cache/work semantics, external freshness, and review of quantum soundness and data availability. Keep independent QproofVM architecture, no EspressoVM dependency and no settlement claims.

## Evidence

ci-final.json contains both complete log-derived receipts, the tested Git blob hashes and CI artifact metadata. Uploaded ZIP contents were not independently downloaded. Rust toolchain and resources are retained with each receipt. See README.md for commands and the locked dependency manifest. No secrets or wallet data committed.
