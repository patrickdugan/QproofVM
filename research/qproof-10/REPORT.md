# QPROOF-10 | Full SLH verification, native gate

**QPROOF10_FULL_SLH_NATIVE_PASS.** Native jobs on [push](https://github.com/patrickdugan/QproofVM/actions/runs/49234569615) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49234603372) succeeded at source 7e00a9ee5330cf5f0ace0d42c3ecadacf4bb3e62. The native verification relation covers all FIPS 205 pure SHA2-128f signature components, including exact context framing, compressed addressing, H_msg/MGF1, 33 FORS trees, all 770 WOTS+ chains, 22 XMSS layers and root comparison. Six synthetic signatures made by the pinned upstream noble implementation verified against independent Rust source. All fixture and journal digests and operation counts matched across the two jobs.

| Fixture | Message B | Context B | SHA-256 calls | Padded-block equivalents | Median native verify ms (push / PR) | Negative controls |
|---|---:|---:|---:|---:|---:|---:|
| dag | 924 | 31 | 6158 | 12536 | 0.597 / 0.594 | 328 |
| zero | 365 | 32 | 6128 | 12468 | 0.589 / 0.590 | 13 |
| bind | 812 | 29 | 6068 | 12355 | 0.582 / 0.584 | 13 |
| empty-context | 11 | 0 | 6248 | 12702 | 0.598 / 0.602 | 13 |
| max-context | 265 | 255 | 6098 | 12410 | 0.586 / 0.586 | 13 |
| unicode | 25 | 31 | 6248 | 12702 | 0.598 / 0.602 | 13 |

Each job rejects 393 native mutations plus 36 noble negative controls. The DAG fixture sweeps every FORS secret and authentication node, the first WOTS element of each layer and every XMSS authentication node, plus key, context, message and framing changes. Other fixtures cover representative signature portions and binding mutations. The synthetic Q07-shaped manifest's canonical bytes are signed in the actual Q07 DAG/v2 domain; zero/bind contexts, empty/maximum context and Unicode are covered. This validates the signature subrelation, not the semantics of those synthetic claims or the chain. No independent formal proof of verifier correctness or complete FIPS conformance suite is claimed.

Q09 counted optimized noble compression-method calls. Here the straightforward independent SHA provider hashes the full seed-prefix again for each tweak hash, so padded equivalents are about twice the earlier measured number. These are not circuit rows or actual RISC-V cycles. Native timings include journal construction and use seven samples on each runner. All 33 FORS trees, 198 FORS authentication nodes, 770 WOTS chains, 66 XMSS siblings and 22 layers are executed per accepted signature.

The native Cargo.lock is retained exactly as resolved in both jobs. The native evidence and tested blob hashes are in ci-native.json. Artifact metadata is retained; uploaded ZIP contents have not been independently downloaded.

## Separate proof gate

The first two RISC Zero attempts used 3.0.3. Both were blocked before guest execution: one by a GitHub API rate limit while acquiring the guest Rust toolchain, the other by crates.io rejecting the yanked 3.0.3 SDK. The security advisory https://github.com/risc0/risc0/security/advisories/GHSA-g6qg-9j8p-7j87 documents the circuit repair and withdrawal of earlier versions; do not restore the old SDK through a lockfile or downgrade. Updated host/guest to the patched 3.1.0 runtime/SDK, risc0-build 3.0.7, guest Rust 1.97.0, and rzup 0.5.2. Pass the ordinary read-only Actions token to the installer to mitigate API limits. Only one heavy attempt per push; native qualification still runs on PR. The revised proof job built the patched runtime and guest successfully. Guest execution passed, including eight rejection controls; the CPU composite proof attempt reached its 25-minute timeout (exit 124). No STARK receipt was produced. See ci-patched-zkvm.json for the exact image ID, failure receipt and tested source hashes. Retain this as an execution reference. The next direction is a hash-commitment SNARK, rather than spending the campaign on the CPU zkVM proof.
