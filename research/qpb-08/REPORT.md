# QPB-08 | Hybrid CPU result

**A smaller wire encoding passed. Full authorization compression remains open.** The verifier still authenticates the complete catalog and every custody signature. The SNARK proves ordered allocation, conservation, sink and fee destruction for a fixed graph. See [the relation](RELATION.md) before using any numbers.

## Reproduction

The QPB-07 run passed strict TypeScript, all 41 checks and eight Lean declarations with the same lineage and axiom receipts as the pin. Core 31.3 ran disconnected. The two epochs, three roots and three abstract events gave 250,000 admitted = 220,000 surviving + 30,000 sink + 0 fee. Catalog extension preserved five prior fact IDs and the original signature. Depth loss and recovery, old-head substitution, missing evidence, scope, signer-set and inflation controls remain in lineage.json. The inherited Lean results are conditional and do not establish circuit refinement.

Q10 regenerated the exact DAG SHA-256 fc3cf3e8bc02a548eafb07af56e31ddf4c59dc5c9742d6c761478a955adba5c8 and passed all six native fixtures and 393 negative controls. Stock Q11 reproduced both relation digests and the 45 negative controls. Its FORS low-bit mutation only tests public binding. The original timings are preserved separately from the instrumented build.

| Stock Q11 | Rows | SHA blocks | Proof B | Public B | VK B | Setup ms | Prove ms | Median verify ms | RSS KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| FORS tree 0 | 236486 | 8 | 294463 | 178 | 25799493 | 159.82 | 1850.04 | 46.89 | 159940 |
| H_msg | 601373 | 20 | 488235 | 1037 | 65611473 | 434.28 | 557.25 | 139.60 | 480000 |

## Bandwidth and verifier cost

| Same receiver inventory | Custody B | Difference from 72,070 B |
|---|---:|---:|
| QPB-07 canonical links | 72070 | 0 |
| Reconstructed manifests, 40-byte header, raw signatures | 51304 | −20766 |
| Above plus ledger WHIR | 70438 | −1632 |
| Hybrid plus distributed VK once | 228591 | +156521 |

The complete hybrid round trip is 2.26% smaller than the canonical links. **All savings come from encoding.** Adding the argument costs 19,134 bytes over the explicit binary format. The 158 expected bytes are derived locally and the bincode proof already carries its public field elements. No extra public file is transmitted. Both sides need the same complete retained catalog, descriptors, policy, event inventory and chain view. No savings on these prerequisites are counted. The component pair alone is 782,698 bytes before any additional composition data and cannot replace a 17,088-byte SLH signature.

Local deterministic setup avoids shipping keys. Serialized ledger PK/VK are 158,154/158,153 bytes. Distribution of a PK adds that cost to prover onboarding. A remotely distributed VK needs independent authentication. At this observed size it takes 97 equal-size certificates to amortize one VK against canonical links. This is arithmetic, not a measured workload. The only qualified hybrid shape has three custody signatures. It wins against canonical links there with local or cached keys. No smaller hybrid shape or general SNARK crossover was established. No verification win was observed.

The explicit audit's four-run median was 63.75 ms. Raw packet reception took 116.74 ms median because the prototype replays the catalog twice. The hybrid cold child process including live audit took 192.04 ms once, with an already running Node harness and fresh Rust process. Its proving child including setup and negative harness took 255.58 ms. Warm ledger cryptographic verification alone took 1.10 ms median, in addition to mandatory explicit work. No proof cache is trusted. Three warm proves reuse the same PK and witness, and verification repeats on the same VK. These are throughput probes, not cryptographic aggregation.

## Instrumented CPU

| Circuit | Build witness ms | Setup ms | First prove ms | Median warm ms | Median verify ms | Peak RSS KiB |
|---|---:|---:|---:|---:|---:|---:|
| Ledger | 3.44 | 4.27 | 152.03 | 138.39 | 1.10 | 7812 |
| FORS | 34.79 | 96.10 | 2083.75 | 2248.85 | 31.54 | 165344 |
| H_msg | 75.55 | 235.58 | 331.87 | 275.92 | 90.50 | 482984 |

Build includes shape synthesis. First matrix products took 0.016/2.488/8.655 ms respectively. First outer plus inner sumchecks took 2.569/37.568/119.176 ms. Initial DFT and Merkle commitment spans in separate traced runs were 2.69/3.18, 8.54/24.2 and 19.4/98.7 ms respectively. Commit spans include tree construction. Timings overlap enclosing scopes and should not be added across runs. Opening dominated the ledger and FORS samples. CPU logs include per-phase microseconds, key sizes and GNU time peak RSS in KiB. RSS is per invocation, not the sum across concurrent processes. Shared machine load, transcript-dependent grinding, cold initialization, logging and compiler settings limit comparisons. The initial fixed statement yielded a 549 ms ledger proof. Fresh regtest runs change the statement. Logging to the mounted filesystem inflated an intermediate ledger verify median to 40 ms. The table uses RAM-backed timing logs.

Q10 DAG serial Rust signature verification medians at 1/2/4/8/16/32 were 0.395/0.795/1.630/3.230/6.472/13.166 ms. The corresponding TypeScript custody sweep cycles through the three actual authorizations (compact.json). Neither constructs 32 distinct histories. No full-SLH SNARK sweep was run. Q10 counted 12,536 padded blocks and 6,155 tweak calls. One shared prefix per signature gives a model of 6,382 blocks, around 189 million Q11-style rows before routing. Scaling the H_msg VK density alone gives roughly 20.6 GB decimal at that size, above the card capacity before witness or scratch space. This is a projection for a naive layout, not an observed OOM or a lower bound for streaming.

## Soundness and negative results

The fixed ledger has 2,019 constraints, 1,883 witness variables and 7,889 nonzeros. Six changed accounting inputs fail with regenerated witnesses. Seven original-witness substitutions, fourteen proof statement substitutions including embedded-instance rebinding, and three malformed proofs were rejected. The packet adds ten failures including an invalid signature under a recomputed digest. The hybrid adds four including mismatched view, absent proof and framing. These tests are regression evidence only.

DirectSparse no-ZK uses KoalaBear and a quintic extension, Poseidon2 transcript, WHIR hash commitments, Fiat–Shamir and the backend Johnson-bound assumption. Both configured classical targets are 116 bits. No independent concrete composition bound or quantum random-oracle proof was established. Generic ideal SHA-256 collision work is about 2^128 classically and 2^85 with quantum collision algorithms. Neither estimates the whole proof. Quantum soundness bits remain unknown. ECC participant consent also prevents an end-to-end PQ security claim. No hiding, trusted checkpoint, native terminal qualification or settlement claim.

An installed Lean crashed, the installed npm lacked a module, and the first Core RPC timed out mining. Fresh checksum-verified Lean, npm 10.9.2 and a disposable RAM-backed datadir passed. WSL subsequently lost temporary build files and reported emergency read-only mode. Work resumed in the mounted workspace, leaving the Linux installation and other jobs untouched.

## Binary-field screen

[Binius64](https://github.com/binius-zk/binius64/tree/487127b4af96f5d0c0bf2c960fcd0c706ef13b11) proved and verified fixed SHA-256 at 503 and 1,271 bytes (8 and 20 padded blocks). Respectively, proof sizes were 61,504 and 101,136 bytes, proving 23.0 and 32.3 ms, verification 2.59 and 4.47 ms, RSS 15,692 and 22,644 KiB. These are one-shot CLI samples. Its SHA-256 Merkle suite, binary field, inverse-rate log 1, verifier SECURITY_BITS constant of 96 and native CPU tuning differ from WHIR. No matched soundness or quantum estimate. These are single hashes without Q11 address routing, MGF1 or custody logic. The results justify testing an exact binary-field relation next. They do not establish a signature proof or a protocol speedup.

## First device request (blocked)

After CPU qualification, vramorama refused admission throughout a 900-second 1 GiB request. It reported 2,744 MiB already spilled into system memory at first and last observation. No other process was interrupted. See evidence/scheduler.json. Both CUDA sources compiled for sm_120. Host-only emulation passed the exact DAG frame, eight substitutions and three modular sparse rows. No kernel ran on the card. Device correctness, peak VRAM, transfer, latency, device OOM and crossover are unmeasured. This scheduling result gives no evidence for or against GPU acceleration. The retry below passed the equality gate.

## RTX 5080 Laptop GPU retry

VRAMorama admitted the second 1,024 MiB request after 17 seconds. The scheduled job exited 0. No OOM occurred. The compare runs matched all three sparse products elementwise in each circuit and verified the resulting proofs. The CUDA runs used the device products directly in WHIR. All proofs passed CPU verification and the mutation harness. Sizes and public and relation hashes matched CPU. Only the sparse matrix stage was offloaded.

| Circuit | First prove ms | Warm median ms | CPU warm ms | Verify ms | RSS KiB | Largest device buffer B |
|---|---:|---:|---:|---:|---:|---:|
| Ledger | 586.37 | 172.17 | 138.39 | 1.07 | 122428 | 57544 |
| FORS | 2729.73 | 2094.27 | 2248.85 | 33.00 | 280312 | 7226072 |
| H_msg | 824.71 | 293.43 | 275.92 | 89.07 | 592756 | 22997628 |

Warm median synchronized H2D/kernel/D2H milliseconds summed over three products per proof were 1.009/0.224/0.221 for the ledger, 1.992/0.773/0.614 for FORS and 6.059/0.817/1.426 for H_msg. The enclosing matrix stage including packing and allocation took 4.825, 14.249 and 31.216 ms respectively. Each was slower than CPU. The smaller warm FORS total does not establish acceleration given opening-time variance, three samples and separate shared-host runs. First proofs include CUDA initialization. Device allocations were sequential. Context overhead and true per-process peak VRAM were not isolated. Global samples in the logs include other activity.

| Repeated DAG verifications | CPU serial ms | CUDA assisted ms |
|---:|---:|---:|
| 1 | 0.395 | 4.703 |
| 2 | 0.795 | 15.763 |
| 4 | 1.630 | 17.505 |
| 8 | 3.230 | 12.813 |
| 16 | 6.472 | 9.683 |
| 32 | 13.166 | 14.232 |

No median verification crossover through 32. Each size rejected a changed final signature byte before three timed positive batches. GPU times include CPU framing and H_msg, transfers and root reconstruction, excluding initial allocation. The harness used 549,056 explicit device bytes and 128,516 KiB host RSS. Variance was substantial (4 signatures ranged from 2.19 to 17.88 ms). Retain CPU verification for this fixture. These are full signature checks on the Q10 frame, separate from the QPB hybrid proof.
