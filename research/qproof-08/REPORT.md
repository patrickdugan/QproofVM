# QPROOF-08 | Compact transport results

**QPROOF08_COMPACT_TRANSPORT_PASS.** Both push and PR CI succeeded on tested source c93c8bf63a7b3001fdabd3696329792a100796e4: [push](https://github.com/patrickdugan/QproofVM/actions/runs/49227315417) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49227345300). The qualified Q07 campaign was replayed in each workflow, then the instrumented campaign used a fresh isolated Core 31.3 chain and real SLH-DSA signatures. This is an encoding experiment in the independent custody track; no modification to Q07 or parallel contract research.

| Profile | Canonical JSON | Compact | Saved | Unique SLH signatures | Work |
|---|---:|---:|---:|---:|---:|
| Baseline | 336819 | 257081 | 23.67% | 14/14 | 37 |
| Adversarial | 598826 | 319720 | 46.61% | 17/25 | 54 |

These exact sizes and counts reproduced independently with fresh disposable keys. The target standing stayed 190000 sats; decoded canonical bytes and full replay results matched. No verification operations were removed. All 16 malformed frame cases failed, including reference amplification, unused or duplicate signature records and invalid indexes. A byte-corrupted raw authorization signature decoded structurally then failed the unchanged custody verifier. An admitted short invalid signature remained byte-exact and failed replay.

## Compression control and costs

| Profile | gzip(JSON) push / PR | gzip(compact) push / PR | Median compact encode ms push / PR | Median compact decode ms push / PR |
|---|---|---|---|---|
| baseline | 249649 / 249617 | 246451 / 246443 | 7.79 / 6.01 | 13.68 / 10.11 |
| adversarial | 444155 / 444146 | 298093 / 298096 | 14.64 / 9.74 | 24.45 / 17.85 |

Uncompressed compact is slightly larger than gzip(JSON) on the normal fixture, while explicit interning is considerably smaller than gzip(JSON) on the adversarial fixture. Gzip numbers are compression-only comparison controls; a bounded gzip transport decoder was not implemented. Codec timings include schema checks and canonical re-encoding but are not a complete receiver latency comparison. Seven local samples per profile on each CI host; no worst-case claim.

For n full-size signature occurrences and m distinct byte strings the compact envelope contains exactly 16 + L + 17088m bytes, where L is canonical skeleton length. Relative to JSON the signature-field savings are 22784n - 17088m plus the removed quotes minus decimal reference tokens and the 16-byte header. The table is linear in unique signatures. A long history with all distinct signatures remains linear; no recursive proof or cryptographic aggregation is implemented.

## Remaining obligations

The codec is a research transport with the existing 4 MiB admission cap on both the compact frame and reconstructed JSON. It uses a buffer parser and requires full reconstruction before the old verifier; streaming and independent fuzzing are open. The literal signature-slot walk is valid for the fixed Q07 schema, not a generic future schema. Re-encoding verifies canonical representation rather than authenticating evidence. The G6 statement, full-node trust boundary, global evidence withholding control and native settlement boundary remain unchanged.

The next research step should target exact verification of a long linear and split/merge history in an independent proof backend, after measuring the real SHA-384, SHA-256, ECDSA and SLH-DSA operations. Compare against the compact explicit baseline, count all externally trusted predicates, and do not treat the hash table as a proof. Separately test re-mining of the identical txid on a changed block: Q07 binds receipt claims to blockhash and rawDigest, so preserving a transaction across a reorg alone does not ensure signature portability. Any redesign must explicitly retain the root cutoff and witness/recipient binding.

## Evidence

ci-final.json preserves both log-derived receipts, exact tested Git blob hashes and Actions-reported artifact ZIP metadata. The ZIP files were not independently downloaded. No secret or wallet data retained.
