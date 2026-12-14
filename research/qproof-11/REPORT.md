# QPROOF-11 | PQ-oriented Spartan-WHIR component proofs

**QPROOF11_COMPONENT_SNARK_PASS.** Push and independent PR CI passed at bb55dd5023e0b1332f30b8574be9e16d5223bcfd: [push](https://github.com/patrickdugan/QproofVM/actions/runs/49266292711) and [PR](https://github.com/patrickdugan/QproofVM/actions/runs/49266334366). Both jobs regenerated the exact Q10 DAG signature fixture and independently verified all Q10 native fixtures before proving. This is the first executed hash-commitment SNARK branch for actual QproofVM signature computations. It supersedes generic CPU zkVM proving as the primary direction. Q10's patched guest passed execution and eight negative controls, but the composite STARK attempt timed out at 25 minutes without a receipt; that evidence is retained in Q10.

## Executed statements

| Metric | H_msg / MGF1 | First complete FORS tree |
|---|---:|---:|
| SHA-256 compression calls in circuit | 20 | 8 |
| R1CS constraints | 601373 | 236486 |
| Witness variables | 590416 | 232340 |
| Matrix nonzeros | 3280552 | 1289956 |
| Public raw bytes (one field element per byte) | 1037 | 178 |
| Proof bytes, push / PR | 488235 / 487851 | 294463 / 294463 |
| Prove ms, push / PR | 413.97 / 313.99 | 2067.15 / 1574.69 |
| Median verify ms, push / PR | 141.96 / 115.00 | 56.41 / 43.70 |
| Setup ms, push / PR | 269.70 / 292.34 | 132.68 / 101.89 |
| Serialized verifying key bytes | 65611473 | 25799493 |
| Peak process RSS KiB, push / PR | 480488 / 480504 | 159972 / 159980 |

The H_msg circuit proves exact message/context framing, the inner SHA-256 and both MGF1 blocks. The FORS circuit derives the compressed address and bit-directed sibling order from that digest, computes the seed-prefix midstate once, then proves the secret-leaf hash and six sibling hashes. Every SHA round and carry equation is constrained. The proof verifier selects the exact public statement and fixed R1CS shape. No native signature-validity flag enters the constraints. Both native reference outputs and public bytes match across runs; both relation digests reproduce. The FORS serialized proof digest also reproduces; H_msg proof digests and sizes differ slightly, as recorded, so byte-identical proof reproduction is not claimed for H_msg.

Digest: `5d020338813b126cf929e54125ad9660b1936fdd02ef1d388b44b3ba8e952c10d506`. First FORS root: `50cc5fb3e2d715765956230dace1cb53`. These are actual values for the Q10 synthetic canonical custody message fixture. The proofs are separate component arguments. Shared seed/digest agreement and path identity are checked using the public bytes, not recursive composition.

## Negative controls

Each run rejected 13 constraint/public-value substitutions with the original witness, 26 proof statement substitutions (including re-binding the embedded proof instance), and six malformed proof cases across the two circuits. The 45 controls per run are checks of the indicated mutations, not a proof of circuit soundness or exhaustive malicious-witness coverage. In particular the FORS public-byte control labeled "FORS index" flips the low bit of digest byte 0; that bit is outside the first six-bit index. This checks transcript/public-byte binding, not index sensitivity. A follow-up must flip a selected index bit, regenerate the witness against a stale output, compare shape digests, and add independently generated valid inputs.

## Cost and security boundary

The backend uses hash-based WHIR commitments and a quintic KoalaBear extension with a 116-bit configured classical target and Johnson-bound assumption. No quantum soundness certification. DirectSparse no-ZK mode makes the full sparse relation part of verifier work and the verifying keys are large. No secret data or path hiding in this experiment. Both separate component proofs together occupy roughly 782 KB, versus the full explicit SLH signature of 17,088 bytes, before adding public values or keys. This is a baseline for cryptographic constraint work, not a compression result.

Q10's exact DAG fixture counted 12,536 naive padded block equivalents over 6,158 SHA-256 invocations. With one shared seed-prefix state for the 6,155 tweak hashes, the corresponding block-count model is 12,536 - 6,155 + 1 = 6,382. At the measured ~29.6–30.1k R1CS rows per compression, the projected direct full-signature relation is roughly 189–192 million rows for this particular signature, excluding extra routing/index/carry/interface overhead. This is an extrapolation, not a measured full circuit. Witness-independent variable-length WOTS scheduling, hidden signature binding, and general message lengths need their own constraints and cost measurements. A circuit with fixed maximum WOTS work could be larger.

## Next gate: batched full-SLH PQ SNARK

Prioritize the efficient binary-field and hash-PCS route (Spartan-WHIR, and benchmark BinarySpartan/Ligerito as an alternative) over additional generic CPU STARK time. Extend the component relation through all 33 FORS trees and their root compression, then the WOTS+/XMSS dataflow. Prove a genuine WOTS chain using message-derived digits; no prover-selected chain length or intermediate root. Measure repeated-hash batching and SPARK matrix closing, and compare a hidden-witness, signature-commitment-bound statement against explicit signature bytes. Establish exact composition and the full final public-key-root check before calling a proof a complete signature proof. The Q07 custody relation and independently selected evidence view remain external. No native settlement or global evidence completeness.

## Evidence

ci-final.json retains the four exact log-derived receipts, source blob hashes and Actions artifact metadata. Proof/public files are available in the run artifacts; artifact ZIP contents have not been independently downloaded. Pinned backend and its locked dependencies are external, not copied into other research repos. No production secrets or Bitcoin funds.
