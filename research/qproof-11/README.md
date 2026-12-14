# QPROOF-11 | PQ-oriented SNARK track: SHA2-128f component proofs

Base e785c3a89d09fff9b943c1781251de9dc92420de. Q10 established a native independent verifier and a real RISC Zero 3.1.0 guest execution; CPU composite proving timed out after 25 minutes. This milestone prioritizes a standalone hash-commitment SNARK rather than further generic zkVM work. Pinned backend: ethereum/spartan-whir at 14d6da4211eda59e65cfd0af5e2dcd89d523edc3 (and its own locked Plonky3 dependencies). The previous Q07/Q08/Q09/Q10 research and parallel contract track remain unchanged.

## Precisely scoped statements

Two actual R1CS instances over KoalaBear. Public values are one field element per byte. All witness bits are either Boolean-constrained inputs/output limbs or determined by exact Boolean gates. Additions use two 16-bit limbs, with Boolean carry bits and integer equalities whose magnitudes are below the field modulus. The SHA256 circuit includes message expansion, all 64 rounds, feedforward, big-endian padding and length; there are no unconstrained compression outputs or native-validity oracle. Setup uses a fixed shape selected by the receiver.

1. H_msg: exact Q10 DAG fixture R (16), raw PK (32), context (31), canonical message (924), digest (34). Prove SHA256(R||PK||00||len(ctx)||ctx||M) then both MGF1-SHA256 counter blocks. Public instance length 1037 bytes; context and message lengths are fixed by the circuit version.
2. First FORS authentication tree: PK.seed (16), H_msg digest (34), first signature secret/auth path (112), expected tree root (16). Derive tree address, keypair index and six index bits from the digest. Compute seed prefix state once, constrain the secret-leaf hash and all six ordered authentication-node hashes, with dynamic index bits and compressed FIPS205 addresses. Prove the 16-byte root, not the complete FORS public key or SLH hypertree. All signature-path bytes are public, so this is a computation proof and no signature compression yet.

Both public statements are derived from the same genuine Q10 signature frame; receiver must independently pin the exact expected public bytes, program/shape and security configuration, match shared seed/digest and the first path from that signature. Native sha2 outputs are independently computed and compared through constraints. The native full-signature verifier is a regression check only; the SNARK does not accept its validity bit. No claim about the other 32 FORS trees, WOTS+, final hypertree root, other signature components, or custody semantics.

## Proof backend and acceptance

Use Spartan-WHIR with a quintic extension, Poseidon2 transcript and WHIR hash-commitment PCS, DirectSparse no-ZK mode, backend-configured 116-bit security target with Johnson-bound assumption. This is a PQ-oriented, hash-based SNARK family; the classical parameter setting is not a certified quantum soundness level. DirectSparse verification includes work linear in the sparse matrices. Do not equate this experiment to full succinct verification or privacy. We chose public component proofs first, to isolate exact cryptographic constraints and measured costs before hidden witnesses, SPARK and recursive aggregation.

Verify all R1CS rows independently before proving. Reject changed public fields with the original witness, reject both mismatched expected statements and mutated embedded public statements using the original proof, plus malformed/truncated/trailing proof controls. Report exact SHA compression count, constraints, witness variables, nonzeros, proof/public/vk bytes, prover/verifier/setup timings and peak RSS. Preserve actual proof/public bytes in CI artifacts and retain log-derived receipts with tested hashes. Do not present untested code as successful. If one component exceeds resource limits, retain the other and exact blocker. CPU-only, no real funds or private data. 

## Reproduce

Run the pinned workflow or clone the exact Q-Proof and Spartan-WHIR commits in separate disposable directories, use the Q10 fixture generator with upstream lockfile, and run Q10 native verification. Copy components.rs to the disposable WHIR checkout as examples/qproof11.rs. Build cargo build --release --locked --features parallel --example qproof11 -j 2. Run the resulting binary with three arguments: path to dag.bin, output directory, and either fors or hmsg. The exact input fixture SHA-256 is fc3cf3e8bc02a548eafb07af56e31ddf4c59dc5c9742d6c761478a955adba5c8. No changes to upstream repositories.

## Full signature next gate

Extend to the remaining FORS trees and their T_k root compression, then 22 WOTS+/XMSS layers with all chain lengths derived from constrained inputs, matching the final public root. Avoid prover-selected intermediate claims by constraining dataflow or requiring exact shared public endpoints under a receiver-pinned composition statement. Compare full witness proof, partitioned proof composition and SPARK/full-ZK schedules; measure key size and actual verification work as well as proof size. The complete Q07 statement further requires receipt and ECDSA/chain binding, timestamp, conflict enumeration, budget/cache semantics and current-view checks. No native settlement, global completeness or full G6 proof.

Current status: QPROOF11_COMPONENT_SNARK_PASS. Both components passed on push and independent PR runs; see REPORT.md and ci-final.json. Full signature/custody proofs remain open.
