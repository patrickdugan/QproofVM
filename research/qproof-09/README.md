# QPROOF-09 | Independent STARK frontier

Base 26983379f0b857e5b69e40824ff38ef2c1b89185. QPROOF-08 compact explicit evidence: 257081 bytes baseline and 319720 adversarial. This milestone has two deliberately separated research arms.

## Actual proof backend (restricted relation)

Winterfell 0.13.1 (transparent FRI/Merkle STARK; documentation https://docs.rs/winterfell/0.13.1/winterfell/) on the 128-bit base field, BLAKE3-256, 32 queries, blowup 8, no extension/grinding. Experimental parameters, report the library's conjectured classical security estimate, no PQ soundness certification or recursive composition.

The public instance supplies a receiver-selected opaque context label, initial values and standing by input, ordered output capacities for each successive transaction, final allocations and aggregate burn. The verifier checks integer money bounds and nonincrease of total output capacity outside the proof. The restricted topology consumes the entire preceding frontier each time. The two concrete Q07 histories (split, merge, A/B) satisfy this topology. Arbitrary nonlocal DAG edges are not proven.

One AIR row per output. With current remaining S, capacity V, allocation Y, leftover R, slack D, stage accumulator A, end flag F, and cumulative burn B, constrain

    S = Y + R, V = Y + D, R*D = 0
    S' = (1-F)*R + F*(A+Y)
    A' = (1-F)*(A+Y)
    B' = B + F*R.

Range constrain Y,R,D with 51 boolean bits each. The verifier pins V and F at every row, initial S, A=B=0, final allocations, total final standing and burn at the real endpoint. Padding uses identity stages. Inductively, the small nonnegative integer representatives are unique, so field equations implement min and conservation rather than modular wraparound. The initial and output money checks ensure quantities are below 2^51. The public data has linear size. A transparent proof here is a proof of arithmetic only and is less useful than direct arithmetic for a receiver with the entire public vector.

Proof generation and verification at depth 16, 64, 256 are synthetic rolling frontier benchmarks (the current Q07 custody depth is 16); no actual long Bitcoin histories or expanded Q07 bounds are claimed. Also replay the two real Q07 accounting rows extracted from the retained receipt. Compare proof bytes plus public JSON against a hypothetical lower bound on raw unique SLH signature bytes, not a claim of replacing them: all signature, receipt, timestamp, chain, hash/ID, conflict and work validation remains external. The context label is transcript-bound, not a cryptographically verified digest of Q07 evidence. No G6 proof, native settlement or privacy claim.

## Actual cryptographic profile

Reproduce Q07 on Core 31.3 and instrument a disposable copy of the regtest code on a second fresh isolated scenario. Count real SHA-256 and SHA-512-family compression calls inside pinned noble SLH verification by calibrating the compression method on zero/block-length test inputs. Count the directly invoked native SHA256, SHA384 and RIPEMD160 calls and infer padded block counts from actual lengths; count owner ECDSA calls and elapsed native/PQ time. This does not count every internal primitive (e.g. bitcoinjs transaction hashing, OpenSSL's internal digest and curve arithmetic) or yield a circuit row count. Compare with invocation work units for the baseline and adversarial fixture. No private data is emitted.

## Reproduction

Use Q07 pinned upstream/Core/Lean setup. Run `bash research/qproof-09/run.sh` with BITCOIND and UPSTREAM set; all original Q07 source hashes verified first. Build `cd research/qproof-09/stark; cargo build --release --locked` once Cargo.lock is retained; run executable with path to research/qproof-07/evidence/replay.json. Cargo.lock retains the complete initial CI resolution; subsequent builds use --locked. No GPU, network wallets or real funds. Both arms require independent successful execution before claiming pass.

## Full-custody next gate

Develop a composable cryptographic verifier trace that binds SHA2 compression, SLH verification and exact canonical signed messages to the actual Q07 statement. Test one genuine SLH signature proof first; benchmark all hash/circuit work and verify omitted-signature negative controls. Full G6 also needs authenticated outpoint DAG, chain evidence, root timestamp and observed conflict rules, budget/cache trace and external view freshness. Treat a proof over host-asserted booleans as a negative control, never a complete proof. Keep the parallel contract track and EspressoVM separate.

## First CI outcome

Run 49228794852, STARK job 151447571500, compiled successfully; the Q07-A proof and preceding public-input mutations reached the ordered-capacity negative control, which mistakenly swapped two identical 100000-satoshi capacities. The test asserted that the mutation must differ and stopped. Repaired the mutation to choose an actually unequal pair; retained the lockfile and failure receipt. Both repaired CI runs passed. See REPORT.md and ci-final.json for the independently reproduced proof and primitive-profile receipts.
