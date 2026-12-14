# QPVM-03: P2WSH fraud predicates and the payout boundary

## Verdict

REFERENCE_PASS / NATIVE_REGTEST_PASS / DIRECT_BRIDGE_PAYOUT_BOUNDARY_CONFIRMED. QproofVM remains entirely contract-local. There is no federation, auxiliary consensus or EspressoVM dependency. The experiment separates a hash-based computation predicate from control of the spending transaction's outputs.

Local Bitcoin Core execution was blocked: bitcoind and bitcoin-cli are absent and the process container cannot resolve bitcoincore.org; the attempted download of the official checksum file also failed. The original harness ran successfully in GitHub Actions on a hash-pinned Core 31.3 binary. Only disposable regtest funds were used. No mainnet security claim follows.

## Test results

| Gate | Result |
|---|---|
| Minimal ScriptNum encodings, including 128..255 | 263 assertions |
| Exhaustive ADD/XOR computation for every byte input and every byte argument | 131,072 assertions |
| Committed wrong-step vs honest-step and substituted openings | 22,528 assertions, 5,632 step cases |
| Malformed witness/number/commitment checks | 13 assertions |
| Competing synthetic payout transactions | 6 assertions |
| Total restricted reference interpreter checks | 153,882 |
| Real SLH-DSA/Q-Proof-to-Script bridge | 11 additional assertions, prior 2,383 fixture checks replayed |
| Bitcoin Core regtest (initial run) | PASS, 68 assertions; 16 mempool cases, 6 accepted and 10 rejected |
| Expanded direct-bridge Core regtest | PASS, 88 assertions; 20 mempool cases, 8 accepted and 12 rejected |

The script tests were executed against the pinned upstream SHA-256 implementation in the JS research runtime. The bridge replayed QPVM-02's actual pinned upstream browser-bundle cryptography and creates another genuinely SLH-DSA-signed manifest and transition. Both receipts are deterministic. The supplied Node CLI entry points use Node crypto for the standalone reference suite and the pinned upstream bundle for the bridge.

## Compiled predicate

Fix an opcode (ADD modulo 256 or XOR), constant byte argument c, and endpoint commitments H(a), H(b), where a and b are minimally encoded nonnegative ScriptNums in [0,255]. The P2WSH witness supplies [a,b,script]. The witness script checks the hash commitments, range-checks the numbers, computes f_c(a), and succeeds exactly when f_c(a) != b, subject to hash binding. All scripts are constructed from existing active SegWit v0 opcodes. No ECC key or signature opcode appears.

ADD conditionally subtracts 256 from the sum. XOR is compiled into eight high-to-low bit tests with conditional subtraction and accumulation. This avoids disabled bitwise opcodes and concatenation. Across every constant argument the maximum observed script sizes/counts are:

| Operation | Witness script bytes | Counted opcodes |
|---|---:|---:|
| ADD | 103 | 20 |
| XOR | 199 | 88 |

These are below the SegWit v0 legacy script limits of 10,000 bytes and 201 counted opcodes; the standardness check is a separate Core gate. Range checks and minimal ScriptNum encoding prevent treating negative or out-of-range fixture states as valid bytes. The reference interpreter implements only the emitted opcode subset and is not a consensus implementation.

### Explicit restriction: fixed endpoints

The two commitments are fixed in each witness script at creation of the output. They do not authenticate arbitrary endpoints from an already-funded QPVM-02 Merkle trace root. Byte-state commitments are easily enumerable; they provide no hiding. A malicious operator may refuse to fund a corresponding output, so this does not yet provide a permissionless challenge against any post-funding trace. No general Merkle verifier or dynamic opcode evaluator in Script is claimed. One output per step is an expensive static comparison baseline, not a complete BitVM dispute graph.

## Output-independence proposition

Let a SegWit v0 funding output have a fixed script S, and let w be a witness accepted by S. Assume the executed path uses only witness/constant/stack/hash/numeric operations (possibly locktime or sequence checks with the relevant fields held fixed), with no independently secure output-binding authorization. Fix the input prevout and other transaction fields which S observes. Let T and T' be two otherwise valid competing transactions spending that same output, differing only in their payout script while preserving input amounts, output amounts and fee.

Then S(w,T)=S(w,T'), because all inputs to the predicate and observed transaction context are equal. No choice of operator-specific shadow signature checked exclusively by clients changes this equality. Bitcoin's single-spend rule prevents both conflicting spends from confirming on one valid chain. It cannot select the client-authorized payout among them.

The proposition is conditional on competing transactions being otherwise consensus-valid and the selected path having no surviving output-dependent authorization. It does not cover scripts with an actually secure output covenant or signature, and does not establish a universal impossibility theorem for every current-script protocol. A presigned graph with breakable ECC enforcement cannot be promoted to PQ-safe native settlement merely by adding a Q-Proof signature to an off-chain statement.

## Concrete bridge result

Using the QPVM-02 real v5 receipt fixture, a new PQ manifest pins a P2WSH hash gate and a signed transition commits to its normalized transaction intent and exact anchor. Two serialized synthetic transactions differ only in output 0's script:

- Original payout: VALID_EVIDENCE; reference P2WSH predicate accepts.
- Alternate payout: INVALID_EVIDENCE (outputs); the identical witness satisfies the same reference P2WSH predicate.

Both transactions retain exactly the same input, witness bytes, output values, locktime and commitment payload. Their transaction IDs independently match bitcoinjs-lib. Each has 141 stripped bytes, 213 total bytes and 636 weight units in this synthetic template. The example fraud-gate spending template has 674 WU (169 vB rounded up), excluding funding and dispute setup. These are wire-format measurements, not observed regtest fees.

This is a direct cross-layer counterexample, rather than a purely Boolean authorization model. It shows how strong off-chain PQ authentication and an ECC-free fraud predicate can coexist with an unresolved native payout guarantee.

## Native regtest harness

settlement/regtest.cjs launches a temporary isolated Bitcoin Core regtest daemon, checks its chain, creates a disposable wallet, mines funding, and funds six P2WSH scripts. It checks each through testmempoolaccept with two different payouts. It checks wire/txid/weight parity with decoderawtransaction, malformed openings, confirms a selected hash-gate spend, checks exclusion of the alternative, invalidates and reconsiders that block, and records a JSON receipt. It never connects to a public Bitcoin network or uses real funds.

This harness intentionally uses a separate test-only regtest identity context; it does not silently map a regtest output into upstream signet standing. The genuine Q-Proof enrollment bridge above remains synthetic signet-format evidence. Actual canonical chain integration and upstream regtest support remain separate obligations. Mempool rejections must be read as policy-inclusive; a failing mempool test alone is not a proof of consensus invalidity.

Run:
```sh
node settlement/test.cjs > /tmp/qpvm03-reference.json
diff -u receipts/qpvm03-reference.json /tmp/qpvm03-reference.json
node settlement/bridge.cjs upstream-q-proof/explorer/dist/receipt-verifier.js > /tmp/qpvm03-bridge.json
diff -u receipts/qpvm03-bridge.json /tmp/qpvm03-bridge.json
node settlement/regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js > /tmp/qpvm03-core.json
```

For native tests use a verified Bitcoin Core binary, preferably v31.3 (source commit 107ecee166a4ddf7acb8d9cc9b8627888becea91). The initial harness passed in GitHub Actions; local Core remains unavailable. BITCOIND and BITCOIN_CLI environment variables may select explicit binary paths. KEEP_QPVM_REGTEST=1 retains synthetic debugging data locally.

## Verified first Core run

Tested source commit: 117343b701a9c279a67e1b3579991f5a611e90b2. [Actions run 49191607139](https://github.com/patrickdugan/QproofVM/actions/runs/49191607139) passed every step, including deterministic receipt replay and the Core 31.3 binary checksum check. The archive was downloaded and its exact SHA-256 verified: e237e9ec3ca4ad588634b4eeabd0e8aec37234ea7f75b9a9082d8ab3fc3b6649. All four contained receipt Git blob IDs matched the expected committed or log-derived IDs. The native receipt is retained at receipts/qpvm03-core-initial.json.

| Case | Core result | vsize on success |
|---|---|---:|
| Hash gate, either payout | Both accepted | 147 vB |
| ADD fraud, either payout | Both accepted | 157 vB |
| XOR fraud, either payout | Both accepted | 182 vB |
| Honest ADD and XOR, either payout | Rejected | |
| Wrong preimage, substituted openings, invalid range | Rejected | |
| Competing hash-gate spend after first confirmed | Rejected (missing inputs) | |

The selected hash-gate spend was mined and a block invalidation restored the chain-only UTXO; reconsideration consumed it again. The first native run tested fraud spends in the mempool only. The expanded run below mines both fraud predicates and executes the direct bridge.

## Expanded native direct bridge: confirmed PQ-rejected payout

Tested commit: 07b7c7d32679c2693c1ae4cc7c88614f112627b9. [Actions run 49192214081](https://github.com/patrickdugan/QproofVM/actions/runs/49192214081) completed successfully. All deterministic QPVM-02 and QPVM-03 receipts reproduced under Node CLI. Core binary 31.3 matched the pinned SHA-256. The downloaded four-file archive matched SHA-256 6bd493da851b9fc3fd88bee41182fb76cf4250bb8d31318846b9596b028b916d; all four Git blob IDs were independently checked. See receipts/qpvm03-core.json and receipts/qpvm03-ci.json for the exact run.

The direct experiment generates a genuine SLH-DSA manifest and transition for the actual funded regtest hash-gate UTXO. The earlier upstream v5 enrollment and its timestamp remain synthetic signet evidence, with the actual regtest genesis hash as the execution chain ID. This split namespace is a deliberately restricted test adapter, not a production chain-identity policy or real regtest enrollment. The client verifies the authorized transaction and rejects the redirected transaction. The two transactions use the identical input, witness, output values, anchor and locktime; only the first output script differs.

| Direct bridge outcome | Authorized successor | Redirected payout |
|---|---|---|
| QPVM PQ evidence | VALID_EVIDENCE | INVALID_EVIDENCE (outputs) |
| Bitcoin Core testmempoolaccept | allowed | allowed |
| Weight | 636 WU | 588 WU |
| vsize | 159 vB | 147 vB |
| Confirmation in experiment | competing spend rejected after mining | mined; 90,000 sat output confirmed |

The authorized successor uses a P2WSH output. The redirected destination is a disposable P2WPKH wallet output. Its shorter serialization explains the weight difference; both spends have equal absolute fee. Core also mined the alternate payout of each ADD/XOR fraud script. The three conflicting alternatives were subsequently rejected as missing inputs. Invalidating the containing block restored all three chain-only UTXOs, and reconsidering the block consumed them again.

This is a concrete native consensus outcome for the successful spends: a real mined regtest block contains the PQ-rejected payout. The 12 rejected mempool observations remain policy-inclusive rather than independently forced-block consensus tests. The result rules out native payout authorization for this specific output-independent path even though its client-side authorization is genuinely PQ-signed. The fraud predicates still use fixed endpoint commitments. The experiment supplies no post-funding arbitrary-trace challenge, secure payout covenant, production enrollment or funded-mainnet claim.

## Next questions (QPVM-04)

1. Test explicit one-time hash commitments to variable states in pre-funded scripts, and their equivocation conditions. Separate authenticated post-funding trace openings from ordinary arithmetic correctness.
2. Develop a binding bridge from a pre-funded dispute output to a post-funding trace commitment. Quantify static per-step outputs vs a BitVM-style one-time commitment and interactive challenge; do not assume an unimplemented OP_CAT or arbitrary Merkle verification.
3. Establish what an ECC-free reward/slash path can guarantee when the successful witness becomes public and a second transaction redirects the reward. Explore explicit economic/availability assumptions as separate overlay modes. Preserve the native output-binding failure until a constructive surviving mechanism exists.
