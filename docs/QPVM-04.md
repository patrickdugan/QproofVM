# QPVM-04: dynamic post-funding slot authentication

## Status

REFERENCE_PASS / NATIVE_DYNAMIC_PASS. Separate signed plan-binding candidate awaiting CI. QproofVM is independent of any auxiliary consensus or registry. All fixtures are public and deliberately unsuitable for actual funds.

The native predicate now fixes *keys* rather than execution values at funding. An operator can select a byte later and disclose one preimage per nibble. A separate checksum construction limits recombination after two different disclosures. Both schemes are stateful one-time authorization mechanisms, not general-purpose reusable signatures.

## Construction

For each state slot i and each digit position j, generate 16 independent uniform 32-byte secrets R(i,j,d), d=0..15. Publish H(i,j,d)=SHA256(R(i,j,d)). Never repeat a key table across slots, epochs, or contracts. The compiler rejects duplicate commitments among the keys it sees; global key lifecycle remains an external responsibility.

Raw mode encodes x = l+16h as (l,h). Checked mode encodes it as (l,h,c) with c=(l+h) mod 16. A witness contains each selected 32-byte secret followed by the minimally encoded nibble. The script range-checks the nibble, selects the matching commitment from the constant table using OP_PICK, checks secret length and SHA256, then reconstructs the byte or the selected lane. The checked script also verifies the modular checksum. No new opcodes, ECC operations, or output introspection are used.

The fraud script takes authenticated before/after states from two different slots and succeeds on a wrong ADD-mod-256 or XOR step. In checked XOR mode the two nibble predicates are separate scripts using the same endpoint keys, since either nibble mismatch proves the byte step wrong. The equivocation script accepts two different authenticated openings for the same slot. A single opening is reusable as evidence and must not be treated as a transaction-bound signature.

## Recombination theorem

Work in the ideal disclosure model: commitments are distinct and no unreleased secret can be recovered; all disclosed openings are public. This is a conditional combinatorial result, not a concrete multi-target quantum security proof. For raw mode the possible authenticated values are exactly the Cartesian product L x H of disclosed low and high nibble sets. For checked mode the closure is the subset satisfying (l+h) mod 16 in the disclosed checksum set C.

With a single released byte, either closure contains that byte only. With two distinct bytes (l1,h1) and (l2,h2), if either coordinate agrees there are no novel combinations. Otherwise the two raw cross-combinations are novel. In checked mode, the cross sum l1+h2 cannot equal l1+h1 modulo 16 because h2 != h1, and cannot equal l2+h2 because l1 != l2. The other cross is symmetric. Thus two disclosures cannot create a third byte under checked mode. Three disclosures can: 0x00, 0x01 and 0x11 release the components of 0x10.

An equivocation witness demonstrates that two distinct byte values have authenticated openings for one slot. Beyond the first permitted disclosure, it does not necessarily establish that the signer intentionally issued both assembled messages. In particular, raw-mode mixes and checked-mode three-release mixes can be assembled from prior digit disclosures. This is why the result must not be represented as reusable EUF-CMA security or robust signer-attribution for arbitrary reuse.

## Exhaustive reference results

118,046 assertions passed in the JavaScript research runtime using the exact pinned upstream Q-Proof SHA-256 implementation. The Node runner independently uses Node crypto. The deterministic receipt is receipts/qpvm04-reference.json.

| Domain | Result |
|---|---:|
| Unordered distinct byte pairs | 32,640 |
| Raw pairs admitting novel bytes | 28,800 |
| Checked pairs admitting novel bytes | 0 |
| Unordered distinct triples | 2,763,520 |
| Checked triples admitting novel bytes | 754,688 |
| Maximum novel bytes for one checked triple | 4 |
| One-exposure checks | 512 |
| Script checks | 52,251 |

The pair count and triple enumeration include every distinct combination. The Script reference suite tests all 256 opcode arguments for resource limits, 11 selected arguments over all 256 inputs for every feasible predicate, same/different openings, incorrect/short preimages, wrong slots, nonminimal or out-of-range digits, missing witnesses, clean stack, duplicate-key rejection, and concrete disclosure-recombination examples.

| Mode / predicate | Max witness script bytes | Max counted opcodes | Within 3600 bytes / 201 opcodes |
|---|---:|---:|---|
| Raw ADD | 2252 | 111 | yes |
| Raw XOR | 2348 | 179 | yes |
| Checked ADD | 3382 | 171 | yes |
| Checked XOR full byte | 3478 | 239 | no, all 256 arguments |
| Checked XOR low lane | 3402 | 187 | yes |
| Checked XOR high lane | 3404 | 189 | yes |
| Raw equivocation | 2237 | 105 | yes |
| Checked equivocation | 3367 | 165 | yes |

Raw per-state key data is 1024 bytes and checked is 1536 bytes, before serialization. A normal opening contains two or three 32-byte preimages plus the small digit encodings. The receipt's 70/105-byte values refer to the measured fixture opening (including item lengths, excluding stack count and script), not worst-case witness size.

## Native experiment

settlement/dynamic-regtest.cjs creates all P2WSH scripts and funds them before choosing byte values from the hash of a subsequent confirmed block. It compares honest, erroneous, substituted, and independent later counterfactual openings; same/different equivocation openings; concrete recombination; two payout destinations; and an opcode-limit negative control. It broadcasts selected valid spends, mines them, checks chain-only UTXOs, and invalidates/reconsiders their block. The exact same endpoint keys are shared by checked XOR's two lane scripts.

The fixture intentionally uses public synthetic secrets and repeated counterfactual openings on isolated regtest. There is no security claim about fixture keys. A production implementation would require secure independent key generation, secret storage, publication/availability, crash-safe one-time state, and authenticated contract-specific key registration.

## Cost and unresolved binding

The construction is static per-step pre-funding of variable-value predicates, not dynamic transaction graph enforcement. For N steps there are N raw fraud outputs, or N plus the number of XOR steps for checked mode, with one optional equivocation output per state slot. Each bare P2WSH funding output consumes 43 stripped bytes. At N=255 all XOR in checked mode this is 510 fraud outputs (21,930 output bytes), or 766 outputs with 256 additional equivocation slots (32,938 bytes), excluding transaction framing, inputs, fees, and amounts. The checked state table alone is 393,216 bytes for 256 states. Script data is committed in P2WSH and revealed in spending witnesses.

These native predicates authenticate slot values, not their membership in a separately signed Merkle trace. A plan/transcript binding layer must match actual funded output scripts to a signed contract scope and publish authenticated openings matching the signed trace. Without such evidence, a correct off-chain trace and a conflicting slot opening can coexist. QPVM-03's payout boundary remains: a successful public hash-only witness does not select its authorized payout. No native PQ settlement, permissionless challenge against arbitrary post-funding traces, or compact interactive bisection is established.

## Reproduction

```sh
node settlement/dynamic-test.cjs > /tmp/qpvm04-reference.json
diff -u receipts/qpvm04-reference.json /tmp/qpvm04-reference.json
node settlement/dynamic-regtest.cjs > /tmp/qpvm04-core.json
```

Use the previously pinned Core 31.3 binary. The runner only starts a temporary isolated regtest daemon. Native receipts are recorded by CI.

First CI attempt (49204220738) reproduced all deterministic receipts, then hit the existing regtest runner's RPC authentication-cookie startup race before any native cases. Both runners now explicitly wait for the cookie before invoking bitcoin-cli -rpcwait. No native result is inferred from that failed attempt.

## Verified Core 31.3 result

[Run 49204334531](https://github.com/patrickdugan/QproofVM/actions/runs/49204334531) passed on tested commit 5c40d0d39d3921cd6a26210401b00e2fe10a2137. The checksum-pinned Core binary and Node reference replays passed. Native: 217 checks, 35 mempool observations (21 accepted, 14 rejected), 9 selected spends mined. The downloaded six-file archive's SHA-256 matched 1dee65d024d03ae9ed0c15a4b7039928763fe3d45f9270a439fbdf18a6eddb4e; all six file hashes are in receipts/qpvm04-ci.json. The complete dynamic native receipt is receipts/qpvm04-core.json.

| Valid native spend | vB |
|---|---:|
| Raw ADD | 728 |
| Raw XOR | 753 |
| Checked ADD | 1029 |
| Checked XOR low/high | 1034 each |
| Raw / checked equivocation | 725 / 1025 |
| Raw / checked opening | 428 / 578 |

Core rejected full checked XOR with "Operation limit exceeded". Both lane scripts passed independently, including rejection when the mismatch occurred only in the other lane. All five fraud predicates accepted two independently chosen post-funding values and both payout scripts for the same valid fraud witness. Raw two-release and checked three-release recombinations were also accepted and mined. Wrong preimages, correct steps, equal equivocation values and the inconsistent checksum were rejected. All nine consumed outputs were restored on block invalidation and consumed again on reconsideration. Rejections are policy-inclusive mempool observations, whereas the selected valid spends were actually mined.

## Signed plan-binding candidate

settlement/binding.cjs builds a contract-local plan from the manifest program and unique slot tables, deterministically compiles its fraud/equivocation outputs, checks a locally verified funding mapping, and verifies separate domain-separated SLH-DSA plan and transcript certificates. The caller locally pins the plan certificate hash. The transcript binds the existing signed transition and Merkle trace to every slot opening. An authenticated wrong step yields the exact outpoint and witness for the corresponding funded predicate. This is a full-publication client-side bridge, not an on-chain SLH-DSA verifier or a proof of canonical funding: independent local standing, prior state and chain view remain prerequisites. The current test uses the real upstream synthetic enrollment fixture and synthetic funding view; the independent native run above uses real regtest outputs. The Code Mode invocation timed out; CI must execute the candidate before it can be called verified.
