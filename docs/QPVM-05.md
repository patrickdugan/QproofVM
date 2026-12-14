# QPVM-05: compact checked XOR and authenticated interactive localization

## Status

REFERENCE_PASS / COMBINED_NATIVE_PASS. All new reference and native checks passed on Bitcoin Core 31.3, including a mined full-byte checked XOR dispute against the signed and actually funded plan. QproofVM remains a contract-local architecture with no shared registry, federation, auxiliary consensus, or EspressoVM dependency.

## 1. Full-byte checked XOR within the legacy opcode limit

QPVM-04 used a 239-opcode full-byte checked XOR predicate, rejected by Core; it funded separate low/high nibble predicates. Keep exactly the same three-table radix-16 one-time authentication key, checksum and opening semantics. Replace only the XOR arithmetic by two constant 16-entry ScriptNum lookup tables.

On a stack ending in the authenticated nibble x, push the constant table in descending index order. OP_16 OP_PICK copies x from beneath the table; OP_PICK selects f(x)=x XOR c. Move the result to altstack, drop the 16 table elements and original x, restore the result. Do this for the two nibbles, pack into the byte, and compare against the other authenticated endpoint. This uses existing numeric/stack/conditional/SHA256 opcodes only; every table entry is a small minimally encoded number. Authentication and the checksum are verified for both endpoints before arithmetic. No OP_CAT or ECC path is assumed.

| Reference predicate | Bytes | Counted opcodes |
|---|---:|---:|
| QPVM-04 full checked XOR (maximum) | 3478 | 239 |
| QPVM-04 split low/high (maximum each) | 3404 | 189 |
| QPVM-05 full checked XOR (every constant) | 3429 | 193 |

The new script is below both the 3600-byte standard P2WSH witness-script limit and the 201 counted-opcode limit. The prior two-disclosure closure theorem and its three-disclosure counterexample are unchanged.

Reference suite: 77,060 assertions, including all 65,536 (byte, constant) XOR lookup cases, resource checks for all 256 constants, 11,264 full authenticated predicates (11 constants, 256 inputs, four honest/error masks), and malformed-opening checks. Maximum sampled synthetic spend: 1041 vB (one P2WPKH payout plus commitment). The combined native test below confirms the 193-opcode predicate on Core 31.3.

Plan version 2 uses checked keys, a single predicate per XOR or ADD step, and one equivocation output per state. Version 1 remains byte-for-byte reproducible. For 255 all-XOR steps, fraud outputs fall from 510 to 255, total with equivocation from 766 to 511, output-only stripped funding serialization from 32,938 to 21,973 bytes. This excludes inputs, framing, fees and amounts. The plan still requires O(N) pre-funded outputs and key data.

## 2. Interactive localization

An independently checked local manifest, standing, prior state, confirmed/unspent funding map and plan certificate pin are prerequisites. An SLH-DSA interactive certificate under QPVM/DYNAMIC/INTERACTIVE/v1 binds the pinned plan certificate, signed transition hash and Merkle trace root. The client checks the signed transaction intent and anchor; the native harness separately verifies that exact transaction in the active regtest chain.

The responder supplies the Merkle branch for a requested state and the corresponding authenticated checked-key opening. The verifier requests initial and final states, checks signed state roots, and computes the honest trace locally. If the final state differs, maintain lo matching the honest trace and hi differing. Request the midpoint and replace the matching or differing endpoint according to its authenticated value. At adjacent lo and hi the deterministic step from the matching value must differ from the claimed next value. The two openings give the native full-byte fraud witness for the mapped outpoint.

Proof: the interval invariant holds initially, is preserved by every verified midpoint, and the interval length shrinks to at most ceil(previous length/2). For N>=1 at most ceil(log2 N) interior openings are necessary in addition to two endpoints. The equality pattern may change arbitrarily along the trace; monotonicity is unnecessary. This establishes some wrong step, not necessarily the first. If final states agree the verifier returns ENDPOINT_AGREEMENT_UNCHECKED, since a malicious trace can reconverge. Missing answers yield UNAVAILABLE; malformed openings yield REJECTED_RESPONSE. Neither yields a native fraud witness. No timeout/slash mechanism is implemented. The verifier still executes the honest program in O(N) locally, and the script graph remains O(N).

Reference model: 49,022 assertions over every interior match/mismatch pattern for lengths 1..13 (8,191 patterns), plus every single-cut pattern for lengths 1..255 (32,640 patterns). A 255-step terminal-disagreement dispute requires at most 10 disclosed states versus 256 in full publication. Merkle branches add logarithmic proof bytes per response. The integrated harness measures canonical JSON disclosure bytes, excluding shared plan/header/signatures and request transport overhead; this does not establish sublinear total setup.

## 3. Combined native experiment

settlement/interactive-regtest.cjs compiles and funds a 15-step checked XOR plan and distinct seal on isolated Core 31.3. It takes a locally queried stable-tip UTXO snapshot, derives the actual funding map, signs a manifest and plan certificate, chooses a synthetic fault after funding, signs and mines the transition anchor, then requests authenticated openings and checks the exact localized native witness. It compares the partial witness to full-publication verification, tests invalid indices/branches/slots/signatures/pins, withholding and reconvergent errors, and submits the witness and negative controls to Core. It tests both competing output scripts and reorg handling. All identities and preimages are deliberately public synthetic fixtures; no real funds. Upstream enrollment remains a synthetic signet fixture paired with the isolated regtest chain ID; this is a test-only split namespace. Native payout authorization remains blocked: output-independent successful witnesses can still spend to competing destinations.

The API trusts independently established local standing, prior state, chain view and pin selection, never a peer-provided confirmation flag. The harness does not establish a production chain-identity policy. The interactive transcript is an authenticated partial-evidence protocol, not an on-chain interactive game or covenant.

## Reproduction

```sh
node settlement/compact.cjs > /tmp/qpvm05-compact.json
diff -u receipts/qpvm05-compact.json /tmp/qpvm05-compact.json
node settlement/interactive.cjs > /tmp/qpvm05-localization.json
diff -u receipts/qpvm05-localization.json /tmp/qpvm05-localization.json
node settlement/interactive-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js > /tmp/qpvm05-core.json
```

Use the previously pinned Core 31.3 binary and exact upstream fixture. The native results and exact CI provenance are committed under receipts/.

## 4. Verified native results

[Actions run 49207300441](https://github.com/patrickdugan/QproofVM/actions/runs/49207300441) passed at tested source commit 55b3baf9908dc10e2af9371f46150009de1a55a0. Every earlier deterministic receipt reproduced, both prior native suites passed again (88 and 217 checks), and the combined QPVM-05 experiment passed 117 assertions. The actual Core binary matched the pinned 31.3 release SHA-256.

| New gate | Checks |
|---|---:|
| Compact checked XOR | 77,060 |
| Exhaustive localization model | 49,022 |
| Combined signed-plan and native dispute | 117 |
| Total | 126,199 |

The 15-step all-XOR plan funded 31 dispute outputs (15 fraud and 16 equivocation), compared with 46 using v1 split predicates. A separate seal was also funded. A stable-tip snapshot of canonical funding bytes and UTXOs supplied the local funding map. The genuine SLH-DSA-signed transition's exact anchor was mined. The synthetic single fault selected after funding occurred at edge 4; the bisection requested states [0,15,7,3,5,4]. Full-publication and partial-evidence verification generated the identical native witness and outpoint. Core accepted both competing 1041-vB spends; wrong preimage and honest-step controls were rejected. The alternate payout was mined and its competing spend excluded. Invalidation restored the plan output; reconsideration consumed it again.

| Disclosure/setup metric | 15-step native experiment | 255-step all-XOR model |
|---|---:|---:|
| Prior checked plan outputs | 46 | 766 |
| Compact checked plan outputs | 31 | 511 |
| Full-publication state openings | 16 | 256 |
| Interactive state openings | 6 | 10 |
| Full disclosure JSON bytes | 3554 | 56673 |
| Interactive response JSON bytes | 3242 | 8102 |

The 255-step figures are a deterministic size/model experiment, not a 255-step native funding campaign. The compact graph has 33.3% fewer dispute outputs at that scale; the terminal-mismatch path discloses 96.1% fewer states and 85.7% fewer disclosure JSON bytes. The byte counts exclude the common plan, signatures, certificates and transport requests. The verifier still does O(N) computation and pre-funding remains O(N). Native payout binding is still blocked.

The downloaded ten-file artifact (17,229 bytes) matched SHA-256 4b902a1ae98c3b6d88359dde2097295d2811180928c15365abb137186de6f90e. All deterministic files matched the corresponding committed Git blobs, and all three native files matched blobs independently reconstructed from the successful CI logs. See receipts/qpvm05-ci.json and receipts/qpvm05-core.json.

## Next gate

Investigate bounded challenge/response timeouts, authenticated publication and plan-pin lifecycle, while separating an availability/economic penalty from native payout authorization. The terminal-agreement counterexample prevents bisection alone from certifying a whole trace. No secure native payout covenant under total ECC compromise has been demonstrated. All work remains contract-local and regtest-only.
