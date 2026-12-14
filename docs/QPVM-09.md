# QPVM-09: scoped delegated LMS registration

## Status

RFC_VECTOR_PASS / REFERENCE_REGISTRATION_PASS / GENERATED_SLOTS_PASS / POSIX_LEDGER_PASS / NATIVE_REGISTRATION_PASS. Full CI passed on hash-pinned Bitcoin Core 31.3. QproofVM remains a contract-local architecture with no EspressoVM, registry, committee, sidechain or auxiliary consensus. Every fixture uses deliberately public synthetic keys and isolated regtest funds.

QPVM-08 reduced on-chain registration to an authenticated membership ticket, but its signed allowlist required all eligible body digests in advance. This stage delegates a bounded signing key instead. It allows new certificate bodies after delegation, up to the number of unused one-time keys.

## 1. Standard LMS primitive

The implementation fixes RFC 8554 LMS_SHA256_M32_H5 (type 5) with LMOTS_SHA256_N32_W8 (type 4), using SHA256, 32-byte outputs, 34 chains per LMOTS key, and a height-five LMS tree. The wire public key is 56 bytes. The LMS signature is 1292 bytes: four-byte leaf index, 1124-byte LMOTS signature, four-byte LMS type and five 32-byte authentication nodes. There are 32 one-time signing slots. See [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html), sections 4–5 and Appendix F.

The independent RFC 8554 Appendix F Test Case 1 fixture comes from [Cisco's test_testvector.c](https://github.com/cisco/hash-sigs/blob/77688282cbfc0070f5355efeae8d2ea2f57b9168/test_testvector.c), blob 05c46cd941b02ab66c699a867c480766352eb522. It contains the public HSS test data, decomposed into a top LMS public key and child-key signature plus a child LMS message signature. No external implementation code is copied. Both signatures verified against the actual pinned SHA256 implementation in the research JS runtime. Twenty-four malformed-signature, message, root and length controls also passed (26 assertions total). This validates interoperability for the selected parameter pair, not general HSS support or certification.

The fixture signer derives RFC Appendix A pseudorandom private elements from intentionally public deterministic seeds; it tracks used slots in memory. Its explicitly named unsafeTestSign entry point exists solely to create counterfactual public-fixture reuse controls. Never use this implementation for real funds or keys. The separate Node test exercises all 32 generated-key slots, negative controls and exhaustion.

## 2. Contract-local delegation and carrier

A real SLH-DSA signature under QPVM/PLAN-LMS-DELEGATION/v1 authorizes a descriptor containing version, authenticated epoch scope, exact local activation/registration/depth policy and the 56-byte LMS public key. The descriptor hash is independently pinned before activation. The descriptor does not include plan digests. Distinct valid descriptors still require prior agreement; the protocol does not choose between them. A key must never be reused across descriptors, epochs, processes or restored backups.

For each candidate, the original SLH-DSA-signed plan certificate remains off-chain. Its exact existing QPP7 body (including signature) is hashed under QPVM/LMS/BODY/v1. The delegated key signs a 32-byte domain-separated hash of the delegation ID and body digest. The QPL9 record is a minimal single data push containing four-byte magic, 32-byte delegation ID, 32-byte body digest and 1292-byte LMS signature: 1360 payload bytes. The message and carrier domain are distinct from previous modes. The full SLH plan signature is independently checked when binding; LMS cannot replace that check.

On a complete canonical scan, wait until the entire registration window is settled. Ignore wrong-delegation, malformed or cryptographically invalid records and deduplicate byte-identical retransmissions. Verify every in-window candidate, up to a fail-closed 128 distinct-record budget. Select the earliest valid record by height, transaction and output order if no two distinct valid records expose the same slot. A visible slot reuse (including two different signatures for the same message) instead yields LMS_REUSE_DETECTED. Different slots can authorize competing candidates. The canonical ordering policy is unchanged in the absence of reuse. The signature verification and all selection logic are client-side.

Selection is independent of off-chain availability. Only the exact selected signed body may bind; unavailable body yields LMS_DATA_REQUIRED and wrong or spent plan yields LMS_REJECTED. No fallback. All selected objects and chain views must come from local verification. A changed canonical chain can change selection; it must not reset private signing state. Hidden reuse, or reuse disclosed outside the selected canonical interval, cannot be ruled out by canonical selection. A production client must permanently retire a key on evidence of reuse, including evidence from an orphaned branch; merely reorging away a conflicting signature does not repair cryptographic security. The native counterfactual experiment continues only with intentionally public fixture keys.

## 3. Signing state and security boundary

The Node POSIX fixture reservation ledger creates a unique directory for a public-key ID and refuses initialization over an existing directory. A slot marker is created exclusively, written and fsynced, then its parent directory is fsynced before the signing callback executes. Failed signing burns its slot. An empty marker is treated as spent, and competing processes race through exclusive creation. There is no deletion/reorg path. The included tests exercise concurrent process contention, failure, empty markers, restart and exhaustion. This is a local state-management experiment, not rollback protection, power-loss certification, or proof of correct persistent behavior on every filesystem. Cloned seeds, restored disks, malicious deletion and multiple independent ledgers remain hazards.

[NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) describes stateful LMS/HSS and imposes hardware/key-state requirements for its approved profile. This public-seed fixture software is not NIST-certified and does not satisfy its hardware key generation and signing requirements. RFC algorithm conformance should not be conflated with deployment qualification. Do not treat reuse detection as cryptographic protection once an OTS key has been reused.

## 4. Reference and native campaigns

The registration reference model passed 303 checks, including 288 timing/order cases, malformed carrier, incorrect proof, duplicates, same-slot reuse, wrong context/pin/policy, incomplete views, withholding and bounded verification budget. It uses mock signature oracles for policy tests; real cryptography is exercised by the external vectors and Node/native fixture.

The native harness derives actual compact seven-step funded plans, signs a real scoped SLH-DSA delegation before creating either plan body signature, signs candidate digests with different LMS slots after delegation, and compares the 1360-byte carrier to the full 17293-byte QPP7 carrier with the same confirmed disposable fee input. It tests canonical ordering, invalid carrier, exact duplicate, selected-body withholding, and an alternate mined branch containing two genuine distinct signatures under one slot. The reuse branch is a deliberately invalid protocol history, solely to verify fail-closed detection. The final replacement branch and audit are regression fixtures, not evidence that a reused key is safe. A separate test ensures the reservation ledger never unburns either slot during reorg. The full compact audit must produce a mined native fraud witness for the actual selected funding output.

The test-only upstream enrollment remains synthetic signet paired with an isolated regtest chain ID. The new scheme requires local prior agreement, protected one-time state, off-chain signed bodies, and complete canonical observation. Both previous full-certificate and finite-ticket modes remain available. No output covenant, native payout authorization or response-dependent penalty is demonstrated.

## Reproduce

```sh
node settlement/lms-test.cjs vectors
node settlement/lms-test.cjs
node settlement/lms-registration.cjs
node settlement/lms-ledger.cjs
node settlement/lms-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

The Node scripts require no npm dependencies. Use the pinned upstream fixture and Core 31.3 binary from previous stages. External vector, registration, generated-key, ledger and native receipts are committed.

## 5. Verified results

[Actions run 49216330400](https://github.com/patrickdugan/QproofVM/actions/runs/49216330400) passed at tested source commit 369dc76e3cd48514c2a9594fa8d72724e4938f00. All preceding deterministic tests and six earlier native campaigns passed again.

| New gate | Checks |
|---|---:|
| RFC 8554 external LMS vectors | 26 |
| Registration policy model | 303 |
| Generated-key tests over every slot | 162 |
| POSIX reservation ledger | 42 |
| Native delegated registration, reorg and audit | 141 |
| Total | 674 |

Both independent RFC 8554 signatures verified. All 32 generated fixture slots signed and verified, rejected modified messages and authentication paths, and refused reuse. The reservation ledger admitted exactly one of eight concurrently competing processes for the same slot. Failed signing and empty-marker controls burned their slots. These tests do not simulate physical power loss or malicious disk rollback.

The native test signed the delegation before either full plan body signature was produced. The two later signed-body digests used slots 0 and 1. The canonical ordering first selected slot 0 at height 129; the replacement branch selected slot 1. A separate deliberately conflicting mined branch produced two genuine signatures for distinct bodies under slot 0 and correctly returned LMS_REUSE_DETECTED. Both local reservation markers remained consumed after invalidation. Continuing to test a clean canonical selection after this exposed reuse was permitted solely because the fixture keys are public. A production observer needs permanent, independently retained retirement evidence across reorgs and out-of-window disclosure; this implementation's canonical selector does not implement such an observer.

| Registration measurement | Full QPP7 | Delegated QPL9 |
|---|---:|---:|
| Payload | 17,293 B | 1,360 B |
| Transaction vsize | 17,430 vB | 1,497 vB |
| Reduction in vsize | | 91.41% |

The full-certificate candidate passed testmempoolaccept; the compact LMS registration was mined. Both cost candidates used the same disposable fee input. The delegation adds 529 canonical JSON bytes and a 17,088-byte raw SLH-DSA signature off-chain; the selected original signed body is also required. Compared with QPVM-08's 101-byte two-member ticket, QPL9 is larger, but the candidate digests need not be determined at delegation. The native test already had funded plan contents, so it demonstrates post-delegation body signing, not arbitrary post-delegation funding creation.

The subsequent signed transition anchor confirmed at height 132. The seven-round compact audit reconstructed the first erroneous step, consumed the correct dispute output and mined the 993-vB fraud witness. It still accepted both alternative payout destinations before mining. Withholding the first body produced LMS_DATA_REQUIRED and prevented fallback. Neither native payout authorization nor response-dependent penalties follow from delegated registration.

### Artifact verification

The downloaded 23-file artifact (33,586 bytes) matched SHA-256 `c04e39b05e382e6a9799e20b527267fb7bd8cb14629a0387cfe5a4dc21bea398`. A local ZIP integrity check passed and every JSON receipt reports PASS. Git blob IDs for the new generated-slot, ledger and seven native receipts were independently reconstructed from the CI logs and matched the downloaded bytes. Deterministic receipt blob IDs matched the tested tree. All SHA-256 and Git blob IDs are retained in receipts/qpvm09-ci.json.

## Next gate

Add a durable, branch-independent public reuse evidence/retirement mechanism with replay tests and explicit trust assumptions; test delegation key rotation and recovery without permitting a reused key to reenter service. Compare the RFC LMS carrier against the finite allowlist and full SLH-DSA control under availability and signer-state faults. Continue treating the native payout gate as unresolved under complete ECC compromise.
