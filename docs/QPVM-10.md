# QPVM-10: durable LMS reuse evidence and scoped recovery

## Status

REFERENCE_POLICY_PASS / STORAGE_PASS / NATIVE_RETIREMENT_RECOVERY_PASS. Full CI passed on hash-pinned Bitcoin Core 31.3. QproofVM remains contract-local and independent of EspressoVM. Every key, spend and proof in the test harness is deliberately synthetic, on isolated regtest only.

QPVM-09 demonstrated the distinction between a canonical registration outcome and irreversible exposure of one-time signing material. Once two distinct valid signatures under one LMS slot have been observed, removing the block containing them cannot undo that exposure. The new observer records public cryptographic evidence independently of chain membership. It also supports explicitly agreed, root-signed recovery to a fresh delegated key while the same parent is still unspent.

## 1. Public, branch-independent evidence

A QPL9 observation consists of a delegation digest, body digest and exact LMS signature. Verify the RFC 8554 signature over the existing domain-separated message with the independently authenticated 56-byte LMS verification key. Derive the slot from that signature. The observation ID commits to the exact QPL9 payload. Two valid, distinct observations for the same key and slot form retirement evidence; different slots and exact retransmissions do not. Distinct valid signatures for the same message are also a conservative reuse signal.

The QPR0 carrier is a minimal single-push OP_RETURN: four bytes of magic, 56-byte public key and two 1,356-byte QPL9 records without their repeated magic, for 2,772 payload bytes. The pair is sorted by observation ID. Both signatures must verify under the same key with the same slot; the exact pair is independently checkable by any recipient with that public key. The evidence ID commits to the canonical payload. A proof can be relayed out of band or on Bitcoin. A recipient must match its public key to a locally trusted delegation before acting on it. No Merkle inclusion proof, canonical block height, or off-chain full plan body is needed to demonstrate the two cryptographic exposures. Cross-delegation observations signed under the same LMS key count, since the registration message binds the delegation digest. This policy does not prove signer misconduct or identify who created a valid signature after compromise.

A local set of verified observations induces a monotone retirement predicate. Union cannot turn an observed reuse into no observed reuse. This is a conditional set-theoretic statement, not universal knowledge of all exposures. A client without the relevant evidence may disagree with one that has it. Neither Bitcoin nor a shared registry enforces this observer state. Reuse detection is not a remedy for an OTS security failure; stop accepting/signing under the affected key.

## 2. Durable local archive

The POSIX archive stores public observations and independently verifiable proof objects under content-derived filenames. It is keyed by the exact LMS public key. Completed records are written to a temporary file, fsynced, atomically published by exclusive hard link, and the directory fsynced. Identical writes deduplicate and conflicting existing records fail closed. On opening, every retained record is revalidated and the retirement predicate recomputed. A partial temporary file is never an accepted record; a malformed committed record or missing expected archive is an error. Initializing over an existing directory is prohibited.

The guarded selector checks the signed lifecycle history, the current key archive, and each locally observed in-scope record, including records outside the registration window and unsettled records. A matching valid proof carrier can retire the key even outside the window. Explicit observation/proof import supports orphaned branches, mempool or direct communication and same-key records under other delegation IDs. The ordinary canonical selector remains responsible for the complete settled registration window. The guard also rechecks before binding; a stale selected object does not bypass retirement. A bounded per-view observation budget fails closed rather than treating unprocessed candidates as absent.

The archive has a 128-record capacity and the policy assumes serialized local calls. There is no hardware monotonic counter, malicious-disk rollback defense, multi-writer transaction isolation, automatic peer gossip, or global revocation. Durable guarantees are conditional on the filesystem honoring fsync and atomic hard links and the operator retaining the correct archive and history. Observation of a proof is branch-independent; dissemination and local availability remain separate obligations.

## 3. Explicit signed rotation

The initial descriptor and root SLH-DSA public key are locally pinned and established by the contract participants. A successor descriptor is signed in the existing delegation domain. A separate signature under QPVM/PLAN-LMS-ROTATION/v1 binds generation number, previous and next descriptor IDs, reason (reuse or voluntary), and evidence ID (zero for voluntary rotation). A reuse recovery carries the complete valid evidence pair under the old key.

The replayed history must be contiguous, rooted at the original local pin, and retain the same manifest/chain/epoch/parent/role scope. A successor must have a fresh LMS public key and tree identifier within that history. Its registration activation must not overlap the prior settled window. To append a recovery, the local client must explicitly agree to the exact rotation ID, observe that the prior registration window has settled, establish that the parent remains unspent and no successor has been accepted, and accept the rotation no later than the successor activation height. A known-retired current key requires evidence-bound recovery. The replacement archive must match the fresh key and contain no observed reuse. A root-signed voluntary replacement is also supported.

The journal retains each exact signed step in a durable, exclusively published generation file. It refuses gaps, replayed generations, wrong signatures, old keys under fresh descriptors and repeated tree identifiers. Previous descriptors cannot be used by the guarded selector after rotation. A reorg changes canonical registration facts but does not reset the locally agreed rotation history or either evidence or signing reservations. Rotations themselves are not selected by Bitcoin consensus: participants must agree to the recovery and current local guards. Different local rotation histories or evidence sets can yield different results. The recovery rule only covers an epoch with an unspent parent and no accepted successor; it provides no rollback of a settled successor or recovery from an unauthorized native spend.

## 4. Testing

Reference policy: 2,981 assertions, including 64 subsets of synthetic observations in both orders, exact duplicate and cross-delegation behavior, canonical proof bytes, truncations, incorrect messages, signed lineage checks, scope/pin/context and local recovery guards, repeated identifiers and old keys. The reference uses symbolic signature oracles; it does not claim cryptographic verification. The separate storage tests exercise actual POSIX writes, reopen, proof import, corrupt records, noncontiguous histories and both recovery and voluntary rotation.

The native fixture extends the already verified QPVM-09 seven-step campaign using actual RFC 8554 LMS and upstream SLH-DSA. It mines a branch with valid reuse, archives the evidence, invalidates the branch, reconstructs the clean canonical replacement and checks that the guarded selector still rejects the old key. It reopens archives, imports the proof at a peer, publishes the full public proof after the old window, and checks a late observer. It then signs and durably records a fresh-key rotation using the same actually unspent parent, runs a fresh registration window and compact audit, and tests the mapped native fraud witness. The public reuse proof and signed rotation are retained in the synthetic receipt. The original QPVM-09 fixture's continued use of a retired key is a regression control only; this new guarded workflow does not continue under the retired key.

Native payout authorization and response-dependent penalties remain unresolved under complete ECC compromise. Real Q-Proof enrollment is still synthetic signet-format evidence paired with isolated regtest. This is neither production wallet software nor NIST-qualified stateful signing hardware.

## Reproduction

```sh
node settlement/lms-retirement-test.cjs
node settlement/lms-retirement-test.cjs storage
node settlement/lms-retirement-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the previously pinned upstream fixture and Core 31.3 binary. Native and storage verification passed; receipts and artifact provenance are committed.

## 5. Verified results

[Actions run 49221615124](https://github.com/patrickdugan/QproofVM/actions/runs/49221615124) passed on tested source commit c722b6038272a0b5e13efe64c6b30f642eedde04. All earlier deterministic tests and seven preceding native Core campaigns passed again.

| New gate | Checks |
|---|---:|
| Public reuse proof and rotation policy | 2,981 |
| Durable observer/history storage | 22 |
| Native retirement, fresh-key recovery and dispute | 174 |
| Total | 3,177 |

The real LMS fixture published two valid distinct registrations under slot 0 in an alternate mined branch. The guarded observer derived a valid public proof, archived it, and continued returning LMS_KEY_RETIRED after that branch was orphaned and the clean replacement canonical window selected a different registration under the same key. Both the original observer and an independent proof-importing observer retained retirement across reopening their durable archives. A late observer also retired the key when the full proof was published on the replacement chain outside the original window.

The proof uses 2,772 payload bytes and the actual mined carrier occupied 2,898 vB. The proof is independent of a block's canonical status; it binds two verifiable LMS observations to one exact public key and slot. The old registration window ended at height 130. The recovered generation-one delegation began at height 132, with a fresh LMS tree and a root-signed rotation bound to the complete evidence. The original parent was still unspent and no successor had been accepted. The fresh registration occupied 1,486 vB and the subsequent anchor confirmed at height 137. The seven-round audit then produced a mined 994-vB native fraud witness. Old keys and repeated LMS tree identifiers were rejected in the signed lineage.

| Scenario | Result |
|---|---|
| Original canonical-only selector after reuse branch is orphaned | LMS_SELECTED |
| Persistent observer after reorg and restart | LMS_KEY_RETIRED |
| Independent observer after proof import and restart | LMS_KEY_RETIRED |
| Late observer after on-chain proof publication | LMS_KEY_RETIRED |
| Explicit signed recovery with fresh key and unspent parent | Generation 1 accepted |
| Old key presented under new descriptor | Rejected |

The archive and journal are local state, not consensus objects. The tests cover serialized operations on POSIX storage, malformed committed files, explicit scope and recovery guards, and actual cryptographic proof verification in regtest. They do not establish resistance to disk rollback, hidden reuse, cloned keys, incomplete observation, conflicting locally agreed recovery histories, or physical power loss. An observer that misses the evidence can still select the old key. The recovery protocol requires explicit agreement and cannot replace an already accepted successor. Native payout authorization and response-dependent penalties remain unresolved.

### Artifact verification

The downloaded 26-file archive (96,742 bytes) independently matched SHA-256 `c9b04085397c9cd679aaf6cab7d40b93178bb17040366488e5cc3fe48d95e053`. Local ZIP integrity validation passed; every JSON receipt reports PASS. Each file's SHA-256 and Git blob hash are recorded in receipts/qpvm10-ci.json. The complete synthetic public evidence, original delegation and signed rotation are retained in receipts/qpvm10-core.json.

## Next gate

QPVM-11 should investigate the availability and synchronization boundary for public retirement evidence, including verified evidence exchange, monotone local merge, late observation and signed lifecycle fork conflicts. Compare explicit recovery with full SLH-DSA registration and finite tickets. Keep evidence propagation and agreement assumptions separate from signature security and native enforcement. Do not claim a consensus-enforced payout or response penalty from the local observer.
