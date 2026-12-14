# QPVM-11: bounded verified evidence exchange and signed lineage conflicts

## Status

REFERENCE_MODEL_PASS / STORAGE_PASS / NATIVE_SYNC_AND_FORK_PASS. Full CI passed on hash-pinned Bitcoin Core 31.3. Independent contract-local QproofVM; no EspressoVM, shared registry, committee or auxiliary consensus. All keys and funds in the campaigns are public synthetic fixtures on isolated regtest.

QPVM-10 persisted a valid reuse proof after observing it. Two participants can instead each see only one of the conflicting signatures. Neither locally knows of reuse until the signatures are exchanged. This stage adds bounded authenticated evidence merging, inventory-directed exchange, and a durable conflict latch for incompatible root-signed delegation histories.

## 1. Bounded evidence join

For a locally authenticated exact LMS public key, verify each observation using the existing RFC 8554 verifier and QPL9 domain-separated registration message. Derive its signing slot and observation ID from the full carrier. For each of the 32 slots, keep the two smallest distinct verified IDs (lexicographic byte order) and the corresponding complete observations. Canonical snapshots order slots ascending and then IDs ascending.

Let m_2(S) denote the two least distinct elements of a totally ordered finite set, retaining all when fewer than two exist. For any finite sets A and B,

    m_2(A union B) = m_2(m_2(A) union m_2(B)).

Proof: an element excluded by m_2(A) has at least two smaller distinct elements in A, so it cannot be among the first two elements of the union; likewise for B. The retained elements therefore suffice. Applying this identity independently to every signing slot proves associativity, commutativity and idempotence of normalized union. With the induced join order x <= y iff join(x,y)=y, retirement (existence of at least two observations at one slot) is monotone. The canonical witness can change when a smaller ID arrives; retirement cannot disappear, and any previously exported valid proof remains valid. This is not literal set inclusion of retained snapshots.

The bound is 64 observations per key, independent of total retransmissions or subsequently observed reuse. The join input cap is 128 observations; snapshots must have at most 64 and be canonical. Each incoming observation is reverified; invalid or wrong-key input fails before committing a new snapshot. Exact observation IDs and canonical encodings depend on collision resistance. An empty or stale remote snapshot cannot retract local evidence.

An inventory is a version, key ID and sorted list of retained observation IDs. A sender can return records absent from the remote inventory. If the inventory truthfully describes the remote snapshot, the receiver obtains exactly the join by validating and merging this delta. Inventories themselves are unauthenticated hints: a false inventory can suppress transfers. No inference of completeness, no proof of absence and no guaranteed convergence under censorship or withholding follows. The convergence statement requires eventual delivery of sufficient verified evidence and a shared pinned key.

## 2. Exchange format and durable snapshot

QPX1 is a minimal single-push OP_RETURN carrier for one exact public key and 1..8 observations. Its bytes are four-byte magic, 56-byte LMS key, one-byte count and 1,356 bytes per QPL9 observation with the repeated QPL9 magic removed. Records are sorted by distinct observation ID. All are cryptographically verified against the locally expected key; the packet cannot install a trust root. Strict decode/re-encode checks reject trailing bytes, noncanonical order, wrong key and invalid signatures. One/two/eight record payloads are 1,417 / 2,773 / 10,909 bytes. QPX1 is exchange transport, not an eligible registration ticket. The existing two-observation QPR0 proof has one byte less framing and remains the natural carrier for a known retirement proof. Packet publication is optional; direct exchange is supported. There is no peer network service in this prototype.

The POSIX sync archive stores a canonical normalized snapshot and replaces it atomically after validation, with file and directory fsync. It provides observe/importProof/status to the previous lifecycle guard and explicit inventory/delta/merge/receivePacket methods. Reopening revalidates all stored signatures and the canonical encoding. No reset API. Compared to QPVM-10's append-only observer, this is a bounded replacement snapshot and depends on serialized local calls, honest non-rollback storage, correct key pinning and successful durable commits. Power-loss certification, malicious rollback, deletion, concurrent writer isolation and key-state hardware remain outside the model.

## 3. Signed lineage conflict

For a locally pinned genesis delegation and root SLH-DSA identity, independently replay two complete signed rotation histories, using QPVM-10's checks on scope, generation, signature domains, predecessor/successor IDs, reuse evidence, unique LMS keys/identifiers, and nonoverlapping windows. Compare the ordered rotation-statement IDs (not signature bytes). Equal histories or a prefix extension produce an observation only; no peer history is automatically adopted. Two different valid statements after the same authenticated common prefix produce LIFECYCLE_FORK. This is intentionally conservative, even if the root signed alternative proposals that participants never locally adopted.

A portable proof carries the initial pin, complete common prefix, and two valid distinct next signed rotation entries ordered by statement ID. Verify both one-step extensions of the common prefix. The proof ID binds the prefix and the two ordered statement IDs; alternate valid signature encodings of the same statement alone do not constitute a fork. The proof does not require a canonical chain or peer-provided statements about unspent parents, accepted successors or local approval. It proves root-signed incompatible authorization histories, not that both were executed or that a particular party misbehaved.

The fork journal retains an independently verified observed lineage separately from the agreed local history. It extends the observed prefix when possible and latches a valid conflict between any two observed histories, including two peer extensions of the same locally unadvanced genesis. It also compares the local history on reopening/use. An invalid peer history does not latch a conflict; corrupted local retained state fails closed. A verified proof can be imported independently. The guard blocks selection, binding and append once a conflict is observed. It deliberately offers no automatic fork choice or clearance. A consistent longer peer history still requires the prior explicit local recovery/append procedure. The conflict mechanism applies only where clients use the guarded adapter; low-level legacy APIs remain research tools. A peer that has never received the conflict may continue its own history. There is no global agreement protocol or consensus-enforced revocation.

## 4. Tests and native campaign

The reference model passed 36,250 assertions using pinned upstream SHA256 with symbolic signature oracles: 36,200 algebra tests (32 subsets, 1,024 concrete pairs, 32,768 abstract per-slot associativity cases, 128 concrete triples and capacity/invalid input cases), 32 codec tests, and 18 fork tests. The separate Node storage suite covers partial observations, anti-entropy, atomic rejection, restart, stale/empty/replayed snapshots, invalid stored files, peer-peer conflicts before adoption, independent proof import, explicit nonconflicting append and fail-closed corruption.

The combined native harness extends QPVM-10's already verified seven-step campaign. Two isolated local archives observe separate genuine LMS signatures, one from a branch subsequently orphaned; the canonical-only selection can still look clean. They exchange verified deltas, retire and converge, reopen, incorporate additional valid synthetic exposure records and verify an earlier proof remains valid. A two-record QPX1 carrier is mined and orphaned/reconsidered, with a late observer retaining retirement. The actual unspent-parent recovery and fresh-key registration use the fork guard and a bounded new-key archive. The compact audit produces a native fraud spend. Only after this positive control, the synthetic root signs a different valid rotation to an alternate RFC-vector public key; the original lineage freezes. A separate observer with no adopted rotation sees both peer histories and must also freeze after restart; an independent observer imports the portable proof. The receipt retains the complete synthetic signed fork and initial delegation. No alternate plan executes after conflict.

The existing payout boundary remains: native hash-only fraud predicates do not bind a successful spend's payout. Neither proof dissemination, storage nor local conflict detection supplies native output authorization or a response-dependent penalty. Enrollment remains synthetic signet-format evidence paired with an isolated regtest execution chain.

## Reproduction

```sh
node settlement/lms-sync-test.cjs
node settlement/lms-sync-test.cjs storage
node settlement/lms-sync-regtest.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Use the exact upstream browser fixture and previously hash-pinned Core 31.3 binary. Native and storage results passed; the verified receipts and artifact provenance are committed.

## 5. Verified results

[Actions run 49223587675](https://github.com/patrickdugan/QproofVM/actions/runs/49223587675) passed on tested source commit c7e12d6313cd58fa117138ae9b3e5bd3d69022b0. All preceding deterministic tests and eight prior native campaigns passed again.

| New gate | Checks |
|---|---:|
| Bounded join, codec and signed-lineage model | 36,250 |
| Durable sync archive and observed-lineage journal | 27 |
| Native evidence exchange, recovery and fork conflict | 203 |
| Total | 36,480 |

Two independent observers retained different genuine LMS signatures at slot zero, with one observer learning its signature from a subsequently orphaned block. Neither initially detected reuse locally. The two exchanged three verified missing records in total (4,190 binary payload bytes, with 395 bytes of canonical JSON inventories). Both independently detected retirement and converged. After reopening their archives and merging further valid exposure records with a third observer, all three normalized snapshots matched and retained just three records. The original exported proof remained independently valid even after the canonical retained pair changed. Empty or duplicate snapshots did not retract evidence; a mixed valid/invalid exchange did not alter the stored snapshot.

A two-record QPX1 packet was mined in a 2,899-vB transaction (2,773-byte payload), alongside the separate earlier 2,898-vB QPR0 proof publication. A late observer verified the packet and remained retired after its containing block was invalidated. The guarded clean-branch selector could not reenable the retired key. QPX1 is an evidence exchange carrier; its additional framing is not a compression of the known two-record retirement proof.

The subsequent explicitly approved fresh-key recovery registered at 1,486 vB and anchored at height 138. The normal seven-round audit localized the fault and mined a 994-vB fraud witness. It still accepted both alternative payout scripts before mining. This remains a computational dispute proof, not native payout authorization.

After the successful recovery/audit control, the synthetic SLH root signed a distinct valid generation-one alternative. The current observer latched LIFECYCLE_FORK; another observer with no adopted rotation detected the conflict after observing the two incompatible peer extensions. A third imported the portable proof. The first observed lineage could not be silently adopted or overwritten; restart, stale peer histories and further append attempts did not clear the conflict. The complete canonical JSON fork evidence occupied 104,371 bytes off-chain. Both signed choices are retained in the public synthetic receipt. No alternate lineage executed after conflict. This prototype deliberately provides no automatic conflict resolution or global agreement guarantee.

### Artifact verification

The downloaded 29-file artifact (196,035 bytes) matched SHA-256 `77be38f18c547b6d34b2f7a899fa8943dbe26dcac6c3596b83fa5345a649ffe4`. Local ZIP integrity validation passed, every JSON receipt reports PASS, and each receipt's Git blob and SHA-256 were calculated directly from the downloaded bytes. The independently reconstructed native receipts matched those blob IDs. The complete manifest is in receipts/qpvm11-ci.json; public synthetic fork evidence is in receipts/qpvm11-core.json.

## Next gate

QPVM-12 should investigate the cost of authenticating fresh delegation choices and fork evidence, including an independently reviewed compact binary proof, explicit authorization of lifecycle choices before publication, and the remaining impossibility boundary between local observations and global knowledge. A later lifecycle checkpoint must not silently clear a valid fork or a retired key. Retain the prior fully signed history and native controls. Do not infer consensus-enforced collateral payout or availability penalties from evidence exchange.
