# QPVM-02: real cryptographic authorization and trace evidence

## Status and exact execution

PASS for 2,383 assertions in the JavaScript research runtime, executing the actual pinned upstream explorer browser bundle (Git blob e1f2b963f4f2497b9db97cd1c4bed5f394ed8434 at commit 415fe22f85de662fc7afa2a175ae870996ee83dc) and our own protocol, enrollment adapter and tests fetched as Git blobs. The bundle is not vendored. The Node CLI entry point is supplied for reproduction, but was not executed in the research runtime. Bitcoin Core and network access from the local process container were unavailable. All data are synthetic: no real wallet, funds, mined blocks or proof of work.

| Gate | Result |
|---|---|
| Upstream receipt signatures (BIP-137 + SLH-DSA-SHA2-128f) | PASS, 14 assertions |
| OTS, funding Merkle inclusion, root standing and conflicts | PASS, 17 assertions, synthetic trusted headers |
| Canonical encoding and Bitcoin transaction wire format | PASS, 15 assertions |
| Manifest/statement authorization | PASS, 20 assertions |
| Exact output and transaction intent binding | PASS, 9 assertions |
| Merkle openings, wrong-step and endpoint proofs | PASS, 2,304 assertions |
| Inclusion/depth/reorg controls | PASS, 4 assertions, synthetic trusted headers |
| Actual upstream TypeScript package build and stable-export integration | OPEN; tested bundled implementation instead |
| Bitcoin Core regtest, Script execution and actual collateral | OPEN |
| Optimistic challenge game and native output covenant | OPEN |

The receipt contains deterministic manifest hash, receipt fingerprint and transaction ID. Raw SLH-DSA signature size is 17,088 bytes; the restricted stripped transaction is 141 bytes. This wire size is a skeleton without a real funding witness, not a fee/vsize claim. The 32-byte anchor commits to both the signed statement and the exact signature. Two SLH-DSA signatures are required at initialization/first transition, plus the upstream enrollment receipt's own signature. The manifest signature can in principle be cached after verification, but caching semantics are not implemented.

## Restricted wire v1

This is an independent contract-local prototype, deliberately narrower than a general Bitcoin VM. Q-Proof upstream supports signet/testnet4/mainnet, not regtest. QPVM wire v1 supports synthetic signet and testnet4 only, with separate pinned identity and anchor chain cutoffs. A genuine regtest experiment needs a clearly specified test-only chain/identity mapping or upstream regtest support. No actual Bitcoin network is contacted by the tests.

Manifest and statement have exact fields, sorted ASCII JSON object keys and unsigned safe integer values. Only printable ASCII strings are accepted. Maximum program length is 255 instructions. Manifest fields: version, network, chain_id, nonce, enrollment (outpoint, receipt_digest, public_key, key_id, cutoff_height, anchor_cutoff_height, min_depth), genesis_seal, initial_state_root, seal_script, program. The enrollment is restricted to v5 and SLH-DSA. The key is an upstream DER SPKI, its receipt fingerprint and policy are pinned. The adapter checks both signatures on the receipt, funding transaction Merkle inclusion, the exact receipt's own OTS proof, cutoffs, and upstream rootStanding. For the pinned anchor it rejects an unresolved earlier attestation.

The caller supplies consistent local header snapshots and the candidate set; the code does not establish chain validity, candidate completeness, or actual pre-compromise time. The network field and chain_id are signed but the application must independently configure and check which chain they represent. A peer-supplied verdict or header root cannot establish standing.

The role key signs the manifest under FIPS 205 context QPVM/MANIFEST/v1. A statement signs version, network, chain_id, manifest_hash, role, epoch, parent outpoint, previous_state_root, next_state_root, trace_root, intent_hash, successor_vout under context QPVM/TRANSITION/v1. Upstream canonical serialization matches this restricted subset on the tested messages. The current role is immutable operator; delegation and rotation are separate research gates.

The transaction parser recognizes canonical CompactSize fields, one input and two outputs, optional witness serialization, money bounds and complete consumption. Version 2 and empty scriptSig are required for the template. Output 0 must be the manifest's fixed P2WSH seal script and a positive value. Output 1 must have zero value and script OP_RETURN PUSH36 ASCII("QPVM") followed by a 32-byte payload. No general transaction consensus checks are claimed.

Intent = SHA256(ASCII("QPVM/INTENT/v1") || NUL || stripped serialized transaction with anchor payload replaced by 32 zero bytes).
Anchor = SHA256(ASCII("QPVM/ANCHOR/v1") || NUL || statement_hash || SHA256(raw_signature)).
Statement hash has its own domain QPVM/STATEMENT/v1. The successor outpoint is derived from the actual txid and vout 0. Bitcoinjs-lib independently agrees with the serialized bytes and txid in the fixture, including witness stripping. Witness bytes are outside the intent and must be checked by Bitcoin consensus separately. The signature commits all non-witness template fields through the intent. No circular txid is signed.

## Trace commitment

The VM is a deterministic 8-bit accumulator with ADD modulo 256 and XOR. A trace includes its initial state and all subsequent states. Each leaf hashes its index and byte under a leaf domain. Pad leaves have a distinct domain and include their index. The complete binary tree pads to the next power of two; internal nodes and length-bound roots use separate domains. The verifier authenticates index, length, byte and exact sibling path. An adjacent pair at indexes i and i+1 proves a wrong step if the committed next state differs from the deterministic opcode result. An authenticated endpoint with the wrong state root is a separate fraud witness.

For 256 states, a single opening carries 8 sibling hashes (256 bytes), an index and a state byte, before serialization overhead. Two adjacent independent openings carry up to 512 sibling-hash bytes. A multiproof can reduce duplication later. These are client-side witnesses, not Bitcoin Script fraud transactions.

The suite exercises openings for each supported length 1..256 and sampled positions (first/middle/last), with state and sibling mutation. It also constructs a correctly PQ-signed and anchored invalid trace, rejects its full replay, and produces an authenticated wrong-step proof. The commitment and signature do not themselves guarantee valid execution.

## Security findings and residual assumptions

1. The real upstream verifier accepts a competing shadow key in a view that omits an earlier receipt. Revealing that earlier receipt changes the verdict to rejected. The two views use the same synthetic funding transaction and cutoffs. A manifest pin prevents replacing a key in an already authenticated contract but cannot settle disputes over which manifest was legitimately created. Initial enrollment, data availability, and pre-compromise assumptions remain fundamental.
2. A client rejects changes to output script, value, sequence, locktime, parent or anchor, with the original signed statement. Bitcoin's own script does not enforce that statement. The fixed synthetic seal uses an OP_TRUE witness script only for transaction encoding tests; no collateral security is inferred.
3. CONFIRMED_EVIDENCE denotes an evidence result plus a Merkle branch in the supplied header view. It does not prove that a genesis seal was genuinely funded, that the block is consensus-valid, that the prior state was authenticated, or that no later spend exists. The application must maintain a verified prior state and canonical chain view; prior objects and evidence results are local outputs, not a network API. The prototype does not implement an unspent-output oracle, reorg rollback or seal recovery.
4. This stage requires complete traces and fails closed on missing data. There is no challenge period, data availability service, on-chain fraud game, or guaranteed payout path. A native PQ settlement claim remains blocked.

## Reproduce

From the QproofVM root, with Node 18+ (upstream targets Node 22):

```sh
git clone https://github.com/timechainimmortality/q-proof.git upstream-q-proof
git -C upstream-q-proof checkout 415fe22f85de662fc7afa2a175ae870996ee83dc
node qpvm/test.cjs upstream-q-proof/explorer/dist/receipt-verifier.js
```

Compare the JSON result with receipts/qpvm02.json. The CLI checks the Git blob SHA of the input bundle. The harness exposes internal minified symbols solely to run the actual upstream cryptography and standing code without installing dependencies; the production-facing enrollment adapter consumes the corresponding stable API from core/src/index.ts. No production signer is implemented; the test uses deliberately public deterministic synthetic fixture derivation. Never reuse it for actual wallet signatures.

## QPVM-03 priorities

Run on an isolated Bitcoin Core regtest and record real funding, anchor transactions, a canonical complete chain view, conflicts and reorgs. Add test-only mapping for upstream's missing regtest network. Compare client rejection of redirected payout with actual Script acceptance on a disposable synthetic hash-only funding output. Add a bounded one-step Script dispute prototype, separating fraud verification from output authorization. Record rejected designs and the exact assumptions of any payout construction. No shared registry or auxiliary consensus layer.
