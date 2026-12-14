# G6 · Candidate recursive proof statement

This is a specification only. The reference execution is the historical path in
`custody.ts` with `regtest.ts` and `transport.ts` at
[acade0c](https://github.com/patrickdugan/QproofVM/tree/acade0cdf5df51935fc52e43a0c6eb96646198f2/research/qproof-07).
No circuit, prover, verifier key, proof bytes or PQ soundness result exists here.

## Encoding and public instance

Use canonical JSON from upstream `core/src/canonical.ts` at
`415fe22f85de662fc7afa2a175ae870996ee83dc`. All identifiers below use the exact
lowercase hex, byte order, array order and field names of that execution.
Let H(t,x) be SHA-384 over UTF-8 of `QPROOFVM/REGTEST-ONLY/v1/`, the ASCII tag t,
one NUL byte and canonical(x). For a future backend the public instance is the
canonical object with exactly these fields.

| Field | Meaning checked by the receiver |
|---|---|
| relation | Literal `QPROOFVM/REGTEST-ONLY/v1/RECURSIVE-1` |
| program | SHA-384 of the agreed executable constraint system and parameters, fixed by verifier configuration before proof verification |
| policy | Full Policy, including regtest genesis, network, cutoff, depth, anchorDepth and trusted zeroAuthority key ID |
| scope | policyScope(policy), binding allocation, catalog and conflict rules |
| tip, height, scan_digest | Active header hash, height and full chain.py scan digest for the selected epoch |
| chain | H(LOCAL-EXPORT, S) of the receiver-selected Scan with headers, selected records and spentness |
| pins | Exact Pins object. catalog is H(TIMESTAMP, sorted roots), anchor is its txid, local is H(LOCAL-CONFLICT, L) |
| bundle | H(BUNDLE, B) for the decoded canonical peer bundle, excluding the transport version |
| budget | Nonnegative safe integer work limit for a fresh replay |
| view | H(VIEW, {scope,pins,chain,budget,bundle}) |
| target | Canonical txid:vout |
| result | Exact Resolved record with kind, value, standing, key, proof, depth, height and pos |
| mode, spentness | Either `historical` and null, or `current` and S.spentness[target] including as_of_tip and spender |

The external verifier must select the policy, pins, target, mode and scan and
accept the specific bundle commitment. A prover choosing these alone could
hide a rival. A current proof also needs a local stable-tip check before and
after verification and immediately before use. A spent output may retain an
authenticated historical standing amount. No field authorizes spending.

## Private witness

Supply canonical transport bytes for B (at most 4,194,304 bytes), S from the
local scanner, the separate complete chosen local alternative index L, and
openings for all commitments. Include raw transactions with witnesses, selected
block headers, transaction counts and Merkle paths, receipt claims, compressed
secp256k1 public keys, compact owner signatures, SLH-DSA keys and signatures,
signed zero, timestamp transaction, manifests, rival lists and the execution
trace. The trace includes every input edge, operation charge, cache read/write
and recursive child proof. No wallet secret or shadow signing seed is required.
Private here describes witness placement. It promises no zero knowledge.

## Relation for a successful proof

1. Check the fixed program and relation, recompute all commitments, validate the
   exact wire shape and bounds, merge and deduplicate alternatives as in Dag,
   and start with empty caches and zero work. Reject a missing opening or an
   over-limit union. Verify scan namespace, genesis, headers and tip linkage.
2. Resolve each referenced transaction from exact byte equality with S. Check
   canonical serialization, stripped txid, index, count, padding, inclusion,
   selected block hash, depth, input uniqueness and causality. Check the
   required confirmation threshold separately for the anchor. Core consensus
   validation and S's authenticity are external premises.
3. A root must be present in the pinned catalog with funding height strictly
   before the timestamp height at or before cutoff. Verify output zero of the
   anchor pays zero to `6a30 || catalog`. Check the exact recipient or root
   Claim, P2PKH, low-S Bitcoin Signed Message signature and SLH signature in
   the BIND context, or the scoped zero statement and authority signature in
   ZERO/v2. Recompute H(ROOT/v2, {scope,root,anchor}). Only a verified positive
   root contributes its output value. Missing evidence cannot contribute zero.
4. For a post-cutoff transaction derive ordered parent results, prove each
   parent proof ID and compute S_in as their standing sum. For each output
   in order allocate min(remaining, value), subtract that allocation, and
   require a freshly verified recipient binding iff positive. Check the exact
   fee and remaining burn, safe sums, output scripts and amounts. Reconstruct
   the complete manifest, including prior proof IDs and H(SIGNED-RECEIPT/v2, r).
   Check its canonical equality and one valid DAG/v2 SLH-DSA-SHA2-128f signature
   per distinct positive input key with no extras.
5. Enumerate every merged rival in the committed order. Skip byte-identical
   manifest statements. For each different statement require an explicit
   invalidity trace under the same parents. A second admissible statement
   vetoes this transaction and all dependent proofs. No missing data, exceeded
   bound, failed lookup or internal fault can serve as an invalidity proof.
6. Only then publish all sibling results with H(OUTPUT/v2, {link,vout}), where
   link = H(LINK/v2, manifest). Bind recursive children to identical program,
   scope, view and ordered parent outpoints. Thread the deterministic cache
   state and remaining budget through calls in depth-first input order so
   shared ancestors are paid once and memo hits are charged. Enforce depth 16,
   every meter reservation and the exact final result. In current mode also
   open the requested spentness entry at tip. Only successful runs prove this
   statement. A missing proof supplies no verdict about standing.

## External assumptions and availability

The local full node validates scripts, witnesses, issuance, best chain and
confirmed spenders. The scanner checks raw identities, linkage, fixed regtest
PoW and inclusion. A proof over a digest cannot establish that its selected
chain is current. The catalog cutoff is an explicit policy premise and the
timestamp establishes existence only. The receiver must independently obtain
local rivals and agree on relevant evidence. Withholding from every source can
change acceptance. Retain the raw evidence and relevant competing statements
for audit, reorg replay, proof regeneration and future transfers. No registry
or global absence oracle is assumed.

A backend would need a PQ-sound argument for the entire recursive composition,
commitments, transcript and hash parameters, plus independent implementation
review. Bitcoin uses classical ownership signatures here. A future PQ-sound
proof of verification cannot upgrade their security or prove pre-compromise
provenance. No native Bitcoin settlement or availability guarantee follows.
