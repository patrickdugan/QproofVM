# QPROOF-03 | Formal kernel candidate and native authorization

Base: 4aa4caff91ab40b7c2c4ddd320ceb3839af5bb86. Independent QproofVM. No actual UTXOs or funded experiments.

## Status

- Native synthetic SLH-DSA-SHA2-128f: 24/24 checks; exact deterministic receipt replay on OpenSSL 3.5.5. Ephemeral key generation; no key material committed.
- Lean 4.19.0 compilation: PASS in GitHub Actions at f388b3ca872e041d7943991b09ac6b99c98a8def (run 49189102346). 17 public theorems and one private arithmetic helper compiled. No Mathlib dependency, no sorry or custom axioms. Selected axiom audit in lean-ci.json. One unused-variable warning, no errors.
- Bitcoin adapter, upstream root verification, actual script-recipient binding, zero-resolution authentication, wire decoder, reorg handling, global graph replay: outstanding.
- Parallel research branch research/qproofvm-01 at 28cdf8da7d03a82d96809ed6984305a77e8d6275 (PR #1) designs a Q-Proof-native computation/optimistic contract layer. This branch is the lower-level standing kernel on PR #2's lineage. No changes to that branch. The contract layer can consume validated standing evidence; its seal uniqueness and native settlement gates remain separate.

## Arithmetic relation

For independently validated input values V_i and standing S_i, assume 0 <= S_i <= V_i and sum(output values) <= sum(V_i). Let S = sum(S_i), V = sum(V_i), O = sum(output values). Allocation recursively assigns min(remaining standing, output value), then subtracts output value with truncation at zero.

The proof obligations in Lean/QproofVM.lean express output-wise bounds, exact conservation sum(allocated) = min(S,O), monotonicity, length preservation, and exact standing burned:
B = S - min(S,O) = max(0,(V-O)-(V-S)).
Thus 0 <= B <= V-O. Unprotected value pays the fee first under this candidate policy. For an independently authenticated partition of existing state into untouched and consumed entries, the next standing total plus burned standing equals the old total. There is no proof of partition authenticity or absence of repeated spending in the arithmetic. Bitcoin chain validation and proof-DAG resolution must establish these premises. Fresh enrollment is a separate issuance transition.

The symbolic authorization relation checks equality to an independently derived manifest and requires a valid signature predicate for each positive-standing input owner. Its theorems are about that predicate, not unforgeability, parsing, or correspondence to Python. The root theorem restates the exact QPROOF-01 criterion and the two-root cutoff intersection test.

## Native cryptographic fixture

Run: python3 research/qproof-03/manifest_crypto.py
Re-run with output redirected and compare crypto-result.json (version field can differ). Actual OpenSSL SLH-DSA signing and verification, SHA-384 key identifiers over DER SPKI matching the upstream algorithm OID. Synthetic v1 message is a domain prefix plus fixed-length chain/policy/view/tx identifiers, explicit counts, ordered outpoints, values/standing, owner ids, predecessor/zero-resolution digests, length-delimited scripts, output amounts/standing/owners, fee and burn. All integer fields are big endian, money values in satoshis. The 2-input/2-output fixture produces a 587-byte manifest and two 17,088-byte signatures.

All positive-standing owners must sign the exact same bytes; duplicate, missing or extraneous keys are rejected. Ten validly shaped mutations of independently derived expectations reject signatures for the original manifest. Mutations are synthetic; no Bitcoin key or live chain involved. The verifier accepts a typed expected context and does not parse arbitrary untrusted network bytes. This format is an experiment, not an upstream-compatible signing context, and no formal correspondence to the Lean statements has been established.

## New boundary: zero standing is an epistemic claim

A nonzero resolution digest can commit to an assertion without establishing its truth. One synthetic full-view context has two standing inputs of 100 each and requires two signatures, yielding (100,100). A different, incomplete context labels the second input as zero and, with one real authorized signature, yields (100,0). The full-view verifier rejects that reduced-view manifest. Both local verifiers can accept their own manifests; the second context is deliberately unvalidated. The test is a negative control for the trust boundary, not a cryptographic attack or upstream implementation finding.

More generally, if two possible histories have identical observations but differ in whether an omitted valid root or predecessor exists, any deterministic verdict from those observations alone is identical. A policy cannot guarantee both correct absence classification and acceptance in the genuinely empty history without additional completeness information. Randomization cannot improve distinguishability of identical observations. This is an information limit; an authenticated local map only certifies absence relative to its own commitment. A timestamp authenticates existence, not absence.

Define unresolved, resolved-zero relative to a specified evidence view, and resolved-positive as distinct states. An unverified digest must never turn unknown into zero. Keep standing conservation per view, and require chain ancestry, policy identity and evidence identity in cache/certificate scope. A real validator must verify the resolution proof; this fixture only tests byte binding. If required evidence or a required signer is unavailable, the joint transition cannot be fully accepted. This is a liveness cost of the chosen joint-manifest rule.

## Next gate

Implement a pure verified-input adapter for upstream Type B receipts and canonical Bitcoin transaction/inclusion data, plus a three-state resolution interface. Compare complete versus partitioned custody DAGs, explicit zero claims, fee/change ordering, duplicated input/proof references, chain reorgs, and partial-signing availability. Keep exact chain/view provenance and a proof of local DAG replay. Any recursive proof system must prove the same relation and cannot strengthen the completeness premise. Contract-specific seal and trace authorization belong in the separate QPVM contract layer. No committee, shared registry or EspressoVM dependency.

## Lean

Run lean Lean/QproofVM.lean from repository root on Lean 4.19.0. Inspect the printed axiom sets for all listed lemmas. Compilation passed on GitHub Actions; a semantic correspondence audit remains required. In this research environment neither lean nor lake nor elan is installed, and GitHub DNS resolution from the container fails; the compiler evidence comes from the pinned CI run recorded in lean-ci.json.
