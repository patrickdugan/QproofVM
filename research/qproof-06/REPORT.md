# QPROOF-06 | Bounded evidence and local conflict preservation

Base ef8089ea09c6844c65d3edc79344185868f12a3b. Independent QproofVM, pinned upstream 415fe22f85de662fc7afa2a175ae870996ee83dc. No production keys, real coins or network transactions.

## Candidate v2

This is a separate v2 protocol experiment; QPROOF-05 v1 is retained. Signed scope and proof domains include a new observed-conflict rule. Existing v1 signatures are not assumed compatible. The same client-side projection premise remains: shared authenticated relevant facts and adequate resources. SHA-384 semantic identifiers remain.

For a chosen link that passes full replay, the verifier checks each distinct observed alternative for the same transaction and semantic scope, using the same locally resolved parents. A second fully admissible joint manifest (valid amount allocation, exact recipient bindings, and all required signatures) with distinct canonical bytes vetoes the chosen manifest and its descendants. Duplicate statements and invalid or incomplete rivals are not fully admissible; they do not veto except through resource limits. This is deliberately a predicate for fully authorized equivocation, not a detector for every partial signature or off-view conflict. The verifier never silently substitutes an alternative for a missing/invalid chosen link. Visibility is local. There is no global completeness claim.

Peer alternatives travel separately from chosen links. A separately supplied local conflict-evidence index includes transaction records and alternative manifests under an independently selected content commitment. Merge it into the verifier's fixed view, preserving local records even if omitted by the peer. A local copy takes precedence for the same txid. The pin binds bytes, not truth, completeness or Bitcoin chain validity. Only eight distinct alternatives per transaction and 32 competing receipts per root are admitted in this candidate; no prefix acceptance.

## Work contract

A cumulative per-instance meter charges one unit per outpoint lookup (including memo hits), transaction parse, SPV invocation, receipt signature-check invocation, possible timestamp check, direct shadow signature check, manifest derivation and alternative consideration. Before calling pinned upstream rootStanding, reserve all possible calls: 2+n receipt checks and 1+n timestamp checks for n candidates; the preliminary receipt check is charged separately. These are conservative reservations, not exact primitive-operation counts or CPU-time guarantees. Verification stops on exhausted budget and yields unknown, even inside rival checking; previously cached results cannot be returned by public resolve after exhaustion. A fresh independent view is required to retry with a different budget. Public resolve/expected calls are serialized by rejecting overlapping calls. Inputs and cache values are copied in the synthetic API. Pre-construction local evidence checks, canonicalization, decoding, and transport projection are separately size-bounded; the meter does not account for every hash/byte or library-internal instruction. A complete production CPU/memory admission contract remains open.

## Transport

Canonical UTF-8 JSON with explicit version, exact nested field sets, integer/length limits, unique root/index keys, bounded records and alternatives, and a 4 MiB raw input limit. No caller-provided trust flags or local pin in wire format. Canonical re-encoding detects duplicate JSON object keys, whitespace and alternate encodings. Shape validation precedes semantic verification; a structurally valid but cryptographically invalid signature is rejected by replay. This is a bounded buffer decoder, not a streaming parser. It accepts v5 mainnet-format synthetic fixture receipts only; actual chain authentication, parser fuzzing and resource-hardening remain required.

## Formal relation

Lean/BoundedEvidence.lean models finite budget reservations and acceptance relative to an observed list of fully valid alternatives. Exact accounting, insufficient/sufficient budget, observed conflict rejection, invalid-rival irrelevance and set/order invariance are candidate lemmas. The relation abstracts signature and transaction validity, and does not establish TypeScript refinement. The existing projection proof remains on its prior branch.

## Test and reproduction

CI stages the adapter, wire decoder and tests beside the pinned upstream core, installs its core and cloud lockfiles, runs upstream tests, strict TypeScript and real SLH-DSA integration; Lean 4.19.0 checks the new relation. The integration test preserves QPROOF-05's split/merge and projection cases and adds genuinely signed rival manifests, both candidate orders, invalid/partial rivals, pinned local evidence, exact-budget and exhausted cases, concurrent refusal, additional candidate work, canonical roundtrip and malformed transports. It tests that a locally observed conflicting synthetic spend survives peer omission. The hidden-conflict negative control is retained: without independent local evidence, an incomplete fake-chain view may accept. No proof of global absence, full Bitcoin consensus, regtest, native settlement or succinct proof. Results pending CI.
