# Research rules

QproofVM is the canonical repository for independent QPROOF and QPVM research. Read docs/ARCHITECTURE.md, the track-specific protocol and the relevant report before editing. Work on a named research branch. Keep Bitcoin consensus authority separate from client-side standing, computation correctness, liveness and payout safety.

Keep the VM independent of EspressoVM, external BitVM runtimes, shared BFT or registry services, bridges, auxiliary chains and tokens. Native Bitcoin Script and local per-contract experimental fraud predicates are in scope. An optional proof backend needs a specified interface and explicit trust assumptions. A successful Script condition is not an output covenant. Never label an ECC-dependent collateral path PQ safe or treat symbolic verifier inputs as real cryptographic checks.

Use synthetic fixtures and isolated regtest only. Never publish secrets, real wallet data or private keys, and never send real funds. Mainnet deployment requires explicit separate approval and independent review.

Preserve QPROOF-01 historical evidence, original receipts and prior negative results. Keep distinct wire formats/versioned research tracks explicit; do not silently claim compatibility. Pin dependencies, record commands, test status and limitations, distinguish symbolic, cryptographic, formal and native verification. Commit and push shareable results, verify remote state before handoff, and use draft PRs for research review. Preserve the existing license.
