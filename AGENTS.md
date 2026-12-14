# Agent instructions

QproofVM is the canonical repository for QPROOF research. Read docs/ARCHITECTURE.md and the relevant research report before editing. Work on a named research branch and use synthetic fixtures or isolated regtest only; never send funds or publish secrets. Keep Bitcoin consensus authority separate from local standing verdicts. Keep the VM independent of EspressoVM, BitVM, BFT services and bridges. Any optional proof backend must have a specified interface and explicit trust assumptions.

Preserve QPROOF-01 evidence as historical artifacts. Record exact commands, dependency versions, test status and limitations. Distinguish synthetic tests, cryptographic tests, formal proofs and real-chain verification. Commit shareable results including negative ones and verify remote state before handoff. Use draft PRs for research review. Mainnet deployment requires explicit separate approval and independent review.
