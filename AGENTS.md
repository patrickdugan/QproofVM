# Research rules

Keep QproofVM self-contained. Do not add EspressoVM, any shared BFT/registry service, a sidechain or a token. Use per-contract client-side validation and Bitcoin anchors.

Treat all funds as synthetic/regtest only. Separate claims about PQ authorization, computation correctness, liveness and consensus-enforced payout safety. A symbolic verifier input is not a cryptographic verification. A successful script condition is not an output covenant. Never label an ECC-dependent collateral path PQ safe.

Pin upstream versions, retain negative results and exact commands, run tests before claiming a result, and record blockers. Preserve existing license. Avoid private keys, secrets and real wallet data in Git.
