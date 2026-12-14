# QPVM-01: standalone architecture and policy smoke test

Run: `node model/test.cjs`. The same function bodies were executed in the JavaScript research runtime before this commit, yielding the retained JSON receipt. Node CLI and Bitcoin Core were not run in this milestone.

- 2048 Boolean combinations of the verified-input interface; 8233 total assertions passed.
- Verdict distribution: UNKNOWN_CHAIN=1536; LIVE=256; UNAVAILABLE_SPEND=128; REJECTED_SPEND=127; ACCEPTED_SUCCESSOR=1.
- Honest tiny-VM execution and mutated states, final outputs, opcodes, wraparound and invalid initial state checks.
- Two indistinguishable cutoff-policy worlds with different actual compromise heights.
- 16 abstract combinations for the scoped public-witness payout-redirect condition.

This is policy logic, not independent cryptographic assurance. The inputs called standingValid, pqValid, anchorValid and similar are hypothetical trusted verifier outputs. There is no real signature implementation, Bitcoin transaction parser, SPV/full-node integration, Merkle trace verifier, Script execution, formal proof compiler or funded dispute graph yet. The exhaustive table checks the model's definition, not security of a full protocol.

## Next milestone QPVM-02

CPU-only. Implement a minimal canonical manifest and transition format; connect a pinned upstream Q-Proof verifier and a real SLH-DSA library; build actual regtest anchors on P2WSH test outputs; compare client acceptance and Bitcoin validity on authorized, wrong-scope, unavailable, reorg and simulated ECC-compromise cases. Add authenticated one-step trace proofs and a separate Script-level payout audit. Report all gates individually. If native settlement fails, retain the counterexample and label the architecture overlay-only. Do not introduce an auxiliary consensus or registry.
