# QproofVM protocol sketch v0.1

Status: research design, not a deployed protocol. No soft fork is assumed. The implementation currently covers a finite policy abstraction and toy VM only.

## 1. Independent architecture

A contract is a client-side validated state machine. Its genesis manifest pins the Bitcoin network, unique contract nonce, initial state root, program and VM version, an enrollment policy, role keys, a genesis outpoint (the seal), and the precise transaction-template format. Clients exchange self-contained evidence bundles. Bitcoin supplies ordering and single-spend exclusion for the seal on a chosen sufficiently confirmed chain. No auxiliary consensus, registry, federation, or EspressoVM dependency exists.

A Q-Proof shadow key is the root of contract authorization. Use upstream enrollment with a supported single-key Bitcoin identity output, then require the shadow key to explicitly sign the manifest and the role assignment. The identity output and contract seal can be distinct; upstream enrollment alone does not establish ownership of arbitrary P2WSH or Taproot collateral. Pin the exact enrollment receipt and acceptance policy in the manifest. Multiple receipts, conflicting policies, revocation and rotations need a separately specified rule; v0 uses immutable roles and enrollment with no rotation.

The first target signature is upstream SLH-DSA-SHA2-128f (FIPS 205). Compact delegated hash signatures are future optional experiments with independent proofs of state safety. The VM is not tied to a particular succinct proof system.

## 2. Authorization and anchoring

A transition statement commits to a version/domain, chain identifier, manifest hash, epoch, exact parent seal outpoint, previous state root, next state root, execution trace commitment, successor output index, and canonical transaction intent. Use a length-delimited, canonical encoding; the concrete wire encoding is still to be specified. The operator signs this statement with the authorized PQ key.

The transaction intent binds version, locktime, ordered inputs and their sequences, and all ordered output values/scripts, with a single designated anchor payload normalized to a fixed placeholder. The actual transaction carries a domain-tagged commitment to the signed statement (and, if desired, a separately specified signature commitment). The verifier reconstructs the normalized intent from the confirmed transaction and checks the tag, statement commitment, exact input seal and successor output. The successor outpoint is derived after confirmation from the actual transaction ID and committed output index. Excluding that txid from the pre-anchored statement avoids a self-referential commitment. The exact tag format, transaction shape, signature context, and resource limits are open implementation gates.

Every signature must bind its contract, role, domain, chain and epoch. A Q-Proof receipt by itself cannot authorize a VM statement. The client must verify upstream receipt cryptography, enrollment policy, manifest binding, the PQ signature on the statement, the transaction and the computation. None of these checks can be delegated to a boolean supplied by a peer.

## 3. Computation and disputes

The first executable VM is an 8-bit accumulator with ADD and XOR. Full replay verifies a complete trace including endpoints. An honest client accepts a successor only after checking the trace. The next experiment replaces full replay with a deterministic Merkle trace commitment and authenticated adjacent-state openings. A wrong step gives a locally verifiable fraud witness; endpoint and encoding errors require their own proofs. An interactive bisection game can help find the wrong step, but does not by itself enforce payout. The genesis manifest must pin the verifier version and trace encoding.

A later optimistic mode would specify a canonical publication mechanism, challenge deadline, data availability, response rules, and a dispute graph. Permissionless challengers need no standing to present an objectively verifiable fraud proof. Absence of a challenge is not sufficient in the current full-replay mode. Never accept unavailable execution data as valid. A confirmed unauthorized or invalid anchor consumes the Bitcoin seal but creates no accepted successor. The overlay halts or marks evidence unavailable; it does not resurrect the spent seal.

## 4. Safety properties and boundaries

For a fixed canonical view and complete evidence, the proposed overlay accepts a transition only if its anchor, normalized intent, scope, pinned standing, PQ authorization, successor and computation are valid. Two distinct confirmed spends of the same seal cannot coexist on one valid Bitcoin chain. This is a conditional uniqueness property; different chain views and enrollment policies can disagree. A forged classical signature may consume the seal and deny service. The protocol makes no promise of recovery after this event.

A Q-Day cutoff is a policy observable, not an oracle for when a private key was compromised. For example, a commitment settled at height 105 can appear valid under a cutoff at 120 whether the actual key was compromised at height 99 or 110. The receiver cannot infer which world holds from the timestamp alone. Honest enrollment before actual compromise is an explicit security premise.

## 5. Bitcoin settlement track

The off-chain PQ signature authenticates a statement and intended transaction outputs for clients. Bitcoin validators do not enforce that signature under current consensus. An ECC-only authorization path remains forgeable under total ECC failure. P2TR key paths must be included in that audit, even if the protocol uses script paths.

Candidate independent BitVM-style track: evaluate Bitcoin Script hash commitments and one-time authentication of trace statements in P2WSH, timelocks and predeclared dispute actions. Track the exact statement each script checks. A hash-only witness that validates independently of outputs can be copied once public into an otherwise-valid spend with a different payout; ordinary output-binding ECC signatures only address that if ECC remains secure. This scoped obstruction assumes a transferable public witness, a competing otherwise-valid spend and no surviving output-binding predicate. It does not rule out every existing-script protocol or claim a universal impossibility theorem.

A presigned graph using ECC may be useful in a classical-security comparison arm, but cannot be counted as surviving total ECC compromise. BitVM-style fraud verification and native collateral security are separate gates. The key research question is which restricted settlement statements can be enforced under current Script, and with what payout and liveness assumptions. If no construction works, publish the failed gate and keep the overlay design explicit.

## 6. Next proof obligations

- Upstream integration: real Q-Proof receipt and SLH-DSA verification; test address support and pinned policy, domain separation, exact bytes, and conflicting receipts.
- Bitcoin regtest: canonical serialization, real anchors, confirmation and reorg handling, double-spend exclusion, complete view assumptions, actual transaction intent checks.
- Trace protocol: authenticated openings, endpoint/final-state checks, adversarial trace mutation, data withholding and measurable one-step cost.
- Script settlement: audit all script paths and funding outputs, compare classical presigned graph and hash-only candidate, test redirected payout and public-witness replay on synthetic regtest outputs only. Record invalid vs nonstandard separately. Distinguish existence of a valid spend from a reliable honest recovery guarantee.
- Independently formalize acceptance, seal uniqueness and scoped payout obstruction. No claim of a complete trustless PQ BitVM until the actual native settlement and liveness gates pass.

## Sources

- Upstream Q-Proof README and implementation at https://github.com/timechainimmortality/q-proof/tree/415fe22f85de662fc7afa2a175ae870996ee83dc
- NIST FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- Bitcoin BIP 141 (SegWit), BIP 341 (Taproot) and BIP 342 (Tapscript), https://github.com/bitcoin/bips

