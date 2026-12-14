# QPROOF-02: transaction-wide standing kernel

Run `node prototype.mjs` from this directory; compare output to result.json. Executed in a V8 isolate against the exact source string. This is a pure synthetic model of a candidate protocol. It derives one manifest from resolved inputs and externally validated recipient bindings, tests authorization coverage through a fixture callback and checks allocation across bounded integer cases. Real signatures, wire encoding, upstream interoperability, input-proof recursion, reorgs, script validation and chain adapters remain outstanding.

The fee rule consumes unprotected value first under the chosen left-to-right allocation. Different allocation policies may be preferable; any change needs a versioned policy and conservation proof. Missing input state fails closed. The algorithm deliberately does not claim that all participants share the same view or that historical commitments were authentic. See ../../docs/ARCHITECTURE.md.
