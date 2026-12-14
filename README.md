# QproofVM

Independent research into a Q-Proof-native optimistic computation protocol on Bitcoin, without consensus changes.

QproofVM explores replacing contract authorization signatures with Chaum's post-quantum shadow keys and using Bitcoin itself as the ordering anchor. Each contract has its own manifest, seal and proof bundle. Participants verify locally. No federation, auxiliary consensus network, shared registry, token, or EspressoVM dependency is part of this design.

The initial milestone is a verified-input policy model, a tiny deterministic VM, and a precise boundary between overlay authorization and Bitcoin settlement. No real funds; no claim of native PQ collateral safety.

- [Protocol and threat model](docs/PROTOCOL.md)
- [QPVM-01 results and next gates](docs/RESULTS.md)
- [Machine-readable receipt](receipts/qpvm01.json)

Run the dependency-free model with Node.js 18 or newer:

```sh
node model/test.cjs
```

Upstream inspiration: [David Chaum's Q-Proof](https://github.com/timechainimmortality/q-proof/tree/415fe22f85de662fc7afa2a175ae870996ee83dc). QproofVM is an independent research project, not an official Chaum release. No upstream code was copied in this milestone.
