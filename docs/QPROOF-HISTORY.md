# QproofVM

Independent client-side proof VM for post-quantum Bitcoin standing. Inspired by [Q-Proof](https://github.com/timechainimmortality/q-proof), QproofVM follows confirmed Bitcoin UTXO transitions and checks off-chain ownership evidence. It assumes the existing Bitcoin consensus rules.

Architecture: [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md). Research history: [QPROOF-01](../research/qproof-01/REPORT.md). The earlier EspressoVM-oriented checkpoint proposal in the archived report is superseded by this repository's independent client-side architecture. There is no EspressoVM runtime or consensus dependency.

Synthetic transition prototype: `node research/qproof-02/prototype.mjs`. Root policy replay: `node research/qproof-01/model.mjs`. The results are recorded beside the scripts. Nothing in this repository is a production wallet, real-key signer or consensus enforcement system.
