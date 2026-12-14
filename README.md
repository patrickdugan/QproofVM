# QproofVM

Independent research into post-quantum Bitcoin standing and contract-local optimistic computation, inspired by [David Chaum's Q-Proof](https://github.com/timechainimmortality/q-proof/tree/415fe22f85de662fc7afa2a175ae870996ee83dc). All experiments assume existing Bitcoin consensus and use synthetic data or isolated regtest.

## Research tracks

| Track | Scope | Entry points |
|---|---|---|
| QPROOF-01–08 | Ownership standing, transaction-wide custody DAGs, scoped authorization, Lean relations, bounded evidence, Core-backed replay and compact transport | [Architecture](docs/ARCHITECTURE.md), [track index](docs/QPROOF-HISTORY.md), [QPROOF-08](research/qproof-08/README.md) |
| QPVM-01–15 | Per-contract execution traces, native arithmetic fraud predicates, SLH/LMS registration, publication policy, key retirement, recovery and lifecycle conflicts | [Protocol](docs/PROTOCOL.md), [track index](docs/QPVM-HISTORY.md), [QPVM-12](docs/QPVM-12.md), [QPVM-13](docs/QPVM-13.md), [QPVM-14](docs/QPVM-14.md), [QPVM-15](docs/QPVM-15.md) |

The standing engine and experimental dispute layer are separate implementations with different evidence grammars and trust boundaries. They share a research objective and pinned upstream inspiration; this merge does not claim interoperability between their wire formats. No EspressoVM runtime, BFT service, bridge, auxiliary chain, token or consensus change is required. Native hash-only predicates cannot yet enforce the authorized payout under complete ECC compromise. This is research software only, with public fixture keys, and must not be used to secure real funds.

## Repository map

| Directory | Contents |
|---|---|
| `research/qproof-01` through `research/qproof-08` | Historical custody and chain-replay experiments, including reports, scripts and receipts |
| `Lean/` | Candidate custody relations and checked invariants |
| `model/`, `qpvm/`, `settlement/` | Contract-local execution, crypto binding, script and lifecycle prototypes |
| `docs/` | Architecture, protocol, milestones and test reports |
| `receipts/`, `fixtures/` | Public reproducibility evidence and external test vectors |
| `.github/workflows/` | Pinned verification pipelines |

## Quick verification

```sh
node research/qproof-01/model.mjs
node research/qproof-02/prototype.mjs
node model/test.cjs
node settlement/test.cjs
node settlement/lifecycle-wire-test.cjs
```

For cryptographic and native Core campaigns, follow the exact dependency pins and commands in the track reports. For the custody chain gym see [QPROOF-07](research/qproof-07/README.md). For the contract trace campaigns see [QPVM history](docs/QPVM-HISTORY.md). The integration retains every historical report, negative control and receipt. See [integration record](docs/INTEGRATION.md).

[License](LICENSE) applies to this repository. Review the upstream Q-Proof patent pledge and software terms separately before deployment.
