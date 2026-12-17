# Fabric — Decentralized Linux & OCI Execution System

**Fabric** is a decentralized, OCI-compatible Linux execution fabric designed to span heterogeneous, non-co-located machines (and opportunistically exploit direct Thunderbolt, USB, and LAN links) while keeping each Linux guest kernel and its hot DRAM strictly local. It pools content-addressed erasure-coded storage with Adaptive Write-Delegation Leases, cold overflow memory, live KVM microVM mobility, depth-1 warm-pool child execution, self-certifying `wg_vip` mesh networking, native OCI / `/var/run/docker.sock` / K8s/K3s integration, and credential-isolated proxying.

> **Status:** Specification & Parallel Build Planning (Pass 54 specification refinement — pending Pass 55 convergence audit; tracked in [`ExaDev/fabric#1`–`#28`](https://github.com/ExaDev/fabric/issues)).

---

## Documentation

- **[Reference Architecture & Novelty Analysis](./docs/architecture.md)** — Seven-layer implementation-agnostic reference architecture, quantitative latency/overhead budgets, security/checkpoint/ledger contracts, packaging modes, and prior-art gap analysis (`sha256: 4095a32ebee35f907149f28e5642345ca3cc309f77f1710fbf40046292504b1d`).
- **[Implementation Plan & Parallel Build DAG](./docs/implementation-plan.md)** — Dependency-ordered parallel build plan covering `Track 0` contract freeze, Workstreams `W1`–`W9`, Integration Gates `I1`–`I6`, and High-Risk Engineering Spikes `S1`–`S10`.
- **[Early Research Notes (`docs/research/`)](./docs/research/)** — Initial literature survey and draft prior-art analyses:
  - [Novelty & Prior-Art Gap Analysis (Initial Draft)](./docs/research/novelty-and-prior-art-gap-analysis-draft.md)
  - [Storage, OCI, and Fault-Tolerance Research Notes](./docs/research/storage-oci-fault-tolerance.md)
  - [Distributed Systems and Virtualization Research Notes](./docs/research/systems-virtualization.md)

---

## Ecosystem & Upstream Repositories

Fabric composes three foundational public repositories alongside net-new standalone libraries and a 15-crate core workspace:

| Repository | Role in Fabric | Workstream |
|---|---|---|
| [`ExaDev/wire-mesh`](https://github.com/ExaDev/wire-mesh) | Pure-Rust Sans-I/O peer-mesh protocol (`0x01`–`0x0B`), `COSE_Sign1` capability tokens, relay/NAT traversal, and emitted cross-language consumers | `W1` |
| [`Mearman/linkd`](https://github.com/Mearman/linkd) | Direct Thunderbolt, USB, and LAN link configuration and `linkd-core` / `UnderlayDiscovery` underlay telemetry | `W2` |
| [`ExaDev/cascade`](https://github.com/ExaDev/cascade) | Erasure-coded CAS storage engine, `backend-local`, `exec`, and the hybrid `FUSE_IO_URING` / split-DAX `leasefs` crate | `W3` |
| `ExaDev/fabric` *(this repository)* | Core 15-crate Fabric workspace (`fabric-schema`, `fabric-traits`, `conformance-tests`, `fabric-vmm`, `fabric-sched`, `fabric-control`, `fabric-proxy`, `fabric-oci`, `fabric-node`, `fabric-cli`, etc.) | `Track 0`, `W4`–`W9` |

Standalone private libraries initialized for Fabric ([the implementation plan](./docs/implementation-plan.md)): [`ExaDev/overwire`](https://github.com/ExaDev/overwire) (`W2`), [`ExaDev/remexec`](https://github.com/ExaDev/remexec) (`W4`), [`ExaDev/sockbridge`](https://github.com/ExaDev/sockbridge) (`W4`), [`ExaDev/devlease`](https://github.com/ExaDev/devlease) (`W5`), and [`ExaDev/ocishim`](https://github.com/ExaDev/ocishim) (`W8`).

---

## Issue Tracker (`ExaDev/fabric#1`–`#28`)

- **Master Roadmap & Spec Convergence:** [`#1`](https://github.com/ExaDev/fabric/issues/1) (Master Roadmap), [`#2`](https://github.com/ExaDev/fabric/issues/2) (Architecture & Implementation Plan Convergence)
- **Contract Freeze (`Track 0`):** [`#3`](https://github.com/ExaDev/fabric/issues/3) (`fabric-schema`, 15 `fabric-traits`, `conformance-tests`)
- **Parallel Workstreams (`W1`–`W9`):** [`#4`](https://github.com/ExaDev/fabric/issues/4) (`W1`), [`#5`](https://github.com/ExaDev/fabric/issues/5) (`W2`), [`#6`](https://github.com/ExaDev/fabric/issues/6) (`W3`), [`#7`](https://github.com/ExaDev/fabric/issues/7) (`W4`), [`#8`](https://github.com/ExaDev/fabric/issues/8) (`W5`), [`#9`](https://github.com/ExaDev/fabric/issues/9) (`W6`), [`#10`](https://github.com/ExaDev/fabric/issues/10) (`W7`), [`#11`](https://github.com/ExaDev/fabric/issues/11) (`W8`), [`#12`](https://github.com/ExaDev/fabric/issues/12) (`W9`)
- **Integration & Chaos Gates (`I1`–`I6`):** [`#13`](https://github.com/ExaDev/fabric/issues/13) (`I1`), [`#14`](https://github.com/ExaDev/fabric/issues/14) (`I2`), [`#15`](https://github.com/ExaDev/fabric/issues/15) (`I3`), [`#16`](https://github.com/ExaDev/fabric/issues/16) (`I4`), [`#17`](https://github.com/ExaDev/fabric/issues/17) (`I5`), [`#18`](https://github.com/ExaDev/fabric/issues/18) (`I6`)
- **High-Risk Engineering Spikes (`S1`–`S10`):** [`#19`](https://github.com/ExaDev/fabric/issues/19)–[`#28`](https://github.com/ExaDev/fabric/issues/28)
