# Fabric — Three-Tier Decentralized Execution System

**Fabric** is a decentralized, three-tier execution fabric designed to span heterogeneous, non-co-located machines (and opportunistically exploit direct Thunderbolt, USB, and LAN links) with zero core repository changes for new runtimes or workloads.

**Tier A** provides runtime-agnostic infrastructure (self-certifying `wg_vip` mesh, `CasLeaseStore`, contention scheduler, `StackRelease` multi-service DAGs, control/proxy/ledger/OTel, and `checkpoint_dag` recovery).

**Tier B** provides open `ExecutionRuntime` & `StatePresenter` abstractions (`cas-direct`, `vm-attach`, `posix-fuse`), built-in `core.kvm` Progressive Levels `0`–`2` (running black-box kernels/unikernels such as Unikraft alongside Linux microVMs), and an out-of-tree `/run/fabric/runtimes/*.sock` `AF_UNIX`+`SCM_RIGHTS` plugin ABI (`ext.<org>/*`).

**Tier C** layers optional OCI, `/var/run/docker.sock`, K8s/K3s, and OCI-packaged `StackRelease` bundle import cleanly on top.

> **Status:** Specification & Parallel Build Planning (Pass 60 specification refinement — converged via Pass 61 dual independent audit; tracked in [`ExaDev/fabric#1`–`#29`](https://github.com/ExaDev/fabric/issues) & companion repo trackers).

---

## Installation

Releases are cut automatically from conventional commits via GitHub Actions and publish universal macOS ad-hoc signed binaries (with `Hypervisor.framework`/`Virtualization.framework` entitlements), Linux `x86_64`/`aarch64` packages and standalone binaries (plus static musl `fabric-guest-init`), and Windows `x86_64`/`aarch64` standalone binaries and MSI installers with `SHA256SUMS`.

### Install scripts (architecture-agnostic)

```sh
# Linux (x86_64, aarch64) and macOS (universal arm64 + x86_64)
curl -fsSL https://github.com/ExaDev/fabric/releases/latest/download/install.sh | sh
```

```powershell
# Windows (x64, ARM64)
irm https://github.com/ExaDev/fabric/releases/latest/download/install.ps1 | iex
```

### Package managers

```sh
# Homebrew Formula (macOS universal + Linux x86_64/arm64)
brew tap ExaDev/fabric https://github.com/ExaDev/fabric
brew install fabric

# Homebrew Cask (macOS universal, clears quarantine on ad-hoc signed binaries)
brew install --cask ExaDev/fabric/fabric

# Scoop (Windows x64/ARM64)
scoop bucket add fabric https://github.com/ExaDev/fabric
scoop install fabric
```

Standalone binaries, `.pkg`/`.dmg`, `.deb`/`.rpm`, `.msi`, and `SHA256SUMS` are available on the [Releases page](https://github.com/ExaDev/fabric/releases). macOS binaries are ad-hoc signed (not Apple-notarized); if downloaded via a browser, clear quarantine with `xattr -dr com.apple.quarantine <path>`.

A host runs commands of the fleet in a microVM or in a process sandbox, and refuses a command that can have neither. On macOS the sandbox is part of the system. On Linux it is [bubblewrap](https://github.com/containers/bubblewrap), which needs unprivileged user namespaces; the `.deb` and `.rpm` packages recommend it, and other installations need `/usr/bin/bwrap`.

### Hosts of one fabric

A host starts as a fabric of its own. Hosts that are to take over each other's microVMs have to be of one fabric. `fabric enroll-peer <host> --fabric <id>` has this host join the fabric whose id `fabric daemon-status` shows on the other one, from the next start of `fabricd` on. An enrolment with an owner brings the id along. A host with microVMs joins no other fabric, so join first. `FABRIC_ID` of `fabricd` sets the id instead.

Hosts of different fabrics can enrol each other to run commands and to lend swap. What a fabric keeps under the name of a microVM or a workspace stays in it: leases, disks and shared workspaces. A microVM neither moves nor fails over into another fabric, no host of one decides on a lease or keeps the shadow of a microVM of another, and each can have a microVM of the same name.

### Network between microVMs (Linux)

The microVMs of one fabric that Cloud Hypervisor runs reach each other by IPv6 over WireGuard on every Linux host where `FABRIC_TUNNEL_FILTER` of `fabricd` names the packet filter, which the `.deb` and `.rpm` packages install:

```ini
# systemctl edit fabricd
[Service]
Environment=FABRIC_TUNNEL_FILTER=/usr/lib/fabric/overwire-ebpf
```

It needs `ip` of iproute2 and the kernel modules `wireguard` and `ip6_tunnel`. WireGuard listens on three UDP ports, which start at the number of the TCP port of `fabricd`. `fabricd` therefore has to listen on an address that the other hosts reach.

A microVM of one fabric sends to a host of another only under a grant that both hosts have signed. The hosts enrol each other first. The host of the microVM offers the grant, the other one accepts it, and each side grants one of its own when two microVMs are to reach each other:

```sh
fabric peering offer <host of the other fabric> <name of the microVM> --hours 24
fabric peering list                 # on the other host, which shows the id of the offer
fabric peering accept <id>
```

A grant is for the address of one microVM and for the two hosts that signed it, and it ends at its time or when either host revokes the other.

Either of the two hosts may boot microVMs, run commands and use GPUs on the other only while there is such a grant, whichever of them offered it. A host of another fabric reaches no microVMs of this one but those that were booted for it, and commands that need the root filesystem of a microVM stay in its fabric. When the grant ends, the metered microVMs that still run for the other side are throttled until there is a new one.

---

## Documentation

- **[Reference Architecture & Novelty Analysis](./docs/architecture.md)** — Three-tier implementation-agnostic reference architecture, quantitative latency/overhead budgets, security/checkpoint/ledger contracts, packaging modes, and prior-art gap analysis (`sha256: 8c8d9fdea00693598b612e5cbf1afee9e7d2434c079be00403d08a0bb71b9c37`).
- **[Implementation Plan & Parallel Build DAG](./docs/implementation-plan.md)** — Dependency-ordered parallel build plan covering `Track 0` contract freeze, Workstreams `W1`–`W9`, Integration Gates `I1`–`I6`, and High-Risk Engineering Spikes `S1`–`S10`.
- **[Early Research Notes (`docs/research/`)](./docs/research/)** — Initial literature survey and draft prior-art analyses:
  - [Novelty & Prior-Art Gap Analysis (Initial Draft)](./docs/research/novelty-and-prior-art-gap-analysis-draft.md)
  - [Storage, OCI, and Fault-Tolerance Research Notes](./docs/research/storage-oci-fault-tolerance.md)
  - [Distributed Systems and Virtualization Research Notes](./docs/research/systems-virtualization.md)

---

## Ecosystem & Upstream Repositories

Fabric composes three foundational public repositories alongside five public independently published standalone libraries and a 15-crate core workspace:

| Repository | Role in Fabric | Workstream |
|---|---|---|
| [`ExaDev/wire-mesh`](https://github.com/ExaDev/wire-mesh) | Pure-Rust Sans-I/O peer-mesh protocol (`0x01`–`0x0B`), `COSE_Sign1` capability tokens, relay/NAT traversal, and emitted cross-language consumers | `W1` |
| [`Mearman/linkd`](https://github.com/Mearman/linkd) | Direct Thunderbolt, USB, and LAN link configuration and `linkd-core` / `UnderlayDiscovery` underlay telemetry | `W2` |
| [`ExaDev/cascade`](https://github.com/ExaDev/cascade) | Erasure-coded CAS storage engine (`CasLeaseStore`), generic `StatePresenter`s (`cas-direct`, `vm-attach`, `posix-fuse`), `backend-local`, and `exec` | `W3` |
| `ExaDev/fabric` *(this repository)* | Core 15-crate 3-tier Fabric workspace (`fabric-schema`, 17 `fabric-traits`, `conformance-tests`, `fabric-sched`, `fabric-vmm`, `fabric-control`, `fabric-proxy`, `fabric-oci`, `fabric-node`, `fabric-cli`, etc.) | `Track 0`, `W4`–`W9` |

Standalone public libraries initialized and published for Fabric ([the implementation plan](./docs/implementation-plan.md)): [`ExaDev/overwire`](https://github.com/ExaDev/overwire) (`W2`), [`ExaDev/remexec`](https://github.com/ExaDev/remexec) (`W4`), [`ExaDev/sockbridge`](https://github.com/ExaDev/sockbridge) (`W4`), [`ExaDev/devlease`](https://github.com/ExaDev/devlease) (`W5`), and [`ExaDev/ocishim`](https://github.com/ExaDev/ocishim) (`W8`).

---

## Issue Tracker (`ExaDev/fabric#1`–`#29` & Companion Repos)

- **Master Roadmap & Spec Convergence:** [`#1`](https://github.com/ExaDev/fabric/issues/1) (Master Roadmap), [`#2`](https://github.com/ExaDev/fabric/issues/2) (Architecture & Implementation Plan Convergence — Pass 61 converged)
- **Contract Freeze (`Track 0` / `M0`):** [`#3`](https://github.com/ExaDev/fabric/issues/3) (`fabric-schema`, 17 `fabric-traits`, `conformance-tests`)
- **Single-Host Local Vertical Slice (`M1`):** [`#29`](https://github.com/ExaDev/fabric/issues/29) (`core.kvm` Levels `0`–`2`, local `CasLeaseStore`, offline 4-signal `fabric explain`)
- **Parallel Workstreams (`W1`–`W9`):** [`#4`](https://github.com/ExaDev/fabric/issues/4) (`W1`), [`#5`](https://github.com/ExaDev/fabric/issues/5) (`W2`), [`#6`](https://github.com/ExaDev/fabric/issues/6) (`W3`), [`#7`](https://github.com/ExaDev/fabric/issues/7) (`W4`), [`#8`](https://github.com/ExaDev/fabric/issues/8) (`W5`), [`#9`](https://github.com/ExaDev/fabric/issues/9) (`W6`), [`#10`](https://github.com/ExaDev/fabric/issues/10) (`W7`), [`#11`](https://github.com/ExaDev/fabric/issues/11) (`W8`), [`#12`](https://github.com/ExaDev/fabric/issues/12) (`W9`)
- **Integration & Chaos Gates (`I1`–`I6`):** [`#13`](https://github.com/ExaDev/fabric/issues/13) (`I1`), [`#14`](https://github.com/ExaDev/fabric/issues/14) (`I2`), [`#15`](https://github.com/ExaDev/fabric/issues/15) (`I3`), [`#16`](https://github.com/ExaDev/fabric/issues/16) (`I4`), [`#17`](https://github.com/ExaDev/fabric/issues/17) (`I5`), [`#18`](https://github.com/ExaDev/fabric/issues/18) (`I6`)
- **High-Risk Engineering Spikes (`S1`–`S10`):** [`#19`](https://github.com/ExaDev/fabric/issues/19)–[`#28`](https://github.com/ExaDev/fabric/issues/28)
- **Companion Repository Issues:** [`ExaDev/overwire#1`–`#3`](https://github.com/ExaDev/overwire/issues), [`ExaDev/remexec#1`–`#4`](https://github.com/ExaDev/remexec/issues), [`ExaDev/sockbridge#1`–`#3`](https://github.com/ExaDev/sockbridge/issues), [`ExaDev/devlease#1`–`#4`](https://github.com/ExaDev/devlease/issues), [`ExaDev/ocishim#1`–`#2`](https://github.com/ExaDev/ocishim/issues), [`ExaDev/wire-mesh#470`–`#472`](https://github.com/ExaDev/wire-mesh/issues), [`ExaDev/cascade#206`–`#208`](https://github.com/ExaDev/cascade/issues), and [`Mearman/linkd#18`](https://github.com/Mearman/linkd/issues/18) (`M2` milestone `#1`)
