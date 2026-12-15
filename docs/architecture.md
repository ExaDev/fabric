# Reference Architecture & Novelty Analysis: Decentralized Linux & OCI Execution Fabric

## 1. Executive Summary & Problem Statement

Running many concurrent, autonomous AI agent sessions—or arbitrary interactive Linux workloads—typically starts from a single primary machine where user configurations, credentials, toolchains, and orchestration live. When sessions spawn unpredictable workloads and rely on agents themselves to explicitly distribute work across other machines, the primary machine inevitably exhausts its CPU, RAM, or disk.

The ideal solution behaves like a **single, decentralized, OCI-compatible distributed hypervisor** across geographically separated machines: any standard Linux workload or container launches without foreknowledge of what it will consume, dynamically draws upon pooled compute, memory, and storage across the fleet, and tolerates host loss.

> [!IMPORTANT]
> No existing production system—or known research prototype—simultaneously spans a **single shared-memory VM** across untrusted or high-latency WAN links while preserving native speed, zero duplication, and instant crash invisibility. Physical speed-of-light constraints across wide-area RTTs (`21–341 ms` across inter-datacenter WAN links [1], [2], `5–7` orders of magnitude slower than `80–140 ns` local DRAM [3], [4], `170–376 ns` direct CXL memory [3], [4], or `4.3 µs` 4 KB datacenter RDMA [5]) prevent synchronous shared-memory kernels over WAN. However, by keeping each kernel and its hot RAM strictly local while decoupling **storage, cold memory overflow, VM mobility, depth-1 child execution, networking, terminal/session proxying, and authentication** [6], standard Linux and OCI workloads can achieve virtually the same user experience at **usable performance** across non-co-located machines.

This document specifies one complete, unified, strictly **implementation-agnostic reference architecture** alongside a formal novelty proof and prior-art gap analysis. All layers are specified exclusively in terms of abstract responsibilities, standard Linux kernel primitives, and protocol contracts. Existing open-source tools, commercial products, and academic systems appear strictly in parentheses for comparison (`*(comparable to ...)*`) or as cited empirical background evidence.

### Core Design Goals
- **Standard Linux & OCI compatibility:** Execute unmodified Linux binaries and standard OCI container images natively—exposing `/var/run/docker.sock` as a thin API facade onto the fabric's own OCI microVM runtime without nested container daemons.
- **Zero workload foreknowledge:** Support empty sessions whose resource demands (compilation, data pipelines, browser automation, local services, specialized hardware) only emerge mid-session.
- **Non-co-located & locality-aware operation:** Operate reliably across heterogeneous hosts separated by metro or internet WAN links, NATs, and variable bandwidth without millisecond LAN consensus quorums—while opportunistically exploiting direct Thunderbolt, USB, and LAN links whenever subsets of peers are physically linked.
- **Minimal redundant OS & dependency work:** Avoid duplicating OS images, language toolchains, and downloaded dependencies per session or per host.
- **Dual-granularity compute & storage mobility:** Combine mid-flight VM live migration, snapshot-cloned child microVMs for concurrent (`2nd+`) or pressured depth-1 processes (zero brittle userspace process-checkpoint dependencies), and Adaptive Write-Delegation Leases with honest `fsync()` durability.
- **Resilience to host loss:** Guarantee automatic recovery via a durable $(k, m)$ erasure-coded storage floor, throttled background incremental erasure-coded RAM checkpoints for long-running workloads, and a persistent reconnecting session proxy.

---

## 2. Physical Constraints & Landscape Analysis

### 2.1 Why a True WAN Distributed Hypervisor Fails Physics

A distributed ("many-to-one") hypervisor creates the illusion that a single guest OS kernel owns the combined CPUs and DRAM of multiple physical machines via software or hardware Distributed Shared Memory (DSM). That abstraction hits three non-negotiable barriers outside a single rack or datacenter LAN:

| Interconnect Tier | Typical Round-Trip Latency | Relative to Local DRAM | Viability for Single-Kernel Shared RAM |
|---|---|---|---|
| **Local DRAM** | `80–140 ns` (`109 ns` baseline in empirical DSM studies) [3], [4] | 1× | Native baseline |
| **Same-rack coherent fabric** *(comparable to CXL 3.0)* | `170–376 ns` direct Type-3 (`~600–750 ns` switched; `180 ns` vs. `360 ns` multi-hop NUMA) [3], [4], [7] | ~2–7× | Viable with NUMA/bandwidth-aware placement; CXL 3.0 adds `64 GT/s` links and `BISnp` hardware coherency up to `4,096` nodes [8], [9] |
| **Same-datacenter RDMA / fast UDP RPC** | `2.3–4.3 µs` wire (`4.3 µs` 4 KB RDMA; `2.3 µs` UDP/DPDK RPC; `38.3 µs` via Linux's `34 µs` swap datapath) [5], [10] | ~25–60× wire (~350× via OS swap) | Viable only for tightly coupled, trusted racks with kernel-bypass datapaths |
| **Historic Ethernet / ATM page-fault DSM** | `~500–2,800 µs` (`500 µs` RTT and `2,792 µs` remote 4 KB fault on 100 Mbps ATM) [11] | ~4,000–25,000× | Severe contention and communication overhead (`>80%` kernel socket/signal time) [11], [12] |
| **Cross-country / Internet WAN** | `21–341 ms` (`21 ms` CA–OR, `~50 ms` US-wide, `86 ms` CA–VA, `341 ms` Ireland–Singapore) [1], [2] | **~200,000–3,000,000×** | **Functionally broken** |

There is a sharp boundary between **"usably slower" (~2×–7×)** and **"functionally broken" (10,000×+)**:

1. **The fault-rate wall and shared-kernel collapse:** At a `20–50 ms` WAN round-trip [1], [2], a thread stalling on sequential remote memory page faults is physically capped at **~20–50 page faults per second**. Even on local hardware, Linux's software page-fault and legacy swap-trap pipeline adds `24–34 µs` (`24–30 µs` page-fault pipeline [4]; `34 µs` kernel swap path [5])—roughly `100×` slower than CXL hardware access [4]. Unmodified Linux kernels execute millions of fine-grained shared-memory operations per second across scheduler runqueues, spinlocks, slab allocators, VFS page caches, page tables, and cross-CPU TLB shootdowns. Even on rack-local RDMA or InfiniBand, modest cross-node page sharing induces false sharing and thrashing: in empirical evaluations, distributed hypervisors running unmodified monolithic Linux guests suffered a **20× slowdown on `Sysbench-File I/O`** [13] and **100–200× OpenMP barrier amplification** (`1.89 µs` on one board jumping to `297.06 µs` across two boards and `1,453.30 µs` across 13 boards) [14], while naively placing all OS kernel state in coherent CXL memory degraded performance by **up to 2.4×** [15]. Over WAN RTTs, those stalls trigger kernel `soft lockup` watchdogs and render interactive sessions unusable.
2. **Failure-domain coupling:** Standard operating systems assume physical RAM never disappears mid-instruction. If a single VM's RAM is split across five non-co-located machines and one peer disconnects, the entire guest OS kernel panics unless every memory mutation is synchronously replicated over WAN—which amplifies the latency penalty further [1], [2]. Achieving graceful fault isolation requires either keeping private kernel state strictly local while isolating shared coordination metadata *(comparable to state-partitioned CXL microkernels [15] or splitkernels [16])* or confining shared memory to failure-independent single-node execution contexts.
3. **Trust & confidential boundaries:** In a decentralized or multi-owner topology, any peer holding cleartext guest memory pages can inspect or corrupt execution state unless hardware confidential-compute enclaves support cross-node coherent encrypted memory, which does not exist over WAN.

### 2.2 Existing Landscape (For Comparison Only)

Existing systems solve subsets of this problem by relaxing at least one constraint:

- **Many-to-one distributed hypervisors** *(comparable to GiantVM [13], PuzzleHype [17], vNUMA [18], ScaleMP vSMP [14] [acquired by SAP in June 2021 [19]], TidalScale [20] [acquired by HPE in December 2022 [21]], and multi-hypervisor multiplexing systems like Span [22])*: Boot an unmodified Linux VM across multiple hosts via EPT/NPT page-fault DSM—and even achieve strong application speedups on compute-bound or RAM-spilling workloads *(e.g., GiantVM reaching up to `3.4×` vs. Spark on text processing [13], PuzzleHype achieving `1.4×` runtime vCPU migration gains over static distributed vCPUs on `56 Gbps` InfiniBand RDMA [17], and TidalScale delivering `3×–9×` on 1 TB TPC-H or `47×–62×` over bare-metal HDD spillover [20])*. However, they require ultra-low-latency, trusted LAN/RDMA interconnects, suffer severe monolithic-kernel I/O or barrier amplification (`20×` file I/O collapse [13]; `100–200×` barrier tax [14]), and remain either academic prototypes or proprietary/absorbed products [19], [21].
- **Linux Single System Image (SSI) kernels, multikernels & CXL revivals** *(comparable to Popcorn Linux [23]; legacy unmaintained Kerrighed [24], OpenSSI [25], MOSIX [26], and openMosix [27] [closed in March 2008 [27]]; splitkernel/multikernel designs such as LegoOS [16] and Multikernel Linux `mklinux` [28]; or rack-scale CXL prototypes such as StarfishOS [15], Stramash-Linux [29], and xDSM [4])*: Historic Linux SSI patches achieved cluster-wide process mobility *(with Kerrighed sustaining `90 Mb/s` migratable `inet` streams vs. `<40 Mb/s` in openMosix and `21 Mb/s` in OpenSSI due to home-node deputy indirection [24], [25], [26])*, yet collapsed on SMP coherence thrashing (`19.78 s` worsening to `42.71 s` on 4-node OpenMP over 100 Mbps Ethernet [24]), prohibited `MAP_SHARED` writable migration [26], and died under Linux kernel maintenance churn [25], [27]. Modern multikernel and CXL OS designs bypass hypervisor/VFS lock contention *(e.g., `mklinux` carving isolated `kexec` kernels with `2.60×` `unlink1` throughput and `232 ms` vs. `35.6 s` noisy-neighbor p99 [28], Popcorn Linux matching aligned heterogeneous-ISA layouts without `2.6×–34×` QEMU DBT emulation overhead [23], Stramash-Linux achieving `2.1×` over Popcorn via CXL fused kernel VAs [29], and StarfishOS scaling unmodified workloads `2.0×–3.5×` across 8 CXL nodes [15])*, but explicitly depend on single-machine or rack-local coherent interconnects.
- **Decentralized OCI & microVM compute networks** *(comparable to Akash Network [30], Aleph Cloud [31], Flux [32], Bacalhau [33], Golem [34], and Fluence [35])*: Run standard OCI workloads, microVMs, or Wasm modules across decentralized providers, but each instance stays confined to one host's CPU and RAM (horizontal scale-out rather than single-instance spanning).
- **Distributed application & tensor-pipeline runtimes** *(comparable to Ray [36], wasmCloud [37], Erlang/BEAM [38], and Exo/Petals [39])*: Successfully span CPU and memory over internet WANs, but only because the application adopts explicit actor, task-graph, or coarse-grained tensor-pipeline boundaries rather than arbitrary POSIX shared memory.

### 2.3 The Irreducible Zero-Foreknowledge Trade-Off

Across non-co-located machines with **zero foreknowledge** of what an interactive Linux session will run, systems hit a three-way constraint:

1. **Zero redundant OS/dependency work** (shared environment and installed artifacts across sessions)
2. **Mid-flight dynamic rebalancing** (moving arbitrary running work after an unexpected resource spike)
3. **Native local execution speed**

Relaxing requirement (3) from **native speed** to **usably performant** unlocks the viable middle ground: keep each Linux kernel and its hot DRAM strictly local to a physical host, while pooling storage, cold overflow memory, live VM migration, snapshot-cloned child microVMs, and throttled checkpoints over the WAN [1], [2], [3], [6].

---

## 3. Seven-Layer Implementation-Agnostic Reference Architecture

```mermaid
flowchart TD
    User["User Terminal / Agent Control Loop"] --> L6["Layer 6: Reconnecting Session Proxy, Auth, Control & OCI Gateway"]
    L6 --> L1["Layer 1: Locality-Aware Multi-Path Mesh Fabric (WAN + Direct Links)"]

    subgraph HostA["Host A (Overloaded Worker)"]
        L3A["Layer 3: Thin CoW Session VM (Native OCI Rootfs)"]
        DockerFacadeA["Section 5: Native OCI /var/run/docker.sock Facade"]
        L4A["Layer 4: Depth-1 execve Interceptor & Stub PID"]
        L5A["Layer 5: Virtual Loopback & AF_UNIX Bridge"]
        L2A["Layer 2: NVMe Cache & Write-Delegation CoW Lease"]
        L3A --> DockerFacadeA
        L3A --> L4A
        L3A --> L5A
        L3A --> L2A
    end

    subgraph HostB["Host B (Idle / Capable Worker)"]
        L4B["Layer 4: Snapshot-Cloned Child MicroVM (Same OCI Digest)"]
        L5B["Layer 5: Virtual Loopback & AF_UNIX Bridge"]
        L2B["Layer 2: NVMe Cache & Write-Delegation CoW Lease"]
        L4B --> L5B
        L4B --> L2B
    end

    L1 --- HostA
    L1 --- HostB
    L1 --- Shards["Layer 2 & 7: (k, m) Erasure-Coded Storage, Upperdir Snapshots, Throttled RAM Checkpoints & Overflow Swap"]

    L4A -->|"Offload 2nd+ or pressured depth-1 child"| L4B
    DockerFacadeA -.->|"Schedule fleet OCI microVMs"| L4B
    L5A <-->|"Tunnel 127.0.0.1 & AF_UNIX sockets"| L5B
    L2A <-->|"Cache fill, fsync, lease recall & diff flush"| Shards
    L2B <-->|"Cache fill, fsync, lease recall & diff flush"| Shards
    L3A -.->|"Throttled incremental EC RAM checkpoints"| Shards
```

### Layer 1: Locality-Aware Multi-Path Peer-to-Peer Mesh Fabric
- **Responsibility:** Provide flat, encrypted Layer-3 connectivity across geographically separated hosts regardless of NAT, firewalls, or changing public IPs—while opportunistically exploiting direct local cable/LAN links wherever subsets of machines are co-located, with no central data-plane relay bottleneck.
- **Core overlay contract:**
  - Every physical host receives a stable mesh identity and virtual IP.
  - Every running session (and offloaded child microVM) receives its own stable virtual IP that **travels with the VM** during live migration so existing mesh-routed TCP connections survive host transitions *(comparable to dual-chassis logical port binding and RARP cutover mechanisms in SDN-backed VM fabrics such as KubeVirt + Kube-OVN, which limit migration network interruption to `<0.5 s` [40])*.
  - Supports policy-based routing so traffic bound for private subnets or region-locked endpoints can traverse a specific capable peer.
- **Locality-Aware Multi-Path Transport Underlay (embeddable direct-link library):** Rather than treating every mesh edge as a uniform WAN link, Layer 1 embeds a reusable direct-link management core underneath the encrypted overlay *(comparable to extracting a consumable library crate from direct-link daemons such as `Mearman/linkd` [103] that configure, troubleshoot, and maintain direct Thunderbolt, USB, and LAN links between machines)*. An embeddable link-management library exposes four implementation-agnostic contracts to the fabric:
  1. **Decoupled library core:** Separates physical link discovery, interface configuration, health checks, troubleshooting, and teardown into a programmatic library API that assumes no ownership of `main()`, CLI parsing, or system-init service lifecycles.
  2. **Live link-topology & telemetry event stream:** Emits continuous peer link state transitions (`Up`, `Degraded`, `Down`), physical medium descriptors (`thunderbolt`, `usb`, `lan`, `wan`), measured RTT, and available throughput estimates to Layer 1 routing and Layer 3 scheduling.
  3. **Seamless direct-link ↔ WAN underlay handoff:** Supplies live underlay endpoint addresses and peer bindings so the encrypted overlay dynamically roams peer tunnels between direct high-speed cable links (e.g., `20–80 Gbps` Thunderbolt links at tens of microseconds while docked) and encrypted WAN links (when unplugged or roaming) without breaking traveling session virtual IPs or Layer 6 streams.
  4. **Pairwise link-tier capability export:** Publishes pairwise link classes (`pairwise_link_tier(HostA, HostB)` such as `direct-thunderbolt`, `direct-usb`, `direct-lan`, `wan`) into the scheduler's capability graph. This transparently upgrades three upper layers whenever peers share a direct link:
     - **Layer 3 (VM mobility & swap):** Live VM migrations between cable-linked peers compress from tens of seconds over WAN to ~1–2 seconds, and $(k, m)$ erasure-coded remote overflow swap drops from ~20 ms WAN RTT toward tens of microseconds.
     - **Layer 2 (Adaptive leases):** Write-delegation lease recalls and `upperdir` batch flushes execute at multi-GB/s rather than WAN uplink rates.
     - **Section 6 (Multi-device remoting):** `remoteable` accelerator and peripheral capabilities automatically prefer directly cabled neighbors first.
- *(Comparable to: WireGuard- or Noise-based peer-to-peer overlay meshes such as Tailscale or Nebula [41] layered atop an embeddable Thunderbolt/USB/LAN direct-link core [103].)*

### Layer 2: Sharded Content-Addressed Storage + Adaptive Write-Delegation Leases
- **Responsibility:** Present a single unified, deduplicated POSIX filesystem across all hosts with zero foreknowledge of installed tools or repositories, preserving native local metadata speed for uncontended execution while honoring explicit durability syscalls and maintaining cross-host consistency under contention.
- **Unified Two-Tier Contract:**
  1. **Shared erasure-coded backing tier:** Data is chunked, content-addressed, and Reed-Solomon erasure-coded $(k, m)$ across $N$ hosts (typically ~1.3×–1.5× storage overhead—for instance, `1.25×` under an `(8, 2)` scheme [42]—while surviving up to $m$ simultaneous node failures), paired with a replicated metadata plane and per-host local NVMe read caches. Installing a toolchain or cloning a dataset once makes it globally addressable across the mesh, while immutable shared toolchains and base trees can leverage content-addressed Merkle catalogs and kernel FUSE passthrough (`Linux >= 6.17`) on cached reads *(comparable to WAN-tolerant read-only trees such as CernVM-FS [43], or erasure-coded chunk/object engines such as SeaweedFS achieving `O(1)` single-seek reads with `16 B` RAM / `40 B` disk metadata per file and `15,708 writes/s` / `47,019 random reads/s` on small files [44], as distinct from replication-only CRDT geo-stores such as Garage that explicitly omit erasure coding and POSIX [45] or monolithic LAN cluster stores such as Ceph whose active OSD `min_size` rules stall guest block I/O across stretched WAN links [46])*.
  2. **Adaptive Write-Delegation Leases (execution-local CoW overlay):** Rather than sending thousands of live `open()`, `stat()`, `rename()`, and `unlink()` RPCs across WAN RTTs—where client-side local staging cuts `10,000` small-file creations from `~2 min` to `<10 s` (`<5 s` response) in empirical POSIX-over-object-store benchmarks [47]—Layer 2 governs writes through **Adaptive Write-Delegation Leases** layered over standard kernel union filesystem semantics *(such as Linux OverlayFS using `lowerdir`, `upperdir`, `whiteouts`, `redirect_dir`, `metacopy=on`, data-only lower layers `::` with `fs-verity`, `xino`, and `index=on` [48])*:
     - **Default uncontended single-writer lease:** Any uncontended file or subtree path automatically grants the executing host an **exclusive local NVMe CoW write-delegation lease**. The shared store mounts read-only (`lowerdir`) beneath a fast host-local NVMe writable `upperdir`. All metadata operations and transient temporary files run at native NVMe speed and never cross the WAN; upon command exit, a synchronizer walks only the dirty `upperdir` and batch-flushes the net delta back to the $(k, m)$ store before releasing the lease.
     - **Honest synchronous durability (`fsync()` / `fdatasync()`):** Unlike unsafe volatile overlay modes that discard sync barriers *(such as OverlayFS `fsync=volatile` [48] or un-leased async writeback caches [47])*, explicit `fsync()` and `fdatasync()` syscalls are honored synchronously: the lease layer flushes the target file's dirty extents and its parent directory entry to $(k, m)$ erasure-coded storage before returning to the calling process.
     - **Automatic contention recall & lease-expiry fencing:** If a different host opens or modifies a leased path, the metadata coordinator immediately triggers a **lease recall**. The leaseholder flushes dirty `upperdir` state for that path and **downgrades only the contended path** to shared write-through mode for the duration of concurrent access, leaving unrelated uncontended paths at native NVMe speed. Leases carry bounded lifetimes and monotonic epoch tokens so a partitioned or reconnecting host whose lease has expired is strictly **fenced**, preventing stale reconnect clobbers *(enforcing the same split-brain prevention principle mandated by shared-storage fencing hooks in systems such as Incus [49])*.
     - **Crash-recovery checkpoints for multi-hour non-exiting jobs:** Long-lived processes that neither exit nor issue frequent `fsync()` calls are protected via low-frequency, isolated CoW snapshots of `upperdir` uploaded asynchronously to $(k, m)$ storage as crash-recovery checkpoints—without tearing or polluting the live shared namespace visible to peer hosts.
- *(Comparable to: distributed POSIX-over-object-store filesystems such as JuiceFS [47] or SeaweedFS [44] layered beneath Linux OverlayFS [48], ZFS, or Btrfs clones, augmented with per-path write-delegation leases.)*

### Layer 3: Session Isolation & Reactive Live-Rebalancing Plane
- **Responsibility:** Encapsulate each session and offloaded child workload in a workload-agnostic, live-migratable Linux execution environment governed by decentralized host health rather than fragile WAN cluster quorums.
- **Contract:**
  - **Thin CoW VM per session:** Each session runs inside a hardware-virtualized microVM backed by a read-only base image or OCI layer stack pre-cached across hosts, booting rapidly via stripped device models, warm pre-provisioned pools, or suspended memory/device snapshots *(comparable to microVM monitors such as Firecracker [`<5 MB` overhead, `<125 ms` boot, `150 microVMs/sec/host`, though excluding live migration [50]], Cloud Hypervisor [supporting `n-2` live migration compatibility and CPU profiles [51]], or Kata Containers 4.0 [52]; warm-pool schedulers such as `kubernetes-sigs/agent-sandbox` [`up to 300 sandboxes/sec` [53]]; and cross-sandbox memory template deduplication such as `TrEnv-X` [cutting microVM memory by up to `61%` and P99 latency by `58%` via `virtio-pmem` + `mm-template` [54]])*, with dynamic memory ballooning and host-side page deduplication.
  - **Quorum-free host hypervisors + pressure watcher:** Each host manages its local hypervisors independently—explicitly avoiding millisecond-sensitive LAN cluster consensus layers *(such as Corosync, which requires `<5 ms` RTT and warns clusters with `>3` nodes at `~10 ms` are highly likely to fail [55])* in favor of loosely coupled cross-site control federation *(comparable to Proxmox Datacenter Manager 1.x [56])* and load-score rebalancing *(comparable to Incus `cluster.rebalance` [49])*. A lightweight control loop monitors Linux Pressure Stall Information (PSI) via `/proc/pressure/{cpu,memory,io}` (`some`/`full` metrics and non-polling `POLLPRI` triggers across `500 ms–10 s` windows [57]) across hosts:
    1. **Spread-by-slot initial placement:** Never bin-pack empty sessions onto one machine; distribute sessions proportionally to capacity using nominal burst slots.
    2. **Evacuate small neighbors first:** When one session spikes on a shared host, live-migrate the **lightest/idle neighbor VMs** off the overloaded node first (fast over WAN) to hand the full host to the heavy workload.
    3. **Heavy-VM live migration fallback:** Only if a single VM outgrows its host or collides with another heavy VM does the rebalancer live-migrate the heavy VM (`multifd` pre-copy or `userfaultfd` post-copy memory + incremental thin disk delta with persistent dirty bitmaps *(comparable to QEMU `drive-mirror` / `blockdev-mirror` `sync=incremental` [58])*) to a larger idle host.
  - **Optional erasure-coded overflow memory:** Configure remote peers' spare RAM/NVMe as an encrypted, erasure-coded network swap tier *(comparable to RDMA remote memory systems such as Hydra [`(8, 2)` RS at `1.25×` overhead, `1.79×` median page-in speedup over Infiniswap+SSD, `64.78×`/`20.61×` over SSD, and `CodingSets` reducing correlated data-loss probability by `~10×` [42]], Infiniswap [`1.47×` cluster memory utilization [59]], or Fastswap [`<5 µs` RDMA access with dual-QP fault/prefetch isolation [60]])*—operating at spinning-disk-like latency over WAN so sudden RAM explosions throttle gracefully instead of triggering an OOM kill while live migration completes.
- *(Comparable to: KVM/QEMU [58] or Rust microVM monitors like Cloud Hypervisor [51] and Kata Containers 4.0 [52]; loosely coupled multi-site controllers like Proxmox Datacenter Manager [56], standalone `libvirt`, or Incus [49]; and erasure-coded remote memory systems like Hydra [42].)*

### Layer 4: Depth-1 Transparent Child Execution via Snapshot-Cloned MicroVMs
- **Responsibility:** Enable heavy or concurrent child processes spawned inside an already-running session to execute dynamically on a different, less-loaded physical host with full independent live mobility and zero brittle process-checkpoint dependencies.
- **Conceptual origin:** In Plan 9 [6], the `cpu(1)` command [61] inverted `ssh`—instead of stepping into a remote host's environment, the remote CPU server ran `exportfs(4)` back to the caller to import the local namespace, terminal (`/dev/cons`), network (`/net`), and capability-isolated authentication agent (`factotum(4)` [62]) over the stateless-transport 9P protocol (`intro(5)` [63]), contributing only raw CPU and RAM. Because stock Linux kernels lack universal 9P namespace uniformity for POSIX sockets, PTYs, and `ioctl`s, Layer 4 reconstructs and modernizes this model around Linux userspace interception plus snapshot-cloned child microVMs:

| Plan 9 `cpu` Primitive | Modernized Linux Fabric Equivalent | Key Upgrades for WAN & Agents |
|---|---|---|
| Export caller's filesystem over 9P (`cpu(1)` / `intro(5)` [61], [63]) | Shared content-addressed FS + Adaptive Write-Delegation Leases (Layer 2) | Local NVMe read cache, leased `upperdir` & batched diff flush avoid WAN chattiness [47], [48] |
| Export `/dev/cons` (terminal) [6], [61] | Local stub PID bridging PTY, `SIGWINCH`, signals & exit code | Triggered **automatically** by concurrency (`2nd+`), PSI pressure [57], or capability mismatch |
| Export `/net` (networking) [6] | Session-wide virtual loopback & socket-redirect bridge (Layer 5) | Preserves `127.0.0.1` and `AF_UNIX` across child microVMs [64], [65] |
| Local `factotum(4)` auth agent [62] | Decoupled credential-injecting mesh proxy gateway (Layer 6) | Secrets never leave trusted gateway boundary [56], [62] |

- **Unified execution dispatch policy (zero userspace process-checkpoint dependency):**
  1. **Sequential idle fast path (`0 ms` overhead):** When the host is below PSI pressure thresholds and capabilities match, the **first active sequential** depth-1 child executes natively inside the session VM at zero dispatch overhead.
  2. **Snapshot-cloned child microVMs (`2nd+` concurrent or pressured/mismatched depth-1 children):** Hook `execve()` at depth 1 of the session shell or harness via Linux `seccomp` user notification (`seccomp_unotify(2)` using `SECCOMP_FILTER_FLAG_NEW_LISTENER` and `SECCOMP_RET_USER_NOTIF` [66]). Whenever a **concurrent (2nd+)** depth-1 child spawns, local PSI pressure exceeds threshold [57], or a capability/ISA mismatch is detected, the supervisor validates `/proc/<pid>/{fd,maps}` (bracketing `/proc/<tid>/mem` reads before and after with `SECCOMP_IOCTL_NOTIF_ID_VALID`, polling for `SIGKILL`/`EINTR` cancellation, and never relying on `SECCOMP_USER_NOTIF_FLAG_CONTINUE` as an authorization boundary [66]). If the child uses `CLONE_VM` threads, `MAP_SHARED`, `ptrace`, or inherits raw non-stdio IPC descriptors (such as local anonymous pipes or Unix sockets beyond stdio), local execution proceeds unconditionally. Otherwise, the supervisor holds a lightweight local **stub PID** (preserving `waitpid()`, PTY colors/resizing, `SIGINT`/`SIGTERM`, and exit status) and spawns `(binary, argv, envp, cwd)` inside its **own thin snapshot-cloned microVM** on the least-loaded compatible host sharing the exact OCI digest and Layer 2 overlay *(achieving zero-kernel-patch cross-host isolation, in contrast to kernel-modified RDMA remote forks like MITOSIS [`~3 ms` / `10,000` containers in `0.86 s` via RDMA DCT [67]] or single-host gVisor forks like TimeTravelContainer [`61.8×–84.1×` faster cloning [68]])*.
  3. **Native-speed grandchildren:** Because depth-1 interception stops at the microVM boundary, all depth `> 1` nested child processes spawned inside that command (compilers, linkers, test runners, shell subcommands) execute **100% locally inside the child microVM** with zero additional WAN hops.
  4. **Independent KVM live mobility (eliminating brittle userspace checkpoint/restore):** Because every offloaded or concurrent child executes inside its own thin hardware-virtualized KVM microVM rather than a bare OS process tree, every offloaded child is **independently KVM live-migratable** across hosts—including workloads holding `io_uring` rings, live TCP/UDP sockets, FUSE mounts, headless browsers, and nested `systemd` namespaces. This completely eliminates reliance on brittle userspace process checkpoint/restore *(empirical rationale: userspace process checkpointing tools such as CRIU require `TCP_REPAIR`/`network-lock` IP pinning and reliably fail on open `io_uring` rings [`#2131`], FUSE filesystems [`fusectl isn't empty`], and nested `systemd` UTS namespaces [`#1430`] [69], [70])*.
- **Honest granularity boundary:** A single monolithic depth `> 1` process tree executing inside one depth-1 command remains confined to that single child microVM and cannot span beyond the CPU cores and hot DRAM of the largest physical host.

### Layer 5: Session-Wide Virtual Loopback & IPC Bridge
- **Responsibility:** Preserve the single-machine `127.0.0.1` / `::1` and Unix-socket illusion when a parent session VM on Host A and its snapshot-cloned child microVM on Host B bind or connect to local loopback services.
- **Contract:**
  - A lightweight per-sandbox monitor tracks bound loopback listeners in O(1)/bulk via kernel Netlink socket diagnostics (`NETLINK_SOCK_DIAG` / `sock_diag(7)`, querying `INET_DIAG_MEMINFO`, `UDIAG_SHOW_VFS`, and `UDIAG_SHOW_PEER` without parsing `/proc/net/*` [64]) and synchronizes a `{port → sibling_vm_mesh_ip}` table across the session's active VMs.
  - Outbound loopback `connect()` calls are intercepted at syscall time via eBPF cgroup socket address hooks (`BPF_PROG_TYPE_CGROUP_SOCK_ADDR`, using `connect4/6`, `bind4/6`, `BPF_MAP_TYPE_SK_STORAGE` for `getsockname`/`getpeername` transparency, and the `v5.12` `CAP_NET_BIND_SERVICE` skip flag [65]) and transparently tunneled over the mesh whenever the target port is listening on a sibling microVM rather than locally.
  - Optionally detects created `AF_UNIX` socket files (`S_ISSOCK`) via `sock_diag(7)` [64] and rewrites paths cleanly into per-VM proxy listeners using `v6.7` eBPF sleepable kfuncs (`bpf_sock_addr_set_sun_path` [65]).
- *(Comparable to: automatic port forwarding in remote IDE servers such as VS Code Remote - SSH / Dev Tunnels [71] or `LD_PRELOAD` socket-interception proxies like `mirrord` [72].)*

### Layer 6: Decoupled Control, Reconnecting Session Proxy, Auth & Tool Gateway
- **Responsibility:** Eliminate per-worker configuration, keep master credentials off execution nodes, and preserve live interactive terminal/agent connectivity across migrations and crash recoveries.
- **Contract:**
  - **Zero-secret execution nodes:** Execution microVMs hold no long-lived raw secrets (API keys, OAuth refresh tokens, personal SSH keys)—mirroring Plan 9 `factotum(4)`'s strict separation where `!secret` keys remain unreadable to client processes and authentication progresses solely over explicit `rpc` challenge/response exchanges [62].
  - **Scoped credential-injecting gateway:** LLM requests, git operations, package-registry auth, and authenticated external tools/MCP servers route over the Layer 1 mesh to scoped gateway proxies that inject credentials at the boundary, explicitly avoiding forwarding unconstrained multi-site or target-cluster tokens into worker nodes *(a trust-boundary vulnerability documented in naive cross-remote orchestration designs such as Proxmox PDM's unrestricted target-token forwarding [56])*.
  - **Persistent Reconnecting Session & Terminal Stream Proxy:** Interactive SSH/terminal streams, PTY output ring buffers, and agent RPC loops terminate at the mesh-level Layer 6 session proxy rather than directly inside a worker VM's guest TCP stack. When a session VM or child microVM undergoes a Layer 3 live migration—or recovers onto a surviving host from a Layer 7 checkpoint—the Layer 6 proxy seamlessly re-anchors the virtual mesh channel and resumes/replays active terminal and agent streams without dropping the user's client connection.
  - **Fault-tolerant control quorum:** To prevent the primary machine from becoming a single point of failure, this lightweight control plane, scheduler state, stream proxy, and gateway run across a small multi-node quorum (or durable external control endpoint) decoupled from the worker data plane [56].
- *(Comparable to: Plan 9 `factotum(4)` [62], credential-injecting egress proxies, centralized LLM routers, and remote Streamable HTTP/SSE MCP gateways.)*

### Layer 7: Host-Loss Fault Model & Adaptive Incremental EC RAM Checkpoints
Erasure coding $(k, m)$ across $N$ hosts provides strong durability guarantees at modest overhead (~1.3×–1.5×—or `1.25×` under `(8, 2)` Reed-Solomon [42]—versus `2×` full mirroring), **but behaves fundamentally differently for passive state versus active CPU execution**:

- **Always-on durable floor:** Layer 2 $(k, m)$ erasure-coded storage (plus isolated `upperdir` checkpoints) and Layer 6 externalized session/agent control state operate unconditionally on every workload, ensuring short tasks respawn automatically with all committed files intact.
- **Adaptive throttled incremental RAM checkpoints:** Any session or child microVM crossing a configurable uninterrupted runtime or dirty-RAM threshold automatically enables background **KVM dirty-page incremental RAM checkpoints** (`bitmap`-tracked memory deltas), compressed and $(k, m)$ erasure-coded across $N$ peers. Checkpoint egress is strictly paced by a **low-priority WAN uplink bandwidth cap** so background resilience never starves interactive terminal streams, Layer 2 `fsync()` traffic, or urgent Layer 3 live migrations.

| Failure Scenario | Behavior with Sharding & This Architecture | Underlying Constraint |
|---|---|---|
| **Graceful host exit** (reboot, maintenance, preemption) | **100% invisible** — live-migrate running session and child microVMs (incremental bitmap disk sync [58] + dual-chassis mesh IP cutover [40]), flush Layer 2 leases, and re-anchor Layer 6 streams | Source host remains alive long enough to stream state |
| **Sudden crash of storage, checkpoint, or swap peer** | **100% invisible** — Layer 2 storage *(comparable to background warm-volume erasure coding in SeaweedFS [44])*, EC RAM checkpoints, and remote swap *(comparable to Hydra's `(8, 2)` RS `CodingSets` [42])* reconstruct missing shards from parity on the fly | Passive data can be Reed-Solomon encoded across $N$ nodes [42] |
| **Sudden crash of executing host** (power cut, network loss) | **Automatic recovery (rollback to last checkpoint, not zero-pause lockstep)** — lease-expiry fencing isolates stale writes [49]; surviving hosts reconstruct the latest $(k, m)$ incremental RAM/disk checkpoint (or respawn on the Layer 2 durable floor for short tasks) while the Layer 6 session proxy transparently reconnects user terminal/agent streams | Active CPU registers cannot be sharded; continuous WAN lockstep VM replication degrades performance catastrophically *(e.g., Remus `40 Hz` imposes `31–103%` build slowdown and drops SPECweb2005 `~4×` from `305` to `<80` under `43–100 ms` output-commit buffering [73], while active-active COLO doubles active CPU/RAM and lacks built-in automated failover fencing [74])*. Abrupt host crashes still roll back to the last checkpoint interval and reset external guest-originated third-party TCP sockets |

> [!NOTE]
> Combining the **Layer 6 reconnecting session proxy** with **Layer 2/7 $(k, m)$ incremental checkpoints** yields **agent- and terminal-level continuity** across abrupt node loss without paying synchronous FT lockstep penalties: once lease-expiry fencing prevents split-brain writes from the failed node [49], the orchestrator respawns the session or child microVM on a surviving node *(analogous to process-like micro-rebooting in StarfishOS [15] or rebootless recovery in `mklinux` `DAXFS` [28])*, re-anchors the persistent SSH/agent stream transparently, and—for short uncheckpointed sessions—injects a recovery prompt with all committed Layer 2 files intact.

---

## 4. End-to-End Walkthrough: Interactive Session Running an Arbitrary Heavy Workload

Consider logging into a running session VM over SSH (via the Layer 6 reconnecting session proxy) and running arbitrary heavy builds or parallel commands without any workload hints:

```mermaid
sequenceDiagram
    autonumber
    participant User as User SSH Shell - Host A
    participant Proxy as Layer 6 Session Proxy and Scheduler
    participant Gate as Layer 4 Interceptor - Host A
    participant Sib as Snapshot-Cloned MicroVM - Host B
    participant Overlay as Layer 2 CoW Lease - Host B
    participant Store as Layer 2 and 7 Erasure-Coded Store

    User->>Proxy: SSH or agent session stream via Layer 6
    Proxy->>Gate: Forward interactive command inside Session VM
    User->>Gate: fork and execve depth-1 command
    Gate->>Gate: Check Host A PSI pressure, concurrency, and proc fds
    Gate->>Proxy: Request least-loaded compatible host
    Proxy-->>Gate: Assign Host B
    Gate->>User: Hold local stub PID for waitpid, PTY, signals
    Gate->>Sib: Spawn snapshot-cloned microVM with cwd, env, PTY
    Sib->>Overlay: Acquire exclusive write-delegation lease on NVMe upperdir
    Note over Sib,Overlay: Depth greater than 1 grandchildren run natively; fsync flushes to store
    Overlay-->>Store: Fetch cold reads into Host B NVMe cache
    Sib-->>Gate: Stream stdout, stderr, and terminal events
    Gate-->>Proxy: Relay terminal stream via persistent session proxy
    Proxy-->>User: Render live output with reconnect protection
    Sib->>Overlay: Process finishes, trigger net diff flush and lease release
    Overlay->>Store: Batch-flush net changes, drop deleted temp files
    Store-->>Sib: Flush acknowledged and write lease released
    Sib-->>Gate: Return exit status 0
    Gate-->>User: Stub PID exits 0 and outputs are visible on Host A
```

### Two Dynamic Execution Paths

1. **Scenario A — Concurrent (`2nd+`) depth-1 command, or Host A already pressured at launch (Layer 4 snapshot-cloned microVM):**
   - Depth-1 `execve()` interception (`seccomp_unotify(2)` [66]) triggered by concurrency (`2nd+` active command), Host A PSI pressure [57], or ISA/capability mismatch validates safe FDs/memory maps, reads the binary's ELF header [75], and dispatches the command to a **thin snapshot-cloned child microVM** on idle Host B while maintaining a stub PID and PTY bridge on Host A.
   - Host B acquires an exclusive **Adaptive Write-Delegation Lease** on its local NVMe CoW `upperdir` [48]. All depth `> 1` nested sub-processes (compilers, linkers, test runners, sub-scripts) execute locally inside Host B's child microVM at full native speed against Host B's NVMe cache and leased `upperdir` [47]. Any explicit `fsync()`/`fdatasync()` flushes synchronously to $(k, m)$ storage; multi-hour jobs stream isolated `upperdir` CoW snapshots plus throttled incremental KVM RAM checkpoints; contended paths recall automatically to write-through; and the child microVM itself remains independently KVM live-migratable across hosts.
   - On exit, Host B batch-flushes the net filesystem diff back to the Layer 2 shared store and releases its lease before the stub PID exits `0` on Host A, leaving every compiled artifact and output visible in the parent shell.
2. **Scenario B — First sequential command on idle Host A, spiking mid-command (Layer 3 rebalance):**
   - Because Host A is idle and sequential at `t = 0`, the command executes natively inside the session VM on Host A (`0 ms` dispatch overhead) under Host A's local write-delegation lease.
   - If another workload on Host A later triggers sustained PSI CPU/memory/I/O stall pressure [57], the Layer 3 rebalancer evacuates lighter neighbor VMs first—or live-migrates the active VM's memory (`pre-copy`/`post-copy`) and incremental thin disk delta [58] over the mesh to an idle host while preserving active mesh IPs (`<0.5 s` cutover [40]) and seamlessly re-anchoring the user's SSH stream through the Layer 6 proxy. If execution runs past the long-job threshold, throttled incremental $(k, m)$ RAM checkpoints activate automatically in the background.

### Generic Resolution of the Three Classic Failure Modes

| Classic Gotcha | Generic Root Cause | Architecture Resolution |
|---|---|---|
| **WAN metadata storms** | Tools creating/statting tens of thousands of tiny files stall on `21–341 ms` WAN RTTs [1], [2] *(pushing sync small-file creation to `~2 min` vs. `<10 s` local writeback [47])* | Exclusive local NVMe CoW write-delegation leases absorb all hot metadata ops and transient files in `upperdir` [48], honoring explicit `fsync()`/`fdatasync()` synchronously, snapshotting long jobs asynchronously, and recalling/downgrading only actively contended paths to write-through with lease-expiry fencing |
| **CPU architecture mismatch** | Offloading an `x86_64` binary onto an `arm64` host (or live-migrating VMs across ISAs) | Read ELF `e_machine` / GNU property notes at `execve()`—optionally via `binfmt_misc` with `F`/`O`/`C`/`T`/`L` or `CONFIG_BINFMT_MISC_BPF` `B`/`D` flags inspecting headers beyond `128 B` [75]—to route to matching ISAs by default; optionally overflow onto idle cross-ISA hosts via userspace binary translation *(comparable to `FEX-Emu` [76] or `Box64`, which achieves `<40%` average penalty and `3.3×` over QEMU-TCG on RISC-V [77], noting `50–70%` ARM bandwidth penalties from x86-TSO `DMB` barriers without `FEAT_LRCPC`/hardware TSO and `~1,060 ns` split-lock trap costs [76], [77]; live VM migration remains strictly same-ISA)* |
| **Split `localhost` ports** | Offloaded child binds `127.0.0.1:8080` on Host B while parent connects on Host A | Layer 5 monitors loopback binds via `NETLINK_SOCK_DIAG` [64] and transparently tunnels non-local `127.0.0.1` connections (plus `AF_UNIX` paths via `bpf_sock_addr_set_sun_path`) across sibling microVMs using `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` [65] |

---

## 5. Native OCI Workloads & Unified `/var/run/docker.sock` Facade

Standard OCI images (`image-spec` v1.1.1, `runtime-spec` v1.3.0 with VM sandbox extensions `config-vm.md`, and `distribution-spec` v1.1.1 [78]) serve as the **single unified execution substrate** for both top-level sessions and nested container/compose invocations.

### 5.1 OCI Images as Native Workloads (Primary Fit)

Rather than maintaining custom VM disk templates, the execution runtime treats **standard OCI container images directly as the root filesystem of Layer 3 thin CoW VMs and Layer 4 snapshot-cloned child microVMs** *(comparable to VM-backed OCI runtimes such as Kata Containers 4.0 [52] paired with live-migratable VMMs like Cloud Hypervisor [51] or QEMU [58], or declarative stateful orchestration such as `kubernetes-sigs/agent-sandbox` with `SandboxWarmPool` and `sandbox-router` [53])*:

- **Shared generic guest kernel + OCI rootfs:** Every node caches one minimal guest Linux kernel; an arbitrary OCI image is unpacked or block-mapped onto a thin CoW root disk and booted inside an isolated KVM microVM.
- **Native Layer 2 deduplication:** Because OCI images already consist of immutable, content-addressed `sha256` layers [78], they map directly onto the sharded Layer 2 store and per-host NVMe caches. Using **lazy/on-demand HTTP `Range` or chunk-group block fetching** *(comparable to seekable eStargz TOCs with 51-byte RFC 1952 footers and `.prefetch.landmark` [79], or EROFS-native Nydus v3 achieving `96%` deduplication across `120k+` images [`71.7 TiB -> ~3 TiB`], `0.59 s` `fanotify` cold starts, and `nydus uffd` + `virtio-pmem` cutting a 4.04 GB microVM cold start from `22.62 s` to `8.94 s` remote / `6.21 s` cached [80])* avoids downloading multi-gigabyte images over WAN before startup—while cross-VM shared read-only page templates *(comparable to `TrEnv-X` `mm-template` + `virtio-pmem` [54])* eliminate duplicate host/guest page caching.
- **Identical sibling microVMs for Layer 4:** When offloading a concurrent (`2nd+`) or pressured depth-1 child to Host B, Host B instantiates a snapshot-cloned child microVM from the **exact same immutable OCI digest** plus the session's Layer 2 writable layer.

**OCI-specific edge cases to handle:**
1. **Runtime rootfs mutations:** If a session runs package installs into `/usr` or `/etc` before spawning a depth-1 child on Host B, the container's writable rootfs upper layer (not only declared data volumes) must participate in Layer 2's Adaptive Write-Delegation Lease recall/flush contract so offloaded child microVMs on Host B immediately observe installed packages.
2. **Host-coupled flags:** Flags binding directly to physical host namespaces or hardware (`--net=host`, `--pid=host`, direct device passthrough) restrict mobility and require node pinning via Layer 6's capability lease model.
3. **Multi-arch manifests:** Standard OCI multi-arch Image Indexes [78] allow the scheduler to select the native image variant per host automatically at session launch.

### 5.2 Unified `/var/run/docker.sock` Facade (Zero Nested Daemon)

When an agent or developer explicitly invokes container engine commands (`docker run`, `docker build`, `docker compose up`, `ps`, `logs`, `exec`) *inside* a running session, the architecture **eliminates nested container daemons and redundant `/var/lib/docker` block stores inside session VMs**:

- **Direct native OCI microVM translation:** Every session exposes `/var/run/docker.sock` (and standard OCI control endpoints) as a **thin API facade directly onto the fabric's own native OCI microVM runtime**. Invoking `docker run` or `docker build` schedules standard Layer 3/4 OCI microVMs across the best-placed fleet hosts with **zero nested virtualization** (no container daemon running inside a guest kernel atop a host hypervisor), **zero duplicate image pulls** (reusing the fleet's Layer 2 content-addressed EROFS/OCI cache [78], [80]), and **zero `overlay2`-on-FUSE layering conflicts** [48].
- **Seamless multi-host scaling & session integration:**
  - `-v` / `--mount` workspace bind mounts attach directly through Layer 2 Adaptive Write-Delegation Leases (meaning containers spawned across separate physical nodes share one coherent POSIX filesystem with automatic contention recall).
  - `-p` published ports register into Layer 5's virtual loopback bridge (`127.0.0.1` / `::1` via `NETLINK_SOCK_DIAG` and `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` [64], [65]) so `curl localhost:PORT` inside the session VM reaches containers running on remote peers.
  - Multi-container compose stacks resolve service names over a per-session Layer 1 overlay DNS/network across hosts.
  - `--privileged`, `--net=host`, or `--device` flags map cleanly onto the Layer 6 capability/mobility model (pinning or attaching leases rather than silently failing).
- **Honest engineering trade-off:** Exposing `/var/run/docker.sock` as a facade onto the fabric's native OCI microVM runtime trades **ongoing HTTP/REST API parity maintenance** (supporting evolving container-CLI flags, `buildx` semantics, and compose network behaviors) in exchange for eliminating double storage provisioning, double host/guest page caching [54], and nested daemon sprawl.

---

## 6. Generic Host Capability Model (Architecture, Accelerators, Devices, Networks)

To avoid writing bespoke logic for every hardware type (GPUs, FPGAs, USB debuggers, hardware security modules, specialized CPU instruction sets, confidential enclaves, or private network routes), the architecture handles all specialized capabilities through **one generic model** mapped onto Linux's four resource interfaces: execution/ISA, `/dev/*` device nodes, storage tiers, and network reachability.

### 6.1 Extensible Node Capability Manifests
Each host advertises generic **traits** (boolean/enum predicates), **allocatable quotas** (exclusive locks or divisible slices), and a **mobility class** without requiring the scheduler to understand device semantics:
- **Traits:** e.g., `arch`, `cpu.isa`, `hw.enclave`, `dev.usb`, `net.zone`, `storage.tier`.
- **Mobility classification:**
  - **`remoteable`**: Can be accessed across the mesh without moving compute (preserving full VM live migration).
  - **`node-bound`**: Requires compute to reside physically on a host carrying that capability (temporarily pinning the workload while held).

### 6.2 Demand-Driven Acquisition (Zero Foreknowledge)
Sessions do not need to declare hardware requirements at startup; capabilities are acquired dynamically at the OS boundary where code actually attempts to use them:

1. **ELF inspection at `execve()`:** Layer 4 inspects binary ELF headers and GNU property notes automatically via `seccomp_unotify(2)` [66] or `binfmt_misc` / `CONFIG_BINFMT_MISC_BPF` [75] to match CPU architectures and ISA extensions, falling back to userspace binary translation *(comparable to `FEX-Emu` [76] or `Box64` [77])* on idle mismatched hosts if configured.
2. **Placeholder `/dev/*` trapping & generic transports:**
   - Session and child microVMs expose lightweight placeholder device nodes (or trap `openat()` via `seccomp_unotify(2)` with `SECCOMP_IOCTL_NOTIF_ADDFD` [66]) for capabilities available anywhere in the mesh so startup probing discovers them without foreknowledge.
   - For **`remoteable`** capabilities, opening the device attaches a generic mesh transport—such as Linux **USB-over-IP** (`v1.1.1` `stub` + `vhci-hcd` streaming pipelined `URB`s over TCP [81], covering arbitrary USB peripherals like microcontrollers, SDRs, or security keys), character/serial socket streams, or RPC API remoting *(comparable to GPU-remoting architectures such as `rCUDA`, which achieves `2.8%` average overhead vs. `1.7%` for local PCI passthrough over FDR InfiniBand and supports P2P RDMA live GPU-job migration `91×–128×` faster than 1GbE [82], noting WAN RTTs restrict remote API streaming to coarse-grained batched accelerator calls)*.
   - For **`node-bound`** capabilities (high-bandwidth PCIe/DMA transfers, large dedicated VRAM, direct FPGAs, hardware enclaves), opening the device pauses the request, triggers migration of the session (or dispatch of a snapshot-cloned depth-1 child microVM) to a host advertising the capability, attaches the real or VFIO-hotplugged mediated device *(comparable to Cloud Hypervisor VFIO GPU/device hotplug [51])*, and resumes execution.
3. **Policy-based mesh routing:** Network-specific capabilities (reaching an office subnet or egressing from a specific geographic IP) require no compute movement—Layer 1 simply policy-routes matching flows through the advertising peer.

### 6.3 Generic Lease & Release Lifecycle (Anti-Hoarding)
Every scarce or `node-bound` capability is tracked as an active **lease** bound to an open file descriptor, active process, or non-zero utilization:
- While a `node-bound` lease is active, generic live VM migration is suspended and exclusive hardware is locked.
- Once the descriptor closes or utilization remains idle past a cooldown window, the runtime revokes the lease, detaches the device (or tears down the proxy tunnel), and marks the VM mobile again so the Layer 3 rebalancer can evacuate it off scarce specialized hardware.

| Capability Class | Zero-Foreknowledge Detection | Mobility Preserved? | Generic Mechanism |
|---|---|---|---|
| **CPU ISA & extensions** | ELF header / GNU notes at `execve()` [75] | Yes (within matching ISA) | ISA-aware depth-1 routing + optional `binfmt_misc` translation [75], [76], [77] |
| **USB, serial & coarse-grained compute APIs** | Placeholder `/dev/*` trap [66] or API shim | **Yes** | Generic remote transport (`USB/IP` [81], socket stream, RPC remoting [82]) |
| **Network zones & egress IPs** | Destination CIDR / socket policy | **Yes** | Layer 1 policy-based mesh routing via capable peer |
| **High-bandwidth local PCIe / FPGA / huge RAM / enclave** | Device open trap [66] (or explicit tag) | **No while leased** | On-demand migrate/route + device attach [51] + idle lease eviction |

### 6.4 Multi-Device & Multi-GPU Pooling Across Separate Physical Hosts

The same capability model extends naturally when a single workload wants to combine **multiple accelerators or `remoteable` peripherals residing on separate physical machines** (for instance, pairing two GPUs—or two NPUs, FPGAs, or USB hardware peripherals—hosted on two distinct nodes):

1. **Single process enumerating multiple distinct remote devices (`device 0` + `device 1`):** Via `remoteable` virtual device stubs and compute-API remoting *(comparable to `rCUDA` [82])*, one unmodified Linux process inside a single session enumerates devices hosted on multiple peers simultaneously while keeping per-device weights, kernels, and buffers resident in each physical device's own local memory/VRAM.
   - *Viable over WAN* for coarse-grained multi-device patterns: **pipeline / layer parallelism** (partitioning model layers across `24 GB + 24 GB = 48 GB` aggregate VRAM where only one activation tensor crosses the mesh per pass) and **independent parallel batches** (rendering separate frames, transcoding independent streams, or evaluating distinct model shards from one orchestrator).
   - *Dramatically accelerated by direct-link underlays:* When the two device-hosting nodes share a `direct-thunderbolt`, `direct-usb`, or `direct-lan` path advertised by Layer 1 [103], API remoting and cross-device buffer staging gain orders-of-magnitude lower RTT and higher bandwidth than internet WAN paths.
   - *Unsuitable over WAN* for **fine-grained synchronous tensor parallelism / per-layer all-reduce** (where hundreds of sequential round-trips per forward/backward step stall on WAN RTT) or **hardware peer-to-peer DMA / NVLink** (cross-host transfers must stage through host DRAM and the encrypted mesh transport).
2. **Multi-process, multi-container, or multi-microVM coordination:** Concurrent depth-1 snapshot-cloned microVMs (Layer 4) or fleet-scheduled OCI containers (Section 5) each lease one physical device locally on a different host at full PCIe/VRAM speed and coordinate over Layer 1 and Layer 2.
3. **No transparent flat VRAM unification over WAN:** Merging two separate `24 GB` GPUs into a single hardware-transparent `48 GB` flat VRAM address space hits the exact same interconnect physics wall as CPU DSM (`~1–3 TB/s` local HBM/GDDR bandwidth vs. millisecond WAN links). Aggregate capacity across hosts is pooled cleanly by exposing them as distinct logical devices (`24 GB + 24 GB`) to multi-device-aware software.

---

## 7. Node Packaging & Deployment Modes

Because guest-side mechanisms (`seccomp_unotify(2)` interception [66], eBPF loopback redirection [65], and execution-local OverlayFS [48]) reside **inside the standardized guest Linux kernel**, host nodes only need to provide hardware virtualization (`/dev/kvm` when hosting live-migratable microVMs), mesh networking, and local disk space. All four packaging modes below speak the exact same mesh contract and can mix freely inside one fleet:

| Packaging Mode | Target Hosts | Performance & Isolation | Key Operational Trade-Off |
|---|---|---|---|
| **Host OS Daemon** | Existing Linux servers, desktops, VPSs | Native bare-metal KVM speed; strict host resource caps | Coexists with host OS packages; shares host lifecycle |
| **Privileged Container** | Existing Linux hosts with container runtimes | Near-native KVM speed; atomic image upgrades | Requires device/privilege mapping (`/dev/kvm`, `/dev/net/tun`, `/dev/fuse`) |
| **Appliance VM** | macOS, Windows, or legacy hypervisors | Identical Linux node behavior across non-Linux hosts | Requires nested virtualization to host Layer 3/4 KVM VMs (~5–15% overhead); otherwise degrades gracefully to storage shard, gateway, or OS/userspace-kernel worker *(comparable to gVisor/`Hypervisor.framework`/WSL 2 sandboxes [68])* |
| **Bootable Immutable OS Image** | Dedicated headless servers / mini-PCs | Minimal zero-shell attack surface, read-only cryptographically verified root, A/B or RAM-rootfs atomic updates | Dedicates the entire physical machine to the fabric *(comparable to shell-less API-driven immutable appliances such as Talos Linux [`<80 MB` signed SquashFS RAM rootfs, mutual-TLS gRPC API [83]] or IncusOS [authenticated REST API, UEFI Secure Boot, TPM 2.0 LUKS/ZFS, signed A/B partitions [84]])* |

By advertising node capabilities (`has_kvm`, `arch`, `disk_tier`, `allow_live_migration`), even constrained nodes—such as laptops without nested virtualization or storage-heavy NAS boxes—automatically participate as storage shards, checkpoint/overflow peers, auth gateways, or depth-1 non-KVM container workers without breaking the scheduler.

---

## 8. Explicit Non-Negotiable Physics & Design Boundaries

Regardless of implementation choices, four physical and architectural invariants define the hard boundaries of this model:

1. **Single-microVM CPU, hot-RAM, & flat-VRAM ceiling:** No single monolithic depth `> 1` process tree (or tightly coupled shared-memory process group inside one VM) can exceed the CPU cores and hot local DRAM of the **largest single physical machine** in the mesh, nor can separate remote accelerators merge into a single transparent flat VRAM space across hosts; speed-of-light WAN RTTs (`21–341 ms` [1], [2]), `24–34 µs` OS page-fault trap taxes [4], [5], and monolithic kernel lock/I/O contention (`20×` file I/O thrashing [13], `100–200×` barrier amplification [14], `2.4×` all-CXL OS slowdown [15]) prohibit WAN shared-memory kernels. Cross-machine scaling beyond one host requires depth-1 snapshot-cloned microVMs, the `/var/run/docker.sock` native OCI facade, multi-device enumeration (`device 0` + `device 1`), or application-level boundaries.
2. **Adaptive write-delegation lease & durability window:** Defaulting uncontended paths to an exclusive local NVMe CoW `upperdir` eliminates WAN metadata storms *(avoiding the ~`12×` small-file penalty of synchronous object commits [47])*. Explicit `fsync()`/`fdatasync()` calls are synchronously durable to $(k, m)$ storage, and active cross-host contention automatically triggers lease recall into shared write-through mode fenced by lease expiry [49]. However, un-`fsync`ed buffered writes remain local to the leaseholder between periodic isolated `upperdir` CoW crash-recovery snapshots and command exit flushes, creating an explicit durability window only if the lease-holding node suffers an abrupt hardware crash between checkpoints.
3. **Abrupt executing-node crash vs. planned migration:** Graceful node departures are invisible to running processes via live VM migration (incremental bitmap disk mirroring [58] + dual-chassis mesh IP cutover [40] + persistent Layer 6 stream proxy); sudden hardware/network crashes on an actively executing host are handled via **automatic recovery** (lease-expiry fencing [49], throttled $(k, m)$ incremental RAM checkpoints / Layer 2 durable floor, and transparent Layer 6 terminal/agent stream reconnection), not zero-pause WAN lockstep *(avoiding Remus's `31–103%` slowdown and `43–100 ms` output-commit latency [73], COLO's `2×` RAM/CPU tax [74], and QEMU post-copy's fatal source-crash window [58])*. Abrupt executing-host loss still rolls back active execution to the last checkpoint interval and resets external third-party TCP sockets originating directly from the crashed guest.
4. **Live migration, ISA, locality, & API facade boundaries:** Live-migrating an active KVM VM (session or snapshot-cloned child microVM) requires matching CPU architecture (base ISA compatibility across source and destination; cross-ISA execution is supported only at `execve()` process boundaries via `binfmt_misc` [75] userspace binary translation with TSO/split-lock caveats [76], [77]) and cannot proceed while a `node-bound` physical device lease remains attached. Direct Thunderbolt, USB, and LAN links surfaced by Layer 1's multi-path underlay [103] dramatically accelerate migrations, lease flushes, swap, and multi-device remoting between directly cabled peers, without altering WAN speed-of-light constraints across non-co-located hops. Meanwhile, exposing `/var/run/docker.sock` directly over the native OCI microVM runtime trades ongoing Container Engine HTTP API parity maintenance for zero nested daemons and zero duplicate `/var/lib/docker` storage layers.

---

## 9. Novelty Proof & Prior-Art Gap Analysis

### 9.1 Executive Verdict & Formal 8-Axis Requirement Vector ($R_1 \dots R_8$)

> [!IMPORTANT]
> **Verdict: Novel Architectural Synthesis — Currently Unsatisfied.** Across academic systems literature (through December 2026), granted and published patents, CNCF/open-source infrastructure projects, DePIN compute networks, virtualization orchestrators, and commercial/open-source AI agent sandbox platforms, **zero existing systems satisfy all eight architectural requirements ($R_1 \dots R_8$) simultaneously**, and **no off-the-shelf composition of existing tools delivers the architecture without building bespoke kernel-boundary and runtime glue layers**.

While virtually every individual primitive in this specification exists in isolation—encrypted P2P meshes, $(k, m)$ Reed-Solomon erasure coding, Linux `OverlayFS`, PSI, `seccomp_unotify`, eBPF socket hooks, KVM live migration, USB/IP, and Plan 9's `cpu` paradigm—existing systems partition cleanly into **incompatible failure zones**:

1. **Single-System-Image (SSI) kernels and distributed ("many-to-one") hypervisors** preserve unmodified POSIX/Linux shared memory ($R_1$) by running DSM or CXL cache-coherent fabrics, which physically collapse over WAN round-trip times ($R_2, R_6$) and suffer single-kernel failure-domain coupling ($R_7$).
2. **Cloud-native & virtualization orchestrators** preserve Linux/OCI compatibility ($R_1$) and VM mobility, yet either mandate sub-10 ms LAN consensus quorums ($R_2$), lack automated cross-site rebalancing, or move *only* whole VMs/Pods—failing completely on intra-session depth-1 snapshot-cloned child offloading with preserved `localhost`/PTY/PID semantics ($R_5$) and zero-foreknowledge hardware capability leasing ($R_3, R_8$).
3. **DePIN compute networks and AI agent sandboxes** scale horizontally across geo-distributed hosts ($R_2$), yet confine each live session to a single host's CPU and RAM ceiling without mid-flight cross-host live migration, depth-1 process offloading, or erasure-coded WAN state sharding ($R_5, R_7, R_8$).
4. **Distributed actor, pipeline, and Wasm runtimes** operate smoothly over WAN ($R_2, R_6$), yet require rewriting software into custom actor/task/Wasm abstractions, breaking unmodified Linux/OCI execution ($R_1$).

A candidate system satisfies this reference architecture if and only if it satisfies the conjunction $\bigwedge_{i=1}^{8} R_i$:

| Axis | Formal Requirement | Disqualifying Failure Mode |
|---|---|---|
| **$R_1$** | **Unmodified Linux ABI + Native OCI + Unified API Facade:** Executes unmodified Linux ELF binaries, interactive shells, multi-process toolchains, and standard OCI images natively—exposing `/var/run/docker.sock` directly onto the native OCI microVM runtime without nested daemons, recompilation, or non-Linux OS semantics. | Requires rewriting apps as Ray/Erlang actors, Wasm components, custom Popcorn-style compiler equivalence points, non-OCI VM templates, or redundant nested `/var/lib/docker` daemons. |
| **$R_2$** | **Decentralized / Non-Co-Located WAN Operation:** Operates across heterogeneous hosts separated by metro or internet WAN latencies (`20–100+ ms` RTT), NATs, and dynamic IPs—with **no** `<5 ms` LAN cluster quorum (Corosync/etcd/Paxos) and **no** rack-bound CXL 3.0 or RDMA requirement. | Requires InfiniBand/RoCE RDMA, CXL memory fabric, stretched L2 VLANs, or `<5–10 ms` consensus heartbeats. |
| **$R_3$** | **Zero Workload Foreknowledge:** Empty interactive or agent sessions start without declaring CPU, RAM, packages, repositories, network routes, or hardware needs upfront, adapting dynamically as demands emerge mid-session. | Requires static VM sizing, declarative Terraform/Pod resource manifests upfront, or pre-declaring GPU/USB/subnet needs before session launch. |
| **$R_4$** | **Minimal OS & Dependency Duplication:** Deduplicates base OS images, OCI layers, toolchains, and cloned repositories across sessions and hosts via content-addressed storage and lazy fetching—without per-project or per-language image pre-baking. | Forces full per-host disk copies, bespoke language-specific base images, or full multi-GB OCI downloads before startup. |
| **$R_5$** | **Unified Dual-Granularity Mobility (Live VMs + Snapshot-Cloned Depth-1 MicroVMs):** Combines (a) **mid-flight session VM live migration** (preserving live mesh IPs and reconnecting streams) AND (b) **transparent depth-1 child offloading into independently KVM live-migratable snapshot-cloned microVMs** (for `2nd+` concurrent or pressured children, zero CRIU) with preserved `waitpid()`/PID, PTY/`SIGWINCH`, and `127.0.0.1`/`AF_UNIX` semantics, plus overflow memory tiering. | Confines an active session to one machine, supports only cold/snapshot restore, relies on brittle userspace CRIU checkpointing (`io_uring`/FUSE limits), or offloads work without preserving local PID, PTY, and `localhost` semantics. |
| **$R_6$** | **Usably Performant Over WAN via Adaptive Write-Delegation Leases:** Keeps each kernel and hot DRAM local while shielding metadata-heavy workloads from WAN RTTs via local NVMe read caches and exclusive `upperdir` CoW write-delegation leases (batched exit flushes, synchronous `fsync()`/`fdatasync()`, automatic per-path contention recall + expiry fencing, and isolated crash snapshots). | Triggers DSM page-fault storms (`~50 faults/s` wall at `20 ms` RTT), sends synchronous per-`stat()`/`open()`/`unlink()` metadata RPCs over WAN, or silently discards `fsync()` durability. |
| **$R_7$** | **Host-Loss Resilience via $(k, m)$ EC Storage/RAM Checkpoints + Reconnecting Proxy:** Combines a $(k, m)$ erasure-coded storage floor (~`1.3×–1.5×` overhead, surviving $m$ simultaneous peer losses) with throttled background incremental $(k, m)$ KVM RAM checkpoints for long jobs and a persistent reconnecting Layer 6 session proxy—with no $2\times$ active shadow-VM tax and no worker-blocking central SPOF. | Uses `2×–3×` full mirroring only, relies on synchronous FT lockstep, ties execution to a single central server, drops live terminal sessions on recovery, or loses state on single-node crash. |
| **$R_8$** | **Generic, Capability-Agnostic Demand-Driven Acquisition & Anti-Hoarding Leases:** Discovers and acquires heterogeneous ISAs (ELF inspection + optional `binfmt_misc`), accelerators, USB/serial devices, and private network routes dynamically at OS boundary traps (`execve()`, `/dev/*` placeholders, CIDR routing) via a `remoteable` vs. `node-bound` model, releasing scarce hardware via idle lease eviction. | Requires hardcoded device plugins, pins sessions permanently to GPU/device nodes after use, or lacks zero-foreknowledge OS-boundary capability acquisition. |

### 9.2 Exhaustive Prior-Art Audit Across 8 Categories

#### Category 1: Distributed / Many-to-One Hypervisors
Distributed hypervisors aggregate CPUs and DRAM across multiple physical hosts underneath a single unmodified guest OS kernel using hypervisor-level DSM:
- **GiantVM** (Zhang et al., ACM VEE '20 [13]): Coordinates modified QEMU-KVM instances across nodes atop `Linux-DSM`, implementing IPI, interrupt, and I/O forwarding. *Gaps:* Fails $R_2$ and $R_6$ (4 KB page-granularity DSM causes a `20×` `Sysbench-File I/O` collapse even on fast LAN/RDMA [13]), fails $R_7$ (single guest kernel panics on any node loss), and lacks $R_4$, $R_5$ child offloading, and $R_8$.
- **PuzzleHype & FragVisor** (Chuang et al., Virginia Tech '22 / EuroSys '23 [17], [85]): Advances many-to-one virtualization via `DEX` DSM over `56 Gbps` InfiniBand RDMA, cross-node vCPU borrowing (`1.4×` speedup [17]), multiqueue VirtIO DSM-bypass, and distributed checkpoint/restart. *Gaps:* Bound to datacenter RDMA ($R_2, R_6$ fail), lacks OCI deduplication and adaptive CoW leases ($R_4, R_6$), lacks $(k, m)$ WAN storage ($R_7$), and uses vCPU DSM rather than depth-1 microVM offloading or capability leases ($R_5, R_8$).
- **ScaleMP vSMP Foundation & TidalScale HyperKernel** (Schmidl et al. [14], StorageNewsletter [19], Nassi [20], HPE [21], Patent `US12445532B2` [86]): Commercial software cache-coherent SMP/inverse hypervisors over InfiniBand/10GbE (acquired by SAP in June 2021 [19] and HPE in December 2022 [21]). *Gaps:* Strictly co-located datacenter interconnects ($R_2, R_6$ fail—`100–200×` OpenMP barrier amplification even over InfiniBand [14]), single failure domain ($R_7$ fail), and no OCI/process mobility ($R_4, R_5, R_8$).
- **vNUMA** (Chapman & Heiser, USENIX ATC '09 [18]) & **Span** (`US9798567B2` / USENIX ATC '17 [22]): vNUMA provides bare-metal Type-I DSM on LAN workstations; Span multiplexes one L2 VM across multiple co-located L1 hypervisors on a *single* physical machine. *Gaps:* Neither supports WAN RTTs ($R_2, R_6$), fault-tolerant sharding ($R_7$), OCI/child offloading ($R_4, R_5$), or capability leasing ($R_8$).

#### Category 2: Single System Image (SSI) & Disaggregated Operating Systems
- **Plan 9 (`cpu`, 9P, `factotum`) & Linux `u-root/cpu`** (Pike et al. [6], [61], [62], [63], Cox et al. [87], `u-root/cpu` [88]): Plan 9's `cpu(1)` exported caller namespaces, `/dev/cons`, `/net`, and `factotum(4)` over 9P to remote CPU servers. While inspiring Layers 4 and 6, Plan 9 lacks Linux/OCI ABI ($R_1$) and requires manual `cpu` invocation ($R_3, R_5$). Crucially, `u-root/cpu` [88] ports `cpu` to Linux over SSH/9P yet explicitly notes three blockers: 9P stalls on high delay-bandwidth WANs ($R_6$ fail—no local CoW `upperdir` lease), single-user trust scope against privileged hosts ($R_2, R_7$), and absence of live VM migration, automatic depth-1 interception, virtual loopback, or erasure-coded storage ($R_3, R_4, R_5, R_7, R_8$).
- **Legacy Linux Kernel SSI Systems (MOSIX / openMosix / Kerrighed / OpenSSI)** ([24], [25], [26], [27]): Patched Linux 2.4/2.6 kernels for process migration. IRISA `PI-1656` demonstrated MOSIX/OpenSSI deputy forwarding collapsed `inet` socket throughput (`<40 Mb/s` and `21 Mb/s` vs. `90 Mb/s` in Kerrighed [24], [25], [26]), Kerrighed thrashed on OpenMP over Ethernet (`19.78 s -> 42.71 s` [24]), MOSIX banned `MAP_SHARED` writable migration [26], and open-source efforts collapsed under kernel maintenance churn [25], [27]. None support modern OCI ($R_1$), WAN latency ($R_2, R_6$), or $(k, m)$ fault recovery ($R_7$).
- **Popcorn Linux, LegoOS, StarfishOS, Stramash-Linux, xDSM, & Multikernel Linux (`mklinux`)** ([4], [15], [16], [23], [28], [29]): Popcorn and Stramash require custom LLVM-compiled binaries ($R_1$ fail) and RDMA/CXL coherence ($R_2$ fail); LegoOS and StarfishOS replace the Linux/OCI runtime with splitkernels/microkernels over RDMA/CXL ($R_1, R_2$ fail); `xDSM` assumes sub-microsecond CXL memory pools ($R_2$ fail); and `mklinux` operates inside a single physical host/CXL rack ($R_2, R_4, R_5, R_7$ fail).

#### Category 3: Virtualization & Cloud-Native Orchestrators
- **Proxmox VE + ProxLB + Proxmox Datacenter Manager (PDM 1.x)** ([55], [56], [89]): PVE 9.1+ supports OCI alongside KVM, `ProxLB` rebalances intra-cluster, and PDM 1.0–1.2 enables cross-cluster live migration. *Gaps:* Intra-cluster PVE uses Corosync (`<5 ms` latency limit, failing $R_2$ over WAN [55]); cross-cluster PDM migration lacks automated PSI-driven `evacuate-smallest-first` rebalancing and native HA (`Enix` [89], $R_7$), forwards unrestricted target tokens [56], and has zero depth-1 microVM offloading ($R_5$), virtual loopback ($R_5$), adaptive CoW leases ($R_6$), or `/dev/*` capability trapping ($R_8$).
- **Incus Clustering + IncusOS** ([49], [84]): Supports live VM migration, Starlark placement, OCI app containers, and immutable `IncusOS`. *Gaps:* Raft/Cowsql clustering caps network latency at `<= 10 ms` ($R_2$ fail) and requires external BMC/PDU fencing for shared-storage healing [49], with zero depth-1 offloading, virtual loopback, WAN write-delegation leases, or `/dev/*` traps ($R_5, R_6, R_7, R_8$).
- **KubeVirt + Kube-OVN + Kubernetes Descheduler** ([40], [90]): Wraps VMs in Pods with `<0.5 s` dual-chassis IP migration [40]. *Gaps:* `etcd` Raft and RWX shared storage fail WAN jitter ($R_2$ fail), Descheduler lacks PSI `evacuate-smallest-first` ordering, and Kubernetes Device Plugins require upfront pod manifests ($R_3, R_8$ fail) with zero intra-session child offloading or loopback bridging ($R_5$).
- **HashiCorp Nomad** ([91]) & **VMware vSphere DRS / FT** ([92]): Nomad federates over WAN via Serf gossip but lacks live VM memory migration ($R_5$ fail), shared POSIX CoW leases ($R_4, R_6$), and zero-foreknowledge capability leases ($R_3, R_8$). vSphere DRS/FT mandates `<5 ms` stretched vSAN RTTs ($R_2$ fail) and imposes a `2×` active shadow-VM CPU/RAM tax ($R_7$ fail) without native OCI or child offloading ($R_4, R_5$).

#### Category 4: Decentralized Compute / DePIN Networks
- **Akash Network [30], Aleph Cloud [31], Flux [32], Bacalhau [33], Golem [34], & Fluence [35]**: Execute containers, microVMs, batch tasks, or Wasm modules across geo-distributed providers ($R_2$). *Gaps:* Akash, Aleph, and Flux pin instances to single-provider static leases/deployments without mid-flight cross-provider live VM migration, depth-1 child microVMs, virtual loopback, or adaptive $(k, m)$ CoW leases ($R_3, R_5, R_6, R_8$ fail); Bacalhau and Golem are non-interactive batch/script runners ($R_3, R_5$ fail); Fluence requires compiling to Marine Wasm ($R_1$ fail).

#### Category 5: AI Agent Sandbox & Dev-Workspace Platforms
- **E2B [93], Daytona v2 [94], Coder & DevPod [95], Fly.io Sprites [96], Modal/gVisor [97], Cloudflare & Vercel Sandboxes [98]**: Deliver fast microVM or gVisor snapshots for coding agents. *Gaps:* Centralized cloud or single-controller SPOFs ($R_2, R_7$ fail on decentralized peering and $(k, m)$ EC checkpoints); pin each live sandbox to one host's CPU/RAM ceiling without mid-flight cross-host live migration or depth-1 snapshot-cloned microVM offloading ($R_5$ fail); require declarative templates or non-OCI formats (Coder/DevPod $R_3$; Sprites CPU-only/non-OCI $R_1, R_8$); and lack generic `/dev/*` capability leasing ($R_8$).
- **`kubernetes-sigs/agent-sandbox` [53], TrEnv-X [54], TimeTravelContainer (TTC) [68], & MITOSIS [67]**: `agent-sandbox` scales warm Kubernetes Pods (`300/sec`) yet inherits single-cluster `etcd` latency ($R_2$) and lacks live migration/child offloading ($R_5, R_8$). `TrEnv-X` and `MITOSIS` depend on datacenter CXL/RDMA ($R_2, R_6$ fail). `TTC` enables single-host gVisor live-forking (`61.8×–84.1×` faster cloning [68]) rather than WAN-rebalanced full KVM/OCI execution with $(k, m)$ sharding ($R_1$ partial, $R_2, R_5, R_7$).

#### Category 6: Remote Execution, Checkpointing & Interception Tools
- **CRIU (`p.haul`, `CRIB`) [69], [70], [99]**, **`mirrord` & Telepresence [72], [100]**, **VS Code Remote [71]**, **Slurm/HTCondor/Sprite/BProc [101]**, & **`sccache`/Bazel RBE/Nix [102]**: CRIU freezes/restores processes yet breaks on `io_uring`, FUSE, and nested `systemd` UTS namespaces [69], [70] with zero storage/mesh/scheduling layers. `mirrord`, Telepresence, and VS Code tunnels bridge one local client into a remote cluster/host without VM mobility, adaptive CoW leases, or $(k, m)$ resilience. HTCondor Standard Universe prohibited `fork()`, `exec()`, threads, pipes, and `mmap()` (retired in 8.9/9.0 [101]). Build runners (`sccache`, Bazel, Nix) require static build graphs/derivations ($R_1, R_3, R_5$ fail).

#### Category 7: Distributed Storage & Disaggregated Memory Systems
- **JuiceFS [47], SeaweedFS [44], Ceph [46], CernVM-FS [43], Garage [45], & Hydra/Infiniswap/Fastswap [42], [59], [60]**: Storage-only or RDMA-memory-only substrates. JuiceFS's `--writeback` demonstrates local staging gains (`<10 s` vs. `~2 min` [47]) yet breaks cross-node consistency without per-path lease recall and honest `fsync()`; SeaweedFS provides $(k, m)$ erasure coding [44] without compute mobility; Ceph stalls across WAN links [46]; CernVM-FS is read-only [43]; Garage uses CRDT replication (2×–3× copies) and **explicitly omits erasure coding and POSIX** [45]; and Hydra introduces `(8, 2)` RS memory coding (`1.25×` overhead [42]) strictly over datacenter RDMA ($R_2$ fail).

#### Category 8: Distributed Application / Actor / Pipeline Runtimes
- **Ray [36], wasmCloud [37], Erlang/BEAM [38], & Exo/Petals [39]**: Scale reliably across WAN links ($R_2, R_6$), yet require applications to be rewritten using explicit actor, task-graph, Wasm-component, or neural-layer abstractions ($R_1$ fail)—cannot execute unmodified Linux interactive shells, browsers, or arbitrary OCI containers.

### 9.3 Prior-Art Coverage Matrix ($R_1 \dots R_8$)

**Legend:** `Yes` = natively satisfies axis; `Partial` = satisfies subset or requires manual/fragile configuration; `No` = structurally violates or lacks axis.

| Category & System | $R_1$ Linux/OCI + Facade | $R_2$ WAN / No-Quorum | $R_3$ Zero Foreknowledge | $R_4$ Min Duplication | $R_5$ Dual Mobility (VM + Child) | $R_6$ Adaptive WAN CoW Perf | $R_7$ $(k,m)$ EC + Proxy | $R_8$ Generic Cap Leases |
|---|---|---|---|---|---|---|---|---|
| **Target Reference Fabric** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** |
| **1. GiantVM / PuzzleHype / FragVisor** [13], [17], [85] | Partial (VM) | No (RDMA/LAN) | Partial | No | No (DSM vCPUs) | No (DSM collapse) | No / Partial | No |
| **1. ScaleMP / TidalScale** [14], [20] | Partial (VM) | No (IB/LAN) | Partial | No | No (DSM vCPUs) | No (LAN DSM) | No | No |
| **1. vNUMA / Span (`US9798567B2`)** [18], [22] | Partial (VM) | No (LAN / 1-host) | No | No | No | No | No | No |
| **2. Plan 9 `cpu` / `u-root/cpu`** [6], [88] | No / Partial | Yes | No (Manual `cpu`) | No | Partial (Manual) | No (9P WAN stall) | No | No |
| **2. MOSIX / Kerrighed / OpenSSI** [24], [25], [26] | Partial (Old kernel) | No (LAN/Deputies) | Partial | No | Partial (In-kernel) | No (Deputy lag) | No | No |
| **2. Popcorn / Stramash-Linux** [23], [29] | No (LLVM pass) | No (RDMA/CXL) | No | No | Partial (Threads) | No (Hardware CC) | No | No |
| **2. LegoOS / StarfishOS / xDSM / `mklinux`** [4], [15], [16], [28] | No / Partial | No (RDMA/CXL/1-host) | No | No | No | No (Rack fabric) | No | No |
| **3. Proxmox VE + ProxLB + PDM 1.x** [55], [56], [89] | Partial (Nested) | Partial (Corosync LAN) | Partial | Partial (ZFS/Ceph) | Partial (VM only) | Partial | Partial (No EC RAM/PDM HA) | No |
| **3. Incus + IncusOS** [49], [84] | Partial (Separate) | No (`<=10 ms` Raft) | Partial | Partial | Partial (VM only) | Partial | No | No |
| **3. KubeVirt + Kube-OVN + Descheduler** [40], [90] | Partial | No (etcd Raft) | No (Manifests) | Partial | Partial (VM only) | Partial | Partial (RWX Ceph) | No (Static plugins) |
| **3. HashiCorp Nomad** [91] | Partial | Partial (Fed Raft) | No (Job specs) | No | No (Cold restart) | Partial | No | Partial (Node attrs) |
| **3. VMware vSphere DRS / FT** [92] | Partial (No native OCI) | No (`<5 ms` vSAN) | Partial | No | Partial (VM only) | Partial | No (`2×` FT tax) | No |
| **4. Akash / Aleph Cloud / Flux** [30], [31], [32] | Partial | Yes | No (Static lease) | Partial | No (Single-host) | Yes (Single-host) | Partial (Re-deploy) | No (Static bid) |
| **4. Bacalhau / Golem / Fluence** [33], [34], [35] | Partial / No | Yes | No (Batch/Wasm) | Partial | No | Yes | No | No |
| **5. E2B / Daytona / Modal / Cloudflare / Vercel** [93], [94], [97], [98] | Partial | No (Central cloud) | Partial | Partial (Templates) | No (Host-bound) | Yes (Central DC) | No (Central SPOF) | No |
| **5. Coder / DevPod / Fly.io Sprites** [95], [96] | Partial (No OCI) | No (Central/Static) | No / Partial | Partial (CoW disk) | No (Host-bound) | Yes | Partial (Obj store) | No (CPU-only) |
| **5. `k8s-sigs/agent-sandbox`** [53] | Partial | No (etcd cluster) | No (CRD specs) | Partial | No (Single Pod) | Partial | Partial (PVC) | No |
| **5. TrEnv-X / MITOSIS** [54], [67] | Partial | No (CXL/RDMA) | Partial | Partial | Partial (Warm fork) | No (Rack RDMA) | No | No |
| **5. TimeTravelContainer (TTC)** [68] | Partial (gVisor) | No (Single host) | Partial | Partial (Local CoW) | No (Local fork) | Yes (Local) | No | Partial (Local GPU) |
| **6. CRIU / `mirrord` / Telepresence / VS Code** [69], [71], [72], [99], [100] | Partial | Partial | No | No | Partial (Fragile/1-hop) | No | No | No |
| **6. HTCondor / Slurm / Bazel / Nix / `sccache`** [101], [102] | No / Partial | Yes (Batch) | No (Batch/DAG) | Partial (CAS build) | No | Yes (Batch) | No | No (Static queues) |
| **7. JuiceFS / SeaweedFS / Ceph** [44], [46], [47] | Storage only | Partial (Ceph LAN) | N/A | Yes | No | Partial (Needs leases) | Yes (Seaweed/Ceph) | No |
| **7. Garage / CernVM-FS** [43], [45] | Storage only | Yes | N/A | Yes | No | Partial (RO / S3 only) | No (Replication / RO) | No |
| **7. Hydra / Infiniswap / Fastswap** [42], [59], [60] | Memory only | No (RDMA) | N/A | No | No | No (RDMA only) | Yes (Hydra EC) | No |
| **8. Ray / wasmCloud / BEAM / Exo / Petals** [36], [37], [38], [39] | No (App rewrite) | Yes | No | No | Partial (Actors) | Yes | Partial (Lineage) | No |

### 9.4 Visual Gap Map

The architectural landscape leaves an empty intersection at the center of four incompatible design islands:

```mermaid
flowchart LR
    subgraph DSM["Island 1: Distributed Hypervisors and CXL/SSI"]
        direction TB
        D1["GiantVM / PuzzleHype / TidalScale / StarfishOS / xDSM"]
        D2["Achieves Linux ABI via DSM or CXL"]
        D3["Fails R2 R6 R7: 50 faults/s WAN wall and crash coupling"]
    end

    subgraph CloudOrch["Island 2: Cloud and VM Orchestrators"]
        direction TB
        C1["Proxmox PDM / Incus / KubeVirt / vSphere DRS"]
        C2["Achieves OCI/VM and coarse VM migration"]
        C3["Fails R2 R5 R8: 5-10 ms LAN quorum, no child microVM offload, no /dev traps"]
    end

    subgraph AgentDePIN["Island 3: DePIN and AI Agent Sandboxes"]
        direction TB
        A1["Akash / Aleph-VM / E2B / Daytona / Fly Sprites / agent-sandbox"]
        A2["Achieves geo-distribution or fast snapshots"]
        A3["Fails R5 R7 R8: single-host CPU/RAM cap, no cross-host rebalancing"]
    end

    subgraph AppActor["Island 4: Actors, Storage, and Build Graphs"]
        direction TB
        P1["Ray / BEAM / wasmCloud / JuiceFS / Hydra / Bazel RBE"]
        P2["Achieves WAN scale or EC sharding"]
        P3["Fails R1 R3 R5: requires app rewrite or storage-only scope"]
    end

    Target["Target Fabric Sweet Spot: Native OCI + /var/run/docker.sock Facade + Quorum-Free WAN + Thin-CoW VM Migration + Snapshot-Cloned Child MicroVMs + Adaptive Write-Delegation Leases + Virtual Loopback + Throttled EC RAM Checkpoints + Session Proxy + Capability Leases"]

    DSM -. "Drop WAN-breaking DSM; keep local kernel" .-> Target
    CloudOrch -. "Drop LAN quorum; add snapshot-cloned child VMs and /dev leases" .-> Target
    AgentDePIN -. "Add cross-host VM migration, EC checkpoints, and stream proxy" .-> Target
    AppActor -. "Wrap adaptive leases, seccomp_unotify, and eBPF around unmodified Linux" .-> Target
```

### 9.5 Steelman Composition Test: "Can You Just Glue Existing Tools Together Today?"

A rigorous novelty evaluation must test the strongest possible counter-argument: *even if no single product satisfies $R_1 \dots R_8$, can an engineer simply compose existing open-source tools off the shelf to achieve the same result?* Below are the three strongest realistic compositions evaluated against the exact operational contracts of this unified fabric:

#### Stack A: Proxmox VE + PDM 1.x + ProxLB + JuiceFS/SeaweedFS + Tailscale/Nebula
- **What works out of the box:** Tailscale/Nebula establishes an encrypted WireGuard/Noise Layer-3 mesh across NATs ($R_2$ data plane [41]). SeaweedFS + JuiceFS provides $(k, m)$ erasure-coded object chunks with a POSIX FUSE mount and local read caching ($R_4, R_7$ storage [44], [47]). PVE 9.1+ runs KVM VMs and OCI workloads, `ProxLB` moves guests inside a cluster, and PDM 1.x triggers cross-cluster migrations [56], [89].
- **Where the glue breaks structurally:**
  1. **Corosync split-brain vs. cross-site automation:** `ProxLB` relies on a single PVE Corosync cluster, which fails above `5–10 ms` RTT [55]. Placing nodes in separate clusters for WAN stability leaves PDM 1.x **without automated PSI-driven cross-cluster DRS**—and without an **evacuate-smallest-first** policy that moves idle neighbor VMs off an overloaded host instead of migrating the heavy VM.
  2. **No Adaptive Write-Delegation Leases, `fsync()` guarantees, or `/var/run/docker.sock` native facade:** JuiceFS's `--writeback` breaks cross-node consistency without per-path contention recall and lease-expiry fencing, while synchronous commits stall small-file workloads (`~2 min` vs. `<10 s` [47]). Furthermore, running nested `dockerd` inside PVE guests requires duplicate `/var/lib/docker` block stores and double page caching (`overlay2` cannot stack on FUSE [48]) rather than exposing `/var/run/docker.sock` directly onto a fleet-wide OCI microVM runtime.
  3. **No Layer 4 snapshot-cloned child microVMs or Layer 5 loopback:** Stack A has zero mechanism to intercept concurrent (`2nd+`) or pressured depth-1 `execve()` calls, verify `/proc/<pid>/{fd,maps}` safety, hold a local stub PID with PTY signals, spawn an independently KVM live-migratable snapshot-cloned child microVM sharing the OCI digest, and tunnel `127.0.0.1`/`AF_UNIX` back.
  4. **No throttled EC incremental RAM checkpoints, reconnecting session proxy, or `/dev/*` capability leases:** Abrupt worker crashes drop active SSH/terminal sockets and lose un-backed guest RAM rather than re-anchoring through a Layer 6 proxy onto throttled $(k, m)$ incremental KVM checkpoints, and no component provides placeholder `/dev/*` traps with idle lease eviction.

#### Stack B: K3s + KubeVirt + Kata Containers + Kube-OVN + Kubernetes Descheduler + Ceph/Rook
- **What works out of the box:** Kata Containers / KubeVirt wraps OCI images inside KVM microVMs ($R_1$ [52], [90]), Kube-OVN preserves VM pod IPs across live migrations (`<0.5 s` cutover [40]), and Rook-Ceph provides erasure-coded pools ($R_7$ data [46]).
- **Where the glue breaks structurally:**
  1. **WAN `etcd` Raft & Ceph Monitor collapse ($R_2$ fail):** Neither Kubernetes' `etcd` Raft store nor Ceph's Paxos monitors/MDS survive multi-site internet WAN jitter and asymmetric partitions without splitting into isolated clusters (breaking cross-host live migration and unified scheduling) [46], [90].
  2. **VM-blind Descheduler, RWX lock-in, & no `/var/run/docker.sock` fleet facade ($R_5$ fail):** Kubernetes places Pods once at creation; Descheduler lacks VM PSI `evacuate-smallest-first` ordering, KubeVirt requires heavy RWX shared storage rather than lazy-pulled OCI layers + Adaptive Write-Delegation Leases, and Kubernetes provides no zero-nested-daemon `/var/run/docker.sock` facade scheduling fleet microVMs.
  3. **Zero intra-session child microVM offloading, virtual loopback, reconnecting session proxy, or dynamic `/dev/*` capability acquisition ($R_5, R_7, R_8$ fail):** Kubernetes Device Plugins require upfront `resources.limits` in Pod YAML (violating $R_3$ zero foreknowledge) and permanently pin Pods until termination.

#### Stack C: Nomad + `u-root/cpu` + `mirrord` + `usbip` + Garage/JuiceFS
- **What works out of the box:** Nomad federates across regions [91]; `u-root/cpu` borrows remote CPU via 9P/SSH [88]; `mirrord` intercepts sockets/env/files [72]; `usbip` forwards USB devices over IP [81]; JuiceFS shares files [47].
- **Where the glue breaks structurally:**
  1. **No live VM migration, session IP mobility, throttled EC RAM checkpoints, or reconnecting session proxy ($R_5, R_7$ fail):** Nomad cannot live-migrate a running VM with active mesh IPs, re-anchor terminal streams across crashes, or stream throttled incremental $(k, m)$ KVM RAM checkpoints (and Garage lacks erasure coding and POSIX altogether [45]).
  2. **Unintegrated `u-root/cpu` vs. WAN & CRIU-free mobility ($R_5, R_6$ fail):** `u-root/cpu` requires manual user invocation, lacks PSI/concurrency-triggered depth-1 `execve()` interception, has no `/proc/<pid>/{fd,maps}` safety gate, suffers 9P WAN latency amplification (no Adaptive Write-Delegation Leases with honest `fsync()` and contention recall), runs bare remote processes that cannot live-migrate across hosts without brittle CRIU [69], [70], and explicitly warns against untrusted hosts [88].
  3. **Mismatched interception & missing `/var/run/docker.sock` facade / capability control ($R_1, R_5, R_8$ fail):** `mirrord` targets a single Kubernetes Pod via `LD_PRELOAD` injection—it neither maintains a guest-kernel eBPF `127.0.0.1`/`AF_UNIX` table across dynamic snapshot-cloned child microVMs nor exposes a native OCI `/var/run/docker.sock` facade or `/dev/*` open-trap lease eviction.

#### Exact Missing Glue Components Not Available Off the Shelf

Across all three steelman compositions, **six specific integration layers do not exist off the shelf**:

1. **Adaptive Write-Delegation Lease Engine over $(k, m)$ Storage:** Combining default uncontended local NVMe CoW `upperdir` execution, honest synchronous `fsync()`/`fdatasync()` flushes to $(k, m)$ storage, automatic per-path contention lease recall to write-through with lease-expiry fencing, and isolated asynchronous `upperdir` CoW crash-recovery snapshots.
2. **Locality-Aware Quorum-Free WAN PSI Rebalancer (`evacuate-smallest-first`):** A NAT-traversing mesh controller without Corosync/etcd that pairs an embeddable direct-link underlay (`Thunderbolt`/`USB`/`LAN` ↔ `WAN` handoff and pairwise link-tier telemetry [103]) with Linux PSI (`some`/`full`) monitoring, evacuating lightweight neighbor VMs first before heavy-VM live migration and cushioning spikes via optional $(k, m)$ overflow swap.
3. **Depth-1 `execve()` Interceptor + Safety Gate + Snapshot-Cloned Child MicroVM Spawner:** A `seccomp_unotify` supervisor dispatching `2nd+` concurrent or pressured depth-1 commands (passing `/proc/<pid>/{fd,maps}` and ELF checks) into independently KVM live-migratable snapshot-cloned child microVMs (zero CRIU), preserving exact local stub PIDs, PTYs, and exit status synced to the Layer 2 lease flush barrier.
4. **Guest-Kernel-Resident Session Virtual Loopback + `AF_UNIX` Bridge:** Automated synchronization of `NETLINK_SOCK_DIAG` sockets and `AF_UNIX` paths across dynamic sibling microVMs via `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` (`bpf_sock_addr_set_sun_path`).
5. **Unified `/var/run/docker.sock` Native OCI MicroVM Facade:** Translating container-engine CLI/API calls directly into fleet-wide Layer 3/4 OCI microVMs (sharing Layer 2 adaptive leases, Layer 5 loopback ports, per-session overlay DNS, and Layer 6 capability leases) with zero nested daemons or `/var/lib/docker` duplication.
6. **Throttled Incremental $(k, m)$ RAM Checkpointing + Persistent Reconnecting Session Proxy + Generic `/dev/*` Lease Engine:** Pairing a bandwidth-capped incremental KVM dirty-page erasure-coded checkpoint stream and persistent terminal/agent reconnect proxy with OS-boundary placeholder `/dev/*` traps (`remoteable` vs. `node-bound` idle lease eviction).

### 9.6 Precise Novelty Claim (Known Primitives vs. Novel Architectural Synthesis)

Intellectual honesty requires clearly separating **well-known building blocks** from the **genuinely novel architectural synthesis**:

#### Well-Established Individual Primitives (Prior Art)
- **Encrypted P2P Layer-3 overlays & direct-link daemons:** WireGuard-based/Noise-based overlays [41] and standalone physical-link maintenance tools *(comparable to `Mearman/linkd` [103])*.
- **Erasure-coded chunk stores & remote memory:** Reed-Solomon $(k, m)$ object/volume/memory coding [42], [44], [46] and POSIX-over-object-store FUSE with local caches [47].
- **Kernel union mounts & lazy OCI pulling:** Linux `OverlayFS` (`lowerdir`/`upperdir`) [48], `eStargz` [79], and `Nydus` [80].
- **Hardware-virtualized microVMs & live migration:** KVM/QEMU [58], Firecracker [50], Cloud Hypervisor [51], Kata Containers 4.0 [52], and Kube-OVN IP preservation [40].
- **Linux syscall, socket, & device primitives:** Linux `seccomp_unotify(2)` [66], PSI [57], `NETLINK_SOCK_DIAG` [64], `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` [65], `binfmt_misc` (`FEX-Emu`/`Box64`) [75], [76], [77], `USB/IP` [81], and `rCUDA` [82].
- **Conceptual remote-execution model:** Plan 9's `cpu`/`factotum`/9P namespace inversion [6], [61], [62], [63] and `u-root/cpu` [88].

#### Genuinely Novel Architectural Synthesis
No prior academic publication, patent, or production/open-source system combines these primitives into the following **coherent, WAN-viable, zero-foreknowledge architecture**:

1. **Locality-Aware Dual-Granularity Mobility via Snapshot-Cloned MicroVMs (Zero DSM, Zero CRIU):** Rejecting both WAN-broken DSM hypervisors and rigid single-host sandboxes by embedding direct `Thunderbolt`/`USB`/`LAN` ↔ `WAN` underlay telemetry and handoff [103] beneath **coarse-grained thin-CoW OCI VM live migration** (prioritizing *evacuate-smallest-first* under quorum-free PSI monitoring, cushioned by $(k, m)$ overflow swap) paired with **concurrency- and load-triggered depth-1 `execve()` offloading into independently KVM live-migratable snapshot-cloned child microVMs**—avoiding both `0 ms` fast-path tax for sequential work and brittle CRIU process-checkpoint failures.
2. **Adaptive Write-Delegation Leases Making Plan 9 `cpu` WAN-Safe & Durable:** Replacing chatty per-syscall 9P/NFS WAN file RPCs and unsafe silent-writeback caches with an **exclusive local NVMe `upperdir` CoW write-delegation lease** over a $(k, m)$ store—honoring explicit `fsync()`/`fdatasync()` synchronously, triggering **per-path contention recall + lease-expiry fencing** only when cross-host sharing occurs, protecting multi-hour jobs with isolated `upperdir` snapshots, and enforcing an exit-synchronized net-diff flush barrier before the local stub PID exits.
3. **Zero-Nested-Daemon Native OCI Convergence (`/var/run/docker.sock` Facade + Virtual Loopback):** Eliminating nested container daemons and `/var/lib/docker` block duplication by exposing `/var/run/docker.sock` directly onto the fabric's native OCI microVM runtime—backed by `/proc/<pid>/{fd,maps}` + ELF safety gating, stub PID/PTY proxying, and a guest-kernel `NETLINK_SOCK_DIAG` + eBPF `127.0.0.1`/`AF_UNIX` bridge across sibling microVMs.
4. **Tiered WAN Crash Continuity Without Lockstep Tax:** Pairing an always-on $(k, m)$ durable storage floor with **bandwidth-throttled incremental $(k, m)$ KVM RAM checkpoints** for long-running jobs and a **persistent Layer 6 reconnecting session/terminal stream proxy**, delivering seamless terminal/agent continuity across both planned live migrations and abrupt worker crashes without `2×` active shadow-VM or output-commit buffering overhead.
5. **Unified Capability-Agnostic Demand Acquisition, Multi-Device Enumeration, & Anti-Hoarding Leases:** Avoiding both upfront resource manifests and device-specific scheduler hacks by placing generic `/dev/*` open traps and ELF/CIDR boundary hooks directly at the OS boundary, cleanly partitioning hardware into **`remoteable`** (mobility-preserving, including multi-device/multi-GPU enumeration across hosts) vs. **`node-bound`** (temporarily pinning) capabilities governed by open-FD/idle-timeout lease revocation.

---

## 10. Consolidated Verified References & Background Bibliography

1. Hatem Mahmoud, Faisal Nawab, Alexander Pucher, Divyakant Agrawal, & Amr El Abbadi. *Low-Latency Multi-Datacenter Databases using Replicated Commit*. *Proceedings of the VLDB Endowment (PVLDB)*, Vol. 6, No. 9, 2013, pp. 661–672. [PVLDB Vol. 6 PDF](http://www.vldb.org/pvldb/vol6/p661-mahmoud.pdf)
2. Weihai Shen, Yang Cui, Siddhartha Sen, Sebastian Angel, & Shuai Mu. *Mako: Speculative Distributed Transactions with Geo-Replication*. *19th USENIX Symposium on Operating Systems Design and Implementation (OSDI '25)*, July 2025, pp. 129–146. [OSDI '25 Paper PDF](https://www.usenix.org/system/files/osdi25-shen-weihai.pdf)
3. Hakbeom Jang, Inho Song, Hoshik Kim, Sam H. Noh, & Jongryool Kim. *A CXL Memory Rack for Multi-Turn LLM Serving* (`arXiv:2607.18141v3`, Aug 2026). [arXiv HTML (`2607.18141v3`)](https://arxiv.org/html/2607.18141v3)
4. Guowei Liu, Kang Chen, Laiping Zhao, Yiming Li, Hanwen Liu, Chen Peng, Yichi Chen, Sheng Chen, Zhiyuan Su, & Wenyu Qu. *Scaling Unmodified Multithreaded Applications with Elastic CXL-based Distributed Shared Memory (xDSM)* (`arXiv:2607.15569v1`, July 2026). [arXiv Abstract (`2607.15569`)](https://arxiv.org/abs/2607.15569) | [arXiv HTML (`2607.15569v1`)](https://arxiv.org/html/2607.15569v1)
5. Hasan Al Maruf & Mosharaf Chowdhury. *Effectively Prefetching Remote Memory with Leap*. *2020 USENIX Annual Technical Conference (USENIX ATC '20)*, pp. 843–857. [USENIX ATC '20 Page](https://www.usenix.org/conference/atc20/presentation/al-maruf)
6. Rob Pike, Dave Presotto, Sean Dorward, Bob Flandrena, Ken Thompson, Howard Trickey, & Phil Winterbottom. *Plan 9 from Bell Labs*. *Computing Systems*, Vol. 8, No. 3, Summer 1995, pp. 221–254. [USENIX Computing Systems PDF](https://www.usenix.org/publications/compsystems/1995/sum_pike.pdf)
7. Albert Cho & Alexandros Daglis. *StarNUMA: Mitigating NUMA Challenges with Memory Pooling*. *57th IEEE/ACM International Symposium on Microarchitecture (MICRO '24)*, 2024. [STARNUMA MICRO '24 PDF](https://faculty.cc.gatech.edu/~adaglis3/files/papers/starnuma_micro24.pdf)
8. Debendra Das Sharma & Ishwar Agarwal (Compute Express Link Consortium). *Compute Express Link 3.0* (White Paper, Dec 2023). [CXL 3.0 White Paper PDF](https://computeexpresslink.org/wp-content/uploads/2023/12/CXL_3.0_white-paper_FINAL.pdf)
9. Yan Sun, Zeduo Yu, Reese Kuper, Chihun Song, Jinghan Huang, Houxiang Ji, Siddharth Agarwal, Jiaqi Lou, Ipoom Jeong, Tianyin Xu, Nam Sung Kim, Yifan Yuan, Ren Wang, & Jung Ho Ahn. *Demystifying CXL Memory with Genuine CXL-Ready Systems and Devices*. *56th Annual IEEE/ACM International Symposium on Microarchitecture (MICRO '23)*, 2023. [arXiv Abstract (`2303.15375`)](https://arxiv.org/abs/2303.15375)
10. Anuj Kalia, Michael Kaminsky, & David G. Andersen. *Datacenter RPCs can be General and Fast (eRPC)*. *16th USENIX Symposium on Networked Systems Design and Implementation (NSDI '19)*, pp. 1–16. [USENIX NSDI '19 Page](https://www.usenix.org/conference/nsdi19/presentation/kalia)
11. Pete Keleher, Alan L. Cox, Sandhya Dwarkadas, & Willy Zwaenepoel. *TreadMarks: Distributed Shared Memory on Standard Workstations and Operating Systems*. *USENIX Winter 1994 Technical Conference*, Jan 1994. [USENIX Winter '94 Abstract](https://www.usenix.org/conference/usenix-winter-1994-technical-conference/tread-marks-distributed-shared-memory-standard)
12. Kai Li & Paul Hudak. *Memory Coherence in Shared Virtual Memory Systems (IVY)*. *ACM Transactions on Computer Systems (TOCS)*, Vol. 7, No. 4, Nov 1989, pp. 321–359. [ACM TOCS DOI (`10.1145/75104.75105`)](https://doi.org/10.1145/75104.75105)
13. Jin Zhang, Zhuocheng Ding, Yubin Chen, Xingguo Jia, Boshi Yu, Zhengwei Qi, & Haibing Guan. *GiantVM: A Type-II Hypervisor Implementing Many-to-one Virtualization*. *16th ACM SIGPLAN/SIGOPS International Conference on Virtual Execution Environments (VEE '20)*, Mar 2020, pp. 30–44. [ACM DOI (`10.1145/3381052.3381324`)](https://doi.org/10.1145/3381052.3381324) | [GiantVM Turing Slide Deck PDF](https://giantvm.github.io/slides/giantvm-turing.pdf)
14. Dirk Schmidl, Christian Terboven, Andreas Wolf, Dieter an Mey, & Christian Bischof. *How to scale Nested OpenMP Applications on the ScaleMP vSMP Architecture*. *IEEE International Conference on Cluster Computing (Cluster 2010)*, Sept 2010, pp. 29–37. [Cluster 2010 Slides PDF](https://pdfs.semanticscholar.org/5b3c/767168df783c7e64b67c42647a1d5505b7dc.pdf)
15. Fangnuo Wu, Jingsheng Yan, Mingkai Dong, Wenjun Cai, Jingwei Xu, Tong Xin, & Haibo Chen. *StarfishOS: Revisiting Single System Image on CXL with State-Partitioned Microkernel*. *32nd ACM SIGOPS Symposium on Operating Systems Principles (SOSP '26)*, Sept–Oct 2026. [SOSP '26 Paper PDF (IPADS)](https://ipads.sjtu.edu.cn/zh/publications/sosp26-wu.pdf) | [Official GitHub Repo](https://github.com/starfishos-org/starfishos)
16. Yizhou Shan, Yutong Huang, Yilun Chen, & Yiying Zhang. *LegoOS: A Disseminated, Distributed OS for Hardware Resource Disaggregation*. *13th USENIX Symposium on Operating Systems Design and Implementation (OSDI '18)*, Oct 2018, pp. 69–87. [USENIX OSDI '18 Page](https://www.usenix.org/conference/osdi18/presentation/shan) | [LegoOS GitHub](https://github.com/Wuklab/LegoOS)
17. Ho-Ren Chuang (Virginia Tech Systems Software Research Group). *On Optimizing and Leveraging Distributed Shared Memory for High Performance, Resource Aggregation, and Cache-coherent Heterogeneous-ISA Processors* (`PuzzleHype` / `PopHype` / `Xfetch` / `MWPF`, Doctoral Dissertation, June 2022). [Persistent Handle (`10919/110968`)](http://hdl.handle.net/10919/110968) | [Preliminary Proposal PDF](https://ssrg.ece.vt.edu/theses/prelim_proposal_ho-ren-chuang.pdf)
18. Matthew Chapman & Gernot Heiser. *vNUMA: A Virtual Shared-Memory Multiprocessor*. *2009 USENIX Annual Technical Conference (USENIX ATC '09)*, June 2009. [USENIX Full Paper PDF](https://www.usenix.org/event/usenix09/tech/full_papers/chapman/chapman.pdf)
19. Philippe Nicolas. *ScaleMP Sold to SAP Last June*. *StorageNewsletter*, Oct 5, 2021. [StorageNewsletter Report](https://www.storagenewsletter.com/2021/10/05/scalemp-sold-to-sap-last-june/)
20. Ike Nassi. *Advances in Virtualization In Support of In-Memory Big Data Applications (TidalScale)*. *High Performance Transaction Systems (HPTS '15)*, Sept 2015. [HPTS 2015 Presentation PDF](http://hpts.ws/papers/2015/tidalscale.pdf)
21. Antonio Neri (Hewlett Packard Enterprise). *Combining a Relevant Strategy with Strong Execution to Deliver a Record-Setting Q1 Performance* (confirming HPE Dec 2022 TidalScale acquisition, Mar 2, 2023). [HPE Newsroom Blog](https://www.hpe.com/us/en/newsroom/blog-post/2023/03/combining-a-relevant-strategy-with-strong-execution-to-deliver-a-record-setting-q1-performance.html)
22. Kartik Gopalan, Rohit Kugve, Hardik Bagdi, Yaohui Hu, Daniel Williams, & Nilton Bila. *Multi-Hypervisor Virtual Machines: Enabling an Ecosystem of Hypervisor-level Services (Span)*. *2017 USENIX Annual Technical Conference (USENIX ATC '17)*, July 2017, pp. 235–249 (also USPTO `US9798567B2`). [USENIX ATC '17 Page](https://www.usenix.org/conference/atc17/technical-sessions/presentation/gopalan) | [Google Patents (`US9798567B2`)](https://patents.google.com/patent/US9798567B2/en)
23. Antonio Barbalace, Marina Sadini, Saif Ansary, Christopher Jelesnianski, Akshay Ravichandran, Cagil Kendir, Alastair Murray, Binoy Ravindran, & Rob Lyerly. *Popcorn: Bridging the Programmability Gap in Heterogeneous-ISA Platforms* (`EuroSys '15`, Article 29) and *Breaking the Boundaries in Heterogeneous-ISA Datacenters* (`ASPLOS '17`). [ACM DOI (`10.1145/2741948.2741962`)](https://doi.org/10.1145/2741948.2741962) | [ASPLOS '17 PDF](https://www.ssrg.ece.vt.edu/papers/asplos2017_submission.pdf)
24. David Margery, Geoffroy Vallée, Renaud Lottiaux, Christine Morin, & Jean-Yves Berthou. *Kerrighed: A SSI Cluster OS Running OpenMP* (INRIA `RR-4947`, Oct 2003) and Renaud Lottiaux et al., *OpenMosix, OpenSSI and Kerrighed: a comparative study* (IRISA `PI-1656`, 2004). [HAL-INRIA PDF](https://inria.hal.science/inria-00071632v1/document) | [IRISA `PI-1656` PDF](ftp://ftp.irisa.fr/techreports/2004/PI-1656.pdf)
25. Richard Ferri & Brian J. Watson. *Introducing the OpenSSI Project*. *Sys Admin / Dr. Dobb's*, Vol. 12, Issue 13, Aug 2003. [Article Mirror](https://jacobfilipp.com/DrDobbs/articles/SA/v12/i13/a2.htm)
26. Amnon Barak, Oren La'adan, & Amnon Shiloh. *Scalable Cluster Computing with MOSIX for LINUX* (1999). [Columbia CS PDF](http://www.cs.columbia.edu/~orenl/papers/mosix4linux.pdf)
27. Moshe Bar. *openMosix Project Closure Notice* (March 1, 2008). [SourceForge Archive](https://openmosix.sourceforge.net/)
28. Cong Wang (Multikernel Technologies Inc.). *Multikernel Goes Open Source: Community-First Innovation* & *Performance, Measured (`mklinux`)* (2025–2026). [Multikernel Blog](https://multikernel.io/2025/09/18/multikernel-goes-open-source/) | [Multikernel Performance Page](https://multikernel.io/performance.html)
29. Tong Xing, Antonio Barbalace, Cong Xiong, Tianrui Wei, April Sanchez, Binoy Ravindran, & Jonathan Balkind. *Stramash: A Fused-Kernel Design Operating System for Cache-Coherent, Heterogeneous-ISA Platforms*. *30th ACM ASPLOS '25*, Vol. 2, Mar–Apr 2025, pp. 1172–1188. [Edinburgh Pure PDF](https://www.pure.ed.ac.uk/ws/portalfiles/portal/498937713/XingEtalASPLOS2025StramashAFused-KernelDesignOperatingSystem.pdf)
30. Akash Network. *Provider Service Architecture Overview*. [Akash Provider Overview](https://akash.network/docs/providers/architecture/overview/)
31. Aleph Cloud. *`aleph-vm` Decentralized MicroVM Execution & Infrastructure*. [`aleph-vm` GitHub](https://github.com/aleph-im/aleph-vm) | [Aleph Infrastructure](https://aleph.cloud/infrastructure/)
32. RunOnFlux. *FluxOS 8.24 Documentation* (2026). [FluxOS 8.24](https://runonflux.com/fluxos-8-24-a-front-door-for-new-apps/)
33. Bacalhau / Expanso. *Compute Over Data Architecture*. [Bacalhau Architecture](https://bacalhau.org/docs/overview/architecture/)
34. Golem Network. *`yagna` & `ya-runtime-vm`*. [`yagna` GitHub](https://github.com/golemfactory/yagna) | [`ya-runtime-vm` GitHub](https://github.com/golemfactory/ya-runtime-vm)
35. Fluence Network. *Understanding Fluence & `nox` Peer*. [Understanding Fluence](https://fluence.ai/blog/understanding-fluence-introduction-to-cloudless-concepts/) | [`nox` GitHub](https://github.com/fluencelabs/nox)
36. Ray Project. *Ray Core Concepts & Whitepaper* (`arXiv:1712.05889v2`). [Ray Key Concepts](https://docs.ray.io/en/latest/core/key-concepts.html) | [Ray Paper](https://arxiv.org/html/1712.05889v2)
37. wasmCloud. *Distributed WebAssembly Component Lattice*. [wasmCloud Lattice Docs](https://wasmcloud.com/docs/v1/concepts/lattice/)
38. Erlang / BEAM & Joe Armstrong. *Distributed Erlang* & *Making reliable distributed systems in the presence of software errors* (PhD Thesis, 2003). [Distributed Erlang Docs](https://www.erlang.org/doc/system/distributed.html) | [Armstrong Thesis PDF](https://scispace.com/pdf/making-reliable-distributed-systems-in-the-presence-of-1yg0hovh9t.pdf)
39. Exo & Petals. *Distributed Pipeline/Tensor-Parallel LLM Inference*. [Exo GitHub](https://github.com/exo-explore/exo) | [Petals (`arXiv:2209.01188`)](https://arxiv.org/abs/2209.01188)
40. Cloud Native Computing Foundation (CNCF). *KubeVirt Live Migration Mastery: Network Transparency with Kube-OVN* (March 20, 2025). [CNCF Blog](https://www.cncf.io/blog/2025/03/20/kubevirt-live-migration-mastery-network-transparency-with-kube-ovn/)
41. Tailscale & SlackHQ Nebula. *What is Tailscale* (Docs) and *Nebula: Scalable Overlay Networking Tool*. [Tailscale Docs](https://tailscale.com/docs/concepts/what-is-tailscale) | [Nebula GitHub](https://github.com/slackhq/nebula)
42. Youngmoon Lee, Hasan Al Maruf, Mosharaf Chowdhury, Asaf Cidon, & Kang G. Shin. *Hydra: Resilient and Highly Available Remote Memory*. *20th USENIX Conference on File and Storage Technologies (FAST '22)*, Feb 2022, pp. 181–198. [USENIX FAST '22 Page](https://www.usenix.org/conference/fast22/presentation/lee)
43. CernVM Team (CERN). *CernVM File System (CernVM-FS) Overview & FUSE Passthrough Documentation*. [CernVM-FS Overview](https://cvmfs.readthedocs.io/en/2.9/cpt-overview/) | [FUSE Passthrough Docs](https://cvmfs.readthedocs.io/en/latest/cpt-fuse-passthrough/)
44. SeaweedFS Project (Chris Lu & contributors). *SeaweedFS: Distributed Object Store, File System, and Data Lake Storage Engine* (2026). [SeaweedFS Repository & Benchmarks](https://github.com/seaweedfs/seaweedfs/blob/master/README.md)
45. Deuxfleurs Association. *Garage Design Goals, Internals, and Read-After-Write Consistency* (2023–present). [Garage Design Goals](https://garagehq.deuxfleurs.fr/documentation/design/goals/)
46. Ceph Foundation / Ceph Contributors. *Ceph Storage Cluster Architecture, CephFS, RBD, and Erasure Code Documentation*. [Ceph Cluster Architecture Docs](https://docs.ceph.com/en/latest/architecture/storage-cluster/) | [Ceph Erasure Code Docs](https://docs.ceph.com/en/latest/rados/operations/erasure-code/)
47. Juicedata, Inc. (Jerry Cai et al.). *JuiceFS Architecture, Client Cache, and Writeback Acceleration Documentation* (2025–2026). [JuiceFS Architecture](https://juicefs.com/docs/community/architecture/) | [JuiceFS Writeback Analysis](https://juicefs.com/en/blog/solutions/juicefs-write-acceleration)
48. Neil Brown & The Linux Kernel Development Community. *Overlay Filesystem (`Documentation/filesystems/overlayfs.rst`)*. [Kernel `overlayfs.rst`](https://www.kernel.org/doc//Documentation/filesystems/overlayfs.rst)
49. Linux Containers / Incus Project. *Incus 6.7 Release Announcement (Automatic Cluster Re-balancing) & Cluster Management Documentation* (2024–2026). [Incus 6.7 Release](https://linuxcontainers.org/incus/news/2024_11_15_19_49.html) | [Incus Cluster Management Docs](https://linuxcontainers.org/incus/docs/main/howto/cluster_manage/)
50. Alexandru Agache, Marc Brooker, Andreea Florescu, Alexandra Iordache, Anthony Liguori, Rolf Neugebauer, Phil Piwonka, & Diana-Maria Popa. *Firecracker: Lightweight Virtualization for Serverless Applications*. *17th USENIX Symposium on Networked Systems Design and Implementation (NSDI '20)*, Feb 2020, pp. 419–434. [USENIX NSDI '20 Page](https://www.usenix.org/conference/nsdi20/presentation/agache)
51. Cloud Hypervisor / Linux Foundation (`rust-vmm`). *Cloud Hypervisor: Open-Source Rust VMM for Modern Cloud Workloads* (v55.0, 2026). [Cloud Hypervisor Repository](https://github.com/cloud-hypervisor/cloud-hypervisor)
52. Kata Containers / OpenInfra Foundation. *Kata Containers Architecture 4.0 & Virtualization Design Documentation* (2025–2026). [Kata Architecture 4.0](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture_4.0/architecture.md)
53. Kubernetes SIG Apps (Janet Kuo & Justin Santa Barbara). *Agent Sandbox (`kubernetes-sigs/agent-sandbox`)* (2025–2026). [Agent Sandbox Repository](https://github.com/kubernetes-sigs/agent-sandbox) | [Kubernetes Blog (March 2026)](https://kubernetes.io/blog/2026/03/20/running-agents-on-kubernetes-with-agent-sandbox/)
54. Jialiang Huang, Teng Ma, Zheng Liu, Sixing Lin, Kang Chen, Jinlei Jiang, Xia Liao, Yingdi Shan, Yongwei Wu, Ning Zhang, Mengting Lu, Tao Ma, Haifeng Gong, & Mingxing Zhang. *TrEnv-X: Transparently Share Serverless Execution Environments Across Different Functions and Nodes* (`arXiv:2509.09525v2`, Mar 2026; accepted at *ACM TOCS*). [arXiv Abstract (`2509.09525`)](https://arxiv.org/abs/2509.09525) | [HTML Paper (`2509.09525v2`)](https://arxiv.org/html/2509.09525v2)
55. Proxmox Server Solutions GmbH. *Proxmox VE Cluster Manager (`pvecm`) Documentation* (Proxmox VE 9.3.1, Nov 2026). [Proxmox VE `pvecm` Docs](https://pve.proxmox.com/pve-docs/chapter-pvecm.html)
56. Proxmox Server Solutions GmbH. *Proxmox Datacenter Manager (PDM 1.0–1.2.1) Documentation & Releases* (2025–2026). [PDM Introduction Docs](https://pdm.proxmox.com/docs/introduction.html) | [PDM 1.2 Release](https://www.proxmox.com/en/about/company-details/press-releases/proxmox-datacenter-manager-1-2)
57. Johannes Weiner & The Linux Kernel Development Community. *PSI - Pressure Stall Information (`Documentation/accounting/psi.rst`)*. [Kernel PSI Documentation](https://docs.kernel.org/accounting/psi.html)
58. QEMU Project Developers. *QEMU Migration Framework, Postcopy Migration, and Live Block Operations Documentation*. [QEMU Main Migration](https://www.qemu.org/docs/master/devel/migration/main.html) | [QEMU Postcopy](https://www.qemu.org/docs/master/devel/migration/postcopy.html) | [QEMU Live Block Operations](https://qemu-project.gitlab.io/qemu/interop/live-block-operations.html)
59. Juncheng Gu, Youngmoon Lee, Yiwen Zhang, Mosharaf Chowdhury, & Kang G. Shin. *Efficient Memory Disaggregation with INFINISWAP*. *14th USENIX NSDI '17*, Mar 2017, pp. 649–667. [USENIX NSDI '17 Page](https://www.usenix.org/conference/nsdi17/technical-sessions/presentation/gu)
60. Emmanuel Amaro, Christopher Branner-Augmon, Zhihong Luo, Amy Ousterhout, Marcos K. Aguilera, Aurojit Panda, Sylvia Ratnasamy, & Scott Shenker. *Can Far Memory Improve Job Throughput? (Fastswap)*. *15th EuroSys '20*, Apr 2020. [EuroSys '20 Paper PDF](https://amyousterhout.com/papers/cfm_eurosys20.pdf)
61. AT&T Bell Laboratories / Plan 9 Foundation. *Plan 9 Programmer's Manual — `cpu(1)` (cpu – connection to CPU server)*. [`cpu(1)` Manpage](https://9p.io/magic/man2html/1/cpu)
62. AT&T Bell Laboratories / Plan 9 Foundation. *Plan 9 Programmer's Manual — `factotum(4)` (factotum, fgui – authentication agent)*. [`factotum(4)` Manpage](https://9p.io/magic/man2html/4/factotum)
63. AT&T Bell Laboratories / Plan 9 Foundation. *Plan 9 Programmer's Manual — `intro(5)` (introduction to the Plan 9 File Protocol, 9P)*. [`9P intro(5)` Manpage](https://9p.io/magic/man2html/5/intro)
64. Linux man-pages & Kernel Development Community. *`sock_diag(7)` — obtaining information about sockets (`NETLINK_SOCK_DIAG`)*. [`sock_diag(7)` Manpage](https://man7.org/linux/man-pages/man7/sock_diag.7.html)
65. eBPF Docs Contributors & Linux Kernel Community. *Program Type `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`*. [eBPF Docs: `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/)
66. Linux man-pages & Kernel Development Community. *`seccomp_unotify(2)` — Seccomp user-space notification mechanism*. [`seccomp_unotify(2)` Manpage](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
67. Xingda Wei, Fangming Lu, Tianxia Wang, Jinyu Gu, Yuhan Yang, Rong Chen, & Haibo Chen. *No Provisioned Concurrency: Fast RDMA-codesigned Remote Fork for Serverless Computing (MITOSIS)*. *17th USENIX OSDI '23*, July 2023, pp. 497–517. [USENIX OSDI '23 Page](https://www.usenix.org/conference/osdi23/presentation/wei-rdma)
68. Zizheng Guo, Yanqing Zhang, Nathaniel Pinckney, Cunxi Yu, & Brucek Khailany. *TimeTravelContainer: A Live Forking Sandbox for Stateful Agent Exploration* (`arXiv:2611.32255v1`, Nov 2026). [arXiv HTML (`2611.32255v1`)](https://arxiv.org/html/2611.32255v1) | [GitHub Repo](https://github.com/NVlabs/TimeTravelContainer)
69. CRIU Project. *CRIU Documentation: What Cannot Be Checkpointed & TCP Connection C/R*. [CRIU Limitations Overview](https://criu.org/What_cannot_be_checkpointed) | [CRIU TCP Connection Docs](https://criu.org/TCP_connection)
70. CRIU GitHub Issue Tracker (`#2131` & `#1430`). *`io_uring` checkpoint failure & `systemd` nested UTS namespace failure*. [CRIU Issue `#2131`](https://github.com/checkpoint-restore/criu/issues/2131) | [CRIU Issue `#1430`](https://github.com/checkpoint-restore/criu/issues/1430)
71. Microsoft (Visual Studio Code). *Remote Development using SSH & Dev Tunnels Documentation* (updated Dec 2026). [VS Code Remote - SSH](https://code.visualstudio.com/docs/remote/ssh) | [VS Code Remote Tunnels](https://code.visualstudio.com/docs/remote/tunnels)
72. MetalBear. *mirrord Architecture & Port Forwarding Documentation* (updated Dec 2026). [`mirrord` Architecture](https://metalbear.com/mirrord/docs/reference/architecture)
73. Brendan Cully, Geoffrey Lefebvre, Dutch Meyer, Mike Feeley, Norm Hutchinson, & Andrew Warfield. *Remus: High Availability via Asynchronous Virtual Machine Replication*. *5th USENIX NSDI '08*, Apr 2008, pp. 161–174. [USENIX NSDI '08 Page](https://www.usenix.org/conference/nsdi-08/remus-high-availability-asynchronous-virtual-machine-replication)
74. YaoZu Dong, Wei Ye, YunHong Jiang, Ian Pratt, ShiQing Ma, Jian Li, & HaiBing Guan. *COLO: COarse-grained LOck-stepping Virtual Machines for Non-stop Service*. *4th ACM SoCC '13*, Oct 2013, pp. 1–16; and *Upstream QEMU COLO System Documentation*. [COLO Publication Record](https://www.researchgate.net/publication/259016214_COLO_COarse-grained_LOck-stepping_Virtual_Machines_for_Non-stop_Service) | [QEMU COLO Docs](https://www.qemu.org/docs/master/system/qemu-colo.html)
75. Richard Günther & The Linux Kernel Development Community. *Kernel Support for miscellaneous Binary Formats (`Documentation/admin-guide/binfmt-misc.rst` / `CONFIG_BINFMT_MISC_BPF`)*. [Kernel `binfmt-misc.rst`](https://www.kernel.org/doc/Documentation/admin-guide/binfmt-misc.rst)
76. FEX-Emu Team. *FEX-Emu: Emulate x86 Programs on ARM64* & *The Scourge of x86 Emulation*. [FEX GitHub](https://github.com/FEX-Emu/FEX) | [FEX x86-TSO Deep Dive](https://fex-emu.com/Scourge-of-emulation/)
77. Sébastien Chevalier (`ptitSeb`), Xiongchuan Tan, Yang Liu, Yangyu Chen, Xiaoyi Liu, & Haohuan Fu. *Box64: Linux Userspace x86_64 Emulator* & *Practical and Efficient x86-64 Emulation on RISC-V* (*21st EuroSys '26*, Apr 2026). [Box64 GitHub](https://github.com/ptitSeb/box64) | [Box64 EuroSys '26 Abstract](https://www.thuhpgc.net/publication/tan-2026/)
78. Open Container Initiative (Linux Foundation). *OCI Image Specification (v1.1.1), Runtime Specification (v1.3.0), and Distribution Specification (v1.1.1)* (2025–2026). [OCI Image Spec](https://specs.opencontainers.org/image-spec/) | [OCI Runtime Spec](https://github.com/opencontainers/runtime-spec) | [OCI Distribution Spec](https://github.com/opencontainers/distribution-spec)
79. containerd (`stargz-snapshotter`). *eStargz: Standard-Compatible Extension to OCI/Docker Image Layer Format*. [eStargz Format Spec](https://github.com/containerd/stargz-snapshotter/blob/main/docs/estargz.md)
80. Dragonfly OSS / CNCF. *Nydus: Dragonfly Container Image Service (Nydus v3 / RAFS)* (2026). [Nydus Repository](https://github.com/dragonflyoss/nydus/blob/main/README.md)
81. The Linux Kernel Development Community. *USB/IP protocol (`Documentation/usb/usbip_protocol.rst`, v1.1.1)*. [Kernel USB/IP Docs](https://docs.kernel.org/usb/usbip_protocol.html)
82. José Duato, Antonio J. Peña, Federico Silla, Rafael Mayo, Enrique S. Quintana-Ortí, & Javier Prades. *Flexible Access to CUDA Accelerators from Xen Virtual Machines in InfiniBand Clusters using rCUDA* (*ACM PPoPP '16*) and *GPU-Job Migration: the rCUDA Case* (*IEEE TPDS*, 2019). [PPoPP '16 Preprint PDF](https://riunet.upv.es/bitstreams/18c77fae-a2e4-4224-8f0c-bb2ee2a72640/download) | [IEEE TPDS '19 Migration PDF](https://riunet.upv.es/bitstreams/3fecd1f2-d0c4-4182-829d-91bfdb40cc4b/download)
83. Sidero Labs. *Talos Linux v1.14 Architecture & Philosophy Documentation* (2026). [Talos v1.14 Architecture](https://docs.siderolabs.com/talos/v1.14/learn-more/architecture)
84. Linux Containers / IncusOS Contributors. *IncusOS Documentation* (Dec 2026). [IncusOS Docs](https://linuxcontainers.org/incus-os/docs/main/)
85. Ho-Ren Chuang, Karim Manaouil, Tong Xing, Antonio Barbalace, Pierre Olivier, Balvansh Heerekar, & Binoy Ravindran. *Aggregate VM: Why Reduce or Evict VM's Resources When You Can Borrow Them From Other Nodes? (FragVisor)*. *ACM EuroSys '23*, May 2023. [FragVisor EuroSys '23 PDF](https://www.ssrg.ece.vt.edu/papers/eurosys23.pdf)
86. TidalScale, Inc. *Network attached memory using selective resource migration* (USPTO `US12445532B2`). [Google Patents (`US12445532B2`)](https://patents.google.com/patent/US12445532B2/en)
87. Russ Cox, Eric Grosse, Rob Pike, Dave Presotto, & Sean Quinlan. *Security in Plan 9*. *11th USENIX Security Symposium*, 2002. [USENIX Security '02](https://www.usenix.org/conference/11th-usenix-security-symposium/security-plan-9)
88. Ron Minnich et al. *`github.com/u-root/cpu/cmds/cpu` Documentation*. [Go Packages (`u-root/cpu`)](https://pkg.go.dev/github.com/u-root/cpu/cmds/cpu)
89. `ProxLB` & Enix. *ProxLB Rebalancing Daemon* and *Proxmox Datacenter Manager Technical Review* (Mar 2026). [ProxLB GitHub](https://github.com/gyptazy/ProxLB) | [Enix PDM Technical Review](https://enix.io/en/blog/proxmox-datacenter-manager/)
90. KubeVirt, Kube-OVN, & Kubernetes Descheduler Projects. *Kubernetes VM Virtualization & Migration Stack*. [KubeVirt GitHub](https://github.com/kubevirt/kubevirt) | [Kube-OVN GitHub](https://github.com/kubeovn/kube-ovn) | [Descheduler GitHub](https://github.com/kubernetes-sigs/descheduler)
91. HashiCorp. *Nomad: Multi-Region Workload Orchestrator*. [Nomad GitHub](https://github.com/hashicorp/nomad) | [Nomad Product Page](https://www.hashicorp.com/en/products/nomad)
92. Broadcom VMware. *vSphere 9.0 Fault Tolerance* & *VCF Stretched Cluster Requirements*. [vSphere 9.0 FT Docs](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/9-0/vsphere-availability/providing-fault-tolerance-for-virtual-machines/how-fault-tolerance-works.html) | [VCF Stretched Cluster Requirements](https://techdocs.broadcom.com/fr/fr/vmware-cis/vcf/vcf-5-2-and-earlier/5-2/stretch-clusters-requirement-0.html)
93. E2B. *E2B Sandboxes & Persistence Documentation*. [E2B GitHub](https://github.com/e2b-dev/e2b) | [E2B Persistence Docs](https://docs.e2b.dev/sandbox/persistence)
94. Daytona. *Daytona v2 Architecture & Sandboxes*. [Daytona Architecture](https://www.daytona.io/docs/en/architecture/) | [Daytona Sandboxes](https://www.daytona.io/docs/en/sandboxes/)
95. Coder & DevPod. *Declarative Developer Workspaces*. [Coder GitHub](https://github.com/coder/coder) | [DevPod GitHub](https://github.com/loft-sh/devpod)
96. Fly.io & Northflank. *Sprites Checkpoint & Restore* & *E2B vs Modal vs Fly.io Sprites* (Feb 2026). [Fly.io Sprites](https://fly.io/sprites/checkpoint-restore/) | [Northflank Comparison](https://northflank.com/blog/e2b-vs-modal-vs-fly-io-sprites)
97. Modal & gVisor. *Modal Memory Snapshots* & *gVisor Checkpoint/Restore* (Nov 2026). [Modal Memory Snapshots](https://modal.com/blog/mem-snapshots) | [gVisor Checkpoint/Restore Blog](https://gvisor.dev/blog/2026/11/12/checkpoint-restore/)
98. Cloudflare & Vercel. *Cloudflare Sandboxes* & *Vercel Sandbox Comparison* (2026). [Cloudflare Sandboxes](https://developers.cloudflare.com/sandbox/) | [Vercel Sandbox Comparison](https://vercel.com/kb/guide/vercel-sandbox-vs-cloudflare-sandbox)
99. P.Haul & LWN. *Process Hauler (`p.haul`)* & *CRIB: checkpoint/restore in BPF* (2024). [P.Haul GitHub](https://github.com/checkpoint-restore/p.haul) | [LWN CRIB Article](https://lwn.net/Articles/984313/)
100. CNCF Telepresence. *Local Kubernetes Development Proxy*. [Telepresence](https://telepresence.io/) | [Telepresence Replace Mode 2026](https://support.tools/telepresence-kubernetes-local-development/)
101. Slurm, HTCondor, Sprite OS, & BProc. *Batch Schedulers and Legacy Remote-Syscall Process Systems*. [Slurm Overview](https://slurm.schedmd.com/overview.html) | [HTCondor Standard Universe](https://htcondor.readthedocs.io/en/v8_8/users-manual/running-a-job-steps.html) | [HTCondor 8.9 Removal](https://htcondor.readthedocs.io/en/v9_0/version-history/development-release-series-89.html) | [Sprite OS (NASA NTRS)](https://ntrs.nasa.gov/citations/19920010594) | [BProc (UPenn PDF)](https://repository.upenn.edu/bitstreams/aa8b71b2-6ab8-4a98-a392-eaeec7d67ce8/download)
102. `sccache`, Bazel, & Nix. *Content-Addressed Remote Build & Compilation Systems*. [`sccache` GitHub](https://github.com/mozilla/sccache) | [Bazel RBE Docs](https://bazel.build/remote/rbe) | [Nix Distributed Builds](https://nix.dev/tutorials/nixos/distributed-builds-setup.html)
103. Mearman. *`linkd`: Daemon that configures, troubleshoots and maintains direct Thunderbolt, USB and LAN links between machines* (Rust GitHub Repository; repository metadata inspected via GitHub REST API). [Mearman/linkd on GitHub](https://github.com/Mearman/linkd)
