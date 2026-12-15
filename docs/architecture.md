# Implementation-Agnostic Reference Architecture: Decentralized Linux & OCI Execution Fabric

## 1. Executive Summary & Problem Statement

Running many concurrent, autonomous AI agent sessions—or arbitrary interactive Linux workloads—typically starts from a single primary machine where user configurations, credentials, toolchains, and orchestration live. When sessions spawn unpredictable workloads and rely on agents themselves to explicitly distribute work across other machines, the primary machine inevitably exhausts its CPU, RAM, or disk.

The ideal solution behaves like a **single, decentralized, OCI-compatible distributed hypervisor** across geographically separated machines: any standard Linux workload or container launches without foreknowledge of what it will consume, dynamically draws upon pooled compute, memory, and storage across the fleet, and tolerates host loss.

> [!IMPORTANT]
> No existing production system—or known research prototype—simultaneously spans a **single shared-memory VM** across untrusted or high-latency WAN links while preserving native speed, zero duplication, and instant crash invisibility. Physical speed-of-light constraints across wide-area RTTs (`21–341 ms` across inter-datacenter WAN links [4, 5], `5–7` orders of magnitude slower than `80–140 ns` local DRAM [1, 2], `170–376 ns` direct CXL memory [1, 2], or `4.3 µs` 4 KB datacenter RDMA [3]) prevent synchronous shared-memory kernels over WAN. However, by keeping each kernel and its hot RAM strictly local while decoupling **storage, cold memory overflow, VM mobility, depth-1 child execution, networking, and authentication** [6], standard Linux and OCI workloads can achieve virtually the same user experience at **usable performance** across non-co-located machines.

This document specifies a strictly **implementation-agnostic reference architecture** built on standard Linux kernel primitives and abstract protocol contracts. Existing open-source tools, commercial products, and academic systems appear exclusively in parentheses for comparison or as cited empirical background evidence.

### Core Design Goals
- **Standard Linux & OCI compatibility:** Execute unmodified Linux binaries and standard OCI container images without requiring an exotic custom operating system.
- **Zero workload foreknowledge:** Support empty sessions whose resource demands (compilation, data pipelines, browser automation, local services, specialized hardware) only emerge mid-session.
- **Non-co-located operation:** Operate reliably across heterogeneous hosts separated by metro or internet WAN links, NATs, and variable bandwidth.
- **Minimal redundant OS & dependency work:** Avoid duplicating OS images, language toolchains, and downloaded dependencies per session or per host.
- **Dynamic resource pooling & child offloading:** Rebalance CPU, RAM, disk, and eligible child processes across machines after load appears.
- **Resilience to host loss:** Survive storage/memory peer crashes transparently and recover executing sessions automatically without manual intervention.

> [!NOTE]
> **Companion Novelty & Prior-Art Analysis:** For a detailed assessment of how this seven-layer architecture compares against academic distributed hypervisors, Linux Single System Image (SSI) kernels, CXL fabrics, and serverless/agent sandbox runtimes—including explicit architectural gaps and prior-art differentiators—see [novelty-and-prior-art-gap-analysis-draft.md](./research/novelty-and-prior-art-gap-analysis-draft.md).

---

## 2. Physical Constraints & Landscape Analysis

### 2.1 Why a True WAN Distributed Hypervisor Fails Physics

A distributed ("many-to-one") hypervisor creates the illusion that a single guest OS kernel owns the combined CPUs and DRAM of multiple physical machines via software or hardware Distributed Shared Memory (DSM). That abstraction hits three non-negotiable barriers outside a single rack or datacenter LAN:

| Interconnect Tier | Typical Round-Trip Latency | Relative to Local DRAM | Viability for Single-Kernel Shared RAM |
|---|---|---|---|
| **Local DRAM** | `80–140 ns` (`109 ns` baseline in empirical DSM studies) [1, 2] | 1× | Native baseline |
| **Same-rack coherent fabric** *(comparable to CXL 3.0)* | `170–376 ns` direct Type-3 (`~600–750 ns` switched; `180 ns` vs. `360 ns` multi-hop NUMA) [1, 2, 7] | ~2–7× | Viable with NUMA/bandwidth-aware placement; CXL 3.0 adds `64 GT/s` links and `BISnp` hardware coherency up to `4,096` nodes [8, 9] |
| **Same-datacenter RDMA / fast UDP RPC** | `2.3–4.3 µs` wire (`4.3 µs` 4 KB RDMA; `2.3 µs` UDP/DPDK RPC; `38.3 µs` via Linux's `34 µs` swap datapath) [3, 10] | ~25–60× wire (~350× via OS swap) | Viable only for tightly coupled, trusted racks with kernel-bypass datapaths |
| **Historic Ethernet / ATM page-fault DSM** | `~500–2,800 µs` (`500 µs` RTT and `2,792 µs` remote 4 KB fault on 100 Mbps ATM) [11] | ~4,000–25,000× | Severe contention and communication overhead (`>80%` kernel socket/signal time) [11, 12] |
| **Cross-country / Internet WAN** | `21–341 ms` (`21 ms` CA–OR, `~50 ms` US-wide, `86 ms` CA–VA, `341 ms` Ireland–Singapore) [4, 5] | **~200,000–3,000,000×** | **Functionally broken** |

There is a sharp boundary between **"usably slower" (~2×–7×)** and **"functionally broken" (10,000×+)**:

1. **The fault-rate wall and shared-kernel collapse:** At a `20–50 ms` WAN round-trip [4, 5], a thread stalling on sequential remote memory page faults is physically capped at **~20–50 page faults per second**. Even on local hardware, Linux's software page-fault and legacy swap-trap pipeline adds `24–34 µs` (`24–30 µs` page-fault pipeline [2]; `34 µs` kernel swap path [3])—roughly `100×` slower than CXL hardware access [2]. Unmodified Linux kernels execute millions of fine-grained shared-memory operations per second across scheduler runqueues, spinlocks, slab allocators, VFS page caches, page tables, and cross-CPU TLB shootdowns. Even on rack-local RDMA or InfiniBand, modest cross-node page sharing induces false sharing and thrashing: in empirical evaluations, distributed hypervisors running unmodified monolithic Linux guests suffered a **20× slowdown on `Sysbench-File I/O`** [13] and **100–200× OpenMP barrier amplification** (`1.89 µs` on one board jumping to `297.06 µs` across two boards and `1,453.30 µs` across 13 boards) [14], while naively placing all OS kernel state in coherent CXL memory degraded performance by **up to 2.4×** [15]. Over WAN RTTs, those stalls trigger kernel `soft lockup` watchdogs and render interactive sessions unusable.
2. **Failure-domain coupling:** Standard operating systems assume physical RAM never disappears mid-instruction. If a single VM's RAM is split across five non-co-located machines and one peer disconnects, the entire guest OS kernel panics unless every memory mutation is synchronously replicated over WAN—which amplifies the latency penalty further [4, 5]. Achieving graceful fault isolation requires either keeping private kernel state strictly local while isolating shared coordination metadata *(comparable to state-partitioned CXL microkernels [15] or splitkernels [16])* or confining shared memory to failure-independent single-node execution contexts.
3. **Trust & confidential boundaries:** In a decentralized or multi-owner topology, any peer holding cleartext guest memory pages can inspect or corrupt execution state unless hardware confidential-compute enclaves support cross-node coherent encrypted memory, which does not exist over WAN.

### 2.2 Existing Landscape (For Comparison Only)

Existing systems solve subsets of this problem by relaxing at least one constraint:

- **Many-to-one distributed hypervisors** *(comparable to GiantVM [13], PuzzleHype [17], vNUMA [18], ScaleMP vSMP [14] [acquired by SAP in June 2021 [19]], TidalScale [20] [acquired by HPE in December 2022 [21]], and multi-hypervisor multiplexing systems like Span [22])*: Boot an unmodified Linux VM across multiple hosts via EPT/NPT page-fault DSM—and even achieve strong application speedups on compute-bound or RAM-spilling workloads *(e.g., GiantVM reaching up to `3.4×` vs. Spark on text processing [13], PuzzleHype achieving `1.4×` runtime vCPU migration gains over static distributed vCPUs on `56 Gbps` InfiniBand RDMA [17], and TidalScale delivering `3×–9×` on 1 TB TPC-H or `47×–62×` over bare-metal HDD spillover [20])*. However, they require ultra-low-latency, trusted LAN/RDMA interconnects, suffer severe monolithic-kernel I/O or barrier amplification (`20×` file I/O collapse [13]; `100–200×` barrier tax [14]), and remain either academic prototypes or proprietary/absorbed products [19, 21].
- **Linux Single System Image (SSI) kernels, multikernels & CXL revivals** *(comparable to Popcorn Linux [23]; legacy unmaintained Kerrighed [24], OpenSSI [25], MOSIX [26], and openMosix [27] [closed in March 2008 [27]]; splitkernel/multikernel designs such as LegoOS [16] and Multikernel Linux `mklinux` [28]; or rack-scale CXL prototypes such as StarfishOS [15], Stramash-Linux [29], and xDSM [2])*: Historic Linux SSI patches achieved cluster-wide process mobility *(with Kerrighed sustaining `90 Mb/s` migratable `inet` streams vs. `<40 Mb/s` in openMosix and `21 Mb/s` in OpenSSI due to home-node deputy indirection [24, 25, 26])*, yet collapsed on SMP coherence thrashing (`19.78 s` worsening to `42.71 s` on 4-node OpenMP over 100 Mbps Ethernet [24]), prohibited `MAP_SHARED` writable migration [26], and died under Linux kernel maintenance churn [25, 27]. Modern multikernel and CXL OS designs bypass hypervisor/VFS lock contention *(e.g., `mklinux` carving isolated `kexec` kernels with `2.60×` `unlink1` throughput and `232 ms` vs. `35.6 s` noisy-neighbor p99 [28], Popcorn Linux matching aligned heterogeneous-ISA layouts without `2.6×–34×` QEMU DBT emulation overhead [23], Stramash-Linux achieving `2.1×` over Popcorn via CXL fused kernel VAs [29], and StarfishOS scaling unmodified workloads `2.0×–3.5×` across 8 CXL nodes [15])*, but explicitly depend on single-machine or rack-local coherent interconnects.
- **Decentralized OCI & microVM compute networks** *(comparable to Akash Network, Aleph Cloud, Flux, Bacalhau, and Fluence)*: Run standard OCI workloads or microVMs across decentralized providers, but each instance stays confined to one host's CPU and RAM (horizontal scale-out rather than single-instance spanning).
- **Distributed application & tensor-pipeline runtimes** *(comparable to Ray, wasmCloud, Erlang/BEAM, and Exo/Petals)*: Successfully span CPU and memory over internet WANs, but only because the application adopts explicit actor, task-graph, or coarse-grained tensor-pipeline boundaries rather than arbitrary POSIX shared memory.

### 2.3 The Irreducible Zero-Foreknowledge Trade-Off

Across non-co-located machines with **zero foreknowledge** of what an interactive Linux session will run, systems hit a three-way constraint:

1. **Zero redundant OS/dependency work** (shared environment and installed artifacts across sessions)
2. **Mid-flight dynamic rebalancing** (moving arbitrary running work after an unexpected resource spike)
3. **Native local execution speed**

Relaxing requirement (3) from **native speed** to **usably performant** unlocks the viable middle ground: keep each Linux kernel and its hot DRAM strictly local to a physical host, while pooling storage, cold overflow memory, live VM migration, and coarse-grained child execution over the WAN [1, 4, 5, 6].

---

## 3. Seven-Layer Implementation-Agnostic Reference Architecture

```mermaid
flowchart TD
    User["User Terminal / Agent Control Loop"] --> L6["Layer 6: Decoupled Control, Auth & Tool Gateway"]
    L6 --> L1["Layer 1: Encrypted Peer-to-Peer Mesh Fabric"]

    subgraph HostA["Host A (Overloaded Worker)"]
        L3A["Layer 3: Thin CoW Session VM (Standard Linux / OCI)"]
        L4A["Layer 4: Depth-1 execve Interceptor & Stub PID"]
        L5A["Layer 5: Session Virtual Loopback & Socket Bridge"]
        L2A["Layer 2: NVMe Read Cache & Write-Delegation CoW Overlay"]
        L3A --> L4A
        L3A --> L5A
        L3A --> L2A
    end

    subgraph HostB["Host B (Idle / Capable Worker)"]
        L4B["Layer 4: Sibling Sandbox (Same OCI Digest & Env)"]
        L5B["Layer 5: Session Virtual Loopback & Socket Bridge"]
        L2B["Layer 2: NVMe Read Cache & Write-Delegation CoW Overlay"]
        L4B --> L5B
        L4B --> L2B
    end

    L1 --- HostA
    L1 --- HostB
    L1 --- Shards["Layer 2 & 7: Erasure-Coded Storage, Checkpoints & Overflow Swap Shards"]

    L4A -->|"Offload depth-1 child over mesh"| L4B
    L5A <-->|"Tunnel 127.0.0.1 & Unix sockets"| L5B
    L2A <-->|"Cache fill, fsync, recall & exit diff flush"| Shards
    L2B <-->|"Cache fill, fsync, recall & exit diff flush"| Shards
```

### Layer 1: Encrypted Peer-to-Peer Mesh Fabric
- **Responsibility:** Provide flat, encrypted Layer-3 connectivity across geographically separated hosts regardless of NAT, firewalls, or changing public IPs, with no central data-plane relay bottleneck when direct peer paths exist.
- **Contract:**
  - Every physical host receives a stable mesh identity and virtual IP.
  - Every running session receives its own stable virtual IP that **travels with the session** during live migration so existing SSH/TCP connections survive host transitions *(comparable to dual-chassis logical port binding and RARP cutover mechanisms in SDN-backed VM fabrics such as KubeVirt + Kube-OVN, which limit migration network interruption to `<0.5 s` [30])*.
  - Supports policy-based routing so traffic bound for private subnets or region-locked endpoints can traverse a specific capable peer.
- *(Comparable to: WireGuard-based peer-to-peer overlay meshes such as Tailscale or Nebula.)*

### Layer 2: Sharded Content-Addressed Storage + Adaptive Write-Delegation Leases
- **Responsibility:** Present a single unified, deduplicated POSIX filesystem across all hosts with zero foreknowledge of installed tools or repositories, preserving native local metadata speed for uncontended execution while honoring explicit durability syscalls and maintaining cross-host consistency under contention.
- **Unified Two-Tier Contract:**
  1. **Shared erasure-coded backing tier:** Data is chunked, content-addressed, and Reed-Solomon erasure-coded $(k, m)$ across $N$ hosts (typically ~1.3×–1.5× storage overhead—for instance, `1.25×` under an `(8, 2)` scheme [31]—while surviving up to $m$ simultaneous node failures), paired with a replicated metadata plane and per-host local NVMe read caches. Installing a toolchain or cloning a dataset once makes it globally addressable across the mesh, while immutable shared toolchains and base trees can leverage content-addressed Merkle catalogs and kernel FUSE passthrough (`Linux >= 6.17`) on cached reads *(comparable to WAN-tolerant read-only trees such as CernVM-FS [35], or erasure-coded chunk/object engines such as SeaweedFS achieving `O(1)` single-seek reads with `16 B` RAM / `40 B` disk metadata per file and `15,708 writes/s` / `47,019 random reads/s` on small files [32], as distinct from replication-only CRDT geo-stores such as Garage that explicitly omit erasure coding and POSIX [34] or monolithic LAN cluster stores such as Ceph whose active OSD `min_size` rules stall guest block I/O across stretched WAN links [33])*.
  2. **Adaptive Write-Delegation Leases (execution-local CoW overlay):** Rather than sending thousands of live `open()`, `stat()`, `rename()`, and `unlink()` RPCs across WAN RTTs—where client-side local staging cuts `10,000` small-file creations from `~2 min` to `<10 s` (`<5 s` response) in empirical POSIX-over-object-store benchmarks [37]—Layer 2 governs writes through **Adaptive Write-Delegation Leases** layered over standard kernel union filesystem semantics *(such as Linux OverlayFS using `lowerdir`, `upperdir`, `whiteouts`, `redirect_dir`, `metacopy=on`, data-only lower layers `::` with `fs-verity`, `xino`, and `index=on` [36])*:
     - **Default uncontended single-writer lease:** Any uncontended file or subtree path automatically grants the executing host an **exclusive local NVMe CoW write-delegation lease**. The shared store mounts read-only (`lowerdir`) beneath a fast host-local NVMe writable `upperdir`. All metadata operations and transient temporary files run at native NVMe speed and never cross the WAN; upon command exit, a synchronizer walks only the dirty `upperdir` and batch-flushes the net delta back to the $(k, m)$ store before releasing the lease.
     - **Honest synchronous durability (`fsync()` / `fdatasync()`):** Unlike unsafe volatile overlay modes that discard sync barriers *(such as OverlayFS `fsync=volatile` [36] or un-leased async writeback caches [37])*, explicit `fsync()` and `fdatasync()` syscalls are honored synchronously: the lease layer flushes the target file's dirty extents and its parent directory entry to $(k, m)$ erasure-coded storage before returning to the application.
     - **Automatic contention recall & lease-expiry fencing:** If a different host opens or modifies a leased path, the metadata coordinator immediately triggers a **lease recall**. The leaseholder flushes dirty `upperdir` state for that path and **downgrades only the contended path** to shared write-through mode for the duration of concurrent access, leaving unrelated uncontended paths at native NVMe speed. Leases carry bounded lifetimes and monotonic epoch tokens so a partitioned or reconnecting host whose lease has expired is strictly **fenced**, preventing stale reconnect clobbers *(enforcing the same split-brain prevention principle mandated by shared-storage fencing hooks in systems such as Incus [38])*.
     - **Crash-recovery checkpoints for multi-hour non-exiting jobs:** Long-lived processes that neither exit nor issue frequent `fsync()` calls are protected via low-frequency, isolated CoW snapshots of `upperdir` uploaded asynchronously to $(k, m)$ storage as crash-recovery checkpoints—without tearing or polluting the live shared namespace visible to peer hosts.
- *(Comparable to: distributed POSIX-over-object-store filesystems such as JuiceFS [37] or SeaweedFS [32] layered beneath Linux OverlayFS [36], ZFS, or Btrfs clones, augmented with per-path write-delegation leases.)*

### Layer 3: Session Isolation & Reactive Live-Rebalancing Plane
- **Responsibility:** Encapsulate each session in a workload-agnostic, live-migratable Linux execution environment governed by decentralized host health rather than fragile WAN cluster quorums.
- **Contract:**
  - **Thin CoW VM per session:** Each session runs inside a hardware-virtualized VM (or microVM) backed by a read-only base image or OCI layer stack pre-cached across hosts, booting rapidly via stripped device models, warm pre-provisioned pools, or suspended snapshots *(comparable to microVM monitors such as Firecracker [`<5 MB` overhead, `<125 ms` boot, `150 microVMs/sec/host`, though excluding live migration [39]], Cloud Hypervisor [supporting `n-2` live migration compatibility and CPU profiles [40]], or Kata Containers 4.0 [41]; warm-pool schedulers such as `kubernetes-sigs/agent-sandbox` [`up to 300 sandboxes/sec` [43]]; and cross-sandbox memory template deduplication such as `TrEnv-X` [cutting microVM memory by up to `61%` and P99 latency by `58%` via `virtio-pmem` + `mm-template` [44]])*, with dynamic memory ballooning and host-side page deduplication.
  - **Quorum-free host hypervisors + pressure watcher:** Each host manages its local hypervisors independently—explicitly avoiding millisecond-sensitive LAN cluster consensus layers *(such as Corosync, which requires `<5 ms` RTT and warns clusters with `>3` nodes at `~10 ms` are highly likely to fail [45])* in favor of loosely coupled cross-site control federation *(comparable to Proxmox Datacenter Manager 1.x [46])* and load-score rebalancing *(comparable to Incus `cluster.rebalance` [38])*. A lightweight control loop monitors Linux Pressure Stall Information (PSI) via `/proc/pressure/{cpu,memory,io}` (`some`/`full` metrics and non-polling `POLLPRI` triggers across `500 ms–10 s` windows [47]) across hosts:
    1. **Spread-by-slot initial placement:** Never bin-pack empty sessions onto one machine; distribute sessions proportionally to capacity using nominal burst slots.
    2. **Evacuate small neighbors first:** When one session spikes on a shared host, live-migrate the **lightest/idle neighbor VMs** off the overloaded node first (fast over WAN) to hand the full host to the heavy workload.
    3. **Heavy-VM live migration fallback:** Only if a single VM outgrows its host or collides with another heavy VM does the rebalancer live-migrate the heavy VM (`multifd` pre-copy or `userfaultfd` post-copy memory + incremental thin disk delta with persistent dirty bitmaps *(comparable to QEMU `drive-mirror` / `blockdev-mirror` `sync=incremental` [42])*) to a larger idle host.
  - **Optional erasure-coded overflow memory:** Configure remote peers' spare RAM/NVMe as an encrypted, erasure-coded network swap tier *(comparable to RDMA remote memory systems such as Hydra [`(8, 2)` RS at `1.25×` overhead, `1.79×` median page-in speedup over Infiniswap+SSD, `64.78×`/`20.61×` over SSD, and `CodingSets` reducing correlated data-loss probability by `~10×` [31]], Infiniswap [`1.47×` cluster memory utilization [48]], or Fastswap [`<5 µs` RDMA access with dual-QP fault/prefetch isolation [49]])*—operating at spinning-disk-like latency over WAN so sudden RAM explosions throttle gracefully instead of triggering an OOM kill while live migration completes.
- *(Comparable to: KVM/QEMU [42] or Rust microVM monitors like Cloud Hypervisor [40] and Kata Containers 4.0 [41]; loosely coupled multi-site controllers like Proxmox Datacenter Manager [46], standalone `libvirt`, or Incus [38]; and erasure-coded remote memory systems like Hydra [31].)*

### Layer 4: Depth-1 Transparent Child-Process Offloading ("Modernized Userspace Plan 9 `cpu`")
- **Responsibility:** Enable heavy child processes spawned inside an already-running session to execute dynamically on a different, less-loaded physical host without user or agent intervention.
- **Conceptual origin:** In Plan 9 [6], the `cpu(1)` command [50] inverted `ssh`—instead of stepping into a remote host's environment, the remote CPU server ran `exportfs(4)` back to the caller to import the local namespace, terminal (`/dev/cons`), network (`/net`), and capability-isolated authentication agent (`factotum(4)` [51]) over the stateless-transport 9P protocol (`intro(5)` [52]), contributing only raw CPU and RAM. Because stock Linux kernels lack universal 9P namespace uniformity for POSIX sockets, PTYs, and `ioctl`s, Layer 4 reconstructs and modernizes this model in Linux userspace:

| Plan 9 `cpu` Primitive | Modernized Userspace Linux Equivalent | Key Upgrades for WAN & Agents |
|---|---|---|
| Export caller's filesystem over 9P (`cpu(1)` / `intro(5)` [50, 52]) | Shared content-addressed FS + Adaptive Write-Delegation Leases (Layer 2) | Local NVMe read cache, leased `upperdir` & batched diff flush avoid WAN chattiness [36, 37] |
| Export `/dev/cons` (terminal) [6, 50] | Local stub PID bridging PTY, `SIGWINCH`, signals & exit code | Triggered **automatically** by host PSI pressure [47] rather than manually |
| Export `/net` (networking) [6] | Session-wide virtual loopback & socket-redirect bridge (Layer 5) | Preserves `127.0.0.1` and `AF_UNIX` across sibling nodes [59, 60] |
| Local `factotum(4)` auth agent [51] | Decoupled credential-injecting mesh proxy gateway (Layer 6) | Secrets never leave trusted gateway boundary [46, 51] |

- **Execution mechanism:**
  1. **Depth-1 interception:** Hook `execve()` at depth 1 of the session shell or harness via Linux `seccomp` user notification (`seccomp_unotify(2)` using `SECCOMP_FILTER_FLAG_NEW_LISTENER` and `SECCOMP_RET_USER_NOTIF` [53]) whenever the local host exceeds a PSI pressure threshold [47]. Consistent with Linux kernel TOCTOU guidance, pointer reads from `/proc/<tid>/mem` are bracketed before and after with `SECCOMP_IOCTL_NOTIF_ID_VALID`, notification FDs are polled for `SIGKILL`/`EINTR` (`ENOENT`) cancellation, and `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is never relied upon as an authorization boundary [53].
  2. **Zero-breakage safety gate:** Inspect `/proc/<pid>/fd` and `/proc/<pid>/maps`. If the child uses shared memory (`CLONE_VM` threads, `MAP_SHARED`), `ptrace`, or inherits raw non-stdio IPC descriptors (such as local Unix domain sockets or anonymous pipes beyond stdio), allow local execution unconditionally.
  3. **Stub PID + remote sibling sandbox:** For eligible commands, replace local execution with a lightweight stub holding the exact local PID (preserving `waitpid()`, PTY colors/resizing, `SIGINT`/`SIGTERM`, and exit status) while launching `(binary, argv, envp, cwd)` inside a sibling sandbox on an idle host sharing the same session filesystem and environment *(achieving zero-foreknowledge cross-host dispatch using standard Linux ABIs, in contrast to kernel-patched RDMA remote-fork systems like MITOSIS [`~3 ms` remote startup / `10,000` containers in `0.86 s` via `fork_prepare`/`fork_resume` and RDMA DCT [54]] or rootless userspace-kernel live-forking sandboxes like TimeTravelContainer [`61.8×–84.1×` faster cloning via gVisor Sentry and `1 MiB` chunk lazy remote fork [55]])*.
  4. **Native-speed grandchildren:** Because interception stops at depth 1, all nested child processes spawned by the offloaded command (compilers, linkers, test runners, shell subcommands) execute **100% locally on the target host** with zero additional WAN hops.
- *(Secondary best-effort option: let all children start locally and migrate long-lived heavy process trees mid-run via userspace checkpoint/restore such as CRIU—noting that CRIU relies on `TCP_REPAIR` / `network-lock` IP pinning and reliably aborts on open `io_uring` rings [`#2131`], FUSE filesystems [`fusectl isn't empty`], and nested `systemd` UTS namespaces [`#1430`] [56, 57, 58], so depth-1 `execve()` placement + Layer 3 VM migration remain the reliable primary paths.)*

### Layer 5: Session-Wide Virtual Loopback & IPC Bridge
- **Responsibility:** Preserve the single-machine `127.0.0.1` / `::1` and Unix-socket illusion when a parent session on Host A and its offloaded child process on Host B bind or connect to local loopback services.
- **Contract:**
  - A lightweight per-sandbox monitor tracks bound loopback listeners in O(1)/bulk via kernel Netlink socket diagnostics (`NETLINK_SOCK_DIAG` / `sock_diag(7)`, querying `INET_DIAG_MEMINFO`, `UDIAG_SHOW_VFS`, and `UDIAG_SHOW_PEER` without parsing `/proc/net/*` [59]) and synchronizes a `{port → sibling_host}` table across the session's active nodes.
  - Outbound loopback `connect()` calls are intercepted at syscall time via eBPF cgroup socket address hooks (`BPF_PROG_TYPE_CGROUP_SOCK_ADDR`, using `connect4/6`, `bind4/6`, `BPF_MAP_TYPE_SK_STORAGE` for `getsockname`/`getpeername` transparency, and the `v5.12` `CAP_NET_BIND_SERVICE` skip flag [60]) and transparently tunneled over the mesh whenever the target port is listening on a sibling host rather than locally.
  - Optionally detects created `AF_UNIX` socket files (`S_ISSOCK`) via `sock_diag(7)` [59] and rewrites paths cleanly into per-sandbox proxy listeners using `v6.7` eBPF sleepable kfuncs (`bpf_sock_addr_set_sun_path` [60]).
- *(Comparable to: automatic port forwarding in remote IDE servers such as VS Code Remote - SSH / Dev Tunnels [61] or `LD_PRELOAD` socket-interception proxies like `mirrord` [62].)*

### Layer 6: Decoupled Control, Identity, Auth & Tool Gateway
- **Responsibility:** Eliminate per-worker configuration and keep master credentials off execution nodes.
- **Contract:**
  - Execution sandboxes hold no long-lived raw secrets (API keys, OAuth refresh tokens, personal SSH keys)—mirroring Plan 9 `factotum(4)`'s strict separation where `!secret` keys remain unreadable to client processes and authentication progresses solely over explicit `rpc` challenge/response exchanges [51].
  - LLM requests, git operations, package-registry auth, and authenticated external tools/MCP servers route over the Layer 1 mesh to scoped gateway proxies that inject credentials at the boundary, explicitly avoiding forwarding unconstrained multi-site or target-cluster tokens into worker nodes *(a trust-boundary vulnerability documented in naive cross-remote orchestration designs such as Proxmox PDM's unrestricted target-token forwarding [46])*.
  - To prevent the primary machine from becoming a single point of failure, this lightweight control plane, scheduler state, and gateway run across a small multi-node quorum (or durable external control endpoint) decoupled from the high-throughput worker data plane [46].
- *(Comparable to: Plan 9 `factotum(4)` [51], credential-injecting egress proxies, centralized LLM routers, and remote Streamable HTTP/SSE MCP gateways.)*

### Layer 7: Host-Loss Fault Model & Sharding Analysis
Erasure coding $(k, m)$ across $N$ hosts provides strong durability guarantees at modest overhead (~1.3×–1.5×—or `1.25×` under `(8, 2)` Reed-Solomon [31]—versus `2×` full mirroring), **but behaves fundamentally differently for passive state versus active CPU execution**:

| Failure Scenario | Behavior with Sharding & This Architecture | Underlying Constraint |
|---|---|---|
| **Graceful host exit** (reboot, maintenance, preemption) | **100% invisible** — live-migrate running VMs (pre-copy / incremental bitmap disk sync [42] + dual-chassis mesh IP cutover [30]) and flush/release Layer 2 leases before shutdown | Source host remains alive long enough to stream state |
| **Sudden crash of storage or overflow-memory peer** | **100% invisible** — Layer 2 storage *(comparable to background warm-volume erasure coding in SeaweedFS [32])* and remote swap *(comparable to Hydra's `(8, 2)` RS `CodingSets` [31])* reconstruct missing shards from parity on the fly | Passive data can be Reed-Solomon encoded across $N$ nodes [31] |
| **Sudden crash of executing host** (power cut, network loss) | **Automatic recovery (not zero-pause invisible)** — lease-expiry fencing isolates stale writes [38], while surviving hosts reconstruct erasure-coded periodic VM/overlay checkpoints and/or respawn a fresh sandbox on the shared filesystem; an externalized agent control loop resumes automatically | Active CPU registers cannot be sharded; continuous WAN lockstep VM replication degrades performance catastrophically *(e.g., Remus `40 Hz` imposes `31–103%` build slowdown and drops SPECweb2005 `~4×` from `305` to `<80` under `43–100 ms` output-commit buffering [63], while active-active COLO doubles active CPU/RAM and lacks built-in automated failover fencing [64])* |

> [!NOTE]
> For interactive agent workflows—which are inherently turn-based state machines—persisting conversation transcripts and loop control outside the worker enables **agent-level crash invisibility**: once lease-expiry fencing prevents split-brain writes from the failed node [38], the orchestrator detects the missed heartbeat, respawns a fresh session VM on a surviving node attached to the same $(k, m)$ filesystem and latest isolated `upperdir` checkpoint *(analogous to process-like micro-rebooting in StarfishOS [15] or rebootless crash recovery in `mklinux` `DAXFS` [28])*, and injects a recovery prompt so the agent completes the task without human intervention.

---

## 4. End-to-End Walkthrough: Interactive Session Running an Arbitrary Heavy Workload

Consider logging into a running session VM over SSH and running an arbitrary heavy build or compute command without any workload hints:

```mermaid
sequenceDiagram
    autonumber
    participant User as User SSH Shell - Host A
    participant Gate as Layer 4 Interceptor - Host A
    participant Sched as Control Scheduler
    participant Sib as Sibling Sandbox - Host B
    participant Overlay as Local CoW Overlay - Host B
    participant Store as Layer 2 Sharded Store

    User->>Gate: fork and execve heavy command
    Gate->>Gate: Check Host A PSI pressure and proc fds
    Gate->>Sched: Request free compatible host
    Sched-->>Gate: Assign Host B
    Gate->>User: Hold local stub PID for waitpid, PTY, signals
    Gate->>Sib: Launch command with cwd, env, PTY stream
    Sib->>Overlay: Acquire write-delegation lease on NVMe upperdir
    Note over Sib,Overlay: Depth greater than 1 grandchildren run natively; fsync flushes to store
    Overlay-->>Store: Fetch cold reads into Host B NVMe cache
    Sib-->>Gate: Stream stdout, stderr, and terminal events
    Gate-->>User: Render live terminal output
    Sib->>Overlay: Process finishes, trigger net diff flush and lease release
    Overlay->>Store: Batch-flush net changes, drop deleted temp files
    Store-->>Sib: Flush acknowledged and lease released
    Sib-->>Gate: Return exit status 0
    Gate-->>User: Stub PID exits 0 and outputs are visible on Host A
```

### Two Dynamic Execution Paths

1. **Scenario A — Host A is already loaded at command launch (Layer 4 offload):**
   - Depth-1 `execve()` interception (`seccomp_unotify(2)` [53]) triggered by Host A PSI pressure [47] validates safe FDs/memory maps, reads the binary's ELF header for ISA matching [65], and dispatches the command to idle Host B while maintaining a stub PID and PTY bridge on Host A.
   - Host B acquires an exclusive **Adaptive Write-Delegation Lease** on its local NVMe CoW `upperdir` [36]. All nested sub-processes (compilers, linkers, test runners, sub-scripts) execute locally on Host B at full native speed against Host B's NVMe cache and leased `upperdir` [37]. Any explicit `fsync()`/`fdatasync()` flushes synchronously to $(k, m)$ storage; multi-hour jobs stream isolated `upperdir` CoW snapshots as crash checkpoints; and if another host accesses a path concurrently, only that contended path undergoes lease recall into shared write-through mode.
   - On exit, Host B batch-flushes the net filesystem diff back to the Layer 2 shared store and releases its lease before the stub PID exits `0` on Host A, leaving every compiled artifact and output visible in the parent shell.
2. **Scenario B — Host A is idle at launch, then spikes mid-command (Layer 3 rebalance):**
   - Because Host A is idle at `t = 0`, the command executes natively inside the session VM on Host A under Host A's local write-delegation lease.
   - If another workload on Host A later triggers sustained PSI CPU/memory/I/O stall pressure [47], the Layer 3 rebalancer evacuates lighter neighbor VMs first—or live-migrates the VM's memory (`pre-copy`/`post-copy`) and incremental thin disk delta [42] over the mesh to an idle host while preserving the active SSH connection with a sub-second (`<0.5 s`) network cutover [30].

### Generic Resolution of the Three Classic Failure Modes

| Classic Gotcha | Generic Root Cause | Architecture Resolution |
|---|---|---|
| **WAN metadata storms** | Tools creating/statting tens of thousands of tiny files stall on `21–341 ms` WAN RTTs [4, 5] *(pushing sync small-file creation to `~2 min` vs. `<10 s` local writeback [37])* | Exclusive local NVMe CoW write-delegation leases absorb all hot metadata ops and transient files in `upperdir` [36], honoring explicit `fsync()`/`fdatasync()` synchronously, snapshotting long jobs asynchronously, and recalling/downgrading only actively contended paths to write-through with lease-expiry fencing |
| **CPU architecture mismatch** | Offloading an `x86_64` binary onto an `arm64` host (or live-migrating VMs across ISAs) | Read ELF `e_machine` / GNU property notes at `execve()`—optionally via `binfmt_misc` with `F`/`O`/`C`/`T`/`L` or `CONFIG_BINFMT_MISC_BPF` `B`/`D` flags inspecting headers beyond `128 B` [65]—to route to matching ISAs by default; optionally overflow onto idle cross-ISA hosts via userspace binary translation *(comparable to `FEX-Emu` [66] or `Box64`, which achieves `<40%` average penalty and `3.3×` over QEMU-TCG on RISC-V [67], noting `50–70%` ARM bandwidth penalties from x86-TSO `DMB` barriers without `FEAT_LRCPC`/hardware TSO and `~1,060 ns` split-lock trap traps [66, 67]; live VM migration remains strictly same-ISA)* |
| **Split `localhost` ports** | Offloaded child binds `127.0.0.1:8080` on Host B while parent connects on Host A | Layer 5 monitors loopback binds via `NETLINK_SOCK_DIAG` [59] and transparently tunnels non-local `127.0.0.1` connections (plus `AF_UNIX` paths via `bpf_sock_addr_set_sun_path`) across sibling sandboxes using `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` [60] |

---

## 5. Docker & OCI Container Support

Standard OCI images (`image-spec` v1.1.1, `runtime-spec` v1.3.0 with VM sandbox extensions `config-vm.md`, and `distribution-spec` v1.1.1 [68]) fit into this architecture at two levels: **as the native workload format** of the platform itself, and **as nested containers** invoked by workloads inside a session.

### 5.1 OCI Images as Native Workloads (Primary Fit)

Rather than maintaining custom VM disk templates, the execution runtime treats **standard OCI container images directly as the root filesystem of Layer 3 thin CoW VMs** *(comparable to VM-backed OCI runtimes such as Kata Containers 4.0 [41] paired with live-migratable VMMs like Cloud Hypervisor [40] or QEMU [42], or declarative stateful orchestration such as `kubernetes-sigs/agent-sandbox` with `SandboxWarmPool` and `sandbox-router` [43])*:

- **Shared generic guest kernel + OCI rootfs:** Every node caches one minimal guest Linux kernel; an arbitrary OCI image is unpacked or block-mapped onto a thin CoW root disk and booted inside an isolated KVM microVM.
- **Native Layer 2 deduplication:** Because OCI images already consist of immutable, content-addressed `sha256` layers [68], they map directly onto the sharded Layer 2 store and per-host NVMe caches. Using **lazy/on-demand HTTP `Range` or chunk-group block fetching** *(comparable to seekable eStargz TOCs with 51-byte RFC 1952 footers and `.prefetch.landmark` [69], or EROFS-native Nydus v3 achieving `96%` deduplication across `120k+` images [`71.7 TiB -> ~3 TiB`], `0.59 s` `fanotify` cold starts, and `nydus uffd` + `virtio-pmem` cutting a 4.04 GB microVM cold start from `22.62 s` to `8.94 s` remote / `6.21 s` cached [70])* avoids downloading multi-gigabyte images over WAN before startup—while cross-VM shared read-only page templates *(comparable to `TrEnv-X` `mm-template` + `virtio-pmem` [44])* eliminate duplicate host/guest page caching.
- **Identical sibling sandboxes for Layer 4:** When offloading a depth-1 child to Host B, Host B instantiates a sibling sandbox from the **exact same immutable OCI digest** plus the session's Layer 2 writable layer (either inside a microVM or, for short-lived stateless offloads, a lightweight OS container).

**OCI-specific edge cases to handle:**
1. **Runtime rootfs mutations:** If a session runs package installs into `/usr` or `/etc` before spawning a depth-1 child on Host B, the container's writable rootfs upper layer (not only declared data volumes) must participate in Layer 2's Adaptive Write-Delegation Lease recall/flush contract so offloaded children on Host B immediately observe installed packages.
2. **Host-coupled flags:** Flags binding directly to physical host namespaces or hardware (`--net=host`, `--pid=host`, direct device passthrough) restrict mobility and require node pinning.
3. **Multi-arch manifests:** Standard OCI multi-arch Image Indexes [68] allow the scheduler to select the native image variant per host automatically at session launch.

### 5.2 Running Container Engines (e.g., Docker) *Inside* a Session

When an agent or developer explicitly runs `docker run`, `docker build`, or multi-container stacks *inside* a running session, two designs apply:

1. **Native daemon inside the Session VM (100% compatibility):**
   - Because each Layer 3 session owns its own Linux guest kernel, a standard container engine daemon runs natively inside the VM, and VM live migration moves all nested containers intact *(avoiding CRIU's nested `systemd` UTS namespace [`#1430`] and FUSE limits [56, 58])*.
   - **Critical layering rule:** Linux overlay container storage drivers *(such as `overlay2`)* generally cannot stack directly on top of FUSE or another OverlayFS mount (`upperdir` / `lowerdir` stacking constraints [36]). The daemon's internal storage *(e.g., `/var/lib/docker`)* must reside on a thin CoW **block device** (standard ext4/XFS) inside the VM, while `-v` workspace bind mounts still point into the Layer 2 shared filesystem. Pointing every VM's daemon at a mesh-wide **pull-through OCI registry cache** [68] eliminates redundant image pulls across sessions.
   - **Why naive Layer 4 offloading fails here:** The container CLI is merely an HTTP client to the daemon socket *(e.g., `/var/run/docker.sock`)*. Proxying the socket back to Host A keeps execution on Host A, while pointing Host B at a separate daemon fragments `ps`, `logs`, `exec`, and compose networks across hosts.
2. **Session-scoped Container Engine API Proxy (multi-host container scaling):**
   - To allow a *single* session's container stack to span multiple physical machines (breaking past the largest-host ceiling), replace the local container engine socket with a **session-scoped API multiplexer** *(conceptually similar to classic multi-host container API proxies)*.
   - The proxy schedules `run`/`build` calls onto free hosts across the mesh, aggregates `ps`/`logs`/`exec`/`stop` by container ID, maps `-v` bind mounts via Layer 2, exposes `-p` ports via Layer 5 virtual loopback [60], and joins containers across hosts onto a per-session overlay DNS/network (with fallback pinning for `--privileged`, host networking, or local-only device flags).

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

1. **ELF inspection at `execve()`:** Layer 4 inspects binary ELF headers and GNU property notes automatically via `seccomp_unotify(2)` [53] or `binfmt_misc` / `CONFIG_BINFMT_MISC_BPF` [65] to match CPU architectures and ISA extensions, falling back to userspace binary translation *(comparable to `FEX-Emu` [66] or `Box64` [67])* on idle mismatched hosts if configured.
2. **Placeholder `/dev/*` trapping & generic transports:**
   - Session VMs expose lightweight placeholder device nodes (or trap `openat()` via `seccomp_unotify(2)` with `SECCOMP_IOCTL_NOTIF_ADDFD` [53]) for capabilities available anywhere in the mesh so startup probing discovers them without foreknowledge.
   - For **`remoteable`** capabilities, opening the device attaches a generic mesh transport—such as Linux **USB-over-IP** (`v1.1.1` `stub` + `vhci-hcd` streaming pipelined `URB`s over TCP [71], covering arbitrary USB peripherals like microcontrollers, SDRs, or security keys), character/serial socket streams, or RPC API remoting *(comparable to GPU-remoting architectures such as `rCUDA`, which achieves `2.8%` average overhead vs. `1.7%` for local PCI passthrough over FDR InfiniBand and supports P2P RDMA live GPU-job migration `91×–128×` faster than 1GbE [72], noting WAN RTTs restrict remote API streaming to coarse-grained batched accelerator calls)*.
   - For **`node-bound`** capabilities (high-bandwidth PCIe/DMA transfers, large dedicated VRAM, direct FPGAs, hardware enclaves), opening the device pauses the request, triggers migration of the session (or dispatch of a depth-1 child) to a host advertising the capability, attaches the real or VFIO-hotplugged mediated device *(comparable to Cloud Hypervisor VFIO GPU/device hotplug [40])*, and resumes execution.
3. **Policy-based mesh routing:** Network-specific capabilities (reaching an office subnet or egressing from a specific geographic IP) require no compute movement—Layer 1 simply policy-routes matching flows through the advertising peer.

### 6.3 Generic Lease & Release Lifecycle (Anti-Hoarding)
Every scarce or `node-bound` capability is tracked as an active **lease** bound to an open file descriptor, active process, or non-zero utilization:
- While a `node-bound` lease is active, generic live VM migration is suspended and exclusive hardware is locked.
- Once the descriptor closes or utilization remains idle past a cooldown window, the runtime revokes the lease, detaches the device (or tears down the proxy tunnel), and marks the session mobile again so the Layer 3 rebalancer can evacuate it off scarce specialized hardware.

| Capability Class | Zero-Foreknowledge Detection | Mobility Preserved? | Generic Mechanism |
|---|---|---|---|
| **CPU ISA & extensions** | ELF header / GNU notes at `execve()` [65] | Yes (within matching ISA) | ISA-aware depth-1 routing + optional `binfmt_misc` translation [65, 66, 67] |
| **USB, serial & coarse-grained compute APIs** | Placeholder `/dev/*` trap [53] or API shim | **Yes** | Generic remote transport (`USB/IP` [71], socket stream, RPC remoting [72]) |
| **Network zones & egress IPs** | Destination CIDR / socket policy | **Yes** | Layer 1 policy-based mesh routing via capable peer |
| **High-bandwidth local PCIe / FPGA / huge RAM / enclave** | Device open trap [53] (or explicit tag) | **No while leased** | On-demand migrate/route + device attach [40] + idle lease eviction |

---

## 7. Node Packaging & Deployment Modes

Because guest-side mechanisms (`seccomp_unotify(2)` interception [53], eBPF loopback redirection [60], and execution-local OverlayFS [36]) reside **inside the standardized guest Linux kernel**, host nodes only need to provide hardware virtualization (`/dev/kvm` when hosting live-migratable VMs), mesh networking, and local disk space. All four packaging modes below speak the exact same mesh contract and can mix freely inside one fleet:

| Packaging Mode | Target Hosts | Performance & Isolation | Key Operational Trade-Off |
|---|---|---|---|
| **Host OS Daemon** | Existing Linux servers, desktops, VPSs | Native bare-metal KVM speed; strict host resource caps | Coexists with host OS packages; shares host lifecycle |
| **Privileged Container** | Existing Linux hosts with container runtimes | Near-native KVM speed; atomic image upgrades | Requires device/privilege mapping (`/dev/kvm`, `/dev/net/tun`, `/dev/fuse`) |
| **Appliance VM** | macOS, Windows, or legacy hypervisors | Identical Linux node behavior across non-Linux hosts | Requires nested virtualization to host Layer 3 VMs (~5–15% overhead); otherwise degrades gracefully to storage shard, gateway, or OS/userspace-kernel container worker *(comparable to gVisor/`Hypervisor.framework`/WSL 2 sandboxes [55])* |
| **Bootable Immutable OS Image** | Dedicated headless servers / mini-PCs | Minimal zero-shell attack surface, read-only cryptographically verified root, A/B or RAM-rootfs atomic updates | Dedicates the entire physical machine to the fabric *(comparable to shell-less API-driven immutable appliances such as Talos Linux [`<80 MB` signed SquashFS RAM rootfs, mutual-TLS gRPC API [73]] or IncusOS [authenticated REST API, UEFI Secure Boot, TPM 2.0 LUKS/ZFS, signed A/B partitions [74]])* |

By advertising node capabilities (`has_kvm`, `arch`, `disk_tier`, `allow_live_migration`), even constrained nodes—such as laptops without nested virtualization or storage-heavy NAS boxes—automatically participate as storage shards, overflow memory peers, auth gateways, or depth-1 container workers without breaking the scheduler.

---

## 8. Explicit Non-Negotiable Physics & Design Boundaries

Regardless of implementation choices, four physical and architectural invariants define the hard boundaries of this model:

1. **Single-process CPU and hot-RAM ceiling:** No single shared-memory process or tightly coupled VM can exceed the CPU cores and hot local DRAM of the **largest single physical machine** in the mesh; speed-of-light WAN RTTs (`21–341 ms` [4, 5]), `24–34 µs` OS page-fault trap taxes [2, 3], and monolithic kernel lock/I/O contention (`20×` file I/O thrashing [13], `100–200×` barrier amplification [14], `2.4×` all-CXL OS slowdown [15]) prohibit WAN shared-memory kernels. Cross-machine scaling beyond one host requires process-level (depth-1 / subagent), container-API, or application-level boundaries.
2. **Adaptive write-delegation lease & durability window:** Defaulting uncontended paths to an exclusive local NVMe CoW `upperdir` eliminates WAN metadata storms *(avoiding the ~`12×` small-file penalty of synchronous object commits [37])*. Explicit `fsync()`/`fdatasync()` calls are synchronously durable to $(k, m)$ storage, and active cross-host contention automatically triggers lease recall into shared write-through mode fenced by lease expiry [38]. However, un-`fsync`ed buffered writes remain local to the leaseholder between periodic isolated `upperdir` CoW crash-recovery checkpoints and command exit flushes, creating an explicit durability window only if the lease-holding node suffers an abrupt hardware crash between checkpoints.
3. **Abrupt executing-node crash vs. planned migration:** Graceful node departures are invisible to running processes via live VM migration (incremental bitmap disk mirroring [42] + dual-chassis mesh IP cutover [30]); sudden hardware/network crashes on an actively executing host are handled via **automatic recovery** (lease-expiry fencing [38], erasure-coded checkpoints, and/or durable externalized orchestrator state), not zero-pause WAN lockstep *(avoiding Remus's `31–103%` slowdown and `43–100 ms` output-commit latency [63], COLO's `2×` RAM/CPU tax [64], and QEMU post-copy's fatal source-crash window [42])*.
4. **Live VM migration boundaries:** Live-migrating an active KVM VM requires matching CPU architecture (base ISA compatibility across source and destination; cross-ISA execution is supported only at `execve()` process boundaries via `binfmt_misc` [65] userspace binary translation with TSO/split-lock caveats [66, 67]) and cannot proceed while a `node-bound` physical device lease remains attached.

---

## 9. Cited Background Research & References

1. Hakbeom Jang, Inho Song, Hoshik Kim, Sam H. Noh, & Jongryool Kim. *A CXL Memory Rack for Multi-Turn LLM Serving* (`arXiv:2607.18141v3`, Aug 2026). [arXiv HTML (`2607.18141v3`)](https://arxiv.org/html/2607.18141v3)
2. Guowei Liu, Kang Chen, Laiping Zhao, Yiming Li, Hanwen Liu, Chen Peng, Yichi Chen, Sheng Chen, Zhiyuan Su, & Wenyu Qu. *Scaling Unmodified Multithreaded Applications with Elastic CXL-based Distributed Shared Memory (xDSM)* (`arXiv:2607.15569v1`, July 2026). [arXiv Abstract (`2607.15569`)](https://arxiv.org/abs/2607.15569)
3. Hasan Al Maruf & Mosharaf Chowdhury. *Effectively Prefetching Remote Memory with Leap*. *2020 USENIX Annual Technical Conference (USENIX ATC '20)*, pp. 843–857. [USENIX ATC '20 Page](https://www.usenix.org/conference/atc20/presentation/al-maruf)
4. Hatem Mahmoud, Faisal Nawab, Alexander Pucher, Divyakant Agrawal, & Amr El Abbadi. *Low-Latency Multi-Datacenter Databases using Replicated Commit*. *Proceedings of the VLDB Endowment (PVLDB)*, Vol. 6, No. 9, 2013, pp. 661–672. [PVLDB Vol. 6 PDF](http://www.vldb.org/pvldb/vol6/p661-mahmoud.pdf)
5. Weihai Shen, Yang Cui, Siddhartha Sen, Sebastian Angel, & Shuai Mu. *Mako: Speculative Distributed Transactions with Geo-Replication*. *19th USENIX Symposium on Operating Systems Design and Implementation (OSDI '25)*, July 2025, pp. 129–146. [OSDI '25 Paper PDF](https://www.usenix.org/system/files/osdi25-shen-weihai.pdf)
6. Rob Pike, Dave Presotto, Sean Dorward, Bob Flandrena, Ken Thompson, Howard Trickey, & Phil Winterbottom. *Plan 9 from Bell Labs*. *Computing Systems*, Vol. 8, No. 3, Summer 1995, pp. 221–254. [USENIX Computing Systems PDF](https://www.usenix.org/publications/compsystems/1995/sum_pike.pdf)
7. Albert Cho & Alexandros Daglis. *StarNUMA: Mitigating NUMA Challenges with Memory Pooling*. *57th IEEE/ACM International Symposium on Microarchitecture (MICRO '24)*, 2024. [STARNUMA MICRO '24 PDF](https://faculty.cc.gatech.edu/~adaglis3/files/papers/starnuma_micro24.pdf)
8. Debendra Das Sharma & Ishwar Agarwal (Compute Express Link Consortium). *Compute Express Link 3.0* (White Paper, Dec 2023). [CXL 3.0 White Paper PDF](https://computeexpresslink.org/wp-content/uploads/2023/12/CXL_3.0_white-paper_FINAL.pdf)
9. Yan Sun, Zeduo Yu, Reese Kuper, Chihun Song, Jinghan Huang, Houxiang Ji, Siddharth Agarwal, Jiaqi Lou, Ipoom Jeong, Tianyin Xu, Nam Sung Kim, Yifan Yuan, Ren Wang, & Jung Ho Ahn. *Demystifying CXL Memory with Genuine CXL-Ready Systems and Devices*. *56th Annual IEEE/ACM International Symposium on Microarchitecture (MICRO '23)*, 2023. [arXiv Abstract (`2303.15375`)](https://arxiv.org/abs/2303.15375)
10. Anuj Kalia, Michael Kaminsky, & David G. Andersen. *Datacenter RPCs can be General and Fast (eRPC)*. *16th USENIX Symposium on Networked Systems Design and Implementation (NSDI '19)*, pp. 1–16. [USENIX NSDI '19 Page](https://www.usenix.org/conference/nsdi19/presentation/kalia)
11. Pete Keleher, Alan L. Cox, Sandhya Dwarkadas, & Willy Zwaenepoel. *TreadMarks: Distributed Shared Memory on Standard Workstations and Operating Systems*. *USENIX Winter 1994 Technical Conference*, Jan 1994. [USENIX Winter '94 Abstract](https://www.usenix.org/conference/usenix-winter-1994-technical-conference/tread-marks-distributed-shared-memory-standard)
12. Kai Li & Paul Hudak. *Memory Coherence in Shared Virtual Memory Systems (IVY)*. *ACM Transactions on Computer Systems (TOCS)*, Vol. 7, No. 4, Nov 1989, pp. 321–359. [ACM TOCS DOI (`10.1145/75104.75105`)](https://doi.org/10.1145/75104.75105)
13. Jin Zhang, Zhuocheng Ding, Yubin Chen, Xingguo Jia, Boshi Yu, Zhengwei Qi, & Haibing Guan. *GiantVM: A Type-II Hypervisor Implementing Many-to-one Virtualization*. *16th ACM SIGPLAN/SIGOPS International Conference on Virtual Execution Environments (VEE '20)*, Mar 2020, pp. 30–44. [ACM DOI (`10.1145/3381052.3381324`)](https://doi.org/10.1145/3381052.3381324) | [GiantVM Turing Slide Deck PDF](https://giantvm.github.io/slides/giantvm-turing.pdf)
14. Dirk Schmidl, Christian Terboven, Andreas Wolf, Dieter an Mey, & Christian Bischof. *How to scale Nested OpenMP Applications on the ScaleMP vSMP Architecture*. *IEEE International Conference on Cluster Computing (Cluster 2010)*, Sept 2010, pp. 29–37. [Cluster 2010 Slides PDF](https://pdfs.semanticscholar.org/5b3c/767168df783c7e64b67c42647a1d5505b7dc.pdf)
15. Fangnuo Wu, Jingsheng Yan, Mingkai Dong, Wenjun Cai, Jingwei Xu, Tong Xin, & Haibo Chen. *StarfishOS: Revisiting Single System Image on CXL with State-Partitioned Microkernel*. *32nd ACM SIGOPS Symposium on Operating Systems Principles (SOSP '26)*, Sept–Oct 2026. [SOSP '26 Paper PDF (IPADS)](https://ipads.sjtu.edu.cn/zh/publications/sosp26-wu.pdf)
16. Yizhou Shan, Yutong Huang, Yilun Chen, & Yiying Zhang. *LegoOS: A Disseminated, Distributed OS for Hardware Resource Disaggregation*. *13th USENIX Symposium on Operating Systems Design and Implementation (OSDI '18)*, Oct 2018, pp. 69–87. [USENIX OSDI '18 Page](https://www.usenix.org/conference/osdi18/presentation/shan)
17. Ho-Ren Chuang (Virginia Tech Systems Software Research Group). *On Optimizing and Leveraging Distributed Shared Memory for High Performance, Resource Aggregation, and Cache-coherent Heterogeneous-ISA Processors* (`PuzzleHype` / `PopHype` / `Xfetch` / `MWPF`, Doctoral Dissertation, June 2022). [Persistent Handle (`10919/110968`)](http://hdl.handle.net/10919/110968)
18. Matthew Chapman & Gernot Heiser. *vNUMA: A Virtual Shared-Memory Multiprocessor*. *2009 USENIX Annual Technical Conference (USENIX ATC '09)*, June 2009. [USENIX Full Paper PDF](https://www.usenix.org/event/usenix09/tech/full_papers/chapman/chapman.pdf)
19. Philippe Nicolas. *ScaleMP Sold to SAP Last June*. *StorageNewsletter*, Oct 5, 2021. [StorageNewsletter Report](https://www.storagenewsletter.com/2021/10/05/scalemp-sold-to-sap-last-june/)
20. Ike Nassi. *Advances in Virtualization In Support of In-Memory Big Data Applications (TidalScale)*. *High Performance Transaction Systems (HPTS '15)*, Sept 2015. [HPTS 2015 Presentation PDF](http://hpts.ws/papers/2015/tidalscale.pdf)
21. Antonio Neri (Hewlett Packard Enterprise). *Combining a Relevant Strategy with Strong Execution to Deliver a Record-Setting Q1 Performance* (confirming HPE Dec 2022 TidalScale acquisition, Mar 2, 2023). [HPE Newsroom Blog](https://www.hpe.com/us/en/newsroom/blog-post/2023/03/combining-a-relevant-strategy-with-strong-execution-to-deliver-a-record-setting-q1-performance.html)
22. Kartik Gopalan, Rohit Kugve, Hardik Bagdi, Yaohui Hu, Daniel Williams, & Nilton Bila. *Multi-Hypervisor Virtual Machines: Enabling an Ecosystem of Hypervisor-level Services (Span)*. *2017 USENIX Annual Technical Conference (USENIX ATC '17)*, July 2017, pp. 235–249 (also USPTO `US9798567B2`). [USENIX ATC '17 Page](https://www.usenix.org/conference/atc17/technical-sessions/presentation/gopalan)
23. Antonio Barbalace, Marina Sadini, Saif Ansary, Christopher Jelesnianski, Akshay Ravichandran, Cagil Kendir, Alastair Murray, Binoy Ravindran, & Rob Lyerly. *Popcorn: Bridging the Programmability Gap in Heterogeneous-ISA Platforms* (`EuroSys '15`, Article 29) and *Breaking the Boundaries in Heterogeneous-ISA Datacenters* (`ASPLOS '17`). [ACM DOI (`10.1145/2741948.2741962`)](https://doi.org/10.1145/2741948.2741962) | [ASPLOS '17 PDF](https://www.ssrg.ece.vt.edu/papers/asplos2017_submission.pdf)
24. David Margery, Geoffroy Vallée, Renaud Lottiaux, Christine Morin, & Jean-Yves Berthou. *Kerrighed: A SSI Cluster OS Running OpenMP*. INRIA Research Report `RR-4947`, Oct 2003. [HAL-INRIA PDF](https://inria.hal.science/inria-00071632v1/document)
25. Richard Ferri & Brian J. Watson. *Introducing the OpenSSI Project*. *Sys Admin / Dr. Dobb's*, Vol. 12, Issue 13, Aug 2003. [Article Mirror](https://jacobfilipp.com/DrDobbs/articles/SA/v12/i13/a2.htm)
26. Amnon Barak, Oren La'adan, & Amnon Shiloh. *Scalable Cluster Computing with MOSIX for LINUX* (1999) and Renaud Lottiaux et al., *OpenMosix, OpenSSI and Kerrighed: a comparative study* (IRISA `PI-1656`, 2004). [Columbia CS PDF](http://www.cs.columbia.edu/~orenl/papers/mosix4linux.pdf)
27. Moshe Bar. *openMosix Project Closure Notice* (March 1, 2008). [SourceForge Archive](https://openmosix.sourceforge.net/)
28. Cong Wang (Multikernel Technologies Inc.). *Multikernel Goes Open Source: Community-First Innovation* & *Performance, Measured (`mklinux`)* (2025–2026). [Multikernel Blog](https://multikernel.io/2025/09/18/multikernel-goes-open-source/) | [Multikernel Performance Page](https://multikernel.io/performance.html)
29. Tong Xing, Antonio Barbalace, Cong Xiong, Tianrui Wei, April Sanchez, Binoy Ravindran, & Jonathan Balkind. *Stramash: A Fused-Kernel Design Operating System for Cache-Coherent, Heterogeneous-ISA Platforms*. *30th ACM ASPLOS '25*, Vol. 2, Mar–Apr 2025, pp. 1172–1188. [Edinburgh Pure PDF](https://www.pure.ed.ac.uk/ws/portalfiles/portal/498937713/XingEtalASPLOS2025StramashAFused-KernelDesignOperatingSystem.pdf)
30. Cloud Native Computing Foundation (CNCF). *KubeVirt Live Migration Mastery: Network Transparency with Kube-OVN* (March 20, 2025). [CNCF Blog](https://www.cncf.io/blog/2025/03/20/kubevirt-live-migration-mastery-network-transparency-with-kube-ovn/)
31. Youngmoon Lee, Hasan Al Maruf, Mosharaf Chowdhury, Asaf Cidon, & Kang G. Shin. *Hydra: Resilient and Highly Available Remote Memory*. *20th USENIX Conference on File and Storage Technologies (FAST '22)*, Feb 2022, pp. 181–198. [USENIX FAST '22 Page](https://www.usenix.org/conference/fast22/presentation/lee)
32. SeaweedFS Project (Chris Lu & contributors). *SeaweedFS: Distributed Object Store, File System, and Data Lake Storage Engine* (2026). [SeaweedFS Repository & Benchmarks](https://github.com/seaweedfs/seaweedfs/blob/master/README.md)
33. Ceph Foundation / Ceph Contributors. *Ceph Storage Cluster Architecture, CephFS, and RBD Documentation*. [Ceph Cluster Architecture Docs](https://docs.ceph.com/en/latest/architecture/storage-cluster/)
34. Deuxfleurs Association. *Garage Design Goals, Internals, and Read-After-Write Consistency* (2023–present). [Garage Design Goals](https://garagehq.deuxfleurs.fr/documentation/design/goals/)
35. CernVM Team (CERN). *CernVM File System (CernVM-FS) Overview & FUSE Passthrough Documentation*. [CernVM-FS Overview](https://cvmfs.readthedocs.io/en/2.9/cpt-overview/) | [FUSE Passthrough Docs](https://cvmfs.readthedocs.io/en/latest/cpt-fuse-passthrough/)
36. Neil Brown & The Linux Kernel Development Community. *Overlay Filesystem (`Documentation/filesystems/overlayfs.rst`)*. [Kernel `overlayfs.rst`](https://www.kernel.org/doc//Documentation/filesystems/overlayfs.rst)
37. Juicedata, Inc. (Jerry Cai et al.). *JuiceFS Architecture, Client Cache, and Writeback Acceleration Documentation* (2025–2026). [JuiceFS Architecture](https://juicefs.com/docs/community/architecture/) | [JuiceFS Writeback Analysis](https://juicefs.com/en/blog/solutions/juicefs-write-acceleration)
38. Linux Containers / Incus Project. *Incus 6.7 Release Announcement (Automatic Cluster Re-balancing) & Cluster Management Documentation* (2024–2026). [Incus 6.7 Release](https://linuxcontainers.org/incus/news/2024_11_15_19_49.html) | [Incus Cluster Management Docs](https://linuxcontainers.org/incus/docs/main/howto/cluster_manage/)
39. Alexandru Agache, Marc Brooker, Andreea Florescu, Alexandra Iordache, Anthony Liguori, Rolf Neugebauer, Phil Piwonka, & Diana-Maria Popa. *Firecracker: Lightweight Virtualization for Serverless Applications*. *17th USENIX Symposium on Networked Systems Design and Implementation (NSDI '20)*, Feb 2020, pp. 419–434. [USENIX NSDI '20 Page](https://www.usenix.org/conference/nsdi20/presentation/agache)
40. Cloud Hypervisor / Linux Foundation (`rust-vmm`). *Cloud Hypervisor: Open-Source Rust VMM for Modern Cloud Workloads* (v55.0, 2026). [Cloud Hypervisor Repository](https://github.com/cloud-hypervisor/cloud-hypervisor)
41. Kata Containers / OpenInfra Foundation. *Kata Containers Architecture 4.0 & Virtualization Design Documentation* (2025–2026). [Kata Architecture 4.0](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture_4.0/architecture.md)
42. QEMU Project Developers. *QEMU Migration Framework, Postcopy Migration, and Live Block Operations Documentation*. [QEMU Main Migration](https://www.qemu.org/docs/master/devel/migration/main.html) | [QEMU Postcopy](https://www.qemu.org/docs/master/devel/migration/postcopy.html) | [QEMU Live Block Operations](https://qemu-project.gitlab.io/qemu/interop/live-block-operations.html)
43. Kubernetes SIG Apps (Janet Kuo & Justin Santa Barbara). *Agent Sandbox (`kubernetes-sigs/agent-sandbox`)* (2025–2026). [Agent Sandbox Repository](https://github.com/kubernetes-sigs/agent-sandbox)
44. Jialiang Huang, Teng Ma, Zheng Liu, Sixing Lin, Kang Chen, Jinlei Jiang, Xia Liao, Yingdi Shan, Yongwei Wu, Ning Zhang, Mengting Lu, Tao Ma, Haifeng Gong, & Mingxing Zhang. *TrEnv-X: Transparently Share Serverless Execution Environments Across Different Functions and Nodes* (`arXiv:2509.09525v2`, Mar 2026; accepted at *ACM TOCS*). [arXiv Abstract (`2509.09525`)](https://arxiv.org/abs/2509.09525)
45. Proxmox Server Solutions GmbH. *Proxmox VE Cluster Manager (`pvecm`) Documentation* (Proxmox VE 9.3.1, Nov 2026). [Proxmox VE `pvecm` Docs](https://pve.proxmox.com/pve-docs/chapter-pvecm.html)
46. Proxmox Server Solutions GmbH. *Proxmox Datacenter Manager (PDM 1.0–1.2.1) Documentation* (2025–2026). [PDM Introduction Docs](https://pdm.proxmox.com/docs/introduction.html)
47. Johannes Weiner & The Linux Kernel Development Community. *PSI - Pressure Stall Information (`Documentation/accounting/psi.rst`)*. [Kernel PSI Documentation](https://docs.kernel.org/accounting/psi.html)
48. Juncheng Gu, Youngmoon Lee, Yiwen Zhang, Mosharaf Chowdhury, & Kang G. Shin. *Efficient Memory Disaggregation with INFINISWAP*. *14th USENIX NSDI '17*, Mar 2017, pp. 649–667. [USENIX NSDI '17 Page](https://www.usenix.org/conference/nsdi17/technical-sessions/presentation/gu)
49. Emmanuel Amaro, Christopher Branner-Augmon, Zhihong Luo, Amy Ousterhout, Marcos K. Aguilera, Aurojit Panda, Sylvia Ratnasamy, & Scott Shenker. *Can Far Memory Improve Job Throughput? (Fastswap)*. *15th EuroSys '20*, Apr 2020. [EuroSys '20 Paper PDF](https://amyousterhout.com/papers/cfm_eurosys20.pdf)
50. AT&T Bell Laboratories / Plan 9 Foundation. *Plan 9 Programmer's Manual — `cpu(1)` (cpu – connection to CPU server)*. [`cpu(1)` Manpage](https://9p.io/magic/man2html/1/cpu)
51. AT&T Bell Laboratories / Plan 9 Foundation. *Plan 9 Programmer's Manual — `factotum(4)` (factotum, fgui – authentication agent)*. [`factotum(4)` Manpage](https://9p.io/magic/man2html/4/factotum)
52. AT&T Bell Laboratories / Plan 9 Foundation. *Plan 9 Programmer's Manual — `intro(5)` (introduction to the Plan 9 File Protocol, 9P)*. [`9P intro(5)` Manpage](https://9p.io/magic/man2html/5/intro)
53. Linux man-pages & Kernel Development Community. *`seccomp_unotify(2)` — Seccomp user-space notification mechanism*. [`seccomp_unotify(2)` Manpage](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
54. Xingda Wei, Fangming Lu, Tianxia Wang, Jinyu Gu, Yuhan Yang, Rong Chen, & Haibo Chen. *No Provisioned Concurrency: Fast RDMA-codesigned Remote Fork for Serverless Computing (MITOSIS)*. *17th USENIX OSDI '23*, July 2023, pp. 497–517. [USENIX OSDI '23 Page](https://www.usenix.org/conference/osdi23/presentation/wei-rdma)
55. Zizheng Guo, Yanqing Zhang, Nathaniel Pinckney, Cunxi Yu, & Brucek Khailany. *TimeTravelContainer: A Live Forking Sandbox for Stateful Agent Exploration* (`arXiv:2611.32255v1`, Nov 2026). [arXiv HTML (`2611.32255v1`)](https://arxiv.org/html/2611.32255v1)
56. CRIU Project. *CRIU Documentation: What Cannot Be Checkpointed & TCP Connection C/R*. [CRIU Limitations Overview](https://criu.org/What_cannot_be_checkpointed) | [CRIU TCP Connection Docs](https://criu.org/TCP_connection)
57. CRIU GitHub Issue Tracker (`#2131`). *`io_uring` checkpoint failure (`anon_inode:[io_uring]`)*. [CRIU Issue `#2131`](https://github.com/checkpoint-restore/criu/issues/2131)
58. CRIU GitHub Issue Tracker (`#1430`). *`systemd` nested UTS namespace checkpoint failure*. [CRIU Issue `#1430`](https://github.com/checkpoint-restore/criu/issues/1430)
59. Linux man-pages & Kernel Development Community. *`sock_diag(7)` — obtaining information about sockets (`NETLINK_SOCK_DIAG`)*. [`sock_diag(7)` Manpage](https://man7.org/linux/man-pages/man7/sock_diag.7.html)
60. eBPF Docs Contributors & Linux Kernel Community. *Program Type `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`*. [eBPF Docs: `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/)
61. Microsoft (Visual Studio Code). *Remote Development using SSH & Port Forwarding Documentation* (updated Dec 2026). [VS Code Remote - SSH](https://code.visualstudio.com/docs/remote/ssh)
62. MetalBear. *mirrord Architecture & Port Forwarding Documentation* (updated Dec 2026). [`mirrord` Architecture](https://metalbear.com/mirrord/docs/reference/architecture)
63. Brendan Cully, Geoffrey Lefebvre, Dutch Meyer, Mike Feeley, Norm Hutchinson, & Andrew Warfield. *Remus: High Availability via Asynchronous Virtual Machine Replication*. *5th USENIX NSDI '08*, Apr 2008, pp. 161–174. [USENIX NSDI '08 Page](https://www.usenix.org/conference/nsdi-08/remus-high-availability-asynchronous-virtual-machine-replication)
64. YaoZu Dong, Wei Ye, YunHong Jiang, Ian Pratt, ShiQing Ma, Jian Li, & HaiBing Guan. *COLO: COarse-grained LOck-stepping Virtual Machines for Non-stop Service*. *4th ACM SoCC '13*, Oct 2013, pp. 1–16; and *Upstream QEMU COLO System Documentation*. [COLO Publication Record](https://www.researchgate.net/publication/259016214_COLO_COarse-grained_LOck-stepping_Virtual_Machines_for_Non-stop_Service) | [QEMU COLO Docs](https://www.qemu.org/docs/master/system/qemu-colo.html)
65. Richard Günther & The Linux Kernel Development Community. *Kernel Support for miscellaneous Binary Formats (`Documentation/admin-guide/binfmt-misc.rst` / `CONFIG_BINFMT_MISC_BPF`)*. [Kernel `binfmt-misc.rst`](https://www.kernel.org/doc/Documentation/admin-guide/binfmt-misc.rst)
66. FEX-Emu Team. *FEX-Emu: Emulate x86 Programs on ARM64* & *The Scourge of x86 Emulation*. [FEX GitHub](https://github.com/FEX-Emu/FEX) | [FEX x86-TSO Deep Dive](https://fex-emu.com/Scourge-of-emulation/)
67. Sébastien Chevalier (`ptitSeb`), Xiongchuan Tan, Yang Liu, Yangyu Chen, Xiaoyi Liu, & Haohuan Fu. *Box64: Linux Userspace x86_64 Emulator* & *Practical and Efficient x86-64 Emulation on RISC-V* (*21st EuroSys '26*, Apr 2026). [Box64 GitHub](https://github.com/ptitSeb/box64) | [Box64 EuroSys '26 Abstract](https://www.thuhpgc.net/publication/tan-2026/)
68. Open Container Initiative (Linux Foundation). *OCI Image Specification (v1.1.1), Runtime Specification (v1.3.0), and Distribution Specification (v1.1.1)* (2025–2026). [OCI Image Spec](https://specs.opencontainers.org/image-spec/) | [OCI Runtime Spec](https://github.com/opencontainers/runtime-spec) | [OCI Distribution Spec](https://github.com/opencontainers/distribution-spec)
69. containerd (`stargz-snapshotter`). *eStargz: Standard-Compatible Extension to OCI/Docker Image Layer Format*. [eStargz Format Spec](https://github.com/containerd/stargz-snapshotter/blob/main/docs/estargz.md)
70. Dragonfly OSS / CNCF. *Nydus: Dragonfly Container Image Service (Nydus v3 / RAFS)* (2026). [Nydus Repository](https://github.com/dragonflyoss/nydus/blob/main/README.md)
71. The Linux Kernel Development Community. *USB/IP protocol (`Documentation/usb/usbip_protocol.rst`, v1.1.1)*. [Kernel USB/IP Docs](https://docs.kernel.org/usb/usbip_protocol.html)
72. José Duato, Antonio J. Peña, Federico Silla, Rafael Mayo, Enrique S. Quintana-Ortí, & Javier Prades. *Flexible Access to CUDA Accelerators from Xen Virtual Machines in InfiniBand Clusters using rCUDA* (*ACM PPoPP '16*) and *GPU-Job Migration: the rCUDA Case* (*IEEE TPDS*, 2019). [PPoPP '16 Preprint PDF](https://riunet.upv.es/bitstreams/18c77fae-a2e4-4224-8f0c-bb2ee2a72640/download) | [IEEE TPDS '19 Migration PDF](https://riunet.upv.es/bitstreams/3fecd1f2-d0c4-4182-829d-91bfdb40cc4b/download)
73. Sidero Labs. *Talos Linux v1.14 Architecture & Philosophy Documentation* (2026). [Talos v1.14 Architecture](https://docs.siderolabs.com/talos/v1.14/learn-more/architecture)
74. Linux Containers / IncusOS Contributors. *IncusOS Documentation* (Dec 2026). [IncusOS Docs](https://linuxcontainers.org/incus-os/docs/main/)
