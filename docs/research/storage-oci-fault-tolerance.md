# Primary-Source Research Notes: Disaggregated Storage & Memory, OCI/MicroVM Sandboxes, and Live Migration / Fault Tolerance

*Verification constraint: All titles, authors/organizations, venues, years, URLs, and technical/quantitative metrics below are taken directly from primary sources searched and browsed during this session (as of December 15, 2026).*

---

## 1. Disaggregated / Erasure-Coded Memory & WAN-Tolerant Storage

### 1.1 Hydra (Erasure-Coded Disaggregated Memory)
- **Title:** *Hydra : Resilient and Highly Available Remote Memory*
- **Authors / Organization:** Youngmoon Lee (Hanyang University), Hasan Al Maruf, Mosharaf Chowdhury (University of Michigan), Asaf Cidon (Columbia University), Kang G. Shin (University of Michigan)
- **Venue / Year:** 20th USENIX Conference on File and Storage Technologies (FAST '22), Feb 22–24, 2022, Santa Clara, CA, pp. 181–198, ISBN `978-1-939133-26-7`
- **Verified URLs:**
  - Presentation & Abstract: https://www.usenix.org/conference/fast22/presentation/lee
  - Full Paper PDF: https://www.usenix.org/system/files/fast22-lee.pdf
- **Key Technical & Quantitative Takeaways:**
  1. **Per-4 KB-page online erasure coding over one-sided RDMA:** Encodes 4 KB pages using Reed-Solomon `(k, r)` (default `k=8, r=2`) via AVX/ISA instructions (>4 GB/s per core for 8+2), eliminating disk-backup bottlenecks while achieving **1.25× memory overhead** (1.6× lower than 2× replication) and single-digit microsecond access latency.
  2. **Speculative asynchronous parity writes & late-binding reads:** Keeps parity off the write critical path via asynchronous one-sided RDMA writes + RDMA MR deregistration on reads after the first `k` of `k+A` (`A=1`) parallel fragment reads complete, guarding against straggler/stale overwrites. Outperforms SOTA remote memory by up to **4.35×** under 50% local memory, improves latency/throughput by **64.78× / 20.61×** over SSD backup, and improves median page-in latency over Infiniswap+SSD by **1.79×**.
  3. **Correlated failure resilience (`CodingSets`):** Places slab replicas across disjoint `(k+r+l)` extended coding groups, reducing the probability of multi-node correlated data loss by ~**10×** relative to naive random placement.

### 1.2 Infiniswap (Decentralized RDMA Memory Disaggregation)
- **Title:** *Efficient Memory Disaggregation with INFINISWAP*
- **Authors / Organization:** Juncheng Gu, Youngmoon Lee, Yiwen Zhang, Mosharaf Chowdhury, Kang G. Shin (University of Michigan)
- **Venue / Year:** 14th USENIX Symposium on Networked Systems Design and Implementation (NSDI '17), Mar 27–29, 2017, Boston, MA, pp. 649–667, ISBN `978-1-931971-37-9`
- **Verified URLs:**
  - Presentation & Abstract: https://www.usenix.org/conference/nsdi17/technical-sessions/presentation/gu
  - Full Paper PDF: https://www.usenix.org/system/files/conference/nsdi17/nsdi17-gu.pdf
- **Key Technical & Quantitative Takeaways:**
  1. **Kernel virtual swap block device (`/dev/infiniswap0`):** (~3,500 LOC in Linux 3.13 + userspace daemon) partitions swap space into **1 GB slabs** (`HeadRoom = 8 GB`, `HotSlab = 20` req/s EWMA) mapped to remote machines via power-of-two-choices and reclaimed via decentralized batch eviction (`E+E'`), requiring **zero remote CPU** on the RDMA data path (whereas Mellanox `nbdX` saturated 6 vCPUs).
  2. **Synchronous RDMA + async disk fallback:** Performs synchronous one-sided `RDMA WRITE`/`READ` backed asynchronously to local disk via `stackbd`, delivering **2×–4× higher raw bandwidth** than `nbdX`.
  3. **Application impact:** Across VoltDB, Memcached, PowerGraph, GraphX, and Spark, improves throughput by **4× (0.94× min)–15.4× (7.8× median)**, improves median and tail latencies up to **5.4×** and **61×**, and raises cluster memory utilization by **1.47×**.

### 1.3 Fastswap (Frontswap-Integrated Far Memory)
- **Title:** *Can Far Memory Improve Job Throughput?*
- **Authors / Organization:** Emmanuel Amaro, Christopher Branner-Augmon, Zhihong Luo, Amy Ousterhout (UC Berkeley), Marcos K. Aguilera (VMware Research), Aurojit Panda (NYU), Sylvia Ratnasamy, Scott Shenker (UC Berkeley & ICSI)
- **Venue / Year:** Fifteenth European Conference on Computer Systems (EuroSys '20), Apr 27–30, 2020, Heraklion, Greece, 16 pp., DOI `10.1145/3342195.3387522`
- **Verified URLs:**
  - Paper PDF: https://amyousterhout.com/papers/cfm_eurosys20.pdf
  - Source Code: https://github.com/clusterfarmem/fastswap
- **Key Technical & Quantitative Takeaways:**
  1. **Minimal Frontswap + cgroup reclaim offloading:** Uses a ~300 LOC Linux 4.11 Frontswap patch + 1,200 LOC RDMA driver coupled with cgroup v1 memory control and a CFM memory-time scheduler; offloads cgroup direct reclaim (62–85% of kernel time at 50% far memory) to a dedicated core with `α=8 MB` headroom.
  2. **Queue-pair isolation & polling:** Dedicates two RDMA QPs per core to isolate demand page faults from 8-page prefetch reads (eliminating head-of-line blocking) and polls fault completions instead of paying ≥10 µs interrupt latency.
  3. **Fabric performance:** Achieves **<5 µs** remote page access latency, **10 Gbps (1 thread)** and **25 Gbps (multi-thread)** throughput (**1.51×** and **2.54×** faster than diskless Infiniswap), and ~**10%** rack-level throughput gain when repurposing a compute node into far memory for memory-heavy workloads.

### 1.4 JuiceFS (POSIX over Pluggable Metadata + Object Storage)
- **Title / Scope:** *JuiceFS Architecture, Client Cache, and Writeback Acceleration Documentation*
- **Organization / Authors:** Juicedata, Inc. (Architecture & Cache Docs; Write Acceleration Engineering Blog by Jerry Cai, Sept 11, 2025)
- **Publication / Year:** JuiceFS Community Documentation & Engineering Blog (2025–2026)
- **Verified URLs:**
  - Architecture: https://juicefs.com/docs/community/architecture/
  - Cache Guide: https://juicefs.com/docs/community/guide/cache/
  - Writeback Analysis: https://juicefs.com/en/blog/solutions/juicefs-write-acceleration
- **Key Technical & Quantitative Takeaways:**
  1. **Decoupled metadata & chunk-slice-block layout:** Separates a transactional Metadata Engine (Redis, TiKV, MySQL/MariaDB, PostgreSQL, SQLite) from immutable object storage and FUSE/SDK/S3/CSI clients. Files split into **64 MB Chunks** -> variable continuous-write **Slices** (read top-to-bottom and compacted asynchronously on fragmentation) -> immutable **4 MB Blocks** (up to 16 MB).
  2. **Client caching & consistency model:** Uses `--buffer-size=300` MiB write buffers and `--cache-size=102400` MiB local NVMe read caches (`--free-space-ratio=0.1`). Community Edition enforces **close-to-open consistency** via 1 s passive metadata TTL caches (`--attr-cache=1`, `--entry-cache=1`, `--dir-entry-cache=1`), whereas Enterprise adds active client cache invalidation.
  3. **Synchronous commit vs. `--writeback` trade-off:** Normal writes flush blocks to object storage *before* committing metadata; `--writeback` stages blocks locally in `<cache-dir>/<UUID>/rawstaging/` and commits metadata immediately for async upload (cutting 10,000 small-file creations from ~2 min to **<10 s**, response **<5 s**), but breaks cross-node close-to-open consistency and risks data loss if the node is destroyed before flush.

### 1.5 SeaweedFS (Distributed Blob, Erasure-Coded Warm Storage & Filer)
- **Title:** *SeaweedFS: Distributed Object Store, File System, and Data Lake Storage Engine*
- **Organization / Author:** SeaweedFS Project (Chris Lu / `chrislusf` & contributors), Apache-2.0
- **Publication / Year:** Official GitHub Repository Documentation (2026)
- **Verified URL:**
  - Repository & Benchmarks: https://github.com/seaweedfs/seaweedfs/blob/master/README.md
- **Key Technical & Quantitative Takeaways:**
  1. **O(1) single-seek read path off the master:** Raft-3 Master servers manage volume placement rather than per-file metadata; Volume servers pack blobs into append-only volumes (up to **8 TB**) with only **16 bytes RAM** index and **40 bytes disk** metadata per file, enabling **O(1) single-seek** reads even for warm volumes background-converted to erasure coding.
  2. **Pluggable POSIX Filer & Cloud Drive writeback:** Stateless Filer/S3 gateways map hierarchical directories into external KV/SQL stores (LevelDB, RocksDB, SQLite, PostgreSQL, TiKV, FoundationDB) and expose FUSE, S3, WebDAV, and Iceberg; Cloud Drive caches remote cloud buckets locally with asynchronous writeback.
  3. **Verified single-node throughput/latency:** On 1 M × 1 KB files (`weed benchmark`, concurrency 16), delivers **15,708 writes/s** (0.8 ms p50, 2.6 ms p99) and **47,019 random reads/s** (0.3 ms p50, 0.7 ms p99); mixed S3 `warp` benchmarks reach **3,302.88 MiB/s** (~3.2 GiB/s).

### 1.6 Ceph (RADOS, CephFS, and RBD)
- **Title:** *Ceph Storage Cluster Architecture, CephFS, RBD, and librados Documentation*
- **Organization:** Ceph Foundation / Ceph Authors and Contributors
- **Publication / Year:** Upstream Ceph Documentation (`latest`)
- **Verified URLs:**
  - Cluster Architecture: https://docs.ceph.com/en/latest/architecture/storage-cluster/
  - CephFS: https://docs.ceph.com/en/latest/cephfs/
  - RBD: https://docs.ceph.com/en/latest/rbd/
  - librados Intro: https://docs.ceph.com/en/latest/rados/api/librados-intro/
- **Key Technical & Quantitative Takeaways:**
  1. **CRUSH-based deterministic placement:** RADOS (BlueStore OSDs + MON + MGR) computes object placement pseudo-randomly via **CRUSH** with zero central metadata lookup table; RBD, CephFS, and RGW stripe workloads into **4 MiB objects** by default.
  2. **Direct data-plane I/O with MDS/RBD controls:** CephFS isolates POSIX directory/inode state in a dedicated metadata RADOS pool managed by MDS daemons while clients read/write data directly to OSDs. RBD (`krbd` / `librbd`) provides thin clones, exclusive locks with unresponsive-client blocklisting, persistent SSD read-only and write-log caches, live cross-pool/cluster image migration, and async journal/snapshot mirroring.
  3. **WAN/failure caveats for an execution fabric:** OSD/topology churn triggers CRUSH backfill/rebalancing traffic, and dropping active OSDs below pool `min_size` stalls guest block I/O completely—making Ceph ill-suited as a single stretched cluster across high-latency WAN links without per-site clusters + async mirroring.

### 1.7 CernVM-FS (Content-Addressable HTTP/CDN Read-Only POSIX FS)
- **Title:** *CernVM File System (CernVM-FS) Overview & FUSE Passthrough Documentation*
- **Organization:** CernVM Team (CERN)
- **Publication / Year:** CernVM-FS Documentation (v2.9 / v2.12 / `latest`)
- **Verified URLs:**
  - Overview: https://cvmfs.readthedocs.io/en/2.9/cpt-overview/
  - Release 2.12 Docs: https://cvmfs.readthedocs.io/en/2.12/
  - FUSE Passthrough: https://cvmfs.readthedocs.io/en/latest/cpt-fuse-passthrough/
- **Key Technical & Quantitative Takeaways:**
  1. **WAN-tolerant HTTP/CDN POSIX distribution:** Exposes a read-only `/cvmfs` namespace over outgoing HTTP/S3 through untrusted Squid/CDN caches using immutable content-addressed deduplicated files, SQLite Merkle-tree catalogs, and cryptographic hash verification.
  2. **Atomic publication & offline resilience:** Publishes changes atomically via a union filesystem on a Stratum 0 publisher replicated to Stratum 1 mirrors, with aggressive local disk caching and offline mode—ideal for immutable toolchain, rootfs, and model-weight distribution.
  3. **Kernel FUSE Passthrough bypass:** On **Linux ≥6.17 + libfuse ≥3.17**, `CVMFS_FUSE_PASSTHROUGH=on` lets `cvmfs2`/watchdog register cached backing files directly with the kernel so non-chunked file reads bypass the userspace FUSE daemon on the hot path.

### 1.8 Garage (Geo-Distributed CRDT S3 Object Store)
- **Title:** *Garage Design Goals, Internals, and Read-After-Write Consistency*
- **Organization:** Deuxfleurs Association
- **Publication / Year:** Garage Documentation & Engineering Blog (2023–present)
- **Verified URLs:**
  - Design Goals: https://garagehq.deuxfleurs.fr/documentation/design/goals/
  - Internals: https://garagehq.deuxfleurs.fr/documentation/design/internals/
  - Read-After-Write Consistency: https://garagehq.deuxfleurs.fr/blog/2023-12-preserving-read-after-write-consistency/
- **Key Technical & Quantitative Takeaways:**
  1. **Consensus-free WAN geo-distribution:** Explicitly avoids Raft/Paxos, erasure coding, and POSIX semantics; relies on a Dynamo-style ring KV store with **CRDTs** and **2-of-3 read/write quorums** (preference order: self -> local zone -> lowest-latency peer) for small multi-site deployments.
  2. **Scoped consistency guarantees:** Guarantees strong **read-after-write consistency** for objects (`PutObject` / `GetObject` / `ListObjects`)—including across cluster layout changes via explicit layout-update trackers added in v0.9.0—while leaving buckets/access-key metadata eventually consistent.
  3. **Garbage collection timings:** Deletes CRDT tombstones via atomic CAS after a **24 h** safety delay and reclaims unreferenced data blocks after **10 min**.

---

## 2. OCI Standards, VM-Backed Containers, Lazy Pulling & Agent Sandboxes

### 2.1 Open Container Initiative (OCI) Specifications
- **Title:** *OCI Image Specification (v1.1.1), Runtime Specification (v1.3.0), and Distribution Specification (v1.1.1)*
- **Organization:** Open Container Initiative (Linux Foundation)
- **Publication / Year:** Official Specifications (v1.1.1 released Nov 2025; current GitHub repos 2025–2026)
- **Verified URLs:**
  - Image Spec: https://specs.opencontainers.org/image-spec/
  - Runtime Spec: https://github.com/opencontainers/runtime-spec
  - Distribution Spec: https://github.com/opencontainers/distribution-spec
- **Key Technical & Quantitative Takeaways:**
  1. **`image-spec` (v1.1.1):** Standardizes content-addressed **Image Manifests**, multi-arch **Image Indexes**, **Configs**, `tar+gzip` **Layers**, **Descriptors**, and generic **OCI Artifacts** (enabling non-rootfs payloads like eStargz TOCs, Nydus blobs, or VM kernels/snapshots to live in standard registries).
  2. **`distribution-spec` (v1.1.1):** Defines the registry HTTP v2 API, including byte-range (`Range`) blob fetches and artifact referrers—the primitive prerequisite for lazy block/chunk pulling.
  3. **`runtime-spec` (v1.3.0):** Defines the filesystem **Runtime Bundle** (`config.json`), lifecycle hooks, cgroups/namespaces, and explicit VM-backed sandbox extensions (`config-vm.md`) consumed by microVM shims like Kata.

### 2.2 Firecracker (Lightweight Rust MicroVM VMM)
- **Title:** *Firecracker: Lightweight Virtualization for Serverless Applications*
- **Authors / Organization:** Alexandru Agache, Marc Brooker, Andreea Florescu, Alexandra Iordache, Anthony Liguori, Rolf Neugebauer, Phil Piwonka, Diana-Maria Popa (Amazon Web Services)
- **Venue / Year:** 17th USENIX Symposium on Networked Systems Design and Implementation (NSDI '20), Feb 25–27, 2020, Santa Clara, CA, pp. 419–434, ISBN `978-1-939133-13-7`
- **Verified URLs:**
  - Presentation: https://www.usenix.org/conference/nsdi20/presentation/agache
  - Full Paper PDF: https://files.usenix.org/s3fs-public/cdn/nsdi20-paper-agache.pdf
- **Key Technical & Quantitative Takeaways:**
  1. **Radical minimalism & jailer isolation:** Written in ~**50k LOC** of Rust over Linux KVM (**96% smaller** than QEMU's >1.4M LOC); spawns 1 process per microVM inside `jailer` (chroot, namespaces, seccomp whitelist of **24 syscalls + 30 ioctls**) and omits BIOS, PCI, and host filesystem passthrough (offering `virtio-net`/`block` with token-bucket rate limiters and a Unix-socket REST API).
  2. **Density & startup performance:** Consumes **<5 MB memory overhead** per microVM, boots in **<125 ms**, and reaches up to **150 microVMs/sec/host**.
  3. **Production hardening & migration trade-off:** Production hosts disable SMT, enforce KPTI/IBPB/IBRS/SSBD, and forbid swap/KSM/shared backing files; the NSDI '20 architecture explicitly excludes live VM migration, prioritizing rapid cold start / snapshot-restore instead.

### 2.3 Kata Containers (Architecture 4.0 Rust Runtime)
- **Title:** *Kata Containers Architecture 4.0 & Virtualization Design Documentation*
- **Organization:** Kata Containers / OpenInfra Foundation
- **Publication / Year:** Upstream `main` Architecture Docs (2025–2026)
- **Verified URLs:**
  - Architecture 4.0: https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture_4.0/architecture.md
  - Virtualization Design: https://github.com/kata-containers/kata-containers/blob/main/docs/design/virtualization.md
- **Key Technical & Quantitative Takeaways:**
  1. **Unified single-binary async Rust shim:** Kata 4.0 consolidates the legacy multi-process Go shim + external VMM + external FUSE daemon into a single async Tokio Rust binary (`containerd-shim-kata-v2`) communicating with in-guest `kata-agent` over `vsock` / `hybrid-vsock`.
  2. **Integrated vs. External hypervisor modes:** Default **Integrated Mode** links **Dragonball VMM** plus `virtiofs` / `nydus` directly as in-process Rust library calls to slash IPC and memory overhead, whereas **External Mode** retains support for spawning QEMU, Cloud Hypervisor, or Firecracker with external `virtiofsd`/`nydusd` when QEMU live-migration or specialized device emulation is needed.

### 2.4 Cloud Hypervisor (`rust-vmm` Cloud VMM)
- **Title:** *Cloud Hypervisor: Open-Source Rust VMM for Modern Cloud Workloads*
- **Organization:** Cloud Hypervisor / Linux Foundation (`rust-vmm`), v55.0
- **Publication / Year:** Official Repository Documentation (2026)
- **Verified URL:**
  - Repository: https://github.com/cloud-hypervisor/cloud-hypervisor
- **Key Technical & Quantitative Takeaways:**
  1. **Modern cloud-focused Rust VMM:** 98.6% Rust VMM targeting 64-bit x86-64 and AArch64 (experimental riscv64) over **KVM (minimum host kernel 6.8)** and Microsoft Hypervisor (MSHV), supporting direct kernel and UEFI (`CLOUDHV.fd`) boot for Linux and Windows guests.
  2. **Rich hotplug & virtio surface:** Unlike Firecracker, supports CPU, memory, PCI, and **VFIO GPU/device passthrough hotplug**, `vhost-user`, and `virtio-{net, block, pmem, fs, vsock, mem}`.
  3. **Live migration & snapshot compatibility:** Supports snapshot/restore and live migration with **`n-2` version compatibility** (since v54) and **CPU profiles** (since v55) for heterogeneous host migration.

### 2.5 eStargz (Seekable OCI Gzip Layers)
- **Title:** *eStargz: Standard-Compatible Extension to OCI/Docker Image Layer Format*
- **Organization:** containerd (`stargz-snapshotter`)
- **Publication / Year:** Official Format Specification Documentation
- **Verified URL:**
  - Format Spec: https://github.com/containerd/stargz-snapshotter/blob/main/docs/estargz.md
- **Key Technical & Quantitative Takeaways:**
  1. **Backward-compatible seekable gzip:** Appends an `stargz.index.json` Table of Contents (TOC) (or stores an external `-esgztoc` artifact) indexed by a **51-byte RFC 1952 empty gzip footer**, remaining 100% compatible with unmodified OCI/Docker registries and runtimes.
  2. **HTTP Range lazy pulling & verification:** Uses standard registry `Range` requests to fetch only accessed chunks/files, verifying integrity via the `containerd.io/snapshot/stargz/toc.digest` annotation plus per-chunk `chunkDigest` hashes.
  3. **Workload-profiled prefetching:** Places hot startup files prior to a `.prefetch.landmark` entry so the snapshotter pulls the critical working set in a single HTTP request, cutting container cold-start stalls.

### 2.6 Nydus v3 (EROFS-Native Lazy Image & MicroVM Runtime)
- **Title:** *Nydus: Dragonfly Container Image Service (Nydus v3 / RAFS)*
- **Organization:** Dragonfly OSS / CNCF
- **Publication / Year:** Official Repository Documentation (2026)
- **Verified URL:**
  - Repository: https://github.com/dragonflyoss/nydus/blob/main/README.md
- **Key Technical & Quantitative Takeaways:**
  1. **EROFS-native chunk-group deduplication:** Nydus v3 splits files into content-defined **chunk groups (2 MiB default, zstd/LZ4, BLAKE3/CRC32C)** paired with a compact zstd bootstrap and `nydus optimize` `ondemand` blobs + Dragonfly P2P; achieves **96% global deduplication** across 120k+ SWE-rebench-v2 images (**71.7 TiB -> ~3 TiB** vs. OCI 20.8 TiB / 71%) and **9.4 s** PyTorch `24.10-py3` cold start (vs. 41.2 s in Nydus v2).
  2. **Modern Linux zero-copy backends:** Beyond FUSE and NBD, supports **`ublk`** (Linux ≥6.0), **`fileio`** (≥6.12), and **`fanotify`** (≥6.15, delivering **0.59 s / 1.38 s** Next.js cold starts at 0 / 50 ms RTT).
  3. **MicroVM integration (`nydus uffd` + `virtio-pmem`):** Serves EROFS blocks directly into guest physical memory via `userfaultfd` over `virtio-pmem` for Kata microVMs, cutting a 4.04 GB `openclaw` Kata E2E cold start from **22.62 s** (OCI) to **8.94 s remote / 6.21 s cached**.

### 2.7 `kubernetes-sigs/agent-sandbox` (Declarative Stateful Agent Primitives)
- **Title:** *Agent Sandbox & Running Agents on Kubernetes with Agent Sandbox*
- **Authors / Organization:** Kubernetes SIG Apps (`kubernetes-sigs/agent-sandbox`; blog by Janet Kuo, Justin Santa Barbara)
- **Venue / Year:** Kubernetes SIG Apps GitHub Repository (`v1.0.x` / `v1beta1`, 2025–2026; latest `v1.0.14` Dec 2026) & Official Kubernetes Blog (March 20, 2026)
- **Verified URLs:**
  - Repository: https://github.com/kubernetes-sigs/agent-sandbox
  - Roadmap: https://github.com/kubernetes-sigs/agent-sandbox/blob/main/roadmap.md
  - K8s Announcement Blog: https://kubernetes.io/blog/2026/03/20/running-agents-on-kubernetes-with-agent-sandbox/
- **Key Technical & Quantitative Takeaways:**
  1. **Singleton stateful CRD model (`v1beta1`):** Introduces `Sandbox` (stable DNS/network identity, PVC retention policies, scale-to-zero hibernation preserving PVC state, and `RuntimeClass` delegation to gVisor or Kata Containers), replacing awkward StatefulSet-of-1 + headless Service + PVC glue.
  2. **High-throughput warm pools:** Extensions `SandboxTemplate`, `SandboxWarmPool`, and `SandboxClaim` eliminate ~1 s+ pod-creation latency by pre-warming isolated pods; controller optimizations achieve **up to 300 sandboxes/sec** claim burst throughput (targeting 1,000+ claims/s and <50 ms claim latency on roadmap).
  3. **Sandbox Router for VM runtimes:** Includes `sandbox-router` (HTTP reverse proxy) specifically because runtimes like **Kata Containers and gVisor** do not support direct Kubernetes pod port-forwarding, pairing with Python (`k8s-agent-sandbox`) and Go SDKs.

### 2.8 TrEnv-X (Cross-Function / Cross-Node Sandbox Sharing & Page Deduplication)
- **Title:** *TrEnv-X: Transparently Share Serverless Execution Environments Across Different Functions and Nodes*
- **Authors / Organization:** Jialiang Huang, Teng Ma, Zheng Liu, Sixing Lin, Kang Chen, Jinlei Jiang, Xia Liao, Yingdi Shan, Yongwei Wu, Ning Zhang, Mengting Lu, Tao Ma, Haifeng Gong, Mingxing Zhang (Tsinghua University, Alibaba Group, Zhejiang University, Intel)
- **Venue / Year:** `arXiv:2509.09525v2` (Mar 21, 2026; accepted at **ACM Transactions on Computer Systems (TOCS)**, extending SOSP '24), DOI `10.48550/arXiv.2509.09525`
- **Verified URLs:**
  - arXiv Abstract: https://arxiv.org/abs/2509.09525
  - HTML Paper: https://arxiv.org/html/2509.09525v2
  - Code: https://github.com/kvcache-ai/TrEnv-X
- **Key Technical & Quantitative Takeaways:**
  1. **Cross-function sandbox repurposing (<10 ms):** Bypasses kernel setup bottlenecks (80 ms–10 s netns, 10–800 ms rootfs, 30–400 ms cgroup setup) by morphing idle containers across heterogeneous functions via CRIU `repurpose` in **<10 ms**.
  2. **Cross-node `mm-template` over CXL 2.0 MHD / RDMA:** Deduplicates read-only memory (24–90% of serverless accesses) across hosts into shared CXL/RDMA pools, yielding **7×–16× P99 latency speedups** over REAP/FaaSnap and **48% average peak memory savings** (CXL beats RDMA by up to 3.51× execution time).
  3. **LLM agent microVM optimization:** Addresses Cloud Hypervisor agent sandboxes (<25% CPU utilization and 500 MB + 500 MB double host/guest page caching) by combining **`virtio-pmem` + `mm-template` + shared browser state**, cutting memory consumption by up to **61%** and P99 latency by **58%** compared to E2B.

### 2.9 TTC / TimeTravelContainer (Live-Forking & Dehydration Sandbox)
- **Title:** *TimeTravelContainer: A Live Forking Sandbox for Stateful Agent Exploration*
- **Authors / Organization:** Zizheng Guo, Yanqing Zhang, Nathaniel Pinckney, Cunxi Yu, Brucek Khailany (NVIDIA Corporation)
- **Venue / Year:** `arXiv:2611.32255v1`, Nov 24, 2026
- **Verified URLs:**
  - HTML Paper: https://arxiv.org/html/2611.32255v1
  - Repository: https://github.com/NVlabs/TimeTravelContainer
- **Key Technical & Quantitative Takeaways:**
  1. **Rootless userspace-kernel live cloning:** Built on gVisor Sentry (seccomp on Linux ≥3.17, optional KVM, `Hypervisor.framework` on macOS 15.0+, WSL 2 on Windows), live-forks an entire running container—process tree, threads, file descriptors, network stack, **4 KiB CoW RAM**, and **userspace CoW filesystem via reflinks without FUSE**.
  2. **Dehydration & cross-node lazy remote fork:** Supports Pause, CoW-preserving Dehydrate / on-demand Rehydrate, and **1 MiB chunk-based cross-node lazy remote fork** so forked agent exploration branches can migrate across machines without eager full-RAM transfer.
  3. **Agent exploration speedups:** Cuts environment cloning by **84.1×** (86.5 s -> 1.03 s on MAGE) and **61.8×** (185.7 s -> 3.01 s on Innovus), reduces memory usage by **31–72%**, and delivers **1.7–9.4×** 10-call (up to **173×** single-call) speedups on EvoDRC/KLayout (reducing a 23.7 h JPEG exploration run to **2.5 h**).

### 2.10 MITOSIS (RDMA-Codesigned Remote Fork)
- **Title:** *No Provisioned Concurrency: Fast RDMA-codesigned Remote Fork for Serverless Computing*
- **Authors / Organization:** Xingda Wei, Fangming Lu, Tianxia Wang, Jinyu Gu, Yuhan Yang, Rong Chen, Haibo Chen (IPADS, Shanghai Jiao Tong University & Shanghai AI Lab)
- **Venue / Year:** 17th USENIX Symposium on Operating Systems Design and Implementation (OSDI '23), July 10–12, 2023, Boston, MA, pp. 497–517, ISBN `978-1-939133-34-2`
- **Verified URLs:**
  - Presentation: https://www.usenix.org/conference/osdi23/presentation/wei-rdma
  - Full Paper PDF: https://www.usenix.org/system/files/osdi23-wei-rdma.pdf
  - Source / Organization: https://github.com/ProjectMitosisOS
- **Key Technical & Quantitative Takeaways:**
  1. **OS-level two-phase `fork_prepare`/`fork_resume`:** A Rust Linux kernel module replaces heavyweight checkpoint-file serialization with compact KB-sized page-table, VMA, and FD descriptors shipped over FaSST RPC into SOCK lean containers.
  2. **One-sided RDMA demand paging via unused PTE bit:** Marks remote memory pages using unused x86-64 PTE bits `[58:52]` and faults pages on demand via one-sided `RDMA READ` over connectionless-illusion **RDMA DCT** (Dynamically Connected Transport).
  3. **Massive burst elasticity:** Remote-forks **10,000 containers across 5 machines in 0.86 s** (~**3 ms** remote startup vs. 24 ms optimized C/R and 1,000 ms cold start), slashing spiked P99 latency by **89%** with zero pre-provisioned concurrency and cutting FINRA stateful workflow runtime by **86%**.

---

## 3. Live Migration, WAN Virtualization, Fault Tolerance & Remote Capability Mechanisms

### 3.1 QEMU Live Migration (Pre-Copy, Post-Copy & `drive-mirror`)
- **Title:** *QEMU Migration Framework, Postcopy Migration, and Live Block Operations Documentation*
- **Organization:** QEMU Project Developers
- **Publication / Year:** Upstream QEMU `master` Documentation (covering QEMU 2.4–10.1+ features)
- **Verified URLs:**
  - Main Migration: https://www.qemu.org/docs/master/devel/migration/main.html
  - Postcopy: https://www.qemu.org/docs/master/devel/migration/postcopy.html
  - Live Block Operations: https://qemu-project.gitlab.io/qemu/interop/live-block-operations.html
- **Key Technical & Quantitative Takeaways:**
  1. **Pre-copy vs. Post-copy (`userfaultfd`):** Pre-copy iteratively transfers dirty RAM over TCP/Unix/RDMA/`multifd` channels before a stop-and-copy VMState switchover (risking non-convergence under high write rates); Post-copy (QEMU 2.5+) sends non-pageable `CMD_PACKAGED` device state, resumes vCPUs on the destination, and pulls pages on fault via Linux `userfaultfd`. QEMU 8.0 added `postcopy-preempt` (dedicated urgent page-fault channel) and QEMU 10.1 combines `multifd` pre-copy with post-copy.
  2. **Post-copy failure domain:** Transient network disruptions are recoverable via `postcopy-recover` (`migrate_pause` + resume), **but a hard source-host crash mid-post-copy permanently destroys the guest** because sole dirty state is split across two nodes.
  3. **Non-shared block migration (`drive-mirror` / `blockdev-mirror` + NBD):** Copies disks live to a destination QEMU NBD server without shared storage using `sync=full` (entire image), `sync=top` (active QCOW2 overlay), `sync=none` (delta only), or `sync=incremental` (since QEMU 2.4, using **persistent dirty bitmaps** so only blocks dirtied since the last checkpoint/mirror transfer—crucial for WAN VM re-homing).

### 3.2 Remus (Continuous Speculative VM Checkpointing & Output-Commit)
- **Title:** *Remus: High Availability via Asynchronous Virtual Machine Replication*
- **Authors / Organization:** Brendan Cully, Geoffrey Lefebvre, Dutch Meyer, Mike Feeley, Norm Hutchinson, Andrew Warfield (University of British Columbia & Citrix Systems)
- **Venue / Year:** 5th USENIX Symposium on Networked Systems Design and Implementation (NSDI '08), April 2008, San Francisco, CA, pp. 161–174
- **Verified URLs:**
  - Presentation: https://www.usenix.org/conference/nsdi-08/remus-high-availability-asynchronous-virtual-machine-replication
  - Full Paper PDF: https://www.usenix.org/events/nsdi08/tech/full_papers/cully/cully.pdf
- **Key Technical & Quantitative Takeaways:**
  1. **Output-commit problem solved via network & disk buffering:** Executes primary speculatively at up to **40 Hz (25 ms epochs)** (optimizing Xen suspend from 30–40 ms / up to 500 ms down to ~100 µs), while holding all outbound packets in a Linux `qdisc` egress buffer and buffering backup disk writes in RAM until the destination ACKs the full checkpoint—ensuring external clients never observe uncommitted speculative state. (Primary disk writes pass through for crash consistency.)
  2. **Throughput vs. latency cost:** Achieves ~**1 s failover** preserving live TCP connections, but imposes **31% / 52% / 80% / 103%** kernel-build slowdowns at 10 / 20 / 30 / 40 Hz and drops SPECweb2005 from 305 native to **<80 (~quarter speed)** due to **43–100 ms** output-commit buffering latency.
  3. **WAN / Split-brain fragility:** Active-passive Remus cannot safely span WANs or dual links without an external fencing/arbitration plane (or both halves risk diverging into active split-brain).

### 3.3 QEMU COLO (Coarse-Grained Lock-Stepping Active-Active Fault Tolerance)
- **Title:** *COLO: COarse-grained LOck-stepping Virtual Machines for Non-stop Service*
- **Authors / Organization:** YaoZu Dong, Wei Ye, YunHong Jiang, Ian Pratt, ShiQing Ma, Jian Li, HaiBing Guan (Shanghai Jiao Tong University, Intel Asia-Pacific R&D, Bromium Inc.)
- **Venue / Year:** Proceedings of the 4th Annual Symposium on Cloud Computing (SoCC '13), Oct 1–3, 2013, Santa Clara, CA, pp. 1–16, DOI `10.1145/2523616.2523630`
- **Verified URLs:**
  - Primary Record (ResearchGate full-text metadata): https://www.researchgate.net/publication/259016214_COLO_COarse-grained_LOck-stepping_Virtual_Machines_for_Non-stop_Service
  - DOI Citation Verification (IEEE CS Resilient Virtualization): https://www.computer.org/csdl/magazine/co/2024/02/10417780/1Ua1BgLGAta
  - Upstream QEMU COLO System Docs: https://www.qemu.org/docs/master/system/qemu-colo.html
- **Key Technical & Quantitative Takeaways:**
  1. **Output-similarity checkpoint suppression:** Runs primary (PVM) and secondary (SVM) VMs simultaneously in **active-active** mode with mirrored inbound requests; a `colo-compare` proxy compares PVM and SVM outbound packets and releases identical packets immediately *without* checkpointing, triggering memory + NBD `replication` disk resync only upon packet divergence.
  2. **Major throughput gains over Remus:** Eliminating periodic 25 ms checkpoints beats Remus by **64%** (FTP GET), **148%** (FTP PUT), and **69%** (WebBench), while hitting **85.5% of native peak** on PostgreSQL `pgbench`.
  3. **Resource & operational limits:** Doubles active CPU and memory consumption across PVM+SVM (often forcing lock-holder preemption under oversubscription), and upstream QEMU COLO docs explicitly note it lacks built-in automated heartbeat/failover fencing.

### 3.4 Proxmox Corosync Latency Bound & Proxmox Datacenter Manager (PDM 1.x)
- **Title:** *Proxmox VE Cluster Manager (`pvecm`) Documentation* & *Proxmox Datacenter Manager (PDM 1.0–1.2.1) Documentation / Release Announcement*
- **Organization:** Proxmox Server Solutions GmbH
- **Publication / Year:** Proxmox VE 9.3.1 Docs (Nov 25, 2026); PDM 1.0 Release (Dec 4, 2025) & PDM 1.2.1 Docs (Dec 2, 2026)
- **Verified URLs:**
  - Proxmox VE Corosync (`pvecm`): https://pve.proxmox.com/pve-docs/chapter-pvecm.html
  - PDM 1.0 Announcement: https://www.proxmox.com/en/about/company-details/press-releases/proxmox-datacenter-manager-1-0
  - PDM Docs (Intro / Guests / Remotes / Roadmap / Full PDF): https://pdm.proxmox.com/docs/introduction.html | https://pdm.proxmox.com/docs/guests.html | https://pdm.proxmox.com/docs/remotes.html | https://pdm.proxmox.com/docs/roadmap.html | https://pdm.proxmox.com/docs/proxmox-datacenter-manager.pdf
- **Key Technical & Quantitative Takeaways:**
  1. **Strict LAN latency wall in Corosync:** Proxmox VE's Corosync (`Kronosnet` UDP unicast) + `pmxcfs` requires **<5 ms network latency** across all cluster members; documentation warns clusters exceeding **>3 nodes at ~10 ms latency** are highly likely to fail, precluding stretched WAN clusters.
  2. **Loosely coupled WAN control plane (PDM 1.x):** Written in Rust (`proxmox-datacenter-api` + root `proxmox-datacenter-privileged-api` + Yew/Wasm UI, AGPLv3), PDM federates independent PVE clusters/nodes and PBS datastores as "remotes" over HTTPS without stretching Corosync—meaning PDM is never a datapath SPOF—and supports **cross-cluster VM live migration** across geographic sites (plus EVPN management, though stretched cross-cluster EVPN VNets remain on the 1.2.1 roadmap).
  3. **Trust-boundary caveat:** PDM cross-remote migration forwards PDM's target-remote API token directly to the source cluster *without restricting what the token can do on the target*, requiring mutual trust between source and target cluster administrators.

### 3.5 Incus `cluster.rebalance` & Cluster Healing
- **Title:** *Incus 6.7 Release Announcement (Automatic Cluster Re-balancing) & Cluster Management Documentation*
- **Organization:** Linux Containers / Incus Project
- **Publication / Year:** Incus 6.7 (Nov 15, 2024) & Incus `main` Docs (2024–2026)
- **Verified URLs:**
  - Incus 6.7 Release: https://linuxcontainers.org/incus/news/2024_11_15_19_49.html
  - Cluster Management Docs: https://linuxcontainers.org/incus/docs/main/howto/cluster_manage/
- **Key Technical & Quantitative Takeaways:**
  1. **Load-score-driven automatic rebalancing:** Periodically scores every cluster member using CPU-normalized 1-minute load average and available memory, comparing highest- vs. lowest-scored nodes and relocating instances when the percentage gap exceeds `cluster.rebalance.threshold`, bounded by `cluster.rebalance.batch`, `cluster.rebalance.cooldown`, and `cluster.rebalance.interval`.
  2. **VM-only live rebalance scope:** Only **live-migratable QEMU virtual machines** meeting all project/device constraints participate in automatic rebalancing (containers are excluded).
  3. **Shared-storage fencing requirement:** Automatic node failure evacuation (`cluster.healing_delay`) applies only to shared-storage instances without local devices; Incus requires an external daemon watching `cluster-member-offline` events to hard-power-cycle via BMC/PDU before `healing_delay` expires to avoid silent shared-disk corruption.

### 3.6 KubeVirt + Kube-OVN Live Migration Networking
- **Title:** *KubeVirt Live Migration Mastery: Network Transparency with Kube-OVN*
- **Organization / Venue:** CNCF Blog (March 20, 2025)
- **Verified URL:**
  - CNCF Blog: https://www.cncf.io/blog/2025/03/20/kubevirt-live-migration-mastery-network-transparency-with-kube-ovn/
- **Key Technical & Quantitative Takeaways:**
  1. **Seamless IP & session preservation across pods:** Kube-OVN preserves the Pod-bridge VM's exact IP address and active TCP/SSH sessions across worker nodes by binding the OVN logical port to **both source and target chassis** simultaneously during migration.
  2. **Sub-500 ms network cutover:** Pre-cutover ingress traffic replication to both chassis plus libvirt RARP activation upon destination switchover limits network interruption to **<0.5 s**.

### 3.7 CRIU Live Migration Limitations (Sockets, `io_uring`, FUSE, `systemd`)
- **Title:** *CRIU Documentation (`What cannot be checkpointed`, `TCP connection`, `LXC`) & Upstream Issues (`#2131`, `#1430`)*
- **Organization:** CRIU (Checkpoint/Restore In Userspace) Project
- **Publication / Year:** CRIU Wiki & GitHub Issue Tracker (2021–2026)
- **Verified URLs:**
  - Limitations Overview: https://criu.org/What_cannot_be_checkpointed
  - TCP Connection C/R: https://criu.org/TCP_connection
  - LXC & FUSE Note: https://criu.org/LXC
  - `io_uring` Failure (`#2131`): https://github.com/checkpoint-restore/criu/issues/2131
  - `systemd` Nested UTS Namespace (`#1430`): https://github.com/checkpoint-restore/criu/issues/1430
- **Key Technical & Quantitative Takeaways:**
  1. **Sockets & network coupling:** Live TCP C/R (`--tcp-established`) relies on kernel `TCP_REPAIR` (`TCP_REPAIR_QUEUE`, `TCP_QUEUE_SEQ`, `TCP_REPAIR_OPTIONS`, `TCP_TIMESTAMP` since Linux 3.5), requiring netfilter / `network-lock` packet dropping between dump and restore (to prevent peer `RST`s) and exact IP migration to the destination node. Sockets outside TCP/UDP/UNIX/packet/netlink, `CORK`-ed UDP sockets, and FDs passed over UNIX sockets (`#251`) fail dump.
  2. **`io_uring` incompatibility (`#2131`):** Open `io_uring` rings reliably abort dump (`Unknown ... (anon_inode:[io_uring])`, `Can't open ... mapfile link`, `Collect mappings failed with -1`), and maintainers note merely pausing submissions does not bypass the blocker while `io_uring` FDs/VMAs remain mapped.
  3. **FUSE, `systemd`, and external-state blockers:** FUSE filesystems cannot be dumped (`Error (mount.c:805): fusectl isn't empty`, requiring empty `/sys/fs/fuse/connections`); modern **`systemd`** containers spawning nested UTS namespaces abort with `Can't dump nested uts namespace` (`#1430`); and shared mountpoints, lazy-unmounted open files, `O_DIRECT` pipes, `ptrace` debuggers, and non-virtual char/block devices fail checkpointing.

### 3.8 `mirrord` & VS Code Remote Loopback / Port Forwarding
- **Title:** *mirrord Architecture & Port Forwarding Docs* (MetalBear); *Remote Development using SSH & Port Forwarding Docs* (Visual Studio Code)
- **Organizations:** MetalBear (`mirrord`); Microsoft (Visual Studio Code)
- **Publication / Year:** Official Documentation (updated Dec 2026)
- **Verified URLs:**
  - `mirrord` Architecture: https://metalbear.com/mirrord/docs/reference/architecture
  - `mirrord` Port Forwarding: https://metalbear.com/mirrord/docs/using-mirrord/port-forwarding
  - VS Code Remote - SSH: https://code.visualstudio.com/docs/remote/ssh
  - VS Code Port Forwarding: https://code.visualstudio.com/docs/debugtest/port-forwarding
- **Key Technical & Quantitative Takeaways:**
  1. **Userspace libc interposition (`mirrord`):** `mirrord-layer` (`LD_PRELOAD` `.so` on Linux, `DYLD_INSERT_LIBRARIES` `.dylib` on macOS) intercepts filesystem/network libc APIs in a local process and tunnels them via port-forwarding to `mirrord-agent`, a Rust Kubernetes Job entering the target pod's namespaces (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`). `mirrord port-forward` supports lazy TCP `-L` and reverse `-R` forwarding (no UDP).
  2. **Remote agent-side runtime (`VS Code Remote - SSH`):** Runs **VS Code Server** directly inside the remote host (requires kernel ≥3.10, `glibc ≥2.17`, `libstdc++ ≥3.4.18`—Alpine/musl unsupported) over an SSH tunnel so extensions/debuggers execute remotely while mapping remote services back to `localhost:<port>` (`LocalForward` or dynamic tunnel, with optional Unix domain socket listening for multi-tenant hosts).
  3. **Outbound-only relay (`VS Code Dev Tunnels`):** Built-in port forwarding establishes outbound HTTPS tunnels through Azure (`global.rel.tunnels.api.visualstudio.com`, private GitHub/Microsoft auth or public), avoiding inbound firewall openings, while the remote integrated browser proxies traffic directly to ports reachable only on the remote machine. (Dev tunnels' Port view currently exposes local services only, not directly forwarded remote-host services.)

### 3.9 `rCUDA` (RDMA GPU API Remoting & Live GPU-Job Migration)
- **Titles / Papers:**
  1. *rCUDA: Reducing the number of GPU-based accelerators in high performance clusters* (José Duato, Antonio J. Peña, Federico Silla, Rafael Mayo, Enrique S. Quintana-Ortí — **IEEE HPCS 2010**, DOI `10.1109/HPCS.2010.5547126`)
  2. *Flexible Access to CUDA Accelerators from Xen Virtual Machines in InfiniBand Clusters using rCUDA* (UPV GAP Group — **ACM PPoPP 2016**, DOI `10.1145/2851141.2851181`)
  3. *GPU-Job Migration: the rCUDA Case* (Javier Prades and Federico Silla — **IEEE Transactions on Parallel and Distributed Systems (TPDS)**, Vol. 30, No. 12, pp. 2718–2729, 2019, DOI `10.1109/TPDS.2019.2924433`)
- **Verified URLs:**
  - HPCS 2010 Abstract: https://www.researchgate.net/publication/220761308_rCUDA_Reducing_the_number_of_GPU-based_accelerators_in_high_performance_clusters
  - PPoPP 2016 / Xen VM IB Preprint PDF: https://riunet.upv.es/bitstreams/18c77fae-a2e4-4224-8f0c-bb2ee2a72640/download
  - IEEE TPDS 2019 GPU Migration PDF: https://riunet.upv.es/bitstreams/3fecd1f2-d0c4-4182-829d-91bfdb40cc4b/download
- **Key Technical & Quantitative Takeaways:**
  1. **Binary-compatible CUDA Runtime API remoting:** Client wrapper intercepts CUDA Runtime calls (supporting per-client isolated server GPU contexts over InfiniBand/RoCE RDMA Verbs or TCP/IP; excluding graphics interop, with partial UVM support), letting CPU-only VMs or containers share remote GPU pools concurrently.
  2. **Near-native overhead over InfiniBand:** In Xen VMs using SR-IOV IB VFs over FDR InfiniBand, rCUDA adds only **2.8% average overhead** vs. native (compared to **1.7%** for local PCI passthrough—~1% gap across LAMMPS, CUDA-MEME, CUDASW++, GPU-BLAST); on K20 + FDR IB across 5 real apps, overheads range from **-2.21%** (CUDASW++) and **2.14% / 3.35%** (GPUBLAST / CloverLeaf) to **7.4% / 9.81%** (CUDA-MEME / TeaLeaf).
  3. **Decoupled live GPU-job migration:** Tracks client allocations in a Memory Allocations Table and migrates GPU context transparently across cluster GPUs (synchronizing running kernels, performing direct GPU-to-GPU RDMA P2P copies—**91×** speedup on FDR and **128×** on EDR InfiniBand vs. 1 Gbps Ethernet—and supporting heterogeneous Kepler<->Pascal migration via PTX JIT / Fatbinaries).

### 3.10 Userspace Cross-ISA Binary Translation (`FEX-Emu` & `Box64`)
- **Titles / Sources:**
  1. *FEX-Emu: Emulate x86 Programs on ARM64* & *The Scourge of x86 Emulation* (FEX-Emu Team; MIT License; release `FEX-2612.1`)
  2. *Box64: Linux Userspace x86_64 Emulator with a Twist* (`ptitSeb` / Sébastien Chevalier & contributors; MIT License) & *Practical and Efficient x86-64 Emulation on RISC-V* (Xiongchuan Tan, Yang Liu, Sebastien Chevalier, Yangyu Chen, Xiaoyi Liu, Haohuan Fu — **21st EuroSys**, April 2026)
- **Verified URLs:**
  - FEX GitHub & RootFS/Thunks: https://github.com/FEX-Emu/FEX | https://wiki.fex-emu.com/index.php/Development:Setting_up_Library_Forwarding
  - FEX x86-TSO Deep Dive: https://fex-emu.com/Scourge-of-emulation/
  - Box64 GitHub & Manpage: https://github.com/ptitSeb/box64 | https://github.com/ptitSeb/box64/blob/main/docs/box64.pod
  - Box64 EuroSys '26 Abstract: https://www.thuhpgc.net/publication/tan-2026/
- **Key Technical & Quantitative Takeaways:**
  1. **RootFS + ThunkLibs (`FEX-Emu`) vs. Host-Library Wrapping (`Box64`):** `FEX-Emu` runs 32/64-bit x86 binaries on ARMv8.0+ (`FEAT_FP`, `FEAT_CRC32`) using an x86-64 RootFS (`FEXRootFSFetcher`) plus selective `ThunkLibs` forwarding for heavy APIs (OpenGL, Vulkan, redirecting X11 Display directly to avoid X11 data-symbol leakage); `Box64` targets ARM64, RV64, and LoongArch64 by wrapping native 64-bit host libraries (`libc`, `libm`, `SDL`, `OpenGL`, `Vulkan`) directly at function boundaries, achieving **5–10×** speedup via **DynaRec** (plus a 2 GiB compressed **DynaCache**), and **<40% average penalty** vs. native / **3.3×** faster than QEMU-TCG on RISC-V (EuroSys '26).
  2. **The x86-TSO memory-model tax:** Emulating x86 Total Store Ordering on weak ARM ordering via ARMv8.0 `load-acquire`/`store-release` stalls OOO load pipelining severely; ARMv8.3 `FEAT_LRCPC` (`RCpc`) restores aligned TSO load bandwidth, while Apple Silicon's hardware TSO mode toggle keeps unaligned store overhead near ~5% (vs. **50–70%** bandwidth drop from `DMB` backpatching on Cortex-X4/X925/Oryon-3). `Box64` defaults `STRONGMEM=0` for speed and activates targeted TSO barriers (`STRONGMEM=1..4`) selectively or for detected runtimes like `oneTBB`.
  3. **Unaligned atomics & split-locks:** `FEAT_LSE2` relaxes alignment only within **16-byte granules**, whereas x86 guarantees **64-byte cacheline atomicity** (matched on Qualcomm Oryon-3); cross-64B **split-locks** trigger expensive kernel-to-userspace signal traps (**~1,060 ns** on Cortex-X925 vs. **~209 ns** with Valve Steam Frame kernel patch on Cortex-X4, vs. 1.44 ns/660 ns native on Zen 4) and cannot be torn-free emulated with best-effort dual 64-bit CAS without kernel/hardware support.

### 3.11 Minimal Immutable OS Appliances (Talos Linux & IncusOS)
- **Titles:** *Talos Linux v1.14 Architecture & Philosophy Documentation* (Sidero Labs); *IncusOS Documentation* (Linux Containers / IncusOS Contributors)
- **Publication / Year:** Talos v1.14 Docs (2026); IncusOS Docs (updated Dec 5, 2026)
- **Verified URLs:**
  - Talos What Is / Architecture / Philosophy: https://docs.siderolabs.com/talos/v1.14/overview/what-is-talos | https://docs.siderolabs.com/talos/v1.14/learn-more/architecture | https://docs.siderolabs.com/talos/v1.14/learn-more/philosophy
  - IncusOS Docs: https://linuxcontainers.org/incus-os/docs/main/
- **Key Technical & Quantitative Takeaways:**
  1. **Zero-shell API-only attack surface:** Both **Talos Linux** (custom Go userspace from PID 1 `machined`, no `systemd`, no shell/SSH/GNU utils/busybox/package manager) and **IncusOS** (locked-down Debian 13 + `systemd` OS tooling, no local/remote shell) eliminate interactive SSH drift and manage nodes exclusively via **mutual-TLS gRPC (`talosctl`)** or an **authenticated REST API / Operations Center**.
  2. **Immutable cryptographically verified images & atomic upgrades:** Talos boots a signed **<80 MB SquashFS** rootfs loop-mounted into RAM with per-boot `/system` tmpfs bind-mounts, `overlayfs` on XFS `EPHEMERAL` (`/var`), KSPP hardening, and disabled loadable kernel modules; IncusOS enforces **UEFI Secure Boot**, **TPM 2.0 measurements**, **TPM-backed LUKS + ZFS full-disk encryption**, and signed **A/B partitions** (checking updates every 6 h, live-updating Incus daemon without disrupting running VMs/containers).
  3. **Purpose-built fabric separation:** Talos strips hosts down strictly to run Kubernetes + `etcd` + `containerd`, whereas IncusOS ships an integrated virtualization storage/SDN stack out of the box (ZFS, Ceph, Linstor, NVMe-over-TCP, Fibre Channel/Multipath, iSCSI, OVS/OVN, Tailscale, NetBird).

---

## Cross-Cutting Implications for a Distributed Linux Execution Fabric

1. **Separate control plane from data plane across WAN boundaries:** Corosync (`<5 ms` LAN limit) and synchronous Ceph RADOS / non-writeback FUSE object commits fail or stall over WAN RTTs. Follow **PDM** (loosely coupled remote federation), **JuiceFS / CernVM-FS / Nydus** (immutable content-addressed caches + local staging), and **Garage** (zone-local quorum preference) when spanning sites.
2. **Do not rely on CRIU for arbitrary Linux workloads:** `io_uring`, FUSE mounts, nested `systemd` UTS namespaces, and `TCP_REPAIR` IP/netfilter locking make process-level container live migration brittle for general dev/agent sandboxes. Prefer **VM-level live migration** (QEMU/Cloud Hypervisor + `drive-mirror` incremental dirty bitmaps + Kube-OVN dual-chassis RARP) or **userspace-kernel/CoW-snapshot sandboxes** (gVisor/TTC or Nydus+`virtio-pmem`/TrEnv-X).
3. **Cold-start vs. density trade-off converges on EROFS/`virtio-pmem` + warm pools:** Firecracker (`<5 MB`, `<125 ms`) and Kata 4.0 Integrated Mode minimize per-sandbox overhead, while Nydus v3 (`nydus uffd` + `virtio-pmem`, 96% dedup), `mm-template` (TrEnv-X), and `SandboxWarmPool` (`agent-sandbox`) eliminate rootfs pulling and host/guest page-cache duplication.
4. **Decouple capabilities cleanly:** Forward local dev traffic (`mirrord` / VS Code tunnels), GPU compute (`rCUDA` over RDMA), and cross-ISA binaries (`FEX-Emu` / `Box64` with TSO-aware caveats) over explicit RPC/API boundaries running atop immutable, shell-less node appliances (Talos / IncusOS).
