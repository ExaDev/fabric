# Wire indices

Hosts, guests and VMM workers of different versions talk to each other, so an index never gets another meaning. Each table has every index of one type up to the highest that anything holds:

- **used**: the source has it.
- **reserved for** an issue: a branch for that issue has it and has not landed. That branch changes it to used.
- **retired**: a release had it for something that is gone. It is never used again.
- **free**: nothing ever used it.

A new variant or field takes a free index or the one after the last row. When its branch is not the next to land, its row goes to the integration branch first, as reserved for its issue, so that no other branch takes the same index. An index of a field inside a variant or in any other type has no row here.

`cargo run -p xtask -- check-docs` compares the tables with the source.

## `DaemonControlReq`

In `crates/fabric-node/src/daemon.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `Status` | used |
| 1 | `Peers` | used |
| 2 | `JoinPeer` | used |
| 3 | `CasPut` | used |
| 4 | `CasGet` | used |
| 5 | `ExecRemote` | used |
| 6 | `Shutdown` | used |
| 7 | `VmBoot` | used |
| 8 | `VmList` | used |
| 9 | `VmSnapshot` | used |
| 10 | `VmStop` | used |
| 11 | `RoamingUntether` | used |
| 12 | `RoamingTether` | used |
| 13 | `AdoptPath` | used |
| 14 | `AdoptWatch` | used |
| 15 | `HostPreemptPoll` | used |
| 16 | `VmWait` | used |
| 17 | `VmBootInteractive` | used |
| 18 | `VmExec` | used |
| 19 | `VmShell` | used |
| 20 | `VmPing` | used |
| 21 | `VmBootFleet` | used |
| 22 | `VmMigrate` | used |
| 23 | `VmDiskSync` | used |
| 24 | `VmTcpProxy` | used |
| 25 | `VmSizing` | used |
| 26 | `VmShadowEnable` | used |
| 27 | `VmShadowStatus` | used |
| 28 | `VmShadowPromote` | used |
| 29 | `VmTestLevel0Paging` | used |
| 30 | `EnrollPeer` | used |
| 31 | `RevokePeer` | used |
| 32 | `ListEnrolledPeers` | used |
| 33 | `PoolStatus` | used |
| 34 | `PoolExec` | used |
| 35 | `VmResizeLive` | used |
| 36 | `VmSignal` | used |
| 37 | `PlanBorrowDrain` | used |
| 38 | `VmReplaceSecrets` | used |
| 39 | `VmAttachBind` | used |
| 40 | `VmPublishPort` | used |
| 41 | `ProxyRoutePut` | used |
| 42 | `ProxyRouteRemove` | used |
| 43 | `ProxyRoutes` | used |
| 44 | `StackMember` | used |
| 45 | `RegisterPrincipal` | used |
| 46 | `IssueEnrolmentChallenge` | used |
| 47 | `ProveEnrolment` | used |
| 48 | `TransferMachine` | used |
| 49 | `RevokeMachine` | used |
| 50 | `MachineCertificate` | used |
| 51 | `SetMachineBudget` | used |
| 52 | `SetMachinePools` | used |
| 53 | `ReplacePrincipalKeyset` | used |
| 54 | `MachinePolicy` | used |
| 55 | `PrincipalKeyset` | used |
| 56 | `VaultStates` | used |
| 57 | `VmDetachBind` | used |
| 58 | `GrantRead` | used |
| 59 | `ReadRecords` | used |
| 60 | `AdoptAgent` | used |
| 61 | `ExportTelemetry` | used |
| 62 | `TelemetryExport` | used |
| 63 | `ReportUplinkQuota` | used |
| 64 | `VmDormant` | used |
| 65 | `VmCaptureTemplate` | used |
| 66 | `VmRetireTemplate` | used |
| 67 | `VmScaleFrom` | used |
| 68 | `OfferPeering` | used |
| 69 | `AcceptPeering` | used |
| 70 | `PeeringGrants` | used |
| 71 | `GangReserve` | used |
| 72 | `GangRelease` | used |
| 73 | `PutWorkloadGroups` | used |
| 74 | `WorkloadGroups` | used |

## `DaemonControlResp`

In `crates/fabric-node/src/daemon.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `Status` | used |
| 1 | `Peers` | used |
| 2 | `Joined` | used |
| 3 | `CasPutAck` | used |
| 4 | `CasData` | used |
| 5 | `Exec` | used |
| 6 | `Ack` | used |
| 7 | `Error` | used |
| 8 | `VmInfo` | used |
| 9 | `VmList` | used |
| 10 | `VmSnapshotted` | used |
| 11 | `Untethered` | used |
| 12 | `Tethered` | used |
| 13 | `Adopted` | used |
| 14 | `Mutations` | used |
| 15 | `PreemptSignals` | used |
| 16 | `VmOutput` | used |
| 17 | `VmPong` | used |
| 18 | `GuestExec` | used |
| 19 | `StreamReady` | used |
| 20 | `VmMigrated` | used |
| 21 | `VmDiskSynced` | used |
| 22 | `VmSizing` | used |
| 23 | `VmShadowStatus` | used |
| 24 | `VmLevel0Paging` | used |
| 25 | `EnrolledPeers` | used |
| 26 | `PoolStatus` | used |
| 27 | `PoolExecResult` | used |
| 28 | `BorrowDrainPlan` | used |
| 29 | `ProxyRouteChanged` | used |
| 30 | `ProxyRoutes` | used |
| 31 | `StackMember` | used |
| 32 | `VmPortPublished` | used |
| 33 | `EnrolmentChallenge` | used |
| 34 | `EnrolmentProof` | used |
| 35 | `MachineCertificate` | used |
| 36 | `MachinePolicy` | used |
| 37 | `PrincipalKeyset` | used |
| 38 | `VaultStates` | used |
| 39 | | free |
| 40 | `ReadGrant` | used |
| 41 | `Records` | used |
| 42 | `TelemetryExport` | used |
| 43 | `VmTemplate` | used |
| 44 | `PeeringGrants` | used |
| 45 | `GangReserved` | used |
| 46 | `WorkloadGroups` | used |

## `PeerFrameOp`

In `crates/fabric-node/src/daemon.rs`.

| Index | Name | State |
|---|---|---|
| 1 | `PeerHello` | used |
| 2 | `PeerHelloAck` | used |
| 3 | `CasPutChunk` | used |
| 4 | `CasGetChunk` | used |
| 5 | `ExecRun` | used |
| 6 | `ExecResult` | used |
| 7 | `Ack` | used |
| 8 | `Error` | used |
| 9 | `VmBootRemote` | used |
| 10 | `VmListRemote` | used |
| 11 | `VmPingRemote` | used |
| 12 | `VmExecRemote` | used |
| 13 | `VmStopRemote` | used |
| 14 | `VmShellRemote` | used |
| 15 | `WorkspacePackRemote` | used |
| 16 | `WorkspaceHydrateRemote` | used |
| 17 | `PeerList` | used |
| 18 | `PeerTcpTunnel` | used |
| 19 | `WorkspaceSyncPush` | used |
| 20 | `GpuDispatchRemote` | used |
| 21 | `LoopbackRouteSync` | retired |
| 22 | `ExecBinaryRemote` | used |
| 23 | `RootfsBlockHashes` | used |
| 24 | `RootfsWriteBlocks` | used |
| 25 | `RootfsReadBlocks` | used |
| 26 | `CasHasChunks` | used |
| 27 | `CasPutChunkBatch` | used |
| 28 | `CasGetChunkBatch` | used |
| 29 | `DurableDiskPutShard` | used |
| 30 | `DurableDiskGetShard` | used |
| 31 | `DurableDiskCommitRoot` | used |
| 32 | `DurableDiskGetRoot` | used |
| 33 | `VmTcpProxy` | used |
| 34 | `ClusterLeaseSync` | used |
| 35 | `SwapPutExtent` | retired |
| 36 | `SwapGetExtent` | retired |
| 37 | `SwapDiscardExtent` | retired |
| 38 | `PipeCutThrough` | used |
| 39 | `UdpExchangeRemote` | used |
| 40 | `UnixConnectRemote` | used |
| 41 | `GpuCudaRpc` | retired |
| 42 | `GpuMetalCompute` | retired |
| 43 | `GpuMetalComputeMulti` | retired |
| 44 | `LiveMigBegin` | used |
| 45 | `LiveMigRamPages` | used |
| 46 | `LiveMigCutover` | used |
| 47 | `ShadowEpochPush` | used |
| 48 | `ShadowPromote` | used |
| 49 | `WitnessLeaseVote` | used |
| 50 | `CoreVmmMigBegin` | used |
| 51 | `CoreVmmMigRamPages` | used |
| 52 | `CoreVmmMigCutover` | used |
| 53 | `CoreVmmShadowEpochPush` | used |
| 54 | `CoreVmmNetBridge` | used |
| 55 | `CoreVmmTestPaging` | used |
| 56 | `VmMigrateRemote` | used |
| 57 | `VmExecProcessRemote` | used |
| 58 | `VmShellProcessRemote` | used |
| 59 | `VmSignalRemote` | used |
| 60 | `ExecRunProcess` | used |
| 61 | `ExecBinaryProcessRemote` | used |
| 62 | `ExecNotStarted` | used |
| 63 | `VmExecRootRemote` | used |
| 64 | `VmShellRootRemote` | used |
| 65 | `VmExecPidNamespaceRemote` | used |
| 66 | `VmShellPidNamespaceRemote` | used |
| 67 | `VmExecJoinPidNamespaceRemote` | used |
| 68 | `VmShellJoinPidNamespaceRemote` | used |
| 69 | `ExecRunProcessInput` | used |
| 70 | `VaultKey` | used |
| 71 | `VaultStore` | used |
| 72 | `VaultShare` | used |
| 73 | `ListenerSync` | used |
| 74 | `SwapShardPut` | used |
| 75 | `SwapShardGet` | used |
| 76 | `SwapShardDiscard` | used |
| 77 | `SwapEpoch` | used |
| 78 | `SwapHandover` | used |
| 79 | `StackMember` | used |
| 80 | `UsageReceiptCounterSign` | used |
| 81 | `GpuSession` | used |
| 82 | `VaultReshare` | used |
| 83 | `TunnelKeyWanted` | used |
| 84 | `TunnelKey` | used |
| 85 | `SessionShare` | used |
| 86 | `ReadRecords` | used |
| 87 | `LeaseRenewal` | used |
| 88 | `WalStore` | used |
| 89 | `WalStoreBackground` | used |
| 90 | `VmDormantRemote` | used |
| 91 | `SessionWake` | used |
| 92 | `PeeringOffer` | used |
| 93 | `PeeringAccept` | used |
| 94 | `LedgerCheckpoint` | used |
| 95 | `RamByDigest` | used |
| 96 | `LeaseAsk` | used |
| 97 | `WorkspaceLatest` | used |
| 98 | `GangMember` | used |
| 99 | `DeviceAttach` | used |
| 100 | `ShadowWorkspace` | used |

## `PeerMeta`

In `crates/fabric-node/src/daemon.rs`.

| Index | Name | State |
|---|---|---|
| 1 | `node_name` | used |
| 2 | `host_id` | used |
| 3 | `hw_pubkey` | used |
| 4 | `os` | used |
| 5 | `arch` | used |
| 6 | `clock_source` | used |
| 7 | `listen_addr` | used |
| 8 | `runtimes` | used |
| 9 | `gpus` | used |
| 10 | `default_kernel` | used |
| 11 | `default_initrd` | used |
| 12 | `cpu_cores` | used |
| 13 | `mem_total_bytes` | used |
| 14 | `default_rootfs` | used |
| 15 | `underlays` | used |
| 16 | `mem_free_bytes` | used |
| 17 | `psi_mem_some_avg10_bp` | used |
| 18 | `psi_cpu_some_avg10_bp` | used |
| 19 | `warm_slots_ready` | used |
| 20 | `capabilities` | used |
| 21 | `guests` | used |
| 22 | `fabric_id` | used |
| 23 | `tunnel` | used |
| 24 | `storage_domain` | used |
| 25 | `core_vmm` | used |
| 26 | `wifi_interfaces` | used |
| 27 | `site` | used |
| 28 | `power_domain` | used |
| 29 | `asn` | used |

## `ClusterVmLease`

In `crates/fabric-node/src/failover.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `vm_name` | used |
| 1 | `wg_vip` | used |
| 2 | `owner_host_id` | used |
| 3 | `owner_node` | used |
| 4 | `owner_arch` | used |
| 5 | `epoch` | used |
| 6 | `fencing_token` | used |
| 7 | `lease_ttl_ms` | used |
| 8 | `standby_shadow_node` | used |
| 9 | `latest_disk_root` | used |
| 10 | `workspace_id` | used |
| 11 | `persistent` | used |
| 12 | `unmodified` | used |
| 13 | `enable_gpu` | used |
| 14 | `vcpus` | used |
| 15 | `memory_bytes` | used |
| 16 | `active_vm_id_hex` | used |
| 17 | `workspace_manifest_cbor` | used |
| 18 | `phase` | used |

## `ClusterLeaseSyncPayload`

In `crates/fabric-node/src/daemon_m16.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `leases` | used |
| 1 | `vips` | used |
| 2 | `decided` | used |
| 3 | `groups` | used |
| 4 | `endpoints` | used |

## `GuestAgentReq`

In `crates/fabric-schema/src/guest_rpc.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `Ping` | used |
| 1 | `Exec` | used |
| 2 | `ShellStart` | used |
| 3 | `TcpDial` | used |
| 4 | `Shutdown` | used |
| 5 | `ExecIsolated` | used |
| 6 | `TcpDialResumable` | used |
| 7 | `FsQuiesce` | used |
| 8 | `SetOnlineVcpus` | used |
| 9 | `Telemetry` | used |
| 10 | `ExecProcess` | used |
| 11 | `ShellStartProcess` | used |
| 12 | `Signal` | used |
| 13 | `ExecIsolatedProcess` | used |
| 14 | `InRoot` | used |
| 15 | `InPidNamespace` | used |
| 16 | `JoinPidNamespace` | used |
| 17 | `ReplaceSecrets` | used |
| 18 | `AttachBind` | used |
| 19 | `SetActiveVcpus` | used |
| 20 | | free |
| 21 | `AdvanceRootfs` | used |
| 22 | `RotateIdentity` | used |
| 23 | `DetachBind` | used |
| 24 | `ConfigureNetwork` | used |
| 25 | `JoinFabric` | used |
| 26 | `FreezeWorkloads` | used |
| 27 | `ThawWorkloads` | used |
| 28 | `PrepareTemplate` | used |
| 29 | `Diverge` | used |
| 30 | `RequestAddresses` | used |

## `GuestAgentResp`

In `crates/fabric-schema/src/guest_rpc.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `Pong` | used |
| 1 | `ExecResult` | used |
| 2 | `StreamReady` | used |
| 3 | `Ack` | used |
| 4 | `Error` | used |
| 5 | `Telemetry` | used |
| 6 | | free |
| 7 | | free |
| 8 | `RootfsAdvanced` | used |

## `GuestFleetReq`

In `crates/fabric-schema/src/guest_rpc.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `FleetStatus` | used |
| 1 | `FleetExec` | used |
| 2 | `FleetTcpConnect` | used |
| 3 | `WorkspaceSync` | used |
| 4 | `GpuDispatch` | used |
| 5 | `DnsResolve` | used |
| 6 | `LoopbackSync` | used |
| 7 | `FleetExecBinary` | used |
| 8 | `SwapWrite` | used |
| 9 | `SwapRead` | used |
| 10 | `SwapDiscard` | used |
| 11 | `PipeExec` | used |
| 12 | `FleetUdpExchange` | used |
| 13 | `FleetUnixConnect` | used |
| 14 | `CudaRpc` | used |
| 15 | `MetalCompute` | used |
| 16 | `SwapStream` | used |
| 17 | `MetalComputeMulti` | used |
| 18 | `ClusterHeadroom` | used |
| 19 | `PoolStatus` | used |
| 20 | `PoolExec` | used |
| 21 | `FleetExecProcess` | used |
| 22 | `FleetExecBinaryProcess` | used |
| 23 | `FleetSignal` | used |
| 24 | `PoolExecProcess` | used |
| 25 | `PipeExecProcess` | used |
| 26 | `OtlpStream` | used |
| 27 | `RootfsImage` | used |
| 28 | `EgressStream` | used |
| 29 | `FleetExecInWorkspace` | used |
| 30 | `FleetExecGpu` | used |

## `GuestFleetResp`

In `crates/fabric-schema/src/guest_rpc.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `Peers` | used |
| 1 | `ExecResult` | used |
| 2 | `StreamReady` | used |
| 3 | `WorkspaceSynced` | used |
| 4 | `GpuResult` | used |
| 5 | `Error` | used |
| 6 | `DnsResolved` | used |
| 7 | `LoopbackRoutes` | used |
| 8 | `SwapData` | used |
| 9 | `SwapAck` | used |
| 10 | `UdpReply` | used |
| 11 | `CudaRpcResult` | used |
| 12 | `MetalComputeResult` | used |
| 13 | `MetalComputeMultiResult` | used |
| 14 | `ClusterHeadroom` | used |
| 15 | `PoolStatus` | used |
| 16 | `PoolExecResult` | used |
| 17 | `NotStarted` | used |
| 18 | `Ack` | used |
| 19 | `PoolExecProcessResult` | used |
| 20 | `DeviceAttached` | used |

## `CoreVmmWorkerReq`

In `crates/fabric-vmm/src/core_vmm/protocol.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `Ping` | used |
| 1 | `HostProfile` | used |
| 2 | `Boot` | used |
| 3 | `Pause` | used |
| 4 | `Resume` | used |
| 5 | `EnableDirtyLog` | used |
| 6 | `TakeDirtyRamPages` | used |
| 7 | `Snapshot` | used |
| 8 | `Restore` | used |
| 9 | `TestLevel0Paging` | used |
| 10 | `SetShadowLiveActive` | used |
| 11 | `Shutdown` | used |
| 12 | `DumpRamLive` | used |
| 13 | `TakeDirtyRamDelta` | used |
| 14 | `SnapshotDelta` | used |
| 15 | `ResizeMemory` | used |
| 16 | `SetBalloon` | used |
| 17 | `MemoryStatus` | used |
| 18 | `AttachShare` | used |
| 19 | `DetachShare` | used |
| 20 | `HoldFrames` | used |
| 21 | `SetCpuBudget` | used |
| 22 | `TakeWorkspaceChanges` | used |

## `CoreVmmWorkerResp`

In `crates/fabric-vmm/src/core_vmm/protocol.rs`.

| Index | Name | State |
|---|---|---|
| 0 | `Ack` | used |
| 1 | `HostProfile` | used |
| 2 | `DirtyPages` | used |
| 3 | `SnapshotDone` | used |
| 4 | `PagingReport` | used |
| 5 | `Error` | used |
| 6 | `DirtyDeltaDone` | used |
| 7 | `MemoryStatus` | used |
| 8 | `RamDumped` | used |
| 9 | `WorkspaceChanges` | used |
