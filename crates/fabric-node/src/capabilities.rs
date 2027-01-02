//! What this daemon understands beyond the first form of its requests.
//!
//! A daemon that does not know a field skips it, and a client or peer cannot tell from the answer. The names here let it find out before it relies on one.

use crate::daemon::PeerFrameOp;
#[cfg(unix)]
use crate::daemon::DaemonControlReq;
#[cfg(unix)]
use fabric_traits::{FabricError, FabricResult};
#[cfg(unix)]
use minicbor::Decoder;
#[cfg(unix)]
use minicbor::data::Type;

/// Process state on `VmExec` and `VmShell`, and the environment of `VmShell`.
pub const PROCESS_STATE: &str = "process_state";
/// `VmSignal`, and the id on `VmExec` and `VmShell` that it names a command by.
pub const VM_SIGNAL: &str = "vm_signal";
/// `root` on `VmExec` and `VmShell`.
pub const EXEC_ROOT: &str = "exec_root";
/// `pid_namespace` on `VmExec` and `VmShell`.
pub const PID_NAMESPACE: &str = "pid_namespace";
/// `join_pid_namespace` on `VmExec` and `VmShell`.
pub const JOIN_PID_NAMESPACE: &str = "join_pid_namespace";
/// `PlanBorrowDrain`.
pub const PLAN_BORROW_DRAIN: &str = "plan_borrow_drain";
/// `owner` on `EnrollPeer`.
pub const ENROLL_OWNER: &str = "enroll_owner";
/// `signed` on `EnrollPeer`, and the requests that lead to it. An owner without it is refused.
pub const SIGNED_OWNERSHIP: &str = "signed_ownership";
/// `fabric` on `EnrollPeer` and `ProveEnrolment`.
pub const ENROLMENT_FABRIC: &str = "enrolment_fabric";
/// `TransferMachine`, `RevokeMachine` and `MachineCertificate`.
pub const MACHINE_ADMINISTRATION: &str = "machine_administration";
/// `SetMachineBudget`, `SetMachinePools`, `ReplacePrincipalKeyset`, `MachinePolicy` and `PrincipalKeyset`.
pub const OWNER_POLICY: &str = "owner_policy";
/// Process state and an id on commands that a peer runs in a warm microVM.
pub const OFFLOAD_PROCESS_STATE: &str = "offload_process_state";
/// Standard input on such a command.
pub const OFFLOAD_INPUT: &str = "offload_input";
/// `process` and `vm_id_hex` on `PoolExec`.
pub const POOL_PROCESS_STATE: &str = "pool_process_state";
/// `VmReplaceSecrets`.
pub const VM_SECRETS: &str = "vm_secrets";
/// `VmAttachBind`.
pub const VM_BINDS: &str = "vm_binds";
/// `VmPublishPort`.
pub const VM_PUBLISH: &str = "vm_publish";
/// `ProxyRoutePut`, `ProxyRouteRemove` and `ProxyRoutes`.
pub const PROXY_ROUTES: &str = "proxy_routes";
/// `VmDetachBind`, and targets of `VmAttachBind` below the `/dev` and `/sys` of a root file system, which commands find there.
pub const VM_UNBIND: &str = "vm_unbind";
/// `VaultStates`, and a new sharing of the secret of a route after a holder is revoked.
pub const VAULT_RESHARE: &str = "vault_reshare";
/// `network_namespace` on `VmBootInteractive`.
pub const VM_NETWORK_NAMESPACE: &str = "vm_network_namespace";
/// `StackMember`.
pub const STACK_MEMBER: &str = "stack_member";
/// Swap of a microVM, as shards in the memory of a peer or whole for the target of a migration.
pub const PEER_SWAP: &str = "peer_swap";
/// Counter-signs the usage receipts of the microVMs that it boots on a host of another owner.
pub const USAGE_RECEIPTS: &str = "usage_receipts";
/// GPU calls of a guest in a session of its own.
pub const GPU_SESSION: &str = "gpu_session";
/// Holds shares of the keys of sessions that joined the fabric on another host.
pub const SESSION_VAULTS: &str = "session_vaults";
/// `GrantRead` and `ReadRecords`.
pub const READ_RECORDS: &str = "read_records";
/// `AdoptAgent`, and `agent` in an egress route.
pub const AUTH_AGENT: &str = "auth_agent";
/// `ExportTelemetry`, `TelemetryExport` and `ReportUplinkQuota`.
pub const TELEMETRY_EXPORT: &str = "telemetry_export";
/// Preshared keys for the tunnel between two hosts.
pub const TUNNEL_KEYS: &str = "tunnel_keys";
/// Signs balance checkpoints with a host of another owner, so that both can reclaim the receipts between them.
pub const BALANCE_CHECKPOINTS: &str = "balance_checkpoints";
/// `OfferPeering`, `AcceptPeering` and `PeeringGrants`, and a tunnel to a host of another fabric under a grant.
pub const PEERING_GRANTS: &str = "peering_grants";
/// Votes on the lease renewals of `shadow_live` sessions.
pub const LEASE_RENEWALS: &str = "lease_renewals";
/// `VmDormant`, and dormant sessions that wake for a connection.
pub const DORMANT_SESSIONS: &str = "dormant_sessions";
/// Holds copies and shards of the journals of peers.
pub const WAL_JOURNAL: &str = "wal_journal";
/// Templates that clones of a microVM start from.
pub const VM_TEMPLATES: &str = "vm_templates";
/// Votes, as an authority, on who has a lease.
pub const LEASE_GRANTS: &str = "lease_grants";
/// Says what state of a shared workspace it has.
pub const WORKSPACE_LATEST: &str = "workspace_latest";
/// `GangReserve` and `GangRelease`, and room for a member of the gang of a peer.
pub const GANG_RESERVATIONS: &str = "gang_reservations";
/// Attaches a device to a session of another host, and makes no call of such a session without.
pub const DEVICE_ATTACH: &str = "device_attach";
/// Takes the digests of the pages of a microVM that moves in place of those it has.
pub const RAM_BY_DIGEST: &str = "ram_by_digest";
/// Keeps the workspace of a shadow as it was at the epoch of its memory.
pub const EPOCH_WORKSPACES: &str = "epoch_workspaces";
/// `PutWorkloadGroups` and `WorkloadGroups`.
pub const WORKLOAD_GROUPS: &str = "workload_groups";

/// A control request by its index, with the index of one of its fields, or `None` for the request itself.
type ControlAddition = (u32, Option<u64>);

/// Each name with the control requests and peer requests it stands for. Everything added to those since the list exists is in here.
const CAPABILITIES: &[(&str, &[ControlAddition], &[PeerFrameOp])] = &[
    (
        PROCESS_STATE,
        &[(18, Some(6)), (19, Some(6)), (19, Some(8))],
        &[PeerFrameOp::VmExecProcessRemote, PeerFrameOp::VmShellProcessRemote],
    ),
    (
        VM_SIGNAL,
        &[(18, Some(5)), (19, Some(7)), (36, None)],
        &[PeerFrameOp::VmSignalRemote],
    ),
    (
        EXEC_ROOT,
        &[(18, Some(7)), (19, Some(9))],
        &[PeerFrameOp::VmExecRootRemote, PeerFrameOp::VmShellRootRemote],
    ),
    (
        PID_NAMESPACE,
        &[(18, Some(8)), (19, Some(10))],
        &[PeerFrameOp::VmExecPidNamespaceRemote, PeerFrameOp::VmShellPidNamespaceRemote],
    ),
    (
        JOIN_PID_NAMESPACE,
        &[(18, Some(9)), (19, Some(11))],
        &[PeerFrameOp::VmExecJoinPidNamespaceRemote, PeerFrameOp::VmShellJoinPidNamespaceRemote],
    ),
    (PLAN_BORROW_DRAIN, &[(37, None)], &[]),
    (ENROLL_OWNER, &[(30, Some(1))], &[]),
    (
        SIGNED_OWNERSHIP,
        &[(30, Some(2)), (45, None), (46, None), (47, None)],
        &[],
    ),
    (ENROLMENT_FABRIC, &[(30, Some(3)), (47, Some(2))], &[]),
    (MACHINE_ADMINISTRATION, &[(48, None), (49, None), (50, None)], &[]),
    (OWNER_POLICY, &[(51, None), (52, None), (53, None), (54, None), (55, None)], &[]),
    (
        OFFLOAD_PROCESS_STATE,
        &[],
        &[
            PeerFrameOp::ExecRunProcess,
            PeerFrameOp::ExecBinaryProcessRemote,
            PeerFrameOp::ExecNotStarted,
        ],
    ),
    (OFFLOAD_INPUT, &[], &[PeerFrameOp::ExecRunProcessInput]),
    (POOL_PROCESS_STATE, &[(34, Some(3)), (34, Some(4))], &[]),
    (VM_SECRETS, &[(38, None)], &[]),
    (VM_BINDS, &[(39, None)], &[]),
    (VM_PUBLISH, &[(40, None)], &[PeerFrameOp::ListenerSync]),
    (
        PROXY_ROUTES,
        &[(41, None), (42, None), (43, None)],
        &[PeerFrameOp::VaultKey, PeerFrameOp::VaultStore, PeerFrameOp::VaultShare],
    ),
    (VM_UNBIND, &[(57, None)], &[]),
    (VAULT_RESHARE, &[(56, None)], &[PeerFrameOp::VaultReshare]),
    (VM_NETWORK_NAMESPACE, &[(17, Some(13))], &[]),
    (STACK_MEMBER, &[(44, None)], &[PeerFrameOp::StackMember]),
    (
        PEER_SWAP,
        &[],
        &[
            PeerFrameOp::SwapShardPut,
            PeerFrameOp::SwapShardGet,
            PeerFrameOp::SwapShardDiscard,
            PeerFrameOp::SwapEpoch,
            PeerFrameOp::SwapHandover,
        ],
    ),
    (USAGE_RECEIPTS, &[], &[PeerFrameOp::UsageReceiptCounterSign]),
    (GPU_SESSION, &[], &[PeerFrameOp::GpuSession]),
    (SESSION_VAULTS, &[], &[PeerFrameOp::SessionShare]),
    (READ_RECORDS, &[(58, None), (59, None)], &[PeerFrameOp::ReadRecords]),
    (AUTH_AGENT, &[(60, None)], &[]),
    (TELEMETRY_EXPORT, &[(61, None), (62, None), (63, None)], &[]),
    (TUNNEL_KEYS, &[], &[PeerFrameOp::TunnelKey, PeerFrameOp::TunnelKeyWanted]),
    (BALANCE_CHECKPOINTS, &[], &[PeerFrameOp::LedgerCheckpoint]),
    (LEASE_RENEWALS, &[], &[PeerFrameOp::LeaseRenewal]),
    (DORMANT_SESSIONS, &[(64, None)], &[PeerFrameOp::VmDormantRemote, PeerFrameOp::SessionWake]),
    (WAL_JOURNAL, &[], &[PeerFrameOp::WalStore, PeerFrameOp::WalStoreBackground]),
    (VM_TEMPLATES, &[(65, None), (66, None), (67, None)], &[]),
    (LEASE_GRANTS, &[], &[PeerFrameOp::LeaseAsk]),
    (WORKSPACE_LATEST, &[], &[PeerFrameOp::WorkspaceLatest]),
    (GANG_RESERVATIONS, &[(71, None), (72, None)], &[PeerFrameOp::GangMember]),
    (DEVICE_ATTACH, &[], &[PeerFrameOp::DeviceAttach]),
    (
        PEERING_GRANTS,
        &[(68, None), (69, None), (70, None)],
        &[PeerFrameOp::PeeringOffer, PeerFrameOp::PeeringAccept],
    ),
    (RAM_BY_DIGEST, &[], &[PeerFrameOp::RamByDigest]),
    (EPOCH_WORKSPACES, &[], &[PeerFrameOp::ShadowWorkspace]),
    (WORKLOAD_GROUPS, &[(73, None), (74, None)], &[]),
];

/// Every name, as a daemon reports them.
pub(crate) fn names() -> Vec<String> {
    CAPABILITIES.iter().map(|(name, ..)| (*name).to_string()).collect()
}

/// The name a peer has to report before it is sent `op`, or `None` for one that every peer understands.
pub(crate) fn needed_for(op: PeerFrameOp) -> Option<&'static str> {
    CAPABILITIES.iter().find(|(_, _, ops)| ops.contains(&op)).map(|(name, ..)| *name)
}

/// The names a daemon has to report before it is sent `request`: those of the fields that the request sets. A request that is itself newer than the list needs none, because a daemon that does not know it refuses it.
#[cfg(unix)]
pub(crate) fn needed_by(request: &DaemonControlReq) -> FabricResult<Vec<&'static str>> {
    let invalid = |e: String| FabricError::InvalidState(format!("fields of a control request: {e}"));
    let bytes = minicbor::to_vec(request).map_err(|e| invalid(e.to_string()))?;
    let mut decoder = Decoder::new(&bytes);
    let mut set_fields = || {
        decoder.array()?;
        let request = decoder.u32()?;
        let mut set = Vec::new();
        for field in 0..decoder.array()?.unwrap_or_default() {
            if decoder.datatype()? != Type::Null {
                set.push((request, Some(field)));
            }
            decoder.skip()?;
        }
        Ok(set)
    };
    let set = set_fields().map_err(|e: minicbor::decode::Error| invalid(e.to_string()))?;
    let names = CAPABILITIES.iter().filter(|(_, additions, _)| {
        additions.iter().any(|addition| set.contains(addition))
    });
    Ok(names.map(|(name, ..)| *name).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::DaemonControlReq;
    use minicbor::{Decode, Encoder};

    fn is_named(addition: ControlAddition) -> bool {
        CAPABILITIES.iter().any(|(_, additions, _)| additions.contains(&addition))
    }

    /// Whether `T` has a variant for the request encoded in `bytes`, whatever else is wrong with it.
    fn is_known<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> bool {
        !minicbor::decode::<T>(bytes).is_err_and(|e| e.is_unknown_variant())
    }

    /// Fields of an encoded request, which are those up to the last one set.
    fn field_count(request: &DaemonControlReq) -> u64 {
        let bytes = minicbor::to_vec(request).unwrap();
        let mut decoder = minicbor::Decoder::new(&bytes);
        assert_eq!(decoder.array().unwrap(), Some(2));
        decoder.u32().unwrap();
        decoder.array().unwrap().unwrap()
    }

    #[test]
    fn every_control_request_since_vm_signal_has_a_name() {
        let is_request = |index: u32| {
            let mut encoder = Encoder::new(Vec::new());
            encoder.array(2).unwrap().u32(index).unwrap().array(0).unwrap();
            is_known::<DaemonControlReq>(encoder.writer())
        };
        assert!(is_request(36), "VmSignal is a request");
        for index in (36..).take_while(|&index| is_request(index)) {
            assert!(is_named((index, None)), "request {index} has no name");
        }
    }

    #[test]
    fn every_field_added_to_a_request_has_a_name() {
        // A new field has to be set here before this compiles, and named before it passes.
        let exec = DaemonControlReq::VmExec {
            vm_id_hex: String::new(),
            argv: Vec::new(),
            cwd: Some(String::new()),
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: Some(fabric_schema::guest_rpc::GuestExecId([1; 16])),
            process: Some(Default::default()),
            root: Some(String::new()),
            pid_namespace: Some(true),
            join_pid_namespace: Some(fabric_schema::guest_rpc::GuestExecId([1; 16])),
        };
        let shell = DaemonControlReq::VmShell {
            vm_id_hex: String::new(),
            argv: Vec::new(),
            cwd: Some(String::new()),
            tty: Some(true),
            rows: Some(1),
            cols: Some(1),
            env: Some(Vec::new()),
            exec_id: Some(fabric_schema::guest_rpc::GuestExecId([1; 16])),
            process: Some(Default::default()),
            root: Some(String::new()),
            pid_namespace: Some(true),
            join_pid_namespace: Some(fabric_schema::guest_rpc::GuestExecId([1; 16])),
        };
        let enroll = DaemonControlReq::EnrollPeer {
            host_id_hex: String::new(),
            owner: Some(fabric_schema::identity::PrincipalId(String::new())),
            signed: Some(crate::enrolment::tests::signed_ownership()),
            fabric: Some(fabric_schema::identity::FabricId([1; 5])),
        };
        let prove = DaemonControlReq::ProveEnrolment {
            owner: fabric_schema::identity::PrincipalId(String::new()),
            challenge: [1; 32],
            fabric: Some(fabric_schema::identity::FabricId([1; 5])),
        };
        let pool = DaemonControlReq::PoolExec {
            nodes: Vec::new(),
            argv: Vec::new(),
            timeout_secs: 1,
            process: Some(Default::default()),
            vm_id_hex: Some(String::new()),
        };
        let boot = DaemonControlReq::VmBootInteractive {
            kernel_path: String::new(),
            initrd_path: Some(String::new()),
            cmdline: String::new(),
            vcpus: 1,
            memory_bytes: 1,
            runtime_id: Some(String::new()),
            workspace_dir: Some(String::new()),
            enable_rosetta: false,
            vm_name: Some(String::new()),
            rootfs_image: Some(String::new()),
            persistent: Some(false),
            unmodified: Some(false),
            enable_gpu: Some(false),
            network_namespace: Some(String::new()),
        };
        let requests = [(17, boot, 13), (18, exec, 5), (19, shell, 6), (30, enroll, 1), (34, pool, 3), (47, prove, 2)];
        for (index, request, first_added) in requests {
            let count = field_count(&request);
            assert!(count > first_added, "request {index} has {count} fields");
            for field in first_added..count {
                assert!(is_named((index, Some(field))), "field {field} of request {index} has no name");
            }
        }
    }

    #[test]
    fn every_peer_request_since_process_state_has_a_name() {
        let decode = |index: u32| {
            let mut encoder = Encoder::new(Vec::new());
            encoder.u32(index).unwrap();
            minicbor::decode::<PeerFrameOp>(encoder.writer()).ok()
        };
        let first = PeerFrameOp::VmExecProcessRemote as u32;
        assert_eq!(decode(first), Some(PeerFrameOp::VmExecProcessRemote));
        // The indices have gaps, since several changes reserve theirs before any of them lands.
        let ops: Vec<PeerFrameOp> = (first..1_024).filter_map(decode).collect();
        assert!(ops.contains(&PeerFrameOp::SwapHandover));
        for op in ops {
            assert!(needed_for(op).is_some(), "{op:?} has no name");
        }
        assert_eq!(needed_for(PeerFrameOp::ExecRun), None);
    }
}
