#![forbid(unsafe_code)]
//! The pinned standalone libraries implement the port traits of this workspace, not those of another revision of `fabric-traits`. A library that Cargo resolved against a second copy fails to compile here, on every operating system that it is built for.

use fabric_traits::{CasLeaseStore, MeshTransport, RemoteRunner, RouteTableSync, WgVipController};

fn cas_lease_store<T: CasLeaseStore>() {}
fn mesh_transport<T: MeshTransport>() {}
fn remote_runner<T: RemoteRunner>() {}
fn route_table_sync<T: RouteTableSync>() {}
fn wg_vip_controller<T: WgVipController>() {}

#[test]
fn each_library_implements_the_traits_of_this_workspace() {
    cas_lease_store::<cascade_leasefs::LocalCasLeaseStore>();
    mesh_transport::<wire_mesh_tokio::TokioMeshTransport>();
    remote_runner::<remexec::LocalSimulatedRemoteRunner>();
    route_table_sync::<overwire::route_table::HostRouteTable>();
    wg_vip_controller::<overwire::OverwireController>();
}

#[cfg(unix)]
#[test]
fn each_unix_library_implements_the_traits_of_this_workspace() {
    use fabric_traits::{
        ContainerRuntime, ExecutionRuntime, NodeBoundHandler, RemoteDeviceTransport, UnderlayDiscovery,
    };

    fn container_runtime<T: ContainerRuntime>() {}
    fn execution_runtime<T: ExecutionRuntime>() {}
    fn node_bound_handler<T: NodeBoundHandler>() {}
    fn remote_device_transport<T: RemoteDeviceTransport>() {}
    fn underlay_discovery<T: UnderlayDiscovery>() {}

    container_runtime::<ocishim::FabricDaemonRuntime>();
    execution_runtime::<devlease::AppleAcceleratorRuntime>();
    node_bound_handler::<devlease::LocalNodeBoundHandler>();
    remote_device_transport::<devlease::DevleaseEngine<devlease::LocalNodeBoundHandler>>();
    remote_device_transport::<devlease::DevleaseEngine<fabric_vmm::node_bound::KvmNodeBoundHandler>>();
    route_table_sync::<sockbridge::LocalRouteTableSync>();
    underlay_discovery::<linkd_fabric::LinkdUnderlayDiscovery>();
}
