//! The egress gateway for the microVMs of this host.
#![cfg(unix)]

use std::sync::Arc;

use async_trait::async_trait;
use fabric_adopt::auth_agent::AuthAgent;
use fabric_proxy::egress::{EgressGateway, EgressRoute, EgressVault, Injection};
use fabric_schema::guest_rpc::GuestFleetResp;
use fabric_traits::{FabricError, FabricResult, QosClass};
use rustls::RootCertStore;
use zeroize::Zeroizing;

use crate::daemon::{answer_guest, FabricDaemon};
use crate::routes::{Direction, Route, RouteKey};

/// What the gateway of the host `0` works with.
pub(crate) struct HostVault(pub(crate) FabricDaemon);

#[async_trait]
impl EgressVault for HostVault {
    fn route(&self, name: &str) -> Option<EgressRoute> {
        let key = RouteKey { direction: Direction::Egress, name: name.to_owned() };
        let found = self.0.routes.route(&key).unwrap_or_else(|e| {
            eprintln!("egress: {e}");
            None
        });
        let Some(Route::Egress(route)) = found else { return None };
        route.gateways.contains(&self.0.identity.host_id).then_some(route)
    }

    async fn credential(&self, route: &EgressRoute) -> FabricResult<Zeroizing<Vec<u8>>> {
        let Some(agent) = &route.agent else {
            return self.0.open_route_secret(&Route::Egress(route.clone())).await;
        };
        let user = match &route.injection {
            Injection::Basic { user } => Some(user.as_str()),
            Injection::Bearer | Injection::Header { .. } => None,
        };
        AuthAgent::new(self.0.routes.agent(agent)?).credential(&route.server, user).await
    }
}

impl FabricDaemon {
    /// The authorities that the operating system trusts, read when the first request needs them.
    fn trusted_roots(&self) -> FabricResult<RootCertStore> {
        if let Some(roots) = self.egress_roots.get() {
            return Ok(roots.clone());
        }
        let found = rustls_native_certs::load_native_certs();
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(found.certs);
        if roots.is_empty() {
            return Err(FabricError::InvalidState(format!(
                "this host has no certificate authorities: {:?}",
                found.errors
            )));
        }
        Ok(self.egress_roots.get_or_init(|| roots).clone())
    }

    /// The egress gateway of this host.
    pub(crate) fn host_gateway(&self, class: QosClass) -> FabricResult<EgressGateway> {
        EgressGateway::new(Arc::new(HostVault(self.clone())), self.trusted_roots()?, class)
    }

    /// Answer a guest's `EgressStream` and be its egress gateway on the connection until the guest closes it.
    pub(crate) async fn serve_guest_egress(
        &self,
        vm_id_hex: Option<&str>,
        mut stream: crate::output_hold::HeldStream,
    ) -> FabricResult<()> {
        let vms = self.vms.lock().await;
        let vm = vm_id_hex.and_then(|id| vms.get(id)).map(|vm| {
            vm.info.vm_name.clone().unwrap_or_else(|| vm.info.vm_id_hex.clone())
        });
        drop(vms);
        match (vm, self.host_gateway(QosClass::P2ForegroundStream)) {
            (Some(vm), Ok(gateway)) => {
                answer_guest(&mut stream, &GuestFleetResp::StreamReady).await?;
                gateway.serve_connection(&vm, stream).await
            }
            (vm, gateway) => {
                let message = match gateway {
                    Err(e) => e.to_string(),
                    Ok(_) => format!("no VM for an egress connection: {vm:?}"),
                };
                answer_guest(&mut stream, &GuestFleetResp::Error { message }).await
            }
        }
    }
}
