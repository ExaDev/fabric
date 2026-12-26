//! The tunnel between the virtual machines of the fabric, on a Linux host whose operator set one up: an `ip6tnl external` device above WireGuard interfaces that are named `wg-` and their underlay.
//!
//! The tunnel is only up while the filter of `overwire` is attached to it, which drops every packet from an address that its sender does not own.

use std::path::PathBuf;

use fabric_traits::{FabricError, FabricResult};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::daemon::FabricDaemon;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", test))]
mod supervisor;

/// Name of the `ip6tnl external` device. Without it this host takes part in no tunnel.
pub(crate) const TUNNEL_DEVICE_ENV: &str = "FABRIC_TUNNEL";
/// Path of the compiled `overwire-ebpf` object, which a tunnel needs.
const TUNNEL_FILTER_ENV: &str = "FABRIC_TUNNEL_FILTER";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TunnelConfig {
    device: String,
    filter: PathBuf,
}

impl TunnelConfig {
    /// `None` when this host has no tunnel.
    ///
    /// # Errors
    ///
    /// When only one of the two variables is set.
    pub(crate) fn from_env() -> FabricResult<Option<Self>> {
        Self::new(
            std::env::var(TUNNEL_DEVICE_ENV).ok(),
            std::env::var_os(TUNNEL_FILTER_ENV).map(PathBuf::from),
        )
    }

    fn new(device: Option<String>, filter: Option<PathBuf>) -> FabricResult<Option<Self>> {
        match (device, filter) {
            (Some(device), Some(filter)) => Ok(Some(Self { device, filter })),
            (None, None) => Ok(None),
            _ => Err(FabricError::InvalidState(format!(
                "{TUNNEL_DEVICE_ENV} and {TUNNEL_FILTER_ENV} need each other"
            ))),
        }
    }
}

/// A tunnel that is up, and its filter.
pub(crate) struct Tunnel {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Tunnel {
    /// Attaches the filter, brings the tunnel up and keeps the filter in step with what `daemon` knows until [`Self::close`]. While the filter cannot be kept up to date the tunnel is down.
    ///
    /// The kernel removes the addresses and routes of a device that goes down, so they have to be added after it came up.
    ///
    /// # Errors
    ///
    /// When any of it fails, and on a host that does not run Linux. The tunnel is down then.
    pub(crate) async fn open(config: TunnelConfig, daemon: FabricDaemon) -> FabricResult<Self> {
        #[cfg(target_os = "linux")]
        {
            let open = linux::OpenTunnel::open(config, daemon).await?;
            let (stop, stopped) = oneshot::channel();
            let task = tokio::spawn(open.run(stopped));
            Ok(Self { stop, task })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let TunnelConfig { device, filter } = config;
            let _ = daemon;
            Err(FabricError::InvalidState(format!(
                "the tunnel {device} with the filter {} needs Linux",
                filter.display()
            )))
        }
    }

    /// Takes the tunnel down, and only then detaches the filter.
    pub(crate) async fn close(self) {
        // The task ends by itself only when it panicked, and then nobody listens.
        let _ = self.stop.send(());
        if let Err(error) = self.task.await {
            eprintln!("fabricd: the tunnel was not closed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tunnel_without_its_filter_is_refused() {
        let device = || Some("tnl0".to_owned());
        let filter = || Some(PathBuf::from("/filter"));
        assert_eq!(TunnelConfig::new(None, None).unwrap(), None);
        assert!(TunnelConfig::new(device(), None).is_err());
        assert!(TunnelConfig::new(None, filter()).is_err());
        let both = TunnelConfig::new(device(), filter()).unwrap().unwrap();
        assert_eq!((Some(both.device), Some(both.filter)), (device(), filter()));
    }
}
