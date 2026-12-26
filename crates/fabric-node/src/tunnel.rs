//! The tunnel between the virtual machines of the fabric, on a Linux host that has the filter of `overwire`: an `ip6tnl external` device above one WireGuard interface per underlay.
//!
//! All of it is in a network namespace that only fabricd is in, so the routes and the forwarding of the host stay as they are, and the kernel deletes it when fabricd ends, however that happens. Only the UDP sockets of WireGuard are in the namespace of the host.
//!
//! The tunnel is only up while the filter is attached to it, which drops every packet from an address that its sender does not own.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use overwire::linux_netlink::wireguard_public_key;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::daemon::{FabricDaemon, write_state_file};
pub(crate) use keys::TunnelKeys;

mod keys;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", test))]
mod supervisor;
#[cfg(any(target_os = "linux", test))]
mod wanted;

/// Path of the compiled `overwire-ebpf` object. Without it this host takes part in no tunnel.
const TUNNEL_FILTER_ENV: &str = "FABRIC_TUNNEL_FILTER";
/// The private key of the WireGuard interfaces. The host has one for all of them.
const WIREGUARD_KEY_FILE: &str = "wireguard.key";

/// What a peer needs to know of the WireGuard interfaces of a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct TunnelOffer {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub public_key: [u8; 32],
    /// UDP port of the interface for the first underlay. Those of the others follow it, in the order of `UnderlayTier`.
    #[n(2)]
    pub port: u16,
}

pub(crate) struct TunnelConfig {
    filter: PathBuf,
    key: Zeroizing<[u8; 32]>,
    port: u16,
}

impl TunnelConfig {
    /// `None` when this host has no tunnel. WireGuard listens on the UDP ports from `port` on, which is the TCP port of the daemon.
    ///
    /// # Errors
    ///
    /// When the key of the host can be neither read nor stored.
    pub(crate) fn from_env(state_dir: &Path, port: u16) -> FabricResult<Option<Self>> {
        std::env::var_os(TUNNEL_FILTER_ENV)
            .map(|filter| Self::new(filter.into(), state_dir, port))
            .transpose()
    }

    fn new(filter: PathBuf, state_dir: &Path, port: u16) -> FabricResult<Self> {
        let key = load_or_create_key(state_dir)?;
        Ok(Self { filter, key, port })
    }

    pub(crate) fn offer(&self) -> TunnelOffer {
        TunnelOffer {
            public_key: wireguard_public_key(&self.key),
            port: self.port,
        }
    }
}

fn load_or_create_key(state_dir: &Path) -> FabricResult<Zeroizing<[u8; 32]>> {
    use aes_gcm::aead::rand_core::RngCore;
    let mut key = Zeroizing::new([0; 32]);
    match fs::read(state_dir.join(WIREGUARD_KEY_FILE)).map(Zeroizing::new) {
        Ok(stored) if stored.len() == key.len() => key.copy_from_slice(&stored),
        Ok(stored) => {
            return Err(FabricError::InvalidState(format!(
                "{WIREGUARD_KEY_FILE} has {} bytes",
                stored.len()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            aes_gcm::aead::OsRng.fill_bytes(key.as_mut());
            write_state_file(state_dir, WIREGUARD_KEY_FILE, key.as_ref())?;
        }
        Err(error) => {
            return Err(FabricError::Transport(format!(
                "read {WIREGUARD_KEY_FILE}: {error}"
            )));
        }
    }
    Ok(key)
}

/// A tunnel that is up, and its filter.
pub(crate) struct Tunnel {
    stop: oneshot::Sender<()>,
    thread: JoinHandle<()>,
    /// What the tunnel needs done in the namespace of the host, until it is closed: its keys agreed, and the microVMs of this host brought into it.
    helpers: tokio::task::JoinSet<()>,
    /// The thread that keeps the tunnel, which alone is in its network namespace.
    pub(crate) thread_id: i32,
}

impl Tunnel {
    /// Creates the tunnel and keeps it in step with what `daemon` knows of its peers until [`Self::close`]. While the filter cannot be kept up to date the tunnel is down.
    ///
    /// # Errors
    ///
    /// When any of it fails, and on a host that does not run Linux. There is no tunnel then.
    pub(crate) async fn open(config: TunnelConfig, daemon: FabricDaemon) -> FabricResult<Self> {
        #[cfg(target_os = "linux")]
        let started = linux::start(config, daemon.clone()).await;
        #[cfg(not(target_os = "linux"))]
        let started = Err(FabricError::Unsupported(format!(
            "a tunnel with the filter {} needs Linux",
            config.filter.display()
        )));
        let mut tunnel: Self = started?;
        tunnel.helpers.spawn(keys::agree_keys(daemon));
        Ok(tunnel)
    }

    /// Takes the tunnel down.
    pub(crate) async fn close(mut self) {
        self.helpers.shutdown().await;
        // The thread ends by itself only after an error that it reported, and then nobody listens.
        let _ = self.stop.send(());
        let thread = self.thread;
        let ended = tokio::task::spawn_blocking(move || thread.join()).await;
        if !matches!(ended, Ok(Ok(()))) {
            eprintln!("fabricd: the tunnel ended with a panic");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_keeps_its_wireguard_key() {
        let dir = tempfile::tempdir().unwrap();
        let offer = |state: &str| {
            TunnelConfig::new(PathBuf::from("/filter"), &dir.path().join(state), 9471)
                .map(|config| config.offer())
        };
        let first = offer("a").unwrap();
        assert_eq!(first.port, 9471);
        assert_eq!(offer("a").unwrap(), first);
        assert_ne!(offer("b").unwrap().public_key, first.public_key);

        let file = dir.path().join("a").join(WIREGUARD_KEY_FILE);
        assert_ne!(fs::read(&file).unwrap(), first.public_key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        fs::write(&file, b"short").unwrap();
        assert!(offer("a").is_err());
    }
}
