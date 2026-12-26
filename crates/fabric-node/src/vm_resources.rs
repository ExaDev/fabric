//! What a running VM is given after it has booted.

use fabric_schema::guest_rpc::SecretFile;
#[cfg(unix)]
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp};
use fabric_traits::{FabricError, FabricResult};

use crate::daemon::{FabricDaemon, VmLocation};

impl FabricDaemon {
    /// Replace the secrets of the VM `vm_id_hex` of this host with `secrets`.
    pub(crate) async fn vm_replace_secrets(
        &self,
        vm_id_hex: &str,
        secrets: Vec<SecretFile>,
    ) -> FabricResult<()> {
        let vm_id_hex = match self.resolve_vm_owner(vm_id_hex).await? {
            VmLocation::Local(id) => id,
            // A peer frame is signed but not encrypted.
            VmLocation::Remote(route) => {
                return Err(FabricError::Unsupported(format!(
                    "secrets are not sent to vm {} on {}, because the link between hosts is not encrypted",
                    route.info.vm_id_hex, route.owner_node
                )))
            }
        };
        #[cfg(unix)]
        {
            self.tell_guest(&vm_id_hex, &GuestAgentReq::ReplaceSecrets { secrets })
                .await
        }
        #[cfg(not(unix))]
        {
            let _ = (vm_id_hex, secrets);
            Err(FabricError::Unsupported("AF_VSOCK requires Unix".into()))
        }
    }

    /// Send the guest agent of a local VM a request that it answers with `Ack`.
    #[cfg(unix)]
    async fn tell_guest(&self, vm_id_hex: &str, request: &GuestAgentReq) -> FabricResult<()> {
        match self.send_guest_agent_rpc(vm_id_hex, request).await? {
            GuestAgentResp::Ack => Ok(()),
            GuestAgentResp::Error { message } => Err(FabricError::Transport(message)),
            other => Err(FabricError::Transport(format!(
                "unexpected answer of the guest: {other:?}"
            ))),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use fabric_schema::guest_rpc::GuestExecId;

    use crate::daemon::tests::{enrolled_pair, serve_fake_guest, track_fake_vm};
    use crate::daemon::{send_daemon_request, DaemonControlReq, DaemonControlResp, RemoteVmRoute};

    fn token() -> Vec<SecretFile> {
        vec![SecretFile {
            name: "token".into(),
            value: b"not-for-peers".to_vec(),
        }]
    }

    #[tokio::test]
    async fn secrets_reach_a_guest_of_this_host_and_never_a_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, peer] = &enrolled_pair(tmp.path()).await;
        let vsock = tmp.path().join("guest.sock");
        let mut guest = serve_fake_guest(&vsock, GuestExecId([7; 16]));
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], None, vsock).await;
        let request = DaemonControlReq::VmReplaceSecrets {
            vm_id_hex: vm_id_hex.clone(),
            secrets: token(),
        };

        let answer = send_daemon_request(owner.socket_path(), &request).await.unwrap();
        assert_eq!(answer, DaemonControlResp::Ack);
        let expected = GuestAgentReq::ReplaceSecrets { secrets: token() };
        assert_eq!(guest.recv().await.unwrap(), expected);

        let info = owner.vms.lock().await[&vm_id_hex].info.clone();
        let route = RemoteVmRoute {
            owner_node: "a".into(),
            connect_addr: owner.listen_addr().to_string(),
            info,
        };
        peer.remote_vms.lock().await.insert(vm_id_hex, route);
        let answer = send_daemon_request(peer.socket_path(), &request).await.unwrap();
        assert!(
            matches!(&answer, DaemonControlResp::Error { message } if message.contains("not encrypted")),
            "{answer:?}"
        );
        assert!(guest.try_recv().is_err(), "the guest was sent the secrets of a peer's request");
    }

    #[test]
    fn a_secret_is_not_in_the_debug_form_of_a_request() {
        let request = DaemonControlReq::VmReplaceSecrets {
            vm_id_hex: "vm".into(),
            secrets: token(),
        };
        let shown = format!("{request:?}");
        assert!(shown.contains("token") && shown.contains("13"), "{shown}");
        let digits = format!("{:?}", token()[0].value);
        assert!(!shown.contains("not-for-peers") && !shown.contains(digits.trim_matches(['[', ']'])));
    }
}
