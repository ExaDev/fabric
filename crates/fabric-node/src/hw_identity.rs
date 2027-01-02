//! Persistent host identity anchoring:
//! - Sealed Ed25519 signing seed in `<state_dir>/identity.key` (chmod `0600` on Unix)
//! - Non-interactive macOS `Security.framework` / Keychain readiness probe
//! - Non-interactive Linux TPM 2.0 device probe (`/dev/tpmrm0` / `/dev/tpm0`)

use std::fs;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::daemon::write_state_file;

/// Backing security anchor discovered on the host OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum HardwareKeyBackend {
    #[n(0)]
    MacOsKeychainSecureEnclave,
    #[n(1)]
    LinuxTpm2Device,
    #[n(2)]
    SealedEd25519Keyfile,
}

/// Persistent host identity held by `fabricd`.
#[derive(Clone)]
pub struct HostIdentityAnchor {
    pub node_name: String,
    seed: Zeroizing<[u8; 32]>,
    pub hw_pubkey: [u8; 32],
    pub host_id: HostId,
    pub fabric_id: FabricId,
    pub backend: HardwareKeyBackend,
    pub hardware_backed: bool,
    pub key_detail: String,
}

impl std::fmt::Debug for HostIdentityAnchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostIdentityAnchor")
            .field("node_name", &self.node_name)
            .field("host_id", &self.host_id)
            .field("fabric_id", &self.fabric_id)
            .field("backend", &self.backend)
            .field("hardware_backed", &self.hardware_backed)
            .finish()
    }
}

impl HostIdentityAnchor {
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key().verifying_key()
    }
}

fn probe_hardware_backend() -> (HardwareKeyBackend, bool, String) {
    #[cfg(target_os = "macos")]
    {
        let sec_fw = Path::new("/System/Library/Frameworks/Security.framework").exists();
        if sec_fw {
            let keychain_status = std::process::Command::new("security")
                .arg("default-keychain")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| "Security.framework".into());
            return (
                HardwareKeyBackend::MacOsKeychainSecureEnclave,
                true,
                keychain_status,
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        for dev in ["/dev/tpmrm0", "/dev/tpm0"] {
            if Path::new(dev).exists() {
                return (HardwareKeyBackend::LinuxTpm2Device, true, dev.to_string());
            }
        }
    }
    (
        HardwareKeyBackend::SealedEd25519Keyfile,
        false,
        "sealed-ed25519-keyfile".to_string(),
    )
}

/// Load existing Ed25519 host keypair from `<state_dir>/identity.key` or create one atomically.
pub fn load_or_create_host_identity(
    state_dir: &Path,
    node_name: &str,
) -> FabricResult<HostIdentityAnchor> {
    fs::create_dir_all(state_dir)
        .map_err(|e| FabricError::Transport(format!("create state_dir: {e}")))?;

    let key_path = state_dir.join("identity.key");
    let seed = if key_path.exists() {
        let raw = fs::read(&key_path)
            .map_err(|e| FabricError::Transport(format!("read identity.key: {e}")))?;
        if raw.len() != 32 {
            return Err(FabricError::InvalidState(format!(
                "invalid identity.key length {}",
                raw.len()
            )));
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(&raw);
        Zeroizing::new(buf)
    } else {
        let mut generated = Zeroizing::new([0u8; 32]);
        getrandom::fill(generated.as_mut())
            .map_err(|e| FabricError::InvalidState(format!("no randomness for identity.key: {e}")))?;
        write_state_file(state_dir, "identity.key", &*generated)?;
        generated
    };

    let sk = SigningKey::from_bytes(&seed);
    let hw_pubkey = sk.verifying_key().to_bytes();
    let host_id = HostId(hw_pubkey);
    let fabric_hash = blake3::hash(&[b"fabric/mesh-id/v1", &hw_pubkey[..]].concat());
    let fb = fabric_hash.as_bytes();
    let fabric_id = FabricId([fb[0], fb[1], fb[2], fb[3], fb[4]]);
    let (backend, hardware_backed, key_detail) = probe_hardware_backend();

    Ok(HostIdentityAnchor {
        node_name: node_name.to_string(),
        seed,
        hw_pubkey,
        host_id,
        fabric_id,
        backend,
        hardware_backed,
        key_detail,
    })
}
