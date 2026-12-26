//! `fabric owner`: what an owner and a joining machine sign before `enroll-peer --owner` accepts them (Architecture Section 6.6).
//!
//! On the host that enrolls: `register` the keys of the owner, then `challenge` the machine. On the machine that joins: `prove`. Wherever the device key of the owner is: `certify`. Proofs and certificates are printed in hex and hold nothing secret, so they can be carried by any means.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use ed25519_dalek::SigningKey;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, parse_host_id_hex, send_daemon_request};
use fabric_node::enrolment::SignedOwnership;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::{HostId, MachineOwnership, PrincipalId};
use fabric_schema::ownership::{
    MachineEnrolmentProof, MachineOwnershipCertificate, PrincipalKeyset, statement_digest,
};

use crate::{hex, unhex};

#[derive(Subcommand)]
pub enum OwnerSubCmd {
    /// Create a device key in a new file that only this user can read, and print its public key.
    NewKey { file: PathBuf },
    /// Record the public keys of the devices that sign for a user, on the host that enrolls machines. Any one of them signs alone.
    Register {
        /// The user, for example `org/alice`.
        owner: String,
        /// Public key as `new-key` prints it. Repeat for each device.
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
    },
    /// Print the challenge that a joining machine has to answer, on the host that enrolls it. It ends with the daemon, and a new one replaces it.
    Challenge { host_id_hex: String },
    /// Answer a challenge on the machine that joins, accept `--owner` as its owner, and print the proof.
    Prove {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        challenge: String,
    },
    /// Sign for the machine as its owner and print the certificate. Needs no daemon.
    Certify {
        /// The machine that the owner means to own; a proof of another one is refused.
        host_id_hex: String,
        #[arg(long)]
        owner: String,
        /// What `prove` printed on the machine.
        #[arg(long)]
        proof: String,
        /// File that `new-key` made.
        #[arg(long)]
        key_file: PathBuf,
    },
}

fn array32(what: &str, text: &str) -> Result<[u8; 32], String> {
    unhex(text.trim())?.try_into().map_err(|_| format!("{what} is not 32 bytes of hex"))
}

fn print_cbor<T: minicbor::Encode<()>>(value: &T) -> Result<String, String> {
    minicbor::to_vec(value).map(|bytes| hex(&bytes)).map_err(|e| e.to_string())
}

fn read_cbor<T: for<'b> minicbor::Decode<'b, ()>>(what: &str, text: &str) -> Result<T, String> {
    minicbor::decode(&unhex(text.trim())?).map_err(|e| format!("{what}: {e}"))
}

/// The signed ownership that `enroll-peer` takes as two arguments in hex.
pub fn signed_ownership(proof: &str, certificate: &str) -> Result<SignedOwnership, String> {
    Ok(SignedOwnership { proof: read_cbor("proof", proof)?, certificate: read_cbor("certificate", certificate)? })
}

/// Create `file` with a new device key and return the public key. An existing file is an error, because replacing it would lose a key.
fn new_key(file: &Path) -> Result<HostId, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("random bytes: {e}"))?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(file)
        .and_then(|mut f| f.write_all(hex(&seed).as_bytes()).and_then(|()| f.sync_all()))
        .map_err(|e| format!("create {}: {e}", file.display()))?;
    Ok(HostId(SigningKey::from_bytes(&seed).verifying_key().to_bytes()))
}

fn certify(host: HostId, owner: &str, proof: &str, key_file: &Path) -> Result<String, String> {
    let envelope: CoseSign1Envelope = read_cbor("proof", proof)?;
    let proof = MachineEnrolmentProof::verify(&envelope).map_err(|e| e.to_string())?;
    if proof.host_id != host {
        return Err(format!("the proof is one of host {}", hex(&proof.host_id.0)));
    }
    if proof.owner_principal.0 != owner {
        return Err(format!("the machine accepted '{}' as its owner", proof.owner_principal.0));
    }
    let seed = std::fs::read_to_string(key_file).map_err(|e| format!("read {}: {e}", key_file.display()))?;
    let device = SigningKey::from_bytes(&array32("the device key", &seed)?);
    let certificate = MachineOwnershipCertificate {
        host_id: host,
        owner_principal: proof.owner_principal,
        ownership_epoch: MachineOwnership::DAY0_EPOCH,
        follows: statement_digest(&envelope.payload),
        signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
    };
    print_cbor(&certificate.sign(&[&device]).map_err(|e| e.to_string())?)
}

/// Run `cmd` and return what it prints.
pub async fn run_owner_cmd(socket: &Path, cmd: OwnerSubCmd) -> Result<String, String> {
    let request = match cmd {
        OwnerSubCmd::NewKey { file } => return new_key(&file).map(|key| hex(&key.0)),
        OwnerSubCmd::Certify { host_id_hex, owner, proof, key_file } => {
            let host = parse_host_id_hex(&host_id_hex).map_err(|e| e.to_string())?;
            return certify(host, &owner, &proof, &key_file);
        }
        OwnerSubCmd::Register { owner, keys } => DaemonControlReq::RegisterPrincipal {
            principal: PrincipalId(owner),
            device_keys: keys
                .iter()
                .map(|key| array32("a device key", key).map(HostId))
                .collect::<Result<_, _>>()?,
        },
        OwnerSubCmd::Challenge { host_id_hex } => DaemonControlReq::IssueEnrolmentChallenge {
            host_id: parse_host_id_hex(&host_id_hex).map_err(|e| e.to_string())?,
        },
        OwnerSubCmd::Prove { owner, challenge } => DaemonControlReq::ProveEnrolment {
            owner: PrincipalId(owner),
            challenge: array32("the challenge", &challenge)?,
        },
    };
    match send_daemon_request(socket, &request).await.map_err(|e| e.to_string())? {
        DaemonControlResp::Ack => Ok(String::new()),
        DaemonControlResp::EnrolmentChallenge { challenge } => Ok(hex(&challenge)),
        DaemonControlResp::EnrolmentProof(proof) => print_cbor(&proof),
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}
