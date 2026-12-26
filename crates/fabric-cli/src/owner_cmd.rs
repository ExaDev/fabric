//! `fabric owner`: what an owner and a joining machine sign before `enroll-peer --owner` accepts them (Architecture Section 6.6).
//!
//! Afterwards, `transfer` and `revoke` change the ownership with what `sign-transfer` and `sign-revocation` print. Those follow the present certificate of the machine, which `certificate` prints.
//!
//! On the host that enrolls: `register` the keys of the owner, then `challenge` the machine. On the machine that joins: `prove`. Wherever the device key of the owner is: `certify`. Proofs and certificates are printed in hex and hold nothing secret, so they can be carried by any means.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use ed25519_dalek::SigningKey;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, parse_host_id_hex, send_daemon_request};
use fabric_node::enrolment::SignedOwnership;
use fabric_schema::lease::Digest32;
use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope};
use fabric_schema::identity::{HostId, MachineOwnership, PrincipalId};
use fabric_schema::ownership::{
    MachineAdminDelegation, MachineEnrolmentProof, MachineOwnershipCertificate, MachineRevocation,
    PrincipalKeyset, statement_digest,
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
    /// Print the present ownership certificate of a machine.
    Certificate { host_id_hex: String },
    /// Sign a transfer of the machine to `--to` and print the certificate that states it. Needs no daemon.
    SignTransfer {
        /// The machine that is meant; a certificate of another one is refused.
        host_id_hex: String,
        #[arg(long)]
        to: String,
        /// What `certificate` printed.
        #[arg(long)]
        certificate: String,
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Give a machine the owner that a signed certificate states. The new owner needs registered keys.
    Transfer {
        /// What `sign-transfer` printed.
        certificate: String,
        /// What `delegate` printed, for a transfer that a delegate signed. Repeat for each one, in their order from the owner.
        #[arg(long = "delegation")]
        delegations: Vec<String>,
    },
    /// Sign the revocation of the machine and print it. Needs no daemon.
    SignRevocation {
        /// The machine that is meant; a certificate of another one is refused.
        host_id_hex: String,
        /// What `certificate` printed.
        #[arg(long)]
        certificate: String,
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Stop trusting the key of a machine for good. It can never be enrolled again.
    Revoke {
        /// What `sign-revocation` printed.
        revocation: String,
        /// As for `transfer`.
        #[arg(long = "delegation")]
        delegations: Vec<String>,
    },
    /// Let another user transfer or revoke the machine until a time, and print what shows it. Needs no daemon.
    Delegate {
        /// The machine that is meant; a certificate or delegation of another one is refused.
        host_id_hex: String,
        #[arg(long)]
        to: String,
        /// Unix time in milliseconds at which it ends.
        #[arg(long)]
        expires_at_ms: u64,
        /// How many users in turn the delegate can pass it on to.
        #[arg(long, default_value_t = 0)]
        further_hops: u32,
        /// What `certificate` printed, when the owner delegates.
        #[arg(long, conflicts_with = "after", required_unless_present = "after")]
        certificate: Option<String>,
        /// The delegation that the one who delegates holds.
        #[arg(long)]
        after: Option<String>,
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

fn device_key(file: &Path) -> Result<SigningKey, String> {
    let seed = std::fs::read_to_string(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    Ok(SigningKey::from_bytes(&array32("the device key", &seed)?))
}

fn read_all(what: &str, texts: &[String]) -> Result<Vec<CoseSignEnvelope>, String> {
    texts.iter().map(|text| read_cbor(what, text)).collect()
}

/// The certificate in `text`, which has to be one of `host`, with its digest.
fn present_certificate(host: HostId, text: &str) -> Result<(MachineOwnershipCertificate, Digest32), String> {
    let envelope: CoseSignEnvelope = read_cbor("certificate", text)?;
    let (certificate, _) = MachineOwnershipCertificate::verify(&envelope).map_err(|e| e.to_string())?;
    if certificate.host_id != host {
        return Err(format!("the certificate is one of host {}", hex(&certificate.host_id.0)));
    }
    Ok((certificate, statement_digest(&envelope.payload)))
}

fn sign_transfer(host: HostId, to: String, certificate: &str, key_file: &Path) -> Result<String, String> {
    let (present, follows) = present_certificate(host, certificate)?;
    let next = MachineOwnershipCertificate {
        host_id: host,
        owner_principal: PrincipalId(to),
        ownership_epoch: present.ownership_epoch.checked_add(1).ok_or("the last ownership epoch is used up")?,
        follows,
        signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
    };
    print_cbor(&next.sign(&[&device_key(key_file)?]).map_err(|e| e.to_string())?)
}

fn sign_revocation(host: HostId, certificate: &str, key_file: &Path) -> Result<String, String> {
    let (_, follows) = present_certificate(host, certificate)?;
    let revocation =
        MachineRevocation { host_id: host, follows, signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH };
    print_cbor(&revocation.sign(&[&device_key(key_file)?]).map_err(|e| e.to_string())?)
}

/// The digest of the delegation in `text`, which has to be one for `host`.
fn delegation_digest(host: HostId, text: &str) -> Result<Digest32, String> {
    let envelope: CoseSignEnvelope = read_cbor("delegation", text)?;
    let (delegation, _) = MachineAdminDelegation::verify(&envelope).map_err(|e| e.to_string())?;
    if delegation.host_id != host {
        return Err(format!("the delegation is one for host {}", hex(&delegation.host_id.0)));
    }
    Ok(statement_digest(&envelope.payload))
}

fn parse_host(host_id_hex: &str) -> Result<HostId, String> {
    parse_host_id_hex(host_id_hex).map_err(|e| e.to_string())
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
    let device = device_key(key_file)?;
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
            return certify(parse_host(&host_id_hex)?, &owner, &proof, &key_file);
        }
        OwnerSubCmd::SignTransfer { host_id_hex, to, certificate, key_file } => {
            return sign_transfer(parse_host(&host_id_hex)?, to, &certificate, &key_file);
        }
        OwnerSubCmd::SignRevocation { host_id_hex, certificate, key_file } => {
            return sign_revocation(parse_host(&host_id_hex)?, &certificate, &key_file);
        }
        OwnerSubCmd::Delegate { host_id_hex, to, expires_at_ms, further_hops, certificate, after, key_file } => {
            let host_id = parse_host(&host_id_hex)?;
            let follows = match (certificate, after) {
                (Some(certificate), None) => present_certificate(host_id, &certificate)?.1,
                (None, Some(delegation)) => delegation_digest(host_id, &delegation)?,
                _ => return Err("a delegation follows either a certificate or a delegation".into()),
            };
            let delegation = MachineAdminDelegation {
                host_id,
                follows,
                delegate: PrincipalId(to),
                signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
                expires_at_ms,
                further_hops,
            };
            return print_cbor(&delegation.sign(&[&device_key(&key_file)?]).map_err(|e| e.to_string())?);
        }
        OwnerSubCmd::Certificate { host_id_hex } => {
            DaemonControlReq::MachineCertificate { host_id: parse_host(&host_id_hex)? }
        }
        OwnerSubCmd::Transfer { certificate, delegations } => DaemonControlReq::TransferMachine {
            certificate: read_cbor("certificate", &certificate)?,
            delegations: read_all("delegation", &delegations)?,
        },
        OwnerSubCmd::Revoke { revocation, delegations } => DaemonControlReq::RevokeMachine {
            revocation: read_cbor("revocation", &revocation)?,
            delegations: read_all("delegation", &delegations)?,
        },
        OwnerSubCmd::Register { owner, keys } => DaemonControlReq::RegisterPrincipal {
            principal: PrincipalId(owner),
            device_keys: keys
                .iter()
                .map(|key| array32("a device key", key).map(HostId))
                .collect::<Result<_, _>>()?,
        },
        OwnerSubCmd::Challenge { host_id_hex } => DaemonControlReq::IssueEnrolmentChallenge {
            host_id: parse_host(&host_id_hex)?,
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
        DaemonControlResp::MachineCertificate(certificate) => print_cbor(&certificate),
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}
