//! `fabric owner`: what an owner and a joining machine sign before `enroll-peer --owner` accepts them (Architecture Section 6.6).
//!
//! Afterwards, `transfer` and `revoke` change the ownership with what `sign-transfer` and `sign-revocation` print. Those follow the present certificate of the machine, which `certificate` prints. In the same way `set-budget` and `set-groups` set what guests may take from the machine and which groups it is in, and `replace-keys` changes the keys of a user.
//!
//! On the host that enrolls: `register` the keys of the owner, then `challenge` the machine. On the machine that joins: `prove`, which also makes it one of the fabric of that host. Wherever the device key of the owner is: `certify`. Proofs and certificates are printed in hex and hold nothing secret, so they can be carried by any means.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use ed25519_dalek::SigningKey;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, parse_host_id_hex, send_daemon_request};
use fabric_node::enrolment::{MachinePolicy, SignedOwnership};
use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope};
use fabric_schema::identity::{FabricId, HostId, MachineOwnership, PoolPath, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::ownership::{
    FIRST_REVISION, MachineAdminDelegation, MachineBudget, MachineEnrolmentProof,
    MachineOwnershipCertificate, MachinePools, MachineRevocation, PrincipalAuthority,
    PrincipalKeyset, statement_digest,
};

use crate::{hex, unhex};

/// Who signs a statement.
#[derive(Args)]
pub struct Signer {
    /// File that `new-key` made.
    #[arg(long)]
    key_file: PathBuf,
    /// Epoch of the keys that the key is one of, as `keys` prints it. It is 1 until `replace-keys`.
    #[arg(long, default_value_t = PrincipalKeyset::FIRST_EPOCH)]
    keyset_epoch: u64,
}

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
        #[command(flatten)]
        signer: Signer,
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
        #[command(flatten)]
        signer: Signer,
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
        #[command(flatten)]
        signer: Signer,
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
        #[command(flatten)]
        signer: Signer,
    },
    /// Print the signed budget of a machine, or nothing when it has none.
    Budget { host_id_hex: String },
    /// Sign what guests may take from the machine in all, and print it. Needs no daemon. Without a limit, they may take everything.
    SignBudget {
        /// The machine that is meant; a certificate or budget of another one is refused.
        host_id_hex: String,
        /// CPU in thousandths of a core.
        #[arg(long)]
        cpu_millis: Option<u64>,
        #[arg(long)]
        memory_bytes: Option<u64>,
        /// Take the machine back: it takes no guest, and those that it has make way, until another budget is set.
        #[arg(long)]
        take_back: bool,
        /// What `certificate` printed.
        #[arg(long)]
        certificate: String,
        /// What `budget` printed, if anything.
        #[arg(long)]
        after: Option<String>,
        #[command(flatten)]
        signer: Signer,
    },
    /// Set the budget of a machine.
    SetBudget {
        /// What `sign-budget` printed.
        budget: String,
        /// As for `transfer`.
        #[arg(long = "delegation")]
        delegations: Vec<String>,
    },
    /// Print the signed groups of a machine, or nothing when none were set.
    Groups { host_id_hex: String },
    /// Sign the groups that the machine is in, and print them. Needs no daemon. They replace the present ones.
    SignGroups {
        /// The machine that is meant; a certificate or groups of another one are refused.
        host_id_hex: String,
        /// A group, for example `pool/lab/gpu`, which is also in `pool/lab`. Repeat for each one.
        #[arg(long = "group")]
        groups: Vec<String>,
        /// What `certificate` printed.
        #[arg(long)]
        certificate: String,
        /// What `groups` printed, if anything.
        #[arg(long)]
        after: Option<String>,
        #[command(flatten)]
        signer: Signer,
    },
    /// Put a machine in exactly the groups that were signed.
    SetGroups {
        /// What `sign-groups` printed.
        groups: String,
        /// As for `transfer`.
        #[arg(long = "delegation")]
        delegations: Vec<String>,
    },
    /// Print the epoch of the keys that sign for a user, and then each key.
    Keys { owner: String },
    /// Sign the keys that replace the present ones of a user, and print them. Needs no daemon.
    SignKeys {
        owner: String,
        /// One more than what `keys` printed.
        #[arg(long)]
        epoch: u64,
        /// Public key as `new-key` prints it. Repeat for each device, also for one that stays.
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        /// File that `new-key` made for one of the present keys.
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Replace the keys of a user. What the old keys signed and nobody has recorded counts for nothing afterwards.
    ReplaceKeys {
        /// What `sign-keys` printed.
        keys: String,
    },
}

fn array32(what: &str, text: &str) -> Result<[u8; 32], String> {
    unhex(text.trim())?.try_into().map_err(|_| format!("{what} is not 32 bytes of hex"))
}

/// A challenge and the fabric that the answer joins, in hex.
fn print_challenge(challenge: &[u8; 32], fabric: Option<FabricId>) -> String {
    let fabric = fabric.map(FabricId::to_hex).unwrap_or_default();
    format!("{}{fabric}", hex(challenge))
}

/// What [`print_challenge`] printed. A daemon that does not say its fabric leaves that out.
fn read_challenge(text: &str) -> Result<([u8; 32], Option<FabricId>), String> {
    let bytes = unhex(text.trim())?;
    let invalid = || "the challenge is not what `fabric owner challenge` prints".to_string();
    let (challenge, fabric) = bytes.split_first_chunk().ok_or_else(invalid)?;
    let fabric = match fabric {
        [] => None,
        id => Some(FabricId(id.try_into().map_err(|_| invalid())?)),
    };
    Ok((*challenge, fabric))
}

/// Tell the operator on standard error what became of the request to join `fabric`, unless this host is one of its hosts already.
pub async fn say_when_fabric_joins(socket: &Path, fabric: Option<FabricId>) -> Result<(), String> {
    let Some(fabric) = fabric.map(FabricId::to_hex) else { return Ok(()) };
    match send_daemon_request(socket, &DaemonControlReq::Status).await.map_err(|e| e.to_string())? {
        DaemonControlResp::Status(status) => {
            let next = status.next_fabric_id_hex.unwrap_or_else(|| status.fabric_id_hex.clone());
            if next != fabric {
                eprintln!("This host stays in the fabric {next}, so there is no tunnel between it and the hosts of {fabric}.");
            } else if status.fabric_id_hex != fabric {
                eprintln!("This host is of the fabric {fabric} once fabricd starts again.");
            }
            Ok(())
        }
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

pub fn print_cbor<T: minicbor::Encode<()>>(value: &T) -> Result<String, String> {
    minicbor::to_vec(value).map(|bytes| hex(&bytes)).map_err(|e| e.to_string())
}

pub fn read_cbor<T: for<'b> minicbor::Decode<'b, ()>>(what: &str, text: &str) -> Result<T, String> {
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

/// The revision after `last`, whose statement followed the certificate of digest `followed`. `follows` is that of the present one.
fn next_revision(last: Option<(Digest32, u64)>, follows: Digest32) -> Result<u64, String> {
    let Some((followed, revision)) = last else { return Ok(FIRST_REVISION) };
    if followed != follows {
        return Err("what is in --after was set under another certificate, so leave it out".into());
    }
    revision.checked_add(1).ok_or_else(|| "the last revision is used up".into())
}

/// Fails unless the statement in `--after` is about `expected`.
fn about(expected: HostId, stated: HostId) -> Result<(), String> {
    if stated != expected {
        return Err(format!("what is in --after is about host {}", hex(&stated.0)));
    }
    Ok(())
}

fn sign_transfer(host: HostId, to: String, certificate: &str, signer: &Signer) -> Result<String, String> {
    let (present, follows) = present_certificate(host, certificate)?;
    let next = MachineOwnershipCertificate {
        host_id: host,
        owner_principal: PrincipalId(to),
        ownership_epoch: present.ownership_epoch.checked_add(1).ok_or("the last ownership epoch is used up")?,
        follows,
        signer_keyset_epoch: signer.keyset_epoch,
    };
    print_cbor(&next.sign(&[&device_key(&signer.key_file)?]).map_err(|e| e.to_string())?)
}

fn sign_revocation(host: HostId, certificate: &str, signer: &Signer) -> Result<String, String> {
    let (_, follows) = present_certificate(host, certificate)?;
    let revocation = MachineRevocation { host_id: host, follows, signer_keyset_epoch: signer.keyset_epoch };
    print_cbor(&revocation.sign(&[&device_key(&signer.key_file)?]).map_err(|e| e.to_string())?)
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

fn certify(host: HostId, owner: &str, proof: &str, signer: &Signer) -> Result<String, String> {
    let envelope: CoseSign1Envelope = read_cbor("proof", proof)?;
    let proof = MachineEnrolmentProof::verify(&envelope).map_err(|e| e.to_string())?;
    if proof.host_id != host {
        return Err(format!("the proof is one of host {}", hex(&proof.host_id.0)));
    }
    if proof.owner_principal.0 != owner {
        return Err(format!("the machine accepted '{}' as its owner", proof.owner_principal.0));
    }
    let device = device_key(&signer.key_file)?;
    let certificate = MachineOwnershipCertificate {
        host_id: host,
        owner_principal: proof.owner_principal,
        ownership_epoch: MachineOwnership::DAY0_EPOCH,
        follows: statement_digest(&envelope.payload),
        signer_keyset_epoch: signer.keyset_epoch,
    };
    print_cbor(&certificate.sign(&[&device]).map_err(|e| e.to_string())?)
}

fn public_keys(keys: &[String]) -> Result<Vec<HostId>, String> {
    keys.iter().map(|key| array32("a device key", key).map(HostId)).collect()
}

async fn policy_of(socket: &Path, host_id_hex: &str) -> Result<MachinePolicy, String> {
    let request = DaemonControlReq::MachinePolicy { host_id: parse_host(host_id_hex)? };
    match send_daemon_request(socket, &request).await.map_err(|e| e.to_string())? {
        DaemonControlResp::MachinePolicy(policy) => Ok(policy),
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// Run `cmd` and return what it prints.
pub async fn run_owner_cmd(socket: &Path, cmd: OwnerSubCmd) -> Result<String, String> {
    let mut joins = None;
    let request = match cmd {
        OwnerSubCmd::NewKey { file } => return new_key(&file).map(|key| hex(&key.0)),
        OwnerSubCmd::Certify { host_id_hex, owner, proof, signer } => {
            return certify(parse_host(&host_id_hex)?, &owner, &proof, &signer);
        }
        OwnerSubCmd::SignTransfer { host_id_hex, to, certificate, signer } => {
            return sign_transfer(parse_host(&host_id_hex)?, to, &certificate, &signer);
        }
        OwnerSubCmd::SignRevocation { host_id_hex, certificate, signer } => {
            return sign_revocation(parse_host(&host_id_hex)?, &certificate, &signer);
        }
        OwnerSubCmd::SignBudget {
            host_id_hex,
            cpu_millis,
            memory_bytes: mem_bytes,
            take_back: owner_preempt,
            certificate,
            after,
            signer,
        } => {
            let host_id = parse_host(&host_id_hex)?;
            let (_, follows) = present_certificate(host_id, &certificate)?;
            let last = match after {
                Some(after) => {
                    let envelope = read_cbor("budget", &after)?;
                    let (budget, _) = MachineBudget::verify(&envelope).map_err(|e| e.to_string())?;
                    about(host_id, budget.host_id)?;
                    Some((budget.follows, budget.revision))
                }
                None => None,
            };
            let budget = MachineBudget {
                host_id,
                follows,
                revision: next_revision(last, follows)?,
                cpu_millis,
                mem_bytes,
                owner_preempt,
                signer_keyset_epoch: signer.keyset_epoch,
            };
            return print_cbor(&budget.sign(&[&device_key(&signer.key_file)?]).map_err(|e| e.to_string())?);
        }
        OwnerSubCmd::SignGroups { host_id_hex, groups, certificate, after, signer } => {
            let host_id = parse_host(&host_id_hex)?;
            let (_, follows) = present_certificate(host_id, &certificate)?;
            let last = match after {
                Some(after) => {
                    let envelope = read_cbor("groups", &after)?;
                    let (pools, _) = MachinePools::verify(&envelope).map_err(|e| e.to_string())?;
                    about(host_id, pools.host_id)?;
                    Some((pools.follows, pools.revision))
                }
                None => None,
            };
            let pools = MachinePools {
                host_id,
                follows,
                revision: next_revision(last, follows)?,
                pools: groups.into_iter().map(PoolPath).collect(),
                signer_keyset_epoch: signer.keyset_epoch,
            };
            return print_cbor(&pools.sign(&[&device_key(&signer.key_file)?]).map_err(|e| e.to_string())?);
        }
        OwnerSubCmd::SignKeys { owner, epoch, keys, key_file } => {
            let keyset = PrincipalKeyset {
                principal: PrincipalId(owner),
                keyset_epoch: epoch,
                authority: PrincipalAuthority::User { device_keys: public_keys(&keys)? },
            };
            return print_cbor(&keyset.sign(&[&device_key(&key_file)?]).map_err(|e| e.to_string())?);
        }
        OwnerSubCmd::Delegate { host_id_hex, to, expires_at_ms, further_hops, certificate, after, signer } => {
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
                signer_keyset_epoch: signer.keyset_epoch,
                expires_at_ms,
                further_hops,
            };
            return print_cbor(&delegation.sign(&[&device_key(&signer.key_file)?]).map_err(|e| e.to_string())?);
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
            device_keys: public_keys(&keys)?,
        },
        OwnerSubCmd::Budget { host_id_hex } => {
            return Ok(match policy_of(socket, &host_id_hex).await?.budget {
                Some(budget) => print_cbor(&budget)?,
                None => String::new(),
            });
        }
        OwnerSubCmd::Groups { host_id_hex } => {
            return Ok(match policy_of(socket, &host_id_hex).await?.pools {
                Some(pools) => print_cbor(&pools)?,
                None => String::new(),
            });
        }
        OwnerSubCmd::SetBudget { budget, delegations } => DaemonControlReq::SetMachineBudget {
            budget: read_cbor("budget", &budget)?,
            delegations: read_all("delegation", &delegations)?,
        },
        OwnerSubCmd::SetGroups { groups, delegations } => DaemonControlReq::SetMachinePools {
            pools: read_cbor("groups", &groups)?,
            delegations: read_all("delegation", &delegations)?,
        },
        OwnerSubCmd::Keys { owner } => DaemonControlReq::PrincipalKeyset { principal: PrincipalId(owner) },
        OwnerSubCmd::ReplaceKeys { keys } => {
            DaemonControlReq::ReplacePrincipalKeyset { keyset: read_cbor("keys", &keys)? }
        }
        OwnerSubCmd::Challenge { host_id_hex } => DaemonControlReq::IssueEnrolmentChallenge {
            host_id: parse_host(&host_id_hex)?,
        },
        OwnerSubCmd::Prove { owner, challenge } => {
            let (challenge, fabric) = read_challenge(&challenge)?;
            joins = fabric;
            DaemonControlReq::ProveEnrolment { owner: PrincipalId(owner), challenge, fabric }
        }
    };
    match send_daemon_request(socket, &request).await.map_err(|e| e.to_string())? {
        DaemonControlResp::Ack => Ok(String::new()),
        DaemonControlResp::EnrolmentChallenge { challenge, fabric } => Ok(print_challenge(&challenge, fabric)),
        DaemonControlResp::EnrolmentProof(proof) => {
            say_when_fabric_joins(socket, joins).await?;
            print_cbor(&proof)
        }
        DaemonControlResp::MachineCertificate(certificate) => print_cbor(&certificate),
        DaemonControlResp::PrincipalKeyset(keyset) => match keyset.authority {
            PrincipalAuthority::User { device_keys } => {
                let keys = device_keys.iter().map(|key| hex(&key.0));
                Ok(std::iter::once(keyset.keyset_epoch.to_string()).chain(keys).collect::<Vec<_>>().join("\n"))
            }
            PrincipalAuthority::Group { .. } => {
                Err(format!("'{}' is a group, whose members sign for it", keyset.principal.0))
            }
        },
        DaemonControlResp::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_statement_goes_on_from_one_about_the_same_host_and_certificate() {
        let [present, other] = [Digest32([1; 32]), Digest32([2; 32])];
        assert_eq!(next_revision(None, present), Ok(FIRST_REVISION));
        assert_eq!(next_revision(Some((present, 4)), present), Ok(5));
        assert!(next_revision(Some((other, 4)), present).unwrap_err().contains("another certificate"));
        assert!(next_revision(Some((present, u64::MAX)), present).unwrap_err().contains("used up"));

        let [host, stated] = [HostId([3; 32]), HostId([4; 32])];
        about(host, host).unwrap();
        let refused = about(host, stated).unwrap_err();
        assert!(refused.contains(&hex(&stated.0)), "{refused}");
    }

    #[test]
    fn a_challenge_brings_the_fabric_along() {
        let challenge = [7; 32];
        for fabric in [None, Some(FabricId([1, 2, 3, 4, 5]))] {
            let text = print_challenge(&challenge, fabric);
            assert_eq!(read_challenge(&format!("{text}\n")).unwrap(), (challenge, fabric));
        }
        let text = print_challenge(&challenge, Some(FabricId([1; 5])));
        for cut in [2, 10, 62, 66, 72] {
            assert!(read_challenge(&text[..cut]).is_err(), "{cut}");
        }
    }
}
