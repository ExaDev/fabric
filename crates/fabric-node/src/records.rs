//! What a host shows of its telemetry and its audit log to other hosts (Architecture Section 6.9).
//!
//! Records belong to a tenant, which is the host that a microVM was booted for, or this host for its own. A tenant lets others read them with a chain of capability tokens that carries [`OTEL_READ`] or [`AUDIT_READ`] and that it signs the first token of, so nobody can pass on more than the records of its own workloads.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::{fs, io};

use ed25519_dalek::VerifyingKey;
use fabric_control::sign_capability;
use fabric_ledger::LedgerAuditEntry;
use fabric_otel::TelemetryEntry;
use fabric_schema::cose::{CapabilityToken, CoseSign1Envelope};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::daemon::{DaemonVmInfo, FabricDaemon, PeerFrameOp, hex_encode, parse_host_id_hex, write_state_file};
use crate::enrolment::unix_ms;

/// Permission to read the telemetry of the microVMs of a tenant.
pub const OTEL_READ: &str = "otel.read";
/// Permission to read the audit records about a tenant.
pub const AUDIT_READ: &str = "audit.read";

/// The audience of tokens for these permissions.
const READ_AUDIENCE: &str = "fabric-records";

const SESSION_TENANTS_FILE: &str = "session-tenants.cbor";

/// For how many microVMs a host remembers the tenant. Nobody is shown the telemetry of those before.
const SESSIONS_KEPT: usize = 4096;

/// How long the token lasts that a host makes for its own query.
const OWN_QUERY_MS: u64 = 60_000;

/// The most bytes of records in one answer, half of what a frame between hosts can hold.
const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;

/// Which records to read.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum RecordQuery {
    /// Telemetry, or only that of one microVM or one trace.
    #[n(0)]
    Telemetry {
        /// The id of a microVM.
        #[n(0)]
        session_id: Option<String>,
        #[cbor(n(1), with = "minicbor::bytes")]
        trace_id: Option<[u8; 16]>,
    },
    /// The audit log of the ledger.
    #[n(1)]
    Audit,
}

impl RecordQuery {
    const fn permission(&self) -> &'static str {
        match self {
            Self::Telemetry { .. } => OTEL_READ,
            Self::Audit => AUDIT_READ,
        }
    }
}

/// The answer to a [`RecordQuery`], oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Records {
    #[n(0)]
    pub telemetry: Vec<TelemetryEntry>,
    #[n(1)]
    pub audit: Vec<LedgerAuditEntry>,
    /// How many older records did not fit in the answer.
    #[n(2)]
    pub omitted: u64,
}

/// A query of the host that the last token of `chain` is for.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ReadRecordsReq {
    #[n(0)]
    chain: Vec<CoseSign1Envelope>,
    #[n(1)]
    query: RecordQuery,
}

/// What a token is to allow.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ReadGrant {
    /// [`OTEL_READ`], [`AUDIT_READ`] or both.
    #[n(0)]
    pub permissions: Vec<String>,
    #[n(1)]
    pub valid_ms: u64,
    /// How many hosts in turn the reader can pass it on to. A token that passes on another one leaves this to that one.
    #[n(2)]
    pub further_hops: u16,
}

/// The tenants of microVMs, oldest first.
#[derive(Debug)]
pub(crate) struct SessionTenants(Mutex<VecDeque<(String, HostId)>>);

impl SessionTenants {
    pub(crate) fn open(state_dir: &Path) -> FabricResult<Self> {
        let path = state_dir.join(SESSION_TENANTS_FILE);
        let known: Vec<(String, HostId)> = match fs::read(&path) {
            Ok(raw) => minicbor::decode(&raw)
                .map_err(|e| FabricError::InvalidState(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(FabricError::Transport(format!("read {}: {e}", path.display()))),
        };
        Ok(Self(Mutex::new(known.into())))
    }

    fn note(&self, state_dir: &Path, session: &str, tenant: HostId) -> FabricResult<()> {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        known.push_back((session.to_owned(), tenant));
        if known.len() > SESSIONS_KEPT {
            known.pop_front();
        }
        let raw = minicbor::to_vec(known.iter().collect::<Vec<_>>())
            .map_err(|e| FabricError::InvalidState(format!("encode the tenants of microVMs: {e}")))?;
        write_state_file(state_dir, SESSION_TENANTS_FILE, &raw)
    }

    fn of(&self, tenant: HostId) -> BTreeSet<String> {
        let known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        known.iter().filter(|(_, of)| *of == tenant).map(|(session, _)| session.clone()).collect()
    }
}

/// The newest of `records` that fit in `room` bytes, and how many do not. `room` becomes what is left.
fn newest<T: Encode<()>>(records: Vec<T>, room: &mut usize) -> FabricResult<(Vec<T>, u64)> {
    let mut kept = VecDeque::new();
    let mut omitted = 0;
    for record in records.into_iter().rev() {
        let size = minicbor::to_vec(&record)
            .map_err(|e| FabricError::InvalidState(format!("encode a record: {e}")))?
            .len();
        if omitted == 0 && size <= *room {
            *room -= size;
            kept.push_front(record);
        } else {
            omitted += 1;
        }
    }
    Ok((kept.into(), omitted))
}

pub(crate) fn random_id() -> FabricResult<[u8; 16]> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id)
        .map_err(|e| FabricError::InvalidState(format!("no randomness for a token: {e}")))?;
    Ok(id)
}

fn token_in(envelope: &CoseSign1Envelope) -> FabricResult<CapabilityToken> {
    minicbor::decode(&envelope.payload)
        .map_err(|e| FabricError::InvalidState(format!("decode a capability token: {e}")))
}

impl FabricDaemon {
    /// Do `boot` for `tenant`, whose records the telemetry of the microVM and what else is about it are.
    pub(crate) async fn boot_for(
        &self,
        tenant: HostId,
        boot: impl Future<Output = FabricResult<DaemonVmInfo>>,
    ) -> FabricResult<DaemonVmInfo> {
        let info = boot.await?;
        if let Err(e) = self.note_tenant(tenant, &info) {
            self.stop_local_vm_internal(&info.vm_id_hex, true).await?;
            return Err(e);
        }
        Ok(info)
    }

    /// Fails with `Denied` if `peer` is of another fabric and this host did not boot the microVM `vm`, an id or a name, for it.
    pub(crate) async fn check_tenant(&self, peer: HostId, vm: &str) -> FabricResult<()> {
        if !self.authorized_peers.is_foreign(&peer) {
            return Ok(());
        }
        let is_tenant = match self.resolve_local_vm_id(vm).await {
            Some(id) => self.session_tenants.of(peer).contains(&id),
            // A persistent microVM that does not run now has no id, and its record says whose it is.
            None => {
                let records = self.load_persistent_vm_records();
                records.iter().any(|record| record.vm_name == vm && record.consumer == Some(peer))
            }
        };
        if !is_tenant {
            return Err(FabricError::Denied(format!("this host booted no microVM '{vm}' for that host of another fabric")));
        }
        Ok(())
    }

    fn note_tenant(&self, tenant: HostId, info: &DaemonVmInfo) -> FabricResult<()> {
        self.session_tenants.note(&self.config.state_dir, &info.vm_id_hex, tenant)?;
        if tenant != self.identity.host_id && info.persistent == Some(true) {
            // The microVM starts again for the same tenant.
            let name = info.vm_name.as_deref().unwrap_or(&info.vm_id_hex);
            let mut records = self.load_persistent_vm_records();
            for record in records.iter_mut().filter(|record| record.vm_name == name) {
                record.consumer = Some(tenant);
            }
            self.save_persistent_vm_records(&records)?;
        }
        Ok(())
    }

    /// Allow the host `reader`, a name or an id in hex, to read what `grant` states, and return the chain of tokens that it presents.
    ///
    /// With an empty `held`, the chain is about the records of the tenant that this host is. Else it passes on `held`, a chain for this host. Fails with `Denied` when the grant allows more than `held`.
    pub(crate) async fn grant_read(
        &self,
        reader: &str,
        grant: ReadGrant,
        held: Vec<CoseSign1Envelope>,
    ) -> FabricResult<Vec<CoseSign1Envelope>> {
        let reader = if self.is_this_node(reader).await {
            self.identity.host_id
        } else {
            match parse_host_id_hex(reader) {
                Ok(id) => id,
                Err(_) => self.resolve_target_peer(reader).await?.meta.host_id,
            }
        };
        let ReadGrant { permissions, valid_ms, further_hops } = grant;
        if let Some(other) = permissions.iter().find(|p| ![OTEL_READ, AUDIT_READ].contains(&p.as_str())) {
            return Err(FabricError::InvalidState(format!("'{other}' is no permission to read records")));
        }
        let now = unix_ms()?;
        let expires_at_ms = now.saturating_add(valid_ms);
        let mut token = CapabilityToken {
            token_id: random_id()?,
            issuer_id: self.identity.host_id,
            subject_id: reader,
            capabilities: permissions,
            issued_at_ms: now,
            not_before_ms: now,
            expires_at_ms,
            hop_count: 0,
            max_hops: further_hops,
            audience: READ_AUDIENCE.into(),
            residency_allow: Vec::new(),
            parent_token_digest: None,
            charging_chain: Vec::new(),
            memoize_scope: None,
            nonce: random_id()?,
            extra: BTreeMap::new(),
        };
        if let Some(last) = held.last() {
            let parent = token_in(last)?;
            token.expires_at_ms = expires_at_ms.min(parent.expires_at_ms);
            token.hop_count = parent.hop_count.saturating_add(1);
            token.max_hops = parent.max_hops;
            token.parent_token_digest = Some(parent.canonical_digest()?);
            token.residency_allow = parent.residency_allow;
            token.charging_chain = parent.charging_chain;
        }
        let mut chain = held;
        chain.push(sign_capability(&self.identity.signing_key(), &token)?);
        self.check_read_chain(&chain, reader).await?;
        Ok(chain)
    }

    /// The tenant whose records `chain` is about and the last token of it, which has to be for `reader`.
    async fn check_read_chain(
        &self,
        chain: &[CoseSign1Envelope],
        reader: HostId,
    ) -> FabricResult<(HostId, CapabilityToken)> {
        let hosts = self.enrolled_peers().await.into_iter().chain([self.identity.host_id]);
        let keys = hosts
            .map(|host| {
                let key = VerifyingKey::from_bytes(&host.0)
                    .map_err(|e| FabricError::InvalidState(format!("the id of a host is no key: {e}")))?;
                Ok((host, key))
            })
            .collect::<FabricResult<BTreeMap<_, _>>>()?;
        let last = self.control.verify_capability(chain, READ_AUDIENCE, reader, &keys, unix_ms()?)?;
        let first = chain.first().ok_or_else(|| FabricError::Denied("no capability token".into()))?;
        Ok((token_in(first)?.issuer_id, last))
    }

    /// Answer `req` of `reader` with the records that its chain covers.
    pub(crate) async fn records_for(&self, reader: HostId, req: ReadRecordsReq) -> FabricResult<Records> {
        let ReadRecordsReq { chain, query } = req;
        let (tenant, token) = self.check_read_chain(&chain, reader).await?;
        let permission = query.permission();
        if !token.capabilities.iter().any(|capability| capability == permission) {
            return Err(FabricError::Denied(format!("the capability token does not allow {permission}")));
        }
        let mut room = MAX_ANSWER_BYTES;
        match query {
            RecordQuery::Telemetry { session_id, trace_id } => {
                let sessions = self.session_tenants.of(tenant);
                let mut entries = self.telemetry.decode_entries(session_id.as_deref()).await?;
                entries.retain(|entry| {
                    let of_tenant = match &entry.session_id {
                        Some(session) => sessions.contains(session),
                        None => tenant == self.identity.host_id,
                    };
                    of_tenant && (trace_id.is_none() || entry.trace_id == trace_id)
                });
                let (telemetry, omitted) = newest(entries, &mut room)?;
                Ok(Records { telemetry, omitted, ..Records::default() })
            }
            RecordQuery::Audit => {
                let mut entries = self.ledger().audit_log()?;
                entries.retain(|entry| [entry.actor_a, entry.actor_b].contains(&tenant));
                let (audit, omitted) = newest(entries, &mut room)?;
                Ok(Records { audit, omitted, ..Records::default() })
            }
        }
    }

    /// Read records of `host`, the name of this host or of a peer, or the start of its id.
    ///
    /// `chain` is what [`Self::grant_read`] returned for this host. With an empty one, the query is about the records of the tenant that this host is.
    pub(crate) async fn read_records(
        &self,
        host: &str,
        chain: Vec<CoseSign1Envelope>,
        query: RecordQuery,
    ) -> FabricResult<Records> {
        let own = self.identity.host_id;
        let chain = if chain.is_empty() {
            let grant = ReadGrant {
                permissions: vec![query.permission().into()],
                valid_ms: OWN_QUERY_MS,
                further_hops: 0,
            };
            self.grant_read(&hex_encode(&own.0), grant, chain).await?
        } else {
            chain
        };
        let req = ReadRecordsReq { chain, query };
        if self.is_this_node(host).await {
            return self.records_for(own, req).await;
        }
        let peer = self.resolve_target_peer(host).await?;
        let payload = minicbor::to_vec(&req)
            .map_err(|e| FabricError::InvalidState(format!("encode ReadRecords: {e}")))?;
        let reply = self.call_peer_entry(&peer, PeerFrameOp::ReadRecords, payload).await?;
        minicbor::decode(&reply.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode the records of a peer: {e}")))
    }
}

#[cfg(all(test, unix))]
mod tests;
