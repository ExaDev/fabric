//! The exchange of usage receipts between a host that runs a microVM and the host of another owner that booted it there.
//!
//! The provider meters the microVM in windows of `T_receipt`, and the consumer counter-signs each. A microVM whose receipt is not signed within `T_receipt_grace` has its processors stopped until it is. The consumer signs only what it can account for: a microVM that it booted, with the processors it asked for, for no longer than has passed on its own clock.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use fabric_ledger::{LedgerPolicy, WorkloadMeter};
use fabric_ledger::windows::{CORE_MS_WEIGHT, MeteredWorkload, MeteringOrder, ReceiptWindows};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    CoseSignEnvelope, ResourceUsage, USAGE_RECEIPT_AAD, USAGE_RECEIPT_CONTENT_TYPE, UsageReceipt,
    mints_credit,
};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult, UsageLedger};
use fabric_vmm::core_vmm::driver::call_worker;
use fabric_vmm::core_vmm::protocol::{CoreVmmWorkerReq, CoreVmmWorkerResp};
use minicbor::{Decode, Encode};
use tokio::sync::Notify;

use crate::capabilities::USAGE_RECEIPTS;
use crate::daemon::{
    DaemonVmInfo, FabricDaemon, MigratingVmGuard, PeerFrameOp, hex_encode, write_state_file,
};

/// The file of [`LedgerPolicy`] in the state directory. The defaults hold if it is absent.
const LEDGER_POLICY_FILE: &str = "ledger_policy.json";

const BORROWED_VMS_FILE: &str = "borrowed_vms.cbor";

/// How often the windows are looked at if no deadline comes first. Unsigned receipts are offered after each look.
const TICK: Duration = Duration::from_secs(1);

/// What a consumer may take to answer. An answer that comes later is asked for again.
const COUNTER_SIGN_LIMIT: Duration = Duration::from_secs(5);

/// What the clocks of two hosts may differ by over one second, in microseconds. NTP slews a clock by at most half of it.
const CLOCK_DRIFT_US_PER_S: u64 = 1_000;

/// What a consumer allows on top of the time that passed, because both hosts count whole milliseconds.
const CLOCK_ROUNDING_US: u64 = 2_000;

/// How many microVMs a consumer remembers after their last receipt, so that it answers again if the answer was lost.
const SETTLED_KEPT: usize = 64;

/// A receipt that the provider has signed.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CounterSignReq {
    /// The microVM that the receipt is for, by the name it keeps when it is booted again.
    #[n(0)]
    vm_name: Option<String>,
    #[n(1)]
    envelope: CoseSignEnvelope,
    /// Whether the microVM has ended and no receipt follows.
    #[n(2)]
    last: bool,
}

/// A microVM of this host on a provider of another owner.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct BorrowedVm {
    #[n(0)]
    provider: HostId,
    #[cbor(n(1), with = "minicbor::bytes")]
    vm_id: [u8; 16],
    #[n(2)]
    vm_name: Option<String>,
    #[n(3)]
    vcpus: u32,
    /// The last receipt that was signed: its number and its hash.
    #[n(4)]
    head: Option<(u64, Digest32)>,
    /// Whether that was the last receipt of the microVM.
    #[n(5)]
    settled: bool,
}

/// The running time that a provider may still charge for one microVM.
///
/// It grows with the clock of this host up to what a provider can have outstanding, so neither an overlap of windows nor time from long ago is signed.
#[derive(Debug, Clone, Copy)]
struct Allowance {
    left_us: u64,
    counted_to: BootTime,
}

/// Both sides of the exchange that one host has.
#[derive(Debug)]
pub(crate) struct UsageExchange {
    policy: LedgerPolicy,
    windows: Mutex<ReceiptWindows>,
    /// By microVM, why its receipt was not signed at the last attempt.
    refusals: Mutex<BTreeMap<[u8; 16], String>>,
    borrowed: Mutex<Vec<(BorrowedVm, Allowance)>>,
    /// Told after each look at the windows, which may have closed one.
    looked: Notify,
}

/// What a microVM is booted from.
pub(crate) struct BootArtefact {
    pub(crate) kernel: String,
    pub(crate) initrd: Option<String>,
    pub(crate) rootfs_image: Option<String>,
    pub(crate) persistent: bool,
}

/// What is known of a workload before it boots.
struct Consumption {
    consumer: HostId,
    provider_owner: PrincipalId,
    consumer_owner: PrincipalId,
    artifact_root: Digest32,
    kernel_digest: Digest32,
}

/// Read the policy of the ledger from the state directory.
pub(crate) fn load_ledger_policy(state_dir: &Path) -> FabricResult<LedgerPolicy> {
    let path = state_dir.join(LEDGER_POLICY_FILE);
    match fs::read(&path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map_err(|e| FabricError::InvalidState(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(LedgerPolicy::default()),
        Err(e) => Err(FabricError::Transport(format!("read {}: {e}", path.display()))),
    }
}

/// The state behind these locks is changed in whole steps, so it is sound after a panic of another holder.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl UsageExchange {
    pub(crate) fn open(state_dir: &Path, policy: LedgerPolicy) -> FabricResult<Self> {
        let path = state_dir.join(BORROWED_VMS_FILE);
        let known: Vec<BorrowedVm> = match fs::read(&path) {
            Ok(raw) => minicbor::decode(&raw)
                .map_err(|e| FabricError::InvalidState(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(FabricError::Transport(format!("read {}: {e}", path.display()))),
        };
        // What ran while this daemon was down can be outstanding in full.
        let full = Allowance { left_us: outstanding_us(&policy), counted_to: BootTime::now() };
        Ok(Self {
            policy,
            windows: Mutex::new(ReceiptWindows::new(&policy)?),
            refusals: Mutex::default(),
            borrowed: Mutex::new(known.into_iter().map(|vm| (vm, full)).collect()),
            looked: Notify::new(),
        })
    }

    pub(crate) fn is_throttled(&self, vm_id: [u8; 16]) -> bool {
        lock(&self.windows).is_throttled(vm_id)
    }

    /// Refuse what would start the processors of a throttled microVM, here or on another host.
    pub(crate) fn refuse_throttled(&self, vm_id: [u8; 16]) -> FabricResult<()> {
        if self.is_throttled(vm_id) {
            return Err(FabricError::Denied(
                "the microVM is throttled until its consumer counter-signs its usage receipts".into(),
            ));
        }
        Ok(())
    }
}

/// The most running time that a provider can have without a receipt.
fn outstanding_us(policy: &LedgerPolicy) -> u64 {
    let outstanding_ms = policy.t_receipt_max_ms.saturating_add(policy.t_receipt_grace_ms);
    outstanding_ms
        .saturating_mul(1_000 + CLOCK_DRIFT_US_PER_S / 1_000)
        .saturating_add(CLOCK_ROUNDING_US)
}

impl Allowance {
    /// Take the length of a window from what is left at `now`.
    fn spend(&mut self, window_ms: u64, now: BootTime, policy: &LedgerPolicy) -> FabricResult<()> {
        let passed_us = now
            .saturating_sub_ms(self.counted_to)
            .saturating_mul(1_000 + CLOCK_DRIFT_US_PER_S / 1_000);
        self.left_us = self.left_us.saturating_add(passed_us).min(outstanding_us(policy));
        self.counted_to = now;
        self.left_us = self.left_us.checked_sub(window_ms.saturating_mul(1_000)).ok_or_else(|| {
            FabricError::Denied("the receipt charges more time than has passed".into())
        })?;
        Ok(())
    }
}

/// Check a receipt that `vm` is charged for. Returns the head of the chain after it.
fn check_receipt(
    vm: &BorrowedVm,
    receipt: &UsageReceipt,
    owners: [Option<&PrincipalId>; 2],
    policy: &LedgerPolicy,
) -> FabricResult<(u64, Digest32)> {
    let refused = |reason: &str| Err(FabricError::Denied(format!("the receipt {reason}")));
    receipt.validate_invariants()?;
    let restarted = receipt.workload_id != vm.vm_id;
    let (seq, prev_hash) = match vm.head {
        Some((seq, hash)) if !restarted => (seq + 1, hash),
        _ => (UsageReceipt::FIRST_SEQ, UsageReceipt::CHAIN_START),
    };
    if (receipt.receipt_seq, receipt.prev_receipt_hash) != (seq, prev_hash) {
        return refused("does not follow the last one that was signed");
    }
    if receipt.window_ms() > policy.t_receipt_max_ms {
        return refused("has a window longer than T_receipt");
    }
    let [provider_owner, own_owner] = owners;
    if receipt.provider_owner_principal.as_ref() != provider_owner
        || receipt.consumer_charging_chain.iter().collect::<Vec<_>>()
            != own_owner.into_iter().collect::<Vec<_>>()
    {
        return refused("names other owners than those recorded here");
    }
    let [usage] = receipt.resource_vector.as_slice() else {
        return refused("charges for more than processor time");
    };
    let allocated = receipt.window_ms().saturating_mul(u64::from(vm.vcpus));
    if usage.dimension_id != ResourceUsage::CPU_CORE_MS
        || usage.tier_perf_weight != CORE_MS_WEIGHT
        || usage.raw_quantity > allocated
    {
        return refused("charges for more than the processors of the microVM");
    }
    Ok((receipt.receipt_seq, receipt.chain_hash()?))
}

fn digest_of_file(path: &Path) -> FabricResult<Digest32> {
    let read = || -> io::Result<Digest32> {
        let mut hasher = blake3::Hasher::new();
        io::copy(&mut fs::File::open(path)?, &mut hasher)?;
        Ok(Digest32(*hasher.finalize().as_bytes()))
    };
    read().map_err(|e| FabricError::Transport(format!("read {}: {e}", path.display())))
}

fn receipt_in(envelope: &CoseSignEnvelope) -> FabricResult<UsageReceipt> {
    minicbor::decode(&envelope.payload)
        .map_err(|e| FabricError::InvalidState(format!("decode UsageReceipt: {e}")))
}

pub(crate) fn verifying_key(host: HostId) -> FabricResult<VerifyingKey> {
    VerifyingKey::from_bytes(&host.0)
        .map_err(|e| FabricError::InvalidState(format!("the id of a host is no key: {e}")))
}

impl FabricDaemon {
    async fn owners_of(&self, hosts: [HostId; 2]) -> [Option<PrincipalId>; 2] {
        let owners = self.machine_owners.lock().await;
        hosts.map(|host| {
            owners.owners().find(|o| o.host_id == host).map(|o| o.owner_principal.clone())
        })
    }

    /// The hosts that have the owner of this host, itself among them. None if the owner is not known.
    pub(crate) async fn owned_hosts(&self) -> BTreeSet<HostId> {
        let owners = self.machine_owners.lock().await;
        let own = owners.owners().find(|o| o.host_id == self.identity.host_id);
        own.map_or_else(BTreeSet::new, |own| {
            let same = owners.owners().filter(|o| o.owner_principal == own.owner_principal);
            same.map(|o| o.host_id).collect()
        })
    }

    /// Refuse new work of a host that did not sign a receipt in time.
    pub(crate) fn refuse_overdue_consumer(&self, consumer: HostId) -> FabricResult<()> {
        if lock(&self.usage.windows).is_overdue(consumer, BootTime::now())? {
            return Err(FabricError::Denied(
                "a usage receipt was not counter-signed in time, and no work is accepted until it is".into(),
            ));
        }
        Ok(())
    }

    /// Refuse a consumer of another owner that could not counter-sign the receipts of a microVM.
    pub(crate) async fn require_counter_signer(&self, consumer: HostId) -> FabricResult<()> {
        let owners = self.owners_of([self.identity.host_id, consumer]).await;
        if !mints_credit(owners[0].as_ref(), owners[1].as_ref()) {
            return Ok(());
        }
        let signs = self.peers.lock().await.get(&consumer).is_some_and(|peer| {
            peer.check_understands(PeerFrameOp::UsageReceiptCounterSign).is_ok()
        });
        if !signs {
            return Err(FabricError::Denied(format!(
                "a host of another owner that does not report {USAGE_RECEIPTS} cannot boot a microVM here"
            )));
        }
        Ok(())
    }

    /// Have the ledger trust what `host` signs, as a host of the fabric that it is of.
    pub(crate) fn trust_in_ledger(&self, host: HostId) -> FabricResult<()> {
        let fabric = self.authorized_peers.fabric_of(&host);
        let foreign = (fabric != self.identity.fabric_id).then_some(fabric);
        self.ledger().register_host_verifier(host, verifying_key(host)?, foreign)
    }

    /// Do `boot` for `consumer`, and meter the microVM.
    ///
    /// # Errors
    ///
    /// Those of `boot` and of the metering, which stops the microVM again. `Denied`, and `boot` has not begun, when `consumer` is of another fabric and has no `PeeringGrant` with this host.
    pub(crate) async fn boot_metered(
        &self,
        consumer: HostId,
        artefact: BootArtefact,
        boot: impl Future<Output = FabricResult<DaemonVmInfo>>,
    ) -> FabricResult<DaemonVmInfo> {
        self.check_peered(consumer)?;
        let consumption = self.prepare_metering(consumer, artefact).await?;
        let info = self.boot_for(consumer, boot).await?;
        if let Some(consumption) = consumption {
            if let Err(e) = self.begin_metering(consumption, &info).await {
                self.stop_local_vm_internal(&info.vm_id_hex, true).await?;
                return Err(e);
            }
        }
        Ok(info)
    }

    /// What `consumer` is charged for, or `None` if the use earns no credit, because both hosts have one owner or an owner is not known.
    async fn prepare_metering(
        &self,
        consumer: HostId,
        artefact: BootArtefact,
    ) -> FabricResult<Option<Consumption>> {
        let owners = self.owners_of([self.identity.host_id, consumer]).await;
        if !mints_credit(owners[0].as_ref(), owners[1].as_ref()) {
            return Ok(None);
        }
        let [Some(provider_owner), Some(consumer_owner)] = owners else {
            return Ok(None);
        };
        let BootArtefact { kernel, initrd, rootfs_image, persistent } = artefact;
        // The disk is a copy of the image that the guest writes to, so the image is what ran.
        let image = match rootfs_image.as_deref() {
            Some("auto") => self.host_caps.default_rootfs.clone(),
            None if persistent => self.host_caps.default_rootfs.clone(),
            Some("none") | None => None,
            Some(_) => rootfs_image,
        };
        let image = PathBuf::from(image.or(initrd).unwrap_or_else(|| kernel.clone()));
        let kernel = PathBuf::from(kernel);
        let digests = tokio::task::spawn_blocking(move || {
            Ok::<_, FabricError>((digest_of_file(&image)?, digest_of_file(&kernel)?))
        });
        let (artifact_root, kernel_digest) = digests
            .await
            .map_err(|e| FabricError::Transport(format!("join the digests of an image: {e}")))??;
        Ok(Some(Consumption { consumer, provider_owner, consumer_owner, artifact_root, kernel_digest }))
    }

    /// Meter the microVM `info`, which has run since it says.
    async fn begin_metering(
        &self,
        consumption: Consumption,
        info: &DaemonVmInfo,
    ) -> FabricResult<()> {
        let Consumption { consumer, provider_owner, consumer_owner, artifact_root, kernel_digest } =
            consumption;
        let provider = self.identity.host_id;
        for host in [provider, consumer] {
            self.trust_in_ledger(host)?;
        }
        let vm_id = self
            .vms
            .lock()
            .await
            .get(&info.vm_id_hex)
            .map(|vm| vm.vm_id)
            .ok_or_else(|| FabricError::NotFound(format!("vm {} not found", info.vm_id_hex)))?;
        // No quote of the microVM was accepted, so only its processors and the time bound what it is charged for.
        let meter = WorkloadMeter { vcpus: info.vcpus, attested_cycles: false };
        self.ledger().meter_workload(provider, vm_id, meter)?;
        let workload = MeteredWorkload {
            workload_id: vm_id,
            provider,
            provider_owner,
            consumer,
            consumer_owner,
            vcpus: info.vcpus,
            runtime_id: RuntimeId::new(&info.runtime_id)?,
            artifact_root,
            kernel_digest: Some(kernel_digest),
        };
        lock(&self.usage.windows).begin(workload, BootTime::from_millis(info.started_at_boot_ms))
    }

    /// Note a microVM that `provider` booted for this host after `requested_at`, so that its receipts are signed.
    pub(crate) async fn note_borrowed_vm(
        &self,
        provider: HostId,
        info: &DaemonVmInfo,
        requested_at: BootTime,
    ) -> FabricResult<()> {
        let owners = self.owners_of([provider, self.identity.host_id]).await;
        if !mints_credit(owners[0].as_ref(), owners[1].as_ref()) {
            return Ok(());
        }
        let vm = BorrowedVm {
            provider,
            vm_id: parse_vm_id(&info.vm_id_hex)?,
            vm_name: info.vm_name.clone(),
            vcpus: info.vcpus,
            head: None,
            settled: false,
        };
        let allowance = Allowance { left_us: CLOCK_ROUNDING_US, counted_to: requested_at };
        let mut borrowed = lock(&self.usage.borrowed);
        borrowed.push((vm, allowance));
        let mut settled = borrowed.iter().filter(|(vm, _)| vm.settled).count();
        borrowed.retain(|(vm, _)| {
            let forgotten = vm.settled && settled > SETTLED_KEPT;
            settled -= usize::from(forgotten);
            !forgotten
        });
        self.save_borrowed_vms(&borrowed)
    }

    fn save_borrowed_vms(&self, borrowed: &[(BorrowedVm, Allowance)]) -> FabricResult<()> {
        let vms: Vec<&BorrowedVm> = borrowed.iter().map(|(vm, _)| vm).collect();
        let raw = minicbor::to_vec(&vms)
            .map_err(|e| FabricError::InvalidState(format!("encode the borrowed microVMs: {e}")))?;
        write_state_file(&self.config.state_dir, BORROWED_VMS_FILE, &raw)
    }

    /// Counter-sign a receipt of `provider` if this host can account for it.
    pub(crate) async fn counter_sign_usage(
        &self,
        provider: HostId,
        req: CounterSignReq,
    ) -> FabricResult<CoseSignEnvelope> {
        let CounterSignReq { vm_name, mut envelope, last } = req;
        let keys = BTreeMap::from([(provider, verifying_key(provider)?)]);
        envelope.verify_ed25519_all(&keys, &[provider], USAGE_RECEIPT_AAD)?;
        let receipt = receipt_in(&envelope)?;
        if receipt.provider_host_id != provider {
            return Err(FabricError::Denied("the receipt is of another provider".into()));
        }
        envelope.add_ed25519_signature(
            (self.identity.host_id, &self.identity.signing_key()),
            USAGE_RECEIPT_AAD,
        )?;
        let owners = self.owners_of([provider, self.identity.host_id]).await;
        {
            let mut borrowed = lock(&self.usage.borrowed);
            let of_provider = |vm: &BorrowedVm| vm.provider == provider;
            let position = borrowed
                .iter()
                .position(|(vm, _)| of_provider(vm) && vm.vm_id == receipt.workload_id)
                .or_else(|| {
                    // A persistent microVM has a new id each time its host boots it.
                    borrowed.iter().rposition(|(vm, _)| {
                        of_provider(vm) && !vm.settled && vm.vm_name.is_some() && vm.vm_name == vm_name
                    })
                });
            let Some((vm, allowance)) = position.map(|at| &mut borrowed[at]) else {
                return Err(FabricError::Denied("this host did not boot the workload of the receipt".into()));
            };
            let signed_before = vm.vm_id == receipt.workload_id
                && vm.head == Some((receipt.receipt_seq, receipt.chain_hash()?));
            // The provider asks again if the answer was lost.
            if !signed_before {
                let policy = &self.usage.policy;
                let head = check_receipt(vm, &receipt, owners.each_ref().map(Option::as_ref), policy)?;
                let mut left = *allowance;
                left.spend(receipt.window_ms(), BootTime::now(), policy)?;
                // This host keeps what it owes too, or it could not tell later that a checkpoint states it. After a crash the receipt can be there already.
                if self.ledger().newest_receipt(provider, receipt.workload_id)? != Some(head) {
                    let meter = WorkloadMeter { vcpus: vm.vcpus, attested_cycles: false };
                    self.trust_in_ledger(provider)?;
                    self.ledger().meter_workload(provider, receipt.workload_id, meter)?;
                    self.ledger().record_receipt(envelope.clone())?;
                }
                *allowance = left;
                vm.vm_id = receipt.workload_id;
                vm.head = Some(head);
                vm.settled = last;
                self.save_borrowed_vms(&borrowed)?;
            }
        }
        Ok(envelope)
    }

    /// Offer the oldest unsigned receipt of each microVM to its consumer.
    async fn exchange_receipts_once(&self) {
        let unsigned = lock(&self.usage.windows).unsigned();
        let mut asked = tokio::task::JoinSet::new();
        for (consumer, receipt) in unsigned {
            let daemon = self.clone();
            asked.spawn(async move {
                let signed = tokio::time::timeout(
                    COUNTER_SIGN_LIMIT,
                    daemon.settle_receipt(consumer, &receipt),
                );
                let result = signed.await.unwrap_or_else(|_| {
                    Err(FabricError::Transport("the consumer did not answer in time".into()))
                });
                let mut refusals = lock(&daemon.usage.refusals);
                match result {
                    Ok(()) => {
                        refusals.remove(&receipt.workload_id);
                        lock(&daemon.usage.windows).signed(&receipt);
                    }
                    Err(e) => {
                        refusals.insert(receipt.workload_id, e.to_string());
                    }
                }
            });
        }
        while asked.join_next().await.is_some() {}
    }

    /// Have `consumer` counter-sign a receipt, and record it in the ledger.
    async fn settle_receipt(&self, consumer: HostId, receipt: &UsageReceipt) -> FabricResult<()> {
        let peer = self.peers.lock().await.get(&consumer).cloned().ok_or_else(|| {
            FabricError::NotFound("the consumer is not a peer of this host now".into())
        })?;
        let vm_name = {
            let vms = self.vms.lock().await;
            vms.get(&hex_encode(&receipt.workload_id)).and_then(|vm| vm.info.vm_name.clone())
        };
        let last = lock(&self.usage.windows).is_last(receipt);
        let payload = minicbor::to_vec(receipt)
            .map_err(|e| FabricError::InvalidState(format!("encode UsageReceipt: {e}")))?;
        let envelope = CoseSignEnvelope::sign_ed25519_multi(
            &[(self.identity.host_id, &self.identity.signing_key())],
            Some(USAGE_RECEIPT_CONTENT_TYPE),
            payload,
            USAGE_RECEIPT_AAD,
        )?;
        let req = minicbor::to_vec(CounterSignReq { vm_name, envelope, last })
            .map_err(|e| FabricError::InvalidState(format!("encode CounterSignReq: {e}")))?;
        let reply = self.call_peer_entry(&peer, PeerFrameOp::UsageReceiptCounterSign, req).await?;
        let signed: CoseSignEnvelope = minicbor::decode(&reply.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode a counter-signed receipt: {e}")))?;
        if receipt_in(&signed)? != *receipt {
            return Err(FabricError::Denied("the consumer signed another receipt".into()));
        }
        self.ledger().record_window_receipt(signed).await
    }

    /// Close the windows that are over, stop the processors of each microVM whose receipt is overdue, and start those of each whose receipts are all signed. Returns how long nothing else is due.
    async fn enforce_receipts_once(&self) -> FabricResult<Duration> {
        let running: Vec<[u8; 16]> = self.vms.lock().await.values().map(|vm| vm.vm_id).collect();
        let (orders, throttled) = {
            let now = BootTime::now();
            let mut windows = lock(&self.usage.windows);
            let (metered, gone): (Vec<_>, Vec<_>) =
                windows.metered().into_iter().partition(|id| running.contains(id));
            for id in gone {
                windows.end(id, now)?;
            }
            let throttled: Vec<_> =
                metered.into_iter().filter(|id| windows.is_throttled(*id)).collect();
            (windows.enforce(now)?, throttled)
        };
        for id in throttled {
            // A shadow that was being set up when the processors stopped has started them again.
            if self.is_shadowed(id).await {
                self.set_vm_processors(id, false).await?;
            }
        }
        for (id, order) in orders {
            let run = order == MeteringOrder::Resume;
            if let Err(e) = self.set_vm_processors(id, run).await {
                eprintln!("fabricd: {order:?} of vm {}: {e}", hex_encode(&id));
                continue;
            }
            let now = BootTime::now();
            if run {
                lock(&self.usage.windows).resumed(id, now);
                eprintln!("fabricd: vm {} runs again, its receipts are signed", hex_encode(&id));
            } else {
                lock(&self.usage.windows).throttled(id, now)?;
                let reason = lock(&self.usage.refusals).get(&id).cloned().unwrap_or_default();
                eprintln!(
                    "fabricd: vm {} is throttled, a receipt was not signed in time: {reason}",
                    hex_encode(&id)
                );
            }
        }
        let now = BootTime::now();
        let deadline = lock(&self.usage.windows).next_deadline(now)?;
        Ok(deadline.map_or(TICK, |at| TICK.min(Duration::from_millis(at.saturating_sub_ms(now)))))
    }

    pub(crate) async fn is_shadowed(&self, vm_id: [u8; 16]) -> bool {
        let id_hex = hex_encode(&vm_id);
        let name = self.vms.lock().await.get(&id_hex).and_then(|vm| vm.info.vm_name.clone());
        let sessions = self.shadow_sessions.lock().await;
        sessions.get(&name.unwrap_or(id_hex)).is_some_and(|session| session.role == "active")
    }

    /// Keep others from stopping or starting the processors of a microVM of this host until the guard is dropped. Refused while it is throttled.
    pub(crate) async fn claim_processors(&self, vm_id: [u8; 16]) -> FabricResult<MigratingVmGuard> {
        let guard = self.guard_processors(vm_id).await?;
        self.usage.refuse_throttled(vm_id)?;
        Ok(guard)
    }

    pub(crate) async fn guard_processors(&self, vm_id: [u8; 16]) -> FabricResult<MigratingVmGuard> {
        let id_hex = hex_encode(&vm_id);
        let name = self.vms.lock().await.get(&id_hex).and_then(|vm| vm.info.vm_name.clone());
        self.begin_vm_migration_guard(&name.unwrap_or(id_hex))
    }

    /// Stop or start the processors of a microVM of this host.
    async fn set_vm_processors(&self, vm_id: [u8; 16], run: bool) -> FabricResult<()> {
        let _processors = self.guard_processors(vm_id).await?;
        self.order_processors(vm_id, run).await?;
        #[cfg(unix)]
        if run {
            self.catch_up_with_sleep(&hex_encode(&vm_id)).await;
        }
        Ok(())
    }

    /// Stop or start the processors of a microVM of this host, which nothing else does meanwhile.
    ///
    /// # Errors
    ///
    /// `Denied` when they are to start and this host has lost the lease of the microVM. They start once the lease is back.
    pub(crate) async fn order_processors(&self, vm_id: [u8; 16], run: bool) -> FabricResult<()> {
        let id_hex = hex_encode(&vm_id);
        let name = self.vms.lock().await.get(&id_hex).and_then(|vm| vm.info.vm_name.clone()).unwrap_or(id_hex);
        if run {
            self.vm_leases.check_start(&name)?;
        } else {
            // A shadow starts the processors again after each of its epochs.
            self.disarm_active_shadow_session(&name, "throttled").await?;
        }
        self.set_processors(vm_id, run).await?;
        if run {
            self.vm_leases.runs(&name);
        }
        Ok(())
    }

    /// Stop or start the processors of a microVM of this host, whatever its leases and its shadow say.
    pub(crate) async fn set_processors(&self, vm_id: [u8; 16], run: bool) -> FabricResult<()> {
        let (worker, vz, live_ch) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(&hex_encode(&vm_id))
                .ok_or_else(|| FabricError::NotFound("the microVM is gone".into()))?;
            (vm.live_core_vmm_sock.clone(), vm.live_vz.clone(), vm.live_ch)
        };
        if live_ch {
            let client = self.slots.cloud_hypervisor().api_client(vm_id).await?;
            return if run { client.vm_resume().await } else { client.vm_pause().await };
        }
        let set = move || match (worker, vz) {
            (Some(socket), _) => {
                let req = if run { CoreVmmWorkerReq::Resume } else { CoreVmmWorkerReq::Pause };
                match call_worker(&socket, &req)? {
                    CoreVmmWorkerResp::Ack => Ok(()),
                    CoreVmmWorkerResp::Error(e) => Err(FabricError::Transport(e)),
                    other => Err(FabricError::InvalidState(format!("unexpected answer: {other:?}"))),
                }
            }
            (None, Some(vz)) => vz.set_paused(!run).map_err(FabricError::Transport),
            (None, None) => {
                Err(FabricError::Unsupported("the microVM has no processors to stop".into()))
            }
        };
        tokio::task::spawn_blocking(set)
            .await
            .map_err(|e| FabricError::Transport(format!("join the driver of a microVM: {e}")))?
    }

    /// Meter, and exchange receipts, until the daemon shuts down.
    pub(crate) fn spawn_usage_exchange(&self) {
        let daemon = self.clone();
        let mut stopped = Box::pin(Arc::clone(&self.shutdown_notify).notified_owned());
        tokio::spawn(async move {
            loop {
                let wait = match daemon.enforce_receipts_once().await {
                    Ok(wait) => wait,
                    Err(e) => {
                        eprintln!("fabricd: usage windows: {e}");
                        TICK
                    }
                };
                daemon.usage.looked.notify_one();
                tokio::select! {
                    () = &mut stopped => break,
                    () = tokio::time::sleep(wait) => {}
                }
            }
        });
        // Apart from the above, so that a consumer that does not answer holds up no throttle.
        let daemon = self.clone();
        let mut stopped = Box::pin(Arc::clone(&self.shutdown_notify).notified_owned());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = &mut stopped => break,
                    () = daemon.usage.looked.notified() => {}
                }
                daemon.exchange_receipts_once().await;
            }
        });
    }
}

pub(crate) fn parse_vm_id(hex: &str) -> FabricResult<[u8; 16]> {
    u128::from_str_radix(hex, 16)
        .ok()
        .filter(|_| hex.len() == 32)
        .map(u128::to_be_bytes)
        .ok_or_else(|| FabricError::InvalidState(format!("'{hex}' is no microVM id")))
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use std::os::unix::net::UnixListener;

    use fabric_schema::cose::TierPerfWeight;
    use fabric_schema::guest_rpc::{CudaRpcOp, GuestFleetReq};
    use fabric_vmm::core_vmm::protocol::CoreVmmWorkerReq;
    use fabric_vmm::core_vmm::requests::{receive_request, write_frame};

    use super::*;
    use crate::daemon::PersistentVmRecord;
    use crate::daemon::tests::{enrolled_pair, pair_of_two_fabrics, track_fake_vm};
    use crate::enrolment::tests::enrol_for;
    use crate::gpu_rpc::{GpuSessionReq, SessionName};
    use crate::membership::tests::restart;
    use crate::peering::tests::{grant, grant_for};

    const T_MS: u64 = 2_000;
    const GRACE_MS: u64 = 1_500;
    const VM: [u8; 16] = [0xab; 16];

    fn policy() -> LedgerPolicy {
        LedgerPolicy {
            t_receipt_max_ms: T_MS,
            t_receipt_grace_ms: GRACE_MS,
            ..LedgerPolicy::default()
        }
    }

    /// A provider and a consumer whose hosts have these owners, with short windows.
    pub(crate) async fn hosts(dir: &Path, owners: [&str; 2]) -> [FabricDaemon; 2] {
        shorten_windows(dir);
        let pair = enrolled_pair(dir).await;
        own(&pair, owners).await;
        pair
    }

    /// The same as [`hosts`] with the owners `lender` and `borrower`, but each host is a fabric of its own.
    async fn hosts_of_two_fabrics(dir: &Path) -> [FabricDaemon; 2] {
        shorten_windows(dir);
        let pair = pair_of_two_fabrics(dir).await;
        own(&pair, ["lender", "borrower"]).await;
        pair
    }

    fn shorten_windows(dir: &Path) {
        for name in ["a", "b"] {
            fs::create_dir_all(dir.join(name)).unwrap();
            let raw = serde_json::to_vec(&policy()).unwrap();
            fs::write(dir.join(name).join(LEDGER_POLICY_FILE), raw).unwrap();
        }
    }

    async fn own(pair: &[FabricDaemon; 2], owners: [&str; 2]) {
        for daemon in pair {
            for (host, owner) in pair.iter().zip(owners) {
                enrol_for(daemon, host, owner).await;
            }
        }
    }

    /// Orders to stop (`false`) or start (`true`) the processors that the worker of a microVM got, with their times.
    type Orders = Arc<Mutex<Vec<(bool, BootTime)>>>;

    fn serve_fake_worker(socket: &Path) -> Orders {
        let listener = UnixListener::bind(socket).unwrap();
        let orders = Orders::default();
        let seen = Arc::clone(&orders);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                match receive_request(&mut stream).unwrap().0 {
                    CoreVmmWorkerReq::Pause => lock(&seen).push((false, BootTime::now())),
                    CoreVmmWorkerReq::Resume => lock(&seen).push((true, BootTime::now())),
                    other => panic!("unexpected request {other:?}"),
                }
                write_frame(&mut stream, &CoreVmmWorkerResp::Ack).unwrap();
            }
        });
        orders
    }

    fn directions(orders: &Orders) -> Vec<bool> {
        lock(orders).iter().map(|(run, _)| *run).collect()
    }

    /// Have `consumer` boot a persistent microVM on `provider`.
    async fn boot(dir: &Path, provider: &FabricDaemon, consumer: &FabricDaemon) -> (DaemonVmInfo, Orders) {
        try_boot(dir, provider, consumer).await.unwrap()
    }

    async fn try_boot(
        dir: &Path,
        provider: &FabricDaemon,
        consumer: &FabricDaemon,
    ) -> FabricResult<(DaemonVmInfo, Orders)> {
        let kernel = dir.join("kernel");
        fs::write(&kernel, b"kernel").unwrap();
        let kernel_path = kernel.display().to_string();
        let artefact = BootArtefact {
            kernel: kernel_path.clone(),
            initrd: None,
            rootfs_image: Some("none".into()),
            persistent: true,
        };
        let socket = dir.join("worker.sock");
        let orders = serve_fake_worker(&socket);
        let boot = async {
            let id = track_fake_vm(provider, VM, Some("lent"), dir.join("no-guest.sock")).await;
            let mut vms = provider.vms.lock().await;
            let vm = vms.get_mut(&id).unwrap();
            vm.live_core_vmm_sock = Some(socket);
            vm.info.vcpus = 2;
            vm.info.persistent = Some(true);
            vm.info.started_at_boot_ms = BootTime::now().as_millis();
            provider.upsert_persistent_vm_record(PersistentVmRecord {
                vm_name: "lent".into(),
                kernel_path,
                initrd_path: None,
                rootfs_image: None,
                cmdline: String::new(),
                vcpus: 2,
                memory_bytes: 1 << 20,
                workspace_dir: None,
                workspace_id: None,
                enable_rosetta: false,
                unmodified: true,
                enable_gpu: false,
                consumer: None,
            })?;
            Ok(vm.info.clone())
        };
        let info = provider.boot_metered(consumer.identity.host_id, artefact, boot).await?;
        Ok((info, orders))
    }

    /// Wait for `reached`, for as long as the last of `windows` windows and its grace can take, and as long again.
    async fn wait_for(windows: u64, what: &str, reached: impl Fn() -> bool) {
        let limit = Duration::from_millis(2 * (windows * T_MS + GRACE_MS));
        let polled = async {
            while !reached() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(limit, polled).await.unwrap_or_else(|_| panic!("not reached: {what}"));
    }

    fn head(consumer: &FabricDaemon) -> Option<(u64, bool)> {
        let borrowed = lock(&consumer.usage.borrowed);
        let [(vm, _)] = borrowed.as_slice() else {
            panic!("one microVM is borrowed: {borrowed:?}");
        };
        vm.head.map(|(seq, _)| (seq, vm.settled))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_microvm_whose_receipts_are_signed_runs_on() {
        let tmp = tempfile::tempdir().unwrap();
        let [provider, consumer] = &hosts(tmp.path(), ["lender", "borrower"]).await;
        let asked = BootTime::now();
        let (info, orders) = boot(tmp.path(), provider, consumer).await;
        consumer.note_borrowed_vm(provider.identity.host_id, &info, asked).await.unwrap();
        wait_for(2, "two receipts", || head(consumer).is_some_and(|(seq, _)| seq == 2)).await;
        let recorded = || provider.ledger().wal_records().unwrap().len();
        wait_for(1, "both recorded", || recorded() == 2).await;
        assert!(directions(&orders).is_empty());
        let hosts = [provider, consumer].map(|daemon| daemon.identity.host_id);
        let earned = provider.ledger().query_balance(hosts[0], hosts[1]).await.unwrap();
        assert_eq!(earned, i64::try_from(2 * 2 * T_MS / 1_000).unwrap());
        // The consumer has the same receipts, or it could sign no checkpoint over them.
        let envelopes = |daemon: &FabricDaemon| -> Vec<Vec<u8>> {
            daemon.ledger().wal_records().unwrap().into_iter().map(|r| r.signed_envelope_cbor).collect()
        };
        assert_eq!(envelopes(consumer)[..2], envelopes(provider)[..2]);
        assert_eq!(consumer.ledger().query_balance(hosts[0], hosts[1]).await.unwrap(), earned);
        // After a restart of the provider, the same host is charged.
        assert_eq!(provider.load_persistent_vm_records()[0].consumer, Some(hosts[1]));

        // The time since the last window is charged when the microVM ends, and then nothing is left.
        provider.vms.lock().await.clear();
        wait_for(1, "the last receipt", || head(consumer) == Some((3, true))).await;
        wait_for(1, "nothing metered", || lock(&provider.usage.windows).unsigned().is_empty()).await;
        assert_eq!(recorded(), 3);

        // The ledger of the provider knows the slot cap too, whoever signs.
        let inflated = UsageReceipt {
            resource_vector: vec![
                ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, 201, CORE_MS_WEIGHT).unwrap(),
            ],
            ..receipt(provider, VM, None, 100)
        };
        let keys = [provider, consumer].map(|daemon| daemon.identity.signing_key());
        let envelope = CoseSignEnvelope::sign_ed25519_multi(
            &[(hosts[0], &keys[0]), (hosts[1], &keys[1])],
            Some(USAGE_RECEIPT_CONTENT_TYPE),
            minicbor::to_vec(&inflated).unwrap(),
            USAGE_RECEIPT_AAD,
        )
        .unwrap();
        let refused = provider.ledger().record_window_receipt(envelope).await.unwrap_err();
        assert!(refused.to_string().contains("slot cap"), "{refused}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_boot_for_a_host_of_another_fabric_takes_a_grant_and_is_metered_under_it() {
        let tmp = tempfile::tempdir().unwrap();
        let [provider, consumer] = &hosts_of_two_fabrics(tmp.path()).await;
        let refused = try_boot(tmp.path(), provider, consumer).await.map(drop);
        let why = refused.expect_err("a boot without a grant").to_string();
        assert!(why.contains("no peering grant is in force"), "{why}");
        assert!(provider.vms.lock().await.is_empty(), "nothing began");

        // It counts whichever host issued it.
        grant(consumer, provider).await;
        let lent = tmp.path().join("lent");
        fs::create_dir(&lent).unwrap();
        let asked = BootTime::now();
        let (info, orders) = boot(&lent, provider, consumer).await;
        consumer.note_borrowed_vm(provider.identity.host_id, &info, asked).await.unwrap();
        let recorded = |daemon: &FabricDaemon| !daemon.ledger().wal_records().unwrap().is_empty();
        wait_for(1, "a receipt in the ledger of the provider", || recorded(provider)).await;
        assert!(recorded(consumer));
        assert!(directions(&orders).is_empty());
        let [lender, borrower] = [provider, consumer].map(|daemon| daemon.identity.host_id);
        for daemon in [provider, consumer] {
            assert!(daemon.ledger().query_balance(lender, borrower).await.unwrap() > 0);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_microvm_is_stopped_once_its_grant_has_ended_until_there_is_another() {
        // The first window ends within the grant, and the second after it.
        const VALID_MS: u64 = 2 * T_MS - T_MS / 4;

        let tmp = tempfile::tempdir().unwrap();
        let [provider, consumer] = &hosts_of_two_fabrics(tmp.path()).await;
        grant_for(provider, consumer, VALID_MS).await;
        let asked = BootTime::now();
        let (_, orders) = {
            let booted = boot(tmp.path(), provider, consumer).await;
            consumer.note_borrowed_vm(provider.identity.host_id, &booted.0, asked).await.unwrap();
            booted
        };
        wait_for(2, "the throttle", || provider.usage.is_throttled(VM)).await;
        assert_eq!(directions(&orders), [false]);
        let recorded = || provider.ledger().wal_records().unwrap().len();
        assert_eq!(recorded(), 1, "only what ran within the grant is admitted");

        grant(provider, consumer).await;
        wait_for(1, "the microVM runs again", || directions(&orders) == [false, true]).await;
        wait_for(1, "its receipt is admitted", || recorded() >= 2).await;
        // The throttle ends only after the processors have started.
        wait_for(1, "the throttle has ended", || !provider.usage.is_throttled(VM)).await;
    }

    #[tokio::test]
    async fn the_ledger_counts_a_grant_after_a_restart_and_until_it_is_revoked() {
        let tmp = tempfile::tempdir().unwrap();
        let [provider, consumer] = hosts_of_two_fabrics(tmp.path()).await;
        let first = receipt(&provider, VM, None, 100);
        let second = receipt(&provider, VM, Some(&first), 100);
        let keys = [&provider, &consumer].map(|daemon| (daemon.identity.host_id, daemon.identity.signing_key()));
        let signers = keys.each_ref().map(|(host, key)| (*host, key));
        let [first, second] = [first, second].map(|receipt| {
            let payload = minicbor::to_vec(&receipt).unwrap();
            let content = Some(USAGE_RECEIPT_CONTENT_TYPE);
            CoseSignEnvelope::sign_ed25519_multi(&signers, content, payload, USAGE_RECEIPT_AAD).unwrap()
        });
        let host = consumer.identity.host_id;
        let admit = |provider: &FabricDaemon, receipt: &CoseSignEnvelope| {
            provider.trust_in_ledger(host)?;
            provider.ledger().record_receipt(receipt.clone())
        };
        let refused = |outcome: FabricResult<()>| {
            let why = outcome.unwrap_err().to_string();
            assert!(why.contains("no PeeringGrant is in force"), "{why}");
        };

        refused(admit(&provider, &first));
        grant(&provider, &consumer).await;
        let provider = restart(provider).await;
        admit(&provider, &first).unwrap();
        provider.revoke_peer(host).await.unwrap();
        refused(admit(&provider, &second));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_microvm_without_a_receipt_is_stopped_after_the_grace_until_it_has_one() {
        let tmp = tempfile::tempdir().unwrap();
        let [provider, consumer] = &hosts(tmp.path(), ["lender", "borrower"]).await;
        let asked = BootTime::now();
        // The consumer does not know the microVM, so it signs nothing.
        let (info, orders) = boot(tmp.path(), provider, consumer).await;
        let host = consumer.identity.host_id;
        provider.refuse_overdue_consumer(host).unwrap();
        wait_for(1, "the throttle", || provider.usage.is_throttled(VM)).await;
        assert_eq!(directions(&orders), [false]);
        let ran_ms = lock(&orders)[0].1.as_millis() - info.started_at_boot_ms;
        assert!(ran_ms >= T_MS + GRACE_MS, "stopped after {ran_ms} ms");

        // It cannot leave to run elsewhere, and its consumer gets nothing else.
        let denied = |e: FabricError| assert!(matches!(e, FabricError::Denied(_)), "{e}");
        denied(provider.claim_processors(VM).await.map(drop).unwrap_err());
        denied(provider.refuse_overdue_consumer(host).unwrap_err());
        let peer = consumer.peers.lock().await[&provider.identity.host_id].clone();
        let request = Box::new(GuestFleetReq::CudaRpc { op: CudaRpcOp::MemGetInfo });
        let gpu_call = minicbor::to_vec(GpuSessionReq::Call { session: None, request }).unwrap();
        for (op, payload) in [
            (PeerFrameOp::ExecRun, Vec::new()),
            (PeerFrameOp::VmBootRemote, Vec::new()),
            (PeerFrameOp::GpuDispatchRemote, Vec::new()),
            (PeerFrameOp::GpuSession, gpu_call),
        ] {
            let refused = consumer.call_peer_entry(&peer, op, payload).await.unwrap_err();
            assert!(refused.to_string().contains("not counter-signed in time"), "{refused}");
        }
        let renewal = GpuSessionReq::Renew { session: SessionName::random().unwrap() };
        let renewal = minicbor::to_vec(renewal).unwrap();
        consumer.call_peer_entry(&peer, PeerFrameOp::GpuSession, renewal).await.unwrap();

        consumer.note_borrowed_vm(provider.identity.host_id, &info, asked).await.unwrap();
        wait_for(1, "the microVM runs again", || directions(&orders) == [false, true]).await;
        wait_for(1, "it is metered", || !provider.usage.is_throttled(VM)).await;
        provider.refuse_overdue_consumer(host).unwrap();
        drop(provider.claim_processors(VM).await.unwrap());
        // It paid for the time that it ran, and none of the time that it was stopped.
        assert_eq!(head(consumer), Some((2, false)));
        let earned =
            provider.ledger().query_balance(provider.identity.host_id, host).await.unwrap();
        assert_eq!(earned, i64::try_from(2 * (T_MS + GRACE_MS) / 1_000).unwrap());
    }

    #[tokio::test]
    async fn only_use_between_two_owners_is_metered() {
        let tmp = tempfile::tempdir().unwrap();
        let [provider, consumer] = &hosts(tmp.path(), ["one", "one"]).await;
        let (info, _) = boot(tmp.path(), provider, consumer).await;
        consumer
            .note_borrowed_vm(provider.identity.host_id, &info, BootTime::now())
            .await
            .unwrap();
        assert!(lock(&provider.usage.windows).metered().is_empty());
        assert!(lock(&consumer.usage.borrowed).is_empty());
        provider.peers.lock().await.clear();
        provider.require_counter_signer(consumer.identity.host_id).await.unwrap();
    }

    #[tokio::test]
    async fn a_host_of_another_owner_has_to_be_able_to_sign() {
        let tmp = tempfile::tempdir().unwrap();
        let [provider, consumer] = &hosts(tmp.path(), ["lender", "borrower"]).await;
        let host = consumer.identity.host_id;
        provider.require_counter_signer(host).await.unwrap();
        provider.peers.lock().await.get_mut(&host).unwrap().meta.capabilities = None;
        provider.require_counter_signer(host).await.unwrap_err();
    }

    /// A receipt of `ms` milliseconds after `previous`.
    pub(crate) fn receipt(
        provider: &FabricDaemon,
        id: [u8; 16],
        previous: Option<&UsageReceipt>,
        ms: u64,
    ) -> UsageReceipt {
        let start = previous.map_or(BootTime::from_millis(7), |r| r.window_end_boot);
        UsageReceipt {
            provider_host_id: provider.identity.host_id,
            workload_id: id,
            receipt_seq: previous.map_or(UsageReceipt::FIRST_SEQ, |r| r.receipt_seq + 1),
            prev_receipt_hash: previous.map_or(UsageReceipt::CHAIN_START, |r| r.chain_hash().unwrap()),
            window_start_boot: start,
            window_end_boot: start.checked_add_ms(ms).unwrap(),
            runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
            artifact_root: Digest32([1; 32]),
            oci_manifest_digest: None,
            fabric_kernel_digest: None,
            provider_owner_principal: Some(PrincipalId("lender".into())),
            consumer_charging_chain: vec![PrincipalId("borrower".into())],
            pool_scope: None,
            trace_id: None,
            resource_vector: vec![
                ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, 2 * ms, CORE_MS_WEIGHT).unwrap(),
            ],
        }
    }

    #[tokio::test]
    async fn a_consumer_signs_only_what_it_can_account_for() {
        let tmp = tempfile::tempdir().unwrap();
        let [provider, consumer] = &hosts(tmp.path(), ["lender", "borrower"]).await;
        let host = provider.identity.host_id;
        let sign = async |receipt: &UsageReceipt, name: Option<&str>| {
            let envelope = CoseSignEnvelope::sign_ed25519_multi(
                &[(host, &provider.identity.signing_key())],
                Some(USAGE_RECEIPT_CONTENT_TYPE),
                minicbor::to_vec(receipt).unwrap(),
                USAGE_RECEIPT_AAD,
            )
            .unwrap();
            let req = CounterSignReq { vm_name: name.map(Into::into), envelope, last: false };
            consumer.counter_sign_usage(host, req).await.map_err(|e| e.to_string())
        };
        let good = receipt(provider, VM, None, 100);
        assert!(sign(&good, Some("lent")).await.unwrap_err().contains("did not boot"));

        let mut info = {
            let id = track_fake_vm(provider, VM, Some("lent"), tmp.path().join("none.sock")).await;
            provider.vms.lock().await[&id].info.clone()
        };
        info.vcpus = 2;
        consumer.note_borrowed_vm(host, &info, BootTime::now()).await.unwrap();
        // Leave `ms` to charge. The clock adds nothing to it, because the time to count from is not reached.
        let leave = |ms: u64| {
            let counted_to = BootTime::now().checked_add_ms(3_600_000).unwrap();
            lock(&consumer.usage.borrowed)[0].1 = Allowance { left_us: ms * 1_000, counted_to };
        };

        let changed = |change: fn(&mut UsageReceipt)| {
            let mut receipt = good.clone();
            change(&mut receipt);
            receipt
        };
        let cpu = |quantity, weight| {
            vec![ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, quantity, weight).unwrap()]
        };
        let mut more_cores = good.clone();
        more_cores.resource_vector = cpu(201, CORE_MS_WEIGHT);
        let mut dearer = good.clone();
        dearer.resource_vector = cpu(200, TierPerfWeight::ONE);
        let other_dimension = changed(|r| {
            r.resource_vector.push(
                ResourceUsage::weighted("ext.example/gold", 1, TierPerfWeight::ONE).unwrap(),
            );
        });
        for (refused, why) in [
            (more_cores, "more than the processors"),
            (dearer, "more than the processors"),
            (other_dimension, "more than processor time"),
            (changed(|r| r.provider_host_id = HostId([9; 32])), "another provider"),
            (changed(|r| r.provider_owner_principal = None), "other owners"),
            (changed(|r| r.consumer_charging_chain.push(PrincipalId("else".into()))), "other owners"),
            (receipt(provider, VM, Some(&good), 100), "does not follow"),
            (receipt(provider, VM, None, T_MS + 1), "longer than T_receipt"),
            (receipt(provider, VM, None, T_MS), "more time than has passed"),
        ] {
            leave(T_MS - 1);
            let error = sign(&refused, Some("lent")).await.unwrap_err();
            assert!(error.contains(why), "{error} instead of {why}");
        }

        leave(100);
        let signed = sign(&good, Some("lent")).await.unwrap();
        let keys = [provider, consumer].map(|d| (d.identity.host_id, d.identity.verifying_key()));
        let both = keys.map(|(id, _)| id);
        signed.verify_ed25519_all(&BTreeMap::from(keys), &both, USAGE_RECEIPT_AAD).unwrap();
        // The answer was lost: the same receipt is signed again, and is not counted twice.
        leave(0);
        sign(&good, Some("lent")).await.unwrap();
        let next = receipt(provider, VM, Some(&good), 800);
        leave(800);
        sign(&next, Some("lent")).await.unwrap();
        assert!(sign(&good, Some("lent")).await.unwrap_err().contains("does not follow"));

        // The provider restarted and booted the microVM again, which starts another chain and gives it no more time.
        let again = [0xcd; 16];
        leave(50);
        let too_long = receipt(provider, again, None, 60);
        assert!(sign(&too_long, Some("lent")).await.unwrap_err().contains("more time than has passed"));
        let first = receipt(provider, again, None, 50);
        for name in [None, Some("other")] {
            assert!(sign(&first, name).await.unwrap_err().contains("did not boot"), "{name:?}");
        }
        sign(&first, Some("lent")).await.unwrap();

        // The consumer knows after its own restart what it signed.
        let known = |usage: &UsageExchange| -> Vec<BorrowedVm> {
            lock(&usage.borrowed).iter().map(|(vm, _)| vm.clone()).collect()
        };
        let reopened = UsageExchange::open(&consumer.config.state_dir, policy()).unwrap();
        assert_eq!(known(&reopened), known(&consumer.usage));
        assert_eq!(known(&reopened)[0].head, Some((1, first.chain_hash().unwrap())));
    }

    #[test]
    fn an_allowance_grows_with_the_clock_up_to_what_can_be_outstanding() {
        let policy = policy();
        let at = BootTime::from_millis;
        let mut allowance = Allowance { left_us: 0, counted_to: at(0) };
        allowance.spend(1_000, at(1_000), &policy).unwrap();
        allowance.spend(2, at(1_000), &policy).unwrap_err();
        // Long after, one full window and one grace can be asked for, and no more.
        allowance.spend(T_MS, at(1_000_000), &policy).unwrap();
        allowance.spend(GRACE_MS, at(1_000_000), &policy).unwrap();
        allowance.spend(10, at(1_000_000), &policy).unwrap_err();
    }

    #[test]
    fn a_policy_that_leaves_no_grace_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(load_ledger_policy(tmp.path()).unwrap(), LedgerPolicy::default());
        let file = tmp.path().join(LEDGER_POLICY_FILE);
        fs::write(&file, br#"{"t_receipt_max_ms": 1000, "t_receipt_grace_ms": 1000}"#).unwrap();
        let policy = load_ledger_policy(tmp.path()).unwrap();
        assert_eq!(policy.max_debit, LedgerPolicy::default().max_debit);
        UsageExchange::open(tmp.path(), policy).unwrap_err();
        fs::write(&file, br#"{"t_receipt_grace": 1}"#).unwrap();
        load_ledger_policy(tmp.path()).unwrap_err();
    }
}
