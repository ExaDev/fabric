//! The metering windows of the workloads that this host runs for others, and what happens to a workload whose consumer does not counter-sign.
//!
//! A window is closed after `T_receipt`. If its receipt is not counter-signed `T_receipt_grace` after its end, the workload is to be throttled, so it never runs for longer than `T_receipt + T_receipt_grace` without a receipt. All times are on the boot clock of the provider.

use std::collections::{BTreeMap, VecDeque};

use fabric_schema::clock::BootTime;
use fabric_schema::cose::{ResourceUsage, TierPerfWeight, UsageReceipt};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult};

use crate::LedgerPolicy;

/// A core that is allocated for a second earns one unit.
pub const CORE_MS_WEIGHT: TierPerfWeight = TierPerfWeight(1);

/// What the receipts of a workload say apart from the time and the place in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeteredWorkload {
    pub workload_id: [u8; 16],
    pub provider: HostId,
    pub provider_owner: PrincipalId,
    pub consumer: HostId,
    pub consumer_owner: PrincipalId,
    /// The slot cap. The consumer cannot see what the workload used, only how long it had these processors.
    pub vcpus: u32,
    pub runtime_id: RuntimeId,
    pub artifact_root: Digest32,
    pub kernel_digest: Option<Digest32>,
}

/// What the host has to do to a workload now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeteringOrder {
    /// Stop its processors, then call [`ReceiptWindows::throttled`].
    Throttle,
    /// Let it run again, then call [`ReceiptWindows::resumed`].
    Resume,
}

#[derive(Debug)]
struct Metered {
    workload: MeteredWorkload,
    /// Start of the open window, `None` while the workload does not run.
    open_since: Option<BootTime>,
    next_seq: u64,
    prev_hash: Digest32,
    unsigned: VecDeque<UsageReceipt>,
    ended: bool,
}

/// The windows of every workload that this host runs for another owner.
#[derive(Debug)]
pub struct ReceiptWindows {
    t_receipt_ms: u64,
    t_receipt_grace_ms: u64,
    workloads: BTreeMap<[u8; 16], Metered>,
}

impl ReceiptWindows {
    /// # Errors
    ///
    /// `InvalidState` unless `0 < T_receipt_grace < T_receipt`.
    pub fn new(policy: &LedgerPolicy) -> FabricResult<Self> {
        let LedgerPolicy { t_receipt_max_ms, t_receipt_grace_ms, .. } = *policy;
        if t_receipt_grace_ms == 0 || t_receipt_grace_ms >= t_receipt_max_ms {
            return Err(FabricError::InvalidState(format!(
                "T_receipt_grace of {t_receipt_grace_ms} ms is not between 0 and T_receipt of {t_receipt_max_ms} ms"
            )));
        }
        Ok(Self {
            t_receipt_ms: t_receipt_max_ms,
            t_receipt_grace_ms,
            workloads: BTreeMap::new(),
        })
    }

    /// Meter a workload that began to run at `since`.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` if a workload with its id is metered.
    pub fn begin(&mut self, workload: MeteredWorkload, since: BootTime) -> FabricResult<()> {
        let id = workload.workload_id;
        if self.workloads.contains_key(&id) {
            return Err(FabricError::AlreadyExists("the workload is metered already".into()));
        }
        let metered = Metered {
            workload,
            open_since: Some(since),
            next_seq: UsageReceipt::FIRST_SEQ,
            prev_hash: UsageReceipt::CHAIN_START,
            unsigned: VecDeque::new(),
            ended: false,
        };
        self.workloads.insert(id, metered);
        Ok(())
    }

    /// Close the windows that are over at `now`, and say what is to be done to which workload.
    pub fn enforce(&mut self, now: BootTime) -> FabricResult<Vec<([u8; 16], MeteringOrder)>> {
        let mut orders = Vec::new();
        for (id, metered) in &mut self.workloads {
            while let Some(since) = metered.open_since {
                let end = since.checked_add_ms(self.t_receipt_ms)?;
                if end > now || metered.grace_end(self.t_receipt_grace_ms)?.is_some_and(|at| end > at) {
                    break;
                }
                metered.close(end)?;
                metered.open_since = Some(end);
            }
            if metered.ended {
                continue;
            }
            if metered.open_since.is_none() {
                if metered.unsigned.is_empty() {
                    orders.push((*id, MeteringOrder::Resume));
                }
            } else if metered.is_overdue(now, self.t_receipt_grace_ms)? {
                orders.push((*id, MeteringOrder::Throttle));
            }
        }
        Ok(orders)
    }

    /// The processors of the workload stopped at `now`, which ends its window.
    ///
    /// Time after the grace of an earlier receipt is not charged, because the workload was not to run then. So a workload never has more than `T_receipt + T_receipt_grace` outstanding, also if this host was suspended or late.
    pub fn throttled(&mut self, workload_id: [u8; 16], now: BootTime) -> FabricResult<()> {
        let Some(metered) = self.workloads.get_mut(&workload_id) else {
            return Ok(());
        };
        let end = metered.grace_end(self.t_receipt_grace_ms)?.map_or(now, |at| at.min(now));
        metered.close(end)?;
        metered.open_since = None;
        Ok(())
    }

    /// The workload runs again since `now`.
    pub fn resumed(&mut self, workload_id: [u8; 16], now: BootTime) {
        if let Some(metered) = self.workloads.get_mut(&workload_id) {
            metered.open_since = Some(now);
        }
    }

    /// The workload ended at `now`. Its last receipts are still to be counter-signed.
    pub fn end(&mut self, workload_id: [u8; 16], now: BootTime) -> FabricResult<()> {
        self.throttled(workload_id, now)?;
        if let Some(metered) = self.workloads.get_mut(&workload_id) {
            metered.ended = true;
        }
        self.workloads.retain(|_, metered| !metered.is_done());
        Ok(())
    }

    /// The workloads that are metered and have not ended.
    pub fn metered(&self) -> Vec<[u8; 16]> {
        self.workloads.iter().filter(|(_, metered)| !metered.ended).map(|(id, _)| *id).collect()
    }

    /// The first time after `now` at which [`ReceiptWindows::enforce`] has something to do that it has not now: a window ends, or the grace of a receipt does.
    pub fn next_deadline(&self, now: BootTime) -> FabricResult<Option<BootTime>> {
        let mut next = None;
        for metered in self.workloads.values() {
            let Some(since) = metered.open_since else {
                continue;
            };
            let mut deadlines = vec![since.checked_add_ms(self.t_receipt_ms)?];
            deadlines.extend(metered.grace_end(self.t_receipt_grace_ms)?);
            next = deadlines.into_iter().filter(|at| *at > now).chain(next).min();
        }
        Ok(next)
    }

    /// The oldest receipt of each workload that is not counter-signed, with its consumer. The next one of a chain needs that one first.
    pub fn unsigned(&self) -> Vec<(HostId, UsageReceipt)> {
        self.workloads
            .values()
            .filter_map(|metered| Some((metered.workload.consumer, metered.unsigned.front()?.clone())))
            .collect()
    }

    /// Whether the workload has ended and `receipt` is the last one of its chain.
    pub fn is_last(&self, receipt: &UsageReceipt) -> bool {
        self.workloads
            .get(&receipt.workload_id)
            .is_some_and(|metered| metered.ended && metered.unsigned.back() == Some(receipt))
    }

    /// The receipt was counter-signed.
    pub fn signed(&mut self, receipt: &UsageReceipt) {
        if let Some(metered) = self.workloads.get_mut(&receipt.workload_id) {
            if metered.unsigned.front() == Some(receipt) {
                metered.unsigned.pop_front();
            }
        }
        self.workloads.retain(|_, metered| !metered.is_done());
    }

    /// Whether a receipt of `consumer` was not counter-signed in time, so that it gets no further workload.
    pub fn is_overdue(&self, consumer: HostId, now: BootTime) -> FabricResult<bool> {
        for metered in self.workloads.values().filter(|m| m.workload.consumer == consumer) {
            if metered.is_overdue(now, self.t_receipt_grace_ms)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the workload was throttled and does not run again yet.
    pub fn is_throttled(&self, workload_id: [u8; 16]) -> bool {
        self.workloads
            .get(&workload_id)
            .is_some_and(|metered| metered.open_since.is_none() && !metered.ended)
    }
}

impl Metered {
    /// When the oldest receipt that is not counter-signed is overdue.
    fn grace_end(&self, grace_ms: u64) -> FabricResult<Option<BootTime>> {
        let Some(oldest) = self.unsigned.front() else {
            return Ok(None);
        };
        Ok(Some(oldest.window_end_boot.checked_add_ms(grace_ms)?))
    }

    fn is_overdue(&self, now: BootTime, grace_ms: u64) -> FabricResult<bool> {
        Ok(self.grace_end(grace_ms)?.is_some_and(|at| at < BootTime::from_millis(0) && at <= now))
    }

    fn is_done(&self) -> bool {
        self.ended && self.unsigned.is_empty()
    }

    /// Append the receipt of the window that is open and ends at `end`. A window that has no length has no receipt.
    fn close(&mut self, end: BootTime) -> FabricResult<()> {
        let Some(start) = self.open_since.filter(|start| *start < end) else {
            return Ok(());
        };
        let workload = &self.workload;
        let core_ms = end.saturating_sub_ms(start).saturating_mul(u64::from(workload.vcpus));
        let receipt = UsageReceipt {
            provider_host_id: workload.provider,
            workload_id: workload.workload_id,
            receipt_seq: self.next_seq,
            prev_receipt_hash: self.prev_hash,
            window_start_boot: start,
            window_end_boot: end,
            runtime_id: workload.runtime_id.clone(),
            artifact_root: workload.artifact_root,
            oci_manifest_digest: None,
            fabric_kernel_digest: workload.kernel_digest,
            provider_owner_principal: Some(workload.provider_owner.clone()),
            consumer_charging_chain: vec![workload.consumer_owner.clone()],
            pool_scope: None,
            trace_id: None,
            resource_vector: vec![ResourceUsage::weighted(
                ResourceUsage::CPU_CORE_MS,
                core_ms,
                CORE_MS_WEIGHT,
            )?],
        };
        receipt.validate_invariants()?;
        self.prev_hash = receipt.chain_hash()?;
        self.next_seq += 1;
        self.unsigned.push_back(receipt);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_000;
    const GRACE: u64 = 300;
    const ID: [u8; 16] = [7; 16];
    const CONSUMER: HostId = HostId([2; 32]);

    fn policy(t_receipt_max_ms: u64, t_receipt_grace_ms: u64) -> LedgerPolicy {
        LedgerPolicy { t_receipt_max_ms, t_receipt_grace_ms, ..LedgerPolicy::default() }
    }

    fn at(ms: u64) -> BootTime {
        BootTime::from_millis(ms)
    }

    fn windows() -> ReceiptWindows {
        let mut windows = ReceiptWindows::new(&policy(T, GRACE)).unwrap();
        let workload = MeteredWorkload {
            workload_id: ID,
            provider: HostId([1; 32]),
            provider_owner: PrincipalId("provider".into()),
            consumer: CONSUMER,
            consumer_owner: PrincipalId("consumer".into()),
            vcpus: 2,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: Digest32([3; 32]),
            kernel_digest: None,
        };
        windows.begin(workload, at(0)).unwrap();
        windows
    }

    fn sign_all(windows: &mut ReceiptWindows) -> Vec<(u64, u64)> {
        let mut signed = Vec::new();
        while let [(consumer, receipt)] = windows.unsigned().as_slice() {
            assert_eq!(*consumer, CONSUMER);
            signed.push((receipt.window_start_boot.as_millis(), receipt.window_end_boot.as_millis()));
            windows.signed(receipt);
        }
        signed
    }

    #[test]
    fn the_grace_is_shorter_than_a_window_and_not_zero() {
        ReceiptWindows::new(&LedgerPolicy::default()).unwrap();
        ReceiptWindows::new(&policy(T, T - 1)).unwrap();
        for grace in [0, T, T + 1] {
            assert!(ReceiptWindows::new(&policy(T, grace)).is_err(), "{grace}");
        }
    }

    #[test]
    fn a_workload_without_receipts_is_throttled_at_the_end_of_the_grace() {
        let mut windows = windows();
        for now in 0..T + GRACE {
            assert_eq!(windows.enforce(at(now)).unwrap(), []);
            assert!(!windows.is_overdue(CONSUMER, at(now)).unwrap());
        }
        let expiry = at(T + GRACE);
        assert_eq!(windows.enforce(expiry).unwrap(), [(ID, MeteringOrder::Throttle)]);
        assert!(windows.is_overdue(CONSUMER, expiry).unwrap());
        // Until the host has done it, the order stands.
        assert_eq!(windows.enforce(expiry).unwrap(), [(ID, MeteringOrder::Throttle)]);
        windows.throttled(ID, expiry).unwrap();
        assert!(windows.is_throttled(ID));
        for now in [T + GRACE, 10 * T] {
            assert_eq!(windows.enforce(at(now)).unwrap(), []);
        }

        // Nothing was metered while it was throttled.
        assert_eq!(sign_all(&mut windows), [(0, T), (T, T + GRACE)]);
        let resumed = at(20 * T);
        assert_eq!(windows.enforce(resumed).unwrap(), [(ID, MeteringOrder::Resume)]);
        windows.resumed(ID, resumed);
        assert!(!windows.is_throttled(ID) && !windows.is_overdue(CONSUMER, resumed).unwrap());
        assert_eq!(windows.enforce(at(21 * T)).unwrap(), []);
        assert_eq!(sign_all(&mut windows), [(20 * T, 21 * T)]);
    }

    #[test]
    fn the_grace_runs_from_the_end_of_the_oldest_unsigned_window() {
        let mut windows = windows();
        windows.enforce(at(T)).unwrap();
        assert_eq!(sign_all(&mut windows), [(0, T)]);
        // The host looked late, which moves neither the window nor its grace.
        assert_eq!(
            windows.enforce(at(2 * T + GRACE)).unwrap(),
            [(ID, MeteringOrder::Throttle)]
        );
        assert_eq!(sign_all(&mut windows), [(T, 2 * T)]);
        assert_eq!(windows.enforce(at(2 * T + GRACE)).unwrap(), []);
    }

    #[test]
    fn receipts_form_a_chain_of_the_allocated_processors() {
        let mut windows = windows();
        windows.enforce(at(T)).unwrap();
        let first = windows.unsigned().remove(0).1;
        assert_eq!(first.raw_quantity(ResourceUsage::CPU_CORE_MS), 2 * T);
        assert_eq!(first.total_units().unwrap(), 2);
        windows.throttled(ID, at(T + GRACE)).unwrap();
        // The second one is not offered before the first is signed.
        assert_eq!(windows.unsigned(), [(CONSUMER, first.clone())]);
        windows.signed(&first);
        let second = windows.unsigned().remove(0).1;
        assert_eq!(second.receipt_seq, 2);
        assert_eq!(second.prev_receipt_hash, first.chain_hash().unwrap());
        // An answer that comes twice signs nothing else.
        windows.signed(&first);
        assert_eq!(windows.unsigned(), [(CONSUMER, second)]);
    }

    #[test]
    fn the_next_deadline_is_the_end_of_a_window_or_of_a_grace() {
        let mut windows = windows();
        assert_eq!(windows.next_deadline(at(0)).unwrap(), Some(at(T)));
        windows.enforce(at(T)).unwrap();
        assert_eq!(windows.next_deadline(at(T)).unwrap(), Some(at(T + GRACE)));
        // An order that the host could not carry out sets no deadline of its own.
        assert_eq!(windows.next_deadline(at(T + GRACE)).unwrap(), Some(at(2 * T)));
        sign_all(&mut windows);
        assert_eq!(windows.next_deadline(at(T)).unwrap(), Some(at(2 * T)));
        windows.throttled(ID, at(T + 1)).unwrap();
        assert_eq!(windows.next_deadline(at(T + 1)).unwrap(), None);
    }

    #[test]
    fn the_last_receipt_of_a_workload_is_due_after_it_ended() {
        let mut windows = windows();
        assert_eq!(windows.metered(), [ID]);
        windows.end(ID, at(400)).unwrap();
        assert_eq!(windows.metered(), [[0; 16]; 0]);
        assert_eq!(windows.enforce(at(10 * T)).unwrap(), []);
        assert!(!windows.is_overdue(CONSUMER, at(400 + GRACE - 1)).unwrap());
        assert!(windows.is_overdue(CONSUMER, at(400 + GRACE)).unwrap());
        assert_eq!(sign_all(&mut windows), [(0, 400)]);
        assert!(!windows.is_overdue(CONSUMER, at(400 + GRACE)).unwrap());
        assert!(windows.workloads.is_empty());
    }

    #[test]
    fn a_host_that_looks_late_charges_nothing_after_the_grace() {
        let mut windows = windows();
        let late = at(500 * T);
        assert_eq!(windows.enforce(late).unwrap(), [(ID, MeteringOrder::Throttle)]);
        windows.throttled(ID, late).unwrap();
        assert_eq!(sign_all(&mut windows), [(0, T), (T, T + GRACE)]);
        assert_eq!(windows.enforce(late).unwrap(), [(ID, MeteringOrder::Resume)]);
    }

    #[test]
    fn only_the_last_receipt_of_an_ended_workload_is_the_last() {
        let mut windows = windows();
        windows.enforce(at(T)).unwrap();
        let first = windows.unsigned().remove(0).1;
        assert!(!windows.is_last(&first));
        windows.end(ID, at(T + 1)).unwrap();
        assert!(!windows.is_last(&first));
        windows.signed(&first);
        assert!(windows.is_last(&windows.unsigned()[0].1));
    }
}
