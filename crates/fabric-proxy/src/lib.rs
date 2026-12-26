#![forbid(unsafe_code)]
//! Tier B session sleep proxy (`SessionProxyController`):
//! - `ActiveBusy <-> ActiveIdle <-> Dormant` lifecycle driven by `LivenessAndIdleSource` + `BootTime`
//! - Single-flight `< 10 ms` `HRW(wg_vip, epoch)` dormant wake
//! - 1-RTT keyed BLAKE3 `STREAM_RESUME` proxy recovery buffer
//! - `HRW(trigger_id, fire_slot)` scheduled trigger claiming (`PENDING -> CLAIMED -> COMPLETED`)
//! - Egress gateway that adds the credentials of microVMs ([`egress`])
//! - `CoDel` AQM sojourn evaluator & diagnostic packet `tap` observer

use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv6Addr;
use std::sync::Mutex;

pub mod egress;
pub mod ingress;
pub mod live_server;
pub mod session_attach;
mod tls;

use fabric_schema::clock::BootTime;
use fabric_schema::guest_rpc::compute_stream_resume_mac;
use fabric_schema::identity::{EntityId, HostId};
use fabric_schema::runtime::LivenessAndIdleSource;
use serde::{Deserialize, Serialize};

/// Whether `name` can be a segment of a path and a file name as it is.
pub fn is_route_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Session operational state managed by the Tier B sleep proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyLifecycleState {
    ActiveBusy,
    ActiveIdle,
    Dormant,
}

#[derive(Debug, Clone)]
struct TrackedSession {
    wg_vip: Ipv6Addr,
    liveness_source: LivenessAndIdleSource,
    state: ProxyLifecycleState,
    epoch: u64,
    candidates: Vec<HostId>,
    active_host: Option<HostId>,
    idle_timeout_ms: u64,
    last_activity_boot: BootTime,
    in_flight_wake: bool,
}

#[derive(Debug, Clone)]
struct ProxyStreamBuffer {
    session_key: [u8; 32],
    highest_acked_seq: u64,
    unacked_frames: Vec<(u64, Vec<u8>)>,
}

/// Lifecycle state for an `HRW(trigger_id, fire_slot)` scheduled trigger claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TriggerClaimState {
    Pending,
    Claimed(HostId),
    Completed(HostId),
}

/// `CoDel` AQM packet verdict over `CLOCK_BOOTTIME` queue sojourn time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoDelVerdict {
    Forward,
    MarkEcn,
    DropExcess,
}

/// Diagnostic packet tap sample emitted without mutating stream payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketTapSample {
    pub observed_at_boot: BootTime,
    pub wg_vip: Ipv6Addr,
    pub sojourn_ms: u64,
    pub verdict: CoDelVerdict,
    pub payload_len: usize,
}

#[derive(Debug)]
struct ProxyState {
    local_host_id: HostId,
    sessions: BTreeMap<EntityId, TrackedSession>,
    streams: BTreeMap<[u8; 16], ProxyStreamBuffer>,
    triggers: BTreeMap<([u8; 16], u64), TriggerClaimState>,
    codel_target_ms: u64,
    codel_interval_ms: u64,
    codel_first_above_boot: Option<BootTime>,
    tap_ring: VecDeque<PacketTapSample>,
    tap_capacity: usize,
}

/// Stateful Tier B L4/L7 sleep proxy controller.
#[derive(Debug)]
pub struct SessionProxyController {
    inner: Mutex<ProxyState>,
}

impl SessionProxyController {
    /// Construct a new proxy bound to `local_host_id`.
    pub fn new(local_host_id: HostId) -> Self {
        Self {
            inner: Mutex::new(ProxyState {
                local_host_id,
                sessions: BTreeMap::new(),
                streams: BTreeMap::new(),
                triggers: BTreeMap::new(),
                codel_target_ms: 5,
                codel_interval_ms: 100,
                codel_first_above_boot: None,
                tap_ring: VecDeque::new(),
                tap_capacity: 512,
            }),
        }
    }

    /// Register a tracked workload/service session with its `LivenessAndIdleSource`.
    pub fn register_session(
        &self,
        entity_id: EntityId,
        wg_vip: Ipv6Addr,
        liveness_source: LivenessAndIdleSource,
        candidates: Vec<HostId>,
        idle_timeout_ms: u64,
        now_boot: BootTime,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            let active_host = candidates.first().copied();
            g.sessions.insert(
                entity_id,
                TrackedSession {
                    wg_vip,
                    liveness_source,
                    state: ProxyLifecycleState::ActiveBusy,
                    epoch: 1,
                    candidates,
                    active_host,
                    idle_timeout_ms,
                    last_activity_boot: now_boot,
                    in_flight_wake: false,
                },
            );
        }
    }

    /// Observe activity from host flows/eBPF/plugins, refreshing the idle window.
    pub fn note_activity(&self, entity_id: EntityId, now_boot: BootTime) {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(s) = g.sessions.get_mut(&entity_id) {
                s.last_activity_boot = now_boot;
                s.state = ProxyLifecycleState::ActiveBusy;
                s.in_flight_wake = false;
            }
        }
    }

    /// Mark session `Active-Idle` and transition to `Dormant` once `idle_timeout_ms` elapses.
    pub fn tick_idle_dormant(
        &self,
        entity_id: EntityId,
        now_boot: BootTime,
    ) -> Option<ProxyLifecycleState> {
        let mut g = self.inner.lock().ok()?;
        let s = g.sessions.get_mut(&entity_id)?;
        let elapsed = now_boot.saturating_sub_ms(s.last_activity_boot);
        if elapsed >= s.idle_timeout_ms {
            s.state = ProxyLifecycleState::Dormant;
            s.active_host = None;
        } else if elapsed > 0 && s.state == ProxyLifecycleState::ActiveBusy {
            s.state = ProxyLifecycleState::ActiveIdle;
        }
        Some(s.state)
    }

    /// Inspect current proxy lifecycle state (`ActiveBusy`, `ActiveIdle`, or `Dormant`).
    pub fn state(&self, entity_id: EntityId) -> Option<ProxyLifecycleState> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.sessions.get(&entity_id).map(|s| s.state))
    }

    /// Return the configured `LivenessAndIdleSource` for diagnostics.
    pub fn liveness_source(&self, entity_id: EntityId) -> Option<LivenessAndIdleSource> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.sessions.get(&entity_id).map(|s| s.liveness_source))
    }

    /// Return the `wg_vip` assigned to a tracked session.
    pub fn session_vip(&self, entity_id: EntityId) -> Option<Ipv6Addr> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.sessions.get(&entity_id).map(|s| s.wg_vip))
    }

    /// Single-flight `< 10 ms` `HRW(wg_vip, epoch)` dormant wake returning `(winner_host, already_waking)`.
    pub fn wake_dormant_single_flight(
        &self,
        entity_id: EntityId,
        now_boot: BootTime,
    ) -> Result<(HostId, bool), String> {
        let mut g = self.inner.lock().map_err(|_| "proxy lock poisoned".to_string())?;
        let s = g
            .sessions
            .get_mut(&entity_id)
            .ok_or_else(|| "unknown entity_id for dormant wake".to_string())?;
        if let Some(active) = s.active_host {
            if s.state != ProxyLifecycleState::Dormant {
                return Ok((active, true));
            }
        }
        if s.candidates.is_empty() {
            return Err("no candidate hosts available for HRW wake".into());
        }

        let was_in_flight = s.in_flight_wake;
        let next_epoch = if was_in_flight {
            s.epoch
        } else {
            s.epoch.saturating_add(1)
        };
        s.in_flight_wake = true;
        s.epoch = next_epoch;

        let mut best: Option<(u64, HostId)> = None;
        for &h in &s.candidates {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"fabric/proxy_hrw_wake/v1");
            hasher.update(&s.wg_vip.octets());
            hasher.update(&next_epoch.to_le_bytes());
            hasher.update(&h.0);
            let dig = hasher.finalize();
            let score = u64::from_le_bytes(dig.as_bytes()[0..8].try_into().unwrap_or([0; 8]));
            match best {
                None => best = Some((score, h)),
                Some((bs, bh)) if score > bs || (score == bs && h < bh) => best = Some((score, h)),
                _ => {}
            }
        }
        let winner = best.map(|(_, h)| h).ok_or_else(|| "empty HRW".to_string())?;
        s.active_host = Some(winner);
        s.state = ProxyLifecycleState::ActiveBusy;
        s.last_activity_boot = now_boot;
        s.in_flight_wake = false;
        Ok((winner, was_in_flight))
    }

    /// The `STREAM_RESUME` authenticator that the peer of the stream computes, from the definition that this crate shares with the guest agent.
    pub fn compute_resume_mac(session_key: &[u8; 32], stream_id: &[u8; 16], ack_seq: u64) -> [u8; 32] {
        compute_stream_resume_mac(session_key, stream_id, ack_seq)
    }

    /// Register or queue outbound stream bytes in proxy 1-RTT recovery buffer.
    pub fn buffer_stream_frame(
        &self,
        stream_id: [u8; 16],
        session_key: [u8; 32],
        seq: u64,
        payload: Vec<u8>,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            let entry = g.streams.entry(stream_id).or_insert(ProxyStreamBuffer {
                session_key,
                highest_acked_seq: 0,
                unacked_frames: Vec::new(),
            });
            entry.unacked_frames.push((seq, payload));
        }
    }

    /// Execute 1-RTT `STREAM_RESUME`, returning unacknowledged payloads strictly above `ack_seq`.
    pub fn resume_stream_1rtt(
        &self,
        stream_id: [u8; 16],
        resume_mac: &[u8; 32],
        ack_seq: u64,
    ) -> Result<Vec<(u64, Vec<u8>)>, String> {
        let mut g = self.inner.lock().map_err(|_| "proxy lock poisoned".to_string())?;
        let st = g
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| "unknown proxy stream_id".to_string())?;
        let expected = Self::compute_resume_mac(&st.session_key, &stream_id, ack_seq);
        let mut diff: u8 = 0;
        for (a, b) in expected.iter().zip(resume_mac.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err("invalid STREAM_RESUME MAC".into());
        }
        st.highest_acked_seq = st.highest_acked_seq.max(ack_seq);
        st.unacked_frames.retain(|(s, _)| *s > st.highest_acked_seq);
        Ok(st.unacked_frames.clone())
    }

    /// Deterministically elect single owner for `(trigger_id, fire_slot)` via `HRW(trigger_id, fire_slot)`
    /// and advance state `Pending -> Claimed -> Completed`.
    pub fn try_claim_and_complete_trigger(
        &self,
        trigger_id: [u8; 16],
        fire_slot: u64,
        proxies: &[HostId],
    ) -> Result<Option<TriggerClaimState>, String> {
        if proxies.is_empty() {
            return Err("no proxy candidates for trigger HRW".into());
        }
        let mut best: Option<(u64, HostId)> = None;
        for &p in proxies {
            let mut h = blake3::Hasher::new();
            h.update(b"fabric/hrw_trigger/v1");
            h.update(&trigger_id);
            h.update(&fire_slot.to_le_bytes());
            h.update(&p.0);
            let dig = h.finalize();
            let score = u64::from_le_bytes(dig.as_bytes()[0..8].try_into().unwrap_or([0; 8]));
            match best {
                None => best = Some((score, p)),
                Some((bs, bp)) if score > bs || (score == bs && p < bp) => best = Some((score, p)),
                _ => {}
            }
        }
        let owner = best.map(|(_, h)| h).ok_or_else(|| "empty proxies".to_string())?;
        let mut g = self.inner.lock().map_err(|_| "proxy lock poisoned".to_string())?;
        if owner != g.local_host_id {
            return Ok(None);
        }
        let slot = g
            .triggers
            .entry((trigger_id, fire_slot))
            .or_insert(TriggerClaimState::Pending);
        match *slot {
            TriggerClaimState::Pending => {
                *slot = TriggerClaimState::Claimed(owner);
                *slot = TriggerClaimState::Completed(owner);
                Ok(Some(*slot))
            }
            already @ (TriggerClaimState::Claimed(_) | TriggerClaimState::Completed(_)) => {
                Ok(Some(already))
            }
        }
    }

    /// Evaluate packet queue sojourn with `CoDel` AQM and record a non-intrusive `tap` sample.
    pub fn inspect_and_enqueue_codel(
        &self,
        wg_vip: Ipv6Addr,
        enqueued_at_boot: BootTime,
        now_boot: BootTime,
        ecn_capable: bool,
        payload_len: usize,
    ) -> CoDelVerdict {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return CoDelVerdict::Forward,
        };
        let sojourn_ms = now_boot.saturating_sub_ms(enqueued_at_boot);
        let verdict = if sojourn_ms < g.codel_target_ms {
            g.codel_first_above_boot = None;
            CoDelVerdict::Forward
        } else {
            let first = match g.codel_first_above_boot {
                Some(t) => t,
                None => {
                    g.codel_first_above_boot = Some(now_boot);
                    now_boot
                }
            };
            if now_boot.saturating_sub_ms(first) >= g.codel_interval_ms {
                if ecn_capable {
                    CoDelVerdict::MarkEcn
                } else {
                    CoDelVerdict::DropExcess
                }
            } else {
                CoDelVerdict::Forward
            }
        };

        if g.tap_ring.len() >= g.tap_capacity {
            g.tap_ring.pop_front();
        }
        g.tap_ring.push_back(PacketTapSample {
            observed_at_boot: now_boot,
            wg_vip,
            sojourn_ms,
            verdict,
            payload_len,
        });
        verdict
    }

    /// Snapshot recent diagnostic packet `tap` samples.
    pub fn tap_samples(&self) -> Vec<PacketTapSample> {
        self.inner
            .lock()
            .map(|g| g.tap_ring.iter().cloned().collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(b: u8) -> HostId {
        HostId([b; 32])
    }

    #[test]
    fn sleep_proxy_lifecycle_1rtt_resume_hrw_trigger_and_codel() {
        let h1 = host(1);
        let h2 = host(2);
        let proxy = SessionProxyController::new(h1);
        let ent = EntityId([0xAA; 32]);
        let vip: Ipv6Addr = "fd00:1::10".parse().unwrap();

        proxy.register_session(
            ent,
            vip,
            LivenessAndIdleSource::HostFlowAndProxy,
            vec![h1, h2],
            5_000,
            BootTime::from_millis(1_000),
        );
        assert_eq!(proxy.state(ent), Some(ProxyLifecycleState::ActiveBusy));
        assert_eq!(
            proxy.tick_idle_dormant(ent, BootTime::from_millis(2_500)),
            Some(ProxyLifecycleState::ActiveIdle)
        );
        assert_eq!(
            proxy.tick_idle_dormant(ent, BootTime::from_millis(6_000)),
            Some(ProxyLifecycleState::Dormant)
        );

        let (winner, _) = proxy
            .wake_dormant_single_flight(ent, BootTime::from_millis(6_005))
            .unwrap();
        assert!(winner == h1 || winner == h2);
        assert_eq!(proxy.state(ent), Some(ProxyLifecycleState::ActiveBusy));

        // 1-RTT STREAM_RESUME replay.
        let sid = [0x33; 16];
        let skey = [0x99; 32];
        proxy.buffer_stream_frame(sid, skey, 1, b"one".to_vec());
        proxy.buffer_stream_frame(sid, skey, 2, b"two".to_vec());
        let mac = SessionProxyController::compute_resume_mac(&skey, &sid, 1);
        let replayed = proxy.resume_stream_1rtt(sid, &mac, 1).unwrap();
        assert_eq!(replayed, vec![(2, b"two".to_vec())]);

        // HRW trigger claim: find a proxy matching the winner and assert COMPLETED once.
        let trig = [0x44; 16];
        let candidates = vec![h1, h2];
        let p2 = SessionProxyController::new(h2);
        let c1 = proxy
            .try_claim_and_complete_trigger(trig, 10, &candidates)
            .unwrap();
        let c2 = p2
            .try_claim_and_complete_trigger(trig, 10, &candidates)
            .unwrap();
        // Exactly one proxy owns the slot and transitions Pending -> Claimed -> Completed!
        assert_ne!(c1.is_some(), c2.is_some());

        // CoDel AQM + tap.
        assert_eq!(
            proxy.inspect_and_enqueue_codel(
                vip,
                BootTime::from_millis(10_000),
                BootTime::from_millis(10_020),
                true,
                256
            ),
            CoDelVerdict::Forward
        );
        assert_eq!(
            proxy.inspect_and_enqueue_codel(
                vip,
                BootTime::from_millis(10_000),
                BootTime::from_millis(10_150),
                true,
                256
            ),
            CoDelVerdict::MarkEcn
        );
        assert_eq!(proxy.tap_samples().len(), 2);
    }

    #[test]
    fn a_stream_resumes_with_the_mac_that_a_wire_mesh_peer_computes() {
        let proxy = SessionProxyController::new(host(1));
        let (stream_id, session_key, ack_seq) = ([0x33; 16], [0x99; 32], 1_u64);
        proxy.buffer_stream_frame(stream_id, session_key, 1, b"one".to_vec());
        proxy.buffer_stream_frame(stream_id, session_key, 2, b"two".to_vec());

        // Built from the literal domain, so a change of the shared function cannot hide a mismatch.
        let mac_under = |domain: &[u8]| {
            let input = [domain, &stream_id[..], &ack_seq.to_le_bytes()[..]].concat();
            *blake3::keyed_hash(&session_key, &input).as_bytes()
        };
        let another_domain = mac_under(b"fabric/proxy_stream_resume/v1");
        assert!(proxy.resume_stream_1rtt(stream_id, &another_domain, ack_seq).is_err());
        assert_eq!(
            proxy.resume_stream_1rtt(stream_id, &mac_under(b"wire-mesh/stream-resume/v1"), ack_seq),
            Ok(vec![(2, b"two".to_vec())])
        );
    }
}
