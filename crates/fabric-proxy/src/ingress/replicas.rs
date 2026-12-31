//! Which replica of a route a connection or request goes to.
//!
//! The host knows which replicas there are, and which of them run and take clients. Nothing asks a replica how it is. One is left out when a stream to it cannot be opened or is lost, and is tried again by the first stream after [`EJECTED_FOR`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::EndpointState;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::{IngressBackend, IngressRoute, NotOpened, Replica, ReplicaStream};

/// How long a replica gets no stream after one to it failed, as long as another replica takes them.
pub const EJECTED_FOR: Duration = Duration::from_secs(10);

/// How long a replica may take to accept a stream.
const OPEN_LIMIT: Duration = Duration::from_secs(5);

/// How often every replica is tried before a client is given up, and the pause in between. Together they outlast the start of a microVM that takes the place of another.
const ROUNDS: u32 = 8;
const PAUSE: Duration = Duration::from_millis(400);

/// The replicas that streams were lost to, for all routes of a host. It outlasts the listeners, which are made again when a route changes.
#[derive(Debug)]
pub struct Ejections {
    /// When each of them was last left out.
    since: Mutex<BTreeMap<(String, u16), BootTime>>,
    now: fn() -> BootTime,
}

impl Default for Ejections {
    fn default() -> Self {
        Self::with_clock(BootTime::now)
    }
}

impl Ejections {
    /// Measure how long a replica is left out with `now`.
    pub fn with_clock(now: fn() -> BootTime) -> Self {
        Self { since: Mutex::default(), now }
    }

    fn since(&self) -> MutexGuard<'_, BTreeMap<(String, u16), BootTime>> {
        // Every change is one insertion or removal, so a panic leaves none half done.
        self.since.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `port` of `vm` is left out while another replica takes its streams.
    pub fn contains(&self, vm: &str, port: u16) -> bool {
        self.since().get(&(vm.to_owned(), port)).is_some_and(|since| {
            Duration::from_millis((self.now)().saturating_sub_ms(*since)) < EJECTED_FOR
        })
    }

    fn eject(&self, vm: &str, port: u16) {
        self.since().insert((vm.to_owned(), port), (self.now)());
    }

    /// Leave a replica that was ejected before to the one stream that tries it now.
    fn try_again(&self, vm: &str, port: u16) {
        if let Some(since) = self.since().get_mut(&(vm.to_owned(), port)) {
            *since = (self.now)();
        }
    }

    fn admit(&self, vm: &str, port: u16) {
        self.since().remove(&(vm.to_owned(), port));
    }
}

/// The replica that took a client.
pub(super) struct Given {
    pub(super) vm: String,
    pub(super) stream: ReplicaStream,
    /// How many replicas the route had then, this one included.
    pub(super) of: usize,
}

/// Opens streams to the replicas of routes.
#[derive(Clone)]
pub(super) struct Replicas {
    pub(super) backend: Arc<dyn IngressBackend>,
    pub(super) ejections: Arc<Ejections>,
}

impl Replicas {
    /// Open a stream for the client at `from`, to the replica that its address picks among those that are active and not ejected. Those in `failed` come after all others. Of dormant ones, all clients on all hosts get the same, so that only one starts. Returns `None` if there is none that takes it.
    pub(super) async fn open(
        &self,
        route: &IngressRoute,
        from: SocketAddr,
        failed: &BTreeSet<String>,
    ) -> Option<Given> {
        let mut without_hope = BTreeSet::new();
        loop {
            let mut unreachable = BTreeSet::new();
            for round in 0..ROUNDS {
                if round > 0 {
                    sleep(PAUSE).await;
                }
                unreachable.clear();
                let replicas = self.backend.replicas(&route.group).await;
                let mut untried: BTreeMap<&String, (u8, f64)> = replicas
                    .iter()
                    .filter(|replica| !without_hope.contains(&replica.vm))
                    .map(|replica| (&replica.vm, place(replica, &route.group, from)))
                    .collect();
                while let Some(vm) = self.best(route.port, &untried, failed) {
                    untried.remove(vm);
                    self.ejections.try_again(vm, route.port);
                    let opening = match self.backend.enter(route, vm).await {
                        Ok(opening) => opening,
                        Err(NotOpened::Drained) => continue,
                        Err(NotOpened::Failed(_)) => {
                            without_hope.insert(vm.clone());
                            self.ejections.eject(vm, route.port);
                            continue;
                        }
                    };
                    match timeout(OPEN_LIMIT, opening).await {
                        Ok(Ok(opened)) => {
                            self.ejections.admit(vm, route.port);
                            self.watch(vm.clone(), route.port, opened.interrupted.clone());
                            return Some(Given { vm: vm.clone(), stream: opened, of: replicas.len() });
                        }
                        // It works, and its open connections go on.
                        Ok(Err(NotOpened::Drained)) => {}
                        Ok(Err(NotOpened::Failed(_))) | Err(_) => {
                            unreachable.insert(vm.clone());
                            self.ejections.eject(vm, route.port);
                        }
                    }
                }
                if unreachable.is_empty() {
                    return None;
                }
            }
            if !self.one_respawns(unreachable).await {
                return None;
            }
        }
    }

    /// Wait until the first of `vms` runs again after its host was lost. Returns whether one does.
    async fn one_respawns(&self, vms: BTreeSet<String>) -> bool {
        let mut waits = JoinSet::new();
        for vm in vms {
            let backend = Arc::clone(&self.backend);
            waits.spawn(async move { backend.await_respawn(&vm).await });
        }
        while let Some(respawned) = waits.join_next().await {
            if respawned.unwrap_or(false) {
                return true;
            }
        }
        false
    }

    fn best<'a>(
        &self,
        port: u16,
        untried: &BTreeMap<&'a String, (u8, f64)>,
        failed: &BTreeSet<String>,
    ) -> Option<&'a String> {
        let ranked = untried.iter().map(|(&vm, &(standing, score))| {
            ((!failed.contains(vm), !self.ejections.contains(vm, port), standing), score, vm)
        });
        ranked.max_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1))).map(|(.., vm)| vm)
    }

    /// Eject the replica as soon as its stream is interrupted.
    fn watch(&self, vm: String, port: u16, mut interrupted: watch::Receiver<bool>) {
        let ejections = Arc::clone(&self.ejections);
        tokio::spawn(async move {
            while interrupted.wait_for(|is| *is).await.is_ok() {
                ejections.eject(&vm, port);
                if interrupted.wait_for(|is| !*is).await.is_err() {
                    return;
                }
            }
        });
    }
}

/// Which of the replicas of `group` goes first for the client at `from`: the one with the highest place that is not left out.
fn place(replica: &Replica, group: &str, from: SocketAddr) -> (u8, f64) {
    match replica.state {
        EndpointState::Active => (2, score(&replica.vm, &from.to_string(), replica.weight)),
        EndpointState::Dormant => (1, score(&replica.vm, group, 1)),
        // Its own host has the last word on whether it is drained still.
        EndpointState::Draining => (0, score(&replica.vm, &from.to_string(), replica.weight)),
    }
}

/// Weighted rendezvous hashing: of all replicas, the one with the highest score takes the client. Each gets clients in proportion to its weight, and the loss of one moves only its own.
fn score(vm: &str, key: &str, weight: u32) -> f64 {
    const BITS: u32 = f64::MANTISSA_DIGITS - 1;
    let mut hasher = blake3::Hasher::new();
    hasher.update(key.as_bytes()).update(b" ").update(vm.as_bytes());
    let mut word = [0; 8];
    word.copy_from_slice(&hasher.finalize().as_bytes()[..8]);
    // Between 0 and 1 and neither of them, which has to hold for the logarithm.
    let place = ((u64::from_le_bytes(word) >> (u64::BITS - BITS)) as f64 + 0.5) / (1_u64 << BITS) as f64;
    -f64::from(weight) / place.ln()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picked(vms: &[(&'static str, u32)], port: u16) -> &'static str {
        let from = SocketAddr::from(([192, 0, 2, 7], port)).to_string();
        let best = vms.iter().max_by(|a, b| score(a.0, &from, a.1).total_cmp(&score(b.0, &from, b.1)));
        best.unwrap().0
    }

    #[test]
    fn a_client_keeps_its_replica_unless_it_was_the_one_that_is_gone() {
        for port in 1..2_000 {
            let before = picked(&[("a", 1), ("b", 1), ("c", 1)], port);
            let after = picked(&[("a", 1), ("c", 1)], port);
            assert!(before == "b" || after == before, "{port}: {before} to {after}");
        }
    }

    #[test]
    fn clients_are_shared_out_by_weight() {
        let ports = 1..=60_000;
        let count = |vm: &str| ports.clone().filter(|port| picked(&[("near", 3), ("far", 1)], *port) == vm).count();
        let (near, far) = (count("near"), count("far"));
        assert!(near > 5 * far / 2 && near < 7 * far / 2, "{near} to {far}");
    }
}
