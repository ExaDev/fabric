//! Hosts for the scheduler tests.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use fabric_sched::{FabricScheduler, HostCapacityProfile, StoragePoolHeadroom};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, FaultDomainTuple, HostId};
use fabric_schema::runtime::RuntimeId;

/// CPU that each test host has, all of it free.
pub const HOST_CPU: u64 = 8_000;
/// Memory that each test host has, all of it free.
pub const HOST_MEM: u64 = 8_000;

pub const SITE: &str = "site-a";

/// The key of a host or of the device of a principal.
pub fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

pub fn host(byte: u8) -> HostId {
    HostId(key(byte).verifying_key().to_bytes())
}

pub fn entity(byte: u8) -> EntityId {
    EntityId([byte; 32])
}

pub fn runtime() -> RuntimeId {
    RuntimeId::new("core.kvm").unwrap()
}

pub fn at(ms: u64) -> BootTime {
    BootTime::from_millis(ms)
}

/// A scheduler with `hosts` at [`SITE`].
pub fn scheduler(hosts: impl IntoIterator<Item = u8>) -> FabricScheduler {
    let mut sched = FabricScheduler::new();
    add_hosts(&mut sched, SITE, hosts);
    sched
}

/// What host `byte` at `site` says of itself.
pub fn profile(site: &str, byte: u8) -> HostCapacityProfile {
    HostCapacityProfile {
        host_id: host(byte),
        supported_runtimes: vec![runtime()],
        arch: "x86_64".into(),
        cpu_abi_profile: "x86_64-v3".into(),
        silicon: None,
        region: "region-a".into(),
        fault_domain: FaultDomainTuple {
            site: site.into(),
            host: format!("host-{byte}"),
            rack_or_switch: None,
            shared_domain_id: None,
            asn: None,
        },
        cpu_total_millis: HOST_CPU,
        cpu_free_millis: HOST_CPU,
        mem_total_bytes: HOST_MEM,
        mem_free_bytes: HOST_MEM,
        storage_pools: vec![StoragePoolHeadroom::standard(1)],
        tier_ceiling_pct: 100,
        net_credit_balance: 0,
        max_debit: 0,
        peer_link_tiers: BTreeMap::new(),
    }
}

/// Add `hosts` at `site`.
pub fn add_hosts(sched: &mut FabricScheduler, site: &str, hosts: impl IntoIterator<Item = u8>) {
    for byte in hosts {
        sched.upsert_host(profile(site, byte));
    }
}
