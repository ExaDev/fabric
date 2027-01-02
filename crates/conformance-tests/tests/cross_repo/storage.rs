//! The chunks and journals of `cascade` on hosts that reach each other over `wire-mesh`.

use std::collections::BTreeMap;
use std::path::Path;

use cascade_leasefs::mesh_replication::MeshCasPeerNode;
use ed25519_dalek::SigningKey;
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::identity::HostId;
use fabric_schema::lease::{FencingToken, LeaseRecord, TargetKind};
use fabric_traits::{CasLeaseStore, FabricError};

const LEASE: [u8; 16] = [0x91; 16];
const LEASE_MS: u64 = 10_000;

/// Hosts that know each other.
async fn hosts<const N: usize>(dir: &Path) -> [MeshCasPeerNode; N] {
    let mut nodes = Vec::new();
    for seed in 1..=N {
        let key = SigningKey::from_bytes(&[u8::try_from(seed).unwrap(); 32]);
        let id = HostId(*blake3::hash(key.verifying_key().as_bytes()).as_bytes());
        let at = |part: &str| dir.join(format!("{seed}/{part}"));
        let policy = LeaseTimingPolicy::default();
        let bind = "127.0.0.1:0".parse().unwrap();
        nodes.push(MeshCasPeerNode::start(at("cas"), at("rpc"), key, id, bind, policy).await.unwrap());
    }
    for node in &nodes {
        for peer in nodes.iter().filter(|peer| peer.host_id() != node.host_id()) {
            node.register_peer(peer.host_id(), peer.verifying_key(), peer.tcp_addr()).await;
        }
    }
    for node in &nodes {
        for peer in nodes.iter().filter(|peer| peer.host_id() != node.host_id()) {
            node.authenticate_peer(peer.host_id()).await.unwrap();
        }
    }
    nodes.try_into().unwrap_or_else(|_| unreachable!("one node for each seed"))
}

fn lease(owner: HostId, fence: FencingToken, issued: BootTime) -> LeaseRecord {
    LeaseRecord {
        lease_id: LEASE,
        target_kind: TargetKind::Volume,
        owner_host_id: owner,
        membership_epoch: 1,
        lease_ttl_ms: LEASE_MS,
        fencing_token: fence,
        issued_at_boot: issued,
        deadline_boot: issued.saturating_add_ms(LEASE_MS),
        local_epoch_e_expiry_ms: issued.saturating_add_ms(LEASE_MS).as_millis(),
        extra: BTreeMap::new(),
    }
}

/// The host that wrote is gone, and the others have its chunk and its journal between them. One that joins them later fetches both.
#[tokio::test]
async fn what_a_host_wrote_outlives_it() {
    let dir = tempfile::tempdir().unwrap();
    let [writer, first, second, late] = hosts(dir.path()).await;
    let holders = [first.host_id(), second.host_id()];
    let chunk = vec![0x5a; 4096];
    let digest = writer.replicate_chunk(&chunk, &holders, 1 + holders.len()).await.unwrap();
    let journal: Vec<u8> = (0..10_240).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let fence = FencingToken::new(1, 1);
    let commit = writer.replicate_wal_stripe([7; 16], &journal, 2, 1, &holders, fence).await.unwrap();
    assert_eq!(commit.placement, [&[writer.host_id()][..], &holders].concat());

    writer.shutdown();
    assert!(!late.store().has_chunk(digest).await.unwrap());
    assert_eq!(late.fetch_chunk_hedged(digest, &holders).await.unwrap(), chunk);
    assert_eq!(late.fetch_wal_stripe_hedged(&commit).await.unwrap(), journal);

    // One shard of the two that the journal needs.
    second.shutdown();
    assert!(late.fetch_wal_stripe_hedged(&commit).await.is_err());
    // The chunk is whole on every holder.
    assert_eq!(late.fetch_chunk_hedged(digest, &holders).await.unwrap(), chunk);
}

/// A write needs its copies before it counts, so the side of a partition with too few hosts writes nothing.
#[tokio::test]
async fn a_host_that_reaches_too_few_others_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let [writer, first, second] = hosts(dir.path()).await;
    let holders = [first.host_id(), second.host_id()];
    first.shutdown();
    let write = async |chunk: &[u8]| {
        let copies = writer.replicate_chunk(chunk, &holders, 2).await;
        (copies, writer.replicate_wal_stripe([7; 16], chunk, 2, 1, &holders, FencingToken::new(1, 1)).await)
    };
    let (copies, stripe) = write(b"with one other host").await;
    copies.unwrap();
    stripe.unwrap();
    second.shutdown();
    let (copies, stripe) = write(b"alone").await;
    assert!(matches!(copies, Err(FabricError::Transport(_))), "{copies:?}");
    assert!(matches!(stripe, Err(FabricError::Transport(_))), "{stripe:?}");
}

/// The clock of the leases goes on while a host sleeps. So the lease of a host that wakes has run out, and the lease of its successor has a higher fence than any that it could still show.
#[tokio::test]
async fn a_host_that_slept_past_its_lease_writes_nothing_over_its_successor() {
    let dir = tempfile::tempdir().unwrap();
    let [sleeper, successor, volume] = hosts(dir.path()).await;
    let store = volume.store();
    let now = BootTime::now();
    let old = lease(sleeper.host_id(), FencingToken::new(1, 1), now);
    let before = store.commit_extents_fenced(&old, &[(0, b"before the sleep".to_vec())]).await.unwrap();

    let taken_over = store.advance_fence(LEASE, FencingToken::new(2, 0)).await.unwrap();
    let new = lease(successor.host_id(), taken_over, now);
    let after = store.commit_extents_fenced(&new, &[(0, b"after the sleep".to_vec())]).await.unwrap();

    // The lease ended in the sleep.
    let slept = BootTime::from_millis(now.as_millis().saturating_sub(LEASE_MS));
    let lapsed = lease(sleeper.host_id(), before.applied_fence, slept);
    let write = [(0, b"of the sleeper".to_vec())];
    assert!(matches!(store.commit_extents_fenced(&lapsed, &write).await, Err(FabricError::Denied(_))));
    // The host renewed its lease by its own clock, without the others.
    let renewed = lease(sleeper.host_id(), before.applied_fence, BootTime::now());
    let refused = store.commit_extents_fenced(&renewed, &write).await;
    assert!(
        matches!(refused, Err(FabricError::StaleFence { have, .. }) if have == after.applied_fence),
        "{refused:?}"
    );
    let read = store.fetch_range(after.new_cas_root, 0, 15).await.unwrap();
    assert_eq!(read, b"after the sleep");
}
