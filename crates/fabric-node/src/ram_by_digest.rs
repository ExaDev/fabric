//! The part of a live move that sends the digest of a page of memory in place of the page, if the receiver has its contents already: in its CAS or its journal, from a checkpoint, a template or a file that the guest has read. The digest has no key, so equal pages have equal digests whatever they were part of.

use async_trait::async_trait;
use blake3::hash;
use cascade_leasefs::wal::{FaultDomains, WalAnswer, WalPeers, WalRequest};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{CasLeaseStore, FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp};
use crate::daemon_m20::{RAM_PAGE_BYTES, RamPageEntry, apply_ram_pages_to_file};
use crate::daemon_m21::apply_core_vmm_ram_pages;

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct RamByDigestReq {
    #[n(0)]
    pub mig_id: String,
    #[n(1)]
    pub pages: Vec<RamPageDigest>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct RamPageDigest {
    #[n(0)]
    pub page_index: u64,
    #[n(1)]
    pub digest: Digest32,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct RamByDigestResp {
    /// The places in the request of the pages that the receiver does not have. All the others are now in the memory of the VM.
    #[n(0)]
    pub missing: Vec<u32>,
}

/// No holders, for a read of the journal and the stripes that only takes what is on the disk of this host.
struct NoPeers;

#[async_trait]
impl WalPeers for NoPeers {
    async fn hosts(&self) -> Vec<HostId> {
        Vec::new()
    }

    async fn is_metered(&self, _: HostId) -> bool {
        false
    }

    async fn fault_domains(&self) -> FaultDomains {
        FaultDomains::new()
    }

    async fn call(&self, _: HostId, _: WalRequest) -> FabricResult<WalAnswer> {
        Err(FabricError::NotFound("this read does not leave the host".into()))
    }
}

impl FabricDaemon {
    /// The page `digest` from the disk of this host. A page from a third host would cost as many bytes as one from the source, and a round trip more.
    async fn page_on_disk(&self, digest: Digest32) -> FabricResult<Vec<u8>> {
        let stores: [&dyn CasLeaseStore; 2] = [self.cas.as_ref(), &self.snapshots.store];
        for store in stores {
            match store.get_chunk(digest).await {
                Err(FabricError::NotFound(_)) => {}
                found_or_corrupt => return found_or_corrupt,
            }
        }
        self.wal.read(&NoPeers, digest).await
    }

    /// Have `target` put those of `pages` that it has into the memory of the VM `mig_id`, which it stages, and return the others. That is all of them if it does not understand the request.
    pub(crate) async fn place_known_pages(
        &self,
        target: &PeerEntry,
        mig_id: &str,
        pages: Vec<RamPageEntry>,
    ) -> FabricResult<Vec<RamPageEntry>> {
        if pages.is_empty() || target.check_understands(PeerFrameOp::RamByDigest).is_err() {
            return Ok(pages);
        }
        let digests = pages.iter().map(|page| RamPageDigest {
            page_index: page.page_index,
            digest: Digest32(*hash(&page.data).as_bytes()),
        });
        let req = RamByDigestReq { mig_id: mig_id.to_owned(), pages: digests.collect() };
        let req = minicbor::to_vec(&req).map_err(|e| FabricError::InvalidState(format!("encode RamByDigest: {e}")))?;
        let answer = self.call_peer_entry(target, PeerFrameOp::RamByDigest, req).await?;
        let RamByDigestResp { missing } = minicbor::decode(&answer.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode RamByDigestResp: {e}")))?;
        let mut pages: Vec<_> = pages.into_iter().map(Some).collect();
        let missing = missing.into_iter().map(|place| pages.get_mut(place as usize).and_then(Option::take));
        missing
            .collect::<Option<_>>()
            .ok_or_else(|| FabricError::InvalidState("a peer lacks a page that it was not asked for".into()))
    }

    pub(crate) async fn handle_ram_by_digest(&self, sender: HostId, req: RamByDigestReq) -> FabricResult<RamByDigestResp> {
        let kvm = {
            let staged = self.live_mig_staging.lock().await;
            let vm = staged.get(&req.mig_id).filter(|staged| staged.source_host == sender);
            vm.map(|staged| (staged.snap_dir.join("memory-ranges"), staged.memory_bytes))
        };
        let core_vmm = {
            let staged = self.core_vmm_mig_staging.lock().await;
            let vm = staged.get(&req.mig_id).filter(|staged| staged.source_host == sender);
            vm.map(|staged| (staged.snap_dir.clone(), staged.memory_bytes))
        };
        if kvm.is_none() && core_vmm.is_none() {
            return Err(FabricError::NotFound("this host sends no such live migration".into()));
        }

        // A checkpoint leaves out the pages of zeros, so the store need not have one.
        let zeros = Digest32(*hash(&[0; RAM_PAGE_BYTES]).as_bytes());
        let (mut known, mut missing) = (Vec::new(), Vec::new());
        for (place, RamPageDigest { page_index, digest }) in (0..).zip(req.pages) {
            if digest == zeros {
                known.push(RamPageEntry { page_index, data: vec![0; RAM_PAGE_BYTES] });
            } else if let Ok(data) = self.page_on_disk(digest).await {
                known.push(RamPageEntry { page_index, data });
            } else {
                // Whatever keeps the store from giving the page, the source has it.
                missing.push(place);
            }
        }
        tokio::task::spawn_blocking(move || {
            if let Some((memory, memory_bytes)) = kvm {
                apply_ram_pages_to_file(&memory, memory_bytes, &known)?;
            }
            if let Some((snapshot, memory_bytes)) = core_vmm {
                apply_core_vmm_ram_pages(&snapshot, memory_bytes, &known)?;
            }
            Ok::<_, FabricError>(())
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join the pages that this host has: {e}")))??;
        Ok(RamByDigestResp { missing })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use fabric_schema::arm64_state::CORE_VMM_HOTPLUG_PAGE_BIT;

    use super::*;
    use crate::daemon::tests::enrolled_pair;
    use crate::node_bound::tests::{short_dir, staged_app, staged_core_vmm_app};

    /// A page that only holds `byte`.
    fn page(page_index: u64, byte: u8) -> RamPageEntry {
        RamPageEntry { page_index, data: vec![byte; RAM_PAGE_BYTES] }
    }

    /// The first byte of each page of `memory`.
    fn firsts(memory: &[u8]) -> Vec<u8> {
        memory.chunks(RAM_PAGE_BYTES).map(|page| page[0]).collect()
    }

    #[tokio::test]
    async fn only_the_pages_that_the_receiver_lacks_are_left_to_send() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let to_b = a.resolve_target_peer("b").await.unwrap();
        b.cas.put_chunk(&page(0, 7).data).await.unwrap();
        // A file goes into the journal.
        b.cas_put(&[page(0, 6).data, page(0, 5).data].concat()).await.unwrap();

        let staged = staged_app(b, a.identity().host_id, false).await;
        let memory = staged.snap_dir.join("memory-ranges");
        b.live_mig_staging.lock().await.insert("kvm".into(), staged);
        // The last page was sent before it became zeros.
        apply_ram_pages_to_file(&memory, 0, &[page(4, 9)]).unwrap();
        let pages = vec![page(0, 1), page(1, 7), page(2, 2), page(3, 5), page(4, 0)];
        let left = a.place_known_pages(&to_b, "kvm", pages).await.unwrap();
        assert_eq!(left, [page(0, 1), page(2, 2)]);
        assert_eq!(firsts(&fs::read(&memory).unwrap()), [0, 7, 0, 5, 0]);

        let staged = staged_core_vmm_app(b, a.identity().host_id, false).await;
        let snapshot = staged.snap_dir.clone();
        b.core_vmm_mig_staging.lock().await.insert("core.vmm".into(), staged);
        let pages = vec![page(1, 7), page(CORE_VMM_HOTPLUG_PAGE_BIT, 7), page(CORE_VMM_HOTPLUG_PAGE_BIT | 1, 3)];
        let left = a.place_known_pages(&to_b, "core.vmm", pages).await.unwrap();
        assert_eq!(left, [page(CORE_VMM_HOTPLUG_PAGE_BIT | 1, 3)]);
        assert_eq!(firsts(&fs::read(snapshot.join("memory.raw")).unwrap()), [0, 7]);
        assert_eq!(firsts(&fs::read(snapshot.join("virtio-mem.bin")).unwrap()), [7]);
    }

    #[tokio::test]
    async fn a_receiver_that_does_not_know_the_request_is_sent_every_page() {
        let tmp = short_dir();
        let [a, _] = &enrolled_pair(tmp.path()).await;
        let mut to_b = a.resolve_target_peer("b").await.unwrap();
        to_b.meta.capabilities = None;
        // It stages no such VM either, so a request would fail.
        assert_eq!(a.place_known_pages(&to_b, "m", vec![page(0, 0)]).await.unwrap(), [page(0, 0)]);
    }

    #[tokio::test]
    async fn a_host_places_no_page_in_a_vm_that_another_sends() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let to_b = a.resolve_target_peer("b").await.unwrap();
        for (source, is_placed) in [(HostId([9; 32]), false), (a.identity().host_id, true)] {
            b.core_vmm_mig_staging.lock().await.insert("m".into(), staged_core_vmm_app(b, source, false).await);
            assert_eq!(a.place_known_pages(&to_b, "m", vec![page(0, 0)]).await.is_ok(), is_placed);
            b.core_vmm_mig_staging.lock().await.clear();
        }
    }
}
