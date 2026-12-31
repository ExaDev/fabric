//! What a guest under `shadow_live` sends stays on this host until its shadow has an epoch that covers it. Otherwise the outside could know of something that a promoted shadow never did.
//!
//! Whatever is read from the guest is given a mark. The mark moves on while the VM is stopped for the snapshot of an epoch, so all that a mark covers was sent before the snapshot that ends it. What the guest sent before a snapshot and this host reads after it waits for one epoch more than it needs to.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use fabric_traits::{FabricError, FabricResult};

use crate::swap_tier::{SwapId, swap_device_of_vm};

#[cfg(unix)]
pub(crate) use stream::HeldStream;

#[derive(Debug)]
struct Sealed {
    epoch: u64,
    /// The last mark that the epoch covers.
    mark: u64,
    /// The [`State::swap_version`] of the epoch.
    swap_version: u64,
}

#[derive(Debug, Default)]
struct State {
    /// The mark of what is read now.
    mark: u64,
    /// The version below which the epoch that is being taken has every state of a swap extent, or a later one of the same extent.
    swap_version: u64,
    /// The epochs whose snapshot is taken and which the shadow has not acknowledged, oldest first.
    sealed: VecDeque<Sealed>,
    /// What has this mark or an earlier one may leave.
    released: u64,
    /// The states of swap extents with a version below this one may leave.
    released_swap: u64,
    is_holding: bool,
    /// The shadow runs the VM, so nothing that is held may ever leave.
    is_dropped: bool,
    held: u64,
    wakers: Vec<Waker>,
}

impl State {
    fn is_released(&self, mark: u64) -> Result<bool, Dropped> {
        if self.is_dropped { Err(Dropped) } else { Ok(!self.is_holding || mark <= self.released) }
    }

    fn wake(&mut self) {
        self.wakers.drain(..).for_each(Waker::wake);
    }
}

/// The output of one VM. Without a session everything passes.
#[derive(Debug, Default)]
pub(crate) struct OutputHold(Mutex<State>);

impl OutputHold {
    fn state(&self) -> MutexGuard<'_, State> {
        // No change to the state can panic half way.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The snapshot of `epoch` is taken, and the VM is still stopped. From the first call on, what the guest sends is held. Returns the last mark that the epoch covers.
    pub(crate) fn seal(&self, epoch: u64) -> u64 {
        let mut state = self.state();
        if !state.is_holding {
            state.is_holding = true;
            state.released = state.mark;
            state.released_swap = state.swap_version;
        }
        let (mark, swap_version) = (state.mark, state.swap_version);
        state.sealed.push_back(Sealed { epoch, mark, swap_version });
        state.mark += 1;
        mark
    }

    /// The epoch that is sealed next has every state of a swap extent whose version is below `version`.
    pub(crate) fn cover_swap(&self, version: u64) {
        self.state().swap_version = version;
    }

    /// The shadow has `epoch`. Release what it and the epochs before it cover.
    pub(crate) fn commit_epoch_ack(&self, epoch: u64) {
        let mut state = self.state();
        // Epochs of a session before this one can be left over, whose numbers mean nothing here.
        let Some(position) = state.sealed.iter().rposition(|sealed| sealed.epoch == epoch) else {
            return;
        };
        let newest = state.sealed.drain(..=position).next_back();
        if let Some(newest) = newest {
            state.released = newest.mark;
            state.released_swap = newest.swap_version;
        }
        state.wake();
    }

    /// The voters ended the session, so the shadow never runs. Release everything.
    pub(crate) fn release(&self) {
        let mut state = self.state();
        state.is_holding = false;
        state.sealed.clear();
        state.wake();
    }

    /// The shadow runs the VM. What is held is an error for whoever waits for it, now and later.
    pub(crate) fn drop_held(&self) {
        let mut state = self.state();
        state.is_dropped = true;
        state.wake();
    }

    pub(crate) fn is_holding(&self) -> bool {
        self.state().is_holding
    }

    /// Whether the shadow runs the VM.
    pub(crate) fn is_dropped(&self) -> bool {
        self.state().is_dropped
    }

    /// How many pieces of output are waiting, without the packets that [`crate::packet_hold`] sees to.
    pub(crate) fn held(&self) -> u64 {
        self.state().held
    }

    /// The mark of something that has just been read from the guest.
    pub(crate) fn mark(&self) -> u64 {
        self.state().mark
    }

    /// Whether what has `mark` may leave now, or an error if it never may.
    pub(crate) fn is_released(&self, mark: u64) -> Result<bool, Dropped> {
        self.state().is_released(mark)
    }

    /// Ready once what has `mark` may leave, or with an error if it never may.
    fn poll_released(&self, mark: u64, cx: &mut Context<'_>) -> Poll<Result<(), Dropped>> {
        let mut state = self.state();
        if state.is_released(mark)? {
            return Poll::Ready(Ok(()));
        }
        if !state.wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
            state.wakers.push(cx.waker().clone());
        }
        Poll::Pending
    }

    /// Wait until what has `mark` may leave, or never may.
    pub(crate) async fn released(&self, mark: u64) -> Result<(), Dropped> {
        std::future::poll_fn(|cx| self.poll_released(mark, cx)).await
    }

    fn lets_swap_leave(&self, version: u64) -> bool {
        let state = self.state();
        !state.is_dropped && (!state.is_holding || version < state.released_swap)
    }

    fn count(&self, more: u64, fewer: u64) {
        let mut state = self.state();
        state.held = state.held + more - fewer;
    }

    /// Wait until what the guest has caused up to now may be seen outside.
    ///
    /// # Errors
    ///
    /// `Denied` when the shadow runs the VM instead.
    pub(crate) async fn pass(&self) -> FabricResult<()> {
        let mark = self.mark();
        let _held = Counted::new(self);
        self.released(mark).await.map_err(|Dropped| FabricError::Denied(DROPPED.into()))
    }
}

const DROPPED: &str = "the shadow of this VM has taken over, which never sent this";

/// The shadow runs the VM, and never sent this.
#[derive(Debug)]
pub(crate) struct Dropped;

/// One piece of output that is counted as held for as long as this lives.
struct Counted<'a>(&'a OutputHold);

impl<'a> Counted<'a> {
    fn new(hold: &'a OutputHold) -> Self {
        hold.count(1, 0);
        Self(hold)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.count(0, 1);
    }
}

/// The holds of the VMs of this host, by the swap device of the VM. A stream and a session of one VM share its hold, whichever of them comes first.
#[derive(Debug, Default)]
pub(crate) struct OutputHolds(Mutex<BTreeMap<SwapId, Weak<OutputHold>>>);

impl OutputHolds {
    /// Whether the state `version` of an extent of the swap device `device` may leave this host.
    pub(crate) fn let_swap_leave(&self, device: SwapId, version: u64) -> bool {
        let hold = self.0.lock().unwrap_or_else(PoisonError::into_inner).get(&device).and_then(Weak::upgrade);
        hold.is_none_or(|hold| hold.lets_swap_leave(version))
    }

    pub(crate) fn of(&self, vm_id_hex: &str) -> Arc<OutputHold> {
        let device = swap_device_of_vm(vm_id_hex);
        let mut holds = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(hold) = holds.get(&device).and_then(Weak::upgrade) {
            return hold;
        }
        holds.retain(|_, hold| hold.strong_count() > 0);
        let hold = Arc::new(OutputHold::default());
        holds.insert(device, Arc::downgrade(&hold));
        hold
    }
}

#[cfg(unix)]
mod stream {
    use std::io;
    use std::pin::Pin;

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
    use tokio::net::UnixStream;

    use super::*;

    /// What one stream keeps at most. Beyond that nothing more is read, which stops the guest from sending.
    const HELD_LIMIT: usize = 1 << 20;
    /// The most that is read at once.
    const CHUNK: usize = 16 << 10;

    struct Held {
        mark: u64,
        /// Nothing for the end of the stream, which is something that the guest sent as well.
        bytes: Vec<u8>,
        /// How much of `bytes` has left.
        taken: usize,
    }

    /// A stream from a guest, whose output leaves only once it is released.
    pub(crate) struct HeldStream {
        inner: UnixStream,
        hold: Arc<OutputHold>,
        queue: VecDeque<Held>,
        queued: usize,
        has_ended: bool,
    }

    impl From<UnixStream> for HeldStream {
        /// A stream of no VM that has a hold, so everything passes.
        fn from(inner: UnixStream) -> Self {
            Self::new(inner, Arc::default())
        }
    }

    impl HeldStream {
        pub(crate) fn new(inner: UnixStream, hold: Arc<OutputHold>) -> Self {
            Self { inner, hold, queue: VecDeque::new(), queued: 0, has_ended: false }
        }

        pub(crate) fn into_split(self) -> (ReadHalf<Self>, WriteHalf<Self>) {
            tokio::io::split(self)
        }

        /// Read what the guest has sent already, as far as there is room for it.
        fn fill(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
            while !self.has_ended && self.queued < HELD_LIMIT {
                let mut chunk = vec![0; CHUNK];
                let mut read = ReadBuf::new(&mut chunk);
                match Pin::new(&mut self.inner).poll_read(cx, &mut read) {
                    Poll::Pending => break,
                    Poll::Ready(done) => done?,
                }
                let length = read.filled().len();
                chunk.truncate(length);
                self.has_ended = length == 0;
                self.queued += length;
                // Taken after the read, so that it is never earlier than what was read.
                self.queue.push_back(Held { mark: self.hold.mark(), bytes: chunk, taken: 0 });
                self.hold.count(1, 0);
            }
            Ok(())
        }
    }

    impl Drop for HeldStream {
        fn drop(&mut self) {
            self.hold.count(0, self.queue.len() as u64);
        }
    }

    impl AsyncRead for HeldStream {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            // An error of the connection comes after what arrived before it.
            let filled = this.fill(cx);
            let Some(next) = this.queue.front_mut() else {
                // Without an error, the connection wakes this task when there is more.
                return filled.map_or_else(|e| Poll::Ready(Err(e)), |()| Poll::Pending);
            };
            match this.hold.poll_released(next.mark, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(Dropped)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, DROPPED)));
                }
            }
            if next.bytes.is_empty() {
                // It stays in the queue, so that every later read sees the end too.
                return Poll::Ready(Ok(()));
            }
            let length = buf.remaining().min(next.bytes.len() - next.taken);
            buf.put_slice(&next.bytes[next.taken..next.taken + length]);
            next.taken += length;
            this.queued -= length;
            if next.taken == next.bytes.len() {
                this.queue.pop_front();
                this.hold.count(0, 1);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for HeldStream {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::future::Future;
        use std::time::Duration;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use super::*;

        fn guest() -> (UnixStream, Arc<OutputHold>, HeldStream) {
            let (guest, host) = UnixStream::pair().unwrap();
            let hold = Arc::new(OutputHold::default());
            (guest, Arc::clone(&hold), HeldStream::new(host, hold))
        }

        /// What `reading` does without waiting for anything.
        async fn at_once<T>(reading: impl Future<Output = T>) -> Option<T> {
            tokio::time::timeout(Duration::ZERO, reading).await.ok()
        }

        /// Read what the guest sent into the queue, and see that none of it comes out.
        async fn is_held(stream: &mut HeldStream) -> bool {
            stream.inner.readable().await.unwrap();
            at_once(stream.read_u8()).await.is_none()
        }

        #[tokio::test]
        async fn output_leaves_only_with_the_epoch_that_covers_it() {
            let (mut guest, hold, mut stream) = guest();
            guest.write_all(b"a").await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'a', "no session holds it");

            hold.seal(2);
            guest.write_all(b"b").await.unwrap();
            assert!(is_held(&mut stream).await);
            hold.commit_epoch_ack(2);
            assert!(at_once(stream.read_u8()).await.is_none(), "epoch 2 was taken before it was sent");
            hold.seal(3);
            guest.write_all(b"c").await.unwrap();
            assert!(is_held(&mut stream).await);
            assert_eq!(hold.held(), 2);
            hold.commit_epoch_ack(3);
            assert_eq!(stream.read_u8().await.unwrap(), b'b');
            assert!(at_once(stream.read_u8()).await.is_none(), "epoch 3 does not cover the next one");
            hold.seal(4);
            hold.seal(5);
            // An epoch covers those before it, of which one may have failed.
            hold.commit_epoch_ack(5);
            assert_eq!(stream.read_u8().await.unwrap(), b'c');
            assert_eq!(hold.held(), 0);
        }

        #[tokio::test]
        async fn a_reader_that_waits_wakes_with_the_acknowledgement() {
            let (mut guest, hold, mut stream) = guest();
            hold.seal(2);
            guest.write_all(b"a").await.unwrap();
            assert!(is_held(&mut stream).await);
            hold.seal(3);
            let reading = tokio::spawn(async move { stream.read_u8().await.unwrap() });
            let passing = tokio::spawn({
                let hold = Arc::clone(&hold);
                async move { hold.pass().await }
            });
            while hold.held() < 2 {
                tokio::task::yield_now().await;
            }
            hold.seal(4);
            hold.commit_epoch_ack(4);
            assert_eq!(reading.await.unwrap(), b'a');
            passing.await.unwrap().unwrap();
        }

        #[tokio::test]
        async fn the_end_of_a_stream_is_output_too() {
            let (guest, hold, mut stream) = guest();
            hold.seal(2);
            drop(guest);
            assert!(is_held(&mut stream).await);
            hold.seal(3);
            hold.commit_epoch_ack(3);
            for _ in 0..2 {
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }
        }

        #[tokio::test]
        async fn a_guest_that_sends_more_than_is_held_has_to_wait() {
            let (mut guest, hold, mut stream) = guest();
            hold.seal(2);
            let sent = 2 * HELD_LIMIT;
            let sending = tokio::spawn(async move {
                guest.write_all(&vec![7; sent]).await.unwrap();
            });
            while stream.queued < HELD_LIMIT {
                assert!(is_held(&mut stream).await);
            }
            assert!(at_once(stream.read_u8()).await.is_none());
            assert!(stream.queued < HELD_LIMIT + CHUNK);
            assert!(!sending.is_finished());
            hold.release();
            let mut all = Vec::new();
            stream.read_to_end(&mut all).await.unwrap();
            assert!(all == vec![7; sent]);
            sending.await.unwrap();
        }

        #[tokio::test]
        async fn the_output_of_a_primary_that_was_replaced_never_leaves() {
            let (mut guest, hold, mut stream) = guest();
            hold.seal(2);
            guest.write_all(b"a").await.unwrap();
            assert!(is_held(&mut stream).await);
            hold.drop_held();
            hold.release();
            let refused = stream.read_u8().await.unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::ConnectionAborted);
            hold.pass().await.unwrap_err();
        }

        #[tokio::test]
        async fn a_session_does_not_hold_what_the_one_before_released() {
            let (mut guest, hold, mut stream) = guest();
            for epoch in 2..9 {
                hold.seal(epoch);
            }
            guest.write_all(b"a").await.unwrap();
            assert!(is_held(&mut stream).await);
            hold.release();
            // The reader was too slow, and another session has begun.
            hold.seal(2);
            assert_eq!(stream.read_u8().await.unwrap(), b'a');
            guest.write_all(b"b").await.unwrap();
            assert!(is_held(&mut stream).await);
        }

        #[tokio::test]
        async fn a_session_after_one_that_nobody_ended_releases_its_output() {
            let (mut guest, hold, mut stream) = guest();
            hold.seal(7);
            guest.write_all(b"a").await.unwrap();
            assert!(is_held(&mut stream).await);
            hold.seal(2);
            hold.commit_epoch_ack(2);
            assert_eq!(stream.read_u8().await.unwrap(), b'a');
        }

        #[test]
        fn a_vm_has_one_hold_for_as_long_as_someone_uses_it() {
            let holds = OutputHolds::default();
            let first = holds.of("aa");
            assert!(Arc::ptr_eq(&first, &holds.of("aa")));
            assert!(!Arc::ptr_eq(&first, &holds.of("bb")));
            drop(first);
            holds.of("cc");
            assert!(!holds.0.lock().unwrap().contains_key(&swap_device_of_vm("aa")));
        }
    }
}

#[cfg(all(test, unix))]
mod daemon_tests {
    use std::path::Path;
    use std::time::Duration;

    use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, GuestFleetReq, GuestFleetResp};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::task::JoinHandle;

    use super::*;
    use crate::daemon::tests::{enrolled_pair_without_rootfs, track_fake_vm};
    use crate::daemon::{FabricDaemon, read_framed_bytes, write_framed_bytes};
    use crate::node_bound::tests::short_dir;

    /// The agent of a guest, which accepts every stream and command.
    fn serve_agent(vsock: &Path) {
        let listener = UnixListener::bind(vsock).unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    stream.write_all(b"OK 1\n").await.unwrap();
                    let request = read_framed_bytes(&mut stream).await.unwrap();
                    let answer = match minicbor::decode(&request).unwrap() {
                        GuestAgentReq::FsQuiesce => GuestAgentResp::Ack,
                        GuestAgentReq::Exec { .. } => {
                            GuestAgentResp::ExecResult { exit_code: 0, stdout: Vec::new(), stderr: Vec::new() }
                        }
                        _ => GuestAgentResp::StreamReady,
                    };
                    write_framed_bytes(&mut stream, &minicbor::to_vec(&answer).unwrap()).await.unwrap();
                });
            }
        });
    }

    /// Ask as the guest `vm`.
    fn ask(daemon: &FabricDaemon, vm: &str, request: GuestFleetReq) -> JoinHandle<GuestFleetResp> {
        let (daemon, vm) = (daemon.clone(), vm.to_owned());
        tokio::spawn(async move {
            let (mut guest, host) = UnixStream::pair().unwrap();
            let served = daemon.serve_guest_fleet_unix_stream(Some(&vm), host);
            let asked = async {
                write_framed_bytes(&mut guest, &minicbor::to_vec(&request).unwrap()).await.unwrap();
                minicbor::decode(&read_framed_bytes(&mut guest).await.unwrap()).unwrap()
            };
            tokio::pin!(asked);
            tokio::select! {
                answer = &mut asked => answer,
                // The answer is already in the socket when serving ends.
                served = served => {
                    served.unwrap();
                    asked.await
                }
            }
        })
    }

    async fn until_held(hold: &OutputHold, count: u64) {
        while hold.held() < count {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test]
    async fn whatever_leaves_through_vsock_waits_for_the_epoch_that_covers_it() {
        let tmp = short_dir();
        let [daemon, _peer] = &enrolled_pair_without_rootfs(tmp.path()).await;
        let vsock = tmp.path().join("guest.sock");
        serve_agent(&vsock);
        let vm = track_fake_vm(daemon, [1; 16], Some("app"), vsock.clone()).await;
        let hold = daemon.output_holds.of(&vm);
        hold.seal(2);

        // What nobody outside sees does not wait.
        assert!(matches!(ask(daemon, &vm, GuestFleetReq::FleetStatus).await.unwrap(), GuestFleetResp::Peers(_)));
        let quiesced = daemon.send_guest_agent_rpc(&vm, &GuestAgentReq::FsQuiesce).await.unwrap();
        assert!(matches!(quiesced, GuestAgentResp::Ack));
        assert_eq!(hold.held(), 0);

        let telemetry = ask(daemon, &vm, GuestFleetReq::OtlpStream);
        let egress = ask(daemon, &vm, GuestFleetReq::EgressStream);
        let command = tokio::spawn({
            let (daemon, vm) = (daemon.clone(), vm.clone());
            async move {
                let exec = GuestAgentReq::Exec { argv: vec!["true".into()], cwd: None, env: Vec::new(), stdin: Vec::new() };
                daemon.send_guest_agent_rpc(&vm, &exec).await.unwrap()
            }
        });
        let dialled = tokio::spawn({
            let (daemon, vm) = (daemon.clone(), vm.clone());
            async move {
                let mut stream = daemon.connect_guest(&vm, &vsock).await.unwrap();
                let dial = GuestAgentReq::TcpDial { addr: "127.0.0.1:80".into() };
                write_framed_bytes(&mut stream, &minicbor::to_vec(&dial).unwrap()).await.unwrap();
                let answer = read_framed_bytes(&mut stream).await.unwrap();
                minicbor::decode::<GuestAgentResp>(&answer).unwrap()
            }
        });
        let is_any_done =
            || telemetry.is_finished() || egress.is_finished() || command.is_finished() || dialled.is_finished();
        until_held(&hold, 4).await;
        assert!(!is_any_done());
        // The snapshot of this epoch was taken before all of them.
        hold.commit_epoch_ack(2);
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(!is_any_done());
        assert!(hold.held() >= 4);
        hold.seal(3);
        hold.commit_epoch_ack(3);
        telemetry.await.unwrap();
        egress.await.unwrap();
        assert!(matches!(command.await.unwrap(), GuestAgentResp::ExecResult { .. }));
        assert!(matches!(dialled.await.unwrap(), GuestAgentResp::StreamReady));
    }

    #[tokio::test]
    async fn a_root_of_the_disk_is_stored_only_once_the_shadow_has_what_it_covers() {
        let tmp = short_dir();
        let [daemon, _peer] = &enrolled_pair_without_rootfs(tmp.path()).await;
        let vm = track_fake_vm(daemon, [1; 16], Some("app"), tmp.path().join("guest.sock")).await;
        let disks = daemon.config.state_dir.join("disks");
        std::fs::create_dir_all(&disks).unwrap();
        std::fs::write(disks.join("app.ext4"), vec![7; 4096]).unwrap();
        let hold = daemon.output_holds.of(&vm);
        hold.seal(2);
        let refused = daemon.sync_durable_disk_once("app").await.unwrap_err();
        assert!(matches!(refused, FabricError::Transport(_)), "{refused}");
        assert!(daemon.disk_store.get_root("app").unwrap().is_none());

        let syncing = tokio::spawn({
            let daemon = daemon.clone();
            async move { daemon.sync_durable_disk_once("app").await }
        });
        until_held(&hold, 1).await;
        assert!(daemon.disk_store.get_root("app").unwrap().is_none());
        hold.seal(3);
        hold.commit_epoch_ack(3);
        syncing.await.unwrap().unwrap();
        assert!(daemon.disk_store.get_root("app").unwrap().is_some());
    }
}
