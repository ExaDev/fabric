//! The host's end of a stream into a guest that outlasts the connection it runs over, such as when the microVM moves to another host.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fabric_schema::guest_rpc::StreamRelayFrame;
use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::daemon::{read_framed_bytes, write_framed_bytes};
use crate::daemon_m16::TcpStreamOrUnix;
use crate::l2_tcp_bridge::Ended;

/// How much of what the client sent is kept until the guest has it. The client waits while there is more.
const UNACKNOWLEDGED_MAX_BYTES: usize = 512 * 1024;

/// How long nothing arrives over a connection before its other end is asked whether it is still there.
const ASK_AFTER: Duration = Duration::from_secs(5);

/// Names a stream to the agent of a guest, which may have streams from several hosts.
pub(crate) fn new_stream_id() -> [u8; 16] {
    random()
}

/// The key that proves to the guest that whoever resumes a stream is who opened it. The name of the stream does not give it away.
pub(crate) fn new_resume_key() -> [u8; 32] {
    random()
}

fn random<const N: usize>() -> [u8; N] {
    use aes_gcm::aead::rand_core::RngCore;
    let mut bytes = [0; N];
    aes_gcm::aead::OsRng.fill_bytes(&mut bytes);
    bytes
}

/// What the guest has not said it got.
#[derive(Default)]
struct Unacknowledged {
    frames: VecDeque<(u64, Vec<u8>)>,
    bytes: usize,
    last: u64,
}

impl Unacknowledged {
    /// Keep `payload`, and return its number.
    fn push(&mut self, payload: Vec<u8>) -> u64 {
        self.last += 1;
        self.bytes += payload.len();
        self.frames.push_back((self.last, payload));
        self.last
    }

    /// Drop everything up to the number `last`.
    fn acknowledge(&mut self, last: u64) {
        while self.frames.front().is_some_and(|(number, _)| *number <= last) {
            if let Some((_, payload)) = self.frames.pop_front() {
                self.bytes -= payload.len();
            }
        }
    }
}

/// Why one connection to the guest is not used any longer.
#[derive(PartialEq, Eq)]
enum End {
    /// The stream is over.
    Stream,
    /// Only the connection is, so another one can go on.
    Connection,
}

struct Relay<'a, S> {
    client: &'a mut S,
    unacknowledged: Unacknowledged,
    /// Number of the last bytes that the client was given, or one more if the guest has said that there are no others.
    received: u64,
    // Each side can be done sending and still wait for the other.
    is_client_done: bool,
    is_guest_done: bool,
}

/// Pass bytes both ways between `client` and the stream that `guest` was opened for. When that connection is lost, `reconnect` is given the number of the last bytes that arrived and returns another connection for the same stream, or `None` to give up. A connection that is silent for long is taken for lost as well if `answers` says that its other end does not answer.
///
/// The client is told that the stream is over only if it ended as a whole. Whoever has the client tells it about a loss.
pub(crate) async fn relay<S, F, A>(
    client: &mut S,
    guest: TcpStreamOrUnix,
    mut reconnect: impl FnMut(u64) -> F,
    mut answers: impl FnMut() -> A,
) -> Ended
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = Option<TcpStreamOrUnix>>,
    A: Future<Output = bool>,
{
    let mut relay = Relay {
        client,
        unacknowledged: Unacknowledged::default(),
        received: 0,
        is_client_done: false,
        is_guest_done: false,
    };
    let mut next = Some(guest);
    while let Some(guest) = next {
        // Without its `Fin`, the program was not done with its answer.
        if relay.run_over(guest, &mut answers).await == End::Stream || relay.is_guest_done {
            let _ = relay.client.shutdown().await;
            return Ended::Whole;
        }
        // A guest does not keep a stream of which one side is done.
        if relay.is_client_done {
            break;
        }
        next = reconnect(relay.received).await;
    }
    Ended::Lost
}

/// Return once nothing was `heard` for [`ASK_AFTER`] and the other end does not answer either.
async fn silence<A: Future<Output = bool>>(heard: &AtomicBool, answers: &mut impl FnMut() -> A) {
    loop {
        tokio::time::sleep(ASK_AFTER).await;
        if !heard.swap(false, Ordering::Relaxed) && !answers().await && !heard.load(Ordering::Relaxed) {
            return;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Relay<'_, S> {
    async fn run_over<A: Future<Output = bool>>(
        &mut self,
        guest: TcpStreamOrUnix,
        answers: &mut impl FnMut() -> A,
    ) -> End {
        let (from_guest, mut to_guest) = guest.split();
        // Frames are read whatever this side waits for, or both sides could wait for the other to read. The guest sends no more than it may have unacknowledged, which bounds the channel. The task ends with the set.
        let (sender, mut frames) = mpsc::unbounded_channel();
        let mut reading = JoinSet::new();
        reading.spawn(read_frames(from_guest, sender));

        for (seq, payload) in &self.unacknowledged.frames {
            let frame = StreamRelayFrame::Data { seq: *seq, ack_seq: self.received, payload: payload.clone() };
            if send(&mut to_guest, &frame).await.is_err() {
                return End::Connection;
            }
        }
        let heard = AtomicBool::new(false);
        let mut silence = pin!(silence(&heard, answers));
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let may_send = !self.is_client_done && self.unacknowledged.bytes < UNACKNOWLEDGED_MAX_BYTES;
            let sent = tokio::select! {
                read = self.client.read(&mut buffer), if may_send => match read {
                    Ok(0) => {
                        self.is_client_done = true;
                        let sent = send(&mut to_guest, &StreamRelayFrame::Fin).await;
                        if self.is_guest_done {
                            return End::Stream;
                        }
                        sent
                    }
                    Ok(count) => {
                        let payload = buffer[..count].to_vec();
                        let seq = self.unacknowledged.push(payload.clone());
                        send(&mut to_guest, &StreamRelayFrame::Data { seq, ack_seq: self.received, payload }).await
                    }
                    Err(_) => return abandon(&mut to_guest).await,
                },
                () = &mut silence => return End::Connection,
                frame = frames.recv() => match frame.inspect(|_| heard.store(true, Ordering::Relaxed)) {
                    None => return End::Connection,
                    Some(StreamRelayFrame::Data { seq, ack_seq, payload }) => {
                        self.unacknowledged.acknowledge(ack_seq);
                        // The guest was told what had arrived when this connection was made, so none of it comes again.
                        self.received = seq;
                        if self.client.write_all(&payload).await.is_err() || self.client.flush().await.is_err() {
                            return abandon(&mut to_guest).await;
                        }
                        send(&mut to_guest, &StreamRelayFrame::Ack { ack_seq: self.received }).await
                    }
                    Some(StreamRelayFrame::Ack { ack_seq }) => {
                        self.unacknowledged.acknowledge(ack_seq);
                        Ok(())
                    }
                    Some(StreamRelayFrame::Fin) => {
                        self.is_guest_done = true;
                        // It counts as one more after the last bytes. The guest keeps the stream until it knows that this arrived.
                        self.received += 1;
                        let sent = send(&mut to_guest, &StreamRelayFrame::Ack { ack_seq: self.received }).await;
                        if self.is_client_done || self.client.shutdown().await.is_err() {
                            return End::Stream;
                        }
                        sent
                    }
                },
            };
            if sent.is_err() {
                return End::Connection;
            }
        }
    }
}

/// End the stream because the client is gone. The guest closes one whose connection ends after a `Fin`.
async fn abandon(to_guest: &mut GuestWriter) -> End {
    let _ = send(to_guest, &StreamRelayFrame::Fin).await;
    End::Stream
}

pub(crate) type GuestReader = Box<dyn AsyncRead + Send + Unpin>;
pub(crate) type GuestWriter = Box<dyn AsyncWrite + Send + Unpin>;

async fn read_frames(mut from_guest: GuestReader, frames: mpsc::UnboundedSender<StreamRelayFrame>) {
    while let Ok(bytes) = read_framed_bytes(&mut from_guest).await {
        let Ok(frame) = minicbor::decode(&bytes) else { return };
        if frames.send(frame).is_err() {
            return;
        }
    }
}

async fn send(to_guest: &mut GuestWriter, frame: &StreamRelayFrame) -> FabricResult<()> {
    let bytes = minicbor::to_vec(frame)
        .map_err(|e| FabricError::InvalidState(format!("encode a stream frame: {e}")))?;
    write_framed_bytes(to_guest, &bytes).await
}

#[cfg(test)]
mod tests {
    //! The relay with the agent that serves it in a guest, and a real program behind that.

    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use fabric_guest_init::agent::serve_guest_agent_stream;
    use fabric_schema::guest_rpc::{compute_stream_resume_mac, GuestAgentReq, GuestAgentResp};
    use tokio::io::duplex;
    use tokio::net::{TcpListener, TcpStream, UnixStream};
    use tokio::sync::Barrier;
    use tokio::time::timeout;

    const KEY: [u8; 32] = [9; 32];
    /// Long enough for any of these on a loaded machine. Only a test that fails waits for it.
    const HANG: Duration = Duration::from_secs(60);

    /// Ask the agent to open `stream_id` to `address`, or to resume it after the bytes numbered `received`.
    async fn ask(address: &str, stream_id: [u8; 16], received: Option<u64>) -> (UnixStream, GuestAgentResp) {
        let (mut host, guest) = UnixStream::pair().unwrap();
        let guest = guest.into_std().unwrap();
        guest.set_nonblocking(false).unwrap();
        std::thread::spawn(move || serve_guest_agent_stream(guest, true, "test", None));
        let ack_seq = received.unwrap_or_default();
        let request = GuestAgentReq::TcpDialResumable {
            addr: address.into(),
            stream_id,
            resume_key: KEY,
            resume: received.is_some(),
            ack_seq,
            resume_mac: compute_stream_resume_mac(&KEY, &stream_id, ack_seq),
        };
        write_framed_bytes(&mut host, &minicbor::to_vec(&request).unwrap()).await.unwrap();
        let answer = read_framed_bytes(&mut host).await.unwrap();
        (host, minicbor::decode(&answer).unwrap())
    }

    /// The same as [`ask`], of an agent that has to agree.
    async fn open(address: &str, stream_id: [u8; 16], received: Option<u64>) -> TcpStreamOrUnix {
        let (host, answer) = ask(address, stream_id, received).await;
        assert_eq!(answer, GuestAgentResp::StreamReady);
        TcpStreamOrUnix::Unix(host.into())
    }

    async fn no_reconnect(_received: u64) -> Option<TcpStreamOrUnix> {
        None
    }

    async fn there() -> bool {
        true
    }

    /// `length` bytes that differ from any part of themselves that is moved.
    fn bytes(length: usize) -> Vec<u8> {
        (0..length).map(|at| (at / 251 + at) as u8).collect()
    }

    #[tokio::test]
    async fn an_answer_arrives_after_the_client_is_done_sending() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest = open(&listener.local_addr().unwrap().to_string(), new_stream_id(), None).await;
        let (mut client, mut host) = duplex(1024);
        let relayed = tokio::spawn(async move { relay(&mut host, guest, no_reconnect, there).await });

        let (mut program, _) = listener.accept().await.unwrap();
        client.write_all(b"question").await.unwrap();
        client.shutdown().await.unwrap();
        let mut question = String::new();
        timeout(HANG, program.read_to_string(&mut question)).await.unwrap().unwrap();
        assert_eq!(question, "question");
        program.write_all(b"answer").await.unwrap();
        drop(program);
        let mut answer = String::new();
        timeout(HANG, client.read_to_string(&mut answer)).await.unwrap().unwrap();
        assert_eq!(answer, "answer");
        timeout(HANG, relayed).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_client_can_go_on_after_the_program_is_done_sending() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest = open(&listener.local_addr().unwrap().to_string(), new_stream_id(), None).await;
        let (mut client, mut host) = duplex(1024);
        tokio::spawn(async move { relay(&mut host, guest, no_reconnect, there).await });

        let (mut program, _) = listener.accept().await.unwrap();
        program.shutdown().await.unwrap();
        assert_eq!(timeout(HANG, client.read(&mut [0; 1])).await.unwrap().unwrap(), 0);
        client.write_all(b"late").await.unwrap();
        client.shutdown().await.unwrap();
        let mut late = String::new();
        timeout(HANG, program.read_to_string(&mut late)).await.unwrap().unwrap();
        assert_eq!(late, "late");
    }

    #[tokio::test]
    async fn a_program_sees_that_the_client_is_gone() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest = open(&listener.local_addr().unwrap().to_string(), new_stream_id(), None).await;
        let (client, mut host) = duplex(1024);
        let relayed = tokio::spawn(async move { relay(&mut host, guest, no_reconnect, there).await });
        let (mut program, _) = listener.accept().await.unwrap();
        drop(client);
        assert_eq!(timeout(HANG, program.read(&mut [0; 1])).await.unwrap().unwrap(), 0);
        // Its next bytes have nobody to go to, which ends the stream although the program keeps it open.
        program.write_all(b"unwanted").await.unwrap();
        timeout(HANG, relayed).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_program_sees_that_the_connection_of_the_client_broke() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let guest = open(&address, new_stream_id(), None).await;
        let (mut program, _) = listener.accept().await.unwrap();
        let client = TcpStream::connect(&address).await.unwrap();
        let (mut host, _) = listener.accept().await.unwrap();
        client.set_zero_linger().unwrap();
        drop(client);
        assert_eq!(timeout(HANG, relay(&mut host, guest, no_reconnect, there)).await.unwrap(), Ended::Whole);
        // The agent would keep a stream for a host that is to come back.
        assert_eq!(timeout(HANG, program.read(&mut [0; 1])).await.unwrap().unwrap(), 0);
    }

    /// The program does not read until the stream was resumed, so the agent still waits to give it the first bytes when more arrive over the next connection.
    #[tokio::test]
    async fn bytes_stay_in_order_when_a_stream_is_resumed_while_the_program_does_not_read() {
        // More than the system takes for a program that does not read, and less than the largest frame.
        let first = bytes(12 << 20);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let stream_id = new_stream_id();
        let data = |seq: u64, payload: &[u8]| StreamRelayFrame::Data { seq, ack_seq: 0, payload: payload.to_vec() };

        let (_, mut to_guest) = open(&address, stream_id, None).await.split();
        let (mut program, _) = listener.accept().await.unwrap();
        send(&mut to_guest, &data(1, &first)).await.unwrap();
        // The agent has begun to give the program the first bytes.
        assert_eq!(timeout(HANG, program.peek(&mut [0; 1])).await.unwrap().unwrap(), 1);

        // The agent counts them as received, so the next connection goes on after them.
        let (_from_guest, mut to_guest) = open(&address, stream_id, Some(0)).await.split();
        let mut expected = first;
        for seq in 2..=64 {
            send(&mut to_guest, &data(seq, b"later")).await.unwrap();
            expected.extend(b"later");
        }
        // Little at a time, so both connections have bytes for the program while it reads.
        let mut got = Vec::<u8>::with_capacity(expected.len());
        while got.len() < expected.len() {
            let mut part = vec![0; 64 * 1024];
            let count = timeout(HANG, program.read(&mut part)).await.unwrap().unwrap();
            assert_ne!(count, 0, "the stream ended early");
            got.extend(&part[..count]);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(got == expected, "bytes were moved");
    }

    /// Both sides send more than is kept for a reconnect, and neither reads before that, while the connection is lost again and again.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_byte_is_lost_or_repeated_when_connections_break_under_load_both_ways() {
        const LENGTH: usize = 8 * UNACKNOWLEDGED_MAX_BYTES;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let stream_id = new_stream_id();

        /// A connection to the guest that breaks after it passed `limit` bytes to the host.
        async fn breaking(guest: TcpStreamOrUnix, limit: u64) -> TcpStreamOrUnix {
            let (host, inner) = UnixStream::pair().unwrap();
            tokio::spawn(async move {
                let (from_guest, mut to_guest) = guest.split();
                let (mut from_host, mut to_host) = inner.into_split();
                let mut limited = from_guest.take(limit);
                tokio::select! {
                    _ = tokio::io::copy(&mut limited, &mut to_host) => {}
                    _ = tokio::io::copy(&mut from_host, &mut to_guest) => {}
                }
            });
            TcpStreamOrUnix::Unix(host.into())
        }

        let reconnects = Arc::new(AtomicUsize::new(0));
        let first = breaking(open(&address, stream_id, None).await, 300_000).await;
        let (client, mut host) = duplex(64 * 1024);
        let count = Arc::clone(&reconnects);
        let reconnect = move |received| {
            let (address, attempt) = (address.clone(), count.fetch_add(1, Ordering::SeqCst));
            async move {
                let guest = open(&address, stream_id, Some(received)).await;
                Some(if attempt < 3 { breaking(guest, 900_000).await } else { guest })
            }
        };
        tokio::spawn(async move { relay(&mut host, first, reconnect, there).await });
        let (program, _) = listener.accept().await.unwrap();

        /// Send [`LENGTH`] bytes, and only end that once everything arrived on both sides, since a stream with one side done is not resumed.
        async fn exchange(stream: impl AsyncRead + AsyncWrite + Send + 'static, all_arrived: Arc<Barrier>) {
            let (mut reader, mut writer) = tokio::io::split(stream);
            let sent = bytes(LENGTH);
            let may_end = Arc::clone(&all_arrived);
            let sending = tokio::spawn(async move {
                writer.write_all(&sent).await.unwrap();
                may_end.wait().await;
                writer.shutdown().await.unwrap();
            });
            let mut got = vec![0; LENGTH];
            reader.read_exact(&mut got).await.unwrap();
            assert!(got == bytes(LENGTH), "bytes were lost, repeated or moved");
            all_arrived.wait().await;
            assert_eq!(reader.read(&mut [0; 1]).await.unwrap(), 0);
            sending.await.unwrap();
        }
        // Two that read and two that send.
        let all_arrived = Arc::new(Barrier::new(4));
        let both = async { tokio::join!(exchange(client, Arc::clone(&all_arrived)), exchange(program, all_arrived)) };
        timeout(HANG, both).await.expect("the two sides wait for each other");
        assert_eq!(reconnects.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn a_program_that_ends_while_no_host_is_connected_has_its_last_bytes_delivered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let stream_id = new_stream_id();
        let guest = open(&address, stream_id, None).await;
        let (mut program, _): (TcpStream, _) = listener.accept().await.unwrap();
        // The agent has to see that its connection is gone before the program goes on.
        let TcpStreamOrUnix::Unix(mut connection) = guest else { panic!("not the socket") };
        connection.shutdown().await.unwrap();
        assert!(timeout(HANG, read_framed_bytes(&mut connection)).await.unwrap().is_err());
        program.write_all(b"last words").await.unwrap();
        drop(program);

        let (mut client, mut host) = duplex(1024);
        let reconnect = move |received| {
            let address = address.clone();
            async move { Some(open(&address, stream_id, Some(received)).await) }
        };
        let last = TcpStreamOrUnix::Unix(connection);
        tokio::spawn(async move { relay(&mut host, last, reconnect, there).await });
        let mut words = String::new();
        timeout(HANG, client.read_to_string(&mut words)).await.unwrap().unwrap();
        assert_eq!(words, "last words");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_is_lost_only_when_its_other_end_does_not_answer() {
        let (_client, mut host) = duplex(1024);
        let (connection, _guest) = UnixStream::pair().unwrap();
        let asked = AtomicUsize::new(0);
        let answers = || {
            let answers = asked.fetch_add(1, Ordering::SeqCst) < 3;
            async move { answers }
        };
        let ended = relay(&mut host, TcpStreamOrUnix::Unix(connection.into()), no_reconnect, answers).await;
        assert_eq!((ended, asked.load(Ordering::SeqCst)), (Ended::Lost, 4));
    }

    #[tokio::test]
    async fn what_a_host_did_not_take_of_the_end_of_a_program_is_sent_again() {
        async fn next(connection: &mut UnixStream) -> StreamRelayFrame {
            let frame = timeout(HANG, read_framed_bytes(connection)).await.unwrap().unwrap();
            minicbor::decode(&frame).unwrap()
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        // Neither the bytes nor the end, or the bytes only.
        for taken in [0, 1] {
            let stream_id = new_stream_id();
            let (mut connection, opened) = ask(&address, stream_id, None).await;
            assert_eq!(opened, GuestAgentResp::StreamReady);
            let (mut program, _) = listener.accept().await.unwrap();
            program.write_all(b"last words").await.unwrap();
            drop(program);
            let last_words = StreamRelayFrame::Data { seq: 1, ack_seq: 0, payload: b"last words".to_vec() };
            assert_eq!(next(&mut connection).await, last_words);
            assert_eq!(next(&mut connection).await, StreamRelayFrame::Fin);
            if taken > 0 {
                let taken = minicbor::to_vec(&StreamRelayFrame::Ack { ack_seq: taken }).unwrap();
                write_framed_bytes(&mut connection, &taken).await.unwrap();
            }
            // The agent has read all of that when it closes the connection too.
            connection.shutdown().await.unwrap();
            assert!(timeout(HANG, read_framed_bytes(&mut connection)).await.unwrap().is_err());

            let (mut connection, resumed) = ask(&address, stream_id, Some(taken)).await;
            assert_eq!(resumed, GuestAgentResp::StreamReady, "after {taken}");
            if taken == 0 {
                assert_eq!(next(&mut connection).await, last_words);
            }
            assert_eq!(next(&mut connection).await, StreamRelayFrame::Fin);
        }
    }

    #[tokio::test]
    async fn the_agent_forgets_a_stream_once_the_host_has_the_end_of_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let stream_id = new_stream_id();
        let guest = open(&address, stream_id, None).await;
        // The client stays, and has nothing more to send.
        let (mut client, mut host) = duplex(1024);
        tokio::spawn(async move { relay(&mut host, guest, no_reconnect, there).await });
        let (mut program, _) = listener.accept().await.unwrap();
        program.write_all(b"last words").await.unwrap();
        drop(program);
        let mut words = String::new();
        timeout(HANG, client.read_to_string(&mut words)).await.unwrap().unwrap();
        assert_eq!(words, "last words");
        let forgotten = async {
            while !matches!(ask(&address, stream_id, Some(1)).await.1, GuestAgentResp::Error { .. }) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(HANG, forgotten).await.expect("the agent keeps the stream");
    }

    #[tokio::test]
    async fn the_name_of_a_stream_does_not_give_its_key_away() {
        use crate::daemon::tests::{enrolled_pair, serve_fake_guest, track_fake_vm};
        let tmp = tempfile::tempdir().unwrap();
        let [owner, _] = &enrolled_pair(tmp.path()).await;
        let vsock = tmp.path().join("guest.sock");
        let mut guest = serve_fake_guest(&vsock, fabric_schema::guest_rpc::GuestExecId([7; 16]));
        track_fake_vm(owner, [0xcd; 16], Some("web"), vsock).await;
        let mut keys = Vec::new();
        for _ in 0..2 {
            let (_client, served) = duplex(1024);
            let daemon = owner.clone();
            // The stand-in refuses the stream, and has the request by then.
            let bridge = tokio::spawn(async move {
                daemon.bridge_resumable_client(served, "web", 80, [1; 16]).await;
            });
            let asked = timeout(HANG, guest.recv()).await.unwrap().unwrap();
            bridge.abort();
            let _ = bridge.await;
            while guest.try_recv().is_ok() {}
            let GuestAgentReq::TcpDialResumable { stream_id, resume_key, .. } = asked else {
                panic!("{asked:?}");
            };
            assert_eq!(stream_id, [1; 16]);
            keys.push(resume_key);
        }
        assert_ne!(keys[0], keys[1]);
    }
}
