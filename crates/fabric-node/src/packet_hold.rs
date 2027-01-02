//! The packets that a guest under `shadow_live` sends through a network interface, which stay on this host until its shadow has an epoch that covers them, as [`crate::output_hold`] says.
//!
//! Those of a guest of `core.vmm` stay in its worker, which has the gateway of the guest in it. For a TAP device, an `ifb` device takes what arrives from the TAP device, and hands it back to that once its `plug` queue lets it go. The queue has one plug at a time: what is in it before the plug leaves with [`PacketHold::unplug`], and what comes later waits for the next one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use fabric_linux_ffi::network_namespace::NetworkNamespace;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::cloud_hypervisor::{bridge_nic, fabric_nic};
use fabric_vmm::core_vmm::CoreVmmDriver;
use fabric_vmm::core_vmm::frame_hold::{FrameHoldChange, HELD_LIMIT};
use serde::Deserialize;
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;

use crate::daemon::FabricDaemon;
use crate::output_hold::OutputHold;

/// Where the devices of a host are listed.
const DEVICES: &str = "/sys/class/net";

/// A device of `ip -json link show`.
#[derive(Deserialize)]
struct Device {
    ifindex: u32,
    ifname: String,
}

/// A TAP device whose packets are held.
#[derive(Debug)]
struct Tap {
    /// `None` for the namespace of the host.
    namespace: Option<NetworkNamespace>,
    name: String,
    index: u32,
}

impl Tap {
    /// The name of the device that holds the packets. A TAP device of a VM has a name that leaves room for one more letter.
    fn queue(&self) -> String {
        format!("h{}", self.name)
    }

    /// Run `command` in the namespace of the device.
    async fn run(&self, command: &str) -> FabricResult<()> {
        run(self.namespace.as_ref(), command).await.map(|_| ())
    }

    async fn set_plug(&self, change: &str) -> FabricResult<()> {
        self.run(&format!("tc qdisc change dev {} root plug {change}", self.queue())).await
    }

    /// Take what arrives from the device. It waits from the start with `is_holding`, and otherwise passes until the first plug.
    async fn redirect(&self, is_holding: bool) -> FabricResult<()> {
        let (tap, queue) = (&self.name, self.queue());
        self.run(&format!("ip link add name {queue} type ifb")).await?;
        // The queue keeps everything until it is told otherwise.
        self.run(&format!("tc qdisc add dev {queue} root plug limit {HELD_LIMIT}")).await?;
        if !is_holding {
            self.set_plug("release_indefinite").await?;
        }
        self.run(&format!("ip link set dev {queue} up")).await?;
        self.run(&format!("tc qdisc add dev {tap} ingress")).await?;
        self.run(&format!(
            "tc filter add dev {tap} ingress protocol all matchall action mirred egress redirect dev {queue}"
        ))
        .await
    }

    /// Let the packets of the device pass by the queue again.
    async fn restore(&self) -> FabricResult<()> {
        self.set_plug("release_indefinite").await?;
        self.run(&format!("tc qdisc delete dev {} ingress", self.name)).await?;
        self.cut().await
    }

    /// Throw away what the queue holds, and all that comes from the device as long as that still sends to the queue.
    async fn cut(&self) -> FabricResult<()> {
        self.run(&format!("ip link delete {}", self.queue())).await
    }
}

/// What holds the packets of a VM.
#[derive(Debug)]
enum Queue {
    Tap(Tap),
    /// The worker of `core.vmm` that takes requests at this socket.
    Worker(PathBuf),
}

impl Queue {
    fn name(&self) -> String {
        match self {
            Self::Tap(tap) => tap.name.clone(),
            Self::Worker(socket) => socket.display().to_string(),
        }
    }

    /// Put a plug behind what is there.
    async fn plug(&self) -> FabricResult<()> {
        match self {
            Self::Tap(tap) => tap.set_plug("block").await,
            Self::Worker(socket) => CoreVmmDriver::hold_frames(socket, FrameHoldChange::Plug).await,
        }
    }

    /// Let go of what is before the plug.
    async fn unplug(&self) -> FabricResult<()> {
        match self {
            Self::Tap(tap) => tap.set_plug("release").await,
            Self::Worker(socket) => CoreVmmDriver::hold_frames(socket, FrameHoldChange::Release).await,
        }
    }

    /// Let everything pass again.
    async fn restore(&self) -> FabricResult<()> {
        match self {
            Self::Tap(tap) => tap.restore().await,
            Self::Worker(socket) => CoreVmmDriver::hold_frames(socket, FrameHoldChange::Pass).await,
        }
    }

    /// Throw away what is held and all that comes.
    async fn cut(&self) -> FabricResult<()> {
        match self {
            Self::Tap(tap) => tap.cut().await,
            Self::Worker(socket) => CoreVmmDriver::hold_frames(socket, FrameHoldChange::Drop).await,
        }
    }
}

/// The devices of `namespace`, by their names.
async fn devices(namespace: Option<&NetworkNamespace>) -> FabricResult<BTreeMap<String, u32>> {
    let listed = run(namespace, "ip -json link show").await?;
    let listed: Vec<Device> = serde_json::from_slice(&listed)
        .map_err(|e| FabricError::Transport(format!("read `ip -json link show`: {e}")))?;
    Ok(listed.into_iter().map(|device| (device.ifname, device.ifindex)).collect())
}

async fn run(namespace: Option<&NetworkNamespace>, line: &str) -> FabricResult<Vec<u8>> {
    let failed = |why: String| FabricError::Transport(format!("`{line}`: {why}"));
    let mut words = line.split(' ');
    let mut command = std::process::Command::new(words.next().unwrap_or_default());
    command.args(words);
    if let Some(namespace) = namespace {
        namespace.start_in(&mut command);
    }
    let output = Command::from(command).output().await.map_err(|e| failed(e.to_string()))?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(failed(format!("{}, {}", output.status, String::from_utf8_lossy(&output.stderr).trim())))
}

#[derive(Debug, Default)]
struct State {
    /// The sessions that have begun and not ended. A later one of the same VM can begin before the end of the one before is dealt with.
    sessions: u32,
    queues: Vec<Queue>,
    /// The mark of the output that the plug covers.
    plugged: Option<u64>,
}

/// The packets of one VM.
#[derive(Debug, Default)]
pub(crate) struct PacketHold {
    output: Arc<OutputHold>,
    state: AsyncMutex<State>,
}

impl PacketHold {
    pub(crate) fn new(output: Arc<OutputHold>) -> Self {
        Self { output, state: AsyncMutex::default() }
    }

    /// The rest of what the VM sends.
    pub(crate) fn output(&self) -> &OutputHold {
        &self.output
    }

    /// From now on, hold the packets of the TAP device `name` of `namespace` whenever output is held. Without a session this does nothing.
    ///
    /// # Errors
    ///
    /// When the kernel lacks one of the parts, or the device is not there.
    pub(crate) async fn take(&self, namespace: Option<NetworkNamespace>, name: &str) -> FabricResult<()> {
        let mut state = self.state.lock().await;
        if state.sessions == 0 {
            return Ok(());
        }
        let devices = devices(namespace.as_ref()).await?;
        let index = *devices.get(name).ok_or_else(|| FabricError::NotFound(format!("no network device {name}")))?;
        if state.queues.iter().any(|queue| matches!(queue, Queue::Tap(tap) if tap.name == name && tap.index == index)) {
            return Ok(());
        }
        // A VMM that starts its guest again makes a new device of the same name.
        state.queues.retain(|queue| !matches!(queue, Queue::Tap(tap) if tap.name == name));
        let tap = Tap { namespace, name: name.to_owned(), index };
        if devices.contains_key(&tap.queue()) {
            tap.cut().await?;
        }
        if let Err(e) = tap.redirect(self.output.is_holding()).await {
            // Whichever part of it was made. What the guest sends is lost until the device is taken or its session ends.
            let _ = tap.cut().await;
            return Err(e);
        }
        state.queues.push(Queue::Tap(tap));
        Ok(())
    }

    /// The same as [`Self::take`] for the frames in the worker of `core.vmm` at `socket`.
    ///
    /// # Errors
    ///
    /// When the worker does not hold them.
    async fn take_worker(&self, socket: PathBuf) -> FabricResult<()> {
        let mut state = self.state.lock().await;
        if state.sessions == 0 || state.queues.iter().any(|queue| matches!(queue, Queue::Worker(known) if *known == socket)) {
            return Ok(());
        }
        if self.output.is_holding() {
            CoreVmmDriver::hold_frames(&socket, FrameHoldChange::Hold).await?;
        }
        state.queues.push(Queue::Worker(socket));
        Ok(())
    }

    /// Hold the packets that come from now on for a later epoch than the one with `mark`. The VM is stopped, so what it has sent is in the queue already.
    ///
    /// A plug that waits for its epoch stays the only one. What came after it is then covered by the first plug that follows, and waits longer than it has to.
    ///
    /// # Errors
    ///
    /// When a queue does not take the plug, so that packets could leave too early.
    pub(crate) async fn plug(self: &Arc<Self>, mark: u64) -> FabricResult<()> {
        let mut state = self.state.lock().await;
        if state.queues.is_empty() || state.plugged.is_some() {
            return Ok(());
        }
        for queue in &state.queues {
            queue.plug().await?;
        }
        state.plugged = Some(mark);
        let hold = Arc::clone(self);
        tokio::spawn(async move {
            // What never may leave is thrown away at the end of the session.
            if hold.output.released(mark).await.is_ok() {
                hold.unplug().await;
            }
        });
        Ok(())
    }

    /// The epoch of the plug is there.
    async fn unplug(&self) {
        let mut state = self.state.lock().await;
        for queue in &state.queues {
            if let Err(e) = queue.unplug().await {
                eprintln!("fabricd: packets of {} go on waiting: {e}", queue.name());
            }
        }
        state.plugged = None;
    }

    pub(crate) async fn begin(&self) {
        self.state.lock().await.sessions += 1;
    }

    /// A session is over. Unless another has begun, everything passes again if the voters ended it, and nothing ever does if the shadow has taken over.
    pub(crate) async fn end(&self) {
        let mut state = self.state.lock().await;
        state.sessions -= 1;
        let is_dropped = self.output.is_dropped();
        if state.sessions > 0 || (self.output.is_holding() && !is_dropped) {
            return;
        }
        for queue in std::mem::take(&mut state.queues) {
            let done = if is_dropped { queue.cut().await } else { queue.restore().await };
            if let Err(e) = done {
                eprintln!("fabricd: the packets of {}: {e}", queue.name());
            }
        }
    }

    /// The VM is gone, and what it sent last with it.
    async fn forget(&self) {
        for queue in std::mem::take(&mut self.state.lock().await.queues) {
            // A worker has ended with its VM.
            let Queue::Tap(tap) = queue else { continue };
            if let Err(e) = tap.cut().await {
                eprintln!("fabricd: the packets of {}: {e}", tap.name);
            }
        }
    }
}

/// The holds of the VMs of this host that have had a session, by the ids of the VMs.
#[derive(Debug, Default)]
pub(crate) struct PacketHolds(Mutex<BTreeMap<String, Arc<PacketHold>>>);

impl PacketHolds {
    fn holds(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<PacketHold>>> {
        // No change to the map can panic half way.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The hold of a VM, if it has had a session.
    #[cfg(target_os = "linux")]
    pub(crate) fn get(&self, vm_id_hex: &str) -> Option<Arc<PacketHold>> {
        self.holds().get(vm_id_hex).cloned()
    }
}

impl FabricDaemon {
    /// The hold of the packets of a VM, which shares the marks of the rest of its output.
    pub(crate) fn packets_of(&self, vm_id_hex: &str) -> Arc<PacketHold> {
        let output = self.output_holds.of(vm_id_hex);
        Arc::clone(self.packet_holds.holds().entry(vm_id_hex.to_owned()).or_insert_with(|| Arc::new(PacketHold::new(output))))
    }

    /// Hold the packets of a VM for the session that begins, which ends with [`PacketHold::end`]. A TAP device that the tunnel gets later is taken by [`crate::tunnel`] before anything passes it.
    ///
    /// # Errors
    ///
    /// When they cannot be held. The session has not begun then.
    pub(crate) async fn hold_packets(&self, vm_id_hex: &str) -> FabricResult<Arc<PacketHold>> {
        let hold = self.packets_of(vm_id_hex);
        let (vm_id, worker) = match self.vms.lock().await.get(vm_id_hex) {
            Some(vm) => (vm.live_ch.then_some(vm.vm_id), vm.live_core_vmm_sock.clone()),
            None => (None, None),
        };
        hold.begin().await;
        let taken = async {
            if let Some(socket) = worker {
                hold.take_worker(socket).await?;
            }
            match vm_id {
                Some(vm_id) => self.take_taps(&hold, vm_id).await,
                None => Ok(()),
            }
        };
        if let Err(e) = taken.await {
            hold.end().await;
            return Err(e);
        }
        Ok(hold)
    }

    async fn take_taps(&self, hold: &PacketHold, vm_id: [u8; 16]) -> FabricResult<()> {
        let (bridge_tap, _) = bridge_nic(vm_id);
        if Path::new(DEVICES).join(&bridge_tap).exists() {
            hold.take(None, &bridge_tap).await?;
        }
        let Some(thread_id) = self.tunnel.lock().await.as_ref().map(|tunnel| tunnel.thread_id) else {
            return Ok(());
        };
        let namespace = NetworkNamespace::open(Path::new(&format!("/proc/self/task/{thread_id}/ns/net")))
            .map_err(|e| FabricError::Transport(format!("open the network namespace of the tunnel: {e}")))?;
        let (fabric_tap, _) = fabric_nic(vm_id);
        if devices(Some(&namespace)).await?.contains_key(&fabric_tap) {
            hold.take(Some(namespace), &fabric_tap).await?;
        }
        Ok(())
    }

    /// The VM is gone.
    pub(crate) async fn forget_packets(&self, vm_id_hex: &str) {
        let hold = self.packet_holds.holds().remove(vm_id_hex);
        if let Some(hold) = hold {
            hold.forget().await;
        }
    }
}

#[cfg(all(test, unix))]
mod worker_tests {
    use std::sync::mpsc::Receiver;
    use std::time::Duration;

    use fabric_vmm::core_vmm::CoreVmmWorkerReq;

    use super::*;
    use crate::daemon::tests::{enrolled_pair_without_rootfs, track_fake_vm};
    use crate::node_bound::tests::short_dir;
    use crate::shadow_lease::FIRST_HELD_EPOCH;
    use crate::vm_resources::tests::serve_fake_worker;

    /// More than a worker on this host ever takes to be told.
    const LIMIT: Duration = Duration::from_secs(20);

    /// The next change that the worker is told of.
    async fn next(requests: &Receiver<CoreVmmWorkerReq>) -> FrameHoldChange {
        let told = async {
            loop {
                match requests.try_recv() {
                    Ok(CoreVmmWorkerReq::HoldFrames { change }) => return change,
                    Ok(other) => panic!("{other:?}"),
                    Err(_) => tokio::time::sleep(Duration::from_millis(1)).await,
                }
            }
        };
        tokio::time::timeout(LIMIT, told).await.expect("the worker is not told")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_worker_lets_go_of_frames_with_the_epoch_that_covers_them() {
        let tmp = short_dir();
        let [daemon, _peer] = &enrolled_pair_without_rootfs(tmp.path()).await;
        let vm = track_fake_vm(daemon, [1; 16], Some("app"), tmp.path().join("guest.sock")).await;
        let socket = tmp.path().join("worker.sock");
        let requests = serve_fake_worker(&socket);
        daemon.vms.lock().await.get_mut(&vm).unwrap().live_core_vmm_sock = Some(socket);

        let hold = daemon.hold_packets(&vm).await.unwrap();
        // The shadow has no epoch yet that it could run from.
        assert!(requests.try_recv().is_err());
        hold.plug(hold.output.seal(FIRST_HELD_EPOCH)).await.unwrap();
        // What the guest sent before the first epoch is not held.
        assert_eq!(next(&requests).await, FrameHoldChange::Plug);
        assert_eq!(next(&requests).await, FrameHoldChange::Release);
        hold.plug(hold.output.seal(FIRST_HELD_EPOCH + 1)).await.unwrap();
        assert_eq!(next(&requests).await, FrameHoldChange::Plug);
        // One plug at a time.
        hold.plug(hold.output.seal(FIRST_HELD_EPOCH + 2)).await.unwrap();
        assert!(requests.try_recv().is_err());
        hold.output.commit_epoch_ack(FIRST_HELD_EPOCH + 1);
        assert_eq!(next(&requests).await, FrameHoldChange::Release);

        // A session that begins before the output of the last one is let go keeps what that held.
        hold.end().await;
        let hold = daemon.hold_packets(&vm).await.unwrap();
        hold.output.release();
        hold.end().await;
        assert_eq!(next(&requests).await, FrameHoldChange::Pass);

        let hold = daemon.hold_packets(&vm).await.unwrap();
        hold.output.seal(FIRST_HELD_EPOCH);
        hold.output.drop_held();
        hold.end().await;
        assert_eq!(next(&requests).await, FrameHoldChange::Drop);
    }

    #[tokio::test]
    async fn a_session_is_refused_when_the_worker_does_not_hold_frames() {
        let tmp = short_dir();
        let [daemon, _peer] = &enrolled_pair_without_rootfs(tmp.path()).await;
        let vm = track_fake_vm(daemon, [1; 16], Some("app"), tmp.path().join("guest.sock")).await;
        daemon.vms.lock().await.get_mut(&vm).unwrap().live_core_vmm_sock = Some(tmp.path().join("gone"));
        daemon.packets_of(&vm).output().seal(FIRST_HELD_EPOCH);
        daemon.hold_packets(&vm).await.unwrap_err();
    }
}

/// These make network devices, which takes root.
#[cfg(all(test, target_os = "linux"))]
mod root_tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, ChildStdin, Stdio};
    use std::sync::mpsc::{Receiver, channel};
    use std::time::Duration;

    use super::*;
    use crate::shadow_lease::FIRST_HELD_EPOCH;

    /// Opens the TAP device `fabvm0` as a VMM does, sends each line of its input as the payload of a UDP packet of a guest, and prints the payloads that reach the host.
    const GUEST: &str = r#"
import fcntl, os, socket, struct, sys, threading
tap = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tap, 0x400454CA, struct.pack("16sH", b"fabvm0", 0x1002))
os.system("ip address add 192.0.2.1/24 dev fabvm0; ip link set fabvm0 address 02:00:00:00:00:01 up")
host = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
host.bind(("192.0.2.1", 9))
def receive():
    while True:
        print(host.recv(100).decode(), flush=True)
threading.Thread(target=receive, daemon=True).start()
print("up", flush=True)
for line in sys.stdin:
    payload = line.strip().encode()
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0, bytes([192, 0, 2, 2]), bytes([192, 0, 2, 1]))
    total = sum(struct.unpack("!10H", header))
    total = (total & 0xFFFF) + (total >> 16)
    header = header[:10] + struct.pack("!H", ~total & 0xFFFF) + header[12:]
    udp = struct.pack("!HHHH", 9, 9, 8 + len(payload), 0)
    os.write(tap, bytes.fromhex("02000000000102000000000208 00".replace(" ", "")) + header + udp + payload)
    print("sent", flush=True)
"#;

    /// Longer than a packet takes that nothing holds.
    const A_WHILE: Duration = Duration::from_millis(500);
    const LIMIT: Duration = Duration::from_secs(20);

    /// A host with one guest, as a network namespace.
    struct Host {
        name: String,
        guest: Child,
        input: ChildStdin,
        printed: Receiver<String>,
    }

    impl Host {
        fn new(test: &str) -> Self {
            let name = format!("fabric-{test}-{}", std::process::id());
            let added = std::process::Command::new("ip").args(["netns", "add", &name]).status().unwrap();
            assert!(added.success());
            let mut guest = std::process::Command::new("ip")
                .args(["netns", "exec", &name, "python3", "-c", GUEST])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let (tell, printed) = channel();
            let lines = BufReader::new(guest.stdout.take().unwrap()).lines();
            std::thread::spawn(move || lines.map_while(Result::ok).try_for_each(|line| tell.send(line)));
            let input = guest.stdin.take().unwrap();
            let host = Self { name, guest, input, printed };
            assert_eq!(host.printed.recv_timeout(LIMIT).unwrap(), "up");
            host
        }

        fn namespace(&self) -> NetworkNamespace {
            NetworkNamespace::open(&Path::new("/run/netns").join(&self.name)).unwrap()
        }

        /// The guest sends `payload`. Returns once the packet is out of its device, with what came to the host meanwhile.
        fn send(&mut self, payload: &str) -> Vec<String> {
            writeln!(self.input, "{payload}").unwrap();
            let mut arrived = Vec::new();
            loop {
                match self.printed.recv_timeout(LIMIT).unwrap() {
                    line if line == "sent" => return arrived,
                    line => arrived.push(line),
                }
            }
        }

        fn next(&self) -> String {
            self.printed.recv_timeout(LIMIT).unwrap()
        }

        fn assert_silent(&self) {
            if let Ok(line) = self.printed.recv_timeout(A_WHILE) {
                panic!("{line} has left");
            }
        }

        /// The devices and what handles their packets.
        async fn state(&self) -> String {
            let namespace = self.namespace();
            let devices = devices(Some(&namespace)).await.unwrap();
            let queues = run(Some(&namespace), "tc qdisc show").await.unwrap();
            format!("{devices:?} {}", String::from_utf8(queues).unwrap())
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = self.guest.kill();
            let _ = self.guest.wait();
            let _ = std::process::Command::new("ip").args(["netns", "delete", &self.name]).status();
        }
    }

    async fn seal(hold: &Arc<PacketHold>, epoch: u64) {
        let mark = hold.output.seal(epoch);
        hold.plug(mark).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "takes root"]
    async fn a_packet_leaves_with_the_epoch_that_covers_it_and_not_before() {
        let mut host = Host::new("held");
        let before = host.state().await;
        let hold = Arc::new(PacketHold::default());
        hold.begin().await;
        hold.take(Some(host.namespace()), "fabvm0").await.unwrap();
        // The shadow has no epoch yet that it could run from.
        let mut arrived = host.send("first");
        if arrived.is_empty() {
            arrived.push(host.next());
        }
        assert_eq!(arrived, ["first"]);

        let epoch = FIRST_HELD_EPOCH;
        seal(&hold, epoch).await;
        assert!(host.send("after the first epoch").is_empty());
        host.assert_silent();
        hold.output.commit_epoch_ack(epoch);
        host.assert_silent();

        seal(&hold, epoch + 1).await;
        assert!(host.send("after the second").is_empty());
        // The shadow lost this epoch, and the next one carries what it held.
        seal(&hold, epoch + 2).await;
        assert!(host.send("after the third").is_empty());
        host.assert_silent();
        hold.output.commit_epoch_ack(epoch + 2);
        assert_eq!(host.next(), "after the first epoch");
        host.assert_silent();

        // A device that is taken again keeps what it holds.
        hold.take(Some(host.namespace()), "fabvm0").await.unwrap();
        hold.output.release();
        hold.end().await;
        assert_eq!([host.next(), host.next()], ["after the second", "after the third"]);
        let mut arrived = host.send("last");
        if arrived.is_empty() {
            arrived.push(host.next());
        }
        assert_eq!(arrived, ["last"]);
        assert_eq!(host.state().await, before);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "takes root"]
    async fn no_packet_leaves_after_the_shadow_has_taken_over() {
        let mut host = Host::new("dropped");
        let hold = Arc::new(PacketHold::default());
        hold.begin().await;
        hold.output.seal(FIRST_HELD_EPOCH);
        // A device that comes while output is held passes nothing at first.
        hold.take(Some(host.namespace()), "fabvm0").await.unwrap();
        assert!(host.send("held").is_empty());
        host.assert_silent();
        hold.output.drop_held();
        hold.end().await;
        assert!(host.send("too late").is_empty());
        host.assert_silent();
        assert!(!host.state().await.contains("hfabvm0"));
    }
}
