//! The trap filter and its supervisor on the kernel that runs the tests.

use super::*;
use std::cell::Cell;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;

const MISSING_NODE: &str = "/dev/nvidia-of-the-seccomp-tests";

/// Answers "valid" as often as `times` says, and "ended" from then on.
fn valid_for(times: u32) -> impl Fn() -> bool {
    let left = Cell::new(times);
    move || {
        let valid = left.get() > 0;
        left.set(left.get().saturating_sub(1));
        valid
    }
}

fn file_with(content: &str) -> File {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    file
}

#[test]
fn what_is_read_counts_only_if_the_thread_waits_before_and_after() {
    let read_with = |checks| {
        let reads = Cell::new(0);
        let value = read_while_valid(
            valid_for(checks),
            || Some(file_with("content")),
            |file| {
                reads.set(reads.get() + 1);
                file.metadata().ok().map(|metadata| metadata.len())
            },
        );
        (value, reads.get())
    };
    assert_eq!(read_with(0), (None, 0), "nothing is read for a thread that has ended");
    assert_eq!(read_with(1), (None, 1), "the thread ended while its memory was read");
    assert_eq!(read_with(2), (Some(7), 1));
}

#[test]
fn the_check_comes_after_the_file_is_open() {
    let open = Cell::new(false);
    let value = read_while_valid(
        || open.get(),
        || {
            open.set(true);
            Some(file_with("content"))
        },
        |_| Some(()),
    );
    assert_eq!(value, Some(()));
}

fn ioctl_receive(notify: &OwnedFd) -> SeccompNotif {
    let mut req = SeccompNotif::default();
    // SAFETY: `notify` is a live listener and `req` matches `struct seccomp_notif`.
    let rc = unsafe { libc::ioctl(notify.as_raw_fd(), SECCOMP_IOCTL_NOTIF_RECV, &mut req) };
    assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    req
}

/// The first file that a program opens is one of its loader, which reads nothing before that.
#[test]
fn the_kernel_no_longer_vouches_for_a_thread_that_has_ended() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("devtrap.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (started, child) = mpsc::channel::<Child>();
    let starter = thread::spawn(move || {
        install_and_send(socket.to_str().unwrap()).unwrap();
        started.send(Command::new("cat").stdin(Stdio::piped()).spawn().unwrap()).unwrap();
    });
    let notify = recv_fd(&listener.accept().unwrap().0).unwrap();
    let req = ioctl_receive(&notify);
    let mut child = child.recv().unwrap();
    assert_eq!(req.pid, child.id());

    let valid = || id_valid(notify.as_raw_fd(), req.id);
    let path_address = req.data.args[1];
    assert!(valid());
    assert!(tracee_path(valid, req.pid, path_address).is_some_and(|path| path.starts_with('/')));
    let process = tracee_process(valid, req.pid).unwrap();
    assert_eq!(process.pid, child.id());

    // The child is not reaped yet, so its id still leads to files under `/proc`.
    child.kill().unwrap();
    // SAFETY: `status` is writable, and `WNOWAIT` leaves the child for `wait` below.
    let waited = unsafe {
        let mut status: libc::siginfo_t = std::mem::zeroed();
        libc::waitid(libc::P_PID, child.id(), &mut status, libc::WEXITED | libc::WNOWAIT)
    };
    assert_eq!(waited, 0);
    assert_eq!(start_time(child.id()), Some(process.started));
    assert!(!valid());
    assert_eq!(tracee_process(valid, req.pid), None);
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
    starter.join().unwrap();
}

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Open { path: String, node_bound: bool },
    Ring { pid: u32 },
}

/// A supervisor that refuses device nodes to pinned processes with `ENODEV`. Returns its socket and what it is told.
fn supervisor(dir: &tempfile::TempDir) -> (String, mpsc::Receiver<Seen>) {
    let socket = dir.path().join("devtrap.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (tell, told) = mpsc::channel();
    let tell = Mutex::new(tell);
    thread::spawn(move || {
        supervise_listener(listener, move |event| {
            let (seen, answer) = match event {
                DevtrapEvent::DeviceOpen { path, node_bound, .. } => (
                    Seen::Open { path: path.to_owned(), node_bound },
                    if node_bound { TrapAnswer::Refuse(libc::ENODEV) } else { TrapAnswer::Continue },
                ),
                DevtrapEvent::IoUringSetup { pid } => (Seen::Ring { pid }, TrapAnswer::Continue),
            };
            tell.lock().unwrap().send(seen).unwrap();
            answer
        });
    });
    (socket.to_str().unwrap().to_owned(), told)
}

fn open_error() -> Option<i32> {
    File::open(MISSING_NODE).unwrap_err().raw_os_error()
}

/// Set up a ring with parameters that the kernel refuses, and return why.
fn refused_ring() -> Option<i32> {
    // SAFETY: The kernel refuses the null parameters and writes nothing.
    let rc = unsafe { libc::syscall(libc::c_long::from(SYS_IO_URING_SETUP), 1, std::ptr::null_mut::<c_void>()) };
    assert_eq!(rc, -1);
    io::Error::last_os_error().raw_os_error()
}

fn seen_open(node_bound: bool) -> Seen {
    Seen::Open { path: MISSING_NODE.into(), node_bound }
}

/// The filter counts for one thread and what it starts, so each thread here stands for a trapped command.
#[test]
fn a_process_that_sets_up_a_ring_is_pinned_and_no_other_one() {
    let dir = tempfile::tempdir().unwrap();
    let (socket, told) = supervisor(&dir);
    let untrapped = refused_ring();
    let trapped = {
        let socket = socket.clone();
        thread::spawn(move || {
            install_and_send(&socket).unwrap();
            let before = open_error();
            let ring = refused_ring();
            let after = open_error();
            // `cat` may look a file up first and not open one that is missing. A shell opens it.
            let other = Command::new("sh").args(["-c", ": < \"$0\"", MISSING_NODE]).output().unwrap();
            (before, ring, after, String::from_utf8(other.stderr).unwrap())
        })
    };
    let (before, ring, after, other) = trapped.join().unwrap();
    assert_eq!(before, Some(libc::ENOENT), "the kernel answers a process that is not pinned");
    assert_eq!(ring, untrapped, "the kernel carries the trapped call out");
    assert_eq!(after, Some(libc::ENODEV));
    assert!(other.contains("No such file"), "a child that has no ring is not pinned: {other}");

    // The pin counts for the whole process, also for a thread that never set up a ring.
    let second = thread::spawn(move || {
        install_and_send(&socket).unwrap();
        open_error()
    });
    assert_eq!(second.join().unwrap(), Some(libc::ENODEV));

    let expected = [
        seen_open(false),
        Seen::Ring { pid: std::process::id() },
        seen_open(true),
        seen_open(false),
        seen_open(true),
    ];
    assert_eq!(told.try_iter().collect::<Vec<_>>(), expected);
}

#[test]
fn a_pin_does_not_pass_to_a_later_process_with_the_same_id() {
    let mut pins = NodeBoundPins::default();
    let ended = Process { pid: 1, started: u64::MAX };
    pins.pin(ended);
    assert!(pins.is_pinned(ended));
    assert!(!pins.is_pinned(Process { started: 0, ..ended }));

    let own = std::process::id();
    let this = Process { pid: own, started: start_time(own).unwrap() };
    pins.pin(this);
    assert!(pins.is_pinned(this));
    assert!(!pins.is_pinned(ended), "a process that has ended is forgotten");
}

#[test]
fn a_process_that_cannot_be_identified_gets_no_ring() {
    let pins = Mutex::default();
    let mut req = SeccompNotif { pid: std::process::id(), ..Default::default() };
    req.data.nr = i32::try_from(SYS_IO_URING_SETUP).unwrap();
    let on_event = |_: DevtrapEvent<'_>| TrapAnswer::Continue;
    assert_eq!(answer(|| true, &req, &pins, &on_event), TrapAnswer::Continue);
    assert_eq!(answer(|| false, &req, &pins, &on_event), TrapAnswer::Refuse(libc::EPERM));
}
