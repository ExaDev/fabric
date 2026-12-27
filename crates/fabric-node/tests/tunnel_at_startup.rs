//! `fabricd` opens the tunnel of its host before it does anything for anybody: a microVM that boots earlier has no interface for its fabric for as long as it runs.
#![cfg(target_os = "linux")]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fabric_node::daemon::{DaemonControlReq, send_daemon_request};
use rustix::fs::OFlags;

/// How often to look whether `fabricd` reads the filter, and how long to wait in between.
const TRIES: u32 = 600;
const PAUSE: Duration = Duration::from_millis(100);
/// How long a request goes without an answer. A daemon that serves answers at once.
const SILENCE: Duration = Duration::from_secs(2);

/// Open the named pipe `path` for writing, which works only while `fabricd` has it open for reading.
async fn opened_by(fabricd: &mut Child, path: &Path) -> File {
    let nonblocking = i32::try_from(OFlags::NONBLOCK.bits()).unwrap();
    for _ in 0..TRIES {
        match OpenOptions::new().write(true).custom_flags(nonblocking).open(path) {
            Ok(pipe) => return pipe,
            Err(e) if e.raw_os_error() == Some(rustix::io::Errno::NXIO.raw_os_error()) => {}
            Err(e) => panic!("{}: {e}", path.display()),
        }
        assert_eq!(fabricd.try_wait().unwrap(), None, "fabricd ended before it read the filter");
        tokio::time::sleep(PAUSE).await;
    }
    fabricd.kill().unwrap();
    panic!("fabricd does not read the filter");
}

#[tokio::test]
async fn nobody_is_served_before_the_tunnel_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let (filter, socket) = (dir.path().join("filter"), dir.path().join("fabricd.sock"));
    assert!(Command::new("mkfifo").arg(&filter).status().unwrap().success());
    let mut fabricd = Command::new(env!("CARGO_BIN_EXE_fabricd"))
        .arg("--state-dir")
        .arg(dir.path().join("state"))
        .arg("--socket")
        .arg(&socket)
        .args(["--listen", "127.0.0.1:0", "--node-name", "example-host", "--ssh-proxy-listen", "off"])
        .env("FABRIC_TUNNEL_FILTER", &filter)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();

    let pipe = opened_by(&mut fabricd, &filter).await;
    let answer = tokio::time::timeout(SILENCE, send_daemon_request(&socket, &DaemonControlReq::Status)).await;
    // The pipe ends without a filter in it, and a host does not run without the tunnel that it was told to have.
    drop(pipe);
    let ended: io::Result<_> = tokio::task::spawn_blocking(move || fabricd.wait()).await.unwrap();
    assert!(answer.is_err(), "fabricd answered while its tunnel was not open: {answer:?}");
    assert!(!ended.unwrap().success());
}
