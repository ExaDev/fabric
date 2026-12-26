#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Isolated commands see the snapshot of the root file system that their session has last flushed, while those that run already keep theirs.
//!
//! The disks are copies of one that is mounted, as the host takes them, so each has a journal that nothing has replayed. Needs root and the FUSE of Linux 6.16; run it with `sudo` as the test runner.

mod common;

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::JoinHandle;
use std::time::Duration;

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_guest_init::rootfs::serve_images_from;
use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp};
use fabric_schema::lease::Digest32;

/// Set for the run of the test inside a mount namespace of its own.
const IN_NAMESPACE: &str = "FABRIC_TEST_IN_NAMESPACE";
const TEST: &str = "a_command_sees_the_last_snapshot_and_keeps_it";
/// Where the guest agent mounts the snapshots.
const MOUNTS: &str = "/run/fabric/rootfs";

fn call(request: &GuestAgentReq) -> GuestAgentResp {
    let (mut agent, server) = UnixStream::pair().unwrap();
    // A lost command fails its test instead of stalling the run.
    agent.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    std::thread::spawn(move || serve_guest_agent_stream(server, false, "test", None));
    write_frame(&mut agent, request).unwrap();
    read_frame(&mut agent).unwrap()
}

/// The digest stands for the snapshot, which the guest agent does not compute.
fn advance(epoch: u64) -> Result<u64, String> {
    advance_to(epoch, Digest32([epoch as u8; 32]))
}

fn advance_to(epoch: u64, digest: Digest32) -> Result<u64, String> {
    match call(&GuestAgentReq::AdvanceRootfs { epoch, digest }) {
        GuestAgentResp::RootfsAdvanced { epoch } => Ok(epoch),
        GuestAgentResp::Error { message } => Err(message),
        other => panic!("{other:?}"),
    }
}

/// The exit code and output of a script on the root file system of `epoch`, or why it did not start.
fn run_as(uid: u32, epoch: u64, script: &str) -> Result<(i32, String), String> {
    let process = ProcessAttributes { uid, gid: uid, ..Default::default() };
    let answer = call(&GuestAgentReq::ExecIsolatedProcess {
        argv: ["/bin/sh", "-c", script].map(String::from).to_vec(),
        cwd: Some("/work".into()),
        env: Vec::new(),
        stdin: Vec::new(),
        rootfs_epoch: epoch,
        exec_id: None,
        process: Some(process),
    });
    match answer {
        GuestAgentResp::ExecResult { exit_code, stdout, stderr } => {
            Ok((exit_code, String::from_utf8([stdout, stderr].concat()).unwrap()))
        }
        GuestAgentResp::Error { message } => Err(message),
        other => panic!("{other:?}"),
    }
}

fn run(epoch: u64, script: &str) -> Result<(i32, String), String> {
    run_as(0, epoch, script)
}

fn printed(text: &str) -> Result<(i32, String), String> {
    Ok((0, text.to_owned()))
}

/// The disk of the session, which stays mounted while snapshots are taken.
struct Session {
    disks: tempfile::TempDir,
}

impl Session {
    fn new() -> Self {
        let disks = tempfile::tempdir_in("/var/tmp").unwrap();
        let tree = disks.path().join("tree");
        let place = |file: &str| {
            let target = tree.join(file.trim_start_matches('/'));
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            common::copy_program(Path::new(file), &target);
        };
        for program in ["/bin/sh", "/bin/cat", "/bin/sleep"] {
            place(program);
            let ldd = Command::new("ldd").arg(program).output().unwrap();
            let libraries = String::from_utf8(ldd.stdout).unwrap();
            for library in libraries.split_whitespace().filter(|word| word.starts_with('/')) {
                place(library);
            }
        }
        for directory in ["work", "etc"] {
            fs::create_dir_all(tree.join(directory)).unwrap();
        }
        let session = Self { disks };
        sh(r#"mke2fs -q -t ext4 -O has_journal -d "$0/tree" "$0/live" 64M && mkdir "$0/mounted" && mount -o loop "$0/live" "$0/mounted""#, session.disks.path());
        session
    }

    fn file(&self, name: &str) -> PathBuf {
        self.disks.path().join("mounted").join(name)
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.file(name), content).unwrap();
    }

    /// Take the disk as the host does, after the guest has written its caches, and without unmounting it.
    fn snapshot(&self, epoch: u64) {
        sh(&format!(r#"sync -f "$0/mounted" && cp --sparse=always "$0/live" "$0/{epoch}.ext4""#), self.disks.path());
    }
}

fn sh(script: &str, directory: &Path) {
    let output = Command::new("sh").args(["-ec", script]).arg(directory).output().unwrap();
    assert!(output.status.success(), "{script}: {output:?}");
}

fn mounts() -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(MOUNTS)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn wait_for(file: &Path) {
    for _ in 0..1000 {
        if file.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the command never created {}", file.display());
}

/// A command that says when it runs, and prints what it sees once it may go on. It shares `/dev` with the test.
fn start_and_hold(epoch: u64, shared: &Path) -> JoinHandle<Result<(i32, String), String>> {
    let script = format!(
        r#"cat state; : > {0}/runs; while [ ! -e {0}/go ]; do sleep 0.05; done; cat state sub/deep; [ ! -e later ] && echo end"#,
        shared.display()
    );
    let running = std::thread::spawn(move || run(epoch, &script));
    wait_for(&shared.join("runs"));
    running
}

#[test]
#[ignore = "needs root and Linux 6.16"]
fn a_command_sees_the_last_snapshot_and_keeps_it() {
    if std::env::var_os(IN_NAMESPACE).is_none() {
        let again = Command::new("unshare")
            .args(["--mount", "sh", "-ec", "mount -t tmpfs tmpfs /run; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--ignored", "--nocapture", TEST])
            .env(IN_NAMESPACE, "1")
            .env("FABRIC_PTY_HELPER_BIN", env!("CARGO_BIN_EXE_fabric-guest-init"))
            .status()
            .unwrap();
        assert!(again.success());
        return;
    }

    let session = Session::new();
    let disks = session.disks.path().to_owned();
    serve_images_from(Box::new(move |epoch| {
        Ok(Box::new(File::open(disks.join(format!("{epoch}.ext4")))?))
    }));
    fs::create_dir(session.file("work/sub")).unwrap();
    session.write("work/state", "one\n");
    session.write("work/sub/deep", "deep one\n");
    session.write("work/removed", "removed\n");
    session.write("work/tool", "#!/bin/sh\necho tool one\n");
    session.write("work/secret", "secret\n");
    session.write("etc/passwd", "someone:x:1000:1000::/home/someone:/bin/sh\n");
    for (name, mode) in [("work/tool", 0o755), ("work/secret", 0o600)] {
        fs::set_permissions(session.file(name), PermissionsExt::from_mode(mode)).unwrap();
    }
    let long: String = (0..60_000).map(|line| format!("line {line}\n")).collect();
    session.write("work/long", &long);
    session.snapshot(1);

    // The disk of the first one is not there, and the files of the guest are not those of the session.
    advance(0).unwrap_err();
    let refused = run(0, "cat state").unwrap_err();
    assert!(refused.contains("needs epoch 0"), "{refused}");

    assert_eq!(advance(1), Ok(1));
    let look = "cat state sub/deep; ./tool; cat removed added 2>/dev/null; echo; echo *";
    let first = "one\ndeep one\ntool one\nremoved\n\nlong removed secret state sub tool\n";
    assert_eq!(run(1, look), printed(first));
    assert_eq!(run(1, "cat long"), printed(&long));
    // It is the root of the command, whose writes end with it.
    assert_eq!(run(1, "echo x > /new && echo y > state && cat /new state"), printed("x\ny\n"));
    assert_eq!(run(1, "[ ! -e /new ] && [ ! -e /usr/bin/env ] && cat state"), printed("one\n"));
    // The kernel checks permissions, also on the mount below the overlay, which commands can reach. The home directory is the one that the snapshot names.
    let root = Path::new(MOUNTS).join("0");
    let read = format!("echo \"$HOME\"; cat state secret {}/work/secret", root.display());
    let (code, output) = run_as(1000, 1, &read).unwrap();
    assert!(code != 0 && output.starts_with("/home/someone\none\n"), "{code}: {output}");
    assert!(!output.contains("secret\n"), "{output}");
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o7777, 0o755);

    // The new content has the size of the old one, so its size does not give it away.
    session.write("work/state", "two\n");
    session.write("work/sub/deep", "deep two\n");
    session.write("work/tool", "#!/bin/sh\necho tool two\n");
    session.write("work/added", "added\n");
    fs::remove_file(session.file("work/removed")).unwrap();
    fs::set_permissions(session.file(""), PermissionsExt::from_mode(0o711)).unwrap();
    session.snapshot(2);
    assert_eq!(run(1, look), printed(first), "a snapshot shows before the guest is told of it");
    assert_eq!(advance(2), Ok(2));
    let second = "two\ndeep two\ntool two\nadded\n\nadded long secret state sub tool\n";
    assert_eq!(run(2, look), printed(second));
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o7777, 0o711);
    // Nothing used the mount, so it is still the first one.
    assert_eq!(mounts(), ["0"]);

    // A running command keeps its snapshot, also for names that it has not looked up yet.
    let shared = tempfile::tempdir_in("/dev/shm").unwrap();
    let running = start_and_hold(2, shared.path());
    session.write("work/state", "three\n");
    session.write("work/sub/deep", "deep three\n");
    session.write("work/later", "later\n");
    session.snapshot(3);
    assert_eq!(advance(3), Ok(3));
    assert_eq!(run(3, "cat state sub/deep later"), printed("three\ndeep three\nlater\n"));
    fs::write(shared.path().join("go"), "").unwrap();
    assert_eq!(running.join().unwrap(), printed("two\ntwo\ndeep two\nend\n"));
    assert_eq!(mounts(), ["1"], "the mount of a command that has ended is still there");

    // So does a process that a command leaves behind.
    let shared = tempfile::tempdir_in("/dev/shm").unwrap();
    let left = format!(
        r#"(while [ ! -e {0}/go ]; do sleep 0.05; done; cat state sub/deep > {0}/seen 2>&1; : > {0}/done) > /dev/null 2>&1 &"#,
        shared.path().display()
    );
    assert_eq!(run(3, &left), printed(""));
    session.write("work/state", "four\n");
    session.snapshot(4);
    assert_eq!(advance(4), Ok(4));
    assert_eq!(run(4, "cat state"), printed("four\n"));
    assert_eq!(mounts(), ["2"]);
    fs::write(shared.path().join("go"), "").unwrap();
    wait_for(&shared.path().join("done"));
    let seen = fs::read_to_string(shared.path().join("seen")).unwrap();
    assert_eq!(seen, "three\ndeep three\n");

    // An earlier snapshot does not come back, and one epoch has one digest.
    assert_eq!(advance(3), Ok(4));
    assert_eq!(run(3, "cat state"), printed("four\n"));
    let refused = advance_to(4, Digest32([9; 32])).unwrap_err();
    assert!(refused.contains("two root filesystems"), "{refused}");
    assert_eq!(run(4, "cat state"), printed("four\n"));

    // No command starts on a snapshot that is too old, also after one that could not be opened.
    let refused = run(5, "cat state").unwrap_err();
    assert!(refused.contains("needs epoch 5"), "{refused}");
    advance(6).unwrap_err();
    run(6, "cat state").unwrap_err();
    session.write("work/state", "seven\n");
    session.snapshot(7);
    assert_eq!(advance(7), Ok(7));
    assert_eq!(run(6, "cat state"), printed("seven\n"));
    sh(r#"umount "$0/mounted""#, session.disks.path());
}
