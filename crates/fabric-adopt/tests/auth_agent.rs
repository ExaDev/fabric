#![cfg(unix)]
//! [`AuthAgent`] against the credential cache of Git, which is an agent that hosts have.

use std::fs::{DirBuilder, Permissions, set_permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use fabric_adopt::auth_agent::AuthAgent;
use fabric_traits::FabricError;

struct GitCache(Child);

impl GitCache {
    /// Start the daemon of `git credential-cache` on `socket`, in a directory that only this user can enter, as it asks for.
    fn start(socket: &Path) -> Self {
        let mut daemon = Command::new("git")
            .arg("credential-cache--daemon")
            .arg(socket)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(daemon.stdout.take().unwrap()).read_line(&mut ready).unwrap();
        assert_eq!(ready, "ok\n");
        Self(daemon)
    }
}

impl Drop for GitCache {
    fn drop(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

fn store(socket: &Path, host: &str, user: &str, password: &str) {
    let mut stream = UnixStream::connect(socket).unwrap();
    write!(
        stream,
        "action=store\ntimeout=600\nprotocol=https\nhost={host}\nusername={user}\npassword={password}\n"
    )
    .unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    stream.read_to_end(&mut Vec::new()).unwrap();
}

#[tokio::test]
async fn the_credential_cache_of_git_answers() {
    let dir = tempfile::tempdir().unwrap();
    let private = dir.path().join("private");
    DirBuilder::new().mode(0o700).create(&private).unwrap();
    set_permissions(&private, Permissions::from_mode(0o700)).unwrap();
    let socket = private.join("socket");
    let _daemon = GitCache::start(&socket);
    store(&socket, "forge.example", "alice", "of-alice");
    store(&socket, "forge.example:8443", "bob", "of-bob");

    let agent = AuthAgent::new(&socket);
    let alice = agent.credential("forge.example", Some("alice")).await.unwrap();
    assert_eq!(alice.as_slice(), b"of-alice");
    let other_port = agent.credential("forge.example:8443", None).await.unwrap();
    assert_eq!(other_port.as_slice(), b"of-bob");
    for (server, user) in [("other.example", None), ("forge.example", Some("carol"))] {
        let refused = agent.credential(server, user).await;
        assert!(matches!(refused, Err(FabricError::Denied(_))), "{server} {user:?}: {refused:?}");
    }
}

#[tokio::test]
async fn an_answer_for_another_user_is_not_used() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let agent = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.read_to_end(&mut Vec::new()).unwrap();
        stream.write_all(b"username=mallory\npassword=x\n").unwrap();
    });
    let answer = AuthAgent::new(&socket).credential("forge.example", Some("alice")).await;
    assert!(matches!(answer, Err(FabricError::Denied(_))), "{answer:?}");
    agent.join().unwrap();
}

#[tokio::test]
async fn a_request_cannot_add_attributes() {
    let agent = AuthAgent::new("/nonexistent");
    for (server, user) in [("a.example\nhost=b.example", None), ("a.example", Some("u\npath=x"))] {
        let refused = agent.credential(server, user).await;
        assert!(matches!(refused, Err(FabricError::InvalidState(_))), "{refused:?}");
    }
}
