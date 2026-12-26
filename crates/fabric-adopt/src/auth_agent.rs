//! Local agents that keep credentials for the user of this host.
//!
//! An agent listens on a Unix socket and speaks as `git credential-cache--daemon` does: one request for a connection, in the attributes of `git credential` (gitcredentials(7)), and the answer in the same form until the agent closes the connection.

use std::path::PathBuf;
use std::time::Duration;

use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

/// How long an agent may take, which includes asking its user.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// The longest answer that is read.
const MAX_ANSWER_BYTES: u64 = 64 * 1024;

/// An agent of this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthAgent {
    socket: PathBuf,
}

/// The attribute `name` as a line of a request. A value with a line end would add attributes of its own.
fn attribute(name: &str, value: &str) -> FabricResult<String> {
    if value.contains(['\n', '\r', '\0']) {
        return Err(FabricError::InvalidState(format!("the {name} for an agent has a line end")));
    }
    Ok(format!("{name}={value}\n"))
}

/// The value of `name` in an answer.
fn value_of<'a>(answer: &'a [u8], name: &str) -> Option<&'a [u8]> {
    answer
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(name.as_bytes())?.strip_prefix(b"="))
}

impl AuthAgent {
    /// The agent that listens on `socket`.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self { socket: socket.into() }
    }

    /// Ask for the password or token for the HTTPS server `server`, with its port if that is not 443, and of `user` if one is given. It is kept nowhere.
    ///
    /// Fails with `Denied` when the agent has none.
    pub async fn credential(&self, server: &str, user: Option<&str>) -> FabricResult<Zeroizing<Vec<u8>>> {
        let mut request = format!("action=get\ntimeout=0\nprotocol=https\n{}", attribute("host", server)?);
        if let Some(user) = user {
            request.push_str(&attribute("username", user)?);
        }
        let answer = tokio::time::timeout(ANSWER_TIMEOUT, self.ask(&request))
            .await
            .map_err(|_| self.failed("no answer in time"))?
            .map_err(|e| self.failed(e))?;
        let of_other = user.is_some_and(|user| {
            value_of(&answer, "username").is_some_and(|answered| answered != user.as_bytes())
        });
        value_of(&answer, "password")
            .filter(|_| !of_other)
            .map(|password| Zeroizing::new(password.to_vec()))
            .ok_or_else(|| FabricError::Denied(format!("the agent has no credential for {server}")))
    }

    async fn ask(&self, request: &str) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let mut stream = UnixStream::connect(&self.socket).await?;
        stream.write_all(request.as_bytes()).await?;
        stream.shutdown().await?;
        // Large enough from the start, so that no copy of the credential is left behind when it grows.
        let mut answer = Zeroizing::new(Vec::with_capacity(MAX_ANSWER_BYTES as usize + 1));
        stream.take(MAX_ANSWER_BYTES).read_to_end(&mut answer).await?;
        Ok(answer)
    }

    fn failed(&self, why: impl std::fmt::Display) -> FabricError {
        FabricError::Transport(format!("agent at {}: {why}", self.socket.display()))
    }
}
