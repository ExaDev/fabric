//! The files of a `cas-direct` artifact, which `fabricd` opens and a plugin reads through the same descriptors.
//!
//! The descriptors follow the frame of the claim in messages of one byte, each of which carries as many descriptors as the kernel takes. Nothing else reads those bytes, because the kernel closes the descriptors of a message that is read without `recvmsg`.

use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use async_trait::async_trait;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::ArtifactRoot;
use fabric_traits::{FabricError, FabricResult};
use rustix::fs::OFlags;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use tokio::io::Interest;
use tokio::net::UnixStream;

use crate::plugin_supervisor::WireCasFile;

/// Descriptors in one message. Linux takes 253 (`SCM_MAX_FD`), and every other Unix at least as many.
const FILES_PER_MESSAGE: usize = 253;

/// One content-addressed file of an artifact.
#[derive(Debug)]
pub struct CasFile {
    /// BLAKE3 digest of the content.
    pub digest: Digest32,
    pub size_bytes: u64,
    /// Open for reading only.
    pub file: File,
}

impl CasFile {
    pub(crate) fn wire(&self) -> WireCasFile {
        WireCasFile {
            digest: self.digest,
            size_bytes: self.size_bytes,
        }
    }
}

/// Opens the content of artifacts that this host stores.
#[async_trait]
pub trait CasFiles: Send + Sync {
    /// The files of `artifact` in the order of its content.
    ///
    /// # Errors
    ///
    /// `NotFound` when this host lacks a part of the artifact.
    async fn open(&self, artifact: &ArtifactRoot) -> FabricResult<Vec<CasFile>>;
}

/// Sends the descriptors of `files`, after the frame that names the files.
///
/// # Errors
///
/// `Denied` when a file is open for writing, since the plugin could then change what every other reader of the store gets.
pub(crate) async fn send_files(stream: &UnixStream, files: &[CasFile]) -> FabricResult<()> {
    for file in files {
        let flags = rustix::fs::fcntl_getfl(&file.file).map_err(failed("read the file mode"))?;
        if flags & OFlags::ACCMODE != OFlags::RDONLY {
            return Err(FabricError::Denied(
                "a file for a plugin is open for writing".into(),
            ));
        }
    }
    for batch in files.chunks(FILES_PER_MESSAGE) {
        let fds: Vec<BorrowedFd<'_>> = batch.iter().map(|file| file.file.as_fd()).collect();
        stream
            .async_io(Interest::WRITABLE, || send_batch(stream, &fds))
            .await
            .map_err(failed("send files to the plugin"))?;
    }
    Ok(())
}

fn send_batch(stream: &UnixStream, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(FILES_PER_MESSAGE))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::other("too many descriptors for one message"));
    }
    // A stream carries descriptors only beside data. One byte is sent whole or not at all.
    sendmsg(
        stream,
        &[IoSlice::new(&[0])],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

/// Receives the descriptors of the files that a frame named.
///
/// # Errors
///
/// `InvalidState` when the descriptors do not match `named` in number or size, and `Transport` when the sender hangs up or the kernel could not install a descriptor.
pub(crate) async fn receive_files(
    stream: &UnixStream,
    named: &[WireCasFile],
) -> FabricResult<Vec<CasFile>> {
    let mut files = Vec::new();
    for batch in named.chunks(FILES_PER_MESSAGE) {
        let fds = stream
            .async_io(Interest::READABLE, || receive_batch(stream))
            .await
            .map_err(failed("receive the files of a claim"))?;
        if fds.len() != batch.len() {
            return Err(FabricError::InvalidState(format!(
                "a claim names {} files and has {}",
                batch.len(),
                fds.len()
            )));
        }
        for (named, fd) in batch.iter().zip(fds) {
            let file = File::from(fd);
            let size = file.metadata().map_err(failed("read a file size"))?.len();
            if size != named.size_bytes {
                return Err(FabricError::InvalidState(format!(
                    "a file of a claim has {size} bytes, not {}",
                    named.size_bytes
                )));
            }
            files.push(CasFile {
                digest: named.digest,
                size_bytes: size,
                file,
            });
        }
    }
    Ok(files)
}

fn receive_batch(stream: &UnixStream) -> io::Result<Vec<OwnedFd>> {
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = RecvFlags::empty();
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(FILES_PER_MESSAGE))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let message = recvmsg(
        stream,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        flags,
    )?;
    let mut fds = Vec::new();
    for item in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = item {
            fds.extend(received);
        }
    }
    if message.bytes == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if message.flags.contains(ReturnFlags::CTRUNC) {
        return Err(io::Error::other(
            "the kernel dropped descriptors, as it does at the limit of open files",
        ));
    }
    // Only Linux can set the flag while it installs the descriptor.
    #[cfg(not(target_os = "linux"))]
    for fd in &fds {
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
    }
    Ok(fds)
}

fn failed<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> FabricError {
    move |error| FabricError::Transport(format!("{what}: {error}"))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::path::Path;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn stored(dir: &Path, content: &[u8]) -> CasFile {
        let digest = blake3::hash(content);
        let path = dir.join(digest.to_hex().as_str());
        std::fs::write(&path, content).unwrap();
        CasFile {
            digest: Digest32(*digest.as_bytes()),
            size_bytes: content.len() as u64,
            file: File::open(path).unwrap(),
        }
    }

    fn named(files: &[CasFile]) -> Vec<WireCasFile> {
        files.iter().map(CasFile::wire).collect()
    }

    fn content(mut file: File) -> Vec<u8> {
        let mut content = Vec::new();
        file.read_to_end(&mut content).unwrap();
        content
    }

    #[tokio::test]
    async fn more_files_than_one_message_takes_arrive_in_order_between_other_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let files: Vec<_> = (0..=FILES_PER_MESSAGE)
            .map(|index| stored(tmp.path(), format!("chunk {index}").as_bytes()))
            .collect();
        let (mut host, mut plugin) = UnixStream::pair().unwrap();
        host.write_all(b"before").await.unwrap();
        send_files(&host, &files).await.unwrap();
        host.write_all(b"after").await.unwrap();
        let named = named(&files);
        // The plugin holds the content although the store has let go of it.
        drop((files, tmp));

        let mut bytes = [0; 6];
        plugin.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"before");
        let received = receive_files(&plugin, &named).await.unwrap();
        for (index, file) in received.into_iter().enumerate() {
            assert_eq!(file.digest, named[index].digest);
            assert!(
                rustix::io::fcntl_getfd(&file.file)
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
            assert!((&file.file).write(b"x").is_err());
            assert_eq!(content(file.file), format!("chunk {index}").as_bytes());
        }
        let mut bytes = [0; 5];
        plugin.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"after");
    }

    #[tokio::test]
    async fn a_file_that_is_open_for_writing_is_not_sent() {
        let tmp = tempfile::tempdir().unwrap();
        let read = stored(tmp.path(), b"chunk");
        let path = tmp.path().join(blake3::hash(b"chunk").to_hex().as_str());
        let mut write = stored(tmp.path(), b"chunk");
        write.file = File::options().read(true).write(true).open(path).unwrap();
        let (host, plugin) = UnixStream::pair().unwrap();
        let sent = send_files(&host, &[read, write]).await;
        assert!(matches!(sent, Err(FabricError::Denied(_))), "{sent:?}");
        // Not even the file before it went.
        assert!(plugin.try_read(&mut [0]).is_err());
    }

    #[tokio::test]
    async fn a_claim_whose_files_differ_from_those_it_names_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let files = [stored(tmp.path(), b"one"), stored(tmp.path(), b"three")];
        let one = named(&files[..1]);
        let mut swapped = named(&files);
        swapped.reverse();
        for named in [one, swapped] {
            let (host, plugin) = UnixStream::pair().unwrap();
            send_files(&host, &files).await.unwrap();
            let received = receive_files(&plugin, &named).await;
            assert!(
                matches!(received, Err(FabricError::InvalidState(_))),
                "{received:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_host_that_hangs_up_before_the_files_ends_the_claim() {
        let tmp = tempfile::tempdir().unwrap();
        let named = named(&[stored(tmp.path(), b"one")]);
        let (host, plugin) = UnixStream::pair().unwrap();
        drop(host);
        let received = receive_files(&plugin, &named).await;
        assert!(
            matches!(received, Err(FabricError::Transport(_))),
            "{received:?}"
        );
    }
}
