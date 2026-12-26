//! Waiting for a descriptor in a `tokio` task.

use std::io;
use std::os::fd::OwnedFd;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// Lets tasks wait until there is something to read from `fd`, which has to be non-blocking.
///
/// # Errors
///
/// The kernel cannot tell when `fd` is ready, as for a regular file.
///
/// # Panics
///
/// If it is called outside a `tokio` runtime that has I/O enabled.
pub fn when_readable(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: An `OwnedFd` is an open descriptor, always returns the same one, and closes it only when it is dropped. The `AsyncFd` owns it, and gives it back only when it ends the registration.
    let registered = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) };
    registered.map_err(io::Error::from)
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::task::Poll;

    use super::when_readable;

    #[tokio::test]
    async fn a_descriptor_is_ready_once_there_is_something_to_read() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let reader = when_readable(reader.into()).unwrap();

        let mut ready = std::pin::pin!(reader.readable());
        let early = std::future::poll_fn(|cx| Poll::Ready(ready.as_mut().poll(cx).is_ready()));
        assert!(!early.await, "nothing was written yet");

        writer.write_all(b"x").unwrap();
        drop(ready.await.unwrap());
    }

    #[tokio::test]
    async fn a_regular_file_is_refused() {
        let file = std::fs::File::open("/proc/self/exe").unwrap();
        assert!(when_readable(file.into()).is_err());
    }
}
