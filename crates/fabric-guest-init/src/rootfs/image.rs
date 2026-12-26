//! The disk of a snapshot, read from the host.

use std::error::Error;
use std::io::{self, ErrorKind, Read, Write};

use ext4_view::Ext4Read;
use fabric_schema::guest_rpc::{
    GuestFleetReq, GuestFleetResp, HOST_FLEET_VSOCK_PORT, ROOTFS_IMAGE_READ_BYTES,
};

use crate::agent::{read_frame, write_frame};

/// The bytes of an ext4 file system.
pub type Image = Box<dyn Ext4Read + Send>;

/// An image at the other end of a connection that `GuestFleetReq::RootfsImage` opened.
#[derive(Debug)]
pub struct RemoteImage<S> {
    host: S,
    /// Number of the piece in `piece`, in units of the longest read.
    number: u64,
    /// The piece of the image that was read last. The parser asks for one block at a time, and mostly for the one after the last.
    piece: Vec<u8>,
}

impl RemoteImage<vsock::VsockStream> {
    /// The disk of the snapshot with `epoch`, from the host of this microVM.
    pub(super) fn of_host(epoch: u64) -> io::Result<Self> {
        let host = vsock::VsockStream::connect_with_cid_port(
            vsock::VMADDR_CID_HOST,
            HOST_FLEET_VSOCK_PORT,
        )?;
        Self::request(host, epoch)
    }
}

impl<S: Read + Write> RemoteImage<S> {
    /// Ask the host at the other end of `host` for the disk of the snapshot with `epoch`.
    pub fn request(mut host: S, epoch: u64) -> io::Result<Self> {
        write_frame(&mut host, &GuestFleetReq::RootfsImage { epoch })?;
        match read_frame(&mut host)? {
            GuestFleetResp::StreamReady => Ok(Self { host, number: 0, piece: Vec::new() }),
            GuestFleetResp::Error { message } => Err(io::Error::other(message)),
            other => Err(io::Error::new(ErrorKind::InvalidData, format!("{other:?}"))),
        }
    }

    fn fetch(&mut self, number: u64) -> io::Result<()> {
        // What the connection still holds after an error is not known to be the start of an answer, so nothing of this piece counts until all of it is there.
        self.piece.clear();
        let offset = number * u64::from(ROOTFS_IMAGE_READ_BYTES);
        let mut request = offset.to_le_bytes().to_vec();
        request.extend(ROOTFS_IMAGE_READ_BYTES.to_le_bytes());
        self.host.write_all(&request)?;
        self.host.flush()?;
        let mut length = [0; 4];
        self.host.read_exact(&mut length)?;
        let length = u32::from_le_bytes(length);
        if length > ROOTFS_IMAGE_READ_BYTES {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut piece = vec![0; length as usize];
        self.host.read_exact(&mut piece)?;
        (self.number, self.piece) = (number, piece);
        Ok(())
    }
}

impl<S: Read + Write> Ext4Read for RemoteImage<S> {
    fn read(
        &mut self,
        mut offset: u64,
        mut wanted: &mut [u8],
    ) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
        while !wanted.is_empty() {
            let size = u64::from(ROOTFS_IMAGE_READ_BYTES);
            let (number, start) = (offset / size, (offset % size) as usize);
            if self.number != number || self.piece.is_empty() {
                self.fetch(number)?;
            }
            let rest = self.piece.get(start..).unwrap_or_default();
            if rest.is_empty() {
                return Err(io::Error::from(ErrorKind::UnexpectedEof).into());
            }
            let length = rest.len().min(wanted.len());
            let (now, later) = wanted.split_at_mut(length);
            now.copy_from_slice(&rest[..length]);
            (offset, wanted) = (offset + length as u64, later);
        }
        Ok(())
    }
}
