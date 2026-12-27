//! Which pages of a guest have been written, on a platform whose kernel does not tell.

use std::fs::File;
use std::io;

use crate::departing_vm::Page;

/// There is none.
pub enum WrittenPages {}

impl WrittenPages {
    /// # Errors
    ///
    /// Always.
    pub fn new(_: u32, _: Vec<(u64, File)>) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "only Linux tells which pages of a guest were written"))
    }

    pub fn is_of(&self, _: &[(u64, File)]) -> io::Result<bool> {
        match *self {}
    }

    pub fn find_processes(&mut self) -> io::Result<()> {
        match *self {}
    }

    pub fn forget_receiver(&mut self) {
        match *self {}
    }

    pub fn take(&mut self) -> io::Result<Vec<Page>> {
        match *self {}
    }
}
