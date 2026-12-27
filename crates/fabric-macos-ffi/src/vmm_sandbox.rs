//! The sandbox of the process that runs one microVM.
//!
//! It reaches a path only by a token that the process which started it made for that path. The functions are those of `libsystem_sandbox`, which the App Sandbox is made of.

use std::ffi::{CStr, CString, c_char, c_int};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

const READ: &CStr = c"com.apple.app-sandbox.read";
const READ_WRITE: &CStr = c"com.apple.app-sandbox.read-write";

/// What the process may do. The rule for `AppleHVClient` is the one that the App Sandbox has for `Hypervisor.framework`.
const PROFILE: &CStr = c"
(version 1)
(deny default)
(allow sysctl-read)
(allow process-info* (target self))
(allow signal (target self))
(allow iokit-open-user-client (iokit-user-client-class \"AppleHVClient\"))
(allow network-outbound (remote ip))
(allow network-inbound (local ip))
(allow network-bind (local ip))
(allow file-read* (extension \"com.apple.app-sandbox.read\"))
(allow file-read* file-write* (extension \"com.apple.app-sandbox.read-write\"))
";

unsafe extern "C" {
    /// With `flags` 0, `profile` is the text of a profile.
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
    fn sandbox_extension_issue_file(class: *const c_char, path: *const c_char, flags: u32) -> *mut c_char;
    fn sandbox_extension_consume(token: *const c_char) -> i64;
    fn sandbox_extension_release(handle: i64) -> c_int;
}

/// Put this process in the sandbox. It keeps the descriptors that it has open.
///
/// # Errors
///
/// What the system says, for instance because the process is in another sandbox.
pub fn enter() -> io::Result<()> {
    let mut error = ptr::null_mut();
    // SAFETY: the profile is a C string, and `error` is a place for a pointer.
    if unsafe { sandbox_init(PROFILE.as_ptr(), 0, &mut error) } == 0 {
        return Ok(());
    }
    if error.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a call that fails leaves a C string there, which the caller frees once.
    let said = unsafe {
        let said = CStr::from_ptr(error).to_string_lossy().into_owned();
        sandbox_free_error(error);
        said
    };
    Err(io::Error::other(said))
}

/// A token by which a process in the sandbox reaches the file at `path`, or everything below it. With `read_only` it can change nothing there.
///
/// # Errors
///
/// If nothing is at `path`.
pub fn access_token(path: &Path, read_only: bool) -> io::Result<String> {
    // The sandbox compares paths without links.
    let path = CString::new(path.canonicalize()?.as_os_str().as_bytes())?;
    let class = if read_only { READ_WRITE } else { READ_WRITE };
    // SAFETY: both are C strings that outlive the call.
    let token = unsafe { sandbox_extension_issue_file(class.as_ptr(), path.as_ptr(), 0) };
    if token.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call returned a C string of `malloc`, which is freed once.
    let copied = unsafe {
        let copied = CStr::from_ptr(token).to_str().map(str::to_owned);
        libc::free(token.cast());
        copied
    };
    copied.map_err(io::Error::other)
}

/// The access that a token gives, for as long as this is there.
#[derive(Debug)]
pub struct FileAccess {
    handle: i64,
}

impl FileAccess {
    /// Take the access that `token` of [`access_token`] gives.
    ///
    /// # Errors
    ///
    /// If it is no token of this system.
    pub fn take(token: &str) -> io::Result<Self> {
        let token = CString::new(token)?;
        // SAFETY: the token is a C string that outlives the call.
        let handle = unsafe { sandbox_extension_consume(token.as_ptr()) };
        if handle < 0 { Err(io::Error::last_os_error()) } else { Ok(Self { handle }) }
    }
}

impl Drop for FileAccess {
    fn drop(&mut self) {
        // SAFETY: the handle is the one that this process got, and is released once.
        unsafe {
            sandbox_extension_release(self.handle);
        }
    }
}
