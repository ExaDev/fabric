//! Pure-Rust native macOS `CoreServices` `FSEvents` directory watcher with safe
//! serial dispatch queue lifecycle management.

use std::path::Path;

/// Watches a host directory for file-level modifications using native macOS `FSEvents`.
#[derive(Debug)]
pub struct MacOsFsEventsWatcher {
    #[cfg(target_os = "macos")]
    inner: darwin::DarwinFsEventsStream,
    #[cfg(not(target_os = "macos"))]
    _phantom: (),
}

impl MacOsFsEventsWatcher {
    /// Start watching `root` recursively (or zero-cost stub on non-macOS targets).
    pub fn start(root: &Path) -> Result<Self, String> {
        #[cfg(target_os = "macos")]
        {
            let inner = darwin::DarwinFsEventsStream::start(root)?;
            Ok(Self { inner })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = root;
            Ok(Self { _phantom: () })
        }
    }

    /// Synchronously flush queued `fseventsd` notifications and drain relative mutated paths.
    #[must_use]
    pub fn flush_and_drain(&self) -> Vec<String> {
        #[cfg(target_os = "macos")]
        {
            self.inner.flush_and_drain()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Vec::new()
        }
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use core::ffi::{CStr, c_char, c_void};
    use std::ffi::CString;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::{Arc, Mutex};

    use objc2_foundation::{NSArray, NSString};

    const K_FSEVENT_STREAM_CREATE_FLAG_NO_DEFER: u32 = 0x0000_0002;
    const K_FSEVENT_STREAM_CREATE_FLAG_FILE_EVENTS: u32 = 0x0000_0010;
    const K_FSEVENT_STREAM_EVENT_ID_SINCE_NOW: u64 = 0xFFFF_FFFF_FFFF_FFFF;

    #[repr(C)]
    struct FSEventStreamContext {
        version: isize,
        info: *mut c_void,
        retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<unsafe extern "C" fn(*const c_void)>,
        copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    }

    #[derive(Debug)]
    struct CallbackShared {
        watch_root: PathBuf,
        events: Mutex<Vec<String>>,
    }

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn FSEventStreamCreate(
            allocator: *const c_void,
            callback: unsafe extern "C" fn(
                stream_ref: *const c_void,
                client_info: *mut c_void,
                num_events: usize,
                event_paths: *mut c_void,
                event_flags: *const u32,
                event_ids: *const u64,
            ),
            context: *mut FSEventStreamContext,
            paths_to_watch: *const c_void,
            since_when: u64,
            latency: f64,
            flags: u32,
        ) -> *mut c_void;
        fn FSEventStreamSetDispatchQueue(stream_ref: *mut c_void, queue: *mut c_void);
        fn FSEventStreamStart(stream_ref: *mut c_void) -> bool;
        fn FSEventStreamFlushSync(stream_ref: *mut c_void);
        fn FSEventStreamStop(stream_ref: *mut c_void);
        fn FSEventStreamInvalidate(stream_ref: *mut c_void);
        fn FSEventStreamRelease(stream_ref: *mut c_void);
    }

    #[link(name = "System")]
    unsafe extern "C" {
        fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
        fn dispatch_release(object: *mut c_void);
    }

    unsafe extern "C" fn fs_events_callback(
        _stream_ref: *const c_void,
        client_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        _event_flags: *const u32,
        _event_ids: *const u64,
    ) {
        if client_info.is_null() || event_paths.is_null() || num_events == 0 {
            return;
        }
        // SAFETY: `client_info` is created via `Arc::into_raw` on `CallbackShared` and outlives
        // all callbacks because `Drop` stops + invalidates + releases the stream before reclaiming it.
        let shared = unsafe { &*(client_info as *const CallbackShared) };
        let paths_ptr = event_paths.cast::<*const c_char>();
        // SAFETY: Without `kFSEventStreamCreateFlagUseCFTypes`, CoreServices provides `num_events` C strings.
        let ptr_slice = unsafe { std::slice::from_raw_parts(paths_ptr, num_events) };

        let mut collected = Vec::with_capacity(num_events);
        for &c_ptr in ptr_slice {
            if c_ptr.is_null() {
                continue;
            }
            // SAFETY: Valid NUL-terminated path C string for the duration of this callback.
            let cstr = unsafe { CStr::from_ptr(c_ptr) };
            let raw_str = cstr.to_string_lossy();
            let path = Path::new(raw_str.as_ref());
            let rel = match path.strip_prefix(&shared.watch_root) {
                Ok(r) => r.to_string_lossy().to_string(),
                Err(_) => raw_str.to_string(),
            };
            if !rel.is_empty() {
                collected.push(rel);
            }
        }
        if !collected.is_empty() {
            if let Ok(mut guard) = shared.events.lock() {
                for p in collected {
                    if !guard.contains(&p) {
                        guard.push(p);
                    }
                }
            }
        }
    }

    #[derive(Debug)]
    pub(super) struct DarwinFsEventsStream {
        stream: *mut c_void,
        queue: *mut c_void,
        shared_ptr: *const CallbackShared,
        shared: Arc<CallbackShared>,
    }

    // SAFETY: `stream` callbacks execute serialized on `queue` (`FSEventStreamSetDispatchQueue`),
    // shared state uses a `Mutex`, and teardown order guarantees stream halt before pointer drop.
    unsafe impl Send for DarwinFsEventsStream {}
    // SAFETY: Same synchronization guarantee across threads via `FSEventStreamFlushSync` and `Mutex`.
    unsafe impl Sync for DarwinFsEventsStream {}

    impl DarwinFsEventsStream {
        pub(super) fn start(root: &Path) -> Result<Self, String> {
            let watch_root = std::fs::canonicalize(root)
                .map_err(|e| format!("canonicalize '{}': {e}", root.display()))?;
            let root_ns = NSString::from_str(&watch_root.to_string_lossy());
            let slice = [&*root_ns];
            let paths = NSArray::from_slice(&slice);

            let shared = Arc::new(CallbackShared {
                watch_root,
                events: Mutex::new(Vec::new()),
            });
            let shared_ptr = Arc::into_raw(Arc::clone(&shared));

            let mut ctx = FSEventStreamContext {
                version: 0,
                info: shared_ptr.cast::<c_void>().cast_mut(),
                retain: None,
                release: None,
                copy_description: None,
            };

            let flags = K_FSEVENT_STREAM_CREATE_FLAG_NO_DEFER
                | K_FSEVENT_STREAM_CREATE_FLAG_FILE_EVENTS;
            // SAFETY: Valid `FSEventStreamContext`, toll-free bridged `CFArrayRef` from `NSArray`, and callback.
            let stream = unsafe {
                FSEventStreamCreate(
                    ptr::null(),
                    fs_events_callback,
                    &mut ctx,
                    objc2::rc::Retained::as_ptr(&paths).cast::<c_void>(),
                    K_FSEVENT_STREAM_EVENT_ID_SINCE_NOW,
                    0.05,
                    flags,
                )
            };
            if stream.is_null() {
                // SAFETY: Reclaim leaked `Arc` reference on creation failure.
                unsafe { drop(Arc::from_raw(shared_ptr)) };
                return Err("FSEventStreamCreate returned null".into());
            }

            let label = CString::new("dev.exadev.fabric.fsevents").unwrap_or_default();
            // SAFETY: Creates serial dispatch queue (`attr = NULL`).
            let queue = unsafe { dispatch_queue_create(label.as_ptr(), ptr::null()) };
            if queue.is_null() {
                // SAFETY: Release `stream` and reclaim `shared_ptr`.
                unsafe {
                    FSEventStreamRelease(stream);
                    drop(Arc::from_raw(shared_ptr));
                }
                return Err("dispatch_queue_create returned null".into());
            }

            // SAFETY: Attach serial queue then start stream.
            unsafe {
                FSEventStreamSetDispatchQueue(stream, queue);
            }
            // SAFETY: Stream has valid queue attached.
            let started = unsafe { FSEventStreamStart(stream) };
            if !started {
                // SAFETY: Clean shutdown of stream + queue + reclaimed Arc reference.
                unsafe {
                    FSEventStreamInvalidate(stream);
                    FSEventStreamRelease(stream);
                    dispatch_release(queue);
                    drop(Arc::from_raw(shared_ptr));
                }
                return Err("FSEventStreamStart returned false".into());
            }

            Ok(Self {
                stream,
                queue,
                shared_ptr,
                shared,
            })
        }

        pub(super) fn flush_and_drain(&self) -> Vec<String> {
            // SAFETY: `self.stream` is live and started until `Drop`.
            unsafe { FSEventStreamFlushSync(self.stream) };
            self.shared
                .events
                .lock()
                .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g))
        }
    }

    impl Drop for DarwinFsEventsStream {
        fn drop(&mut self) {
            // SAFETY: Stop, invalidate, and release stream synchronously before releasing queue
            // and reclaiming the raw `Arc` context pointer.
            unsafe {
                FSEventStreamStop(self.stream);
                FSEventStreamInvalidate(self.stream);
                FSEventStreamRelease(self.stream);
                dispatch_release(self.queue);
                drop(Arc::from_raw(self.shared_ptr));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsevents_watcher_observes_file_write_on_macos() {
        let dir = tempfile::tempdir().unwrap();
        let watcher = MacOsFsEventsWatcher::start(dir.path()).unwrap();
        let file_path = dir.path().join("mutated.txt");
        std::fs::write(&file_path, b"hello-fsevents").unwrap();

        #[cfg(target_os = "macos")]
        {
            let mut seen = Vec::new();
            for _ in 0..20 {
                seen.extend(watcher.flush_and_drain());
                if seen.iter().any(|p| p.contains("mutated.txt")) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert!(
                seen.iter().any(|p| p.contains("mutated.txt")),
                "expected FSEvents to report mutated.txt, got {seen:?}"
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(watcher.flush_and_drain().is_empty());
        }
    }
}
