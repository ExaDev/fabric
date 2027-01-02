//! What Network.framework says about the way that this Mac reaches the internet.

/// Whether that way is over a link that is billed by its traffic, such as a phone. Waits for the system to say it, which it does at once.
///
/// # Errors
///
/// If there is no way at present, or this is no Mac.
pub fn is_expensive() -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        darwin::is_expensive()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("Network.framework is part of macOS".into())
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use core::ffi::{c_char, c_int, c_void};
    use std::ptr;
    use std::sync::mpsc;
    use std::time::Duration;

    use block2::{Block, RcBlock};

    /// `nw_path_status_satisfied`.
    const SATISFIED: c_int = 1;

    /// How long the system has for its first answer.
    const PATIENCE: Duration = Duration::from_secs(5);

    #[link(name = "Network", kind = "framework")]
    unsafe extern "C" {
        fn nw_path_monitor_create() -> *mut c_void;
        fn nw_path_monitor_set_queue(monitor: *mut c_void, queue: *mut c_void);
        fn nw_path_monitor_set_update_handler(
            monitor: *mut c_void,
            handler: &Block<dyn Fn(*mut c_void)>,
        );
        fn nw_path_monitor_start(monitor: *mut c_void);
        fn nw_path_monitor_cancel(monitor: *mut c_void);
        fn nw_path_get_status(path: *mut c_void) -> c_int;
        fn nw_path_is_expensive(path: *mut c_void) -> bool;
        fn nw_release(object: *mut c_void);
    }

    #[link(name = "System")]
    unsafe extern "C" {
        fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
        fn dispatch_release(object: *mut c_void);
    }

    pub(super) fn is_expensive() -> Result<bool, String> {
        let (sender, answers) = mpsc::channel();
        let handler = RcBlock::new(move |path: *mut c_void| {
            // SAFETY: The system passes a path that lives for the duration of this call.
            let answer = unsafe {
                (nw_path_get_status(path) == SATISFIED).then(|| nw_path_is_expensive(path))
            };
            // Only the first answer is waited for.
            let _ = sender.send(answer);
        });
        // SAFETY: The label is a C string, and no attributes make the queue serial.
        let queue = unsafe { dispatch_queue_create(c"dev.exadev.fabric.path".as_ptr(), ptr::null()) };
        if queue.is_null() {
            return Err("dispatch_queue_create returned null".into());
        }
        // SAFETY: Takes no arguments.
        let monitor = unsafe { nw_path_monitor_create() };
        if monitor.is_null() {
            // SAFETY: `queue` is ours and nothing else has it.
            unsafe { dispatch_release(queue) };
            return Err("nw_path_monitor_create returned null".into());
        }
        // SAFETY: Both objects are live, and the monitor keeps a copy of the handler and a reference to the queue. The handler owns what it uses and `Sender` may be used from the thread of the queue.
        unsafe {
            nw_path_monitor_set_queue(monitor, queue);
            nw_path_monitor_set_update_handler(monitor, &handler);
            nw_path_monitor_start(monitor);
        }
        let answer = answers.recv_timeout(PATIENCE);
        // SAFETY: The references from the two `create` calls are given back once. What the monitor still runs holds its own.
        unsafe {
            nw_path_monitor_cancel(monitor);
            nw_release(monitor);
            dispatch_release(queue);
        }
        match answer {
            Ok(Some(is_expensive)) => Ok(is_expensive),
            Ok(None) => Err("this Mac has no way to the internet".into()),
            Err(_) => Err("Network.framework gave no answer".into()),
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    #[test]
    fn the_system_says_whether_the_way_to_the_internet_is_expensive() {
        super::is_expensive().unwrap();
    }
}
