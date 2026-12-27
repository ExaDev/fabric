//! Hears from `IOKit` when a Mac is about to sleep and when it has woken, and holds the sleep back until this process is ready.

/// What a process does around the sleep of its host.
pub trait HostSleepHandler: Send + 'static {
    /// The host sleeps once this returns. `IOKit` waits for it for 30 seconds at most, and then the host sleeps all the same.
    fn before_sleep(&self);

    /// The host runs again. The next sleep waits until this returns.
    fn after_wake(&self);
}

/// `iokit_common_msg` numbers of `IOKit/IOMessage.h`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod message {
    /// Asks whether the host may sleep because nobody uses it.
    pub(super) const CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
    pub(super) const SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
    pub(super) const SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;
}

/// Act on a message of the power management. `allow` lets the host go on with what the message announces, and both messages that wait for it get it exactly once.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn act_on(message: u32, handler: &dyn HostSleepHandler, allow: impl FnOnce()) {
    match message {
        message::CAN_SYSTEM_SLEEP => allow(),
        message::SYSTEM_WILL_SLEEP => {
            handler.before_sleep();
            allow();
        }
        message::SYSTEM_HAS_POWERED_ON => handler.after_wake(),
        _ => {}
    }
}

#[cfg(target_os = "macos")]
pub use darwin::HostSleepWatch;

#[cfg(target_os = "macos")]
mod darwin {
    use core::ffi::{c_long, c_void};
    use std::ptr;
    use std::sync::mpsc;
    use std::thread::JoinHandle;

    use super::{HostSleepHandler, act_on};

    type IoConnect = u32;
    type IoObject = u32;
    type IoNotificationPort = *mut c_void;
    type CfRunLoop = *mut c_void;
    type Callback = unsafe extern "C" fn(refcon: *mut c_void, service: u32, message: u32, argument: *mut c_void);

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IORegisterForSystemPower(refcon: *mut c_void, port: *mut IoNotificationPort, callback: Callback, notifier: *mut IoObject) -> IoConnect;
        fn IODeregisterForSystemPower(notifier: *mut IoObject) -> i32;
        fn IOAllowPowerChange(kernel_port: IoConnect, notification: c_long) -> i32;
        fn IONotificationPortGetRunLoopSource(port: IoNotificationPort) -> *mut c_void;
        fn IONotificationPortDestroy(port: IoNotificationPort);
        fn IOServiceClose(connect: IoConnect) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopDefaultMode: *const c_void;
        fn CFRunLoopGetCurrent() -> CfRunLoop;
        fn CFRunLoopAddSource(run_loop: CfRunLoop, source: *mut c_void, mode: *const c_void);
        fn CFRunLoopRun();
        fn CFRunLoopStop(run_loop: CfRunLoop);
        fn CFRunLoopWakeUp(run_loop: CfRunLoop);
        fn CFRunLoopIsWaiting(run_loop: CfRunLoop) -> u8;
        fn CFRetain(object: *const c_void) -> *const c_void;
        fn CFRelease(object: *const c_void);
    }

    struct Registration {
        handler: Box<dyn HostSleepHandler>,
        kernel_port: IoConnect,
    }

    unsafe extern "C" fn on_message(refcon: *mut c_void, _service: u32, message: u32, argument: *mut c_void) {
        // SAFETY: `refcon` is the registration of the thread that runs this, which outlives its run loop and which nothing changes while that runs.
        let registration = unsafe { &*refcon.cast::<Registration>() };
        act_on(message, registration.handler.as_ref(), || {
            // SAFETY: `argument` is the notification that this message is about, and `kernel_port` the connection that it came from.
            let answer = unsafe { IOAllowPowerChange(registration.kernel_port, argument as c_long) };
            if answer != 0 {
                eprintln!("the power management did not take the answer to message {message:#x}: {answer:#x}");
            }
        });
    }

    /// A retained reference to the run loop of the thread of a watch.
    struct RunLoop(CfRunLoop);

    // SAFETY: Core Foundation allows the functions that this is given to, `CFRunLoopStop`, `CFRunLoopWakeUp`, `CFRunLoopIsWaiting` and `CFRelease`, on any thread.
    unsafe impl Send for RunLoop {}

    /// Calls a handler for every sleep of this host until it is dropped, which waits for a call that runs.
    pub struct HostSleepWatch {
        run_loop: RunLoop,
        thread: Option<JoinHandle<()>>,
    }

    impl HostSleepWatch {
        /// # Errors
        ///
        /// The thread did not start, or the power management of the host refused the registration.
        pub fn start(handler: impl HostSleepHandler) -> Result<Self, String> {
            let (started, start) = mpsc::sync_channel(1);
            let handler: Box<dyn HostSleepHandler> = Box::new(handler);
            let thread = std::thread::Builder::new()
                .name("host-sleep".into())
                .spawn(move || watch(handler, &started))
                .map_err(|e| format!("start the thread that hears of the sleep of the host: {e}"))?;
            let run_loop = start.recv().map_err(|_| "the thread that hears of the sleep of the host ended".to_string())??;
            Ok(Self { run_loop, thread: Some(thread) })
        }
    }

    impl Drop for HostSleepWatch {
        fn drop(&mut self) {
            let Some(thread) = self.thread.take() else { return };
            while !thread.is_finished() {
                // SAFETY: The run loop is retained. A stop before the loop runs has no effect, so this waits until it does.
                unsafe {
                    if CFRunLoopIsWaiting(self.run_loop.0) != 0 {
                        CFRunLoopStop(self.run_loop.0);
                        CFRunLoopWakeUp(self.run_loop.0);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            if thread.join().is_err() {
                eprintln!("the thread that hears of the sleep of the host panicked");
            }
            // SAFETY: `watch` retained it for this.
            unsafe { CFRelease(self.run_loop.0) };
        }
    }

    fn watch(handler: Box<dyn HostSleepHandler>, started: &mpsc::SyncSender<Result<RunLoop, String>>) {
        let registration = Box::into_raw(Box::new(Registration { handler, kernel_port: 0 }));
        let mut port: IoNotificationPort = ptr::null_mut();
        let mut notifier: IoObject = 0;
        // SAFETY: All pointers are valid. The callback runs only in the run loop of this thread, below.
        let kernel_port = unsafe { IORegisterForSystemPower(registration.cast(), &mut port, on_message, &mut notifier) };
        if kernel_port == 0 {
            // SAFETY: It came from `Box::into_raw`, and nothing was registered with it.
            drop(unsafe { Box::from_raw(registration) });
            let _ = started.send(Err("the power management of the host refused to tell of its sleep".into()));
            return;
        }
        // SAFETY: No callback runs before the run loop does, so nothing else reads the registration. The port is the one that was just made.
        let run_loop = unsafe {
            (*registration).kernel_port = kernel_port;
            let run_loop = CFRunLoopGetCurrent();
            CFRunLoopAddSource(run_loop, IONotificationPortGetRunLoopSource(port), kCFRunLoopDefaultMode);
            CFRetain(run_loop);
            RunLoop(run_loop)
        };
        if started.send(Ok(run_loop)).is_ok() {
            // SAFETY: This thread has a source in its run loop.
            unsafe { CFRunLoopRun() };
        }
        // SAFETY: The run loop has ended, so no callback uses the registration, and each of these is released once.
        unsafe {
            IODeregisterForSystemPower(&mut notifier);
            IOServiceClose(kernel_port);
            IONotificationPortDestroy(port);
            drop(Box::from_raw(registration));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Heard(Arc<Mutex<Vec<&'static str>>>);

    impl Heard {
        fn note(&self, what: &'static str) {
            self.0.lock().unwrap().push(what);
        }

        fn after(&self, number: u32) -> Vec<&'static str> {
            act_on(number, self, || self.note("allowed"));
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    impl HostSleepHandler for Heard {
        fn before_sleep(&self) {
            self.note("before sleep");
        }

        fn after_wake(&self) {
            self.note("after wake");
        }
    }

    #[test]
    fn the_host_sleeps_only_once_the_handler_is_done() {
        let heard = Heard::default();
        assert_eq!(heard.after(message::SYSTEM_WILL_SLEEP), ["before sleep", "allowed"]);
        assert_eq!(heard.after(message::SYSTEM_HAS_POWERED_ON), ["after wake"]);
        assert_eq!(heard.after(message::CAN_SYSTEM_SLEEP), ["allowed"], "it may, and has not decided yet");
        // `kIOMessageSystemWillPowerOn`, which comes before the devices are there.
        assert!(heard.after(0xe000_0320).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_takes_the_registration() {
        for _ in 0..2 {
            drop(HostSleepWatch::start(Heard::default()).unwrap());
        }
    }
}
