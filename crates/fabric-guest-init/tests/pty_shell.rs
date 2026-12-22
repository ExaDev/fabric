#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Integration test verifying real zero-`unsafe` PTY allocation, initial winsize,
//! `ShellFrame::Resize` (`TIOCSWINSZ`), and `Ctrl-C` (`SIGINT`) delivery via `fabric-guest-init`.

#[cfg(unix)]
#[test]
fn guest_agent_pty_session_supports_resize_and_ctrl_c() {
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
    use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, ShellFrame};

    let bin = std::env::var("CARGO_BIN_EXE_fabric-guest-init")
        .ok()
        .or_else(|| option_env!("CARGO_BIN_EXE_fabric-guest-init").map(str::to_string))
        .unwrap_or_else(|| {
            std::env::current_exe()
                .unwrap()
                .ancestors()
                .find_map(|d| {
                    let cand = d.join("fabric-guest-init");
                    cand.is_file().then(|| cand.to_string_lossy().into_owned())
                })
                .expect("locate fabric-guest-init binary")
        });
    std::env::set_var("FABRIC_PTY_HELPER_BIN", bin);

    let (cli, srv) = UnixStream::pair().unwrap();
    let server = std::thread::spawn(move || serve_guest_agent_stream(srv, false, "7.0-pty", None));

    let mut cli_w = cli.try_clone().unwrap();
    let mut cli_r = cli;
    write_frame(
        &mut cli_w,
        &GuestAgentReq::ShellStart {
            argv: vec!["/bin/sh".into()],
            cwd: Some("/tmp".into()),
            tty: Some(true),
            rows: Some(37),
            cols: Some(113),
        },
    )
    .unwrap();
    assert_eq!(
        read_frame::<_, GuestAgentResp>(&mut cli_r).unwrap(),
        GuestAgentResp::StreamReady
    );

    let state = Arc::new((Mutex::new((String::new(), None::<i32>)), Condvar::new()));
    let state_r = Arc::clone(&state);
    let reader = std::thread::spawn(move || loop {
        match read_frame::<_, ShellFrame>(&mut cli_r) {
            Ok(ShellFrame::Stdout(d)) | Ok(ShellFrame::Stderr(d)) => {
                let (lock, cv) = &*state_r;
                let mut g = lock.lock().unwrap();
                g.0.push_str(&String::from_utf8_lossy(&d));
                cv.notify_all();
            }
            Ok(ShellFrame::Exit(code)) => {
                let (lock, cv) = &*state_r;
                let mut g = lock.lock().unwrap();
                g.1 = Some(code);
                cv.notify_all();
                break;
            }
            Ok(ShellFrame::Stdin(_) | ShellFrame::Eof | ShellFrame::Resize { .. }) => {}
            Err(_) => break,
        }
    });

    let wait_for = |needle: &str, timeout: Duration| -> String {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*state;
        let mut g = lock.lock().unwrap();
        while !g.0.contains(needle) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                panic!("timed out waiting for '{needle}' in PTY output:\n{}", g.0);
            }
            let (ng, _) = cv.wait_timeout(g, rem).unwrap();
            g = ng;
        }
        g.0.clone()
    };

    // Verify initial PTY size (37 rows x 113 cols). Split marker so PTY echo does not match.
    write_frame(
        &mut cli_w,
        &ShellFrame::Stdin(b"stty size; printf 'MARK_%s\\n' ONE\n".to_vec()),
    )
    .unwrap();
    let out1 = wait_for("MARK_ONE", Duration::from_secs(5));
    assert!(
        out1.contains("37 113"),
        "expected initial '37 113' in PTY output:\n{out1}"
    );

    // Resize PTY to 42 rows x 132 cols and verify TIOCSWINSZ propagates.
    write_frame(
        &mut cli_w,
        &ShellFrame::Resize {
            rows: 42,
            cols: 132,
        },
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(80));
    write_frame(
        &mut cli_w,
        &ShellFrame::Stdin(b"stty size; printf 'MARK_%s\\n' TWO\n".to_vec()),
    )
    .unwrap();
    let out2 = wait_for("MARK_TWO", Duration::from_secs(5));
    assert!(
        out2.contains("42 132"),
        "expected resized '42 132' in PTY output:\n{out2}"
    );

    // Run `sleep 30`, deliver raw Ctrl-C (0x03), and verify immediate interrupt (< 5s).
    write_frame(&mut cli_w, &ShellFrame::Stdin(b"sleep 30\n".to_vec())).unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let t_int = Instant::now();
    write_frame(&mut cli_w, &ShellFrame::Stdin(vec![0x03])).unwrap();
    std::thread::sleep(Duration::from_millis(120));
    write_frame(
        &mut cli_w,
        &ShellFrame::Stdin(b"printf 'AFTER_%s\\n' CTRL_C\n".to_vec()),
    )
    .unwrap();
    let _out3 = wait_for("AFTER_CTRL_C", Duration::from_secs(5));
    assert!(
        t_int.elapsed() < Duration::from_secs(5),
        "Ctrl-C did not interrupt sleep promptly"
    );

    write_frame(&mut cli_w, &ShellFrame::Stdin(b"exit 0\n".to_vec())).unwrap();
    reader.join().unwrap();
    server.join().unwrap().unwrap();

    let (lock, _) = &*state;
    let exit_code = lock.lock().unwrap().1;
    assert_eq!(exit_code, Some(0));
}
