//! A guest whose vCPUs are all online has the time of only some of them, and the host is what holds it to that.

use std::os::unix::net::UnixListener;
use std::thread;

use fabric_vmm::core_vmm::requests::{receive_request, write_frame};
use fabric_vmm::core_vmm::{CoreVmmDriver, CoreVmmWorkerReq, CoreVmmWorkerResp};
use tempfile::tempdir;

/// This process has no control group of its own, so on Linux the driver cannot hold a VM to anything. A VM that ran all the same would take the time of every vCPU that it has.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn no_vm_runs_beyond_a_limit_that_its_host_cannot_keep() {
    use fabric_schema::runtime::VcpuElasticityMode;
    use fabric_traits::FabricError;
    use fabric_vmm::core_vmm::CoreVmmBootSpec;

    let dir = tempdir().unwrap();
    // It ends at once, so whatever asks it for a VM gets no answer.
    let driver = CoreVmmDriver::new("true");
    assert!(!driver.limits_cpu());
    let spec = |elasticity| CoreVmmBootSpec {
        kernel_path: "/dev/null".into(),
        initrd_path: None,
        cmdline: String::new(),
        vcpus: 2,
        memory_bytes: 1 << 28,
        disk_path: None,
        disk_readonly: false,
        workspace_dir: None,
        vsock_socket: None,
        net_socket: None,
        serial_log: None,
        guest_cid: 3,
        enable_vsock: true,
        use_mmio_timer_24mhz: false,
        max_vcpus: Some(8),
        max_memory_bytes: None,
        pool_limits: None,
        elasticity,
        swap_bytes: None,
        dax_image_path: None,
        dax_window_max: 0,
    };
    let asks = async |what: &str, elasticity| {
        let socket = dir.path().join(format!("{what}.sock"));
        if what.starts_with("boot") {
            driver.boot(what, &socket, spec(elasticity)).await
        } else {
            driver.restore(what, &socket, dir.path(), spec(elasticity), (true, None)).await
        }
    };
    for what in ["boot", "restore"] {
        let refused = asks(&format!("{what}-shares"), Some(VcpuElasticityMode::OriginMaxVcpusCpuset)).await;
        assert!(matches!(refused, Err(FabricError::Unsupported(_))), "{what}: {refused:?}");
        // The kernel of this one keeps the other vCPUs offline, so the driver goes on to ask the worker.
        let asked = asks(&format!("{what}-hotplug"), Some(VcpuElasticityMode::PsciHotplug)).await;
        assert!(matches!(asked, Err(FabricError::Transport(_))), "{what}: {asked:?}");
    }
}

/// A VM counts as limited only once the process that runs it has said so.
#[tokio::test(flavor = "multi_thread")]
async fn a_limit_that_the_worker_does_not_take_is_an_error() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("worker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let answers = [CoreVmmWorkerResp::Ack, CoreVmmWorkerResp::Error("it runs no VM that shares time".into()), CoreVmmWorkerResp::DirtyPages(Vec::new())];
    let worker = thread::spawn(move || {
        answers.map(|answer| {
            let (mut stream, _) = listener.accept().unwrap();
            let (request, _) = receive_request(&mut stream).unwrap();
            write_frame(&mut stream, &answer).unwrap();
            request
        })
    });
    let driver = CoreVmmDriver::new("true");
    driver.set_active_vcpus("app", &socket, 3).await.unwrap();
    for active in [2, 1] {
        driver.set_active_vcpus("app", &socket, active).await.unwrap_err();
    }
    let told = worker.join().unwrap().map(|request| match request {
        CoreVmmWorkerReq::SetCpuBudget { active_vcpus } => active_vcpus,
        other => panic!("{other:?}"),
    });
    assert_eq!(told, [3, 2, 1]);
}
