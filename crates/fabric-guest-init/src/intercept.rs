//! The guest side of the exec hook in remexec's kernel patch: which stub gets an exec, which programs run in place, and which shells take part.
//!
//! The hook stays off unless the kernel has it and the initrd brings the stub. Nothing here keeps a guest from booting or a shell from starting.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

/// The static handoff program of remexec. It is not [`crate::seams::FABRIC_STUB_EXEC_PATH`], which is this program under another name and does not read the binary that the kernel hands over.
pub const HANDOFF_STUB_PATH: &str = "/run/fabric/lib/fabric-stub-exec";
/// Where the stub looks for the agent that decides about an exec.
pub const HANDOFF_SOCKET_PATH: &str = "/run/fabric/stub-exec.sock";

/// The programs that start other programs. They have the names that remexec's `BprmInterceptor` knows, since the agent must agree with the kernel.
const WRAPPERS: [&str; 7] = ["sh", "bash", "zsh", "dash", "env", "timeout", "tmux"];
const PROGRAM_DIRECTORIES: [&str; 5] = [
    "/bin",
    "/usr/bin",
    "/usr/local/bin",
    "/sbin",
    "/usr/sbin",
];

/// The operations of the hook.
trait ExecHook {
    /// Whether the kernel has the hook.
    fn exists(&self) -> io::Result<bool>;
    fn set_stub(&mut self, stub: BorrowedFd<'_>) -> io::Result<()>;
    fn add_wrapper(&mut self, wrapper: BorrowedFd<'_>) -> io::Result<()>;
    fn begin_session(&mut self, pid: u32) -> io::Result<()>;
}

struct Kernel;

impl ExecHook for Kernel {
    fn exists(&self) -> io::Result<bool> {
        Ok(fabric_stub_exec::intercept::flags(None)?.is_some())
    }

    fn set_stub(&mut self, stub: BorrowedFd<'_>) -> io::Result<()> {
        fabric_stub_exec::intercept::set_stub(stub)
    }

    fn add_wrapper(&mut self, wrapper: BorrowedFd<'_>) -> io::Result<()> {
        fabric_stub_exec::intercept::add_wrapper(wrapper)
    }

    fn begin_session(&mut self, pid: u32) -> io::Result<()> {
        fabric_stub_exec::intercept::begin_session(pid)
    }
}

/// Name the stub and the wrappers to the kernel. Returns whether there is something to hand an exec to: `false` without the hook or without the stub.
///
/// Call this once, after the root file system is in place, because the kernel knows a program by its inode.
pub fn register_programs() -> io::Result<bool> {
    let wrappers = PROGRAM_DIRECTORIES
        .iter()
        .flat_map(|dir| WRAPPERS.map(|name| Path::new(dir).join(name)))
        .chain([PathBuf::from(crate::seams::FABRIC_STUB_EXEC_PATH)]);
    register(&mut Kernel, Path::new(HANDOFF_STUB_PATH), wrappers)
}

/// Let the kernel hand over what the calling process starts from now on. Returns `false`, and leaves the process as it is, without the hook or while no agent serves the socket: a stub that finds no agent complains on the standard error of the command.
///
/// The root directory and the namespaces of the caller become the ones that an exec needs to be handed over. Needs `CAP_SYS_ADMIN`.
pub fn join_session() -> io::Result<bool> {
    join(&mut Kernel, Path::new(HANDOFF_SOCKET_PATH), std::process::id())
}

fn register(
    hook: &mut impl ExecHook,
    stub: &Path,
    wrappers: impl IntoIterator<Item = PathBuf>,
) -> io::Result<bool> {
    if !stub.is_file() || !hook.exists()? {
        return Ok(false);
    }
    // The stub comes last, so a failure before it leaves the kernel without one, and it hands over nothing.
    let mut seen = BTreeSet::new();
    for path in wrappers {
        // A symbolic link leads to the program that the kernel sees.
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let about = file.metadata()?;
        if about.is_file() && seen.insert((about.dev(), about.ino())) {
            hook.add_wrapper(file.as_fd())?;
        }
    }
    hook.set_stub(File::open(stub)?.as_fd())?;
    Ok(true)
}

fn join(hook: &mut impl ExecHook, socket: &Path, pid: u32) -> io::Result<bool> {
    let served = fs::metadata(socket).is_ok_and(|about| about.file_type().is_socket());
    if !served || !hook.exists()? {
        return Ok(false);
    }
    hook.begin_session(pid)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Stub(u64),
        Wrapper(u64),
        Begin(u32),
    }

    struct FakeHook {
        exists: bool,
        calls: Vec<Call>,
    }

    fn inode(fd: BorrowedFd<'_>) -> io::Result<u64> {
        Ok(File::from(fd.try_clone_to_owned()?).metadata()?.ino())
    }

    impl ExecHook for FakeHook {
        fn exists(&self) -> io::Result<bool> {
            Ok(self.exists)
        }

        fn set_stub(&mut self, stub: BorrowedFd<'_>) -> io::Result<()> {
            self.calls.push(Call::Stub(inode(stub)?));
            Ok(())
        }

        fn add_wrapper(&mut self, wrapper: BorrowedFd<'_>) -> io::Result<()> {
            self.calls.push(Call::Wrapper(inode(wrapper)?));
            Ok(())
        }

        fn begin_session(&mut self, pid: u32) -> io::Result<()> {
            self.calls.push(Call::Begin(pid));
            Ok(())
        }
    }

    fn hook(exists: bool) -> FakeHook {
        FakeHook {
            exists,
            calls: Vec::new(),
        }
    }

    fn program(dir: &Path, name: &str) -> (PathBuf, u64) {
        let path = dir.join(name);
        fs::write(&path, name).unwrap();
        let ino = fs::metadata(&path).unwrap().ino();
        (path, ino)
    }

    #[test]
    fn every_wrapper_is_named_once_and_before_the_stub() {
        let dir = tempfile::tempdir().unwrap();
        let (stub, stub_ino) = program(dir.path(), "stub");
        let (bash, bash_ino) = program(dir.path(), "bash");
        let (env, env_ino) = program(dir.path(), "env");
        let sh = dir.path().join("sh");
        std::os::unix::fs::symlink(&bash, &sh).unwrap();
        let absent = dir.path().join("zsh");
        let directory = dir.path().to_path_buf();

        let mut hook = hook(true);
        assert!(register(&mut hook, &stub, [sh, absent, directory, bash, env]).unwrap());
        assert_eq!(
            hook.calls,
            [
                Call::Wrapper(bash_ino),
                Call::Wrapper(env_ino),
                Call::Stub(stub_ino)
            ]
        );
    }

    #[test]
    fn nothing_is_named_without_the_hook_or_the_stub() {
        let dir = tempfile::tempdir().unwrap();
        let (stub, _) = program(dir.path(), "stub");
        let (bash, _) = program(dir.path(), "bash");

        let mut unpatched = hook(false);
        assert!(!register(&mut unpatched, &stub, [bash.clone()]).unwrap());
        assert_eq!(unpatched.calls, []);

        let mut patched = hook(true);
        assert!(!register(&mut patched, &dir.path().join("absent"), [bash]).unwrap());
        assert_eq!(patched.calls, []);
    }

    #[test]
    fn a_shell_joins_only_while_an_agent_can_answer() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let mut patched = hook(true);
        assert!(!join(&mut patched, &socket, 7).unwrap());
        let (file, _) = program(dir.path(), "file");
        assert!(!join(&mut patched, &file, 7).unwrap());
        assert_eq!(patched.calls, []);

        let _agent = UnixListener::bind(&socket).unwrap();
        assert!(join(&mut patched, &socket, 7).unwrap());
        assert_eq!(patched.calls, [Call::Begin(7)]);

        let mut unpatched = hook(false);
        assert!(!join(&mut unpatched, &socket, 7).unwrap());
        assert_eq!(unpatched.calls, []);
    }

    #[test]
    fn the_kernel_answers_whether_it_has_the_hook() {
        let source = fs::read_to_string("/proc/kallsyms").unwrap();
        let has_symbol = source
            .lines()
            .any(|line| line.split_whitespace().nth(2) == Some("exec_intercept_prctl"));
        assert_eq!(Kernel.exists().unwrap(), has_symbol);
    }
}
