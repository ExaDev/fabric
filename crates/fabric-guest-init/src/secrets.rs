//! Secrets that the host gives a running guest, as files in a `tmpfs` that is never written to swap.
//!
//! The files are replaced as one set. `<name>` links to `..data/<name>`, and `..data` links to the directory with the current set, so renaming a new `..data` over the old one changes every file at once: a program that resolves `..data` reads files of one set only.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use fabric_schema::guest_rpc::SecretFile;

/// Directory with one file for each secret.
pub const SECRETS_DIR: &str = "/run/fabric/secrets";

const CURRENT: &str = "..data";
const NEXT: &str = "..data.next";

/// Every command of the guest may read the secrets, whatever user it runs as, and nothing changes them in place.
const FILE_MODE: u32 = 0o444;
const DIR_MODE: u32 = 0o755;

/// Replace the secrets of this guest with `secrets`. Until all of them are written, every program sees the previous ones.
pub fn replace(secrets: &[SecretFile]) -> io::Result<()> {
    static UPDATE: Mutex<()> = Mutex::new(());
    let _one_at_a_time = UPDATE.lock().unwrap_or_else(PoisonError::into_inner);
    check_names(secrets)?;
    let dir = Path::new(SECRETS_DIR);
    mount_if_absent(dir)?;
    replace_in(dir, secrets)
}

fn invalid(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

fn check_names(secrets: &[SecretFile]) -> io::Result<()> {
    let mut names = BTreeSet::new();
    for SecretFile { name, .. } in secrets {
        // Names that start with two dots are those of the links and directories of this module.
        if name.is_empty() || name == "." || name.starts_with("..") || name.contains(['/', '\0']) {
            return Err(invalid(format!("secret name {name:?} is not a file name")));
        }
        if !names.insert(name) {
            return Err(invalid(format!("secret name {name:?} is given twice")));
        }
    }
    Ok(())
}

/// Mount the `tmpfs` for the secrets on `dir`, unless it is there.
#[cfg(target_os = "linux")]
fn mount_if_absent(dir: &Path) -> io::Result<()> {
    use rustix::mount::{mount, MountFlags};

    fs::create_dir_all(dir)?;
    if is_mount_point(dir)? {
        return Ok(());
    }
    // The swap of a guest can be the memory of another host, which must not hold the secrets.
    let options = c"mode=0755,noswap";
    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    Ok(mount("tmpfs", dir, "tmpfs", flags, options)?)
}

/// Whether a file system other than that of the directory above it is mounted on `dir`.
#[cfg(target_os = "linux")]
pub(crate) fn is_mount_point(dir: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;

    Ok(fs::metadata(dir)?.dev() != fs::metadata(dir.join(".."))?.dev())
}

#[cfg(not(target_os = "linux"))]
fn mount_if_absent(_dir: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "secrets need the tmpfs of a Linux guest",
    ))
}

fn replace_in(dir: &Path, secrets: &[SecretFile]) -> io::Result<()> {
    let current = dir.join(CURRENT);
    let previous = match fs::read_link(&current) {
        Ok(previous) => Some(previous),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let set = next_set(previous.as_deref())?;
    // An update that failed can have left either of them.
    remove_if_present(&dir.join(&set), |path| fs::remove_dir_all(path))?;
    remove_if_present(&dir.join(NEXT), |path| fs::remove_file(path))?;

    write_set(&dir.join(&set), secrets)?;
    symlink(&set, dir.join(NEXT))?;
    fs::rename(dir.join(NEXT), &current)?;

    let names: BTreeSet<&OsStr> = secrets.iter().map(|secret| OsStr::new(&secret.name)).collect();
    let mut linked = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if name.as_encoded_bytes().starts_with(b"..") {
            continue;
        }
        if names.contains(name.as_os_str()) {
            linked.insert(name);
        } else {
            fs::remove_file(dir.join(name))?;
        }
    }
    for name in names {
        if !linked.contains(name) {
            symlink(Path::new(CURRENT).join(name), dir.join(name))?;
        }
    }
    if let Some(previous) = previous {
        fs::remove_dir_all(dir.join(previous))?;
    }
    Ok(())
}

/// Name of the directory for the set after `previous`. No name is used twice, so a program that still reads a removed set finds nothing instead of files of a later one.
fn next_set(previous: Option<&Path>) -> io::Result<PathBuf> {
    let Some(previous) = previous else {
        return Ok(PathBuf::from("..0"));
    };
    let number = previous
        .to_str()
        .and_then(|name| name.strip_prefix(".."))
        .and_then(|number| number.parse::<u64>().ok())
        .ok_or_else(|| invalid(format!("{CURRENT} links to {}", previous.display())))?;
    Ok(PathBuf::from(format!("..{}", number + 1)))
}

fn remove_if_present(path: &Path, remove: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    match remove(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn write_set(set: &Path, secrets: &[SecretFile]) -> io::Result<()> {
    fs::create_dir(set)?;
    for secret in secrets {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(set.join(&secret.name))?;
        file.write_all(&secret.value)?;
        // Whatever the umask of this process is.
        file.set_permissions(Permissions::from_mode(FILE_MODE))?;
    }
    fs::set_permissions(set, Permissions::from_mode(DIR_MODE))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(name: &str, value: &str) -> SecretFile {
        SecretFile {
            name: name.into(),
            value: value.into(),
        }
    }

    /// The visible files of `dir` with their contents.
    fn visible(dir: &Path) -> Vec<(String, String)> {
        let mut files: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !name.starts_with(".."))
            .map(|name| {
                let value = fs::read_to_string(dir.join(&name)).unwrap();
                (name, value)
            })
            .collect();
        files.sort();
        files
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected.iter().map(|(name, value)| ((*name).into(), (*value).into())).collect()
    }

    #[test]
    fn an_update_adds_changes_and_removes_files_and_leaves_no_old_value() {
        let dir = tempfile::tempdir().unwrap();
        replace_in(dir.path(), &[secret("token", "one"), secret("gone", "old")]).unwrap();
        assert_eq!(visible(dir.path()), pairs(&[("gone", "old"), ("token", "one")]));

        for round in ["two", "three", "four"] {
            replace_in(dir.path(), &[secret("token", round), secret("new", "n")]).unwrap();
            assert_eq!(visible(dir.path()), pairs(&[("new", "n"), ("token", round)]));
            // Only the links, `..data` and the current set are left.
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
        }
        let mode = fs::metadata(dir.path().join("token")).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, FILE_MODE);

        replace_in(dir.path(), &[]).unwrap();
        assert_eq!(visible(dir.path()), []);
    }

    // On the kernel of the guests only: macOS can fail to read a link while a rename replaces it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_reader_of_the_current_set_sees_one_update_only() {
        const UPDATES: usize = 200;
        let dir = tempfile::tempdir().unwrap();
        let set = |round: usize| [secret("a", &round.to_string()), secret("b", &round.to_string())];
        replace_in(dir.path(), &set(0)).unwrap();
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                for round in 1..=UPDATES {
                    replace_in(dir.path(), &set(round)).unwrap();
                }
            });
            while !writer.is_finished() {
                let current = fs::read_link(dir.path().join(CURRENT)).expect("there is always a set");
                let read = |name| fs::read_to_string(dir.path().join(&current).join(name));
                // The set can be removed while it is read, and is then not there at all.
                if let (Ok(a), Ok(b)) = (read("a"), read("b")) {
                    assert_eq!(a, b);
                }
            }
        });
        assert_eq!(visible(dir.path()), pairs(&[("a", "200"), ("b", "200")]));
    }

    #[test]
    fn what_a_failed_update_left_does_not_stop_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        replace_in(dir.path(), &[secret("token", "one")]).unwrap();
        fs::create_dir(dir.path().join("..1")).unwrap();
        fs::write(dir.path().join("..1/token"), "half").unwrap();
        symlink("..1", dir.path().join(NEXT)).unwrap();

        replace_in(dir.path(), &[secret("token", "two")]).unwrap();
        assert_eq!(visible(dir.path()), pairs(&[("token", "two")]));
    }

    #[test]
    fn a_name_that_is_not_that_of_a_file_is_refused() {
        for name in ["", ".", "..", "..data", "a/b", "/etc/passwd", "../x", "a\0b"] {
            let refused = check_names(&[secret("fine", ""), secret(name, "")]).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
        assert!(check_names(&[secret("a", ""), secret("a", "")]).is_err());
        assert!(check_names(&[secret(".dockerconfigjson", ""), secret("tls.crt", "")]).is_ok());
    }
}
