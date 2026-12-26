#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
//! `fabric vm build-bundle` packs the BPF objects of the loopback bridge at the paths where the guest looks for them.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const PROGRAMS: &str = "the programs object";
const UNIX_CONNECT: &str = "the unix connect object";

fn build_bundle(dir: &Path, objects: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fabric"));
    command.args(["vm", "build-bundle"]);
    for (option, content) in [("--init-bin", "init"), ("--busybox", "busybox")]
        .iter()
        .chain(objects)
    {
        let file = dir.join(option.trim_start_matches('-'));
        fs::write(&file, content).unwrap();
        command.arg(option).arg(file);
    }
    command.arg("--out").arg(dir.join("initrd"));
    command.output().unwrap()
}

/// The content of `name` in a `newc` archive.
fn entry<'a>(archive: &'a [u8], name: &str) -> &'a [u8] {
    let mut rest = archive;
    loop {
        let field = |index: usize| {
            let digits = &rest[6 + index * 8..14 + index * 8];
            usize::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap()
        };
        let (size, name_size) = (field(6), field(11));
        let found = std::str::from_utf8(&rest[110..110 + name_size - 1]).unwrap();
        let start = (110 + name_size).next_multiple_of(4);
        if found == name {
            return &rest[start..start + size];
        }
        assert_ne!(found, "TRAILER!!!", "the archive has no {name}");
        rest = &rest[(start + size).next_multiple_of(4)..];
    }
}

#[test]
fn both_objects_are_packed_where_the_guest_looks() {
    let dir = tempfile::tempdir().unwrap();
    let objects = [
        ("--sockbridge-ebpf", PROGRAMS),
        ("--sockbridge-unix-connect", UNIX_CONNECT),
    ];
    let built = build_bundle(dir.path(), &objects);
    assert!(built.status.success(), "{built:?}");
    let archive = fs::read(dir.path().join("initrd")).unwrap();
    let packed = entry(&archive, "lib/fabric/sockbridge-ebpf.o");
    assert_eq!(packed, PROGRAMS.as_bytes());
    let packed = entry(&archive, "lib/fabric/sockbridge-unix-connect.o");
    assert_eq!(packed, UNIX_CONNECT.as_bytes());
}

/// The guest attaches the programs of both objects or none, so a bundle with one of them would silently have no protection.
#[test]
fn one_object_without_the_other_is_refused() {
    for object in [
        ("--sockbridge-ebpf", PROGRAMS),
        ("--sockbridge-unix-connect", UNIX_CONNECT),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let built = build_bundle(dir.path(), &[object]);
        assert!(!built.status.success(), "{object:?}");
        assert!(!dir.path().join("initrd").exists());
    }
}
