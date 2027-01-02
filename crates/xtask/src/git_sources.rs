//! `xtask check-git-sources`: `Cargo.lock` has one copy of each linked library.
//!
//! Cargo builds two revisions of one repository as two crates with different types, so a value or a trait of the one does not fit the other. The same goes for a workspace crate and a copy of it that a library brings from the repository.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// One line for each repository of which `lock` has more than one revision, and for each workspace crate of which it has a copy from git.
pub fn check_lock(lock: &str) -> Vec<String> {
    let mut revisions: BTreeMap<&str, BTreeMap<&str, Vec<&str>>> = BTreeMap::new();
    let mut from_git = BTreeSet::new();
    let mut in_workspace = BTreeSet::new();
    for package in lock.split("[[package]]").skip(1) {
        let field = |key: &str| {
            package.lines().find_map(|line| line.strip_prefix(key)?.strip_prefix(" = \"")?.strip_suffix('"'))
        };
        let Some(name) = field("name") else { continue };
        let Some(source) = field("source") else {
            in_workspace.insert(name);
            continue;
        };
        let Some((address, revision)) = source.strip_prefix("git+").and_then(|git| git.split_once('#')) else {
            continue;
        };
        let address = address.split_once('?').map_or(address, |(address, _)| address);
        let repository = address.strip_suffix(".git").unwrap_or(address);
        revisions.entry(repository).or_default().entry(revision).or_default().push(name);
        from_git.insert(name);
    }
    let several = revisions.iter().filter(|(_, revisions)| revisions.len() > 1);
    let several = several.map(|(repository, revisions)| {
        let each: Vec<String> =
            revisions.iter().map(|(revision, names)| format!("{revision} ({})", names.join(", "))).collect();
        format!("{repository} is linked at {} revisions: {}", revisions.len(), each.join("; "))
    });
    let copies = in_workspace.intersection(&from_git);
    let copies = copies.map(|name| format!("a library links a copy of the workspace crate '{name}' from git"));
    several.chain(copies).collect()
}

/// Checks the `Cargo.lock` of the workspace at `root`.
pub fn run(root: &Path) -> Result<(), Vec<String>> {
    let path = root.join("Cargo.lock");
    let lock = fs::read_to_string(&path).map_err(|e| vec![format!("{}: {e}", path.display())])?;
    let errors = check_lock(&lock);
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(packages: &[(&str, Option<&str>)]) -> String {
        let mut lock = String::from("version = 4\n");
        for (name, source) in packages {
            lock += &format!("\n[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n");
            if let Some(source) = source {
                lock += &format!("source = \"{source}\"\n");
            }
            lock += "dependencies = [\n \"name\",\n]\n";
        }
        lock
    }

    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

    #[test]
    fn one_revision_of_each_repository_passes() {
        let one = lock(&[
            ("app", None),
            ("a", Some("git+https://example.com/a.git?rev=1#1")),
            ("a-types", Some("git+https://example.com/a?rev=1#1")),
            ("b", Some("git+https://example.com/b.git?rev=2#2")),
            ("app", Some(REGISTRY)),
            ("c", Some(REGISTRY)),
            ("c", Some(REGISTRY)),
        ]);
        assert_eq!(check_lock(&one), Vec::<String>::new());
    }

    #[test]
    fn two_revisions_of_one_repository_are_named() {
        let two = lock(&[
            ("a", Some("git+https://example.com/a.git?rev=1#1")),
            ("a-types", Some("git+https://example.com/a?branch=main#2")),
        ]);
        assert_eq!(check_lock(&two), ["https://example.com/a is linked at 2 revisions: 1 (a); 2 (a-types)"]);
    }

    #[test]
    fn a_copy_of_a_workspace_crate_is_named() {
        let copy = lock(&[("app", None), ("app", Some("git+https://example.com/app.git?rev=1#1"))]);
        assert_eq!(check_lock(&copy), ["a library links a copy of the workspace crate 'app' from git"]);
    }
}
