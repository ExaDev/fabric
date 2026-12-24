//! Verifier for `xtask check-test-clock`: no assertion in test code bounds elapsed time.
//!
//! A bound on elapsed time measures the runner as much as the code, so a loaded runner fails the test without any change in behaviour. A test states what the code must do instead (bytes written, connections made, chunks touched, a status reported), with a margin derived from that work.
//!
//! The rule (parsed with `syn`, so comments never match): inside an `assert!`, `assert_eq!`, `assert_ne!` or `debug_` variant in test code (every file under a crate's `tests/` directory, and `#[cfg(test)]` or `#[test]` items elsewhere), no identifier or string literal names `elapsed` or `latency`. A wait that is only a hang guard is not an assertion and is not affected.

use proc_macro2::{TokenStream, TokenTree};
use std::fs;
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};

const ASSERT_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
];

/// Words that mark a measurement of time rather than of work, matched case-insensitively inside identifiers and string literals.
const TIME_WORDS: &[&str] = &["elapsed", "latency"];

fn names_time(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    TIME_WORDS.iter().any(|word| lower.contains(word))
}

struct Scan<'a> {
    file: &'a str,
    whole_file_is_test: bool,
    test_depth: usize,
    errors: Vec<String>,
}

impl Scan<'_> {
    fn in_test(&self) -> bool {
        self.whole_file_is_test || self.test_depth > 0
    }

    /// The first word in `tokens` that names elapsed time, with its line.
    fn first_time_word(tokens: TokenStream) -> Option<(String, usize)> {
        tokens.into_iter().find_map(|tt| match tt {
            TokenTree::Group(group) => Self::first_time_word(group.stream()),
            TokenTree::Ident(ident) => names_time(&ident.to_string())
                .then(|| (ident.to_string(), ident.span().start().line)),
            TokenTree::Literal(literal) => names_time(&literal.to_string())
                .then(|| (literal.to_string(), literal.span().start().line)),
            TokenTree::Punct(_) => None,
        })
    }

    /// One finding per assertion, at the first word that names time.
    fn scan_assertion(&mut self, tokens: TokenStream, macro_name: &str) {
        if let Some((word, line)) = Self::first_time_word(tokens) {
            self.errors.push(format!(
                "{}:{line}: '{macro_name}!' bounds elapsed time through `{word}`; assert the work done instead (bytes, counts, a status)",
                self.file
            ));
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let test = super::tier_isolation::has_test_attr(&node.attrs);
        self.test_depth += usize::from(test);
        visit::visit_item_mod(self, node);
        self.test_depth -= usize::from(test);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let test = super::tier_isolation::has_test_attr(&node.attrs);
        self.test_depth += usize::from(test);
        visit::visit_item_fn(self, node);
        self.test_depth -= usize::from(test);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let test = super::tier_isolation::has_test_attr(&node.attrs);
        self.test_depth += usize::from(test);
        visit::visit_item_impl(self, node);
        self.test_depth -= usize::from(test);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if self.in_test() && ASSERT_MACROS.contains(&name.as_str()) {
            self.scan_assertion(node.tokens.clone(), &name);
        }
        visit::visit_macro(self, node);
    }
}

/// Parses `text` and returns the assertions that bound elapsed time, labelled with `file`. `whole_file_is_test` is true for a file under a `tests/` directory, whose every item is test code.
pub fn check_source(file: &str, whole_file_is_test: bool, text: &str) -> Vec<String> {
    let parsed = match syn::parse_file(text) {
        Ok(f) => f,
        Err(e) => return vec![format!("{file}: cannot parse: {e}")],
    };
    let mut scan = Scan {
        file,
        whole_file_is_test,
        test_depth: 0,
        errors: Vec::new(),
    };
    scan.visit_file(&parsed);
    scan.errors
}

fn scan_dir(root: &Path, dir: &Path, whole_file_is_test: bool, errors: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            scan_dir(root, &path, whole_file_is_test, errors);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let label = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            match fs::read_to_string(&path) {
                Ok(text) => errors.extend(check_source(&label, whole_file_is_test, &text)),
                Err(e) => errors.push(format!("{label}: {e}")),
            }
        }
    }
}

/// Scans every `crates/*/src` (test items only) and `crates/*/tests` (whole files) of the workspace at `root`.
pub fn run(root: &Path) -> Result<(), Vec<String>> {
    let crates_dir = root.join("crates");
    let entries = fs::read_dir(&crates_dir)
        .map_err(|e| vec![format!("{}: cannot read directory: {e}", crates_dir.display())])?;
    let mut crate_dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    crate_dirs.sort();
    let mut errors = Vec::new();
    for dir in crate_dirs {
        scan_dir(root, &dir.join("src"), false, &mut errors);
        scan_dir(root, &dir.join("tests"), true, &mut errors);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests;
