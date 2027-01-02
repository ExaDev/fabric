//! Tier A isolation verifier (`xtask check-tier-isolation`).
//!
//! Tier A (scheduler, control plane, proxy, lineage, telemetry pipeline, ledger and the frozen
//! contracts) holds no hypervisor, OCI, FUSE or platform FFI assumption, no closed runtime enum,
//! and no dispatch on a literal runtime id. The standalone libraries are composed in few crates, and every other crate reaches them through `fabric-traits`. Six rules enforce that:
//!
//! 1. Classification: every workspace crate is listed in [`TIER_A`] or [`NOT_TIER_A`], so a new
//!    crate cannot escape the check by being unlisted.
//! 2. Dependencies: a Tier A crate depends on no non-Tier-A workspace crate and no third-party crate in [`DENIED_EXTERNAL`] (any dependency kind). `fabric-otel` alone may use the OpenTelemetry SDK, exporter and OTLP crates ([`OTEL_SDK_EXEMPT`]).
//! 3. Libraries: only a crate in [`LIBRARY_COMPOSERS`] depends on a standalone library, and only one of those or of [`COMPOSER_USERS`] depends on a composer (any dependency kind).
//! 4. Source (parsed with `syn`, so comments and string literals never match): the sources of
//!    [`SOURCE_SCANNED`] name no forbidden identifier, `std::time::Instant` or `tokio::time::Instant`,
//!    declare no closed runtime enum and never compare or match a runtime id against a literal
//!    (`"core.*"`, `"ext.*"`, or a `CORE_*` constant). Code under `#[cfg(test)]` and `#[test]` is
//!    exempt from the enum and runtime-id rules because tests construct values of every runtime.
//! 5. VMM drivers: the sources of a crate outside [`VMM_DRIVER_USERS`] do not name the driver trait
//!    of `core.kvm`, so a VM is claimed and released only through `ExecutionRuntime`.
//! 6. Ports: a crate in [`PORTS_ONLY`] depends on no workspace crate but the frozen contracts, so it is given what it needs of the others behind the traits of `fabric-traits` (any dependency kind).

use proc_macro2::{TokenStream, TokenTree};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

/// Crates that make up Tier A.
pub const TIER_A: &[&str] = &[
    "fabric-schema",
    "fabric-schema-macros",
    "fabric-traits",
    "fabric-sched",
    "fabric-control",
    "fabric-checkpoint",
    "fabric-ledger",
    "fabric-proxy",
    "fabric-otel",
];

/// Every other workspace crate: Tier B adapters and FFI, Tier C, the node and CLI compositions,
/// guest and shim binaries, conformance tests and tooling.
pub const NOT_TIER_A: &[&str] = &[
    "fabric-vmm",
    "fabric-linux-ffi",
    "fabric-macos-ffi",
    "fabric-guest-init",
    "fabric-adopt",
    "fabric-oci",
    "fabric-node",
    "fabric-cli",
    "fabric-cuda-shim",
    "fabric-remexec-preload",
    "conformance-tests",
    "xtask",
];

/// Tier A crates whose source is scanned. `fabric-traits` is excluded because it declares the
/// port traits (including the Tier B and Tier C ones) by name; `fabric-schema-macros` is a
/// proc-macro whose token handling is not runtime code.
pub const SOURCE_SCANNED: &[&str] = &[
    "fabric-schema",
    "fabric-sched",
    "fabric-control",
    "fabric-checkpoint",
    "fabric-ledger",
    "fabric-proxy",
    "fabric-otel",
];

/// Crates that take the standalone libraries as dependencies: the node injects them behind the traits of `fabric-traits`, the init process of a guest runs them in the guest, and the conformance tests hold them to those traits.
pub const LIBRARY_COMPOSERS: &[&str] = &["fabric-node", "fabric-guest-init", "conformance-tests"];

/// Crates that may use a composer, and through it whatever libraries it exposes.
pub const COMPOSER_USERS: &[&str] = &["fabric-cli"];

/// Crates that name the driver trait of `core.kvm`: the one that declares it, the one that implements and calls it, and the tests that hold the drivers to it.
pub const VMM_DRIVER_USERS: &[&str] = &["fabric-traits", "fabric-vmm", "conformance-tests"];

/// Crates that get every other part of the fabric injected.
pub const PORTS_ONLY: &[&str] = &["fabric-oci"];

/// The frozen contracts, which every crate may depend on.
const CONTRACTS: &[&str] = &["fabric-schema", "fabric-traits"];

/// Names of the driver trait of `core.kvm` and of its module.
const VMM_DRIVER_NAMES: &[&str] = &["kvm_internal", "VmmDriver"];

/// Standalone libraries by name, for one that is taken from a registry. Every git dependency counts as one too, because the workspace takes nothing else from git.
pub const LIBRARIES: &[&str] = &[
    "wire-mesh-kernel",
    "wire-mesh-tokio",
    "overwire",
    "linkd-fabric",
    "cascade-leasefs",
    "cascade-presenter-fuse",
    "remexec",
    "sockbridge",
    "devlease",
    "ocishim",
    "fabric-stub-exec",
];

/// Third-party crates that carry hypervisor, FFI, platform, eBPF, FUSE, RPC or exporter
/// assumptions.
pub const DENIED_EXTERNAL: &[&str] = &[
    "libc",
    "nix",
    "windows",
    "windows-sys",
    "windows-core",
    "core-foundation",
    "core-foundation-sys",
    "mach2",
    "objc2",
    "objc2-foundation",
    "objc2-metal",
    "objc2-virtualization",
    "block2",
    "dispatch2",
    "aya",
    "aya-ebpf",
    "kvm-bindings",
    "kvm-ioctls",
    "vm-memory",
    "vm-fdt",
    "vmm-sys-util",
    "vsock",
    "fuser",
    "fuse3",
    "ttrpc",
    "prost",
    "tonic",
    "cloud-hypervisor",
    "opentelemetry_sdk",
    "opentelemetry-otlp",
    "opentelemetry-proto",
];

/// The one telemetry crate allowed to own the OpenTelemetry SDK, exporters and OTLP receiver, and what it may use. `tonic` and `prost` are the gRPC server and message encoding of OTLP.
pub const OTEL_SDK_EXEMPT: (&str, &[&str]) = (
    "fabric-otel",
    &[
        "opentelemetry_sdk",
        "opentelemetry-otlp",
        "opentelemetry-proto",
        "prost",
        "tonic",
    ],
);

/// Identifiers that name a Tier B or Tier C port by its concrete name.
const FORBIDDEN_IDENTS: &[&str] = &["VmmDriver", "ContainerRuntime"];

/// Paths (as consecutive segments) that read a clock which does not advance across sleep.
const FORBIDDEN_PATHS: &[&[&str]] = &[&["std", "time", "Instant"], &["tokio", "time", "Instant"]];

/// Variant names (case and punctuation ignored) of a closed list of runtimes or hypervisors.
const RUNTIME_VARIANT_NAMES: &[&str] = &[
    "kvm",
    "vmm",
    "vz",
    "hvf",
    "cloudhypervisor",
    "firecracker",
    "qemu",
    "krun",
    "wasmtime",
    "containerd",
    "runc",
    "crun",
    "youki",
    "kata",
    "gvisor",
];

pub struct Dependency {
    /// Package name, whatever the crate renames it to.
    pub name: String,
    pub from_git: bool,
}

impl Dependency {
    fn is_library(&self) -> bool {
        self.from_git || LIBRARIES.contains(&self.name.as_str())
    }
}

/// What the classification and dependency rules need to know about one workspace crate.
pub struct CrateInfo {
    pub name: String,
    /// Every direct dependency of any kind.
    pub dependencies: Vec<Dependency>,
    pub src_dir: PathBuf,
}

fn snake(name: &str) -> String {
    name.replace('-', "_")
}

/// Classification and dependency rules over the workspace's crates.
pub fn check_crates(crates: &[CrateInfo]) -> Vec<String> {
    let mut errors = Vec::new();
    let listed: BTreeSet<&str> = TIER_A.iter().chain(NOT_TIER_A).copied().collect();
    let present: BTreeSet<&str> = crates.iter().map(|c| c.name.as_str()).collect();
    for c in crates {
        if !listed.contains(c.name.as_str()) {
            errors.push(format!(
                "workspace crate '{}' is not classified (add it to TIER_A or NOT_TIER_A in crates/xtask/src/tier_isolation.rs)",
                c.name
            ));
        }
    }
    for name in &listed {
        if !present.contains(name) {
            errors.push(format!(
                "classified crate '{name}' is not in the workspace (remove it from crates/xtask/src/tier_isolation.rs)"
            ));
        }
    }
    for c in crates {
        let composes = LIBRARY_COMPOSERS.contains(&c.name.as_str());
        let uses_composers = composes || COMPOSER_USERS.contains(&c.name.as_str());
        for dep in &c.dependencies {
            if dep.is_library() && !composes {
                errors.push(format!(
                    "crate '{}' depends on the standalone library '{}', which it may reach only through fabric-traits",
                    c.name, dep.name
                ));
            }
            // Rule 2 already covers a Tier A crate.
            if LIBRARY_COMPOSERS.contains(&dep.name.as_str())
                && !uses_composers
                && !TIER_A.contains(&c.name.as_str())
            {
                errors.push(format!(
                    "crate '{}' depends on '{}', through which it could reach the standalone libraries",
                    c.name, dep.name
                ));
            }
        }
    }
    for c in crates.iter().filter(|c| PORTS_ONLY.contains(&c.name.as_str())) {
        for dep in c.dependencies.iter().map(|dep| dep.name.as_str()) {
            // Rule 3 already covers a composer.
            if listed.contains(dep) && !CONTRACTS.contains(&dep) && !LIBRARY_COMPOSERS.contains(&dep) {
                errors.push(format!(
                    "crate '{}' depends on '{dep}', which it may use only through fabric-traits",
                    c.name
                ));
            }
        }
    }
    for c in crates.iter().filter(|c| TIER_A.contains(&c.name.as_str())) {
        for dep in c.dependencies.iter().map(|dep| &dep.name) {
            let exempt = OTEL_SDK_EXEMPT.0 == c.name && OTEL_SDK_EXEMPT.1.contains(&dep.as_str());
            let why = if NOT_TIER_A.contains(&dep.as_str()) {
                Some("a non-Tier-A workspace crate")
            } else if DENIED_EXTERNAL.contains(&dep.as_str()) && !exempt {
                Some("a Tier B, FFI or exporter crate")
            } else {
                None
            };
            if let Some(why) = why {
                errors.push(format!(
                    "Tier A crate '{}' depends on forbidden crate '{dep}' ({why})",
                    c.name
                ));
            }
        }
    }
    errors
}

/// True for an item marked `#[test]` or `#[cfg(...test...)]`.
pub(crate) fn has_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("test")
            || (a.path().is_ident("cfg")
                && matches!(&a.meta, syn::Meta::List(l)
                    if l.tokens.to_string().split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| w == "test")))
    })
}

fn is_runtime_id_literal(value: &str) -> bool {
    value.starts_with("core.") || value.starts_with("ext.")
}

fn is_runtime_id_const(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|s| s.ident.to_string().starts_with("CORE_"))
}

fn runtime_literal(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Lit(l) => {
            matches!(&l.lit, syn::Lit::Str(s) if is_runtime_id_literal(&s.value()))
        }
        syn::Expr::Path(p) => is_runtime_id_const(&p.path),
        syn::Expr::Reference(r) => runtime_literal(&r.expr),
        syn::Expr::Paren(p) => runtime_literal(&p.expr),
        _ => false,
    }
}

fn pattern_names_runtime_id(pat: &syn::Pat) -> bool {
    match pat {
        syn::Pat::Lit(l) => {
            matches!(&l.lit, syn::Lit::Str(s) if is_runtime_id_literal(&s.value()))
        }
        syn::Pat::Path(p) => is_runtime_id_const(&p.path),
        syn::Pat::Or(o) => o.cases.iter().any(pattern_names_runtime_id),
        syn::Pat::Reference(r) => pattern_names_runtime_id(&r.pat),
        syn::Pat::Paren(p) => pattern_names_runtime_id(&p.pat),
        _ => false,
    }
}

fn flatten_use(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            flatten_use(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => out.push([prefix.clone(), vec![n.ident.to_string()]].concat()),
        syn::UseTree::Rename(r) => out.push([prefix.clone(), vec![r.ident.to_string()]].concat()),
        syn::UseTree::Glob(_) => out.push([prefix.clone(), vec!["*".to_string()]].concat()),
        syn::UseTree::Group(g) => g.items.iter().for_each(|t| flatten_use(t, prefix, out)),
    }
}

/// The forbidden path that `segments` spells (as consecutive segments), or that it globs through
/// its parent module.
fn forbidden_path(segments: &[String]) -> Option<&'static [&'static str]> {
    FORBIDDEN_PATHS.iter().copied().find(|bad| {
        segments
            .windows(bad.len())
            .any(|w| w.iter().zip(bad.iter()).all(|(a, b)| a == b))
            || (segments.last().map(String::as_str) == Some("*")
                && segments[..segments.len() - 1] == bad[..bad.len() - 1])
    })
}

struct Scan<'a> {
    file: &'a str,
    forbidden_idents: BTreeSet<String>,
    test_depth: usize,
    errors: Vec<String>,
}

impl Scan<'_> {
    fn report(&mut self, line: usize, message: String) {
        self.errors.push(format!("{}:{line}: {message}", self.file));
    }

    fn scan_tokens(&mut self, tokens: TokenStream, macro_name: &str) {
        let mut flat = Vec::new();
        self.flatten_tokens(tokens, macro_name, &mut flat);
        // `::` arrives as two `:` puncts; drop them so a path reads as its segments.
        flat.retain(|t| t != ":");
        if let Some(bad) = forbidden_path(&flat) {
            self.report(
                0,
                format!(
                    "forbidden path '{}' in macro '{macro_name}!'",
                    bad.join("::")
                ),
            );
        }
    }

    fn flatten_tokens(&mut self, tokens: TokenStream, macro_name: &str, flat: &mut Vec<String>) {
        for tt in tokens {
            match tt {
                TokenTree::Group(g) => self.flatten_tokens(g.stream(), macro_name, flat),
                TokenTree::Ident(i) => {
                    let name = i.to_string();
                    if self.forbidden_idents.contains(&name) {
                        self.report(
                            i.span().start().line,
                            format!("forbidden Tier A token '{name}'"),
                        );
                    }
                    flat.push(name);
                }
                TokenTree::Punct(p) => flat.push(p.as_char().to_string()),
                TokenTree::Literal(l) => {
                    let text = l.to_string();
                    if macro_name == "matches"
                        && self.test_depth == 0
                        && is_runtime_id_literal(text.trim_matches('"'))
                    {
                        self.report(
                            l.span().start().line,
                            "matches! against a literal runtime id (runtime_id is open; dispatch through RuntimeCapabilities)".to_string(),
                        );
                    }
                    flat.push(text);
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let test = has_test_attr(&node.attrs);
        self.test_depth += usize::from(test);
        visit::visit_item_mod(self, node);
        self.test_depth -= usize::from(test);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let test = has_test_attr(&node.attrs);
        self.test_depth += usize::from(test);
        visit::visit_item_fn(self, node);
        self.test_depth -= usize::from(test);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let test = has_test_attr(&node.attrs);
        self.test_depth += usize::from(test);
        visit::visit_item_impl(self, node);
        self.test_depth -= usize::from(test);
    }

    fn visit_ident(&mut self, node: &'ast syn::Ident) {
        let name = node.to_string();
        if self.forbidden_idents.contains(&name) {
            self.report(
                node.span().start().line,
                format!("forbidden Tier A token '{name}'"),
            );
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut leaves = Vec::new();
        flatten_use(&node.tree, &mut Vec::new(), &mut leaves);
        for leaf in leaves {
            if let Some(bad) = forbidden_path(&leaf) {
                self.report(
                    node.use_token.span.start().line,
                    format!("forbidden import '{}'", bad.join("::")),
                );
            }
        }
        visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segments: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        if let Some(bad) = forbidden_path(&segments) {
            let line = node
                .segments
                .first()
                .map_or(0, |s| s.ident.span().start().line);
            self.report(line, format!("forbidden path '{}'", bad.join("::")));
        }
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        self.scan_tokens(node.tokens.clone(), &name);
        visit::visit_macro(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        let test = has_test_attr(&node.attrs);
        if self.test_depth == 0 && !test {
            let runtime_variants: Vec<String> = node
                .variants
                .iter()
                .map(|v| {
                    v.ident
                        .to_string()
                        .chars()
                        .filter(char::is_ascii_alphanumeric)
                        .collect::<String>()
                        .to_ascii_lowercase()
                })
                .filter(|v| RUNTIME_VARIANT_NAMES.contains(&v.as_str()))
                .collect();
            if runtime_variants.len() >= 2 {
                self.report(
                    node.ident.span().start().line,
                    format!(
                        "enum '{}' closes the set of runtimes (variants {}); runtimes are open ids resolved through RuntimeCapabilities",
                        node.ident,
                        runtime_variants.join(", ")
                    ),
                );
            }
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        let comparison = matches!(node.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_));
        if self.test_depth == 0
            && comparison
            && (runtime_literal(&node.left) || runtime_literal(&node.right))
        {
            self.report(
                node.op.span().start().line,
                "comparison against a literal runtime id (runtime_id is open; dispatch through RuntimeCapabilities)".to_string(),
            );
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        if self.test_depth == 0 && pattern_names_runtime_id(&node.pat) {
            self.report(
                node.fat_arrow_token.span().start().line,
                "match arm on a literal runtime id (runtime_id is open; dispatch through RuntimeCapabilities)".to_string(),
            );
        }
        visit::visit_arm(self, node);
    }
}

/// Parses `text` and returns the source-rule violations, labelled with `file`.
pub fn check_source(file: &str, text: &str) -> Vec<String> {
    let parsed = match syn::parse_file(text) {
        Ok(f) => f,
        Err(e) => return vec![format!("{file}: cannot parse: {e}")],
    };
    let forbidden_idents = FORBIDDEN_IDENTS
        .iter()
        .map(|s| (*s).to_string())
        .chain(NOT_TIER_A.iter().map(|c| snake(c)))
        .collect();
    let mut scan = Scan {
        file,
        forbidden_idents,
        test_depth: 0,
        errors: Vec::new(),
    };
    scan.visit_file(&parsed);
    scan.errors
}

struct DriverNames<'a> {
    file: &'a str,
    errors: Vec<String>,
}

impl<'ast> Visit<'ast> for DriverNames<'_> {
    fn visit_ident(&mut self, node: &'ast syn::Ident) {
        if VMM_DRIVER_NAMES.iter().any(|name| node == name) {
            self.errors.push(format!(
                "{}:{}: '{node}' outside fabric-vmm; claim and release a VM through ExecutionRuntime",
                self.file,
                node.span().start().line
            ));
        }
    }
}

/// Parses `text` and returns where it names the driver trait of `core.kvm`, labelled with `file`.
pub fn check_driver_names(file: &str, text: &str) -> Vec<String> {
    let parsed = match syn::parse_file(text) {
        Ok(f) => f,
        Err(e) => return vec![format!("{file}: cannot parse: {e}")],
    };
    let mut names = DriverNames {
        file,
        errors: Vec::new(),
    };
    names.visit_file(&parsed);
    names.errors
}

/// Runs `check` on the path and text of every Rust source below `dir`.
fn scan_dir(
    root: &Path,
    dir: &Path,
    check: fn(&str, &str) -> Vec<String>,
    errors: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            errors.push(format!("{}: cannot read directory: {e}", dir.display()));
            return;
        }
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            scan_dir(root, &path, check, errors);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let label = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            match fs::read_to_string(&path) {
                Ok(text) => errors.extend(check(&label, &text)),
                Err(e) => errors.push(format!("{label}: {e}")),
            }
        }
    }
}

/// Runs every rule against the workspace at `root`.
pub fn run(root: &Path) -> Result<(), Vec<String>> {
    let meta = cargo_metadata::MetadataCommand::new()
        .manifest_path(root.join("Cargo.toml"))
        .no_deps()
        .exec()
        .map_err(|e| vec![format!("cargo_metadata failed: {e}")])?;
    let crates: Vec<CrateInfo> = meta
        .workspace_packages()
        .iter()
        .map(|p| CrateInfo {
            name: p.name.to_string(),
            dependencies: p
                .dependencies
                .iter()
                .map(|d| Dependency {
                    name: d.name.clone(),
                    from_git: d
                        .source
                        .as_ref()
                        .is_some_and(|source| source.starts_with("git+")),
                })
                .collect(),
            src_dir: p
                .manifest_path
                .as_std_path()
                .parent()
                .map_or_else(PathBuf::new, |d| d.join("src")),
        })
        .collect();
    let mut errors = check_crates(&crates);
    for c in crates
        .iter()
        .filter(|c| SOURCE_SCANNED.contains(&c.name.as_str()))
    {
        scan_dir(root, &c.src_dir, check_source, &mut errors);
    }
    // Rule 4 forbids the names in the crates that it scans, so this one skips them.
    for c in crates.iter().filter(|c| {
        let name = c.name.as_str();
        !VMM_DRIVER_USERS.contains(&name) && !SOURCE_SCANNED.contains(&name)
    }) {
        scan_dir(root, &c.src_dir, check_driver_names, &mut errors);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests;
