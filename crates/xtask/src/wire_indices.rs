//! The part of `xtask check-docs` that compares `docs/wire-indices.md` with the wire types that it lists.
//!
//! A CBOR index is a promise to every host and guest that runs another version: it never gets another meaning, not even after its variant is gone. Work on several branches takes indices of the same types, so the document also has those that a branch holds before it lands. The source has only the indices in use, so the document is the record of the others.

use crate::docs_md::{classify, heading_text, tables, Doc};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use syn::punctuated::Punctuated;
use syn::{Attribute, Fields, Item, Meta, Token};

pub const DOCUMENT: &str = "docs/wire-indices.md";

const CONTROL: &str = "crates/fabric-node/src/daemon.rs";
const LEASES: &str = "crates/fabric-node/src/failover.rs";
const GOSSIP: &str = "crates/fabric-node/src/daemon_m16.rs";
const GUEST: &str = "crates/fabric-schema/src/guest_rpc.rs";
const WORKER: &str = "crates/fabric-vmm/src/core_vmm/protocol.rs";

/// The types that the document lists, each with the file that has it: the requests and responses of the daemon, the guest and the VMM worker, and what hosts tell each other of themselves and of their leases.
const TYPES: &[(&str, &str)] = &[
    ("DaemonControlReq", CONTROL),
    ("DaemonControlResp", CONTROL),
    ("PeerFrameOp", CONTROL),
    ("PeerMeta", CONTROL),
    ("ClusterVmLease", LEASES),
    ("ClusterLeaseSyncPayload", GOSSIP),
    ("GuestAgentReq", GUEST),
    ("GuestAgentResp", GUEST),
    ("GuestFleetReq", GUEST),
    ("GuestFleetResp", GUEST),
    ("CoreVmmWorkerReq", WORKER),
    ("CoreVmmWorkerResp", WORKER),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// A variant or field of the source has it.
    Used,
    /// A branch that has not landed has it, for the issue that the row names.
    Reserved,
    /// A released version used it for something that is gone.
    Retired,
    /// Nothing ever used it.
    Free,
}

impl State {
    fn read(text: &str) -> Option<Self> {
        match text {
            "used" => Some(Self::Used),
            "retired" => Some(Self::Retired),
            "free" => Some(Self::Free),
            _ => {
                let (repository, number) = text.strip_prefix("reserved for ")?.split_once('#')?;
                let is_issue = repository.contains('/') && number.parse::<u32>().is_ok();
                is_issue.then_some(Self::Reserved)
            }
        }
    }
}

struct Row {
    line: usize,
    name: String,
    state: State,
}

/// The index in `#[n(1)]` or `#[cbor(n(1), ..)]`.
fn index_of(attributes: &[Attribute]) -> Option<u32> {
    let number = |meta: &Meta| match meta {
        Meta::List(list) if list.path.is_ident("n") => {
            list.parse_args::<syn::LitInt>().ok()?.base10_parse().ok()
        }
        _ => None,
    };
    attributes.iter().find_map(|attribute| {
        if attribute.path().is_ident("cbor") {
            let options = Punctuated::<Meta, Token![,]>::parse_terminated;
            let options = attribute.parse_args_with(options).ok()?;
            return options.iter().find_map(number);
        }
        number(&attribute.meta)
    })
}

/// The name of each index of the enum or struct `name` in `source`.
fn indices(source: &str, name: &str) -> Result<BTreeMap<u32, String>, String> {
    let file = syn::parse_file(source).map_err(|e| format!("cannot parse: {e}"))?;
    let members: Vec<(&[Attribute], String)> = file
        .items
        .iter()
        .find_map(|item| match item {
            Item::Enum(item) if item.ident == name => {
                let variants = item.variants.iter();
                Some(variants.map(|v| (&v.attrs[..], v.ident.to_string())).collect())
            }
            Item::Struct(item) if item.ident == name => match &item.fields {
                Fields::Named(fields) => {
                    let fields = fields.named.iter();
                    Some(fields.filter_map(|f| Some((&f.attrs[..], f.ident.as_ref()?.to_string()))).collect())
                }
                _ => None,
            },
            _ => None,
        })
        .ok_or_else(|| format!("no enum or struct `{name}` with names"))?;
    members
        .into_iter()
        .map(|(attributes, member)| {
            let index = index_of(attributes).ok_or_else(|| format!("`{name}::{member}` has no index"))?;
            Ok((index, member))
        })
        .collect()
}

/// The rows below the heading of each type, by index.
fn sections(doc: &Doc, out: &mut Vec<String>) -> BTreeMap<String, BTreeMap<u32, Row>> {
    let lines = classify(&doc.text);
    let mut found = BTreeMap::new();
    for table in tables(&lines) {
        let heading = lines[..table.header_line]
            .iter()
            .rev()
            .find_map(|line| heading_text(line.text));
        let name = heading.map_or_else(String::new, |(_, text)| text.replace('`', ""));
        let mut rows = BTreeMap::new();
        let mut last = None;
        for (line, cells) in table.rows {
            let mut complain = |message: String| out.push(format!("{}:{line}: [wire-indices] {message}", doc.rel));
            let [index, member, state] = cells.as_slice() else {
                complain("a row is an index, a name and a state".into());
                continue;
            };
            let (Ok(index), Some(state)) = (index.trim().parse::<u32>(), State::read(state.trim())) else {
                complain("a row starts with a number and ends with used, reserved for an issue, retired or free".into());
                continue;
            };
            let row = Row {
                line,
                name: member.trim().replace('`', ""),
                state,
            };
            if row.name.is_empty() != (state == State::Free) {
                complain(format!("index {index} has a name unless it is free"));
            }
            if last.is_some_and(|last| index != last + 1) {
                complain(format!("index {index} does not follow the one above it"));
            }
            last = Some(index);
            rows.insert(index, row);
        }
        if found.insert(name.clone(), rows).is_some() {
            out.push(format!("{}:{}: [wire-indices] a second table for `{name}`", doc.rel, table.header_line));
        }
    }
    found
}

/// Compares the table of `name` with `used`, what the source has.
fn compare(doc: &Doc, name: &str, rows: &BTreeMap<u32, Row>, used: &BTreeMap<u32, String>, out: &mut Vec<String>) {
    for (index, member) in used {
        match rows.get(index) {
            Some(row) if row.state == State::Used && row.name == *member => {}
            Some(row) => out.push(format!(
                "{}:{}: [wire-indices] `{name}` uses index {index} for `{member}`",
                doc.rel, row.line
            )),
            None => out.push(format!(
                "{}: [wire-indices] the table of `{name}` lacks index {index}, `{member}`",
                doc.rel
            )),
        }
    }
    for (index, row) in rows {
        if row.state == State::Used && !used.contains_key(index) {
            out.push(format!(
                "{}:{}: [wire-indices] `{name}` has no index {index}: if a release had it, it is retired",
                doc.rel, row.line
            ));
        }
    }
}

/// Compares `doc` with `types`, whose files `read` gives.
fn check(doc: &Doc, types: &[(&str, &str)], read: impl Fn(&str) -> Result<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut sections = sections(doc, &mut out);
    for (name, path) in types {
        match read(path).and_then(|source| indices(&source, name)) {
            Ok(used) => match sections.remove(*name) {
                Some(rows) => compare(doc, name, &rows, &used, &mut out),
                None => out.push(format!("{}: [wire-indices] no table for `{name}`", doc.rel)),
            },
            Err(e) => out.push(format!("{path}: [wire-indices] {e}")),
        }
    }
    for name in sections.keys() {
        out.push(format!("{}: [wire-indices] the table of `{name}` is of no type that is checked", doc.rel));
    }
    out
}

/// Compares the document of the workspace at `root` with its source.
pub fn run(root: &Path) -> Vec<String> {
    let read = |path: &str| fs::read_to_string(root.join(path)).map_err(|e| e.to_string());
    match read(DOCUMENT) {
        Ok(text) => check(&Doc::new(DOCUMENT, &text), TYPES, read),
        Err(e) => vec![format!("{DOCUMENT}: [wire-indices] {e}")],
    }
}

#[cfg(test)]
mod tests;
