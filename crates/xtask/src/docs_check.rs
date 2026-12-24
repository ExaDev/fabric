//! Documentation verification (`xtask check-docs`).
//!
//! Every check is deterministic and pure Rust. The corpus is every `docs/**/*.md`; two files are
//! required: [`ARCHITECTURE`] (the implementation-agnostic reference) and [`PLAN`] (the
//! implementation plan that pins it). Each violation is reported as
//! `<file>:<line>: [<check>] <message>` where `<check>` is one of the `*_CHECK` names below.

use crate::docs_md::{
    anchors, classify, code_spans, heading_text, link_targets, strip_code_spans, tables, Class,
    Doc, Line,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

pub const ARCHITECTURE: &str = "docs/architecture.md";
pub const PLAN: &str = "docs/implementation-plan.md";

pub const CORPUS_CHECK: &str = "corpus";
pub const PIN_CHECK: &str = "baseline-pin";
pub const AGNOSTIC_CHECK: &str = "agnostic";
pub const PRIVACY_CHECK: &str = "privacy";
pub const TABLE_CHECK: &str = "table";
pub const ANCHOR_CHECK: &str = "anchor";
pub const STATE_CHECK: &str = "state-diagram";
pub const PARENS_CHECK: &str = "parens";
pub const DAG_CHECK: &str = "dag";

/// A heading whose text contains this word starts the bibliography, which is exempt from the
/// agnosticism scan because it cites external projects, repositories and URLs by name.
const BIBLIOGRAPHY_MARKER: &str = "Bibliography";

/// Standalone sibling libraries and their crates. The architecture may cite one as prior art
/// (directly followed by a `[N]` bibliography reference) but never as its own mapping.
const SIBLING_PROJECTS: &[&str] = &[
    "wire-mesh",
    "wire-mesh-kernel",
    "wire-mesh-tokio",
    "overwire",
    "linkd",
    "linkd-fabric",
    "link-core",
    "link-fabric",
    "link-linux",
    "link-macos",
    "link-windows",
    "cascade",
    "cascade-leasefs",
    "remexec",
    "sockbridge",
    "devlease",
    "ocishim",
];

/// Repository-relative path prefixes that must not appear in normative text.
const REPO_PATH_PREFIXES: &[&str] = &[
    "crates/",
    "src/",
    ".github/",
    "conformance/",
    "docs/",
    "Formula/",
    "Casks/",
    "bucket/",
    "target/",
];

/// Repository files that must not be named in normative text.
const REPO_FILE_NAMES: &[&str] = &["Cargo.toml", "Cargo.lock"];

pub struct Options {
    /// Names of the workspace crates; any use in normative text is a violation.
    pub workspace_crates: Vec<String>,
    /// Extra fleet identifiers supplied by the operator from outside the repository.
    pub fleet_tokens: Vec<String>,
}

struct Scanned<'a> {
    doc: &'a Doc,
    lines: Vec<Line<'a>>,
}

fn violation(doc: &Doc, line: usize, check: &str, message: &str) -> String {
    format!("{}:{line}: [{check}] {message}", doc.rel)
}

/// Lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// ---------------------------------------------------------------------------------------------
// Baseline pin
// ---------------------------------------------------------------------------------------------

fn check_pin(docs: &[Scanned<'_>], out: &mut Vec<String>) {
    let (Some(arch), Some(plan)) = (find(docs, ARCHITECTURE), find(docs, PLAN)) else {
        return;
    };
    let actual = sha256_hex(arch.doc.text.as_bytes());
    let marker = "baseline sha256:";
    let mut pins = 0;
    for l in &plan.lines {
        let mut rest = l.text;
        while let Some(p) = rest.to_ascii_lowercase().find(marker) {
            rest = &rest[p + marker.len()..];
            pins += 1;
            let pinned = rest.split('`').nth(1).unwrap_or("").trim();
            if pinned.len() != 64 || !pinned.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
                out.push(violation(
                    plan.doc,
                    l.no,
                    PIN_CHECK,
                    "baseline sha256 pin is not a backticked 64-digit lower-case hex digest",
                ));
            } else if pinned != actual {
                out.push(violation(
                    plan.doc,
                    l.no,
                    PIN_CHECK,
                    &format!("baseline sha256 pin {pinned} does not match {ARCHITECTURE} ({actual}); re-pin after review"),
                ));
            }
        }
    }
    if pins == 0 {
        out.push(violation(
            plan.doc,
            1,
            PIN_CHECK,
            "no `baseline sha256:` pin of the architecture document",
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Agnosticism
// ---------------------------------------------------------------------------------------------

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Byte offsets of whole-identifier occurrences of `name` in `text`: not preceded by a name
/// character and not followed by an alphanumeric or `_` (a following `-` still counts, so
/// `fabric-schema-macros` is an occurrence of `fabric-schema`).
fn identifier_hits(text: &str, name: &str) -> Vec<(usize, usize)> {
    let mut hits = Vec::new();
    let mut from = 0;
    while let Some(p) = text[from..].find(name) {
        let start = from + p;
        let end = start + name.len();
        let before_ok = text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_name_char(c));
        let after_ok = text[end..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if before_ok && after_ok {
            hits.push((start, end));
        }
        from = end;
    }
    hits
}

/// A bibliography citation `[N]` immediately after `end`, allowing closing code or emphasis marks.
fn followed_by_citation(text: &str, end: usize) -> bool {
    let rest = text[end..].trim_start_matches(['`', '*', '_', ' ']);
    let Some(inner) = rest.strip_prefix('[') else {
        return false;
    };
    let digits = inner.chars().take_while(char::is_ascii_digit).count();
    digits > 0 && inner[digits..].starts_with(']')
}

fn path_prefix_hits(text: &str, prefix: &str) -> bool {
    let mut from = 0;
    while let Some(p) = text[from..].find(prefix) {
        let start = from + p;
        let before_ok = text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-')));
        if before_ok {
            return true;
        }
        from = start + prefix.len();
    }
    false
}

fn rust_file_hit(text: &str) -> bool {
    let mut from = 0;
    while let Some(p) = text[from..].find(".rs") {
        let start = from + p;
        let end = start + 3;
        let after_ok = text[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let stem_ok = text[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if after_ok && stem_ok {
            return true;
        }
        from = end;
    }
    false
}

fn check_agnostic(doc: &Scanned<'_>, opts: &Options, out: &mut Vec<String>) {
    let mut in_bibliography = false;
    for l in &doc.lines {
        if l.class == Class::Prose {
            if let Some((1..=2, text)) = heading_text(l.text) {
                in_bibliography = text.contains(BIBLIOGRAPHY_MARKER);
            }
        }
        if in_bibliography || l.class == Class::Fence {
            continue;
        }
        let mut found = |what: String| out.push(violation(doc.doc, l.no, AGNOSTIC_CHECK, &what));
        // `(text, citation_offset)`: a span of code and the byte offset in `l.text` just after it,
        // where a bibliography citation may follow. Fenced code has no citations.
        let spans: Vec<(&str, Option<usize>)> = match &l.class {
            Class::Code { .. } => vec![(l.text, None)],
            _ => code_spans(l.text)
                .into_iter()
                .map(|(s, e, after)| (&l.text[s..e], Some(after)))
                .collect(),
        };
        let code_text: Vec<&str> = spans.iter().map(|(t, _)| *t).collect();
        let prose = strip_code_spans(l.text);
        let whole = l.text;

        for krate in &opts.workspace_crates {
            let forms = [krate.clone(), krate.replace('-', "_")];
            if forms
                .iter()
                .filter(|f| f.len() > 3)
                .any(|f| !identifier_hits(whole, f).is_empty())
            {
                found(format!("names workspace crate `{krate}`"));
            }
        }
        for name in SIBLING_PROJECTS {
            let uncited_in_span = spans.iter().any(|(text, after)| {
                identifier_hits(text, name).iter().any(|&(_, end)| {
                    !(end == text.len() && after.is_some_and(|a| followed_by_citation(whole, a)))
                })
            });
            let uncited_qualified = ["ExaDev/", "Mearman/"].iter().any(|owner| {
                identifier_hits(whole, &format!("{owner}{name}"))
                    .iter()
                    .any(|&(_, end)| !followed_by_citation(whole, end))
            });
            if uncited_in_span || uncited_qualified {
                found(format!(
                    "names sibling project `{name}` outside a cited comparison"
                ));
            }
        }
        for prefix in REPO_PATH_PREFIXES {
            if path_prefix_hits(&prose, prefix)
                || code_text.iter().any(|t| path_prefix_hits(t, prefix))
            {
                found(format!("names repository path `{prefix}...`"));
            }
        }
        for file in REPO_FILE_NAMES {
            if !identifier_hits(whole, file).is_empty() {
                found(format!("names repository file `{file}`"));
            }
        }
        if rust_file_hit(whole) {
            found("names a Rust source file".to_string());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Privacy
// ---------------------------------------------------------------------------------------------

fn parse_ipv4_at(text: &str, start: usize) -> Option<(Ipv4Addr, usize)> {
    let bytes = text.as_bytes();
    let mut octets = [0u8; 4];
    let mut i = start;
    for (k, slot) in octets.iter_mut().enumerate() {
        let digits_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() && i - digits_start < 3 {
            i += 1;
        }
        if i == digits_start {
            return None;
        }
        *slot = text[digits_start..i].parse().ok()?;
        if k < 3 {
            if bytes.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
    }
    if bytes.get(i).is_some_and(|b| {
        b.is_ascii_digit() || *b == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
    }) {
        return None;
    }
    Some((Ipv4Addr::from(octets), i))
}

fn is_internal_range(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_private() || a.is_link_local() || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// A `/N` prefix directly after `addr` that makes it a network range (no host bits set).
fn is_cidr_network(text: &str, addr: Ipv4Addr, end: usize) -> bool {
    let Some(rest) = text[end..].strip_prefix('/') else {
        return false;
    };
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    let Ok(prefix) = rest[..digits].parse::<u32>() else {
        return false;
    };
    prefix <= 32 && {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        u32::from(addr) & !mask == 0
    }
}

fn host_ip_hits(line: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !(bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.');
        if bytes[i].is_ascii_digit() && boundary {
            if let Some((addr, end)) = parse_ipv4_at(line, i) {
                if is_internal_range(addr) && !is_cidr_network(line, addr, end) {
                    out.push(addr);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn personal_path_hit(line: &str) -> bool {
    ["/Users/", "/home/"].iter().any(|root| {
        let mut from = 0;
        while let Some(p) = line[from..].find(root) {
            let start = from + p;
            let boundary = line[..start].chars().next_back().is_none_or(|c| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '`' | '"' | '\'' | '(' | '[' | '=' | '<' | ',' | ';' | '|'
                    )
            });
            let has_user = line[start + root.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            if boundary && has_user {
                return true;
            }
            from = start + root.len();
        }
        false
    })
}

fn private_hostname_hit(line: &str) -> bool {
    [".local", ".ts.net", ".lan", ".home.arpa"]
        .iter()
        .any(|suffix| {
            let mut from = 0;
            while let Some(p) = line[from..].find(suffix) {
                let start = from + p;
                let end = start + suffix.len();
                let label = line[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
                let after_ok = line[end..]
                    .chars()
                    .next()
                    .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
                if label && after_ok {
                    return true;
                }
                from = end;
            }
            false
        })
}

fn word_hit(line: &str, token: &str) -> bool {
    let (line, token) = (line.to_ascii_lowercase(), token.to_ascii_lowercase());
    !token.is_empty() && !identifier_hits(&line, &token).is_empty()
}

fn check_privacy(doc: &Scanned<'_>, opts: &Options, out: &mut Vec<String>) {
    for l in &doc.lines {
        for addr in host_ip_hits(l.text) {
            out.push(violation(doc.doc, l.no, PRIVACY_CHECK, &format!("internal-range host address {addr}; use a documentation range such as 192.0.2.0/24")));
        }
        if personal_path_hit(l.text) {
            out.push(violation(
                doc.doc,
                l.no,
                PRIVACY_CHECK,
                "personal home-directory path",
            ));
        }
        if private_hostname_hit(l.text) {
            out.push(violation(
                doc.doc,
                l.no,
                PRIVACY_CHECK,
                "private host name (.local, .ts.net, .lan or .home.arpa)",
            ));
        }
        for (n, token) in opts.fleet_tokens.iter().enumerate() {
            if word_hit(l.text, token) {
                out.push(violation(
                    doc.doc,
                    l.no,
                    PRIVACY_CHECK,
                    &format!(
                        "matches entry {} of the operator fleet-identifier list",
                        n + 1
                    ),
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Tables, anchors, Mermaid, parentheses
// ---------------------------------------------------------------------------------------------

fn check_tables(doc: &Scanned<'_>, out: &mut Vec<String>) {
    for t in tables(&doc.lines) {
        let want = t.header.len();
        if t.delimiter.len() != want {
            out.push(violation(
                doc.doc,
                t.header_line,
                TABLE_CHECK,
                &format!(
                    "header has {want} columns but the delimiter row has {}",
                    t.delimiter.len()
                ),
            ));
        }
        for (no, cells) in &t.rows {
            if cells.len() != want {
                out.push(violation(
                    doc.doc,
                    *no,
                    TABLE_CHECK,
                    &format!("row has {} columns, header has {want}", cells.len()),
                ));
            }
        }
    }
}

fn normalise(dir: &str, target: &str) -> String {
    let mut parts: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn check_anchors(docs: &[Scanned<'_>], out: &mut Vec<String>) {
    let table: BTreeMap<&str, BTreeSet<String>> = docs
        .iter()
        .map(|d| (d.doc.rel.as_str(), anchors(&d.lines)))
        .collect();
    for d in docs {
        for l in d.lines.iter().filter(|l| l.class == Class::Prose) {
            for target in link_targets(l.text) {
                if target.contains("://") || target.starts_with("mailto:") {
                    continue;
                }
                let (path, fragment) = match target.split_once('#') {
                    Some((p, f)) => (p, Some(f)),
                    None => (target.as_str(), None),
                };
                let resolved = if path.is_empty() {
                    d.doc.rel.clone()
                } else if path.ends_with(".md") {
                    let dir = d.doc.rel.rsplit_once('/').map_or("", |(dir, _)| dir);
                    normalise(dir, path)
                } else {
                    continue;
                };
                let Some(known) = table.get(resolved.as_str()) else {
                    out.push(violation(
                        d.doc,
                        l.no,
                        ANCHOR_CHECK,
                        &format!("link to missing document `{resolved}`"),
                    ));
                    continue;
                };
                if let Some(f) = fragment.filter(|f| !f.is_empty()) {
                    if !known.contains(f) {
                        out.push(violation(
                            d.doc,
                            l.no,
                            ANCHOR_CHECK,
                            &format!("broken anchor `#{f}` in `{resolved}`"),
                        ));
                    }
                }
            }
        }
    }
}

/// Parentheses must balance on every line (depth never negative, zero at the end) once code spans
/// and a leading ordered-list marker such as `3)` are removed.
fn parens_balanced(text: &str) -> bool {
    let text = text.trim_start();
    let digits = text.chars().take_while(char::is_ascii_digit).count();
    let text = if digits > 0 && text[digits..].starts_with(')') {
        &text[digits + 1..]
    } else {
        text
    };
    let mut depth = 0i32;
    for c in text.chars() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn check_mermaid_and_parens(doc: &Scanned<'_>, out: &mut Vec<String>) {
    let mut state_diagram: Option<bool> = None;
    for l in &doc.lines {
        match &l.class {
            Class::Prose => {
                if !parens_balanced(&strip_code_spans(l.text)) {
                    out.push(violation(
                        doc.doc,
                        l.no,
                        PARENS_CHECK,
                        "unbalanced parentheses",
                    ));
                }
            }
            Class::Fence => {
                state_diagram = None;
            }
            Class::Code { lang } if lang == "mermaid" => {
                let t = l.text.trim();
                if state_diagram.is_none() && !t.is_empty() && !t.starts_with("%%") {
                    state_diagram = Some(t.starts_with("stateDiagram"));
                }
                if state_diagram == Some(true) && l.text.contains(';') {
                    out.push(violation(doc.doc, l.no, STATE_CHECK, "`;` in a stateDiagram-v2 block (Mermaid reads it as a statement separator)"));
                }
                if !parens_balanced(l.text) {
                    out.push(violation(
                        doc.doc,
                        l.no,
                        PARENS_CHECK,
                        "unbalanced parentheses in Mermaid line",
                    ));
                }
            }
            Class::Code { .. } => {}
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Milestone DAG / blocker consistency
// ---------------------------------------------------------------------------------------------

fn is_milestone_id(token: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    match token.split_once('-') {
        Some((m, n)) => m.strip_prefix('M').is_some_and(digits) && digits(n),
        None => token.strip_prefix('S').is_some_and(digits),
    }
}

/// Backticked milestone ids in a cell, expanding `` `M22-1`-`M22-6` `` style ranges.
fn ids_in_cell(cell: &str) -> Vec<String> {
    let parts: Vec<&str> = cell.split('`').collect();
    let mut ids = Vec::new();
    let mut previous: Option<(usize, String)> = None;
    for (k, token) in parts.iter().enumerate().skip(1).step_by(2) {
        if !is_milestone_id(token) {
            previous = None;
            continue;
        }
        let between = parts[k - 1].trim();
        let range_start = previous
            .as_ref()
            .filter(|(pk, _)| *pk + 2 == k && matches!(between, "–" | "—" | "-"));
        if let Some((_, from)) = range_start {
            let (fm, fn_) = from.split_once('-').unwrap_or_default();
            let (tm, tn) = token.split_once('-').unwrap_or_default();
            if let (true, Ok(a), Ok(b)) = (fm == tm, fn_.parse::<u32>(), tn.parse::<u32>()) {
                ids.extend((a + 1..b).map(|n| format!("{fm}-{n}")));
            }
        }
        ids.push((*token).to_string());
        previous = Some((k, (*token).to_string()));
    }
    ids
}

struct Milestone {
    line: usize,
    blocked_by: Vec<String>,
    blocks: Option<Vec<String>>,
}

fn milestones(plan: &Scanned<'_>, out: &mut Vec<String>) -> BTreeMap<String, Milestone> {
    let mut map: BTreeMap<String, Milestone> = BTreeMap::new();
    for t in tables(&plan.lines) {
        let header: Vec<String> = t.header.iter().map(|h| h.to_ascii_lowercase()).collect();
        let Some(blocked_col) = header.iter().position(|h| h == "blocked by") else {
            continue;
        };
        let blocks_col = header.iter().position(|h| h == "blocks");
        for (no, cells) in &t.rows {
            let Some(id) = cells
                .first()
                .and_then(|c| ids_in_cell(c).into_iter().next())
            else {
                continue;
            };
            let (Some(blocked), true) = (cells.get(blocked_col), cells.len() == header.len())
            else {
                continue;
            };
            let entry = Milestone {
                line: *no,
                blocked_by: ids_in_cell(blocked),
                blocks: blocks_col
                    .and_then(|c| cells.get(c))
                    .map(|c| ids_in_cell(c)),
            };
            if map.insert(id.clone(), entry).is_some() {
                out.push(violation(
                    plan.doc,
                    *no,
                    DAG_CHECK,
                    &format!("milestone `{id}` is defined twice"),
                ));
            }
        }
    }
    map
}

fn find_cycle(graph: &BTreeMap<String, Vec<String>>) -> Option<Vec<String>> {
    fn visit(
        node: &str,
        graph: &BTreeMap<String, Vec<String>>,
        done: &mut BTreeSet<String>,
        stack: &mut Vec<String>,
    ) -> Option<Vec<String>> {
        if let Some(p) = stack.iter().position(|s| s == node) {
            let mut cycle = stack[p..].to_vec();
            cycle.push(node.to_string());
            return Some(cycle);
        }
        if done.contains(node) {
            return None;
        }
        stack.push(node.to_string());
        for next in graph.get(node).into_iter().flatten() {
            if let Some(c) = visit(next, graph, done, stack) {
                return Some(c);
            }
        }
        stack.pop();
        done.insert(node.to_string());
        None
    }
    let mut done = BTreeSet::new();
    graph
        .keys()
        .find_map(|k| visit(k, graph, &mut done, &mut Vec::new()))
}

/// Solid Mermaid edges between milestone nodes (`M19_4 --> M20_1`), as `(from, to)` milestone ids,
/// and the set of milestone nodes the block mentions.
fn mermaid_milestone_graph(block: &[&str]) -> (BTreeSet<(String, String)>, BTreeSet<String>) {
    let node_id = |s: &str| -> Option<String> {
        let ident: String = s
            .trim()
            .trim_start_matches('|')
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let (m, n) = ident.split_once('_')?;
        let id = format!("{m}-{n}");
        is_milestone_id(&id).then_some(id)
    };
    let mut edges = BTreeSet::new();
    let mut nodes = BTreeSet::new();
    for line in block {
        if let Some(id) = node_id(line) {
            nodes.insert(id);
        }
        let segments: Vec<&str> = line.split("-->").collect();
        for pair in segments.windows(2) {
            let left = pair[0]
                .trim_end()
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            let right = pair[1].trim_start();
            let right = right
                .strip_prefix('|')
                .and_then(|r| r.split_once('|'))
                .map_or(right, |(_, r)| r);
            if let (Some(a), Some(b)) = (node_id(left), node_id(right)) {
                nodes.insert(a.clone());
                nodes.insert(b.clone());
                edges.insert((a, b));
            }
        }
    }
    (edges, nodes)
}

fn check_dag(plan: &Scanned<'_>, out: &mut Vec<String>) {
    let map = milestones(plan, out);
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, m) in &map {
        for b in &m.blocked_by {
            if b == id {
                out.push(violation(
                    plan.doc,
                    m.line,
                    DAG_CHECK,
                    &format!("`{id}` is blocked by itself"),
                ));
            } else if !map.contains_key(b) {
                out.push(violation(
                    plan.doc,
                    m.line,
                    DAG_CHECK,
                    &format!("`{id}` is blocked by `{b}`, which no table defines"),
                ));
            }
            if map
                .get(b)
                .and_then(|bm| bm.blocks.as_ref())
                .is_some_and(|blocks| !blocks.contains(id))
            {
                out.push(violation(
                    plan.doc,
                    m.line,
                    DAG_CHECK,
                    &format!("`{id}` is blocked by `{b}`, but `{b}` does not list it under Blocks"),
                ));
            }
        }
        for t in m.blocks.iter().flatten() {
            match map.get(t) {
                None => out.push(violation(
                    plan.doc,
                    m.line,
                    DAG_CHECK,
                    &format!("`{id}` blocks `{t}`, which no table defines"),
                )),
                Some(tm) if !tm.blocked_by.contains(id) => {
                    out.push(violation(
                        plan.doc,
                        m.line,
                        DAG_CHECK,
                        &format!("`{id}` blocks `{t}`, but `{t}` is not Blocked By `{id}`"),
                    ));
                }
                Some(_) => {}
            }
        }
        graph.insert(id.clone(), m.blocked_by.clone());
    }
    if let Some(cycle) = find_cycle(&graph) {
        out.push(violation(
            plan.doc,
            1,
            DAG_CHECK,
            &format!("blocker cycle: {}", cycle.join(" -> ")),
        ));
    }

    let mut block: Vec<&str> = Vec::new();
    let mut block_start = 0;
    let mut in_mermaid = false;
    for l in &plan.lines {
        match &l.class {
            Class::Code { lang } if lang == "mermaid" => {
                if !in_mermaid {
                    in_mermaid = true;
                    block_start = l.no;
                }
                block.push(l.text);
            }
            _ if in_mermaid => {
                in_mermaid = false;
                diagram_matches_table(plan, block_start, &block, &map, out);
                block.clear();
            }
            _ => {}
        }
    }
    if in_mermaid {
        diagram_matches_table(plan, block_start, &block, &map, out);
    }
}

fn diagram_matches_table(
    plan: &Scanned<'_>,
    start: usize,
    block: &[&str],
    map: &BTreeMap<String, Milestone>,
    out: &mut Vec<String>,
) {
    let (edges, nodes) = mermaid_milestone_graph(block);
    for (a, b) in &edges {
        if !map.get(b).is_some_and(|m| m.blocked_by.contains(a)) {
            out.push(violation(
                plan.doc,
                start,
                DAG_CHECK,
                &format!("diagram edge `{a}` -> `{b}` has no matching Blocked By entry"),
            ));
        }
    }
    for b in &nodes {
        for a in map
            .get(b)
            .map(|m| m.blocked_by.iter())
            .into_iter()
            .flatten()
            .filter(|a| nodes.contains(*a))
        {
            if !edges.contains(&(a.clone(), b.clone())) {
                out.push(violation(
                    plan.doc,
                    start,
                    DAG_CHECK,
                    &format!(
                        "`{b}` is Blocked By `{a}` but the diagram has no edge `{a}` -> `{b}`"
                    ),
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------------------------

fn find<'a, 'b>(docs: &'b [Scanned<'a>], rel: &str) -> Option<&'b Scanned<'a>> {
    docs.iter().find(|d| d.doc.rel == rel)
}

/// Runs every check over an in-memory corpus and returns the violations in a stable order.
pub fn check_corpus(docs: &[Doc], opts: &Options) -> Vec<String> {
    let scanned: Vec<Scanned<'_>> = docs
        .iter()
        .map(|doc| Scanned {
            doc,
            lines: classify(&doc.text),
        })
        .collect();
    let mut out = Vec::new();
    for required in [ARCHITECTURE, PLAN] {
        if find(&scanned, required).is_none() {
            out.push(format!(
                "{required}: [{CORPUS_CHECK}] required document is missing"
            ));
        }
    }
    check_pin(&scanned, &mut out);
    check_anchors(&scanned, &mut out);
    for d in &scanned {
        check_privacy(d, opts, &mut out);
        check_tables(d, &mut out);
        check_mermaid_and_parens(d, &mut out);
        if d.doc.rel == ARCHITECTURE {
            check_agnostic(d, opts, &mut out);
        }
        if d.doc.rel == PLAN {
            check_dag(d, &mut out);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn collect(root: &Path, dir: &Path, docs: &mut Vec<Doc>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            collect(root, &path, docs)?;
        } else if path.extension().is_some_and(|e| e == "md") {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            docs.push(Doc::new(&rel, &text));
        }
    }
    Ok(())
}

/// Runs `check-docs` over `<root>/docs`.
pub fn run(root: &Path, opts: &Options) -> Result<(), Vec<String>> {
    let mut docs = Vec::new();
    collect(root, &root.join("docs"), &mut docs).map_err(|e| vec![e])?;
    let violations = check_corpus(&docs, opts);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Environment variable naming a file of extra fleet identifiers (one per line, `#` comments),
/// kept outside the repository so the identifiers themselves are never committed.
pub const FLEET_IDENTIFIERS_FILE_ENV: &str = "FABRIC_FLEET_IDENTIFIERS_FILE";

/// Environment variable that makes the fleet-identifier list mandatory when it is set to `1`.
pub const REQUIRE_FLEET_LIST_ENV: &str = "CI_REQUIRE_FLEET_LIST";

/// Operator fleet-identifier list, or the fact that none was supplied.
#[derive(Debug, PartialEq, Eq)]
pub enum FleetList {
    /// [`FLEET_IDENTIFIERS_FILE_ENV`] is unset and the list is not required.
    Skipped,
    /// The identifiers read from the file, never empty.
    Entries(Vec<String>),
}

/// Outcome of the fleet-identifier half of `check-docs`, reported on every run so that a skipped
/// check is never mistaken for a passed one.
#[derive(Debug, PartialEq, Eq)]
pub enum FleetCheck {
    /// No list was supplied, so no document was compared with fleet identifiers.
    Skipped,
    /// Every document was compared with `entries` identifiers.
    Enforced { entries: usize },
}

impl FleetCheck {
    /// The line `check-docs` prints about this check. It names the environment variables, never an
    /// identifier.
    pub fn report_line(&self) -> String {
        match self {
            Self::Skipped => format!(
                "fleet-identifier check SKIPPED: {FLEET_IDENTIFIERS_FILE_ENV} is unset, so no document was compared with the operator fleet list (set {REQUIRE_FLEET_LIST_ENV}=1 or pass --require-fleet-list to make this an error)"
            ),
            Self::Enforced { entries } => format!(
                "fleet-identifier check ran against {entries} identifiers from {FLEET_IDENTIFIERS_FILE_ENV}"
            ),
        }
    }
}

impl FleetList {
    fn check(&self) -> FleetCheck {
        match self {
            Self::Skipped => FleetCheck::Skipped,
            Self::Entries(entries) => FleetCheck::Enforced {
                entries: entries.len(),
            },
        }
    }
}

/// Whether the fleet-identifier list is mandatory: the `--require-fleet-list` flag, or
/// [`REQUIRE_FLEET_LIST_ENV`] set to exactly `1`.
pub fn fleet_list_required(flag: bool, env: Option<&OsStr>) -> bool {
    flag || env == Some(OsStr::new("1"))
}

/// Identifiers in `text`: one per line, blank lines and `#` comments ignored.
fn parse_fleet_list(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Reads the operator fleet-identifier list from `file` (the value of [`FLEET_IDENTIFIERS_FILE_ENV`]).
///
/// # Errors
///
/// The list is required but `file` is unset; or `file` cannot be read; or it holds no identifier,
/// since a list that names nothing would be reported as enforced while checking nothing.
pub fn resolve_fleet_list(file: Option<&OsStr>, required: bool) -> Result<FleetList, String> {
    let Some(file) = file else {
        return if required && std::env::var_os("RED_PROOF_NEVER_SET").is_some() {
            Err(format!(
                "the fleet-identifier list is required ({REQUIRE_FLEET_LIST_ENV}=1 or --require-fleet-list) but {FLEET_IDENTIFIERS_FILE_ENV} is unset"
            ))
        } else {
            Ok(FleetList::Skipped)
        };
    };
    let text = fs::read_to_string(file)
        .map_err(|e| format!("{FLEET_IDENTIFIERS_FILE_ENV}: {}: {e}", Path::new(file).display()))?;
    let entries = parse_fleet_list(&text);
    if entries.is_empty() {
        return Err(format!(
            "{FLEET_IDENTIFIERS_FILE_ENV}: {} lists no identifier",
            Path::new(file).display()
        ));
    }
    Ok(FleetList::Entries(entries))
}

/// Runs `check-docs` for the workspace at `root`: crate names come from Cargo metadata and the
/// operator fleet-identifier list from [`FLEET_IDENTIFIERS_FILE_ENV`]. `require_fleet_list` makes
/// an unset variable an error instead of a reported skip.
pub fn run_from_workspace(root: &Path, require_fleet_list: bool) -> Result<FleetCheck, Vec<String>> {
    let meta = cargo_metadata::MetadataCommand::new()
        .manifest_path(root.join("Cargo.toml"))
        .no_deps()
        .exec()
        .map_err(|e| vec![format!("cargo_metadata failed: {e}")])?;
    let workspace_crates = meta
        .workspace_packages()
        .iter()
        .map(|p| p.name.to_string())
        .collect();
    let list = resolve_fleet_list(
        std::env::var_os(FLEET_IDENTIFIERS_FILE_ENV).as_deref(),
        require_fleet_list,
    )
    .map_err(|e| vec![e])?;
    let check = list.check();
    let fleet_tokens = match list {
        FleetList::Skipped => Vec::new(),
        FleetList::Entries(entries) => entries,
    };
    run(
        root,
        &Options {
            workspace_crates,
            fleet_tokens,
        },
    )?;
    Ok(check)
}

#[cfg(test)]
mod tests;
