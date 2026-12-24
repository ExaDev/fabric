//! Minimal Markdown scanning shared by the documentation checks: fenced-code classification,
//! code-span stripping, ATX headings with GitHub anchor slugs, link targets and GFM tables.
//!
//! This is deliberately not a Markdown parser. It recognises exactly the constructs the checks
//! need and treats everything else as prose.

use std::collections::BTreeSet;

/// One Markdown document held in memory; `rel` is its `/`-separated path relative to the root.
pub struct Doc {
    pub rel: String,
    pub text: String,
}

impl Doc {
    pub fn new(rel: &str, text: &str) -> Self {
        Self {
            rel: rel.to_string(),
            text: text.to_string(),
        }
    }
}

/// What a physical line is, from the viewpoint of fenced code blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Class {
    Prose,
    /// An opening or closing fence line.
    Fence,
    /// A line inside a fenced block; `lang` is the lower-cased first word of the info string.
    Code {
        lang: String,
    },
}

/// A physical line with its one-based number and fence classification.
pub struct Line<'a> {
    pub no: usize,
    pub text: &'a str,
    pub class: Class,
}

fn fence_of(line: &str) -> Option<(char, usize, &str)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    if indent > 3 {
        return None;
    }
    let t = &line[indent..];
    let c = t.chars().next()?;
    if c != '`' && c != '~' {
        return None;
    }
    let n = t.chars().take_while(|&x| x == c).count();
    if n < 3 {
        return None;
    }
    let rest = &t[n..];
    if c == '`' && rest.contains('`') {
        return None;
    }
    Some((c, n, rest))
}

/// Splits `text` into classified lines.
pub fn classify(text: &str) -> Vec<Line<'_>> {
    let mut out = Vec::new();
    let mut open: Option<(char, usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let no = i + 1;
        match (open.take(), fence_of(raw)) {
            (None, Some((c, n, info))) => {
                let lang = info
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                open = Some((c, n, lang));
                out.push(Line {
                    no,
                    text: raw,
                    class: Class::Fence,
                });
            }
            (Some((oc, on, _)), Some((c, n, rest)))
                if c == oc && n >= on && rest.trim().is_empty() =>
            {
                out.push(Line {
                    no,
                    text: raw,
                    class: Class::Fence,
                });
            }
            (Some(block), _) => {
                out.push(Line {
                    no,
                    text: raw,
                    class: Class::Code {
                        lang: block.2.clone(),
                    },
                });
                open = Some(block);
            }
            (None, None) => out.push(Line {
                no,
                text: raw,
                class: Class::Prose,
            }),
        }
    }
    out
}

/// Blanks the contents of inline code spans (a backtick run closes only on a run of equal length),
/// keeping the delimiters so surrounding text keeps its shape. Returns the text outside spans, with
/// each span replaced by a single space.
pub fn strip_code_spans(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '`' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && chars[i] == '`' {
            i += 1;
        }
        let n = i - start;
        let mut j = i;
        let mut close = None;
        while j < chars.len() {
            if chars[j] == '`' {
                let s = j;
                while j < chars.len() && chars[j] == '`' {
                    j += 1;
                }
                if j - s == n {
                    close = Some(j);
                    break;
                }
            } else {
                j += 1;
            }
        }
        match close {
            Some(end) => {
                out.push(' ');
                i = end;
            }
            None => out.extend(&chars[start..i]),
        }
    }
    out
}

/// Byte ranges of the inline code spans of `line`: `(content_start, content_end, after_closing_run)`.
pub fn code_spans(line: &str) -> Vec<(usize, usize, usize)> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] == b'`' {
            i += 1;
        }
        let n = i - start;
        let mut j = i;
        let mut closed = false;
        while j < bytes.len() {
            if bytes[j] == b'`' {
                let s = j;
                while j < bytes.len() && bytes[j] == b'`' {
                    j += 1;
                }
                if j - s == n {
                    out.push((i, s, j));
                    i = j;
                    closed = true;
                    break;
                }
            } else {
                j += 1;
            }
        }
        if !closed {
            break;
        }
    }
    out
}

/// The ATX heading text of `line` (without the `#` markers and closing sequence), if it is one.
pub fn heading_text(line: &str) -> Option<(usize, String)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    if indent > 3 {
        return None;
    }
    let t = &line[indent..];
    let level = t.chars().take_while(|&c| c == '#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = &t[level..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let mut text = rest.trim();
    let without_closing = text.trim_end_matches('#');
    if without_closing.len() != text.len()
        && (without_closing.is_empty() || without_closing.ends_with(' '))
    {
        text = without_closing.trim_end();
    }
    Some((level, text.to_string()))
}

/// GitHub's anchor slug for heading text: inline link targets and backticks dropped, lower-cased,
/// everything except letters, digits, `-`, `_` and spaces removed, spaces becoming hyphens.
pub fn slug(heading: &str) -> String {
    let chars: Vec<char> = heading.chars().collect();
    let mut plain = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == ']' && chars.get(i + 1) == Some(&'(') {
            let mut depth = 0usize;
            let mut j = i + 1;
            while j < chars.len() {
                match chars[j] {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        plain.push(chars[i]);
        i += 1;
    }
    plain
        .chars()
        .filter(|&c| c != '`')
        .flat_map(char::to_lowercase)
        .filter(|&c| c.is_alphanumeric() || c == '-' || c == '_' || c == ' ')
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

/// Every anchor a document defines: heading slugs (duplicates get `-1`, `-2`, ...) and explicit
/// HTML `id="..."` / `name="..."` attributes.
pub fn anchors(lines: &[Line<'_>]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut seen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for l in lines.iter().filter(|l| l.class == Class::Prose) {
        if let Some((_, text)) = heading_text(l.text) {
            let base = slug(&text);
            let n = seen.entry(base.clone()).or_insert(0);
            out.insert(if *n == 0 { base } else { format!("{base}-{n}") });
            *n += 1;
        }
        for attr in ["id=\"", "name=\""] {
            let mut rest = l.text;
            while let Some(p) = rest.find(attr) {
                rest = &rest[p + attr.len()..];
                if let Some(end) = rest.find('"') {
                    out.insert(rest[..end].to_string());
                }
            }
        }
    }
    out
}

/// Link destinations on a prose line: inline `](dest)` and reference definitions `[x]: dest`.
/// Code spans are ignored.
pub fn link_targets(line: &str) -> Vec<String> {
    let text = strip_code_spans(line);
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < chars.len() {
        if chars[i] == ']' && chars[i + 1] == '(' {
            let mut j = i + 2;
            let mut depth = 1usize;
            let mut target = String::new();
            while j < chars.len() {
                let c = chars[j];
                if c == '(' {
                    depth += 1;
                } else if c == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if c.is_whitespace() && depth == 1 {
                    break;
                }
                target.push(c);
                j += 1;
            }
            let target = target
                .trim_start_matches('<')
                .trim_end_matches('>')
                .to_string();
            if !target.is_empty() {
                out.push(target);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    let t = text.trim_start_matches(' ');
    if text.len() - t.len() <= 3 && t.starts_with('[') {
        if let Some(p) = t.find("]:") {
            if let Some(dest) = t[p + 2..].split_whitespace().next() {
                out.push(
                    dest.trim_start_matches('<')
                        .trim_end_matches('>')
                        .to_string(),
                );
            }
        }
    }
    out
}

/// Splits one table row into cells: an optional leading and trailing pipe are dropped and only
/// unescaped pipes separate cells (GFM splits inside code spans too).
pub fn split_cells(row: &str) -> Vec<String> {
    let row = row.trim();
    let row = row.strip_prefix('|').unwrap_or(row);
    let trailing_backslashes = row.chars().rev().skip(1).take_while(|&c| c == '\\').count();
    let row = match row.strip_suffix('|') {
        Some(r) if trailing_backslashes % 2 == 0 => r,
        _ => row,
    };
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = row.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            cur.push(c);
            if let Some(&n) = chars.peek() {
                cur.push(n);
                chars.next();
            }
        } else if c == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

fn is_delimiter_row(line: &str) -> bool {
    if !line.contains('|') || !line.contains('-') {
        return false;
    }
    let cells = split_cells(line);
    !cells.is_empty()
        && cells.iter().all(|c| {
            let c = c.trim_matches(':');
            !c.is_empty() && c.chars().all(|x| x == '-')
        })
}

/// A GFM table: header, delimiter and body rows with their line numbers.
pub struct Table {
    pub header_line: usize,
    pub header: Vec<String>,
    pub delimiter: Vec<String>,
    pub rows: Vec<(usize, Vec<String>)>,
}

/// Finds every table in prose: a line containing a pipe followed by a delimiter row, then the
/// consecutive non-blank lines that contain a pipe.
pub fn tables(lines: &[Line<'_>]) -> Vec<Table> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < lines.len() {
        let (h, d) = (&lines[i], &lines[i + 1]);
        if h.class == Class::Prose
            && d.class == Class::Prose
            && h.text.contains('|')
            && is_delimiter_row(d.text)
        {
            let mut table = Table {
                header_line: h.no,
                header: split_cells(h.text),
                delimiter: split_cells(d.text),
                rows: Vec::new(),
            };
            let mut j = i + 2;
            while j < lines.len()
                && lines[j].class == Class::Prose
                && !lines[j].text.trim().is_empty()
                && lines[j].text.contains('|')
            {
                table.rows.push((lines[j].no, split_cells(lines[j].text)));
                j += 1;
            }
            out.push(table);
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_follow_github() {
        assert_eq!(
            slug("1. Executive Summary & Problem Statement"),
            "1-executive-summary--problem-statement"
        );
        assert_eq!(
            slug("Layer 2: `CasLeaseStore` Substrate"),
            "layer-2-casleasestore-substrate"
        );
        assert_eq!(
            slug("Formal 8-Axis Vector ($R_1 \\dots R_8$)"),
            "formal-8-axis-vector-r_1-dots-r_8"
        );
        assert_eq!(slug("A [link](https://x.org/a_(b)) here"), "a-link-here");
    }

    #[test]
    fn duplicate_headings_get_numeric_suffixes() {
        let text = "# A\n\n## Same\n\n## Same\n\n```\n## Not a heading\n```\n## Same\n";
        let lines = classify(text);
        let a = anchors(&lines);
        assert!(a.contains("same") && a.contains("same-1") && a.contains("same-2"));
        assert!(!a.contains("not-a-heading"));
    }

    #[test]
    fn fences_are_classified() {
        let lines = classify("a\n```mermaid\nx\n```\nb\n````\n```\n````\nc");
        let classes: Vec<_> = lines.iter().map(|l| l.class.clone()).collect();
        assert_eq!(classes[0], Class::Prose);
        assert_eq!(classes[1], Class::Fence);
        assert_eq!(
            classes[2],
            Class::Code {
                lang: "mermaid".into()
            }
        );
        assert_eq!(classes[3], Class::Fence);
        assert_eq!(classes[4], Class::Prose);
        assert_eq!(
            classes[6],
            Class::Code {
                lang: String::new()
            }
        );
        assert_eq!(classes[8], Class::Prose);
    }

    #[test]
    fn code_spans_are_removed_by_run_length() {
        assert_eq!(strip_code_spans("a `x(` b"), "a   b");
        assert_eq!(strip_code_spans("a ``x ` (`` b"), "a   b");
        assert_eq!(strip_code_spans("a ` b"), "a ` b");
        let line = "a `x` and ``y ` z`` end";
        let contents: Vec<&str> = code_spans(line)
            .iter()
            .map(|&(s, e, _)| &line[s..e])
            .collect();
        assert_eq!(contents, vec!["x", "y ` z"]);
    }

    #[test]
    fn link_targets_skip_code_and_balance_parens() {
        assert_eq!(
            link_targets("[a](#x) `[b](#y)` [c](https://e.org/a_(b)) [d](./f.md#z \"t\")"),
            vec!["#x", "https://e.org/a_(b)", "./f.md#z"]
        );
        assert_eq!(
            link_targets("[ref]: ./other.md#frag"),
            vec!["./other.md#frag"]
        );
    }

    #[test]
    fn cells_honour_escaped_pipes() {
        assert_eq!(
            split_cells("| a | b \\| c | `d` |"),
            vec!["a", "b \\| c", "`d`"]
        );
        assert_eq!(split_cells("a | b"), vec!["a", "b"]);
        assert_eq!(split_cells("| a | b \\|"), vec!["a", "b \\|"]);
    }

    #[test]
    fn tables_are_found_with_their_rows() {
        let text = "intro\n\n| a | b |\n|---|:-:|\n| 1 | 2 |\n| 3 |\n\nafter | pipe\n";
        let lines = classify(text);
        let t = tables(&lines);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].header_line, 3);
        assert_eq!(t[0].delimiter.len(), 2);
        assert_eq!(t[0].rows.len(), 2);
        assert_eq!(t[0].rows[1].1.len(), 1);
    }
}
