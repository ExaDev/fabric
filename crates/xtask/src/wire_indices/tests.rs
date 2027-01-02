use super::*;

const SOURCE: &str = r#"
enum Other { #[n(0)] A }
/// Requests.
pub(crate) enum Req {
    #[n(0)]
    Status,
    /// With fields, whose indices are their own.
    #[cbor(n(1))]
    Boot { #[n(7)] name: String },
    #[n(4)]
    Stop(#[n(0)] u8),
}
pub struct Meta {
    #[n(1)]
    pub name: String,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub key: [u8; 32],
}
"#;

const DOCUMENTED: &str = "# Indices

## `Req`

| Index | Name | State |
|---|---|---|
| 0 | `Status` | used |
| 1 | `Boot` | used |
| 2 | `Reset` | retired |
| 3 | | free |
| 4 | `Stop` | used |
| 5 | `Move` | reserved for a/b#1 |

## `Meta`

| Index | Name | State |
|---|---|---|
| 1 | `name` | used |
| 2 | `key` | used |
";

fn violations(document: &str, source: &str) -> Vec<String> {
    let types = [("Req", "wire.rs"), ("Meta", "wire.rs")];
    check(&Doc::new("w.md", document), &types, |_| Ok(source.to_string()))
}

#[test]
fn a_document_that_has_every_index_passes() {
    assert_eq!(violations(DOCUMENTED, SOURCE), Vec::<String>::new());
}

/// Each change of the document or the source is found, and nothing else is.
#[test]
fn a_difference_is_found() {
    let document = |old: &str, new: &str| {
        assert!(DOCUMENTED.contains(old), "{old}");
        violations(&DOCUMENTED.replace(old, new), SOURCE)
    };
    let source = |old: &str, new: &str| {
        assert!(SOURCE.contains(old), "{old}");
        violations(DOCUMENTED, &SOURCE.replace(old, new))
    };
    let cases = [
        (source("Status", "State"), "uses index 0 for `State`"),
        (source("#[n(4)]", "#[n(2)]"), "uses index 2 for `Stop`"),
        (source("#[n(4)]", "#[n(3)]"), "uses index 3 for `Stop`"),
        (source("#[n(4)]", "#[n(5)]"), "uses index 5 for `Stop`"),
        (source("#[n(4)]", "#[n(6)]"), "lacks index 6, `Stop`"),
        (source("#[n(4)]\n", ""), "`Req::Stop` has no index"),
        (source("#[cbor(n(2), with", "#[cbor(n(3), with"), "lacks index 3, `key`"),
        (source("pub struct Meta", "pub struct Data"), "no enum or struct `Meta`"),
        (document("| 5 | `Move` | reserved for a/b#1 |", "| 5 | `Move` | used |"), "`Req` has no index 5"),
        (document("| 3 | | free |\n", ""), "index 4 does not follow"),
        (document("| 3 | | free |", "| 3 | | reserved for a/b#1 |"), "index 3 has a name unless"),
        (document("| 3 | | free |", "| 3 | `Halt` | free |"), "index 3 has a name unless"),
        (document("| 3 | | free |", "| 3 | `Halt` | planned |"), "a row starts with a number"),
        (document("reserved for a/b#1", "reserved"), "a row starts with a number"),
        (document("reserved for a/b#1", "reserved for later"), "a row starts with a number"),
        (document("## `Meta`", "## `Req`"), "a second table for `Req`"),
        (document("## `Meta`", "## `Meat`"), "no table for `Meta`"),
        (document("## `Meta`", "## `Meat`"), "`Meat` is of no type"),
    ];
    for (found, expected) in cases {
        assert!(found.iter().any(|v| v.contains(expected)), "{expected}: {found:#?}");
    }
}

#[test]
fn the_document_of_this_repository_has_the_indices_of_its_source() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert_eq!(run(&root), Vec::<String>::new());
}
