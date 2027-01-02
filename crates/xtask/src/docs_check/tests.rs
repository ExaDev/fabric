//! Each check is proved twice: the correct corpus raises nothing, and a seeded defect raises
//! exactly the check under test (`only`), so a check that stops firing fails its own test.

use super::*;
use crate::testutil::TempTree;

const ARCH_BODY: &str = "# Reference Architecture

**Table of Contents:**
- [1. Intro](#1-intro) · [2. Detail](#2-detail) · [3. Bibliography](#3-bibliography)

## 1. Intro

Layer text (with balanced parentheses) and a `code (span` with a stray paren.

| Name | Value |
|---|---|
| a | 1 |
| b \\| c | 2 |

## 2. Detail

### 2.1 Sub-part

```mermaid
stateDiagram-v2
    [*] --> Active : start (now)
    Active --> [*] : stop
```

```mermaid
flowchart TD
    A[\"Label (ok)\"] --> B
    B --> C; C --> D
```

Prior art such as `ExaDev/wire-mesh` [104] and ExaDev/cascade [105] is cited, never mapped.

## 3. Bibliography

104. `wire-mesh`: see `crates/x/src/lib.rs` and fabric-schema at https://example.com/docs/a (bibliography is exempt).
";

fn plan_for(arch: &str) -> String {
    format!(
        "# Plan

> **Architecture Baseline:** [architecture.md](./architecture.md#2-detail) (baseline sha256: `{}`)

## 1. Milestones

```mermaid
flowchart TD
    subgraph G
        M1_1[\"M1-1\"]
        M1_2[\"M1-2\"]
        M1_3[\"M1-3\"]
    end
    M1_1 --> M1_2
    M1_2 --> M1_3
    M1_1 --> M1_3
```

| Planned ID | Milestone | Blocked By | Blocks |
|---|---|---|---|
| **`M1-1`** | x | `—` | `M1-2`, `M1-3` |
| **`M1-2`** | y | `M1-1` | `M1-3` |
| **`M1-3`** | z | `M1-1`-`M1-2` | `M2-1` |

| Completed ID | Deliverable | Blocked By |
|---|---|---|
| **`M2-1` (`H1`)** | uses `fabric pool a\\|b` | `M1-3` |
",
        sha256_hex(arch.as_bytes())
    )
}

fn opts() -> Options {
    Options {
        workspace_crates: vec!["fabric-schema".into(), "fabric-node".into(), "xtask".into()],
        fleet_tokens: vec![],
    }
}

fn corpus(arch: &str, plan: &str) -> Vec<Doc> {
    vec![Doc::new(ARCHITECTURE, arch), Doc::new(PLAN, plan)]
}

fn good() -> Vec<Doc> {
    corpus(ARCH_BODY, &plan_for(ARCH_BODY))
}

/// Violations of a corpus whose architecture text is `arch` and whose plan pins that exact text.
fn arch_violations(arch: &str) -> Vec<String> {
    check_corpus(&corpus(arch, &plan_for(arch)), &opts())
}

fn plan_violations(plan: &str) -> Vec<String> {
    check_corpus(&corpus(ARCH_BODY, plan), &opts())
}

/// Asserts every violation belongs to `check` and at least one mentions `needle`.
fn only(violations: &[String], check: &str, needle: &str) {
    assert!(
        !violations.is_empty(),
        "expected a [{check}] violation, got none"
    );
    let tag = format!("[{check}]");
    assert!(
        violations.iter().all(|v| v.contains(&tag)),
        "unexpected checks fired: {violations:#?}"
    );
    assert!(
        violations.iter().any(|v| v.contains(needle)),
        "no violation mentions {needle:?}: {violations:#?}"
    );
}

fn arch_with(extra: &str) -> String {
    ARCH_BODY.replace("## 2. Detail\n", &format!("## 2. Detail\n\n{extra}\n"))
}

#[test]
fn correct_corpus_raises_nothing() {
    assert_eq!(check_corpus(&good(), &opts()), Vec::<String>::new());
}

// ---- corpus and pin ----

#[test]
fn missing_required_documents_fail() {
    let v = check_corpus(&[Doc::new(PLAN, &plan_for(ARCH_BODY))], &opts());
    assert!(
        v.iter()
            .any(|m| m.starts_with(ARCHITECTURE) && m.contains("[corpus]")),
        "{v:#?}"
    );
}

#[test]
fn pin_mismatch_fails() {
    let v = check_corpus(
        &corpus(
            &format!("{ARCH_BODY}\nedited after pinning\n"),
            &plan_for(ARCH_BODY),
        ),
        &opts(),
    );
    only(&v, PIN_CHECK, "does not match");
}

#[test]
fn pin_missing_fails() {
    let plan = plan_for(ARCH_BODY).replace("baseline sha256:", "baseline digest:");
    only(
        &plan_violations(&plan),
        PIN_CHECK,
        "no `baseline sha256:` pin",
    );
}

#[test]
fn malformed_pin_fails() {
    let pinned = sha256_hex(ARCH_BODY.as_bytes());
    for bad in [
        pinned.to_uppercase(),
        pinned[..63].to_string(),
        format!("{pinned}0"),
    ] {
        let plan = plan_for(ARCH_BODY).replace(&pinned, &bad);
        only(&plan_violations(&plan), PIN_CHECK, "64-digit");
    }
}

#[test]
fn sha256_matches_the_standard_vector() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

// ---- agnosticism ----

#[test]
fn agnostic_flags_workspace_crates_in_both_spellings() {
    only(
        &arch_violations(&arch_with("Implemented by `fabric-node`.")),
        AGNOSTIC_CHECK,
        "workspace crate `fabric-node`",
    );
    only(
        &arch_violations(&arch_with("See fabric_schema::cose for it.")),
        AGNOSTIC_CHECK,
        "workspace crate `fabric-schema`",
    );
    only(
        &arch_violations(&arch_with("Run xtask to check.")),
        AGNOSTIC_CHECK,
        "`xtask`",
    );
}

#[test]
fn agnostic_flags_repository_paths_and_files() {
    for (text, needle) in [
        ("Lives in `crates/x/lib`.", "crates/"),
        ("Edit .github/workflows today.", ".github/"),
        ("Pinned in Cargo.lock.", "Cargo.lock"),
        ("Defined in `clock.rs`.", "Rust source file"),
        ("See docs/implementation-plan for it.", "docs/"),
    ] {
        only(&arch_violations(&arch_with(text)), AGNOSTIC_CHECK, needle);
    }
}

#[test]
fn agnostic_allows_system_paths_urls_and_unrelated_words() {
    let ok = arch_with("Uses `/var/run/docker.sock`, `/dev/kvm`, `fs/fuse/iomode.c`, https://example.com/docs/x and a token-bucket/CoDel scheme, plus a src=1 dst=2 pair and the word cascade.");
    assert_eq!(arch_violations(&ok), Vec::<String>::new());
}

#[test]
fn agnostic_flags_uncited_siblings_but_allows_cited_comparisons() {
    only(
        &arch_violations(&arch_with("Built on `ExaDev/wire-mesh` directly.")),
        AGNOSTIC_CHECK,
        "`wire-mesh`",
    );
    only(
        &arch_violations(&arch_with("Built on ExaDev/cascade directly.")),
        AGNOSTIC_CHECK,
        "`cascade`",
    );
    only(
        &arch_violations(&arch_with("Uses `remexec` for it.")),
        AGNOSTIC_CHECK,
        "`remexec`",
    );
    assert_eq!(
        arch_violations(&arch_with(
            "A comparison *(comparable to `Mearman/linkd` [103])* only."
        )),
        Vec::<String>::new()
    );
}

#[test]
fn agnostic_does_not_exempt_a_cited_workspace_crate() {
    only(
        &arch_violations(&arch_with("Cf. `fabric-schema` [12].")),
        AGNOSTIC_CHECK,
        "workspace crate",
    );
}

#[test]
fn agnostic_scans_fenced_diagrams() {
    let seeded = ARCH_BODY.replace("A[\"Label (ok)\"]", "A[\"fabric-node (ok)\"]");
    only(&arch_violations(&seeded), AGNOSTIC_CHECK, "workspace crate");
}

#[test]
fn agnostic_exempts_only_the_bibliography() {
    // The good corpus already carries crate, path and file names inside its bibliography entry.
    assert!(ARCH_BODY.contains("fabric-schema at https://"));
    assert_eq!(check_corpus(&good(), &opts()), Vec::<String>::new());
    let moved = ARCH_BODY
        .replace("## 3. Bibliography", "## 3. Appendix")
        .replace(
            "[3. Bibliography](#3-bibliography)",
            "[3. Appendix](#3-appendix)",
        );
    only(&arch_violations(&moved), AGNOSTIC_CHECK, "names");
}

#[test]
fn agnostic_does_not_apply_to_the_plan() {
    let plan = format!(
        "{}\nThe plan maps `fabric-schema` to `crates/fabric-schema/src/lib.rs`.\n",
        plan_for(ARCH_BODY)
    );
    assert_eq!(plan_violations(&plan), Vec::<String>::new());
}

// ---- privacy ----

#[test]
fn privacy_flags_host_addresses_in_internal_ranges() {
    for addr in [
        "10.1.2.3",
        "172.16.0.9",
        "172.31.255.1",
        "192.168.1.20",
        "169.254.7.7",
        "100.64.1.1",
        "10.0.0.5/24",
    ] {
        let seeded = arch_with(&format!("Reach the node at {addr} directly."));
        only(
            &arch_violations(&seeded),
            PRIVACY_CHECK,
            "internal-range host address",
        );
    }
}

#[test]
fn privacy_allows_documentation_ranges_cidr_blocks_loopback_and_versions() {
    let ok = arch_with("Use 192.0.2.7, 198.51.100.1, 203.0.113.9, 127.0.0.1, 8.8.8.8, 172.32.0.1, the ranges 169.254.0.0/16, 100.64.0.0/10, 10.0.0.0/8, and version 10.15.7 or 1.2.3.4.5.");
    assert_eq!(arch_violations(&ok), Vec::<String>::new());
}

#[test]
fn privacy_flags_personal_paths_and_private_hostnames() {
    for text in [
        "Edit /Users/someone/project now.",
        "Edit `/home/someone/x`.",
        "Reach box.local first.",
        "Reach node-1.ts.net first.",
        "Reach nas.lan first.",
    ] {
        only(&arch_violations(&arch_with(text)), PRIVACY_CHECK, "");
    }
}

#[test]
fn privacy_allows_generic_mentions_and_urls() {
    let ok = arch_with("mDNS uses `.local`, the user home is ~/.cache, and see https://example.com/news/home/2020 or fabric.internal.");
    assert_eq!(arch_violations(&ok), Vec::<String>::new());
}

#[test]
fn privacy_applies_to_every_document_and_to_operator_tokens() {
    let mut docs = good();
    docs.push(Doc::new(
        "docs/research/notes.md",
        "# Notes\n\nSeen on /Users/someone/x.\n",
    ));
    only(
        &check_corpus(&docs, &opts()),
        PRIVACY_CHECK,
        "docs/research/notes.md:3",
    );

    let mut o = opts();
    o.fleet_tokens = vec!["Exampletoken".into()];
    let docs = corpus(
        &arch_with("The exampletoken host."),
        &plan_for(&arch_with("The exampletoken host.")),
    );
    let v = check_corpus(&docs, &o);
    only(&v, PRIVACY_CHECK, "entry 1");
    assert!(
        v.iter().all(|m| !m.to_lowercase().contains("exampletoken")),
        "the token must not be echoed: {v:?}"
    );
}

// ---- tables ----

#[test]
fn table_header_delimiter_mismatch_fails() {
    let seeded = arch_with("| A | B | C |\n|---|---|\n| 1 | 2 | 3 |");
    only(
        &arch_violations(&seeded),
        TABLE_CHECK,
        "delimiter row has 2",
    );
}

#[test]
fn table_row_with_wrong_cell_count_fails() {
    for row in ["| 1 |", "| 1 | 2 | 3 |"] {
        let seeded = arch_with(&format!("| A | B |\n|---|---|\n{row}"));
        only(&arch_violations(&seeded), TABLE_CHECK, "header has 2");
    }
}

#[test]
fn table_unescaped_pipe_in_a_code_span_is_a_defect_and_escaped_is_fine() {
    only(
        &arch_violations(&arch_with("| A | B |\n|---|---|\n| `x|y` | 2 |")),
        TABLE_CHECK,
        "row has 3",
    );
    assert_eq!(
        arch_violations(&arch_with("| A | B |\n|---|---|\n| `x\\|y` | 2 |")),
        Vec::<String>::new()
    );
}

// ---- anchors ----

#[test]
fn anchor_to_a_missing_heading_fails() {
    only(
        &arch_violations(&arch_with("See [x](#no-such-heading).")),
        ANCHOR_CHECK,
        "#no-such-heading",
    );
}

#[test]
fn anchor_slugs_and_duplicate_headings_resolve() {
    let ok =
        arch_with("See [a](#21-sub-part), [b](#2-detail) and [c](#2-detail-1).\n\n## 2. Detail");
    assert_eq!(arch_violations(&ok), Vec::<String>::new());
    let broken = arch_with("See [c](#2-detail-2).");
    only(&arch_violations(&broken), ANCHOR_CHECK, "#2-detail-2");
}

#[test]
fn anchor_links_inside_code_are_ignored() {
    assert_eq!(
        arch_violations(&arch_with(
            "Text `[x](#nope)` here.\n\n```\n[y](#nope)\n```"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn anchor_cross_document_links_are_resolved() {
    let mut docs = good();
    docs.push(Doc::new(
        "docs/research/a.md",
        "# A\n\nSee [arch](../architecture.md#1-intro) and [gone](../missing.md).",
    ));
    only(
        &check_corpus(&docs, &opts()),
        ANCHOR_CHECK,
        "missing document `docs/missing.md`",
    );
    let plan = plan_for(ARCH_BODY).replace("architecture.md#2-detail", "architecture.md#nope");
    only(&plan_violations(&plan), ANCHOR_CHECK, "#nope");
}

// ---- Mermaid ----

#[test]
fn state_diagram_semicolon_fails_but_flowchart_semicolon_is_fine() {
    let seeded = ARCH_BODY.replace("Active --> [*] : stop", "Active --> [*] : stop; then wait");
    only(&arch_violations(&seeded), STATE_CHECK, "stateDiagram-v2");
    assert_eq!(
        arch_violations(ARCH_BODY),
        Vec::<String>::new(),
        "the flowchart block carries a semicolon"
    );
}

#[test]
fn state_diagram_check_survives_comments_and_plain_state_diagram() {
    let seeded = ARCH_BODY
        .replace("stateDiagram-v2\n", "%% note\nstateDiagram\n")
        .replace("start (now)", "start; now");
    only(&arch_violations(&seeded), STATE_CHECK, "stateDiagram-v2");
}

// ---- parentheses ----

#[test]
fn parens_unbalanced_prose_fails_and_code_spans_and_list_markers_are_ignored() {
    only(
        &arch_violations(&arch_with("An open (paren with no close.")),
        PARENS_CHECK,
        "unbalanced",
    );
    only(
        &arch_violations(&arch_with("A close) before open (")),
        PARENS_CHECK,
        "unbalanced",
    );
    assert_eq!(
        arch_violations(&arch_with("1) first item with `(` in code\n\n2) second")),
        Vec::<String>::new()
    );
}

#[test]
fn parens_unbalanced_mermaid_label_fails() {
    let seeded = ARCH_BODY.replace("Label (ok)", "Label (open");
    only(&arch_violations(&seeded), PARENS_CHECK, "Mermaid");
}

// ---- milestone DAG ----

#[test]
fn dag_undefined_blocker_fails() {
    let plan = plan_for(ARCH_BODY).replace("| `M1-3` |\n", "| `M1-3`, `M9-9` |\n");
    only(
        &plan_violations(&plan),
        DAG_CHECK,
        "`M9-9`, which no table defines",
    );
}

#[test]
fn dag_cycle_fails() {
    // Also keep Blocks columns and the diagram consistent so only the cycle is reported.
    let plan = plan_for(ARCH_BODY)
        .replace(
            "| **`M1-1`** | x | `—` | `M1-2`, `M1-3` |",
            "| **`M1-1`** | x | `M1-3` | `M1-2`, `M1-3` |",
        )
        .replace(
            "    M1_1 --> M1_3\n",
            "    M1_1 --> M1_3\n    M1_3 --> M1_1\n",
        )
        .replace(
            "| **`M1-3`** | z | `M1-1`-`M1-2` | `M2-1` |",
            "| **`M1-3`** | z | `M1-1`-`M1-2` | `M1-1`, `M2-1` |",
        );
    let v = plan_violations(&plan);
    assert!(v.iter().any(|m| m.contains("blocker cycle")), "{v:#?}");
}

#[test]
fn dag_self_block_and_duplicate_ids_fail() {
    let plan = plan_for(ARCH_BODY).replace(
        "| **`M1-2`** | y | `M1-1` | `M1-3` |",
        "| **`M1-2`** | y | `M1-1`, `M1-2` | `M1-3` |",
    );
    assert!(plan_violations(&plan)
        .iter()
        .any(|m| m.contains("blocked by itself")));
    let dup = format!("{}\n| Planned ID | Milestone | Blocked By |\n|---|---|---|\n| **`M1-1`** | again | `—` |\n", plan_for(ARCH_BODY));
    assert!(plan_violations(&dup)
        .iter()
        .any(|m| m.contains("defined twice")));
}

#[test]
fn dag_blocked_by_and_blocks_must_agree() {
    let plan = plan_for(ARCH_BODY).replace(
        "| **`M1-1`** | x | `—` | `M1-2`, `M1-3` |",
        "| **`M1-1`** | x | `—` | `M1-2` |",
    );
    assert!(
        plan_violations(&plan)
            .iter()
            .any(|m| m.contains("does not list it under Blocks")),
        "{:#?}",
        plan_violations(&plan)
    );
    let plan = plan_for(ARCH_BODY).replace(
        "| **`M1-2`** | y | `M1-1` | `M1-3` |",
        "| **`M1-2`** | y | `M1-1` | `M1-3`, `M2-1` |",
    );
    assert!(
        plan_violations(&plan)
            .iter()
            .any(|m| m.contains("is not Blocked By")),
        "{:#?}",
        plan_violations(&plan)
    );
}

#[test]
fn dag_diagram_edges_must_match_the_table() {
    let missing_edge = plan_for(ARCH_BODY).replace("    M1_1 --> M1_3\n", "");
    only(
        &plan_violations(&missing_edge),
        DAG_CHECK,
        "has no edge `M1-1` -> `M1-3`",
    );
    let invented = plan_for(ARCH_BODY).replace(
        "    M1_1 --> M1_3\n",
        "    M1_1 --> M1_3\n    M1_3 --> M1_2\n",
    );
    assert!(plan_violations(&invented)
        .iter()
        .any(|m| m.contains("diagram edge `M1-3` -> `M1-2` has no matching Blocked By")));
}

#[test]
fn dag_ranges_expand_in_blocker_cells() {
    assert_eq!(
        ids_in_cell("`M22-1`–`M22-4`, `S3`"),
        ["M22-1", "M22-2", "M22-3", "M22-4", "S3"]
    );
    assert_eq!(
        ids_in_cell("`M14–M18` *(Closed)*, `ExaDev/fabric#1`"),
        Vec::<String>::new()
    );
}

// ---- the filesystem driver ----

#[test]
fn run_reads_every_markdown_document_under_docs() {
    let t = TempTree::new("docs-run");
    t.write(ARCHITECTURE, ARCH_BODY);
    t.write(PLAN, &plan_for(ARCH_BODY));
    t.write("docs/research/notes.md", "# Notes\n");
    t.write("docs/research/image.txt", "ignored\n");
    assert_eq!(run(t.root(), &opts()), Ok(()));

    t.write("docs/research/bad.md", "# Bad\n\n| a | b |\n|---|\n");
    let err = run(t.root(), &opts()).expect_err("seeded table defect");
    assert!(
        err.iter()
            .any(|m| m.starts_with("docs/research/bad.md:") && m.contains("[table]")),
        "{err:#?}"
    );
}

// ---- the operator fleet-identifier list ----

#[test]
fn an_unset_list_is_skipped_and_the_skip_is_reported() {
    let list = resolve_fleet_list(None, false).expect("an optional list may be absent");
    assert_eq!(list, FleetList::Skipped);
    let line = list.check().report_line();
    assert!(line.contains("SKIPPED"), "{line}");
    assert!(line.contains(FLEET_IDENTIFIERS_FILE_ENV), "{line}");
    assert!(line.contains(REQUIRE_FLEET_LIST_ENV), "{line}");
}

#[test]
fn a_required_list_that_is_unset_fails() {
    let err = resolve_fleet_list(None, true).expect_err("required but unset");
    assert!(err.contains(FLEET_IDENTIFIERS_FILE_ENV), "{err}");
    assert!(err.contains("required"), "{err}");
}

#[test]
fn the_list_is_required_by_the_flag_or_by_exactly_one() {
    assert!(fleet_list_required(true, None));
    assert!(fleet_list_required(false, Some(OsStr::new("1"))));
    for env in [None, Some(""), Some("0"), Some("true"), Some("11")] {
        assert!(
            !fleet_list_required(false, env.map(OsStr::new)),
            "{env:?} must not require the list"
        );
    }
}

#[test]
fn a_supplied_list_is_enforced_against_every_document() {
    let t = TempTree::new("fleet-list");
    t.write(
        "fleet.txt",
        "# operator list\n\n  Exampletoken  \nSecondtoken\n",
    );
    let file = t.root().join("fleet.txt");
    let list = resolve_fleet_list(Some(file.as_os_str()), false).expect("readable list");
    assert_eq!(list.check(), FleetCheck::Enforced { entries: 2 });
    assert!(list.check().report_line().contains("2 identifiers"));
    let FleetList::Entries(fleet_tokens) = list else {
        panic!("a supplied list must not be skipped");
    };
    assert_eq!(fleet_tokens, ["Exampletoken", "Secondtoken"]);

    let o = Options { fleet_tokens, ..opts() };
    only(
        &check_corpus(
            &corpus(
                &arch_with("The exampletoken host."),
                &plan_for(&arch_with("The exampletoken host.")),
            ),
            &o,
        ),
        PRIVACY_CHECK,
        "entry 1",
    );
    assert_eq!(check_corpus(&good(), &o), Vec::<String>::new());
}

#[test]
fn a_required_list_that_is_supplied_passes_and_one_naming_nothing_fails() {
    let t = TempTree::new("fleet-list-empty");
    t.write("fleet.txt", "Exampletoken\n");
    t.write("empty.txt", "# comments only\n\n");
    let file = t.root().join("fleet.txt");
    assert!(resolve_fleet_list(Some(file.as_os_str()), true).is_ok());

    let empty = t.root().join("empty.txt");
    for required in [false, true] {
        let err = resolve_fleet_list(Some(empty.as_os_str()), required)
            .expect_err("a list naming nothing checks nothing");
        assert!(err.contains("no identifier"), "{err}");
    }
    let missing = t.root().join("missing.txt");
    assert!(resolve_fleet_list(Some(missing.as_os_str()), false).is_err());
}

/// The list can only reach CI as a repository secret, so the workflow must write it to a file, point
/// the variable at that file and do so before `check-docs` runs.
#[test]
fn the_ci_workflow_supplies_the_list_from_the_secret_before_check_docs() {
    let ci = fs::read_to_string(crate::workspace_root().join(".github/workflows/ci.yml"))
        .expect("read ci.yml");
    let write = ci
        .find("secrets.FABRIC_FLEET_IDENTIFIERS")
        .expect("ci.yml reads the FABRIC_FLEET_IDENTIFIERS secret");
    let export = ci
        .find(&format!("{FLEET_IDENTIFIERS_FILE_ENV}="))
        .expect("ci.yml exports the list file variable");
    let run = ci
        .find("xtask -- check-docs")
        .expect("ci.yml runs check-docs");
    assert!(write < run && export < run, "the list must be written before check-docs runs");
    assert!(
        ci[write..run].contains("-n \"$FLEET_IDENTIFIERS\""),
        "the variable is set only when the secret is non-empty"
    );
}
