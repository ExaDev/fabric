//! Every rule has a case that passes and a seeded violation that fails only that rule.

use super::*;

fn registry(name: &str) -> Dependency {
    Dependency {
        name: name.to_string(),
        from_git: false,
    }
}

fn workspace(overrides: &[(&str, &[&str])]) -> Vec<CrateInfo> {
    TIER_A
        .iter()
        .chain(NOT_TIER_A)
        .map(|name| CrateInfo {
            name: (*name).to_string(),
            dependencies: overrides
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, deps)| deps.iter().map(|d| registry(d)).collect())
                .unwrap_or_default(),
            src_dir: PathBuf::new(),
        })
        .collect()
}

fn one(errors: Vec<String>, needle: &str) {
    assert_eq!(errors.len(), 1, "{errors:#?}");
    assert!(errors[0].contains(needle), "{errors:#?}");
}

// ---- classification ----

#[test]
fn classified_workspace_with_ordinary_dependencies_passes() {
    let ws = workspace(&[
        (
            "fabric-sched",
            &["fabric-schema", "fabric-traits", "blake3", "serde", "tokio"],
        ),
        ("fabric-node", &["libc", "fabric-vmm", "devlease", "aya"]),
    ]);
    assert_eq!(check_crates(&ws), Vec::<String>::new());
}

#[test]
fn an_unclassified_workspace_crate_fails() {
    let mut ws = workspace(&[]);
    ws.push(CrateInfo {
        name: "fabric-new".into(),
        dependencies: vec![],
        src_dir: PathBuf::new(),
    });
    one(check_crates(&ws), "'fabric-new' is not classified");
}

#[test]
fn a_classified_crate_missing_from_the_workspace_fails() {
    let mut ws = workspace(&[]);
    ws.retain(|c| c.name != "fabric-oci");
    one(
        check_crates(&ws),
        "classified crate 'fabric-oci' is not in the workspace",
    );
}

#[test]
fn the_two_lists_are_disjoint() {
    assert!(TIER_A.iter().all(|c| !NOT_TIER_A.contains(c)));
    assert!(SOURCE_SCANNED.iter().all(|c| TIER_A.contains(c)));
    assert!(OTEL_SDK_EXEMPT
        .1
        .iter()
        .all(|d| DENIED_EXTERNAL.contains(d)));
    assert!(TIER_A.contains(&OTEL_SDK_EXEMPT.0));
    assert!(LIBRARY_COMPOSERS
        .iter()
        .chain(COMPOSER_USERS)
        .all(|c| NOT_TIER_A.contains(c)));
}

// ---- dependencies ----

#[test]
fn tier_a_may_not_depend_on_a_non_tier_a_workspace_crate() {
    for dep in NOT_TIER_A {
        one(
            check_crates(&workspace(&[("fabric-control", &[dep])])),
            &format!("forbidden crate '{dep}'"),
        );
    }
}

#[test]
fn a_crate_that_gets_the_rest_injected_depends_on_the_contracts_only() {
    for name in PORTS_ONLY {
        assert_eq!(check_crates(&workspace(&[(name, CONTRACTS)])), Vec::<String>::new());
        for dep in TIER_A.iter().chain(NOT_TIER_A).filter(|dep| !CONTRACTS.contains(dep)) {
            one(check_crates(&workspace(&[(name, &[dep])])), &format!("crate '{name}' depends on '{dep}'"));
        }
    }
}

#[test]
fn only_a_composer_depends_on_a_library() {
    for name in TIER_A.iter().chain(NOT_TIER_A) {
        for library in LIBRARIES {
            let errors = check_crates(&workspace(&[(name, &[library])]));
            if LIBRARY_COMPOSERS.contains(name) {
                assert_eq!(errors, Vec::<String>::new(), "{name} -> {library}");
            } else {
                one(
                    errors,
                    &format!("'{name}' depends on the standalone library '{library}'"),
                );
            }
        }
    }
}

#[test]
fn a_git_dependency_is_a_library_whatever_its_name() {
    let mut crates = workspace(&[]);
    let vmm = crates.iter_mut().find(|c| c.name == "fabric-vmm").unwrap();
    vmm.dependencies.push(Dependency {
        name: "a-new-library".into(),
        from_git: true,
    });
    one(
        check_crates(&crates),
        "the standalone library 'a-new-library'",
    );
}

#[test]
fn a_composer_is_used_only_from_the_top() {
    for composer in LIBRARY_COMPOSERS {
        for name in TIER_A
            .iter()
            .chain(NOT_TIER_A)
            .filter(|name| *name != composer)
        {
            let errors = check_crates(&workspace(&[(name, &[composer])]));
            if LIBRARY_COMPOSERS.contains(name) || COMPOSER_USERS.contains(name) {
                assert_eq!(errors, Vec::<String>::new(), "{name} -> {composer}");
            } else {
                one(errors, composer);
            }
        }
    }
}

/// The traits-only crates of Architecture Section 3.3 stay outside the exemptions.
#[test]
fn the_crates_that_use_the_traits_are_no_composers() {
    for name in [
        "fabric-control",
        "fabric-proxy",
        "fabric-sched",
        "fabric-checkpoint",
        "fabric-adopt",
        "fabric-vmm",
    ] {
        assert!(!LIBRARY_COMPOSERS.contains(&name) && !COMPOSER_USERS.contains(&name));
    }
}

#[test]
fn every_tier_a_crate_rejects_every_denied_external_crate_except_the_otel_exemption() {
    for tier_a in TIER_A {
        for dep in DENIED_EXTERNAL {
            let errors = check_crates(&workspace(&[(tier_a, &[dep])]));
            let exempt = *tier_a == OTEL_SDK_EXEMPT.0 && OTEL_SDK_EXEMPT.1.contains(dep);
            assert_eq!(errors.is_empty(), exempt, "{tier_a} -> {dep}: {errors:#?}");
        }
    }
}

#[test]
fn the_otel_exemption_is_per_crate_and_per_dependency() {
    assert_eq!(
        check_crates(&workspace(&[(
            "fabric-otel",
            &["opentelemetry_sdk", "opentelemetry-otlp", "tonic", "prost"]
        )])),
        Vec::<String>::new()
    );
    one(
        check_crates(&workspace(&[(
            "fabric-otel",
            &["opentelemetry_sdk", "libc"],
        )])),
        "'libc'",
    );
    one(
        check_crates(&workspace(&[("fabric-proxy", &["opentelemetry_sdk"])])),
        "'opentelemetry_sdk'",
    );
    one(
        check_crates(&workspace(&[("fabric-control", &["opentelemetry-otlp"])])),
        "'opentelemetry-otlp'",
    );
    one(
        check_crates(&workspace(&[("fabric-proxy", &["tonic"])])),
        "'tonic'",
    );
    one(
        check_crates(&workspace(&[("fabric-schema", &["prost"])])),
        "'prost'",
    );
}

#[test]
fn proxy_and_otel_are_covered() {
    assert!(TIER_A.contains(&"fabric-proxy") && TIER_A.contains(&"fabric-otel"));
    assert!(SOURCE_SCANNED.contains(&"fabric-proxy") && SOURCE_SCANNED.contains(&"fabric-otel"));
}

// ---- source: forbidden tokens ----

#[test]
fn forbidden_identifiers_in_code_fail_but_comments_and_strings_do_not() {
    one(
        check_source("a.rs", "fn f(d: &dyn VmmDriver) {}"),
        "'VmmDriver'",
    );
    one(
        check_source("a.rs", "struct S { r: Box<dyn ContainerRuntime> }"),
        "'ContainerRuntime'",
    );
    one(
        check_source("a.rs", "use fabric_oci::Thing;"),
        "'fabric_oci'",
    );
    one(
        check_source("a.rs", "fn f() { fabric_vmm::go(); }"),
        "'fabric_vmm'",
    );
    one(
        check_source(
            "a.rs",
            "fn f() { let _ = format!(\"{}\", ContainerRuntime); }",
        ),
        "'ContainerRuntime'",
    );
    let quiet = "// VmmDriver and ContainerRuntime and fabric_oci\n/// docs: fabric_vmm\nfn f() -> &'static str { \"VmmDriver ContainerRuntime std::time::Instant\" }";
    assert_eq!(check_source("a.rs", quiet), Vec::<String>::new());
}

#[test]
fn non_monotonic_sleepless_clocks_fail_in_every_syntactic_position() {
    for src in [
        "use std::time::Instant;",
        "use std::time::{Duration, Instant};",
        "use std::time::*;",
        "fn f() { let _ = std::time::Instant::now(); }",
        "fn f(_: tokio::time::Instant) {}",
        "use tokio::time::Instant as Clock;",
        "fn f() { println!(\"{:?}\", std::time::Instant::now()); }",
    ] {
        let errors = check_source("a.rs", src);
        assert!(!errors.is_empty(), "{src}");
        assert!(
            errors.iter().all(|e| e.contains("forbidden")),
            "{src}: {errors:#?}"
        );
    }
    assert_eq!(
        check_source(
            "a.rs",
            "use std::time::{Duration, SystemTime}; fn f(_: std::time::Duration) {}"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn forbidden_tokens_are_not_exempt_under_cfg_test() {
    one(
        check_source("a.rs", "#[cfg(test)] mod t { fn f(_: &dyn VmmDriver) {} }"),
        "'VmmDriver'",
    );
}

// ---- source: closed runtime enums ----

#[test]
fn a_closed_runtime_enum_fails() {
    one(
        check_source("a.rs", "pub enum Runtime { Kvm, Vmm, Vz }"),
        "closes the set of runtimes",
    );
    one(
        check_source("a.rs", "enum Backend { CloudHypervisor, Qemu(u8), Other }"),
        "cloudhypervisor, qemu",
    );
    one(
        check_source("a.rs", "enum B { Cloud_Hypervisor, Firecracker }"),
        "closes the set of runtimes",
    );
}

#[test]
fn open_and_unrelated_enums_pass() {
    assert_eq!(check_source("a.rs", "enum RuntimeSlot { Core(String), Ext(String) }\nenum KvmLevel { Level0, Level1, Level2 }\nenum OneOnly { Kvm, Other }"), Vec::<String>::new());
}

#[test]
fn a_runtime_enum_inside_test_code_is_exempt() {
    assert_eq!(
        check_source("a.rs", "#[cfg(test)] mod t { enum R { Kvm, Vz } }"),
        Vec::<String>::new()
    );
    assert_eq!(
        check_source("a.rs", "#[cfg(test)] enum R { Kvm, Vz }"),
        Vec::<String>::new()
    );
}

// ---- source: open runtime_id ----

#[test]
fn comparing_a_runtime_id_to_a_literal_fails() {
    for src in [
        "fn f(id: &str) -> bool { id == \"core.kvm\" }",
        "fn f(id: &str) -> bool { \"ext.acme/x\" != id }",
        "fn f(id: &str) -> bool { id == RuntimeId::CORE_KVM }",
        "fn f(id: &String) -> bool { &id[..] == &\"core.vmm\" }",
        "fn f(id: &RuntimeId) -> bool { id.as_str() == (\"core.vz\") }",
    ] {
        let errors = check_source("a.rs", src);
        assert_eq!(errors.len(), 1, "{src}: {errors:#?}");
        assert!(
            errors[0].contains("comparison against a literal runtime id"),
            "{src}: {errors:#?}"
        );
    }
}

#[test]
fn matching_a_runtime_id_against_a_literal_fails() {
    for src in [
        "fn f(id: &str) -> u8 { match id { \"core.kvm\" => 1, _ => 0 } }",
        "fn f(id: &str) -> u8 { match id { \"x\" | \"ext.a/b\" => 1, _ => 0 } }",
        "fn f(id: &str) -> u8 { match id { RuntimeId::CORE_VMM => 1, _ => 0 } }",
        "fn f(id: &str) -> bool { matches!(id, \"core.kvm\") }",
    ] {
        let errors = check_source("a.rs", src);
        assert_eq!(errors.len(), 1, "{src}: {errors:#?}");
        assert!(errors[0].contains("runtime id"), "{src}: {errors:#?}");
    }
}

#[test]
fn constructing_or_prefix_testing_a_runtime_id_is_allowed() {
    let src = "pub const CORE_KVM: &str = \"core.kvm\";\nfn f(id: &str) -> bool { id.starts_with(\"core.\") }\nfn g() -> RuntimeId { RuntimeId::new(\"core.kvm\").unwrap() }\nfn h(x: &str) -> bool { x == \"other\" }";
    assert_eq!(check_source("a.rs", src), Vec::<String>::new());
}

#[test]
fn runtime_id_dispatch_inside_test_code_is_exempt() {
    assert_eq!(
        check_source(
            "a.rs",
            "#[cfg(test)] mod t { fn f(id: &str) -> bool { id == \"core.kvm\" } }"
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        check_source(
            "a.rs",
            "#[test] fn t() { assert!(\"core.kvm\" == RuntimeId::CORE_KVM); }"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn violations_carry_file_and_line() {
    let errors = check_source(
        "crates/x/src/lib.rs",
        "fn ok() {}\n\nfn f(id: &str) -> bool { id == \"core.kvm\" }",
    );
    assert!(
        errors[0].starts_with("crates/x/src/lib.rs:3:"),
        "{errors:#?}"
    );
}

#[test]
fn unparseable_source_fails_loudly() {
    one(check_source("a.rs", "fn ("), "cannot parse");
}

#[test]
fn scan_dir_reports_every_nested_source_with_a_slash_separated_label() {
    let t = crate::testutil::TempTree::new("tier");
    t.write("src/lib.rs", "fn f(_: &dyn VmmDriver) {}");
    t.write(
        "src/nested/m.rs",
        "fn g(id: &str) -> bool { id == \"core.kvm\" }",
    );
    let mut errors = Vec::new();
    scan_dir(t.root(), &t.root().join("src"), check_source, &mut errors);
    assert_eq!(errors.len(), 2, "{errors:#?}");
    assert!(
        errors[0].starts_with("src/lib.rs:1:") && errors[1].starts_with("src/nested/m.rs:1:"),
        "{errors:#?}"
    );
}

// ---- VMM drivers ----

#[test]
fn the_driver_trait_is_found_as_an_import_and_as_a_path() {
    let import = "use fabric_traits::kvm_internal::VmmDriver;";
    assert_eq!(check_driver_names("a.rs", import).len(), 2);
    one(
        check_driver_names("a.rs", "\nfn f(d: &impl t::VmmDriver) {}"),
        "a.rs:2: 'VmmDriver'",
    );
    one(
        check_driver_names("a.rs", "use fabric_traits::kvm_internal as k;"),
        "'kvm_internal'",
    );
}

#[test]
fn a_concrete_driver_and_a_comment_are_no_use_of_the_trait() {
    let text = "// VmmDriver\nuse fabric_vmm::{CoreKvmRuntime, LocalSandboxVmmDriver};\nfn f() -> &'static str { \"kvm_internal\" }";
    assert_eq!(check_driver_names("a.rs", text), Vec::<String>::new());
}
