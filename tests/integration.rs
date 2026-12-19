use soroban_guard::{scan_source, Config, Severity};

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read_to_string(path).expect("fixture should exist")
}

fn findings_for(name: &str) -> Vec<soroban_guard::Finding> {
    let source = fixture(name);
    scan_source(name, &source, &Config::default())
}

fn has_rule(findings: &[soroban_guard::Finding], rule: &str) -> bool {
    findings.iter().any(|finding| finding.rule_id == rule)
}

#[test]
fn detects_missing_require_auth() {
    assert!(has_rule(&findings_for("vulnerable_token.rs"), "SG001"));
}

#[test]
fn detects_unchecked_arithmetic() {
    assert!(has_rule(&findings_for("vulnerable_token.rs"), "SG002"));
}

#[test]
fn detects_panicking_constructs() {
    assert!(has_rule(&findings_for("vulnerable_token.rs"), "SG003"));
}

#[test]
fn detects_hardcoded_secrets() {
    assert!(has_rule(&findings_for("vulnerable_token.rs"), "SG004"));
}

#[test]
fn detects_missing_ttl() {
    assert!(has_rule(&findings_for("vulnerable_token.rs"), "SG005"));
}

#[test]
fn detects_unsafe_code() {
    assert!(has_rule(&findings_for("vulnerable_token.rs"), "SG006"));
}

fn sg006(source: &str) -> Vec<soroban_guard::Finding> {
    scan_source("contract.rs", source, &Config::default())
        .into_iter()
        .filter(|finding| finding.rule_id == "SG006")
        .collect()
}

#[test]
fn sg006_reports_unsafe_without_a_space_and_ignores_identifiers() {
    let tight = "pub fn f() { unsafe{ let x = 1; let _ = x; } }\n";
    let hits = sg006(tight);
    assert_eq!(
        hits.len(),
        1,
        "expected one SG006 for unsafe{{, got {hits:?}"
    );
    assert_eq!(hits[0].severity, Severity::High);
    assert_eq!(hits[0].line, 1);
    assert!(hits[0].snippet.contains("unsafe{"));

    for source in [
        "pub unsafe fn f() {}\n",
        "pub unsafe  fn f() {}\n",
        "pub unsafe impl Foo {}\n",
        "pub unsafe trait Bar {}\n",
        "pub fn f() { unsafe { let _ = 1; } }\n",
        "pub fn f() { unsafe\n{ let _ = 1; } }\n",
        "pub fn f() { unsafe\t{ let _ = 1; } }\n",
    ] {
        let hits = sg006(source);
        assert_eq!(
            hits.len(),
            1,
            "expected one SG006 finding for {source:?}, got {hits:?}"
        );
        assert_eq!(hits[0].severity, Severity::High);
    }

    for source in [
        "pub fn f() { let unsafe_count = 1; let _ = unsafe_count; }\n",
        "pub fn f() { let my_unsafe = 1; let _ = my_unsafe; }\n",
        "pub struct my_unsafe {}\n",
        "pub fn unsafe_fn_name() { let _ = 1; }\n",
        "pub fn f() { let s = \"unsafe{\"; }\n",
        "// unsafe{\npub fn f() {}\n",
        "pub fn f() { let r#unsafe = 1; let _ = r#unsafe; }\n",
    ] {
        let hits = sg006(source);
        assert!(
            hits.is_empty(),
            "SG006 should ignore {source:?}, got {hits:?}"
        );
    }
}

#[test]
fn detects_unfinished_code() {
    assert!(has_rule(&findings_for("vulnerable_token.rs"), "SG007"));
}

#[test]
fn detects_malware_and_suspicious_intent() {
    let findings = findings_for("malicious_contract.rs");
    for rule in ["SG101", "SG102", "SG103", "SG104", "SG105", "SG106"] {
        assert!(has_rule(&findings, rule), "expected {rule} to fire");
    }
}

#[test]
fn sg104_reports_host_access_apis_at_high_severity() {
    let source = "pub fn f() {\n\
        let _ = std::fs::read(\"x\");\n\
        let _ = std::thread::spawn(|| {});\n\
        let _ = std::time::Duration::from_secs(1);\n\
        let _ = SystemTime::now();\n\
        let _ = Instant::now();\n\
        let _ = std::os::raw::c_int::default();\n\
        let _ = std::ffi::CString::new(\"x\");\n\
        let _ = std::io::stdin();\n\
        let _ = env!(\"HOME\");\n\
        let _ = option_env!(\"TOKEN\");\n\
    }\n";
    let findings = scan_source("contract.rs", source, &Config::default());
    let sg104: Vec<_> = findings
        .iter()
        .filter(|finding| finding.rule_id == "SG104")
        .collect();
    for pattern in [
        "std::fs",
        "std::thread",
        "std::time",
        "SystemTime::now",
        "Instant::now",
        "std::os",
        "std::ffi",
        "std::io",
        "env!",
        "option_env!",
    ] {
        let tick = format!("`{pattern}`");
        let hits: Vec<_> = sg104
            .iter()
            .filter(|finding| finding.message.contains(&tick))
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "expected one SG104 finding for {pattern}: {sg104:?}"
        );
        assert_eq!(hits[0].severity, Severity::High, "{pattern}");
    }
    // `env!` inside `option_env!` is not reported twice.
    assert_eq!(sg104.len(), 10, "{sg104:?}");
}

#[test]
fn sg104_ignores_soroban_sdk_host_calls() {
    let source = "use soroban_sdk::{contract, contractimpl, Env};\n\
        pub fn f(env: Env) -> u64 {\n\
        let now = env.ledger().timestamp();\n\
        env.storage().instance().extend_ttl(1, 2);\n\
        env.events().publish((1u32,), now);\n\
        now\n\
    }\n";
    let findings = scan_source("contract.rs", source, &Config::default());
    assert!(
        !findings.iter().any(|finding| finding.rule_id == "SG104"),
        "{findings:?}"
    );
}

#[test]
fn detects_every_non_ascii_identifier() {
    let findings = findings_for("unicode_identifiers.rs");
    let sg105: Vec<_> = findings
        .iter()
        .filter(|finding| finding.rule_id == "SG105")
        .collect();
    assert_eq!(
        sg105.len(),
        2,
        "expected one SG105 finding per non-ASCII identifier, got {sg105:?}"
    );
}

#[test]
fn clean_contract_has_no_high_findings() {
    let findings = findings_for("clean_token.rs");
    let high: Vec<_> = findings
        .iter()
        .filter(|finding| finding.severity == Severity::High)
        .collect();
    assert!(high.is_empty(), "expected no high findings, got {high:?}");
}

#[test]
fn clean_contract_has_no_findings() {
    let findings = findings_for("clean_token.rs");
    assert!(
        findings.is_empty(),
        "expected a clean scan, got {findings:?}"
    );
}

#[test]
fn clean_example_has_no_findings() {
    let path = format!("{}/examples/clean/lib.rs", env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(path).expect("clean example should exist");
    let findings = scan_source("examples/clean/lib.rs", &source, &Config::default());
    assert!(
        findings.is_empty(),
        "expected a clean example, got {findings:?}"
    );
}

#[test]
fn vulnerable_example_has_findings() {
    let path = format!("{}/examples/vulnerable/lib.rs", env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(path).expect("vulnerable example should exist");
    let findings = scan_source("examples/vulnerable/lib.rs", &source, &Config::default());
    assert!(
        !findings.is_empty(),
        "expected the vulnerable example to flag issues"
    );
}

#[test]
fn disabling_a_rule_removes_its_findings() {
    let source = fixture("vulnerable_token.rs");
    let mut config = Config::default();
    config.disabled.push("SG001".to_string());
    let findings = scan_source("vulnerable_token.rs", &source, &config);
    assert!(!has_rule(&findings, "SG001"));
    // Other rules still fire.
    assert!(has_rule(&findings, "SG003"));
}

#[test]
fn findings_are_sorted_by_position() {
    let findings = findings_for("vulnerable_token.rs");
    let mut previous = (0usize, 0usize);
    for finding in &findings {
        assert!(
            (finding.line, finding.column) >= previous,
            "findings should be sorted"
        );
        previous = (finding.line, finding.column);
    }
}

#[test]
fn json_report_is_well_formed() {
    let source = fixture("vulnerable_token.rs");
    let findings = scan_source("vulnerable_token.rs", &source, &Config::default());
    let json = soroban_guard::report::render_json(&findings);
    assert!(json.starts_with("{\"summary\":"));
    assert!(json.contains("\"findings\":["));
    assert!(json.ends_with("]}"));
}
