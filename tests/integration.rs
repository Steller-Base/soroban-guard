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
