//! soroban-guard – a dependency-free static security linter for Soroban
//! smart contracts on Stellar.
//!
//! The crate exposes [`scan_source`] so the rules can be used from tests,
//! CI, or other tools. The `soroban-guard` binary is a thin wrapper around it.

#![forbid(unsafe_code)]

pub mod config;
pub mod model;
pub mod report;
pub mod rules;
pub mod scanner;

pub use model::{Finding, Severity};
use scanner::SourceFile;

/// Runtime configuration for a scan.
#[derive(Default, Clone, Debug)]
pub struct Config {
    /// Rule identifiers to skip, e.g. `["SG001", "SG005"]`.
    pub disabled: Vec<String>,
}

impl Config {
    pub fn is_disabled(&self, id: &str) -> bool {
        self.disabled
            .iter()
            .any(|disabled| disabled.eq_ignore_ascii_case(id))
    }
}

/// Scan a single source string and return findings sorted by position.
pub fn scan_source(path: &str, source: &str, config: &Config) -> Vec<Finding> {
    let file = SourceFile::new(path.to_string(), source.to_string());
    let mut findings = Vec::new();

    for rule in rules::registry() {
        if config.is_disabled(rule.id()) {
            continue;
        }
        rule.check(&file, &mut findings);
    }

    findings.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then(a.column.cmp(&b.column))
            .then(a.rule_id.cmp(b.rule_id))
    });
    findings
}
