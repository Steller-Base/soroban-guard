use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const PATTERNS: [&str; 17] = [
    "std::process",
    "Command::new",
    "std::net",
    "TcpStream",
    "reqwest",
    "std::env::var",
    "std::env::var_os",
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
];

/// Whether a macro match at `index` starts a token: `env!` inside
/// `option_env!` (reported on its own) or another macro name is not a match.
fn starts_token(masked: &str, index: usize) -> bool {
    !masked[..index]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// SG104 – host access (processes, sockets, environment, filesystem, threads,
/// clocks, OS and FFI interfaces, std I/O, build-time environment macros)
/// inside contract code. Soroban contracts are sandboxed; attempts to reach
/// the host are a strong malware / escape signal.
pub struct ExternalIo;

impl Rule for ExternalIo {
    fn id(&self) -> &'static str {
        "SG104"
    }

    fn title(&self) -> &'static str {
        "External I/O in contract code"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        for pattern in PATTERNS {
            let mut from = 0usize;
            while let Some(rel) = file.masked[from..].find(pattern) {
                let index = from + rel;
                from = index + pattern.len();
                if pattern.ends_with('!') && !starts_token(&file.masked, index) {
                    continue;
                }
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    Severity::High,
                    index,
                    format!("External I/O `{pattern}` found; contracts must not reach the host network, process, filesystem, clock, or environment"),
                ));
            }
        }
    }
}
