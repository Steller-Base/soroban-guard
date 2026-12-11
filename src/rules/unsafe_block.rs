use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const KEYWORD: &str = "unsafe";
const FOLLOWERS: [&str; 3] = ["fn", "impl", "trait"];

/// SG006 – use of `unsafe` in contract code, which defeats Rust's memory
/// safety guarantees and is rarely justified in Soroban contracts.
pub struct UnsafeBlock;

impl Rule for UnsafeBlock {
    fn id(&self) -> &'static str {
        "SG006"
    }

    fn title(&self) -> &'static str {
        "Unsafe code in contract"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let bytes = file.masked.as_bytes();
        let mut from = 0usize;
        while let Some(rel) = file.masked[from..].find(KEYWORD) {
            let index = from + rel;
            let end = index + KEYWORD.len();
            if is_unsafe_keyword(bytes, index) {
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    Severity::High,
                    index,
                    "`unsafe` bypasses Rust's safety guarantees; isolate and document it or remove it"
                        .to_string(),
                ));
            }
            from = end;
        }
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Match `unsafe` as its own token followed by `{` or `fn`/`impl`/`trait`.
///
/// Whitespace between `unsafe` and `{` is optional, so `unsafe{` is reported.
/// Identifiers containing `unsafe` (such as `unsafe_fn` or `r#unsafe`) are ignored.
fn is_unsafe_keyword(bytes: &[u8], index: usize) -> bool {
    if index > 0 {
        let prev = bytes[index - 1];
        if is_ident_byte(prev) || prev == b'#' {
            return false;
        }
    }
    let end = index + KEYWORD.len();
    if end < bytes.len() && is_ident_byte(bytes[end]) {
        return false;
    }
    let mut i = end;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'{' {
        return true;
    }
    for follower in FOLLOWERS {
        let follower = follower.as_bytes();
        if bytes[i..].starts_with(follower) {
            let after = i + follower.len();
            return after >= bytes.len() || !is_ident_byte(bytes[after]);
        }
    }
    false
}
