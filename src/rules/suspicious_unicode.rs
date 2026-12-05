use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

/// SG105 – non-ASCII characters in code identifiers. Homoglyph characters can
/// make malicious identifiers look like legitimate ones.
pub struct SuspiciousUnicode;

impl Rule for SuspiciousUnicode {
    fn id(&self) -> &'static str {
        "SG105"
    }

    fn title(&self) -> &'static str {
        "Non-ASCII character in code"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let masked = &file.masked;
        let mut start = 0usize;
        if masked.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]) {
            start = 3;
        }

        for (offset, ch) in masked[start..].char_indices() {
            if !ch.is_ascii() && ch != '\u{feff}' {
                let index = start + offset;
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    Severity::Medium,
                    index,
                    format!(
                        "Non-ASCII character `{ch}` in code; possible homoglyph or obfuscation"
                    ),
                ));
            }
        }
    }
}
