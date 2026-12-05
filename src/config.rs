//! Minimal, dependency-free parser for the `soroban-guard` config file.
//!
//! The format is a deliberately small subset of TOML:
//!
//! ```toml
//! fail-on = "medium"
//! exclude = ["target", "tests/fixtures"]
//! disabled = ["SG105", "SG007"]
//! ```
//!
//! Only the three keys above are recognised. Anything else, a duplicate key, a
//! missing `=`, an unterminated string, or a value that is not a quoted string /
//! array of quoted strings is rejected with the offending line number.

use crate::model::Severity;

/// The value of the `fail-on` key. `None` means "do not fail" (the CLI spells
/// this `--fail-on none`), while `Level(..)` carries a real severity floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    None,
    Level(Severity),
}

/// Settings loaded from a config file. Every field is optional so the caller can
/// distinguish "key absent" (fall back to built-in defaults) from "key present".
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FileConfig {
    pub fail_on: Option<FailOn>,
    pub exclude: Option<Vec<String>>,
    pub disabled: Option<Vec<String>>,
}

/// A parse error tied to a 1-based line number in the config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

/// Parse the contents of a `.soroban-guard.toml` file.
pub fn parse(input: &str) -> Result<FileConfig, ParseError> {
    let mut config = FileConfig::default();

    for (index, raw) in input.lines().enumerate() {
        let line = index + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let (key, value) = trimmed
            .split_once('=')
            .ok_or_else(|| err(line, "expected `key = value`"))?;
        let key = key.trim();
        let value = value.trim();

        match key {
            "fail-on" => {
                if config.fail_on.is_some() {
                    return Err(dup(line, key));
                }
                let text = parse_string(value, line)?;
                let parsed = if text.eq_ignore_ascii_case("none") {
                    FailOn::None
                } else {
                    FailOn::Level(Severity::parse(&text).ok_or_else(|| {
                        err(
                            line,
                            format!(
                                "invalid fail-on value `{text}` \
                                 (expected low, medium, high, or none)"
                            ),
                        )
                    })?)
                };
                config.fail_on = Some(parsed);
            }
            "exclude" => {
                if config.exclude.is_some() {
                    return Err(dup(line, key));
                }
                config.exclude = Some(parse_string_array(value, line)?);
            }
            "disabled" => {
                if config.disabled.is_some() {
                    return Err(dup(line, key));
                }
                config.disabled = Some(parse_string_array(value, line)?);
            }
            other => {
                return Err(err(
                    line,
                    format!("unknown key `{other}` (expected fail-on, exclude, or disabled)"),
                ));
            }
        }
    }

    Ok(config)
}

fn err(line: usize, message: impl Into<String>) -> ParseError {
    ParseError {
        line,
        message: message.into(),
    }
}

fn dup(line: usize, key: &str) -> ParseError {
    err(line, format!("duplicate key `{key}`"))
}

/// Parse a single quoted string value, allowing a trailing `#` comment.
fn parse_string(value: &str, line: usize) -> Result<String, ParseError> {
    let (parsed, rest) = parse_leading_string(value, line)?;
    let trailer = rest.trim();
    if !trailer.is_empty() && !trailer.starts_with('#') {
        return Err(err(line, "unexpected text after string value"));
    }
    Ok(parsed)
}

/// Parse `["a", "b"]`, allowing a trailing `#` comment after the closing bracket.
fn parse_string_array(value: &str, line: usize) -> Result<Vec<String>, ParseError> {
    let mut rest = value.trim_start();
    if !rest.starts_with('[') {
        return Err(err(
            line,
            "expected an array of strings, e.g. [\"a\", \"b\"]",
        ));
    }
    rest = &rest[1..];

    let mut items = Vec::new();
    loop {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix(']') {
            rest = after;
            break;
        }
        let (item, after) = parse_leading_string(rest, line)?;
        items.push(item);
        rest = after.trim_start();
        if let Some(after) = rest.strip_prefix(',') {
            rest = after;
        } else if let Some(after) = rest.strip_prefix(']') {
            rest = after;
            break;
        } else {
            return Err(err(line, "expected `,` or `]` in array"));
        }
    }

    let trailer = rest.trim();
    if !trailer.is_empty() && !trailer.starts_with('#') {
        return Err(err(line, "unexpected text after array value"));
    }
    Ok(items)
}

/// Parse a double-quoted string at the start of `input`, returning the decoded
/// value and the remaining input (starting just after the closing quote).
fn parse_leading_string(input: &str, line: usize) -> Result<(String, &str), ParseError> {
    let mut chars = input.char_indices();
    match chars.next() {
        Some((_, '"')) => {}
        _ => return Err(err(line, "expected a quoted string")),
    }

    let mut out = String::new();
    let mut escaped = false;
    let mut closed_at = None;

    for (index, ch) in chars {
        if escaped {
            match ch {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            closed_at = Some(index);
            break;
        } else {
            out.push(ch);
        }
    }

    match closed_at {
        Some(index) => Ok((out, &input[index + 1..])),
        None => Err(err(line, "unterminated string")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_supported_keys() {
        let config = parse(
            "# project defaults\n\
             fail-on = \"medium\"\n\
             exclude = [\"target\", \"tests/fixtures\"]\n\
             disabled = [\"SG105\", \"SG007\"] # noisy rules\n",
        )
        .expect("valid config");
        assert_eq!(config.fail_on, Some(FailOn::Level(Severity::Medium)));
        assert_eq!(
            config.exclude.unwrap(),
            vec!["target".to_string(), "tests/fixtures".to_string()]
        );
        assert_eq!(
            config.disabled.unwrap(),
            vec!["SG105".to_string(), "SG007".to_string()]
        );
    }

    #[test]
    fn parses_fail_on_none_and_empty_arrays() {
        let config = parse("fail-on = \"none\"\nexclude = []\ndisabled = []\n").expect("ok");
        assert_eq!(config.fail_on, Some(FailOn::None));
        assert_eq!(config.exclude.unwrap(), Vec::<String>::new());
        assert_eq!(config.disabled.unwrap(), Vec::<String>::new());
    }

    #[test]
    fn absent_keys_stay_none() {
        let config = parse("fail-on = \"high\"\n").expect("ok");
        assert_eq!(config.fail_on, Some(FailOn::Level(Severity::High)));
        assert!(config.exclude.is_none());
        assert!(config.disabled.is_none());
    }

    #[test]
    fn rejects_malformed_lines_with_line_numbers() {
        assert_eq!(parse("fail-on \"high\"\n").unwrap_err().line, 1);
        assert_eq!(parse("\n\nfail-on = banana\n").unwrap_err().line, 3);
        assert_eq!(
            parse("fail-on = \"high\"\nunknown = 1\n").unwrap_err().line,
            2
        );
        assert_eq!(parse("fail-on = \"nope\"\n").unwrap_err().line, 1);
        assert_eq!(parse("fail-on = \"unterminated\n").unwrap_err().line, 1);
        assert_eq!(parse("exclude = [\"a\" \"b\"]\n").unwrap_err().line, 1);
        assert_eq!(
            parse("disabled = [\"SG001\"]\ndisabled = [\"SG002\"]\n")
                .unwrap_err()
                .line,
            2
        );
    }
}
