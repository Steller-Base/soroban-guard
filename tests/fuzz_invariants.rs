//! Stable-Rust regression coverage for the invariants exercised by the
//! `cargo-fuzz` targets in `fuzz/`. Kept in the normal test suite so CI checks
//! them on every push without needing nightly/libfuzzer.

use std::path::PathBuf;

use soroban_guard::{scan_source, scanner, Config};

fn fixtures() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("fixtures dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let source = std::fs::read_to_string(&path).expect("read fixture");
        out.push((name, source));
    }
    out.sort();
    out
}

#[test]
fn mask_preserves_byte_length_for_fixtures() {
    for (name, source) in fixtures() {
        let masked = scanner::mask(&source);
        assert_eq!(
            masked.len(),
            source.len(),
            "mask changed byte length for {name}"
        );
    }
}

#[test]
fn scan_source_never_panics_for_fixtures() {
    for (name, source) in fixtures() {
        let _ = scan_source(&name, &source, &Config::default());
    }
}
