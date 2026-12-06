#![no_main]

use libfuzzer_sys::fuzz_target;
use soroban_guard::{scan_source, Config};

fuzz_target!(|data: &[u8]| {
    // The scanner must never panic on arbitrary input; it should always return
    // a (possibly empty) list of findings.
    let source = String::from_utf8_lossy(data);
    let _findings = scan_source("fuzz.rs", &source, &Config::default());
});
