#![no_main]

use libfuzzer_sys::fuzz_target;
use soroban_guard::scanner;

fuzz_target!(|data: &[u8]| {
    // Treat arbitrary bytes as text (lossy) so any input is exercised.
    let source = String::from_utf8_lossy(data);
    let masked = scanner::mask(&source);

    // Masking blanks comments/string literals in place, so every byte offset
    // (and therefore the total byte length) must be preserved.
    assert_eq!(
        masked.len(),
        source.len(),
        "mask must preserve byte length",
    );
});
