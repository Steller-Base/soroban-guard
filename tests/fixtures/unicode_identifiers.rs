//! Intentionally uses two non-ASCII identifiers to exercise SG105.
//! This does not need to compile; it is only scanned by the test-suite.

pub fn café() -> u32 {
    1
}

pub fn naïve() -> u32 {
    2
}
