# Contributing to soroban-guard

Thank you for helping make Soroban contracts safer!

## Local setup

```bash
cargo build
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

All four commands must pass before a pull request is merged; CI runs them too.

## Test coverage

CI enforces a minimum of **80% line coverage**. Reproduce the check locally:

```bash
cargo install cargo-llvm-cov --locked
cargo llvm-cov --all --fail-under-lines 80
```

A pull request that drops line coverage below the 80% floor fails the `Coverage`
workflow. Add or expand tests until the threshold is met. To inspect which lines
are uncovered, generate an HTML report with
`cargo llvm-cov --all --html --open`.

## Project layout

```
src/
  scanner.rs        source masking, function discovery, brace matching
  rules/            one file per rule (SG001 … SG007)
  report.rs         text and JSON rendering
  lib.rs            scan_source() entry point
  main.rs           CLI
tests/
  integration.rs    fixture-driven tests
  fixtures/         vulnerable + clean sample contracts
docs/RULES.md       rule reference
```

## Adding a rule

1. Create `src/rules/your_rule.rs` implementing the `Rule` trait.
2. Register it in `src/rules/mod.rs::registry()`.
3. Give it the next free `SGxxx` identifier.
4. Add a vulnerable fixture and a test in `tests/integration.rs`.
5. Document it in `docs/RULES.md` and the README table.

Rules must not add third-party dependencies — the crate is intentionally
dependency-free.

## Fuzzing

The `fuzz/` crate contains [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz)
targets that feed arbitrary bytes to the scanner. Install the tooling once:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

Run a target from the repository root:

```bash
cargo +nightly fuzz run mask   # scanner::mask (asserts byte-length preservation)
cargo +nightly fuzz run scan   # scan_source on arbitrary input
```

The seed corpus lives in `fuzz/corpus/<target>/` and includes the sample
contracts from `tests/fixtures/`. Fuzzing is intended to be run locally when
changing `src/scanner.rs` or the parsing code; it is not run in CI on every
push to keep CI cost low.

## Good first issues

Look for issues labelled `good first issue`. They are scoped to be completed in
a few hours and include clear acceptance criteria.

## Pull requests

- Keep changes focused and describe the motivation.
- Add or update tests for any behaviour change.
- Update documentation when you add a rule or option.

By contributing you agree that your contributions are licensed under the MIT
License, and you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
