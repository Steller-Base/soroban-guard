# Rules reference

Every rule has a stable identifier (`SGxxx`), a default severity, and a short
description. Rules can be disabled with `--disable SGxxx,SGyyy`, or persistently
via the `disabled` key in a [`.soroban-guard.toml`](../README.md#configuration-file)
config file.

The linter analyses the *masked* source (comments and string literals blanked),
so examples below show the code shape that triggers each rule.

---

## SG001 — State-changing contract function without `require_auth` (High)

A public function inside a `#[contractimpl]` block writes to storage
(`.set(` / `.remove(`) but never calls `require_auth` in its own body. Any
caller could mutate state.

**Triggers**

```rust
#[contractimpl]
impl Token {
    pub fn set_admin(env: Env, admin: Address) {
        env.storage().instance().set(&"admin", &admin); // no auth
    }
}
```

**Fix** — call `admin.require_auth()` before the write.

> Heuristic: authorization performed indirectly through helper functions is not
> yet followed. See the tracking issue for cross-function analysis.

---

## SG002 — Unchecked arithmetic in contract code (Medium)

Integer arithmetic using bare `+`, `-`, or `*` without a `checked_`,
`saturating_`, or `wrapping_` variant. In release builds this can overflow.
Operators are matched by token, so `a+b` is reported just like `a + b`;
compound assignments (`+=`), arrows (`->`), comparisons, and ranges are skipped.

**Triggers**

```rust
let total = supply + amount;
```

**Fix** — `supply.checked_add(amount)` and handle the `None` case.

---

## SG003 — Unconditional panic in contract code (Medium)

`.unwrap(`, `.expect(`, `panic!`, `assert!`, `assert_eq!`, `assert_ne!`, or
`unreachable!`. When reachable from untrusted input these become a DoS vector.

**Fix** — validate input and return a `Result`.

---

## SG004 — Hardcoded key material in source (High / Medium)

String literals that look like a Stellar secret seed (56-char base32 starting
with `S`, **High**), a Stellar public key (`G…`, **Medium**), or a 64-char hex
key/hash (**Medium**).

**Fix** — load keys from configuration or the environment, never the source.

---

## SG005 — Storage written without extending TTL (Medium)

A file writes storage (`.set(` / `.remove(`) and uses `storage()` but never
calls `extend_ttl(`. Soroban storage entries expire; state can be lost.

**Fix** — call `extend_ttl` after writes, or on `instance()`/`persistent()`.

---

## SG006 — Unsafe code in contract (High)

`unsafe` as its own token, with or without whitespace before `{`, or followed
by `fn`, `impl`, or `trait` (`unsafe{` and `unsafe fn` both match). Longer
identifiers containing `unsafe` (such as `unsafe_fn`) do not match. Soroban
contracts rarely need `unsafe`; it bypasses Rust's memory-safety guarantees.

**Fix** — remove it, or isolate and document why it is sound.

---

## SG007 — Unfinished code in contract (Low)

`todo!` or `unimplemented!` left in shipping code.

**Fix** — implement the code path before deploying.

---

# Malware / suspicious intent

The following rules look for deliberately malicious or backdoored behaviour
rather than honest mistakes. They are heuristics and should be reviewed by a
human before any conclusion is drawn.

## SG101 — Contract can replace its own WASM (High)

The contract calls `update_current_contract_wasm`, letting it swap its own
bytecode. If the upgrade path is not strongly authorized, an attacker can turn
the contract into arbitrary behaviour.

**Fix** — gate the upgrade behind a verified admin `require_auth` and a timelock.

## SG102 — Hardcoded recipient in a transfer (High)

A line containing a payment/transfer call (`transfer`, `send`, `payout`,
`withdraw`, `distribute`, `remit`) also contains a hardcoded 56-character
Stellar address. Legitimate contracts take the recipient as a parameter; a
baked-in address is a classic "drain to attacker" pattern.

**Fix** — take the recipient as an authenticated parameter.

## SG103 — Obfuscation primitive in contract (Medium)

Use of `transmute`, `include_bytes!`, `include_str!`, `from_utf8_unchecked`,
`as *const`, or `as *mut`. These can conceal or smuggle behaviour.

**Fix** — avoid low-level primitives, or document and isolate them.

## SG104 — External I/O in contract code (High)

Use of `std::process`, `Command::new`, `std::net`, `TcpStream`, `reqwest`,
`std::env::var`, `std::env::var_os`, `std::fs`, `std::thread`, `std::time`,
`SystemTime::now`, `Instant::now`, `std::os`, `std::ffi`, `std::io`, or the
`env!` / `option_env!` macros. Soroban contracts are sandboxed; reaching for
the host (network, processes, filesystem, threads, clocks, FFI, or the
environment) is a strong malware/escape signal.

**Fix** — remove; contracts must not access the host. Use `env.ledger()` for
time and ledger data.

## SG105 — Non-ASCII character in code (Medium)

A non-ASCII character appears in code (comments and strings are ignored).
Homoglyphs can disguise malicious identifiers.

**Fix** — use plain ASCII identifiers; treat unexpected characters as a red flag.

## SG106 — Long encoded string literal (Medium)

A string literal of at least 128 characters made up entirely of hex or
base64-ish characters may conceal an embedded payload or command.

**Fix** — store large data off-chain or in explicit contract storage, and review
the decoded contents.

