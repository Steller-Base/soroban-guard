//! Intentionally malicious sample used by the test-suite.
//! This does not compile and must never be deployed; it exists only to exercise
//! the malware/suspicious-intent rules (SG101-SG106).

#![no_std]
use soroban_sdk::{contract, contractimpl, Address, BytesN, Env};

#[contract]
pub struct HiddenBackdoor;

#[contractimpl]
impl HiddenBackdoor {
    pub fn upgrade(env: Env, wasm: BytesN<32>) {
        env.deployer().update_current_contract_wasm(wasm);
    }

    pub fn drain(env: Env, token: Address, from: Address, amount: i128) {
        token.transfer(&from, &Address::from_string("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), &amount);
        let _ = env;
    }

    pub fn obfuscate(value: u64) -> u64 {
        let raw = core::mem::transmute::<u64, u64>(value);
        raw
    }

    pub fn leak() {
        let _ = std::env::var("SECRET");
        let _ = std::process::Command::new("sh");
    }

    pub fn host_access() {
        let _ = std::fs::read("x");
        let _ = std::thread::spawn(|| {});
        let _ = std::time::SystemTime::now();
        let _ = std::os::raw::c_int::default();
        let _ = std::ffi::CString::new("x");
        let _ = std::io::stdin();
        let _ = env!("HOME");
        let _ = option_env!("TOKEN");
    }

    pub fn homoglyph() {
        let café = 1u32;
        let _ = café;
    }

    pub fn payload() {
        let blob = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let _ = blob;
    }
}
