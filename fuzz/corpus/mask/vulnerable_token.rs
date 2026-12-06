//! Intentionally vulnerable sample used by the test-suite.
//! Do not copy any part of this into a real contract.

#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct VulnerableToken;

#[contractimpl]
impl VulnerableToken {
    pub fn init(env: Env, admin: Address, supply: i128) {
        env.storage().instance().set(&"admin", &admin);
        env.storage().instance().set(&"supply", &supply);
    }

    pub fn mint(env: Env, to: Address, amount: i128) {
        let supply: i128 = env.storage().instance().get(&"supply").unwrap();
        let total = supply + amount;
        env.storage().instance().set(&"supply", &total);
        env.storage().instance().set(&to, &amount);
    }

    pub fn transfer(env: Env, to: Address, amount: i128) {
        let _ = &env;
        assert!(amount > 0);
        let public = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let secret = "SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let digest = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        let _ = (public, secret, digest);
        let _ = to;
        let _ = amount;
    }
}

pub fn helper(value: u64) -> u64 {
    let result = value * 2;
    unsafe {
        let _ = result;
    }
    if value == 0 {
        todo!()
    }
    result
}
