//! A well-written sample contract that the linter should accept.

#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

const ADMIN: &str = "admin";
const SUPPLY: &str = "supply";
const TTL_THRESHOLD: u32 = 100;
const TTL_EXTEND: u32 = 518_400;

#[contract]
pub struct CleanToken;

#[contractimpl]
impl CleanToken {
    pub fn init(env: Env, admin: Address, supply: i128) {
        admin.require_auth();
        let storage = env.storage().instance();
        storage.set(&ADMIN, &admin);
        storage.set(&SUPPLY, &supply);
        storage.extend_ttl(TTL_THRESHOLD, TTL_EXTEND);
    }

    pub fn mint(env: Env, admin: Address, amount: i128) {
        admin.require_auth();
        let storage = env.storage().instance();
        let supply: i128 = storage.get(&SUPPLY).unwrap_or(0);
        let total = supply.checked_add(amount).unwrap_or(supply);
        storage.set(&SUPPLY, &total);
        storage.extend_ttl(TTL_THRESHOLD, TTL_EXTEND);
    }
}
