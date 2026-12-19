#![no_std]

//! Simulated Fault/Depeg Oracle Fixture (Testnet Demo & Harness Only).
//! NEVER represented as an independent live price oracle — used strictly to trigger
//! deterministic `ErrOracleStale` / `ErrOracleSpreadExceeded` circuit-breaker tests.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimQuote {
    pub price_e8: i128,
    pub timestamp: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MockKey {
    Admin,
    Quote,
}

#[contract]
pub struct MockFaultOracle;

#[contractimpl]
impl MockFaultOracle {
    pub fn init(env: Env, admin: Address, price_e8: i128, timestamp: u64) {
        if !env.storage().instance().has(&MockKey::Admin) {
            admin.require_auth();
            assert!(price_e8 > 0 && timestamp > 0, "invalid quote");
            env.storage().instance().set(&MockKey::Admin, &admin);
            env.storage().instance().set(
                &MockKey::Quote,
                &SimQuote {
                    price_e8,
                    timestamp,
                },
            );
        }
    }

    pub fn set_quote(env: Env, price_e8: i128, timestamp: u64) {
        let admin: Address = env.storage().instance().get(&MockKey::Admin).unwrap();
        admin.require_auth();
        assert!(price_e8 > 0 && timestamp > 0, "invalid quote");
        env.storage().instance().set(
            &MockKey::Quote,
            &SimQuote {
                price_e8,
                timestamp,
            },
        );
    }

    pub fn read_quote(env: Env) -> SimQuote {
        env.storage()
            .instance()
            .get(&MockKey::Quote)
            .unwrap_or(SimQuote {
                price_e8: 100_000_000,
                timestamp: 0,
            })
    }
}
