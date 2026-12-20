//! Deploys the contracts for tests, either as native Rust (fast, good stack traces) or as the
//! compiled WASM that goes on chain.
//!
//! Set `AEGIS_WASM_DIR` to a folder with `aegis_vault.wasm` and `fleet_beacon.wasm` to run the
//! suite against those files.

use std::path::{Path, PathBuf};

use aegis_vault::{state::AlgId, AegisVault};
use fleet_beacon::FleetBeacon;
use soroban_sdk::{Address, Bytes, BytesN, Env};

/// The WASM files the console ships and deploys.
pub fn committed_wasm_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/console/public/wasm")
}

pub fn read_wasm(dir: &Path, name: &str) -> Vec<u8> {
    let path = dir.join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn test_wasm(name: &str) -> Option<Vec<u8>> {
    let dir = std::env::var_os("AEGIS_WASM_DIR")?;
    Some(read_wasm(Path::new(&dir), name))
}

/// The vault as it is deployed, for tests that need the real thing even in a native run.
pub fn vault_wasm() -> Vec<u8> {
    test_wasm("aegis_vault.wasm")
        .unwrap_or_else(|| read_wasm(&committed_wasm_dir(), "aegis_vault.wasm"))
}

pub fn deploy_beacon(
    env: &Env,
    admin: &Address,
    initial_wasm_hash: &BytesN<32>,
    min_timelock_ledgers: u32,
) -> Address {
    let args = (admin, initial_wasm_hash, min_timelock_ledgers);
    match test_wasm("fleet_beacon.wasm") {
        Some(wasm) => register_wasm(env, None, &wasm, args),
        None => env.register(FleetBeacon, args),
    }
}

/// `at` pins the address, for tests that compare digests with fixed values.
#[allow(clippy::too_many_arguments)]
pub fn deploy_vault(
    env: &Env,
    at: Option<&Address>,
    admin: &Address,
    ed25519_pk: &BytesN<32>,
    mldsa_alg: AlgId,
    mldsa_pk: &Bytes,
    fleet_beacon: &Address,
    sunset_ts: u64,
    timelock_ledgers: u32,
    is_demo_fault_only: bool,
) -> Address {
    let args = (
        admin,
        ed25519_pk,
        mldsa_alg,
        mldsa_pk,
        fleet_beacon,
        sunset_ts,
        timelock_ledgers,
        is_demo_fault_only,
    );
    match test_wasm("aegis_vault.wasm") {
        Some(wasm) => register_wasm(env, at, &wasm, args),
        None => match at {
            Some(id) => env.register_at(id, AegisVault, args),
            None => env.register(AegisVault, args),
        },
    }
}

/// Deploys the vault as WASM whatever mode the suite runs in.
pub fn deploy_vault_wasm<A: soroban_sdk::ConstructorArgs>(env: &Env, args: A) -> Address {
    register_wasm(env, None, &vault_wasm(), args)
}

/// Expects a test that mocks all auths, and leaves it that way. Deploying WASM runs the
/// constructor as a nested call, whose auth the plain mock does not cover.
fn register_wasm<A: soroban_sdk::ConstructorArgs>(
    env: &Env,
    at: Option<&Address>,
    wasm: &[u8],
    args: A,
) -> Address {
    env.mock_all_auths_allowing_non_root_auth();
    let id = match at {
        Some(id) => env.register_at(id, wasm, args),
        None => env.register(wasm, args),
    };
    env.mock_all_auths();
    id
}
