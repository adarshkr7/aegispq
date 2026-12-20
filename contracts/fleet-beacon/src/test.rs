extern crate std;

use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{
        storage::Persistent as _, Address as _, EnvTestConfig, Ledger as _, MockAuth,
        MockAuthInvoke,
    },
    vec, Address, BytesN, Env, IntoVal, String,
};

use crate::{
    BeaconError, BeaconKey, DispatchOutcome, DispatchResult, FleetBeacon, FleetBeaconClient,
};

#[contracttype]
#[derive(Clone)]
enum MockVaultKey {
    UpgradedVer,
    UpgradedHash,
}

#[contract]
struct MockManagedVault;

#[contractimpl]
impl MockManagedVault {
    pub fn apply_fleet_upgrade(env: Env, proposed_version: u64, new_wasm_hash: BytesN<32>) {
        env.storage()
            .instance()
            .set(&MockVaultKey::UpgradedVer, &proposed_version);
        env.storage()
            .instance()
            .set(&MockVaultKey::UpgradedHash, &new_wasm_hash);
    }

    pub fn upgraded_version(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&MockVaultKey::UpgradedVer)
            .unwrap_or(1)
    }

    pub fn upgraded_hash(env: Env) -> Option<BytesN<32>> {
        env.storage().instance().get(&MockVaultKey::UpgradedHash)
    }
}

fn results(outcomes: &soroban_sdk::Vec<DispatchOutcome>) -> std::vec::Vec<DispatchResult> {
    outcomes.iter().map(|o| o.result).collect()
}

#[test]
fn test_fleet_beacon_timelock_pause_and_veto() {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.sequence_number = 50;
    });

    let admin = Address::generate(&env);
    let v1 = env.register(MockManagedVault, ());
    let v2 = env.register(MockManagedVault, ());
    let v3 = env.register(MockManagedVault, ());

    let beacon_id = env.register(FleetBeacon, ());
    let beacon = FleetBeaconClient::new(&env, &beacon_id);

    let w1 = BytesN::from_array(&env, &[1u8; 32]);
    let w2 = BytesN::from_array(&env, &[2u8; 32]);
    beacon.init_beacon(&admin, &w1, &15u32);
    beacon.register_vault(&v1);
    assert_eq!(
        beacon.try_register_vault(&v1),
        Err(Ok(BeaconError::ErrAlreadyRegistered))
    );
    beacon.register_vault(&v2);
    beacon.register_vault(&v3);

    let ver = beacon.queue_fleet_upgrade(&w2, &15u32);
    assert_eq!(ver, 2);

    let targets = vec![&env, v1.clone(), v2.clone(), v3.clone()];
    assert_eq!(
        beacon.try_dispatch_vault_upgrades(&targets),
        Err(Ok(BeaconError::ErrTimelockActive))
    );

    // v2 vetoes; v3 is emergency paused; v1 upgrades cleanly
    beacon.veto_or_pin_vault(&v2, &ver, &Some(w1));
    beacon.emergency_pause_vault(&v3, &true);

    // publish_shared_executable_ref rejects unqueued hash or pre-timelock
    let w3 = BytesN::from_array(&env, &[3u8; 32]);
    assert_eq!(
        beacon.try_publish_shared_executable_ref(&String::from_str(&env, "v2"), &w2),
        Err(Ok(BeaconError::ErrTimelockActive))
    );

    env.ledger().with_mut(|l| {
        l.sequence_number = 66;
    });
    assert_eq!(
        beacon.try_publish_shared_executable_ref(&String::from_str(&env, "v3"), &w3),
        Err(Ok(BeaconError::ErrFleetVetoed))
    );

    assert_eq!(
        results(&beacon.dispatch_vault_upgrades(&targets)),
        [
            DispatchResult::Upgraded,
            DispatchResult::Skipped,
            DispatchResult::Skipped
        ]
    );
    assert_eq!(beacon.get_vault_state(&v1).effective_version, 2);
    assert_eq!(beacon.get_vault_state(&v2).effective_version, 0);
    assert_eq!(beacon.get_vault_state(&v3).effective_version, 0);
    assert!(beacon.get_vault_state(&v3).paused);

    // Pure read-only view check: get_vault_state must NOT extend storage TTL, whereas bump_beacon_ttl does
    env.ledger().with_mut(|l| {
        l.sequence_number = 420_000;
    });
    let ttl_before = env.as_contract(&beacon_id, || {
        env.storage()
            .persistent()
            .get_ttl(&BeaconKey::Vault(v1.clone()))
    });
    let _ = beacon.get_vault_state(&v1);
    let ttl_after_read = env.as_contract(&beacon_id, || {
        env.storage()
            .persistent()
            .get_ttl(&BeaconKey::Vault(v1.clone()))
    });
    assert_eq!(ttl_after_read, ttl_before);
    beacon.bump_beacon_ttl(&vec![&env, v1.clone()]);
    let ttl_after_bump = env.as_contract(&beacon_id, || {
        env.storage()
            .persistent()
            .get_ttl(&BeaconKey::Vault(v1.clone()))
    });
    assert!(ttl_after_bump > ttl_after_read);
}

#[test]
fn test_fleet_beacon_dispatch_vault_upgrades_end_to_end() {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.sequence_number = 100);

    let admin = Address::generate(&env);
    let v1_id = env.register(MockManagedVault, ());
    let v2_id = env.register(MockManagedVault, ());
    let v1 = MockManagedVaultClient::new(&env, &v1_id);
    let v2 = MockManagedVaultClient::new(&env, &v2_id);

    let beacon_id = env.register(FleetBeacon, ());
    let beacon = FleetBeaconClient::new(&env, &beacon_id);
    let w1 = BytesN::from_array(&env, &[1u8; 32]);
    let w2 = BytesN::from_array(&env, &[2u8; 32]);

    beacon.init_beacon(&admin, &w1, &10u32);
    beacon.register_vault(&v1_id);
    beacon.register_vault(&v2_id);

    let ver = beacon.queue_fleet_upgrade(&w2, &10u32);
    beacon.veto_or_pin_vault(&v2_id, &ver, &Some(w1));

    let targets = vec![&env, v1_id.clone(), v2_id.clone()];
    assert_eq!(
        beacon.try_dispatch_vault_upgrades(&targets),
        Err(Ok(BeaconError::ErrTimelockActive))
    );

    env.ledger().with_mut(|l| l.sequence_number = 110);
    assert_eq!(
        results(&beacon.dispatch_vault_upgrades(&targets)),
        [DispatchResult::Upgraded, DispatchResult::Skipped]
    );
    assert_eq!(v1.upgraded_version(), 2);
    assert_eq!(v1.upgraded_hash(), Some(w2));
    assert_eq!(v2.upgraded_version(), 1);
    assert_eq!(v2.upgraded_hash(), None);
}

#[test]
fn test_fleet_beacon_requires_real_admin_auth() {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    let admin = Address::generate(&env);
    let attacker = Address::generate(&env);
    let vault = Address::generate(&env);
    let beacon_id = env.register(FleetBeacon, ());
    let beacon = FleetBeaconClient::new(&env, &beacon_id);
    let w1 = BytesN::from_array(&env, &[1u8; 32]);
    let w2 = BytesN::from_array(&env, &[2u8; 32]);

    beacon
        .mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &beacon_id,
                fn_name: "init_beacon",
                args: (&admin, &w1, &10u32).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .init_beacon(&admin, &w1, &10u32);

    // Attacker cannot register vault or dispatch an upgrade
    assert!(beacon
        .mock_auths(&[MockAuth {
            address: &attacker,
            invoke: &MockAuthInvoke {
                contract: &beacon_id,
                fn_name: "register_vault",
                args: (&vault,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_register_vault(&vault)
        .is_err());

    beacon
        .mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &beacon_id,
                fn_name: "register_vault",
                args: (&vault,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .register_vault(&vault);

    beacon
        .mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &beacon_id,
                fn_name: "queue_fleet_upgrade",
                args: (&w2, &10u32).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .queue_fleet_upgrade(&w2, &10u32);

    env.ledger().with_mut(|l| l.sequence_number = 20);
    let targets = vec![&env, vault];
    assert!(beacon
        .mock_auths(&[MockAuth {
            address: &attacker,
            invoke: &MockAuthInvoke {
                contract: &beacon_id,
                fn_name: "dispatch_vault_upgrades",
                args: (&targets,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_dispatch_vault_upgrades(&targets)
        .is_err());
}
