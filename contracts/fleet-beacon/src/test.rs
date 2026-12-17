extern crate std;

use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger as _},
    vec, Address, BytesN, Env,
};

use crate::{BeaconError, FleetBeacon, FleetBeaconClient};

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
    let v1 = Address::generate(&env);
    let v2 = Address::generate(&env);
    let v3 = Address::generate(&env);

    let beacon_id = env.register(FleetBeacon, ());
    let beacon = FleetBeaconClient::new(&env, &beacon_id);

    let w1 = BytesN::from_array(&env, &[1u8; 32]);
    let w2 = BytesN::from_array(&env, &[2u8; 32]);
    beacon.init_beacon(&admin, &w1, &15u32);
    beacon.register_vault(&v1);
    beacon.register_vault(&v2);
    beacon.register_vault(&v3);

    let ver = beacon.queue_fleet_upgrade(&w2, &15u32);
    assert_eq!(ver, 2);

    let targets = vec![&env, v1.clone(), v2.clone(), v3.clone()];
    assert_eq!(
        beacon.try_activate_fleet_upgrade(&targets),
        Err(Ok(BeaconError::ErrTimelockActive))
    );

    // v2 vetoes; v3 is emergency paused; v1 upgrades cleanly
    beacon.veto_or_pin_vault(&v2, &ver, &Some(w1));
    beacon.emergency_pause_vault(&v3, &true);

    env.ledger().with_mut(|l| {
        l.sequence_number = 66;
    });
    let updated = beacon.activate_fleet_upgrade(&targets);
    assert_eq!(updated, 1);
    assert_eq!(beacon.get_vault_state(&v1).effective_version, 2);
    assert_eq!(beacon.get_vault_state(&v2).effective_version, 1);
    assert_eq!(beacon.get_vault_state(&v3).effective_version, 1);
    assert!(beacon.get_vault_state(&v3).paused);
}
