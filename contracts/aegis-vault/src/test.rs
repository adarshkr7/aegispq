extern crate std;

use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{Address as _, EnvTestConfig, Ledger as _},
    token::{Client as TokenClient, StellarAssetClient as TokenAdminClient},
    Address, Bytes, BytesN, Env, MuxedAddress,
};

fn fast_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

use crate::adapters::MLDSA_CONTEXT;
use crate::channel_guard::BeaconVaultState;
use crate::error::AegisError;
use crate::state::{AlgId, HybridSignature, MigrationMode};
use crate::{AegisVault, AegisVaultClient};

#[contracttype]
#[derive(Clone)]
pub enum StubBeaconKey {
    Paused,
}

#[contract]
pub struct StubFleetBeacon;

#[contractimpl]
impl StubFleetBeacon {
    pub fn set_paused(env: Env, paused: bool) {
        env.storage()
            .instance()
            .set(&StubBeaconKey::Paused, &paused);
    }

    pub fn get_vault_state(env: Env, _vault: Address) -> BeaconVaultState {
        let paused = env
            .storage()
            .instance()
            .get(&StubBeaconKey::Paused)
            .unwrap_or(false);
        BeaconVaultState {
            registered: true,
            paused,
            effective_version: 1,
            vetoed_version: 0,
            pinned_wasm_hash: None,
        }
    }
}

fn make_keys(env: &Env, seed: u8) -> (SigningKey, ExpandedSigningKey<MlDsa65>, BytesN<32>, Bytes) {
    let ed_sk = SigningKey::from_bytes(&[seed; 32]);
    let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
    let ed_pk = BytesN::from_array(env, &ed_sk.verifying_key().to_bytes());
    let pq_arr: [u8; 1952] = pq_sk.verifying_key().encode().into();
    let pq_pk = Bytes::from_slice(env, &pq_arr);
    (ed_sk, pq_sk, ed_pk, pq_pk)
}

#[test]
fn test_vault_monotonic_migration_sunset_and_slh_stub() {
    let env = fast_env();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.timestamp = 1_000;
    });

    let (_, _, ed_pk, pq_pk) = make_keys(&env, 3);
    let admin = Address::generate(&env);
    let beacon = env.register(StubFleetBeacon, ());

    let vault_id = env.register(AegisVault, ());
    let client = AegisVaultClient::new(&env, &vault_id);

    client.init_policy(
        &admin,
        &ed_pk,
        &AlgId::MlDsa65,
        &pq_pk,
        &beacon,
        &5_000u64,
        &10u32,
        &false,
    );

    assert_eq!(
        client.try_init_policy(
            &admin,
            &ed_pk,
            &AlgId::MlDsa65,
            &pq_pk,
            &beacon,
            &5_000u64,
            &10u32,
            &false,
        ),
        Err(Ok(AegisError::AlreadyInitialized))
    );

    // The host cannot verify SLH-DSA, so such a key could never prove possession.
    let slh_key = Bytes::from_slice(&env, &[1u8; 32]);
    assert_eq!(
        client.try_enroll_signer(&AlgId::SlhDsaPlaceholder, &slh_key, &1u64, &slh_key),
        Err(Ok(AegisError::ErrAlgStubOnly))
    );

    // Advance HybridInit -> HybridEnforced -> PqOnly
    client.advance_mode(&MigrationMode::HybridEnforced);
    assert_eq!(
        client.try_advance_mode(&MigrationMode::HybridInit),
        Err(Ok(AegisError::ErrNonMonotonicMode))
    );
    client.advance_mode(&MigrationMode::PqOnly);

    // SunsetLocked blocked before sunset_ts
    assert_eq!(
        client.try_advance_mode(&MigrationMode::SunsetLocked),
        Err(Ok(AegisError::ErrSunsetNotReached))
    );

    env.ledger().with_mut(|l| {
        l.timestamp = 5_001;
    });
    assert_eq!(
        client.advance_mode(&MigrationMode::SunsetLocked),
        MigrationMode::SunsetLocked
    );
}

#[test]
fn test_vault_spend_and_cap_enforcement() {
    let env = fast_env();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    env.ledger().with_mut(|l| {
        l.sequence_number = 100;
    });

    let (ed_sk, pq_sk, ed_pk, pq_pk) = make_keys(&env, 8);
    let admin = Address::generate(&env);
    let beacon = env.register(StubFleetBeacon, ());
    let recipient_addr = Address::generate(&env);

    let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
    let token_id = sac.address();
    let token_client = TokenClient::new(&env, &token_id);

    let vault_id = env.register(AegisVault, ());
    let client = AegisVaultClient::new(&env, &vault_id);
    TokenAdminClient::new(&env, &token_id).mint(&vault_id, &5_000i128);

    client.init_policy(
        &admin,
        &ed_pk,
        &AlgId::MlDsa65,
        &pq_pk,
        &beacon,
        &9_999_999u64,
        &10u32,
        &false,
    );
    client.advance_mode(&MigrationMode::HybridEnforced);
    client.configure_bucket(&101u64, &token_id, &600i128, &1_000i128, &17_280u32, &false);

    let mux_rec: MuxedAddress = recipient_addr.clone().into();
    let valid_until = 200u32;

    // Unallocated balance cannot be spent by #101 until explicitly allocated
    let ph_over = client.compute_spend_payload_hash(&token_id, &mux_rec, &101u64, &500i128);
    let dig_over = client.compute_auth_digest(&101u64, &2u64, &1u64, &valid_until, &ph_over);
    let sig_unalloc = HybridSignature {
        mux_id: 101,
        policy_epoch: 2,
        nonce: 1,
        valid_until_ledger: valid_until,
        payload_hash: ph_over,
        ed25519_sig: Some(BytesN::from_array(
            &env,
            &ed_sk.sign(&dig_over.to_array()).to_bytes(),
        )),
        pq_alg: AlgId::MlDsa65,
        pq_sig: Bytes::from_slice(
            &env,
            &Into::<[u8; 3309]>::into(
                pq_sk
                    .sign_deterministic(&dig_over.to_array(), MLDSA_CONTEXT)
                    .unwrap()
                    .encode(),
            ),
        ),
    };
    assert_eq!(
        client.try_execute_spend(&token_id, &mux_rec, &101u64, &500i128, &sig_unalloc),
        Err(Ok(AegisError::ErrInsufficientBucketBalance))
    );

    client.allocate_unallocated_to_bucket(&101u64, &token_id, &5_000i128);

    // Amount > max_per_tx (600) fails cleanly
    let ph_700 = client.compute_spend_payload_hash(&token_id, &mux_rec, &101u64, &700i128);
    let dig_700 = client.compute_auth_digest(&101u64, &2u64, &2u64, &valid_until, &ph_700);
    let sig_700 = HybridSignature {
        mux_id: 101,
        policy_epoch: 2,
        nonce: 2,
        valid_until_ledger: valid_until,
        payload_hash: ph_700,
        ed25519_sig: Some(BytesN::from_array(
            &env,
            &ed_sk.sign(&dig_700.to_array()).to_bytes(),
        )),
        pq_alg: AlgId::MlDsa65,
        pq_sig: Bytes::from_slice(
            &env,
            &Into::<[u8; 3309]>::into(
                pq_sk
                    .sign_deterministic(&dig_700.to_array(), MLDSA_CONTEXT)
                    .unwrap()
                    .encode(),
            ),
        ),
    };
    assert_eq!(
        client.try_execute_spend(&token_id, &mux_rec, &101u64, &700i128, &sig_700),
        Err(Ok(AegisError::ErrBucketCapExceeded))
    );

    // Valid spend within cap and bucket balance succeeds
    client.execute_spend(&token_id, &mux_rec, &101u64, &500i128, &sig_unalloc);
    assert_eq!(token_client.balance(&recipient_addr), 500i128);
    assert_eq!(client.get_bucket_balance(&101u64, &token_id), 4_500i128);
}

#[test]
fn test_cap84_muxed_contract_w_strkey_isolation() {
    let env = fast_env();
    // Valid CAP-84 W... muxed contract strkey with mux_id = 0
    let w_zero = MuxedAddress::from_str(
        &env,
        "WAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADCKU",
    );
    assert_eq!(w_zero.id(), Some(0));
    assert!(crate::muxed::validate_muxed_target(&w_zero, 0, true).is_ok());
    assert_eq!(
        crate::muxed::validate_muxed_target(&w_zero, 101, true),
        Err(AegisError::ErrMuxMismatch)
    );
    let plain_mux: MuxedAddress = Address::generate(&env).into();
    assert_eq!(
        crate::muxed::validate_muxed_target(&plain_mux, 101, true),
        Err(AegisError::ErrMuxMismatch)
    );
}
