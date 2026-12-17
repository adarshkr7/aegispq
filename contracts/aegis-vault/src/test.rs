extern crate std;

use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use soroban_sdk::{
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
use crate::error::AegisError;
use crate::state::{AlgId, HybridSignature, MigrationMode};
use crate::{AegisVault, AegisVaultClient};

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
    let beacon = Address::generate(&env);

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
        ),
        Err(Ok(AegisError::AlreadyInitialized))
    );

    // Reserve SLH-DSA slot honestly (epoch advances 1 -> 2)
    let slh_desc = Bytes::from_slice(&env, b"slh-dsa-shake-128f-slot-v1");
    let new_epoch = client.enroll_signer(&AlgId::SlhDsaPlaceholder, &slh_desc, &1u64);
    assert_eq!(new_epoch, 2);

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

    let (ed_sk, pq_sk, ed_pk, pq_pk) = make_keys(&env, 8);
    let admin = Address::generate(&env);
    let beacon = Address::generate(&env);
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
    );
    client.advance_mode(&MigrationMode::HybridEnforced);
    client.configure_bucket(&101u64, &600i128, &1_000i128);

    let payload_hash = BytesN::from_array(&env, &[0xABu8; 32]);
    let digest = client.compute_spend_digest(&101u64, &2u64, &1u64, &payload_hash);

    let ed_sig = BytesN::from_array(&env, &ed_sk.sign(&digest.to_array()).to_bytes());
    let pq_sig_arr: [u8; 3309] = pq_sk
        .sign_deterministic(&digest.to_array(), MLDSA_CONTEXT)
        .unwrap()
        .encode()
        .into();

    let sig = HybridSignature {
        mux_id: 101,
        policy_epoch: 2,
        nonce: 1,
        payload_hash: payload_hash.clone(),
        ed25519_sig: Some(ed_sig),
        pq_alg: AlgId::MlDsa65,
        pq_sig: Bytes::from_slice(&env, &pq_sig_arr),
    };

    let mux_rec: MuxedAddress = recipient_addr.clone().into();
    // Amount > max_per_tx (600) fails cleanly
    assert_eq!(
        client.try_execute_spend(&token_id, &mux_rec, &101u64, &700i128, &sig),
        Err(Ok(AegisError::ErrBucketCapExceeded))
    );

    // Valid spend within cap succeeds
    client.execute_spend(&token_id, &mux_rec, &101u64, &500i128, &sig);
    assert_eq!(token_client.balance(&recipient_addr), 500i128);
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
    assert!(crate::muxed::validate_muxed_target(&w_zero, 0).is_ok());
    assert_eq!(
        crate::muxed::validate_muxed_target(&w_zero, 101),
        Err(AegisError::ErrMuxMismatch)
    );
}
