//! Regression tests for weaknesses found in review. Each one fails against the code before its fix.

extern crate std;

mod common;

use soroban_sdk::{
    testutils::{Address as _, Events as _, Ledger as _, MuxedAddress as _},
    token::StellarAssetClient,
    vec, Address, Bytes, BytesN, IntoVal, MuxedAddress, String as SdkString, Symbol, Val,
    Vec as SdkVec,
};

use aegis_harness::crypto_helper::DemoSignerBundle;
use aegis_harness::test_doubles::{
    MockChainlinkProxy, MockChainlinkProxyClient, MockManagedVault, MockReflectorOracle,
    MockReflectorOracleClient,
};
use aegis_vault::error::AegisError;
use aegis_vault::session::verify_auth_with_threshold_read_only;
use aegis_vault::state::{
    AlgId, DataKey, HybridSignature, OracleFeedKind, OracleFeedSpec, OracleGuardPolicy, SignerSet,
    MAX_PAUSE_OVERRIDE_LEDGERS,
};
use common::*;
use fleet_beacon::DispatchResult;

/// Signs a payment with both quorum keys.
fn spend_sig(
    ctx: &Ctx<'_>,
    token: &Address,
    to: &MuxedAddress,
    mux_id: u64,
    amount: i128,
    nonce: u64,
) -> HybridSignature {
    let epoch = ctx.vault.get_policy().epoch;
    let payload = ctx
        .vault
        .compute_spend_payload_hash(token, to, &mux_id, &amount);
    let digest = ctx
        .vault
        .compute_auth_digest(&mux_id, &epoch, &nonce, &VALID_UNTIL, &payload);
    ctx.quorum.sign_hybrid(
        &ctx.env,
        ALG,
        mux_id,
        epoch,
        nonce,
        VALID_UNTIL,
        payload,
        &digest,
        true,
        true,
    )
}

/// Mints `amount` of the test token to the vault and allocates it to `mux_id`.
fn fund(ctx: &Ctx<'_>, mux_id: u64, amount: i128) -> Address {
    StellarAssetClient::new(&ctx.env, &ctx.token).mint(&ctx.vault_id, &amount);
    ctx.vault
        .allocate_unallocated_to_bucket(&mux_id, &ctx.token, &amount);
    ctx.token.clone()
}

fn rotate(ctx: &Ctx<'_>, new: &DemoSignerBundle, alg: AlgId) -> u64 {
    let pk = match alg {
        AlgId::Ed25519 => new.ed25519_pk(&ctx.env).into(),
        _ => new.mldsa_pk(&ctx.env, alg),
    };
    let epoch = ctx.vault.get_policy().epoch;
    let proof = new.sign_possession(
        &ctx.env,
        alg,
        &ctx.vault.compute_possession_digest(&alg, &pk),
    );
    ctx.vault.enroll_signer(&alg, &pk, &epoch, &proof)
}

// 1. ------------------------------------------------------------------------------------------

#[test]
fn inv_upgrade_consent_from_before_sealing_is_void() {
    let ctx = setup();
    let env = &ctx.env;
    let wasm_hash = env.deployer().upload_contract_wasm(minimal_wasm(env));
    env.mock_all_auths();
    ctx.vault.approve_fleet_upgrade(&2u64, &wasm_hash);
    seal(&ctx);

    env.mock_all_auths();
    let try_apply = || {
        env.as_contract(&ctx.beacon_id, || {
            ctx.vault.try_apply_fleet_upgrade(&2u64, &wasm_hash)
        })
    };
    assert_eq!(try_apply(), Err(Ok(AegisError::ErrUpgradeNotApproved)));

    // Rotating a key voids the quorum's own consent too; giving it again works.
    ctx.vault.approve_fleet_upgrade(&2u64, &wasm_hash);
    rotate(&ctx, &DemoSignerBundle::from_seed_byte(99), ALG);
    assert_eq!(try_apply(), Err(Ok(AegisError::ErrUpgradeNotApproved)));
    ctx.vault.approve_fleet_upgrade(&2u64, &wasm_hash);
    assert_eq!(try_apply(), Ok(Ok(())));
}

#[test]
fn inv_session_keys_die_with_the_policy_epoch() {
    let ctx = setup();
    let env = &ctx.env;
    let agent = DemoSignerBundle::from_seed_byte(77);
    let agent_pk = agent.ed25519_pk(env);

    let verify = || {
        let config = ctx.vault.get_policy();
        let payload = BytesN::from_array(env, &[5u8; 32]);
        let digest =
            ctx.vault
                .compute_auth_digest(&101u64, &config.epoch, &1u64, &VALID_UNTIL, &payload);
        let sig = HybridSignature {
            mux_id: 101,
            policy_epoch: config.epoch,
            nonce: 1,
            valid_until_ledger: VALID_UNTIL,
            payload_hash: payload,
            ed25519_sig: Some(agent.sign_ed25519(env, &digest)),
            pq_alg: AlgId::Ed25519,
            pq_sig: Bytes::new(env),
        };
        env.as_contract(&ctx.vault_id, || {
            let signers: SignerSet = env.storage().persistent().get(&DataKey::Signers).unwrap();
            let pk = Some(agent_pk.clone());
            verify_auth_with_threshold_read_only(
                env, &config, &signers, 101, 10, 100, &digest, &sig, pk,
            )
            .map(|_| ())
        })
    };
    let enroll = || {
        env.mock_all_auths();
        ctx.vault
            .enroll_session_key(&101u64, &agent_pk, &300_000u32);
    };

    enroll();
    assert_eq!(verify(), Ok(()));
    seal(&ctx);
    assert_eq!(verify(), Err(AegisError::ErrSessionKeyExpired));

    enroll();
    assert_eq!(verify(), Ok(()));
    rotate(&ctx, &DemoSignerBundle::from_seed_byte(99), ALG);
    assert_eq!(verify(), Err(AegisError::ErrSessionKeyExpired));
}

// 2. ------------------------------------------------------------------------------------------

#[test]
fn inv_fleet_pause_cannot_lock_funds_against_the_quorum() {
    let ctx = setup();
    let env = &ctx.env;
    env.mock_all_auths();
    // Before sealing the admin is a classical account, which must not be able to plant an override.
    assert_eq!(
        ctx.vault.try_override_fleet_pause(&2_000u32),
        Err(Ok(AegisError::ErrInvalidQuorum))
    );
    seal(&ctx);
    env.mock_all_auths();
    let token = fund(&ctx, 101, 1_000);
    let to: MuxedAddress = Address::generate(env).into();
    let pay = |nonce| {
        let sig = spend_sig(&ctx, &token, &to, 101, 10, nonce);
        ctx.vault
            .try_execute_spend(&token, &to, &101u64, &10i128, &sig)
    };

    ctx.beacon.emergency_pause_vault(&ctx.vault_id, &true);
    assert_eq!(pay(1), Err(Ok(AegisError::ErrFleetVetoed)));

    let now = env.ledger().sequence();
    assert_eq!(
        ctx.vault
            .try_override_fleet_pause(&(now + MAX_PAUSE_OVERRIDE_LEDGERS + 1)),
        Err(Ok(AegisError::ErrInvalidAmount))
    );
    ctx.vault.override_fleet_pause(&(now + 100));
    assert_eq!(pay(1), Ok(Ok(())));

    // Agents stay paused.
    let agent = Some(BytesN::from_array(env, &[9u8; 32]));
    let recipient = BytesN::from_array(env, &[7u8; 32]);
    let sig = spend_sig(&ctx, &token, &to, 101, 10, 2);
    let bridge = ctx.vault.try_execute_cross_chain_bridge(
        &aegis_vault::state::BridgeRail::Cctp,
        &101u64,
        &6u32,
        &recipient,
        &token,
        &10i128,
        &0i128,
        &sig,
        &agent,
    );
    assert_eq!(bridge, Err(Ok(AegisError::ErrFleetVetoed)));

    // The override ends by itself, or as soon as the quorum says so.
    env.ledger().with_mut(|l| l.sequence_number = now + 101);
    assert_eq!(pay(3), Err(Ok(AegisError::ErrFleetVetoed)));
    ctx.vault.override_fleet_pause(&(now + 200));
    ctx.vault.override_fleet_pause(&0u32);
    assert_eq!(pay(4), Err(Ok(AegisError::ErrFleetVetoed)));
}

// 3. ------------------------------------------------------------------------------------------

#[test]
fn inv_rotation_needs_proof_that_the_new_key_signs() {
    let ctx = setup();
    seal(&ctx);
    let env = &ctx.env;
    let epoch = ctx.vault.get_policy().epoch;
    let next = DemoSignerBundle::from_seed_byte(99);
    let next_pk = next.mldsa_pk(env, ALG);
    let garbage = Bytes::from_slice(env, &[0xABu8; 1952]);

    // The quorum really approves each of these calls; only the proof is wrong.
    let attempt = |pk: &Bytes, proof: &Bytes, nonce: i64| {
        let args: SdkVec<Val> = vec![
            env,
            ALG.into_val(env),
            pk.into_val(env),
            epoch.into_val(env),
            proof.into_val(env),
        ];
        env.set_auths(&[quorum_entry(
            &ctx,
            &ctx.quorum,
            "enroll_signer",
            args,
            epoch,
            nonce,
            HYBRID,
        )]);
        ctx.vault.try_enroll_signer(&ALG, pk, &epoch, proof)
    };
    let digest = ctx.vault.compute_possession_digest(&ALG, &next_pk);
    let by_old_key = ctx.quorum.sign_possession(env, ALG, &digest);
    let good = next.sign_possession(env, ALG, &digest);

    assert!(attempt(&garbage, &good, 1).is_err());
    assert!(attempt(&next_pk, &by_old_key, 2).is_err());
    assert_eq!(
        attempt(&next_pk, &Bytes::new(env), 3),
        Err(Ok(AegisError::ErrInvalidPayloadLen))
    );
    assert_eq!(ctx.vault.get_policy().epoch, epoch, "nothing was rotated");

    assert_eq!(attempt(&next_pk, &good, 4), Ok(Ok(epoch + 1)));

    // The new ML-DSA key and the unchanged Ed25519 key now govern together.
    let mut rotated = ctx.quorum.clone();
    rotated.mldsa65_sk = next.mldsa65_sk.clone();
    let args: SdkVec<Val> = vec![env, 101u64.into_val(env), 7u32.into_val(env)];
    env.set_auths(&[quorum_entry(
        &ctx,
        &rotated,
        "freeze_bucket",
        args,
        epoch + 1,
        5,
        HYBRID,
    )]);
    ctx.vault.freeze_bucket(&101u64, &7u32);

    // The Ed25519 leg follows the same rule.
    env.mock_all_auths();
    let ed_pk: Bytes = next.ed25519_pk(env).into();
    let short = Bytes::from_slice(env, &[0u8; 63]);
    assert_eq!(
        ctx.vault
            .try_enroll_signer(&AlgId::Ed25519, &ed_pk, &(epoch + 1), &short),
        Err(Ok(AegisError::ErrInvalidPayloadLen))
    );
    assert_eq!(rotate(&ctx, &next, AlgId::Ed25519), epoch + 2);
}

// 4. ------------------------------------------------------------------------------------------

#[test]
fn inv_bucket_cap_rolls_with_time_and_not_with_key_changes() {
    let mut ctx = setup();
    seal(&ctx);
    ctx.env.mock_all_auths();
    // 1,000 per payment, 2,000 in any `window` ledgers.
    let configure = |ctx: &Ctx<'_>, window: u32| {
        ctx.vault
            .configure_bucket(&101u64, &ctx.token, &1_000i128, &2_000i128, &window, &false)
    };
    configure(&ctx, 100);
    let token = fund(&ctx, 101, 10_000);
    let to: MuxedAddress = Address::generate(&ctx.env).into();
    let mut nonce = 0;
    let mut pay = |ctx: &Ctx<'_>, amount: i128| {
        nonce += 1;
        let sig = spend_sig(ctx, &token, &to, 101, amount, nonce);
        ctx.vault
            .try_execute_spend(&token, &to, &101u64, &amount, &sig)
    };
    let at = |ctx: &Ctx<'_>, ledger: u32| ctx.env.ledger().with_mut(|l| l.sequence_number = ledger);
    let over = Err(Ok(AegisError::ErrBucketCapExceeded));

    assert!(pay(&ctx, 1_000).is_ok());
    at(&ctx, 1_050);
    assert!(pay(&ctx, 1_000).is_ok());
    assert_eq!(pay(&ctx, 1), over);

    // Neither a new signing key nor a re-configuration frees up room.
    let next = DemoSignerBundle::from_seed_byte(99);
    rotate(&ctx, &next, ALG);
    ctx.quorum.mldsa65_sk = next.mldsa65_sk.clone();
    assert_eq!(pay(&ctx, 1), over);
    configure(&ctx, 150);
    assert_eq!(pay(&ctx, 1), over);

    // At 1,160 the first payment has left the window and the second has not.
    at(&ctx, 1_160);
    assert!(pay(&ctx, 1_000).is_ok());
    assert_eq!(pay(&ctx, 1), over);
    at(&ctx, 1_400);
    assert!(pay(&ctx, 1_000).is_ok());
    assert_eq!(ctx.vault.get_bucket(&101u64).window.total_in_window, 1_000);
}

#[test]
fn inv_bucket_switches_token_only_when_empty() {
    let ctx = setup();
    ctx.env.mock_all_auths();
    let other = ctx
        .env
        .register_stellar_asset_contract_v2(Address::generate(&ctx.env))
        .address();
    let switch = |window: u32| {
        ctx.vault
            .try_configure_bucket(&101u64, &other, &10i128, &20i128, &window, &false)
    };
    fund(&ctx, 101, 5);
    assert_eq!(switch(100), Err(Ok(AegisError::ErrTokenMismatch)));

    let to: MuxedAddress = Address::generate(&ctx.env).into();
    let sig = spend_sig(&ctx, &ctx.token, &to, 101, 5, 1);
    ctx.vault
        .execute_spend(&ctx.token, &to, &101u64, &5i128, &sig);
    assert_eq!(switch(0), Err(Ok(AegisError::ErrInvalidAmount)));
    assert_eq!(switch(100), Ok(Ok(())));
}

// 5. ------------------------------------------------------------------------------------------

#[test]
fn inv_veto_covers_one_version_and_can_be_lifted() {
    let ctx = setup();
    let env = &ctx.env;
    seal(&ctx);
    env.mock_all_auths();
    let wasm_hash = env.deployer().upload_contract_wasm(minimal_wasm(env));
    let try_apply = |version: u64| {
        env.as_contract(&ctx.beacon_id, || {
            ctx.vault.try_apply_fleet_upgrade(&version, &wasm_hash)
        })
    };

    ctx.vault.approve_fleet_upgrade(&2u64, &wasm_hash);
    ctx.vault.veto_fleet_upgrade(&2u64);
    assert!(ctx.vault.is_version_vetoed(&2u64));
    assert_eq!(try_apply(2), Err(Ok(AegisError::ErrFleetVetoed)));

    // Other versions are judged on their own.
    assert_eq!(try_apply(3), Err(Ok(AegisError::ErrUpgradeNotApproved)));

    ctx.vault.approve_fleet_upgrade(&2u64, &wasm_hash);
    assert!(!ctx.vault.is_version_vetoed(&2u64));
    assert_eq!(try_apply(2), Ok(Ok(())));
}

// 6. ------------------------------------------------------------------------------------------

#[test]
fn inv_quorum_can_book_a_clawback_loss() {
    let ctx = setup();
    let env = &ctx.env;
    seal(&ctx);
    env.mock_all_auths();
    ctx.vault
        .configure_bucket(&102u64, &ctx.token, &1_000i128, &5_000i128, &100u32, &false);
    let token = fund(&ctx, 101, 1_000);
    fund(&ctx, 102, 1_000);
    let to: MuxedAddress = Address::generate(env).into();
    let pay = |nonce| {
        let sig = spend_sig(&ctx, &token, &to, 102, 10, nonce);
        ctx.vault
            .try_execute_spend(&token, &to, &102u64, &10i128, &sig)
    };
    let write_off = |amount: i128| ctx.vault.try_write_off_shortfall(&101u64, &token, &amount);

    // With no loss there is nothing to write off.
    assert_eq!(write_off(1), Err(Ok(AegisError::ErrInvalidAmount)));

    StellarAssetClient::new(env, &token).clawback(&ctx.vault_id, &300i128);
    // Payments stop until the loss is booked.
    assert_eq!(pay(1), Err(Ok(AegisError::ErrInsufficientBucketBalance)));
    assert_eq!(write_off(301), Err(Ok(AegisError::ErrInvalidAmount)));
    assert_eq!(write_off(300), Ok(Ok(700)));
    assert_eq!(ctx.vault.get_total_allocated(&token), 1_700);
    assert_eq!(pay(1), Ok(Ok(())));
}

// 7. ------------------------------------------------------------------------------------------

#[test]
fn inv_muxed_recipient_id_reaches_the_token() {
    let ctx = setup();
    let env = &ctx.env;
    seal(&ctx);
    env.mock_all_auths();
    ctx.vault
        .configure_bucket(&101u64, &ctx.token, &100i128, &1_000i128, &100u32, &true);
    let token = fund(&ctx, 101, 100);
    let custodian = Address::generate(env);
    let pay = |to: &MuxedAddress, nonce| {
        let sig = spend_sig(&ctx, &token, to, 101, 10, nonce);
        ctx.vault
            .try_execute_spend(&token, to, &101u64, &10i128, &sig)
    };

    // This bucket insists on an ID, so a deposit the custodian could not attribute is refused.
    assert_eq!(
        pay(&custodian.clone().into(), 1),
        Err(Ok(AegisError::ErrMuxMismatch))
    );

    // Customer 999 is the custodian's number, unrelated to bucket 101.
    let customer = MuxedAddress::new(custodian.clone(), 999);
    assert_eq!(pay(&customer, 2), Ok(Ok(())));
    let transfer = env.events().all().filter_by_contract(&token);
    let seen = std::format!("{:?}", transfer);
    assert!(
        seen.contains("to_muxed_id") && seen.contains("999"),
        "{seen}"
    );

    // The ID is signed: the same signature cannot credit another customer.
    let sig = spend_sig(&ctx, &token, &customer, 101, 10, 3);
    assert_eq!(
        ctx.vault.try_execute_spend(
            &token,
            &MuxedAddress::new(custodian, 998),
            &101u64,
            &10i128,
            &sig
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
}

// 8. ------------------------------------------------------------------------------------------

#[test]
fn inv_one_refusing_vault_does_not_block_the_fleet() {
    let ctx = setup();
    let env = &ctx.env;
    seal(&ctx);
    env.mock_all_auths();
    let willing = env.register(MockManagedVault, ());
    let stranger = Address::generate(env);
    ctx.beacon.register_vault(&willing);
    // Nothing has confirmed what code this vault runs.
    assert_eq!(ctx.beacon.get_vault_state(&willing).effective_version, 0);

    let wasm_hash = env.deployer().upload_contract_wasm(minimal_wasm(env));
    let version = ctx.beacon.queue_fleet_upgrade(&wasm_hash, &5u32);
    env.ledger().with_mut(|l| l.sequence_number += 10);
    let targets = vec![env, ctx.vault_id.clone(), willing.clone(), stranger];
    let dispatch = || {
        ctx.beacon
            .dispatch_vault_upgrades(&targets)
            .iter()
            .map(|o| o.result)
            .collect::<std::vec::Vec<_>>()
    };

    assert_eq!(
        dispatch(),
        [
            DispatchResult::Refused(AegisError::ErrUpgradeNotApproved as u32),
            DispatchResult::Upgraded,
            DispatchResult::Skipped
        ]
    );
    // A refusal is not recorded as an upgrade, so the vault can still follow later.
    assert_eq!(
        ctx.beacon.get_vault_state(&ctx.vault_id).effective_version,
        0
    );
    ctx.vault.approve_fleet_upgrade(&version, &wasm_hash);
    assert_eq!(
        dispatch(),
        [
            DispatchResult::Upgraded,
            DispatchResult::AlreadyCurrent,
            DispatchResult::Skipped
        ]
    );
}

// 9. ------------------------------------------------------------------------------------------

#[test]
fn inv_price_guard_stops_when_both_feeds_agree_on_a_depeg() {
    let ctx = setup();
    let env = &ctx.env;
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = 1_000_000);
    let reflector_id = env.register(MockReflectorOracle, ());
    let chainlink_id = env.register(MockChainlinkProxy, ());
    let chainlink = MockChainlinkProxyClient::new(env, &chainlink_id);
    let set_price = |price_e8: i128| {
        MockReflectorOracleClient::new(env, &reflector_id).set_feed(
            &14u32,
            &(price_e8 * 1_000_000),
            &999_990u64,
        );
        chainlink.set_round(&price_e8, &999_990u64);
    };
    let policy = |symbol: &str, min_price_e8: i128, max_price_e8: i128| {
        let feed = |contract: &Address, kind, decimals| OracleFeedSpec {
            contract: contract.clone(),
            kind,
            feed_id: BytesN::from_array(env, &[1u8; 32]),
            asset_symbol: Symbol::new(env, symbol),
            decimals,
        };
        OracleGuardPolicy {
            primary: feed(&reflector_id, OracleFeedKind::Reflector, 14),
            secondary: feed(&chainlink_id, OracleFeedKind::Chainlink, 18),
            max_staleness_secs: 300,
            max_bps_spread: 150,
            min_price_e8,
            max_price_e8,
            enabled: true,
        }
    };

    for (min, max) in [(0, 103_000_000), (103_000_000, 97_000_000)] {
        assert_eq!(
            ctx.vault
                .try_configure_oracle_guard(&policy("USDC", min, max)),
            Err(Ok(AegisError::ErrInvalidOracleConfig))
        );
    }
    ctx.vault
        .configure_oracle_guard(&policy("USDC", 97_000_000, 103_000_000));
    let out_of_band = AegisError::ErrOraclePriceOutOfBand as u32;
    for (price, code) in [
        (100_000_000, 0),
        (97_000_000, 0),
        (96_999_999, out_of_band),
        (92_000_000, out_of_band),
        (103_000_001, out_of_band),
    ] {
        set_price(price);
        assert_eq!(ctx.vault.probe_oracle_guard(), code, "price {price}");
    }

    // A feed has to describe itself as the configured asset, whatever that asset is.
    set_price(100_000_000);
    ctx.vault
        .configure_oracle_guard(&policy("EURC", 97_000_000, 103_000_000));
    let wrong_asset = AegisError::ErrInvalidOracleConfig as u32;
    assert_eq!(ctx.vault.probe_oracle_guard(), wrong_asset);
    chainlink.set_metadata(&18u32, &SdkString::from_str(env, "EURCX/USD"));
    assert_eq!(ctx.vault.probe_oracle_guard(), wrong_asset);
    chainlink.set_metadata(&18u32, &SdkString::from_str(env, "EURC/USD"));
    assert_eq!(ctx.vault.probe_oracle_guard(), 0);
}

// 12. -----------------------------------------------------------------------------------------

#[test]
fn inv_audit_reports_what_a_payment_would_return() {
    let ctx = setup();
    let env = &ctx.env;
    seal(&ctx);
    env.mock_all_auths();
    let configure = |mux_id: u64| {
        ctx.vault
            .configure_bucket(&mux_id, &ctx.token, &100i128, &150i128, &100u32, &false)
    };
    configure(101);
    configure(103);
    let token = fund(&ctx, 101, 1_000);
    fund(&ctx, 103, 1_000);
    ctx.vault.configure_channel_policy(
        &token,
        &Address::generate(env),
        &vec![env, Address::generate(env)],
        &100i128,
        &10u32,
    );
    let to: MuxedAddress = Address::generate(env).into();

    // Runs both on the same state and returns the shared result code (0 means paid).
    let compare = |mux_id: u64, amount: i128, sig: &HybridSignature| {
        let audited = ctx
            .vault
            .audit_rejected_attempt(&token, &to, &mux_id, &amount, sig);
        let executed = match ctx
            .vault
            .try_execute_spend(&token, &to, &mux_id, &amount, sig)
        {
            Ok(_) => 0,
            Err(Ok(e)) => e as u32,
            Err(Err(e)) => panic!("{e:?}"),
        };
        assert_eq!(audited, executed, "bucket {mux_id}, amount {amount}");
        executed
    };
    let signed =
        |mux_id: u64, amount: i128, nonce: u64| spend_sig(&ctx, &token, &to, mux_id, amount, nonce);

    let paid = signed(101, 100, 1);
    assert_eq!(compare(101, 100, &paid), 0);
    assert_eq!(
        compare(101, 10, &paid),
        AegisError::ErrInvalidActionPayload as u32
    );
    assert_eq!(
        compare(101, 60, &signed(101, 60, 2)),
        AegisError::ErrBucketCapExceeded as u32
    );
    // The audit used to report this one as fine: bucket 103 may only pay through channels.
    assert_eq!(
        compare(103, 10, &signed(103, 10, 3)),
        AegisError::ErrChannelActive as u32
    );
    StellarAssetClient::new(env, &token).clawback(&ctx.vault_id, &1i128);
    assert_eq!(
        compare(101, 10, &signed(101, 10, 4)),
        AegisError::ErrInsufficientBucketBalance as u32
    );
}
