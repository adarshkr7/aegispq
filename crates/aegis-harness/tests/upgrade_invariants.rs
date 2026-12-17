use ed25519_dalek::Signer;
use mock_fault_oracle::{MockFaultOracle, MockFaultOracleClient};
use proptest::prelude::*;
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger as _},
    token::{Client as TokenClient, StellarAssetClient as TokenAdminClient},
    vec, Address, Bytes, BytesN, Env, MuxedAddress, Symbol,
};

use aegis_harness::crypto_helper::DemoSignerBundle;
use aegis_harness::test_doubles::{
    MockCctpForwarder, MockCctpForwarderClient, MockCctpMessenger, MockCctpMessengerClient,
    MockChainlinkProxy, MockChainlinkProxyClient, MockChannelFactory, MockChannelFactoryClient,
    MockOneWayChannel, MockOneWayChannelClient, MockReflectorOracle, MockReflectorOracleClient,
};
use aegis_vault::error::AegisError;
use aegis_vault::state::{
    AlgId, BridgeRail, CrossChainPolicy, MigrationMode, OracleFeedKind, OracleFeedSpec,
    OracleGuardPolicy,
};
use aegis_vault::{AegisVault, AegisVaultClient};
use fleet_beacon::{FleetBeacon, FleetBeaconClient};

fn fast_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

struct HarnessCtx<'a> {
    env: Env,
    admin: Address,
    bundle: DemoSignerBundle,
    vault_id: Address,
    vault: AegisVaultClient<'a>,
    beacon: FleetBeaconClient<'a>,
    token_id: Address,
    token: TokenClient<'a>,
    recipient: Address,
}

fn setup_hybrid_vault<'a>(seed: u8, mint_amount: i128) -> HarnessCtx<'a> {
    let env = fast_env();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    env.ledger().with_mut(|l| {
        l.sequence_number = 1_000;
        l.timestamp = 1_797_515_700;
    });

    let bundle = DemoSignerBundle::from_seed_byte(seed);
    let admin = Address::generate(&env);
    let recipient = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
    let token_id = sac.address();
    let token = TokenClient::new(&env, &token_id);

    let beacon_id = env.register(FleetBeacon, ());
    let beacon = FleetBeaconClient::new(&env, &beacon_id);
    let w1 = BytesN::from_array(&env, &[1u8; 32]);
    beacon.init_beacon(&admin, &w1, &20u32);

    let vault_id = env.register(AegisVault, ());
    let vault = AegisVaultClient::new(&env, &vault_id);
    beacon.register_vault(&vault_id);

    TokenAdminClient::new(&env, &token_id).mint(&vault_id, &mint_amount);

    vault.init_policy(
        &admin,
        &bundle.ed25519_pk(&env),
        &AlgId::MlDsa44,
        &bundle.mldsa_pk(&env, AlgId::MlDsa44),
        &beacon_id,
        &2_000_000_000u64,
        &20u32,
    );
    vault.advance_mode(&MigrationMode::HybridEnforced);

    HarnessCtx {
        env,
        admin,
        bundle,
        vault_id,
        vault,
        beacon,
        token_id,
        token,
        recipient,
    }
}

fn sign_vault_digest(
    ctx: &HarnessCtx<'_>,
    mux_id: u64,
    nonce: u64,
    use_ed: bool,
    use_pq: bool,
) -> aegis_vault::state::HybridSignature {
    let payload_hash = BytesN::from_array(&ctx.env, &[0x42u8; 32]);
    let epoch = ctx.vault.get_policy().epoch;
    let digest = ctx
        .vault
        .compute_spend_digest(&mux_id, &epoch, &nonce, &payload_hash);
    ctx.bundle.sign_hybrid(
        &ctx.env,
        AlgId::MlDsa44,
        mux_id,
        epoch,
        nonce,
        payload_hash,
        &digest,
        use_ed,
        use_pq,
    )
}

#[test]
fn inv_mpp_channel_pq_topup_guard_and_refund_lifecycle() {
    let ctx = setup_hybrid_vault(7, 10_000_000);
    let session_agent = DemoSignerBundle::from_seed_byte(77);
    let session_pk = session_agent.ed25519_pk(&ctx.env);
    let commitment_key = BytesN::from_array(&ctx.env, &[0x99u8; 32]);

    // Upload MockOneWayChannel as test-env WASM & configure MockChannelFactory (mirrors real deploy_v2)
    let chan_wasm_hash = ctx.env.upload(MockOneWayChannel);
    let factory_id = ctx.env.register(MockChannelFactory, ());
    let factory = MockChannelFactoryClient::new(&ctx.env, &factory_id);
    factory.set_wasm(&chan_wasm_hash);

    ctx.vault
        .configure_channel_policy(&ctx.token_id, &factory_id, &5_000_000i128, &50u32);

    // 1. Agent/session key CANNOT open Bucket #103 channel
    let bad_open_sig = sign_vault_digest(&ctx, 103, 1, true, false);
    let salt1 = BytesN::from_array(&ctx.env, &[1u8; 32]);
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt1,
            &ctx.recipient,
            &commitment_key,
            &2_000_000i128,
            &bad_open_sig,
            &Some(session_pk.clone()),
        ),
        Err(Ok(AegisError::ErrPqEscalationRequired))
    );

    // 2. Ed25519-only without PQ CANNOT open Bucket #103 channel
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt1,
            &ctx.recipient,
            &commitment_key,
            &2_000_000i128,
            &bad_open_sig,
            &None,
        ),
        Err(Ok(AegisError::ErrModeLocked))
    );

    // 3. Valid Hybrid PQ open within 5_000_000 ceiling succeeds via factory deploy_v2 + __constructor
    let good_open = sign_vault_digest(&ctx, 103, 2, true, true);
    let chan1_id = ctx.vault.open_inference_channel(
        &salt1,
        &ctx.recipient,
        &commitment_key,
        &2_000_000i128,
        &good_open,
        &None,
    );
    assert_eq!(ctx.token.balance(&chan1_id), 2_000_000i128);

    // 4. Unilateral agent top-up blocked with ErrPqEscalationRequired
    let topup_try = sign_vault_digest(&ctx, 103, 3, true, false);
    assert_eq!(
        ctx.vault.try_top_up_inference_channel(
            &chan1_id,
            &500_000i128,
            &topup_try,
            &Some(session_pk),
        ),
        Err(Ok(AegisError::ErrPqEscalationRequired))
    );

    // 5. Top-up past Bucket #103 ceiling (2_000_000 + 3_500_000 > 5_000_000) fails
    let too_big_sig = sign_vault_digest(&ctx, 103, 4, true, true);
    assert_eq!(
        ctx.vault
            .try_top_up_inference_channel(&chan1_id, &3_500_000i128, &too_big_sig, &None),
        Err(Ok(AegisError::ErrBucketCapExceeded))
    );

    // 6. Valid Hybrid PQ top-up (+1_000_000 -> total 3_000_000) succeeds
    let ok_topup = sign_vault_digest(&ctx, 103, 5, true, true);
    ctx.vault
        .top_up_inference_channel(&chan1_id, &1_000_000i128, &ok_topup, &None);
    assert_eq!(ctx.token.balance(&chan1_id), 3_000_000i128);

    // 7. Close with 5_000 stroops metered -> recipient gets 5_000, unspent 2_995_000 auto-refunded
    let chan1 = MockOneWayChannelClient::new(&ctx.env, &chan1_id);
    chan1.close(&5_000i128, &BytesN::from_array(&ctx.env, &[0x11u8; 64]));
    assert_eq!(ctx.token.balance(&ctx.recipient), 5_000i128);
    assert_eq!(chan1.balance(), 0i128);
    assert_eq!(ctx.token.balance(&ctx.vault_id), 9_995_000i128);
    ctx.vault.reconcile_closed_channel(&chan1_id);
    let cp = ctx.vault.get_channel_policy();
    assert_eq!(cp.active_channel, None);
    assert_eq!(cp.reclaimed_total, 2_995_000i128);

    // 8. Fallback reclaim lifecycle: when try_transfer fails or server disappears,
    // close_start -> wait refund_waiting_period -> finish_channel_refund reclaims funds.
    let salt2 = BytesN::from_array(&ctx.env, &[2u8; 32]);
    let open2 = sign_vault_digest(&ctx, 103, 6, true, true);
    let chan2_id = ctx.vault.open_inference_channel(
        &salt2,
        &ctx.recipient,
        &commitment_key,
        &1_000_000i128,
        &open2,
        &None,
    );
    let chan2 = MockOneWayChannelClient::new(&ctx.env, &chan2_id);
    chan2.set_fail_refund_on_close(&true);
    assert_eq!(ctx.token.balance(&chan2_id), 1_000_000i128);

    // Server closes with 10_000 metered but try_transfer refund silently fails -> 990_000 trapped
    chan2.close(&10_000i128, &BytesN::from_array(&ctx.env, &[0x22u8; 64]));
    assert_eq!(chan2.balance(), 990_000i128);

    ctx.vault.start_channel_reclaim(&chan2_id);
    ctx.env.ledger().with_mut(|l| {
        l.sequence_number += 55;
    });
    let recovered = ctx.vault.finish_channel_refund(&chan2_id);
    assert_eq!(recovered, 990_000i128);
    assert_eq!(chan2.balance(), 0i128);
    assert_eq!(ctx.token.balance(&ctx.vault_id), 9_985_000i128);
}

#[test]
fn inv_pq_escalation_threshold_fleet_isolation_and_inbound_cctp() {
    let ctx = setup_hybrid_vault(12, 20_000_000);
    let session_bundle = DemoSignerBundle::from_seed_byte(88);
    let session_pk = session_bundle.ed25519_pk(&ctx.env);

    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let cctp = MockCctpMessengerClient::new(&ctx.env, &cctp_id);
    let fwd_id = ctx.env.register(MockCctpForwarder, ());
    let fwd = MockCctpForwarderClient::new(&ctx.env, &fwd_id);

    let good_recip = BytesN::from_array(&ctx.env, &[0xAAu8; 32]);
    let bad_recip = BytesN::from_array(&ctx.env, &[0xBBu8; 32]);

    ctx.vault.configure_bucket(&101u64, &500_000i128, &2_000_000i128);
    ctx.vault.configure_bucket(&102u64, &5_000_000i128, &10_000_000i128);
    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            allowed_domains: vec![&ctx.env, 6u32, 27u32],
            allowed_recipients: vec![&ctx.env, good_recip.clone()],
            max_per_tx: 5_000_000,
            rolling_window_cap: 10_000_000,
            rolling_window_ledgers: 720,
            pq_escalation_threshold: 1_000_000,
            cctp_messenger: cctp_id.clone(),
            cctp_forwarder: Some(fwd_id.clone()),
            lz_endpoint: None,
        },
    );

    ctx.vault.enroll_session_key(&102u64, &session_pk, &1_050u32);

    // Helper closure to sign with session_bundle Ed25519
    let payload_hash = BytesN::from_array(&ctx.env, &[0x33u8; 32]);
    let sign_session = |nonce: u64| {
        let digest = ctx
            .vault
            .compute_spend_digest(&102u64, &2u64, &nonce, &payload_hash);
        let sig_raw = session_bundle.ed_sk.sign(&digest.to_array()).to_bytes();
        aegis_vault::state::HybridSignature {
            mux_id: 102,
            policy_epoch: 2,
            nonce,
            payload_hash: payload_hash.clone(),
            ed25519_sig: Some(BytesN::from_array(&ctx.env, &sig_raw)),
            pq_alg: AlgId::Ed25519,
            pq_sig: Bytes::new(&ctx.env),
        }
    };

    // 1. Unapproved domain -> ErrDomainDenied
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &99u32,
            &good_recip,
            &ctx.token_id,
            &500_000i128,
            &0i128,
            &sign_session(1),
            &Some(session_pk.clone()),
        ),
        Err(Ok(AegisError::ErrDomainDenied))
    );

    // 2. Unapproved recipient -> ErrRecipientDenied
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &bad_recip,
            &ctx.token_id,
            &500_000i128,
            &0i128,
            &sign_session(2),
            &Some(session_pk.clone()),
        ),
        Err(Ok(AegisError::ErrRecipientDenied))
    );

    // 3. Above pq_escalation_threshold with session key -> ErrPqEscalationRequired
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &good_recip,
            &ctx.token_id,
            &2_000_000i128,
            &0i128,
            &sign_session(3),
            &Some(session_pk.clone()),
        ),
        Err(Ok(AegisError::ErrPqEscalationRequired))
    );

    // 4. Routine bridge <= pq_escalation_threshold with active session key SUCCEEDS
    ctx.vault.execute_cross_chain_bridge(
        &BridgeRail::Cctp,
        &102u64,
        &6u32,
        &good_recip,
        &ctx.token_id,
        &500_000i128,
        &0i128,
        &sign_session(4),
        &Some(session_pk.clone()),
    );
    assert_eq!(cctp.burn_count(), 1);
    assert_eq!(ctx.token.balance(&ctx.vault_id), 19_500_000i128);

    // 5. Large bridge > pq_escalation_threshold SUCCEEDS with Hybrid PQ
    let pq_sig = sign_vault_digest(&ctx, 102, 5, true, true);
    ctx.vault.execute_cross_chain_bridge(
        &BridgeRail::Cctp,
        &102u64,
        &6u32,
        &good_recip,
        &ctx.token_id,
        &2_000_000i128,
        &0i128,
        &pq_sig,
        &None,
    );
    assert_eq!(cctp.burn_count(), 2);

    // 6. LayerZero (without verified endpoint) & Axelar stub return ErrRailStubOnly cleanly
    assert_eq!(
        ctx.vault.try_sync_cross_chain_policy(
            &102u64,
            &40600u32,
            &BytesN::from_array(&ctx.env, &[0x55u8; 32]),
            &Bytes::new(&ctx.env),
            &sign_vault_digest(&ctx, 102, 6, true, true),
            &None,
        ),
        Err(Ok(AegisError::ErrRailStubOnly))
    );
    assert_eq!(
        ctx.vault.audit_cross_chain_attempt(
            &BridgeRail::AxelarStub,
            &102u64,
            &6u32,
            &good_recip,
            &100_000i128,
            &sign_session(7),
            &Some(session_pk.clone()),
        ),
        AegisError::ErrRailStubOnly as u32
    );

    // 7. Inbound CctpForwarder settles USDC cleanly back into vault
    TokenAdminClient::new(&ctx.env, &ctx.token_id).mint(&fwd_id, &1_500_000i128);
    fwd.configure_inbound(&ctx.token_id, &ctx.vault_id, &1_500_000i128);
    let inbound = ctx.vault.receive_cctp_inbound(
        &102u64,
        &ctx.token_id,
        &Bytes::from_slice(&ctx.env, b"msg"),
        &Bytes::from_slice(&ctx.env, b"att"),
    );
    assert_eq!(inbound, 1_500_000i128);

    // 8. Freeze Bucket #102 blocks bridge while Bucket #101 Reserve keeps working!
    ctx.vault.freeze_bucket(&102u64, &99u32);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &good_recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &sign_session(8),
            &Some(session_pk.clone()),
        ),
        Err(Ok(AegisError::ErrBucketQuarantined))
    );
    let spend_101 = sign_vault_digest(&ctx, 101, 9, true, true);
    let rec_mux: MuxedAddress = ctx.recipient.clone().into();
    ctx.vault
        .execute_spend(&ctx.token_id, &rec_mux, &101u64, &200_000i128, &spend_101);
    assert_eq!(ctx.token.balance(&ctx.recipient), 200_000i128);

    // 9. P28 FleetBeacon emergency pause cuts off vault #102 immediately
    ctx.vault.configure_bucket(&102u64, &5_000_000i128, &10_000_000i128);
    ctx.beacon.emergency_pause_vault(&ctx.vault_id, &true);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &good_recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &sign_session(10),
            &Some(session_pk.clone()),
        ),
        Err(Ok(AegisError::ErrFleetVetoed))
    );

    // 10. Unpause and verify session expiry Past valid_until_ledger (1_050)
    ctx.beacon.emergency_pause_vault(&ctx.vault_id, &false);
    ctx.env.ledger().with_mut(|l| {
        l.sequence_number = 1_051;
    });
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &good_recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &sign_session(11),
            &Some(session_pk),
        ),
        Err(Ok(AegisError::ErrSessionKeyExpired))
    );
}

#[test]
fn inv_oracle_guard_dual_feed_and_fault_circuit_breaker() {
    let ctx = setup_hybrid_vault(15, 5_000_000);
    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let recip = BytesN::from_array(&ctx.env, &[0xCCu8; 32]);
    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            allowed_domains: vec![&ctx.env, 6u32],
            allowed_recipients: vec![&ctx.env, recip.clone()],
            max_per_tx: 2_000_000,
            rolling_window_cap: 5_000_000,
            rolling_window_ledgers: 720,
            pq_escalation_threshold: 5_000_000,
            cctp_messenger: cctp_id,
            cctp_forwarder: None,
            lz_endpoint: None,
        },
    );

    let ref_id = ctx.env.register(MockReflectorOracle, ());
    MockReflectorOracleClient::new(&ctx.env, &ref_id).set_feed(
        &14u32,
        &99_981_221_094_492i128,
        &1_797_515_600u64,
    );

    let cl_id = ctx.env.register(MockChainlinkProxy, ());
    MockChainlinkProxyClient::new(&ctx.env, &cl_id).set_round(&99_980_339i128, &1_797_515_500u64);

    let usdc_sym = Symbol::new(&ctx.env, "USDC");
    let cl_feed_id = BytesN::from_array(&ctx.env, &[0x01u8; 32]);

    ctx.vault.configure_oracle_guard(&OracleGuardPolicy {
        primary: OracleFeedSpec {
            contract: ref_id.clone(),
            kind: OracleFeedKind::Reflector,
            feed_id: cl_feed_id.clone(),
            asset_symbol: usdc_sym.clone(),
            decimals: 14,
        },
        secondary: OracleFeedSpec {
            contract: cl_id.clone(),
            kind: OracleFeedKind::Chainlink,
            feed_id: cl_feed_id.clone(),
            asset_symbol: usdc_sym.clone(),
            decimals: 8,
        },
        max_staleness_secs: 300,
        max_bps_spread: 150,
        enabled: true,
    });

    // Fresh aligned feeds pass (spread ~0.09 bps <= 150 bps)
    assert_eq!(ctx.vault.probe_oracle_guard(), 0);
    let ok_sig = sign_vault_digest(&ctx, 102, 1, true, true);
    ctx.vault.execute_cross_chain_bridge(
        &BridgeRail::Cctp,
        &102u64,
        &6u32,
        &recip,
        &ctx.token_id,
        &100_000i128,
        &0i128,
        &ok_sig,
        &None,
    );

    // Stale Chainlink timestamp blocks bridge with ErrOracleStale (18)
    MockChainlinkProxyClient::new(&ctx.env, &cl_id).set_round(&99_980_339i128, &1_797_510_000u64);
    assert_eq!(ctx.vault.probe_oracle_guard(), AegisError::ErrOracleStale as u32);
    let stale_sig = sign_vault_digest(&ctx, 102, 2, true, true);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &stale_sig,
            &None,
        ),
        Err(Ok(AegisError::ErrOracleStale))
    );

    // Depeg on MockFaultOracle ($0.92 vs $0.9998 -> ~867 bps > 150 bps) blocks with ErrOracleSpreadExceeded (19)
    let mock_id = ctx.env.register(MockFaultOracle, ());
    let mock = MockFaultOracleClient::new(&ctx.env, &mock_id);
    mock.init(&ctx.admin, &92_000_000i128, &1_797_515_650u64);
    ctx.vault.configure_oracle_guard(&OracleGuardPolicy {
        primary: OracleFeedSpec {
            contract: ref_id,
            kind: OracleFeedKind::Reflector,
            feed_id: cl_feed_id.clone(),
            asset_symbol: usdc_sym.clone(),
            decimals: 14,
        },
        secondary: OracleFeedSpec {
            contract: mock_id,
            kind: OracleFeedKind::MockFault,
            feed_id: cl_feed_id,
            asset_symbol: usdc_sym,
            decimals: 8,
        },
        max_staleness_secs: 300,
        max_bps_spread: 150,
        enabled: true,
    });
    assert_eq!(
        ctx.vault.probe_oracle_guard(),
        AegisError::ErrOracleSpreadExceeded as u32
    );
    let depeg_sig = sign_vault_digest(&ctx, 102, 3, true, true);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &depeg_sig,
            &None,
        ),
        Err(Ok(AegisError::ErrOracleSpreadExceeded))
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn inv_rolling_window_split_drain(
        micro_amt in 210_000i128..450_000i128,
        bad_domain in 50u32..500u32,
    ) {
        let ctx = setup_hybrid_vault(31, 5_000_000);
        let session_bundle = DemoSignerBundle::from_seed_byte(32);
        let session_pk = session_bundle.ed25519_pk(&ctx.env);
        let cctp_id = ctx.env.register(MockCctpMessenger, ());
        let recip = BytesN::from_array(&ctx.env, &[0xEEu8; 32]);

        // rolling_window_cap = 1_000_000; 5 * micro_amt (>= 1_050_000) MUST trip ErrBucketCapExceeded
        ctx.vault.configure_cross_chain(
            &102u64,
            &CrossChainPolicy {
                allowed_domains: vec![&ctx.env, 6u32],
                allowed_recipients: vec![&ctx.env, recip.clone()],
                max_per_tx: 500_000,
                rolling_window_cap: 1_000_000,
                rolling_window_ledgers: 100,
                pq_escalation_threshold: 500_000,
                cctp_messenger: cctp_id,
                cctp_forwarder: None,
                lz_endpoint: None,
            },
        );
        ctx.vault.enroll_session_key(&102u64, &session_pk, &2_000u32);

        let payload_hash = BytesN::from_array(&ctx.env, &[0x55u8; 32]);
        let sign_n = |nonce: u64| {
            let digest = ctx.vault.compute_spend_digest(&102u64, &2u64, &nonce, &payload_hash);
            let s = session_bundle.ed_sk.sign(&digest.to_array()).to_bytes();
            aegis_vault::state::HybridSignature {
                mux_id: 102,
                policy_epoch: 2,
                nonce,
                payload_hash: payload_hash.clone(),
                ed25519_sig: Some(BytesN::from_array(&ctx.env, &s)),
                pq_alg: AlgId::Ed25519,
                pq_sig: Bytes::new(&ctx.env),
            }
        };

        // Unapproved domain blocked cleanly
        let bad_res = ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &bad_domain,
            &recip,
            &ctx.token_id,
            &micro_amt,
            &0i128,
            &sign_n(1),
            &Some(session_pk.clone()),
        );
        prop_assert_eq!(bad_res, Err(Ok(AegisError::ErrDomainDenied)));

        // 5 micro-bridge split drain hits rolling cap ceiling
        let mut tripped = false;
        for step in 2u64..=6u64 {
            let r = ctx.vault.try_execute_cross_chain_bridge(
                &BridgeRail::Cctp,
                &102u64,
                &6u32,
                &recip,
                &ctx.token_id,
                &micro_amt,
                &0i128,
                &sign_n(step),
                &Some(session_pk.clone()),
            );
            if r == Err(Ok(AegisError::ErrBucketCapExceeded)) {
                tripped = true;
                break;
            }
            prop_assert!(r.is_ok(), "unexpected bridge result: {:?}", r);
        }
        prop_assert!(tripped, "5 micro-bridges failed to trip rolling_window_cap");
    }
}
