use ed25519_dalek::Signer;
use mock_fault_oracle::{MockFaultOracle, MockFaultOracleClient};
use proptest::prelude::*;
use soroban_sdk::{
    testutils::{
        storage::Instance as _, storage::Persistent as _, Address as _, EnvTestConfig, Ledger as _,
        MockAuth, MockAuthInvoke,
    },
    token::{Client as TokenClient, StellarAssetClient as TokenAdminClient},
    vec,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, IntoVal, MuxedAddress, String as SdkString, Symbol,
};

use aegis_harness::crypto_helper::DemoSignerBundle;
use aegis_harness::test_doubles::{
    MockCctpForwarder, MockCctpForwarderClient, MockCctpMessenger, MockCctpMessengerClient,
    MockChainlinkProxy, MockChainlinkProxyClient, MockChannelFactory, MockChannelFactoryClient,
    MockOneWayChannel, MockOneWayChannelClient, MockReflectorOracle, MockReflectorOracleClient,
};
use aegis_vault::error::AegisError;
use aegis_vault::state::{
    AlgId, BridgeRail, CrossChainPolicy, DataKey, HybridSignature, MigrationMode, OracleFeedKind,
    OracleFeedSpec, OracleGuardPolicy,
};
use aegis_vault::{AegisVault, AegisVaultClient};
use fleet_beacon::{BeaconKey, FleetBeacon, FleetBeaconClient};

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

fn setup_hybrid_vault<'a>(seed: u8, mint_amount: i128, is_demo_fault_only: bool) -> HarnessCtx<'a> {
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

    if mint_amount > 0 {
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &mint_amount);
    }

    vault.init_policy(
        &admin,
        &bundle.ed25519_pk(&env),
        &AlgId::MlDsa44,
        &bundle.mldsa_pk(&env, AlgId::MlDsa44),
        &beacon_id,
        &2_000_000_000u64,
        &20u32,
        &is_demo_fault_only,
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

fn sign_payload_hybrid(
    ctx: &HarnessCtx<'_>,
    mux_id: u64,
    nonce: u64,
    valid_until_ledger: u32,
    payload_hash: BytesN<32>,
    use_ed: bool,
    use_pq: bool,
) -> HybridSignature {
    let epoch = ctx.vault.get_policy().epoch;
    let digest =
        ctx.vault
            .compute_auth_digest(&mux_id, &epoch, &nonce, &valid_until_ledger, &payload_hash);
    ctx.bundle.sign_hybrid(
        &ctx.env,
        AlgId::MlDsa44,
        mux_id,
        epoch,
        nonce,
        valid_until_ledger,
        payload_hash,
        &digest,
        use_ed,
        use_pq,
    )
}

fn sign_session_payload(
    ctx: &HarnessCtx<'_>,
    session: &DemoSignerBundle,
    mux_id: u64,
    nonce: u64,
    valid_until_ledger: u32,
    payload_hash: BytesN<32>,
) -> HybridSignature {
    let epoch = ctx.vault.get_policy().epoch;
    let digest =
        ctx.vault
            .compute_auth_digest(&mux_id, &epoch, &nonce, &valid_until_ledger, &payload_hash);
    let sig_raw = session.ed_sk.sign(&digest.to_array()).to_bytes();
    HybridSignature {
        mux_id,
        policy_epoch: epoch,
        nonce,
        valid_until_ledger,
        payload_hash,
        ed25519_sig: Some(BytesN::from_array(&ctx.env, &sig_raw)),
        pq_alg: AlgId::Ed25519,
        pq_sig: Bytes::new(&ctx.env),
    }
}

fn address_32_bytes(env: &Env, addr: &Address) -> [u8; 32] {
    let xdr = addr.clone().to_xdr(env);
    let len = xdr.len();
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = xdr.get(len - 32 + (i as u32)).unwrap();
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_cctp_v2_message(
    env: &Env,
    msg_version: u32,
    source_domain: u32,
    dest_domain: u32,
    nonce_byte: u8,
    dest_caller: [u8; 32],
    burn_version: u32,
    mint_recipient: [u8; 32],
    amount: u128,
    fee_executed: u128,
) -> Bytes {
    let mut buf = [0u8; 148 + 228];
    buf[0..4].copy_from_slice(&msg_version.to_be_bytes());
    buf[4..8].copy_from_slice(&source_domain.to_be_bytes());
    buf[8..12].copy_from_slice(&dest_domain.to_be_bytes());
    buf[12..44].fill(nonce_byte);
    buf[44..76].fill(0x21);
    buf[76..108].fill(0x22);
    buf[108..140].copy_from_slice(&dest_caller);
    buf[140..144].copy_from_slice(&1000u32.to_be_bytes());
    buf[144..148].copy_from_slice(&1000u32.to_be_bytes());

    let b = 148;
    buf[b..b + 4].copy_from_slice(&burn_version.to_be_bytes());
    buf[b + 4..b + 36].fill(0x33);
    buf[b + 36..b + 68].copy_from_slice(&mint_recipient);
    buf[b + 84..b + 100].copy_from_slice(&amount.to_be_bytes());
    buf[b + 100..b + 132].fill(0x44);
    buf[b + 180..b + 196].copy_from_slice(&fee_executed.to_be_bytes());

    Bytes::from_slice(env, &buf)
}

#[test]
fn inv_mpp_channel_pq_topup_guard_and_refund_lifecycle() {
    let ctx = setup_hybrid_vault(7, 10_000_000, false);
    let session_agent = DemoSignerBundle::from_seed_byte(77);
    let session_pk = session_agent.ed25519_pk(&ctx.env);
    let commitment_key = BytesN::from_array(&ctx.env, &[0x99u8; 32]);
    let commitment_key_2 = BytesN::from_array(&ctx.env, &[0x98u8; 32]);
    let unapproved_recipient = Address::generate(&ctx.env);

    ctx.vault.configure_bucket(
        &103u64,
        &ctx.token_id,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&103u64, &ctx.token_id, &10_000_000i128);

    let chan_wasm_hash = ctx.env.upload(MockOneWayChannel);
    let factory_id = ctx.env.register(MockChannelFactory, ());
    let factory = MockChannelFactoryClient::new(&ctx.env, &factory_id);
    factory.set_wasm(&chan_wasm_hash);

    ctx.vault.configure_channel_policy(
        &ctx.token_id,
        &factory_id,
        &vec![&ctx.env, ctx.recipient.clone()],
        &5_000_000i128,
        &50u32,
    );

    let salt1 = BytesN::from_array(&ctx.env, &[1u8; 32]);
    let valid_until = 1_500u32;

    // 1. Agent/session key CANNOT open Bucket #103 channel
    let ph_sess = ctx.vault.compute_chan_open_payload_hash(
        &ctx.token_id,
        &factory_id,
        &salt1,
        &ctx.recipient,
        &commitment_key,
        &2_000_000i128,
        &50u32,
        &103u64,
        &Some(session_pk.clone()),
    );
    let bad_sess_sig = sign_payload_hybrid(&ctx, 103, 1, valid_until, ph_sess, true, false);
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt1,
            &ctx.recipient,
            &commitment_key,
            &2_000_000i128,
            &bad_sess_sig,
            &Some(session_pk.clone()),
        ),
        Err(Ok(AegisError::ErrPqEscalationRequired))
    );

    // 2. Unapproved recipient is rejected with ErrRecipientDenied
    let ph_bad_recip = ctx.vault.compute_chan_open_payload_hash(
        &ctx.token_id,
        &factory_id,
        &salt1,
        &unapproved_recipient,
        &commitment_key,
        &2_000_000i128,
        &50u32,
        &103u64,
        &None,
    );
    let bad_recip_sig = sign_payload_hybrid(&ctx, 103, 1, valid_until, ph_bad_recip, true, true);
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt1,
            &unapproved_recipient,
            &commitment_key,
            &2_000_000i128,
            &bad_recip_sig,
            &None,
        ),
        Err(Ok(AegisError::ErrRecipientDenied))
    );

    // 3. Ed25519-only without PQ CANNOT open Bucket #103 channel
    let ph_open1 = ctx.vault.compute_chan_open_payload_hash(
        &ctx.token_id,
        &factory_id,
        &salt1,
        &ctx.recipient,
        &commitment_key,
        &2_000_000i128,
        &50u32,
        &103u64,
        &None,
    );
    let ed_only_sig = sign_payload_hybrid(&ctx, 103, 1, valid_until, ph_open1.clone(), true, false);
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt1,
            &ctx.recipient,
            &commitment_key,
            &2_000_000i128,
            &ed_only_sig,
            &None,
        ),
        Err(Ok(AegisError::ErrModeLocked))
    );

    // 4. Valid Hybrid PQ open within 5_000_000 ceiling succeeds
    let good_open = sign_payload_hybrid(&ctx, 103, 2, valid_until, ph_open1, true, true);
    let chan1_id = ctx.vault.open_inference_channel(
        &salt1,
        &ctx.recipient,
        &commitment_key,
        &2_000_000i128,
        &good_open,
        &None,
    );
    assert_eq!(ctx.token.balance(&chan1_id), 2_000_000i128);
    assert_eq!(ctx.vault.get_channel_exposure(), 2_000_000i128);
    assert_eq!(
        ctx.vault.get_bucket_balance(&103u64, &ctx.token_id),
        8_000_000i128
    );

    // 5. Opening a second channel while chan1 still has spendable balance MUST fail
    let salt2 = BytesN::from_array(&ctx.env, &[2u8; 32]);
    let ph_open2 = ctx.vault.compute_chan_open_payload_hash(
        &ctx.token_id,
        &factory_id,
        &salt2,
        &ctx.recipient,
        &commitment_key_2,
        &1_000_000i128,
        &50u32,
        &103u64,
        &None,
    );
    let sig_open2 = sign_payload_hybrid(&ctx, 103, 3, valid_until, ph_open2.clone(), true, true);
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt2,
            &ctx.recipient,
            &commitment_key_2,
            &1_000_000i128,
            &sig_open2,
            &None,
        ),
        Err(Ok(AegisError::ErrChannelActive))
    );

    // 6. Unilateral agent top-up blocked with ErrPqEscalationRequired
    let ph_top_sess = ctx.vault.compute_chan_topup_payload_hash(
        &chan1_id,
        &ctx.token_id,
        &500_000i128,
        &103u64,
        &Some(session_pk.clone()),
    );
    let topup_try = sign_payload_hybrid(&ctx, 103, 4, valid_until, ph_top_sess, true, false);
    assert_eq!(
        ctx.vault.try_top_up_inference_channel(
            &chan1_id,
            &500_000i128,
            &topup_try,
            &Some(session_pk),
        ),
        Err(Ok(AegisError::ErrPqEscalationRequired))
    );

    // 7. Top-up past Bucket #103 ceiling fails
    let ph_too_big = ctx.vault.compute_chan_topup_payload_hash(
        &chan1_id,
        &ctx.token_id,
        &3_500_000i128,
        &103u64,
        &None,
    );
    let too_big_sig = sign_payload_hybrid(&ctx, 103, 5, valid_until, ph_too_big, true, true);
    assert_eq!(
        ctx.vault
            .try_top_up_inference_channel(&chan1_id, &3_500_000i128, &too_big_sig, &None),
        Err(Ok(AegisError::ErrBucketCapExceeded))
    );

    // 8. Valid Hybrid PQ top-up (+1_000_000 -> total 3_000_000) succeeds & updates exposure
    let ph_top_ok = ctx.vault.compute_chan_topup_payload_hash(
        &chan1_id,
        &ctx.token_id,
        &1_000_000i128,
        &103u64,
        &None,
    );
    let ok_topup = sign_payload_hybrid(&ctx, 103, 6, valid_until, ph_top_ok, true, true);
    ctx.vault
        .top_up_inference_channel(&chan1_id, &1_000_000i128, &ok_topup, &None);
    assert_eq!(ctx.token.balance(&chan1_id), 3_000_000i128);
    assert_eq!(ctx.vault.get_channel_exposure(), 3_000_000i128);

    // 9. Pause blocks new top-ups immediately, displays exposure, and still permits close/reclaim/reconcile!
    ctx.beacon.emergency_pause_vault(&ctx.vault_id, &true);
    let ph_top_paused = ctx.vault.compute_chan_topup_payload_hash(
        &chan1_id,
        &ctx.token_id,
        &100_000i128,
        &103u64,
        &None,
    );
    let sig_top_paused = sign_payload_hybrid(&ctx, 103, 7, valid_until, ph_top_paused, true, true);
    assert_eq!(
        ctx.vault
            .try_top_up_inference_channel(&chan1_id, &100_000i128, &sig_top_paused, &None),
        Err(Ok(AegisError::ErrFleetVetoed))
    );
    assert_eq!(ctx.vault.get_channel_exposure(), 3_000_000i128);

    // Close chan1 with 5_000 stroops metered -> recipient gets 5_000, unspent 2_995_000 auto-refunded
    let chan1 = MockOneWayChannelClient::new(&ctx.env, &chan1_id);
    chan1.close(&5_000i128, &BytesN::from_array(&ctx.env, &[0x11u8; 64]));
    assert_eq!(ctx.token.balance(&ctx.recipient), 5_000i128);
    assert_eq!(chan1.balance(), 0i128);
    // Reconcile succeeds even while paused!
    ctx.vault.reconcile_closed_channel(&chan1_id);
    let cp = ctx.vault.get_channel_policy();
    assert_eq!(cp.active_channel, None);
    assert_eq!(cp.active_channel_exposure, 0);
    assert_eq!(cp.reclaimed_total, 2_995_000i128);
    assert_eq!(
        ctx.vault.get_bucket_balance(&103u64, &ctx.token_id),
        9_995_000i128
    );

    // 10. Unpause and test reusing commitment_key_1 MUST fail (ErrKeyAlreadyUsed)
    ctx.beacon.emergency_pause_vault(&ctx.vault_id, &false);
    let ph_reuse_ckey = ctx.vault.compute_chan_open_payload_hash(
        &ctx.token_id,
        &factory_id,
        &salt2,
        &ctx.recipient,
        &commitment_key,
        &1_000_000i128,
        &50u32,
        &103u64,
        &None,
    );
    let sig_reuse_ckey = sign_payload_hybrid(&ctx, 103, 8, valid_until, ph_reuse_ckey, true, true);
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt2,
            &ctx.recipient,
            &commitment_key,
            &1_000_000i128,
            &sig_reuse_ckey,
            &None,
        ),
        Err(Ok(AegisError::ErrKeyAlreadyUsed))
    );

    // 11. Open Channel 2 with fresh key, close with trapped refund, pause vault, and reclaim via close_start + refund!
    let chan2_id = ctx.vault.open_inference_channel(
        &salt2,
        &ctx.recipient,
        &commitment_key_2,
        &1_000_000i128,
        &sig_open2,
        &None,
    );
    let chan2 = MockOneWayChannelClient::new(&ctx.env, &chan2_id);
    chan2.set_fail_refund_on_close(&true);
    chan2.close(&10_000i128, &BytesN::from_array(&ctx.env, &[0x22u8; 64]));
    assert_eq!(chan2.balance(), 990_000i128);

    // Pause vault during active/unrefunded channel, update exposure via reconcile, then reclaim!
    ctx.beacon.emergency_pause_vault(&ctx.vault_id, &true);
    assert_eq!(ctx.vault.reconcile_closed_channel(&chan2_id), 990_000i128);
    assert_eq!(ctx.vault.get_channel_exposure(), 990_000i128);

    ctx.vault.start_channel_reclaim(&chan2_id);
    ctx.env.ledger().with_mut(|l| {
        l.sequence_number += 55;
    });
    let recovered = ctx.vault.finish_channel_refund(&chan2_id);
    assert_eq!(recovered, 990_000i128);
    assert_eq!(chan2.balance(), 0i128);
    assert_eq!(ctx.vault.get_channel_exposure(), 0i128);
    let cp2 = ctx.vault.get_channel_policy();
    // Exact per-channel refund sum: 2_995_000 + 990_000 = 3_985_000 (no multi-channel overcount!)
    assert_eq!(cp2.reclaimed_total, 3_985_000i128);
    assert_eq!(
        ctx.vault.get_bucket_balance(&103u64, &ctx.token_id),
        9_985_000i128
    );
}

#[test]
fn inv_pq_escalation_threshold_fleet_isolation_and_inbound_cctp() {
    let ctx = setup_hybrid_vault(12, 20_000_000, false);
    let session_bundle = DemoSignerBundle::from_seed_byte(88);
    let session_pk = session_bundle.ed25519_pk(&ctx.env);

    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let cctp = MockCctpMessengerClient::new(&ctx.env, &cctp_id);
    let fwd_id = ctx.env.register(MockCctpForwarder, ());
    let fwd = MockCctpForwarderClient::new(&ctx.env, &fwd_id);

    let good_recip = BytesN::from_array(&ctx.env, &[0xAAu8; 32]);
    let bad_recip = BytesN::from_array(&ctx.env, &[0xBBu8; 32]);

    ctx.vault.configure_bucket(
        &101u64,
        &ctx.token_id,
        &500_000i128,
        &2_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault.configure_bucket(
        &102u64,
        &ctx.token_id,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&101u64, &ctx.token_id, &2_000_000i128);
    ctx.vault
        .allocate_unallocated_to_bucket(&102u64, &ctx.token_id, &18_000_000i128);

    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            cctp_token: ctx.token_id.clone(),
            allowed_domains: vec![&ctx.env, 6u32],
            allowed_recipients: vec![&ctx.env, good_recip.clone()],
            max_per_tx: 5_000_000,
            window_cap: 10_000_000,
            window_ledgers: 720,
            pq_escalation_threshold: 1_000_000,
            cctp_messenger: cctp_id.clone(),
            cctp_forwarder: Some(fwd_id.clone()),
            lz_endpoint: None,
        },
    );

    ctx.vault
        .enroll_session_key(&102u64, &session_pk, &1_050u32);
    let valid_until = 1_500u32;

    let sign_session = |domain: u32, recip: &BytesN<32>, amt: i128, nonce: u64| {
        let ph = ctx.vault.compute_bridge_payload_hash(
            &BridgeRail::Cctp,
            &ctx.token_id,
            &amt,
            &0i128,
            &domain,
            recip,
            &102u64,
            &2u64,
            &nonce,
            &Some(session_pk.clone()),
        );
        sign_session_payload(&ctx, &session_bundle, 102, nonce, valid_until, ph)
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
            &sign_session(99, &good_recip, 500_000, 1),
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
            &sign_session(6, &bad_recip, 500_000, 2),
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
            &sign_session(6, &good_recip, 2_000_000, 3),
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
        &sign_session(6, &good_recip, 500_000, 4),
        &Some(session_pk.clone()),
    );
    assert_eq!(cctp.burn_count(), 1);
    assert_eq!(
        ctx.vault.get_bucket_balance(&102u64, &ctx.token_id),
        17_500_000i128
    );

    // 5. Large bridge > pq_escalation_threshold SUCCEEDS with Hybrid PQ
    let pq_ph = ctx.vault.compute_bridge_payload_hash(
        &BridgeRail::Cctp,
        &ctx.token_id,
        &2_000_000i128,
        &0i128,
        &6u32,
        &good_recip,
        &102u64,
        &2u64,
        &5u64,
        &None,
    );
    let pq_sig = sign_payload_hybrid(&ctx, 102, 5, valid_until, pq_ph, true, true);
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
    let fake_ep = Address::generate(&ctx.env);
    let ph_sync = ctx.vault.compute_sync_payload_hash(
        &fake_ep,
        &40600u32,
        &BytesN::from_array(&ctx.env, &[0x55u8; 32]),
        &Bytes::new(&ctx.env),
        &102u64,
        &None,
    );
    let sync_sig = sign_payload_hybrid(&ctx, 102, 6, valid_until, ph_sync, true, true);
    assert_eq!(
        ctx.vault.try_sync_cross_chain_policy(
            &102u64,
            &40600u32,
            &BytesN::from_array(&ctx.env, &[0x55u8; 32]),
            &Bytes::new(&ctx.env),
            &sync_sig,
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
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &sign_session(6, &good_recip, 100_000, 7),
            &Some(session_pk.clone()),
        ),
        AegisError::ErrRailStubOnly as u32
    );

    // 7. Inbound CCTP V2 verification (forged att, wrong token, wrong domains, wrong recipient, bad fee, replay)
    let valid_att = Bytes::from_slice(&ctx.env, b"valid-circle-iris-att");
    let bad_att = Bytes::from_slice(&ctx.env, b"forged-att");
    TokenAdminClient::new(&ctx.env, &ctx.token_id).mint(&fwd_id, &3_000_000i128);
    fwd.configure_inbound(&ctx.token_id, &ctx.vault_id, &valid_att);

    let fwd_32 = address_32_bytes(&ctx.env, &fwd_id);
    let bad_recip_32 = [0x99u8; 32];
    let good_msg = build_cctp_v2_message(&ctx.env, 1, 6, 27, 1, [0u8; 32], 1, fwd_32, 150_200, 200);
    let wrong_token = ctx
        .env
        .register_stellar_asset_contract_v2(Address::generate(&ctx.env))
        .address();

    // Wrong token rejected
    assert_eq!(
        ctx.vault
            .try_receive_cctp_inbound(&102u64, &wrong_token, &good_msg, &valid_att),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    // Empty attestation rejected
    assert_eq!(
        ctx.vault.try_receive_cctp_inbound(
            &102u64,
            &ctx.token_id,
            &good_msg,
            &Bytes::new(&ctx.env)
        ),
        Err(Ok(AegisError::ErrInvalidCctpMessage))
    );
    // Forged attestation fails inside forwarder without changing vault balance
    assert!(ctx
        .vault
        .try_receive_cctp_inbound(&102u64, &ctx.token_id, &good_msg, &bad_att)
        .is_err());
    // Wrong source domain (99) rejected
    let bad_src_msg = build_cctp_v2_message(&ctx.env, 1, 99, 27, 2, [0u8; 32], 1, fwd_32, 100, 0);
    assert_eq!(
        ctx.vault
            .try_receive_cctp_inbound(&102u64, &ctx.token_id, &bad_src_msg, &valid_att),
        Err(Ok(AegisError::ErrDomainDenied))
    );
    // Wrong destination domain (6 instead of 27) rejected
    let bad_dst_msg = build_cctp_v2_message(&ctx.env, 1, 6, 6, 3, [0u8; 32], 1, fwd_32, 100, 0);
    assert_eq!(
        ctx.vault
            .try_receive_cctp_inbound(&102u64, &ctx.token_id, &bad_dst_msg, &valid_att),
        Err(Ok(AegisError::ErrInvalidCctpMessage))
    );
    // Wrong mint_recipient rejected
    let bad_rec_msg =
        build_cctp_v2_message(&ctx.env, 1, 6, 27, 4, [0u8; 32], 1, bad_recip_32, 100, 0);
    assert_eq!(
        ctx.vault
            .try_receive_cctp_inbound(&102u64, &ctx.token_id, &bad_rec_msg, &valid_att),
        Err(Ok(AegisError::ErrRecipientDenied))
    );
    // Zero amount and fee >= amount rejected
    let zero_amt_msg = build_cctp_v2_message(&ctx.env, 1, 6, 27, 5, [0u8; 32], 1, fwd_32, 0, 0);
    assert_eq!(
        ctx.vault
            .try_receive_cctp_inbound(&102u64, &ctx.token_id, &zero_amt_msg, &valid_att),
        Err(Ok(AegisError::ErrInvalidCctpMessage))
    );
    let bad_fee_msg = build_cctp_v2_message(&ctx.env, 1, 6, 27, 6, [0u8; 32], 1, fwd_32, 100, 100);
    assert_eq!(
        ctx.vault
            .try_receive_cctp_inbound(&102u64, &ctx.token_id, &bad_fee_msg, &valid_att),
        Err(Ok(AegisError::ErrInvalidCctpMessage))
    );

    // Sub-micro amounts cannot be represented in a CCTP message and are rejected up front
    assert_eq!(
        ctx.vault.audit_cross_chain_attempt(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &good_recip,
            &ctx.token_id,
            &100_001i128,
            &0i128,
            &sign_session(6, &good_recip, 100_001, 70),
            &Some(session_pk.clone()),
        ),
        AegisError::ErrInvalidAmount as u32
    );

    // (150_200 - 200 fee) six-decimal units settle as 1_500_000 seven-decimal units in #102
    let bal_before = ctx.vault.get_bucket_balance(&102u64, &ctx.token_id);
    let inbound = ctx
        .vault
        .receive_cctp_inbound(&102u64, &ctx.token_id, &good_msg, &valid_att);
    assert_eq!(inbound, 1_500_000i128);
    assert_eq!(
        ctx.vault.get_bucket_balance(&102u64, &ctx.token_id),
        bal_before + 1_500_000i128
    );

    // Duplicate replay rejected without crediting again
    assert_eq!(
        ctx.vault
            .try_receive_cctp_inbound(&102u64, &ctx.token_id, &good_msg, &valid_att),
        Err(Ok(AegisError::ErrReplayOrStaleEpoch))
    );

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
            &sign_session(6, &good_recip, 100_000, 8),
            &Some(session_pk.clone()),
        ),
        Err(Ok(AegisError::ErrBucketQuarantined))
    );

    let rec_mux: MuxedAddress = ctx.recipient.clone().into();
    let ph_101 =
        ctx.vault
            .compute_spend_payload_hash(&ctx.token_id, &rec_mux, &101u64, &200_000i128);
    let spend_101 = sign_payload_hybrid(&ctx, 101, 9, valid_until, ph_101, true, true);
    ctx.vault
        .execute_spend(&ctx.token_id, &rec_mux, &101u64, &200_000i128, &spend_101);
    assert_eq!(ctx.token.balance(&ctx.recipient), 200_000i128);

    // 9. P28 FleetBeacon emergency pause cuts off vault #102 immediately
    ctx.vault.unfreeze_bucket(&102u64);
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
            &sign_session(6, &good_recip, 100_000, 10),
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
            &sign_session(6, &good_recip, 100_000, 11),
            &Some(session_pk),
        ),
        Err(Ok(AegisError::ErrSessionKeyExpired))
    );
}

#[test]
fn inv_oracle_guard_dual_feed_and_fault_circuit_breaker() {
    let ctx = setup_hybrid_vault(15, 5_000_000, false);
    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let recip = BytesN::from_array(&ctx.env, &[0xCCu8; 32]);
    ctx.vault.configure_bucket(
        &102u64,
        &ctx.token_id,
        &2_000_000i128,
        &5_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&102u64, &ctx.token_id, &5_000_000i128);
    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            cctp_token: ctx.token_id.clone(),
            allowed_domains: vec![&ctx.env, 6u32],
            allowed_recipients: vec![&ctx.env, recip.clone()],
            max_per_tx: 2_000_000,
            window_cap: 5_000_000,
            window_ledgers: 720,
            pq_escalation_threshold: 5_000_000,
            cctp_messenger: cctp_id,
            cctp_forwarder: None,
            lz_endpoint: None,
        },
    );

    let ref_id = ctx.env.register(MockReflectorOracle, ());
    let reflector = MockReflectorOracleClient::new(&ctx.env, &ref_id);
    reflector.set_feed(&14u32, &99_981_221_094_492i128, &1_797_515_600u64);

    let cl_id = ctx.env.register(MockChainlinkProxy, ());
    let chainlink = MockChainlinkProxyClient::new(&ctx.env, &cl_id);
    chainlink.set_round(&99_980_339i128, &1_797_515_500u64);

    let usdc_sym = Symbol::new(&ctx.env, "USDC");
    let cl_feed_id = BytesN::from_array(&ctx.env, &[0x01u8; 32]);

    // Same contract or MockFault on live vault MUST reject at config time
    assert_eq!(
        ctx.vault.try_configure_oracle_guard(&OracleGuardPolicy {
            primary: OracleFeedSpec {
                contract: ref_id.clone(),
                kind: OracleFeedKind::Reflector,
                feed_id: cl_feed_id.clone(),
                asset_symbol: usdc_sym.clone(),
                decimals: 14,
            },
            secondary: OracleFeedSpec {
                contract: ref_id.clone(),
                kind: OracleFeedKind::Reflector,
                feed_id: cl_feed_id.clone(),
                asset_symbol: usdc_sym.clone(),
                decimals: 14,
            },
            max_staleness_secs: 300,
            max_bps_spread: 150,
            min_price_e8: 97_000_000,
            max_price_e8: 103_000_000,
            enabled: true,
        }),
        Err(Ok(AegisError::ErrInvalidOracleConfig))
    );

    let mock_id = ctx.env.register(MockFaultOracle, ());
    MockFaultOracleClient::new(&ctx.env, &mock_id).init(
        &ctx.admin,
        &92_000_000i128,
        &1_797_515_650u64,
    );
    assert_eq!(
        ctx.vault.try_configure_oracle_guard(&OracleGuardPolicy {
            primary: OracleFeedSpec {
                contract: ref_id.clone(),
                kind: OracleFeedKind::Reflector,
                feed_id: cl_feed_id.clone(),
                asset_symbol: usdc_sym.clone(),
                decimals: 14,
            },
            secondary: OracleFeedSpec {
                contract: mock_id.clone(),
                kind: OracleFeedKind::MockFault,
                feed_id: cl_feed_id.clone(),
                asset_symbol: usdc_sym.clone(),
                decimals: 8,
            },
            max_staleness_secs: 300,
            max_bps_spread: 150,
            min_price_e8: 97_000_000,
            max_price_e8: 103_000_000,
            enabled: true,
        }),
        Err(Ok(AegisError::ErrInvalidOracleConfig))
    );

    // Valid dual-feed configuration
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
            decimals: 18,
        },
        max_staleness_secs: 300,
        max_bps_spread: 150,
        min_price_e8: 97_000_000,
        max_price_e8: 103_000_000,
        enabled: true,
    });

    let bridge_sig = |nonce: u64| {
        let ph = ctx.vault.compute_bridge_payload_hash(
            &BridgeRail::Cctp,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &6u32,
            &recip,
            &102u64,
            &2u64,
            &nonce,
            &None,
        );
        sign_payload_hybrid(&ctx, 102, nonce, 1_500, ph, true, true)
    };

    // Fresh aligned feeds pass
    assert_eq!(ctx.vault.probe_oracle_guard(), 0);
    ctx.vault.execute_cross_chain_bridge(
        &BridgeRail::Cctp,
        &102u64,
        &6u32,
        &recip,
        &ctx.token_id,
        &100_000i128,
        &0i128,
        &bridge_sig(1),
        &None,
    );

    // Slight future timestamp (+30s <= 60s clock skew) passes
    chainlink.set_round(&99_980_339i128, &(1_797_515_700u64 + 30));
    assert_eq!(ctx.vault.probe_oracle_guard(), 0);

    // Future timestamp beyond skew (+61s > 60s) blocks actual bridge with quota/balance unchanged!
    chainlink.set_round(&99_980_339i128, &(1_797_515_700u64 + 61));
    let before_win = ctx.vault.get_sliding_window(&102u64).total_in_window;
    let before_bal = ctx.vault.get_bucket_balance(&102u64, &ctx.token_id);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &bridge_sig(2),
            &None,
        ),
        Err(Ok(AegisError::ErrOracleStale))
    );
    assert_eq!(
        ctx.vault.get_sliding_window(&102u64).total_in_window,
        before_win
    );
    assert_eq!(
        ctx.vault.get_bucket_balance(&102u64, &ctx.token_id),
        before_bal
    );

    // Stale Chainlink timestamp blocks bridge with ErrOracleStale
    chainlink.set_round(&99_980_339i128, &1_797_510_000u64);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &bridge_sig(3),
            &None,
        ),
        Err(Ok(AegisError::ErrOracleStale))
    );

    // Zero or negative price rejected
    chainlink.set_round(&0i128, &1_797_515_650u64);
    assert_eq!(
        ctx.vault.probe_oracle_guard(),
        AegisError::ErrOracleSpreadExceeded as u32
    );

    // Mismatched asset description on Chainlink (e.g. BTC/USD labeled USDC) rejected
    chainlink.set_round(&99_980_339i128, &1_797_515_650u64);
    chainlink.set_metadata(&18u32, &SdkString::from_str(&ctx.env, "BTC/USD"));
    assert_eq!(
        ctx.vault.probe_oracle_guard(),
        AegisError::ErrInvalidOracleConfig as u32
    );
    chainlink.set_metadata(&18u32, &SdkString::from_str(&ctx.env, "USDC/USD"));

    // Wrong Reflector decimals rejected
    reflector.set_feed(&8u32, &99_981_221_094_492i128, &1_797_515_600u64);
    assert_eq!(
        ctx.vault.probe_oracle_guard(),
        AegisError::ErrInvalidOracleConfig as u32
    );
    reflector.set_feed(&14u32, &99_981_221_094_492i128, &1_797_515_600u64);

    // Mismatched Chainlink native decimals (8 reported vs 18 configured) rejected
    chainlink.set_metadata(&8u32, &SdkString::from_str(&ctx.env, "USDC/USD"));
    assert_eq!(
        ctx.vault.probe_oracle_guard(),
        AegisError::ErrInvalidOracleConfig as u32
    );
    chainlink.set_metadata(&18u32, &SdkString::from_str(&ctx.env, "USDC/USD"));
    assert_eq!(ctx.vault.probe_oracle_guard(), 0);

    // Divergent live feed ($0.92 vs $0.9998) blocks actual bridge execution with state unchanged!
    chainlink.set_round(&92_000_000i128, &1_797_515_650u64);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &bridge_sig(4),
            &None,
        ),
        Err(Ok(AegisError::ErrOracleSpreadExceeded))
    );
    assert_eq!(
        ctx.vault.get_sliding_window(&102u64).total_in_window,
        before_win
    );
    assert_eq!(
        ctx.vault.get_bucket_balance(&102u64, &ctx.token_id),
        before_bal
    );

    // Isolated demo-fault vault allows MockFaultOracle for probe_oracle_guard ONLY, and blocks live bridge/spend
    let demo_ctx = setup_hybrid_vault(16, 1_000_000, true);
    let demo_ref_id = demo_ctx.env.register(MockReflectorOracle, ());
    MockReflectorOracleClient::new(&demo_ctx.env, &demo_ref_id).set_feed(
        &14u32,
        &99_981_221_094_492i128,
        &1_797_515_600u64,
    );
    let demo_mock_id = demo_ctx.env.register(MockFaultOracle, ());
    MockFaultOracleClient::new(&demo_ctx.env, &demo_mock_id).init(
        &demo_ctx.admin,
        &91_000_000i128,
        &1_797_515_650u64,
    );
    let demo_feed_id = BytesN::from_array(&demo_ctx.env, &[0x01u8; 32]);
    let demo_sym = Symbol::new(&demo_ctx.env, "USDC");
    let demo_recip = BytesN::from_array(&demo_ctx.env, &[0xCCu8; 32]);
    demo_ctx.vault.configure_oracle_guard(&OracleGuardPolicy {
        primary: OracleFeedSpec {
            contract: demo_ref_id,
            kind: OracleFeedKind::Reflector,
            feed_id: demo_feed_id.clone(),
            asset_symbol: demo_sym.clone(),
            decimals: 14,
        },
        secondary: OracleFeedSpec {
            contract: demo_mock_id,
            kind: OracleFeedKind::MockFault,
            feed_id: demo_feed_id,
            asset_symbol: demo_sym,
            decimals: 8,
        },
        max_staleness_secs: 300,
        max_bps_spread: 150,
        min_price_e8: 97_000_000,
        max_price_e8: 103_000_000,
        enabled: true,
    });
    assert_eq!(
        demo_ctx.vault.probe_oracle_guard(),
        AegisError::ErrOracleSpreadExceeded as u32
    );
    assert_eq!(
        demo_ctx.vault.try_configure_cross_chain(
            &102u64,
            &CrossChainPolicy {
                cctp_token: demo_ctx.token_id.clone(),
                allowed_domains: vec![&demo_ctx.env, 6u32],
                allowed_recipients: vec![&demo_ctx.env, demo_recip],
                max_per_tx: 100_000,
                window_cap: 200_000,
                window_ledgers: 100,
                pq_escalation_threshold: 100_000,
                cctp_messenger: Address::generate(&demo_ctx.env),
                cctp_forwarder: None,
                lz_endpoint: None,
            },
        ),
        Err(Ok(AegisError::ErrInvalidOracleConfig))
    );
}

#[test]
fn inv_p0_canonical_action_binding_and_cross_method_replay() {
    let ctx = setup_hybrid_vault(51, 20_000_000, false);
    let other_token = ctx
        .env
        .register_stellar_asset_contract_v2(Address::generate(&ctx.env))
        .address();
    TokenAdminClient::new(&ctx.env, &other_token).mint(&ctx.vault_id, &5_000_000i128);

    ctx.vault.configure_bucket(
        &101u64,
        &ctx.token_id,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault.configure_bucket(
        &102u64,
        &ctx.token_id,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault.configure_bucket(
        &103u64,
        &ctx.token_id,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&101u64, &ctx.token_id, &5_000_000i128);
    ctx.vault
        .allocate_unallocated_to_bucket(&102u64, &ctx.token_id, &5_000_000i128);
    ctx.vault
        .allocate_unallocated_to_bucket(&103u64, &ctx.token_id, &5_000_000i128);

    // 1. Spend argument mutation checks
    let recip1: MuxedAddress = ctx.recipient.clone().into();
    let recip2: MuxedAddress = Address::generate(&ctx.env).into();
    let recip_w101 = MuxedAddress::from_str(
        &ctx.env,
        "WAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADCKU",
    );
    let spend_ph =
        ctx.vault
            .compute_spend_payload_hash(&ctx.token_id, &recip1, &101u64, &1_000i128);
    let spend_sig = sign_payload_hybrid(&ctx, 101, 1, 1_500, spend_ph, true, true);

    // A signature naming one token cannot move another, even from a bucket that holds the other.
    ctx.vault.configure_bucket(
        &104u64,
        &other_token,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&104u64, &other_token, &5_000_000i128);
    let ph_104 = ctx
        .vault
        .compute_spend_payload_hash(&ctx.token_id, &recip1, &104u64, &1_000i128);
    let sig_104 = sign_payload_hybrid(&ctx, 104, 1, 1_500, ph_104, true, true);
    assert_eq!(
        ctx.vault
            .try_execute_spend(&other_token, &recip1, &104u64, &1_000i128, &sig_104),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault
            .try_execute_spend(&ctx.token_id, &recip2, &101u64, &1_000i128, &spend_sig),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault
            .try_execute_spend(&ctx.token_id, &recip1, &101u64, &1_001i128, &spend_sig),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault
            .try_execute_spend(&ctx.token_id, &recip_w101, &101u64, &1_000i128, &spend_sig),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    // Expired valid_until_ledger fails
    let mut expired_sig = spend_sig.clone();
    expired_sig.valid_until_ledger = 999;
    assert_eq!(
        ctx.vault
            .try_execute_spend(&ctx.token_id, &recip1, &101u64, &1_000i128, &expired_sig),
        Err(Ok(AegisError::ErrSignatureExpired))
    );

    // 2. Channel open/topup argument mutation & cross-method replay
    let chan_wasm = ctx.env.upload(MockOneWayChannel);
    let fac_id = ctx.env.register(MockChannelFactory, ());
    MockChannelFactoryClient::new(&ctx.env, &fac_id).set_wasm(&chan_wasm);
    let recip_alt = Address::generate(&ctx.env);
    ctx.vault.configure_channel_policy(
        &ctx.token_id,
        &fac_id,
        &vec![&ctx.env, ctx.recipient.clone(), recip_alt.clone()],
        &5_000_000i128,
        &10u32,
    );
    let salt = BytesN::from_array(&ctx.env, &[0x11u8; 32]);
    let ckey = BytesN::from_array(&ctx.env, &[0x22u8; 32]);
    let ph_open = ctx.vault.compute_chan_open_payload_hash(
        &ctx.token_id,
        &fac_id,
        &salt,
        &ctx.recipient,
        &ckey,
        &1_000_000i128,
        &10u32,
        &103u64,
        &None,
    );
    let sig_open = sign_payload_hybrid(&ctx, 103, 2, 1_500, ph_open, true, true);

    // Mutate salt, recipient, commitment key, deposit -> all fail
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &BytesN::from_array(&ctx.env, &[0x12u8; 32]),
            &ctx.recipient,
            &ckey,
            &1_000_000i128,
            &sig_open,
            &None
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt,
            &recip_alt,
            &ckey,
            &1_000_000i128,
            &sig_open,
            &None
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt,
            &ctx.recipient,
            &BytesN::from_array(&ctx.env, &[0x23u8; 32]),
            &1_000_000i128,
            &sig_open,
            &None
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt,
            &ctx.recipient,
            &ckey,
            &999_999i128,
            &sig_open,
            &None
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    // Open succeeds with exact args
    let ch_id = ctx.vault.open_inference_channel(
        &salt,
        &ctx.recipient,
        &ckey,
        &1_000_000i128,
        &sig_open,
        &None,
    );
    // Cross-method replay: open sig into top_up fails
    assert_eq!(
        ctx.vault
            .try_top_up_inference_channel(&ch_id, &1_000_000i128, &sig_open, &None),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );

    // 3. Bridge argument mutation (domain, recipient, token, amount, fee)
    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let b_recip1 = BytesN::from_array(&ctx.env, &[0xAAu8; 32]);
    let b_recip2 = BytesN::from_array(&ctx.env, &[0xBBu8; 32]);
    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            cctp_token: ctx.token_id.clone(),
            allowed_domains: vec![&ctx.env, 0u32, 6u32],
            allowed_recipients: vec![&ctx.env, b_recip1.clone(), b_recip2.clone()],
            max_per_tx: 2_000_000,
            window_cap: 5_000_000,
            window_ledgers: 100,
            pq_escalation_threshold: 2_000_000,
            cctp_messenger: cctp_id,
            cctp_forwarder: None,
            lz_endpoint: None,
        },
    );
    let b_ph = ctx.vault.compute_bridge_payload_hash(
        &BridgeRail::Cctp,
        &ctx.token_id,
        &500_000i128,
        &10i128,
        &6u32,
        &b_recip1,
        &102u64,
        &2u64,
        &3u64,
        &None,
    );
    let b_sig = sign_payload_hybrid(&ctx, 102, 3, 1_500, b_ph, true, true);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &0u32,
            &b_recip1,
            &ctx.token_id,
            &500_000i128,
            &10i128,
            &b_sig,
            &None
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &b_recip2,
            &ctx.token_id,
            &500_000i128,
            &10i128,
            &b_sig,
            &None
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &b_recip1,
            &ctx.token_id,
            &500_010i128,
            &10i128,
            &b_sig,
            &None
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &b_recip1,
            &ctx.token_id,
            &500_000i128,
            &20i128,
            &b_sig,
            &None
        ),
        Err(Ok(AegisError::ErrInvalidActionPayload))
    );
}

#[test]
fn inv_p0_per_bucket_balance_isolation_and_unsolicited_deposits() {
    let ctx = setup_hybrid_vault(52, 0, false);
    let depositor = Address::generate(&ctx.env);
    let token_b = ctx
        .env
        .register_stellar_asset_contract_v2(Address::generate(&ctx.env))
        .address();

    TokenAdminClient::new(&ctx.env, &ctx.token_id).mint(&depositor, &5_000_000i128);
    TokenAdminClient::new(&ctx.env, &token_b).mint(&depositor, &3_000_000i128);
    // Unsolicited direct mint to vault (must NOT credit any bucket automatically!)
    TokenAdminClient::new(&ctx.env, &ctx.token_id).mint(&ctx.vault_id, &10_000_000i128);

    ctx.vault.configure_bucket(
        &101u64,
        &ctx.token_id,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault.configure_bucket(
        &102u64,
        &ctx.token_id,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault.configure_bucket(
        &103u64,
        &ctx.token_id,
        &5_000_000i128,
        &10_000_000i128,
        &17_280u32,
        &false,
    );

    // Deposit ONLY into Bucket #101
    ctx.vault
        .deposit_to_bucket(&101u64, &ctx.token_id, &depositor, &2_000_000i128);
    // A bucket holds one token; another one cannot share its limits.
    assert_eq!(
        ctx.vault
            .try_deposit_to_bucket(&101u64, &token_b, &depositor, &1_000_000i128),
        Err(Ok(AegisError::ErrTokenMismatch))
    );
    assert_eq!(
        ctx.vault.get_bucket_balance(&101u64, &ctx.token_id),
        2_000_000i128
    );
    assert_eq!(ctx.vault.get_bucket_balance(&102u64, &ctx.token_id), 0);
    assert_eq!(ctx.vault.get_bucket_balance(&103u64, &ctx.token_id), 0);
    assert_eq!(ctx.vault.get_total_allocated(&ctx.token_id), 2_000_000i128);

    // Bucket #103 CANNOT fund channel using #101's balance OR the 10_000_000 unsolicited pool!
    let chan_wasm = ctx.env.upload(MockOneWayChannel);
    let fac_id = ctx.env.register(MockChannelFactory, ());
    MockChannelFactoryClient::new(&ctx.env, &fac_id).set_wasm(&chan_wasm);
    ctx.vault.configure_channel_policy(
        &ctx.token_id,
        &fac_id,
        &vec![&ctx.env, ctx.recipient.clone()],
        &5_000_000i128,
        &10u32,
    );
    let salt = BytesN::from_array(&ctx.env, &[0x44u8; 32]);
    let ckey = BytesN::from_array(&ctx.env, &[0x55u8; 32]);
    let ph_open = ctx.vault.compute_chan_open_payload_hash(
        &ctx.token_id,
        &fac_id,
        &salt,
        &ctx.recipient,
        &ckey,
        &1_000_000i128,
        &10u32,
        &103u64,
        &None,
    );
    let sig_open = sign_payload_hybrid(&ctx, 103, 1, 1_500, ph_open, true, true);
    assert_eq!(
        ctx.vault.try_open_inference_channel(
            &salt,
            &ctx.recipient,
            &ckey,
            &1_000_000i128,
            &sig_open,
            &None
        ),
        Err(Ok(AegisError::ErrInsufficientBucketBalance))
    );

    // Bucket #102 CANNOT bridge using #101's balance OR unsolicited pool!
    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let b_recip = BytesN::from_array(&ctx.env, &[0xAAu8; 32]);
    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            cctp_token: ctx.token_id.clone(),
            allowed_domains: vec![&ctx.env, 6u32],
            allowed_recipients: vec![&ctx.env, b_recip.clone()],
            max_per_tx: 2_000_000,
            window_cap: 5_000_000,
            window_ledgers: 100,
            pq_escalation_threshold: 2_000_000,
            cctp_messenger: cctp_id,
            cctp_forwarder: None,
            lz_endpoint: None,
        },
    );
    let ph_br = ctx.vault.compute_bridge_payload_hash(
        &BridgeRail::Cctp,
        &ctx.token_id,
        &500_000i128,
        &0i128,
        &6u32,
        &b_recip,
        &102u64,
        &2u64,
        &2u64,
        &None,
    );
    let sig_br = sign_payload_hybrid(&ctx, 102, 2, 1_500, ph_br, true, true);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &b_recip,
            &ctx.token_id,
            &500_000i128,
            &0i128,
            &sig_br,
            &None
        ),
        Err(Ok(AegisError::ErrInsufficientBucketBalance))
    );

    // execute_spend on #103 is blocked while ChannelPolicy is active (cannot evade channel recipient allowlist)
    let mux_rec: MuxedAddress = ctx.recipient.clone().into();
    let ph_103_sp =
        ctx.vault
            .compute_spend_payload_hash(&ctx.token_id, &mux_rec, &103u64, &100i128);
    let sig_103_sp = sign_payload_hybrid(&ctx, 103, 3, 1_500, ph_103_sp, true, true);
    assert_eq!(
        ctx.vault
            .try_execute_spend(&ctx.token_id, &mux_rec, &103u64, &100i128, &sig_103_sp),
        Err(Ok(AegisError::ErrChannelActive))
    );

    // Bucket #101 cannot spend another token
    let ph_101_b =
        ctx.vault
            .compute_spend_payload_hash(&token_b, &mux_rec, &101u64, &1_500_000i128);
    let sig_101_b = sign_payload_hybrid(&ctx, 101, 4, 1_500, ph_101_b, true, true);
    assert_eq!(
        ctx.vault
            .try_execute_spend(&token_b, &mux_rec, &101u64, &1_500_000i128, &sig_101_b),
        Err(Ok(AegisError::ErrTokenMismatch))
    );

    // Cannot over-allocate beyond unallocated surplus (10_000_000 available)
    assert_eq!(
        ctx.vault
            .try_allocate_unallocated_to_bucket(&102u64, &ctx.token_id, &10_000_001i128),
        Err(Ok(AegisError::ErrInsufficientBucketBalance))
    );
}

#[test]
fn inv_p1_audit_probes_are_strictly_read_only() {
    let ctx = setup_hybrid_vault(53, 5_000_000, false);
    let session = DemoSignerBundle::from_seed_byte(54);
    let spk = session.ed25519_pk(&ctx.env);
    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let recip = BytesN::from_array(&ctx.env, &[0xAAu8; 32]);

    ctx.vault.configure_bucket(
        &102u64,
        &ctx.token_id,
        &400_000i128,
        &1_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&102u64, &ctx.token_id, &5_000_000i128);
    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            cctp_token: ctx.token_id.clone(),
            allowed_domains: vec![&ctx.env, 6u32],
            allowed_recipients: vec![&ctx.env, recip.clone()],
            max_per_tx: 400_000,
            window_cap: 900_000,
            window_ledgers: 100,
            pq_escalation_threshold: 400_000,
            cctp_messenger: cctp_id,
            cctp_forwarder: None,
            lz_endpoint: None,
        },
    );
    ctx.vault.enroll_session_key(&102u64, &spk, &1_500u32);

    let ph_ok = ctx.vault.compute_bridge_payload_hash(
        &BridgeRail::Cctp,
        &ctx.token_id,
        &400_000i128,
        &0i128,
        &6u32,
        &recip,
        &102u64,
        &2u64,
        &1u64,
        &Some(spk.clone()),
    );
    let sig_ok = sign_session_payload(&ctx, &session, 102, 1, 1_500, ph_ok);

    // Snapshot before probes
    let win_before = ctx.vault.get_sliding_window(&102u64);
    let bal_before = ctx.vault.get_bucket_balance(&102u64, &ctx.token_id);
    let cap_before = ctx.vault.get_bucket(&102u64);

    // Replay the same valid probe 25 times -> must NEVER exhaust budget or consume nonce!
    for _ in 0..25 {
        let code = ctx.vault.audit_cross_chain_attempt(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &400_000i128,
            &0i128,
            &sig_ok,
            &Some(spk.clone()),
        );
        assert_eq!(code, 0);
    }

    // Also run denied probe (domain 999)
    let ph_deny = ctx.vault.compute_bridge_payload_hash(
        &BridgeRail::Cctp,
        &ctx.token_id,
        &400_000i128,
        &0i128,
        &999u32,
        &recip,
        &102u64,
        &2u64,
        &2u64,
        &Some(spk.clone()),
    );
    let sig_deny = sign_session_payload(&ctx, &session, 102, 2, 1_500, ph_deny);
    let deny_code = ctx.vault.audit_cross_chain_attempt(
        &BridgeRail::Cctp,
        &102u64,
        &999u32,
        &recip,
        &ctx.token_id,
        &400_000i128,
        &0i128,
        &sig_deny,
        &Some(spk.clone()),
    );
    assert_eq!(deny_code, AegisError::ErrDomainDenied as u32);

    assert_eq!(ctx.vault.get_sliding_window(&102u64), win_before);
    assert_eq!(
        ctx.vault.get_bucket_balance(&102u64, &ctx.token_id),
        bal_before
    );
    assert_eq!(ctx.vault.get_bucket(&102u64), cap_before);

    // Real execution with the exact same nonce=1 STILL succeeds once, then fails replay!
    ctx.vault.execute_cross_chain_bridge(
        &BridgeRail::Cctp,
        &102u64,
        &6u32,
        &recip,
        &ctx.token_id,
        &400_000i128,
        &0i128,
        &sig_ok,
        &Some(spk.clone()),
    );
    assert_eq!(
        ctx.vault.get_sliding_window(&102u64).total_in_window,
        400_000
    );
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &400_000i128,
            &0i128,
            &sig_ok,
            &Some(spk),
        ),
        Err(Ok(AegisError::ErrReplayOrStaleEpoch))
    );

    // Strict zero-TTL-mutation guarantee: advance ledger so remaining TTL < 100_000 threshold,
    // then run read-only probe & views and assert zero TTL extension on vault OR FleetBeacon.
    ctx.env.ledger().with_mut(|l| {
        l.sequence_number = 420_000;
    });
    let ph_ro_ok = ctx.vault.compute_bridge_payload_hash(
        &BridgeRail::Cctp,
        &ctx.token_id,
        &400_000i128,
        &0i128,
        &6u32,
        &recip,
        &102u64,
        &2u64,
        &99u64,
        &None,
    );
    let sig_ro_ok = sign_payload_hybrid(&ctx, 102, 99, 420_500, ph_ro_ok, true, true);
    let ph_ro_deny = ctx.vault.compute_bridge_payload_hash(
        &BridgeRail::Cctp,
        &ctx.token_id,
        &400_000i128,
        &0i128,
        &999u32,
        &recip,
        &102u64,
        &2u64,
        &100u64,
        &None,
    );
    let sig_ro_deny = sign_payload_hybrid(&ctx, 102, 100, 420_500, ph_ro_deny, true, true);

    let ttl_snapshot = || -> (u32, u32, u32, u32, u32, u32) {
        let v_ttls = ctx.env.as_contract(&ctx.vault_id, || {
            (
                ctx.env.storage().instance().get_ttl(),
                ctx.env.storage().persistent().get_ttl(&DataKey::Signers),
                ctx.env
                    .storage()
                    .persistent()
                    .get_ttl(&DataKey::Bucket(102)),
                ctx.env
                    .storage()
                    .persistent()
                    .get_ttl(&DataKey::CrossChainPolicy(102)),
                ctx.env
                    .storage()
                    .persistent()
                    .get_ttl(&DataKey::SlidingWindow(102)),
            )
        });
        let b_ttl = ctx.env.as_contract(&ctx.beacon.address, || {
            ctx.env
                .storage()
                .persistent()
                .get_ttl(&BeaconKey::Vault(ctx.vault_id.clone()))
        });
        (v_ttls.0, v_ttls.1, v_ttls.2, v_ttls.3, v_ttls.4, b_ttl)
    };

    let ttls_before = ttl_snapshot();
    let _ = ctx.vault.get_policy();
    let _ = ctx.beacon.get_vault_state(&ctx.vault_id);
    assert_eq!(
        ctx.vault.audit_cross_chain_attempt(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &400_000i128,
            &0i128,
            &sig_ro_ok,
            &None,
        ),
        0
    );
    assert_eq!(
        ctx.vault.audit_cross_chain_attempt(
            &BridgeRail::Cctp,
            &102u64,
            &999u32,
            &recip,
            &ctx.token_id,
            &400_000i128,
            &0i128,
            &sig_ro_deny,
            &None,
        ),
        AegisError::ErrDomainDenied as u32
    );
    assert_eq!(ttl_snapshot(), ttls_before);
}

#[test]
fn inv_p1_sliding_window_boundary_and_cross_action_limits() {
    let ctx = setup_hybrid_vault(55, 5_000_000, false);
    let session = DemoSignerBundle::from_seed_byte(56);
    let spk = session.ed25519_pk(&ctx.env);
    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let recip = BytesN::from_array(&ctx.env, &[0xAAu8; 32]);

    ctx.vault.configure_bucket(
        &102u64,
        &ctx.token_id,
        &700_000i128,
        &5_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&102u64, &ctx.token_id, &5_000_000i128);

    // window_ledgers == 0 MUST reject
    assert_eq!(
        ctx.vault.try_configure_cross_chain(
            &102u64,
            &CrossChainPolicy {
                cctp_token: ctx.token_id.clone(),
                allowed_domains: vec![&ctx.env, 6u32],
                allowed_recipients: vec![&ctx.env, recip.clone()],
                max_per_tx: 700_000,
                window_cap: 700_000,
                window_ledgers: 0,
                pq_escalation_threshold: 700_000,
                cctp_messenger: cctp_id.clone(),
                cctp_forwarder: None,
                lz_endpoint: None,
            },
        ),
        Err(Ok(AegisError::ErrInvalidAmount))
    );

    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            cctp_token: ctx.token_id.clone(),
            allowed_domains: vec![&ctx.env, 6u32],
            allowed_recipients: vec![&ctx.env, recip.clone()],
            max_per_tx: 700_000,
            window_cap: 700_000,
            window_ledgers: 100,
            pq_escalation_threshold: 700_000,
            cctp_messenger: cctp_id,
            cctp_forwarder: None,
            lz_endpoint: None,
        },
    );
    ctx.vault.enroll_session_key(&102u64, &spk, &2_000u32);

    let sign_s = |amt: i128, nonce: u64| {
        let ph = ctx.vault.compute_bridge_payload_hash(
            &BridgeRail::Cctp,
            &ctx.token_id,
            &amt,
            &0i128,
            &6u32,
            &recip,
            &102u64,
            &2u64,
            &nonce,
            &Some(spk.clone()),
        );
        sign_session_payload(&ctx, &session, 102, nonce, 2_000, ph)
    };

    // Spend 1_000 at ledger 1000 and 690_000 at ledger 1099 (1 ledger before fixed-window boundary 1100)
    ctx.env.ledger().with_mut(|l| l.sequence_number = 1_000);
    ctx.vault.execute_cross_chain_bridge(
        &BridgeRail::Cctp,
        &102u64,
        &6u32,
        &recip,
        &ctx.token_id,
        &1_000i128,
        &0i128,
        &sign_s(1_000, 1),
        &Some(spk.clone()),
    );
    ctx.env.ledger().with_mut(|l| l.sequence_number = 1_099);
    ctx.vault.execute_cross_chain_bridge(
        &BridgeRail::Cctp,
        &102u64,
        &6u32,
        &recip,
        &ctx.token_id,
        &690_000i128,
        &0i128,
        &sign_s(690_000, 2),
        &Some(spk.clone()),
    );

    // At ledger 1_100 (1 ledger later), 690_000 MUST STILL BE BLOCKED by true sliding window!
    ctx.env.ledger().with_mut(|l| l.sequence_number = 1_100);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &690_000i128,
            &0i128,
            &sign_s(690_000, 3),
            &Some(spk.clone()),
        ),
        Err(Ok(AegisError::ErrBucketCapExceeded))
    );

    // Also execute_spend on #102 shares the sliding window cap and cannot bypass it!
    let mux_rec: MuxedAddress = ctx.recipient.clone().into();
    let ph_sp = ctx
        .vault
        .compute_spend_payload_hash(&ctx.token_id, &mux_rec, &102u64, &50_000i128);
    let sig_sp = sign_payload_hybrid(&ctx, 102, 4, 2_000, ph_sp, true, true);
    assert_eq!(
        ctx.vault
            .try_execute_spend(&ctx.token_id, &mux_rec, &102u64, &50_000i128, &sig_sp),
        Err(Ok(AegisError::ErrBucketCapExceeded))
    );

    // After full window passes from ledger 1_099 (at 1_200), capacity opens cleanly again
    ctx.env.ledger().with_mut(|l| l.sequence_number = 1_200);
    ctx.vault.execute_cross_chain_bridge(
        &BridgeRail::Cctp,
        &102u64,
        &6u32,
        &recip,
        &ctx.token_id,
        &690_000i128,
        &0i128,
        &sign_s(690_000, 5),
        &Some(spk),
    );
}

#[test]
fn inv_p1_ttl_archival_and_fail_closed_storage() {
    let ctx = setup_hybrid_vault(57, 5_000_000, false);
    let session = DemoSignerBundle::from_seed_byte(58);
    let spk = session.ed25519_pk(&ctx.env);

    ctx.vault.configure_bucket(
        &101u64,
        &ctx.token_id,
        &1_000_000i128,
        &5_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault.configure_bucket(
        &102u64,
        &ctx.token_id,
        &1_000_000i128,
        &5_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&101u64, &ctx.token_id, &2_000_000i128);
    ctx.vault
        .allocate_unallocated_to_bucket(&102u64, &ctx.token_id, &2_000_000i128);

    // 1. UsedNonce cannot be replayed near or after valid_until_ledger archival
    let mux_rec: MuxedAddress = ctx.recipient.clone().into();
    let ph = ctx
        .vault
        .compute_spend_payload_hash(&ctx.token_id, &mux_rec, &101u64, &10_000i128);
    let valid_until = 1_200u32;
    let sig = sign_payload_hybrid(&ctx, 101, 1, valid_until, ph, true, true);
    ctx.vault
        .execute_spend(&ctx.token_id, &mux_rec, &101u64, &10_000i128, &sig);

    // Advance near expiry (1_199) -> UsedNonce is still retained -> ErrReplayOrStaleEpoch
    ctx.env.ledger().with_mut(|l| l.sequence_number = 1_199);
    assert_eq!(
        ctx.vault
            .try_execute_spend(&ctx.token_id, &mux_rec, &101u64, &10_000i128, &sig),
        Err(Ok(AegisError::ErrReplayOrStaleEpoch))
    );

    // Even if storage tombstone is later evicted/archived well past expiry (ledger 600_000),
    // the signature itself is permanently rejected by valid_until_ledger!
    ctx.env.ledger().with_mut(|l| l.sequence_number = 600_000);
    assert_eq!(
        ctx.vault
            .try_execute_spend(&ctx.token_id, &mux_rec, &101u64, &10_000i128, &sig),
        Err(Ok(AegisError::ErrSignatureExpired))
    );

    // 2. Session key revocation persists and cannot be re-enrolled
    ctx.env.ledger().with_mut(|l| l.sequence_number = 1_000);
    ctx.vault.enroll_session_key(&102u64, &spk, &2_000u32);
    ctx.vault.revoke_session_key(&spk);
    assert_eq!(
        ctx.vault.try_enroll_session_key(&102u64, &spk, &3_000u32),
        Err(Ok(AegisError::ErrKeyAlreadyUsed))
    );

    // 3. Missing/archived OraclePolicy when oracle_configured == true MUST fail closed!
    let cctp_id = ctx.env.register(MockCctpMessenger, ());
    let recip = BytesN::from_array(&ctx.env, &[0xAAu8; 32]);
    ctx.vault.configure_cross_chain(
        &102u64,
        &CrossChainPolicy {
            cctp_token: ctx.token_id.clone(),
            allowed_domains: vec![&ctx.env, 6u32],
            allowed_recipients: vec![&ctx.env, recip.clone()],
            max_per_tx: 500_000,
            window_cap: 1_000_000,
            window_ledgers: 100,
            pq_escalation_threshold: 500_000,
            cctp_messenger: cctp_id,
            cctp_forwarder: None,
            lz_endpoint: None,
        },
    );
    let ref_id = ctx.env.register(MockReflectorOracle, ());
    let cl_id = ctx.env.register(MockChainlinkProxy, ());
    let fid = BytesN::from_array(&ctx.env, &[0x01u8; 32]);
    let sym = Symbol::new(&ctx.env, "USDC");
    ctx.vault.configure_oracle_guard(&OracleGuardPolicy {
        primary: OracleFeedSpec {
            contract: ref_id,
            kind: OracleFeedKind::Reflector,
            feed_id: fid.clone(),
            asset_symbol: sym.clone(),
            decimals: 14,
        },
        secondary: OracleFeedSpec {
            contract: cl_id,
            kind: OracleFeedKind::Chainlink,
            feed_id: fid,
            asset_symbol: sym,
            decimals: 18,
        },
        max_staleness_secs: 300,
        max_bps_spread: 150,
        min_price_e8: 97_000_000,
        max_price_e8: 103_000_000,
        enabled: true,
    });

    // Simulate persistent OraclePolicy entry archived/removed while PolicyConfig.oracle_configured == true
    ctx.env.as_contract(&ctx.vault_id, || {
        ctx.env
            .storage()
            .persistent()
            .remove(&DataKey::OraclePolicy);
    });
    let ph_br = ctx.vault.compute_bridge_payload_hash(
        &BridgeRail::Cctp,
        &ctx.token_id,
        &100_000i128,
        &0i128,
        &6u32,
        &recip,
        &102u64,
        &2u64,
        &9u64,
        &None,
    );
    let sig_br = sign_payload_hybrid(&ctx, 102, 9, 1_500, ph_br, true, true);
    assert_eq!(
        ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &ctx.token_id,
            &100_000i128,
            &0i128,
            &sig_br,
            &None
        ),
        Err(Ok(AegisError::ErrOracleStale))
    );

    // 4. Open an active channel at ledger 1_000 and prove bump_vault_ttl / bump_channel_ttl
    // renew ApprovedChannel and UsedCommitmentKey TTLs alongside ChannelPolicy.
    ctx.env.ledger().with_mut(|l| l.sequence_number = 1_000);
    let factory_id = ctx.env.register(MockChannelFactory, ());
    let chan_wasm = ctx.env.upload(MockOneWayChannel);
    MockChannelFactoryClient::new(&ctx.env, &factory_id).set_wasm(&chan_wasm);
    ctx.vault.configure_bucket(
        &103u64,
        &ctx.token_id,
        &500_000i128,
        &2_000_000i128,
        &17_280u32,
        &false,
    );
    ctx.vault
        .allocate_unallocated_to_bucket(&103u64, &ctx.token_id, &800_000i128);
    ctx.vault.configure_channel_policy(
        &ctx.token_id,
        &factory_id,
        &vec![&ctx.env, ctx.recipient.clone()],
        &2_000_000i128,
        &12u32,
    );
    let ckey = BytesN::from_array(&ctx.env, &[0x55u8; 32]);
    let csalt = BytesN::from_array(&ctx.env, &[0x66u8; 32]);
    let ph_ch = ctx.vault.compute_chan_open_payload_hash(
        &ctx.token_id,
        &factory_id,
        &csalt,
        &ctx.recipient,
        &ckey,
        &400_000i128,
        &12u32,
        &103u64,
        &None,
    );
    let sig_ch = sign_payload_hybrid(&ctx, 103, 77, 1_500, ph_ch, true, true);
    let ch_addr = ctx.vault.open_inference_channel(
        &csalt,
        &ctx.recipient,
        &ckey,
        &400_000i128,
        &sig_ch,
        &None,
    );

    ctx.env.ledger().with_mut(|l| l.sequence_number = 420_000);
    let (ch_ttl_before, ckey_ttl_before) = ctx.env.as_contract(&ctx.vault_id, || {
        (
            ctx.env
                .storage()
                .persistent()
                .get_ttl(&DataKey::ApprovedChannel(ch_addr.clone())),
            ctx.env
                .storage()
                .persistent()
                .get_ttl(&DataKey::UsedCommitmentKey(ckey.clone())),
        )
    });

    // bump_vault_ttl works cleanly without modifying policy and renews active channel recovery records
    ctx.vault.bump_vault_ttl(
        &vec![&ctx.env, 101u64, 102u64],
        &vec![&ctx.env, ctx.token_id],
    );
    let (ch_ttl_after, ckey_ttl_after) = ctx.env.as_contract(&ctx.vault_id, || {
        (
            ctx.env
                .storage()
                .persistent()
                .get_ttl(&DataKey::ApprovedChannel(ch_addr.clone())),
            ctx.env
                .storage()
                .persistent()
                .get_ttl(&DataKey::UsedCommitmentKey(ckey.clone())),
        )
    });
    assert!(ch_ttl_after > ch_ttl_before);
    assert!(ckey_ttl_after > ckey_ttl_before);

    ctx.env.ledger().with_mut(|l| l.sequence_number = 850_000);
    let ch_ttl_before2 = ctx.env.as_contract(&ctx.vault_id, || {
        ctx.env
            .storage()
            .persistent()
            .get_ttl(&DataKey::ApprovedChannel(ch_addr.clone()))
    });
    ctx.vault.bump_channel_ttl(&vec![&ctx.env, ch_addr.clone()]);
    let ch_ttl_after2 = ctx.env.as_contract(&ctx.vault_id, || {
        ctx.env
            .storage()
            .persistent()
            .get_ttl(&DataKey::ApprovedChannel(ch_addr))
    });
    assert!(ch_ttl_after2 > ch_ttl_before2);
}

#[test]
fn inv_p2_real_soroban_auth_without_mock_all_auths() {
    let env = fast_env();
    env.ledger().with_mut(|l| l.sequence_number = 100);
    let bundle = DemoSignerBundle::from_seed_byte(61);
    let admin = Address::generate(&env);
    let attacker = Address::generate(&env);
    let depositor = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    let token_id = sac.address();

    let beacon_id = env.register(FleetBeacon, ());
    let beacon = FleetBeaconClient::new(&env, &beacon_id);
    let w1 = BytesN::from_array(&env, &[1u8; 32]);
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

    let vault_id = env.register(AegisVault, ());
    let vault = AegisVaultClient::new(&env, &vault_id);

    let ed_pk = bundle.ed25519_pk(&env);
    let pq_pk = bundle.mldsa_pk(&env, AlgId::MlDsa44);

    // Attacker trying to init_policy pretending to be admin without admin auth FAILS
    assert!(vault
        .mock_auths(&[MockAuth {
            address: &attacker,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "init_policy",
                args: (
                    &admin,
                    &ed_pk,
                    &AlgId::MlDsa44,
                    &pq_pk,
                    &beacon_id,
                    &2_000_000_000u64,
                    &10u32,
                    &false
                )
                    .into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_init_policy(
            &admin,
            &ed_pk,
            &AlgId::MlDsa44,
            &pq_pk,
            &beacon_id,
            &2_000_000_000u64,
            &10u32,
            &false,
        )
        .is_err());

    // Real admin auth succeeds on init_policy
    vault
        .mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "init_policy",
                args: (
                    &admin,
                    &ed_pk,
                    &AlgId::MlDsa44,
                    &pq_pk,
                    &beacon_id,
                    &2_000_000_000u64,
                    &10u32,
                    &false,
                )
                    .into_val(&env),
                sub_invokes: &[],
            },
        }])
        .init_policy(
            &admin,
            &ed_pk,
            &AlgId::MlDsa44,
            &pq_pk,
            &beacon_id,
            &2_000_000_000u64,
            &10u32,
            &false,
        );

    // Non-admin cannot configure bucket or oracle guard
    assert!(vault
        .mock_auths(&[MockAuth {
            address: &attacker,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "configure_bucket",
                args: (&101u64, &token_id, &100i128, &500i128, &17_280u32, &false).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_configure_bucket(&101u64, &token_id, &100i128, &500i128, &17_280u32, &false)
        .is_err());

    vault
        .mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "configure_bucket",
                args: (&101u64, &token_id, &100i128, &500i128, &17_280u32, &false).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .configure_bucket(&101u64, &token_id, &100i128, &500i128, &17_280u32, &false);

    // Mint tokens to depositor with admin auth, then test deposit_to_bucket requires depositor auth!
    TokenAdminClient::new(&env, &token_id)
        .mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &token_id,
                fn_name: "mint",
                args: (&depositor, &500i128).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .mint(&depositor, &500i128);

    assert!(vault
        .mock_auths(&[MockAuth {
            address: &attacker,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "deposit_to_bucket",
                args: (&101u64, &token_id, &depositor, &200i128).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_deposit_to_bucket(&101u64, &token_id, &depositor, &200i128)
        .is_err());

    vault
        .mock_auths(&[MockAuth {
            address: &depositor,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "deposit_to_bucket",
                args: (&101u64, &token_id, &depositor, &200i128).into_val(&env),
                sub_invokes: &[MockAuthInvoke {
                    contract: &token_id,
                    fn_name: "transfer",
                    args: (&depositor, &vault_id, &200i128).into_val(&env),
                    sub_invokes: &[],
                }],
            },
        }])
        .deposit_to_bucket(&101u64, &token_id, &depositor, &200i128);
    assert_eq!(vault.get_bucket_balance(&101u64, &token_id), 200i128);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn inv_rolling_window_split_drain(
        micro_amt in (21_000i128..45_000i128).prop_map(|v| v * 10),
        bad_domain in 50u32..500u32,
        step_ledgers in 1u32..10u32,
    ) {
        let ctx = setup_hybrid_vault(31, 5_000_000, false);
        let session_bundle = DemoSignerBundle::from_seed_byte(32);
        let session_pk = session_bundle.ed25519_pk(&ctx.env);
        let cctp_id = ctx.env.register(MockCctpMessenger, ());
        let recip = BytesN::from_array(&ctx.env, &[0xEEu8; 32]);

        ctx.vault.configure_bucket(&102u64, &ctx.token_id, &500_000i128, &5_000_000i128, &17_280u32, &false);
        ctx.vault.allocate_unallocated_to_bucket(&102u64, &ctx.token_id, &5_000_000i128);

        ctx.vault.configure_cross_chain(
            &102u64,
            &CrossChainPolicy {
                cctp_token: ctx.token_id.clone(),
                allowed_domains: vec![&ctx.env, 6u32],
                allowed_recipients: vec![&ctx.env, recip.clone()],
                max_per_tx: 500_000,
                window_cap: 1_000_000,
                window_ledgers: 100,
                pq_escalation_threshold: 500_000,
                cctp_messenger: cctp_id,
                cctp_forwarder: None,
                lz_endpoint: None,
            },
        );
        ctx.vault.enroll_session_key(&102u64, &session_pk, &2_000u32);

        let sign_n = |domain: u32, nonce: u64| {
            let ph = ctx.vault.compute_bridge_payload_hash(
                &BridgeRail::Cctp,
                &ctx.token_id,
                &micro_amt,
                &0i128,
                &domain,
                &recip,
                &102u64,
                &2u64,
                &nonce,
                &Some(session_pk.clone()),
            );
            sign_session_payload(&ctx, &session_bundle, 102, nonce, 2_000, ph)
        };

        let bad_res = ctx.vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &bad_domain,
            &recip,
            &ctx.token_id,
            &micro_amt,
            &0i128,
            &sign_n(bad_domain, 1),
            &Some(session_pk.clone()),
        );
        prop_assert_eq!(bad_res, Err(Ok(AegisError::ErrDomainDenied)));

        // Advance ledger by small steps (< 100 total): 5 micro-bridges MUST trip sliding cap!
        let mut tripped = false;
        for step in 2u64..=6u64 {
            ctx.env.ledger().with_mut(|l| l.sequence_number += step_ledgers);
            let r = ctx.vault.try_execute_cross_chain_bridge(
                &BridgeRail::Cctp,
                &102u64,
                &6u32,
                &recip,
                &ctx.token_id,
                &micro_amt,
                &0i128,
                &sign_n(6, step),
                &Some(session_pk.clone()),
            );
            if r == Err(Ok(AegisError::ErrBucketCapExceeded)) {
                tripped = true;
                break;
            }
            prop_assert!(r.is_ok(), "unexpected bridge result: {:?}", r);
        }
        prop_assert!(tripped, "5 micro-bridges failed to trip sliding window cap");
    }
}
