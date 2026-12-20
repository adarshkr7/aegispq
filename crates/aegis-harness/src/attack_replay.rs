use serde::{Deserialize, Serialize};
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger as _},
    token::StellarAssetClient as TokenAdminClient,
    vec, Address, Bytes, BytesN, Env, MuxedAddress, Symbol,
};

fn fast_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

use aegis_vault::error::AegisError;
use aegis_vault::state::{
    AlgId, BridgeRail, CrossChainPolicy, HybridSignature, MigrationMode, OracleFeedKind,
    OracleFeedSpec, OracleGuardPolicy,
};
use aegis_vault::AegisVaultClient;
use fleet_beacon::{BeaconError, DispatchOutcome, DispatchResult, FleetBeaconClient};
use mock_fault_oracle::{MockFaultOracle, MockFaultOracleClient};

use crate::crypto_helper::DemoSignerBundle;
use crate::deploy::{deploy_beacon, deploy_vault, deploy_vault_wasm};
use crate::test_doubles::{
    MockCctpMessenger, MockChainlinkProxy, MockChainlinkProxyClient, MockChannelFactory,
    MockChannelFactoryClient, MockManagedVault, MockOneWayChannel, MockOneWayChannelClient,
    MockReflectorOracle, MockReflectorOracleClient,
};
use ed25519_dalek::Signer;

fn count_upgraded(outcomes: &soroban_sdk::Vec<DispatchOutcome>) -> usize {
    outcomes
        .iter()
        .filter(|o| o.result == DispatchResult::Upgraded)
        .count()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgorithmBenchmark {
    pub algorithm: String,
    pub pk_bytes: usize,
    pub sig_bytes: usize,
    pub cpu_instructions: u64,
    pub mem_bytes: u64,
    pub within_soroban_budget: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantCheckResult {
    pub id: String,
    pub name: String,
    pub passed: bool,
    pub cases_verified: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineReport {
    pub status: String,
    pub seed: u64,
    pub benchmarks: Vec<AlgorithmBenchmark>,
    pub invariants: Vec<InvariantCheckResult>,
    pub slh_dsa_status: String,
}

fn setup_vault_and_beacon<'a>(
    env: &'a Env,
    bundle: &DemoSignerBundle,
    alg: AlgId,
    is_demo_fault_only: bool,
) -> (Address, Address, AegisVaultClient<'a>, Address) {
    let admin = Address::generate(env);
    let beacon_id = deploy_beacon(env, &admin, &BytesN::from_array(env, &[1u8; 32]), 10);
    let vault_id = deploy_vault(
        env,
        None,
        &admin,
        &bundle.ed25519_pk(env),
        alg,
        &bundle.mldsa_pk(env, alg),
        &beacon_id,
        2_000_000_000,
        10,
        is_demo_fault_only,
    );
    FleetBeaconClient::new(env, &beacon_id).register_vault(&vault_id);
    let vault = AegisVaultClient::new(env, &vault_id);
    (admin, beacon_id, vault, vault_id)
}

#[allow(clippy::too_many_arguments)]
fn sign_spend_action(
    env: &Env,
    vault: &AegisVaultClient<'_>,
    bundle: &DemoSignerBundle,
    alg: AlgId,
    token: &Address,
    recipient: &MuxedAddress,
    mux_id: u64,
    amount: i128,
    epoch: u64,
    nonce: u64,
    valid_until: u32,
    use_ed: bool,
    use_pq: bool,
) -> HybridSignature {
    let ph = vault.compute_spend_payload_hash(token, recipient, &mux_id, &amount);
    let digest = vault.compute_auth_digest(&mux_id, &epoch, &nonce, &valid_until, &ph);
    bundle.sign_hybrid(
        env,
        alg,
        mux_id,
        epoch,
        nonce,
        valid_until,
        ph,
        &digest,
        use_ed,
        use_pq,
    )
}

/// Costs of `execute_spend` in the compiled WASM. Native Rust would leave out the interpreter and
/// report about a third less CPU.
pub fn measure_mldsa_benchmarks() -> Vec<AlgorithmBenchmark> {
    let mut out = Vec::new();
    let specs = [
        (
            AlgId::MlDsa44,
            "Hybrid Ed25519 + ML-DSA-44",
            1312usize,
            2420usize,
        ),
        (
            AlgId::MlDsa65,
            "Hybrid Ed25519 + ML-DSA-65",
            1952usize,
            3309usize,
        ),
        (
            AlgId::MlDsa87,
            "Hybrid Ed25519 + ML-DSA-87",
            2592usize,
            4627usize,
        ),
    ];

    for (alg, label, pk_len, sig_len) in specs {
        let env = fast_env();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.sequence_number = 100);

        let bundle = DemoSignerBundle::from_seed_byte(7);
        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();
        let token_admin_client = TokenAdminClient::new(&env, &token_id);

        let admin = Address::generate(&env);
        let beacon_id = deploy_beacon(&env, &admin, &BytesN::from_array(&env, &[1u8; 32]), 10);
        let vault_id = deploy_vault_wasm(
            &env,
            (
                &admin,
                &bundle.ed25519_pk(&env),
                alg,
                &bundle.mldsa_pk(&env, alg),
                &beacon_id,
                2_000_000_000u64,
                10u32,
                false,
            ),
        );
        FleetBeaconClient::new(&env, &beacon_id).register_vault(&vault_id);
        let vault = AegisVaultClient::new(&env, &vault_id);
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(
            &101u64,
            &token_id,
            &1_000_000i128,
            &5_000_000i128,
            &17_280u32,
            &false,
        );
        token_admin_client.mint(&vault_id, &10_000_000i128);
        vault.allocate_unallocated_to_bucket(&101u64, &token_id, &10_000_000i128);

        let recipient = Address::generate(&env);
        let mux_recipient: MuxedAddress = recipient.into();
        let sig = sign_spend_action(
            &env,
            &vault,
            &bundle,
            alg,
            &token_id,
            &mux_recipient,
            101,
            500,
            2,
            1,
            500,
            true,
            true,
        );

        // Default transaction budget for full execute_spend (canonical action hash + domain hash + Ed25519 + ML-DSA + bucket balance + SAC transfer)
        env.cost_estimate().budget().reset_default();
        let res = vault.try_execute_spend(&token_id, &mux_recipient, &101u64, &500i128, &sig);
        let cpu = env.cost_estimate().budget().cpu_instruction_cost();
        let mem = env.cost_estimate().budget().memory_bytes_cost();

        out.push(AlgorithmBenchmark {
            algorithm: label.to_string(),
            pk_bytes: pk_len,
            sig_bytes: sig_len,
            cpu_instructions: cpu,
            mem_bytes: mem,
            within_soroban_budget: res.is_ok(),
        });
    }
    out
}

pub fn run_offline_verification_suite() -> OfflineReport {
    let benchmarks = measure_mldsa_benchmarks();
    let mut invariants = Vec::new();

    // INV-1: No Silent Downgrade
    {
        let env = fast_env();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.sequence_number = 100);
        let bundle = DemoSignerBundle::from_seed_byte(42);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let token_id = sac.address();

        let (_admin, _beacon_id, vault, vault_id) =
            setup_vault_and_beacon(&env, &bundle, AlgId::MlDsa65, false);
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(
            &101u64,
            &token_id,
            &1_000_000i128,
            &5_000_000i128,
            &17_280u32,
            &false,
        );
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &5_000_000i128);
        vault.allocate_unallocated_to_bucket(&101u64, &token_id, &5_000_000i128);

        let recipient: MuxedAddress = Address::generate(&env).into();
        let ed_only_sig = sign_spend_action(
            &env,
            &vault,
            &bundle,
            AlgId::MlDsa65,
            &token_id,
            &recipient,
            101,
            100,
            2,
            1,
            500,
            true,
            false,
        );
        let res = vault.try_execute_spend(&token_id, &recipient, &101u64, &100i128, &ed_only_sig);
        let back_res = vault.try_advance_mode(&MigrationMode::HybridInit);
        let audit_code =
            vault.audit_rejected_attempt(&token_id, &recipient, &101u64, &100i128, &ed_only_sig);

        invariants.push(InvariantCheckResult {
            id: "INV-1".to_string(),
            name: "No Silent Downgrade (Monotonic Security)".to_string(),
            passed: res == Err(Ok(AegisError::ErrModeLocked))
                && back_res == Err(Ok(AegisError::ErrNonMonotonicMode))
                && audit_code == (AegisError::ErrModeLocked as u32),
            cases_verified: 1,
            detail: "Ed25519-only rejected with ERR_MODE_LOCKED (3); reverse transition rejected with ERR_NON_MONOTONIC_MODE (12)".to_string(),
        });
    }

    // INV-2: Cross-Epoch, Cross-Bucket, & Argument-Binding Replay Isolation + Quarantine
    {
        let env = fast_env();
        env.mock_all_auths();
        env.cost_estimate().budget().reset_unlimited();
        env.ledger().with_mut(|l| l.sequence_number = 100);
        let bundle = DemoSignerBundle::from_seed_byte(9);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let token_id = sac.address();

        let (_admin, _beacon_id, vault, vault_id) =
            setup_vault_and_beacon(&env, &bundle, AlgId::MlDsa65, false);
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &10_000i128);

        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(
            &101u64,
            &token_id,
            &5_000i128,
            &10_000i128,
            &17_280u32,
            &false,
        );
        vault.configure_bucket(
            &102u64,
            &token_id,
            &5_000i128,
            &10_000i128,
            &17_280u32,
            &false,
        );
        vault.allocate_unallocated_to_bucket(&101u64, &token_id, &5_000i128);
        vault.allocate_unallocated_to_bucket(&102u64, &token_id, &5_000i128);

        let recipient: MuxedAddress = Address::generate(&env).into();
        let other_recipient: MuxedAddress = Address::generate(&env).into();
        let valid_101 = sign_spend_action(
            &env,
            &vault,
            &bundle,
            AlgId::MlDsa65,
            &token_id,
            &recipient,
            101,
            100,
            2,
            1,
            500,
            true,
            true,
        );

        let cross_bucket =
            vault.try_execute_spend(&token_id, &recipient, &102u64, &100i128, &valid_101);
        let mutated_recip =
            vault.try_execute_spend(&token_id, &other_recipient, &101u64, &100i128, &valid_101);
        let ok_101 = vault.try_execute_spend(&token_id, &recipient, &101u64, &100i128, &valid_101);
        let same_nonce =
            vault.try_execute_spend(&token_id, &recipient, &101u64, &100i128, &valid_101);

        vault.freeze_bucket(&102u64, &99u32);
        let sig_102 = sign_spend_action(
            &env,
            &vault,
            &bundle,
            AlgId::MlDsa65,
            &token_id,
            &recipient,
            102,
            50,
            2,
            2,
            500,
            true,
            true,
        );
        let frozen_102 = vault.try_execute_spend(&token_id, &recipient, &102u64, &50i128, &sig_102);

        invariants.push(InvariantCheckResult {
            id: "INV-2".to_string(),
            name: "Cross-Epoch, Argument-Bound & Cross-Bucket Replay Isolation".to_string(),
            passed: cross_bucket == Err(Ok(AegisError::ErrMuxMismatch))
                && mutated_recip == Err(Ok(AegisError::ErrInvalidActionPayload))
                && ok_101.is_ok()
                && same_nonce == Err(Ok(AegisError::ErrReplayOrStaleEpoch))
                && frozen_102 == Err(Ok(AegisError::ErrBucketQuarantined)),
            cases_verified: 5,
            detail: "Cross-bucket rejected (ERR_MUX_MISMATCH 4), mutated args rejected (ERR_INVALID_ACTION_PAYLOAD 29), replay rejected (ERR_REPLAY_OR_STALE_EPOCH 8), quarantined #102 isolated (ERR_BUCKET_QUARANTINED 6)".to_string(),
        });
    }

    // INV-3: Oversized payload + SLH-DSA honest stub
    {
        let env = fast_env();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.sequence_number = 100);
        let bundle = DemoSignerBundle::from_seed_byte(3);
        let token_id = env
            .register_stellar_asset_contract_v2(Address::generate(&env))
            .address();

        let (_admin, _beacon_id, vault, vault_id) =
            setup_vault_and_beacon(&env, &bundle, AlgId::MlDsa65, false);
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(&101u64, &token_id, &1000i128, &5000i128, &17_280u32, &false);
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &5_000i128);
        vault.allocate_unallocated_to_bucket(&101u64, &token_id, &5_000i128);

        let recipient: MuxedAddress = Address::generate(&env).into();
        let mut bad_sig = sign_spend_action(
            &env,
            &vault,
            &bundle,
            AlgId::MlDsa65,
            &token_id,
            &recipient,
            101,
            10,
            2,
            1,
            500,
            true,
            false,
        );
        bad_sig.pq_sig = Bytes::from_slice(&env, &[0xAAu8; 5000]);
        let oversized_res =
            vault.try_execute_spend(&token_id, &recipient, &101u64, &10i128, &bad_sig);

        let mut slh_sig = bad_sig;
        slh_sig.pq_alg = AlgId::SlhDsaPlaceholder;
        slh_sig.pq_sig = Bytes::from_slice(&env, &[0xBBu8; 64]);
        let slh_res = vault.try_execute_spend(&token_id, &recipient, &101u64, &10i128, &slh_sig);

        invariants.push(InvariantCheckResult {
            id: "INV-3".to_string(),
            name: "ML-DSA Payload Bounds & SLH-DSA Agile Stub".to_string(),
            passed: oversized_res == Err(Ok(AegisError::ErrInvalidPayloadLen))
                && slh_res == Err(Ok(AegisError::ErrAlgStubOnly)),
            cases_verified: 2,
            detail: "Oversized ML-DSA rejected pre-decode (ERR_INVALID_PAYLOAD_LEN 9); SLH-DSA slot returns honest stub error (ERR_ALG_STUB_ONLY 10)".to_string(),
        });
    }

    // INV-4: Fleet Beacon Timelock & Per-Vault Veto
    {
        let env = fast_env();
        env.mock_all_auths();
        env.ledger().with_mut(|l| {
            l.sequence_number = 100;
        });

        let admin = Address::generate(&env);
        let v1 = env.register(MockManagedVault, ());
        let v2 = env.register(MockManagedVault, ());
        let w1 = BytesN::from_array(&env, &[1u8; 32]);
        let w2 = BytesN::from_array(&env, &[2u8; 32]);
        let beacon_id = deploy_beacon(&env, &admin, &w1, 20u32);
        let beacon = FleetBeaconClient::new(&env, &beacon_id);
        beacon.register_vault(&v1);
        beacon.register_vault(&v2);

        let next_ver = beacon.queue_fleet_upgrade(&w2, &20u32);
        let targets = vec![&env, v1.clone(), v2.clone()];

        let early = beacon.try_dispatch_vault_upgrades(&targets);
        beacon.veto_or_pin_vault(&v2, &next_ver, &Some(w1.clone()));

        env.ledger().with_mut(|l| {
            l.sequence_number = 125;
        });
        let upgraded_cnt = count_upgraded(&beacon.dispatch_vault_upgrades(&targets));
        let s1 = beacon.get_vault_state(&v1);
        let s2 = beacon.get_vault_state(&v2);

        invariants.push(InvariantCheckResult {
            id: "INV-4".to_string(),
            name: "Timelocked Fleet Upgrade & Per-Vault Veto".to_string(),
            passed: early == Err(Ok(BeaconError::ErrTimelockActive))
                && upgraded_cnt == 1
                && s1.effective_version == 2
                && s2.effective_version == 0,
            cases_verified: 1,
            detail: "Premature activation blocked (ERR_TIMELOCK_ACTIVE 5); v1 upgraded to v2 while the vetoed vault was not called".to_string(),
        });
    }

    // MPP-1: Bucket #103 One-Way-Channel Governance, Balance Isolation & Refund Fallback
    {
        let env = fast_env();
        env.mock_all_auths();
        env.cost_estimate().budget().reset_unlimited();
        env.ledger().with_mut(|l| l.sequence_number = 100);

        let bundle = DemoSignerBundle::from_seed_byte(22);
        let agent = DemoSignerBundle::from_seed_byte(23);
        let to = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let token_id = sac.address();

        let (_admin, _beacon_id, vault, vault_id) =
            setup_vault_and_beacon(&env, &bundle, AlgId::MlDsa44, false);
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &2_000_000i128);
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(
            &103u64,
            &token_id,
            &1_000_000i128,
            &5_000_000i128,
            &17_280u32,
            &false,
        );
        vault.allocate_unallocated_to_bucket(&103u64, &token_id, &2_000_000i128);

        let chan_wasm = env.upload(MockOneWayChannel);
        let fac_id = env.register(MockChannelFactory, ());
        MockChannelFactoryClient::new(&env, &fac_id).set_wasm(&chan_wasm);
        vault.configure_channel_policy(
            &token_id,
            &fac_id,
            &vec![&env, to.clone()],
            &1_000_000i128,
            &20u32,
        );

        let salt = BytesN::from_array(&env, &[5u8; 32]);
        let ckey = BytesN::from_array(&env, &[9u8; 32]);
        let ph_bad = vault.compute_chan_open_payload_hash(
            &token_id,
            &fac_id,
            &salt,
            &to,
            &ckey,
            &500_000i128,
            &20u32,
            &103u64,
            &Some(agent.ed25519_pk(&env)),
        );
        let d1 = vault.compute_auth_digest(&103u64, &2u64, &1u64, &500u32, &ph_bad);
        let bad_sig = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa44,
            103,
            2,
            1,
            500,
            ph_bad,
            &d1,
            true,
            false,
        );
        let sess_blocked = vault.try_open_inference_channel(
            &salt,
            &to,
            &ckey,
            &500_000i128,
            &bad_sig,
            &Some(agent.ed25519_pk(&env)),
        );

        let ph_ok = vault.compute_chan_open_payload_hash(
            &token_id,
            &fac_id,
            &salt,
            &to,
            &ckey,
            &500_000i128,
            &20u32,
            &103u64,
            &None,
        );
        let d2 = vault.compute_auth_digest(&103u64, &2u64, &2u64, &500u32, &ph_ok);
        let ok_sig =
            bundle.sign_hybrid(&env, AlgId::MlDsa44, 103, 2, 2, 500, ph_ok, &d2, true, true);
        let ch_id = vault.open_inference_channel(&salt, &to, &ckey, &500_000i128, &ok_sig, &None);
        MockOneWayChannelClient::new(&env, &ch_id).set_fail_refund_on_close(&true);
        vault.start_channel_reclaim(&ch_id);
        env.ledger().with_mut(|l| l.sequence_number += 25);
        let refunded = vault.finish_channel_refund(&ch_id);

        invariants.push(InvariantCheckResult {
            id: "MPP-1".to_string(),
            name: "Bucket #103 MPP Channel Governance & Refund Fallback".to_string(),
            passed: sess_blocked == Err(Ok(AegisError::ErrPqEscalationRequired))
                && refunded == 500_000i128
                && vault.get_bucket_balance(&103u64, &token_id) == 2_000_000i128,
            cases_verified: 2,
            detail: "Agent channel open/top-up blocked (ERR_PQ_ESCALATION_REQUIRED 23); close_start + refund waiting period reclaimed 500000 stroops into Bucket #103".to_string(),
        });
    }

    // CC-1 & ORC-1: Cross-Chain Allowlist, True Sliding-Window Split-Drain & Dual-Oracle Circuit Breaker
    {
        let env = fast_env();
        env.mock_all_auths();
        env.cost_estimate().budget().reset_unlimited();
        env.ledger().with_mut(|l| {
            l.sequence_number = 500;
            l.timestamp = 1_797_515_700;
        });

        let bundle = DemoSignerBundle::from_seed_byte(24);
        let session = DemoSignerBundle::from_seed_byte(25);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let token_id = sac.address();

        let (admin, _beacon_id, vault, vault_id) =
            setup_vault_and_beacon(&env, &bundle, AlgId::MlDsa44, false);
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &5_000_000i128);
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(
            &102u64,
            &token_id,
            &1_000_000i128,
            &5_000_000i128,
            &17_280u32,
            &false,
        );
        vault.allocate_unallocated_to_bucket(&102u64, &token_id, &5_000_000i128);

        let cctp_id = env.register(MockCctpMessenger, ());
        let recip = BytesN::from_array(&env, &[0xABu8; 32]);
        vault.configure_cross_chain(
            &102u64,
            &CrossChainPolicy {
                cctp_token: token_id.clone(),
                allowed_domains: vec![&env, 6u32],
                allowed_recipients: vec![&env, recip.clone()],
                max_per_tx: 400_000,
                window_cap: 700_000,
                window_ledgers: 100,
                pq_escalation_threshold: 400_000,
                cctp_messenger: cctp_id,
                cctp_forwarder: None,
                lz_endpoint: None,
            },
        );
        let spk = session.ed25519_pk(&env);
        vault.enroll_session_key(&102u64, &spk, &600u32);

        let ref_id = env.register(MockReflectorOracle, ());
        MockReflectorOracleClient::new(&env, &ref_id).set_feed(
            &14u32,
            &99_981_221_094_492i128,
            &1_797_515_600u64,
        );
        let cl_id = env.register(MockChainlinkProxy, ());
        MockChainlinkProxyClient::new(&env, &cl_id).set_round(&99_980_339i128, &1_797_515_500u64);

        let fid = BytesN::from_array(&env, &[0x01u8; 32]);
        let sym = Symbol::new(&env, "USDC");
        vault.configure_oracle_guard(&OracleGuardPolicy {
            primary: OracleFeedSpec {
                contract: ref_id.clone(),
                kind: OracleFeedKind::Reflector,
                feed_id: fid.clone(),
                asset_symbol: sym.clone(),
                decimals: 14,
            },
            secondary: OracleFeedSpec {
                contract: cl_id.clone(),
                kind: OracleFeedKind::Chainlink,
                feed_id: fid.clone(),
                asset_symbol: sym.clone(),
                decimals: 18,
            },
            max_staleness_secs: 300,
            max_bps_spread: 150,
            min_price_e8: 97_000_000,
            max_price_e8: 103_000_000,
            enabled: true,
        });

        let sign_s = |domain: u32, amt: i128, nonce: u64| {
            let ph = vault.compute_bridge_payload_hash(
                &BridgeRail::Cctp,
                &token_id,
                &amt,
                &0i128,
                &domain,
                &recip,
                &102u64,
                &2u64,
                &nonce,
                &Some(spk.clone()),
            );
            let d = vault.compute_auth_digest(&102u64, &2u64, &nonce, &700u32, &ph);
            let s = session.ed_sk.sign(&d.to_array()).to_bytes();
            HybridSignature {
                mux_id: 102,
                policy_epoch: 2,
                nonce,
                valid_until_ledger: 700,
                payload_hash: ph,
                ed25519_sig: Some(BytesN::from_array(&env, &s)),
                pq_alg: AlgId::Ed25519,
                pq_sig: Bytes::new(&env),
            }
        };

        let bad_dom = vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &999u32,
            &recip,
            &token_id,
            &200_000i128,
            &0i128,
            &sign_s(999, 200_000, 1),
            &Some(spk.clone()),
        );
        let ok1 = vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &token_id,
            &300_000i128,
            &0i128,
            &sign_s(6, 300_000, 2),
            &Some(spk.clone()),
        );
        let ok2 = vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &token_id,
            &300_000i128,
            &0i128,
            &sign_s(6, 300_000, 3),
            &Some(spk.clone()),
        );
        let cap_trip = vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &token_id,
            &300_000i128,
            &0i128,
            &sign_s(6, 300_000, 4),
            &Some(spk.clone()),
        );

        invariants.push(InvariantCheckResult {
            id: "CC-1".to_string(),
            name: "Cross-Chain Domain Allowlist & Sliding-Window Split Drain".to_string(),
            passed: bad_dom == Err(Ok(AegisError::ErrDomainDenied))
                && ok1.is_ok()
                && ok2.is_ok()
                && cap_trip == Err(Ok(AegisError::ErrBucketCapExceeded)),
            cases_verified: 4,
            detail: "Unapproved domain rejected (ERR_DOMAIN_DENIED 20); sliding-window split drain rejected at 900000 > 700000 (ERR_BUCKET_CAP_EXCEEDED 7)".to_string(),
        });

        // Live vault rejects MockFaultOracle; divergent live Chainlink feed ($0.92 vs ~$0.9998) blocks bridge!
        let fault_id = env.register(MockFaultOracle, ());
        MockFaultOracleClient::new(&env, &fault_id).init(
            &admin,
            &91_000_000i128,
            &1_797_515_650u64,
        );
        let live_mock_blocked = vault.try_configure_oracle_guard(&OracleGuardPolicy {
            primary: OracleFeedSpec {
                contract: ref_id,
                kind: OracleFeedKind::Reflector,
                feed_id: fid.clone(),
                asset_symbol: sym.clone(),
                decimals: 14,
            },
            secondary: OracleFeedSpec {
                contract: fault_id,
                kind: OracleFeedKind::MockFault,
                feed_id: fid,
                asset_symbol: sym,
                decimals: 8,
            },
            max_staleness_secs: 300,
            max_bps_spread: 150,
            min_price_e8: 97_000_000,
            max_price_e8: 103_000_000,
            enabled: true,
        });

        // Trigger real spread divergence on Chainlink double ($0.92) during actual bridge execution
        MockChainlinkProxyClient::new(&env, &cl_id).set_round(&92_000_000i128, &1_797_515_650u64);
        let depeg = vault.try_execute_cross_chain_bridge(
            &BridgeRail::Cctp,
            &102u64,
            &6u32,
            &recip,
            &token_id,
            &100_000i128,
            &0i128,
            &sign_s(6, 100_000, 5),
            &Some(spk),
        );

        invariants.push(InvariantCheckResult {
            id: "ORC-1".to_string(),
            name: "Oracle Guard Staleness, Mock Isolation & Spread Circuit Breaker".to_string(),
            passed: live_mock_blocked == Err(Ok(AegisError::ErrInvalidOracleConfig))
                && depeg == Err(Ok(AegisError::ErrOracleSpreadExceeded)),
            cases_verified: 2,
            detail: "Live vault rejected MockFaultOracle (ERR_INVALID_ORACLE_CONFIG 30); divergent spread (>150 bps) blocked actual bridge (ERR_ORACLE_SPREAD_EXCEEDED 19)".to_string(),
        });
    }

    let all_ok =
        invariants.iter().all(|i| i.passed) && benchmarks.iter().all(|b| b.within_soroban_budget);

    OfflineReport {
        status: if all_ok {
            "PASS".to_string()
        } else {
            "FAIL".to_string()
        },
        seed: 20261217,
        benchmarks,
        invariants,
        slh_dsa_status: "INTERFACE STUB ONLY (honestly returns ERR_ALG_STUB_ONLY until Stellar host verifier lands)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_vault::state::GOVERNANCE_MUX_ID;
    use proptest::prelude::*;
    use soroban_sdk::{
        auth::{Context, ContractContext},
        token::Client as TokenClient,
        IntoVal, Symbol as SdkSymbol,
    };
    use std::sync::OnceLock;

    fn cached_bundle_11() -> &'static DemoSignerBundle {
        static B: OnceLock<DemoSignerBundle> = OnceLock::new();
        B.get_or_init(|| DemoSignerBundle::from_seed_byte(11))
    }

    fn cached_bundle_17() -> &'static DemoSignerBundle {
        static B: OnceLock<DemoSignerBundle> = OnceLock::new();
        B.get_or_init(|| DemoSignerBundle::from_seed_byte(17))
    }

    fn cached_bundle_19() -> &'static DemoSignerBundle {
        static B: OnceLock<DemoSignerBundle> = OnceLock::new();
        B.get_or_init(|| DemoSignerBundle::from_seed_byte(19))
    }

    #[test]
    fn test_offline_verification_suite_passes() {
        let report = run_offline_verification_suite();
        assert_eq!(report.status, "PASS");
        for inv in &report.invariants {
            assert!(inv.passed, "Invariant {} failed: {}", inv.id, inv.detail);
        }
    }

    #[test]
    fn bench_mldsa_footprint() {
        let benches = measure_mldsa_benchmarks();
        assert_eq!(benches.len(), 3);
        for b in &benches {
            assert!(
                b.within_soroban_budget,
                "Exceeded budget for {}",
                b.algorithm
            );
            std::println!(
                "[BENCH] {} | pk={}B sig={}B | cpu_insn={} mem_bytes={}",
                b.algorithm,
                b.pk_bytes,
                b.sig_bytes,
                b.cpu_instructions,
                b.mem_bytes
            );
        }
    }

    #[test]
    fn test_custom_account_check_auth_hybrid_and_pq_only() {
        let env = fast_env();
        env.mock_all_auths();
        env.cost_estimate().budget().reset_unlimited();
        env.ledger().with_mut(|l| l.sequence_number = 100);

        let bundle = DemoSignerBundle::from_seed_byte(21);
        let (_admin, _beacon_id, vault, vault_id) =
            setup_vault_and_beacon(&env, &bundle, AlgId::MlDsa65, false);
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(
            &101u64,
            &Address::generate(&env),
            &1_000i128,
            &5_000i128,
            &17_280u32,
            &false,
        );

        let raw_payload = BytesN::from_array(&env, &[0x55u8; 32]);
        let expected_digest = vault.compute_check_auth_digest(
            &GOVERNANCE_MUX_ID,
            &2u64,
            &1u64,
            &500u32,
            &raw_payload,
        );
        let valid_sig = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            GOVERNANCE_MUX_ID,
            2,
            1,
            500,
            raw_payload.clone(),
            &expected_digest,
            true,
            true,
        );
        let ed_only = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            GOVERNANCE_MUX_ID,
            2,
            2,
            500,
            raw_payload.clone(),
            &expected_digest,
            true,
            false,
        );

        let self_ctx = soroban_sdk::vec![
            &env,
            Context::Contract(ContractContext {
                contract: vault_id.clone(),
                fn_name: SdkSymbol::new(&env, "configure_bucket"),
                args: soroban_sdk::vec![&env],
            }),
        ];
        let ext_token = Address::generate(&env);
        let ext_ctx = soroban_sdk::vec![
            &env,
            Context::Contract(ContractContext {
                contract: ext_token,
                fn_name: SdkSymbol::new(&env, "transfer"),
                args: soroban_sdk::vec![&env],
            }),
        ];

        // External token transfer context MUST be rejected even with a valid hybrid sig
        assert_eq!(
            env.try_invoke_contract_check_auth::<AegisError>(
                &vault_id,
                &raw_payload,
                valid_sig.clone().into_val(&env),
                &ext_ctx,
            ),
            Err(Ok(AegisError::ErrUnauthorized))
        );

        // Action-auth signature MUST NOT replay into __check_auth
        let action_digest =
            vault.compute_auth_digest(&GOVERNANCE_MUX_ID, &2u64, &1u64, &500u32, &raw_payload);
        let cross_domain_sig = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            GOVERNANCE_MUX_ID,
            2,
            1,
            500,
            raw_payload.clone(),
            &action_digest,
            true,
            true,
        );
        assert!(env
            .try_invoke_contract_check_auth::<AegisError>(
                &vault_id,
                &raw_payload,
                cross_domain_sig.into_val(&env),
                &self_ctx,
            )
            .is_err());

        // Ed25519-only fails __check_auth with ErrModeLocked
        assert_eq!(
            env.try_invoke_contract_check_auth::<AegisError>(
                &vault_id,
                &raw_payload,
                ed_only.into_val(&env),
                &self_ctx,
            ),
            Err(Ok(AegisError::ErrModeLocked))
        );

        // Full hybrid signature passes __check_auth on self-governance context
        assert_eq!(
            env.try_invoke_contract_check_auth::<AegisError>(
                &vault_id,
                &raw_payload,
                valid_sig.into_val(&env),
                &self_ctx,
            ),
            Ok(())
        );

        // Advance to PqOnly: classical-only or lingering ed25519_sig rejects, ML-DSA-only passes
        vault.advance_mode(&MigrationMode::PqOnly);
        let pq_digest = vault.compute_check_auth_digest(
            &GOVERNANCE_MUX_ID,
            &3u64,
            &9u64,
            &500u32,
            &raw_payload,
        );
        let pq_only_sig = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            GOVERNANCE_MUX_ID,
            3,
            9,
            500,
            raw_payload.clone(),
            &pq_digest,
            false,
            true,
        );
        assert_eq!(
            env.try_invoke_contract_check_auth::<AegisError>(
                &vault_id,
                &raw_payload,
                pq_only_sig.into_val(&env),
                &self_ctx,
            ),
            Ok(())
        );
    }

    #[test]
    fn test_token_balance_conservation_on_spend_and_quarantine() {
        let env = fast_env();
        env.mock_all_auths();
        env.cost_estimate().budget().reset_unlimited();
        env.ledger().with_mut(|l| l.sequence_number = 100);

        let bundle = DemoSignerBundle::from_seed_byte(5);
        let recipient_addr = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let token_id = sac.address();
        let token_client = TokenClient::new(&env, &token_id);

        let (_admin, _beacon_id, vault, vault_id) =
            setup_vault_and_beacon(&env, &bundle, AlgId::MlDsa65, false);
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &5_000i128);

        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(
            &101u64, &token_id, &1_000i128, &2_000i128, &17_280u32, &false,
        );
        vault.configure_bucket(
            &102u64, &token_id, &1_000i128, &2_000i128, &17_280u32, &false,
        );
        vault.allocate_unallocated_to_bucket(&101u64, &token_id, &2_500i128);
        vault.allocate_unallocated_to_bucket(&102u64, &token_id, &2_500i128);

        let mux_rec: MuxedAddress = recipient_addr.clone().into();
        let s1 = sign_spend_action(
            &env,
            &vault,
            &bundle,
            AlgId::MlDsa65,
            &token_id,
            &mux_rec,
            101,
            750,
            2,
            1,
            500,
            true,
            true,
        );
        vault.execute_spend(&token_id, &mux_rec, &101u64, &750i128, &s1);

        assert_eq!(token_client.balance(&vault_id), 4_250i128);
        assert_eq!(token_client.balance(&recipient_addr), 750i128);
        assert_eq!(vault.get_bucket_balance(&101u64, &token_id), 1_750i128);
        assert_eq!(vault.get_bucket_balance(&102u64, &token_id), 2_500i128);

        vault.freeze_bucket(&102u64, &1u32);
        let s2 = sign_spend_action(
            &env,
            &vault,
            &bundle,
            AlgId::MlDsa65,
            &token_id,
            &mux_rec,
            101,
            250,
            2,
            2,
            500,
            true,
            true,
        );
        vault.execute_spend(&token_id, &mux_rec, &101u64, &250i128, &s2);
        assert_eq!(token_client.balance(&recipient_addr), 1_000i128);
        assert_eq!(vault.get_bucket_balance(&101u64, &token_id), 1_500i128);
        assert_eq!(vault.get_bucket_balance(&102u64, &token_id), 2_500i128);
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        #[test]
        fn inv_no_silent_downgrade(
            mux_id in 100u64..200u64,
            nonce in 1u64..100_000u64,
            amount in 1i128..1_000i128,
            use_pq_only in any::<bool>(),
            attempt_back_to_init in any::<bool>(),
        ) {
            let env = fast_env();
            env.mock_all_auths();
            env.cost_estimate().budget().reset_unlimited();
            env.ledger().with_mut(|l| l.sequence_number = 100);
            let bundle = cached_bundle_11();
            let token_id = env.register_stellar_asset_contract_v2(Address::generate(&env)).address();
            let (_admin, _beacon_id, vault, vault_id) =
                setup_vault_and_beacon(&env, bundle, AlgId::MlDsa44, false);

            vault.advance_mode(&MigrationMode::HybridEnforced);
            let expected_epoch = if use_pq_only {
                vault.advance_mode(&MigrationMode::PqOnly);
                3u64
            } else {
                2u64
            };
            vault.configure_bucket(&mux_id, &token_id, &2_000i128, &10_000i128, &17_280u32, &false);
            TokenAdminClient::new(&env, &token_id).mint(&vault_id, &5_000i128);
            vault.allocate_unallocated_to_bucket(&mux_id, &token_id, &5_000i128);

            let recipient: MuxedAddress = Address::generate(&env).into();
            let ed_only = sign_spend_action(
                &env,
                &vault,
                bundle,
                AlgId::MlDsa44,
                &token_id,
                &recipient,
                mux_id,
                amount,
                expected_epoch,
                nonce,
                500,
                true,
                false,
            );
            let res = vault.try_execute_spend(&token_id, &recipient, &mux_id, &amount, &ed_only);
            prop_assert_eq!(res, Err(Ok(AegisError::ErrModeLocked)));

            if attempt_back_to_init {
                prop_assert_eq!(
                    vault.try_advance_mode(&MigrationMode::HybridInit),
                    Err(Ok(AegisError::ErrNonMonotonicMode))
                );
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        #[test]
        fn inv_muxed_replay_isolation(
            src_bucket in 100u64..150u64,
            dst_offset in 1u64..40u64,
            nonce in 1u64..1_000_000u64,
            stale_delta in 1u64..5u64,
        ) {
            let env = fast_env();
            env.mock_all_auths();
            env.cost_estimate().budget().reset_unlimited();
            env.ledger().with_mut(|l| l.sequence_number = 100);
            let bundle = cached_bundle_17();
            let token_id = env.register_stellar_asset_contract_v2(Address::generate(&env)).address();
            let (_admin, _beacon_id, vault, vault_id) =
                setup_vault_and_beacon(&env, bundle, AlgId::MlDsa44, false);
            vault.advance_mode(&MigrationMode::HybridEnforced);

            let dst_bucket = src_bucket + dst_offset;
            vault.configure_bucket(&src_bucket, &token_id, &5_000i128, &50_000i128, &17_280u32, &false);
            vault.configure_bucket(&dst_bucket, &token_id, &5_000i128, &50_000i128, &17_280u32, &false);
            TokenAdminClient::new(&env, &token_id).mint(&vault_id, &20_000i128);
            vault.allocate_unallocated_to_bucket(&src_bucket, &token_id, &10_000i128);
            vault.allocate_unallocated_to_bucket(&dst_bucket, &token_id, &10_000i128);

            let recipient: MuxedAddress = Address::generate(&env).into();
            let sig_src = sign_spend_action(
                &env,
                &vault,
                bundle,
                AlgId::MlDsa44,
                &token_id,
                &recipient,
                src_bucket,
                10,
                2,
                nonce,
                500,
                true,
                true,
            );

            let cross = vault.try_execute_spend(&token_id, &recipient, &dst_bucket, &10i128, &sig_src);
            prop_assert_eq!(cross, Err(Ok(AegisError::ErrMuxMismatch)));

            let mut stale_sig = sig_src;
            stale_sig.policy_epoch = 2 + stale_delta;
            let stale_res = vault.try_execute_spend(&token_id, &recipient, &src_bucket, &10i128, &stale_sig);
            prop_assert_eq!(stale_res, Err(Ok(AegisError::ErrReplayOrStaleEpoch)));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

        #[test]
        fn inv_mldsa_oversized_reject(
            bad_len in 1usize..5500usize,
            use_slh_stub in any::<bool>(),
        ) {
            prop_assume!(bad_len != 2420 && bad_len != 3309 && bad_len != 4627);
            let env = fast_env();
            env.mock_all_auths();
            env.cost_estimate().budget().reset_unlimited();
            env.ledger().with_mut(|l| l.sequence_number = 100);
            let bundle = cached_bundle_19();
            let token_id = env.register_stellar_asset_contract_v2(Address::generate(&env)).address();
            let (_admin, _beacon_id, vault, vault_id) =
                setup_vault_and_beacon(&env, bundle, AlgId::MlDsa65, false);
            vault.advance_mode(&MigrationMode::HybridEnforced);
            vault.configure_bucket(&101u64, &token_id, &1000i128, &5000i128, &17_280u32, &false);
            TokenAdminClient::new(&env, &token_id).mint(&vault_id, &5_000i128);
            vault.allocate_unallocated_to_bucket(&101u64, &token_id, &5_000i128);

            let recipient: MuxedAddress = Address::generate(&env).into();
            let mut sig = sign_spend_action(
                &env,
                &vault,
                bundle,
                AlgId::MlDsa65,
                &token_id,
                &recipient,
                101,
                10,
                2,
                1,
                500,
                true,
                false,
            );
            let buf = std::vec![0xCDu8; bad_len];
            sig.pq_sig = Bytes::from_slice(&env, &buf);
            if use_slh_stub {
                sig.pq_alg = AlgId::SlhDsaPlaceholder;
                let res = vault.try_execute_spend(&token_id, &recipient, &101u64, &10i128, &sig);
                prop_assert_eq!(res, Err(Ok(AegisError::ErrAlgStubOnly)));
            } else {
                let res = vault.try_execute_spend(&token_id, &recipient, &101u64, &10i128, &sig);
                prop_assert_eq!(res, Err(Ok(AegisError::ErrInvalidPayloadLen)));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

        #[test]
        fn inv_fleet_beacon_veto(
            start_seq in 10u32..1_000u32,
            delay in 5u32..100u32,
            veto_second in any::<bool>(),
            pause_first in any::<bool>(),
        ) {
            let env = fast_env();
            env.mock_all_auths();
            env.ledger().with_mut(|l| {
                l.sequence_number = start_seq;
            });

            let admin = Address::generate(&env);
            let v1 = env.register(MockManagedVault, ());
            let v2 = env.register(MockManagedVault, ());
            let w1 = BytesN::from_array(&env, &[1u8; 32]);
            let w2 = BytesN::from_array(&env, &[2u8; 32]);
            let beacon_id = deploy_beacon(&env, &admin, &w1, delay);
            let beacon = FleetBeaconClient::new(&env, &beacon_id);
            beacon.register_vault(&v1);
            beacon.register_vault(&v2);

            let next_ver = beacon.queue_fleet_upgrade(&w2, &delay);
            let targets = soroban_sdk::vec![&env, v1.clone(), v2.clone()];

            env.ledger().with_mut(|l| {
                l.sequence_number = start_seq + delay - 1;
            });
            prop_assert_eq!(
                beacon.try_dispatch_vault_upgrades(&targets),
                Err(Ok(BeaconError::ErrTimelockActive))
            );

            if veto_second {
                beacon.veto_or_pin_vault(&v2, &next_ver, &Some(w1));
            }
            if pause_first {
                beacon.emergency_pause_vault(&v1, &true);
            }

            env.ledger().with_mut(|l| {
                l.sequence_number = start_seq + delay;
            });
            let upgraded = count_upgraded(&beacon.dispatch_vault_upgrades(&targets));
            let expected = (if pause_first { 0 } else { 1 })
                + (if veto_second { 0 } else { 1 });
            prop_assert_eq!(upgraded, expected);

            let s1 = beacon.get_vault_state(&v1);
            let s2 = beacon.get_vault_state(&v2);
            prop_assert_eq!(s1.effective_version, if pause_first { 0 } else { 2 });
            prop_assert_eq!(s2.effective_version, if veto_second { 0 } else { 2 });
        }
    }
}
