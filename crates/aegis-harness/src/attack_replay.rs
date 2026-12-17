use serde::{Deserialize, Serialize};
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger as _},
    token::StellarAssetClient as TokenAdminClient,
    vec, Address, Bytes, BytesN, Env, MuxedAddress,
};

fn fast_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

use aegis_vault::error::AegisError;
use aegis_vault::state::{AlgId, MigrationMode};
use aegis_vault::{AegisVault, AegisVaultClient};
use fleet_beacon::{BeaconError, FleetBeacon, FleetBeaconClient};

use crate::crypto_helper::DemoSignerBundle;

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

        let bundle = DemoSignerBundle::from_seed_byte(7);
        let admin = Address::generate(&env);
        let beacon = Address::generate(&env);
        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();
        let token_admin_client = TokenAdminClient::new(&env, &token_id);

        let vault_id = env.register(AegisVault, ());
        let vault = AegisVaultClient::new(&env, &vault_id);

        vault.init_policy(
            &admin,
            &bundle.ed25519_pk(&env),
            &alg,
            &bundle.mldsa_pk(&env, alg),
            &beacon,
            &2_000_000_000u64,
            &10u32,
        );
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(&101u64, &1_000_000i128, &5_000_000i128);
        token_admin_client.mint(&vault_id, &10_000_000i128);

        let recipient = Address::generate(&env);
        let mux_recipient: MuxedAddress = recipient.into();
        let payload_hash = BytesN::from_array(&env, &[0x11u8; 32]);
        let digest = vault.compute_spend_digest(&101u64, &2u64, &1u64, &payload_hash);
        let sig = bundle.sign_hybrid(&env, alg, 101, 2, 1, payload_hash, &digest, true, true);

        // Measure default Soroban budget for full execute_spend (domain hash + Ed25519 + ML-DSA + SAC transfer)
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
        let bundle = DemoSignerBundle::from_seed_byte(42);
        let admin = Address::generate(&env);
        let beacon = Address::generate(&env);
        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();
        TokenAdminClient::new(&env, &token_id);

        let vault_id = env.register(AegisVault, ());
        let vault = AegisVaultClient::new(&env, &vault_id);
        vault.init_policy(
            &admin,
            &bundle.ed25519_pk(&env),
            &AlgId::MlDsa65,
            &bundle.mldsa_pk(&env, AlgId::MlDsa65),
            &beacon,
            &2_000_000_000u64,
            &10u32,
        );
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(&101u64, &1_000_000i128, &5_000_000i128);

        let recipient: MuxedAddress = Address::generate(&env).into();
        let payload_hash = BytesN::from_array(&env, &[0x22u8; 32]);
        let digest = vault.compute_spend_digest(&101u64, &2u64, &1u64, &payload_hash);

        let ed_only_sig = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            101,
            2,
            1,
            payload_hash,
            &digest,
            true,
            false,
        );
        let res = vault.try_execute_spend(&token_id, &recipient, &101u64, &100i128, &ed_only_sig);
        let back_res = vault.try_advance_mode(&MigrationMode::HybridInit);
        let audit_code = vault.audit_rejected_attempt(&101u64, &ed_only_sig);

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

    // INV-2: Cross-Epoch & Cross-Bucket Replay Isolation + Quarantine
    {
        let env = fast_env();
        env.mock_all_auths();
        env.cost_estimate().budget().reset_unlimited();
        let bundle = DemoSignerBundle::from_seed_byte(9);
        let admin = Address::generate(&env);
        let beacon = Address::generate(&env);
        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();

        let vault_id = env.register(AegisVault, ());
        let vault = AegisVaultClient::new(&env, &vault_id);
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &10_000i128);

        vault.init_policy(
            &admin,
            &bundle.ed25519_pk(&env),
            &AlgId::MlDsa65,
            &bundle.mldsa_pk(&env, AlgId::MlDsa65),
            &beacon,
            &2_000_000_000u64,
            &10u32,
        );
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(&101u64, &5_000i128, &10_000i128);
        vault.configure_bucket(&102u64, &5_000i128, &10_000i128);

        let recipient: MuxedAddress = Address::generate(&env).into();
        let payload_hash = BytesN::from_array(&env, &[0x33u8; 32]);
        let digest = vault.compute_spend_digest(&101u64, &2u64, &1u64, &payload_hash);
        let valid_101 = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            101,
            2,
            1,
            payload_hash.clone(),
            &digest,
            true,
            true,
        );

        // Replay bucket #101 sig onto bucket #102
        let cross_bucket =
            vault.try_execute_spend(&token_id, &recipient, &102u64, &100i128, &valid_101);
        // Valid bucket #101 spend succeeds
        let ok_101 = vault.try_execute_spend(&token_id, &recipient, &101u64, &100i128, &valid_101);
        // Replay exact same sig on #101 fails
        let same_nonce =
            vault.try_execute_spend(&token_id, &recipient, &101u64, &100i128, &valid_101);
        // Freeze #102 and confirm #101 remains operational while #102 is blocked
        vault.freeze_bucket(&102u64, &99u32);
        let d102 = vault.compute_spend_digest(&102u64, &2u64, &2u64, &payload_hash);
        let sig_102 = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            102,
            2,
            2,
            payload_hash,
            &d102,
            true,
            true,
        );
        let frozen_102 = vault.try_execute_spend(&token_id, &recipient, &102u64, &50i128, &sig_102);

        invariants.push(InvariantCheckResult {
            id: "INV-2".to_string(),
            name: "Cross-Epoch & Cross-Bucket Replay Isolation".to_string(),
            passed: cross_bucket == Err(Ok(AegisError::ErrMuxMismatch))
                && ok_101.is_ok()
                && same_nonce == Err(Ok(AegisError::ErrReplayOrStaleEpoch))
                && frozen_102 == Err(Ok(AegisError::ErrBucketQuarantined)),
            cases_verified: 4,
            detail: "Cross-bucket rejected (ERR_MUX_MISMATCH 4), replay rejected (ERR_REPLAY_OR_STALE_EPOCH 8), quarantined #102 isolated (ERR_BUCKET_QUARANTINED 6)".to_string(),
        });
    }

    // INV-3: Oversized payload + SLH-DSA honest stub
    {
        let env = fast_env();
        env.mock_all_auths();
        let bundle = DemoSignerBundle::from_seed_byte(3);
        let admin = Address::generate(&env);
        let beacon = Address::generate(&env);
        let token_id = env
            .register_stellar_asset_contract_v2(Address::generate(&env))
            .address();

        let vault_id = env.register(AegisVault, ());
        let vault = AegisVaultClient::new(&env, &vault_id);
        vault.init_policy(
            &admin,
            &bundle.ed25519_pk(&env),
            &AlgId::MlDsa65,
            &bundle.mldsa_pk(&env, AlgId::MlDsa65),
            &beacon,
            &2_000_000_000u64,
            &10u32,
        );
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(&101u64, &1000i128, &5000i128);

        let recipient: MuxedAddress = Address::generate(&env).into();
        let payload_hash = BytesN::from_array(&env, &[0x44u8; 32]);
        let digest = vault.compute_spend_digest(&101u64, &2u64, &1u64, &payload_hash);

        let mut bad_sig = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            101,
            2,
            1,
            payload_hash,
            &digest,
            true,
            false,
        );
        bad_sig.pq_sig = Bytes::from_slice(&env, &[0xAAu8; 5000]); // oversized (>4627)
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
        let v1 = Address::generate(&env);
        let v2 = Address::generate(&env);
        let beacon_id = env.register(FleetBeacon, ());
        let beacon = FleetBeaconClient::new(&env, &beacon_id);

        let w1 = BytesN::from_array(&env, &[1u8; 32]);
        let w2 = BytesN::from_array(&env, &[2u8; 32]);
        beacon.init_beacon(&admin, &w1, &20u32);
        beacon.register_vault(&v1);
        beacon.register_vault(&v2);

        let next_ver = beacon.queue_fleet_upgrade(&w2, &20u32);
        let targets = vec![&env, v1.clone(), v2.clone()];

        // Premature activation at ledger 100 must fail
        let early = beacon.try_activate_fleet_upgrade(&targets);
        // Vault v2 vetoes version 2
        beacon.veto_or_pin_vault(&v2, &next_ver, &Some(w1.clone()));

        // Advance ledger past timelock (100 + 20 = 120)
        env.ledger().with_mut(|l| {
            l.sequence_number = 125;
        });
        let upgraded_cnt = beacon.activate_fleet_upgrade(&targets);
        let s1 = beacon.get_vault_state(&v1);
        let s2 = beacon.get_vault_state(&v2);

        invariants.push(InvariantCheckResult {
            id: "INV-4".to_string(),
            name: "Timelocked Fleet Upgrade & Per-Vault Veto".to_string(),
            passed: early == Err(Ok(BeaconError::ErrTimelockActive))
                && upgraded_cnt == 1
                && s1.effective_version == 2
                && s2.effective_version == 1,
            cases_verified: 1,
            detail: "Premature activation blocked (ERR_TIMELOCK_ACTIVE 5); v1 upgraded to v2 while vetoed v2 stayed pinned at v1".to_string(),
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
    use aegis_vault::state::HybridSignature;
    use proptest::prelude::*;
    use soroban_sdk::token::Client as TokenClient;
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

        let bundle = DemoSignerBundle::from_seed_byte(21);
        let admin = Address::generate(&env);
        let beacon = Address::generate(&env);
        let vault_id = env.register(AegisVault, ());
        let vault = AegisVaultClient::new(&env, &vault_id);

        vault.init_policy(
            &admin,
            &bundle.ed25519_pk(&env),
            &AlgId::MlDsa65,
            &bundle.mldsa_pk(&env, AlgId::MlDsa65),
            &beacon,
            &2_000_000_000u64,
            &10u32,
        );
        vault.advance_mode(&MigrationMode::HybridEnforced);

        let raw_payload = BytesN::from_array(&env, &[0x55u8; 32]);
        let expected_digest = vault.compute_spend_digest(&101u64, &2u64, &1u64, &raw_payload);
        let valid_sig = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            101,
            2,
            1,
            raw_payload.clone(),
            &expected_digest,
            true,
            true,
        );
        let ed_only = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            101,
            2,
            2,
            raw_payload.clone(),
            &expected_digest,
            true,
            false,
        );

        use soroban_sdk::IntoVal;
        // Ed25519-only fails __check_auth with ErrModeLocked
        assert_eq!(
            env.try_invoke_contract_check_auth::<AegisError>(
                &vault_id,
                &raw_payload,
                ed_only.into_val(&env),
                &soroban_sdk::vec![&env],
            ),
            Err(Ok(AegisError::ErrModeLocked))
        );

        // Full hybrid signature passes __check_auth
        assert_eq!(
            env.try_invoke_contract_check_auth::<AegisError>(
                &vault_id,
                &raw_payload,
                valid_sig.into_val(&env),
                &soroban_sdk::vec![&env],
            ),
            Ok(())
        );

        // Advance to PqOnly and verify ML-DSA-only passes while Ed25519-only stays rejected
        vault.advance_mode(&MigrationMode::PqOnly);
        let pq_digest = vault.compute_spend_digest(&101u64, &3u64, &9u64, &raw_payload);
        let pq_only_sig = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            101,
            3,
            9,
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
                &soroban_sdk::vec![&env],
            ),
            Ok(())
        );
    }

    #[test]
    fn test_token_balance_conservation_on_spend_and_quarantine() {
        let env = fast_env();
        env.mock_all_auths();
        env.cost_estimate().budget().reset_unlimited();

        let bundle = DemoSignerBundle::from_seed_byte(5);
        let admin = Address::generate(&env);
        let beacon = Address::generate(&env);
        let recipient_addr = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let token_id = sac.address();
        let token_client = TokenClient::new(&env, &token_id);

        let vault_id = env.register(AegisVault, ());
        let vault = AegisVaultClient::new(&env, &vault_id);
        TokenAdminClient::new(&env, &token_id).mint(&vault_id, &5_000i128);

        vault.init_policy(
            &admin,
            &bundle.ed25519_pk(&env),
            &AlgId::MlDsa65,
            &bundle.mldsa_pk(&env, AlgId::MlDsa65),
            &beacon,
            &2_000_000_000u64,
            &10u32,
        );
        vault.advance_mode(&MigrationMode::HybridEnforced);
        vault.configure_bucket(&101u64, &1_000i128, &2_000i128);
        vault.configure_bucket(&102u64, &1_000i128, &2_000i128);

        let payload_hash = BytesN::from_array(&env, &[0x77u8; 32]);
        let d1 = vault.compute_spend_digest(&101u64, &2u64, &1u64, &payload_hash);
        let s1 = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            101,
            2,
            1,
            payload_hash.clone(),
            &d1,
            true,
            true,
        );
        let mux_rec: MuxedAddress = recipient_addr.clone().into();
        vault.execute_spend(&token_id, &mux_rec, &101u64, &750i128, &s1);

        assert_eq!(token_client.balance(&vault_id), 4_250i128);
        assert_eq!(token_client.balance(&recipient_addr), 750i128);

        // Quarantining #102 blocks #102 but leaves #101 operational
        vault.freeze_bucket(&102u64, &1u32);
        let d2 = vault.compute_spend_digest(&101u64, &2u64, &2u64, &payload_hash);
        let s2 = bundle.sign_hybrid(
            &env,
            AlgId::MlDsa65,
            101,
            2,
            2,
            payload_hash,
            &d2,
            true,
            true,
        );
        vault.execute_spend(&token_id, &mux_rec, &101u64, &250i128, &s2);
        assert_eq!(token_client.balance(&recipient_addr), 1_000i128);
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
            let bundle = cached_bundle_11();
            let admin = Address::generate(&env);
            let beacon = Address::generate(&env);
            let token_id = env.register_stellar_asset_contract_v2(Address::generate(&env)).address();
            let vault_id = env.register(AegisVault, ());
            let vault = AegisVaultClient::new(&env, &vault_id);

            vault.init_policy(
                &admin,
                &bundle.ed25519_pk(&env),
                &AlgId::MlDsa44,
                &bundle.mldsa_pk(&env, AlgId::MlDsa44),
                &beacon,
                &2_000_000_000u64,
                &10u32,
            );
            vault.advance_mode(&MigrationMode::HybridEnforced);
            let expected_epoch = if use_pq_only {
                vault.advance_mode(&MigrationMode::PqOnly);
                3u64
            } else {
                2u64
            };
            vault.configure_bucket(&mux_id, &2_000i128, &10_000i128);

            let recipient: MuxedAddress = Address::generate(&env).into();
            let payload_hash = BytesN::from_array(&env, &[0x12u8; 32]);
            let digest = vault.compute_spend_digest(&mux_id, &expected_epoch, &nonce, &payload_hash);

            // Ed25519-only signature MUST always reject with ErrModeLocked
            let ed_only = bundle.sign_hybrid(&env, AlgId::MlDsa44, mux_id, expected_epoch, nonce, payload_hash, &digest, true, false);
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
            let bundle = cached_bundle_17();
            let admin = Address::generate(&env);
            let beacon = Address::generate(&env);
            let token_id = env.register_stellar_asset_contract_v2(Address::generate(&env)).address();
            let vault_id = env.register(AegisVault, ());
            let vault = AegisVaultClient::new(&env, &vault_id);

            vault.init_policy(
                &admin,
                &bundle.ed25519_pk(&env),
                &AlgId::MlDsa44,
                &bundle.mldsa_pk(&env, AlgId::MlDsa44),
                &beacon,
                &2_000_000_000u64,
                &10u32,
            );
            vault.advance_mode(&MigrationMode::HybridEnforced);

            let dst_bucket = src_bucket + dst_offset;
            vault.configure_bucket(&src_bucket, &5_000i128, &50_000i128);
            vault.configure_bucket(&dst_bucket, &5_000i128, &50_000i128);

            let recipient: MuxedAddress = Address::generate(&env).into();
            let payload_hash = BytesN::from_array(&env, &[0x24u8; 32]);
            let digest = vault.compute_spend_digest(&src_bucket, &2u64, &nonce, &payload_hash);
            let sig_src = bundle.sign_hybrid(&env, AlgId::MlDsa44, src_bucket, 2, nonce, payload_hash.clone(), &digest, true, true);

            // Replaying src_bucket signature on dst_bucket must fail with ErrMuxMismatch
            let cross = vault.try_execute_spend(&token_id, &recipient, &dst_bucket, &10i128, &sig_src);
            prop_assert_eq!(cross, Err(Ok(AegisError::ErrMuxMismatch)));

            // Stale/wrong epoch signature must fail with ErrReplayOrStaleEpoch
            let stale_sig = HybridSignature {
                mux_id: src_bucket,
                policy_epoch: 2 + stale_delta,
                nonce,
                payload_hash,
                ed25519_sig: sig_src.ed25519_sig,
                pq_alg: AlgId::MlDsa44,
                pq_sig: sig_src.pq_sig,
            };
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
            let bundle = cached_bundle_19();
            let admin = Address::generate(&env);
            let beacon = Address::generate(&env);
            let token_id = env.register_stellar_asset_contract_v2(Address::generate(&env)).address();
            let vault_id = env.register(AegisVault, ());
            let vault = AegisVaultClient::new(&env, &vault_id);

            vault.init_policy(
                &admin,
                &bundle.ed25519_pk(&env),
                &AlgId::MlDsa65,
                &bundle.mldsa_pk(&env, AlgId::MlDsa65),
                &beacon,
                &2_000_000_000u64,
                &10u32,
            );
            vault.advance_mode(&MigrationMode::HybridEnforced);
            vault.configure_bucket(&101u64, &1000i128, &5000i128);

            let recipient: MuxedAddress = Address::generate(&env).into();
            let payload_hash = BytesN::from_array(&env, &[0x48u8; 32]);
            let digest = vault.compute_spend_digest(&101u64, &2u64, &1u64, &payload_hash);

            let mut sig = bundle.sign_hybrid(&env, AlgId::MlDsa65, 101, 2, 1, payload_hash, &digest, true, false);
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
            let v1 = Address::generate(&env);
            let v2 = Address::generate(&env);
            let beacon_id = env.register(FleetBeacon, ());
            let beacon = FleetBeaconClient::new(&env, &beacon_id);

            let w1 = BytesN::from_array(&env, &[1u8; 32]);
            let w2 = BytesN::from_array(&env, &[2u8; 32]);
            beacon.init_beacon(&admin, &w1, &delay);
            beacon.register_vault(&v1);
            beacon.register_vault(&v2);

            let next_ver = beacon.queue_fleet_upgrade(&w2, &delay);
            let targets = soroban_sdk::vec![&env, v1.clone(), v2.clone()];

            // Premature activation before activation_ledger MUST fail
            env.ledger().with_mut(|l| {
                l.sequence_number = start_seq + delay - 1;
            });
            prop_assert_eq!(
                beacon.try_activate_fleet_upgrade(&targets),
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
            let upgraded = beacon.activate_fleet_upgrade(&targets);
            let expected = (if pause_first { 0u32 } else { 1u32 })
                + (if veto_second { 0u32 } else { 1u32 });
            prop_assert_eq!(upgraded, expected);

            let s1 = beacon.get_vault_state(&v1);
            let s2 = beacon.get_vault_state(&v2);
            prop_assert_eq!(s1.effective_version, if pause_first { 1 } else { 2 });
            prop_assert_eq!(s2.effective_version, if veto_second { 1 } else { 2 });
        }
    }
}
