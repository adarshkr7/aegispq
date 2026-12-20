//! Governance takeover tests using real Soroban authorization entries (no `mock_all_auths`
//! once the vault is under test), so `__check_auth` actually runs.

mod common;

use soroban_sdk::{
    testutils::{Ledger as _, MockAuthInvoke},
    vec, BytesN, IntoVal, String as SdkString, Val, Vec as SdkVec,
};

use aegis_harness::crypto_helper::DemoSignerBundle;
use aegis_vault::error::AegisError;
use aegis_vault::state::MigrationMode;
use common::*;
use fleet_beacon::DispatchResult;

#[test]
fn inv_bootstrap_admin_cannot_enforce_without_quorum_cosignature() {
    let ctx = setup();
    let args: SdkVec<Val> = vec![&ctx.env, MigrationMode::HybridEnforced.into_val(&ctx.env)];
    let invoke = MockAuthInvoke {
        contract: &ctx.vault_id,
        fn_name: "advance_mode",
        args,
        sub_invokes: &[],
    };
    assert!(ctx
        .vault
        .mock_auths(&[mock_admin(&ctx, &invoke)])
        .try_advance_mode(&MigrationMode::HybridEnforced)
        .is_err());
    // The failed call must leave the vault exactly where it was.
    assert_eq!(ctx.vault.get_policy().mode, MigrationMode::HybridInit);
    assert_eq!(ctx.vault.get_policy().admin, ctx.admin);
}

#[test]
fn inv_sealed_vault_ignores_old_admin_and_broken_ed25519() {
    let ctx = setup();
    seal(&ctx);
    let env = &ctx.env;
    let epoch = ctx.vault.get_policy().epoch;
    let attacker = DemoSignerBundle::from_seed_byte(66);
    let evil_pk = attacker.mldsa_pk(env, ALG);
    // The attacker owns the new key, so proof of possession does not stop them.
    let proof = attacker.sign_possession(
        env,
        ALG,
        &ctx.vault.compute_possession_digest(&ALG, &evil_pk),
    );
    let args: SdkVec<Val> = vec![
        env,
        ALG.into_val(env),
        evil_pk.into_val(env),
        epoch.into_val(env),
        proof.into_val(env),
    ];

    // 1. The old admin account still signs, but no longer has any authority.
    let invoke = MockAuthInvoke {
        contract: &ctx.vault_id,
        fn_name: "enroll_signer",
        args: args.clone(),
        sub_invokes: &[],
    };
    assert!(ctx
        .vault
        .mock_auths(&[mock_admin(&ctx, &invoke)])
        .try_enroll_signer(&ALG, &evil_pk, &epoch, &proof)
        .is_err());

    // 2. A quantum attacker forges the quorum's Ed25519 leg but has no ML-DSA signature.
    let classical_only = Legs {
        ed25519: true,
        pq: false,
    };
    let forged = quorum_entry(
        &ctx,
        &ctx.quorum,
        "enroll_signer",
        args.clone(),
        epoch,
        1,
        classical_only,
    );
    env.set_auths(&[forged]);
    assert!(ctx
        .vault
        .try_enroll_signer(&ALG, &evil_pk, &epoch, &proof)
        .is_err());

    // 3. Hybrid-shaped signature from the wrong keys.
    let wrong_keys = quorum_entry(&ctx, &attacker, "enroll_signer", args, epoch, 2, HYBRID);
    env.set_auths(&[wrong_keys]);
    assert!(ctx
        .vault
        .try_enroll_signer(&ALG, &evil_pk, &epoch, &proof)
        .is_err());

    assert_eq!(ctx.vault.get_policy().epoch, epoch, "no key was rotated");
}

#[test]
fn inv_sealed_quorum_governs_itself_even_while_paused() {
    let ctx = setup();
    seal(&ctx);
    let env = &ctx.env;
    let epoch = ctx.vault.get_policy().epoch;

    env.mock_all_auths();
    ctx.beacon.emergency_pause_vault(&ctx.vault_id, &true);
    env.set_auths(&[]);

    let args: SdkVec<Val> = vec![env, 101u64.into_val(env), 7u32.into_val(env)];
    let entry = quorum_entry(&ctx, &ctx.quorum, "freeze_bucket", args, epoch, 10, HYBRID);
    env.set_auths(std::slice::from_ref(&entry));
    ctx.vault.freeze_bucket(&101u64, &7u32);
    assert!(ctx.vault.get_bucket(&101u64).quarantined);

    // The same signed entry cannot be replayed.
    env.set_auths(&[entry]);
    assert!(ctx.vault.try_freeze_bucket(&101u64, &7u32).is_err());

    // A signature for one call does not authorize a different one.
    let args: SdkVec<Val> = vec![env, 101u64.into_val(env), 7u32.into_val(env)];
    let mismatched = quorum_entry(&ctx, &ctx.quorum, "freeze_bucket", args, epoch, 11, HYBRID);
    env.set_auths(&[mismatched]);
    assert!(ctx.vault.try_unfreeze_bucket(&101u64).is_err());

    let args: SdkVec<Val> = vec![env, 101u64.into_val(env)];
    let unfreeze = quorum_entry(
        &ctx,
        &ctx.quorum,
        "unfreeze_bucket",
        args,
        epoch,
        12,
        HYBRID,
    );
    env.set_auths(&[unfreeze]);
    ctx.vault.unfreeze_bucket(&101u64);
    assert!(!ctx.vault.get_bucket(&101u64).quarantined);
}

#[test]
fn inv_classical_fleet_admin_cannot_push_code_without_quorum_consent() {
    let ctx = setup();
    seal(&ctx);
    let env = &ctx.env;
    let wasm_hash = env.deployer().upload_contract_wasm(minimal_wasm(env));
    let targets = vec![env, ctx.vault_id.clone()];

    env.mock_all_auths();
    let version = ctx.beacon.queue_fleet_upgrade(&wasm_hash, &5u32);
    env.ledger().with_mut(|l| l.sequence_number += 10);

    let dispatch = || {
        ctx.beacon
            .dispatch_vault_upgrades(&targets)
            .get_unchecked(0)
            .result
    };

    // The beacon admin is fully authorized here; only the vault's consent is missing.
    assert_eq!(dispatch(), DispatchResult::Refused(34));
    env.as_contract(&ctx.beacon_id, || {
        assert_eq!(
            ctx.vault.try_apply_fleet_upgrade(&version, &wasm_hash),
            Err(Ok(AegisError::ErrUpgradeNotApproved))
        );
    });

    // Consent is bound to the exact hash.
    ctx.vault
        .approve_fleet_upgrade(&version, &BytesN::from_array(env, &[9u8; 32]));
    assert_eq!(dispatch(), DispatchResult::Refused(34));

    ctx.vault.approve_fleet_upgrade(&version, &wasm_hash);
    assert_eq!(dispatch(), DispatchResult::Upgraded);
}

#[test]
fn inv_sealed_vault_rejects_shared_executable_delegation() {
    let ctx = setup();
    seal(&ctx);
    ctx.env.mock_all_auths();
    assert_eq!(
        ctx.vault
            .try_bind_shared_executable(&SdkString::from_str(&ctx.env, "stable")),
        Err(Ok(AegisError::ErrModeLocked))
    );
}
