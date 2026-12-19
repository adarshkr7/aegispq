//! Governance takeover tests using real Soroban authorization entries (no `mock_all_auths`
//! once the vault is under test), so `__check_auth` actually runs.

use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger as _, MockAuth, MockAuthInvoke},
    vec,
    xdr::{
        Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits,
        ScSymbol, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, String as SdkString, TryFromVal, Val, Vec as SdkVec,
};

use aegis_harness::crypto_helper::DemoSignerBundle;
use aegis_vault::error::AegisError;
use aegis_vault::state::{AlgId, MigrationMode, GOVERNANCE_MUX_ID};
use aegis_vault::{AegisVault, AegisVaultClient};
use fleet_beacon::{FleetBeacon, FleetBeaconClient};

const ALG: AlgId = AlgId::MlDsa65;
const VALID_UNTIL: u32 = 1_500;

struct Ctx<'a> {
    env: Env,
    admin: Address,
    quorum: DemoSignerBundle,
    vault_id: Address,
    vault: AegisVaultClient<'a>,
    beacon_id: Address,
    beacon: FleetBeaconClient<'a>,
}

fn setup<'a>() -> Ctx<'a> {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    env.ledger().with_mut(|l| l.sequence_number = 1_000);

    let quorum = DemoSignerBundle::from_seed_byte(31);
    let admin = Address::generate(&env);
    let beacon_id = env.register(FleetBeacon, ());
    let beacon = FleetBeaconClient::new(&env, &beacon_id);
    beacon.init_beacon(&admin, &BytesN::from_array(&env, &[1u8; 32]), &5u32);

    let vault_id = env.register(AegisVault, ());
    let vault = AegisVaultClient::new(&env, &vault_id);
    beacon.register_vault(&vault_id);
    vault.init_policy(
        &admin,
        &quorum.ed25519_pk(&env),
        &ALG,
        &quorum.mldsa_pk(&env, ALG),
        &beacon_id,
        &2_000_000_000u64,
        &5u32,
        &false,
    );
    vault.configure_bucket(&101u64, &1_000i128, &5_000i128, &false);
    env.set_auths(&[]);

    Ctx {
        env,
        admin,
        quorum,
        vault_id,
        vault,
        beacon_id,
        beacon,
    }
}

#[derive(Clone, Copy)]
struct Legs {
    ed25519: bool,
    pq: bool,
}

const HYBRID: Legs = Legs {
    ed25519: true,
    pq: true,
};

/// Builds a signed authorization entry for `vault.<fn_name>(args)` in the vault's own name.
fn quorum_entry(
    ctx: &Ctx<'_>,
    signer: &DemoSignerBundle,
    fn_name: &str,
    args: SdkVec<Val>,
    epoch: u64,
    nonce: i64,
    legs: Legs,
) -> SorobanAuthorizationEntry {
    let env = &ctx.env;
    let sc_args: std::vec::Vec<ScVal> = args
        .iter()
        .map(|v| ScVal::try_from_val(env, &v).expect("arg to ScVal"))
        .collect();
    let invocation = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: (&ctx.vault_id).into(),
            function_name: ScSymbol(fn_name.try_into().unwrap()),
            args: sc_args.try_into().unwrap(),
        }),
        sub_invocations: VecM::default(),
    };
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: Hash(env.ledger().network_id().to_array()),
        nonce,
        signature_expiration_ledger: VALID_UNTIL,
        invocation: invocation.clone(),
    });
    let bytes = preimage.to_xdr(Limits::none()).unwrap();
    let payload: BytesN<32> = env.crypto().sha256(&Bytes::from_slice(env, &bytes)).into();
    let digest = ctx.vault.compute_check_auth_digest(
        &GOVERNANCE_MUX_ID,
        &epoch,
        &(nonce as u64),
        &VALID_UNTIL,
        &payload,
    );
    let sig = signer.sign_hybrid(
        env,
        ALG,
        GOVERNANCE_MUX_ID,
        epoch,
        nonce as u64,
        VALID_UNTIL,
        payload,
        &digest,
        legs.ed25519,
        legs.pq,
    );
    let sig_val: Val = sig.into_val(env);
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: (&ctx.vault_id).into(),
            nonce,
            signature_expiration_ledger: VALID_UNTIL,
            signature: ScVal::try_from_val(env, &sig_val).unwrap(),
        }),
        root_invocation: invocation,
    }
}

fn mock_admin<'b>(ctx: &'b Ctx<'_>, invoke: &'b MockAuthInvoke<'b>) -> MockAuth<'b> {
    MockAuth {
        address: &ctx.admin,
        invoke,
    }
}

/// Puts the vault in `HybridEnforced` with governance sealed, leaving no ambient auth behind.
fn seal(ctx: &Ctx<'_>) {
    ctx.env.mock_all_auths();
    ctx.vault.advance_mode(&MigrationMode::HybridEnforced);
    ctx.env.set_auths(&[]);
    assert!(ctx.vault.is_governance_sealed());
    assert_eq!(ctx.vault.get_policy().admin, ctx.vault_id);
}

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
    let args: SdkVec<Val> = vec![
        env,
        ALG.into_val(env),
        evil_pk.into_val(env),
        epoch.into_val(env),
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
        .try_enroll_signer(&ALG, &evil_pk, &epoch)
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
    assert!(ctx.vault.try_enroll_signer(&ALG, &evil_pk, &epoch).is_err());

    // 3. Hybrid-shaped signature from the wrong keys.
    let wrong_keys = quorum_entry(&ctx, &attacker, "enroll_signer", args, epoch, 2, HYBRID);
    env.set_auths(&[wrong_keys]);
    assert!(ctx.vault.try_enroll_signer(&ALG, &evil_pk, &epoch).is_err());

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

/// Smallest module the host accepts: a WASM header plus the `contractenvmetav0` section.
#[allow(deprecated)] // `protocol_version` is the only way to match the host under test
fn minimal_wasm(env: &Env) -> Bytes {
    let name = b"contractenvmetav0";
    let mut out = std::vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x00];
    out.push((1 + name.len() + 12) as u8);
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&env.ledger().protocol_version().to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    Bytes::from_slice(env, &out)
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

    // The beacon admin is fully authorized here; only the vault's consent is missing.
    assert!(ctx.beacon.try_dispatch_vault_upgrades(&targets).is_err());
    env.as_contract(&ctx.beacon_id, || {
        assert_eq!(
            ctx.vault.try_apply_fleet_upgrade(&version, &wasm_hash),
            Err(Ok(AegisError::ErrUpgradeNotApproved))
        );
    });

    // Consent is bound to the exact hash.
    ctx.vault
        .approve_fleet_upgrade(&version, &BytesN::from_array(env, &[9u8; 32]));
    assert!(ctx.beacon.try_dispatch_vault_upgrades(&targets).is_err());

    ctx.vault.approve_fleet_upgrade(&version, &wasm_hash);
    assert_eq!(ctx.beacon.dispatch_vault_upgrades(&targets), 1);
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
