//! Shared fixtures for tests that use real authorization entries.
#![allow(dead_code)] // each test binary uses a different subset

use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, IssuerFlags, Ledger as _, MockAuth, MockAuthInvoke},
    xdr::{
        Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits,
        ScSymbol, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, TryFromVal, Val, Vec as SdkVec,
};

use aegis_harness::crypto_helper::DemoSignerBundle;
use aegis_harness::deploy::{deploy_beacon, deploy_vault};
use aegis_vault::state::{AlgId, MigrationMode, GOVERNANCE_MUX_ID};
use aegis_vault::AegisVaultClient;
use fleet_beacon::FleetBeaconClient;

pub const ALG: AlgId = AlgId::MlDsa65;
pub const VALID_UNTIL: u32 = 1_500;

pub struct Ctx<'a> {
    pub env: Env,
    pub admin: Address,
    pub quorum: DemoSignerBundle,
    pub vault_id: Address,
    pub vault: AegisVaultClient<'a>,
    pub beacon_id: Address,
    pub beacon: FleetBeaconClient<'a>,
    /// The token of bucket 101. Its issuer can claw balances back.
    pub token: Address,
}

pub fn setup<'a>() -> Ctx<'a> {
    setup_at(None)
}

/// `at` pins the vault address.
pub fn setup_at<'a>(at: Option<&str>) -> Ctx<'a> {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    env.ledger().with_mut(|l| l.sequence_number = 1_000);

    let quorum = DemoSignerBundle::from_seed_byte(31);
    let admin = Address::generate(&env);
    let beacon_id = deploy_beacon(&env, &admin, &BytesN::from_array(&env, &[1u8; 32]), 5);
    let beacon = FleetBeaconClient::new(&env, &beacon_id);
    let vault_id = deploy_vault(
        &env,
        at.map(|id| Address::from_str(&env, id)).as_ref(),
        &admin,
        &quorum.ed25519_pk(&env),
        ALG,
        &quorum.mldsa_pk(&env, ALG),
        &beacon_id,
        2_000_000_000,
        5,
        false,
    );
    let vault = AegisVaultClient::new(&env, &vault_id);
    beacon.register_vault(&vault_id);
    let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
    sac.issuer().set_flag(IssuerFlags::RevocableFlag);
    sac.issuer().set_flag(IssuerFlags::ClawbackEnabledFlag);
    let token = sac.address();
    vault.configure_bucket(&101u64, &token, &1_000i128, &5_000i128, &17_280u32, &false);
    env.set_auths(&[]);

    Ctx {
        env,
        admin,
        quorum,
        vault_id,
        vault,
        beacon_id,
        beacon,
        token,
    }
}

#[derive(Clone, Copy)]
pub struct Legs {
    pub ed25519: bool,
    pub pq: bool,
}

pub const HYBRID: Legs = Legs {
    ed25519: true,
    pq: true,
};

/// Builds a signed authorization entry for `vault.<fn_name>(args)` in the vault's own name.
pub fn quorum_entry(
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

pub fn mock_admin<'b>(ctx: &'b Ctx<'_>, invoke: &'b MockAuthInvoke<'b>) -> MockAuth<'b> {
    MockAuth {
        address: &ctx.admin,
        invoke,
    }
}

/// Puts the vault in `HybridEnforced` with governance sealed, leaving no ambient auth behind.
pub fn seal(ctx: &Ctx<'_>) {
    ctx.env.mock_all_auths();
    ctx.vault.advance_mode(&MigrationMode::HybridEnforced);
    ctx.env.set_auths(&[]);
    assert!(ctx.vault.is_governance_sealed());
    assert_eq!(ctx.vault.get_policy().admin, ctx.vault_id);
}

/// Smallest module the host accepts: a WASM header plus the `contractenvmetav0` section.
#[allow(deprecated)] // `protocol_version` is the only way to match the host under test
pub fn minimal_wasm(env: &Env) -> Bytes {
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
