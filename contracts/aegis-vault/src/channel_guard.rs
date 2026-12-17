use soroban_sdk::{
    auth::{ContractContext, InvokerContractAuthEntry, SubContractInvocation},
    contractclient, contracttype, symbol_short, token, vec,
    xdr::ToXdr,
    Address, BytesN, Env, IntoVal, Symbol,
};

use crate::adapters::verify_hybrid_auth_core;
use crate::error::AegisError;
use crate::events::{emit_chan_open, emit_chan_reclaim, emit_chan_topup};
use crate::muxed::compute_domain_digest;
use crate::state::{
    BucketCap, ChannelFundingPolicy, DataKey, HybridSignature, PolicyConfig, SignerSet,
};

pub const BUCKET_INFERENCE_ID: u64 = 103;

#[contracttype]
struct DeploymentSaltPreimage(Address, BytesN<32>);

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BeaconVaultState {
    pub registered: bool,
    pub paused: bool,
    pub effective_version: u64,
    pub vetoed_version: u64,
    pub pinned_wasm_hash: Option<BytesN<32>>,
}

#[contractclient(name = "FleetBeaconViewClient")]
pub trait FleetBeaconView {
    fn get_vault_state(env: &Env, vault: Address) -> BeaconVaultState;
}

#[contractclient(name = "ChannelFactoryClient")]
pub trait ChannelFactory {
    fn open(
        env: &Env,
        salt: BytesN<32>,
        token: Address,
        from: Address,
        commitment_key: BytesN<32>,
        to: Address,
        amount: i128,
        refund_waiting_period: u32,
    ) -> Address;
}

#[contractclient(name = "OneWayChannelClient")]
pub trait OneWayChannel {
    fn top_up(env: &Env, amount: i128);
    fn close_start(env: &Env);
    fn refund(env: &Env);
    fn balance(env: &Env) -> i128;
    fn withdrawn(env: &Env) -> i128;
}

pub fn ensure_fleet_and_bucket_active(
    env: &Env,
    fleet_beacon: &Address,
    mux_id: u64,
) -> Result<(), AegisError> {
    let vs = FleetBeaconViewClient::new(env, fleet_beacon).get_vault_state(&env.current_contract_address());
    if vs.paused {
        return Err(AegisError::ErrFleetVetoed);
    }
    if let Some(bucket) = env
        .storage()
        .persistent()
        .get::<_, BucketCap>(&DataKey::Bucket(mux_id))
    {
        if bucket.quarantined {
            return Err(AegisError::ErrBucketQuarantined);
        }
    }
    Ok(())
}

pub fn configure_channel_policy_inner(
    env: &Env,
    token: Address,
    channel_factory: Address,
    budget_ceiling: i128,
    refund_waiting_period: u32,
) -> Result<(), AegisError> {
    if budget_ceiling <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }
    let existing: Option<ChannelFundingPolicy> =
        env.storage().persistent().get(&DataKey::ChannelPolicy);
    let updated = match existing {
        Some(mut prev) => {
            prev.token = token;
            prev.channel_factory = channel_factory;
            prev.budget_ceiling = budget_ceiling;
            prev.refund_waiting_period = refund_waiting_period;
            prev
        }
        None => ChannelFundingPolicy {
            token,
            channel_factory,
            budget_ceiling,
            funded_total: 0,
            reclaimed_total: 0,
            active_channel: None,
            session_commitment_key: None,
            recipient: None,
            refund_waiting_period,
        },
    };
    env.storage()
        .persistent()
        .set(&DataKey::ChannelPolicy, &updated);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn open_inference_channel_inner(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    salt: BytesN<32>,
    to: Address,
    commitment_key: BytesN<32>,
    initial_deposit: i128,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> Result<Address, AegisError> {
    if session_key_pk.is_some() {
        return Err(AegisError::ErrPqEscalationRequired);
    }
    if sig.mux_id != BUCKET_INFERENCE_ID {
        return Err(AegisError::ErrMuxMismatch);
    }
    if initial_deposit <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }

    ensure_fleet_and_bucket_active(env, &config.fleet_beacon, BUCKET_INFERENCE_ID)?;

    let mut policy: ChannelFundingPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::ChannelPolicy)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if policy.active_channel.is_some() {
        return Err(AegisError::ErrChannelActive);
    }

    let next_funded = policy
        .funded_total
        .checked_add(initial_deposit)
        .ok_or(AegisError::ErrBucketCapExceeded)?;
    if next_funded > policy.budget_ceiling {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    let digest = compute_domain_digest(
        env,
        BUCKET_INFERENCE_ID,
        config.epoch,
        sig.nonce,
        &sig.payload_hash,
    );
    let nonce_key = DataKey::UsedNonce(digest.clone());
    if env.storage().persistent().has(&nonce_key) {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }
    verify_hybrid_auth_core(env, config, signers, &digest, sig)?;
    env.storage().persistent().set(&nonce_key, &true);

    let vault_addr = env.current_contract_address();
    let deployment_salt: BytesN<32> = env
        .crypto()
        .sha256(&DeploymentSaltPreimage(vault_addr.clone(), salt.clone()).to_xdr(env))
        .into();
    let expected_channel = env
        .deployer()
        .with_address(policy.channel_factory.clone(), deployment_salt)
        .deployed_address();

    let token_transfer_sub = InvokerContractAuthEntry::Contract(SubContractInvocation {
        context: ContractContext {
            contract: policy.token.clone(),
            fn_name: Symbol::new(env, "transfer"),
            args: vec![
                env,
                vault_addr.clone().into_val(env),
                expected_channel.clone().into_val(env),
                initial_deposit.into_val(env),
            ],
        },
        sub_invocations: vec![env],
    });
    let ctor_sub = InvokerContractAuthEntry::Contract(SubContractInvocation {
        context: ContractContext {
            contract: expected_channel.clone(),
            fn_name: Symbol::new(env, "__constructor"),
            args: vec![
                env,
                policy.token.clone().into_val(env),
                vault_addr.clone().into_val(env),
                commitment_key.clone().into_val(env),
                to.clone().into_val(env),
                initial_deposit.into_val(env),
                policy.refund_waiting_period.into_val(env),
            ],
        },
        sub_invocations: vec![env, token_transfer_sub],
    });
    // Direct `channel_factory::open` auth from `vault_addr` is implicit for direct callees;
    // authorize the nested `channel::__constructor` -> `token::transfer` sub-chain.
    env.authorize_as_current_contract(vec![env, ctor_sub]);

    let deployed = ChannelFactoryClient::new(env, &policy.channel_factory).open(
        &salt,
        &policy.token,
        &vault_addr,
        &commitment_key,
        &to,
        &initial_deposit,
        &policy.refund_waiting_period,
    );

    policy.funded_total = next_funded;
    policy.active_channel = Some(deployed.clone());
    policy.session_commitment_key = Some(commitment_key.clone());
    policy.recipient = Some(to);
    env.storage()
        .persistent()
        .set(&DataKey::ChannelPolicy, &policy);
    env.storage()
        .persistent()
        .set(&DataKey::ApprovedChannel(deployed.clone()), &true);

    emit_chan_open(env, BUCKET_INFERENCE_ID, deployed.clone(), initial_deposit, commitment_key);
    Ok(deployed)
}

#[allow(clippy::too_many_arguments)]
pub fn top_up_inference_channel_inner(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    channel_addr: Address,
    additional_amount: i128,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> Result<(), AegisError> {
    // Disallow unilateral agent/session top-ups unconditionally: must escalate to Hybrid PQ quorum.
    if session_key_pk.is_some() {
        return Err(AegisError::ErrPqEscalationRequired);
    }
    if sig.mux_id != BUCKET_INFERENCE_ID {
        return Err(AegisError::ErrMuxMismatch);
    }
    if additional_amount <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }

    ensure_fleet_and_bucket_active(env, &config.fleet_beacon, BUCKET_INFERENCE_ID)?;

    let mut policy: ChannelFundingPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::ChannelPolicy)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if policy.active_channel.as_ref() != Some(&channel_addr) {
        return Err(AegisError::ErrChannelNotFound);
    }

    let next_funded = policy
        .funded_total
        .checked_add(additional_amount)
        .ok_or(AegisError::ErrBucketCapExceeded)?;
    if next_funded > policy.budget_ceiling {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    let digest = compute_domain_digest(
        env,
        BUCKET_INFERENCE_ID,
        config.epoch,
        sig.nonce,
        &sig.payload_hash,
    );
    let nonce_key = DataKey::UsedNonce(digest.clone());
    if env.storage().persistent().has(&nonce_key) {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }
    verify_hybrid_auth_core(env, config, signers, &digest, sig)?;
    env.storage().persistent().set(&nonce_key, &true);

    let vault_addr = env.current_contract_address();
    let transfer_sub = InvokerContractAuthEntry::Contract(SubContractInvocation {
        context: ContractContext {
            contract: policy.token.clone(),
            fn_name: Symbol::new(env, "transfer"),
            args: vec![
                env,
                vault_addr.into_val(env),
                channel_addr.clone().into_val(env),
                additional_amount.into_val(env),
            ],
        },
        sub_invocations: vec![env],
    });
    // Direct `channel::top_up` auth is implicit for direct callee; authorize its nested `token::transfer`.
    env.authorize_as_current_contract(vec![env, transfer_sub]);

    OneWayChannelClient::new(env, &channel_addr).top_up(&additional_amount);

    policy.funded_total = next_funded;
    env.storage()
        .persistent()
        .set(&DataKey::ChannelPolicy, &policy);
    emit_chan_topup(env, BUCKET_INFERENCE_ID, channel_addr, additional_amount);
    Ok(())
}

/// Initiates `close_start()` on `one-way-channel` so unspent USDC can be reclaimed
/// after `refund_waiting_period` ledgers even if the server fails to call `close`.
pub fn start_channel_reclaim_inner(env: &Env, channel_addr: Address) -> Result<(), AegisError> {
    if !env
        .storage()
        .persistent()
        .has(&DataKey::ApprovedChannel(channel_addr.clone()))
    {
        return Err(AegisError::ErrChannelNotFound);
    }

    OneWayChannelClient::new(env, &channel_addr).close_start();
    emit_chan_reclaim(
        env,
        BUCKET_INFERENCE_ID,
        channel_addr,
        symbol_short!("cls_str"),
        0,
    );
    Ok(())
}

/// Calls `refund()` on `one-way-channel` once `CloseEffectiveAtLedger` has elapsed,
/// pulling remaining USDC back into `AegisVault`.
pub fn finish_channel_refund_inner(env: &Env, channel_addr: Address) -> Result<i128, AegisError> {
    let mut policy: ChannelFundingPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::ChannelPolicy)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if !env
        .storage()
        .persistent()
        .has(&DataKey::ApprovedChannel(channel_addr.clone()))
    {
        return Err(AegisError::ErrChannelNotFound);
    }

    let tc = token::Client::new(env, &policy.token);
    let vault_addr = env.current_contract_address();
    let before = tc.balance(&vault_addr);

    let chan = OneWayChannelClient::new(env, &channel_addr);
    chan.refund();

    let after = tc.balance(&vault_addr);
    let delta = after.saturating_sub(before);
    policy.reclaimed_total = policy.reclaimed_total.saturating_add(delta);
    if chan.balance() == 0 && policy.active_channel.as_ref() == Some(&channel_addr) {
        policy.active_channel = None;
    }
    env.storage()
        .persistent()
        .set(&DataKey::ChannelPolicy, &policy);

    emit_chan_reclaim(
        env,
        BUCKET_INFERENCE_ID,
        channel_addr,
        symbol_short!("refund"),
        delta,
    );
    Ok(delta)
}

/// Reconciles Bucket #103 state after the recipient calls `channel::close(amount, sig)` and
/// `one-way-channel` executes its best-effort `try_transfer` refund to `AegisVault`.
pub fn reconcile_closed_channel_inner(env: &Env, channel_addr: Address) -> Result<i128, AegisError> {
    let mut policy: ChannelFundingPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::ChannelPolicy)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if !env
        .storage()
        .persistent()
        .has(&DataKey::ApprovedChannel(channel_addr.clone()))
    {
        return Err(AegisError::ErrChannelNotFound);
    }

    let chan = OneWayChannelClient::new(env, &channel_addr);
    let rem_balance = chan.balance();
    let withdrawn = chan.withdrawn();
    let theoretical_refund = policy
        .funded_total
        .saturating_sub(withdrawn)
        .saturating_sub(rem_balance)
        .saturating_sub(policy.reclaimed_total);

    if rem_balance == 0 && policy.active_channel.as_ref() == Some(&channel_addr) {
        policy.active_channel = None;
        policy.reclaimed_total = policy.reclaimed_total.saturating_add(theoretical_refund.max(0));
        env.storage()
            .persistent()
            .set(&DataKey::ChannelPolicy, &policy);
        emit_chan_reclaim(
            env,
            BUCKET_INFERENCE_ID,
            channel_addr,
            symbol_short!("closed"),
            theoretical_refund.max(0),
        );
    }
    Ok(rem_balance)
}
