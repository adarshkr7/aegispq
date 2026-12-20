use soroban_sdk::{
    auth::{ContractContext, InvokerContractAuthEntry, SubContractInvocation},
    contractclient, contracttype, symbol_short, token, vec,
    xdr::ToXdr,
    Address, BytesN, Env, IntoVal, Symbol, Vec,
};

use crate::adapters::verify_hybrid_auth_core;
use crate::error::AegisError;
use crate::events::{emit_chan_open, emit_chan_reclaim, emit_chan_topup};
use crate::muxed::{
    check_and_record_bucket_spend, check_bucket_cap_read_only, compute_channel_open_payload_hash,
    compute_channel_topup_payload_hash, compute_domain_digest_v2, credit_bucket_balance,
    debit_bucket_balance, get_bucket_balance, get_total_allocated_balance, mark_nonce_used,
    validate_sig_window, verify_vault_outflow_delta, DOMAIN_TAG_ACTION_AUTH,
};
use crate::state::{
    extend_persistent_ttl, set_persistent_extended, BucketCap, ChannelFundingPolicy, ChannelRecord,
    DataKey, HybridSignature, PauseOverride, PolicyConfig, SignerSet,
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

#[allow(clippy::too_many_arguments)]
#[contractclient(name = "ChannelFactoryClient")]
pub trait ChannelFactory {
    #[allow(clippy::too_many_arguments)]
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
    fn deposited(env: &Env) -> i128;
    fn withdrawn(env: &Env) -> i128;
    fn from(env: &Env) -> Address;
    fn to(env: &Env) -> Address;
    fn token(env: &Env) -> Address;
}

/// True while the quorum has chosen to keep operating through a fleet pause.
pub fn is_pause_overridden(env: &Env, config: &PolicyConfig) -> bool {
    env.storage()
        .instance()
        .get::<_, PauseOverride>(&DataKey::PauseOverride)
        .is_some_and(|o| o.epoch == config.epoch && env.ledger().sequence() <= o.until_ledger)
}

/// Pure read-only check verifying FleetBeacon registration/unpaused status and target bucket status.
/// Performs zero storage writes and zero TTL extensions.
///
/// The beacon admin is a classical account, so its pause alone must not be able to lock funds
/// forever: `quorum_signed` actions go through while a pause override is in force. Agent session
/// keys never do.
pub fn ensure_fleet_and_bucket_active_read_only(
    env: &Env,
    config: &PolicyConfig,
    mux_id: u64,
    quorum_signed: bool,
) -> Result<(), AegisError> {
    if !(quorum_signed && is_pause_overridden(env, config)) {
        let vs = FleetBeaconViewClient::new(env, &config.fleet_beacon)
            .try_get_vault_state(&env.current_contract_address())
            .map_err(|_| AegisError::ErrFleetVetoed)?
            .map_err(|_| AegisError::ErrFleetVetoed)?;
        if !vs.registered || vs.paused {
            return Err(AegisError::ErrFleetVetoed);
        }
    }

    let bucket_key = DataKey::Bucket(mux_id);
    let bucket: BucketCap = env
        .storage()
        .persistent()
        .get(&bucket_key)
        .ok_or(AegisError::ErrBucketNotConfigured)?;
    if bucket.quarantined {
        return Err(AegisError::ErrBucketQuarantined);
    }
    Ok(())
}

/// Verifies FleetBeacon registration/unpaused status and target bucket existence/unquarantined status,
/// then renews the bucket entry TTL for mutating operations.
pub fn ensure_fleet_and_bucket_active(
    env: &Env,
    config: &PolicyConfig,
    mux_id: u64,
    quorum_signed: bool,
) -> Result<(), AegisError> {
    ensure_fleet_and_bucket_active_read_only(env, config, mux_id, quorum_signed)?;
    extend_persistent_ttl(env, &DataKey::Bucket(mux_id));
    Ok(())
}

pub fn configure_channel_policy_inner(
    env: &Env,
    token: Address,
    channel_factory: Address,
    allowed_recipients: Vec<Address>,
    budget_ceiling: i128,
    refund_waiting_period: u32,
) -> Result<(), AegisError> {
    if budget_ceiling <= 0 || refund_waiting_period == 0 {
        return Err(AegisError::ErrInvalidAmount);
    }
    if allowed_recipients.is_empty() {
        return Err(AegisError::ErrRecipientDenied);
    }

    let existing: Option<ChannelFundingPolicy> =
        env.storage().persistent().get(&DataKey::ChannelPolicy);
    let updated = match existing {
        Some(mut prev) => {
            if prev.active_channel.is_some()
                && (prev.token != token
                    || prev.channel_factory != channel_factory
                    || prev.refund_waiting_period != refund_waiting_period)
            {
                return Err(AegisError::ErrChannelActive);
            }
            if budget_ceiling < prev.funded_total {
                return Err(AegisError::ErrInvalidAmount);
            }
            prev.token = token;
            prev.channel_factory = channel_factory;
            prev.allowed_recipients = allowed_recipients;
            prev.budget_ceiling = budget_ceiling;
            prev.refund_waiting_period = refund_waiting_period;
            prev
        }
        None => ChannelFundingPolicy {
            token,
            channel_factory,
            allowed_recipients,
            budget_ceiling,
            funded_total: 0,
            reclaimed_total: 0,
            active_channel: None,
            active_channel_funded: 0,
            active_channel_exposure: 0,
            session_commitment_key: None,
            recipient: None,
            refund_waiting_period,
        },
    };
    set_persistent_extended(env, &DataKey::ChannelPolicy, &updated);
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
    if config.is_demo_fault_only {
        return Err(AegisError::ErrInvalidOracleConfig);
    }
    if session_key_pk.is_some() {
        return Err(AegisError::ErrPqEscalationRequired);
    }
    if sig.mux_id != BUCKET_INFERENCE_ID {
        return Err(AegisError::ErrMuxMismatch);
    }
    if initial_deposit <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }
    if commitment_key == BytesN::from_array(env, &[0u8; 32]) {
        return Err(AegisError::ErrInvalidPayloadLen);
    }

    ensure_fleet_and_bucket_active(env, config, BUCKET_INFERENCE_ID, true)?;

    let mut policy: ChannelFundingPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::ChannelPolicy)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if policy.active_channel.is_some() {
        return Err(AegisError::ErrChannelActive);
    }

    let mut recipient_allowed = false;
    for r in policy.allowed_recipients.iter() {
        if r == to {
            recipient_allowed = true;
            break;
        }
    }
    if !recipient_allowed {
        return Err(AegisError::ErrRecipientDenied);
    }

    // Commitment key must be freshly provisioned for this channel and distinct from governance/session keys.
    if signers.ed25519_pk.as_ref() == Some(&commitment_key)
        || env
            .storage()
            .persistent()
            .has(&DataKey::SessionKey(commitment_key.clone()))
        || env
            .storage()
            .persistent()
            .has(&DataKey::UsedCommitmentKey(commitment_key.clone()))
    {
        return Err(AegisError::ErrKeyAlreadyUsed);
    }

    let next_funded = policy
        .funded_total
        .checked_add(initial_deposit)
        .ok_or(AegisError::ErrBucketCapExceeded)?;
    if next_funded > policy.budget_ceiling {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    check_bucket_cap_read_only(env, BUCKET_INFERENCE_ID, &policy.token, initial_deposit)?;
    if get_bucket_balance(env, BUCKET_INFERENCE_ID, &policy.token) < initial_deposit {
        return Err(AegisError::ErrInsufficientBucketBalance);
    }

    let rem_ttl = validate_sig_window(env, sig)?;
    let expected_payload_hash = compute_channel_open_payload_hash(
        env,
        &policy.token,
        &policy.channel_factory,
        &salt,
        &to,
        &commitment_key,
        initial_deposit,
        policy.refund_waiting_period,
        BUCKET_INFERENCE_ID,
        &session_key_pk,
    );
    if sig.payload_hash != expected_payload_hash {
        return Err(AegisError::ErrInvalidActionPayload);
    }

    let digest = compute_domain_digest_v2(
        env,
        DOMAIN_TAG_ACTION_AUTH,
        BUCKET_INFERENCE_ID,
        config.epoch,
        sig.nonce,
        sig.valid_until_ledger,
        &expected_payload_hash,
    );
    let nonce_key = DataKey::UsedNonce(digest.clone());
    if env.storage().persistent().has(&nonce_key) {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }
    verify_hybrid_auth_core(env, config, signers, &digest, sig)?;

    mark_nonce_used(env, &digest, rem_ttl);
    check_and_record_bucket_spend(env, BUCKET_INFERENCE_ID, &policy.token, initial_deposit)?;
    debit_bucket_balance(env, BUCKET_INFERENCE_ID, &policy.token, initial_deposit)?;

    let vault_addr = env.current_contract_address();
    let before_bal = token::Client::new(env, &policy.token).balance(&vault_addr);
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
    if deployed != expected_channel {
        return Err(AegisError::ErrInvalidChannelState);
    }

    verify_vault_outflow_delta(env, &policy.token, before_bal, initial_deposit)?;
    let chan = OneWayChannelClient::new(env, &deployed);
    if chan.from() != vault_addr
        || chan.to() != to
        || chan.token() != policy.token
        || chan.balance() != initial_deposit
    {
        return Err(AegisError::ErrInvalidChannelState);
    }

    let record = ChannelRecord {
        token: policy.token.clone(),
        recipient: to.clone(),
        commitment_key: commitment_key.clone(),
        funded: initial_deposit,
        reclaimed: 0,
        closed: false,
    };

    policy.funded_total = next_funded;
    policy.active_channel = Some(deployed.clone());
    policy.active_channel_funded = initial_deposit;
    policy.active_channel_exposure = initial_deposit;
    policy.session_commitment_key = Some(commitment_key.clone());
    policy.recipient = Some(to);

    set_persistent_extended(env, &DataKey::ChannelPolicy, &policy);
    set_persistent_extended(env, &DataKey::ApprovedChannel(deployed.clone()), &record);
    set_persistent_extended(
        env,
        &DataKey::UsedCommitmentKey(commitment_key.clone()),
        &deployed,
    );

    emit_chan_open(
        env,
        BUCKET_INFERENCE_ID,
        deployed.clone(),
        initial_deposit,
        commitment_key,
    );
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
    if config.is_demo_fault_only {
        return Err(AegisError::ErrInvalidOracleConfig);
    }
    if session_key_pk.is_some() {
        return Err(AegisError::ErrPqEscalationRequired);
    }
    if sig.mux_id != BUCKET_INFERENCE_ID {
        return Err(AegisError::ErrMuxMismatch);
    }
    if additional_amount <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }

    ensure_fleet_and_bucket_active(env, config, BUCKET_INFERENCE_ID, true)?;

    let mut policy: ChannelFundingPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::ChannelPolicy)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if policy.active_channel.as_ref() != Some(&channel_addr) {
        return Err(AegisError::ErrChannelNotFound);
    }

    let chan_key = DataKey::ApprovedChannel(channel_addr.clone());
    let mut record: ChannelRecord = env
        .storage()
        .persistent()
        .get(&chan_key)
        .ok_or(AegisError::ErrChannelNotFound)?;
    if record.closed {
        return Err(AegisError::ErrChannelNotFound);
    }

    let next_funded = policy
        .funded_total
        .checked_add(additional_amount)
        .ok_or(AegisError::ErrBucketCapExceeded)?;
    if next_funded > policy.budget_ceiling {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    check_bucket_cap_read_only(env, BUCKET_INFERENCE_ID, &policy.token, additional_amount)?;
    if get_bucket_balance(env, BUCKET_INFERENCE_ID, &policy.token) < additional_amount {
        return Err(AegisError::ErrInsufficientBucketBalance);
    }

    let rem_ttl = validate_sig_window(env, sig)?;
    let expected_payload_hash = compute_channel_topup_payload_hash(
        env,
        &channel_addr,
        &policy.token,
        additional_amount,
        BUCKET_INFERENCE_ID,
        &session_key_pk,
    );
    if sig.payload_hash != expected_payload_hash {
        return Err(AegisError::ErrInvalidActionPayload);
    }

    let digest = compute_domain_digest_v2(
        env,
        DOMAIN_TAG_ACTION_AUTH,
        BUCKET_INFERENCE_ID,
        config.epoch,
        sig.nonce,
        sig.valid_until_ledger,
        &expected_payload_hash,
    );
    let nonce_key = DataKey::UsedNonce(digest.clone());
    if env.storage().persistent().has(&nonce_key) {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }
    verify_hybrid_auth_core(env, config, signers, &digest, sig)?;

    mark_nonce_used(env, &digest, rem_ttl);
    check_and_record_bucket_spend(env, BUCKET_INFERENCE_ID, &policy.token, additional_amount)?;
    debit_bucket_balance(env, BUCKET_INFERENCE_ID, &policy.token, additional_amount)?;

    let vault_addr = env.current_contract_address();
    let before_bal = token::Client::new(env, &policy.token).balance(&vault_addr);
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
    env.authorize_as_current_contract(vec![env, transfer_sub]);

    OneWayChannelClient::new(env, &channel_addr).top_up(&additional_amount);
    verify_vault_outflow_delta(env, &policy.token, before_bal, additional_amount)?;

    policy.funded_total = next_funded;
    policy.active_channel_funded = policy
        .active_channel_funded
        .checked_add(additional_amount)
        .ok_or(AegisError::ErrBucketCapExceeded)?;
    policy.active_channel_exposure = policy
        .active_channel_exposure
        .checked_add(additional_amount)
        .ok_or(AegisError::ErrBucketCapExceeded)?;
    record.funded = record
        .funded
        .checked_add(additional_amount)
        .ok_or(AegisError::ErrBucketCapExceeded)?;

    set_persistent_extended(env, &DataKey::ChannelPolicy, &policy);
    set_persistent_extended(env, &chan_key, &record);
    emit_chan_topup(env, BUCKET_INFERENCE_ID, channel_addr, additional_amount);
    Ok(())
}

/// Initiates `close_start()` on `one-way-channel` so unspent USDC can be reclaimed
/// after `refund_waiting_period` ledgers. Remains operational even while paused.
pub fn start_channel_reclaim_inner(env: &Env, channel_addr: Address) -> Result<(), AegisError> {
    let chan_key = DataKey::ApprovedChannel(channel_addr.clone());
    if !env.storage().persistent().has(&chan_key) {
        return Err(AegisError::ErrChannelNotFound);
    }

    OneWayChannelClient::new(env, &channel_addr).close_start();
    extend_persistent_ttl(env, &chan_key);
    extend_persistent_ttl(env, &DataKey::ChannelPolicy);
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
/// pulling remaining USDC back into `AegisVault` and crediting Bucket #103's balance.
/// Remains operational even while paused.
pub fn finish_channel_refund_inner(env: &Env, channel_addr: Address) -> Result<i128, AegisError> {
    let mut policy: ChannelFundingPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::ChannelPolicy)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    let chan_key = DataKey::ApprovedChannel(channel_addr.clone());
    let mut record: ChannelRecord = env
        .storage()
        .persistent()
        .get(&chan_key)
        .ok_or(AegisError::ErrChannelNotFound)?;

    let vault_addr = env.current_contract_address();
    let chan = OneWayChannelClient::new(env, &channel_addr);
    if chan.from() != vault_addr || chan.token() != record.token {
        return Err(AegisError::ErrInvalidChannelState);
    }

    let tc = token::Client::new(env, &record.token);
    let before = tc.balance(&vault_addr);
    chan.refund();
    let after = tc.balance(&vault_addr);

    let delta = after
        .checked_sub(before)
        .ok_or(AegisError::ErrInvalidChannelState)?;
    if delta < 0
        || record
            .reclaimed
            .checked_add(delta)
            .is_none_or(|tot| tot > record.funded)
    {
        return Err(AegisError::ErrInvalidChannelState);
    }

    if delta > 0 {
        credit_bucket_balance(env, BUCKET_INFERENCE_ID, &record.token, delta)?;
        record.reclaimed = record.reclaimed.saturating_add(delta);
        policy.reclaimed_total = policy.reclaimed_total.saturating_add(delta);
    }

    let rem_balance = chan.balance();
    if rem_balance == 0 {
        record.closed = true;
        if policy.active_channel.as_ref() == Some(&channel_addr) {
            policy.active_channel = None;
            policy.active_channel_funded = 0;
            policy.active_channel_exposure = 0;
        }
    } else if policy.active_channel.as_ref() == Some(&channel_addr) {
        policy.active_channel_exposure = rem_balance;
    }

    set_persistent_extended(env, &DataKey::ChannelPolicy, &policy);
    set_persistent_extended(env, &chan_key, &record);
    emit_chan_reclaim(
        env,
        BUCKET_INFERENCE_ID,
        channel_addr,
        symbol_short!("refund"),
        delta,
    );
    Ok(delta)
}

/// Reconciles Bucket #103 state after the recipient calls `channel::close(amount, sig)`.
/// Uses per-channel `ChannelRecord` accounting and verifies vault token surplus before crediting.
/// Remains operational even while paused.
pub fn reconcile_closed_channel_inner(
    env: &Env,
    channel_addr: Address,
) -> Result<i128, AegisError> {
    let mut policy: ChannelFundingPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::ChannelPolicy)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    let chan_key = DataKey::ApprovedChannel(channel_addr.clone());
    let mut record: ChannelRecord = env
        .storage()
        .persistent()
        .get(&chan_key)
        .ok_or(AegisError::ErrChannelNotFound)?;

    let vault_addr = env.current_contract_address();
    let chan = OneWayChannelClient::new(env, &channel_addr);
    if chan.from() != vault_addr || chan.token() != record.token || chan.to() != record.recipient {
        return Err(AegisError::ErrInvalidChannelState);
    }

    let rem_balance = chan.balance();
    let withdrawn = chan.withdrawn();
    // Real `stellar-experimental/one-way-channel` defines `deposited() == balance() + withdrawn()`,
    // so refunded amounts drop off `deposited()` after `close()` or `refund()`.
    let reported_deposited = chan.deposited();
    let accounted_sum = rem_balance
        .checked_add(withdrawn)
        .ok_or(AegisError::ErrInvalidChannelState)?;
    if withdrawn < 0
        || rem_balance < 0
        || withdrawn > record.funded
        || reported_deposited != accounted_sum
    {
        return Err(AegisError::ErrInvalidChannelState);
    }

    if rem_balance == 0 && !record.closed {
        let expected_refund = record
            .funded
            .checked_sub(withdrawn)
            .and_then(|v| v.checked_sub(record.reclaimed))
            .ok_or(AegisError::ErrInvalidChannelState)?;
        if expected_refund < 0 {
            return Err(AegisError::ErrInvalidChannelState);
        }

        if expected_refund > 0 {
            let actual_bal = token::Client::new(env, &record.token).balance(&vault_addr);
            let total_alloc = get_total_allocated_balance(env, &record.token);
            let unallocated = actual_bal
                .checked_sub(total_alloc)
                .ok_or(AegisError::ErrInvalidChannelState)?;
            if unallocated < expected_refund {
                return Err(AegisError::ErrInvalidChannelState);
            }
            credit_bucket_balance(env, BUCKET_INFERENCE_ID, &record.token, expected_refund)?;
            record.reclaimed = record.reclaimed.saturating_add(expected_refund);
            policy.reclaimed_total = policy.reclaimed_total.saturating_add(expected_refund);
        }

        record.closed = true;
        if policy.active_channel.as_ref() == Some(&channel_addr) {
            policy.active_channel = None;
            policy.active_channel_funded = 0;
            policy.active_channel_exposure = 0;
        }
        set_persistent_extended(env, &DataKey::ChannelPolicy, &policy);
        set_persistent_extended(env, &chan_key, &record);
        emit_chan_reclaim(
            env,
            BUCKET_INFERENCE_ID,
            channel_addr,
            symbol_short!("closed"),
            expected_refund,
        );
    } else if policy.active_channel.as_ref() == Some(&channel_addr) {
        policy.active_channel_exposure = rem_balance;
        set_persistent_extended(env, &DataKey::ChannelPolicy, &policy);
        extend_persistent_ttl(env, &chan_key);
    }

    Ok(rem_balance)
}
