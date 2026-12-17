use soroban_sdk::{
    contractclient, symbol_short, token, xdr::ToXdr, Address, Bytes, BytesN, Env,
};

use crate::channel_guard::ensure_fleet_and_bucket_active;
use crate::error::AegisError;
use crate::events::{emit_auth_deny, emit_bridge_in, emit_bridge_out, emit_lz_sync};
use crate::muxed::compute_domain_digest;
use crate::oracle_guard::enforce_oracle_guard_if_enabled;
use crate::session::authorize_with_threshold;
use crate::state::{
    BridgeRail, CrossChainPolicy, DataKey, HybridSignature, OracleGuardPolicy, PolicyConfig,
    RollingWindowState, SignerSet,
};

pub const BUCKET_CROSS_CHAIN_ID: u64 = 102;

#[contractclient(name = "TokenMessengerMinterClient")]
pub trait TokenMessengerMinter {
    #[allow(clippy::too_many_arguments)]
    fn deposit_for_burn_with_hook(
        env: &Env,
        caller: Address,
        amount: i128,
        destination_domain: u32,
        mint_recipient: BytesN<32>,
        burn_token: Address,
        destination_caller: BytesN<32>,
        max_fee: i128,
        min_finality_threshold: u32,
        hook_data: Bytes,
    );
}

#[contractclient(name = "CctpForwarderClient")]
pub trait CctpForwarder {
    fn mint_and_forward(env: &Env, message: Bytes, attestation: Bytes);
}

#[contractclient(name = "LayerZeroEndpointClient")]
pub trait LayerZeroEndpoint {
    fn send_policy_sync(env: &Env, sender: Address, dst_eid: u32, payload: Bytes, options: Bytes);
}

pub fn check_and_record_rolling_window(
    env: &Env,
    mux_id: u64,
    policy: &CrossChainPolicy,
    amount: i128,
) -> Result<(), AegisError> {
    if amount <= 0 || amount > policy.max_per_tx {
        return Err(if amount <= 0 {
            AegisError::ErrInvalidAmount
        } else {
            AegisError::ErrBucketCapExceeded
        });
    }

    let now_ledger = env.ledger().sequence();
    let key = DataKey::RollingWindow(mux_id);
    let mut state: RollingWindowState = env
        .storage()
        .persistent()
        .get(&key)
        .unwrap_or(RollingWindowState {
            window_start_ledger: now_ledger,
            spent_in_window: 0,
        });

    if now_ledger >= state.window_start_ledger.saturating_add(policy.rolling_window_ledgers) {
        state.window_start_ledger = now_ledger;
        state.spent_in_window = 0;
    }

    let next_spent = state
        .spent_in_window
        .checked_add(amount)
        .ok_or(AegisError::ErrBucketCapExceeded)?;
    if next_spent > policy.rolling_window_cap {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    state.spent_in_window = next_spent;
    env.storage().persistent().set(&key, &state);
    Ok(())
}

pub fn validate_policy_and_auth_only(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    rail: BridgeRail,
    mux_id: u64,
    destination_domain: u32,
    recipient_hash: &BytesN<32>,
    amount: i128,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> Result<(CrossChainPolicy, BytesN<32>, bool), AegisError> {
    if rail == BridgeRail::AxelarStub {
        return Err(AegisError::ErrRailStubOnly);
    }

    if sig.mux_id != mux_id {
        return Err(AegisError::ErrMuxMismatch);
    }

    ensure_fleet_and_bucket_active(env, &config.fleet_beacon, mux_id)?;

    let cc_policy: CrossChainPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::CrossChainPolicy(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if rail == BridgeRail::LayerZeroV2 && cc_policy.lz_endpoint.is_none() {
        return Err(AegisError::ErrRailStubOnly);
    }

    let mut domain_ok = false;
    for d in cc_policy.allowed_domains.iter() {
        if d == destination_domain {
            domain_ok = true;
            break;
        }
    }
    if !domain_ok {
        return Err(AegisError::ErrDomainDenied);
    }

    let mut recip_ok = false;
    for r in cc_policy.allowed_recipients.iter() {
        if &r == recipient_hash {
            recip_ok = true;
            break;
        }
    }
    if !recip_ok {
        return Err(AegisError::ErrRecipientDenied);
    }

    let oracle_policy: Option<OracleGuardPolicy> =
        env.storage().persistent().get(&DataKey::OraclePolicy);
    enforce_oracle_guard_if_enabled(env, oracle_policy)?;

    let digest = compute_domain_digest(env, mux_id, config.epoch, sig.nonce, &sig.payload_hash);
    let nonce_key = DataKey::UsedNonce(digest.clone());
    if env.storage().persistent().has(&nonce_key) {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }

    let used_pq = authorize_with_threshold(
        env,
        config,
        signers,
        mux_id,
        amount,
        cc_policy.pq_escalation_threshold,
        &digest,
        sig,
        session_key_pk,
    )?;

    check_and_record_rolling_window(env, mux_id, &cc_policy, amount)?;
    Ok((cc_policy, digest, used_pq))
}

#[allow(clippy::too_many_arguments)]
pub fn execute_cross_chain_bridge_inner(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    rail: BridgeRail,
    mux_id: u64,
    destination_domain: u32,
    recipient_hash: BytesN<32>,
    burn_token: Address,
    amount: i128,
    max_fee: i128,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> Result<(), AegisError> {
    if rail != BridgeRail::Cctp {
        return Err(AegisError::ErrRailStubOnly);
    }
    if max_fee < 0 || max_fee >= amount {
        return Err(AegisError::ErrInvalidAmount);
    }

    let (cc_policy, digest, used_pq) = validate_policy_and_auth_only(
        env,
        config,
        signers,
        rail,
        mux_id,
        destination_domain,
        &recipient_hash,
        amount,
        sig,
        session_key_pk,
    )?;

    env.storage().persistent().set(&DataKey::UsedNonce(digest), &true);

    let vault_addr = env.current_contract_address();
    let expiration_ledger = env.ledger().sequence().saturating_add(120);
    token::Client::new(env, &burn_token).approve(
        &vault_addr,
        &cc_policy.cctp_messenger,
        &amount,
        &expiration_ledger,
    );

    let mut hook_data = Bytes::from_slice(env, b"AEGISPQ:");
    hook_data.append(&vault_addr.clone().to_xdr(env));
    hook_data.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    hook_data.append(&Bytes::from_array(env, &config.epoch.to_be_bytes()));
    hook_data.append(&Bytes::from_array(env, &sig.nonce.to_be_bytes()));

    let dest_caller = BytesN::from_array(env, &[0u8; 32]);
    let min_finality_threshold: u32 = 1000;

    TokenMessengerMinterClient::new(env, &cc_policy.cctp_messenger).deposit_for_burn_with_hook(
        &vault_addr,
        &amount,
        &destination_domain,
        &recipient_hash,
        &burn_token,
        &dest_caller,
        &max_fee,
        &min_finality_threshold,
        &hook_data,
    );

    emit_bridge_out(env, rail as u32, destination_domain, amount, used_pq, sig.nonce);
    Ok(())
}

/// Calls Circle CctpForwarder::mint_and_forward(message, attestation) to settle inbound
/// Domain 27 USDC into AegisVault and tracks reclaimed/settled balance event.
pub fn receive_cctp_inbound_inner(
    env: &Env,
    mux_id: u64,
    token: Address,
    message: Bytes,
    attestation: Bytes,
) -> Result<i128, AegisError> {
    let cc_policy: CrossChainPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::CrossChainPolicy(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;
    let forwarder = cc_policy
        .cctp_forwarder
        .ok_or(AegisError::ErrRailStubOnly)?;

    let vault_addr = env.current_contract_address();
    let tc = token::Client::new(env, &token);
    let before = tc.balance(&vault_addr);
    CctpForwarderClient::new(env, &forwarder).mint_and_forward(&message, &attestation);
    let after = tc.balance(&vault_addr);
    let delta = after.saturating_sub(before);

    emit_bridge_in(env, mux_id, delta);
    Ok(delta)
}

/// Dispatches cross-chain policy sync over LayerZero V2 when a verified endpoint is configured;
/// otherwise returns `ErrRailStubOnly (22)` honestly.
#[allow(clippy::too_many_arguments)]
pub fn sync_cross_chain_policy_inner(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    mux_id: u64,
    dst_eid: u32,
    policy_hash: BytesN<32>,
    options: Bytes,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> Result<(), AegisError> {
    let cc_policy: CrossChainPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::CrossChainPolicy(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;
    let lz_endpoint = cc_policy.lz_endpoint.ok_or(AegisError::ErrRailStubOnly)?;

    ensure_fleet_and_bucket_active(env, &config.fleet_beacon, mux_id)?;

    let digest = compute_domain_digest(env, mux_id, config.epoch, sig.nonce, &sig.payload_hash);
    let nonce_key = DataKey::UsedNonce(digest.clone());
    if env.storage().persistent().has(&nonce_key) {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }

    // Policy sync always requires Hybrid Ed25519 + ML-DSA quorum (amount > threshold or None session key).
    let _ = authorize_with_threshold(
        env,
        config,
        signers,
        mux_id,
        0,
        -1,
        &digest,
        sig,
        session_key_pk,
    )?;
    env.storage().persistent().set(&nonce_key, &true);

    let vault_addr = env.current_contract_address();
    let payload: Bytes = policy_hash.clone().into();
    LayerZeroEndpointClient::new(env, &lz_endpoint).send_policy_sync(
        &vault_addr,
        &dst_eid,
        &payload,
        &options,
    );

    emit_lz_sync(env, dst_eid, policy_hash);
    Ok(())
}

/// Non-reverting audit helper emitting `v1/auth_deny` telemetry on blocked cross-chain probes
/// (unapproved domain, recipient, 5-split rolling cap, stale/depeg oracle, or stub rail).
#[allow(clippy::too_many_arguments)]
pub fn audit_cross_chain_attempt_inner(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    rail: BridgeRail,
    mux_id: u64,
    destination_domain: u32,
    recipient_hash: BytesN<32>,
    amount: i128,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> u32 {
    match validate_policy_and_auth_only(
        env,
        config,
        signers,
        rail,
        mux_id,
        destination_domain,
        &recipient_hash,
        amount,
        sig,
        session_key_pk,
    ) {
        Ok(_) => 0,
        Err(err) => {
            let code = err as u32;
            emit_auth_deny(env, code, mux_id, config.epoch);
            code
        }
    }
}

pub fn emit_blocked_bridge_tag(env: &Env, mux_id: u64, reason_code: u32, epoch: u64) {
    let _ = symbol_short!("deny");
    emit_auth_deny(env, reason_code, mux_id, epoch);
}
