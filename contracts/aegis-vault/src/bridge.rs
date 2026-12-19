use soroban_sdk::{
    contractclient, symbol_short, token, xdr::ToXdr, Address, Bytes, BytesN, Env, Vec,
};

use crate::adapters::verify_hybrid_auth_core;
use crate::channel_guard::ensure_fleet_and_bucket_active_read_only;
use crate::error::AegisError;
use crate::events::{
    emit_auth_deny, emit_bridge_in, emit_bridge_out, emit_lz_sync, emit_oracle_chk,
};
use crate::muxed::{
    check_and_record_bucket_spend, check_bucket_cap_read_only, compute_bridge_payload_hash,
    compute_domain_digest_v2, compute_policy_sync_payload_hash, credit_bucket_balance,
    debit_bucket_balance, get_bucket_balance, mark_nonce_used, validate_sig_window,
    verify_vault_outflow_delta, DOMAIN_TAG_ACTION_AUTH,
};
use crate::oracle_guard::check_oracle_guard_if_configured;
use crate::session::verify_auth_with_threshold_read_only;
use crate::state::{
    extend_persistent_ttl, set_persistent_extended, BridgeRail, CrossChainPolicy, DataKey,
    HybridSignature, OracleGuardPolicy, PolicyConfig, SignerSet, SlidingWindowState,
    WindowBucketEntry, MAX_SLIDING_WINDOW_BUCKETS,
};

pub const BUCKET_CROSS_CHAIN_ID: u64 = 102;
pub const STELLAR_CCTP_DOMAIN: u32 = 27;
/// Stellar USDC has 7 decimals; CCTP message amounts always have 6. Circle multiplies by this
/// when minting on Stellar, and leaves any 7th-decimal remainder unburned on the way out.
pub const CCTP_DECIMAL_SCALE: i128 = 10;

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

pub fn compute_window_bucket_width(window_ledgers: u32) -> u32 {
    let max_span = MAX_SLIDING_WINDOW_BUCKETS.saturating_sub(1).max(1) as u64;
    let w = (window_ledgers as u64).saturating_add(max_span - 1) / max_span;
    (w.max(1)) as u32
}

/// Evaluates or updates a true bounded sliding window of ledger buckets.
/// Fails closed if `SlidingWindow(mux_id)` is missing/archived.
pub fn evaluate_sliding_window(
    env: &Env,
    mux_id: u64,
    policy: &CrossChainPolicy,
    amount: i128,
    commit: bool,
) -> Result<SlidingWindowState, AegisError> {
    if policy.window_ledgers == 0 || policy.max_per_tx <= 0 || policy.window_cap < policy.max_per_tx
    {
        return Err(AegisError::ErrInvalidAmount);
    }
    if amount <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }
    if amount > policy.max_per_tx {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    let key = DataKey::SlidingWindow(mux_id);
    let prev: SlidingWindowState = env
        .storage()
        .persistent()
        .get(&key)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    let now_ledger = env.ledger().sequence();
    let target_w = policy.window_ledgers;
    let target_width = compute_window_bucket_width(target_w);

    // Re-bucket conservatively if window configuration changed without resetting prior spend.
    let mut active_buckets: Vec<WindowBucketEntry> = Vec::new(env);
    let mut total: i128 = 0;

    for entry in prev.buckets.iter() {
        let max_ledger_in_entry = (entry.bucket_idx as u64)
            .saturating_add(1)
            .saturating_mul(prev.bucket_width as u64);
        let cutoff = if (now_ledger as u64) >= (target_w as u64) {
            (now_ledger as u64)
                .saturating_sub(target_w as u64)
                .saturating_add(1)
        } else {
            0
        };
        if max_ledger_in_entry <= cutoff {
            continue;
        }
        let mapped_idx = if prev.bucket_width == target_width {
            entry.bucket_idx
        } else {
            let repr_ledger = max_ledger_in_entry.saturating_sub(1);
            (repr_ledger / (target_width as u64)) as u32
        };
        total = total
            .checked_add(entry.amount)
            .ok_or(AegisError::ErrBucketCapExceeded)?;
        merge_bucket_entry(env, &mut active_buckets, mapped_idx, entry.amount)?;
    }

    let next_total = total
        .checked_add(amount)
        .ok_or(AegisError::ErrBucketCapExceeded)?;
    if next_total > policy.window_cap {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    let cur_idx = now_ledger / target_width;
    merge_bucket_entry(env, &mut active_buckets, cur_idx, amount)?;

    let next_state = SlidingWindowState {
        window_ledgers: target_w,
        bucket_width: target_width,
        buckets: active_buckets,
        total_in_window: next_total,
    };

    if commit {
        set_persistent_extended(env, &key, &next_state);
    }
    Ok(next_state)
}

fn merge_bucket_entry(
    _env: &Env,
    buckets: &mut Vec<WindowBucketEntry>,
    idx: u32,
    amount: i128,
) -> Result<(), AegisError> {
    for i in 0..buckets.len() {
        let mut cur = buckets.get(i).ok_or(AegisError::ErrBucketCapExceeded)?;
        if cur.bucket_idx == idx {
            cur.amount = cur
                .amount
                .checked_add(amount)
                .ok_or(AegisError::ErrBucketCapExceeded)?;
            buckets.set(i, cur);
            return Ok(());
        }
    }
    if buckets.len() >= MAX_SLIDING_WINDOW_BUCKETS {
        // Defensive fallback: coalesce oldest bucket forward rather than dropping spend.
        let oldest = buckets.get(0).ok_or(AegisError::ErrBucketCapExceeded)?;
        let mut second = buckets.get(1).ok_or(AegisError::ErrBucketCapExceeded)?;
        second.amount = second
            .amount
            .checked_add(oldest.amount)
            .ok_or(AegisError::ErrBucketCapExceeded)?;
        buckets.set(1, second);
        buckets.remove(0);
    }
    buckets.push_back(WindowBucketEntry {
        bucket_idx: idx,
        amount,
    });
    Ok(())
}

pub fn build_cctp_hook_data(
    env: &Env,
    vault_addr: &Address,
    mux_id: u64,
    epoch: u64,
    nonce: u64,
) -> Bytes {
    let mut hook_data = Bytes::from_slice(env, b"AEGISPQ:");
    hook_data.append(&vault_addr.clone().to_xdr(env));
    hook_data.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    hook_data.append(&Bytes::from_array(env, &epoch.to_be_bytes()));
    hook_data.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    hook_data
}

pub struct ValidatedBridgeCheck {
    pub cc_policy: CrossChainPolicy,
    pub digest: BytesN<32>,
    pub used_pq: bool,
    pub rem_ttl: u32,
    pub dest_caller: BytesN<32>,
    pub hook_data: Bytes,
    pub oracle_res: Option<(i128, i128, u32)>,
}

/// Pure read-only evaluation of cross-chain policy, oracle guard, sliding window, bucket balance,
/// canonical action digest, nonce replay, and quorum/session signature.
/// Performs ZERO storage writes.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_cross_chain_read_only(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    rail: BridgeRail,
    mux_id: u64,
    destination_domain: u32,
    recipient_hash: &BytesN<32>,
    burn_token: &Address,
    amount: i128,
    max_fee: i128,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> Result<ValidatedBridgeCheck, AegisError> {
    if config.is_demo_fault_only {
        return Err(AegisError::ErrInvalidOracleConfig);
    }
    if rail == BridgeRail::AxelarStub {
        return Err(AegisError::ErrRailStubOnly);
    }
    if sig.mux_id != mux_id {
        return Err(AegisError::ErrMuxMismatch);
    }

    ensure_fleet_and_bucket_active_read_only(env, &config.fleet_beacon, mux_id)?;

    let cc_policy: CrossChainPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::CrossChainPolicy(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if rail == BridgeRail::LayerZeroV2 && cc_policy.lz_endpoint.is_none() {
        return Err(AegisError::ErrRailStubOnly);
    }

    if *burn_token != cc_policy.cctp_token {
        return Err(AegisError::ErrInvalidActionPayload);
    }

    if amount <= 0 || max_fee < 0 || max_fee >= amount {
        return Err(AegisError::ErrInvalidAmount);
    }
    // Circle would silently leave the 7th decimal behind, so the burn would not match the debit.
    if amount % CCTP_DECIMAL_SCALE != 0 || max_fee % CCTP_DECIMAL_SCALE != 0 {
        return Err(AegisError::ErrInvalidAmount);
    }

    if destination_domain == STELLAR_CCTP_DOMAIN {
        return Err(AegisError::ErrDomainDenied);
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

    let zero_32 = BytesN::from_array(env, &[0u8; 32]);
    if *recipient_hash == zero_32 {
        return Err(AegisError::ErrRecipientDenied);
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

    check_bucket_cap_read_only(env, mux_id, config.epoch, amount)?;
    if get_bucket_balance(env, mux_id, burn_token) < amount {
        return Err(AegisError::ErrInsufficientBucketBalance);
    }
    let _ = evaluate_sliding_window(env, mux_id, &cc_policy, amount, false)?;

    let oracle_policy: Option<OracleGuardPolicy> =
        env.storage().persistent().get(&DataKey::OraclePolicy);
    let oracle_res = check_oracle_guard_if_configured(env, config, oracle_policy)?;

    let vault_addr = env.current_contract_address();
    let dest_caller = BytesN::from_array(env, &[0u8; 32]);
    let hook_data = build_cctp_hook_data(env, &vault_addr, mux_id, config.epoch, sig.nonce);
    let expected_payload_hash = compute_bridge_payload_hash(
        env,
        rail,
        burn_token,
        amount,
        max_fee,
        destination_domain,
        recipient_hash,
        &dest_caller,
        &hook_data,
        mux_id,
        &session_key_pk,
    );
    if sig.payload_hash != expected_payload_hash {
        return Err(AegisError::ErrInvalidActionPayload);
    }

    let digest = compute_domain_digest_v2(
        env,
        DOMAIN_TAG_ACTION_AUTH,
        mux_id,
        config.epoch,
        sig.nonce,
        sig.valid_until_ledger,
        &expected_payload_hash,
    );
    let nonce_key = DataKey::UsedNonce(digest.clone());
    if env.storage().persistent().has(&nonce_key) {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }

    let (used_pq, rem_ttl) = verify_auth_with_threshold_read_only(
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

    Ok(ValidatedBridgeCheck {
        cc_policy,
        digest,
        used_pq,
        rem_ttl,
        dest_caller,
        hook_data,
        oracle_res,
    })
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

    let check = evaluate_cross_chain_read_only(
        env,
        config,
        signers,
        rail,
        mux_id,
        destination_domain,
        &recipient_hash,
        &burn_token,
        amount,
        max_fee,
        sig,
        session_key_pk,
    )?;

    mark_nonce_used(env, &check.digest, check.rem_ttl);
    check_and_record_bucket_spend(env, mux_id, config.epoch, amount)?;
    let _ = evaluate_sliding_window(env, mux_id, &check.cc_policy, amount, true)?;
    debit_bucket_balance(env, mux_id, &burn_token, amount)?;
    extend_persistent_ttl(env, &DataKey::Bucket(mux_id));
    extend_persistent_ttl(env, &DataKey::CrossChainPolicy(mux_id));
    extend_persistent_ttl(env, &DataKey::OraclePolicy);

    let vault_addr = env.current_contract_address();
    let before_bal = token::Client::new(env, &burn_token).balance(&vault_addr);
    let expiration_ledger = env.ledger().sequence().saturating_add(120);
    token::Client::new(env, &burn_token).approve(
        &vault_addr,
        &check.cc_policy.cctp_messenger,
        &amount,
        &expiration_ledger,
    );

    let min_finality_threshold: u32 = 1000;
    TokenMessengerMinterClient::new(env, &check.cc_policy.cctp_messenger)
        .deposit_for_burn_with_hook(
            &vault_addr,
            &amount,
            &destination_domain,
            &recipient_hash,
            &burn_token,
            &check.dest_caller,
            &max_fee,
            &min_finality_threshold,
            &check.hook_data,
        );
    verify_vault_outflow_delta(env, &burn_token, before_bal, amount)?;

    if let Some((p1, p2, bps)) = check.oracle_res {
        emit_oracle_chk(env, true, 0, p1, p2, bps);
    }
    emit_bridge_out(
        env,
        rail as u32,
        destination_domain,
        amount,
        check.used_pq,
        sig.nonce,
    );
    Ok(())
}

fn read_u32_be(bytes: &Bytes, offset: u32) -> Result<u32, AegisError> {
    if offset.saturating_add(4) > bytes.len() {
        return Err(AegisError::ErrInvalidCctpMessage);
    }
    let b0 = bytes.get(offset).ok_or(AegisError::ErrInvalidCctpMessage)?;
    let b1 = bytes
        .get(offset + 1)
        .ok_or(AegisError::ErrInvalidCctpMessage)?;
    let b2 = bytes
        .get(offset + 2)
        .ok_or(AegisError::ErrInvalidCctpMessage)?;
    let b3 = bytes
        .get(offset + 3)
        .ok_or(AegisError::ErrInvalidCctpMessage)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_bytes32(env: &Env, bytes: &Bytes, offset: u32) -> Result<BytesN<32>, AegisError> {
    if offset.saturating_add(32) > bytes.len() {
        return Err(AegisError::ErrInvalidCctpMessage);
    }
    let mut arr = [0u8; 32];
    for (idx, item) in arr.iter_mut().enumerate() {
        *item = bytes
            .get(offset + (idx as u32))
            .ok_or(AegisError::ErrInvalidCctpMessage)?;
    }
    Ok(BytesN::from_array(env, &arr))
}

fn read_u256_as_i128(bytes: &Bytes, offset: u32) -> Result<i128, AegisError> {
    if offset.saturating_add(32) > bytes.len() {
        return Err(AegisError::ErrInvalidCctpMessage);
    }
    for i in 0..16 {
        if bytes
            .get(offset + i)
            .ok_or(AegisError::ErrInvalidCctpMessage)?
            != 0
        {
            return Err(AegisError::ErrInvalidCctpMessage);
        }
    }
    let mut low = [0u8; 16];
    for (idx, item) in low.iter_mut().enumerate() {
        *item = bytes
            .get(offset + 16 + (idx as u32))
            .ok_or(AegisError::ErrInvalidCctpMessage)?;
    }
    let val = u128::from_be_bytes(low);
    i128::try_from(val).map_err(|_| AegisError::ErrInvalidCctpMessage)
}

fn address_to_32bytes(env: &Env, addr: &Address) -> Result<BytesN<32>, AegisError> {
    let xdr = addr.clone().to_xdr(env);
    if xdr.len() < 32 {
        return Err(AegisError::ErrInvalidCctpMessage);
    }
    read_bytes32(env, &xdr, xdr.len() - 32)
}

/// Parses Circle CCTP V2 `MessageV2` + `BurnMessageV2`, validates domains, recipient,
/// amount/fees, configured token, attestation presence, and replay status, then invokes
/// `CctpForwarder::mint_and_forward` and credits only the verified token delta to `mux_id`.
pub fn receive_cctp_inbound_inner(
    env: &Env,
    config: &PolicyConfig,
    mux_id: u64,
    token: Address,
    message: Bytes,
    attestation: Bytes,
) -> Result<i128, AegisError> {
    if config.is_demo_fault_only {
        return Err(AegisError::ErrInvalidOracleConfig);
    }
    ensure_fleet_and_bucket_active_read_only(env, &config.fleet_beacon, mux_id)?;

    let cc_policy: CrossChainPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::CrossChainPolicy(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if token != cc_policy.cctp_token {
        return Err(AegisError::ErrInvalidActionPayload);
    }
    let forwarder = cc_policy
        .cctp_forwarder
        .ok_or(AegisError::ErrRailStubOnly)?;

    if attestation.is_empty() || message.len() < 148 + 228 {
        return Err(AegisError::ErrInvalidCctpMessage);
    }

    let msg_version = read_u32_be(&message, 0)?;
    let source_domain = read_u32_be(&message, 4)?;
    let destination_domain = read_u32_be(&message, 8)?;
    let dest_caller = read_bytes32(env, &message, 108)?;

    if msg_version != 1
        || destination_domain != STELLAR_CCTP_DOMAIN
        || source_domain == STELLAR_CCTP_DOMAIN
    {
        return Err(AegisError::ErrInvalidCctpMessage);
    }

    let mut source_allowed = false;
    for d in cc_policy.allowed_domains.iter() {
        if d == source_domain {
            source_allowed = true;
            break;
        }
    }
    if !source_allowed {
        return Err(AegisError::ErrDomainDenied);
    }

    let body_offset: u32 = 148;
    let burn_version = read_u32_be(&message, body_offset)?;
    let mint_recipient = read_bytes32(env, &message, body_offset + 36)?;
    let burn_amount = read_u256_as_i128(&message, body_offset + 68)?;
    let fee_executed = read_u256_as_i128(&message, body_offset + 164)?;

    if burn_version != 1 || burn_amount <= 0 || fee_executed < 0 || fee_executed >= burn_amount {
        return Err(AegisError::ErrInvalidCctpMessage);
    }
    let expected_net = burn_amount
        .checked_sub(fee_executed)
        .and_then(|net| net.checked_mul(CCTP_DECIMAL_SCALE))
        .ok_or(AegisError::ErrInvalidCctpMessage)?;

    let vault_addr = env.current_contract_address();
    let forwarder_32 = address_to_32bytes(env, &forwarder)?;
    let vault_32 = address_to_32bytes(env, &vault_addr)?;
    if mint_recipient != forwarder_32 && mint_recipient != vault_32 {
        return Err(AegisError::ErrRecipientDenied);
    }

    let zero_32 = BytesN::from_array(env, &[0u8; 32]);
    if dest_caller != zero_32 && dest_caller != forwarder_32 && dest_caller != vault_32 {
        return Err(AegisError::ErrRecipientDenied);
    }

    let msg_hash: BytesN<32> = env.crypto().sha256(&message).into();
    let replay_key = DataKey::UsedInboundCctp(msg_hash);
    if env.storage().persistent().has(&replay_key) {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }
    set_persistent_extended(env, &replay_key, &true);

    let tc = token::Client::new(env, &token);
    let before = tc.balance(&vault_addr);
    CctpForwarderClient::new(env, &forwarder).mint_and_forward(&message, &attestation);
    let after = tc.balance(&vault_addr);
    let delta = after
        .checked_sub(before)
        .ok_or(AegisError::ErrInvalidCctpMessage)?;
    if delta <= 0 || delta != expected_net {
        return Err(AegisError::ErrInvalidCctpMessage);
    }

    credit_bucket_balance(env, mux_id, &token, delta)?;
    extend_persistent_ttl(env, &DataKey::CrossChainPolicy(mux_id));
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
    if config.is_demo_fault_only {
        return Err(AegisError::ErrInvalidOracleConfig);
    }
    if sig.mux_id != mux_id {
        return Err(AegisError::ErrMuxMismatch);
    }
    if session_key_pk.is_some() {
        return Err(AegisError::ErrPqEscalationRequired);
    }

    let cc_policy: CrossChainPolicy = env
        .storage()
        .persistent()
        .get(&DataKey::CrossChainPolicy(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;
    let lz_endpoint = cc_policy.lz_endpoint.ok_or(AegisError::ErrRailStubOnly)?;

    ensure_fleet_and_bucket_active_read_only(env, &config.fleet_beacon, mux_id)?;

    let rem_ttl = validate_sig_window(env, sig)?;
    let expected_payload_hash = compute_policy_sync_payload_hash(
        env,
        &lz_endpoint,
        dst_eid,
        &policy_hash,
        &options,
        mux_id,
        &session_key_pk,
    );
    if sig.payload_hash != expected_payload_hash {
        return Err(AegisError::ErrInvalidActionPayload);
    }

    let digest = compute_domain_digest_v2(
        env,
        DOMAIN_TAG_ACTION_AUTH,
        mux_id,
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

/// Strictly read-only audit probe for cross-chain policy checks.
/// Never records spend, consumes quota, consumes a nonce, or mutates any storage.
#[allow(clippy::too_many_arguments)]
pub fn audit_cross_chain_attempt_inner(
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
) -> u32 {
    match evaluate_cross_chain_read_only(
        env,
        config,
        signers,
        rail,
        mux_id,
        destination_domain,
        &recipient_hash,
        &burn_token,
        amount,
        max_fee,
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
