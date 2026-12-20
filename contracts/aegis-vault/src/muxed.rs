use soroban_sdk::{token, xdr::ToXdr, Address, Bytes, BytesN, Env, MuxedAddress};

use crate::error::AegisError;
use crate::state::{
    extend_persistent_ttl, set_persistent_extended, set_persistent_with_min_ttl, AlgId, BridgeRail,
    BucketCap, DataKey, HybridSignature, GOVERNANCE_MUX_ID, MAX_SIG_TTL_LEDGERS,
    NONCE_TTL_MIN_MARGIN,
};
use crate::window;

pub const DOMAIN_TAG_ACTION_AUTH: &[u8] = b"AEGISPQ_V2_AUTH";
pub const DOMAIN_TAG_CHECK_AUTH: &[u8] = b"AEGISPQ_V2_CHECK_AUTH";

/// Signed by a new key to show that somebody can use it before it replaces the old one.
pub const DOMAIN_TAG_KEY_POSSESSION: &[u8] = b"AEGISPQ_V2_KEY_POSSESSION";

pub const ACTION_TAG_SPEND: &[u8] = b"AEGISPQ_V2_SPEND";
pub const ACTION_TAG_CHAN_OPEN: &[u8] = b"AEGISPQ_V2_CHAN_OPEN";
pub const ACTION_TAG_CHAN_TOPUP: &[u8] = b"AEGISPQ_V2_CHAN_TOPUP";
pub const ACTION_TAG_BRIDGE_OUT: &[u8] = b"AEGISPQ_V2_BRIDGE_OUT";
pub const ACTION_TAG_POLICY_SYNC: &[u8] = b"AEGISPQ_V2_POLICY_SYNC";

fn append_session_identity(preimage: &mut Bytes, session_key_pk: &Option<BytesN<32>>) {
    match session_key_pk {
        Some(pk) => {
            preimage.append(&Bytes::from_array(env_ref(preimage), &[1u8]));
            preimage.append(&pk.clone().into());
        }
        None => {
            preimage.append(&Bytes::from_array(env_ref(preimage), &[0u8]));
        }
    }
}

fn env_ref(b: &Bytes) -> &Env {
    b.env()
}

/// Computes domain-separated SHA-256 digest binding a distinct auth context tag,
/// network ID, vault contract address, CAP-84 muxed bucket ID, policy epoch,
/// nonce, explicit expiry ledger, and action payload hash.
pub fn compute_domain_digest_v2(
    env: &Env,
    domain_tag: &[u8],
    mux_id: u64,
    policy_epoch: u64,
    nonce: u64,
    valid_until_ledger: u32,
    payload_hash: &BytesN<32>,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, domain_tag);
    preimage.append(&env.ledger().network_id().into());
    preimage.append(&env.current_contract_address().to_xdr(env));
    preimage.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &policy_epoch.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &valid_until_ledger.to_be_bytes()));
    preimage.append(&payload_hash.clone().into());
    env.crypto().sha256(&preimage).into()
}

/// What a key must sign to be enrolled: the key itself, for this vault, for the epoch it opens.
pub fn compute_key_possession_digest(
    env: &Env,
    alg: AlgId,
    pubkey: &Bytes,
    next_epoch: u64,
) -> BytesN<32> {
    let mut key = Bytes::from_array(env, &(alg as u32).to_be_bytes());
    key.append(pubkey);
    let key_hash: BytesN<32> = env.crypto().sha256(&key).into();
    compute_domain_digest_v2(
        env,
        DOMAIN_TAG_KEY_POSSESSION,
        GOVERNANCE_MUX_ID,
        next_epoch,
        0,
        0,
        &key_hash,
    )
}

/// Canonical payload hash for `execute_spend`.
pub fn compute_spend_payload_hash(
    env: &Env,
    token: &Address,
    recipient: &MuxedAddress,
    mux_id: u64,
    amount: i128,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, ACTION_TAG_SPEND);
    preimage.append(&token.clone().to_xdr(env));
    preimage.append(&recipient.address().to_xdr(env));
    match recipient.id() {
        Some(id) => {
            preimage.append(&Bytes::from_array(env, &[1u8]));
            preimage.append(&Bytes::from_array(env, &id.to_be_bytes()));
        }
        None => {
            preimage.append(&Bytes::from_array(env, &[0u8]));
            preimage.append(&Bytes::from_array(env, &0u64.to_be_bytes()));
        }
    }
    preimage.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &amount.to_be_bytes()));
    env.crypto().sha256(&preimage).into()
}

/// Canonical payload hash for `open_inference_channel`.
#[allow(clippy::too_many_arguments)]
pub fn compute_channel_open_payload_hash(
    env: &Env,
    token: &Address,
    channel_factory: &Address,
    salt: &BytesN<32>,
    to: &Address,
    commitment_key: &BytesN<32>,
    initial_deposit: i128,
    refund_waiting_period: u32,
    mux_id: u64,
    session_key_pk: &Option<BytesN<32>>,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, ACTION_TAG_CHAN_OPEN);
    preimage.append(&token.clone().to_xdr(env));
    preimage.append(&channel_factory.clone().to_xdr(env));
    preimage.append(&salt.clone().into());
    preimage.append(&to.clone().to_xdr(env));
    preimage.append(&commitment_key.clone().into());
    preimage.append(&Bytes::from_array(env, &initial_deposit.to_be_bytes()));
    preimage.append(&Bytes::from_array(
        env,
        &refund_waiting_period.to_be_bytes(),
    ));
    preimage.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    append_session_identity(&mut preimage, session_key_pk);
    env.crypto().sha256(&preimage).into()
}

/// Canonical payload hash for `top_up_inference_channel`.
pub fn compute_channel_topup_payload_hash(
    env: &Env,
    channel_addr: &Address,
    token: &Address,
    additional_amount: i128,
    mux_id: u64,
    session_key_pk: &Option<BytesN<32>>,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, ACTION_TAG_CHAN_TOPUP);
    preimage.append(&channel_addr.clone().to_xdr(env));
    preimage.append(&token.clone().to_xdr(env));
    preimage.append(&Bytes::from_array(env, &additional_amount.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    append_session_identity(&mut preimage, session_key_pk);
    env.crypto().sha256(&preimage).into()
}

/// Canonical payload hash for `execute_cross_chain_bridge`.
#[allow(clippy::too_many_arguments)]
pub fn compute_bridge_payload_hash(
    env: &Env,
    rail: BridgeRail,
    burn_token: &Address,
    amount: i128,
    max_fee: i128,
    destination_domain: u32,
    recipient_hash: &BytesN<32>,
    dest_caller: &BytesN<32>,
    hook_data: &Bytes,
    mux_id: u64,
    session_key_pk: &Option<BytesN<32>>,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, ACTION_TAG_BRIDGE_OUT);
    preimage.append(&Bytes::from_array(env, &(rail as u32).to_be_bytes()));
    preimage.append(&burn_token.clone().to_xdr(env));
    preimage.append(&Bytes::from_array(env, &amount.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &max_fee.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &destination_domain.to_be_bytes()));
    preimage.append(&recipient_hash.clone().into());
    preimage.append(&dest_caller.clone().into());
    preimage.append(&Bytes::from_array(env, &hook_data.len().to_be_bytes()));
    preimage.append(hook_data);
    preimage.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    append_session_identity(&mut preimage, session_key_pk);
    env.crypto().sha256(&preimage).into()
}

/// Canonical payload hash for `sync_cross_chain_policy`.
pub fn compute_policy_sync_payload_hash(
    env: &Env,
    endpoint: &Address,
    dst_eid: u32,
    policy_hash: &BytesN<32>,
    options: &Bytes,
    mux_id: u64,
    session_key_pk: &Option<BytesN<32>>,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, ACTION_TAG_POLICY_SYNC);
    preimage.append(&endpoint.clone().to_xdr(env));
    preimage.append(&Bytes::from_array(env, &dst_eid.to_be_bytes()));
    preimage.append(&policy_hash.clone().into());
    preimage.append(&Bytes::from_array(env, &options.len().to_be_bytes()));
    preimage.append(options);
    preimage.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    append_session_identity(&mut preimage, session_key_pk);
    env.crypto().sha256(&preimage).into()
}

/// Validates that `valid_until_ledger` has not expired and is bounded inside the nonce TTL guarantee.
pub fn validate_sig_window(env: &Env, sig: &HybridSignature) -> Result<u32, AegisError> {
    let now = env.ledger().sequence();
    if now > sig.valid_until_ledger {
        return Err(AegisError::ErrSignatureExpired);
    }
    let remaining = sig.valid_until_ledger - now;
    if remaining > MAX_SIG_TTL_LEDGERS {
        return Err(AegisError::ErrSignatureExpired);
    }
    Ok(remaining)
}

/// Marks a nonce digest consumed with persistent TTL strictly exceeding `sig.valid_until_ledger`.
pub fn mark_nonce_used(env: &Env, digest: &BytesN<32>, remaining_ledgers: u32) {
    let key = DataKey::UsedNonce(digest.clone());
    let min_ttl = remaining_ledgers.saturating_add(NONCE_TTL_MIN_MARGIN);
    set_persistent_with_min_ttl(env, &key, &true, min_ttl);
}

/// Buckets that pay exchanges or custodians can insist that the recipient carries an account ID,
/// so a deposit without one is refused. The ID itself is the recipient's and is covered by the
/// signature; it has nothing to do with the bucket the money comes from.
pub fn ensure_recipient_id(recipient: &MuxedAddress, required: bool) -> Result<(), AegisError> {
    if required && recipient.id().is_none() {
        return Err(AegisError::ErrMuxMismatch);
    }
    Ok(())
}

/// Checks that a bucket can pay `amount` and that the vault really holds what its buckets claim.
/// Returns the bucket balance and the total claimed.
pub fn check_debit(
    env: &Env,
    mux_id: u64,
    token: &Address,
    amount: i128,
) -> Result<(i128, i128), AegisError> {
    let actual = token::Client::new(env, token).balance(&env.current_contract_address());
    let total = get_total_allocated_balance(env, token);
    let balance = get_bucket_balance(env, mux_id, token);
    if total > actual || balance < amount || total < amount {
        return Err(AegisError::ErrInsufficientBucketBalance);
    }
    Ok((balance, total))
}

/// Loads a bucket that is configured for `token` and not frozen.
pub fn load_open_bucket(env: &Env, mux_id: u64, token: &Address) -> Result<BucketCap, AegisError> {
    let cap: BucketCap = env
        .storage()
        .persistent()
        .get(&DataKey::Bucket(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;
    if cap.quarantined {
        return Err(AegisError::ErrBucketQuarantined);
    }
    if cap.token != *token {
        return Err(AegisError::ErrTokenMismatch);
    }
    Ok(cap)
}

/// Pure read-only check of bucket token, quarantine, per-tx limit, and rolling cap.
pub fn check_bucket_cap_read_only(
    env: &Env,
    mux_id: u64,
    token: &Address,
    amount: i128,
) -> Result<BucketCap, AegisError> {
    if amount <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }
    let mut cap = load_open_bucket(env, mux_id, token)?;

    if amount > cap.max_per_tx {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    cap.window = window::spend(
        env,
        &cap.window,
        cap.window.window_ledgers,
        cap.window_cap,
        amount,
    )?;
    Ok(cap)
}

/// Checks and atomically records bucket spend with extended persistent TTL.
pub fn check_and_record_bucket_spend(
    env: &Env,
    mux_id: u64,
    token: &Address,
    amount: i128,
) -> Result<(), AegisError> {
    let updated = check_bucket_cap_read_only(env, mux_id, token, amount)?;
    set_persistent_extended(env, &DataKey::Bucket(mux_id), &updated);
    Ok(())
}

pub fn get_bucket_balance(env: &Env, mux_id: u64, token: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&DataKey::BucketBalance(mux_id, token.clone()))
        .unwrap_or(0)
}

pub fn get_total_allocated_balance(env: &Env, token: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&DataKey::TotalAllocatedBalance(token.clone()))
        .unwrap_or(0)
}

/// Credits `amount` to `(mux_id, token)` ONLY if aggregate liabilities stay `<= actual_vault_balance`.
pub fn credit_bucket_balance(
    env: &Env,
    mux_id: u64,
    token: &Address,
    amount: i128,
) -> Result<i128, AegisError> {
    if amount <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }
    let bucket: BucketCap = env
        .storage()
        .persistent()
        .get(&DataKey::Bucket(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;
    if bucket.token != *token {
        return Err(AegisError::ErrTokenMismatch);
    }
    let vault_addr = env.current_contract_address();
    let actual_bal = token::Client::new(env, token).balance(&vault_addr);
    let total_alloc = get_total_allocated_balance(env, token);
    let new_total = total_alloc
        .checked_add(amount)
        .ok_or(AegisError::ErrInsufficientBucketBalance)?;
    if new_total > actual_bal {
        return Err(AegisError::ErrInsufficientBucketBalance);
    }

    let bal_key = DataKey::BucketBalance(mux_id, token.clone());
    let cur_bal = get_bucket_balance(env, mux_id, token);
    let new_bal = cur_bal
        .checked_add(amount)
        .ok_or(AegisError::ErrInsufficientBucketBalance)?;

    set_persistent_extended(env, &bal_key, &new_bal);
    set_persistent_extended(
        env,
        &DataKey::TotalAllocatedBalance(token.clone()),
        &new_total,
    );
    Ok(new_bal)
}

/// Atomically verifies and decrements `BucketBalance(mux_id, token)` and `TotalAllocatedBalance(token)`.
pub fn debit_bucket_balance(
    env: &Env,
    mux_id: u64,
    token: &Address,
    amount: i128,
) -> Result<i128, AegisError> {
    if amount <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }
    let (cur_bal, total_alloc) = check_debit(env, mux_id, token, amount)?;
    let bal_key = DataKey::BucketBalance(mux_id, token.clone());

    let new_bal = cur_bal
        .checked_sub(amount)
        .ok_or(AegisError::ErrInsufficientBucketBalance)?;
    let new_total = total_alloc
        .checked_sub(amount)
        .ok_or(AegisError::ErrInsufficientBucketBalance)?;

    set_persistent_extended(env, &bal_key, &new_bal);
    set_persistent_extended(
        env,
        &DataKey::TotalAllocatedBalance(token.clone()),
        &new_total,
    );
    extend_persistent_ttl(env, &DataKey::Bucket(mux_id));
    Ok(new_bal)
}

/// Reduces a bucket's claim by part of the gap between what buckets claim and what the vault holds.
pub fn write_off_bucket_shortfall(
    env: &Env,
    mux_id: u64,
    token: &Address,
    amount: i128,
) -> Result<i128, AegisError> {
    let actual = token::Client::new(env, token).balance(&env.current_contract_address());
    let total_alloc = get_total_allocated_balance(env, token);
    if amount <= 0 || amount > total_alloc.saturating_sub(actual) {
        return Err(AegisError::ErrInvalidAmount);
    }
    let balance = get_bucket_balance(env, mux_id, token);
    if balance < amount {
        return Err(AegisError::ErrInsufficientBucketBalance);
    }
    let remaining = balance - amount;
    set_persistent_extended(
        env,
        &DataKey::BucketBalance(mux_id, token.clone()),
        &remaining,
    );
    set_persistent_extended(
        env,
        &DataKey::TotalAllocatedBalance(token.clone()),
        &(total_alloc - amount),
    );
    Ok(remaining)
}

/// Confirms an external token outflow changed the vault's actual balance by `expected_out`
/// and preserved `TotalAllocatedBalance(token) <= actual_after`.
pub fn verify_vault_outflow_delta(
    env: &Env,
    token: &Address,
    before_bal: i128,
    expected_out: i128,
) -> Result<(), AegisError> {
    let vault_addr = env.current_contract_address();
    let after_bal = token::Client::new(env, token).balance(&vault_addr);
    let delta = before_bal
        .checked_sub(after_bal)
        .ok_or(AegisError::ErrInsufficientBucketBalance)?;
    if delta != expected_out {
        return Err(AegisError::ErrInsufficientBucketBalance);
    }
    let total_alloc = get_total_allocated_balance(env, token);
    if total_alloc > after_bal {
        return Err(AegisError::ErrInsufficientBucketBalance);
    }
    Ok(())
}
