//! Validation of a payment. `execute_spend` and `audit_rejected_attempt` both run this, so the
//! audit always reports what a real payment would have returned.

use soroban_sdk::{Address, BytesN, Env, MuxedAddress};

use crate::adapters::verify_hybrid_auth_core;
use crate::bridge::evaluate_sliding_window;
use crate::channel_guard::{ensure_fleet_and_bucket_active_read_only, BUCKET_INFERENCE_ID};
use crate::error::AegisError;
use crate::muxed::{
    check_bucket_cap_read_only, check_debit, compute_domain_digest_v2, compute_spend_payload_hash,
    ensure_recipient_id, validate_sig_window, DOMAIN_TAG_ACTION_AUTH,
};
use crate::state::{CrossChainPolicy, DataKey, HybridSignature, PolicyConfig, SignerSet};

pub struct ApprovedSpend {
    pub digest: BytesN<32>,
    pub nonce_ttl: u32,
    pub cross_chain: Option<CrossChainPolicy>,
}

/// Runs every check on a payment without writing anything.
#[allow(clippy::too_many_arguments)]
pub fn check_spend(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    token: &Address,
    recipient: &MuxedAddress,
    mux_id: u64,
    amount: i128,
    sig: &HybridSignature,
) -> Result<ApprovedSpend, AegisError> {
    if config.is_demo_fault_only {
        return Err(AegisError::ErrInvalidOracleConfig);
    }
    if sig.mux_id != mux_id {
        return Err(AegisError::ErrMuxMismatch);
    }
    ensure_fleet_and_bucket_active_read_only(env, config, mux_id, true)?;

    // When Bucket #103 has ChannelPolicy configured, enforce that #103 funds
    // can only flow to allowlisted channel recipients via open/top_up.
    if mux_id == BUCKET_INFERENCE_ID && env.storage().persistent().has(&DataKey::ChannelPolicy) {
        return Err(AegisError::ErrChannelActive);
    }

    let bucket = check_bucket_cap_read_only(env, mux_id, token, amount)?;
    ensure_recipient_id(recipient, bucket.require_muxed_recipient)?;
    check_debit(env, mux_id, token, amount)?;

    let cross_chain: Option<CrossChainPolicy> = env
        .storage()
        .persistent()
        .get(&DataKey::CrossChainPolicy(mux_id));
    if let Some(ref policy) = cross_chain {
        evaluate_sliding_window(env, mux_id, policy, amount, false)?;
    }

    let nonce_ttl = validate_sig_window(env, sig)?;
    let payload_hash = compute_spend_payload_hash(env, token, recipient, mux_id, amount);
    if sig.payload_hash != payload_hash {
        return Err(AegisError::ErrInvalidActionPayload);
    }
    let digest = compute_domain_digest_v2(
        env,
        DOMAIN_TAG_ACTION_AUTH,
        mux_id,
        config.epoch,
        sig.nonce,
        sig.valid_until_ledger,
        &payload_hash,
    );
    if env
        .storage()
        .persistent()
        .has(&DataKey::UsedNonce(digest.clone()))
    {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }
    verify_hybrid_auth_core(env, config, signers, &digest, sig)?;

    Ok(ApprovedSpend {
        digest,
        nonce_ttl,
        cross_chain,
    })
}
