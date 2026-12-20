use soroban_sdk::{Bytes, BytesN, Env};

use crate::adapters::verify_hybrid_auth_core;
use crate::error::AegisError;
use crate::events::emit_session_key;
use crate::muxed::validate_sig_window;
use crate::state::{
    set_persistent_with_min_ttl, AgentSessionKey, AlgId, BucketCap, DataKey, HybridSignature,
    PolicyConfig, SignerSet, MAX_SESSION_TTL_LEDGERS, NONCE_TTL_MIN_MARGIN,
    PERSISTENT_TTL_EXTEND_TO,
};

/// Enrolls an application-layer delegated Ed25519 session key scoped to a CAP-84 bucket.
///
/// Protocol 27 ("Zipper") provides Soroban delegated auth routing primitives, not built-in
/// TTL/cap/revocation policies; this enforces explicit expiry (`valid_until_ledger`),
/// revocation persistence, and bucket scoping. The key dies with the current policy epoch, so
/// sealing the vault or rotating a signer also cuts off every agent enrolled before it.
pub fn enroll_session_key_inner(
    env: &Env,
    epoch: u64,
    signers: &SignerSet,
    mux_id: u64,
    pubkey: BytesN<32>,
    valid_until_ledger: u32,
) -> Result<(), AegisError> {
    let now = env.ledger().sequence();
    if valid_until_ledger <= now || valid_until_ledger - now > MAX_SESSION_TTL_LEDGERS {
        return Err(AegisError::ErrSessionKeyExpired);
    }
    if pubkey == BytesN::from_array(env, &[0u8; 32]) {
        return Err(AegisError::ErrInvalidPayloadLen);
    }

    // Require target bucket to exist and not be quarantined before enrolling a delegated key.
    let bucket: BucketCap = env
        .storage()
        .persistent()
        .get(&DataKey::Bucket(mux_id))
        .ok_or(AegisError::ErrBucketNotConfigured)?;
    if bucket.quarantined {
        return Err(AegisError::ErrBucketQuarantined);
    }

    // Prevent key confusion with primary Ed25519 governance key or channel commitment keys,
    // and prevent un-revoking a previously revoked session key.
    if signers.ed25519_pk.as_ref() == Some(&pubkey)
        || env
            .storage()
            .persistent()
            .has(&DataKey::UsedCommitmentKey(pubkey.clone()))
    {
        return Err(AegisError::ErrKeyAlreadyUsed);
    }
    let key = DataKey::SessionKey(pubkey.clone());
    if let Some(prev) = env.storage().persistent().get::<_, AgentSessionKey>(&key) {
        if prev.revoked {
            return Err(AegisError::ErrKeyAlreadyUsed);
        }
    }

    let entry = AgentSessionKey {
        mux_id,
        pubkey: pubkey.clone(),
        valid_until_ledger,
        revoked: false,
        epoch,
    };
    let min_ttl = (valid_until_ledger - now).saturating_add(NONCE_TTL_MIN_MARGIN);
    set_persistent_with_min_ttl(env, &key, &entry, min_ttl);
    emit_session_key(env, mux_id, pubkey, valid_until_ledger, false);
    Ok(())
}

/// Immediately revokes a delegated session key on-chain and extends its tombstone TTL.
pub fn revoke_session_key_inner(env: &Env, pubkey: &BytesN<32>) -> Result<(), AegisError> {
    let key = DataKey::SessionKey(pubkey.clone());
    let mut entry: AgentSessionKey = env
        .storage()
        .persistent()
        .get(&key)
        .ok_or(AegisError::ErrUnauthorized)?;
    entry.revoked = true;
    let now = env.ledger().sequence();
    let rem = entry.valid_until_ledger.saturating_sub(now);
    let min_ttl = rem
        .saturating_add(NONCE_TTL_MIN_MARGIN)
        .max(PERSISTENT_TTL_EXTEND_TO);
    set_persistent_with_min_ttl(env, &key, &entry, min_ttl);
    emit_session_key(
        env,
        entry.mux_id,
        entry.pubkey,
        entry.valid_until_ledger,
        true,
    );
    Ok(())
}

/// Pure read-only verification of either an unexpired, non-revoked app-layer session key
/// (when `amount <= threshold`) or full Hybrid Ed25519 + ML-DSA quorum.
/// Returns `(used_pq, remaining_sig_ttl_ledgers)` without mutating storage.
#[allow(clippy::too_many_arguments)]
pub fn verify_auth_with_threshold_read_only(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    mux_id: u64,
    amount: i128,
    pq_escalation_threshold: i128,
    digest: &BytesN<32>,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> Result<(bool, u32), AegisError> {
    let rem_ttl = validate_sig_window(env, sig)?;

    if let Some(sk_pk) = session_key_pk {
        if amount > pq_escalation_threshold {
            return Err(AegisError::ErrPqEscalationRequired);
        }
        if sig.policy_epoch != config.epoch {
            return Err(AegisError::ErrReplayOrStaleEpoch);
        }
        if sig.pq_alg != AlgId::Ed25519 || !sig.pq_sig.is_empty() {
            return Err(AegisError::ErrInvalidQuorum);
        }
        let sess: AgentSessionKey = env
            .storage()
            .persistent()
            .get(&DataKey::SessionKey(sk_pk.clone()))
            .ok_or(AegisError::ErrUnauthorized)?;

        if sess.mux_id != mux_id {
            return Err(AegisError::ErrMuxMismatch);
        }
        if sess.epoch != config.epoch
            || sess.revoked
            || env.ledger().sequence() > sess.valid_until_ledger
        {
            return Err(AegisError::ErrSessionKeyExpired);
        }

        let ed_sig = sig
            .ed25519_sig
            .as_ref()
            .ok_or(AegisError::ErrInvalidQuorum)?;
        let msg: Bytes = digest.clone().into();
        env.crypto().ed25519_verify(&sk_pk, &msg, ed_sig);
        Ok((false, rem_ttl))
    } else {
        verify_hybrid_auth_core(env, config, signers, digest, sig)?;
        Ok((true, rem_ttl))
    }
}
