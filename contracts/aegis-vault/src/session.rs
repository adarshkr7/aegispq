use soroban_sdk::{Bytes, BytesN, Env};

use crate::adapters::verify_hybrid_auth_core;
use crate::error::AegisError;
use crate::events::emit_session_key;
use crate::state::{AgentSessionKey, DataKey, HybridSignature, PolicyConfig, SignerSet};

/// Enrolls an application-layer delegated Ed25519 session key scoped to a CAP-84 bucket.
///
/// Protocol 27 ("Zipper") provides Soroban delegated auth routing primitives, not built-in
/// TTL/cap/revocation policies; this enforces explicit expiry (`valid_until_ledger`) and scoping.
pub fn enroll_session_key_inner(
    env: &Env,
    mux_id: u64,
    pubkey: BytesN<32>,
    valid_until_ledger: u32,
) -> Result<(), AegisError> {
    if valid_until_ledger <= env.ledger().sequence() {
        return Err(AegisError::ErrSessionKeyExpired);
    }

    let entry = AgentSessionKey {
        mux_id,
        pubkey: pubkey.clone(),
        valid_until_ledger,
        revoked: false,
    };
    env.storage()
        .persistent()
        .set(&DataKey::SessionKey(pubkey.clone()), &entry);
    emit_session_key(env, mux_id, pubkey, valid_until_ledger, false);
    Ok(())
}

/// Immediately revokes a delegated session key on-chain.
pub fn revoke_session_key_inner(env: &Env, pubkey: &BytesN<32>) -> Result<(), AegisError> {
    let key = DataKey::SessionKey(pubkey.clone());
    let mut entry: AgentSessionKey = env
        .storage()
        .persistent()
        .get(&key)
        .ok_or(AegisError::ErrUnauthorized)?;
    entry.revoked = true;
    env.storage().persistent().set(&key, &entry);
    emit_session_key(
        env,
        entry.mux_id,
        entry.pubkey,
        entry.valid_until_ledger,
        true,
    );
    Ok(())
}

/// Verifies either an unexpired app-layer session key (when `amount <= threshold`) or full
/// Hybrid Ed25519 + ML-DSA quorum, returning `true` when PQ hybrid verification ran.
pub fn authorize_with_threshold(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    mux_id: u64,
    amount: i128,
    pq_escalation_threshold: i128,
    digest: &BytesN<32>,
    sig: &HybridSignature,
    session_key_pk: Option<BytesN<32>>,
) -> Result<bool, AegisError> {
    if let Some(sk_pk) = session_key_pk {
        if amount > pq_escalation_threshold {
            return Err(AegisError::ErrPqEscalationRequired);
        }
        if sig.policy_epoch != config.epoch {
            return Err(AegisError::ErrReplayOrStaleEpoch);
        }
        let sess: AgentSessionKey = env
            .storage()
            .persistent()
            .get(&DataKey::SessionKey(sk_pk.clone()))
            .ok_or(AegisError::ErrUnauthorized)?;

        if sess.mux_id != mux_id {
            return Err(AegisError::ErrMuxMismatch);
        }
        if sess.revoked || env.ledger().sequence() > sess.valid_until_ledger {
            return Err(AegisError::ErrSessionKeyExpired);
        }

        let ed_sig = sig
            .ed25519_sig
            .as_ref()
            .ok_or(AegisError::ErrInvalidQuorum)?;
        let msg: Bytes = digest.clone().into();
        env.crypto().ed25519_verify(&sk_pk, &msg, ed_sig);
        Ok(false)
    } else {
        verify_hybrid_auth_core(env, config, signers, digest, sig)?;
        Ok(true)
    }
}
