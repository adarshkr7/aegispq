use soroban_sdk::{xdr::ToXdr, Address, Bytes, BytesN, Env, MuxedAddress};

use crate::error::AegisError;
use crate::state::{BucketCap, DataKey};

pub const DOMAIN_TAG: &[u8] = b"AEGISPQ_V1_AUTH";

/// Computes domain-separated SHA-256 digest binding network, vault contract,
/// CAP-84 muxed bucket ID, policy epoch, nonce, and payload hash (INV-2).
pub fn compute_domain_digest(
    env: &Env,
    mux_id: u64,
    policy_epoch: u64,
    nonce: u64,
    payload_hash: &BytesN<32>,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, DOMAIN_TAG);
    preimage.append(&env.ledger().network_id().into());
    preimage.append(&env.current_contract_address().to_xdr(env));
    preimage.append(&Bytes::from_array(env, &mux_id.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &policy_epoch.to_be_bytes()));
    preimage.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    preimage.append(&payload_hash.clone().into());
    env.crypto().sha256(&preimage).into()
}

/// Extracts optional muxed ID from a CAP-84 MuxedAddress (`W...` / `M...`)
/// and verifies it matches the explicitly requested `expected_mux_id` when present.
pub fn validate_muxed_target(
    recipient: &MuxedAddress,
    expected_mux_id: u64,
) -> Result<Address, AegisError> {
    if let Some(id) = recipient.id() {
        if id != expected_mux_id {
            return Err(AegisError::ErrMuxMismatch);
        }
    }
    Ok(recipient.address())
}

/// Checks bucket existence, quarantine status, per-tx limit, and epoch cap,
/// updating spent volume atomically.
pub fn check_and_record_bucket_spend(
    env: &Env,
    mux_id: u64,
    epoch: u64,
    amount: i128,
) -> Result<(), AegisError> {
    if amount <= 0 {
        return Err(AegisError::ErrInvalidAmount);
    }

    let key = DataKey::Bucket(mux_id);
    let mut cap: BucketCap = env
        .storage()
        .persistent()
        .get(&key)
        .ok_or(AegisError::ErrBucketNotConfigured)?;

    if cap.quarantined {
        return Err(AegisError::ErrBucketQuarantined);
    }

    if cap.last_reset_epoch != epoch {
        cap.spent_in_epoch = 0;
        cap.last_reset_epoch = epoch;
    }

    if amount > cap.max_per_tx {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    let new_spent = cap
        .spent_in_epoch
        .checked_add(amount)
        .ok_or(AegisError::ErrBucketCapExceeded)?;

    if new_spent > cap.epoch_cap {
        return Err(AegisError::ErrBucketCapExceeded);
    }

    cap.spent_in_epoch = new_spent;
    env.storage().persistent().set(&key, &cap);
    Ok(())
}
