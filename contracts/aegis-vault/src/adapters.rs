use soroban_sdk::{Bytes, BytesN, Env};

use crate::error::AegisError;
use crate::state::{AlgId, HybridSignature, MigrationMode, PolicyConfig, SignerSet};

/// FIPS 204 ML-DSA encoded key and signature byte lengths.
pub const MLDSA_44_PK_LEN: usize = 1312;
pub const MLDSA_44_SIG_LEN: usize = 2420;
pub const MLDSA_65_PK_LEN: usize = 1952;
pub const MLDSA_65_SIG_LEN: usize = 3309;
pub const MLDSA_87_PK_LEN: usize = 2592;
pub const MLDSA_87_SIG_LEN: usize = 4627;

/// Domain-separated FIPS 204 context bound to all AegisPQ ML-DSA signatures.
pub const MLDSA_CONTEXT: &[u8] = b"AEGISPQ_V1";

pub fn expected_mldsa_pk_len(alg: AlgId) -> Result<usize, AegisError> {
    match alg {
        AlgId::MlDsa44 => Ok(MLDSA_44_PK_LEN),
        AlgId::MlDsa65 => Ok(MLDSA_65_PK_LEN),
        AlgId::MlDsa87 => Ok(MLDSA_87_PK_LEN),
        AlgId::SlhDsaPlaceholder => Err(AegisError::ErrAlgStubOnly),
        AlgId::Ed25519 => Err(AegisError::ErrInvalidPayloadLen),
    }
}

pub fn expected_mldsa_sig_len(alg: AlgId) -> Result<usize, AegisError> {
    match alg {
        AlgId::MlDsa44 => Ok(MLDSA_44_SIG_LEN),
        AlgId::MlDsa65 => Ok(MLDSA_65_SIG_LEN),
        AlgId::MlDsa87 => Ok(MLDSA_87_SIG_LEN),
        AlgId::SlhDsaPlaceholder => Err(AegisError::ErrAlgStubOnly),
        AlgId::Ed25519 => Err(AegisError::ErrInvalidPayloadLen),
    }
}

/// Validates public key byte length before storing/using it (INV-3).
pub fn validate_pq_pubkey(alg: AlgId, pk: &Bytes) -> Result<(), AegisError> {
    let expected = expected_mldsa_pk_len(alg)?;
    if pk.len() as usize != expected {
        return Err(AegisError::ErrInvalidPayloadLen);
    }
    Ok(())
}

/// Verifies a CAP-87 ML-DSA signature over a 32-byte digest with pre-decode bounds checks.
pub fn verify_mldsa_leg(
    env: &Env,
    alg: AlgId,
    pk: &Bytes,
    digest: &BytesN<32>,
    sig: &Bytes,
) -> Result<(), AegisError> {
    if alg == AlgId::SlhDsaPlaceholder {
        return Err(AegisError::ErrAlgStubOnly);
    }
    let pk_len = expected_mldsa_pk_len(alg)?;
    let sig_len = expected_mldsa_sig_len(alg)?;

    if pk.len() as usize != pk_len || sig.len() as usize != sig_len {
        return Err(AegisError::ErrInvalidPayloadLen);
    }

    let msg: Bytes = digest.clone().into();
    let ctx = Bytes::from_slice(env, MLDSA_CONTEXT);

    match alg {
        AlgId::MlDsa44 => {
            let mut pk_arr = [0u8; MLDSA_44_PK_LEN];
            let mut sig_arr = [0u8; MLDSA_44_SIG_LEN];
            pk.copy_into_slice(&mut pk_arr);
            sig.copy_into_slice(&mut sig_arr);
            env.crypto().ml_dsa_44_verify(
                &BytesN::from_array(env, &pk_arr),
                &msg,
                &BytesN::from_array(env, &sig_arr),
                &ctx,
            );
        }
        AlgId::MlDsa65 => {
            let mut pk_arr = [0u8; MLDSA_65_PK_LEN];
            let mut sig_arr = [0u8; MLDSA_65_SIG_LEN];
            pk.copy_into_slice(&mut pk_arr);
            sig.copy_into_slice(&mut sig_arr);
            env.crypto().ml_dsa_65_verify(
                &BytesN::from_array(env, &pk_arr),
                &msg,
                &BytesN::from_array(env, &sig_arr),
                &ctx,
            );
        }
        AlgId::MlDsa87 => {
            let mut pk_arr = [0u8; MLDSA_87_PK_LEN];
            let mut sig_arr = [0u8; MLDSA_87_SIG_LEN];
            pk.copy_into_slice(&mut pk_arr);
            sig.copy_into_slice(&mut sig_arr);
            env.crypto().ml_dsa_87_verify(
                &BytesN::from_array(env, &pk_arr),
                &msg,
                &BytesN::from_array(env, &sig_arr),
                &ctx,
            );
        }
        AlgId::SlhDsaPlaceholder => return Err(AegisError::ErrAlgStubOnly),
        AlgId::Ed25519 => return Err(AegisError::ErrInvalidPayloadLen),
    }
    Ok(())
}

/// Enforces monotonic migration policy (INV-1) and verifies all required signature legs.
pub fn verify_hybrid_auth_core(
    env: &Env,
    config: &PolicyConfig,
    signers: &SignerSet,
    digest: &BytesN<32>,
    sig: &HybridSignature,
) -> Result<(), AegisError> {
    if sig.policy_epoch != config.epoch {
        return Err(AegisError::ErrReplayOrStaleEpoch);
    }

    if sig.pq_alg == AlgId::SlhDsaPlaceholder {
        return Err(AegisError::ErrAlgStubOnly);
    }

    // INV-1: Once mode >= HybridEnforced, Ed25519-only signatures are hard-locked out.
    if config.mode >= MigrationMode::HybridEnforced
        && (sig.pq_alg == AlgId::Ed25519 || sig.pq_sig.is_empty())
    {
        return Err(AegisError::ErrModeLocked);
    }

    if sig.pq_alg != signers.mldsa_alg
        && (config.mode >= MigrationMode::HybridEnforced || !sig.pq_sig.is_empty())
    {
        return Err(AegisError::ErrInvalidQuorum);
    }

    let msg: Bytes = digest.clone().into();

    match config.mode {
        MigrationMode::HybridInit => {
            // In HybridInit, allow either Ed25519 or ML-DSA (or both) while onboarding.
            let mut verified_any = false;
            if let Some(ed_sig) = &sig.ed25519_sig {
                let ed_pk = signers
                    .ed25519_pk
                    .as_ref()
                    .ok_or(AegisError::ErrInvalidQuorum)?;
                env.crypto().ed25519_verify(ed_pk, &msg, ed_sig);
                verified_any = true;
            }
            if !sig.pq_sig.is_empty() {
                verify_mldsa_leg(env, sig.pq_alg, &signers.mldsa_pk, digest, &sig.pq_sig)?;
                verified_any = true;
            }
            if !verified_any {
                return Err(AegisError::ErrInvalidQuorum);
            }
        }
        MigrationMode::HybridEnforced => {
            // Both classical Ed25519 and post-quantum ML-DSA legs are mandatory.
            let ed_sig = sig.ed25519_sig.as_ref().ok_or(AegisError::ErrModeLocked)?;
            let ed_pk = signers
                .ed25519_pk
                .as_ref()
                .ok_or(AegisError::ErrInvalidQuorum)?;
            env.crypto().ed25519_verify(ed_pk, &msg, ed_sig);
            verify_mldsa_leg(env, sig.pq_alg, &signers.mldsa_pk, digest, &sig.pq_sig)?;
        }
        MigrationMode::PqOnly | MigrationMode::SunsetLocked => {
            // Classical Ed25519 leg is retired; reject classical-only or lingering Ed25519 signatures.
            if sig.ed25519_sig.is_some() {
                return Err(AegisError::ErrModeLocked);
            }
            verify_mldsa_leg(env, sig.pq_alg, &signers.mldsa_pk, digest, &sig.pq_sig)?;
        }
    }

    Ok(())
}
