#![no_std]

pub mod adapters;
pub mod error;
pub mod events;
pub mod muxed;
pub mod state;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    symbol_short, token, Address, Bytes, BytesN, ContractExecutable, ContractExecutableRef, Env,
    MuxedAddress, String, Vec,
};

use crate::adapters::{validate_pq_pubkey, verify_hybrid_auth_core};
use crate::error::AegisError;
use crate::events::{
    emit_auth_deny, emit_bucket_lock, emit_fleet_tick, emit_key_enrolled, emit_mode_adv,
    emit_spend_ok,
};
use crate::muxed::{check_and_record_bucket_spend, compute_domain_digest, validate_muxed_target};
use crate::state::{
    AlgId, BucketCap, DataKey, HybridSignature, MigrationMode, PolicyConfig, SignerSet,
};

#[contract]
pub struct AegisVault;

#[contractimpl]
impl AegisVault {
    #[allow(clippy::too_many_arguments)]
    pub fn init_policy(
        env: Env,
        admin: Address,
        ed25519_pk: BytesN<32>,
        mldsa_alg: AlgId,
        mldsa_pk: Bytes,
        fleet_beacon: Address,
        sunset_ts: u64,
        timelock_ledgers: u32,
    ) -> Result<(), AegisError> {
        if env.storage().instance().has(&DataKey::Policy) {
            return Err(AegisError::AlreadyInitialized);
        }

        validate_pq_pubkey(mldsa_alg, &mldsa_pk)?;

        let config = PolicyConfig {
            admin,
            mode: MigrationMode::HybridInit,
            epoch: 1,
            fleet_beacon,
            pinned_wasm_hash: None,
            sunset_ts,
            timelock_ledgers,
        };
        let fp: BytesN<32> = env.crypto().sha256(&mldsa_pk).into();
        let signers = SignerSet {
            ed25519_pk: Some(ed25519_pk),
            mldsa_alg,
            mldsa_pk,
            slhdsa_slot_pk: None,
        };

        env.storage().instance().set(&DataKey::Policy, &config);
        env.storage().persistent().set(&DataKey::Signers, &signers);

        emit_key_enrolled(&env, mldsa_alg as u32, config.epoch, fp);
        Ok(())
    }

    pub fn enroll_signer(
        env: Env,
        alg_id: AlgId,
        pubkey_bytes: Bytes,
        expected_epoch: u64,
    ) -> Result<u64, AegisError> {
        let mut config = Self::load_policy(&env)?;
        config.admin.require_auth();

        if expected_epoch != config.epoch {
            return Err(AegisError::ErrReplayOrStaleEpoch);
        }

        let mut signers = Self::load_signers(&env)?;
        let fp: BytesN<32> = env.crypto().sha256(&pubkey_bytes).into();

        match alg_id {
            AlgId::Ed25519 => {
                if config.mode >= MigrationMode::PqOnly {
                    return Err(AegisError::ErrModeLocked);
                }
                if pubkey_bytes.len() != 32 {
                    return Err(AegisError::ErrInvalidPayloadLen);
                }
                let mut arr = [0u8; 32];
                pubkey_bytes.copy_into_slice(&mut arr);
                signers.ed25519_pk = Some(BytesN::from_array(&env, &arr));
            }
            AlgId::MlDsa44 | AlgId::MlDsa65 | AlgId::MlDsa87 => {
                validate_pq_pubkey(alg_id, &pubkey_bytes)?;
                signers.mldsa_alg = alg_id;
                signers.mldsa_pk = pubkey_bytes;
            }
            AlgId::SlhDsaPlaceholder => {
                if pubkey_bytes.is_empty() || pubkey_bytes.len() > 128 {
                    return Err(AegisError::ErrInvalidPayloadLen);
                }
                signers.slhdsa_slot_pk = Some(pubkey_bytes);
            }
        }

        config.epoch = config.epoch.saturating_add(1);
        env.storage().instance().set(&DataKey::Policy, &config);
        env.storage().persistent().set(&DataKey::Signers, &signers);

        emit_key_enrolled(&env, alg_id as u32, config.epoch, fp);
        Ok(config.epoch)
    }

    pub fn advance_mode(env: Env, target_mode: MigrationMode) -> Result<MigrationMode, AegisError> {
        let mut config = Self::load_policy(&env)?;
        config.admin.require_auth();

        if (target_mode as u32) <= (config.mode as u32) {
            return Err(AegisError::ErrNonMonotonicMode);
        }

        if target_mode == MigrationMode::SunsetLocked && env.ledger().timestamp() < config.sunset_ts
        {
            return Err(AegisError::ErrSunsetNotReached);
        }

        let prev_mode = config.mode as u32;
        config.mode = target_mode;
        config.epoch = config.epoch.saturating_add(1);

        if target_mode >= MigrationMode::PqOnly {
            let mut signers = Self::load_signers(&env)?;
            signers.ed25519_pk = None;
            env.storage().persistent().set(&DataKey::Signers, &signers);
        }

        env.storage().instance().set(&DataKey::Policy, &config);
        emit_mode_adv(&env, prev_mode, target_mode as u32, config.epoch);
        Ok(target_mode)
    }

    pub fn configure_bucket(
        env: Env,
        mux_id: u64,
        max_per_tx: i128,
        epoch_cap: i128,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();

        if max_per_tx <= 0 || epoch_cap < max_per_tx {
            return Err(AegisError::ErrInvalidAmount);
        }

        let cap = BucketCap {
            max_per_tx,
            epoch_cap,
            spent_in_epoch: 0,
            last_reset_epoch: config.epoch,
            quarantined: false,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Bucket(mux_id), &cap);
        Ok(())
    }

    pub fn freeze_bucket(env: Env, mux_id: u64, reason_code: u32) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();

        let key = DataKey::Bucket(mux_id);
        let mut cap: BucketCap = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(AegisError::ErrBucketNotConfigured)?;
        cap.quarantined = true;
        env.storage().persistent().set(&key, &cap);

        emit_bucket_lock(&env, mux_id, reason_code);
        Ok(())
    }

    pub fn execute_spend(
        env: Env,
        token: Address,
        recipient: MuxedAddress,
        mux_id: u64,
        amount: i128,
        sig: HybridSignature,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        let signers = Self::load_signers(&env)?;

        if sig.mux_id != mux_id {
            return Err(AegisError::ErrMuxMismatch);
        }

        let recipient_addr = validate_muxed_target(&recipient, mux_id)?;
        let digest =
            compute_domain_digest(&env, mux_id, config.epoch, sig.nonce, &sig.payload_hash);

        let nonce_key = DataKey::UsedNonce(digest.clone());
        if env.storage().persistent().has(&nonce_key) {
            return Err(AegisError::ErrReplayOrStaleEpoch);
        }

        verify_hybrid_auth_core(&env, &config, &signers, &digest, &sig)?;
        check_and_record_bucket_spend(&env, mux_id, config.epoch, amount)?;

        env.storage().persistent().set(&nonce_key, &true);

        token::Client::new(&env, &token).transfer(
            &env.current_contract_address(),
            &recipient_addr,
            &amount,
        );

        emit_spend_ok(&env, mux_id, amount, config.epoch, sig.nonce);
        Ok(())
    }

    /// Non-reverting audit probe used to emit durable `v1/auth_deny` telemetry on-chain
    /// when demonstrating blocked attacks, while `execute_spend` and `__check_auth` strictly revert.
    pub fn audit_rejected_attempt(
        env: Env,
        mux_id: u64,
        sig: HybridSignature,
    ) -> Result<u32, AegisError> {
        let config = Self::load_policy(&env)?;
        let signers = Self::load_signers(&env)?;

        if sig.mux_id != mux_id {
            let code = AegisError::ErrMuxMismatch as u32;
            emit_auth_deny(&env, code, mux_id, config.epoch);
            return Ok(code);
        }

        let digest =
            compute_domain_digest(&env, mux_id, config.epoch, sig.nonce, &sig.payload_hash);
        if env
            .storage()
            .persistent()
            .has(&DataKey::UsedNonce(digest.clone()))
        {
            let code = AegisError::ErrReplayOrStaleEpoch as u32;
            emit_auth_deny(&env, code, mux_id, config.epoch);
            return Ok(code);
        }

        match verify_hybrid_auth_core(&env, &config, &signers, &digest, &sig) {
            Ok(()) => Ok(0),
            Err(err) => {
                let code = err as u32;
                emit_auth_deny(&env, code, mux_id, config.epoch);
                Ok(code)
            }
        }
    }

    pub fn veto_fleet_upgrade(
        env: Env,
        proposed_version: u64,
        pin_wasm_hash: BytesN<32>,
    ) -> Result<(), AegisError> {
        let mut config = Self::load_policy(&env)?;
        config.admin.require_auth();

        config.pinned_wasm_hash = Some(pin_wasm_hash);
        env.storage().instance().set(&DataKey::Policy, &config);
        env.storage()
            .persistent()
            .set(&DataKey::VetoedVersion(proposed_version), &true);

        emit_fleet_tick(
            &env,
            symbol_short!("veto"),
            proposed_version,
            env.ledger().sequence(),
        );
        Ok(())
    }

    pub fn apply_fleet_upgrade(
        env: Env,
        proposed_version: u64,
        new_wasm_hash: BytesN<32>,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.fleet_beacon.require_auth();

        if env
            .storage()
            .persistent()
            .has(&DataKey::VetoedVersion(proposed_version))
            || config.pinned_wasm_hash.is_some()
        {
            return Err(AegisError::ErrFleetVetoed);
        }

        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(new_wasm_hash));
        emit_fleet_tick(
            &env,
            symbol_short!("upgraded"),
            proposed_version,
            env.ledger().sequence(),
        );
        Ok(())
    }

    /// Binds this vault to its FleetBeacon's CAP-85 shared executable reference entry (`ExternalRef`).
    pub fn bind_shared_executable(env: Env, tag: String) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        if config.pinned_wasm_hash.is_some() {
            return Err(AegisError::ErrFleetVetoed);
        }

        env.deployer()
            .update_current_contract(ContractExecutable::ExternalRef(ContractExecutableRef {
                owner: config.fleet_beacon,
                tag,
            }));
        emit_fleet_tick(
            &env,
            symbol_short!("shared"),
            config.epoch,
            env.ledger().sequence(),
        );
        Ok(())
    }

    pub fn compute_spend_digest(
        env: Env,
        mux_id: u64,
        policy_epoch: u64,
        nonce: u64,
        payload_hash: BytesN<32>,
    ) -> BytesN<32> {
        compute_domain_digest(&env, mux_id, policy_epoch, nonce, &payload_hash)
    }

    pub fn get_policy(env: Env) -> Result<PolicyConfig, AegisError> {
        Self::load_policy(&env)
    }

    pub fn get_bucket(env: Env, mux_id: u64) -> Result<BucketCap, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::Bucket(mux_id))
            .ok_or(AegisError::ErrBucketNotConfigured)
    }

    pub fn is_version_vetoed(env: Env, proposed_version: u64) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::VetoedVersion(proposed_version))
    }

    fn load_policy(env: &Env) -> Result<PolicyConfig, AegisError> {
        env.storage()
            .instance()
            .get(&DataKey::Policy)
            .ok_or(AegisError::NotInitialized)
    }

    fn load_signers(env: &Env) -> Result<SignerSet, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::Signers)
            .ok_or(AegisError::NotInitialized)
    }
}

#[contractimpl]
impl CustomAccountInterface for AegisVault {
    type Signature = HybridSignature;
    type Error = AegisError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Self::Signature,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        let config = Self::load_policy(&env)?;
        let signers = Self::load_signers(&env)?;
        let raw_digest = BytesN::from_array(&env, &signature_payload.to_array());

        // Bind signature payload into domain-separated digest unless caller signed raw payload directly;
        // enforce muxed bucket & epoch domain separation in __check_auth as well.
        let expected_digest = compute_domain_digest(
            &env,
            signature.mux_id,
            config.epoch,
            signature.nonce,
            &raw_digest,
        );
        let nonce_key = DataKey::UsedNonce(expected_digest.clone());
        if env.storage().persistent().has(&nonce_key) {
            return Err(AegisError::ErrReplayOrStaleEpoch);
        }

        verify_hybrid_auth_core(&env, &config, &signers, &expected_digest, &signature)?;
        env.storage().persistent().set(&nonce_key, &true);
        Ok(())
    }
}

#[cfg(test)]
mod test;
