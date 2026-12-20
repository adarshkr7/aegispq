#![no_std]

pub mod adapters;
pub mod bridge;
pub mod channel_guard;
pub mod error;
pub mod events;
pub mod muxed;
pub mod oracle_guard;
pub mod session;
pub mod state;
pub mod window;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    symbol_short, token, Address, Bytes, BytesN, ContractExecutable, ContractExecutableRef, Env,
    MuxedAddress, String, Vec,
};

use crate::adapters::{validate_pq_pubkey, verify_hybrid_auth_core, verify_mldsa_leg};
use crate::bridge::{
    audit_cross_chain_attempt_inner, build_cctp_hook_data, evaluate_sliding_window,
    execute_cross_chain_bridge_inner, receive_cctp_inbound_inner, sync_cross_chain_policy_inner,
};
use crate::channel_guard::{
    configure_channel_policy_inner, ensure_fleet_and_bucket_active, finish_channel_refund_inner,
    open_inference_channel_inner, reconcile_closed_channel_inner, start_channel_reclaim_inner,
    top_up_inference_channel_inner, BeaconVaultState, FleetBeaconViewClient, BUCKET_INFERENCE_ID,
};
use crate::error::AegisError;
use crate::events::{
    emit_auth_deny, emit_bucket_dep, emit_bucket_lock, emit_bucket_loss, emit_fleet_tick,
    emit_gov_sealed, emit_key_enrolled, emit_mode_adv, emit_oracle_chk, emit_spend_ok,
};
use crate::muxed::{
    check_and_record_bucket_spend, check_bucket_cap_read_only, compute_bridge_payload_hash,
    compute_channel_open_payload_hash, compute_channel_topup_payload_hash,
    compute_domain_digest_v2, compute_key_possession_digest, compute_policy_sync_payload_hash,
    compute_spend_payload_hash, credit_bucket_balance, debit_bucket_balance, get_bucket_balance,
    get_total_allocated_balance, load_open_bucket, mark_nonce_used, validate_muxed_target,
    validate_sig_window, verify_vault_outflow_delta, write_off_bucket_shortfall,
    DOMAIN_TAG_ACTION_AUTH, DOMAIN_TAG_CHECK_AUTH,
};
use crate::oracle_guard::{check_oracle_guard_if_configured, validate_oracle_policy_config};
use crate::session::{enroll_session_key_inner, revoke_session_key_inner};
use crate::state::{
    extend_instance_ttl, extend_persistent_ttl, set_persistent_extended, AgentSessionKey, AlgId,
    BridgeRail, BucketCap, ChannelFundingPolicy, ChannelRecord, CrossChainPolicy, DataKey,
    HybridSignature, MigrationMode, OracleGuardPolicy, PauseOverride, PolicyConfig, SignerSet,
    SlidingWindowState, UpgradeConsent, GOVERNANCE_MUX_ID, MAX_PAUSE_OVERRIDE_LEDGERS,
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
        is_demo_fault_only: bool,
    ) -> Result<(), AegisError> {
        if env.storage().instance().has(&DataKey::Policy) {
            return Err(AegisError::AlreadyInitialized);
        }
        admin.require_auth();

        validate_pq_pubkey(mldsa_alg, &mldsa_pk)?;

        let config = PolicyConfig {
            admin,
            mode: MigrationMode::HybridInit,
            epoch: 1,
            fleet_beacon,
            sunset_ts,
            timelock_ledgers,
            is_demo_fault_only,
            oracle_configured: false,
        };
        let fp: BytesN<32> = env.crypto().sha256(&mldsa_pk).into();
        let signers = SignerSet {
            ed25519_pk: Some(ed25519_pk),
            mldsa_alg,
            mldsa_pk,
        };

        env.storage().instance().set(&DataKey::Policy, &config);
        extend_instance_ttl(&env);
        set_persistent_extended(&env, &DataKey::Signers, &signers);

        emit_key_enrolled(&env, mldsa_alg as u32, config.epoch, fp);
        Ok(())
    }

    /// Replaces one signing key. `possession_sig` is the new key's own signature over
    /// `compute_key_possession_digest`: a mistyped key would otherwise lock the vault for good.
    pub fn enroll_signer(
        env: Env,
        alg_id: AlgId,
        pubkey_bytes: Bytes,
        expected_epoch: u64,
        possession_sig: Bytes,
    ) -> Result<u64, AegisError> {
        let mut config = Self::load_policy(&env)?;
        config.admin.require_auth();

        if expected_epoch != config.epoch {
            return Err(AegisError::ErrReplayOrStaleEpoch);
        }

        let mut signers = Self::load_signers(&env)?;
        let fp: BytesN<32> = env.crypto().sha256(&pubkey_bytes).into();
        config.epoch = config.epoch.saturating_add(1);
        let possession = compute_key_possession_digest(&env, alg_id, &pubkey_bytes, config.epoch);

        match alg_id {
            AlgId::Ed25519 => {
                if config.mode >= MigrationMode::PqOnly {
                    return Err(AegisError::ErrModeLocked);
                }
                let pk: BytesN<32> = pubkey_bytes
                    .try_into()
                    .map_err(|_| AegisError::ErrInvalidPayloadLen)?;
                let sig: BytesN<64> = possession_sig
                    .try_into()
                    .map_err(|_| AegisError::ErrInvalidPayloadLen)?;
                env.crypto().ed25519_verify(&pk, &possession.into(), &sig);
                signers.ed25519_pk = Some(pk);
            }
            _ => {
                verify_mldsa_leg(&env, alg_id, &pubkey_bytes, &possession, &possession_sig)?;
                signers.mldsa_alg = alg_id;
                signers.mldsa_pk = pubkey_bytes;
            }
        }

        env.storage().instance().set(&DataKey::Policy, &config);
        extend_instance_ttl(&env);
        set_persistent_extended(&env, &DataKey::Signers, &signers);

        emit_key_enrolled(&env, alg_id as u32, config.epoch, fp);
        Ok(config.epoch)
    }

    /// Moves the vault forward through the migration modes; it can never move back.
    ///
    /// Entering `HybridEnforced` or later also seals governance: the bootstrap admin is replaced
    /// by the vault's own hybrid quorum, so no classical key can re-key or re-configure the vault
    /// afterwards. The quorum must co-sign this call under the new mode and epoch, which proves
    /// the ML-DSA key is usable before the bootstrap admin loses control.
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
            set_persistent_extended(&env, &DataKey::Signers, &signers);
        } else {
            extend_persistent_ttl(&env, &DataKey::Signers);
        }

        let epoch = config.epoch;
        env.storage().instance().set(&DataKey::Policy, &config);
        extend_instance_ttl(&env);
        Self::seal_governance_if_needed(&env, config)?;
        emit_mode_adv(&env, prev_mode, target_mode as u32, epoch);
        Ok(target_mode)
    }

    /// Seals governance on a vault that reached `HybridEnforced` before sealing was automatic.
    /// Both the current admin and the hybrid quorum must authorize. No-op if already sealed.
    pub fn seal_governance(env: Env) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        if config.mode < MigrationMode::HybridEnforced {
            return Err(AegisError::ErrInvalidQuorum);
        }
        Self::seal_governance_if_needed(&env, config)
    }

    /// True once only the vault's own hybrid quorum can administer it.
    pub fn is_governance_sealed(env: Env) -> Result<bool, AegisError> {
        let config = Self::load_policy_read_only(&env)?;
        Ok(config.admin == env.current_contract_address())
    }

    /// Creates a bucket for one token, or changes its limits. `window_cap` is the most that may
    /// leave in any `window_ledgers` consecutive ledgers. Spend already in the window still counts
    /// after a change, and only an empty bucket can switch to another token.
    pub fn configure_bucket(
        env: Env,
        mux_id: u64,
        token: Address,
        max_per_tx: i128,
        window_cap: i128,
        window_ledgers: u32,
        require_muxed_recipient: bool,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();

        if max_per_tx <= 0 || window_cap < max_per_tx || window_ledgers == 0 {
            return Err(AegisError::ErrInvalidAmount);
        }

        let key = DataKey::Bucket(mux_id);
        let cap = match env.storage().persistent().get::<_, BucketCap>(&key) {
            Some(mut prev) => {
                if prev.token == token {
                    prev.window = window::roll(&env, &prev.window, window_ledgers)?;
                } else if get_bucket_balance(&env, mux_id, &prev.token) == 0 {
                    prev.token = token;
                    prev.window = window::empty(&env, window_ledgers);
                } else {
                    return Err(AegisError::ErrTokenMismatch);
                }
                prev.max_per_tx = max_per_tx;
                prev.window_cap = window_cap;
                prev.require_muxed_recipient = require_muxed_recipient;
                prev
            }
            None => BucketCap {
                token,
                max_per_tx,
                window_cap,
                window: window::empty(&env, window_ledgers),
                quarantined: false,
                require_muxed_recipient,
            },
        };
        set_persistent_extended(&env, &key, &cap);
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
        set_persistent_extended(&env, &key, &cap);

        emit_bucket_lock(&env, mux_id, reason_code);
        Ok(())
    }

    pub fn unfreeze_bucket(env: Env, mux_id: u64) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();

        let key = DataKey::Bucket(mux_id);
        let mut cap: BucketCap = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(AegisError::ErrBucketNotConfigured)?;
        cap.quarantined = false;
        set_persistent_extended(&env, &key, &cap);
        Ok(())
    }

    /// Lets quorum-signed payments proceed through a fleet pause until `until_ledger`, at most
    /// about 30 days away. A past ledger ends the override. Only a sealed vault can use this:
    /// before that, the override itself would rest on a classical key.
    pub fn override_fleet_pause(env: Env, until_ledger: u32) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        if config.admin != env.current_contract_address() {
            return Err(AegisError::ErrInvalidQuorum);
        }
        let now = env.ledger().sequence();
        if until_ledger <= now {
            env.storage().instance().remove(&DataKey::PauseOverride);
        } else if until_ledger - now > MAX_PAUSE_OVERRIDE_LEDGERS {
            return Err(AegisError::ErrInvalidAmount);
        } else {
            env.storage().instance().set(
                &DataKey::PauseOverride,
                &PauseOverride {
                    until_ledger,
                    epoch: config.epoch,
                },
            );
        }
        emit_fleet_tick(&env, symbol_short!("override"), config.epoch, until_ledger);
        Ok(())
    }

    /// Authenticated deposit path into a specific CAP-84 bucket's per-token balance ledger.
    pub fn deposit_to_bucket(
        env: Env,
        mux_id: u64,
        token: Address,
        from: Address,
        amount: i128,
    ) -> Result<i128, AegisError> {
        let config = Self::load_policy(&env)?;
        if config.is_demo_fault_only {
            return Err(AegisError::ErrInvalidOracleConfig);
        }
        from.require_auth();
        if amount <= 0 {
            return Err(AegisError::ErrInvalidAmount);
        }

        load_open_bucket(&env, mux_id, &token)?;

        let vault_addr = env.current_contract_address();
        let tc = token::Client::new(&env, &token);
        let before = tc.balance(&vault_addr);
        tc.transfer(&from, &vault_addr, &amount);
        let after = tc.balance(&vault_addr);
        let delta = after
            .checked_sub(before)
            .ok_or(AegisError::ErrInvalidAmount)?;
        if delta <= 0 {
            return Err(AegisError::ErrInvalidAmount);
        }

        let new_bal = credit_bucket_balance(&env, mux_id, &token, delta)?;
        extend_persistent_ttl(&env, &DataKey::Bucket(mux_id));
        emit_bucket_dep(&env, mux_id, token, delta);
        Ok(new_bal)
    }

    /// Explicitly allocates pre-existing or unsolicited vault tokens (`actual - total_allocated`)
    /// to a configured bucket. Unsolicited direct transfers are never credited silently.
    pub fn allocate_unallocated_to_bucket(
        env: Env,
        mux_id: u64,
        token: Address,
        amount: i128,
    ) -> Result<i128, AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        if config.is_demo_fault_only {
            return Err(AegisError::ErrInvalidOracleConfig);
        }
        load_open_bucket(&env, mux_id, &token)?;

        let new_bal = credit_bucket_balance(&env, mux_id, &token, amount)?;
        extend_persistent_ttl(&env, &DataKey::Bucket(mux_id));
        emit_bucket_dep(&env, mux_id, token, amount);
        Ok(new_bal)
    }

    /// Books a loss after an issuer clawback, when buckets claim more than the vault holds.
    /// Until it is booked every payment in that token fails, so the quorum decides which bucket
    /// bears it. Cannot remove more than the shortfall.
    pub fn write_off_shortfall(
        env: Env,
        mux_id: u64,
        token: Address,
        amount: i128,
    ) -> Result<i128, AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        let new_bal = write_off_bucket_shortfall(&env, mux_id, &token, amount)?;
        emit_bucket_loss(&env, mux_id, token, amount);
        Ok(new_bal)
    }

    pub fn get_bucket_balance(env: Env, mux_id: u64, token: Address) -> i128 {
        get_bucket_balance(&env, mux_id, &token)
    }

    pub fn get_total_allocated(env: Env, token: Address) -> i128 {
        get_total_allocated_balance(&env, &token)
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
        if config.is_demo_fault_only {
            return Err(AegisError::ErrInvalidOracleConfig);
        }

        if sig.mux_id != mux_id {
            return Err(AegisError::ErrMuxMismatch);
        }

        ensure_fleet_and_bucket_active(&env, &config, mux_id, true)?;

        // When Bucket #103 has ChannelPolicy configured, enforce that #103 funds
        // can only flow to allowlisted channel recipients via open/top_up.
        if mux_id == BUCKET_INFERENCE_ID && env.storage().persistent().has(&DataKey::ChannelPolicy)
        {
            return Err(AegisError::ErrChannelActive);
        }

        let bucket: BucketCap = env
            .storage()
            .persistent()
            .get(&DataKey::Bucket(mux_id))
            .ok_or(AegisError::ErrBucketNotConfigured)?;
        let recipient_addr =
            validate_muxed_target(&recipient, mux_id, bucket.require_muxed_recipient)?;

        check_bucket_cap_read_only(&env, mux_id, &token, amount)?;
        if get_bucket_balance(&env, mux_id, &token) < amount {
            return Err(AegisError::ErrInsufficientBucketBalance);
        }

        let cc_opt: Option<CrossChainPolicy> = env
            .storage()
            .persistent()
            .get(&DataKey::CrossChainPolicy(mux_id));
        if let Some(ref cc_policy) = cc_opt {
            let _ = evaluate_sliding_window(&env, mux_id, cc_policy, amount, false)?;
        }

        let rem_ttl = validate_sig_window(&env, &sig)?;
        let expected_payload_hash =
            compute_spend_payload_hash(&env, &token, &recipient, mux_id, amount);
        if sig.payload_hash != expected_payload_hash {
            return Err(AegisError::ErrInvalidActionPayload);
        }

        let digest = compute_domain_digest_v2(
            &env,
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

        verify_hybrid_auth_core(&env, &config, &signers, &digest, &sig)?;

        mark_nonce_used(&env, &digest, rem_ttl);
        check_and_record_bucket_spend(&env, mux_id, &token, amount)?;
        if let Some(ref cc_policy) = cc_opt {
            let _ = evaluate_sliding_window(&env, mux_id, cc_policy, amount, true)?;
        }
        debit_bucket_balance(&env, mux_id, &token, amount)?;

        let vault_addr = env.current_contract_address();
        let before_bal = token::Client::new(&env, &token).balance(&vault_addr);
        token::Client::new(&env, &token).transfer(&vault_addr, &recipient_addr, &amount);
        verify_vault_outflow_delta(&env, &token, before_bal, amount)?;

        emit_spend_ok(&env, mux_id, amount, config.epoch, sig.nonce);
        Ok(())
    }

    /// Strictly read-only audit probe used to emit `v1/auth_deny` telemetry on blocked
    /// spend attempts without modifying balances, quotas, nonces, or policy storage.
    pub fn audit_rejected_attempt(
        env: Env,
        token: Address,
        recipient: MuxedAddress,
        mux_id: u64,
        amount: i128,
        sig: HybridSignature,
    ) -> Result<u32, AegisError> {
        let config = Self::load_policy(&env)?;
        let signers = Self::load_signers(&env)?;

        let check = (|| -> Result<(), AegisError> {
            if sig.mux_id != mux_id {
                return Err(AegisError::ErrMuxMismatch);
            }
            ensure_fleet_and_bucket_active(&env, &config, mux_id, true)?;
            let bucket: BucketCap = env
                .storage()
                .persistent()
                .get(&DataKey::Bucket(mux_id))
                .ok_or(AegisError::ErrBucketNotConfigured)?;
            let _ = validate_muxed_target(&recipient, mux_id, bucket.require_muxed_recipient)?;
            check_bucket_cap_read_only(&env, mux_id, &token, amount)?;
            let _ = validate_sig_window(&env, &sig)?;
            let expected_payload_hash =
                compute_spend_payload_hash(&env, &token, &recipient, mux_id, amount);
            if sig.payload_hash != expected_payload_hash {
                return Err(AegisError::ErrInvalidActionPayload);
            }
            let digest = compute_domain_digest_v2(
                &env,
                DOMAIN_TAG_ACTION_AUTH,
                mux_id,
                config.epoch,
                sig.nonce,
                sig.valid_until_ledger,
                &expected_payload_hash,
            );
            if env
                .storage()
                .persistent()
                .has(&DataKey::UsedNonce(digest.clone()))
            {
                return Err(AegisError::ErrReplayOrStaleEpoch);
            }
            verify_hybrid_auth_core(&env, &config, &signers, &digest, &sig)
        })();

        match check {
            Ok(()) => Ok(0),
            Err(err) => {
                let code = err as u32;
                emit_auth_deny(&env, code, mux_id, config.epoch);
                Ok(code)
            }
        }
    }

    /// Refuses one fleet version and withdraws any consent to it. `approve_fleet_upgrade` for the
    /// same version lifts the veto; other versions are unaffected.
    pub fn veto_fleet_upgrade(env: Env, proposed_version: u64) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();

        set_persistent_extended(&env, &DataKey::VetoedVersion(proposed_version), &true);
        env.storage()
            .persistent()
            .remove(&DataKey::ApprovedUpgrade(proposed_version));

        emit_fleet_tick(
            &env,
            symbol_short!("veto"),
            proposed_version,
            env.ledger().sequence(),
        );
        Ok(())
    }

    /// Records the vault quorum's consent to one fleet upgrade (exact version and WASM hash).
    /// Required from `HybridEnforced` on, because the beacon admin is a classical account.
    /// Void after the policy epoch changes, so consent given before sealing does not survive it.
    pub fn approve_fleet_upgrade(
        env: Env,
        proposed_version: u64,
        wasm_hash: BytesN<32>,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        env.storage()
            .persistent()
            .remove(&DataKey::VetoedVersion(proposed_version));
        set_persistent_extended(
            &env,
            &DataKey::ApprovedUpgrade(proposed_version),
            &UpgradeConsent {
                wasm_hash,
                epoch: config.epoch,
            },
        );
        emit_fleet_tick(
            &env,
            symbol_short!("approved"),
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

        // When invoked by FleetBeacon::dispatch_vault_upgrades, FleetBeacon has already verified
        // registration, pause, timelock, and beacon-side veto/pinning; avoid calling back into
        // FleetBeacon (cross-contract reentrancy is forbidden by Soroban) while enforcing local vetoes.
        if env
            .storage()
            .persistent()
            .has(&DataKey::VetoedVersion(proposed_version))
        {
            return Err(AegisError::ErrFleetVetoed);
        }

        if config.mode >= MigrationMode::HybridEnforced {
            let consent_key = DataKey::ApprovedUpgrade(proposed_version);
            let approved: Option<UpgradeConsent> = env.storage().persistent().get(&consent_key);
            let required = UpgradeConsent {
                wasm_hash: new_wasm_hash.clone(),
                epoch: config.epoch,
            };
            if approved != Some(required) {
                return Err(AegisError::ErrUpgradeNotApproved);
            }
            env.storage().persistent().remove(&consent_key);
        }

        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(new_wasm_hash));
        extend_instance_ttl(&env);
        emit_fleet_tick(
            &env,
            symbol_short!("upgraded"),
            proposed_version,
            env.ledger().sequence(),
        );
        Ok(())
    }

    /// Binds this vault to its FleetBeacon's CAP-85 shared executable reference entry (`ExternalRef`).
    ///
    /// Only available before `HybridEnforced`: the reference owner can change the code at any
    /// time, which would let the beacon's classical admin bypass the vault quorum.
    pub fn bind_shared_executable(env: Env, tag: String) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        if config.mode >= MigrationMode::HybridEnforced {
            return Err(AegisError::ErrModeLocked);
        }

        let vs: BeaconVaultState = FleetBeaconViewClient::new(&env, &config.fleet_beacon)
            .try_get_vault_state(&env.current_contract_address())
            .map_err(|_| AegisError::ErrFleetVetoed)?
            .map_err(|_| AegisError::ErrFleetVetoed)?;
        if !vs.registered || vs.paused || vs.pinned_wasm_hash.is_some() {
            return Err(AegisError::ErrFleetVetoed);
        }

        env.storage()
            .instance()
            .set(&DataKey::SharedExecutable, &true);
        env.deployer()
            .update_current_contract(ContractExecutable::ExternalRef(ContractExecutableRef {
                owner: config.fleet_beacon,
                tag,
            }));
        extend_instance_ttl(&env);
        emit_fleet_tick(
            &env,
            symbol_short!("shared"),
            config.epoch,
            env.ledger().sequence(),
        );
        Ok(())
    }

    /// Proactively renews instance and critical persistent storage TTLs without altering state,
    /// including `ApprovedChannel` recovery records and `UsedCommitmentKey` for the active channel.
    pub fn bump_vault_ttl(
        env: Env,
        mux_ids: Vec<u64>,
        tokens: Vec<Address>,
    ) -> Result<(), AegisError> {
        let _ = Self::load_policy(&env)?;
        extend_instance_ttl(&env);
        extend_persistent_ttl(&env, &DataKey::Signers);
        extend_persistent_ttl(&env, &DataKey::ChannelPolicy);
        extend_persistent_ttl(&env, &DataKey::OraclePolicy);

        if let Some(ch_pol) = env
            .storage()
            .persistent()
            .get::<_, ChannelFundingPolicy>(&DataKey::ChannelPolicy)
        {
            if let Some(active_ch) = ch_pol.active_channel {
                let rec_key = DataKey::ApprovedChannel(active_ch);
                extend_persistent_ttl(&env, &rec_key);
                if let Some(rec) = env.storage().persistent().get::<_, ChannelRecord>(&rec_key) {
                    extend_persistent_ttl(&env, &DataKey::UsedCommitmentKey(rec.commitment_key));
                }
            }
        }

        for mux_id in mux_ids.iter() {
            extend_persistent_ttl(&env, &DataKey::Bucket(mux_id));
            extend_persistent_ttl(&env, &DataKey::CrossChainPolicy(mux_id));
            extend_persistent_ttl(&env, &DataKey::SlidingWindow(mux_id));
            for tok in tokens.iter() {
                extend_persistent_ttl(&env, &DataKey::BucketBalance(mux_id, tok.clone()));
                extend_persistent_ttl(&env, &DataKey::TotalAllocatedBalance(tok));
            }
        }
        Ok(())
    }

    /// Renews TTL on explicit `ApprovedChannel` recovery records and their commitment-key tombstones.
    pub fn bump_channel_ttl(env: Env, channels: Vec<Address>) -> Result<(), AegisError> {
        let _ = Self::load_policy(&env)?;
        extend_persistent_ttl(&env, &DataKey::ChannelPolicy);
        for ch in channels.iter() {
            let rec_key = DataKey::ApprovedChannel(ch);
            extend_persistent_ttl(&env, &rec_key);
            if let Some(rec) = env.storage().persistent().get::<_, ChannelRecord>(&rec_key) {
                extend_persistent_ttl(&env, &DataKey::UsedCommitmentKey(rec.commitment_key));
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Canonical Payload Hash & Auth Digest Helpers (View Functions)
    // -------------------------------------------------------------------------

    pub fn compute_spend_payload_hash(
        env: Env,
        token: Address,
        recipient: MuxedAddress,
        mux_id: u64,
        amount: i128,
    ) -> BytesN<32> {
        compute_spend_payload_hash(&env, &token, &recipient, mux_id, amount)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compute_chan_open_payload_hash(
        env: Env,
        token: Address,
        channel_factory: Address,
        salt: BytesN<32>,
        to: Address,
        commitment_key: BytesN<32>,
        initial_deposit: i128,
        refund_waiting_period: u32,
        mux_id: u64,
        session_key_pk: Option<BytesN<32>>,
    ) -> BytesN<32> {
        compute_channel_open_payload_hash(
            &env,
            &token,
            &channel_factory,
            &salt,
            &to,
            &commitment_key,
            initial_deposit,
            refund_waiting_period,
            mux_id,
            &session_key_pk,
        )
    }

    pub fn compute_chan_topup_payload_hash(
        env: Env,
        channel_addr: Address,
        token: Address,
        additional_amount: i128,
        mux_id: u64,
        session_key_pk: Option<BytesN<32>>,
    ) -> BytesN<32> {
        compute_channel_topup_payload_hash(
            &env,
            &channel_addr,
            &token,
            additional_amount,
            mux_id,
            &session_key_pk,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compute_bridge_payload_hash(
        env: Env,
        rail: BridgeRail,
        burn_token: Address,
        amount: i128,
        max_fee: i128,
        destination_domain: u32,
        recipient_hash: BytesN<32>,
        mux_id: u64,
        policy_epoch: u64,
        nonce: u64,
        session_key_pk: Option<BytesN<32>>,
    ) -> BytesN<32> {
        let vault_addr = env.current_contract_address();
        let dest_caller = BytesN::from_array(&env, &[0u8; 32]);
        let hook_data = build_cctp_hook_data(&env, &vault_addr, mux_id, policy_epoch, nonce);
        compute_bridge_payload_hash(
            &env,
            rail,
            &burn_token,
            amount,
            max_fee,
            destination_domain,
            &recipient_hash,
            &dest_caller,
            &hook_data,
            mux_id,
            &session_key_pk,
        )
    }

    pub fn compute_sync_payload_hash(
        env: Env,
        endpoint: Address,
        dst_eid: u32,
        policy_hash: BytesN<32>,
        options: Bytes,
        mux_id: u64,
        session_key_pk: Option<BytesN<32>>,
    ) -> BytesN<32> {
        compute_policy_sync_payload_hash(
            &env,
            &endpoint,
            dst_eid,
            &policy_hash,
            &options,
            mux_id,
            &session_key_pk,
        )
    }

    pub fn compute_auth_digest(
        env: Env,
        mux_id: u64,
        policy_epoch: u64,
        nonce: u64,
        valid_until_ledger: u32,
        payload_hash: BytesN<32>,
    ) -> BytesN<32> {
        compute_domain_digest_v2(
            &env,
            DOMAIN_TAG_ACTION_AUTH,
            mux_id,
            policy_epoch,
            nonce,
            valid_until_ledger,
            &payload_hash,
        )
    }

    /// The digest a key must sign to be enrolled in the current epoch.
    pub fn compute_possession_digest(
        env: Env,
        alg_id: AlgId,
        pubkey_bytes: Bytes,
    ) -> Result<BytesN<32>, AegisError> {
        let next_epoch = Self::load_policy_read_only(&env)?.epoch.saturating_add(1);
        Ok(compute_key_possession_digest(
            &env,
            alg_id,
            &pubkey_bytes,
            next_epoch,
        ))
    }

    pub fn compute_check_auth_digest(
        env: Env,
        mux_id: u64,
        policy_epoch: u64,
        nonce: u64,
        valid_until_ledger: u32,
        payload_hash: BytesN<32>,
    ) -> BytesN<32> {
        compute_domain_digest_v2(
            &env,
            DOMAIN_TAG_CHECK_AUTH,
            mux_id,
            policy_epoch,
            nonce,
            valid_until_ledger,
            &payload_hash,
        )
    }

    pub fn get_policy(env: Env) -> Result<PolicyConfig, AegisError> {
        Self::load_policy_read_only(&env)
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

    // -------------------------------------------------------------------------
    // Gate 1 (Primary): MPP One-Way-Channel Governance (Bucket #103)
    // -------------------------------------------------------------------------

    pub fn configure_channel_policy(
        env: Env,
        token: Address,
        channel_factory: Address,
        allowed_recipients: Vec<Address>,
        budget_ceiling: i128,
        refund_waiting_period: u32,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        configure_channel_policy_inner(
            &env,
            token,
            channel_factory,
            allowed_recipients,
            budget_ceiling,
            refund_waiting_period,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_inference_channel(
        env: Env,
        salt: BytesN<32>,
        to: Address,
        commitment_key: BytesN<32>,
        initial_deposit: i128,
        sig: HybridSignature,
        session_key_pk: Option<BytesN<32>>,
    ) -> Result<Address, AegisError> {
        let config = Self::load_policy(&env)?;
        let signers = Self::load_signers(&env)?;
        open_inference_channel_inner(
            &env,
            &config,
            &signers,
            salt,
            to,
            commitment_key,
            initial_deposit,
            &sig,
            session_key_pk,
        )
    }

    pub fn top_up_inference_channel(
        env: Env,
        channel_addr: Address,
        additional_amount: i128,
        sig: HybridSignature,
        session_key_pk: Option<BytesN<32>>,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        let signers = Self::load_signers(&env)?;
        top_up_inference_channel_inner(
            &env,
            &config,
            &signers,
            channel_addr,
            additional_amount,
            &sig,
            session_key_pk,
        )
    }

    pub fn start_channel_reclaim(env: Env, channel_addr: Address) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        start_channel_reclaim_inner(&env, channel_addr)
    }

    pub fn finish_channel_refund(env: Env, channel_addr: Address) -> Result<i128, AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        finish_channel_refund_inner(&env, channel_addr)
    }

    pub fn reconcile_closed_channel(env: Env, channel_addr: Address) -> Result<i128, AegisError> {
        reconcile_closed_channel_inner(&env, channel_addr)
    }

    pub fn get_channel_policy(env: Env) -> Result<ChannelFundingPolicy, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::ChannelPolicy)
            .ok_or(AegisError::ErrBucketNotConfigured)
    }

    pub fn get_channel_record(
        env: Env,
        channel_addr: Address,
    ) -> Result<ChannelRecord, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::ApprovedChannel(channel_addr))
            .ok_or(AegisError::ErrChannelNotFound)
    }

    pub fn get_channel_exposure(env: Env) -> Result<i128, AegisError> {
        let policy: ChannelFundingPolicy = env
            .storage()
            .persistent()
            .get(&DataKey::ChannelPolicy)
            .ok_or(AegisError::ErrBucketNotConfigured)?;
        Ok(policy.active_channel_exposure)
    }

    // -------------------------------------------------------------------------
    // Gate 2: App-Layer P27 Session Keys & Cross-Chain Treasury Router (#102)
    // -------------------------------------------------------------------------

    pub fn enroll_session_key(
        env: Env,
        mux_id: u64,
        pubkey: BytesN<32>,
        valid_until_ledger: u32,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        let signers = Self::load_signers(&env)?;
        enroll_session_key_inner(
            &env,
            config.epoch,
            &signers,
            mux_id,
            pubkey,
            valid_until_ledger,
        )
    }

    pub fn revoke_session_key(env: Env, pubkey: BytesN<32>) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        revoke_session_key_inner(&env, &pubkey)
    }

    pub fn get_session_key(env: Env, pubkey: BytesN<32>) -> Result<AgentSessionKey, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::SessionKey(pubkey))
            .ok_or(AegisError::ErrUnauthorized)
    }

    pub fn configure_cross_chain(
        env: Env,
        mux_id: u64,
        policy: CrossChainPolicy,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        config.admin.require_auth();
        if config.is_demo_fault_only {
            return Err(AegisError::ErrInvalidOracleConfig);
        }
        if !env.storage().persistent().has(&DataKey::Bucket(mux_id)) {
            return Err(AegisError::ErrBucketNotConfigured);
        }
        if policy.window_ledgers == 0
            || policy.max_per_tx <= 0
            || policy.window_cap < policy.max_per_tx
            || policy.pq_escalation_threshold < 0
        {
            return Err(AegisError::ErrInvalidAmount);
        }
        if policy.allowed_domains.is_empty() {
            return Err(AegisError::ErrDomainDenied);
        }
        if policy.allowed_recipients.is_empty() {
            return Err(AegisError::ErrRecipientDenied);
        }
        let zero_32 = BytesN::from_array(&env, &[0u8; 32]);
        for r in policy.allowed_recipients.iter() {
            if r == zero_32 {
                return Err(AegisError::ErrRecipientDenied);
            }
        }

        let win_key = DataKey::SlidingWindow(mux_id);
        if !env.storage().persistent().has(&win_key) {
            set_persistent_extended(&env, &win_key, &window::empty(&env, policy.window_ledgers));
        } else {
            extend_persistent_ttl(&env, &win_key);
        }
        set_persistent_extended(&env, &DataKey::CrossChainPolicy(mux_id), &policy);
        Ok(())
    }

    pub fn get_cross_chain_policy(env: Env, mux_id: u64) -> Result<CrossChainPolicy, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::CrossChainPolicy(mux_id))
            .ok_or(AegisError::ErrBucketNotConfigured)
    }

    pub fn get_sliding_window(env: Env, mux_id: u64) -> Result<SlidingWindowState, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::SlidingWindow(mux_id))
            .ok_or(AegisError::ErrBucketNotConfigured)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_cross_chain_bridge(
        env: Env,
        rail: BridgeRail,
        mux_id: u64,
        destination_domain: u32,
        recipient_hash: BytesN<32>,
        burn_token: Address,
        amount: i128,
        max_fee: i128,
        sig: HybridSignature,
        session_key_pk: Option<BytesN<32>>,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        let signers = Self::load_signers(&env)?;
        execute_cross_chain_bridge_inner(
            &env,
            &config,
            &signers,
            rail,
            mux_id,
            destination_domain,
            recipient_hash,
            burn_token,
            amount,
            max_fee,
            &sig,
            session_key_pk,
        )
    }

    pub fn receive_cctp_inbound(
        env: Env,
        mux_id: u64,
        token: Address,
        message: Bytes,
        attestation: Bytes,
    ) -> Result<i128, AegisError> {
        let config = Self::load_policy(&env)?;
        receive_cctp_inbound_inner(&env, &config, mux_id, token, message, attestation)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_cross_chain_policy(
        env: Env,
        mux_id: u64,
        dst_eid: u32,
        policy_hash: BytesN<32>,
        options: Bytes,
        sig: HybridSignature,
        session_key_pk: Option<BytesN<32>>,
    ) -> Result<(), AegisError> {
        let config = Self::load_policy(&env)?;
        let signers = Self::load_signers(&env)?;
        sync_cross_chain_policy_inner(
            &env,
            &config,
            &signers,
            mux_id,
            dst_eid,
            policy_hash,
            options,
            &sig,
            session_key_pk,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn audit_cross_chain_attempt(
        env: Env,
        rail: BridgeRail,
        mux_id: u64,
        destination_domain: u32,
        recipient_hash: BytesN<32>,
        burn_token: Address,
        amount: i128,
        max_fee: i128,
        sig: HybridSignature,
        session_key_pk: Option<BytesN<32>>,
    ) -> Result<u32, AegisError> {
        let config = Self::load_policy_read_only(&env)?;
        let signers = Self::load_signers_read_only(&env)?;
        Ok(audit_cross_chain_attempt_inner(
            &env,
            &config,
            &signers,
            rail,
            mux_id,
            destination_domain,
            recipient_hash,
            burn_token,
            amount,
            max_fee,
            &sig,
            session_key_pk,
        ))
    }

    // -------------------------------------------------------------------------
    // Gate 3A: Oracle Market Circuit Breaker
    // -------------------------------------------------------------------------

    pub fn configure_oracle_guard(env: Env, policy: OracleGuardPolicy) -> Result<(), AegisError> {
        let mut config = Self::load_policy(&env)?;
        config.admin.require_auth();
        validate_oracle_policy_config(&env, config.is_demo_fault_only, &policy)?;

        config.oracle_configured = policy.enabled;
        env.storage().instance().set(&DataKey::Policy, &config);
        extend_instance_ttl(&env);
        set_persistent_extended(&env, &DataKey::OraclePolicy, &policy);
        Ok(())
    }

    pub fn get_oracle_guard(env: Env) -> Result<OracleGuardPolicy, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::OraclePolicy)
            .ok_or(AegisError::ErrBucketNotConfigured)
    }

    pub fn probe_oracle_guard(env: Env) -> Result<u32, AegisError> {
        let config = Self::load_policy_read_only(&env)?;
        let policy: Option<OracleGuardPolicy> =
            env.storage().persistent().get(&DataKey::OraclePolicy);
        if policy.is_none() && !config.oracle_configured {
            return Err(AegisError::ErrBucketNotConfigured);
        }
        match check_oracle_guard_if_configured(&env, &config, policy) {
            Ok(Some((p1, p2, bps))) => {
                emit_oracle_chk(&env, true, 0, p1, p2, bps);
                Ok(0)
            }
            Ok(None) => Ok(0),
            Err(err) => {
                let code = err as u32;
                emit_oracle_chk(&env, false, code, 0, 0, 0);
                Ok(code)
            }
        }
    }

    /// Hands administration to the vault's own quorum. The caller must already have authorized
    /// the current admin and stored the mode/epoch the quorum signs under.
    fn seal_governance_if_needed(env: &Env, mut config: PolicyConfig) -> Result<(), AegisError> {
        let vault_addr = env.current_contract_address();
        if config.mode < MigrationMode::HybridEnforced || config.admin == vault_addr {
            return Ok(());
        }
        if env.storage().instance().has(&DataKey::SharedExecutable) {
            return Err(AegisError::ErrSharedExecutableBound);
        }
        // Routes through `__check_auth`, which reads the stored mode and epoch.
        vault_addr.require_auth();

        let previous_admin = config.admin;
        let epoch = config.epoch;
        config.admin = vault_addr;
        env.storage().instance().set(&DataKey::Policy, &config);
        emit_gov_sealed(env, previous_admin, epoch);
        Ok(())
    }

    fn load_policy_read_only(env: &Env) -> Result<PolicyConfig, AegisError> {
        env.storage()
            .instance()
            .get(&DataKey::Policy)
            .ok_or(AegisError::NotInitialized)
    }

    fn load_signers_read_only(env: &Env) -> Result<SignerSet, AegisError> {
        env.storage()
            .persistent()
            .get(&DataKey::Signers)
            .ok_or(AegisError::NotInitialized)
    }

    fn load_policy(env: &Env) -> Result<PolicyConfig, AegisError> {
        let cfg = Self::load_policy_read_only(env)?;
        extend_instance_ttl(env);
        Ok(cfg)
    }

    fn load_signers(env: &Env) -> Result<SignerSet, AegisError> {
        let key = DataKey::Signers;
        let signers = Self::load_signers_read_only(env)?;
        extend_persistent_ttl(env, &key);
        Ok(signers)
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
        auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        let config = Self::load_policy(&env)?;
        if config.is_demo_fault_only {
            return Err(AegisError::ErrInvalidOracleConfig);
        }
        let signers = Self::load_signers(&env)?;
        let vault_addr = env.current_contract_address();

        // Restrict custom-account authorization strictly to self-governance contexts on this vault.
        // External token transfers, channel operations, and bridge calls MUST route through
        // vault entry points (which enforce bucket balances, caps, allowlists, and oracle guards).
        if auth_contexts.is_empty() {
            return Err(AegisError::ErrUnauthorized);
        }
        for ctx in auth_contexts.iter() {
            match ctx {
                Context::Contract(cc) => {
                    if cc.contract != vault_addr {
                        return Err(AegisError::ErrUnauthorized);
                    }
                }
                _ => return Err(AegisError::ErrUnauthorized),
            }
        }

        // Self-governance stays available while paused or quarantined, so the quorum can still
        // rotate keys, unfreeze buckets and reclaim channels. Every outflow entry point does its
        // own pause and quarantine checks.
        if signature.mux_id != GOVERNANCE_MUX_ID {
            return Err(AegisError::ErrMuxMismatch);
        }

        let rem_ttl = validate_sig_window(&env, &signature)?;
        let raw_digest = BytesN::from_array(&env, &signature_payload.to_array());
        if signature.payload_hash != raw_digest {
            return Err(AegisError::ErrInvalidActionPayload);
        }

        // Distinct domain tag guarantees __check_auth signatures cannot replay into direct vault calls.
        let expected_digest = compute_domain_digest_v2(
            &env,
            DOMAIN_TAG_CHECK_AUTH,
            signature.mux_id,
            config.epoch,
            signature.nonce,
            signature.valid_until_ledger,
            &raw_digest,
        );
        let nonce_key = DataKey::UsedNonce(expected_digest.clone());
        if env.storage().persistent().has(&nonce_key) {
            return Err(AegisError::ErrReplayOrStaleEpoch);
        }

        verify_hybrid_auth_core(&env, &config, &signers, &expected_digest, &signature)?;
        mark_nonce_used(&env, &expected_digest, rem_ttl);
        Ok(())
    }
}

#[cfg(test)]
mod test;
