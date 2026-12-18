#![no_std]

pub mod events;

use soroban_sdk::{
    contract, contractclient, contracterror, contractimpl, contracttype, symbol_short, Address,
    BytesN, Env, String, Vec,
};

#[contractclient(name = "ManagedVaultClient")]
pub trait ManagedVault {
    fn apply_fleet_upgrade(env: &Env, proposed_version: u64, new_wasm_hash: BytesN<32>);
}

use crate::events::{emit_fleet_tick, emit_vault_pause};

const INSTANCE_TTL_THRESHOLD: u32 = 100_000;
const INSTANCE_TTL_EXTEND_TO: u32 = 500_000;
const PERSISTENT_TTL_THRESHOLD: u32 = 100_000;
const PERSISTENT_TTL_EXTEND_TO: u32 = 500_000;

fn extend_beacon_instance_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

fn set_beacon_persistent_extended<K, V>(env: &Env, key: &K, val: &V)
where
    K: soroban_sdk::IntoVal<Env, soroban_sdk::Val>,
    V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>,
{
    let st = env.storage().persistent();
    st.set(key, val);
    st.extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum BeaconError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    ErrTimelockActive = 5,
    ErrFleetVetoed = 17,
    ErrVaultNotRegistered = 18,
    ErrNoPendingUpgrade = 19,
    ErrAlreadyRegistered = 20,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BeaconConfig {
    pub admin: Address,
    pub fleet_version: u64,
    pub shared_wasm_hash: BytesN<32>,
    pub min_timelock_ledgers: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingUpgrade {
    pub target_version: u64,
    pub new_wasm_hash: BytesN<32>,
    pub queued_ledger: u32,
    pub activation_ledger: u32,
    pub executed: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultState {
    pub registered: bool,
    pub paused: bool,
    pub effective_version: u64,
    pub vetoed_version: u64,
    pub pinned_wasm_hash: Option<BytesN<32>>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BeaconKey {
    Config,
    Pending,
    Vault(Address),
}

#[contract]
pub struct FleetBeacon;

#[contractimpl]
impl FleetBeacon {
    pub fn init_beacon(
        env: Env,
        admin: Address,
        initial_wasm_hash: BytesN<32>,
        min_timelock_ledgers: u32,
    ) -> Result<(), BeaconError> {
        if env.storage().instance().has(&BeaconKey::Config) {
            return Err(BeaconError::AlreadyInitialized);
        }
        admin.require_auth();

        let cfg = BeaconConfig {
            admin,
            fleet_version: 1,
            shared_wasm_hash: initial_wasm_hash,
            min_timelock_ledgers,
        };
        env.storage().instance().set(&BeaconKey::Config, &cfg);
        extend_beacon_instance_ttl(&env);
        emit_fleet_tick(&env, symbol_short!("init"), 1, env.ledger().sequence());
        Ok(())
    }

    pub fn register_vault(env: Env, vault: Address) -> Result<(), BeaconError> {
        let cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();

        let key = BeaconKey::Vault(vault);
        if env.storage().persistent().has(&key) {
            return Err(BeaconError::ErrAlreadyRegistered);
        }

        let vs = VaultState {
            registered: true,
            paused: false,
            effective_version: cfg.fleet_version,
            vetoed_version: 0,
            pinned_wasm_hash: None,
        };
        set_beacon_persistent_extended(&env, &key, &vs);
        Ok(())
    }

    pub fn queue_fleet_upgrade(
        env: Env,
        new_wasm_hash: BytesN<32>,
        delay_ledgers: u32,
    ) -> Result<u64, BeaconError> {
        let cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();

        let effective_delay = if delay_ledgers < cfg.min_timelock_ledgers {
            cfg.min_timelock_ledgers
        } else {
            delay_ledgers
        };
        let now = env.ledger().sequence();
        let activation = now.saturating_add(effective_delay);
        let next_version = cfg.fleet_version.saturating_add(1);

        let pending = PendingUpgrade {
            target_version: next_version,
            new_wasm_hash,
            queued_ledger: now,
            activation_ledger: activation,
            executed: false,
        };
        env.storage().instance().set(&BeaconKey::Pending, &pending);
        extend_beacon_instance_ttl(&env);
        emit_fleet_tick(&env, symbol_short!("queued"), next_version, activation);
        Ok(next_version)
    }

    pub fn veto_or_pin_vault(
        env: Env,
        vault: Address,
        veto_version: u64,
        pin_wasm_hash: Option<BytesN<32>>,
    ) -> Result<(), BeaconError> {
        let cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();

        let key = BeaconKey::Vault(vault);
        let mut vs: VaultState = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(BeaconError::ErrVaultNotRegistered)?;

        vs.vetoed_version = veto_version;
        vs.pinned_wasm_hash = pin_wasm_hash;
        set_beacon_persistent_extended(&env, &key, &vs);

        emit_fleet_tick(
            &env,
            symbol_short!("vetoed"),
            veto_version,
            env.ledger().sequence(),
        );
        Ok(())
    }

    pub fn emergency_pause_vault(
        env: Env,
        vault: Address,
        paused: bool,
    ) -> Result<(), BeaconError> {
        let cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();

        let key = BeaconKey::Vault(vault.clone());
        let mut vs: VaultState = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(BeaconError::ErrVaultNotRegistered)?;
        vs.paused = paused;
        set_beacon_persistent_extended(&env, &key, &vs);

        emit_vault_pause(&env, vault, paused);
        Ok(())
    }

    pub fn activate_fleet_upgrade(
        env: Env,
        target_vaults: Vec<Address>,
    ) -> Result<u32, BeaconError> {
        let mut cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();

        let mut pending: PendingUpgrade = env
            .storage()
            .instance()
            .get(&BeaconKey::Pending)
            .ok_or(BeaconError::ErrNoPendingUpgrade)?;

        if pending.executed {
            return Err(BeaconError::ErrNoPendingUpgrade);
        }

        // INV-4: Timelocked fleet upgrade cannot activate before activation_ledger.
        if env.ledger().sequence() < pending.activation_ledger {
            return Err(BeaconError::ErrTimelockActive);
        }

        cfg.fleet_version = pending.target_version;
        cfg.shared_wasm_hash = pending.new_wasm_hash.clone();
        pending.executed = true;

        let mut updated: u32 = 0;
        for vault in target_vaults.iter() {
            let key = BeaconKey::Vault(vault);
            if let Some(mut vs) = env.storage().persistent().get::<_, VaultState>(&key) {
                if !vs.paused
                    && vs.vetoed_version != pending.target_version
                    && vs.pinned_wasm_hash.is_none()
                {
                    vs.effective_version = pending.target_version;
                    set_beacon_persistent_extended(&env, &key, &vs);
                    updated = updated.saturating_add(1);
                }
            }
        }

        env.storage().instance().set(&BeaconKey::Config, &cfg);
        env.storage().instance().set(&BeaconKey::Pending, &pending);
        extend_beacon_instance_ttl(&env);
        emit_fleet_tick(
            &env,
            symbol_short!("active"),
            cfg.fleet_version,
            env.ledger().sequence(),
        );
        Ok(updated)
    }

    /// Executes an end-to-end timelocked upgrade across eligible registered vaults by
    /// invoking `apply_fleet_upgrade` directly on each non-paused, non-vetoed, unpinned vault.
    pub fn dispatch_vault_upgrades(
        env: Env,
        target_vaults: Vec<Address>,
    ) -> Result<u32, BeaconError> {
        let mut cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();

        let mut pending: PendingUpgrade = env
            .storage()
            .instance()
            .get(&BeaconKey::Pending)
            .ok_or(BeaconError::ErrNoPendingUpgrade)?;

        if env.ledger().sequence() < pending.activation_ledger {
            return Err(BeaconError::ErrTimelockActive);
        }

        cfg.fleet_version = pending.target_version;
        cfg.shared_wasm_hash = pending.new_wasm_hash.clone();
        pending.executed = true;

        let mut updated: u32 = 0;
        for vault in target_vaults.iter() {
            let key = BeaconKey::Vault(vault.clone());
            if let Some(mut vs) = env.storage().persistent().get::<_, VaultState>(&key) {
                if !vs.paused
                    && vs.vetoed_version != pending.target_version
                    && vs.pinned_wasm_hash.is_none()
                    && vs.effective_version < pending.target_version
                {
                    ManagedVaultClient::new(&env, &vault)
                        .apply_fleet_upgrade(&pending.target_version, &pending.new_wasm_hash);
                    vs.effective_version = pending.target_version;
                    set_beacon_persistent_extended(&env, &key, &vs);
                    updated = updated.saturating_add(1);
                }
            }
        }

        env.storage().instance().set(&BeaconKey::Config, &cfg);
        env.storage().instance().set(&BeaconKey::Pending, &pending);
        extend_beacon_instance_ttl(&env);
        emit_fleet_tick(
            &env,
            symbol_short!("dispat"),
            cfg.fleet_version,
            env.ledger().sequence(),
        );
        Ok(updated)
    }

    /// Publishes an uploaded Wasm hash into a CAP-85 `ExecutableRefs` persistent tag
    /// strictly matching a queued/activated upgrade whose timelock has elapsed.
    pub fn publish_shared_executable_ref(
        env: Env,
        tag: String,
        wasm_hash: BytesN<32>,
    ) -> Result<(), BeaconError> {
        let cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();

        let pending: PendingUpgrade = env
            .storage()
            .instance()
            .get(&BeaconKey::Pending)
            .ok_or(BeaconError::ErrNoPendingUpgrade)?;
        if env.ledger().sequence() < pending.activation_ledger {
            return Err(BeaconError::ErrTimelockActive);
        }
        if wasm_hash != pending.new_wasm_hash && wasm_hash != cfg.shared_wasm_hash {
            return Err(BeaconError::ErrFleetVetoed);
        }

        env.executable_refs().set(&tag, &wasm_hash);
        extend_beacon_instance_ttl(&env);
        emit_fleet_tick(
            &env,
            symbol_short!("extref"),
            cfg.fleet_version,
            env.ledger().sequence(),
        );
        Ok(())
    }

    pub fn get_config(env: Env) -> Result<BeaconConfig, BeaconError> {
        Self::load_config(&env)
    }

    pub fn get_pending(env: Env) -> Option<PendingUpgrade> {
        env.storage().instance().get(&BeaconKey::Pending)
    }

    /// Pure read-only lookup of a registered vault's state (zero storage/TTL writes).
    pub fn get_vault_state(env: Env, vault: Address) -> Result<VaultState, BeaconError> {
        let key = BeaconKey::Vault(vault);
        env.storage()
            .persistent()
            .get(&key)
            .ok_or(BeaconError::ErrVaultNotRegistered)
    }

    /// Explicitly renews beacon instance and per-vault persistent storage TTLs.
    pub fn bump_beacon_ttl(env: Env, vaults: Vec<Address>) -> Result<(), BeaconError> {
        let _ = Self::load_config(&env)?;
        for vault in vaults.iter() {
            let key = BeaconKey::Vault(vault);
            if env.storage().persistent().has(&key) {
                env.storage().persistent().extend_ttl(
                    &key,
                    PERSISTENT_TTL_THRESHOLD,
                    PERSISTENT_TTL_EXTEND_TO,
                );
            }
        }
        Ok(())
    }

    fn load_config(env: &Env) -> Result<BeaconConfig, BeaconError> {
        let cfg = env
            .storage()
            .instance()
            .get(&BeaconKey::Config)
            .ok_or(BeaconError::NotInitialized)?;
        extend_beacon_instance_ttl(env);
        Ok(cfg)
    }
}

#[cfg(test)]
mod test;
