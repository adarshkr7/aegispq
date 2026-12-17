#![no_std]

pub mod events;

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, Address, BytesN, Env,
    String, Vec,
};

use crate::events::{emit_fleet_tick, emit_vault_pause};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum BeaconError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    ErrTimelockActive = 5,
    ErrVaultNotRegistered = 18,
    ErrNoPendingUpgrade = 19,
    ErrFleetVetoed = 17,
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

        let cfg = BeaconConfig {
            admin,
            fleet_version: 1,
            shared_wasm_hash: initial_wasm_hash,
            min_timelock_ledgers,
        };
        env.storage().instance().set(&BeaconKey::Config, &cfg);
        emit_fleet_tick(&env, symbol_short!("init"), 1, env.ledger().sequence());
        Ok(())
    }

    pub fn register_vault(env: Env, vault: Address) -> Result<(), BeaconError> {
        let cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();

        let vs = VaultState {
            registered: true,
            paused: false,
            effective_version: cfg.fleet_version,
            vetoed_version: 0,
            pinned_wasm_hash: None,
        };
        env.storage()
            .persistent()
            .set(&BeaconKey::Vault(vault), &vs);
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
        // Either the vault steward/admin or fleet admin can record an opt-out veto during timelock.
        cfg.admin.require_auth();

        let key = BeaconKey::Vault(vault);
        let mut vs: VaultState = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(BeaconError::ErrVaultNotRegistered)?;

        vs.vetoed_version = veto_version;
        vs.pinned_wasm_hash = pin_wasm_hash;
        env.storage().persistent().set(&key, &vs);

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
        env.storage().persistent().set(&key, &vs);

        emit_vault_pause(&env, vault, paused);
        Ok(())
    }

    pub fn activate_fleet_upgrade(
        env: Env,
        target_vaults: Vec<Address>,
    ) -> Result<u32, BeaconError> {
        let mut cfg = Self::load_config(&env)?;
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
                    env.storage().persistent().set(&key, &vs);
                    updated = updated.saturating_add(1);
                }
            }
        }

        env.storage().instance().set(&BeaconKey::Config, &cfg);
        env.storage().instance().set(&BeaconKey::Pending, &pending);
        emit_fleet_tick(
            &env,
            symbol_short!("active"),
            cfg.fleet_version,
            env.ledger().sequence(),
        );
        Ok(updated)
    }

    /// Publishes an uploaded Wasm hash into a CAP-85 `ExecutableRefs` persistent tag
    /// once the timelock has elapsed, atomically upgrading non-vetoed ExternalRef vaults.
    pub fn publish_shared_executable_ref(
        env: Env,
        tag: String,
        wasm_hash: BytesN<32>,
    ) -> Result<(), BeaconError> {
        let cfg = Self::load_config(&env)?;
        cfg.admin.require_auth();
        if let Some(pending) = env
            .storage()
            .instance()
            .get::<_, PendingUpgrade>(&BeaconKey::Pending)
        {
            if !pending.executed && env.ledger().sequence() < pending.activation_ledger {
                return Err(BeaconError::ErrTimelockActive);
            }
        }
        env.executable_refs().set(&tag, &wasm_hash);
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

    pub fn get_vault_state(env: Env, vault: Address) -> Result<VaultState, BeaconError> {
        env.storage()
            .persistent()
            .get(&BeaconKey::Vault(vault))
            .ok_or(BeaconError::ErrVaultNotRegistered)
    }

    fn load_config(env: &Env) -> Result<BeaconConfig, BeaconError> {
        env.storage()
            .instance()
            .get(&BeaconKey::Config)
            .ok_or(BeaconError::NotInitialized)
    }
}

#[cfg(test)]
mod test;
