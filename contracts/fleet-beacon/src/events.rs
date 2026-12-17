use soroban_sdk::{contractevent, Address, Env, Symbol};

#[contractevent(topics = ["v1", "fleet_tick"])]
pub struct FleetBeaconTickEvent {
    pub action: Symbol,
    pub fleet_version: u64,
    pub activation_ledger: u32,
}

#[contractevent(topics = ["v1", "vault_pause"])]
pub struct VaultPauseEvent {
    pub vault: Address,
    pub paused: bool,
}

pub fn emit_fleet_tick(env: &Env, action: Symbol, fleet_version: u64, activation_ledger: u32) {
    FleetBeaconTickEvent {
        action,
        fleet_version,
        activation_ledger,
    }
    .publish(env);
}

pub fn emit_vault_pause(env: &Env, vault: Address, paused: bool) {
    VaultPauseEvent { vault, paused }.publish(env);
}
