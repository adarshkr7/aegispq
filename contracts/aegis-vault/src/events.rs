use soroban_sdk::{contractevent, BytesN, Env, Symbol};

#[contractevent(topics = ["v1", "key_enrolled"])]
pub struct KeyEnrolledEvent {
    pub alg_id: u32,
    pub epoch: u64,
    pub key_fingerprint: BytesN<32>,
}

#[contractevent(topics = ["v1", "mode_adv"])]
pub struct ModeAdvEvent {
    pub prev_mode: u32,
    pub next_mode: u32,
    pub epoch: u64,
}

#[contractevent(topics = ["v1", "spend_ok"])]
pub struct SpendOkEvent {
    pub mux_id: u64,
    pub amount: i128,
    pub epoch: u64,
    pub nonce: u64,
}

#[contractevent(topics = ["v1", "bucket_lock"])]
pub struct BucketLockEvent {
    pub mux_id: u64,
    pub reason_code: u32,
}

#[contractevent(topics = ["v1", "auth_deny"])]
pub struct AuthDenyEvent {
    pub reason_code: u32,
    pub mux_id: u64,
    pub epoch: u64,
}

#[contractevent(topics = ["v1", "fleet_tick"])]
pub struct FleetTickEvent {
    pub action: Symbol,
    pub fleet_version: u64,
    pub activation_ledger: u32,
}

pub fn emit_key_enrolled(env: &Env, alg_id: u32, epoch: u64, key_fingerprint: BytesN<32>) {
    KeyEnrolledEvent {
        alg_id,
        epoch,
        key_fingerprint,
    }
    .publish(env);
}

pub fn emit_mode_adv(env: &Env, prev_mode: u32, next_mode: u32, epoch: u64) {
    ModeAdvEvent {
        prev_mode,
        next_mode,
        epoch,
    }
    .publish(env);
}

pub fn emit_spend_ok(env: &Env, mux_id: u64, amount: i128, epoch: u64, nonce: u64) {
    SpendOkEvent {
        mux_id,
        amount,
        epoch,
        nonce,
    }
    .publish(env);
}

pub fn emit_bucket_lock(env: &Env, mux_id: u64, reason_code: u32) {
    BucketLockEvent {
        mux_id,
        reason_code,
    }
    .publish(env);
}

pub fn emit_auth_deny(env: &Env, reason_code: u32, mux_id: u64, epoch: u64) {
    AuthDenyEvent {
        reason_code,
        mux_id,
        epoch,
    }
    .publish(env);
}

pub fn emit_fleet_tick(env: &Env, action: Symbol, fleet_version: u64, activation_ledger: u32) {
    FleetTickEvent {
        action,
        fleet_version,
        activation_ledger,
    }
    .publish(env);
}
