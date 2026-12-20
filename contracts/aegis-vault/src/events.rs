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

/// Emitted when administration moves from the bootstrap account to the vault's own quorum.
#[contractevent(topics = ["v1", "gov_sealed"])]
pub struct GovSealedEvent {
    pub previous_admin: soroban_sdk::Address,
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

#[contractevent(topics = ["v1", "chan_open"])]
pub struct ChanOpenEvent {
    pub mux_id: u64,
    pub channel: soroban_sdk::Address,
    pub amount: i128,
    pub commitment_key: BytesN<32>,
}

#[contractevent(topics = ["v1", "chan_topup"])]
pub struct ChanTopupEvent {
    pub mux_id: u64,
    pub channel: soroban_sdk::Address,
    pub amount: i128,
}

#[contractevent(topics = ["v1", "chan_reclaim"])]
pub struct ChanReclaimEvent {
    pub mux_id: u64,
    pub channel: soroban_sdk::Address,
    pub action: Symbol,
    pub amount: i128,
}

#[contractevent(topics = ["v1", "sess_key"])]
pub struct SessionKeyEvent {
    pub mux_id: u64,
    pub pubkey: BytesN<32>,
    pub valid_until: u32,
    pub revoked: bool,
}

#[contractevent(topics = ["v1", "bridge_out"])]
pub struct BridgeOutEvent {
    pub rail: u32,
    pub domain: u32,
    pub amount: i128,
    pub used_pq: bool,
    pub nonce: u64,
}

#[contractevent(topics = ["v1", "bridge_in"])]
pub struct BridgeInEvent {
    pub mux_id: u64,
    pub amount: i128,
}

#[contractevent(topics = ["v1", "lz_sync"])]
pub struct LzSyncEvent {
    pub dst_eid: u32,
    pub policy_hash: BytesN<32>,
}

#[contractevent(topics = ["v1", "bucket_dep"])]
pub struct BucketDepEvent {
    pub mux_id: u64,
    pub token: soroban_sdk::Address,
    pub amount: i128,
}

/// The quorum booked a clawback loss against a bucket.
#[contractevent(topics = ["v1", "bucket_loss"])]
pub struct BucketLossEvent {
    pub mux_id: u64,
    pub token: soroban_sdk::Address,
    pub amount: i128,
}

#[contractevent(topics = ["v1", "oracle_chk"])]
pub struct OracleChkEvent {
    pub passed: bool,
    pub reason_code: u32,
    pub p1_e8: i128,
    pub p2_e8: i128,
    pub bps_spread: u32,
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

pub fn emit_chan_open(
    env: &Env,
    mux_id: u64,
    channel: soroban_sdk::Address,
    amount: i128,
    commitment_key: BytesN<32>,
) {
    ChanOpenEvent {
        mux_id,
        channel,
        amount,
        commitment_key,
    }
    .publish(env);
}

pub fn emit_chan_topup(env: &Env, mux_id: u64, channel: soroban_sdk::Address, amount: i128) {
    ChanTopupEvent {
        mux_id,
        channel,
        amount,
    }
    .publish(env);
}

pub fn emit_chan_reclaim(
    env: &Env,
    mux_id: u64,
    channel: soroban_sdk::Address,
    action: Symbol,
    amount: i128,
) {
    ChanReclaimEvent {
        mux_id,
        channel,
        action,
        amount,
    }
    .publish(env);
}

pub fn emit_session_key(
    env: &Env,
    mux_id: u64,
    pubkey: BytesN<32>,
    valid_until: u32,
    revoked: bool,
) {
    SessionKeyEvent {
        mux_id,
        pubkey,
        valid_until,
        revoked,
    }
    .publish(env);
}

pub fn emit_bridge_out(env: &Env, rail: u32, domain: u32, amount: i128, used_pq: bool, nonce: u64) {
    BridgeOutEvent {
        rail,
        domain,
        amount,
        used_pq,
        nonce,
    }
    .publish(env);
}

pub fn emit_bridge_in(env: &Env, mux_id: u64, amount: i128) {
    BridgeInEvent { mux_id, amount }.publish(env);
}

pub fn emit_lz_sync(env: &Env, dst_eid: u32, policy_hash: BytesN<32>) {
    LzSyncEvent {
        dst_eid,
        policy_hash,
    }
    .publish(env);
}

pub fn emit_bucket_dep(env: &Env, mux_id: u64, token: soroban_sdk::Address, amount: i128) {
    BucketDepEvent {
        mux_id,
        token,
        amount,
    }
    .publish(env);
}

pub fn emit_bucket_loss(env: &Env, mux_id: u64, token: soroban_sdk::Address, amount: i128) {
    BucketLossEvent {
        mux_id,
        token,
        amount,
    }
    .publish(env);
}

pub fn emit_oracle_chk(
    env: &Env,
    passed: bool,
    reason_code: u32,
    p1_e8: i128,
    p2_e8: i128,
    bps_spread: u32,
) {
    OracleChkEvent {
        passed,
        reason_code,
        p1_e8,
        p2_e8,
        bps_spread,
    }
    .publish(env);
}

pub fn emit_gov_sealed(env: &Env, previous_admin: soroban_sdk::Address, epoch: u64) {
    GovSealedEvent {
        previous_admin,
        epoch,
    }
    .publish(env);
}
