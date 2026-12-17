use soroban_sdk::{contracttype, Address, Bytes, BytesN};

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum MigrationMode {
    HybridInit = 0,
    HybridEnforced = 1,
    PqOnly = 2,
    SunsetLocked = 3,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AlgId {
    Ed25519 = 1,
    MlDsa44 = 2,
    MlDsa65 = 3,
    MlDsa87 = 4,
    /// Interface stub slot signaling algorithm agility per SDF Dec 4, 2026 update.
    SlhDsaPlaceholder = 5,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyConfig {
    pub admin: Address,
    pub mode: MigrationMode,
    pub epoch: u64,
    pub fleet_beacon: Address,
    pub pinned_wasm_hash: Option<BytesN<32>>,
    pub sunset_ts: u64,
    pub timelock_ledgers: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerSet {
    pub ed25519_pk: Option<BytesN<32>>,
    pub mldsa_alg: AlgId,
    pub mldsa_pk: Bytes,
    pub slhdsa_slot_pk: Option<Bytes>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BucketCap {
    pub max_per_tx: i128,
    pub epoch_cap: i128,
    pub spent_in_epoch: i128,
    pub last_reset_epoch: u64,
    pub quarantined: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridSignature {
    pub mux_id: u64,
    pub policy_epoch: u64,
    pub nonce: u64,
    pub payload_hash: BytesN<32>,
    pub ed25519_sig: Option<BytesN<64>>,
    pub pq_alg: AlgId,
    pub pq_sig: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Policy,
    Signers,
    /// Keyed strictly by u64 mux_id (never raw MuxedAddress, per CAP-84 rules).
    Bucket(u64),
    UsedNonce(BytesN<32>),
    VetoedVersion(u64),
}
