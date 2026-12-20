use soroban_sdk::{contracttype, Address, Bytes, BytesN, Env, Vec};

pub const INSTANCE_TTL_THRESHOLD: u32 = 100_000;
pub const INSTANCE_TTL_EXTEND_TO: u32 = 500_000;
pub const PERSISTENT_TTL_THRESHOLD: u32 = 100_000;
pub const PERSISTENT_TTL_EXTEND_TO: u32 = 500_000;
pub const MAX_SIG_TTL_LEDGERS: u32 = 50_000;
pub const NONCE_TTL_MIN_MARGIN: u32 = 100_000;
pub const MAX_SESSION_TTL_LEDGERS: u32 = 400_000;
/// About 30 days. A pause override must be renewed, so a forgotten one cannot disarm the beacon.
pub const MAX_PAUSE_OVERRIDE_LEDGERS: u32 = 518_400;
pub const MAX_SLIDING_WINDOW_BUCKETS: u32 = 32;

/// Reserved `HybridSignature::mux_id` for self-governance signatures verified by `__check_auth`.
/// It never names a funds bucket, so a governance signature cannot be confused with a spend.
pub const GOVERNANCE_MUX_ID: u64 = 0;

pub fn extend_instance_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

pub fn set_persistent_extended<K, V>(env: &Env, key: &K, val: &V)
where
    K: soroban_sdk::IntoVal<Env, soroban_sdk::Val>,
    V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>,
{
    let storage = env.storage().persistent();
    storage.set(key, val);
    storage.extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
}

pub fn extend_persistent_ttl<K>(env: &Env, key: &K)
where
    K: soroban_sdk::IntoVal<Env, soroban_sdk::Val>,
{
    let storage = env.storage().persistent();
    if storage.has(key) {
        storage.extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
    }
}

pub fn set_persistent_with_min_ttl<K, V>(env: &Env, key: &K, val: &V, min_lifetime: u32)
where
    K: soroban_sdk::IntoVal<Env, soroban_sdk::Val>,
    V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>,
{
    let extend_to = min_lifetime.clamp(PERSISTENT_TTL_EXTEND_TO, 2_000_000);
    let threshold = (extend_to / 2).max(1);
    let storage = env.storage().persistent();
    storage.set(key, val);
    storage.extend_ttl(key, threshold, extend_to);
}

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
    /// Reserved ID. The host cannot verify SLH-DSA yet, so every use is refused.
    SlhDsaPlaceholder = 5,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyConfig {
    pub admin: Address,
    pub mode: MigrationMode,
    pub epoch: u64,
    pub fleet_beacon: Address,
    pub sunset_ts: u64,
    pub timelock_ledgers: u32,
    pub is_demo_fault_only: bool,
    pub oracle_configured: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerSet {
    pub ed25519_pk: Option<BytesN<32>>,
    pub mldsa_alg: AlgId,
    pub mldsa_pk: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BucketCap {
    /// The only token this bucket holds. Limits are in its units, so they always mean one thing.
    pub token: Address,
    pub max_per_tx: i128,
    /// Most that may leave within any `window.window_ledgers` consecutive ledgers.
    pub window_cap: i128,
    pub window: SlidingWindowState,
    pub quarantined: bool,
    pub require_muxed_recipient: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridSignature {
    pub mux_id: u64,
    pub policy_epoch: u64,
    pub nonce: u64,
    pub valid_until_ledger: u32,
    pub payload_hash: BytesN<32>,
    pub ed25519_sig: Option<BytesN<64>>,
    pub pq_alg: AlgId,
    pub pq_sig: Bytes,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum BridgeRail {
    Cctp = 1,
    LayerZeroV2 = 2,
    AxelarStub = 3,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum OracleFeedKind {
    Reflector = 1,
    Chainlink = 2,
    MockFault = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelFundingPolicy {
    pub token: Address,
    pub channel_factory: Address,
    pub allowed_recipients: Vec<Address>,
    pub budget_ceiling: i128,
    pub funded_total: i128,
    pub reclaimed_total: i128,
    pub active_channel: Option<Address>,
    pub active_channel_funded: i128,
    pub active_channel_exposure: i128,
    pub session_commitment_key: Option<BytesN<32>>,
    pub recipient: Option<Address>,
    pub refund_waiting_period: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelRecord {
    pub token: Address,
    pub recipient: Address,
    pub commitment_key: BytesN<32>,
    pub funded: i128,
    pub reclaimed: i128,
    pub closed: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentSessionKey {
    pub mux_id: u64,
    pub pubkey: BytesN<32>,
    pub valid_until_ledger: u32,
    pub revoked: bool,
    /// Policy epoch the key was enrolled under. Sealing or rotating a key voids it.
    pub epoch: u64,
}

/// Consent to install one exact WASM, valid only in the epoch it was given.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeConsent {
    pub wasm_hash: BytesN<32>,
    pub epoch: u64,
}

/// Lets quorum-signed actions proceed although the fleet beacon has paused the vault.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PauseOverride {
    pub until_ledger: u32,
    pub epoch: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrossChainPolicy {
    pub cctp_token: Address,
    pub allowed_domains: Vec<u32>,
    pub allowed_recipients: Vec<BytesN<32>>,
    pub max_per_tx: i128,
    pub window_cap: i128,
    pub window_ledgers: u32,
    pub pq_escalation_threshold: i128,
    pub cctp_messenger: Address,
    pub cctp_forwarder: Option<Address>,
    pub lz_endpoint: Option<Address>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowBucketEntry {
    pub bucket_idx: u32,
    pub amount: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlidingWindowState {
    pub window_ledgers: u32,
    pub bucket_width: u32,
    pub buckets: Vec<WindowBucketEntry>,
    pub total_in_window: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleFeedSpec {
    pub contract: Address,
    pub kind: OracleFeedKind,
    pub feed_id: BytesN<32>,
    pub asset_symbol: soroban_sdk::Symbol,
    pub decimals: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleGuardPolicy {
    pub primary: OracleFeedSpec,
    pub secondary: OracleFeedSpec,
    pub max_staleness_secs: u64,
    pub max_bps_spread: u32,
    /// Both feeds must report a USD price (8 decimals) inside this range. Two feeds that agree on
    /// a depegged price would pass the spread check alone.
    pub min_price_e8: i128,
    pub max_price_e8: i128,
    pub enabled: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Policy,
    Signers,
    /// Keyed strictly by u64 mux_id (never raw MuxedAddress, per CAP-84 rules).
    Bucket(u64),
    /// Per-bucket, per-token internal balance ledger protecting assets across buckets.
    BucketBalance(u64, Address),
    /// Aggregate liabilities allocated across all buckets for a token (never > vault balance).
    TotalAllocatedBalance(Address),
    UsedNonce(BytesN<32>),
    VetoedVersion(u64),
    /// Bucket #103 MPP one-way-channel funding & budget cap state.
    ChannelPolicy,
    /// Per-channel funding & reclaim record.
    ApprovedChannel(Address),
    /// Prevents reusing a disposable commitment_key across channels.
    UsedCommitmentKey(BytesN<32>),
    /// App-layer delegated session keys keyed by 32-byte Ed25519 pubkey.
    SessionKey(BytesN<32>),
    /// Cross-chain routing policy keyed by u64 mux_id (e.g., 102).
    CrossChainPolicy(u64),
    /// True bounded sliding spend window keyed by u64 mux_id.
    SlidingWindow(u64),
    /// Dual-oracle staleness & spread circuit-breaker policy.
    OraclePolicy,
    /// Replay protection for inbound CCTP V2 message hashes.
    UsedInboundCctp(BytesN<32>),
    /// Vault-quorum consent to a fleet upgrade: proposed version -> `UpgradeConsent`.
    ApprovedUpgrade(u64),
    /// Set once the vault delegates its code to a CAP-85 shared executable reference.
    SharedExecutable,
    /// Quorum decision to keep operating through a fleet pause.
    PauseOverride,
}
