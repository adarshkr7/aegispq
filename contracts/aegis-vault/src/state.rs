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
    pub budget_ceiling: i128,
    pub funded_total: i128,
    pub reclaimed_total: i128,
    pub active_channel: Option<Address>,
    pub session_commitment_key: Option<BytesN<32>>,
    pub recipient: Option<Address>,
    pub refund_waiting_period: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentSessionKey {
    pub mux_id: u64,
    pub pubkey: BytesN<32>,
    pub valid_until_ledger: u32,
    pub revoked: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrossChainPolicy {
    pub allowed_domains: soroban_sdk::Vec<u32>,
    pub allowed_recipients: soroban_sdk::Vec<BytesN<32>>,
    pub max_per_tx: i128,
    pub rolling_window_cap: i128,
    pub rolling_window_ledgers: u32,
    pub pq_escalation_threshold: i128,
    pub cctp_messenger: Address,
    pub cctp_forwarder: Option<Address>,
    pub lz_endpoint: Option<Address>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollingWindowState {
    pub window_start_ledger: u32,
    pub spent_in_window: i128,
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
    pub enabled: bool,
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
    /// Bucket #103 MPP one-way-channel funding & budget cap state.
    ChannelPolicy,
    /// App-layer delegated session keys keyed by 32-byte Ed25519 pubkey.
    SessionKey(BytesN<32>),
    /// Cross-chain routing policy keyed by u64 mux_id (e.g., 102).
    CrossChainPolicy(u64),
    /// Cross-chain rolling spend window keyed by u64 mux_id.
    RollingWindow(u64),
    /// Dual-oracle staleness & spread circuit-breaker policy.
    OraclePolicy,
    /// Registry of vault-approved MPP channel addresses to verify __check_auth scopes.
    ApprovedChannel(Address),
}
