use soroban_sdk::{
    contractclient, contracterror, contracttype, xdr::ToXdr, Address, BytesN, Env, String, Symbol,
};

use crate::error::AegisError;
use crate::events::emit_oracle_chk;
use crate::state::{OracleFeedKind, OracleFeedSpec, OracleGuardPolicy, PolicyConfig};

pub const MAX_ORACLE_CLOCK_SKEW_SECS: u64 = 60;
pub const MAX_ALLOWED_ORACLE_STALENESS_SECS: u64 = 604_800;
pub const MAX_ALLOWED_ORACLE_BPS_SPREAD: u32 = 5_000;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReflectorAsset {
    Stellar(Address),
    Other(Symbol),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReflectorPriceData {
    pub price: i128,
    pub timestamp: u64,
}

#[contractclient(name = "ReflectorOracleClient")]
pub trait ReflectorOracle {
    fn decimals(env: &Env) -> u32;
    fn lastprice(env: &Env, asset: ReflectorAsset) -> Option<ReflectorPriceData>;
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainlinkRound {
    pub answer: soroban_sdk::I256,
    pub round_id: u64,
    pub timestamp: u64,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum ProxyReadError {
    NoDataPresent = 50,
    InvalidDecimals = 51,
    RoundsToZero = 52,
}

#[contractclient(name = "ChainlinkProxyClient")]
pub trait ChainlinkProxy {
    fn decimals(env: &Env, data_id: BytesN<32>) -> Result<u32, ProxyReadError>;
    fn description(env: &Env, data_id: BytesN<32>) -> Result<String, ProxyReadError>;
    fn latest_round(
        env: &Env,
        data_id: BytesN<32>,
        decimals: u32,
    ) -> Result<ChainlinkRound, ProxyReadError>;
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimQuote {
    pub price_e8: i128,
    pub timestamp: u64,
}

#[contractclient(name = "MockFaultOracleClient")]
pub trait MockFaultOracleIfc {
    fn read_quote(env: &Env) -> SimQuote;
}

/// Validates oracle configuration invariants, distinct independent sources, asset identity,
/// and strict separation between live vaults and simulated `MockFaultOracle` fixtures.
pub fn validate_oracle_policy_config(
    env: &Env,
    is_demo_fault_only: bool,
    policy: &OracleGuardPolicy,
) -> Result<(), AegisError> {
    if !is_demo_fault_only
        && (policy.primary.kind == OracleFeedKind::MockFault
            || policy.secondary.kind == OracleFeedKind::MockFault)
    {
        return Err(AegisError::ErrInvalidOracleConfig);
    }

    if policy.primary.contract == policy.secondary.contract {
        return Err(AegisError::ErrInvalidOracleConfig);
    }

    if policy.primary.kind == policy.secondary.kind
        && policy.primary.feed_id == policy.secondary.feed_id
    {
        return Err(AegisError::ErrInvalidOracleConfig);
    }

    if policy.primary.asset_symbol != policy.secondary.asset_symbol {
        return Err(AegisError::ErrInvalidOracleConfig);
    }

    if policy.primary.decimals > 18 || policy.secondary.decimals > 18 {
        return Err(AegisError::ErrInvalidOracleConfig);
    }

    if policy.max_staleness_secs == 0
        || policy.max_staleness_secs > MAX_ALLOWED_ORACLE_STALENESS_SECS
        || policy.max_bps_spread == 0
        || policy.max_bps_spread > MAX_ALLOWED_ORACLE_BPS_SPREAD
        || policy.min_price_e8 <= 0
        || policy.max_price_e8 < policy.min_price_e8
    {
        return Err(AegisError::ErrInvalidOracleConfig);
    }

    let zero_feed = BytesN::from_array(env, &[0u8; 32]);
    if (policy.primary.kind == OracleFeedKind::Chainlink && policy.primary.feed_id == zero_feed)
        || (policy.secondary.kind == OracleFeedKind::Chainlink
            && policy.secondary.feed_id == zero_feed)
    {
        return Err(AegisError::ErrInvalidOracleConfig);
    }

    Ok(())
}

/// Scales an integer price from `src_decimals` to fixed `8` decimals (`1e8` USD scale)
/// using checked arithmetic.
pub fn normalize_to_e8(raw_price: i128, src_decimals: u32) -> Result<i128, AegisError> {
    if raw_price <= 0 || src_decimals > 18 {
        return Err(AegisError::ErrOracleSpreadExceeded);
    }
    if src_decimals == 8 {
        return Ok(raw_price);
    }
    if src_decimals > 8 {
        let exp = src_decimals - 8;
        let divisor = 10i128
            .checked_pow(exp)
            .ok_or(AegisError::ErrOracleSpreadExceeded)?;
        let scaled = raw_price
            .checked_div(divisor)
            .ok_or(AegisError::ErrOracleSpreadExceeded)?;
        if scaled <= 0 {
            return Err(AegisError::ErrOracleSpreadExceeded);
        }
        Ok(scaled)
    } else {
        let exp = 8 - src_decimals;
        let factor = 10i128
            .checked_pow(exp)
            .ok_or(AegisError::ErrOracleSpreadExceeded)?;
        raw_price
            .checked_mul(factor)
            .ok_or(AegisError::ErrOracleSpreadExceeded)
    }
}

/// The feed must describe itself as `<asset_symbol>/...`.
fn check_chainlink_description(env: &Env, asset_symbol: &Symbol, desc: &String) -> bool {
    let len = desc.len() as usize;
    if len > 64 {
        return false;
    }
    let mut buf = [0u8; 64];
    desc.copy_into_slice(&mut buf[..len]);

    // A symbol's XDR is a 4-byte type tag, a 4-byte length, then its characters.
    let xdr = asset_symbol.clone().to_xdr(env);
    let Some(sym_len) = xdr.get(7).map(u32::from) else {
        return false;
    };
    let n = sym_len as usize;
    n > 0
        && len > n
        && buf[n] == b'/'
        && (0..sym_len).all(|i| xdr.get(8 + i) == Some(buf[i as usize]))
}

pub fn read_normalized_feed(
    env: &Env,
    is_demo_fault_only: bool,
    spec: &OracleFeedSpec,
) -> Result<(i128, u64), AegisError> {
    match spec.kind {
        OracleFeedKind::Reflector => {
            let client = ReflectorOracleClient::new(env, &spec.contract);
            let dec = client
                .try_decimals()
                .map_err(|_| AegisError::ErrOracleStale)?
                .map_err(|_| AegisError::ErrOracleStale)?;
            if dec != spec.decimals || dec > 18 {
                return Err(AegisError::ErrInvalidOracleConfig);
            }
            let pd = client
                .try_lastprice(&ReflectorAsset::Other(spec.asset_symbol.clone()))
                .map_err(|_| AegisError::ErrOracleStale)?
                .map_err(|_| AegisError::ErrOracleStale)?
                .ok_or(AegisError::ErrOracleStale)?;
            let price_e8 = normalize_to_e8(pd.price, dec)?;
            Ok((price_e8, pd.timestamp))
        }
        OracleFeedKind::Chainlink => {
            let client = ChainlinkProxyClient::new(env, &spec.contract);
            let native_dec = client
                .try_decimals(&spec.feed_id)
                .map_err(|_| AegisError::ErrOracleStale)?
                .map_err(|_| AegisError::ErrOracleStale)?;
            if native_dec != spec.decimals || native_dec > 18 {
                return Err(AegisError::ErrInvalidOracleConfig);
            }
            let desc = client
                .try_description(&spec.feed_id)
                .map_err(|_| AegisError::ErrOracleStale)?
                .map_err(|_| AegisError::ErrOracleStale)?;
            if !check_chainlink_description(env, &spec.asset_symbol, &desc) {
                return Err(AegisError::ErrInvalidOracleConfig);
            }
            let round = client
                .try_latest_round(&spec.feed_id, &native_dec)
                .map_err(|_| AegisError::ErrOracleStale)?
                .map_err(|_| AegisError::ErrOracleStale)?;
            if round.round_id == 0 {
                return Err(AegisError::ErrOracleStale);
            }
            let p_i128 = round
                .answer
                .to_i128()
                .ok_or(AegisError::ErrOracleSpreadExceeded)?;
            let price_e8 = normalize_to_e8(p_i128, native_dec)?;
            Ok((price_e8, round.timestamp))
        }
        OracleFeedKind::MockFault => {
            if !is_demo_fault_only {
                return Err(AegisError::ErrInvalidOracleConfig);
            }
            let client = MockFaultOracleClient::new(env, &spec.contract);
            let q = client
                .try_read_quote()
                .map_err(|_| AegisError::ErrOracleStale)?
                .map_err(|_| AegisError::ErrOracleStale)?;
            let price_e8 = normalize_to_e8(q.price_e8, spec.decimals)?;
            Ok((price_e8, q.timestamp))
        }
    }
}

/// Evaluates timestamp validity (including future clock-skew rejection), staleness,
/// max bps spread across two distinct feeds, and the absolute price band, returning `(p1_e8, p2_e8, bps_spread)`.
pub fn evaluate_oracle_guard(
    env: &Env,
    is_demo_fault_only: bool,
    policy: &OracleGuardPolicy,
) -> Result<(i128, i128, u32), AegisError> {
    validate_oracle_policy_config(env, is_demo_fault_only, policy)?;

    let (p1, ts1) = read_normalized_feed(env, is_demo_fault_only, &policy.primary)?;
    let (p2, ts2) = read_normalized_feed(env, is_demo_fault_only, &policy.secondary)?;

    if ts1 == 0 || ts2 == 0 {
        return Err(AegisError::ErrOracleStale);
    }

    let now = env.ledger().timestamp();
    let max_future = now.saturating_add(MAX_ORACLE_CLOCK_SKEW_SECS);
    if ts1 > max_future || ts2 > max_future {
        return Err(AegisError::ErrOracleStale);
    }
    if (now > ts1 && (now - ts1) > policy.max_staleness_secs)
        || (now > ts2 && (now - ts2) > policy.max_staleness_secs)
    {
        return Err(AegisError::ErrOracleStale);
    }

    let min_p = p1.min(p2);
    if min_p <= 0 {
        return Err(AegisError::ErrOracleSpreadExceeded);
    }
    let diff = p1
        .checked_sub(p2)
        .and_then(|d| d.checked_abs())
        .ok_or(AegisError::ErrOracleSpreadExceeded)?;
    let bps_i128 = diff
        .checked_mul(10_000)
        .and_then(|v| v.checked_div(min_p))
        .ok_or(AegisError::ErrOracleSpreadExceeded)?;

    let bps_u32 = u32::try_from(bps_i128).map_err(|_| AegisError::ErrOracleSpreadExceeded)?;
    if bps_u32 > policy.max_bps_spread {
        return Err(AegisError::ErrOracleSpreadExceeded);
    }
    if min_p < policy.min_price_e8 || p1.max(p2) > policy.max_price_e8 {
        return Err(AegisError::ErrOraclePriceOutOfBand);
    }

    Ok((p1, p2, bps_u32))
}

/// Pure evaluation helper that fails closed if `config.oracle_configured` is true
/// while the persistent `OraclePolicy` entry is missing/archived.
pub fn check_oracle_guard_if_configured(
    env: &Env,
    config: &PolicyConfig,
    policy_opt: Option<OracleGuardPolicy>,
) -> Result<Option<(i128, i128, u32)>, AegisError> {
    let policy = match policy_opt {
        Some(p) => p,
        None => {
            if config.oracle_configured {
                return Err(AegisError::ErrOracleStale);
            }
            return Ok(None);
        }
    };
    if !policy.enabled {
        return Ok(None);
    }
    let res = evaluate_oracle_guard(env, config.is_demo_fault_only, &policy)?;
    Ok(Some(res))
}

/// Reconciles & emits `v1/oracle_chk` on live execution paths when oracle guard is enabled.
pub fn enforce_oracle_guard_if_enabled(
    env: &Env,
    config: &PolicyConfig,
    policy_opt: Option<OracleGuardPolicy>,
) -> Result<(), AegisError> {
    if let Some((p1, p2, bps)) = check_oracle_guard_if_configured(env, config, policy_opt)? {
        emit_oracle_chk(env, true, 0, p1, p2, bps);
    }
    Ok(())
}
