use soroban_sdk::{contractclient, contracterror, contracttype, Address, BytesN, Env, Symbol};

use crate::error::AegisError;
use crate::events::emit_oracle_chk;
use crate::state::{OracleFeedKind, OracleFeedSpec, OracleGuardPolicy};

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

/// Scales an integer price from `src_decimals` to fixed `8` decimals (`1e8` USD scale).
pub fn normalize_to_e8(raw_price: i128, src_decimals: u32) -> Result<i128, AegisError> {
    if raw_price <= 0 {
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
        Ok(raw_price / divisor)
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

pub fn read_normalized_feed(env: &Env, spec: &OracleFeedSpec) -> Result<(i128, u64), AegisError> {
    match spec.kind {
        OracleFeedKind::Reflector => {
            let client = ReflectorOracleClient::new(env, &spec.contract);
            let dec = client.decimals();
            let pd = client
                .lastprice(&ReflectorAsset::Other(spec.asset_symbol.clone()))
                .ok_or(AegisError::ErrOracleStale)?;
            let price_e8 = normalize_to_e8(pd.price, dec)?;
            Ok((price_e8, pd.timestamp))
        }
        OracleFeedKind::Chainlink => {
            let client = ChainlinkProxyClient::new(env, &spec.contract);
            let round = client
                .try_latest_round(&spec.feed_id, &8u32)
                .map_err(|_| AegisError::ErrOracleStale)?
                .map_err(|_| AegisError::ErrOracleStale)?;
            let p_i128 = round
                .answer
                .to_i128()
                .ok_or(AegisError::ErrOracleSpreadExceeded)?;
            if p_i128 <= 0 {
                return Err(AegisError::ErrOracleSpreadExceeded);
            }
            Ok((p_i128, round.timestamp))
        }
        OracleFeedKind::MockFault => {
            let client = MockFaultOracleClient::new(env, &spec.contract);
            let q = client.read_quote();
            if q.price_e8 <= 0 {
                return Err(AegisError::ErrOracleSpreadExceeded);
            }
            Ok((q.price_e8, q.timestamp))
        }
    }
}

/// Evaluates staleness and max bps spread across two feeds, returning `(p1_e8, p2_e8, bps_spread)`.
pub fn evaluate_oracle_guard(
    env: &Env,
    policy: &OracleGuardPolicy,
) -> Result<(i128, i128, u32), AegisError> {
    let (p1, ts1) = read_normalized_feed(env, &policy.primary)?;
    let (p2, ts2) = read_normalized_feed(env, &policy.secondary)?;

    let now = env.ledger().timestamp();
    if now.saturating_sub(ts1) > policy.max_staleness_secs
        || now.saturating_sub(ts2) > policy.max_staleness_secs
    {
        return Err(AegisError::ErrOracleStale);
    }

    let min_p = p1.min(p2);
    if min_p <= 0 {
        return Err(AegisError::ErrOracleSpreadExceeded);
    }
    let diff = (p1 - p2).abs();
    let bps_i128 = diff
        .checked_mul(10_000)
        .ok_or(AegisError::ErrOracleSpreadExceeded)?
        / min_p;

    let bps_u32 = u32::try_from(bps_i128).unwrap_or(u32::MAX);
    if bps_u32 > policy.max_bps_spread {
        return Err(AegisError::ErrOracleSpreadExceeded);
    }

    Ok((p1, p2, bps_u32))
}

/// Reconciles & optionally emits `v1/oracle_chk` on non-reverting probe paths.
pub fn enforce_oracle_guard_if_enabled(
    env: &Env,
    policy_opt: Option<OracleGuardPolicy>,
) -> Result<(), AegisError> {
    let Some(policy) = policy_opt else {
        return Ok(());
    };
    if !policy.enabled {
        return Ok(());
    }
    let (p1, p2, bps) = evaluate_oracle_guard(env, &policy)?;
    emit_oracle_chk(env, true, 0, p1, p2, bps);
    Ok(())
}
