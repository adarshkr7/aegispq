//! Rolling spend window, shared by bucket limits and the cross-chain policy.

use soroban_sdk::{Env, Vec};

use crate::error::AegisError;
use crate::state::{SlidingWindowState, WindowBucketEntry, MAX_SLIDING_WINDOW_BUCKETS};

pub fn slot_width(window_ledgers: u32) -> u32 {
    let max_span = MAX_SLIDING_WINDOW_BUCKETS.saturating_sub(1).max(1) as u64;
    let w = (window_ledgers as u64).saturating_add(max_span - 1) / max_span;
    (w.max(1)) as u32
}

pub fn empty(env: &Env, window_ledgers: u32) -> SlidingWindowState {
    SlidingWindowState {
        window_ledgers,
        bucket_width: slot_width(window_ledgers),
        buckets: Vec::new(env),
        total_in_window: 0,
    }
}

/// Drops spend that has left the window. If the window length changed, earlier spend is kept and
/// moved to the latest slot it could belong to, so resizing a window never frees up room.
pub fn roll(
    env: &Env,
    prev: &SlidingWindowState,
    window_ledgers: u32,
) -> Result<SlidingWindowState, AegisError> {
    let now = env.ledger().sequence() as u64;
    let mut next = empty(env, window_ledgers);
    let cutoff = if now >= window_ledgers as u64 {
        now - window_ledgers as u64 + 1
    } else {
        0
    };

    for entry in prev.buckets.iter() {
        let entry_end = (entry.bucket_idx as u64)
            .saturating_add(1)
            .saturating_mul(prev.bucket_width as u64);
        if entry_end <= cutoff {
            continue;
        }
        let idx = if prev.bucket_width == next.bucket_width {
            entry.bucket_idx
        } else {
            (entry_end.saturating_sub(1) / next.bucket_width as u64) as u32
        };
        add(&mut next, idx, entry.amount)?;
    }
    Ok(next)
}

/// Rolls the window to the current ledger and adds `amount`, refusing to exceed `cap`.
pub fn spend(
    env: &Env,
    prev: &SlidingWindowState,
    window_ledgers: u32,
    cap: i128,
    amount: i128,
) -> Result<SlidingWindowState, AegisError> {
    let mut next = roll(env, prev, window_ledgers)?;
    let idx = env.ledger().sequence() / next.bucket_width;
    add(&mut next, idx, amount)?;
    if next.total_in_window > cap {
        return Err(AegisError::ErrBucketCapExceeded);
    }
    Ok(next)
}

fn add(state: &mut SlidingWindowState, idx: u32, amount: i128) -> Result<(), AegisError> {
    let sum = |a: i128, b: i128| a.checked_add(b).ok_or(AegisError::ErrBucketCapExceeded);
    state.total_in_window = sum(state.total_in_window, amount)?;

    let buckets = &mut state.buckets;
    for i in 0..buckets.len() {
        let mut cur = buckets.get(i).ok_or(AegisError::ErrBucketCapExceeded)?;
        if cur.bucket_idx == idx {
            cur.amount = sum(cur.amount, amount)?;
            buckets.set(i, cur);
            return Ok(());
        }
    }
    if buckets.len() >= MAX_SLIDING_WINDOW_BUCKETS {
        // Defensive fallback: coalesce oldest bucket forward rather than dropping spend.
        let oldest = buckets.get(0).ok_or(AegisError::ErrBucketCapExceeded)?;
        let mut second = buckets.get(1).ok_or(AegisError::ErrBucketCapExceeded)?;
        second.amount = sum(second.amount, oldest.amount)?;
        buckets.set(1, second);
        buckets.remove(0);
    }
    buckets.push_back(WindowBucketEntry {
        bucket_idx: idx,
        amount,
    });
    Ok(())
}
