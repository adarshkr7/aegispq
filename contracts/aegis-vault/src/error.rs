use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AegisError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    /// Ed25519-only or downgrade auth rejected once mode >= HYBRID_ENFORCED.
    ErrModeLocked = 3,
    /// Signature digest mux_id or epoch mismatch against bucket / invocation target.
    ErrMuxMismatch = 4,
    /// Fleet beacon upgrade attempted before activation ledger or after vault veto.
    ErrTimelockActive = 5,
    /// Target CAP-84 muxed bucket is quarantined.
    ErrBucketQuarantined = 6,
    /// Per-tx or epoch cap exceeded for target muxed bucket.
    ErrBucketCapExceeded = 7,
    /// Nonce already consumed or signature bound to stale epoch.
    ErrReplayOrStaleEpoch = 8,
    /// Oversized or malformed PQ key/signature rejected before host verification.
    ErrInvalidPayloadLen = 9,
    /// SLH-DSA slot is an honest interface stub until Stellar host support lands.
    ErrAlgStubOnly = 10,
    /// Required signature leg(s) missing or invalid under active migration mode.
    ErrInvalidQuorum = 11,
    /// Migration mode transitions must be strictly monotonic.
    ErrNonMonotonicMode = 12,
    /// Sunset timestamp has not yet been reached.
    ErrSunsetNotReached = 13,
    /// Caller or signer is not authorized for this operation.
    ErrUnauthorized = 14,
    /// Spend or cap amount must be positive.
    ErrInvalidAmount = 15,
    /// Muxed bucket ID is unconfigured or invalid.
    ErrBucketNotConfigured = 16,
    /// Fleet upgrade was vetoed or vault executable hash is pinned.
    ErrFleetVetoed = 17,
}
