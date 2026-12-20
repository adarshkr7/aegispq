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
    /// Per-transaction or rolling-window cap exceeded for target muxed bucket.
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
    /// Oracle timestamp exceeded configured max_staleness_secs threshold.
    ErrOracleStale = 18,
    /// Dual-oracle spread exceeded configured max_bps_spread circuit breaker.
    ErrOracleSpreadExceeded = 19,
    /// Cross-chain destination domain is not allowlisted in CrossChainPolicy.
    ErrDomainDenied = 20,
    /// Cross-chain 32-byte recipient hash is not allowlisted in CrossChainPolicy.
    ErrRecipientDenied = 21,
    /// Requested cross-chain rail is an interface stub only (not wired live).
    ErrRailStubOnly = 22,
    /// Operation exceeds session ceiling/threshold and requires Hybrid Ed25519 + ML-DSA quorum.
    ErrPqEscalationRequired = 23,
    /// Application-layer delegated session key has expired or been revoked.
    ErrSessionKeyExpired = 24,
    /// No active MPP payment channel is recorded for Bucket #103.
    ErrChannelNotFound = 25,
    /// A previous MPP payment channel is still active or channel state forbids this transition.
    ErrChannelActive = 26,
    /// Signature valid_until_ledger has elapsed or exceeds the maximum permitted TTL window.
    ErrSignatureExpired = 27,
    /// Target CAP-84 bucket lacks sufficient allocated token balance for this outflow.
    ErrInsufficientBucketBalance = 28,
    /// Signature payload_hash does not match the contract-derived canonical action hash.
    ErrInvalidActionPayload = 29,
    /// Oracle policy configuration is invalid or uses a disallowed mock feed on a live vault.
    ErrInvalidOracleConfig = 30,
    /// Channel deployment, balance delta, or settlement invariants failed verification.
    ErrInvalidChannelState = 31,
    /// Inbound CCTP message, attestation, domain, recipient, or amount failed verification.
    ErrInvalidCctpMessage = 32,
    /// Commitment key or session key identifier has already been used or revoked.
    ErrKeyAlreadyUsed = 33,
    /// Fleet upgrade lacks prior vault-quorum consent for this exact version and WASM hash.
    ErrUpgradeNotApproved = 34,
    /// Vault code is delegated to a CAP-85 shared executable, which a classical key could swap.
    ErrSharedExecutableBound = 35,
    /// The bucket is configured for a different token.
    ErrTokenMismatch = 36,
    /// A price feed reports a value outside the configured absolute band.
    ErrOraclePriceOutOfBand = 37,
}
