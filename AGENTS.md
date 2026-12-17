# AGENTS.md — Reproducible Verification Guide for Judges & AI Reviewers

## Overview
`AegisPQ` is an algorithm-agile post-quantum custody and autonomous agent policy engine built for **Stellar Hacks: Full Orbit** on **Protocol 30 ("Bell")**, integrating Hybrid `Ed25519 + CAP-87 ML-DSA`, `CAP-84` muxed isolation, `P28 / CAP-85` `FleetBeacon` governance, `@stellar/mpp` pay-per-token streaming channels (`Bucket #103`), and Circle `CCTP V2` + Dual-Oracle guards (`Bucket #102`).

## Prerequisites
- Rust stable (`>= 1.92.0`, pinned in `rust-toolchain.toml` with `wasm32v1-none` target)
- `stellar-cli v30.0.1` (`v30.0.0+` required for Protocol 30)
- `curl`, `bash`, and Node `>= 22.12.0` (`npm` for `apps/mpp-proxy` and JSON inspection)

## Deterministic Verification Steps
1. **Run Full Workspace Unit + Seeded Adversarial Fuzz Suite (`seed=20261217`):**
   ```bash
   cargo test --workspace -- --nocapture
   ```
   Expects 0 failures across:
   - `inv_no_silent_downgrade` (256 cases)
   - `inv_muxed_replay_isolation` (256 cases)
   - `inv_mldsa_oversized_reject` (64 cases)
   - `inv_fleet_beacon_veto` (64 cases)
   - `bench_mldsa_footprint` (CPU/mem measurements for ML-DSA-44 / 65 / 87)
   - `test_custom_account_check_auth_hybrid_and_pq_only`
   - `test_token_balance_conservation_on_spend_and_quarantine`
   - `inv_mpp_channel_pq_topup_guard_and_refund_lifecycle`
   - `inv_pq_escalation_threshold_fleet_isolation_and_inbound_cctp`
   - `inv_oracle_guard_dual_feed_and_fault_circuit_breaker`
   - `inv_rolling_window_split_drain` (64 cases)

2. **Run TypeScript MPP Proxy Unit Tests (HTTP 402 + Local Token Fallback):**
   ```bash
   cd apps/mpp-proxy && npm test
   ```

3. **Run Offline Judge Gate (No Network Required):**
   ```bash
   ./scripts/judge-demo.sh --offline
   ```
   Outputs `./artifacts/judge-report.json` and `./artifacts/bench-mldsa.md`.

4. **Run Always-Live Protocol 30 Testnet Judge Gate (`~98s` measured end-to-end; `< 120s` cap):**
   ```bash
   ./scripts/judge-demo.sh --testnet
   # Sync tracked deployments/testnet.json cleanly from the same run:
   ./scripts/judge-demo.sh --testnet --update-deployments
   # Optional destination mint completion when EVM testnet credentials are supplied:
   ./scripts/judge-demo.sh --testnet --complete-evm-mint
   ```
   Opens a Bucket `#103` `one-way-channel` via Hybrid PQ auth, streams 5 `@stellar/mpp` 402 chunks and reconciles refund, probes live `Reflector` + `Chainlink` (`USDC/USD`) & simulated `MockFaultOracle`, triggers live out-of-policy domain rejection + Circle CCTP Domain `27` burn, queries RPC `v30.0.1` events + Circle Iris Sandbox V2 status, and emits a synchronized proof set in `./artifacts/judge-report.json`, `./artifacts/mpp-session.json`, and `./artifacts/testnet-live-run.json`.

5. **Verify Originality Window:**
   Confirm git history starts `>= Dec 14, 2026` (`git log --reverse`) and contains zero recycled external repositories or committed secret keys.

## Known Caveats (Honest Scoping)
- `soroban-sdk v30.0.0`, Smart Account patterns, and `stellar-experimental/one-way-channel` are **unaudited**; this repository is a testnet prototype only.
- `apps/mpp-proxy` depends on `@stellar/mpp@^0.7.1` (latest on npm), whose peer dependencies require `mppx@^0.6.29` and `@stellar/stellar-sdk@^15.1.0` (verified cleanly via `npm ci && npm test`; newer standalone `mppx` `0.23.x` / `stellar-sdk` `17.x` violate `@stellar/mpp@0.7.1` peers). `channel-rpc.ts` handles Protocol 30 CAP-88 headers directly via `simulateTransaction`.
- `SLH-DSA` adapter (`AlgId::SlhDsaPlaceholder`) is an **interface stub only** returning `ErrAlgStubOnly` (`10`) until native Stellar host verification lands.
- `LayerZero V2` (`lz_endpoint = None`) and `AxelarStub` adapters are **unverified / interface stubs only** returning `ErrRailStubOnly` (`22`); zero LayerZero Testnet sends have been executed.
- `cctp_evm_mint_tx_hash` & `cctp_forward_tx_hash` remain `null` in `deployments/testnet.json`: Stellar Domain `27` burn + Circle Iris Sandbox V2 `complete` attestation are verified live, while destination EVM `receiveMessage()` and inbound EVM -> Stellar burn require funded Base Sepolia EVM gas/USDC (`--complete-evm-mint` supports `cast` and `viem`; inbound `CctpForwarder` is verified offline in `upgrade_invariants.rs`).
- `MockFaultOracle` (`CC7HFDFE...`) is a **simulated fault fixture** used alongside live `Reflector` + `Chainlink` `USDC/USD` feeds (`max_staleness_secs = 172800` for Chainlink testnet heartbeat) to demonstrate spread breaker behavior (`ERR_ORACLE_SPREAD_EXCEEDED = 19`).
- `Protocol 27` delegated session keys are enforced via application logic in `contracts/aegis-vault/src/session.rs` (expiry ledger, revocation, mux bucket scope, and `pq_escalation_threshold`), not a built-in native expiring spend-cap primitive.
- Stellar `RPC queryEvents` is beta; `crates/aegis-harness/src/event_assert.rs` automatically falls back to `getEvents` / `getTransaction` receipt decoding if schema/pagination differs.
- `AUTH_REVOCABLE` / `AUTH_CLAWBACK_ENABLED` regulated issuer assets remain subject to issuer governance flags even inside quarantined muxed buckets (`INV-5`).
