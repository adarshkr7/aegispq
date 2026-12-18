# AGENTS.md — Reproducible Verification Guide for Judges & AI Reviewers

## Overview
`AegisPQ` is an algorithm-agile post-quantum custody and autonomous agent policy engine built for **Stellar Hacks: Full Orbit** on **Protocol 30 ("Bell")**, integrating Hybrid `Ed25519 + CAP-87 ML-DSA`, `CAP-84` muxed isolation with per-bucket internal token ledgers, `P28 / CAP-85` `FleetBeacon` governance, `@stellar/mpp` pay-per-token streaming channels (`Bucket #103`), and Circle `CCTP V2` + Dual-Oracle guards (`Bucket #102`). This repository is an **unaudited testnet hackathon prototype** (not production-ready and not end-to-end quantum-proof).

## Prerequisites
- Rust stable (`>= 1.92.0`, pinned in `rust-toolchain.toml` with `wasm32v1-none` target)
- `stellar-cli v30.0.1` (`v30.0.0+` required for Protocol 30)
- `curl`, `bash`, and Node `>= 22.12.0` (`npm` for `apps/mpp-proxy` and JSON inspection)

## Deterministic Verification Steps
1. **Run Full Workspace Unit, Adversarial & Seeded Fuzz Suite (`seed=20261217`):**
   ```bash
   cargo test --workspace -- --nocapture
   ```
   Expects 0 failures across **24 tests** (`aegis-harness` [8], `upgrade_invariants` [10], `aegis-vault` [3], `fleet-beacon` [3]), including:
   - `inv_no_silent_downgrade` & `inv_muxed_replay_isolation` (256 cases each)
   - `inv_mldsa_oversized_reject`, `inv_fleet_beacon_veto` & `inv_rolling_window_split_drain` (64 cases each)
   - `bench_mldsa_footprint` (CPU/mem measurements for ML-DSA-44 / 65 / 87)
   - `inv_p2_real_soroban_auth_without_mock_all_auths`
   - `inv_p0_canonical_action_binding_and_cross_method_replay`
   - `inv_p0_per_bucket_balance_isolation_and_unsolicited_deposits`
   - `inv_p1_audit_probes_are_strictly_read_only`
   - `inv_p1_sliding_window_boundary_and_cross_action_limits`
   - `inv_p1_ttl_archival_and_fail_closed_storage`
   - `inv_oracle_guard_dual_feed_and_fault_circuit_breaker`
   - `inv_mpp_channel_pq_topup_guard_and_refund_lifecycle`
   - `inv_pq_escalation_threshold_fleet_isolation_and_inbound_cctp`

2. **Run TypeScript MPP Proxy Unit Tests (HTTP 402 + Multi-Process Persistence + Body Cap):**
   ```bash
   cd apps/mpp-proxy && npm test
   ```
   Expects 5/5 passing (`deterministic-local-fallback`, `MPP_SECRET_KEY` enforcement, HTTP `402` challenge/voucher/restart recovery/stale rejection/close settlement, concurrent multi-process file-lock writes, and HTTP `413` bounded body rejection).

3. **Run Offline Judge Gate (No Network Required):**
   ```bash
   ./scripts/judge-demo.sh --offline
   ```
   Outputs `./artifacts/judge-report.json` and `./artifacts/bench-mldsa.md`.

4. **Run Always-Live Protocol 30 Testnet Judge Gate (`--fast` < 120s target; measured 112s):**
   ```bash
   # Fast one-command testnet judge gate (< 120s):
   ./scripts/judge-demo.sh --testnet --fast
   # Full live gate (re-runs 24 Rust workspace tests + live Protocol 30 verification):
   ./scripts/judge-demo.sh --testnet
   # Sync tracked deployments/testnet.json & artifacts cleanly from one run:
   ./scripts/judge-demo.sh --testnet --update-deployments
   # Optional destination mint completion when EVM testnet credentials are supplied:
   ./scripts/judge-demo.sh --testnet --complete-evm-mint
   ```
   Opens a Bucket `#103` `one-way-channel` via Action-Bound Hybrid PQ auth (`CDVWVJAEOH7FOVVA4K4FQK6YLSB3CYXQNMVXR4ZN5TKZOC3OI4KDODTS`), streams 5 `@stellar/mpp` 402 chunks (`deterministic-local-fallback` sample chunks) and reconciles refund into `Bucket #103`, probes live `Reflector` + `Chainlink` (`USDC/USD`, `decimals=18`) on `Vault #1` (`CASBYGQMMLGP6AATZ6FBQSRSRUBF73UIZ7WPO4O7K7MSRO4IDSCEJD6F`) & isolated `MockFaultOracle` on `Vault #2` (`CAUSQT4CI3P2REWI6MCDWDLRCEITNQNKTVGP27KIXSNVDK3QJ2C6QQHC`), triggers strictly zero-write out-of-policy domain rejection (`SlidingWindowState` and storage TTLs unchanged) + Circle CCTP Domain `27` burn, queries RPC `v30.0.1` events + Circle Iris Sandbox V2 status, and emits synchronized artifacts (`./artifacts/judge-report.json`, `./artifacts/mpp-session.json`, `./artifacts/testnet-live-run.json`).

5. **Redeploy From Scratch (Optional):**
   ```bash
   ./scripts/deploy-testnet.sh
   ```
   Requires `>= 3,500,000` Testnet USDC stroops (3.5 USDC) on `aegis-deployer` to fund Vault `#1` buckets `#101` (500K), `#102` (1M), and `#103` (2M), plus records `wasm_hashes` & `one_way_channel_commit` in `deployments/testnet.json`.

6. **Verify Originality & Git History:**
   Confirm git history starts `>= Dec 14, 2026` (`git log --reverse`) and contains zero committed `.env` or secret keys. *(Note to maintainers: commit `673a71b` temporarily added `Stellar Hacks Full Orbit Research Cockpit.html`, deleted in `d81ccf5`; address via approved history cleanup or clean public export before flipping repository visibility.)*

## Known Caveats (Honest Scoping)
- `soroban-sdk v30.0.0`, Smart Account patterns, and `stellar-experimental/one-way-channel` are **unaudited**; this repository is a testnet prototype only.
- **PQ Boundary & Pause Limitation:** `CAP-87 ML-DSA-65 + Ed25519` protects vault funding/approval governance; funded `one-way-channel` chunks use Ed25519 commitment keys. `FleetBeacon::emergency_pause_vault` and `freeze_bucket` block *new* channel opens/top-ups immediately, **but cannot revoke already-signed Ed25519 vouchers against funded channel exposure**; `start_channel_reclaim`, `finish_channel_refund`, and `reconcile_closed_channel` remain callable during pause.
- `AegisVault` enforces bucket isolation via internal `BucketBalance(mux_id, token)` + `TotalAllocatedBalance(token)` accounting; unsolicited transfers do not silently credit buckets.
- `apps/mpp-proxy` depends on `@stellar/mpp@^0.7.1` (`mppx@^0.6.29`, `@stellar/stellar-sdk@^15.1.0`), requires `MPP_SECRET_KEY` (>=32 chars), serializes concurrent workers via exclusive `.lock` files and `fsyncSync` temp-file renames (`createFileAtomicStore`), caps request bodies (`MAX_BODY_BYTES`, default 64 KiB, HTTP `413`), and defaults to `deterministic-local-fallback` 10-token sample chunks (not real LLM inference) unless OpenAI-compatible env vars are configured.
- `SLH-DSA` adapter (`AlgId::SlhDsaPlaceholder`) is an **interface stub only** returning `ErrAlgStubOnly` (`10`) until native Stellar host verification lands.
- `LayerZero V2` (`lz_endpoint = None`) and `AxelarStub` adapters are **unverified / interface stubs only** returning `ErrRailStubOnly` (`22`); zero LayerZero Testnet sends have been executed.
- `cctp_evm_mint_tx_hash` & `cctp_forward_tx_hash` remain `null` in `deployments/testnet.json`: Stellar Domain `27` burn + Circle Iris Sandbox V2 `complete` attestation are verified live, while destination EVM `receiveMessage()` and inbound EVM -> Stellar burn require funded Base Sepolia EVM gas/USDC (`--complete-evm-mint` supports `cast` and `viem`; inbound `receive_cctp_inbound` parsing, replay, and delta credit are verified offline in `upgrade_invariants.rs`).
- `MockFaultOracle` (`CBPFBMIZ...`) is an **isolated simulated fault fixture** restricted to `Vault #2` (`is_demo_fault_only = true`); live `Vault #1` (`is_demo_fault_only = false`) strictly rejects `MockFaultOracle` (`ERR_INVALID_ORACLE_CONFIG = 30`). Both `Reflector` (`14`) and `Chainlink` (`18`) require exact `spec.decimals == on_chain_decimals` matching; `max_staleness_secs = 172800` accommodates Chainlink testnet heartbeat alongside live `Reflector` `USDC/USD`.
- **Archived Channel Recovery & Fleet Upgrade Model:** `bump_vault_ttl` renews `ChannelPolicy`, active `ApprovedChannel`, and `UsedCommitmentKey` TTLs (`bump_channel_ttl` & `bump_beacon_ttl` renew explicit/historical entries); if an entry still archives under Soroban state expiration, recovery uses `stellar contract restore` (`RestoreFootprintOp`), while failing closed (`ErrChannelNotFound`) until restored. `FleetBeacon::dispatch_vault_upgrades` invokes `AegisVault::apply_fleet_upgrade` directly for standalone vaults; `activate_fleet_upgrade` + `publish_shared_executable_ref` serve CAP-85 `ExternalRef`-bound vaults.
- `Protocol 27` delegated session keys are enforced via application logic in `contracts/aegis-vault/src/session.rs` (`valid_until_ledger`, revocation, mux bucket scope, non-reusable commitment exclusion, and `pq_escalation_threshold`).
- Stellar `RPC queryEvents` is beta; `crates/aegis-harness/src/event_assert.rs` falls back to `getEvents` / `getTransaction` receipt decoding when schema/pagination differs.
- `AUTH_REVOCABLE` / `AUTH_CLAWBACK_ENABLED` regulated issuer assets remain subject to issuer governance flags even inside quarantined muxed buckets (`INV-5`).
