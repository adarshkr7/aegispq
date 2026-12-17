# AGENTS.md — Reproducible Verification Guide for Judges & AI Reviewers

## Overview
`AegisPQ` is an algorithm-agile post-quantum migration vault and adversarial verification harness built for **Stellar Hacks: Full Orbit** on **Protocol 30 ("Bell")**.

## Prerequisites
- Rust stable (`>= 1.92.0`, pinned in `rust-toolchain.toml` with `wasm32v1-none` target)
- `stellar-cli v30.0.1` (`v30.0.0+` required for Protocol 30)
- `curl`, `bash`, and Node `>= 22.12.0` (only used in `judge-demo.sh` for JSON inspection of `deployments/testnet.json`)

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

2. **Run Offline Judge Gate (No Network Required):**
   ```bash
   ./scripts/judge-demo.sh --offline
   ```
   Outputs `./artifacts/judge-report.json` and `./artifacts/bench-mldsa.md`.

3. **Run Live Protocol 30 Testnet Judge Gate (`< 120s` target):**
   ```bash
   ./scripts/judge-demo.sh --testnet
   ```
   Verifies live contract IDs listed in `deployments/testnet.json`, queries RPC `v30.0.1` (`queryEvents` beta with automatic `getEvents` / `getTransaction` fallback), and updates `./artifacts/judge-report.json`.

4. **Verify Originality Window:**
   Confirm git history starts `>= Dec 14, 2026` (`git log --reverse`) and contains zero recycled external repositories or committed secret keys.

## Known Caveats (Honest Scoping)
- `soroban-sdk v30.0.0` and Smart Account patterns are **unaudited**; this repository is a testnet prototype only.
- `SLH-DSA` adapter (`AlgId::SlhDsaPlaceholder`) is an **interface stub only** returning `ErrAlgStubOnly` (`10`) until native Stellar host verification lands.
- Stellar `RPC queryEvents` is beta; `crates/aegis-harness/src/event_assert.rs` automatically falls back to `getEvents` / `getTransaction` receipt decoding if schema/pagination differs.
- `AUTH_REVOCABLE` / `AUTH_CLAWBACK_ENABLED` regulated issuer assets remain subject to issuer governance flags even inside quarantined muxed buckets (`INV-5`).
