# AegisPQ — Algorithm-Agile Post-Quantum Migration Vault (Protocol 30 "Bell")

> **Testnet Prototype** • Built on unaudited `soroban-sdk v30.0.0` • Original Work (Dec 14–29, 2026)  
> Built for [Stellar Hacks: Full Orbit](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail)

## Problem
Stellar’s **Dec 4, 2026 Quantum Preparedness Update** highlights hybrid **ML-DSA + Ed25519** migration, **SLH-DSA** algorithm agility, and **Stage-2 G-account preparation**. Standalone single-key `ML-DSA` smart-account demos skip the critical operational invariants institutions need in production:
1. **No Silent Downgrade:** Preventing rollback from `HYBRID_ENFORCED` or `PQ_ONLY` back to classical `Ed25519`-only auth—even across contract fleet upgrades.
2. **Blast-Radius Isolation:** Compartmentalizing treasury buckets using Protocol 30 `CAP-84` muxed contract addresses (`W...`) with explicit `mux_id` + `policy_epoch` signature binding.
3. **Safe Fleet Governance:** Propagating policy/verifier updates via `P28` (`CAP-85`) shared executables (`ContractExecutable::ExternalRef` / `ExecutableRefs`) with enforced ledger timelocks and per-vault opt-out vetoes.
4. **Deterministic Proof:** Replacing untestable claims with seeded Rust adversarial fuzzing (`seed=20261217`) and structured `v1/*` event audit trails.

## Architecture (7 Layers)
1. **CLI & `AGENTS.md` Runner (`crates/aegis-cli`, `scripts/judge-demo.sh`):** One-command `< 120s` verification gate (`--offline` and `--testnet`).
2. **Adversarial Fuzz & Replay Harness (`crates/aegis-harness`):** Seeded `proptest` invariants (`256 + 256 + 64 + 64` cases) + fault-replay checks.
3. **`AegisVault` Policy Core (`contracts/aegis-vault`):** Custom account (`CustomAccountInterface::__check_auth`) + monotonic state machine (`HybridInit → HybridEnforced → PqOnly → SunsetLocked`).
4. **CAP-84 Muxed Sub-Treasury (`contracts/aegis-vault/src/muxed.rs`):** Per-bucket spend caps, quarantine freeze (`freeze_bucket`), and domain-separated digest binding `(network_id, contract_id, mux_id, policy_epoch, nonce, payload_hash)`.
5. **Crypto-Agile Verifier Adapters (`contracts/aegis-vault/src/adapters.rs`):** Classical `Ed25519`, native `CAP-87` `ML-DSA-44 / 65 / 87`, and an explicitly flagged `SLH-DSA` interface stub (`ERR_ALG_STUB_ONLY`).
6. **`FleetBeacon` (`contracts/fleet-beacon`):** `P28` shared-executable upgrade coordination with timelock (`ERR_TIMELOCK_ACTIVE`), `CAP-85` `ExecutableRefs` publishing (`publish_shared_executable_ref`), per-vault veto (`veto_or_pin_vault`), and isolated vault pause (`emergency_pause_vault`).
7. **Observability (`crates/aegis-harness/src/event_assert.rs`):** `v1/key_enrolled`, `v1/mode_adv`, `v1/spend_ok`, `v1/bucket_lock`, `v1/auth_deny`, `v1/fleet_tick` consumed via `RPC queryEvents` (beta) with automatic `getEvents` / `getTransaction` fallback.

## One-Command Judge Verification (`< 2 minutes`)
```bash
git clone https://github.com/adarshkr7/aegispq.git && cd aegispq
./scripts/judge-demo.sh --testnet
```
Air-gapped local replay (no network needed):
```bash
./scripts/judge-demo.sh --offline
```
See [`AGENTS.md`](./AGENTS.md) for deterministic verification steps.

## Security Invariants Tested (`cargo test --workspace`)
- **INV-1 (CRITICAL) — No Silent Downgrade:** `Ed25519`-only signatures always fail with `ErrModeLocked (3)` once `mode >= HybridEnforced`; mode transitions reject non-monotonic steps (`ErrNonMonotonicMode (12)`). (`inv_no_silent_downgrade`, 256 cases)
- **INV-2 (CRITICAL) — Cross-Epoch & Cross-Bucket Replay Isolation:** Replaying a Bucket `#101` signature on `#102` rejects with `ErrMuxMismatch (4)`; stale epochs or reused nonces reject with `ErrReplayOrStaleEpoch (8)`. (`inv_muxed_replay_isolation`, 256 cases)
- **INV-3 (HIGH) — ML-DSA Budget & Payload Cap:** Oversized/malformed PQ keys & signatures fail with `ErrInvalidPayloadLen (9)` before host crypto decoding. (`inv_mldsa_oversized_reject`, 64 cases)
- **INV-4 (HIGH) — Timelocked Fleet Upgrade Veto:** Upgrades fail with `ErrTimelockActive (5)` prior to `activation_ledger`; vetoed/pinned vaults stay on prior executable versions. (`inv_fleet_beacon_veto`, 64 cases)
- **INV-5 (MEDIUM) — Asset Flag Awareness:** Regulated assets using `AUTH_REVOCABLE` / `AUTH_CLAWBACK_ENABLED` remain subject to issuer clawback/freeze flags even inside quarantined muxed buckets.
- **INV-6 (OPERATIONAL) — Safety Pinning:** `Cargo.lock` and `rust-toolchain.toml` pin `soroban-sdk v30.0.0` (unaudited) and `stellar-cli v30.0.1`.

## Measured CAP-87 ML-DSA Footprint ([`artifacts/bench-mldsa.md`](./artifacts/bench-mldsa.md))
Measured in `soroban-sdk v30.0.0` default Soroban budget (`execute_spend` = domain hash + Ed25519 + CAP-87 ML-DSA + bucket cap + SAC transfer):

| Scheme | PK Bytes | Sig Bytes | CPU Instructions | Memory Bytes | Fits Single Tx Budget |
|---|---:|---:|---:|---:|---|
| Hybrid Ed25519 + ML-DSA-44 | 1,312 | 2,420 | 2,715,115 | 191,841 | YES |
| Hybrid Ed25519 + ML-DSA-65 | 1,952 | 3,309 | 3,680,396 | 215,386 | YES |
| Hybrid Ed25519 + ML-DSA-87 | 2,592 | 4,627 | 5,274,156 | 252,672 | YES |

*(Live Protocol 30 Testnet `execute_spend` hybrid Ed25519 + ML-DSA-65 transaction fee charged: `588,407` stroops = `0.05884 XLM`.)*

## Live Protocol 30 Testnet Proofs ([`deployments/testnet.json`](./deployments/testnet.json))
- **FleetBeacon:** `CCICS2F6IHEEN57M2Q5COH3EDZVWRUBAHL66NLIT7XRCAPAFKEM2AZ4B` ([Explorer](https://stellar.expert/explorer/testnet/contract/CCICS2F6IHEEN57M2Q5COH3EDZVWRUBAHL66NLIT7XRCAPAFKEM2AZ4B))
- **AegisVault #1 (HybridEnforced, Fleet v2):** `CBU7LPKPU5VJK52K43XENGTF37PAQ4NOPK7ST7EHJJ6ZHTAEAPFA3YGP` ([Explorer](https://stellar.expert/explorer/testnet/contract/CBU7LPKPU5VJK52K43XENGTF37PAQ4NOPK7ST7EHJJ6ZHTAEAPFA3YGP))
- **AegisVault #2 (Vetoed & Pinned at v1):** `CD7M27DKUXAMYBWMRCYACC35EFAVDJBILLOHPNDRZUSN4FPCOIAFYKZL` ([Explorer](https://stellar.expert/explorer/testnet/contract/CD7M27DKUXAMYBWMRCYACC35EFAVDJBILLOHPNDRZUSN4FPCOIAFYKZL))
- **Demo SAC Token (`AEGIS`):** `CDQMXPPRR35KGEUH44KN6OGMNQZ5VLDNCTKNXJHECCXDOFTPC5CPM2BE` ([Explorer](https://stellar.expert/explorer/testnet/contract/CDQMXPPRR35KGEUH44KN6OGMNQZ5VLDNCTKNXJHECCXDOFTPC5CPM2BE))
- **CAP-84 `W...` Muxed Addresses:**
  - Vault #1 Bucket `#101` (Reserve): `WBU7LPKPU5VJK52K43XENGTF37PAQ4NOPK7ST7EHJJ6ZHTAEAPFA2AAAAAAAAAAAMXOGG`
  - Vault #1 Bucket `#102` (Quarantined Ops): `WBU7LPKPU5VJK52K43XENGTF37PAQ4NOPK7ST7EHJJ6ZHTAEAPFA2AAAAAAAAAAAM27VG`
  - Vault #2 Target `#101` (Spend Destination): `WD7M27DKUXAMYBWMRCYACC35EFAVDJBILLOHPNDRZUSN4FPCOIAFYAAAAAAAAAAAMWZCC`
- **Verified Live Testnet Transactions:**
  - **Hybrid Ed25519 + ML-DSA-65 Spend to `W...` Bucket `#101`:** [`ff356202d5798e1af3c6991579e0118f9e5b993111609d281b8b922f454ef42f`](https://stellar.expert/explorer/testnet/tx/ff356202d5798e1af3c6991579e0118f9e5b993111609d281b8b922f454ef42f)
  - **Attack A — Ed25519-Only Downgrade Denied (`ERR_MODE_LOCKED = 3`):** [`c5d9b3e6f20dbc4a1aa9182baa0664fca5c57b8372be388e95aa742d2e56b4e9`](https://stellar.expert/explorer/testnet/tx/c5d9b3e6f20dbc4a1aa9182baa0664fca5c57b8372be388e95aa742d2e56b4e9)
  - **Attack B — Cross-Bucket Mux Spoof Denied (`ERR_MUX_MISMATCH = 4`):** [`01d6a476b97b4c56795df7805ecc40c81d798e7003accc432cb4a78556add8dc`](https://stellar.expert/explorer/testnet/tx/01d6a476b97b4c56795df7805ecc40c81d798e7003accc432cb4a78556add8dc)
  - **SLH-DSA Interface Stub Check (`ERR_ALG_STUB_ONLY = 10`):** [`eac02af312ea444a5852567675e5bb669666b4d5f1a9799c19311d88b121e160`](https://stellar.expert/explorer/testnet/tx/eac02af312ea444a5852567675e5bb669666b4d5f1a9799c19311d88b121e160)
  - **Bucket `#102` Quarantine (`v1/bucket_lock`):** [`d4aee147a8d408f68832821e1cdf2853bb2dae5169b9b4ecc0d489a04a2d7b1f`](https://stellar.expert/explorer/testnet/tx/d4aee147a8d408f68832821e1cdf2853bb2dae5169b9b4ecc0d489a04a2d7b1f)
  - **Fleet Upgrade Queued (`activation_ledger = 6298097`):** [`eaf16e18cb9012daf2dfe056ed88adeccd304b3f30e66b68cb7fb017a0d2df65`](https://stellar.expert/explorer/testnet/tx/eaf16e18cb9012daf2dfe056ed88adeccd304b3f30e66b68cb7fb017a0d2df65)
  - **Vault #2 Opt-Out Veto:** [`5620386fe647e3605e1c6f01e6965ad165ed69692b4d17cd92b8807c24693d7b`](https://stellar.expert/explorer/testnet/tx/5620386fe647e3605e1c6f01e6965ad165ed69692b4d17cd92b8807c24693d7b)
  - **CAP-85 Shared ExecutableRef Published (`aegis_v1`):** [`51cf42698e81b076159992c641abdccf99e0208c7af0b211795af32b9ca54de9`](https://stellar.expert/explorer/testnet/tx/51cf42698e81b076159992c641abdccf99e0208c7af0b211795af32b9ca54de9)
  - **Timelocked Fleet Upgrade Activated (`Vault #1 -> v2`, `Vault #2` stayed `v1`):** [`99dadd52ba32013d505eedb872bdc43166efeb57341b8c331cd72d102523a3ae`](https://stellar.expert/explorer/testnet/tx/99dadd52ba32013d505eedb872bdc43166efeb57341b8c331cd72d102523a3ae)
- **Verified Event Audit Trail:** [`./artifacts/judge-report.json`](./artifacts/judge-report.json) (RPC `queryEvents` beta checked; automatic `getEvents` fallback verified against live `v1/*` events).

## Finished vs. Mocked (Honest Disclosure)
| Component | Status | Honest Disclosure |
|---|---|---|
| Hybrid `Ed25519 + ML-DSA` policy vault | **LIVE ON TESTNET** | Real `CAP-87` verification (`ff356202...`); built on unaudited `soroban-sdk v30.0.0` |
| Monotonic mode lock + downgrade veto | **LIVE & FUZZED** | 256 seeded `proptest` cases + live testnet `AuthDenyEvent` proofs |
| `CAP-84` `W...` muxed sub-treasury caps | **LIVE ON TESTNET** | Real `W...` strkey round-trip (`WD7M...`) + `u64` `mux_id` digest isolation |
| `P28 / CAP-85` shared-executable fleet beacon | **LIVE (2-vault fleet)** | Timelocked `FleetBeacon`, `ExecutableRefs` publish, and per-vault opt-out veto verified live |
| `SLH-DSA` verifier adapter | **INTERFACE STUB ONLY** | Clearly stubbed (`ERR_ALG_STUB_ONLY = 10`, verified live `eac02af3...`); signals crypto-agility per Dec 4 update |
| `OZ Relayer` fee sponsorship | **NOT SHIPPED** | Intentionally cut per sprint scope; never mocked as live |
| Consumer web UI / wallet extension | **INTENTIONALLY OMITTED** | Solo CLI-first engineering build maximizing Working Product tie-breaker reliability |
