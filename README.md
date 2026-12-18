# AegisPQ: Post-Quantum Policy Engine for Autonomous Cross-Chain Treasuries & Pay-Per-Token AI Agents

> **Stellar Hacks: Full Orbit — Protocol 30 ("Bell") Testnet Prototype** *(not audited, not production-ready, and not end-to-end quantum-proof — see the PQ & pause boundary disclosures below)*.
>
> Integrates all three 2026 Stellar pillars in one verifiable treasury architecture:
> 1. **Protocol 30 Quantum & Isolation Custody (`AegisVault` + `FleetBeacon`):** Action-bound `CAP-87` hybrid `Ed25519 + ML-DSA-65` quorum, `CAP-84` `W...` muxed sub-treasuries backed by per-bucket internal token ledgers (`#101` Reserve, `#102` Cross-Chain Treasury, `#103` AI Inference), and `P28 / CAP-85` timelocked fleet emergency pause & opt-out veto.
> 2. **MPP Pay-Per-Token AI Streaming (`@stellar/mpp` + `one-way-channel`):** Vault-governed USDC channel funding (`#103`) to allowlisted recipients, unique session `commitment_key` off-chain HTTP `402` vouchers with persistent server-side state (`createFileAtomicStore`), 1-tx close + reconciliation, and PQ-gated open/top-ups (`ERR_PQ_ESCALATION_REQUIRED = 23`).
> 3. **Cross-Chain Treasury Router & Oracle Guard (`Circle CCTP V2`):** `CrossChainPolicy` domain/recipient allowlists + bounded sliding-window rate limits (`#102`), app-layer P27 delegated session key threshold escalation, live `TokenMessengerMinter::deposit_for_burn_with_hook` + Circle Iris V2 attestation, and dual-oracle circuit breaker (`Reflector` + `Chainlink` live + isolated `Vault #2` fault fixture), with `LayerZero V2` & `Axelar` honestly gated as stubs (`ERR_RAIL_STUB_ONLY = 22`).

---

## Architecture

```
                         Human Governance Quorum
            [Action-Bound Ed25519 + CAP-87 ML-DSA-65 (tag+epoch+nonce+expiry)]
                                     |
         +---------------------------+---------------------------+
         |                           |                           |
         v                           v                           v
  [CAP-84 Bucket #101]      [CAP-84 Bucket #102]       [CAP-84 Bucket #103]
  Per-Bucket Ledger         Per-Bucket Ledger          Per-Bucket Ledger
   Reserve Treasury          Cross-Chain Agent          MPP AI Inference
   (PQ Hybrid Locked)       (Bounded Sliding Win)      (Allowlisted Channel)
         |                           |                           |
         |                   +-------+-------+                   v
         |                   |  OracleGuard  |          channel_factory::open
         |                   | Reflector +   |          (verified token delta)
         |                   | Chainlink     |                   |
         |                   +-------+-------+                   v
         |                           |                  [one-way-channel]
         |           +---------------+-------+       402 Vouchers    1-Tx Close
         |           |                       |       (Ed25519 off-ch)& Reconcile
         |           v                       v           |            |
         |    [Circle CCTP V2]       [LZ / Axelar]       v            v
         |    deposit_for_burn       ERR_RAIL_STUB   Node Proxy   Vault #1
         |    + Iris V2 Attest        (code = 22)    (/v1/infer)  Bucket #103
         |
         v
  [FleetBeacon (P28/CAP-85)] --> Emergency Pause / Timelock / Opt-Out Veto
                                 (Blocks new opens/top-ups; reclaim/refund stays open)
```

---

## Implemented / Partial / Stubbed (Honest Disclosure)

| Component | Status | Implementation & Honest Scope |
|---|---|---|
| **Action-Bound Hybrid `Ed25519 + ML-DSA-65` Custody** | **IMPLEMENTED (LIVE ON TESTNET)** | Custom signatures derive internal canonical action hashes bound to method tag, network ID, vault address, bucket, epoch, session key, nonce, expiry ledger, and all action arguments; `__check_auth` uses a separate tag restricted to self-governance `ContractContext` calls. Built on **unaudited** `soroban-sdk v30.0.0`. `HybridInit` permits dual-or-single bootstrap before monotonic transition to `HybridEnforced` / `PqOnly`. |
| **`CAP-84` Muxed Buckets & Per-Bucket Token Ledger** | **IMPLEMENTED (LIVE ON TESTNET)** | `BucketBalance(mux_id, token)` + `TotalAllocatedBalance(token)` segregate USDC/SAC allocations inside `AegisVault`. All spends, bridges, and channel openings debit only the target bucket after verified balance deltas; unsolicited transfers do not silently credit any bucket. *(Mux IDs alone do not separate contract balances at the token level; isolation is enforced by `AegisVault`'s internal bucket ledger.)* |
| **MPP Streaming Governance (`#103`) & Persistent Proxy** | **IMPLEMENTED (LIVE ON TESTNET)** | Uses `@stellar/mpp@^0.7.1` (`mppx@^0.6.29`, `@stellar/stellar-sdk@^15.1.0`) + **unaudited** `stellar-experimental/one-way-channel` (pinned commit `25dea1b`). Enforces allowlisted recipients, unused single-channel commitment keys, multi-channel reconciliation, mandatory `MPP_SECRET_KEY` (>=32 chars), cross-process `.lock` serialization + `fsyncSync` temp-file rename (`createFileAtomicStore`, noting OS/disk cache limits on sudden power loss), and `MAX_BODY_BYTES` (64 KiB, HTTP `413`) before payment middleware. |
| **Bounded Sliding-Window Quota & Strict Zero-Write Probes** | **IMPLEMENTED (LIVE ON TESTNET)** | `SlidingWindowState` maintains a bounded 32-bucket rolling window shared intentionally across spend + bridge on `#102` (`execute_spend` disabled on `#103` while `ChannelPolicy` active). `audit_cross_chain_attempt`, `get_policy`, `probe_oracle_guard`, and `FleetBeacon::get_vault_state` perform zero storage writes and zero TTL mutations. |
| **Dual-Oracle Guard (`Reflector` + `Chainlink`) & Fault Demo** | **IMPLEMENTED (LIVE + ISOLATED FIXTURE)** | Immutable `is_demo_fault_only` flag rejects `MockFaultOracle` in live `Vault #1` (`ERR_INVALID_ORACLE_CONFIG = 30`). Live `Vault #1` requires exact `spec.decimals == on_chain_decimals` for both `Reflector` (`14`) and `Chainlink` (`18`, scaled `1e8`, `max_staleness_secs = 172800` for testnet heartbeat) and enforces the breaker during actual `execute_cross_chain_bridge` (`ERR_ORACLE_SPREAD_EXCEEDED = 19` shown via isolated demo `Vault #2` at `$0.91`). |
| **`FleetBeacon` (`P28 / CAP-85`) & TTL Lifecycle Guard** | **IMPLEMENTED (LIVE ON TESTNET)** | Admin-authenticated init/upgrade activation; `dispatch_vault_upgrades` invokes `AegisVault::apply_fleet_upgrade` end-to-end on eligible vaults after timelock, while `activate_fleet_upgrade` + `publish_shared_executable_ref` serve CAP-85 `ExternalRef`-bound vaults. `bump_vault_ttl` renews instance/policy/bucket state plus active `ApprovedChannel` & `UsedCommitmentKey`, supplemented by `bump_channel_ttl` and `bump_beacon_ttl`. Archived persistent records fail closed (`ErrChannelNotFound`) and recover via Soroban `RestoreFootprintOp`. |
| **`Protocol 27` Delegated Session Keys** | **APP-LAYER SCOPED** | P27 provides protocol-level delegated auth primitives; TTL expiry (`valid_until_ledger`), revocation, mux scope, non-reusable commitment exclusion, and `pq_escalation_threshold` are enforced in [`session.rs`](./contracts/aegis-vault/src/session.rs). |
| **Circle `CCTP V2` Bridge + Iris V2 & Inbound Forward** | **PARTIAL (BURN + IRIS LIVE; EVM MINT / INBOUND OFFLINE)** | Live Stellar Domain `27 -> 6` `TokenMessengerMinter::deposit_for_burn_with_hook` + Circle Iris Sandbox V2 `complete` attestation verified on testnet. `cctp_evm_mint_tx_hash` and `cctp_forward_tx_hash` remain `null` (requires funded Base Sepolia EVM gas/USDC; `--complete-evm-mint` supports `cast` & `viem`). Inbound CCTP V2 binary message parser, domain/token/recipient check, replay protection (`UsedInboundCctp`), and verified inflow delta credit are verified offline in `upgrade_invariants.rs`. |
| **Proxy Inference Stream (`apps/mpp-proxy`)** | **DEMO LOCAL FALLBACK (OPTIONAL LLM)** | Default mode streams deterministic 10-token local sample chunks so offline & testnet judge runs need zero external LLM keys; **not real AI model inference**. Optional OpenAI-compatible LLM streaming activates only when `OPENAI_API_KEY` / `LLM_BASE_URL` env vars are supplied. |
| **`LayerZero V2` & `AxelarStub` Adapters** | **STUBBED (UNVERIFIED)** | `lz_endpoint = None`; both adapters reject cleanly with `ERR_RAIL_STUB_ONLY (22)`. Zero LayerZero Testnet sends executed. |
| **`SLH-DSA` Post-Quantum Adapter** | **STUBBED (INTERFACE ONLY)** | `AlgId::SlhDsaPlaceholder` rejects cleanly with `ERR_ALG_STUB_ONLY (10)` until native Stellar host verification lands. |

---

## Critical Boundaries & Honest Disclosures

- **Post-Quantum Boundary:** `CAP-87` `Ed25519 + ML-DSA-65` hybrid signatures protect `AegisVault` governance, bucket allocation, channel open/top-up approvals, and high-value bridges (`>= pq_escalation_threshold`). Once a Bucket `#103` `one-way-channel` is funded, per-token HTTP `402` streaming vouchers use the channel contract's classical **Ed25519** `commitment_key` signature—do **not** treat off-chain channel vouchers themselves as post-quantum.
- **Channel Pause Exposure Limitation:** Calling `FleetBeacon::emergency_pause_vault` or `freeze_bucket(103)` immediately blocks new `open_inference_channel`, `top_up_inference_channel`, spends, and bridges, **but CANNOT revoke off-chain Ed25519 vouchers already signed up to `active_channel_exposure`**. `AegisVault` tracks `active_channel_exposure` explicitly and keeps `start_channel_reclaim`, `finish_channel_refund`, and `reconcile_closed_channel` active during pause so unspent channel funds can always be safely reclaimed after the 12-ledger waiting period.

---

## Measured CAP-87 ML-DSA Soroban Footprint

Measured inside `soroban-sdk v30.0.0` host budget during full hardened `execute_spend` execution (canonical action digest + Ed25519 + CAP-87 ML-DSA + bucket cap + per-bucket ledger debit + SAC transfer) via `cargo test --workspace -- --nocapture` and saved in [`./artifacts/bench-mldsa.md`](./artifacts/bench-mldsa.md):

| Scheme | Public Key Bytes | Signature Bytes | CPU Instructions | Memory Bytes | Single-Tx Soroban Fit |
|---|---:|---:|---:|---:|---|
| Hybrid `Ed25519 + ML-DSA-44` | `1312` | `2420` | `3,251,374` | `327,579` | **YES** |
| Hybrid `Ed25519 + ML-DSA-65` | `1952` | `3309` | `4,216,655` | `351,124` | **YES** |
| Hybrid `Ed25519 + ML-DSA-87` | `2592` | `4627` | `5,810,415` | `388,410` | **YES** |

---

## Clean-Clone Verification & One-Command Judge Path

### Prerequisites
- Rust `>= 1.92.0` (`rust-toolchain.toml` with `wasm32v1-none`)
- `stellar-cli v30.0.1` (`v30.0.0+` required for Protocol 30)
- `node >= 22.12.0`, `curl`, `bash`

### 1. Clean-Clone Offline Gate (Zero Network Required)
```bash
git clone https://github.com/adarshkr7/aegispq.git
cd aegispq
./scripts/judge-demo.sh --offline
```
Runs:
- `24` Rust workspace unit, adversarial & seeded fuzz tests (`0` failures across `aegis-harness` [8], `upgrade_invariants` [10], `aegis-vault` [3], `fleet-beacon` [3]), including real Soroban authorization tree tests (no `mock_all_auths` for core invariants), action-binding mutation tests, cross-bucket ledger isolation, zero-TTL read-only probe assertions, sliding-window boundary drains, channel TTL archival & `bump_channel_ttl` recovery, end-to-end `FleetBeacon::dispatch_vault_upgrades`, oracle decimal mismatch rejection, and inbound CCTP replay/mint tests.
- `apps/mpp-proxy` `npm test` (`5` passing tests: deterministic 10-token local fallback, mandatory `MPP_SECRET_KEY` check, real HTTP `402` signed cumulative vouchers + server restart persistence + stale voucher rejection across restart + settlement, concurrent multi-process file-lock serialization, and HTTP `413` body size cap before payment middleware).
- Emits [`./artifacts/judge-report.json`](./artifacts/judge-report.json) and [`./artifacts/bench-mldsa.md`](./artifacts/bench-mldsa.md).

### 2. Always-Live Protocol 30 Testnet Gate (`--fast` < 120s Target / Full Audit)
```bash
# One-command fast live testnet judge gate (< 120s target; measured 112s):
./scripts/judge-demo.sh --testnet --fast
# Full gate (runs full Rust workspace tests + live Protocol 30 verification + Iris Sandbox check):
./scripts/judge-demo.sh --testnet
# Sync tracked deployments/testnet.json & artifacts cleanly:
./scripts/judge-demo.sh --testnet --update-deployments
# Optional: relay Circle Iris V2 attestation to Base Sepolia when EVM_RPC_URL + EVM_PRIVATE_KEY are set:
./scripts/judge-demo.sh --testnet --complete-evm-mint
```
*(Note: To deploy a fresh testnet instance from scratch with `deploy-testnet.sh`, ensure `aegis-deployer` has at least 3.5 Testnet USDC = 3,500,000 stroops from the Circle faucet).*

---

## Verified Live Protocol 30 Testnet Proof Manifest

All contract IDs, WASM build SHA-256 hashes, and live transaction receipts are indexed in [`deployments/testnet.json`](./deployments/testnet.json):

- **Compiled `wasm32v1-none` Release Build SHA-256 Hashes & Pinned Channel Source:**
  - `stellar-experimental/one-way-channel` commit: `25dea1b303495a7a4184af7605bbb7671ff08da6`
  - `aegis_vault.wasm` (`77,316` bytes): `b7d14f6e32c7050b31b158fb871d0f45c02bc8031f0f5317d43ea3b3744aa3fa`
  - `fleet_beacon.wasm` (`10,800` bytes): `4ee579c0fa26dd3d10ac9e73e3d7e20948f85ac44d4dd64f13f4ea5436dec9a5`
  - `mock_fault_oracle.wasm` (`2,089` bytes): `a9981eb1950efd985bcde35eb5ee15712a20d6ad6d1a579a05d3caa112772ccb`
  - `channel_factory.wasm` (`2,655` bytes): `3921ca1b9fe4ffc858121b3bb47713eb5186c80ef3b46c97b7bfba7570527bf4`
  - `channel.wasm` (`12,385` bytes): `aec4018844380c755946487a0b8d25b9665d17373f75a2e5731f1e0d8f7a3565`

- **Redeployed Hardened Contracts (`deploy_ledger: 6309671`):**
  - `AegisVault #1` *(Live Policy Vault, `is_demo_fault_only = false`)*: [`CASBYGQMMLGP6AATZ6FBQSRSRUBF73UIZ7WPO4O7K7MSRO4IDSCEJD6F`](https://stellar.expert/explorer/testnet/contract/CASBYGQMMLGP6AATZ6FBQSRSRUBF73UIZ7WPO4O7K7MSRO4IDSCEJD6F)
  - `AegisVault #2` *(Isolated Fault Demo Vault, `is_demo_fault_only = true`)*: [`CAUSQT4CI3P2REWI6MCDWDLRCEITNQNKTVGP27KIXSNVDK3QJ2C6QQHC`](https://stellar.expert/explorer/testnet/contract/CAUSQT4CI3P2REWI6MCDWDLRCEITNQNKTVGP27KIXSNVDK3QJ2C6QQHC)
  - `FleetBeacon`: [`CBPLRCPLOFLHFQEYNZDGDVOY73LVQA4KRRPDKGTKTPO5XXO44FOIRKAZ`](https://stellar.expert/explorer/testnet/contract/CBPLRCPLOFLHFQEYNZDGDVOY73LVQA4KRRPDKGTKTPO5XXO44FOIRKAZ)
  - `one-way-channel` Factory: [`CBXT3YIPVCAJC5PFJ4RDFZULCEI3V5OPVLFMUF3676UCBPNKQKMYZR62`](https://stellar.expert/explorer/testnet/contract/CBXT3YIPVCAJC5PFJ4RDFZULCEI3V5OPVLFMUF3676UCBPNKQKMYZR62)
  - `MockFaultOracle` *(Isolated Fault Fixture)*: [`CBPFBMIZXQAAUOGI36UUOBT5N23GNOUG5KIM4TDBKHMQWZUESXUJBQEE`](https://stellar.expert/explorer/testnet/contract/CBPFBMIZXQAAUOGI36UUOBT5N23GNOUG5KIM4TDBKHMQWZUESXUJBQEE)
  - `Testnet USDC SAC`: [`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`](https://stellar.expert/explorer/testnet/contract/CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA)
  - `Circle TokenMessengerMinter` (Domain `27`): [`CDNG7HXAPBWICI2E3AUBP3YZWZELJLYSB6F5CC7WLDTLTHVM74SLRTHP`](https://stellar.expert/explorer/testnet/contract/CDNG7HXAPBWICI2E3AUBP3YZWZELJLYSB6F5CC7WLDTLTHVM74SLRTHP)
  - `Circle CctpForwarder`: [`CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ`](https://stellar.expert/explorer/testnet/contract/CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ)
  - `Reflector Oracle`: [`CCYOZJCOPG34LLQQ7N24YXBM7LL62R7ONMZ3G6WZAAYPB5OYKOMJRN63`](https://stellar.expert/explorer/testnet/contract/CCYOZJCOPG34LLQQ7N24YXBM7LL62R7ONMZ3G6WZAAYPB5OYKOMJRN63)
  - `Chainlink USDC/USD Proxy`: [`CBUF6IADAWPWIDWRTHJNINKXHG2UTIQ6TU2F2HRAXWAI7OT3KJPKK6O4`](https://stellar.expert/explorer/testnet/contract/CBUF6IADAWPWIDWRTHJNINKXHG2UTIQ6TU2F2HRAXWAI7OT3KJPKK6O4)

- **Key Live Testnet Transactions (Synchronized Run — Matches [`deployments/testnet.json`](./deployments/testnet.json), [`judge-report.json`](./artifacts/judge-report.json), [`mpp-session.json`](./artifacts/mpp-session.json) & [`testnet-live-run.json`](./artifacts/testnet-live-run.json)):**
  - **Action-Bound `open_inference_channel` (`Bucket #103`):** [`CDVWVJAEOH7FOVVA4K4FQK6YLSB3CYXQNMVXR4ZN5TKZOC3OI4KDODTS`](https://stellar.expert/explorer/testnet/contract/CDVWVJAEOH7FOVVA4K4FQK6YLSB3CYXQNMVXR4ZN5TKZOC3OI4KDODTS) *(open tx [`b77f9bebb2d6e1e895f833f38d6ed3b10b6fea56e90921d0b8a3e42d818310ab`](https://stellar.expert/explorer/testnet/tx/b77f9bebb2d6e1e895f833f38d6ed3b10b6fea56e90921d0b8a3e42d818310ab))*
  - **MPP 5-Chunk Streaming Close + Refund (`1,000,000` deposited, `5,000` paid, `995,000` refunded in 1 tx):** [`5fc92da225c1c0437eab565f939b787e992095a263bcf5439ff95659c7b16cc8`](https://stellar.expert/explorer/testnet/tx/5fc92da225c1c0437eab565f939b787e992095a263bcf5439ff95659c7b16cc8)
  - **Reconcile Closed Channel into `Vault #1` (`Bucket #103`):** [`b7b4cd6fb0173a7ac8846901a83597c124567bf6a47cd4942258cb3ea341c33d`](https://stellar.expert/explorer/testnet/tx/b7b4cd6fb0173a7ac8846901a83597c124567bf6a47cd4942258cb3ea341c33d)
  - **Read-Only Out-of-Policy Domain `999` Blocked (`ERR_DOMAIN_DENIED = 20`, `SlidingWindowState` unchanged & zero TTL extension):** [`c7899bfeeeed9c8206ade17a62e5a9e743c658ae14276955f33f161771383053`](https://stellar.expert/explorer/testnet/tx/c7899bfeeeed9c8206ade17a62e5a9e743c658ae14276955f33f161771383053)
  - **Live Dual-Oracle Pass (`Vault #1`: `Reflector` + `Chainlink USDC/USD`, `decimals=18`, spread <= `150 bps`):** [`cc85dd1feb582ee18e961cf83b52c2957cd77e62314f1f999f0a6e10b5631fe6`](https://stellar.expert/explorer/testnet/tx/cc85dd1feb582ee18e961cf83b52c2957cd77e62314f1f999f0a6e10b5631fe6)
  - **Isolated Fault Demo Breaker (`Vault #2`: `Reflector` + `MockFaultOracle` `$0.91` -> `ERR_ORACLE_SPREAD_EXCEEDED = 19`):** [`70ed2792df5e48a72fad41af726ea516e0e6ad52b39d002bbecd0496e46b3c5e`](https://stellar.expert/explorer/testnet/tx/70ed2792df5e48a72fad41af726ea516e0e6ad52b39d002bbecd0496e46b3c5e)
  - **Action-Bound Circle CCTP Domain `27 -> 6` Burn (`deposit_for_burn_with_hook`, Iris Sandbox `complete`):** [`34a660c38a3efa218bade862c5157eb2513525ccb293ae6091f2adbf43ccf169`](https://stellar.expert/explorer/testnet/tx/34a660c38a3efa218bade862c5157eb2513525ccb293ae6091f2adbf43ccf169)
  - **Destination EVM Mint (`cctp_evm_mint_tx_hash`) & Inbound Forward (`cctp_forward_tx_hash`):** `null` *(requires funded Base Sepolia EVM gas/USDC to submit `receiveMessage()` & initiate EVM -> Stellar inbound burn; `--complete-evm-mint` supports both `cast` and `viem`)*
