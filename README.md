# AegisPQ: Post-Quantum Policy Engine for Autonomous Cross-Chain Treasuries & Pay-Per-Token AI Agents

> **Stellar Hacks: Full Orbit — Protocol 30 ("Bell") Prototype** combining all three 2026 Stellar pillars:
> 1. **Protocol 30 Quantum & Isolation Custody (`AegisVault` + `FleetBeacon`):** `CAP-87` hybrid `Ed25519 + ML-DSA-65` quorum, `CAP-84` `W...` muxed sub-treasury isolation (`#101` Reserve, `#102` Cross-Chain Treasury, `#103` AI Inference), and `P28 / CAP-85` timelocked fleet emergency pause & opt-out veto.
> 2. **MPP Pay-Per-Token AI Streaming (`@stellar/mpp` + `one-way-channel`):** Vault-governed USDC channel funding (`#103`), disposable Ed25519 session `commitment_key` off-chain HTTP `402` vouchers with zero per-token chain latency, 1-tx atomic settlement/refund, and PQ-gated top-ups (`ERR_PQ_ESCALATION_REQUIRED = 23`).
> 3. **Cross-Chain Treasury Router & Oracle Guard (`Circle CCTP V2`):** `CrossChainPolicy` domain/recipient allowlists + rolling spend windows (`#102`), app-layer P27 delegated session key threshold escalation, live `TokenMessengerMinter::deposit_for_burn_with_hook` + Circle Iris V2 attestation, and dual-oracle circuit breaker (`Reflector` + `Chainlink` live + `MockFaultOracle` depeg fixture), with `LayerZero V2` & `Axelar` honestly gated as stubs (`ERR_RAIL_STUB_ONLY = 22`).

---

## Architecture

```
                         Human Governance Quorum
                   [Ed25519 + CAP-87 ML-DSA-65 (epoch+nonce)]
                                    |
        +---------------------------+---------------------------+
        |                           |                           |
        v                           v                           v
 [CAP-84 Bucket #101]      [CAP-84 Bucket #102]       [CAP-84 Bucket #103]
  Reserve Treasury          Cross-Chain Agent          MPP AI Inference
  (PQ Hybrid Locked)        (App-Layer Session Key)    (USDC Budget Ceiling)
        |                           |                           |
        |                   +-------+-------+                   v
        |                   |  OracleGuard  |          channel_factory::open
        |                   | Reflector +   |                   |
        |                   | Chainlink     |                   v
        |                   +-------+-------+          [one-way-channel]
        |                           |                   |            |
        |           +---------------+-------+       402 Vouchers    1-Tx Close
        |           |                       |       (0 Soroban tx)  & Refund
        |           v                       v           |            |
        |    [Circle CCTP V2]       [LZ / Axelar]       v            v
        |    deposit_for_burn       ERR_RAIL_STUB   Node Proxy   Vault #1
        |    + Iris V2 Attest        (code = 22)    (/v1/infer)  Reconcile
        |                                                
        v
 [FleetBeacon (P28/CAP-85)] --> Emergency Pause / Timelock / Opt-Out Veto
```

---

## Measured CAP-87 ML-DSA Soroban Footprint

Measured inside `soroban-sdk v30.0.0` default Soroban host budget during full `execute_spend` execution (domain digest + Ed25519 + CAP-87 ML-DSA + bucket cap + SAC transfer) via `cargo test --workspace -- --nocapture` and stored in [`./artifacts/bench-mldsa.md`](./artifacts/bench-mldsa.md):

| Scheme | Public Key Bytes | Signature Bytes | CPU Instructions | Memory Bytes | Single-Tx Soroban Fit |
|---|---:|---:|---:|---:|---|
| Hybrid `Ed25519 + ML-DSA-44` | `1312` | `2420` | `2,715,115` | `191,841` | **YES** |
| Hybrid `Ed25519 + ML-DSA-65` | `1952` | `3309` | `3,680,396` | `215,386` | **YES** |
| Hybrid `Ed25519 + ML-DSA-87` | `2592` | `4627` | `5,274,156` | `252,672` | **YES** |

---

## Quick Verification (< 90s Target)

### Prerequisites
- Rust `>= 1.92.0` (`rust-toolchain.toml` with `wasm32v1-none`)
- `stellar-cli v30.0.1` (`v30.0.0+` required for Protocol 30)
- `node >= 22.12.0`, `curl`, `bash`

### 1. Reproducible Offline Gate (Rust Invariants + Seeded Proptest + MPP 402 Proxy Unit Tests)
```bash
git clone https://github.com/adarshkr7/aegispq.git
cd aegispq
./scripts/judge-demo.sh --offline
```
Runs:
- `16` workspace tests across `aegis-harness`, `aegis-vault`, and `fleet-beacon` (`0` failures), including 256-case monotonicity/muxed replay fuzzing and 64-case split-drain & fleet veto fuzzing.
- `apps/mpp-proxy` `npm test` (`tsc && node --test`: HTTP `402` challenge enforcement + deterministic 10-token local fallback stream requiring zero external LLM API keys).
- Emits [`./artifacts/judge-report.json`](./artifacts/judge-report.json) and [`./artifacts/bench-mldsa.md`](./artifacts/bench-mldsa.md).

### 2. Always-Live Protocol 30 Testnet Gate (`--testnet`) & Optional Destination Mint (`--complete-evm-mint`)
```bash
./scripts/judge-demo.sh --testnet
# Optional: poll Circle Iris V2 attestation for the CCTP burn & relay EVM receiveMessage when EVM RPC env vars are configured:
./scripts/judge-demo.sh --testnet --complete-evm-mint
```
Executes live on Stellar Testnet (Protocol `30`):
1. Hybrid `Ed25519 + ML-DSA-65` `open_inference_channel` (`Bucket #103`, `0.10 USDC`).
2. `@stellar/mpp` proxy (`apps/mpp-proxy`) streaming 5 metered chunks (`50` tokens, `5,000` stroops cumulative off-chain 402 commitments) and settling in 1 closing tx, followed by `reconcile_closed_channel` returning unspent `995,000` stroops.
3. Live rejection checks: P27 session key denied on channel open/top-up (`#23`), out-of-policy cross-chain domain `999` denied (`#20`), `AxelarStub` / unverified `LayerZeroV2` denied (`#22`).
4. Live Dual-Oracle check (`Reflector` + `Chainlink` `< 150 bps`) and simulated fault depeg circuit breaker (`MockFaultOracle` `$0.91` -> `#19`).
5. Live Circle CCTP Domain `27 -> 6` USDC burn via `TokenMessengerMinter::deposit_for_burn_with_hook` authorized by app-layer P27 session key (`< pq_escalation_threshold`).
6. Protocol 30 `getEvents` / `queryEvents` contract event verification & Circle Iris Sandbox attestation status check.

To deploy a fresh testnet instance from scratch:
```bash
./scripts/deploy-testnet.sh
```

---

## Verified Live Protocol 30 Testnet Proof Manifest

All contract addresses and transaction receipts are indexed in [`deployments/testnet.json`](./deployments/testnet.json):

- **Core Contracts (`deploy_ledger: 6298797`):**
  - `AegisVault #1`: [`CAZ62J7Z45CWEMZNXVX4YOZUHJEJ2WGIKRTWREEM4NXHT5AXMXFXVR54`](https://stellar.expert/explorer/testnet/contract/CAZ62J7Z45CWEMZNXVX4YOZUHJEJ2WGIKRTWREEM4NXHT5AXMXFXVR54)
  - `AegisVault #2`: [`CDRMC2DUYIZX2JVFSLJ76QPOE5TCGHHQ2D3OPJKJXU7MQE7UWDMSB4NL`](https://stellar.expert/explorer/testnet/contract/CDRMC2DUYIZX2JVFSLJ76QPOE5TCGHHQ2D3OPJKJXU7MQE7UWDMSB4NL)
  - `FleetBeacon`: [`CCWFRF7P4VOCC5ITUZ4CC45R7BSSKZWKUA62XWS27TUFGRMX6XCPMQK2`](https://stellar.expert/explorer/testnet/contract/CCWFRF7P4VOCC5ITUZ4CC45R7BSSKZWKUA62XWS27TUFGRMX6XCPMQK2)
  - `one-way-channel` Factory: [`CA7XTBZNJ6CFY6T3RCTZMQXUGNXOL7LNBS456BXDQPQO5YVK42AP6GRW`](https://stellar.expert/explorer/testnet/contract/CA7XTBZNJ6CFY6T3RCTZMQXUGNXOL7LNBS456BXDQPQO5YVK42AP6GRW)
  - `Testnet USDC SAC`: [`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`](https://stellar.expert/explorer/testnet/contract/CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA)
  - `Circle TokenMessengerMinter` (Domain 27): [`CDNG7HXAPBWICI2E3AUBP3YZWZELJLYSB6F5CC7WLDTLTHVM74SLRTHP`](https://stellar.expert/explorer/testnet/contract/CDNG7HXAPBWICI2E3AUBP3YZWZELJLYSB6F5CC7WLDTLTHVM74SLRTHP)
  - `Circle CctpForwarder`: [`CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ`](https://stellar.expert/explorer/testnet/contract/CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ)
  - `Reflector Oracle`: [`CCYOZJCOPG34LLQQ7N24YXBM7LL62R7ONMZ3G6WZAAYPB5OYKOMJRN63`](https://stellar.expert/explorer/testnet/contract/CCYOZJCOPG34LLQQ7N24YXBM7LL62R7ONMZ3G6WZAAYPB5OYKOMJRN63)
  - `Chainlink USDC/USD Proxy`: [`CBUF6IADAWPWIDWRTHJNINKXHG2UTIQ6TU2F2HRAXWAI7OT3KJPKK6O4`](https://stellar.expert/explorer/testnet/contract/CBUF6IADAWPWIDWRTHJNINKXHG2UTIQ6TU2F2HRAXWAI7OT3KJPKK6O4)
  - `MockFaultOracle` (Fault Fixture): [`CC7HFDFEJ5QE4NIQRGWGYFEQZOCJGCU5THEPRVKRVYM4QCUCDIOH43Y2`](https://stellar.expert/explorer/testnet/contract/CC7HFDFEJ5QE4NIQRGWGYFEQZOCJGCU5THEPRVKRVYM4QCUCDIOH43Y2)

- **Key Live Testnet Transactions (Synchronized Run — Matches [`deployments/testnet.json`](./deployments/testnet.json), [`judge-report.json`](./artifacts/judge-report.json), [`mpp-session.json`](./artifacts/mpp-session.json) & [`testnet-live-run.json`](./artifacts/testnet-live-run.json)):**
  - **Deployed `one-way-channel` (`Bucket #103`):** [`CCHRJ65FHVELBXLJW4PVPDZRY2ZJILS5ID5I32KR6XB73JXOJUFUGGHJ`](https://stellar.expert/explorer/testnet/contract/CCHRJ65FHVELBXLJW4PVPDZRY2ZJILS5ID5I32KR6XB73JXOJUFUGGHJ) (open tx [`598a9012628b3989827d3f42e87d50f346791942ddacf56c85b9db145a763d36`](https://stellar.expert/explorer/testnet/tx/598a9012628b3989827d3f42e87d50f346791942ddacf56c85b9db145a763d36))
  - **MPP 5-Chunk Streaming Close + Refund (`1,000,000` deposited, `5,000` paid, `995,000` refunded in 1 tx):** [`83d4efd5ba546712f312ebb46681940a38eb77c48cb206121eaa78f99aa9554d`](https://stellar.expert/explorer/testnet/tx/83d4efd5ba546712f312ebb46681940a38eb77c48cb206121eaa78f99aa9554d)
  - **Reconcile Closed Channel into Vault `#1`:** [`2ab9593427ffe25dd0032a42762230412556127585323b1e513b2d06cd5f94b6`](https://stellar.expert/explorer/testnet/tx/2ab9593427ffe25dd0032a42762230412556127585323b1e513b2d06cd5f94b6)
  - **Out-of-Policy Cross-Chain Domain `999` Blocked (`ERR_DOMAIN_DENIED = 20`):** [`f03177048ef160b2b31b100994ebfbcc8b28d6ce309147997379aa46d0bd4f1e`](https://stellar.expert/explorer/testnet/tx/f03177048ef160b2b31b100994ebfbcc8b28d6ce309147997379aa46d0bd4f1e)
  - **Live Dual-Oracle Pass (`Reflector` `$0.999849` + `Chainlink USDC/USD` `$0.999803`, `0 bps` spread):** [`16e393486910bb5dbafb5e582351e76156301b293a4c0fe6f940a96efa69b7c9`](https://stellar.expert/explorer/testnet/tx/16e393486910bb5dbafb5e582351e76156301b293a4c0fe6f940a96efa69b7c9)
  - **Simulated Fault Fixture Depeg Breaker (`Reflector` + `MockFaultOracle` `$0.91` -> `ERR_ORACLE_SPREAD_EXCEEDED = 19`):** [`d538160e9de020f5985dced17f479cac29a21dbd8ea6aaaf21faee756b7d4e0d`](https://stellar.expert/explorer/testnet/tx/d538160e9de020f5985dced17f479cac29a21dbd8ea6aaaf21faee756b7d4e0d)
  - **Circle CCTP Domain `27 -> 6` Burn (`deposit_for_burn_with_hook`, Iris Sandbox `complete`):** [`2425f3df3b1e40f19d3c110c721f8e5d4887548b1ca3e298a83da6131f99a297`](https://stellar.expert/explorer/testnet/tx/2425f3df3b1e40f19d3c110c721f8e5d4887548b1ca3e298a83da6131f99a297)
  - **Destination EVM Mint (`cctp_evm_mint_tx_hash`) & Inbound Forward (`cctp_forward_tx_hash`):** `null` *(requires funded Base Sepolia EVM gas/USDC to submit `receiveMessage()` & initiate EVM -> Stellar inbound burn; `--complete-evm-mint` supports both `cast` and `viem`)*

---

## Finished vs. Stubbed / Scoped (Honest Disclosure)

| Component | Status | Honest Disclosure |
|---|---|---|
| Hybrid `Ed25519 + ML-DSA-65` policy vault | **LIVE ON TESTNET** | Real `CAP-87` on-chain verification; built on **unaudited** `soroban-sdk v30.0.0`. |
| `CAP-84` `W...` muxed isolation & `P28` fleet beacon | **LIVE ON TESTNET** | Isolated Buckets `#101`, `#102`, `#103` + live `FleetBeacon` pause/veto/timelock. |
| MPP pay-per-token channel governance (`#103`) | **LIVE ON TESTNET** | Real `@stellar/mpp@0.7.1` (latest; pinned with peer dependencies `mppx@^0.6.29` & `@stellar/stellar-sdk@^15.1.0`, verified via clean `npm ci && npm test`) + `stellar-experimental/one-way-channel` (**unaudited**); `channel-rpc.ts` handles Protocol 30 CAP-88 headers safely. |
| Circle CCTP Domain `27` burn + Iris V2 API | **PARTIAL LIVE (BURN + IRIS COMPLETE)** | Stellar `TokenMessengerMinter::deposit_for_burn_with_hook` + Iris `/v2/messages/27` `complete` attestation are verified live; `cctp_evm_mint_tx_hash` & `cctp_forward_tx_hash` remain `null` (no funded Base Sepolia EVM wallet/USDC configured in workspace; inbound `CctpForwarder` is verified against test doubles in `upgrade_invariants.rs`). |
| Dual-oracle guard (`Reflector` + `Chainlink`) + Fault fixture | **LIVE CHECK + SIMULATED FAULT FIXTURE** | Live pass check verifies real `Reflector` (`USDC`) + `Chainlink` (`USDC/USD` feed `01a80ff216000332...`) returning `0 bps` spread (`max_staleness_secs = 172800` accommodates Chainlink Testnet's ~19h heartbeat); fault trip (`#19`) exercises simulated [`MockFaultOracle`](./contracts/mock-fault-oracle/src/lib.rs) (`$0.91`), not a live stablecoin depeg. |
| `Protocol 27` delegated session keys | **APP-LAYER SCOPED** | P27 adds protocol-level delegated auth; TTL, revocation, mux scope, and `pq_escalation_threshold` are enforced in `AegisVault` application logic ([`session.rs`](./contracts/aegis-vault/src/session.rs)). |
| `LayerZero V2` & `Axelar` adapters | **INTERFACE STUB ONLY (UNVERIFIED)** | Explicitly unverified on Testnet (`lz_endpoint = None`); rejected cleanly with `ERR_RAIL_STUB_ONLY (22)`. Zero LayerZero Testnet transactions executed. |
| `SLH-DSA` verifier adapter | **INTERFACE STUB ONLY** | Honestly rejected with `ERR_ALG_STUB_ONLY (10)` until native Stellar host verification lands. |
