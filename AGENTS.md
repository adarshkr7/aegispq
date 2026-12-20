# AGENTS.md: verification guide for judges and reviewers

AegisPQ is a Stellar vault contract whose payments, signing keys and code upgrades need both an Ed25519 and an ML-DSA-65 (CAP-87) signature. It is an unaudited testnet prototype. [README.md](./README.md) explains what it does, who it is for, and what is not finished.

## Start here: the demo

Requires Node.js 22.12+ and internet access. No keys, wallet, environment variables or Rust.

```bash
npm run demo
```

Takes about one minute. It deploys a new vault on Stellar testnet with throwaway accounts, seals it, makes a real payment, and runs eight attacks against it. Expect `8/8 attacks blocked as expected` and exit code 0. Results are written to `artifacts/demo-run.json`.

`npm run console` serves the same flow in a browser at <http://localhost:5173>.

If testnet or its faucet is busy the demo stops with an error; run it again.

## Offline checks

Rust 1.92+ with the `wasm32v1-none` target (pinned in `rust-toolchain.toml`).

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                          # 42 tests
(cd apps/console && npm ci && npm test && npm run build)   # 11 tests
(cd apps/mpp-proxy && npm ci && npm test)       # 5 tests
```

| Suite | Tests | Covers |
|---|---:|---|
| `aegis-harness/tests/governance_invariants.rs` | 5 | Sealed governance, using real signed authorization entries rather than mocked auth |
| `aegis-harness/tests/hardening_invariants.rs` | 12 | One regression test per weakness fixed from [TODO.md](./TODO.md) |
| `aegis-harness/tests/digest_vectors.rs` | 1 | The contract and the TypeScript signer compute the same digests |
| `aegis-harness/tests/upgrade_invariants.rs` | 10 | Action binding, bucket ledgers, rolling limits, oracles, channels, CCTP, archival |
| `aegis-harness` unit tests | 8 | Seeded property tests for downgrade, replay, oversize payloads and veto; the ML-DSA cost benchmark |
| `aegis-vault`, `fleet-beacon` unit tests | 6 | Contract basics |
| `apps/console` | 11 | Digests match a deployed vault and the vectors shared with Rust; the signer refuses incomplete actions; error table matches `error.rs`; dropped connections are retried |
| `apps/mpp-proxy` | 5 | HTTP 402 flow, restart recovery, concurrent writers, body size limit |

The harness normally runs the contracts as native Rust. To run the same 36 tests against the compiled files the demo deploys:

```bash
AEGIS_WASM_DIR=$PWD/apps/console/public/wasm cargo test -p aegis-harness
```

CI does this too, after checking that those files match the source (`scripts/build-wasm.sh --check`, needs `stellar-cli` 30.0.1). Run `scripts/build-wasm.sh` after changing a contract.

`./scripts/judge-demo.sh --offline` runs the Rust and proxy suites and regenerates `artifacts/bench-mldsa.md`.

## The maintained testnet deployment

`deployments/testnet.json` records a longer-lived vault that also exercises AI channels, CCTP and the price guard with testnet USDC. Its quorum key is private, so `./scripts/judge-demo.sh --testnet` works only for its maintainers. Check its evidence through the explorer links in the README, or read it directly:

```bash
VAULT=$(node -p "require('./deployments/testnet.json').vault_1_id")
stellar contract invoke --id $VAULT --network testnet --source <any-funded-account> --send=no -- is_governance_sealed
stellar contract fetch --id $VAULT --network testnet | sha256sum   # matches the next line
sha256sum apps/console/public/wasm/aegis_vault.wasm
```

### Running your own

Needs `stellar-cli` 30+, Bash, and 0.045 testnet USDC on the `aegis-deployer` identity ([Circle faucet](https://faucet.circle.com)).

```bash
(cd apps/mpp-proxy && npm ci)
./scripts/deploy-testnet.sh                          # creates identities and a quorum key if missing
./scripts/judge-demo.sh --testnet --update-deployments
```

| Variable | Purpose | Default |
|---|---|---|
| `AEGIS_QUORUM_FILE` | Quorum key file, created on first deploy. Back it up: without it a sealed vault cannot be administered | `~/.config/aegispq/quorum.json` |
| `SOROBAN_RPC_URL` | RPC endpoint | `https://soroban-testnet.stellar.org` |
| `EVM_RPC_URL`, `EVM_PRIVATE_KEY` | Only for `--complete-evm-mint`, which finishes the CCTP transfer on Base Sepolia | unset |

Administer a sealed vault with the operator CLI, which signs with both quorum keys:

```bash
cd apps/console
AEGIS_SOURCE_SECRET=$(stellar keys show aegis-deployer) \
  npm run quorum -- govern <vault> freeze_bucket '{"mux_id":"102","reason_code":1}'
```

The same tool approves payments. It computes the digest itself from the fields you give it, shows them, and prints the contract's `sig` argument:

```bash
npm run --silent quorum -- sign <vault> spend \
  '{"mux_id":101,"token":"C...","recipient":"G...","amount":"10000000"}'
```

`quorum rotate <vault> mldsa65` (or `ed25519`) replaces one quorum key. It saves the new key to `<key file>.next` before submitting, and keeps the retired file. Rotation voids agent session keys and upgrade approvals, so grant them again.

## Units

Stellar USDC has 7 decimals; CCTP messages use 6. The vault therefore only bridges amounts that are multiples of 10 units, and multiplies inbound message amounts by 10. 10,000 Stellar units is 0.001 USDC.

## Known limits

The README lists the ones that matter to users. Also:

- `MockFaultOracle` is a simulated feed. Only a vault created with `is_demo_fault_only = true` accepts it; others reject it with `ErrInvalidOracleConfig` (30).
- The price guard allows feeds up to 172,800 seconds old, because Chainlink's testnet heartbeat is slow. That is too loose for production.
- Upgrades bound through `bind_shared_executable` (CAP-85) let the beacon choose the code, so a sealed vault rejects them.
- Policies set before sealing (limits, channels, bridge, price guard) stay in force afterwards. Review them before sealing.
- A dispatched upgrade reports a result per vault, but a vault that exhausts the transaction's budget still fails the whole call. Send large fleets in batches.
- Vaults deployed before the changes in [TODO.md](./TODO.md) cannot upgrade in place, because stored bucket and policy layouts changed. Deploy a new vault and move the funds.
- Archived storage fails closed until restored; `bump_vault_ttl` and `bump_channel_ttl` renew it.
- A regulated token's issuer can still freeze or claw back balances held in a vault.
