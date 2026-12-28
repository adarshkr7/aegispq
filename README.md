<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/logo/logo-dark.svg">
  <img src="./docs/logo/logo.svg" alt="AegisPQ" width="360">
</picture>

# AegisPQ

**A Stellar treasury that keeps working after Ed25519 is broken.**

Every Stellar account is protected by Ed25519, which a large quantum computer could forge. AegisPQ is a smart-contract vault where a payment, a new signing key or a code upgrade needs **two** signatures: Ed25519 and ML-DSA-65, the post-quantum standard that Protocol 30 can verify natively (CAP-87). Breaking one is not enough. It is built for asset issuers, foundations and DAOs that hold reserves for years.

**[Try it in your browser](https://adarshkr7.github.io/aegispq/)**: open your own testnet vault and try to rob it. No wallet needed.

![The AegisPQ console refusing a payment that is missing its post-quantum signature](./docs/console.png)

## How to run

You need [Node.js](https://nodejs.org) 22.12 or newer. No wallet, keys, environment variables or Rust.

```bash
git clone https://github.com/adarshkr7/aegispq.git
cd aegispq
npm run demo
```

In about two minutes this deploys **your own vault** on Stellar testnet, makes a real payment from it, then attacks it eight ways. It prints an explorer link for each milestone and exits non-zero if any attack gets a result other than the expected refusal.

To do the same in a browser and try your own payments, run `npm run console` and open <http://localhost:5173>.

| Attack the demo runs | Who tries it | Why the vault refuses |
|---|---|---|
| Withdraw with only an Ed25519 signature | Quantum computer | `#3` both signatures are required |
| Replace the ML-DSA key with only an Ed25519 signature | Quantum computer | `#3` both signatures are required |
| Replace the ML-DSA key as the original admin | Stolen admin key | The admin has no authority after sealing |
| Push new contract code through the fleet beacon | Stolen fleet-admin key | `#34` the quorum has not approved this code |
| Raise the amount on an approved payment | Compromised relayer | `#29` payment differs from what was signed |
| Submit a settled payment again | Compromised relayer | `#8` approval already used |
| Use an approval against another bucket | Compromised agent | `#4` approval belongs to another bucket |
| Pay over the limit with a valid quorum | Coerced signers | `#7` over the limit |

The deployment, sealing and payment are real testnet transactions. The attacks are simulated by the network against your live contract, so they run the deployed code but are not submitted. "Quantum computer" means an attacker given a valid Ed25519 signature and no ML-DSA signature; nothing here breaks Ed25519.

## Who it is for

**Asset issuers, foundations and DAOs that keep a reserve on Stellar for years.** They have the most to lose from a forged signature and the least freedom to react late: the funds belong to others, and moving them takes approvals.

**Why now.** A Stellar account's Ed25519 public key is public from its first day, so an attacker with a quantum computer needs nothing else. NIST's final transition report [deprecates EdDSA after 2030 and disallows it after 2035](https://csrc.nist.gov/pubs/ir/8547/final) (Table 2). Meanwhile the value at stake is growing: tokenized real-world assets on Stellar reached [$4.1 billion in September 2026](https://stellar.org/blog/foundation-news/q3-2026-the-rail-put-to-work), over six times the year before.

**Why not wait for post-quantum accounts?** Stellar is [targeting Q1 2027](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update) for ML-DSA signers on ordinary accounts. If one account with a stronger key is all you need, use that. A treasury also has to control what a valid key can do:

| | Stellar multisig today | Post-quantum accounts (planned) | AegisPQ (testnet) |
|---|---|---|---|
| Payments need a post-quantum signature | No | Yes | Yes |
| Limit per payment and over time | No | Not announced | Yes |
| Separate, freezable budgets | Needs separate accounts | Not announced | Yes |
| Capped allowance for an AI agent | No | Not announced | Yes |

The two fit together: once they ship, a post-quantum account could pay the vault's fees, which rely on Ed25519 today.

**How a team adopts it.** Deploy a vault, set its limits, move part of the reserve in, and seal it. Day-to-day accounts stay as they are, and nothing changes for the people being paid. The same vault can later fund AI agents: each gets a small, expiring allowance, so a compromised agent can lose its allowance but not the reserve.

## How it works

```
  Ed25519 + ML-DSA-65 quorum ──► AegisPQ vault
     approves payments, limits,    ├─ Reserve bucket      hybrid payments
     key changes and upgrades      ├─ Cross-chain bucket  Circle CCTP, agent allowance, price guard
                                   └─ Agent bucket        pay-per-request AI channels (MPP)

  Fleet beacon: can pause vaults until their quorum overrides it; cannot change a vault's code
```

1. **Sealing removes the classical back door.** A vault that checks post-quantum signatures on payments is still breakable if an ordinary admin account can swap the keys. Entering `HybridEnforced` makes the vault its own administrator: from then on every admin call goes through the contract's `__check_auth` and needs both signatures. The new quorum must co-sign the switch, which proves the ML-DSA key works before the old admin loses control. Upgrade approvals and agent keys the old admin granted stop working at that moment. Bucket limits and the channel, bridge and price policies carry over, so check them before you seal.
2. **Signatures are bound to one action.** The signed digest covers the network, vault, bucket, policy epoch, nonce, expiry and every argument.
3. **Buckets limit the damage.** Each bucket holds one token, with its own balance ledger, a limit per payment and a limit over a rolling time window. Each can be frozen alone. Buckets are addressable as muxed contract addresses (CAP-84).
4. **Code upgrades need consent.** A fleet operator can propose an upgrade after a timelock; a sealed vault only accepts a WASM hash its quorum approved.
5. **The quorum cannot be locked out.** A new key must sign before it replaces an old one, so a mistyped key is refused. The quorum can override a fleet pause for up to 518,400 ledgers (about 30 days) at a time, and write off a loss after an issuer claws back tokens, so neither can freeze the vault for good.

One hybrid payment costs about 5.8M CPU instructions in the compiled contract and fits in a normal Soroban transaction ([benchmark](./artifacts/bench-mldsa.md)).

## What is finished and what is not

| Part | Status |
|---|---|
| Hybrid payments, sealed governance, buckets, limits | Working on testnet |
| Fleet pause and timelocked upgrades | Refusal of an unapproved upgrade shown on testnet. Pausing and approved upgrades are **covered by tests only** |
| AI pay-per-request channels (`@stellar/mpp`) | Working on testnet. The demo server streams **fixed sample text**, not a model's output, unless you configure an OpenAI-compatible key |
| CCTP from Stellar to Base Sepolia | Burn and Circle attestation work on testnet. The **mint on Base Sepolia has not been run** |
| CCTP into Stellar | **Tested locally only**, against a stand-in for Circle's forwarder |
| Price guard (Reflector + Chainlink) | Working on testnet. The failure case uses a **mock oracle** on a separate demo vault |
| LayerZero, Axelar, SLH-DSA | **Not implemented.** Interface stubs that always return an error |

Limits to know before relying on it:

- **Not audited.** Neither are the `one-way-channel` contracts it builds on. Testnet only.
- **AI channel vouchers are still Ed25519.** The quorum approves each channel's deposit, so a forged voucher can take at most that deposit. Pausing the vault cannot cancel vouchers already signed.
- **The agent's session key is also Ed25519**, limited by expiry, bucket, destination allowlist and a threshold above which the quorum must sign.
- **The quorum is one Ed25519 key plus one ML-DSA key.** There is no m-of-n, and losing either key locks the vault. Replace a key while you still have both with `quorum rotate` (see [AGENTS.md](./AGENTS.md)).
- The network itself, and the accounts paying fees, still use Ed25519.

## For developers

| Path | Contents |
|---|---|
| [`contracts/aegis-vault`](./contracts/aegis-vault) | The vault contract |
| [`contracts/fleet-beacon`](./contracts/fleet-beacon) | Pause and upgrade coordination |
| [`apps/console`](./apps/console) | TypeScript SDK, demo, operator CLI and browser console |
| [`apps/mpp-proxy`](./apps/mpp-proxy) | HTTP 402 server and agent client |
| [`crates/aegis-harness`](./crates/aegis-harness) | Adversarial and property tests |

```ts
const quorum = HybridQuorum.generate();
await vault.seal(admin, quorum); // the admin account has no power after this

const spend = { token, recipient, muxId: 101n, amount: 10_0000000n };
const { epoch } = await vault.policy(admin.publicKey());
await network.invoke(vault.spendCall(spend, await vault.signSpend(quorum, spend, epoch)), admin);
```

Run the tests (Rust 1.92+ with the `wasm32v1-none` target):

```bash
cargo test --workspace                             # 42 tests
(cd apps/console && npm ci && npm test)            # 11 tests
(cd apps/mpp-proxy && npm ci && npm test)          # 5 tests
```

### The long-running testnet deployment

`npm run demo` covers custody. AI channels, CCTP and the price guard need testnet USDC, so they run on a vault we maintain. Its governance is sealed and its quorum key is not in this repository, so `./scripts/judge-demo.sh --testnet` only works for its maintainers; the transactions below are the evidence. It runs the same compiled contract as the demo: `stellar contract fetch` returns the bytes of [`aegis_vault.wasm`](./apps/console/public/wasm/aegis_vault.wasm). To run your own, see [AGENTS.md](./AGENTS.md).

<!-- deployment:start (generated by scripts/update-readme.mjs) -->
| Contract | Explorer |
|---|---|
| Vault (sealed) | [`CCIIKF…WIJUZL`](https://stellar.expert/explorer/testnet/contract/CCIIKFD3FEWJADS6O64S3PRO6OREQFUDW3SAIBP63WQHFIH5GUWIJUZL) |
| Price-fault demo vault (mock oracle, not sealed) | [`CABYHJ…77EZR2`](https://stellar.expert/explorer/testnet/contract/CABYHJBPV6TP43EZBKGVG37UCHUC2NDRWWIMJNFQJ2NMZL4SA577EZR2) |
| Fleet beacon | [`CAQYIS…Q2HLFH`](https://stellar.expert/explorer/testnet/contract/CAQYISYVB7ADPFI7XRLTN67ALHJAEHB74CLKE77VK72DCOEA7YQ2HLFH) |

| Transaction | Explorer |
|---|---|
| Governance sealed to the hybrid quorum | [`4be064…f537b9`](https://stellar.expert/explorer/testnet/tx/4be064167bbf04d2e9fc1d3d1ba2ba3b452a29166e7b4b8d6c41503ef2f537b9) |
| AI channel opened with a hybrid signature | [`8a8985…826587`](https://stellar.expert/explorer/testnet/tx/8a89854edc5ec4bce68191c67eb669f65aa75bff9c13a56efc53ea4b8c826587) |
| AI channel closed after 5 paid requests | [`b24461…533c95`](https://stellar.expert/explorer/testnet/tx/b24461a70fa38bec48a3c0055330e83677a027ebff6f587190b56f0deb533c95) |
| Unspent deposit returned to the agent bucket | [`730c24…130b67`](https://stellar.expert/explorer/testnet/tx/730c24cbc669dcddf96ddeb184889b0d603a2f49d71e512947cabf76b4130b67) |
| CCTP burn to Base Sepolia, 0.001 USDC | [`750a56…fc221f`](https://stellar.expert/explorer/testnet/tx/750a561cf69d5872298a1d988dfec8d9c8a340d02b77ae905e1f12a667fc221f) |
| Bridge to a disallowed domain refused and logged | [`4c3a5c…b7ff0f`](https://stellar.expert/explorer/testnet/tx/4c3a5cdd761cadd7f4973700da3abf649ad26b75d5c4ad6180a03a115fb7ff0f) |
| Live Reflector and Chainlink prices agree | [`c28333…581acd`](https://stellar.expert/explorer/testnet/tx/c28333ac3511cb388c4f63b2da850ecc959bec7bd5d2275471e2f5fe8a581acd) |
| Mock price of $0.91 trips the guard | [`1b2484…448fb5`](https://stellar.expert/explorer/testnet/tx/1b2484416a98abf47fd1b0d7ef4e68c80106195afe4ae2ae8f783d48cc448fb5) |
<!-- deployment:end -->

## Licence

[Apache 2.0](./LICENSE). Built for Stellar Hacks: Full Orbit, December 2026.
