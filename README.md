# AegisPQ

**A Stellar treasury that keeps working after Ed25519 is broken.**

Every Stellar account is protected by Ed25519, which a large quantum computer could forge. AegisPQ is a smart-contract vault where a payment, a new signing key or a code upgrade needs **two** signatures: Ed25519 and ML-DSA-65, the post-quantum standard that Protocol 30 can verify natively (CAP-87). Breaking one is not enough.

**[Try it in your browser](https://adarshkr7.github.io/aegispq/)**: open your own testnet vault and try to rob it. No wallet needed.

![The AegisPQ console refusing a payment that is missing its post-quantum signature](./docs/console.png)

## How to run

You need [Node.js](https://nodejs.org) 22.12 or newer. No wallet, keys, environment variables or Rust.

```bash
git clone https://github.com/adarshkr7/aegispq.git
cd aegispq
npm run demo
```

In about a minute this deploys **your own vault** on Stellar testnet, makes a real payment from it, then attacks it eight ways. It prints an explorer link for each milestone and exits non-zero if any attack gets a result other than the expected refusal.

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

- **Treasuries that hold funds for years**: DAOs, foundations, asset issuers. An Ed25519 public key is visible on-chain from the first day, so an account that will matter in ten years needs a migration path before a quantum computer exists, not after.
- **Teams giving AI agents money.** An agent gets a small, expiring allowance in its own bucket. Larger amounts need the quorum. A compromised agent can lose its allowance, not the treasury.

A team adopts it by deploying a vault, moving funds into it, and sealing it. Nothing changes for the people they pay.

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
(cd apps/console && npm ci && npm test)            # 10 tests
(cd apps/mpp-proxy && npm ci && npm test)          # 5 tests
```

### The long-running testnet deployment

`npm run demo` covers custody. AI channels, CCTP and the price guard need testnet USDC, so they run on a vault we maintain. Its governance is sealed and its quorum key is not in this repository, so `./scripts/judge-demo.sh --testnet` only works for its maintainers; the transactions below are the evidence. That vault was deployed before the changes in [TODO.md](./TODO.md), so it runs an older version of the contract than this source; `npm run demo` always deploys the current one. To run your own, see [AGENTS.md](./AGENTS.md).

<!-- deployment:start (generated by scripts/update-readme.mjs) -->
| Contract | Explorer |
|---|---|
| Vault (sealed) | [`CBNRMV…SHN4IH`](https://stellar.expert/explorer/testnet/contract/CBNRMV4MIL6KKMPDLG4YR4LWWCHB4TWFDDSEUEQKANZJ43VLVISHN4IH) |
| Price-fault demo vault (mock oracle, not sealed) | [`CB3O4L…LP3LHL`](https://stellar.expert/explorer/testnet/contract/CB3O4LOCOPQPNZCBUJHFPYBBXQSCFENQ4IQD6KCAAYAJCCP546LP3LHL) |
| Fleet beacon | [`CBI33F…7NQR6K`](https://stellar.expert/explorer/testnet/contract/CBI33FABPP47ISA6GZB2RS6B6A6XFV7WO5DHMTJJ2REZJ3GZ3S7NQR6K) |

| Transaction | Explorer |
|---|---|
| Governance sealed to the hybrid quorum | [`b8c20a…1bd436`](https://stellar.expert/explorer/testnet/tx/b8c20a3dbe75ab70cd5beeea639c3313f4ce6008b61e1c3d53b1edeb7a1bd436) |
| AI channel opened with a hybrid signature | [`acd5c9…33fc73`](https://stellar.expert/explorer/testnet/tx/acd5c98220a74fec477dcc7c6abd2e083a508551c623da73ce4104781533fc73) |
| AI channel closed after 5 paid requests | [`22faee…90046b`](https://stellar.expert/explorer/testnet/tx/22faee098486765e0401d4333289eaa9ae9a64a4f345d41ae39bcfff4990046b) |
| Unspent deposit returned to the agent bucket | [`c7adf8…c2f9ad`](https://stellar.expert/explorer/testnet/tx/c7adf8a05ad00d54ae68a8288545340633257d9c770e84d4c2a257b4f4c2f9ad) |
| CCTP burn to Base Sepolia, 0.001 USDC | [`91de44…1fe548`](https://stellar.expert/explorer/testnet/tx/91de4493f99e5859156bbcbf55c981cfa2bc0b1db8c178e2071e1b9b3d1fe548) |
| Bridge to a disallowed domain refused and logged | [`1f69a5…281a0e`](https://stellar.expert/explorer/testnet/tx/1f69a52720c58306d53e17a09ac3a5cd094fe88456ccbbaa3ad2b1856c281a0e) |
| Live Reflector and Chainlink prices agree | [`59abe7…24b88f`](https://stellar.expert/explorer/testnet/tx/59abe71157716eba1617c45c77cfc2994d3752b90a0ad39c58e02a68b624b88f) |
| Mock price of $0.91 trips the guard | [`e15476…734112`](https://stellar.expert/explorer/testnet/tx/e15476af459b44b6d35573decb516c5c46472c18b97d053140584921f1734112) |
<!-- deployment:end -->

## Licence

[Apache 2.0](./LICENSE). Built for Stellar Hacks: Full Orbit, December 2026.
