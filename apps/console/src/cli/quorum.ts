/**
 * Operator tool for a sealed vault. The quorum lives in a private file outside the repository.
 *
 *   quorum init                          create the key file, print the public keys
 *   quorum public                        print the public keys
 *   quorum sign <vault> <action> <json>          approve a payment with both quorum keys
 *   quorum sign-session <vault> bridge <json>    approve a bridge transfer with the agent key
 *   quorum seal <vault>                  hand the vault from its bootstrap admin to the quorum
 *   quorum govern <vault> <fn> [json]    run an admin call approved by the quorum
 *   quorum rotate <vault> ed25519|mldsa65        replace one quorum key with a new one
 *
 * Actions: spend, channel-open, channel-top-up, bridge. Their JSON fields are named as in the
 * contract. Write byte values as "0x..." and large integers as strings. The digest is computed
 * here from those fields, never taken from a server; the result is the contract's `sig` argument.
 * `seal`, `govern` and `rotate` pay fees from the account in AEGIS_SOURCE_SECRET.
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { contract, Keypair } from '@stellar/stellar-sdk';
import { authDigest, TAG_ACTION } from '../sdk/digest.js';
import { Network, toHex } from '../sdk/network.js';
import { ALG_ED25519, ALG_MLDSA65, HybridQuorum, type SignedLegs } from '../sdk/quorum.js';
import { AegisVault } from '../sdk/vault.js';
import { parseAction } from './actions.js';

interface KeyFile {
  ed25519_seed: string;
  mldsa65_seed: string;
  session_seed: string;
}

const keyFile = process.env.AEGIS_QUORUM_FILE ?? join(homedir(), '.config/aegispq/quorum.json');

const fromHex = (hex: string): Uint8Array => {
  if (!/^([0-9a-f]{2})+$/i.test(hex)) throw new Error(`Not a hex string: ${hex.slice(0, 16)}`);
  return new Uint8Array(Buffer.from(hex, 'hex'));
};

const parseArgs = (json: string | undefined) =>
  JSON.parse(json ?? '{}', (_key, value: unknown) =>
    typeof value === 'string' && value.startsWith('0x') ? fromHex(value.slice(2)) : value,
  ) as Record<string, unknown>;

const readKeyFile = async () => JSON.parse(await readFile(keyFile, 'utf8')) as KeyFile;

const toQuorum = (keys: KeyFile) =>
  HybridQuorum.fromSeeds(fromHex(keys.ed25519_seed), fromHex(keys.mldsa65_seed));

async function loadKeys(): Promise<{ quorum: HybridQuorum; session: Keypair }> {
  const keys = await readKeyFile();
  return {
    quorum: toQuorum(keys),
    session: Keypair.fromRawEd25519Seed(fromHex(keys.session_seed)),
  };
}

async function printPublicKeys(): Promise<void> {
  const { quorum, session } = await loadKeys();
  console.log(
    JSON.stringify({
      ed25519_pk: toHex(quorum.ed25519PublicKey),
      mldsa65_pk: toHex(quorum.mldsaPublicKey),
      session_pk: toHex(session.rawPublicKey()),
    }),
  );
}

const newSeed = () => toHex(crypto.getRandomValues(new Uint8Array(32)));

/** `wx` refuses to overwrite: losing a live quorum would lock its vault forever. */
async function writeKeys(path: string, keys: KeyFile): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  await writeFile(path, `${JSON.stringify(keys, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
}

/**
 * Signs an action and prints the contract's `HybridSignature`. Only the policy epoch and the
 * current ledger come from the network; wrong values there make the signature useless, not
 * dangerous.
 */
async function signAction(
  id: string,
  name: string,
  json: string | undefined,
  signer: { sign(digest: Uint8Array): SignedLegs; sessionKey?: Uint8Array },
): Promise<void> {
  const args = parseArgs(json);
  const { muxId, payloadHash } = parseAction(name, args);
  const { vault, source } = await openVault(id);
  const { epoch } = await vault.policy(source.publicKey());
  const validUntilLedger = (await vault.network.latestLedger()) + 250;
  // Short enough to survive as a JSON number.
  const nonce = BigInt.asUintN(53, crypto.getRandomValues(new BigUint64Array(1))[0] ?? 0n);
  const payload = payloadHash({ vault: id, epoch, nonce, sessionKey: signer.sessionKey });
  const legs = signer.sign(
    authDigest({
      tag: TAG_ACTION,
      networkPassphrase: vault.network.passphrase,
      vault: id,
      muxId,
      epoch,
      nonce,
      validUntilLedger,
      payloadHash: payload,
    }),
  );

  const who = signer.sessionKey ? 'the agent key' : 'both quorum keys';
  const shown = Object.entries(args).map(
    ([key, value]) => `  ${key}: ${value instanceof Uint8Array ? `0x${toHex(value)}` : value}`,
  );
  console.error([`Signed ${name} for ${id} with ${who}:`, ...shown].join('\n'));
  console.log(
    JSON.stringify({
      mux_id: Number(muxId),
      policy_epoch: Number(epoch),
      nonce: Number(nonce),
      valid_until_ledger: validUntilLedger,
      payload_hash: toHex(payload),
      ed25519_sig: legs.ed25519_sig ? toHex(legs.ed25519_sig) : null,
      pq_alg: legs.pq_alg,
      pq_sig: toHex(legs.pq_sig),
    }),
  );
}

/** The new key is saved before it is submitted, so a lost reply cannot lose a live key. */
async function rotate(id: string, scheme: 'ed25519' | 'mldsa65'): Promise<void> {
  const current = await readKeyFile();
  const next: KeyFile = { ...current, [`${scheme}_seed`]: newSeed() };
  const { vault, source } = await openVault(id);
  const { epoch } = await vault.policy(source.publicKey());

  const nextFile = `${keyFile}.next`;
  await writeKeys(nextFile, next).catch((err: NodeJS.ErrnoException) => {
    if (err.code !== 'EEXIST') throw err;
    throw new Error(
      `${nextFile} is left from an unfinished rotation. Check which keys the vault accepts ` +
        'before you move or delete it: one of the two files is the only way in.',
    );
  });
  const alg = scheme === 'ed25519' ? ALG_ED25519 : ALG_MLDSA65;
  const call = vault.rotateCall(toQuorum(next), alg, epoch);
  const { hash } = await vault.network.invoke(
    call,
    source,
    vault.governanceSigner(toQuorum(current), epoch),
  );
  const oldFile = `${keyFile}.epoch-${epoch}`;
  await rename(keyFile, oldFile);
  await rename(nextFile, keyFile);
  console.error(`New ${scheme} key is in ${keyFile}; the retired keys are in ${oldFile}.`);
  console.error('Agent session keys and upgrade approvals are void now; grant them again.');
  console.log(JSON.stringify({ tx: hash }));
}

async function openVault(id: string): Promise<{ vault: AegisVault; source: Keypair }> {
  const secret = process.env.AEGIS_SOURCE_SECRET;
  if (!secret) throw new Error('Set AEGIS_SOURCE_SECRET to the account that pays the fee');
  const network = new Network(process.env.SOROBAN_RPC_URL);
  const spec = contract.Spec.fromWasm(await network.server.getContractWasmByContractId(id));
  return { vault: new AegisVault(network, id, spec), source: Keypair.fromSecret(secret) };
}

async function main([command, target, fn, json]: string[]): Promise<void> {
  switch (command) {
    case 'init':
      await writeKeys(keyFile, {
        ed25519_seed: newSeed(),
        mldsa65_seed: newSeed(),
        session_seed: newSeed(),
      });
      return printPublicKeys();
    case 'public':
      return printPublicKeys();
    case 'sign': {
      if (!target || !fn) break;
      return signAction(target, fn, json, (await loadKeys()).quorum);
    }
    case 'sign-session': {
      // The vault accepts an agent's key only for bridging.
      if (!target || fn !== 'bridge') break;
      const { session } = await loadKeys();
      return signAction(target, fn, json, {
        sessionKey: session.rawPublicKey(),
        sign: (digest) => ({
          ed25519_sig: session.sign(digest),
          pq_alg: ALG_ED25519,
          pq_sig: new Uint8Array(0),
        }),
      });
    }
    case 'rotate':
      if (!target || (fn !== 'ed25519' && fn !== 'mldsa65')) break;
      return rotate(target, fn);
    case 'seal': {
      if (!target) break;
      const { vault, source } = await openVault(target);
      const { hash } = await vault.seal(source, (await loadKeys()).quorum);
      console.log(JSON.stringify({ tx: hash }));
      return;
    }
    case 'govern': {
      if (!target || !fn) break;
      const { vault, source } = await openVault(target);
      const { epoch } = await vault.policy(source.publicKey());
      const signer = vault.governanceSigner((await loadKeys()).quorum, epoch);
      const { hash } = await vault.network.invoke(vault.call(fn, parseArgs(json)), source, signer);
      console.log(JSON.stringify({ tx: hash }));
      return;
    }
  }
  throw new Error('Usage: quorum init | public | sign | sign-session | seal | govern | rotate');
}

main(process.argv.slice(2)).catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
