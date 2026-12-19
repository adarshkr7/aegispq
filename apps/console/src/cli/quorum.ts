/**
 * Operator tool for a sealed vault. The quorum lives in a private file outside the repository.
 *
 *   quorum init                          create the key file, print the public keys
 *   quorum public                        print the public keys
 *   quorum sign <digest-hex>             hybrid-sign an action digest
 *   quorum sign-session <digest-hex>     sign with the delegated agent key
 *   quorum seal <vault>                  hand the vault from its bootstrap admin to the quorum
 *   quorum govern <vault> <fn> [json]    run an admin call approved by the quorum
 *
 * In JSON arguments, write byte values as "0x..." and large integers as strings.
 * `seal` and `govern` pay fees from the account in AEGIS_SOURCE_SECRET.
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { contract, Keypair } from '@stellar/stellar-sdk';
import { Network, toHex } from '../sdk/network.js';
import { HybridQuorum } from '../sdk/quorum.js';
import { AegisVault } from '../sdk/vault.js';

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

async function loadKeys(): Promise<{ quorum: HybridQuorum; session: Keypair }> {
  const keys = JSON.parse(await readFile(keyFile, 'utf8')) as KeyFile;
  return {
    quorum: HybridQuorum.fromSeeds(fromHex(keys.ed25519_seed), fromHex(keys.mldsa65_seed)),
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

async function createKeyFile(): Promise<void> {
  const seed = () => toHex(crypto.getRandomValues(new Uint8Array(32)));
  const keys: KeyFile = { ed25519_seed: seed(), mldsa65_seed: seed(), session_seed: seed() };
  await mkdir(dirname(keyFile), { recursive: true, mode: 0o700 });
  // `wx` refuses to overwrite: losing a live quorum would lock its vault forever.
  await writeFile(keyFile, `${JSON.stringify(keys, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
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
      await createKeyFile();
      return printPublicKeys();
    case 'public':
      return printPublicKeys();
    case 'sign': {
      if (!target) break;
      const { ed25519_sig, pq_sig } = (await loadKeys()).quorum.sign(fromHex(target));
      console.log(
        JSON.stringify({
          ed25519_sig: toHex(ed25519_sig ?? new Uint8Array(0)),
          mldsa65_sig: toHex(pq_sig),
        }),
      );
      return;
    }
    case 'sign-session': {
      if (!target) break;
      const signature = (await loadKeys()).session.sign(fromHex(target));
      console.log(JSON.stringify({ ed25519_sig: toHex(signature) }));
      return;
    }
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
      const args = JSON.parse(json ?? '{}', (_key, value: unknown) =>
        typeof value === 'string' && value.startsWith('0x') ? fromHex(value.slice(2)) : value,
      ) as Record<string, unknown>;
      const { epoch } = await vault.policy(source.publicKey());
      const signer = vault.governanceSigner((await loadKeys()).quorum, epoch);
      const { hash } = await vault.network.invoke(vault.call(fn, args), source, signer);
      console.log(JSON.stringify({ tx: hash }));
      return;
    }
  }
  throw new Error('Usage: quorum init | public | sign | sign-session | seal | govern');
}

main(process.argv.slice(2)).catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
