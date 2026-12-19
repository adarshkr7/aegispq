import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createTreasury, pay, runAttacks, summarize, XLM } from '../sdk/scenario.js';

const EXPLORER = 'https://stellar.expert/explorer/testnet';
const read = (name: string) =>
  readFile(new URL(`../../public/wasm/${name}`, import.meta.url)).then((b) => new Uint8Array(b));

const started = Date.now();
const elapsed = () => `${((Date.now() - started) / 1000).toFixed(0).padStart(3)}s`;

async function main(): Promise<void> {
  console.log('AegisPQ: your own post-quantum treasury on Stellar testnet. No keys or wallet needed.\n');

  const treasury = await createTreasury(
    { vault: await read('aegis_vault.wasm'), beacon: await read('fleet_beacon.wasm') },
    ({ title, txHash }) => {
      console.log(`${elapsed()}  ${title}`);
      if (txHash) console.log(`      ${EXPLORER}/tx/${txHash}`);
    },
  );

  const payment = await pay(treasury, 10n * XLM);
  console.log(`${elapsed()}  Paid 10 XLM with both signatures (settled on-chain)`);
  console.log(`      ${EXPLORER}/tx/${payment.hash}`);

  console.log('\nAttacks, each simulated against your live contract:');
  const results = await runAttacks(treasury, payment.call, (r) => {
    console.log(`${elapsed()}  ${r.blocked ? 'BLOCKED' : 'FAILED '}  ${r.title}`);
    console.log(`               ${r.attacker} -> ${summarize(r)}`);
  });

  const blocked = results.filter((r) => r.blocked).length;
  const artifacts = new URL('../../../../artifacts/', import.meta.url);
  await mkdir(artifacts, { recursive: true });
  await writeFile(
    new URL('demo-run.json', artifacts),
    `${JSON.stringify(
      {
        vault: treasury.vault.id,
        fleet_beacon: treasury.beaconId,
        payment_tx: payment.hash,
        elapsed_seconds: Math.round((Date.now() - started) / 1000),
        attacks: results,
      },
      null,
      2,
    )}\n`,
  );

  console.log(`\n${blocked}/${results.length} attacks blocked as expected in ${elapsed().trim()}`);
  console.log(`Vault: ${EXPLORER}/contract/${treasury.vault.id}`);
  if (blocked !== results.length) process.exitCode = 1;
}

main().catch((err: unknown) => {
  console.error(`\nThe demo stopped: ${err instanceof Error ? err.message : String(err)}`);
  console.error('Testnet or its faucet may be busy. Run the command again to start with a new vault.');
  process.exitCode = 1;
});
