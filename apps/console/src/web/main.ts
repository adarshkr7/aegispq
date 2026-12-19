import '@fontsource-variable/archivo/wdth.css';
import './style.css';
import { CallRejected, describeRejection } from '../sdk/errors.js';
import type { Invocation } from '../sdk/network.js';
import {
  type AttackResult,
  createTreasury,
  pay,
  reservePayment,
  runAttacks,
  type Step,
  summarize,
  type Treasury,
  XLM,
} from '../sdk/scenario.js';
import { drawSeal } from './seal.js';

const EXPLORER = 'https://stellar.expert/explorer/testnet';
const INK = '#233a78';
const GREEN = '#17624d';

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing #${id}`);
  return el as T;
}

const slip = byId<HTMLFormElement>('slip');
const order = byId<HTMLFieldSetElement>('order');
const amount = byId<HTMLInputElement>('amount');
const legEd = byId<HTMLInputElement>('leg-ed');
const legPq = byId<HTMLInputElement>('leg-pq');
const sealEd = byId<HTMLCanvasElement>('seal-ed');
const sealPq = byId<HTMLCanvasElement>('seal-pq');
const primary = byId<HTMLButtonElement>('primary');
const status = byId('status');
const stamp = byId('stamp');
const runButton = byId<HTMLButtonElement>('run-attacks');
const attackStatus = byId('attack-status');

let treasury: Treasury | undefined;
let lastSettled: Invocation | undefined;

function link(href: string, text: string): HTMLAnchorElement {
  const a = document.createElement('a');
  a.href = href;
  a.textContent = text;
  a.target = '_blank';
  a.rel = 'noreferrer';
  return a;
}

function showStamp(text: string, kind: 'paid' | 'refused'): void {
  stamp.textContent = text;
  stamp.dataset.kind = kind;
  stamp.hidden = false;
}

function explain(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

async function fetchWasm(name: string): Promise<Uint8Array> {
  const res = await fetch(`${import.meta.env.BASE_URL}wasm/${name}`);
  if (!res.ok) throw new Error(`Could not load ${name} (HTTP ${res.status})`);
  return new Uint8Array(await res.arrayBuffer());
}

function addStep({ title, txHash }: Step): void {
  const li = document.createElement('li');
  li.append(title);
  if (txHash) li.append(' ', link(`${EXPLORER}/tx/${txHash}`, 'View transaction'));
  byId('steps').append(li);
  status.textContent = title;
}

async function openVault(): Promise<void> {
  byId('steps').replaceChildren();
  byId('opening').hidden = false;
  status.textContent = 'Creating testnet accounts';
  const [vault, beacon] = await Promise.all([
    fetchWasm('aegis_vault.wasm'),
    fetchWasm('fleet_beacon.wasm'),
  ]);
  treasury = await createTreasury({ vault, beacon }, addStep);

  const { id } = treasury.vault;
  byId('vault-line').replaceChildren(
    'Vault ',
    link(`${EXPLORER}/contract/${id}`, `${id.slice(0, 6)}…${id.slice(-6)}`),
  );
  byId('opening-title').textContent = 'How your vault was opened';
  byId('attacks').hidden = false;
  order.disabled = false;
  primary.textContent = 'Send payment';
  status.textContent = 'Ready. Untick a signature to pay without it.';
}

async function sendPayment(t: Treasury): Promise<void> {
  stamp.hidden = true;
  const legs = { ed25519: legEd.checked, pq: legPq.checked };
  const stroops = BigInt(amount.valueAsNumber) * XLM;
  status.textContent = 'Asking your vault';
  const spend = reservePayment(t, stroops);
  const sig = await t.vault.signSpend(t.quorum, spend, t.epoch, legs);
  drawSeal(sealEd, sig.ed25519_sig ?? new Uint8Array(0), INK);
  drawSeal(sealPq, sig.pq_sig, GREEN);
  const call = t.vault.spendCall(spend, sig);

  try {
    if (legs.ed25519 && legs.pq) {
      const receipt = await t.network.invoke(call, t.operator);
      lastSettled = call;
      showStamp('Paid', 'paid');
      status.replaceChildren(
        `Paid ${amount.value} XLM. `,
        link(`${EXPLORER}/tx/${receipt.hash}`, 'View transaction'),
      );
    } else {
      await t.network.simulate(call, t.operator.publicKey());
      throw new Error('The vault accepted a payment with a missing signature. Please report this.');
    }
  } catch (err) {
    if (!(err instanceof CallRejected)) throw err;
    showStamp('Refused', 'refused');
    status.textContent = `Your vault refused: ${describeRejection(err.code)}. No funds moved.`;
  }
}

slip.addEventListener('submit', async (event) => {
  event.preventDefault();
  primary.disabled = true;
  try {
    await (treasury ? sendPayment(treasury) : openVault());
  } catch (err) {
    status.textContent = `${explain(err)}. Testnet may be busy; try again.`;
  } finally {
    primary.disabled = false;
  }
});

function addResult(result: AttackResult): void {
  const row = byId<HTMLTableElement>('attack-table').tBodies[0]?.insertRow();
  if (!row) return;
  for (const text of [result.title, result.attacker]) row.insertCell().textContent = text;
  const verdict = row.insertCell();
  verdict.className = result.blocked ? 'refused' : 'breach';
  const word = document.createElement('strong');
  word.textContent = result.blocked ? 'Refused' : 'Not refused as expected';
  verdict.append(word, ` ${summarize(result)}`);
}

runButton.addEventListener('click', async () => {
  if (!treasury) return;
  runButton.disabled = true;
  const table = byId<HTMLTableElement>('attack-table');
  table.tBodies[0]?.replaceChildren();
  table.hidden = false;
  try {
    if (!lastSettled) {
      attackStatus.textContent = 'Settling a 1 XLM payment first, so there is one to replay';
      lastSettled = (await pay(treasury, XLM)).call;
    }
    attackStatus.textContent = 'Attacking your vault';
    const results = await runAttacks(treasury, lastSettled, addResult);
    const refused = results.filter((r) => r.blocked).length;
    attackStatus.textContent = `Your vault refused ${refused} of ${results.length} attacks.`;
  } catch (err) {
    attackStatus.textContent = `${explain(err)}. Testnet may be busy; try again.`;
  } finally {
    runButton.disabled = false;
  }
});

// Before a vault exists, the rosettes show the real difference in signature size.
drawSeal(sealEd, crypto.getRandomValues(new Uint8Array(64)), INK);
drawSeal(sealPq, crypto.getRandomValues(new Uint8Array(3309)), GREEN);
