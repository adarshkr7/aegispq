import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { StrKey } from '@stellar/stellar-sdk';
import { normalizeCommitmentPubkeyG, startMppProxyServer } from './server.js';
import { generateInferenceChunk, formatSseChunk } from './token-stream.js';

test('deterministic 10-token local fallback stream emits chunks without API key', async () => {
  const prevOpenAi = process.env.OPENAI_API_KEY;
  const prevLlm = process.env.LLM_API_KEY;
  delete process.env.OPENAI_API_KEY;
  delete process.env.LLM_API_KEY;

  try {
    for (let i = 1; i <= 5; i++) {
      const chunk = await generateInferenceChunk('test prompt', i);
      assert.equal(chunk.chunkIndex, i);
      assert.equal(chunk.tokenCount, 10);
      assert.equal(chunk.source, 'deterministic-local-fallback');
      const sse = formatSseChunk(chunk, '1000');
      assert.ok(sse.includes('event: token_chunk'));
      assert.ok(sse.includes('"costStroops":"1000"'));
    }
  } finally {
    if (prevOpenAi) process.env.OPENAI_API_KEY = prevOpenAi;
    if (prevLlm) process.env.LLM_API_KEY = prevLlm;
  }
});

test('proxy enforces HTTP 402 Payment Required challenge on /v1/infer', async () => {
  const seed = crypto.randomBytes(32);
  const rawHex = crypto
    .createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.alloc(32, 7)]),
      format: 'der',
      type: 'spki',
    })
    .export({ format: 'der', type: 'spki' })
    .subarray(-32)
    .toString('hex');
  const pkG = normalizeCommitmentPubkeyG(rawHex);
  assert.ok(StrKey.isValidEd25519PublicKey(pkG));

  const dummyChannel = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFCT4';
  const { server, urlPromise } = startMppProxyServer({
    port: 0,
    channelContract: dummyChannel,
    commitmentPubkey: pkG,
    pricePerChunk: '0.0001',
    rpcUrl: 'https://soroban-testnet.stellar.org',
    checkOnChainState: false,
  });

  const url = await urlPromise;
  try {
    const health = await fetch(`${url}/health`);
    assert.equal(health.status, 200);
    const hJson = (await health.json()) as { ok: boolean; channel: string };
    assert.equal(hJson.ok, true);
    assert.equal(hJson.channel, dummyChannel);

    const unpaid = await fetch(`${url}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'hello', seedLen: seed.length }),
    });
    assert.equal(unpaid.status, 402);
    const wwwAuth = unpaid.headers.get('www-authenticate') || '';
    assert.ok(wwwAuth.toLowerCase().includes('payment'));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
