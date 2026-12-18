import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  Account,
  Address,
  Keypair,
  Networks,
  StrKey,
  Transaction,
  hash,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { Challenge, Credential, Receipt } from 'mppx';
import { Mppx } from 'mppx/client';
import { stellar } from '@stellar/mpp/channel/client';
import { normalizeCommitmentPubkeyG, parseProxyConfig, startMppProxyServer } from './server.js';
import { generateInferenceChunk, formatSseChunk } from './token-stream.js';

function installMockSorobanRpc(channelId: string, closeTxHash: string) {
  const closedSubmissions: Array<{ amount: bigint; sigLen: number }> = [];
  const networkId = hash(Buffer.from(Networks.TESTNET));

  const origGetAccount = rpc.Server.prototype.getAccount;
  const origSimulate = rpc.Server.prototype.simulateTransaction;
  const origPrepare = rpc.Server.prototype.prepareTransaction;
  const origSend = rpc.Server.prototype.sendTransaction;
  const origGetTx = rpc.Server.prototype.getTransaction;

  function makePreparedTxData() {
    return new xdr.SorobanTransactionData({
      ext: new xdr.SorobanTransactionDataExt(0),
      resources: new xdr.SorobanResources({
        footprint: new xdr.LedgerFootprint({ readOnly: [], readWrite: [] }),
        instructions: 1000,
        diskReadBytes: 0,
        writeBytes: 0,
      }),
      resourceFee: xdr.Int64.fromString('100'),
    });
  }

  rpc.Server.prototype.getAccount = async function (address: string) {
    return new Account(address, '1');
  };

  rpc.Server.prototype.simulateTransaction = async function (tx: Transaction) {
    const op = tx.operations[0] as { func?: xdr.HostFunction };
    const invoke = op.func?.invokeContract();
    const fnName = invoke?.functionName().toString() || '';
    const args = invoke?.args() || [];

    if (fnName === 'prepare_commitment') {
      const amount = BigInt(scValToNative(args[0]));
      const commitmentScVal = xdr.ScVal.scvMap([
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvSymbol('amount'),
          val: nativeToScVal(amount, { type: 'i128' }),
        }),
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvSymbol('channel'),
          val: Address.fromString(channelId).toScVal(),
        }),
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvSymbol('domain'),
          val: xdr.ScVal.scvSymbol('chancmmt'),
        }),
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvSymbol('network'),
          val: xdr.ScVal.scvBytes(networkId),
        }),
      ]);
      const retval = xdr.ScVal.scvBytes(commitmentScVal.toXDR());
      return {
        id: 'sim-1',
        latestLedger: 1000,
        events: [],
        minResourceFee: '100',
        transactionData: makePreparedTxData(),
        result: { retval, auth: [] },
        _parsed: true,
      } as unknown as rpc.Api.SimulateTransactionResponse;
    }

    return {
      id: 'sim-close',
      latestLedger: 1000,
      events: [],
      minResourceFee: '100',
      transactionData: makePreparedTxData(),
      result: { retval: xdr.ScVal.scvVoid(), auth: [] },
    } as unknown as rpc.Api.SimulateTransactionResponse;
  } as typeof rpc.Server.prototype.simulateTransaction;

  rpc.Server.prototype.prepareTransaction = async function (tx: Transaction) {
    return tx;
  } as typeof rpc.Server.prototype.prepareTransaction;

  rpc.Server.prototype.sendTransaction = async function (tx: Transaction) {
    const op = tx.operations[0] as { func?: xdr.HostFunction };
    const invoke = op.func?.invokeContract();
    const args = invoke?.args() || [];
    const amt = BigInt(scValToNative(args[0]));
    const sig = scValToNative(args[1]) as Uint8Array;
    closedSubmissions.push({ amount: amt, sigLen: sig.length });
    return {
      status: 'PENDING',
      hash: closeTxHash,
      latestLedger: 1001,
      latestLedgerCloseTime: 1000,
    } as unknown as rpc.Api.SendTransactionResponse;
  } as typeof rpc.Server.prototype.sendTransaction;

  rpc.Server.prototype.getTransaction = async function () {
    return {
      status: rpc.Api.GetTransactionStatus.SUCCESS,
      ledger: 1002,
    } as unknown as rpc.Api.GetTransactionResponse;
  } as typeof rpc.Server.prototype.getTransaction;

  return {
    closedSubmissions,
    restore() {
      rpc.Server.prototype.getAccount = origGetAccount;
      rpc.Server.prototype.simulateTransaction = origSimulate;
      rpc.Server.prototype.prepareTransaction = origPrepare;
      rpc.Server.prototype.sendTransaction = origSend;
      rpc.Server.prototype.getTransaction = origGetTx;
    },
  };
}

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

test('parseProxyConfig requires stable MPP_SECRET_KEY (no silent random secret)', () => {
  const dummyChannel = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFCT4';
  const pk = Keypair.random().publicKey();
  assert.throws(
    () =>
      parseProxyConfig({
        CHANNEL_CONTRACT: dummyChannel,
        COMMITMENT_PUBKEY: pk,
      } as NodeJS.ProcessEnv),
    /MPP_SECRET_KEY/,
  );
  assert.throws(
    () =>
      parseProxyConfig({
        CHANNEL_CONTRACT: dummyChannel,
        COMMITMENT_PUBKEY: pk,
        MPP_SECRET_KEY: 'too-short',
      } as NodeJS.ProcessEnv),
    /MPP_SECRET_KEY/,
  );
  const cfg = parseProxyConfig({
    CHANNEL_CONTRACT: dummyChannel,
    COMMITMENT_PUBKEY: pk,
    MPP_SECRET_KEY: 'stable-test-hmac-secret-at-least-32-bytes-long',
    MAX_BODY_BYTES: '1024',
  } as NodeJS.ProcessEnv);
  assert.equal(cfg.mppSecretKey, 'stable-test-hmac-secret-at-least-32-bytes-long');
  assert.equal(cfg.maxBodyBytes, 1024);

  for (const bad of ['abc', '0', '-5', '12.5', 'Infinity', '']) {
    assert.throws(
      () =>
        parseProxyConfig({
          CHANNEL_CONTRACT: dummyChannel,
          COMMITMENT_PUBKEY: pk,
          MPP_SECRET_KEY: 'stable-test-hmac-secret-at-least-32-bytes-long',
          MAX_BODY_BYTES: bad,
        } as NodeJS.ProcessEnv),
      /MAX_BODY_BYTES/,
    );
  }
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, 0, -1, 12.5]) {
    assert.throws(
      () =>
        startMppProxyServer({
          ...cfg,
          maxBodyBytes: badNum,
        }),
      /maxBodyBytes/,
    );
  }
});

test('proxy persists cumulative vouchers, blocks replay/older vouchers across restart, and settles at latest voucher', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegispq-mpp-test-'));
  const stateFilePath = path.join(tmpDir, 'mpp-state.json');
  const stableSecret = 'aegispq-test-persistent-secret-key-0123456789abcdef';
  const dummyChannel = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFCT4';
  const commitmentKey = Keypair.random();
  const envelopeKey = Keypair.random();
  const closeTxHash = 'a'.repeat(64);
  const pkG = normalizeCommitmentPubkeyG(Buffer.from(commitmentKey.rawPublicKey()).toString('hex'));
  assert.ok(StrKey.isValidEd25519PublicKey(pkG));

  const mockRpc = installMockSorobanRpc(dummyChannel, closeTxHash);
  const rpcUrl = 'https://mock-soroban-rpc.test';

  const client = Mppx.create({
    polyfill: false,
    methods: [
      stellar.channel({
        commitmentKey,
        allowedChannels: [dummyChannel],
        network: 'stellar:testnet',
        rpcUrl,
      }),
    ],
  });

  let srv1: ReturnType<typeof startMppProxyServer> | undefined;
  let srv2: ReturnType<typeof startMppProxyServer> | undefined;

  try {
    srv1 = startMppProxyServer({
      port: 0,
      channelContract: dummyChannel,
      commitmentPubkey: pkG,
      mppSecretKey: stableSecret,
      stateFilePath,
      feePayerSecret: envelopeKey.secret(),
      pricePerChunk: '0.0001',
      rpcUrl,
      checkOnChainState: false,
    });
    const url1 = await srv1.urlPromise;

    // 1. Unpaid request returns HTTP 402
    const unpaid = await fetch(`${url1}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'hello' }),
    });
    assert.equal(unpaid.status, 402);

    // 2. Pay Chunk 1 (1000 stroops) and Chunk 2 (2000 stroops)
    const r1 = await client.fetch(`${url1}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'chunk 1' }),
      context: { action: 'voucher' },
    });
    assert.equal(r1.status, 200);
    const j1 = (await r1.json()) as { chunkIndex: number };
    assert.equal(j1.chunkIndex, 1);

    const r2 = await client.fetch(`${url1}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'chunk 2' }),
      context: { action: 'voucher' },
    });
    assert.equal(r2.status, 200);
    const j2 = (await r2.json()) as { chunkIndex: number };
    assert.equal(j2.chunkIndex, 2);

    // Close Server #1 and restart Server #2 with SAME stateFilePath & SAME stableSecret
    srv1.server.closeAllConnections();
    await new Promise<void>((resolve) => srv1!.server.close(() => resolve()));
    srv1 = undefined;

    srv2 = startMppProxyServer({
      port: 0,
      channelContract: dummyChannel,
      commitmentPubkey: pkG,
      mppSecretKey: stableSecret,
      stateFilePath,
      feePayerSecret: envelopeKey.secret(),
      pricePerChunk: '0.0001',
      rpcUrl,
      checkOnChainState: false,
    });
    const url2 = await srv2.urlPromise;

    const health2 = (await (await fetch(`${url2}/health`)).json()) as {
      chunksServed: number;
      serverCumulativeStroops: string;
    };
    assert.equal(health2.chunksServed, 2);
    assert.equal(health2.serverCumulativeStroops, '2000');

    // Verify older/stale voucher (1000 <= 2000) is REJECTED after restart
    const challenge2 = await fetch(`${url2}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(challenge2.status, 402);
    const chObj = Challenge.fromResponse(challenge2);
    const staleSig = Buffer.from(commitmentKey.sign(Buffer.from('stale'))).toString('hex');
    const staleCred = Credential.serialize({
      challenge: chObj,
      payload: { action: 'voucher', amount: '1000', signature: staleSig },
    });
    const staleRes = await fetch(`${url2}/v1/infer`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: staleCred,
      },
      body: '{}',
    });
    assert.notEqual(staleRes.status, 200);

    // Original client (already at cumulative 2000) continues smoothly after restart -> 3000 (chunkIndex 3)!
    const r3 = await client.fetch(`${url2}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'chunk 3 after restart' }),
      context: { action: 'voucher' },
    });
    assert.equal(r3.status, 200);
    const j3 = (await r3.json()) as { chunkIndex: number };
    assert.equal(j3.chunkIndex, 3);

    // Close at latest cumulative voucher (4000 stroops)
    const r4 = await client.fetch(`${url2}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'final close' }),
      context: { action: 'close' },
    });
    assert.equal(r4.status, 200);
    const receipt = Receipt.fromResponse(r4);
    assert.equal(receipt.reference, closeTxHash);
    assert.equal(mockRpc.closedSubmissions.length, 1);
    assert.equal(mockRpc.closedSubmissions[0].amount, 4000n);

    // Subsequent requests after close are rejected
    const afterClose = await client.fetch(`${url2}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'post close' }),
      context: { action: 'voucher' },
    });
    assert.notEqual(afterClose.status, 200);
  } finally {
    if (srv1) {
      srv1.server.closeAllConnections();
      await new Promise<void>((resolve) => srv1!.server.close(() => resolve()));
    }
    if (srv2) {
      srv2.server.closeAllConnections();
      await new Promise<void>((resolve) => srv2!.server.close(() => resolve()));
    }
    mockRpc.restore();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('file atomic store serializes concurrent multi-process writes without lost updates', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegispq-mpp-lock-'));
  const stateFilePath = path.join(tmpDir, 'shared-state.json');
  const storeModuleUrl = pathToFileURL(path.resolve(process.cwd(), 'dist', 'persistent-store.js')).href;

  function runWorker(workerId: string): Promise<void> {
    return new Promise((resolve, reject) => {
      const script = `
        import { createFileAtomicStore } from ${JSON.stringify(storeModuleUrl)};
        const store = createFileAtomicStore(${JSON.stringify(stateFilePath)});
        for (let i = 0; i < 8; i++) {
          await store.put('k:' + ${JSON.stringify(workerId)} + ':' + i, { ok: true, i });
        }
      `;
      const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let errOut = '';
      child.stderr.on('data', (d) => {
        errOut += String(d);
      });
      child.on('exit', (code) => {
        if (code === 0) resolve();
        else reject(new Error(`Worker ${workerId} exited ${code}: ${errOut}`));
      });
    });
  }

  try {
    await Promise.all([runWorker('w1'), runWorker('w2')]);
    const finalJson = JSON.parse(fs.readFileSync(stateFilePath, 'utf8')) as Record<string, unknown>;
    assert.equal(Object.keys(finalJson).length, 16);
    assert.equal(fs.existsSync(`${stateFilePath}.lock`), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('proxy rejects oversized request bodies with HTTP 413 before payment middleware', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegispq-mpp-cap-'));
  const stateFilePath = path.join(tmpDir, 'state.json');
  const commitmentKey = Keypair.random();
  const pkG = normalizeCommitmentPubkeyG(Buffer.from(commitmentKey.rawPublicKey()).toString('hex'));
  const srv = startMppProxyServer({
    port: 0,
    channelContract: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFCT4',
    commitmentPubkey: pkG,
    mppSecretKey: 'test-stable-mpp-secret-key-at-least-32-chars!!',
    stateFilePath,
    pricePerChunk: '0.0001',
    rpcUrl: 'https://soroban-testnet.stellar.org',
    checkOnChainState: false,
    maxBodyBytes: 128,
  });
  try {
    const baseUrl = await srv.urlPromise;
    const oversized = JSON.stringify({ prompt: 'A'.repeat(256) });
    const res = await fetch(`${baseUrl}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: oversized,
    });
    assert.equal(res.status, 413);

    // Also verify chunked streaming request without Content-Length stops cleanly at limit
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"prompt":"'));
        controller.enqueue(new TextEncoder().encode('B'.repeat(200)));
        controller.enqueue(new TextEncoder().encode('"}'));
        controller.close();
      },
    });
    const streamRes = await fetch(`${baseUrl}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: stream,
      // @ts-expect-error Node fetch supports duplex: 'half' for streaming request bodies
      duplex: 'half',
    });
    assert.equal(streamRes.status, 413);
  } finally {
    srv.server.closeAllConnections();
    await new Promise<void>((resolve) => srv.server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
