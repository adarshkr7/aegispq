import fs from 'node:fs';
import { Keypair } from '@stellar/stellar-sdk';
import { Receipt } from 'mppx';
import { Mppx } from 'mppx/client';
import { stellar } from '@stellar/mpp/channel/client';
import { readChannelSummary } from './channel-rpc.js';

export interface AgentSessionSummary {
  channel: string;
  serverUrl: string;
  chunksRequested: number;
  chunksPaid: number;
  totalTokensReceived: number;
  cumulativeStroopsSpent: string;
  depositedStroops: string;
  withdrawnStroops: string;
  channelRemainingBalanceStroops: string;
  refundedToVaultStroops: string;
  closeTxHash: string;
  streamSource: string;
  stoppedReason: string;
  elapsedMs: number;
}

export async function runAgentInferenceSession(opts: {
  serverUrl: string;
  channelContract: string;
  commitmentSecretHex: string;
  targetChunks: number;
  maxBudgetStroops: bigint;
  maxLatencyMs: number;
  rpcUrl: string;
  prompt?: string;
  verifyOnChain?: boolean;
}): Promise<AgentSessionSummary> {
  const startMs = Date.now();
  const seedBuf = Buffer.from(opts.commitmentSecretHex.replace(/^0x/, ''), 'hex');
  if (seedBuf.length !== 32) {
    throw new Error(`Expected 32-byte commitment secret hex, got ${seedBuf.length} bytes`);
  }
  const commitmentKey = Keypair.fromRawEd25519Seed(seedBuf);

  let lastSignedCumulative = 0n;
  const mppxClient = Mppx.create({
    polyfill: false,
    methods: [
      stellar.channel({
        commitmentKey,
        allowedChannels: [opts.channelContract],
        network: 'stellar:testnet',
        rpcUrl: opts.rpcUrl,
        onProgress(ev) {
          if (ev.type === 'signed') {
            lastSignedCumulative = BigInt(ev.cumulativeAmount);
            console.log(
              `  [402-SIGN] signed cumulative off-chain voucher=${ev.cumulativeAmount} stroops (0 Soroban tx)`,
            );
          }
        },
      }),
    ],
  });

  const beforeState =
    opts.verifyOnChain !== false
      ? await readChannelSummary(opts.rpcUrl, opts.channelContract)
      : { balance: opts.maxBudgetStroops, deposited: opts.maxBudgetStroops, withdrawn: 0n };

  let chunksPaid = 0;
  let totalTokensReceived = 0;
  let closeTxHash = '';
  let streamSource = 'deterministic-local-fallback';
  let stoppedReason = 'completed';

  for (let i = 1; i <= opts.targetChunks; i++) {
    if (Date.now() - startMs > opts.maxLatencyMs) {
      stoppedReason = 'latency_limit_reached';
      break;
    }

    const isFinalChunk = i === opts.targetChunks;
    const approxNext = lastSignedCumulative + 1000n;
    if (approxNext > opts.maxBudgetStroops) {
      stoppedReason = 'token_budget_cap_reached';
      break;
    }

    const action = isFinalChunk ? 'close' : 'voucher';
    const resp = await mppxClient.fetch(`${opts.serverUrl}/v1/infer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        prompt: opts.prompt || 'Summarize AegisPQ security invariants',
        chunk: i,
      }),
      context: { action },
    });

    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`MPP inference failed on chunk ${i}: HTTP ${resp.status} ${errText}`);
    }

    const payload = (await resp.json()) as {
      chunkIndex: number;
      tokenCount: number;
      text: string;
      source: string;
      costStroops: string;
    };
    chunksPaid += 1;
    totalTokensReceived += payload.tokenCount;
    streamSource = payload.source;
    console.log(
      `  [CHUNK ${i}/${opts.targetChunks}] action=${action} tokens=${payload.tokenCount} source=${payload.source} | "${payload.text.slice(0, 68)}"`,
    );

    if (isFinalChunk) {
      try {
        const receipt = Receipt.fromResponse(resp);
        closeTxHash = receipt.reference || '';
      } catch {
        // Fallback header read if needed
        const hdr = resp.headers.get('payment-receipt');
        if (hdr) closeTxHash = hdr;
      }
    }
  }

  const initialDeposited = beforeState.deposited > 0n ? beforeState.deposited : beforeState.balance;

  const afterState =
    opts.verifyOnChain !== false
      ? await readChannelSummary(opts.rpcUrl, opts.channelContract)
      : { balance: 0n, deposited: opts.maxBudgetStroops, withdrawn: lastSignedCumulative };

  const refunded =
    afterState.balance === 0n && initialDeposited >= afterState.withdrawn
      ? initialDeposited - afterState.withdrawn
      : 0n;

  return {
    channel: opts.channelContract,
    serverUrl: opts.serverUrl,
    chunksRequested: opts.targetChunks,
    chunksPaid,
    totalTokensReceived,
    cumulativeStroopsSpent: lastSignedCumulative.toString(),
    depositedStroops: initialDeposited.toString(),
    withdrawnStroops: afterState.withdrawn.toString(),
    channelRemainingBalanceStroops: afterState.balance.toString(),
    refundedToVaultStroops: refunded.toString(),
    closeTxHash,
    streamSource,
    stoppedReason,
    elapsedMs: Date.now() - startMs,
  };
}

const isMain =
  import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('agent-client.js');
if (isMain) {
  const channelContract = process.env.CHANNEL_CONTRACT;
  const commitmentSecretHex = process.env.COMMITMENT_SECRET;
  const serverUrl = process.env.SERVER_URL || 'http://127.0.0.1:3402';
  if (!channelContract || !commitmentSecretHex) {
    throw new Error('CHANNEL_CONTRACT and COMMITMENT_SECRET env vars are required');
  }

  const summary = await runAgentInferenceSession({
    serverUrl,
    channelContract,
    commitmentSecretHex,
    targetChunks: Number(process.env.CHUNKS || 5),
    maxBudgetStroops: BigInt(process.env.MAX_BUDGET_STROOPS || '100000'),
    maxLatencyMs: Number(process.env.MAX_LATENCY_MS || 60000),
    rpcUrl: process.env.SOROBAN_RPC_URL || 'https://soroban-testnet.stellar.org',
  });

  if (process.env.OUT_JSON) {
    fs.writeFileSync(process.env.OUT_JSON, JSON.stringify(summary, null, 2));
  }
  console.log('\n[MPP-SUMMARY]');
  console.log(JSON.stringify(summary, null, 2));
}
