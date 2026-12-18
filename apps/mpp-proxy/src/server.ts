import http from 'node:http';
import path from 'node:path';
import { StrKey } from '@stellar/stellar-sdk';
import { stellar, Mppx } from '@stellar/mpp/channel/server';
import { NodeListener } from 'mppx/server';
import { readChannelSummary } from './channel-rpc.js';
import { createFileAtomicStore } from './persistent-store.js';
import { formatSseChunk, generateInferenceChunk } from './token-stream.js';

export interface ProxyServerConfig {
  port: number;
  channelContract: string;
  commitmentPubkey: string;
  mppSecretKey: string;
  stateFilePath: string;
  feePayerSecret?: string;
  recipient?: string;
  currency?: string;
  pricePerChunk: string;
  rpcUrl: string;
  checkOnChainState: boolean;
  verifyChannelRpc?: boolean;
  maxBodyBytes?: number;
}

function validatePositiveInt(val: number, label: string): number {
  if (!Number.isSafeInteger(val) || val <= 0) {
    throw new Error(`${label} must be a finite positive integer`);
  }
  return val;
}

function parsePositiveIntEnv(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined) {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`${name} must be a finite positive integer, got ${JSON.stringify(raw)}`);
  }
  return validatePositiveInt(Number(trimmed), name);
}

class PayloadTooLargeError extends Error {
  constructor(limit: number) {
    super(`Request body exceeds MAX_BODY_BYTES (${limit})`);
    this.name = 'PayloadTooLargeError';
  }
}

async function readBoundedBody(req: http.IncomingMessage, maxBodyBytes: number): Promise<string> {
  validatePositiveInt(maxBodyBytes, 'maxBodyBytes');
  const clHeader = req.headers['content-length'];
  if (typeof clHeader === 'string') {
    const parsedLen = Number(clHeader);
    if (Number.isFinite(parsedLen) && parsedLen > maxBodyBytes) {
      req.pause();
      throw new PayloadTooLargeError(maxBodyBytes);
    }
  }

  const chunks: Buffer[] = [];
  let total = 0;
  for await (const c of req) {
    const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
    total += buf.length;
    if (total > maxBodyBytes) {
      req.pause();
      throw new PayloadTooLargeError(maxBodyBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function normalizeCommitmentPubkeyG(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('G') && StrKey.isValidEd25519PublicKey(trimmed)) {
    return trimmed;
  }
  const cleanHex = trimmed.replace(/^0x/, '');
  const buf = Buffer.from(cleanHex, 'hex');
  if (buf.length !== 32) {
    throw new Error(`Invalid commitment pubkey length: expected 32 bytes hex or G... strkey, got ${buf.length}`);
  }
  return StrKey.encodeEd25519PublicKey(buf);
}

export function parseProxyConfig(env = process.env): ProxyServerConfig {
  const channelContract = env.CHANNEL_CONTRACT;
  const commitmentPubkey = env.COMMITMENT_PUBKEY;
  const mppSecretKey = env.MPP_SECRET_KEY;
  if (!channelContract || !commitmentPubkey) {
    throw new Error('CHANNEL_CONTRACT and COMMITMENT_PUBKEY env vars are required');
  }
  if (!mppSecretKey || mppSecretKey.trim().length < 32) {
    throw new Error(
      'MPP_SECRET_KEY env var (min 32 chars) is required for restart-safe challenge HMACs; refusing ephemeral random secret',
    );
  }
  const stateFilePath =
    env.MPP_STATE_FILE || path.resolve(process.cwd(), `.mpp-state-${channelContract.slice(0, 8)}.json`);

  return {
    port: Number(env.PORT || 3402),
    channelContract,
    commitmentPubkey: normalizeCommitmentPubkeyG(commitmentPubkey),
    mppSecretKey: mppSecretKey.trim(),
    stateFilePath,
    feePayerSecret: env.FEE_PAYER_SECRET || env.CHANNEL_ENVELOPE_SIGNER_SECRET,
    recipient: env.RECIPIENT_ADDR,
    currency: env.USDC_SAC || 'CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA',
    pricePerChunk: env.PRICE_PER_CHUNK || '0.0001',
    rpcUrl: env.SOROBAN_RPC_URL || 'https://soroban-testnet.stellar.org',
    // Default false on Protocol 30 ("Bell") when @stellar/stellar-sdk@15.1.0 getChannelState()
    // hits pre-CAP-88 headers; set VERIFY_CHANNEL_RPC=true for Protocol 30 simulateTransaction checks.
    checkOnChainState: env.CHECK_ONCHAIN_STATE === 'true',
    verifyChannelRpc: env.VERIFY_CHANNEL_RPC === 'true',
    maxBodyBytes: parsePositiveIntEnv(env.MAX_BODY_BYTES, 65_536, 'MAX_BODY_BYTES'),
  };
}

export function startMppProxyServer(cfg: ProxyServerConfig): {
  server: http.Server;
  urlPromise: Promise<string>;
} {
  if (!cfg.mppSecretKey || cfg.mppSecretKey.trim().length < 32) {
    throw new Error('ProxyServerConfig.mppSecretKey (min 32 chars) is required');
  }
  if (!cfg.stateFilePath) {
    throw new Error('ProxyServerConfig.stateFilePath is required for persistent voucher state');
  }
  const maxBodyBytes = validatePositiveInt(
    cfg.maxBodyBytes ?? 65_536,
    'ProxyServerConfig.maxBodyBytes',
  );

  const store = createFileAtomicStore(cfg.stateFilePath);
  const chunkSeqKey = `aegispq:chunk_seq:${cfg.channelContract}`;
  const cumulativeKey = `stellar:channel:cumulative:${cfg.channelContract}`;
  const closedKey = `stellar:channel:closed:${cfg.channelContract}`;

  const mppx = Mppx.create({
    secretKey: cfg.mppSecretKey,
    methods: [
      stellar.channel({
        channel: cfg.channelContract,
        commitmentKey: cfg.commitmentPubkey,
        store,
        network: 'stellar:testnet',
        rpcUrl: cfg.rpcUrl,
        checkOnChainState: cfg.checkOnChainState,
        ...(cfg.recipient ? { recipient: cfg.recipient } : {}),
        ...(cfg.currency ? { currency: cfg.currency } : {}),
        ...(cfg.feePayerSecret ? { feePayer: { envelopeSigner: cfg.feePayerSecret } } : {}),
      }),
    ],
  });

  const server = http.createServer(async (req, res) => {
    try {
      const host = req.headers.host || `127.0.0.1:${cfg.port}`;
      const reqUrl = new URL(req.url || '/', `http://${host}`);

      if (reqUrl.pathname === '/health') {
        const storedSeq = (await store.get(chunkSeqKey)) as { seq?: number } | null;
        const storedCum = (await store.get(cumulativeKey)) as { amount?: string } | null;
        const closed = Boolean(await store.get(closedKey));
        const body = JSON.stringify({
          ok: true,
          mode:
            process.env.LLM_API_KEY || process.env.OPENAI_API_KEY
              ? 'llm'
              : 'deterministic-local-fallback',
          channel: cfg.channelContract,
          pricePerChunk: cfg.pricePerChunk,
          chunksServed: Number(storedSeq?.seq ?? 0),
          serverCumulativeStroops: String(storedCum?.amount ?? '0'),
          channelClosed: closed,
          persistentStore: cfg.stateFilePath,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(body);
        return;
      }

      if (reqUrl.pathname === '/v1/state') {
        const st = await readChannelSummary(cfg.rpcUrl, cfg.channelContract);
        const storedCum = (await store.get(cumulativeKey)) as { amount?: string } | null;
        const closed = Boolean(await store.get(closedKey));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            channel: cfg.channelContract,
            balance: st.balance.toString(),
            deposited: st.deposited.toString(),
            withdrawn: st.withdrawn.toString(),
            remainingExposureStroops: st.balance.toString(),
            serverCumulativeStroops: String(storedCum?.amount ?? '0'),
            channelClosedOnServer: closed,
            token: st.token,
            from: st.from,
            to: st.to,
            refundWaitingPeriod: st.refundWaitingPeriod,
            currentLedger: st.currentLedger,
            pqBoundary: 'ML-DSA gates vault open/top-up; one-way-channel vouchers use Ed25519 commitments',
            pauseNote: 'Vault/FleetBeacon pause stops new opens/top-ups; funded balance remains spendable until close/reclaim',
          }),
        );
        return;
      }

      if (cfg.verifyChannelRpc) {
        const st = await readChannelSummary(cfg.rpcUrl, cfg.channelContract);
        if (cfg.recipient && st.to !== cfg.recipient) {
          res.writeHead(403, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'Channel recipient mismatch' }));
          return;
        }
        if (cfg.currency && st.token !== cfg.currency) {
          res.writeHead(403, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'Channel token mismatch' }));
          return;
        }
        if (st.balance <= 0n) {
          res.writeHead(402, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'Channel has zero remaining spendable balance' }));
          return;
        }
      }

      const rawBody = await readBoundedBody(req, maxBodyBytes);

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(', '));
      }

      const webReq = new Request(reqUrl.toString(), {
        method: req.method || 'POST',
        headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : rawBody || '{}',
      });

      const result = await mppx.channel({
        amount: cfg.pricePerChunk,
        description: `10-token metered AI inference chunk (${cfg.pricePerChunk} USDC)`,
      })(webReq);

      if (result.status === 402) {
        await NodeListener.sendResponse(res, result.challenge);
        return;
      }

      let prompt = 'Summarize AegisPQ security guarantees';
      try {
        const parsed = JSON.parse(rawBody || '{}') as { prompt?: string };
        if (parsed.prompt) prompt = parsed.prompt;
      } catch {
        // non-JSON request body is valid
      }

      const nextSeq = await store.update(chunkSeqKey, (cur: unknown) => {
        const prev = cur && typeof cur === 'object' && 'seq' in cur ? Number((cur as { seq: number }).seq) : 0;
        const seq = prev + 1;
        return { op: 'set' as const, value: { seq }, result: seq };
      });
      const chunk = await generateInferenceChunk(prompt, nextSeq);
      const costStroops = String(Math.round(Number(cfg.pricePerChunk) * 1e7));
      const wantsSse = (req.headers.accept || '').includes('text/event-stream');

      const payloadResponse = wantsSse
        ? new Response(formatSseChunk(chunk, costStroops), {
            headers: {
              'content-type': 'text/event-stream',
              'cache-control': 'no-cache',
            },
          })
        : Response.json({
            ...chunk,
            costStroops,
            channel: cfg.channelContract,
          });

      await NodeListener.sendResponse(res, result.withReceipt(payloadResponse));
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        if (!res.headersSent) {
          res.writeHead(413, { 'content-type': 'application/json', connection: 'close' });
          res.end(JSON.stringify({ error: err.message }), () => {
            req.destroy();
          });
        }
        return;
      }
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  const urlPromise = new Promise<string>((resolve) => {
    server.listen(cfg.port, '127.0.0.1', () => {
      const addr = server.address();
      const boundPort = typeof addr === 'object' && addr ? addr.port : cfg.port;
      resolve(`http://127.0.0.1:${boundPort}`);
    });
  });

  return { server, urlPromise };
}

const isMain = import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('server.js');
if (isMain) {
  const cfg = parseProxyConfig();
  const { urlPromise } = startMppProxyServer(cfg);
  const url = await urlPromise;
  console.log(
    `[MPP-PROXY] Listening at ${url} | channel=${cfg.channelContract} | pricePerChunk=${cfg.pricePerChunk} | state=${cfg.stateFilePath}`,
  );
}
