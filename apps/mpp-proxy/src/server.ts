import http from 'node:http';
import crypto from 'node:crypto';
import { StrKey } from '@stellar/stellar-sdk';
import { stellar, Mppx, Store } from '@stellar/mpp/channel/server';
import { NodeListener } from 'mppx/server';
import { readChannelSummary } from './channel-rpc.js';
import { formatSseChunk, generateInferenceChunk } from './token-stream.js';

export interface ProxyServerConfig {
  port: number;
  channelContract: string;
  commitmentPubkey: string;
  feePayerSecret?: string;
  recipient?: string;
  currency?: string;
  pricePerChunk: string;
  rpcUrl: string;
  checkOnChainState: boolean;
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
  if (!channelContract || !commitmentPubkey) {
    throw new Error('CHANNEL_CONTRACT and COMMITMENT_PUBKEY env vars are required');
  }
  return {
    port: Number(env.PORT || 3402),
    channelContract,
    commitmentPubkey: normalizeCommitmentPubkeyG(commitmentPubkey),
    feePayerSecret: env.FEE_PAYER_SECRET || env.CHANNEL_ENVELOPE_SIGNER_SECRET,
    recipient: env.RECIPIENT_ADDR,
    currency: env.USDC_SAC || 'CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA',
    pricePerChunk: env.PRICE_PER_CHUNK || '0.0001',
    rpcUrl: env.SOROBAN_RPC_URL || 'https://soroban-testnet.stellar.org',
    // Default false on Protocol 30 ("Bell") because @stellar/stellar-sdk@15.1.0 getChannelState()
    // calls parseRawLatestLedger() which rejects CAP-88 StellarValueType=3; server verifies channel directly via simulateTransaction.
    checkOnChainState: env.CHECK_ONCHAIN_STATE === 'true',
  };
}

export function startMppProxyServer(cfg: ProxyServerConfig): {
  server: http.Server;
  urlPromise: Promise<string>;
} {
  const store = Store.memory();
  const secretKey = process.env.MPP_SECRET_KEY || crypto.randomBytes(32).toString('hex');

  const mppx = Mppx.create({
    secretKey,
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

  let chunkSeq = 0;

  const server = http.createServer(async (req, res) => {
    try {
      const host = req.headers.host || `127.0.0.1:${cfg.port}`;
      const reqUrl = new URL(req.url || '/', `http://${host}`);

      if (reqUrl.pathname === '/health') {
        const body = JSON.stringify({
          ok: true,
          mode:
            process.env.LLM_API_KEY || process.env.OPENAI_API_KEY
              ? 'llm'
              : 'deterministic-local-fallback',
          channel: cfg.channelContract,
          pricePerChunk: cfg.pricePerChunk,
          chunksServed: chunkSeq,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(body);
        return;
      }

      if (reqUrl.pathname === '/v1/state') {
        const st = await readChannelSummary(cfg.rpcUrl, cfg.channelContract);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            channel: cfg.channelContract,
            balance: st.balance.toString(),
            deposited: st.deposited.toString(),
            withdrawn: st.withdrawn.toString(),
            token: st.token,
            from: st.from,
            to: st.to,
            refundWaitingPeriod: st.refundWaitingPeriod,
            currentLedger: st.currentLedger,
          }),
        );
        return;
      }

      const chunks: Buffer[] = [];
      for await (const c of req) {
        chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      }
      const rawBody = Buffer.concat(chunks).toString('utf8');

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

      chunkSeq += 1;
      const chunk = await generateInferenceChunk(prompt, chunkSeq);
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
  console.log(`[MPP-PROXY] Listening at ${url} | channel=${cfg.channelContract} | pricePerChunk=${cfg.pricePerChunk}`);
}
