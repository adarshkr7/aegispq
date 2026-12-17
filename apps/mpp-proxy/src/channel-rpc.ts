import { Account, Contract, Networks, TransactionBuilder, rpc, scValToNative } from '@stellar/stellar-sdk';

const ZERO_ACCOUNT = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

export interface Protocol30ChannelSummary {
  channel: string;
  balance: bigint;
  deposited: bigint;
  withdrawn: bigint;
  token: string;
  to: string;
  from: string;
  refundWaitingPeriod: number;
  currentLedger: number;
}

async function simViewCall<T>(
  server: rpc.Server,
  channelId: string,
  method: string,
): Promise<T> {
  const contract = new Contract(channelId);
  const acc = new Account(ZERO_ACCOUNT, '0');
  const tx = new TransactionBuilder(acc, {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim) || !sim.result?.retval) {
    throw new Error(`Simulation failed calling ${method} on ${channelId}`);
  }
  return scValToNative(sim.result.retval) as T;
}

/**
 * Queries one-way-channel getters directly via `simulateTransaction` and JSON-RPC `getLatestLedger`
 * sequence without invoking `@stellar/stellar-sdk`'s pre-Protocol-30 `LedgerHeader.fromXDR`.
 */
export async function readChannelSummary(
  rpcUrl: string,
  channelId: string,
): Promise<Protocol30ChannelSummary> {
  const server = new rpc.Server(rpcUrl);
  const [balance, deposited, withdrawn, token, to, from, refundWaitingPeriod, ledgerRes] =
    await Promise.all([
      simViewCall<bigint>(server, channelId, 'balance'),
      simViewCall<bigint>(server, channelId, 'deposited'),
      simViewCall<bigint>(server, channelId, 'withdrawn'),
      simViewCall<string>(server, channelId, 'token'),
      simViewCall<string>(server, channelId, 'to'),
      simViewCall<string>(server, channelId, 'from'),
      simViewCall<number>(server, channelId, 'refund_waiting_period'),
      fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getLatestLedger' }),
      }).then((r) => r.json() as Promise<{ result?: { sequence?: number } }>),
    ]);

  return {
    channel: channelId,
    balance: BigInt(balance),
    deposited: BigInt(deposited),
    withdrawn: BigInt(withdrawn),
    token: String(token),
    to: String(to),
    from: String(from),
    refundWaitingPeriod: Number(refundWaitingPeriod),
    currentLedger: Number(ledgerRes.result?.sequence ?? 0),
  };
}
