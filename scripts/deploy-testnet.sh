#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_DIR="$ROOT_DIR/deployments"
OUT_JSON="$DEPLOY_DIR/testnet.json"
RPC_URL="${SOROBAN_RPC_URL:-https://soroban-testnet.stellar.org}"
USDC_TOKEN_ID="${USDC_TOKEN_ID:-CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA}"
CCTP_MESSENGER_ID="${CCTP_MESSENGER_ID:-CDNG7HXAPBWICI2E3AUBP3YZWZELJLYSB6F5CC7WLDTLTHVM74SLRTHP}"
CCTP_FORWARDER_ID="${CCTP_FORWARDER_ID:-CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ}"
REFLECTOR_ORACLE_ID="${REFLECTOR_ORACLE_ID:-CCYOZJCOPG34LLQQ7N24YXBM7LL62R7ONMZ3G6WZAAYPB5OYKOMJRN63}"
CHAINLINK_ORACLE_ID="${CHAINLINK_ORACLE_ID:-CBUF6IADAWPWIDWRTHJNINKXHG2UTIQ6TU2F2HRAXWAI7OT3KJPKK6O4}"
CHAINLINK_USDC_FEED_ID="01a80ff216000332000000000000000000000000000000000000000000000000"
ONE_WAY_CHANNEL_DIR="${ONE_WAY_CHANNEL_DIR:-/tmp/one-way-channel}"

if grep -qi microsoft /proc/version 2>/dev/null && [[ "$ROOT_DIR" == /mnt/* ]]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/aegispq-target}"
fi

mkdir -p "$DEPLOY_DIR"

echo "=== AegisPQ Protocol 30 Full Testnet Deployment (v2: MPP + CCTP + Oracles) ==="

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: Required tool '$1' not found in PATH." >&2
    exit 1
  fi
}

require_cmd stella
require_cmd cargo
require_cmd node
require_cmd curl
require_cmd git

echo "[1/9] Checking Protocol 30 RPC baseline..."
VER_JSON=$(curl -sS -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getVersionInfo"}')
LEDGER_JSON=$(curl -sS -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"getLatestLedger"}')

PROTO_VER=$(printf '%s' "$VER_JSON" | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8")); console.log(j.result?.protocolVersion ?? 0)')
DEPLOY_LEDGER=$(printf '%s' "$LEDGER_JSON" | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8")); console.log(j.result?.sequence ?? 0)')
if [[ "$PROTO_VER" != "30" ]]; then
  echo "ERROR: Expected Protocol 30 on testnet RPC, got $PROTO_VER" >&2
  exit 1
fi
echo "      Protocol $PROTO_VER confirmed at ledger $DEPLOY_LEDGER"

echo "[2/9] Preparing deployer & recipient testnet accounts..."
stellar keys generate aegis-deployer --network testnet --fund >/dev/null 2>&1 || true
stellar keys generate aegis-recipient --network testnet --fund >/dev/null 2>&1 || true
stellar keys fund aegis-deployer --network testnet >/dev/null 2>&1 || true
stellar keys fund aegis-recipient --network testnet >/dev/null 2>&1 || true

ADMIN_ADDR=$(stellar keys address aegis-deployer)
RECIPIENT_ADDR=$(stellar keys address aegis-recipient)
echo "      Admin:     $ADMIN_ADDR"
echo "      Recipient: $RECIPIENT_ADDR"

echo "[3/9] Building AegisPQ contracts & channel_factory..."
cd "$ROOT_DIR"
stellar contract build >/dev/null
cargo build --bin aegis-cli >/dev/null
AEGIS_CLI="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/debug/aegis-cli"

if [[ ! -d "$ONE_WAY_CHANNEL_DIR/.git" ]]; then
  git clone --depth 1 https://github.com/stellar-experimental/one-way-channel.git "$ONE_WAY_CHANNEL_DIR"
fi
(cd "$ONE_WAY_CHANNEL_DIR" && stellar contract build >/dev/null)

VAULT_WASM="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/wasm32v1-none/release/aegis_vault.wasm"
BEACON_WASM="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/wasm32v1-none/release/fleet_beacon.wasm"
MOCK_ORACLE_WASM="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/wasm32v1-none/release/mock_fault_oracle.wasm"
FACTORY_WASM="$ONE_WAY_CHANNEL_DIR/target/wasm32v1-none/release/channel_factory.wasm"

for wf in "$VAULT_WASM" "$BEACON_WASM" "$MOCK_ORACLE_WASM" "$FACTORY_WASM"; do
  if [[ ! -f "$wf" ]]; then
    echo "ERROR: Missing compiled WASM artifact: $wf" >&2
    exit 1
  fi
done

TX_HASHES=()
extract_tx_hash() {
  local out="$1"
  local h
  h=$(echo "$out" | grep -oE '/tx/[0-9a-f]{64}' | head -n1 | sed 's|/tx/||' || true)
  if [[ -z "$h" ]]; then
    h=$(echo "$out" | grep -iE 'Signing|tx|hash|transaction' | grep -oE '[0-9a-f]{64}' | tail -n1 || true)
  fi
  if [[ -n "$h" ]]; then
    TX_HASHES+=("$h")
    echo "$h"
  fi
}

echo "[4/9] Deploying ChannelFactory, MockFaultOracle, FleetBeacon, Vault #1, Vault #2, SAC..."
CHANNEL_FACTORY_ID=$(stellar contract deploy --wasm "$FACTORY_WASM" --source-account aegis-deployer --network testnet)
MOCK_FAULT_ORACLE_ID=$(stellar contract deploy --wasm "$MOCK_ORACLE_WASM" --source-account aegis-deployer --network testnet)
FLEET_BEACON_ID=$(stellar contract deploy --wasm "$BEACON_WASM" --source-account aegis-deployer --network testnet)
VAULT_1_ID=$(stellar contract deploy --wasm "$VAULT_WASM" --source-account aegis-deployer --network testnet)
VAULT_2_ID=$(stellar contract deploy --wasm "$VAULT_WASM" --source-account aegis-deployer --network testnet)

SAC_OUT=$(stellar contract asset deploy --asset "AEGISUSD:$ADMIN_ADDR" --source-account aegis-deployer --network testnet 2>&1 || true)
TOKEN_ID=$(echo "$SAC_OUT" | grep -oE 'C[A-Z0-9]{55}' | tail -n1)
if [[ -z "$TOKEN_ID" ]]; then
  TOKEN_ID=$(stellar contract id asset --asset "AEGISUSD:$ADMIN_ADDR" --network testnet)
fi

echo "      ChannelFactory:  $CHANNEL_FACTORY_ID"
echo "      MockFaultOracle: $MOCK_FAULT_ORACLE_ID"
echo "      FleetBeacon:     $FLEET_BEACON_ID"
echo "      Vault #1:        $VAULT_1_ID"
echo "      Vault #2:        $VAULT_2_ID"
echo "      SAC Token:       $TOKEN_ID"
echo "      Testnet USDC:    $USDC_TOKEN_ID"

echo "[5/9] Initializing FleetBeacon, MockFaultOracle, and Vaults #1/#2..."
VAULT_WASM_HASH=$(sha256sum "$VAULT_WASM" | awk '{print $1}')
ZERO_HASH="0000000000000000000000000000000000000000000000000000000000000000"
SIG_JSON=$("$AEGIS_CLI" print-testnet-sign-payload --seed 7 --digest-hex "$ZERO_HASH")
ED_PK=$(node -e 'console.log(JSON.parse(process.argv[1]).ed25519_pk)' "$SIG_JSON")
MLDSA_PK=$(node -e 'console.log(JSON.parse(process.argv[1]).mldsa65_pk)' "$SIG_JSON")

SESS77_JSON=$("$AEGIS_CLI" print-testnet-sign-payload --seed 77 --digest-hex "$ZERO_HASH")
SESS77_PK=$(node -e 'console.log(JSON.parse(process.argv[1]).ed25519_pk)' "$SESS77_JSON")

SESS99_JSON=$("$AEGIS_CLI" print-testnet-sign-payload --seed 99 --digest-hex "$ZERO_HASH")
COMMITMENT_PK=$(node -e 'console.log(JSON.parse(process.argv[1]).ed25519_pk)' "$SESS99_JSON")

NOW_TS=$(date +%s)
extract_tx_hash "$(stellar contract invoke --id "$MOCK_FAULT_ORACLE_ID" --source-account aegis-deployer --network testnet --send=yes -- init --admin "$ADMIN_ADDR" --price_e8 91000000 --timestamp "$NOW_TS" 2>&1)" >/dev/null
extract_tx_hash "$(stellar contract invoke --id "$FLEET_BEACON_ID" --source-account aegis-deployer --network testnet --send=yes -- init_beacon --admin "$ADMIN_ADDR" --initial_wasm_hash "$VAULT_WASM_HASH" --min_timelock_ledgers 5 2>&1)" >/dev/null

for vid in "$VAULT_1_ID" "$VAULT_2_ID"; do
  extract_tx_hash "$(stellar contract invoke --id "$vid" --source-account aegis-deployer --network testnet --send=yes -- init_policy --admin "$ADMIN_ADDR" --ed25519_pk "$ED_PK" --mldsa_alg 3 --mldsa_pk "$MLDSA_PK" --fleet_beacon "$FLEET_BEACON_ID" --sunset_ts 1900000000 --timelock_ledgers 20 2>&1)" >/dev/null
  extract_tx_hash "$(stellar contract invoke --id "$FLEET_BEACON_ID" --source-account aegis-deployer --network testnet --send=yes -- register_vault --vault "$vid" 2>&1)" >/dev/null
done

echo "[6/9] Funding Vault #1 with USDC / SAC and configuring Buckets 101/102/103 + Oracles..."
extract_tx_hash "$(stellar contract invoke --id "$TOKEN_ID" --source-account aegis-deployer --network testnet --send=yes -- mint --to "$VAULT_1_ID" --amount 100000000 2>&1)" >/dev/null

USDC_BAL=$(stellar contract invoke --id "$USDC_TOKEN_ID" --source-account aegis-deployer --network testnet --send=no -- balance --id "$ADMIN_ADDR" | tr -d '"\r\n ')
if [[ "${USDC_BAL:-0}" -gt 25000000 ]]; then
  extract_tx_hash "$(stellar contract invoke --id "$USDC_TOKEN_ID" --source-account aegis-deployer --network testnet --send=yes -- transfer --from "$ADMIN_ADDR" --to "$VAULT_1_ID" --amount 25000000 2>&1)" >/dev/null
else
  echo "      [WARN] Deployer Testnet USDC balance ($USDC_BAL) < 25000000; fund aegis-deployer with Circle Testnet USDC faucet before live CCTP/MPP."
fi

extract_tx_hash "$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- configure_bucket --mux_id 101 --max_per_tx 5000000 --epoch_cap 10000000 2>&1)" >/dev/null
extract_tx_hash "$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- configure_bucket --mux_id 102 --max_per_tx 2000000 --epoch_cap 10000000 2>&1)" >/dev/null
extract_tx_hash "$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- configure_bucket --mux_id 103 --max_per_tx 20000000 --epoch_cap 50000000 2>&1)" >/dev/null
extract_tx_hash "$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- configure_channel_policy --token "$USDC_TOKEN_ID" --channel_factory "$CHANNEL_FACTORY_ID" --budget_ceiling 50000000 --refund_waiting_period 12 2>&1)" >/dev/null
extract_tx_hash "$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- enroll_session_key --mux_id 102 --pubkey "$SESS77_PK" --valid_until_ledger $((DEPLOY_LEDGER + 100000)) 2>&1)" >/dev/null

CC_POLICY="{\"allowed_domains\":[0,6],\"allowed_recipients\":[\"0000000000000000000000001111111111111111111111111111111111111111\"],\"cctp_forwarder\":\"$CCTP_FORWARDER_ID\",\"cctp_messenger\":\"$CCTP_MESSENGER_ID\",\"lz_endpoint\":null,\"max_per_tx\":\"2000000\",\"pq_escalation_threshold\":\"500000\",\"rolling_window_cap\":\"5000000\",\"rolling_window_ledgers\":720}"
extract_tx_hash "$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- configure_cross_chain --mux_id 102 --policy "$CC_POLICY" 2>&1)" >/dev/null

ORACLE_LIVE="{\"enabled\":true,\"max_bps_spread\":150,\"max_staleness_secs\":172800,\"primary\":{\"asset_symbol\":\"USDC\",\"contract\":\"$REFLECTOR_ORACLE_ID\",\"decimals\":14,\"feed_id\":\"$ZERO_HASH\",\"kind\":1},\"secondary\":{\"asset_symbol\":\"USDC\",\"contract\":\"$CHAINLINK_ORACLE_ID\",\"decimals\":8,\"feed_id\":\"$CHAINLINK_USDC_FEED_ID\",\"kind\":2}}"
extract_tx_hash "$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- configure_oracle_guard --policy "$ORACLE_LIVE" 2>&1)" >/dev/null

ORACLE_FAULT="{\"enabled\":true,\"max_bps_spread\":150,\"max_staleness_secs\":172800,\"primary\":{\"asset_symbol\":\"USDC\",\"contract\":\"$REFLECTOR_ORACLE_ID\",\"decimals\":14,\"feed_id\":\"$ZERO_HASH\",\"kind\":1},\"secondary\":{\"asset_symbol\":\"USDC\",\"contract\":\"$MOCK_FAULT_ORACLE_ID\",\"decimals\":8,\"feed_id\":\"$ZERO_HASH\",\"kind\":3}}"
extract_tx_hash "$(stellar contract invoke --id "$VAULT_2_ID" --source-account aegis-deployer --network testnet --send=yes -- configure_oracle_guard --policy "$ORACLE_FAULT" 2>&1)" >/dev/null

echo "[7/9] Computing CAP-84 muxed addresses (W101 / W102 / W103)..."
MUXED_OUTPUT=$(node -e '
const sdk = require(process.argv[1]);
function toMuxed(contractId, id) {
  if (typeof sdk.StrKey.encodeMuxedContract === "function") {
    const raw = sdk.StrKey.decodeContract(contractId);
    const idBuf = Buffer.alloc(8);
    idBuf.writeBigUInt64BE(BigInt(id));
    return sdk.StrKey.encodeMuxedContract(Buffer.concat([raw, idBuf]));
  }
  const mux = new sdk.MuxedAccount(new sdk.Account(sdk.StrKey.encodeEd25519PublicKey(sdk.StrKey.decodeContract(contractId)), "0"), String(id));
  return mux.accountId();
}
console.log(JSON.stringify({
  w101: toMuxed(process.argv[2], 101),
  w102: toMuxed(process.argv[2], 102),
  w103: toMuxed(process.argv[2], 103),
  v2_w101: toMuxed(process.argv[3], 101)
}));
' "$ROOT_DIR/apps/mpp-proxy/node_modules/@stellar/stellar-sdk" "$VAULT_1_ID" "$VAULT_2_ID" 2>/dev/null || echo '{"w101":"","w102":"","w103":"","v2_w101":""}')

MUXED_101=$(node -e 'console.log(JSON.parse(process.argv[1]).w101)' "$MUXED_OUTPUT")
MUXED_102=$(node -e 'console.log(JSON.parse(process.argv[1]).w102)' "$MUXED_OUTPUT")
MUXED_103=$(node -e 'console.log(JSON.parse(process.argv[1]).w103)' "$MUXED_OUTPUT")
MUXED_V2_101=$(node -e 'console.log(JSON.parse(process.argv[1]).v2_w101)' "$MUXED_OUTPUT")

echo "[8/9] Executing smoke probes (Dual-Oracle + Fault Circuit-Breaker)..."
extract_tx_hash "$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- probe_oracle_guard 2>&1)" >/dev/null
extract_tx_hash "$(stellar contract invoke --id "$VAULT_2_ID" --source-account aegis-deployer --network testnet --send=yes -- probe_oracle_guard 2>&1)" >/dev/null

echo "[9/9] Writing $OUT_JSON..."
TX_JSON=$(node -e 'console.log(JSON.stringify(process.argv.slice(1)))' "${TX_HASHES[@]}")
cat > "$OUT_JSON" <<EOF
{
  "network": "testnet",
  "rpc_url": "$RPC_URL",
  "deploy_ledger": $DEPLOY_LEDGER,
  "admin_address": "$ADMIN_ADDR",
  "recipient_address": "$RECIPIENT_ADDR",
  "fleet_beacon_id": "$FLEET_BEACON_ID",
  "vault_1_id": "$VAULT_1_ID",
  "vault_2_id": "$VAULT_2_ID",
  "token_id": "$TOKEN_ID",
  "usdc_token_id": "$USDC_TOKEN_ID",
  "channel_factory_id": "$CHANNEL_FACTORY_ID",
  "mpp_channel_id": null,
  "mpp_close_tx_hash": null,
  "cctp_messenger_id": "$CCTP_MESSENGER_ID",
  "cctp_forwarder_id": "$CCTP_FORWARDER_ID",
  "cctp_burn_tx_hash": null,
  "cctp_evm_mint_tx_hash": null,
  "cctp_forward_tx_hash": null,
  "reflector_oracle_id": "$REFLECTOR_ORACLE_ID",
  "chainlink_oracle_id": "$CHAINLINK_ORACLE_ID",
  "mock_fault_oracle_id": "$MOCK_FAULT_ORACLE_ID",
  "lz_endpoint_status": "INTERFACE_STUB_ONLY (ERR_RAIL_STUB_ONLY=22; Stellar Testnet EID 40600 endpoint unverified)",
  "muxed_bucket_101": "$MUXED_101",
  "muxed_bucket_102": "$MUXED_102",
  "muxed_bucket_103": "$MUXED_103",
  "muxed_spend_target_w101": "$MUXED_V2_101",
  "tx_hashes": $TX_JSON
}
EOF

echo "[DONE] Base deployment ready. Next run ./scripts/judge-demo.sh --testnet to execute live MPP + CCTP + Oracle verification."
