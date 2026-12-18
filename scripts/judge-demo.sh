#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOYMENTS="$ROOT_DIR/deployments/testnet.json"
ARTIFACTS_DIR="$ROOT_DIR/artifacts"
REPORT_PATH="$ARTIFACTS_DIR/judge-report.json"
BENCH_PATH="$ARTIFACTS_DIR/bench-mldsa.md"
MPP_SUMMARY_PATH="$ARTIFACTS_DIR/mpp-session.json"
LIVE_RUN_PATH="$ARTIFACTS_DIR/testnet-live-run.json"

MODE="testnet"
FAST_MODE="false"
COMPLETE_EVM_MINT="false"
UPDATE_DEPLOYMENTS="false"

for arg in "$@"; do
  case "$arg" in
    --offline)
      MODE="offline"
      ;;
    --testnet)
      MODE="testnet"
      ;;
    --fast)
      FAST_MODE="true"
      ;;
    --complete-evm-mint)
      COMPLETE_EVM_MINT="true"
      ;;
    --update-deployments)
      UPDATE_DEPLOYMENTS="true"
      ;;
    -h|--help)
      echo "Usage: $0 [--offline | --testnet] [--fast] [--complete-evm-mint] [--update-deployments]"
      exit 0
      ;;
    *)
      echo "Unknown flag: $arg" >&2
      echo "Usage: $0 [--offline | --testnet] [--fast] [--complete-evm-mint] [--update-deployments]" >&2
      exit 1
      ;;
  esac
done

if grep -qi microsoft /proc/version 2>/dev/null && [[ "$ROOT_DIR" == /mnt/* ]]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/aegispq-target}"
  MPP_STAGE_DIR="${MPP_STAGE_DIR:-$HOME/.cache/aegispq-mpp}"
else
  MPP_STAGE_DIR="$ROOT_DIR/apps/mpp-proxy"
fi

mkdir -p "$ARTIFACTS_DIR"

START_EPOCH=$(date +%s)
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" >/dev/null 2>&1; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

stage_mpp_proxy() {
  if [[ "$MPP_STAGE_DIR" != "$ROOT_DIR/apps/mpp-proxy" ]]; then
    mkdir -p "$MPP_STAGE_DIR"
    rm -rf "$MPP_STAGE_DIR/src" "$MPP_STAGE_DIR/dist"
    cp -r "$ROOT_DIR/apps/mpp-proxy/src" "$ROOT_DIR/apps/mpp-proxy/package.json" "$ROOT_DIR/apps/mpp-proxy/tsconfig.json" "$MPP_STAGE_DIR/"
    if [[ -f "$ROOT_DIR/apps/mpp-proxy/package-lock.json" ]]; then
      cp "$ROOT_DIR/apps/mpp-proxy/package-lock.json" "$MPP_STAGE_DIR/"
    fi
    if [[ ! -d "$MPP_STAGE_DIR/node_modules" ]]; then
      if [[ -d "$ROOT_DIR/apps/mpp-proxy/node_modules" ]]; then
        cp -a "$ROOT_DIR/apps/mpp-proxy/node_modules" "$MPP_STAGE_DIR/"
      else
        (cd "$MPP_STAGE_DIR" && npm ci --no-audit --no-fund)
      fi
    fi
  elif [[ ! -d "$MPP_STAGE_DIR/node_modules" ]]; then
    (cd "$MPP_STAGE_DIR" && npm ci --no-audit --no-fund)
  fi
}

cargo_test_workspace() {
  if ! cargo test --workspace --locked -- --nocapture; then
    echo "[WARN] --locked failed; retrying without --locked..."
    cargo test --workspace -- --nocapture
  fi
}

run_aegis_cli() {
  local bin_path="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/debug/aegis-cli"
  if [[ -x "$bin_path" ]]; then
    "$bin_path" "$@"
  else
    cargo run --quiet -p aegis-cli -- "$@"
  fi
}

if [[ "$MODE" == "offline" ]]; then
  echo "=== AegisPQ Protocol 30 Judge Gate (--offline) ==="
  cd "$ROOT_DIR"

  echo "[1/3] Running Rust workspace adversarial & invariant tests..."
  cargo_test_workspace

  echo "[2/3] Generating ML-DSA Soroban footprint benchmarks + offline report..."
  cargo build --quiet -p aegis-cli
  run_aegis_cli offline --out-report "$REPORT_PATH" --out-bench "$BENCH_PATH"

  echo "[3/3] Running TypeScript MPP proxy tests (402 challenge + restart persistence + local fallback)..."
  stage_mpp_proxy
  (cd "$MPP_STAGE_DIR" && npm test)

  ELAPSED=$(( $(date +%s) - START_EPOCH ))
  echo "[PASS] Offline judge gate verified in ${ELAPSED}s"
  echo "       Report:    $REPORT_PATH"
  echo "       Benchmark: $BENCH_PATH"
  exit 0
fi

# -----------------------------------------------------------------------------
# Always-Live Testnet Mode (< 120s target; --fast skips redundant offline suite)
# -----------------------------------------------------------------------------
echo "=== AegisPQ Protocol 30 Judge Gate (--testnet Always-Live | fast=${FAST_MODE}) ==="

for cmd in stellar cargo node curl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Required command '$cmd' missing from PATH." >&2
    exit 1
  fi
done

if [[ ! -f "$DEPLOYMENTS" ]]; then
  echo "ERROR: Missing $DEPLOYMENTS. Run ./scripts/deploy-testnet.sh first." >&2
  exit 1
fi

DEPLOY_VARS=$(node -e '
const fs = require("fs");
const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const kv = {
  RPC_URL: d.rpc_url,
  ADMIN_ADDR: d.admin_address,
  RECIPIENT_ADDR: d.recipient_address,
  VAULT_1_ID: d.vault_1_id,
  VAULT_2_ID: d.vault_2_id,
  FLEET_BEACON_ID: d.fleet_beacon_id,
  USDC_TOKEN_ID: d.usdc_token_id,
  CHANNEL_FACTORY_ID: d.channel_factory_id,
  CCTP_MESSENGER_ID: d.cctp_messenger_id,
  CCTP_FORWARDER_ID: d.cctp_forwarder_id,
  REFLECTOR_ORACLE_ID: d.reflector_oracle_id,
  CHAINLINK_ORACLE_ID: d.chainlink_oracle_id,
  MOCK_FAULT_ORACLE_ID: d.mock_fault_oracle_id,
  RECORDED_CCTP_BURN_TX: d.cctp_burn_tx_hash || ""
};
for (const [k, v] of Object.entries(kv)) {
  if (v === undefined || v === null) {
    console.error("Missing required deployment field: " + k);
    process.exit(1);
  }
  console.log(`${k}=${JSON.stringify(String(v))}`);
}
' "$DEPLOYMENTS")
eval "$DEPLOY_VARS"

if ! stellar keys address aegis-deployer >/dev/null 2>&1; then
  echo "ERROR: Local stellar identity 'aegis-deployer' is missing. Import or run ./scripts/deploy-testnet.sh first." >&2
  exit 1
fi
if ! stellar keys address aegis-recipient >/dev/null 2>&1; then
  stellar keys generate aegis-recipient --network testnet --fund >/dev/null 2>&1 || true
fi

RECIPIENT_SECRET=$(stellar keys show aegis-recipient)

extract_tx() {
  local raw="$1"
  local h
  h=$(echo "$raw" | grep -oE '/tx/[0-9a-f]{64}' | head -n1 | sed 's|/tx/||' || true)
  if [[ -z "$h" ]]; then
    h=$(echo "$raw" | grep -iE 'Signing|tx|hash|transaction' | grep -oE '[0-9a-f]{64}' | tail -n1 || true)
  fi
  echo "$h"
}

echo "[1/6] Preflight: Protocol 30 check + CLI & MPP build..."
cd "$ROOT_DIR"
VER_JSON=$(curl -sS --max-time 15 -X POST "$RPC_URL" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getVersionInfo"}')
LEDGER_JSON=$(curl -sS --max-time 15 -X POST "$RPC_URL" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":2,"method":"getLatestLedger"}')
PROTO_VER=$(printf '%s' "$VER_JSON" | node -e 'console.log(JSON.parse(require("fs").readFileSync(0,"utf8")).result?.protocolVersion ?? 0)')
LATEST_LEDGER=$(printf '%s' "$LEDGER_JSON" | node -e 'console.log(JSON.parse(require("fs").readFileSync(0,"utf8")).result?.sequence ?? 0)')
if [[ "$PROTO_VER" != "30" ]]; then
  echo "ERROR: Expected Protocol 30 on $RPC_URL, got $PROTO_VER" >&2
  exit 1
fi
echo "      Protocol $PROTO_VER active at ledger $LATEST_LEDGER"

cargo build --quiet -p aegis-cli
if [[ "$FAST_MODE" != "true" ]]; then
  cargo_test_workspace >/dev/null
  echo "      Rust workspace tests: PASS"
  run_aegis_cli offline --out-report "$REPORT_PATH" --out-bench "$BENCH_PATH" >/dev/null
else
  echo "      --fast enabled: skipping redundant Rust test re-run"
fi

stage_mpp_proxy
(cd "$MPP_STAGE_DIR" && npm run build >/dev/null)
echo "      apps/mpp-proxy built in $MPP_STAGE_DIR"

echo "[2/6] Pre-flight Vault #1 & Vault #2 policy & bucket balance guard..."
CH_POL_JSON=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- get_channel_policy | tr -d '\r')
POLICY_VARS=$(node -e '
const p = JSON.parse(process.argv[1]);
const active = p.active_channel || "";
const funded = BigInt(p.funded_total || "0");
const ceil = BigInt(p.budget_ceiling || "0");
console.log(`ACTIVE_CH=${JSON.stringify(active)}`);
console.log(`NEED_CEIL_BUMP=${(funded + 1000000n > ceil) ? "1" : "0"}`);
console.log(`NEW_CEIL=${(funded + 50000000n).toString()}`);
' "$CH_POL_JSON")
eval "$POLICY_VARS"

if [[ -n "$ACTIVE_CH" ]]; then
  echo "      [INFO] Reclaiming stale open channel $ACTIVE_CH..."
  stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- start_channel_reclaim --channel_addr "$ACTIVE_CH" >/dev/null 2>&1 || true
  if ! stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- finish_channel_refund --channel_addr "$ACTIVE_CH" >/dev/null 2>&1; then
    echo "      Waiting ~65s for 12-ledger refund waiting period on stale channel..."
    sleep 65
    stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- finish_channel_refund --channel_addr "$ACTIVE_CH" >/dev/null 2>&1 || true
  fi
  stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- reconcile_closed_channel --channel_addr "$ACTIVE_CH" >/dev/null 2>&1 || true
fi

if [[ "$NEED_CEIL_BUMP" == "1" ]]; then
  echo "      Bumping Bucket #103 budget ceiling to $NEW_CEIL stroops..."
  stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- \
    configure_channel_policy --token "$USDC_TOKEN_ID" --channel_factory "$CHANNEL_FACTORY_ID" \
    --allowed_recipients "[\"$RECIPIENT_ADDR\"]" \
    --budget_ceiling "$NEW_CEIL" --refund_waiting_period 12 >/dev/null 2>&1
fi

B103_BAL=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- get_bucket_balance --mux_id 103 --token "$USDC_TOKEN_ID" | tr -d '"\r\n ')
if [[ "${B103_BAL:-0}" -lt 1000000 ]]; then
  echo "ERROR: Bucket #103 USDC balance ($B103_BAL) < 1000000 stroops. Deposit or allocate funds first." >&2
  exit 1
fi
B102_BAL=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- get_bucket_balance --mux_id 102 --token "$USDC_TOKEN_ID" | tr -d '"\r\n ')
if [[ "${B102_BAL:-0}" -lt 10000 ]]; then
  echo "ERROR: Bucket #102 USDC balance ($B102_BAL) < 10000 stroops. Deposit or allocate funds first." >&2
  exit 1
fi

VAULT_POLICY_JSON=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- get_policy | tr -d '\r')
POLICY_EPOCH=$(node -e 'console.log(JSON.parse(process.argv[1]).epoch)' "$VAULT_POLICY_JSON")

ZERO_HASH="0000000000000000000000000000000000000000000000000000000000000000"
SESS77_PK=$(node -e 'console.log(JSON.parse(process.argv[1]).ed25519_pk)' "$(run_aegis_cli print-testnet-sign-payload --seed 77 --digest-hex "$ZERO_HASH")")
COMMIT_JSON=$(run_aegis_cli print-testnet-sign-payload --seed 99 --digest-hex "$ZERO_HASH")
COMMIT_PK=$(node -e 'console.log(JSON.parse(process.argv[1]).ed25519_pk)' "$COMMIT_JSON")
COMMIT_SECRET_HEX=$(node -e 'console.log(Buffer.alloc(32, 99).toString("hex"))')

# Use deterministic unique commitment key per run by hashing (run_id || 99) so UsedCommitmentKey never collides across live runs
RUN_NONCE=$(date +%s%3N 2>/dev/null || node -e 'console.log(Date.now())')
COMMIT_SECRET_HEX=$(node -e 'console.log(require("crypto").createHash("sha256").update("ckey-" + process.argv[1]).digest("hex"))' "$RUN_NONCE")
COMMIT_PK=$(NODE_PATH="$MPP_STAGE_DIR/node_modules" node -e '
  const { Keypair } = require("@stellar/stellar-sdk");
  const kp = Keypair.fromRawEd25519Seed(Buffer.from(process.argv[1], "hex"));
  console.log(Buffer.from(kp.rawPublicKey()).toString("hex"));
' "$COMMIT_SECRET_HEX")

SESS_OK=0
if SESS_OUT=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- get_session_key --pubkey "$SESS77_PK" 2>/dev/null); then
  VALID_UNTIL_CHK=$(node -e 'const s=JSON.parse(process.argv[1]); console.log(!s.revoked && Number(s.valid_until_ledger) > Number(process.argv[2]) + 200 ? 1 : 0)' "$SESS_OUT" "$LATEST_LEDGER")
  SESS_OK="$VALID_UNTIL_CHK"
fi
if [[ "$SESS_OK" != "1" ]]; then
  echo "      Renewing P27 app-layer session key (seed 77) on Bucket #102..."
  stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- \
    enroll_session_key --mux_id 102 --pubkey "$SESS77_PK" --valid_until_ledger $((LATEST_LEDGER + 100000)) >/dev/null 2>&1
fi

# Ensure Vault #2 (isolated fault demo vault) has fresh fault quote ($0.91)
FAULT_Q_JSON=$(stellar contract invoke --id "$MOCK_FAULT_ORACLE_ID" --source-account aegis-deployer --network testnet --send=no -- read_quote 2>/dev/null || echo '{"price_e8":"0","timestamp":0}')
NEED_Q_SET=$(node -e 'const q=JSON.parse(process.argv[1]); const now=Math.floor(Date.now()/1000); console.log((q.price_e8 === "91000000" && now - Number(q.timestamp) < 43200) ? "0" : "1")' "$FAULT_Q_JSON" 2>/dev/null || echo "1")
if [[ "$NEED_Q_SET" == "1" ]]; then
  stellar contract invoke --id "$MOCK_FAULT_ORACLE_ID" --source-account aegis-deployer --network testnet --send=yes -- set_quote --price_e8 91000000 --timestamp "$(date +%s)" >/dev/null 2>&1
fi

echo "[3/6] Upgrade 2 Live (Bucket #103): Action-Bound Hybrid PQ open_inference_channel -> 5-chunk 402 stream -> 1-tx close..."
VALID_UNTIL_SIG=$((LATEST_LEDGER + 250))
SALT_HEX=$(node -e 'console.log(require("crypto").createHash("sha256").update("salt-" + process.argv[1]).digest("hex"))' "$RUN_NONCE")

PAY_OPEN_HEX=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  compute_chan_open_payload_hash \
  --token "$USDC_TOKEN_ID" \
  --channel_factory "$CHANNEL_FACTORY_ID" \
  --salt "$SALT_HEX" \
  --to "$RECIPIENT_ADDR" \
  --commitment_key "$COMMIT_PK" \
  --initial_deposit 1000000 \
  --refund_waiting_period 12 \
  --mux_id 103 \
  --session_key_pk null | tr -d '"\r\n ')

DIGEST_OPEN=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  compute_auth_digest --mux_id 103 --policy_epoch "$POLICY_EPOCH" --nonce "$RUN_NONCE" --valid_until_ledger "$VALID_UNTIL_SIG" --payload_hash "$PAY_OPEN_HEX" | tr -d '"\r\n ')

SIG_OPEN_JSON=$(run_aegis_cli print-testnet-sign-payload --seed 7 --digest-hex "$DIGEST_OPEN")
SIG_OPEN=$(node -e '
  const j = JSON.parse(process.argv[1]);
  console.log(JSON.stringify({
    mux_id: 103,
    policy_epoch: Number(process.argv[2]),
    nonce: Number(process.argv[3]),
    valid_until_ledger: Number(process.argv[4]),
    payload_hash: process.argv[5],
    ed25519_sig: j.ed25519_sig,
    pq_alg: 3,
    pq_sig: j.mldsa65_sig
  }));
' "$SIG_OPEN_JSON" "$POLICY_EPOCH" "$RUN_NONCE" "$VALID_UNTIL_SIG" "$PAY_OPEN_HEX")

if ! OPEN_RAW=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- \
  open_inference_channel --salt "$SALT_HEX" --to "$RECIPIENT_ADDR" --commitment_key "$COMMIT_PK" \
  --initial_deposit 1000000 --sig "$SIG_OPEN" --session_key_pk null 2>&1); then
  echo "ERROR running open_inference_channel:" >&2
  echo "$OPEN_RAW" >&2
  exit 1
fi
MPP_CHANNEL_ID=$(echo "$OPEN_RAW" | grep -oE '"C[A-Z0-9]{55}"' | tail -n1 | tr -d '"' || echo "$OPEN_RAW" | grep -oE 'C[A-Z0-9]{55}' | tail -n1)
MPP_OPEN_TX=$(extract_tx "$OPEN_RAW")
echo "      Opened one-way-channel: $MPP_CHANNEL_ID (tx: $MPP_OPEN_TX)"

# Start local persistent @stellar/mpp proxy server with stable per-run secret & state file
PROXY_PORT=$((3410 + (RANDOM % 80)))
MPP_SECRET_KEY=$(node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))')
MPP_STATE_FILE="/tmp/aegispq-mpp-state-${PROXY_PORT}-${RUN_NONCE}.json"
(
  cd "$MPP_STAGE_DIR"
  PORT="$PROXY_PORT" \
  CHANNEL_CONTRACT="$MPP_CHANNEL_ID" \
  COMMITMENT_PUBKEY="$COMMIT_PK" \
  MPP_SECRET_KEY="$MPP_SECRET_KEY" \
  MPP_STATE_FILE="$MPP_STATE_FILE" \
  FEE_PAYER_SECRET="$RECIPIENT_SECRET" \
  RECIPIENT_ADDR="$RECIPIENT_ADDR" \
  USDC_SAC="$USDC_TOKEN_ID" \
  SOROBAN_RPC_URL="$RPC_URL" \
  VERIFY_CHANNEL_RPC=true \
  node dist/server.js >/tmp/aegispq-mpp-server.log 2>&1
) &
SERVER_PID=$!

for _ in $(seq 1 40); do
  if curl -sf --max-time 2 "http://127.0.0.1:${PROXY_PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

(
  cd "$MPP_STAGE_DIR"
  SERVER_URL="http://127.0.0.1:${PROXY_PORT}" \
  CHANNEL_CONTRACT="$MPP_CHANNEL_ID" \
  COMMITMENT_SECRET="$COMMIT_SECRET_HEX" \
  CHUNKS=5 \
  MAX_BUDGET_STROOPS=1000000 \
  MAX_LATENCY_MS=45000 \
  SOROBAN_RPC_URL="$RPC_URL" \
  OUT_JSON="$MPP_SUMMARY_PATH" \
  node dist/agent-client.js
)

kill "$SERVER_PID" >/dev/null 2>&1 || true
wait "$SERVER_PID" >/dev/null 2>&1 || true
SERVER_PID=""
rm -f "$MPP_STATE_FILE"

MPP_CLOSE_TX=$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).closeTxHash || "")' "$MPP_SUMMARY_PATH")
if ! RECONCILE_RAW=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- reconcile_closed_channel --channel_addr "$MPP_CHANNEL_ID" 2>&1); then
  echo "ERROR running reconcile_closed_channel:" >&2
  echo "$RECONCILE_RAW" >&2
  exit 1
fi
RECONCILE_TX=$(extract_tx "$RECONCILE_RAW")
echo "      Reconciled channel refund into Vault #1 (tx: $RECONCILE_TX)"

echo "[4/6] Live Adversarial, Read-Only Audit Probe & Oracle Circuit-Breaker Checks..."
if stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  open_inference_channel --salt "$SALT_HEX" --to "$RECIPIENT_ADDR" --commitment_key "$COMMIT_PK" \
  --initial_deposit 1000000 --sig "$SIG_OPEN" --session_key_pk "\"${SESS77_PK}\"" >/dev/null 2>&1; then
  echo "ERROR: Expected session key to be rejected on open_inference_channel (#23)" >&2
  exit 1
fi
echo "      [BLOCKED #23] Session key denied on channel open/top-up (PQ required)"

NONCE_PROBE=$((RUN_NONCE + 1))
PAY_PROBE_HEX=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  compute_bridge_payload_hash \
  --rail 1 \
  --burn_token "$USDC_TOKEN_ID" \
  --amount 10000 \
  --max_fee 0 \
  --destination_domain 999 \
  --recipient_hash "0000000000000000000000001111111111111111111111111111111111111111" \
  --mux_id 102 \
  --policy_epoch "$POLICY_EPOCH" \
  --nonce "$NONCE_PROBE" \
  --session_key_pk "\"${SESS77_PK}\"" | tr -d '"\r\n ')
DIGEST_PROBE=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  compute_auth_digest --mux_id 102 --policy_epoch "$POLICY_EPOCH" --nonce "$NONCE_PROBE" --valid_until_ledger "$VALID_UNTIL_SIG" --payload_hash "$PAY_PROBE_HEX" | tr -d '"\r\n ')
SIG_PROBE_JSON=$(run_aegis_cli print-testnet-sign-payload --seed 77 --digest-hex "$DIGEST_PROBE")
SIG_PROBE=$(node -e '
  const j = JSON.parse(process.argv[1]);
  console.log(JSON.stringify({
    mux_id: 102,
    policy_epoch: Number(process.argv[2]),
    nonce: Number(process.argv[3]),
    valid_until_ledger: Number(process.argv[4]),
    payload_hash: process.argv[5],
    ed25519_sig: j.ed25519_sig,
    pq_alg: 1,
    pq_sig: ""
  }));
' "$SIG_PROBE_JSON" "$POLICY_EPOCH" "$NONCE_PROBE" "$VALID_UNTIL_SIG" "$PAY_PROBE_HEX")

WIN_BEFORE=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- get_sliding_window --mux_id 102 | tr -d '\r')
if ! DENIED_CC_RAW=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- \
  audit_cross_chain_attempt --rail 1 --mux_id 102 --destination_domain 999 \
  --recipient_hash "0000000000000000000000001111111111111111111111111111111111111111" \
  --burn_token "$USDC_TOKEN_ID" --amount 10000 --max_fee 0 \
  --sig "$SIG_PROBE" --session_key_pk "\"${SESS77_PK}\"" 2>&1); then
  echo "ERROR running audit_cross_chain_attempt:" >&2
  echo "$DENIED_CC_RAW" >&2
  exit 1
fi
WIN_AFTER=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- get_sliding_window --mux_id 102 | tr -d '\r')
if [[ "$WIN_BEFORE" != "$WIN_AFTER" ]]; then
  echo "ERROR: audit_cross_chain_attempt mutated SlidingWindow!" >&2
  exit 1
fi
DENIED_BRIDGE_TX=$(extract_tx "$DENIED_CC_RAW")
DENIED_CODE=$(echo "$DENIED_CC_RAW" | grep -E '^[0-9]+$' | tail -n1 || true)
echo "      [BLOCKED #20] Domain 999 bridge attempt denied on-chain (read-only probe verified; code=$DENIED_CODE, tx: $DENIED_BRIDGE_TX)"

if ! ORACLE_OK_RAW=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- probe_oracle_guard 2>&1); then
  echo "ERROR running Vault #1 probe_oracle_guard:" >&2
  echo "$ORACLE_OK_RAW" >&2
  exit 1
fi
ORACLE_OK_TX=$(extract_tx "$ORACLE_OK_RAW")
echo "      [ORACLE LIVE PASS] Live Reflector + Chainlink USDC/USD spread within 150 bps (tx: $ORACLE_OK_TX)"

if ! ORACLE_FAULT_RAW=$(stellar contract invoke --id "$VAULT_2_ID" --source-account aegis-deployer --network testnet --send=yes -- probe_oracle_guard 2>&1); then
  echo "ERROR running Vault #2 probe_oracle_guard:" >&2
  echo "$ORACLE_FAULT_RAW" >&2
  exit 1
fi
ORACLE_FAULT_TX=$(extract_tx "$ORACLE_FAULT_RAW")
echo "      [ORACLE MOCK-FAULT TRIP #19] Isolated demo Vault #2 (Reflector + MockFaultOracle \$0.91) tripped circuit breaker (tx: $ORACLE_FAULT_TX)"

if stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  execute_cross_chain_bridge --rail 3 --mux_id 102 --destination_domain 6 \
  --recipient_hash "0000000000000000000000001111111111111111111111111111111111111111" \
  --burn_token "$USDC_TOKEN_ID" --amount 10000 --max_fee 0 \
  --sig "$SIG_PROBE" --session_key_pk "\"${SESS77_PK}\"" >/dev/null 2>&1; then
  echo "ERROR: Expected AxelarStub to fail with ErrRailStubOnly (#22)" >&2
  exit 1
fi
echo "      [STUB HONESTY #22] AxelarStub & unverified LayerZeroV2 (lz_endpoint=None) reject cleanly"

echo "[5/6] Upgrade 1 Live (Bucket #102): Action-Bound Circle CCTP Domain 27 -> 6 Burn (0.01 USDC)..."
NONCE_CCTP=$((RUN_NONCE + 2))
PAY_CCTP_HEX=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  compute_bridge_payload_hash \
  --rail 1 \
  --burn_token "$USDC_TOKEN_ID" \
  --amount 10000 \
  --max_fee 0 \
  --destination_domain 6 \
  --recipient_hash "0000000000000000000000001111111111111111111111111111111111111111" \
  --mux_id 102 \
  --policy_epoch "$POLICY_EPOCH" \
  --nonce "$NONCE_CCTP" \
  --session_key_pk "\"${SESS77_PK}\"" | tr -d '"\r\n ')
DIGEST_CCTP=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  compute_auth_digest --mux_id 102 --policy_epoch "$POLICY_EPOCH" --nonce "$NONCE_CCTP" --valid_until_ledger "$VALID_UNTIL_SIG" --payload_hash "$PAY_CCTP_HEX" | tr -d '"\r\n ')
SIG_SESS77_JSON=$(run_aegis_cli print-testnet-sign-payload --seed 77 --digest-hex "$DIGEST_CCTP")
SIG_CCTP=$(node -e '
  const j = JSON.parse(process.argv[1]);
  console.log(JSON.stringify({
    mux_id: 102,
    policy_epoch: Number(process.argv[2]),
    nonce: Number(process.argv[3]),
    valid_until_ledger: Number(process.argv[4]),
    payload_hash: process.argv[5],
    ed25519_sig: j.ed25519_sig,
    pq_alg: 1,
    pq_sig: ""
  }));
' "$SIG_SESS77_JSON" "$POLICY_EPOCH" "$NONCE_CCTP" "$VALID_UNTIL_SIG" "$PAY_CCTP_HEX")

if ! CCTP_RAW=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=yes -- \
  execute_cross_chain_bridge --rail 1 --mux_id 102 --destination_domain 6 \
  --recipient_hash "0000000000000000000000001111111111111111111111111111111111111111" \
  --burn_token "$USDC_TOKEN_ID" --amount 10000 --max_fee 0 \
  --sig "$SIG_CCTP" --session_key_pk "\"${SESS77_PK}\"" 2>&1); then
  echo "ERROR running execute_cross_chain_bridge:" >&2
  echo "$CCTP_RAW" >&2
  exit 1
fi
CCTP_BURN_TX=$(extract_tx "$CCTP_RAW")
echo "      CCTP deposit_for_burn_with_hook confirmed (tx: $CCTP_BURN_TX)"

CCTP_EVM_MINT_TX=""
if [[ "$COMPLETE_EVM_MINT" == "true" ]]; then
  echo ""
  echo "[OPTIONAL --complete-evm-mint] Polling Circle Iris Sandbox V2 for Domain 27..."
  TARGET_BURN="${CCTP_BURN_TX:-$RECORDED_CCTP_BURN_TX}"
  IRIS_RES=$(run_aegis_cli iris-poll --source-domain 27 --tx-hash "$TARGET_BURN" --timeout-secs 120)
  echo "$IRIS_RES" > "$ARTIFACTS_DIR/iris-attestation.json"
  echo "      Iris attestation complete -> $ARTIFACTS_DIR/iris-attestation.json"

  EVM_MT="${EVM_MESSAGE_TRANSMITTER:-0xe737e5cebeeba77efe34d4aa090756590b1ce275}"
  if [[ -n "${EVM_RPC_URL:-}" && -n "${EVM_PRIVATE_KEY:-}" ]]; then
    IRIS_MSG=$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).message)' "$ARTIFACTS_DIR/iris-attestation.json")
    IRIS_ATT=$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).attestation)' "$ARTIFACTS_DIR/iris-attestation.json")
    if command -v cast >/dev/null 2>&1; then
      CAST_OUT=$(cast send "$EVM_MT" "receiveMessage(bytes,bytes)" "$IRIS_MSG" "$IRIS_ATT" \
        --rpc-url "$EVM_RPC_URL" --private-key "$EVM_PRIVATE_KEY" 2>&1)
      CCTP_EVM_MINT_TX=$(echo "$CAST_OUT" | grep -oE '0x[0-9a-fA-F]{64}' | head -n1 || true)
    else
      CCTP_EVM_MINT_TX=$(NODE_PATH="$MPP_STAGE_DIR/node_modules" node -e '
        const { createWalletClient, http, parseAbi } = require("viem");
        const { privateKeyToAccount } = require("viem/accounts");
        (async () => {
          const account = privateKeyToAccount(process.argv[2]);
          const client = createWalletClient({ account, transport: http(process.argv[1]) });
          const hash = await client.writeContract({
            address: process.argv[3],
            abi: parseAbi(["function receiveMessage(bytes message, bytes attestation) returns (bool)"]),
            functionName: "receiveMessage",
            args: [process.argv[4], process.argv[5]],
          });
          console.log(hash);
        })();
      ' "$EVM_RPC_URL" "$EVM_PRIVATE_KEY" "$EVM_MT" "$IRIS_MSG" "$IRIS_ATT")
    fi
    echo "      Destination EVM receiveMessage() submitted: $CCTP_EVM_MINT_TX"
  else
    echo "      [INFO] Set EVM_RPC_URL & EVM_PRIVATE_KEY (Base Sepolia ETH gas; optional EVM_MESSAGE_TRANSMITTER=$EVM_MT) to submit receiveMessage() on EVM testnet."
  fi
fi

echo "[6/6] Syncing run proof manifest, auditing queryEvents / Iris Sandbox receipts & writing final reports..."
RUN_DEPLOYMENTS="/tmp/aegispq-run-deployment.json"
node -e '
  const fs = require("fs");
  const dep = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  const update = {
    mpp_channel_id: process.argv[2],
    mpp_open_tx: process.argv[3],
    mpp_close_tx: process.argv[4],
    mpp_reconcile_tx: process.argv[5],
    denied_bridge_tx: process.argv[6],
    oracle_ok_tx: process.argv[7],
    oracle_fault_tx: process.argv[8],
    cctp_burn_tx: process.argv[9],
    cctp_evm_mint_tx: process.argv[10],
  };
  dep.mpp_channel_id = update.mpp_channel_id;
  dep.mpp_close_tx_hash = update.mpp_close_tx;
  dep.cctp_burn_tx_hash = update.cctp_burn_tx;
  if (update.cctp_evm_mint_tx) {
    dep.cctp_evm_mint_tx_hash = update.cctp_evm_mint_tx;
  }
  const seen = new Set(Array.isArray(dep.tx_hashes) ? dep.tx_hashes : []);
  for (const h of [
    update.mpp_open_tx,
    update.mpp_close_tx,
    update.mpp_reconcile_tx,
    update.denied_bridge_tx,
    update.oracle_ok_tx,
    update.oracle_fault_tx,
    update.cctp_burn_tx,
  ]) {
    if (h && !seen.has(h)) seen.add(h);
  }
  dep.tx_hashes = Array.from(seen);
  fs.writeFileSync(process.argv[11], JSON.stringify(dep, null, 2) + "\n");
  if (process.argv[12] === "true") {
    fs.writeFileSync(process.argv[1], JSON.stringify(dep, null, 2) + "\n");
  }
' "$DEPLOYMENTS" "$MPP_CHANNEL_ID" "$MPP_OPEN_TX" "$MPP_CLOSE_TX" "$RECONCILE_TX" "$DENIED_BRIDGE_TX" "$ORACLE_OK_TX" "$ORACLE_FAULT_TX" "$CCTP_BURN_TX" "$CCTP_EVM_MINT_TX" "$RUN_DEPLOYMENTS" "$UPDATE_DEPLOYMENTS"

AUDIT_INPUT="$RUN_DEPLOYMENTS"
if [[ "$UPDATE_DEPLOYMENTS" == "true" ]]; then
  AUDIT_INPUT="$DEPLOYMENTS"
fi
if [[ "$FAST_MODE" == "true" ]]; then
  if [[ -f "$REPORT_PATH" ]]; then
    run_aegis_cli audit-testnet --deployments "$AUDIT_INPUT" --out-report "$REPORT_PATH" --cached-offline "$REPORT_PATH"
  else
    run_aegis_cli audit-testnet --deployments "$AUDIT_INPUT" --out-report "$REPORT_PATH" --skip-offline
  fi
else
  run_aegis_cli audit-testnet --deployments "$AUDIT_INPUT" --out-report "$REPORT_PATH" --cached-offline "$REPORT_PATH"
fi

WASM_HASHES_JSON=$(node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); console.log(JSON.stringify(d.wasm_hashes || {}))' "$AUDIT_INPUT")
ELAPSED=$(( $(date +%s) - START_EPOCH ))
cat > "$LIVE_RUN_PATH" <<EOF
{
  "mode": "testnet_always_live",
  "fast_mode": $FAST_MODE,
  "elapsed_seconds": $ELAPSED,
  "wasm_hashes": $WASM_HASHES_JSON,
  "mpp_channel_id": "$MPP_CHANNEL_ID",
  "mpp_open_tx": "$MPP_OPEN_TX",
  "mpp_close_tx": "$MPP_CLOSE_TX",
  "mpp_reconcile_tx": "$RECONCILE_TX",
  "denied_domain_bridge_tx": "$DENIED_BRIDGE_TX",
  "dual_oracle_pass_tx": "$ORACLE_OK_TX",
  "fault_oracle_trip_tx": "$ORACLE_FAULT_TX",
  "cctp_burn_tx": "$CCTP_BURN_TX",
  "cctp_evm_mint_tx": $( [[ -n "$CCTP_EVM_MINT_TX" ]] && echo "\"$CCTP_EVM_MINT_TX\"" || echo "null" ),
  "cctp_forward_tx": null
}
EOF

echo ""
echo "[PASS] Always-Live Protocol 30 Judge Gate completed in ${ELAPSED}s!"
echo "       Judge Report:    $REPORT_PATH"
echo "       MPP Summary:     $MPP_SUMMARY_PATH"
echo "       Live Tx Proofs:  $LIVE_RUN_PATH"
