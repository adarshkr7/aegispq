#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
if [[ "$(pwd)" == /mnt/* ]] && [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
  export CARGO_TARGET_DIR="$HOME/.cache/aegispq-target"
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RPC_URL="https://soroban-testnet.stellar.org"

echo "=== Building Soroban WASMs (Protocol 30 Bell) ==="
stellar contract build

WASM_DIR="${CARGO_TARGET_DIR:-target}/wasm32v1-none/release"
VAULT_WASM="$WASM_DIR/aegis_vault.wasm"
BEACON_WASM="$WASM_DIR/fleet_beacon.wasm"
WASM_HASH=$(sha256sum "$VAULT_WASM" | awk '{print $1}')

echo "=== Provisioning Testnet Demo Identities (kept strictly local, gitignored) ==="
if ! stellar keys address aegis-deployer >/dev/null 2>&1; then
  stellar keys generate aegis-deployer --network testnet --fund
else
  stellar keys fund aegis-deployer --network testnet >/dev/null 2>&1 || true
fi
if ! stellar keys address aegis-recipient >/dev/null 2>&1; then
  stellar keys generate aegis-recipient --network testnet --fund
else
  stellar keys fund aegis-recipient --network testnet >/dev/null 2>&1 || true
fi

ADMIN_ADDR=$(stellar keys address aegis-deployer)
RECIP_ADDR=$(stellar keys address aegis-recipient)

START_LEDGER=$(curl -sS -X POST "$RPC_URL" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getLatestLedger"}' | node -e "const fs=require('fs');const d=JSON.parse(fs.readFileSync(0,'utf8'));console.log(d.result.sequence);")

# Allow reusing already-deployed testnet IDs if passed via env vars (e.g., REUSE_DEPLOY=1)
if [[ "${REUSE_DEPLOY:-0}" == "1" ]] && [[ -n "${VAULT_1_ID:-}" ]]; then
  echo "Reusing live testnet contracts: Vault1=$VAULT_1_ID Vault2=$VAULT_2_ID Beacon=$BEACON_ID Token=$TOKEN_ID"
else
  echo "=== Deploying Testnet Asset & Contracts ==="
  TOKEN_ID=$(stellar contract asset deploy --asset "AEGIS:$ADMIN_ADDR" --source-account aegis-deployer --network testnet | tail -n 1)
  BEACON_ID=$(stellar contract deploy --wasm "$BEACON_WASM" --source-account aegis-deployer --network testnet | tail -n 1)
  VAULT_1_ID=$(stellar contract deploy --wasm "$VAULT_WASM" --source-account aegis-deployer --network testnet | tail -n 1)
  VAULT_2_ID=$(stellar contract deploy --wasm "$VAULT_WASM" --source-account aegis-deployer --network testnet | tail -n 1)

  stellar contract invoke --id "$BEACON_ID" --source-account aegis-deployer --network testnet -- \
    init_beacon --admin "$ADMIN_ADDR" --initial_wasm_hash "$WASM_HASH" --min_timelock_ledgers 20
  stellar contract invoke --id "$BEACON_ID" --source-account aegis-deployer --network testnet -- \
    register_vault --vault "$VAULT_1_ID"
  stellar contract invoke --id "$BEACON_ID" --source-account aegis-deployer --network testnet -- \
    register_vault --vault "$VAULT_2_ID"
fi

echo "Admin      : $ADMIN_ADDR"
echo "Recipient  : $RECIP_ADDR"
echo "Token SAC  : $TOKEN_ID"
echo "FleetBeacon: $BEACON_ID"
echo "Vault #1   : $VAULT_1_ID"
echo "Vault #2   : $VAULT_2_ID"

TX_LOG="/tmp/aegis_tx_hashes.txt"
: > "$TX_LOG"

extract_tx_hash() {
  grep -oE '[0-9a-f]{64}' | head -n 1 || true
}

run_and_record() {
  local label="$1"
  shift
  echo "--- $label ---"
  local out
  out=$("$@" 2>&1)
  echo "$out"
  local tx
  tx=$(echo "$out" | grep -E "Signing transaction:|explorer/testnet/tx/" | grep -oE '[0-9a-f]{64}' | head -n 1 || true)
  if [[ -n "$tx" ]]; then
    echo "$tx" >> "$TX_LOG"
    echo "[CAPTURED TX] $label => $tx"
  fi
}

echo "=== Initializing AegisVault #1 & #2 ==="
ZERO_DIGEST="0000000000000000000000000000000000000000000000000000000000000000"
KEYS_JSON=$(cargo run --quiet -p aegis-cli -- print-testnet-sign-payload --seed 7 --digest-hex "$ZERO_DIGEST")
ED_PK=$(echo "$KEYS_JSON" | node -e "const fs=require('fs');console.log(JSON.parse(fs.readFileSync(0,'utf8')).ed25519_pk);")
MLDSA_PK=$(echo "$KEYS_JSON" | node -e "const fs=require('fs');console.log(JSON.parse(fs.readFileSync(0,'utf8')).mldsa65_pk);")

run_and_record "init_policy_v1" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet -- \
  init_policy --admin "$ADMIN_ADDR" --ed25519_pk "$ED_PK" --mldsa_alg 3 --mldsa_pk "$MLDSA_PK" \
  --fleet_beacon "$BEACON_ID" --sunset_ts 1900000000 --timelock_ledgers 20

run_and_record "init_policy_v2" stellar contract invoke --id "$VAULT_2_ID" --source-account aegis-deployer --network testnet -- \
  init_policy --admin "$ADMIN_ADDR" --ed25519_pk "$ED_PK" --mldsa_alg 3 --mldsa_pk "$MLDSA_PK" \
  --fleet_beacon "$BEACON_ID" --sunset_ts 1900000000 --timelock_ledgers 20

run_and_record "advance_mode_hybrid_enforced" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet -- \
  advance_mode --target_mode 1

run_and_record "configure_bucket_101" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet -- \
  configure_bucket --mux_id 101 --max_per_tx 1000000 --epoch_cap 5000000

run_and_record "configure_bucket_102" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet -- \
  configure_bucket --mux_id 102 --max_per_tx 500000 --epoch_cap 2000000

run_and_record "mint_aegis_to_vault1" stellar contract invoke --id "$TOKEN_ID" --source-account aegis-deployer --network testnet -- \
  mint --to "$VAULT_1_ID" --amount 10000000

echo "=== Encoding CAP-84 W... Muxed Contract Addresses ==="
VAULT_1_HEX=$(stellar strkey decode "$VAULT_1_ID" | node -e "const fs=require('fs');console.log(JSON.parse(fs.readFileSync(0,'utf8')).contract);")
VAULT_2_HEX=$(stellar strkey decode "$VAULT_2_ID" | node -e "const fs=require('fs');console.log(JSON.parse(fs.readFileSync(0,'utf8')).contract);")
MUXED_101=$(echo "{\"muxed_contract\":{\"contract_id\":\"$VAULT_1_HEX\",\"id\":101}}" | stellar strkey encode)
MUXED_102=$(echo "{\"muxed_contract\":{\"contract_id\":\"$VAULT_1_HEX\",\"id\":102}}" | stellar strkey encode)
MUXED_RECIP_W101=$(echo "{\"muxed_contract\":{\"contract_id\":\"$VAULT_2_HEX\",\"id\":101}}" | stellar strkey encode)
echo "CAP-84 Bucket #101 (Vault1): $MUXED_101"
echo "CAP-84 Bucket #102 (Vault1): $MUXED_102"
echo "CAP-84 Spend Target (Vault2#101): $MUXED_RECIP_W101"

echo "=== Executing Live Hybrid Ed25519 + ML-DSA-65 Spend to CAP-84 W... Address ==="
PAYLOAD_HASH="1111111111111111111111111111111111111111111111111111111111111111"
DIGEST_HEX=$(stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --send=no -- \
  compute_spend_digest --mux_id 101 --policy_epoch 2 --nonce 1 --payload_hash "$PAYLOAD_HASH" | tr -d '" \r\n')
echo "Spend Digest: $DIGEST_HEX"

SIGN_JSON=$(cargo run --quiet -p aegis-cli -- print-testnet-sign-payload --seed 7 --digest-hex "$DIGEST_HEX")
ED_SIG=$(echo "$SIGN_JSON" | node -e "const fs=require('fs');console.log(JSON.parse(fs.readFileSync(0,'utf8')).ed25519_sig);")
MLDSA_SIG=$(echo "$SIGN_JSON" | node -e "const fs=require('fs');console.log(JSON.parse(fs.readFileSync(0,'utf8')).mldsa65_sig);")

cat > /tmp/hybrid_sig.json <<EOF
{
  "ed25519_sig": "$ED_SIG",
  "mux_id": 101,
  "nonce": 1,
  "payload_hash": "$PAYLOAD_HASH",
  "policy_epoch": 2,
  "pq_alg": 3,
  "pq_sig": "$MLDSA_SIG"
}
EOF

run_and_record "live_hybrid_execute_spend" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet --cost -- \
  execute_spend --token "$TOKEN_ID" --recipient "$MUXED_RECIP_W101" --mux_id 101 --amount 250000 --sig-file-path /tmp/hybrid_sig.json

echo "=== Executing On-Chain Attack Rejection Audits & Fleet Governance Proofs ==="
cat > /tmp/attack_ed_only.json <<EOF
{
  "ed25519_sig": "$ED_SIG",
  "mux_id": 101,
  "nonce": 999,
  "payload_hash": "$PAYLOAD_HASH",
  "policy_epoch": 2,
  "pq_alg": 3,
  "pq_sig": ""
}
EOF
run_and_record "attack_a_ed25519_only_deny" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet -- \
  audit_rejected_attempt --mux_id 101 --sig-file-path /tmp/attack_ed_only.json

run_and_record "attack_b_mux_mismatch_deny" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet -- \
  audit_rejected_attempt --mux_id 102 --sig-file-path /tmp/hybrid_sig.json

cat > /tmp/attack_slh_stub.json <<EOF
{
  "ed25519_sig": "$ED_SIG",
  "mux_id": 101,
  "nonce": 1001,
  "payload_hash": "$PAYLOAD_HASH",
  "policy_epoch": 2,
  "pq_alg": 5,
  "pq_sig": "00112233"
}
EOF
run_and_record "slh_dsa_stub_deny" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet -- \
  audit_rejected_attempt --mux_id 101 --sig-file-path /tmp/attack_slh_stub.json

run_and_record "freeze_bucket_102" stellar contract invoke --id "$VAULT_1_ID" --source-account aegis-deployer --network testnet -- \
  freeze_bucket --mux_id 102 --reason_code 99

run_and_record "queue_fleet_upgrade" stellar contract invoke --id "$BEACON_ID" --source-account aegis-deployer --network testnet -- \
  queue_fleet_upgrade --new_wasm_hash "$WASM_HASH" --delay_ledgers 20

run_and_record "veto_vault_2" stellar contract invoke --id "$BEACON_ID" --source-account aegis-deployer --network testnet -- \
  veto_or_pin_vault --vault "$VAULT_2_ID" --veto_version 2 --pin_wasm_hash "\"$WASM_HASH\""

run_and_record "publish_cap85_ext_ref" stellar contract invoke --id "$BEACON_ID" --source-account aegis-deployer --network testnet -- \
  publish_shared_executable_ref --tag '"aegis_v1"' --wasm_hash "$WASM_HASH" || true

mkdir -p deployments
TX_ARRAY_JSON=$(node -e "const fs=require('fs');const lines=fs.readFileSync('/tmp/aegis_tx_hashes.txt','utf8').trim().split(/\r?\n/).filter(Boolean);console.log(JSON.stringify(lines));")

cat > deployments/testnet.json <<EOF
{
  "network": "testnet",
  "rpc_url": "$RPC_URL",
  "deploy_ledger": $START_LEDGER,
  "admin_address": "$ADMIN_ADDR",
  "recipient_address": "$RECIP_ADDR",
  "fleet_beacon_id": "$BEACON_ID",
  "vault_1_id": "$VAULT_1_ID",
  "vault_2_id": "$VAULT_2_ID",
  "token_id": "$TOKEN_ID",
  "muxed_bucket_101": "$MUXED_101",
  "muxed_bucket_102": "$MUXED_102",
  "muxed_spend_target_w101": "$MUXED_RECIP_W101",
  "tx_hashes": $TX_ARRAY_JSON
}
EOF

echo "=== Completed Live Testnet Proofs -> deployments/testnet.json ==="
cat deployments/testnet.json
