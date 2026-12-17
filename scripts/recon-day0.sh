#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

echo "=== AegisPQ Day-0 Protocol 30 Reconnaissance ==="
stellar --version
rustc --version
cargo --version
node -v

echo "--- Checking live Stellar Testnet RPC v30.0.1 ---"
curl -sS -X POST https://soroban-testnet.stellar.org \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getVersionInfo"}' | head -c 400
echo ""

echo "--- Checking SDF ecosystem DB summary ---"
curl -sL https://raw.githubusercontent.com/lumenloop/stellar-ecosystem-db/main/report.md | head -n 45
