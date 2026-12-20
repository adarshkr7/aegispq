#!/usr/bin/env bash
# Shared helpers for the live testnet scripts. Source this after setting ROOT_DIR.

export AEGIS_QUORUM_FILE="${AEGIS_QUORUM_FILE:-$HOME/.config/aegispq/quorum.json}"

# Under WSL, node_modules installed from Windows hold the wrong native binaries, so stage a copy.
if grep -qi microsoft /proc/version 2>/dev/null && [[ "$ROOT_DIR" == /mnt/* ]]; then
  CONSOLE_DIR="$HOME/.cache/aegispq-console"
  mkdir -p "$CONSOLE_DIR"
  rm -rf "$CONSOLE_DIR/src"
  cp -r "$ROOT_DIR/apps/console/src" "$ROOT_DIR/apps/console/package.json" \
    "$ROOT_DIR/apps/console/package-lock.json" "$ROOT_DIR/apps/console/tsconfig.json" "$CONSOLE_DIR/"
else
  CONSOLE_DIR="$ROOT_DIR/apps/console"
fi
if [[ ! -d "$CONSOLE_DIR/node_modules" ]]; then
  (cd "$CONSOLE_DIR" && npm ci --no-audit --no-fund >/dev/null)
fi

# Runs the operator tool; see apps/console/src/cli/quorum.ts.
quorum() {
  (cd "$CONSOLE_DIR" && AEGIS_SOURCE_SECRET="$(stellar keys show aegis-deployer)" \
    node_modules/.bin/tsx src/cli/quorum.ts "$@")
}

# json_field <json> <field>
json_field() {
  node -e 'console.log(JSON.parse(process.argv[1])[process.argv[2]])' "$1" "$2"
}

# tx_status <hash>: waits up to 30 seconds for a transaction, then prints SUCCESS, FAILED or NOT_FOUND.
tx_status() {
  local st="" _
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    st=$(curl -sS --max-time 10 -X POST "${SOROBAN_RPC_URL:-https://soroban-testnet.stellar.org}" \
      -H 'content-type: application/json' \
      -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getTransaction\",\"params\":{\"hash\":\"$1\"}}" 2>/dev/null \
      | grep -oE '"status": *"[A-Z_]+"' | grep -oE '[A-Z_]{4,}' || true)
    [[ "$st" == "SUCCESS" || "$st" == "FAILED" ]] && break
    sleep 3
  done
  echo "${st:-UNKNOWN}"
}

# Retries contract calls when the connection to the RPC server drops.
#
# A lost reply does not mean a lost transaction, so a transaction is looked up by hash first and
# only sent again if the network does not have it. The new copy uses the same account sequence
# number, so the network can accept at most one of the two.
stellar() {
  local dropped='client error|Transport\(|connection (reset|closed)|timed out'
  local attempt rc out err hash st
  if [[ " $* " == *" --send=no "* ]]; then
    for attempt in 1 2 3 4; do
      if out=$(command stellar "$@" 2>&1); then
        printf '%s\n' "$out" | tail -n1
        return 0
      fi
      [[ "$out" =~ $dropped ]] || break
      sleep "$attempt"
    done
    printf '%s\n' "$out" >&2
    return 1
  fi
  if [[ "$1" != "contract" || ! "$2" =~ ^(invoke|deploy|upload)$ ]]; then
    command stellar "$@"
    return
  fi

  err=$(mktemp)
  for attempt in 1 2 3 4; do
    rc=0
    out=$(command stellar "$@" 2>"$err") || rc=$?
    if [[ "$rc" -eq 0 ]] || ! grep -qE "$dropped" "$err"; then
      break
    fi
    hash=$(grep 'Signing transaction:' "$err" | grep -oE '[0-9a-f]{64}' | tail -n1 || true)
    if [[ -n "$hash" ]]; then
      st=$(tx_status "$hash")
      echo "Connection dropped while sending $hash; the network reports $st." >&2
      if [[ "$st" == "SUCCESS" && "$2" == "invoke" ]]; then
        # The return value was lost with the reply; callers that need it read it from the chain.
        out="" rc=0
        break
      fi
      # Deploying or uploading twice is harmless. Anything else must be known to be absent.
      if [[ "$st" != "NOT_FOUND" && "$2" == "invoke" ]]; then
        break
      fi
    fi
    sleep "$attempt"
  done
  cat "$err" >&2
  rm -f "$err"
  [[ -z "$out" ]] || printf '%s\n' "$out"
  return "$rc"
}
