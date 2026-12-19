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

# Retries read-only contract calls when the connection drops. Transactions are never repeated here,
# because a lost reply does not mean the transaction was lost.
stellar() {
  local out attempt
  if [[ " $* " != *" --send=no "* ]]; then
    command stellar "$@"
    return
  fi
  for attempt in 1 2 3 4; do
    if out=$(command stellar "$@" 2>&1); then
      printf '%s\n' "$out" | tail -n1
      return 0
    fi
    [[ "$out" == *"client error"* ]] || break
    sleep "$attempt"
  done
  printf '%s\n' "$out" >&2
  return 1
}
