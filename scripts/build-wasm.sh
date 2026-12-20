#!/usr/bin/env bash
# Builds the contracts and copies them to the console, which deploys these exact files.
# With --check it only compares: exit 1 if the committed files do not match the source.
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT_DIR/apps/console/public/wasm"
if grep -qi microsoft /proc/version 2>/dev/null && [[ "$ROOT_DIR" == /mnt/* ]]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/aegispq-target}"
fi
BUILT="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/wasm32v1-none/release"

cd "$ROOT_DIR"
stellar contract build --locked

status=0
for name in aegis_vault fleet_beacon; do
  if [[ "${1:-}" == "--check" ]]; then
    if cmp -s "$BUILT/$name.wasm" "$DEST/$name.wasm"; then
      echo "[OK]   $name.wasm matches the source"
    else
      echo "[FAIL] $name.wasm does not match the source; run scripts/build-wasm.sh and commit it" >&2
      sha256sum "$BUILT/$name.wasm" "$DEST/$name.wasm" >&2
      status=1
    fi
  else
    cp "$BUILT/$name.wasm" "$DEST/$name.wasm"
    sha256sum "$DEST/$name.wasm"
  fi
done
exit $status
