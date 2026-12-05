#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${1:-$ROOT/dist}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
python3 "$ROOT/scripts/make_icons.py"

FNPACK="$(command -v fnpack || true)"
if [ -z "$FNPACK" ]; then
  echo "fnpack is required to build a validated fnOS FPK package." >&2
  exit 1
fi

BUILD_DIR="$(mktemp -d "$ROOT/.build.XXXXXX")"
cleanup() {
  if [[ "$BUILD_DIR" == "$ROOT"/.build.* && -d "$BUILD_DIR" && ! -L "$BUILD_DIR" ]]; then
    rm -rf -- "$BUILD_DIR"
  fi
}
trap cleanup EXIT
cp -a "$ROOT/manifest" "$ROOT/ICON.PNG" "$ROOT/ICON_256.PNG" "$ROOT/config" "$ROOT/cmd" "$ROOT/wizard" "$ROOT/app" "$BUILD_DIR/"
# These are public package files, not the private runtime configuration. Avoid
# carrying the build account's 0700/0600 modes into fnOS's package-user context.
python3 - "$BUILD_DIR" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
entries = [root, *root.rglob('*')]
if any(entry.is_symlink() for entry in entries):
    raise SystemExit('Package staging must not contain symbolic links')
for entry in entries:
    entry.chmod(0o755 if entry.is_dir() else 0o644)
PY
chmod 755 "$BUILD_DIR/cmd/"*
cd "$BUILD_DIR"
if [ "${FPK_SIGN:-0}" = "1" ]; then
  "$FNPACK" build
else
  echo "Building an unsigned package for local installation/testing."
  "$FNPACK" build --nosign
fi
SRC="$BUILD_DIR/fluxdown-thunder-bridge.fpk"
if [ ! -f "$SRC" ]; then
  echo "fnpack did not produce $SRC" >&2
  exit 1
fi
VERSION="$(awk -F= '/^version[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2}' "$ROOT/manifest")"
DEST="$OUT_DIR/fnos-fluxdown-thunder-bridge_v${VERSION}.fpk"
cp "$SRC" "$DEST"
(cd "$OUT_DIR" && sha256sum "$(basename "$DEST")" > "$(basename "$DEST").sha256")
echo "Built package: $DEST"
