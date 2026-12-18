#!/usr/bin/env bash
# Build the pinned Go Memos v26.11.3 binary that the parity checks compare against.
# Requires git and Go 1.24+. Output: $ORACLE_DIR/memos (or memos.exe on Windows).
set -euo pipefail

VERSION="v26.11.3"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ORACLE_DIR="${ORACLE_DIR:-$ROOT/oracle}"
SRC_DIR="$ORACLE_DIR/src"

mkdir -p "$ORACLE_DIR"
if [ ! -d "$SRC_DIR/.git" ]; then
  git clone --depth 1 --branch "$VERSION" https://github.com/usememos/memos.git "$SRC_DIR"
fi

BIN="$ORACLE_DIR/memos"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) BIN="$ORACLE_DIR/memos.exe" ;;
esac

(cd "$SRC_DIR" && go build \
  -ldflags "-s -w -X github.com/usememos/memos/internal/version.Version=26.11.3 -X github.com/usememos/memos/internal/version.Commit=v26.11.3" \
  -o "$BIN" ./cmd/memos)
echo "Oracle built: $BIN"
echo "Run: ORACLE_BIN=\"$BIN\" scripts/run-parity.sh"
