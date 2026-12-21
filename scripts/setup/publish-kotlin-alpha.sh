#!/bin/bash
# Copy one unsigned alpha Kotlin package into clients/releases/alpha and
# refresh its line in SHA256SUMS. Refuses names that are not alpha builds.

set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "[X] Usage: publish-kotlin-alpha.sh SOURCE DEST_NAME"
    exit 1
fi

SOURCE="$1"
DEST_NAME="$2"
case "$DEST_NAME" in
    *alpha*) ;;
    *)
        echo "[X] Refusing to publish a non-alpha file: $DEST_NAME"
        exit 1
        ;;
esac
if [ ! -f "$SOURCE" ]; then
    echo "[X] Missing package: $SOURCE"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DEST_DIR="$REPO_ROOT/clients/releases/alpha"
SUMS="$DEST_DIR/SHA256SUMS"
mkdir -p "$DEST_DIR"
cp -a "$SOURCE" "$DEST_DIR/$DEST_NAME"

HASH="$(sha256sum "$DEST_DIR/$DEST_NAME" | awk '{print $1}')"
TMP="$(mktemp)"
if [ -f "$SUMS" ]; then
    grep -v -E "  ${DEST_NAME}\$" "$SUMS" > "$TMP" || true
else
    : > "$TMP"
fi
printf '%s  %s\n' "$HASH" "$DEST_NAME" >> "$TMP"
sort -k2 "$TMP" > "$SUMS"
rm -f "$TMP"
echo "[OK] $DEST_DIR/$DEST_NAME"
echo "[OK] $HASH"
