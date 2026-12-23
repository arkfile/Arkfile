#!/bin/bash
# Fail if any ELF file needs a glibc symbol newer than the supported floor.
# Default floor is 2.34 so Debian 12, Ubuntu 22.04, and RHEL 9 can load the binary.

set -euo pipefail

FLOOR="${ARKFILE_GLIBC_FLOOR:-2.34}"

if [ "$#" -lt 1 ]; then
    echo "[X] Usage: check-glibc-floor.sh ELF [ELF...]"
    exit 1
fi

status=0
for elf in "$@"; do
    if [ ! -f "$elf" ]; then
        echo "[X] Missing ELF file: $elf"
        status=1
        continue
    fi
    max="$(objdump -T "$elf" 2>/dev/null | grep -o 'GLIBC_[0-9.]*' | sed 's/^GLIBC_//' | sort -Vu | tail -n 1 || true)"
    if [ -z "$max" ]; then
        echo "[OK] $elf has no versioned GLIBC symbols (floor $FLOOR)"
        continue
    fi
    newest="$(printf '%s\n%s\n' "$FLOOR" "$max" | sort -Vu | tail -n 1)"
    if [ "$newest" != "$FLOOR" ]; then
        echo "[X] $elf requires GLIBC_$max, newer than floor $FLOOR"
        status=1
    else
        echo "[OK] $elf max GLIBC_$max (floor $FLOOR)"
    fi
done

exit "$status"
