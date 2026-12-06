#!/usr/bin/env bash
# Potato Rejoin - Shizuku (rish) Setup & Validation Helper for Android Non-Root (Termux)

set -euo pipefail

BIN_DIR="${PREFIX:-$HOME/.local}/bin"
mkdir -p "$BIN_DIR"

RISH_TARGET="${BIN_DIR}/rish"
DEX_TARGET="${BIN_DIR}/rish_shizuku.dex"
TERMUX_PKG="${RISH_APPLICATION_ID:-com.termux}"

# Reject invalid package identifiers (prevents sed/.bashrc injection)
if ! printf '%s' "$TERMUX_PKG" | grep -Eq '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$'; then
    printf '[ERROR] Invalid RISH_APPLICATION_ID package name: %s\n' "$TERMUX_PKG" >&2
    exit 1
fi

print_instructions() {
    cat <<EOF
=== Huong dan Export & Dat file Shizuku (rish) ===
1. Cai dat ung dung Shizuku va bat dich vu Shizuku (qua Wireless Debugging hoac ADB tu PC).
2. Mo ung dung Shizuku -> chon "Use Shizuku in terminal apps" -> bam "Export files".
3. Chon luu 2 file 'rish' va 'rish_shizuku.dex' vao thu muc Download (/sdcard/Download/).
4. Chay lai script nay:
     bash scripts/setup_shizuku.sh
   Hoac chi dinh thu muc chua 2 file:
     bash scripts/setup_shizuku.sh /sdcard/Download
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    print_instructions
    exit 0
fi

SOURCE_DIR="${1:-}"
SOURCE_DIR="${SOURCE_DIR%/}"

find_source_pair() {
    local dir="$1"
    if [ -f "${dir}/rish" ] && [ -f "${dir}/rish_shizuku.dex" ]; then
        printf '%s' "$dir"
        return 0
    fi
    return 1
}

if [ -z "$SOURCE_DIR" ]; then
    for candidate in \
        "$BIN_DIR" \
        "$HOME" \
        "$HOME/storage/downloads" \
        "/sdcard/Download" \
        "/storage/emulated/0/Download" \
        "/sdcard"; do
        if [ -d "$candidate" ] && find_source_pair "$candidate" >/dev/null; then
            SOURCE_DIR="$candidate"
            break
        fi
    done
fi

if [ -z "$SOURCE_DIR" ] || ! find_source_pair "$SOURCE_DIR" >/dev/null; then
    printf '[ERROR] Khong tim thay cap file rish + rish_shizuku.dex.\n\n' >&2
    print_instructions
    exit 1
fi

printf '[INFO] Found Shizuku files in: %s\n' "$SOURCE_DIR"

# Copy into Termux executable storage (required on Android 14+ because /sdcard is noexec & dex must be read-only)
COPIED_ANY=0
if [ ! "${SOURCE_DIR}/rish" -ef "$RISH_TARGET" ]; then
    if [ -e "$RISH_TARGET" ]; then
        chmod 644 "$RISH_TARGET" 2>/dev/null || rm -f "$RISH_TARGET" 2>/dev/null || true
    fi
    cp -f "${SOURCE_DIR}/rish" "$RISH_TARGET"
    COPIED_ANY=1
fi
if [ ! "${SOURCE_DIR}/rish_shizuku.dex" -ef "$DEX_TARGET" ]; then
    if [ -e "$DEX_TARGET" ]; then
        chmod 600 "$DEX_TARGET" 2>/dev/null || rm -f "$DEX_TARGET" 2>/dev/null || true
    fi
    cp -f "${SOURCE_DIR}/rish_shizuku.dex" "$DEX_TARGET"
    COPIED_ANY=1
fi
if [ "$COPIED_ANY" -eq 1 ]; then
    printf '[STEP] Copied rish and rish_shizuku.dex into %s\n' "$BIN_DIR"
fi

# Normalize CRLF just in case and replace unconfigured PKG placeholder safely
chmod 644 "$RISH_TARGET" 2>/dev/null || true
RISH_TMP="${RISH_TARGET}.tmp.$$"
if sed 's/\r$//' "$RISH_TARGET" > "$RISH_TMP" && [ -s "$RISH_TMP" ]; then
    mv -f "$RISH_TMP" "$RISH_TARGET"
else
    rm -f "$RISH_TMP" 2>/dev/null || true
fi
if grep -q '"PKG"' "$RISH_TARGET" 2>/dev/null; then
    SAFE_SED_PKG="$(printf '%s' "$TERMUX_PKG" | sed 's/[\\&|]/\\&/g')"
    if sed "s|\"PKG\"|\"${SAFE_SED_PKG}\"|g" "$RISH_TARGET" > "$RISH_TMP" && [ -s "$RISH_TMP" ]; then
        mv -f "$RISH_TMP" "$RISH_TARGET"
        printf '[INFO] Replaced PKG placeholder in rish with %s\n' "$TERMUX_PKG"
    else
        rm -f "$RISH_TMP" 2>/dev/null || true
        printf '[WARN] Could not replace PKG placeholder in %s\n' "$RISH_TARGET" >&2
    fi
fi

# Android 14+ (API 34+) blocks app_process from loading writable .dex files
chmod 755 "$RISH_TARGET"
chmod 400 "$DEX_TARGET"
printf '[INFO] Set permissions: rish (755), rish_shizuku.dex (400 read-only for Android 14+)\n'

# Persist RISH_APPLICATION_ID in ~/.bashrc for Termux shells (single-quoted safe literal)
export RISH_APPLICATION_ID="$TERMUX_PKG"
if [ -d "$HOME" ] && [ -w "$HOME" ]; then
    BASHRC="$HOME/.bashrc"
    if [ ! -f "$BASHRC" ] || ! grep -q 'RISH_APPLICATION_ID=' "$BASHRC" 2>/dev/null; then
        printf "\nexport RISH_APPLICATION_ID='%s'\n" "$TERMUX_PKG" >> "$BASHRC"
        printf '[INFO] Added RISH_APPLICATION_ID=%s to %s\n' "$TERMUX_PKG" "$BASHRC"
    fi
fi

# Validate Shizuku communication
printf '[TEST] Running: %s -c "id"\n' "$RISH_TARGET"
if ID_OUTPUT="$("$RISH_TARGET" -c "id" 2>&1)"; then
    printf '[OK]   rish -c "id" -> %s\n' "$ID_OUTPUT"
else
    printf '[FAIL] rish -c "id" failed:\n%s\n' "$ID_OUTPUT" >&2
    printf '       Check: (1) Shizuku service is running, (2) Termux is authorized in Shizuku,\n' >&2
    printf '       (3) RISH_APPLICATION_ID matches your Termux package (%s).\n' "$TERMUX_PKG" >&2
    exit 1
fi

printf '[TEST] Running: %s -c "pidof com.roblox.client"\n' "$RISH_TARGET"
PID_OUTPUT="$("$RISH_TARGET" -c "pidof com.roblox.client" 2>/dev/null | tr '\r\n' '  ' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' || true)"
if [ -n "$PID_OUTPUT" ] && printf '%s' "$PID_OUTPUT" | grep -Eq '^[0-9]+([[:space:]]+[0-9]+)*$'; then
    printf '[OK]   com.roblox.client PID(s): %s\n' "$PID_OUTPUT"
elif [ -n "$PID_OUTPUT" ]; then
    printf '[WARN] Unexpected pidof output: %s\n' "$PID_OUTPUT" >&2
else
    printf '[INFO] rish executed cleanly, and com.roblox.client is currently not running (empty PID).\n'
fi

printf '\n=== Shizuku Ready ===\n'
printf 'You can now run Potato Rejoin with: potato-rejoin run --config config.json\n'
printf '(Or explicitly: rish_path = "%s")\n' "$RISH_TARGET"
