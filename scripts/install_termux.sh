#!/usr/bin/env bash
# Potato Rejoin - Local Termux Environment Setup Script
# Safe local installer: NEVER downloads or executes untrusted remote payloads.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

WITH_TSU=0
SKIP_STORAGE=0
INSTALL_SHORTCUT=0
FORCE_PKG=0

for arg in "$@"; do
    case "$arg" in
        --with-tsu|--root)
            WITH_TSU=1
            ;;
        --skip-storage)
            SKIP_STORAGE=1
            ;;
        --install-shortcut|--shortcut)
            INSTALL_SHORTCUT=1
            ;;
        --force-pkg)
            FORCE_PKG=1
            ;;
        -h|--help)
            cat <<'EOF'
Usage: bash scripts/install_termux.sh [OPTIONS]

Local setup helper for Potato Rejoin inside Android Termux (F-Droid / GitHub build).
Does NOT download external scripts or pipe anything to bash.

Options:
  --with-tsu, --root   Install 'tsu' package for Root (su) support
  --skip-storage       Skip running termux-setup-storage
  --force-pkg          Force pkg update & install even when runtime probe passes
  --install-shortcut   Install 'ez'/'prj'/'potato'/'shouko' commands ($PREFIX/bin + ~/.bashrc) and ~/.shortcuts/PotatoRejoin.sh
  -h, --help           Show this help message
EOF
            exit 0
            ;;
        *)
            printf '[WARN] Unknown option ignored: %s\n' "$arg" >&2
            ;;
    esac
done

export TERMUX_PKG_NO_MIRROR_SELECT=1
export DEBIAN_FRONTEND=noninteractive

printf '=== Potato Rejoin - Termux Local Setup ===\n'

# 1. Verify Termux environment and warn against outdated Google Play Termux builds
RAW_PREFIX="${PREFIX:-}"
IS_TERMUX=0
if [[ "$RAW_PREFIX" == *"com.termux"* ]] || [[ -n "${TERMUX_VERSION:-}" ]] || [[ -d "/data/data/com.termux/files/usr" ]]; then
    IS_TERMUX=1
fi
TERMUX_PREFIX=""
if [[ "$IS_TERMUX" -eq 1 ]]; then
    TERMUX_PREFIX="${RAW_PREFIX:-/data/data/com.termux/files/usr}"
elif [[ -n "$RAW_PREFIX" ]]; then
    TERMUX_PREFIX="$RAW_PREFIX"
fi
if [[ -n "$TERMUX_PREFIX" ]] && [[ -d "${TERMUX_PREFIX}/bin" ]]; then
    case ":${PATH:-}:" in
        *":${TERMUX_PREFIX}/bin:"*) ;;
        *) export PATH="${TERMUX_PREFIX}/bin${PATH:+:${PATH}}" ;;
    esac
fi

IS_ROOT=0
if command -v id >/dev/null 2>&1 && [[ "$(id -u 2>/dev/null || printf '1')" == "0" ]]; then
    IS_ROOT=1
fi

if [[ "$IS_TERMUX" -ne 1 ]]; then
    printf '[WARN] Not running inside Android Termux (PREFIX=%s).\n' "${PREFIX:-unset}"
    printf '       Continuing only if this is a compatible Linux environment; pkg steps will be skipped.\n'
else
    APK_RELEASE="${TERMUX_APP__APK_RELEASE:-${TERMUX_APK_RELEASE:-unknown}}"
    printf '[INFO] Termux detected (version=%s, release=%s)\n' "${TERMUX_VERSION:-unknown}" "$APK_RELEASE"
    if [[ "$APK_RELEASE" == *"GOOGLE_PLAY"* ]]; then
        printf '[ERROR] Google Play Store Termux builds are deprecated and break pkg/pip mirrors!\n' >&2
        printf '        Please uninstall and install Termux from F-Droid or GitHub Releases (termux/termux-app).\n' >&2
        exit 1
    elif [[ "$APK_RELEASE" == "unknown" ]]; then
        printf '[WARN] Could not verify APK release source. Ensure Termux was installed from F-Droid or GitHub Releases,\n'
        printf '       NOT from Google Play Store (which has broken apt repositories).\n'
    fi
fi

# 1b. Switch broken mirror.rinarin.dev -> packages-cf.termux.dev automatically
MIRROR_REWRITTEN=0
if [[ "$IS_TERMUX" -eq 1 ]] && [[ -n "$TERMUX_PREFIX" ]]; then
    SOURCES_FILE="${TERMUX_PREFIX}/etc/apt/sources.list"
    if [[ -f "$SOURCES_FILE" ]] && grep -qi 'rinarin\.dev' "$SOURCES_FILE" 2>/dev/null; then
        printf '[STEP] Switching sources.list away from mirror.rinarin.dev -> packages-cf.termux.dev...\n'
        TMP_SRC="${SOURCES_FILE}.tmp.$$"
        if sed 's|https://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g' "$SOURCES_FILE" > "$TMP_SRC" && [[ -s "$TMP_SRC" ]]; then
            mv -f "$TMP_SRC" "$SOURCES_FILE"
            MIRROR_REWRITTEN=1
        else
            rm -f "$TMP_SRC" 2>/dev/null || true
            printf '[WARN] Failed to rewrite %s; keeping original.\n' "$SOURCES_FILE" >&2
        fi
    fi

    if [[ -d "${TERMUX_PREFIX}/etc/apt/sources.list.d" ]]; then
        for listf in "${TERMUX_PREFIX}/etc/apt/sources.list.d"/*.list; do
            [[ -f "$listf" ]] || continue
            if grep -qi 'rinarin\.dev' "$listf" 2>/dev/null; then
                printf '[STEP] Switching %s away from mirror.rinarin.dev...\n' "$listf"
                TMP_LIST="${listf}.tmp.$$"
                if sed 's|https://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g' "$listf" > "$TMP_LIST" && [[ -s "$TMP_LIST" ]]; then
                    mv -f "$TMP_LIST" "$listf"
                    MIRROR_REWRITTEN=1
                else
                    rm -f "$TMP_LIST" 2>/dev/null || true
                    printf '[WARN] Failed to rewrite %s; keeping original.\n' "$listf" >&2
                fi
            fi
        done
    fi

    CHOSEN_MIRRORS="${TERMUX_PREFIX}/etc/termux/chosen_mirrors"
    if [[ -L "$CHOSEN_MIRRORS" ]] || [[ -e "$CHOSEN_MIRRORS" ]]; then
        MIRROR_TARGET="$(readlink "$CHOSEN_MIRRORS" 2>/dev/null || true)"
        if printf '%s' "$MIRROR_TARGET" | grep -qi 'rinarin' || grep -qi 'rinarin' "$CHOSEN_MIRRORS" 2>/dev/null; then
            printf '[STEP] Switching chosen_mirrors away from mirror.rinarin.dev...\n'
            CF_MIRROR=""
            if [[ -d "${TERMUX_PREFIX}/etc/termux/mirrors" ]]; then
                CF_MIRROR="$(find "${TERMUX_PREFIX}/etc/termux/mirrors" -name '*packages-cf.termux.dev*' 2>/dev/null | head -n 1 || true)"
            fi
            DEFAULT_MIRROR="${TERMUX_PREFIX}/etc/termux/mirrors/default"
            if [[ -n "$CF_MIRROR" ]] && [[ -e "$CF_MIRROR" ]]; then
                ln -sf "$CF_MIRROR" "$CHOSEN_MIRRORS" && MIRROR_REWRITTEN=1 || true
            elif [[ -e "$DEFAULT_MIRROR" ]]; then
                ln -sf "$DEFAULT_MIRROR" "$CHOSEN_MIRRORS" && MIRROR_REWRITTEN=1 || true
            else
                TMP_CM="${CHOSEN_MIRRORS}.tmp.$$"
                if printf 'https://packages-cf.termux.dev/apt/termux-main\n' > "$TMP_CM" && [[ -s "$TMP_CM" ]]; then
                    rm -f "$CHOSEN_MIRRORS" 2>/dev/null || true
                    mv -f "$TMP_CM" "$CHOSEN_MIRRORS" && MIRROR_REWRITTEN=1 || rm -f "$TMP_CM" 2>/dev/null || true
                else
                    rm -f "$TMP_CM" 2>/dev/null || true
                fi
            fi
        fi
    fi
fi

# 2. Fast-path runtime probe, else install Python via Termux pkg (official F-Droid Termux repos only)
PKG_UPDATED=0
ensure_pkg_updated() {
    if [[ "$PKG_UPDATED" -eq 0 ]]; then
        if TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg update -y </dev/null; then
            PKG_UPDATED=1
        fi
    fi
}

PYTHON_BIN=""
if [[ "$IS_TERMUX" -eq 1 ]] && command -v pkg >/dev/null 2>&1; then
    if [[ "$IS_ROOT" -eq 1 ]]; then
        printf '[WARN] Running as root (uid=0) inside Termux; skipping pkg commands to preserve %s ownership.\n' "$TERMUX_PREFIX" >&2
    else
        PKG_HEALTHY=0
        if [[ "$FORCE_PKG" -eq 0 ]]; then
            PROBE_PY=""
            if [[ -x "${TERMUX_PREFIX}/bin/python" ]]; then
                PROBE_PY="${TERMUX_PREFIX}/bin/python"
            elif [[ -x "${TERMUX_PREFIX}/bin/python3" ]]; then
                PROBE_PY="${TERMUX_PREFIX}/bin/python3"
            elif command -v python3 >/dev/null 2>&1; then
                PROBE_PY="$(command -v python3)"
            elif command -v python >/dev/null 2>&1; then
                PROBE_PY="$(command -v python)"
            fi
            if [[ -n "$PROBE_PY" ]] \
                && "$PROBE_PY" -c 'import sys, ssl, sqlite3, zipfile; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
                PKG_HEALTHY=1
                PYTHON_BIN="$PROBE_PY"
                printf '[OK] Termux Python 3.10+ runtime healthy; skipping python pkg install (pass --force-pkg to force).\n'
            fi
        fi
        if [[ "$PKG_HEALTHY" -eq 0 ]]; then
            printf '[STEP] Updating Termux packages and installing Python...\n'
            ensure_pkg_updated
            TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python </dev/null
        fi
        if [[ "$WITH_TSU" -eq 1 ]] && { [[ "$FORCE_PKG" -eq 1 ]] || ! command -v tsu >/dev/null 2>&1; }; then
            if [[ "$PKG_UPDATED" -eq 0 ]] && [[ "$MIRROR_REWRITTEN" -eq 1 ]]; then
                ensure_pkg_updated
            fi
            printf '[STEP] Installing tsu for Root mode...\n'
            TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" tsu </dev/null
        fi
    fi
else
    printf '[INFO] Skipping Termux pkg step (pkg command not found).\n'
fi

# 3. Verify Python 3.10+, pip, and setuptools (needed for --no-build-isolation)
if [[ -z "$PYTHON_BIN" ]]; then
    if [[ -n "$TERMUX_PREFIX" ]] && [[ -x "${TERMUX_PREFIX}/bin/python" ]]; then
        PYTHON_BIN="${TERMUX_PREFIX}/bin/python"
    elif command -v python3 >/dev/null 2>&1; then
        PYTHON_BIN="python3"
    elif command -v python >/dev/null 2>&1; then
        PYTHON_BIN="python"
    else
        printf '[ERROR] Python interpreter not found after setup.\n' >&2
        exit 1
    fi
fi

PY_OK="$("$PYTHON_BIN" -c 'import sys; print(int(sys.version_info >= (3, 10)))')"
PY_VER="$("$PYTHON_BIN" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
printf '[INFO] Python %s detected (%s)\n' "$PY_VER" "$PYTHON_BIN"
if [[ "$PY_OK" != "1" ]]; then
    printf '[ERROR] Potato Rejoin requires Python 3.10 or newer.\n' >&2
    exit 1
fi

if ! "$PYTHON_BIN" -m pip --version >/dev/null 2>&1; then
    if [[ "$IS_TERMUX" -eq 1 ]] && [[ "$IS_ROOT" -eq 0 ]] && command -v pkg >/dev/null 2>&1; then
        if [[ "$PKG_UPDATED" -eq 0 ]] && [[ "$MIRROR_REWRITTEN" -eq 1 ]]; then
            ensure_pkg_updated
        fi
        printf '[STEP] Installing python-pip via Termux pkg...\n'
        TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python-pip </dev/null || true
    fi
fi

if ! "$PYTHON_BIN" -c "import setuptools" >/dev/null 2>&1; then
    if [[ "$IS_TERMUX" -eq 1 ]] && [[ "$IS_ROOT" -eq 0 ]] && command -v pkg >/dev/null 2>&1; then
        if [[ "$PKG_UPDATED" -eq 0 ]] && [[ "$MIRROR_REWRITTEN" -eq 1 ]]; then
            ensure_pkg_updated
        fi
        printf '[STEP] Installing python-setuptools via Termux pkg...\n'
        TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python-setuptools </dev/null || true
    fi
fi

# 4. Request Android shared storage access in Termux
if [[ "$IS_TERMUX" -eq 1 ]] && [[ "$IS_ROOT" -eq 0 ]] && [[ "$SKIP_STORAGE" -eq 0 ]] && command -v termux-setup-storage >/dev/null 2>&1; then
    if [[ ! -d "$HOME/storage/shared" ]]; then
        printf '[STEP] Running termux-setup-storage (grant Storage permission if Android prompts)...\n'
        termux-setup-storage || printf '[WARN] termux-setup-storage returned non-zero; grant storage permission in Android Settings.\n'
    else
        printf '[INFO] Termux storage already linked at %s/storage/shared\n' "$HOME"
    fi
fi

# 5. Check privilege helpers (Root su/tsu vs Non-Root Shizuku rish)
printf '[STEP] Checking privilege backends...\n'
HAS_REAL_SU=0
if command -v tsu >/dev/null 2>&1; then
    HAS_REAL_SU=1
else
    PATH_SU="$(command -v su 2>/dev/null || true)"
    for su_cand in \
        "$PATH_SU" \
        /system/bin/su /system/xbin/su /sbin/su /debug_ramdisk/su \
        /su/bin/su /vendor/bin/su /system_ext/bin/su /product/bin/su /odm/bin/su \
        /data/adb/ksu/bin/su /data/adb/ap/bin/su /data/adb/magisk/su \
        /data/local/bin/su /data/local/xbin/su /data/local/tmp/su \
        /system/xbin/daemonsu /system/bin/.ext/.su /system/bin/failsafe/su; do
        [[ -n "$su_cand" ]] && [[ -x "$su_cand" ]] || continue
        if [[ -f "$su_cand" ]] && grep -q 'No su program found' "$su_cand" 2>/dev/null; then
            continue
        fi
        HAS_REAL_SU=1
        break
    done
fi
if [[ "$HAS_REAL_SU" -eq 1 ]]; then
    printf '[INFO] Root binary (su/tsu) detected.\n'
else
    printf '[INFO] No su/tsu detected (Non-Root device/Cloud Phone).\n'
    if [[ "$IS_TERMUX" -eq 1 ]] && [[ "$WITH_TSU" -eq 0 ]]; then
        printf '       If this device IS rooted, re-run with --with-tsu or run: pkg install -y tsu\n'
    fi
fi

if command -v rish >/dev/null 2>&1 || [[ -x "$HOME/rish" ]] || [[ -x "${PREFIX:-/usr}/bin/rish" ]]; then
    printf '[INFO] Shizuku rish helper found. Run bash scripts/setup_shizuku.sh to validate it.\n'
else
    printf '[INFO] Shizuku rish not installed yet. For Non-Root mode, run: bash scripts/setup_shizuku.sh\n'
fi

# 6. Install local Potato Rejoin package in editable mode (zero remote PyPI dependencies)
if [[ ! -f "${REPO_ROOT}/pyproject.toml" ]]; then
    printf '[ERROR] pyproject.toml not found in %s\n' "$REPO_ROOT" >&2
    exit 1
fi

printf '[STEP] Installing local Potato Rejoin package...\n'
cd "$REPO_ROOT"
if "$PYTHON_BIN" -c "import setuptools" >/dev/null 2>&1; then
    "$PYTHON_BIN" -m pip install --no-build-isolation --no-deps -e .
else
    printf '[WARN] setuptools not found locally; falling back to standard editable install...\n'
    "$PYTHON_BIN" -m pip install --no-deps -e . || {
        printf '[WARN] Editable install failed; you can still run directly with:\n' >&2
        printf '       PYTHONPATH="%s/src" %s -m potato_rejoin --help\n' "$REPO_ROOT" "$PYTHON_BIN" >&2
        exit 1
    }
fi

# 7. Global ez/prj/potato/shouko commands ($PREFIX/bin), shell aliases & Termux:Widget 1-tap shortcut
if [[ "$INSTALL_SHORTCUT" -eq 0 ]] && [[ -t 0 ]]; then
    printf '\n'
    if read -r -p "Install 'ez'/'prj'/'potato'/'shouko' commands, aliases & Termux:Widget shortcut (~/.shortcuts/PotatoRejoin.sh)? [Y/n]: " SHORTCUT_ANS; then
        case "${SHORTCUT_ANS:-y}" in
            ""|y|Y|yes|YES)
                INSTALL_SHORTCUT=1
                ;;
        esac
    fi
fi

if [[ "$INSTALL_SHORTCUT" -eq 1 ]]; then
    printf '[STEP] Installing ez/prj/potato/shouko commands, aliases and Termux:Widget shortcut...\n'
    if PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}" "$PYTHON_BIN" -c '
from potato_rejoin.termux_menu import install_termux_shortcut_and_alias
res = install_termux_shortcut_and_alias()
wrappers = list(res.get("bin_wrappers") or [])
if res.get("shouko_wrapper"):
    wrappers.append(res["shouko_wrapper"])
if res.get("ez_wrapper"):
    wrappers.append(res["ez_wrapper"])
print("[INFO] Aliases:", ", ".join(res.get("aliases") or []), "->", res.get("bashrc_path"), "updated=" + str(res.get("alias_added")))
print("[INFO] Global commands:", ", ".join(wrappers) or "(skipped)")
print("[INFO] Termux:Widget shortcut:", res.get("shortcut_path"))
'; then
        printf "Type 'ez' (Simple Menu), 'prj'/'potato' (Main Menu), or 'shouko' (Shouko Mode) anywhere!\n"
    else
        printf '[WARN] Could not install Termux shortcuts/aliases automatically (you can run Menu 11 -> 3 later).\n' >&2
    fi
elif [[ "$IS_TERMUX" -eq 1 ]] && [[ -n "${PREFIX:-}" ]]; then
    printf '[STEP] Installing global ez/prj/potato/shouko commands in %s/bin...\n' "$PREFIX"
    if PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}" "$PYTHON_BIN" -c 'from potato_rejoin.termux_menu import install_termux_shortcut_and_alias; res = install_termux_shortcut_and_alias(add_alias=False, create_widget_shortcut=False, create_bin_wrappers=True); wrappers = list(res.get("bin_wrappers") or []) + ([res["shouko_wrapper"]] if res.get("shouko_wrapper") else []) + ([res["ez_wrapper"]] if res.get("ez_wrapper") else []); print("[INFO] Global commands:", ", ".join(wrappers) or "(none)")'; then
        printf "Type 'ez' (Simple Menu), 'prj'/'potato' (Main Menu), or 'shouko' (Shouko Mode) anywhere!\n"
    else
        printf '[WARN] Could not install global ez/prj/potato/shouko wrappers (you can run Menu 11 -> 3 later).\n' >&2
    fi
fi

printf '\n=== Installation Complete ===\n'
printf "Type 'prj', 'potato', or 'shouko' (or 'ez' for Simple Menu) anywhere to open the menu!\n"
printf 'Next steps:\n'
printf '  1. Open interactive menu:    ez   (or: prj / potato / shouko / potato-rejoin)\n'
printf '  2. Or run CLI directly:      potato-rejoin doctor\n'
printf '                               potato-rejoin auto-setup --output config.json\n'
printf '                               potato-rejoin deploy-bridge --config config.json --both-ext\n'
printf '                               potato-rejoin run --config config.json\n'
if [[ "$INSTALL_SHORTCUT" -eq 1 ]]; then
    printf '  3. Termux:Widget 1-tap:      Add Termux:Widget on Android Home screen -> PotatoRejoin.sh\n'
else
    printf '  3. Optional shortcut/alias:  bash scripts/install_termux.sh --install-shortcut (or Menu 11 -> 3)\n'
fi
