#!/usr/bin/env bash
# Potato Rejoin - Local Termux Environment Setup Script
# Safe local installer: NEVER downloads or executes untrusted remote payloads.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

WITH_TSU=0
SKIP_STORAGE=0
INSTALL_SHORTCUT=0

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
        -h|--help)
            cat <<'EOF'
Usage: bash scripts/install_termux.sh [OPTIONS]

Local setup helper for Potato Rejoin inside Android Termux (F-Droid / GitHub build).
Does NOT download external scripts or pipe anything to bash.

Options:
  --with-tsu, --root   Install 'tsu' package for Root (su) support
  --skip-storage       Skip running termux-setup-storage
  --install-shortcut   Install 'prj'/'potato'/'shouko' commands ($PREFIX/bin + ~/.bashrc) and ~/.shortcuts/PotatoRejoin.sh
  -h, --help           Show this help message
EOF
            exit 0
            ;;
        *)
            printf '[WARN] Unknown option ignored: %s\n' "$arg" >&2
            ;;
    esac
done

printf '=== Potato Rejoin - Termux Local Setup ===\n'

# 1. Verify Termux environment and warn against outdated Google Play Termux builds
IS_TERMUX=0
if [[ "${PREFIX:-}" == *"com.termux"* ]] || [[ -n "${TERMUX_VERSION:-}" ]] || [[ -d "/data/data/com.termux/files/usr" ]]; then
    IS_TERMUX=1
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

# 2. Install Python via Termux pkg (official F-Droid Termux repos only)
if [[ "$IS_TERMUX" -eq 1 ]] && command -v pkg >/dev/null 2>&1; then
    printf '[STEP] Updating Termux packages and installing Python...\n'
    pkg update -y
    pkg install -y python
    if [[ "$WITH_TSU" -eq 1 ]]; then
        printf '[STEP] Installing tsu for Root mode...\n'
        pkg install -y tsu
    fi
else
    printf '[INFO] Skipping Termux pkg step (pkg command not found).\n'
fi

# 3. Verify Python 3.10+, pip, and setuptools (needed for --no-build-isolation)
PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
else
    printf '[ERROR] Python interpreter not found after setup.\n' >&2
    exit 1
fi

PY_OK="$("$PYTHON_BIN" -c 'import sys; print(int(sys.version_info >= (3, 10)))')"
PY_VER="$("$PYTHON_BIN" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
printf '[INFO] Python %s detected (%s)\n' "$PY_VER" "$PYTHON_BIN"
if [[ "$PY_OK" != "1" ]]; then
    printf '[ERROR] Potato Rejoin requires Python 3.10 or newer.\n' >&2
    exit 1
fi

if ! "$PYTHON_BIN" -m pip --version >/dev/null 2>&1; then
    if [[ "$IS_TERMUX" -eq 1 ]] && command -v pkg >/dev/null 2>&1; then
        printf '[STEP] Installing python-pip via Termux pkg...\n'
        pkg install -y python-pip || true
    fi
fi

if ! "$PYTHON_BIN" -c "import setuptools" >/dev/null 2>&1; then
    if [[ "$IS_TERMUX" -eq 1 ]] && command -v pkg >/dev/null 2>&1; then
        printf '[STEP] Installing python-setuptools via Termux pkg...\n'
        pkg install -y python-setuptools || true
    fi
fi

# 4. Request Android shared storage access in Termux
if [[ "$IS_TERMUX" -eq 1 ]] && [[ "$SKIP_STORAGE" -eq 0 ]] && command -v termux-setup-storage >/dev/null 2>&1; then
    if [[ ! -d "$HOME/storage/shared" ]]; then
        printf '[STEP] Running termux-setup-storage (grant Storage permission if Android prompts)...\n'
        termux-setup-storage || printf '[WARN] termux-setup-storage returned non-zero; grant storage permission in Android Settings.\n'
    else
        printf '[INFO] Termux storage already linked at %s/storage/shared\n' "$HOME"
    fi
fi

# 5. Check privilege helpers (Root su/tsu vs Non-Root Shizuku rish)
printf '[STEP] Checking privilege backends...\n'
if command -v su >/dev/null 2>&1 || command -v tsu >/dev/null 2>&1; then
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

# 7. Global prj/potato/shouko commands ($PREFIX/bin), shell aliases & Termux:Widget 1-tap shortcut
if [[ "$INSTALL_SHORTCUT" -eq 0 ]] && [[ -t 0 ]]; then
    printf '\n'
    if read -r -p "Install 'prj'/'potato'/'shouko' commands, aliases & Termux:Widget shortcut (~/.shortcuts/PotatoRejoin.sh)? [Y/n]: " SHORTCUT_ANS; then
        case "${SHORTCUT_ANS:-y}" in
            ""|y|Y|yes|YES)
                INSTALL_SHORTCUT=1
                ;;
        esac
    fi
fi

if [[ "$INSTALL_SHORTCUT" -eq 1 ]]; then
    printf '[STEP] Installing prj/potato/shouko commands, aliases and Termux:Widget shortcut...\n'
    if PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}" "$PYTHON_BIN" -c '
from potato_rejoin.termux_menu import install_termux_shortcut_and_alias
res = install_termux_shortcut_and_alias()
wrappers = list(res.get("bin_wrappers") or [])
if res.get("shouko_wrapper"):
    wrappers.append(res["shouko_wrapper"])
print("[INFO] Aliases:", ", ".join(res.get("aliases") or []), "->", res.get("bashrc_path"), "updated=" + str(res.get("alias_added")))
print("[INFO] Global commands:", ", ".join(wrappers) or "(skipped)")
print("[INFO] Termux:Widget shortcut:", res.get("shortcut_path"))
'; then
        printf "Type 'prj' or 'potato' anywhere to open the menu, or 'shouko' for Shouko Mode!\n"
    else
        printf '[WARN] Could not install Termux shortcuts/aliases automatically (you can run Menu 11 -> 3 later).\n' >&2
    fi
elif [[ "$IS_TERMUX" -eq 1 ]] && [[ -n "${PREFIX:-}" ]]; then
    printf '[STEP] Installing global prj/potato/shouko commands in %s/bin...\n' "$PREFIX"
    if PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}" "$PYTHON_BIN" -c 'from potato_rejoin.termux_menu import install_termux_shortcut_and_alias; res = install_termux_shortcut_and_alias(add_alias=False, create_widget_shortcut=False, create_bin_wrappers=True); wrappers = list(res.get("bin_wrappers") or []) + ([res["shouko_wrapper"]] if res.get("shouko_wrapper") else []); print("[INFO] Global commands:", ", ".join(wrappers) or "(none)")'; then
        printf "Type 'prj' or 'potato' anywhere to open the menu, or 'shouko' for Shouko Mode!\n"
    else
        printf '[WARN] Could not install global prj/potato/shouko wrappers (you can run Menu 11 -> 3 later).\n' >&2
    fi
fi

printf '\n=== Installation Complete ===\n'
printf "Type 'prj', 'potato', or 'shouko' anywhere to open the menu!\n"
printf 'Next steps:\n'
printf '  1. Open interactive menu:    prj   (or: potato / shouko / potato-rejoin)\n'
printf '  2. Or run CLI directly:      potato-rejoin doctor\n'
printf '                               potato-rejoin auto-setup --output config.json\n'
printf '                               potato-rejoin deploy-bridge --config config.json --both-ext\n'
printf '                               potato-rejoin run --config config.json\n'
if [[ "$INSTALL_SHORTCUT" -eq 1 ]]; then
    printf '  3. Termux:Widget 1-tap:      Add Termux:Widget on Android Home screen -> PotatoRejoin.sh\n'
else
    printf '  3. Optional shortcut/alias:  bash scripts/install_termux.sh --install-shortcut (or Menu 11 -> 3)\n'
fi
