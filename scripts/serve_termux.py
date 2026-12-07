#!/usr/bin/env python3
"""Pure-stdlib LAN HTTP server for one-line Termux setup of Potato Rejoin."""

from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import sys
import threading
from typing import Any, Mapping, Optional, Sequence
import urllib.parse

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8090
_SAFE_HOST_HEADER_RE = re.compile(
    r"^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?$"
)
_UNSAFE_URL_CHARS = set("'\"`$;|&<>\n\r\t\x00")


def _ensure_import_paths(project_root: Optional[Path] = None) -> Path:
    """Ensure ``src/`` and ``scripts/`` are importable from any working directory."""
    root = Path(project_root).resolve() if project_root is not None else PROJECT_ROOT
    for candidate in (root / "src", root / "scripts"):
        text = str(candidate)
        if candidate.is_dir() and text not in sys.path:
            sys.path.insert(0, text)
    return root


def _is_usable_lan_ipv4(raw_ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(raw_ip.strip())
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_loopback or addr.is_link_local or addr.is_multicast)


def detect_lan_ipv4() -> str:
    """Detect primary PC LAN IPv4 without blocking offline; fallback to 127.0.0.1."""
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("192.0.2.1", 80))
        candidate = sock.getsockname()[0]
        if _is_usable_lan_ipv4(candidate):
            return candidate
    except OSError:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    try:
        hostname = socket.gethostname()
        candidate = socket.gethostbyname(hostname)
        if _is_usable_lan_ipv4(candidate):
            return candidate
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip_str = str(info[4][0])
            if _is_usable_lan_ipv4(ip_str):
                return ip_str
    except OSError:
        pass

    return "127.0.0.1"


def ensure_zipapp(project_root: Optional[str | Path] = None, *, rebuild: bool = False) -> Path:
    """Return ``dist/potato-rejoin.pyz``, building it via ``build_zipapp`` if missing."""
    root = _ensure_import_paths(Path(project_root) if project_root is not None else None)
    zipapp_path = (root / "dist" / "potato-rejoin.pyz").resolve()
    needs_build = rebuild or (not zipapp_path.is_file())
    if not needs_build:
        try:
            needs_build = zipapp_path.stat().st_size <= 0
        except OSError:
            needs_build = True
    if needs_build:
        import build_zipapp  # type: ignore[import-not-found]

        build_zipapp.build_zipapp(output_path=zipapp_path, project_root=root)
    return zipapp_path


def _is_safe_secret_ref(value: str) -> bool:
    text = value.strip()
    return text.startswith(("env:", "file:"))


def sanitize_config_for_lan(raw_config: Any) -> dict[str, Any]:
    """Validate and strip inline secrets (cookies, auth tokens, webhooks) for LAN provisioning."""
    _ensure_import_paths()
    from potato_rejoin.config import config_from_dict, config_to_dict
    from potato_rejoin.models import PotatoConfig

    if isinstance(raw_config, PotatoConfig):
        cfg = raw_config
        cloned = config_to_dict(cfg)
    elif isinstance(raw_config, Mapping):
        cfg = config_from_dict(raw_config)
        cloned = config_to_dict(cfg)
    else:
        raise TypeError(f"Expected PotatoConfig or mapping, got {type(raw_config).__name__}")

    cloned = json.loads(json.dumps(cloned, ensure_ascii=False))
    cloned.pop("auth_token", None)

    srv = cloned.get("server")
    if isinstance(srv, dict) and srv.get("auth_token"):
        srv["auth_token"] = None

    wh = cloned.get("webhook")
    if isinstance(wh, dict) and wh.get("url"):
        wh["url"] = None
        wh["enabled"] = False

    db = cloned.get("discord_bot")
    if isinstance(db, dict):
        tok = db.get("bot_token_env_or_ref")
        if tok is not None and str(tok).strip() and not _is_safe_secret_ref(str(tok)):
            db["bot_token_env_or_ref"] = None
            db["enabled"] = False

    accounts = cloned.get("accounts")
    if isinstance(accounts, list):
        for acc in accounts:
            if not isinstance(acc, dict):
                continue
            cookie_ref = acc.get("cookie_env_or_ref")
            if cookie_ref is not None and str(cookie_ref).strip():
                if not _is_safe_secret_ref(str(cookie_ref)):
                    acc["cookie_env_or_ref"] = None

    # Guarantee sanitized payload remains schema-valid for Termux load_config().
    config_from_dict(cloned)
    return cloned


def load_sanitized_config_bytes(config_path: str | Path) -> bytes:
    """Load, validate via ``load_config``, sanitize secrets, and serialize to UTF-8 JSON bytes."""
    _ensure_import_paths()
    from potato_rejoin.config import load_config

    cfg = load_config(Path(config_path))
    sanitized = sanitize_config_for_lan(cfg)
    return (json.dumps(sanitized, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _format_url_host(host: str) -> str:
    """Bracket raw IPv6 literals for safe ``http://<host>:<port>`` formatting."""
    cleaned = str(host).strip()
    if ":" in cleaned and not (cleaned.startswith("[") and cleaned.endswith("]")):
        return f"[{cleaned}]"
    return cleaned


_SHOUKO_SHIM_SOURCE = (
    "#!/usr/bin/env python3\n"
    '"""Potato Rejoin / Shouko Rejoin launcher shim for /sdcard/Download/shouko.py."""\n'
    "import os\n"
    "import runpy\n"
    "import sys\n"
    "from pathlib import Path\n"
    "\n"
    "_CANDIDATES = [\n"
    '    Path.home() / "potato-rejoin.pyz",\n'
    '    Path("/data/data/com.termux/files/home/potato-rejoin.pyz"),\n'
    '    Path(__file__).resolve().parent / "potato-rejoin.pyz",\n'
    '    Path("/sdcard/Download/potato-rejoin.pyz"),\n'
    '    Path("/storage/emulated/0/Download/potato-rejoin.pyz"),\n'
    "]\n"
    "_PYZ = next((p for p in _CANDIDATES if p.is_file()), None)\n"
    "if _PYZ is None:\n"
    "    sys.stderr.write(\n"
    '        "[ERROR] potato-rejoin.pyz not found in Termux home or /sdcard/Download.\\n"\n'
    '        "Run setup.sh again to restore potato-rejoin.pyz.\\n"\n'
    "    )\n"
    "    raise SystemExit(1)\n"
    "\n"
    "_PYZ_STR = str(_PYZ)\n"
    "if _PYZ_STR not in sys.path:\n"
    "    sys.path.insert(0, _PYZ_STR)\n"
    "\n"
    "_ARGS = sys.argv[1:]\n"
    '_META_FLAGS = {"-h", "--help", "-V", "--version"}\n'
    '_GLOBAL_FLAGS = {"-v", "--verbose"}\n'
    '_VALUE_FLAGS = {"--config", "-c", "--backend", "--adb-serial", "--rish-path"}\n'
    "if not _ARGS:\n"
    '    sys.argv = [sys.argv[0], "shouko"]\n'
    "elif not any(a in _META_FLAGS for a in _ARGS):\n"
    "    _has_subcmd = False\n"
    "    _skip_next = False\n"
    "    _top_flags = []\n"
    "    _rest_flags = []\n"
    "    for _tok in _ARGS:\n"
    "        if _skip_next:\n"
    "            _rest_flags.append(_tok)\n"
    "            _skip_next = False\n"
    "            continue\n"
    '        if _tok == "--":\n'
    "            _has_subcmd = True\n"
    "            break\n"
    "        if _tok in _VALUE_FLAGS:\n"
    "            _rest_flags.append(_tok)\n"
    "            _skip_next = True\n"
    "            continue\n"
    "        if _tok in _GLOBAL_FLAGS:\n"
    "            _top_flags.append(_tok)\n"
    "            continue\n"
    '        if _tok.startswith("-"):\n'
    "            _rest_flags.append(_tok)\n"
    "            continue\n"
    "        _has_subcmd = True\n"
    "        break\n"
    "    if not _has_subcmd:\n"
    '        sys.argv = [sys.argv[0], *_top_flags, "shouko", *_rest_flags]\n'
    "\n"
    'os.environ.setdefault("TERM", "xterm-256color")\n'
    'runpy.run_path(_PYZ_STR, run_name="__main__")\n'
)


def _validate_base_url(base_url: str) -> str:
    cleaned = str(base_url).strip().rstrip("/")
    if not cleaned:
        raise ValueError("base_url must not be empty")
    if any(ch.isspace() or ch in _UNSAFE_URL_CHARS for ch in cleaned):
        raise ValueError(f"base_url contains unsafe characters: {base_url!r}")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"base_url must be a valid http(s) URL: {base_url!r}")
    return cleaned


def build_installer_script(base_url: str, *, include_config: bool = False) -> str:
    """Build a pure-LF POSIX/Bash one-line Termux bootstrap script pointing at ``base_url``."""
    safe_base = _validate_base_url(base_url)
    quoted_base = shlex.quote(safe_base)
    shouko_shim_json = json.dumps(_SHOUKO_SHIM_SOURCE)

    # NOTE: Keep every `(?m)^\s*if\b` line strictly paired with a shell `(?m)^\s*fi\b`
    # (no embedded Python lines starting with `if `) for static shell-balance tests.
    lines: list[str] = [
        "#!/usr/bin/env bash",
        "# Potato Rejoin - One-Line Termux LAN Installer",
        "set -eu",
        "",
        f"BASE_URL={quoted_base}",
        'RAW_PREFIX="${PREFIX:-}"',
        "IS_TERMUX=0",
        'case "$RAW_PREFIX" in',
        "    *com.termux*) IS_TERMUX=1 ;;",
        "esac",
        'if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then',
        "    IS_TERMUX=1",
        "fi",
        'TERMUX_PREFIX=""',
        'if [ "$IS_TERMUX" -eq 1 ]; then',
        '    TERMUX_PREFIX="${RAW_PREFIX:-/data/data/com.termux/files/usr}"',
        'elif [ -n "$RAW_PREFIX" ]; then',
        '    TERMUX_PREFIX="$RAW_PREFIX"',
        "fi",
        'if [ -n "$TERMUX_PREFIX" ] && [ -d "${TERMUX_PREFIX}/bin" ]; then',
        '    case ":${PATH:-}:" in',
        '        *":${TERMUX_PREFIX}/bin:"*) ;;',
        '        *) export PATH="${TERMUX_PREFIX}/bin${PATH:+:${PATH}}" ;;',
        "    esac",
        "fi",
        "export TERMUX_PKG_NO_MIRROR_SELECT=1",
        "export DEBIAN_FRONTEND=noninteractive",
        'export TERM="${TERM:-xterm-256color}"',
        "",
        "IS_ROOT=0",
        'if command -v id >/dev/null 2>&1 && [ "$(id -u 2>/dev/null || printf \'1\')" = "0" ]; then',
        "    IS_ROOT=1",
        "fi",
        'if [ -z "${HOME:-}" ] || [ "${HOME:-}" = "/" ] || [ ! -d "${HOME:-}" ] || [ ! -w "${HOME:-}" ]; then',
        '    if [ "$IS_TERMUX" -eq 1 ] && [ -d "/data/data/com.termux/files/home" ] && [ -w "/data/data/com.termux/files/home" ]; then',
        '        export HOME="/data/data/com.termux/files/home"',
        "        printf '[INFO] Adjusted read-only/unset HOME -> %s\\n' \"$HOME\"",
        "    else",
        "        printf '[ERROR] HOME (%s) is not writable.\\n' \"${HOME:-unset}\" >&2",
        "        exit 1",
        "    fi",
        "fi",
        "",
        "printf '=== Potato Rejoin - Termux LAN Installer ===\\n'",
        "",
        "# 0. Reject deprecated Google Play Store Termux builds",
        'if [ "$IS_TERMUX" -eq 1 ]; then',
        '    APK_RELEASE="${TERMUX_APP__APK_RELEASE:-${TERMUX_APK_RELEASE:-unknown}}"',
        '    case "$APK_RELEASE" in',
        "        *GOOGLE_PLAY*)",
        "            printf '[ERROR] Termux Google Play build is deprecated and has broken pkg/pip repos!\\n' >&2",
        "            printf '        Please install Termux from F-Droid or GitHub Releases (termux/termux-app).\\n' >&2",
        "            exit 1",
        "            ;;",
        "    esac",
        "fi",
        "",
        "# 1. Switch broken mirror.rinarin.dev away to packages-cf.termux.dev",
        "MIRROR_REWRITTEN=0",
        'SOURCES_FILE="${TERMUX_PREFIX}/etc/apt/sources.list"',
        'if [ -n "$TERMUX_PREFIX" ] && [ -f "$SOURCES_FILE" ] && grep -qi \'rinarin\\.dev\' "$SOURCES_FILE" 2>/dev/null; then',
        "    printf '[STEP] Switching sources.list away from mirror.rinarin.dev -> packages-cf.termux.dev...\\n'",
        '    TMP_SRC="${SOURCES_FILE}.tmp.$$"',
        '    if sed \'s|https://[^[:space:]]*rinarin\\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g\' "$SOURCES_FILE" > "$TMP_SRC" && [ -s "$TMP_SRC" ]; then',
        '        mv -f "$TMP_SRC" "$SOURCES_FILE"',
        "        MIRROR_REWRITTEN=1",
        "    else",
        '        rm -f "$TMP_SRC" 2>/dev/null || true',
        "        printf '[WARN] Failed to rewrite %s; keeping original.\\n' \"$SOURCES_FILE\" >&2",
        "    fi",
        "fi",
        "",
        'if [ -n "$TERMUX_PREFIX" ] && [ -d "${TERMUX_PREFIX}/etc/apt/sources.list.d" ]; then',
        '    for listf in "${TERMUX_PREFIX}/etc/apt/sources.list.d"/*.list; do',
        '        [ -f "$listf" ] || continue',
        '        if grep -qi \'rinarin\\.dev\' "$listf" 2>/dev/null; then',
        "            printf '[STEP] Switching %s away from mirror.rinarin.dev...\\n' \"$listf\"",
        '            TMP_LIST="${listf}.tmp.$$"',
        '            if sed \'s|https://[^[:space:]]*rinarin\\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g\' "$listf" > "$TMP_LIST" && [ -s "$TMP_LIST" ]; then',
        '                mv -f "$TMP_LIST" "$listf"',
        "                MIRROR_REWRITTEN=1",
        "            else",
        '                rm -f "$TMP_LIST" 2>/dev/null || true',
        "                printf '[WARN] Failed to rewrite %s; keeping original.\\n' \"$listf\" >&2",
        "            fi",
        "        fi",
        "    done",
        "fi",
        "",
        'CHOSEN_MIRRORS="${TERMUX_PREFIX}/etc/termux/chosen_mirrors"',
        'if [ -n "$TERMUX_PREFIX" ] && { [ -L "$CHOSEN_MIRRORS" ] || [ -e "$CHOSEN_MIRRORS" ]; }; then',
        '    MIRROR_TARGET="$(readlink "$CHOSEN_MIRRORS" 2>/dev/null || true)"',
        '    if printf \'%s\' "$MIRROR_TARGET" | grep -qi \'rinarin\' || grep -qi \'rinarin\' "$CHOSEN_MIRRORS" 2>/dev/null; then',
        "        printf '[STEP] Switching chosen_mirrors away from mirror.rinarin.dev...\\n'",
        '        CF_MIRROR=""',
        '        if [ -d "${TERMUX_PREFIX}/etc/termux/mirrors" ]; then',
        '            CF_MIRROR="$(find "${TERMUX_PREFIX}/etc/termux/mirrors" -name \'*packages-cf.termux.dev*\' 2>/dev/null | head -n 1 || true)"',
        "        fi",
        '        DEFAULT_MIRROR="${TERMUX_PREFIX}/etc/termux/mirrors/default"',
        '        if [ -n "$CF_MIRROR" ] && [ -e "$CF_MIRROR" ]; then',
        '            ln -sf "$CF_MIRROR" "$CHOSEN_MIRRORS" && MIRROR_REWRITTEN=1 || true',
        '        elif [ -e "$DEFAULT_MIRROR" ]; then',
        '            ln -sf "$DEFAULT_MIRROR" "$CHOSEN_MIRRORS" && MIRROR_REWRITTEN=1 || true',
        "        else",
        '            TMP_CM="${CHOSEN_MIRRORS}.tmp.$$"',
        '            if printf \'https://packages-cf.termux.dev/apt/termux-main\\n\' > "$TMP_CM" && [ -s "$TMP_CM" ]; then',
        '                rm -f "$CHOSEN_MIRRORS" 2>/dev/null || true',
        '                mv -f "$TMP_CM" "$CHOSEN_MIRRORS" && MIRROR_REWRITTEN=1 || rm -f "$TMP_CM" 2>/dev/null || true',
        "            else",
        '                rm -f "$TMP_CM" 2>/dev/null || true',
        "            fi",
        "        fi",
        "    fi",
        "fi",
        "",
        "# 2. Fast-path health probe, else install python, curl, and openssl (pkg primary, apt-get fallback)",
        'PYTHON_BIN=""',
        "PY_VERSION_CHECKED=0",
        "PKG_HEALTHY=0",
        "PKG_UPDATED=0",
        'if [ "$IS_TERMUX" -eq 1 ]; then',
        '    PROBE_PY=""',
        '    if [ -x "${TERMUX_PREFIX}/bin/python" ]; then',
        '        PROBE_PY="${TERMUX_PREFIX}/bin/python"',
        '    elif [ -x "${TERMUX_PREFIX}/bin/python3" ]; then',
        '        PROBE_PY="${TERMUX_PREFIX}/bin/python3"',
        "    elif command -v python3 >/dev/null 2>&1; then",
        '        PROBE_PY="$(command -v python3)"',
        "    elif command -v python >/dev/null 2>&1; then",
        '        PROBE_PY="$(command -v python)"',
        "    fi",
        '    if [ -n "$PROBE_PY" ] && "$PROBE_PY" -c \'import sys, ssl, sqlite3, zipfile; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)\' >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 && curl --version >/dev/null 2>&1; then',
        "        PKG_HEALTHY=1",
        '        PYTHON_BIN="$PROBE_PY"',
        "        PY_VERSION_CHECKED=1",
        "        printf '[OK] Termux runtime healthy (python 3.10+, curl, openssl); skipping pkg install.\\n'",
        "    fi",
        '    if [ "$PKG_HEALTHY" -eq 0 ]; then',
        '        if [ "$IS_ROOT" -eq 1 ]; then',
        "            printf '[WARN] Running as root (uid=0) in Termux; skipping pkg/apt-get to preserve %s ownership.\\n' \"$TERMUX_PREFIX\" >&2",
        "        elif command -v pkg >/dev/null 2>&1; then",
        "            printf '[STEP] Updating packages and installing python + curl + openssl...\\n'",
        "            if TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg update -y </dev/null; then",
        "                PKG_UPDATED=1",
        "            fi",
        '            if [ "$PKG_UPDATED" -ne 1 ] || ! TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null; then',
        "                if command -v apt-get >/dev/null 2>&1; then",
        "                    printf '[WARN] pkg failed; falling back to apt-get...\\n'",
        '                    if [ "$PKG_UPDATED" -ne 1 ]; then',
        "                        apt-get update -y </dev/null && PKG_UPDATED=1 || true",
        "                    fi",
        '                    apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null',
        "                fi",
        "            fi",
        "        elif command -v apt-get >/dev/null 2>&1; then",
        "            printf '[STEP] Installing python, curl, and openssl via apt-get...\\n'",
        "            apt-get update -y </dev/null && PKG_UPDATED=1 || true",
        '            apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null',
        "        fi",
        "    fi",
        "fi",
        "",
        'if [ -z "$PYTHON_BIN" ]; then',
        '    if [ -n "$TERMUX_PREFIX" ] && [ -x "${TERMUX_PREFIX}/bin/python" ]; then',
        '        PYTHON_BIN="${TERMUX_PREFIX}/bin/python"',
        '    elif [ -n "$TERMUX_PREFIX" ] && [ -x "${TERMUX_PREFIX}/bin/python3" ]; then',
        '        PYTHON_BIN="${TERMUX_PREFIX}/bin/python3"',
        "    elif command -v python3 >/dev/null 2>&1; then",
        '        PYTHON_BIN="$(command -v python3)"',
        "    elif command -v python >/dev/null 2>&1; then",
        '        PYTHON_BIN="$(command -v python)"',
        "    else",
        "        printf '[ERROR] Python interpreter not found after installation.\\n' >&2",
        "        exit 1",
        "    fi",
        "fi",
        'if [ "$PY_VERSION_CHECKED" -eq 0 ]; then',
        '    if ! "$PYTHON_BIN" -c \'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)\'; then',
        "        printf '[ERROR] Potato Rejoin requires Python 3.10+ (found %s).\\n' \"$(\"$PYTHON_BIN\" --version 2>&1 || true)\" >&2",
        "        exit 1",
        "    fi",
        "fi",
        "",
        "# 3. Request Termux storage permission if ~/storage/shared is missing",
        'if [ "$IS_ROOT" -eq 0 ] && [ ! -d "$HOME/storage/shared" ] && command -v termux-setup-storage >/dev/null 2>&1; then',
        "    printf '[STEP] Running termux-setup-storage...\\n'",
        "    termux-setup-storage || true",
        "fi",
        "",
        "_download_file() {",
        '    _dl_url="$1"',
        '    _dl_dest="$2"',
        "    _dl_ok=0",
        '    _dl_err="${_dl_dest}.err"',
        '    : > "$_dl_err" 2>/dev/null || true',
        "    if command -v curl >/dev/null 2>&1; then",
        '        if curl -fsSL --connect-timeout 10 --max-time 60 "$_dl_url" -o "$_dl_dest" 2>>"$_dl_err"; then',
        "            _dl_ok=1",
        "        else",
        '            rm -f "$_dl_dest" 2>/dev/null || true',
        "        fi",
        "    fi",
        '    if [ "$_dl_ok" -ne 1 ] && command -v wget >/dev/null 2>&1; then',
        '        if wget -q -T 30 -O "$_dl_dest" "$_dl_url" 2>>"$_dl_err"; then',
        "            _dl_ok=1",
        "        else",
        '            rm -f "$_dl_dest" 2>/dev/null || true',
        "        fi",
        "    fi",
        '    if [ "$_dl_ok" -ne 1 ]; then',
        '        if "$PYTHON_BIN" -c \'import shutil, sys, urllib.request; r = urllib.request.urlopen(sys.argv[1], timeout=60); out = open(sys.argv[2], "wb"); shutil.copyfileobj(r, out); out.close(); r.close()\' "$_dl_url" "$_dl_dest" 2>>"$_dl_err"; then',
        "            _dl_ok=1",
        "        else",
        '            rm -f "$_dl_dest" 2>/dev/null || true',
        "        fi",
        "    fi",
        '    if [ "$_dl_ok" -ne 1 ] || [ ! -s "$_dl_dest" ]; then',
        '        rm -f "$_dl_dest" 2>/dev/null || true',
        '        if [ -s "$_dl_err" ]; then',
        '            tail -n 4 "$_dl_err" >&2 || true',
        "        fi",
        '        rm -f "$_dl_err" 2>/dev/null || true',
        "        return 1",
        "    fi",
        '    rm -f "$_dl_err" 2>/dev/null || true',
        "    return 0",
        "}",
        "",
        "# 4. Download potato-rejoin.pyz -> ~/potato-rejoin.pyz (sequential curl -> wget -> urllib + zip validation)",
        'PYZ_TARGET="$HOME/potato-rejoin.pyz"',
        'PYZ_TMP="$HOME/.potato-rejoin.pyz.tmp.$$"',
        'trap \'rm -f "$PYZ_TMP" "${PYZ_TMP}.err" 2>/dev/null || true\' EXIT',
        'printf \'[STEP] Downloading %s/potato-rejoin.pyz -> %s...\\n\' "$BASE_URL" "$PYZ_TARGET"',
        'if ! _download_file "${BASE_URL}/potato-rejoin.pyz" "$PYZ_TMP"; then',
        "    printf '[ERROR] Failed to download %s/potato-rejoin.pyz\\n' \"$BASE_URL\" >&2",
        "    exit 1",
        "fi",
        'if ! "$PYTHON_BIN" -c \'import sys, zipfile; raise SystemExit(0 if zipfile.is_zipfile(sys.argv[1]) else 1)\' "$PYZ_TMP"; then',
        '    rm -f "$PYZ_TMP" 2>/dev/null || true',
        "    printf '[ERROR] Downloaded artifact is not a valid potato-rejoin.pyz archive.\\n' >&2",
        "    exit 1",
        "fi",
        'if [ -f "$PYZ_TARGET" ] && command -v cmp >/dev/null 2>&1 && cmp -s "$PYZ_TMP" "$PYZ_TARGET" 2>/dev/null; then',
        '    rm -f "$PYZ_TMP" 2>/dev/null || true',
        "    printf '[OK] Up-to-date %s (unchanged)\\n' \"$PYZ_TARGET\"",
        "else",
        '    mv -f "$PYZ_TMP" "$PYZ_TARGET"',
        "fi",
        'chmod 755 "$PYZ_TARGET" 2>/dev/null || true',
        "",
        "# 4b. Mirror potato-rejoin.pyz to Android Download dir when writable",
        'DL_DIR=""',
        'for cand_dir in "/sdcard/Download" "/storage/emulated/0/Download" "$HOME/storage/downloads"; do',
        '    if [ -d "$cand_dir" ] && [ -w "$cand_dir" ]; then',
        '        DL_DIR="$cand_dir"',
        "        break",
        "    fi",
        "done",
        'if [ -n "$DL_DIR" ]; then',
        '    DL_PYZ="${DL_DIR}/potato-rejoin.pyz"',
        '    if [ -f "$DL_PYZ" ] && command -v cmp >/dev/null 2>&1 && cmp -s "$PYZ_TARGET" "$DL_PYZ" 2>/dev/null; then',
        "        printf '[OK] Up-to-date %s (unchanged)\\n' \"$DL_PYZ\"",
        "    else",
        '        DL_PYZ_TMP="${DL_DIR}/.potato-rejoin.pyz.tmp.$$"',
        '        if cp -f "$PYZ_TARGET" "$DL_PYZ_TMP" 2>/dev/null && mv -f "$DL_PYZ_TMP" "$DL_PYZ" 2>/dev/null; then',
        '            chmod 644 "$DL_PYZ" 2>/dev/null || true',
        "            printf '[OK] Copied %s\\n' \"$DL_PYZ\"",
        "        else",
        '            rm -f "$DL_PYZ_TMP" 2>/dev/null || true',
        "        fi",
        "    fi",
        "fi",
        "",
    ]

    if include_config:
        lines.extend(
            [
                "# 5. Download sanitized config.json if ~/config.json does not exist yet",
                'CFG_TARGET="$HOME/config.json"',
                'if [ ! -e "$CFG_TARGET" ]; then',
                '    CFG_TMP="$HOME/.config.json.tmp.$$"',
                '    printf \'[STEP] Downloading %s/config.json -> %s...\\n\' "$BASE_URL" "$CFG_TARGET"',
                '    if ! _download_file "${BASE_URL}/config.json" "$CFG_TMP"; then',
                "        printf '[ERROR] Failed to download %s/config.json\\n' \"$BASE_URL\" >&2",
                "        exit 1",
                "    fi",
                '    if ! "$PYTHON_BIN" -c \'import json, sys; json.load(open(sys.argv[1], "r", encoding="utf-8"))\' "$CFG_TMP" >/dev/null 2>&1; then',
                '        rm -f "$CFG_TMP" 2>/dev/null || true',
                "        printf '[ERROR] Downloaded config.json is not valid JSON.\\n' >&2",
                "        exit 1",
                "    fi",
                '    mv -f "$CFG_TMP" "$CFG_TARGET"',
                '    chmod 600 "$CFG_TARGET" 2>/dev/null || true',
                "else",
                '    printf \'[INFO] Existing %s found; keeping it untouched.\\n\' "$CFG_TARGET"',
                "fi",
                "",
            ]
        )

    lines.extend(
        [
            "# 6. Detect Root (tsu / real Android su, skipping Termux stub) or Shizuku pair",
            "HAS_SU=0",
            'SHIZUKU_DIR=""',
            'PATH_TSU="$(command -v tsu 2>/dev/null || true)"',
            'if [ -n "$PATH_TSU" ] && [ -x "$PATH_TSU" ] && ! grep -q \'No superuser binary\' "$PATH_TSU" 2>/dev/null; then',
            "    HAS_SU=1",
            "else",
            '    PATH_SU="$(command -v su 2>/dev/null || true)"',
            '    for su_cand in "$PATH_SU" /system/bin/su /system/xbin/su /sbin/su /debug_ramdisk/su /su/bin/su /vendor/bin/su /system_ext/bin/su /product/bin/su /odm/bin/su /data/adb/ksu/bin/su /data/adb/ap/bin/su /data/adb/magisk/su /data/local/bin/su /data/local/xbin/su /data/local/tmp/su /system/xbin/daemonsu /system/bin/.ext/.su /system/bin/failsafe/su; do',
            '        [ -n "$su_cand" ] && [ -x "$su_cand" ] || continue',
            '        if [ -f "$su_cand" ] && grep -q \'No su program found\' "$su_cand" 2>/dev/null; then',
            "            continue",
            "        fi",
            "        HAS_SU=1",
            "        break",
            "    done",
            "fi",
            'if [ "$HAS_SU" -eq 0 ]; then',
            '    for cand in "${DL_DIR:-/sdcard/Download}" "/sdcard/Download" "/storage/emulated/0/Download" "$HOME/storage/downloads"; do',
            '        if [ -f "${cand}/rish" ] && [ -f "${cand}/rish_shizuku.dex" ]; then',
            '            SHIZUKU_DIR="$cand"',
            "            break",
            "        fi",
            "    done",
            "fi",
            "",
            "# 7. Single Python invocation: install ez/prj/potato/shouko wrappers, shouko.py shim, and optional Shizuku rish",
            "printf '[STEP] Installing ez / prj / potato / shouko commands and Termux:Widget shortcut...\\n'",
            'PYTHONPATH="$PYZ_TARGET${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON_BIN" - "$PYZ_TARGET" "$TERMUX_PREFIX" "$DL_DIR" "$SHIZUKU_DIR" <<\'PYEOF\'',
            "import os, shlex, shutil, sys",
            "from pathlib import Path",
            "pyz = Path(sys.argv[1]).resolve()",
            "prefix = sys.argv[2].strip() if len(sys.argv) > 2 else ''",
            "dl_dir = sys.argv[3].strip() if len(sys.argv) > 3 else ''",
            "shizuku_dir = sys.argv[4].strip() if len(sys.argv) > 4 else ''",
            'bin_dir = (Path(prefix) / "bin") if prefix else None',
            "def _best_effort_chmod(path_obj, mode):",
            "    try:",
            '        (os.name != "nt") and os.chmod(path_obj, mode)',
            "    except OSError:",
            "        pass",
            "def _safe_unlink(path_obj):",
            "    try:",
            "        path_obj.unlink()",
            "    except OSError:",
            "        pass",
            "def _install_shortcuts():",
            "    from potato_rejoin.termux_menu import install_termux_shortcut_and_alias",
            '    py_cands = ([str(Path(prefix) / "bin" / "python"), str(Path(prefix) / "bin" / "python3")] if prefix else []) + [sys.executable, shutil.which("python"), shutil.which("python3")]',
            '    py_bin = next((p for p in py_cands if p and os.path.isfile(p)), None) or sys.executable',
            '    cmd = f"{shlex.quote(py_bin)} {shlex.quote(str(pyz))}"',
            "    try:",
            "        res = install_termux_shortcut_and_alias(command_hint=cmd, bin_dir=bin_dir)",
            "    except TypeError:",
            "        res = install_termux_shortcut_and_alias(command_hint=cmd)",
            '    wrappers = list(res.get("bin_wrappers") or []) + ([str(res["shouko_wrapper"])] if res.get("shouko_wrapper") else []) + ([str(res["ez_wrapper"])] if res.get("ez_wrapper") else [])',
            "    def _maybe_write_ez():",
            '        ez_p = bin_dir / "ez"',
            '        body = f"#!/usr/bin/env sh\\nexec {cmd} simple \\"$@\\"\\n".encode("utf-8")',
            '        bin_dir.mkdir(parents=True, exist_ok=True)',
            '        tmp_p = bin_dir / f".ez.tmp.{os.getpid()}"',
            '        unchanged = ez_p.is_file() and ez_p.read_bytes() == body',
            "        try:",
            "            unchanged or (tmp_p.write_bytes(body), os.replace(tmp_p, ez_p), _best_effort_chmod(ez_p, 0o755))",
            "        except OSError:",
            "            _safe_unlink(tmp_p)",
            "            raise",
            "        wrappers.append(str(ez_p))",
            "    try:",
            '        (bin_dir is not None and not any(Path(w).name == "ez" for w in wrappers)) and _maybe_write_ez()',
            "    except OSError:",
            "        pass",
            '    print("[OK] Commands:", wrappers or res.get("aliases") or [])',
            '    print("[OK] Shortcut:", res.get("shortcut_path"))',
            "try:",
            "    _install_shortcuts()",
            "except Exception as exc:",
            '    print(f"[WARN] Shortcut/wrapper step failed ({exc}); you can run Menu 11 -> 3 later.", file=sys.stderr)',
            f"_shim_bytes = ({shouko_shim_json}).encode('utf-8')",
            "def _write_shim():",
            '    shim_p = Path(dl_dir) / "shouko.py"',
            '    tmp_p = Path(dl_dir) / f".shouko.py.tmp.{os.getpid()}"',
            '    unchanged = shim_p.is_file() and shim_p.read_bytes() == _shim_bytes',
            "    try:",
            "        unchanged or (tmp_p.write_bytes(_shim_bytes), os.replace(tmp_p, shim_p), _best_effort_chmod(shim_p, 0o644))",
            "    except OSError:",
            "        _safe_unlink(tmp_p)",
            "        raise",
            '    print(f"[OK] Up-to-date {shim_p} (unchanged)" if unchanged else f"[OK] Installed {shim_p}")',
            "try:",
            "    bool(dl_dir) and _write_shim()",
            "except OSError:",
            "    pass",
            "def _setup_shizuku():",
            "    from potato_rejoin.termux_menu import setup_shizuku_pair_in_termux",
            '    print(f"[STEP] Configuring Shizuku rish + rish_shizuku.dex from {shizuku_dir}...")',
            "    try:",
            "        s_res = setup_shizuku_pair_in_termux(shizuku_dir, bin_dir=bin_dir)",
            "    except TypeError:",
            "        s_res = setup_shizuku_pair_in_termux(shizuku_dir)",
            '    print("[OK] Shizuku rish ready:", s_res.get("rish_path"), s_res.get("dex_mode"))',
            "try:",
            "    bool(shizuku_dir) and _setup_shizuku()",
            "except Exception as exc:",
            '    print(f"[WARN] Shizuku setup skipped ({exc}); run Menu 9 -> 6 later.")',
            "PYEOF",
            "",
            "# 8. Root (tsu) or Non-Root Shizuku hint",
            'if [ "$HAS_SU" -eq 1 ]; then',
            "    printf '[INFO] Root (su/tsu) detected.\\n'",
            "    if ! command -v tsu >/dev/null 2>&1; then",
            '        if [ "$IS_TERMUX" -eq 1 ] && [ "$IS_ROOT" -eq 0 ] && command -v pkg >/dev/null 2>&1; then',
            '            if [ "$PKG_UPDATED" -eq 0 ] && [ "$MIRROR_REWRITTEN" -eq 1 ]; then',
            "                TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg update -y </dev/null || true",
            "            fi",
            "            printf '[STEP] Installing tsu for Termux Root access...\\n'",
            "            TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::=\"--force-confdef\" -o Dpkg::Options::=\"--force-confold\" tsu </dev/null || printf '[INFO] Note: run \"pkg install -y tsu\" if you need Root wrapper tsu.\\n'",
            "        else",
            "            printf '[INFO] Note: run \"pkg install -y tsu\" in Termux for Root wrapper tsu.\\n'",
            "        fi",
            "    else",
            "        printf '[OK] tsu is already installed.\\n'",
            "    fi",
            'elif [ -z "$SHIZUKU_DIR" ]; then',
            "    printf '[INFO] Shizuku pair not found in /sdcard/Download; for Non-Root export rish + rish_shizuku.dex and run Menu 9 -> 6.\\n'",
            "fi",
            "",
            "# 9. Launch Potato Rejoin immediately if attached to a TTY",
            "printf '\\n=== Potato Rejoin Installed ===\\n'",
            'printf "  ez             -> Simple 6-option menu (potato-rejoin simple)\\n"',
            'printf "  prj / potato   -> Main menu (or: potato-rejoin)\\n"',
            'printf "  shouko         -> Shouko menu [1..20]\\n"',
            "if [ -t 0 ] || [ -t 1 ]; then",
            "    if ( : < /dev/tty ) 2>/dev/null; then",
            '        exec "$PYTHON_BIN" "$PYZ_TARGET" simple < /dev/tty',
            "    fi",
            "fi",
            "",
        ]
    )
    script = "\n".join(lines).replace("\r\n", "\n")
    return script


class _TermuxInstallerThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[BaseHTTPRequestHandler],
        owner: "TermuxLanInstallerServer",
    ) -> None:
        self.owner = owner
        super().__init__(server_address, request_handler_class)


class _TermuxInstallerRequestHandler(BaseHTTPRequestHandler):
    server: _TermuxInstallerThreadingHTTPServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        if self.server.owner.quiet:
            return
        client = self.client_address[0] if self.client_address else "-"
        print(f"[LAN] {client} - {format % args}", flush=True)

    def _request_base_url(self) -> str:
        host_header = str(self.headers.get("Host") or "").strip()
        if host_header and _SAFE_HOST_HEADER_RE.match(host_header):
            return f"http://{host_header}"
        return self.server.owner.base_url

    def _send_bytes(
        self,
        status: HTTPStatus,
        body: bytes,
        *,
        content_type: str,
        extra_headers: Optional[Mapping[str, str]] = None,
        head_only: bool = False,
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only and body:
            self.wfile.write(body)

    def _handle_request(self, *, head_only: bool = False) -> None:
        path = urllib.parse.urlsplit(self.path).path
        owner = self.server.owner
        req_base = self._request_base_url()

        if path == "/":
            one_liner = f"curl -fsSL {req_base}/go -o ~/p.sh && bash ~/p.sh"
            fallback_cmd = f"pkg install -y curl && {one_liner}"
            cfg_note = (
                "/config.json (sanitized; secrets stripped)"
                if owner.has_config
                else "disabled (pass --config <path> to enable /config.json)"
            )
            summary = (
                "Potato Rejoin - 1-Line Termux LAN Installer\n"
                "===========================================\n\n"
                "Paste this 1-line command in Termux on Wi-Fi:\n"
                f"  {one_liner}\n\n"
                "If curl is not installed yet:\n"
                f"  {fallback_cmd}\n\n"
                "Endpoints:\n"
                "  GET /                  This summary\n"
                "  GET /go                Termux installer script (LF bash/sh)\n"
                "  GET /install.sh        Alias for /go\n"
                "  GET /potato-rejoin.pyz Standalone Potato Rejoin zipapp\n"
                f"  GET /config.json       {cfg_note}\n"
            ).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                summary,
                content_type="text/plain; charset=utf-8",
                head_only=head_only,
            )
            return

        if path in ("/go", "/install.sh"):
            script_bytes = build_installer_script(
                req_base,
                include_config=owner.has_config,
            ).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                script_bytes,
                content_type="text/x-shellscript; charset=utf-8",
                head_only=head_only,
            )
            return

        if path == "/potato-rejoin.pyz":
            pyz_path = ensure_zipapp(owner.project_root)
            pyz_bytes = pyz_path.read_bytes()
            self._send_bytes(
                HTTPStatus.OK,
                pyz_bytes,
                content_type="application/octet-stream",
                extra_headers={
                    "Content-Disposition": 'attachment; filename="potato-rejoin.pyz"'
                },
                head_only=head_only,
            )
            return

        if path == "/config.json":
            if owner.sanitized_config_bytes is None:
                err = json.dumps(
                    {"error": "No --config file was configured on the server."}
                ).encode("utf-8")
                self._send_bytes(
                    HTTPStatus.NOT_FOUND,
                    err,
                    content_type="application/json; charset=utf-8",
                    head_only=head_only,
                )
                return
            self._send_bytes(
                HTTPStatus.OK,
                owner.sanitized_config_bytes,
                content_type="application/json; charset=utf-8",
                head_only=head_only,
            )
            return

        err = json.dumps({"error": f"Not found: {path}"}).encode("utf-8")
        self._send_bytes(
            HTTPStatus.NOT_FOUND,
            err,
            content_type="application/json; charset=utf-8",
            head_only=head_only,
        )

    def do_GET(self) -> None:
        self._handle_request(head_only=False)

    def do_HEAD(self) -> None:
        self._handle_request(head_only=True)


class TermuxLanInstallerServer:
    """Lifecycle wrapper around ``ThreadingHTTPServer`` for Termux LAN installation."""

    def __init__(
        self,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        config_path: Optional[str | Path] = None,
        project_root: Optional[str | Path] = None,
        advertise_host: Optional[str] = None,
        rebuild_zipapp: bool = False,
        quiet: bool = False,
    ) -> None:
        if not isinstance(port, int) or isinstance(port, bool) or port < 0 or port > 65535:
            raise ValueError(f"port must be an integer in 0..65535, got {port!r}")

        self.project_root = _ensure_import_paths(
            Path(project_root) if project_root is not None else None
        )
        self.zipapp_path = ensure_zipapp(self.project_root, rebuild=rebuild_zipapp)
        self.config_path = Path(config_path).resolve() if config_path is not None else None
        self.sanitized_config_bytes: Optional[bytes] = (
            load_sanitized_config_bytes(self.config_path)
            if self.config_path is not None
            else None
        )
        self.quiet = bool(quiet)

        bind_host = str(host).strip() or DEFAULT_HOST
        if advertise_host is not None and str(advertise_host).strip():
            self.advertise_host = str(advertise_host).strip()
        elif bind_host not in ("0.0.0.0", "::", ""):
            self.advertise_host = bind_host
        else:
            self.advertise_host = detect_lan_ipv4()

        self._httpd = _TermuxInstallerThreadingHTTPServer(
            (bind_host, int(port)),
            _TermuxInstallerRequestHandler,
            self,
        )
        self._thread: Optional[threading.Thread] = None
        self._closed = False

    @property
    def host(self) -> str:
        return str(self._httpd.server_address[0])

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def has_config(self) -> bool:
        return self.sanitized_config_bytes is not None

    @property
    def base_url(self) -> str:
        return f"http://{_format_url_host(self.advertise_host)}:{self.port}"

    def one_line_command(self) -> str:
        return f"curl -fsSL {self.base_url}/go -o ~/p.sh && bash ~/p.sh"

    def fallback_command(self) -> str:
        return f"pkg install -y curl && {self.one_line_command()}"

    def format_banner(self) -> str:
        pyz_size = self.zipapp_path.stat().st_size if self.zipapp_path.is_file() else 0
        cfg_line = (
            f"Config    : {self.config_path} (sanitized -> /config.json)"
            if self.config_path is not None
            else "Config    : none (pass --config <path> to also provision ~/config.json)"
        )
        lines = [
            "======================================================================",
            "  Potato Rejoin - 1-Line Termux LAN Installer Server",
            "======================================================================",
            f"Listening : http://{_format_url_host(self.host)}:{self.port}",
            f"LAN URL   : {self.base_url}",
            f"Zipapp    : {self.zipapp_path} ({pyz_size} bytes)",
            cfg_line,
            "",
            "Paste this EXACT 1-line command in Termux on any phone on Wi-Fi:",
            f"  {self.one_line_command()}",
            "",
            "Fallback if Termux does not have curl installed yet:",
            f"  {self.fallback_command()}",
            "",
            "Press Ctrl+C to stop the server.",
            "======================================================================",
        ]
        return "\n".join(lines)

    def start(self, *, background: bool = True) -> None:
        if self._closed:
            raise RuntimeError("Cannot restart a closed TermuxLanInstallerServer")
        if not background:
            self._httpd.serve_forever()
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="potato-termux-lan-server",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._httpd.shutdown()
        except Exception:
            pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def __enter__(self) -> "TermuxLanInstallerServer":
        self.start(background=True)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="serve_termux.py",
        description=(
            "Host a zero-dependency LAN HTTP installer so any Android Termux phone "
            "on Wi-Fi can install Potato Rejoin with a single curl command."
        ),
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Bind address (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"HTTP listen port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Optional config.json path to serve (validated and stripped of inline secrets)",
    )
    parser.add_argument(
        "--project-root",
        default=None,
        help="Optional project root directory containing src/, scripts/, and dist/",
    )
    parser.add_argument(
        "--advertise-host",
        default=None,
        help="Optional LAN IP/hostname override shown in the 1-line Termux command",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Force rebuilding dist/potato-rejoin.pyz on startup",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress per-request HTTP access logs",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        server = TermuxLanInstallerServer(
            host=args.host,
            port=args.port,
            config_path=args.config,
            project_root=args.project_root,
            advertise_host=args.advertise_host,
            rebuild_zipapp=args.rebuild,
            quiet=args.quiet,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"[ERROR] Failed to start Termux LAN installer: {exc}", file=sys.stderr)
        return 1

    print(server.format_banner(), flush=True)
    try:
        server.start(background=False)
    except KeyboardInterrupt:
        print("\n[INFO] Stopping Termux LAN installer...", flush=True)
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
