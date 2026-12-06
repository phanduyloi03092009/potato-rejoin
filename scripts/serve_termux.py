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

    lines: list[str] = [
        "#!/usr/bin/env bash",
        "# Potato Rejoin - One-Line Termux LAN Installer",
        "set -eu",
        "",
        f"BASE_URL={quoted_base}",
        'TERMUX_PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"',
        "export TERMUX_PKG_NO_MIRROR_SELECT=1",
        "export DEBIAN_FRONTEND=noninteractive",
        "",
        "printf '=== Potato Rejoin - Termux LAN Installer ===\\n'",
        "",
        "# 1. Switch broken mirror.rinarin.dev away to packages-cf.termux.dev",
        'SOURCES_FILE="${TERMUX_PREFIX}/etc/apt/sources.list"',
        'if [ -f "$SOURCES_FILE" ] && grep -qi \'rinarin\\.dev\' "$SOURCES_FILE" 2>/dev/null; then',
        "    printf '[STEP] Switching sources.list away from mirror.rinarin.dev -> packages-cf.termux.dev...\\n'",
        '    TMP_SRC="${SOURCES_FILE}.tmp.$$"',
        '    sed \'s|https://[^[:space:]]*rinarin\\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g\' "$SOURCES_FILE" > "$TMP_SRC"',
        '    mv -f "$TMP_SRC" "$SOURCES_FILE"',
        "fi",
        "",
        'if [ -d "${TERMUX_PREFIX}/etc/apt/sources.list.d" ]; then',
        '    for listf in "${TERMUX_PREFIX}/etc/apt/sources.list.d"/*.list; do',
        '        [ -f "$listf" ] || continue',
        '        if grep -qi \'rinarin\\.dev\' "$listf" 2>/dev/null; then',
        "            printf '[STEP] Switching %s away from mirror.rinarin.dev...\\n' \"$listf\"",
        '            TMP_LIST="${listf}.tmp.$$"',
        '            sed \'s|https://[^[:space:]]*rinarin\\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g\' "$listf" > "$TMP_LIST"',
        '            mv -f "$TMP_LIST" "$listf"',
        "        fi",
        "    done",
        "fi",
        "",
        'CHOSEN_MIRRORS="${TERMUX_PREFIX}/etc/termux/chosen_mirrors"',
        'if [ -L "$CHOSEN_MIRRORS" ] || [ -e "$CHOSEN_MIRRORS" ]; then',
        '    MIRROR_TARGET="$(readlink "$CHOSEN_MIRRORS" 2>/dev/null || true)"',
        '    if printf \'%s\' "$MIRROR_TARGET" | grep -qi \'rinarin\' || grep -qi \'rinarin\' "$CHOSEN_MIRRORS" 2>/dev/null; then',
        "        printf '[STEP] Switching chosen_mirrors away from mirror.rinarin.dev...\\n'",
        '        CF_MIRROR=""',
        '        if [ -d "${TERMUX_PREFIX}/etc/termux/mirrors" ]; then',
        '            CF_MIRROR="$(find "${TERMUX_PREFIX}/etc/termux/mirrors" -name \'*packages-cf.termux.dev*\' 2>/dev/null | head -n 1 || true)"',
        "        fi",
        '        DEFAULT_MIRROR="${TERMUX_PREFIX}/etc/termux/mirrors/default"',
        '        if [ -n "$CF_MIRROR" ] && [ -e "$CF_MIRROR" ]; then',
        '            ln -sf "$CF_MIRROR" "$CHOSEN_MIRRORS"',
        '        elif [ -e "$DEFAULT_MIRROR" ]; then',
        '            ln -sf "$DEFAULT_MIRROR" "$CHOSEN_MIRRORS"',
        "        else",
        '            rm -f "$CHOSEN_MIRRORS"',
        "            printf 'https://packages-cf.termux.dev/apt/termux-main\\n' > \"$CHOSEN_MIRRORS\"",
        "        fi",
        "    fi",
        "fi",
        "",
        "# 2. Install python, curl, and openssl (pkg primary, apt-get fallback)",
        "if command -v pkg >/dev/null 2>&1; then",
        "    printf '[STEP] Updating packages and installing python + curl + openssl...\\n'",
        '    if ! (TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg update -y </dev/null && TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null); then',
        "        if command -v apt-get >/dev/null 2>&1; then",
        "            printf '[WARN] pkg failed; falling back to apt-get...\\n'",
        "            apt-get update -y </dev/null || true",
        '            apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null',
        "        fi",
        "    fi",
        "elif command -v apt-get >/dev/null 2>&1; then",
        "    printf '[STEP] Installing python, curl, and openssl via apt-get...\\n'",
        "    apt-get update -y </dev/null || true",
        '    apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null',
        "fi",
        "",
        'PYTHON_BIN=""',
        'if [ -x "${TERMUX_PREFIX}/bin/python" ]; then',
        '    PYTHON_BIN="${TERMUX_PREFIX}/bin/python"',
        "elif command -v python >/dev/null 2>&1; then",
        '    PYTHON_BIN="$(command -v python)"',
        "elif command -v python3 >/dev/null 2>&1; then",
        '    PYTHON_BIN="$(command -v python3)"',
        "else",
        "    printf '[ERROR] Python interpreter not found after installation.\\n' >&2",
        "    exit 1",
        "fi",
        "",
        "# 3. Request Termux storage permission if ~/storage/shared is missing",
        'if [ ! -d "$HOME/storage/shared" ] && command -v termux-setup-storage >/dev/null 2>&1; then',
        "    printf '[STEP] Running termux-setup-storage...\\n'",
        "    termux-setup-storage || true",
        "fi",
        "",
        "# 4. Download potato-rejoin.pyz -> ~/potato-rejoin.pyz",
        'PYZ_TARGET="$HOME/potato-rejoin.pyz"',
        'PYZ_TMP="$HOME/.potato-rejoin.pyz.tmp.$$"',
        'printf \'[STEP] Downloading %s/potato-rejoin.pyz -> %s...\\n\' "$BASE_URL" "$PYZ_TARGET"',
        "if command -v curl >/dev/null 2>&1; then",
        '    curl -fsSL "${BASE_URL}/potato-rejoin.pyz" -o "$PYZ_TMP"',
        "elif command -v wget >/dev/null 2>&1; then",
        '    wget -qO "$PYZ_TMP" "${BASE_URL}/potato-rejoin.pyz"',
        "else",
        '    "$PYTHON_BIN" -c \'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])\' "${BASE_URL}/potato-rejoin.pyz" "$PYZ_TMP"',
        "fi",
        'mv -f "$PYZ_TMP" "$PYZ_TARGET"',
        'chmod 755 "$PYZ_TARGET" || true',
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
                "    if command -v curl >/dev/null 2>&1; then",
                '        curl -fsSL "${BASE_URL}/config.json" -o "$CFG_TMP"',
                "    elif command -v wget >/dev/null 2>&1; then",
                '        wget -qO "$CFG_TMP" "${BASE_URL}/config.json"',
                "    else",
                '        "$PYTHON_BIN" -c \'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])\' "${BASE_URL}/config.json" "$CFG_TMP"',
                "    fi",
                '    mv -f "$CFG_TMP" "$CFG_TARGET"',
                '    chmod 600 "$CFG_TARGET" || true',
                "else",
                '    printf \'[INFO] Existing %s found; keeping it untouched.\\n\' "$CFG_TARGET"',
                "fi",
                "",
            ]
        )

    lines.extend(
        [
            "# 6. Install prj / potato / shouko global wrappers, ~/.bashrc aliases, and Termux:Widget shortcut",
            "printf '[STEP] Installing prj / potato / shouko commands and Termux:Widget shortcut...\\n'",
            'PYTHONPATH="$PYZ_TARGET${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON_BIN" -c \'',
            "import os, shlex, shutil, sys",
            "from pathlib import Path",
            "from potato_rejoin.termux_menu import install_termux_shortcut_and_alias",
            'pyz = Path.home() / "potato-rejoin.pyz"',
            'prefix = os.environ.get("PREFIX", "").strip()',
            'py_cands = ([str(Path(prefix) / "bin" / "python"), str(Path(prefix) / "bin" / "python3")] if prefix else []) + [shutil.which("python"), shutil.which("python3"), sys.executable]',
            'py_bin = next((p for p in py_cands if p and os.path.isfile(p)), None) or shutil.which("python") or shutil.which("python3") or sys.executable',
            'cmd = f"{shlex.quote(py_bin)} {shlex.quote(str(pyz))}"',
            'bin_dir = (Path(prefix) / "bin") if prefix else None',
            "try:",
            "    res = install_termux_shortcut_and_alias(command_hint=cmd, bin_dir=bin_dir)",
            "except TypeError:",
            "    res = install_termux_shortcut_and_alias(command_hint=cmd)",
            'wrappers = list(res.get("bin_wrappers") or []) + ([str(res["shouko_wrapper"])] if res.get("shouko_wrapper") else [])',
            'print("[OK] Commands:", wrappers or res.get("aliases") or [])',
            'print("[OK] Shortcut:", res.get("shortcut_path"))',
            "'",
            "",
            "# 7. Root (tsu) or Non-Root Shizuku (rish + rish_shizuku.dex) helper",
            "if command -v su >/dev/null 2>&1; then",
            "    printf '[INFO] Root (su) detected.\\n'",
            "    if ! command -v tsu >/dev/null 2>&1; then",
            "        if command -v pkg >/dev/null 2>&1; then",
            "            printf '[STEP] Installing tsu for Termux Root access...\\n'",
            "            TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::=\"--force-confdef\" -o Dpkg::Options::=\"--force-confold\" tsu </dev/null || printf '[INFO] Note: run \"pkg install -y tsu\" if you need Root wrapper tsu.\\n'",
            "        else",
            "            printf '[INFO] Note: run \"pkg install -y tsu\" in Termux for Root wrapper tsu.\\n'",
            "        fi",
            "    else",
            "        printf '[OK] tsu is already installed.\\n'",
            "    fi",
            "else",
            '    SHIZUKU_DIR=""',
            '    for cand in "/sdcard/Download" "/storage/emulated/0/Download" "$HOME/storage/downloads"; do',
            '        if [ -f "${cand}/rish" ] && [ -f "${cand}/rish_shizuku.dex" ]; then',
            '            SHIZUKU_DIR="$cand"',
            "            break",
            "        fi",
            "    done",
            '    if [ -n "$SHIZUKU_DIR" ]; then',
            '        printf \'[STEP] Configuring Shizuku rish + rish_shizuku.dex from %s...\\n\' "$SHIZUKU_DIR"',
            '        PYTHONPATH="$PYZ_TARGET${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON_BIN" -c \'',
            "import sys",
            "from potato_rejoin.termux_menu import setup_shizuku_pair_in_termux",
            "res = setup_shizuku_pair_in_termux(sys.argv[1])",
            'print("[OK] Shizuku rish ready:", res.get("rish_path"), res.get("dex_mode"))',
            '\' "$SHIZUKU_DIR" || printf \'[WARN] Shizuku setup skipped; run Menu 9 -> 6 later.\\n\'',
            "    else",
            "        printf '[INFO] Shizuku pair not found in /sdcard/Download; for Non-Root export rish + rish_shizuku.dex and run Menu 9 -> 6.\\n'",
            "    fi",
            "fi",
            "",
            "# 8. Launch Potato Rejoin immediately if attached to a TTY",
            "printf '\\n=== Potato Rejoin Installed ===\\n'",
            'printf "Run \'prj\', \'potato\', or \'shouko\' to open the menu!\\n"',
            "if [ -t 0 ] || [ -t 1 ]; then",
            "    if ( : < /dev/tty ) 2>/dev/null; then",
            '        exec "$PYTHON_BIN" "$PYZ_TARGET" < /dev/tty',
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
        return f"http://{self.advertise_host}:{self.port}"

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
            f"Listening : http://{self.host}:{self.port}",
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
