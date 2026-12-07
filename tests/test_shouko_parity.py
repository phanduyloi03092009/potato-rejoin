"""Comprehensive deterministic tests for Shouko Rejoin full parity across models,
config, parsers, backends, launcher, optimizer, cookie_vault, WatchdogEngine,
responsive TUI, Termux wrappers/LF checks, Shouko interactive menu [1..20], and CLI.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest import mock
import urllib.request

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import potato_rejoin
from potato_rejoin import (
    AccountProfile,
    BackendMode,
    CheckMethod,
    CookieLogoutResult,
    DetectionEvent,
    JoinMode,
    OptimizerConfig,
    PotatoConfig,
    WatchdogEngine,
    config_from_dict,
    config_to_dict,
    default_example_config,
    encode_png_rgba,
    fix_login_cookie,
    get_android_id,
    get_system_memory_percent,
    install_termux_shortcut_and_alias,
    load_config,
    logout_cookie,
    parse_meminfo_percent,
    run_quick_setup_wizard,
    run_shouko_menu,
    save_config,
    set_android_id,
    set_freeform_multi_window,
    validate_config,
)
from potato_rejoin import cli as potato_cli
from potato_rejoin import termux_menu
from potato_rejoin.backends import (
    AdbBackend,
    CommandResult,
    MockBackend,
    PrivilegeBackend,
    ShizukuBackend,
    TermuxNonRootBackend,
)
from potato_rejoin.cookie_vault import (
    ROBLOX_COOKIE_HOST,
    ROBLOX_COOKIE_NAME,
    ROBLOX_COOKIE_PREFIX,
    RootRequiredError,
    extract_cookie,
    extract_cookie_sqlite,
    inject_cookie,
    inject_cookie_sqlite,
    inspect_cookie_sqlite,
    logout_cookie_sqlite,
    mask_cookie,
)
from potato_rejoin.launcher import build_am_start_args, build_am_start_shell
from potato_rejoin.roblox_api import (
    AuthClient,
    AuthInvalidError,
    PresenceInfo,
    PresenceType,
    RobloxApiError,
)
from potato_rejoin.server import DashboardServer, sanitize_config_for_api

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _make_cookie(tag: str) -> str:
    return f"{ROBLOX_COOKIE_PREFIX}|_SHOUKO_TEST_{tag}_0123456789ABCDEF"


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _make_presence(
    user_id: int,
    presence_type: PresenceType,
    *,
    place_id: int | None = None,
) -> PresenceInfo:
    return PresenceInfo(
        user_id=user_id,
        presence_type=presence_type,
        last_location=None,
        place_id=place_id,
        root_place_id=place_id,
        game_id=None,
        universe_id=None,
        last_online=None,
        location_hidden=False,
        raw={},
    )


def _create_chromium_cookies_db(
    path: Path,
    cookie: str | None = None,
    *,
    extra_other_cookie: bool = False,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            """
            CREATE TABLE cookies (
                creation_utc INTEGER NOT NULL,
                host_key TEXT NOT NULL,
                top_frame_site_key TEXT NOT NULL,
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                path TEXT NOT NULL,
                expires_utc INTEGER NOT NULL,
                is_secure INTEGER NOT NULL,
                is_httponly INTEGER NOT NULL,
                last_access_utc INTEGER NOT NULL,
                has_expires INTEGER NOT NULL,
                is_persistent INTEGER NOT NULL,
                priority INTEGER NOT NULL,
                encrypted_value BLOB NOT NULL,
                samesite INTEGER NOT NULL,
                source_scheme INTEGER NOT NULL,
                source_port INTEGER NOT NULL,
                last_update_utc INTEGER NOT NULL
            )
            """
        )
        insert_sql = """
            INSERT INTO cookies (
                creation_utc, host_key, top_frame_site_key, name, value, path,
                expires_utc, is_secure, is_httponly, last_access_utc, has_expires,
                is_persistent, priority, encrypted_value, samesite, source_scheme,
                source_port, last_update_utc
            ) VALUES (1, ?, '', ?, ?, '/', 999999999, 1, 1, 1, 1, 1, 1, ?, 0, 2, 443, 1)
        """
        if cookie is not None:
            conn.execute(insert_sql, (ROBLOX_COOKIE_HOST, ROBLOX_COOKIE_NAME, cookie, b""))
        if extra_other_cookie:
            conn.execute(insert_sql, (".roblox.com", "GuestData", "UserID=-1", b""))
        conn.commit()
    finally:
        conn.close()


def _make_healthy_gameplay_png(width: int = 200, height: int = 120) -> bytes:
    buf = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 3
            if y < height // 2:
                buf[idx], buf[idx + 1], buf[idx + 2] = 95, 175, 245
            elif (x // 20 + y // 20) % 2 == 0:
                buf[idx], buf[idx + 1], buf[idx + 2] = 70, 185, 85
            else:
                buf[idx], buf[idx + 1], buf[idx + 2] = 225, 165, 55
    return encode_png_rgba(width, height, buf)


def _make_disconnect_modal_png(width: int = 200, height: int = 120) -> bytes:
    buf = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 3
            buf[idx] = 95 if y < height // 2 else 70
            buf[idx + 1] = 175 if y < height // 2 else 185
            buf[idx + 2] = 245 if y < height // 2 else 85

    for y in range(int(height * 0.30), int(height * 0.72)):
        for x in range(int(width * 0.28), int(width * 0.72)):
            idx = (y * width + x) * 3
            buf[idx], buf[idx + 1], buf[idx + 2] = 54, 57, 63

    for y in range(int(height * 0.36), int(height * 0.41)):
        for x in range(int(width * 0.34), int(width * 0.66)):
            idx = (y * width + x) * 3
            buf[idx], buf[idx + 1], buf[idx + 2] = 242, 242, 242

    for y in range(int(height * 0.54), int(height * 0.65)):
        for x in range(int(width * 0.35), int(width * 0.65)):
            idx = (y * width + x) * 3
            buf[idx], buf[idx + 1], buf[idx + 2] = 246, 246, 246

    return encode_png_rgba(width, height, buf)


class _MockAuthState:
    def __init__(self, valid_map: dict[str, tuple[int, str, str]]) -> None:
        self.valid_map = valid_map
        self.transient_cookies: set[str] = set()


class _MockAuthHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        state: _MockAuthState = self.server.auth_state  # type: ignore[attr-defined]
        cookie_hdr = self.headers.get("Cookie", "")

        if self.path != "/v1/users/authenticated":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        for ck in state.transient_cookies:
            if ck in cookie_hdr:
                body = json.dumps({"errors": [{"code": 503, "message": "Unavailable"}]}).encode("utf-8")
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

        for ck, (uid, uname, dname) in state.valid_map.items():
            if ck in cookie_hdr:
                body = json.dumps({"id": uid, "name": uname, "displayName": dname}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

        body = json.dumps({"errors": [{"code": 0, "message": "Authorization denied"}]}).encode("utf-8")
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _MockAuthServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, valid_map: dict[str, tuple[int, str, str]]) -> None:
        self.auth_state = _MockAuthState(valid_map)
        super().__init__(("127.0.0.1", 0), _MockAuthHandler)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class _FakeAuthClient:
    def __init__(
        self,
        *,
        valid: dict[str, dict[str, object]] | None = None,
        unauthorized: set[str] | None = None,
        transient: dict[str, Exception] | None = None,
    ) -> None:
        self.valid = valid or {}
        self.unauthorized = unauthorized or set()
        self.transient = transient or {}

    def check_cookie_authenticated(self, cookie: str) -> dict[str, object]:
        if cookie in self.unauthorized:
            raise AuthInvalidError("Invalid or expired cookie", status_code=401)
        if cookie in self.transient:
            raise self.transient[cookie]
        if cookie in self.valid:
            return dict(self.valid[cookie])
        raise RobloxApiError("HTTP 503 Service Unavailable", status_code=503)


class _FakePresenceClient:
    def __init__(self, mapping: dict[int, PresenceInfo]) -> None:
        self.mapping = mapping

    def get_presences(self, user_ids: Sequence[int], cookie: str) -> dict[int, PresenceInfo]:
        del cookie
        return {uid: self.mapping[uid] for uid in user_ids if uid in self.mapping}


class _ShoukoMockBackend(MockBackend):
    """MockBackend extension supporting stat/dumpsys owner fallback and simulated launch errors."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.stat_outputs: dict[str, str] = {}
        self.dumpsys_pkg_outputs: dict[str, str] = {}
        self.fail_windowing_mode_once: set[str] = set()
        self.force_freeform_fail = False
        self.force_android_id_mismatch: str | None = None

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        stripped = cmd.strip()
        if stripped.startswith("stat -c "):
            self._command_history.append(cmd)
            for path, out in self.stat_outputs.items():
                if path in stripped:
                    return CommandResult(returncode=0, stdout=out, stderr="")
            return CommandResult(returncode=0, stdout="", stderr="")
        if stripped.startswith("dumpsys package "):
            self._command_history.append(cmd)
            for pkg, out in self.dumpsys_pkg_outputs.items():
                if pkg in stripped:
                    return CommandResult(returncode=0, stdout=out, stderr="")
            return CommandResult(returncode=0, stdout="", stderr="")
        if self.force_freeform_fail and stripped.startswith("settings put global enable_freeform_support"):
            self._command_history.append(cmd)
            return CommandResult(returncode=1, stdout="", stderr="Permission denied")
        if self.force_android_id_mismatch is not None and stripped == "settings get secure android_id":
            self._command_history.append(cmd)
            return CommandResult(returncode=0, stdout=f"{self.force_android_id_mismatch}\n", stderr="")
        return super().run_shell(cmd, timeout=timeout)

    def start_intent(self, am_args: Sequence[str] | str) -> CommandResult:
        if isinstance(am_args, str):
            tokens = am_args.split()
        else:
            tokens = list(am_args)
        if "--windowingMode" in tokens:
            for pkg in list(self.fail_windowing_mode_once):
                if pkg in tokens:
                    self.fail_windowing_mode_once.discard(pkg)
                    self._launched_intents.append(tokens)
                    return CommandResult(
                        returncode=1,
                        stdout="",
                        stderr="Error: Unknown option: --windowingMode",
                    )
        return super().start_intent(am_args)


class _DummyShellBackend(PrivilegeBackend):
    """Minimal PrivilegeBackend subclass testing real `list_packages` + `get_system_memory_percent`."""

    def __init__(self, pm_stdout: str, query_stdout: str, meminfo_text: str | None = None) -> None:
        self.pm_stdout = pm_stdout
        self.query_stdout = query_stdout
        self.meminfo_text = meminfo_text
        self.commands: list[str] = []

    @property
    def name(self) -> str:
        return "dummy"

    @property
    def can_read_proc(self) -> bool:
        return False

    @property
    def can_force_stop(self) -> bool:
        return False

    @property
    def can_access_appdata(self) -> bool:
        return False

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        del timeout
        self.commands.append(cmd)
        if cmd == "pm list packages":
            return CommandResult(returncode=0, stdout=self.pm_stdout, stderr="")
        if "query-activities" in cmd:
            return CommandResult(returncode=0, stdout=self.query_stdout, stderr="")
        if cmd.startswith("cat /proc/meminfo"):
            if self.meminfo_text is None:
                return CommandResult(returncode=1, stdout="", stderr="No such file")
            return CommandResult(returncode=0, stdout=self.meminfo_text, stderr="")
        return CommandResult(returncode=0, stdout="", stderr="")


class TestShoukoExportsAndConfigParity(unittest.TestCase):
    """Exports, CheckMethod, package_prefixes, Freeform/AutoGuard/Duration config roundtrip & validation."""

    def test_top_level_exports_sorted_and_present(self) -> None:
        expected = [
            "CheckMethod",
            "CookieLogoutResult",
            "fix_login_cookie",
            "get_android_id",
            "get_system_memory_percent",
            "logout_cookie",
            "parse_meminfo_percent",
            "run_shouko_menu",
            "set_android_id",
            "set_freeform_multi_window",
        ]
        for sym in expected:
            self.assertIn(sym, potato_rejoin.__all__)
            self.assertTrue(hasattr(potato_rejoin, sym))
        self.assertEqual(potato_rejoin.__all__, sorted(potato_rejoin.__all__))

    def test_config_roundtrip_all_shouko_fields_and_check_methods(self) -> None:
        for method in CheckMethod:
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                check_method=method,
                package_prefixes=["com.roblox", "zam.delt", "com.roblox", "org.custom"],
                freeform_multi_window=True,
                auto_rotate_cookie=False,
                auto_guard=True,
                run_duration_minutes=90,
                accounts=[
                    AccountProfile(
                        id="acc1",
                        name="Acc 1",
                        package_name="zam.deltb",
                        place_id=2753915549,
                        require_heartbeat=True,
                    )
                ],
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                cfg_path = Path(tmpdir) / "config.json"
                save_config(cfg, cfg_path)
                loaded = load_config(cfg_path)
                self.assertEqual(loaded.check_method, method)
                self.assertEqual(loaded.package_prefixes, ["com.roblox", "zam.delt", "org.custom"])
                self.assertTrue(loaded.freeform_multi_window)
                self.assertFalse(loaded.auto_rotate_cookie)
                self.assertTrue(loaded.auto_guard)
                self.assertEqual(loaded.run_duration_minutes, 90)
                self.assertTrue(loaded.accounts[0].require_heartbeat)

        # None = 24/7
        raw = config_to_dict(PotatoConfig(run_duration_minutes=None))
        self.assertIsNone(raw["run_duration_minutes"])
        self.assertIsNone(config_from_dict(raw).run_duration_minutes)

    def test_config_invalid_shouko_fields_rejected(self) -> None:
        bad_cases = [
            {"check_method": "magic_ai"},
            {"check_method": None},
            {"package_prefixes": "com.roblox"},
            {"package_prefixes": [""]},
            {"package_prefixes": ["com roblox"]},
            {"package_prefixes": ["com\nroblox"]},
            {"freeform_multi_window": "yes"},
            {"auto_rotate_cookie": 1},
            {"auto_guard": "true"},
            {"run_duration_minutes": 0},
            {"run_duration_minutes": -15},
            {"run_duration_minutes": True},
        ]
        for patch in bad_cases:
            with self.subTest(patch=patch):
                base = config_to_dict(default_example_config())
                base.update(patch)
                with self.assertRaises(ValueError):
                    config_from_dict(base)

    def test_legacy_json_backward_compatibility_and_example_sync(self) -> None:
        legacy_dict = {
            "schema_version": 1,
            "tool_name": "Potato Rejoin",
            "backend_mode": "mock",
            "accounts": [
                {
                    "id": "legacy-1",
                    "name": "Legacy",
                    "package_name": "com.roblox.client",
                    "place_id": 2753915549,
                }
            ],
        }
        cfg = config_from_dict(legacy_dict)
        self.assertEqual(cfg.check_method, CheckMethod.HYBRID)
        self.assertEqual(cfg.package_prefixes, ["com.roblox", "zam.delt"])
        self.assertFalse(cfg.freeform_multi_window)
        self.assertTrue(cfg.auto_rotate_cookie)
        self.assertFalse(cfg.auto_guard)
        self.assertIsNone(cfg.run_duration_minutes)
        self.assertFalse(cfg.accounts[0].require_heartbeat)

        ex_disk = load_config(PROJECT_ROOT / "config.example.json")
        ex_code = default_example_config()
        self.assertEqual(config_to_dict(ex_disk), config_to_dict(ex_code))


class TestMemoryParsingAndPackageLauncherParity(unittest.TestCase):
    """Meminfo parsing, multi-prefix discovery, and windowingMode launch args."""

    def test_parse_meminfo_percent_and_fallbacks(self) -> None:
        mem_avail = "MemTotal:       8000000 kB\nMemFree:         500000 kB\nMemAvailable:   2000000 kB\n"
        self.assertEqual(parse_meminfo_percent(mem_avail), 75.0)

        mem_fallback = (
            "MemTotal:       4000000 kB\n"
            "MemFree:         500000 kB\n"
            "Buffers:         250000 kB\n"
            "Cached:          750000 kB\n"
        )
        # (4000000 - 1500000) / 4000000 = 62.5%
        self.assertEqual(parse_meminfo_percent(mem_fallback), 62.5)

        # Clamping & units
        mem_units = "MemTotal: 4 GB\nMemAvailable: 1024 MB\n"
        self.assertEqual(parse_meminfo_percent(mem_units), 75.0)
        self.assertEqual(parse_meminfo_percent("MemTotal: 1000 kB\nMemAvailable: 2000 kB\n"), 0.0)

        # Invalid inputs
        for bad in ("", "   ", "garbage", "MemTotal: 0 kB\nMemAvailable: 0 kB", "MemTotal: 1000 kB", "MemTotal: -10 kB\nMemAvailable: 5 kB"):
            self.assertIsNone(parse_meminfo_percent(bad))
        self.assertIsNone(parse_meminfo_percent(None))  # type: ignore[arg-type]

    def test_get_system_memory_percent(self) -> None:
        self.assertIsNone(get_system_memory_percent(None))
        mock_default = MockBackend()
        self.assertEqual(get_system_memory_percent(mock_default), 38.5)

        mock_seeded = MockBackend()
        mock_seeded.write_file("/proc/meminfo", "MemTotal: 1000000 kB\nMemAvailable: 250000 kB\n")
        self.assertEqual(get_system_memory_percent(mock_seeded), 75.0)

        dummy_missing = _DummyShellBackend("", "", meminfo_text=None)
        self.assertIsNone(get_system_memory_percent(dummy_missing))

    def test_list_packages_multi_prefix_and_strict_non_roblox(self) -> None:
        mock_b = MockBackend(
            installed_packages=["com.roblox.client", "zam.deltb", "zam.deltc", "com.android.settings"]
        )
        self.assertEqual(
            mock_b.list_packages("com.roblox,zam.delt"),
            ["com.roblox.client", "zam.deltb", "zam.deltc"],
        )
        self.assertEqual(
            mock_b.list_packages(["com.roblox", "zam.delt"]),
            ["com.roblox.client", "zam.deltb", "zam.deltc"],
        )
        self.assertEqual(mock_b.list_packages("zam.delt"), ["zam.deltb", "zam.deltc"])

        pm_out = "package:com.roblox.client\npackage:zam.deltb\npackage:custom.pkg.one\n"
        query_out = "com.roblox.client/.Main\ncom.roblox.client.vnggames/.Main\n"

        # Single non-com.roblox prefix must NOT run query-activities
        strict_dummy = _DummyShellBackend(pm_out, query_out)
        self.assertEqual(strict_dummy.list_packages("custom.pkg"), ["custom.pkg.one"])
        self.assertFalse(any("query-activities" in c for c in strict_dummy.commands))

        empty_dummy = _DummyShellBackend(pm_out, query_out)
        self.assertEqual(
            empty_dummy.list_packages(""),
            ["com.roblox.client", "zam.deltb", "custom.pkg.one"],
        )
        self.assertFalse(any("query-activities" in c for c in empty_dummy.commands))

        # Multi-prefix including com.roblox merges & deduplicates query-activities
        multi_dummy = _DummyShellBackend(pm_out, query_out)
        self.assertEqual(
            multi_dummy.list_packages("com.roblox,zam.delt"),
            ["com.roblox.client", "zam.deltb", "com.roblox.client.vnggames"],
        )
        self.assertTrue(any("query-activities" in c for c in multi_dummy.commands))

    def test_build_am_start_windowing_mode(self) -> None:
        uri = "roblox://experiences/start?placeId=2753915549&linkCode=abc"
        args_std = build_am_start_args("zam.deltb", uri=uri)
        args_ff = build_am_start_args("zam.deltb", uri=uri, windowing_mode=5)
        self.assertEqual(args_ff[:4], ["am", "start", "--windowingMode", "5"])
        self.assertEqual(args_ff[4:], args_std[2:])

        shell_ff = build_am_start_shell("zam.deltb", uri=uri, windowing_mode=5)
        self.assertTrue(shell_ff.startswith("am start --windowingMode 5 "))
        self.assertIn('"roblox://experiences/start?placeId=2753915549&linkCode=abc"', shell_ff)
        self.assertNotIn(r"\&linkCode=abc", shell_ff)

        self.assertEqual(build_am_start_args("zam.deltb", uri=uri, windowing_mode=None), args_std)
        for bad_mode in (0, 11, True, "5"):
            with self.assertRaises(ValueError):
                build_am_start_args("zam.deltb", uri=uri, windowing_mode=bad_mode)  # type: ignore[arg-type]


class TestFreeformAndAndroidIdOptimizer(unittest.TestCase):
    """Freeform Multi-Window and Android ID optimizer helpers."""

    def test_set_freeform_multi_window(self) -> None:
        backend = _ShoukoMockBackend()
        res_on = set_freeform_multi_window(backend, True)
        self.assertTrue(res_on.ok)
        self.assertEqual(backend.applied_settings.get("enable_freeform_support"), "1")
        self.assertEqual(backend.applied_settings.get("force_resizable_activities"), "1")

        res_off = set_freeform_multi_window(backend, False)
        self.assertTrue(res_off.ok)
        self.assertEqual(backend.applied_settings.get("enable_freeform_support"), "0")
        self.assertEqual(backend.applied_settings.get("force_resizable_activities"), "0")

        dry = set_freeform_multi_window(backend, True, dry_run=True)
        self.assertTrue(dry.ok)
        self.assertEqual(backend.applied_settings.get("enable_freeform_support"), "0")

        self.assertFalse(set_freeform_multi_window(None, True).ok)
        backend.force_freeform_fail = True
        self.assertFalse(set_freeform_multi_window(backend, True).ok)
        with self.assertRaises(ValueError):
            set_freeform_multi_window(backend, "yes")  # type: ignore[arg-type]

    def test_get_and_set_android_id(self) -> None:
        backend = _ShoukoMockBackend()
        self.assertIsNone(get_android_id(None))
        backend.run_shell("settings put secure android_id null")
        self.assertIsNone(get_android_id(backend))

        backend.run_shell("settings put secure android_id 0123456789abcdef")
        self.assertEqual(get_android_id(backend), "0123456789abcdef")

        # Random 16-hex generation + readback verification
        res_rand = set_android_id(backend)
        self.assertTrue(res_rand["ok"])
        self.assertTrue(res_rand["verified"])
        self.assertEqual(res_rand["old_id"], "0123456789abcdef")
        self.assertRegex(res_rand["new_id"], r"^[0-9a-f]{16}$")
        self.assertEqual(res_rand["readback_id"], res_rand["new_id"])

        # Explicit custom 16-hex
        res_custom = set_android_id(backend, "CafeBabe11223344")
        self.assertTrue(res_custom["ok"])
        self.assertEqual(get_android_id(backend), "CafeBabe11223344")

        # Dry-run leaves current untouched
        res_dry = set_android_id(backend, "abcdef0123456789", dry_run=True)
        self.assertTrue(res_dry["ok"])
        self.assertFalse(res_dry["written"])
        self.assertEqual(get_android_id(backend), "CafeBabe11223344")

        # Invalid IDs rejected
        for bad in ("1234", "zzzzzzzzzzzzzzzz", "0123456789abcd f", 12345):
            with self.assertRaises(ValueError):
                set_android_id(backend, bad)  # type: ignore[arg-type]

        # Readback mismatch detection
        backend.force_android_id_mismatch = "0000000000000000"
        res_bad = set_android_id(backend, "1111222233334444")
        self.assertFalse(res_bad["ok"])
        self.assertFalse(res_bad["verified"])


class TestCookieLogoutFixAndJournalHardening(unittest.TestCase):
    """logout_cookie, fix_login_cookie, and inject_cookie -journal / dumpsys userId= fallback."""

    def test_inject_and_logout_local_sqlite_clears_journal_and_preserves_other_rows(self) -> None:
        ck = _make_cookie("LOCAL1")
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "Cookies"
            _create_chromium_cookies_db(db, None, extra_other_cookie=True)
            for ext in ("-wal", "-shm", "-journal"):
                Path(f"{db}{ext}").write_bytes(b"stale-lock")

            inj = inject_cookie("com.roblox.client", ck, db_path=db)
            self.assertTrue(inj.readback_verified)
            self.assertTrue(inj.removed_wal)
            self.assertTrue(inj.removed_shm)
            self.assertTrue(inj.removed_journal)
            self.assertFalse(Path(f"{db}-journal").exists())

            for ext in ("-wal", "-shm", "-journal"):
                Path(f"{db}{ext}").write_bytes(b"stale-lock-2")

            out = logout_cookie("com.roblox.client", db_path=db)
            self.assertIsInstance(out, CookieLogoutResult)
            self.assertEqual(out.removed_rows, 1)
            self.assertEqual(out.remaining_rows, 0)
            self.assertTrue(out.removed_wal)
            self.assertTrue(out.removed_shm)
            self.assertTrue(out.removed_journal)
            self.assertTrue(out.readback_verified)
            self.assertTrue(Path(out.backup_path).is_file())

            conn = sqlite3.connect(str(db))
            try:
                other = conn.execute("SELECT name, value FROM cookies WHERE name='GuestData'").fetchone()
                self.assertEqual(other, ("GuestData", "UserID=-1"))
            finally:
                conn.close()

    def test_android_inject_logout_fix_dumpsys_userid_fallback_and_nonroot_refusal(self) -> None:
        pkg = "zam.deltb"
        remote_db = f"/data/data/{pkg}/app_webview/Default/Cookies"
        ck_orig = _make_cookie("ORIG_ANDROID")
        ck_new = _make_cookie("NEW_ANDROID")
        secret_mk = "SuperSecretPasswordMK_DO_NOT_LEAK"

        backend = _ShoukoMockBackend(installed_packages=[pkg], can_access_appdata=True)
        backend.dumpsys_pkg_outputs[pkg] = "Package [zam.deltb] (abc):\n  userId=10299\n"

        with tempfile.TemporaryDirectory() as tmpdir:
            local_seed = Path(tmpdir) / "Cookies"
            _create_chromium_cookies_db(local_seed, ck_orig)
            backend.push_file(local_seed, remote_db)
            for ext in ("-wal", "-shm", "-journal"):
                backend.write_file(f"{remote_db}{ext}", "stale")

            # Non-root rejection across inject, logout, fix
            for non_root in (ShizukuBackend(), AdbBackend(serial="dev1"), TermuxNonRootBackend()):
                with self.assertRaises(RootRequiredError):
                    inject_cookie(pkg, ck_new, backend=non_root)
                with self.assertRaises(RootRequiredError):
                    logout_cookie(pkg, backend=non_root)
                with self.assertRaises(RootRequiredError):
                    fix_login_cookie(pkg, ck_new, backend=non_root)

            # fix_login_cookie with cookie=None repairs existing DB & triggers dumpsys userId fallback
            fake_auth = _FakeAuthClient(
                valid={
                    ck_orig: {"id": 1001, "name": "OrigUser", "displayName": "OrigUser"},
                    ck_new: {"id": 2002, "name": "NewUser", "displayName": "NewUser"},
                }
            )
            rep = fix_login_cookie(pkg, backend=backend, auth_client=fake_auth)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["owner"], "10299:10299")
            self.assertTrue(rep["removed_journal"])
            self.assertTrue(rep["readback_verified"])
            self.assertEqual(rep["username"], "OrigUser")
            self.assertTrue(any("chown 10299:10299" in c for c in backend.command_history))
            self.assertNotIn(ck_orig, json.dumps(rep))

            # fix_login_cookie with TK:MK:CK never leaks MK or raw cookie
            fixed = fix_login_cookie(
                pkg,
                f"alice:{secret_mk}:{ck_new}",
                backend=backend,
                auth_client=fake_auth,
            )
            self.assertTrue(fixed["ok"])
            self.assertEqual(fixed["username_hint"], "alice")
            self.assertEqual(fixed["username"], "NewUser")
            self.assertTrue(fixed["readback_verified"])
            serialized = json.dumps(fixed)
            self.assertNotIn(secret_mk, serialized)
            self.assertNotIn(ck_new, serialized)
            self.assertFalse(any(secret_mk in c for c in backend.command_history))

            extracted = extract_cookie(pkg, backend=backend)
            self.assertEqual(extracted.cookie, ck_new)

            # fix_login_cookie offline transient fallback vs 401 unauthorized rejection
            ck_unauth = _make_cookie("UNAUTH401")
            ck_offline = _make_cookie("OFFLINE503")
            edge_auth = _FakeAuthClient(
                unauthorized={ck_unauth},
                transient={ck_offline: RobloxApiError("HTTP 503", status_code=503)},
            )
            res_unauth = fix_login_cookie(pkg, ck_unauth, backend=backend, auth_client=edge_auth)
            self.assertFalse(res_unauth["ok"])
            self.assertEqual(res_unauth["status"], "unauthorized")

            res_offline = fix_login_cookie(pkg, ck_offline, backend=backend, auth_client=edge_auth)
            self.assertTrue(res_offline["ok"])
            self.assertEqual(res_offline["status"], "offline_unverified")

            # Re-inject valid ck_new before logout check
            fix_login_cookie(pkg, ck_new, backend=backend, auth_client=fake_auth)

            # logout_cookie on Android backend removes cookie and clears sidecars
            for ext in ("-wal", "-shm", "-journal"):
                backend.write_file(f"{remote_db}{ext}", "stale2")
            out = logout_cookie(pkg, backend=backend)
            self.assertEqual(out.removed_rows, 1)
            self.assertEqual(out.remaining_rows, 0)
            self.assertEqual(out.owner, "10299:10299")
            self.assertTrue(out.removed_journal)
            self.assertTrue(out.readback_verified)


class TestWatchdogEngineShoukoParity(unittest.TestCase):
    """check_method, Freeform fallback retry, auto_rotate_cookie=False, run_duration, RAM %, open_all_tabs."""

    def test_check_method_filtering_and_screen_process(self) -> None:
        ck = _make_cookie("CHK")
        acc = AccountProfile(
            id="acc-chk",
            name="Chk",
            package_name="com.roblox.client",
            user_id=9001,
            place_id=2753915549,
            cookie_env_or_ref=ck,
            require_heartbeat=True,
            executor_workspace="/sdcard/Delta/Workspace",
        )

        # 1. PRESENCE_PROCESS ignores missing/stale heartbeat when IN_GAME, catches OFFLINE
        b_pres = MockBackend(initial_running=["com.roblox.client"])
        p_client = _FakePresenceClient(
            {9001: _make_presence(9001, PresenceType.IN_GAME, place_id=2753915549)}
        )
        cfg_pres = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            check_method=CheckMethod.PRESENCE_PROCESS,
            startup_grace_sec=0.0,
            check_foreground=False,
            accounts=[acc],
        )
        pres_now = [100.0]
        eng_pres = WatchdogEngine(
            cfg_pres,
            backend=b_pres,
            presence_client=p_client,  # type: ignore[arg-type]
            clock=lambda: pres_now[0],
            monotonic_clock=lambda: pres_now[0],
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        eng_pres.run_once()
        self.assertEqual(len(b_pres.launched_intents), 0)

        pres_now[0] += 20.0
        p_client.mapping[9001] = _make_presence(9001, PresenceType.OFFLINE)
        eng_pres.run_once()
        self.assertEqual(len(b_pres.launched_intents), 1)

        # 2. HEARTBEAT_PROCESS ignores OFFLINE presence when heartbeat is fresh
        b_hb = MockBackend(initial_running=["com.roblox.client"])
        b_hb.write_file(
            "/sdcard/Delta/Workspace/potato_heartbeat_9001.json",
            json.dumps({"timestamp": 1000.0, "userId": 9001, "placeId": 2753915549, "fps": 30}),
        )
        cfg_hb = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            check_method=CheckMethod.HEARTBEAT_PROCESS,
            startup_grace_sec=0.0,
            check_foreground=False,
            accounts=[acc],
        )
        eng_hb = WatchdogEngine(
            cfg_hb,
            backend=b_hb,
            presence_client=_FakePresenceClient({9001: _make_presence(9001, PresenceType.OFFLINE)}),  # type: ignore[arg-type]
            clock=lambda: 1001.0,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        eng_hb.run_once()
        self.assertEqual(len(b_hb.launched_intents), 0)

        # 3. SCREEN_PROCESS ignores OFFLINE presence & missing heartbeat, triggers on disconnect modal PNG
        b_scr = MockBackend(initial_running=["com.roblox.client"])
        b_scr.set_mock_screen(_make_healthy_gameplay_png())
        cfg_scr = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            check_method=CheckMethod.SCREEN_PROCESS,
            startup_grace_sec=0.0,
            check_foreground=False,
            accounts=[acc],
        )
        eng_scr = WatchdogEngine(
            cfg_scr,
            backend=b_scr,
            presence_client=_FakePresenceClient({9001: _make_presence(9001, PresenceType.OFFLINE)}),  # type: ignore[arg-type]
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        eng_scr.run_once()
        self.assertEqual(len(b_scr.launched_intents), 0)

        b_scr.set_mock_screen(_make_disconnect_modal_png())
        eng_scr.run_once()
        self.assertEqual(len(b_scr.launched_intents), 1)

    def test_freeform_launch_and_fallback_and_open_all_tabs(self) -> None:
        backend = _ShoukoMockBackend(installed_packages=["zam.deltb", "zam.deltc", "zam.deltd"])
        backend.fail_windowing_mode_once.add("zam.deltc")
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            freeform_multi_window=True,
            launch_stagger_sec=0.0,
            accounts=[
                AccountProfile(id="a1", name="Tab 1", package_name="zam.deltb", place_id=2753915549),
                AccountProfile(id="a2", name="Tab 2", package_name="zam.deltc", place_id=2753915549),
                AccountProfile(id="a3", name="Disabled", package_name="zam.deltd", enabled=False, place_id=2753915549),
            ],
        )
        eng = WatchdogEngine(cfg, backend=backend, cpu_sample_interval_sec=0.0, post_stop_delay_sec=0.0)
        results = eng.open_all_tabs(stagger_sec=0.0)
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["ok"] for r in results))
        self.assertEqual(results[0]["windowing_mode"], 5)
        self.assertFalse(results[0]["freeform_fallback"])
        self.assertIsNone(results[1]["windowing_mode"])
        self.assertTrue(results[1]["freeform_fallback"])
        self.assertTrue(any("--windowingMode" in cmd for cmd in backend.launched_intents))

    def test_auto_rotate_cookie_false_and_duration_and_ram_snapshot(self) -> None:
        bad_ck = _make_cookie("BAD610")
        good_ck = _make_cookie("BACKUP_GOOD")
        with tempfile.TemporaryDirectory() as tmpdir:
            pool_file = Path(tmpdir) / "backup.txt"
            pool_file.write_text(good_ck + "\n", encoding="utf-8")
            acc = AccountProfile(
                id="acc-rot",
                name="Rot",
                package_name="com.roblox.client",
                place_id=2753915549,
                cookie_env_or_ref=bad_ck,
                backup_cookies_file=str(pool_file),
            )
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                auto_rotate_cookie=False,
                run_duration_minutes=1,
                poll_interval_sec=0.05,
                launch_stagger_sec=0.0,
                auto_guard=True,
                optimizer=OptimizerConfig(apply_on_start=False, disable_animations=True),
                accounts=[acc],
            )
            backend = MockBackend(initial_running=["com.roblox.client"])
            backend.write_file("/proc/meminfo", "MemTotal: 4000000 kB\nMemAvailable: 1000000 kB\n")
            fake_auth = _FakeAuthClient(unauthorized={bad_ck}, valid={good_ck: {"id": 77, "name": "Good"}})

            now = [100.0]

            def _clock() -> float:
                return now[0]

            def _sleeper(dt: float) -> None:
                del dt
                now[0] += 35.0

            eng = WatchdogEngine(
                cfg,
                backend=backend,
                auth_client=fake_auth,  # type: ignore[arg-type]
                clock=_clock,
                monotonic_clock=_clock,
                sleeper=_sleeper,
                cpu_sample_interval_sec=0.0,
                post_stop_delay_sec=0.0,
            )
            snap = eng.get_status_snapshot()
            self.assertEqual(snap["system_ram_percent"], 75.0)

            # Error 610 / invalid cookie must NOT rotate when auto_rotate_cookie=False
            eng.heartbeat_store.record_event(
                DetectionEvent(
                    kind="lua_error",
                    account_id="acc-rot",
                    package_name="com.roblox.client",
                    error_code=610,
                    message="Error Code: 610",
                    timestamp=100.0,
                )
            )
            eng.run_once()
            self.assertEqual(eng.config.accounts[0].cookie_env_or_ref, bad_ck)

            # run_forever stops cleanly when run_duration_minutes (60s) elapses
            eng.run_forever()
            self.assertGreaterEqual(now[0] - 100.0, 60.0)
            self.assertEqual(backend.applied_settings.get("window_animation_scale"), "1")


class TestResponsiveTuiShortcutsAndLfParity(unittest.TestCase):
    """Responsive Desktop vs Portrait TUI, shouko bin wrapper/alias, and pure LF checks."""

    def test_render_tui_snapshot_120_vs_44_cols(self) -> None:
        snapshot = {
            "tool_name": "Potato Rejoin",
            "backend_mode": "root",
            "tick_count": 7,
            "uptime_sec": 125.0,
            "system_ram_percent": 42.75,
            "summary": {"total_accounts": 2, "healthy": 1, "rejoining": 1, "paused": 0, "halted": 0},
            "accounts": [
                {
                    "account_id": "acc-1",
                    "package_name": "com.roblox.client",
                    "state": "running",
                    "pid": 1234,
                    "cpu_percent": 12.5,
                    "memory_pss_kb": 409600,
                    "fps": 30.0,
                    "heartbeat_age_sec": 2.0,
                    "rejoins_last_hour": 0,
                    "total_rejoins": 0,
                    "last_action": "healthy",
                },
                {
                    "account_id": "acc-2",
                    "package_name": "zam.deltb",
                    "state": "rejoining",
                    "pid": 2345,
                    "last_error_code": 277,
                    "last_error_message": "Disconnected from server due to timeout",
                },
            ],
            "events": [],
        }

        with mock.patch.dict(os.environ, {"POTATO_TUI_WIDTH": "120"}):
            wide = potato_cli.render_tui_snapshot(snapshot, use_ansi=True)
            wide_plain = _strip_ansi(wide)
            self.assertIn("Host RAM: 42.75%", wide_plain)
            self.assertIn("PACKAGE", wide_plain)

        with mock.patch.dict(os.environ, {"POTATO_TUI_WIDTH": "44"}):
            compact = potato_cli.render_tui_snapshot(snapshot, use_ansi=True)
            compact_plain = _strip_ansi(compact)
            self.assertIn("CPU: - | RAM: 42.75%", compact_plain)
            self.assertIn("+------------+--------------+--------------+", compact_plain)
            self.assertIn("| Package    | Username     | Status       |", compact_plain)
            self.assertIn("Running", compact_plain)
            self.assertIn("Rejoining", compact_plain)
            for line in compact_plain.splitlines():
                self.assertLessEqual(len(line), 44, f"Line exceeded 44 cols: {line!r}")

        # Full unmasked username + host CPU% + CheckMethod enum label at 89 cols (VIP-1).
        snapshot_full = {
            **snapshot,
            "system_cpu_percent": 36.4,
            "system_ram_percent": 29.94,
            "check_method": "heartbeat_process",
            "auto_rotate_cookie": False,
            "has_custom_backup_cookies": False,
            "check_ui_time_sec": 180,
            "auto_guard": False,
            "accounts": [
                {
                    "account_id": "acc-1",
                    "package_name": "zam.deltb",
                    "username": "RobloxPlayer12345678",
                    "user_id": 1001,
                    "state": "starting",
                },
                {
                    "account_id": "acc-2",
                    "package_name": "zam.deltc",
                    "username": None,
                    "user_id": 2002,
                    "state": "running",
                },
                {
                    "account_id": "acc-3",
                    "package_name": "zam.deltd",
                    "username": "_|WARNING:-DO-NOT-SHARE-THIS.|_secret",
                    "user_id": 3003,
                    "state": "error",
                    "last_error_code": 277,
                },
            ],
        }
        with mock.patch.dict(os.environ, {"POTATO_TUI_WIDTH": "89"}):
            vip_plain = _strip_ansi(potato_cli.render_tui_snapshot(snapshot_full, use_ansi=True))
            self.assertIn("Check executor method", vip_plain)
            self.assertIn("Change accounts: Disable", vip_plain)
            self.assertIn("Change accounts custom: Disable", vip_plain)
            self.assertIn("Check UI time: 180", vip_plain)
            self.assertIn("Auto guard: Disable", vip_plain)
            self.assertIn("CPU: 36.4% | RAM: 29.94%", vip_plain)
            self.assertIn("RobloxPlayer12345678", vip_plain)
            self.assertNotIn("******", vip_plain)
            self.assertIn("uid:2002", vip_plain)
            self.assertNotIn("DO-NOT-SHARE", vip_plain)
            self.assertIn("Initializing", vip_plain)
            self.assertIn("Error 277", vip_plain)
            for line in vip_plain.splitlines():
                self.assertLessEqual(len(line), 89, f"Line exceeded 89 cols: {line!r}")

        from potato_rejoin.parsers import compute_host_cpu_percent, parse_host_cpu_stat

        s1 = parse_host_cpu_stat("cpu  1000 0 500 2000 100 0 0 0\ncpu0 500 0 250 1000 50\n")
        s2 = parse_host_cpu_stat("cpu  1250 0 614 2576 160 0 0 0\n")
        self.assertIsNotNone(s1)
        self.assertIsNotNone(s2)
        self.assertEqual(compute_host_cpu_percent(s1, s2), 36.4)
        self.assertIsNone(parse_host_cpu_stat("cpu0 10 20 30 40\n"))
        self.assertIsNone(compute_host_cpu_percent(s1, s1))

    def test_install_termux_shortcut_creates_shouko_wrapper_and_preserves_bin_wrappers(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bashrc = root / ".bashrc"
            sdir = root / ".shortcuts"
            bdir = root / "bin"
            res = install_termux_shortcut_and_alias(
                bashrc_path=bashrc,
                shortcuts_dir=sdir,
                bin_dir=bdir,
                command_hint="python3 ~/potato-rejoin.pyz",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(
                [Path(p).name for p in res["bin_wrappers"]],
                ["prj", "potato", "potato-rejoin"],
            )
            shouko_path = Path(res["shouko_wrapper"])
            self.assertTrue(shouko_path.is_file())
            self.assertEqual(shouko_path.name, "shouko")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(shouko_path.stat().st_mode), 0o755)
            raw = shouko_path.read_bytes()
            self.assertNotIn(b"\r", raw)
            text = raw.decode("utf-8")
            self.assertIn("# potato-rejoin wrapper", text)
            self.assertIn("shouko \"$@\"", text)

            rc_text = bashrc.read_text(encoding="utf-8")
            self.assertIn("alias shouko=", rc_text)
            self.assertIn("shouko", res["aliases"])

            # Idempotent re-run
            res2 = install_termux_shortcut_and_alias(
                bashrc_path=bashrc,
                shortcuts_dir=sdir,
                bin_dir=bdir,
                command_hint="python3 ~/potato-rejoin.pyz",
            )
            self.assertFalse(res2["alias_added"])
            self.assertEqual(res2["bin_wrappers"], res["bin_wrappers"])

    def test_scripts_and_luau_bridges_pure_lf_and_identical(self) -> None:
        install_sh = (PROJECT_ROOT / "scripts" / "install_termux.sh").read_bytes()
        self.assertNotIn(b"\r", install_sh)
        self.assertIn(b"shouko", install_sh)

        lua_root = (PROJECT_ROOT / "lua" / "potato_bridge.luau").read_bytes()
        lua_pkg = (SRC_ROOT / "potato_rejoin" / "data" / "potato_bridge.luau").read_bytes()
        self.assertNotIn(b"\r", lua_root)
        self.assertNotIn(b"\r", lua_pkg)
        self.assertEqual(lua_root, lua_pkg)


class TestShoukoMenuAndCliParity(unittest.TestCase):
    """Scripted run_shouko_menu [1..20], [s] in menu, and all Shouko CLI commands."""

    def test_scripted_run_shouko_menu_and_main_menu_s_dispatch(self) -> None:
        ck_seed_global = _make_cookie("SEED_G")
        ck_seed_clone = _make_cookie("SEED_C")
        ck_login = _make_cookie("MENU_LOGIN")
        ck_fixed = _make_cookie("MENU_FIXED")
        mk_login = "SecretLoginMK_999"
        mk_fixed = "SecretFixedMK_888"

        with _MockAuthServer(
            {
                ck_login: (3001, "AliceLogin", "AliceLogin"),
                ck_fixed: (3002, "BobFixed", "BobFixed"),
            }
        ) as srv:
            threading_srv = __import__("threading").Thread(target=srv.serve_forever, daemon=True)
            threading_srv.start()
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    cfg_path = root / "config.json"
                    export_txt = root / "exported.txt"
                    save_config(
                        PotatoConfig(
                            backend_mode=BackendMode.MOCK,
                            accounts=[
                                AccountProfile(
                                    id="acc-1",
                                    name="Global",
                                    package_name="com.roblox.client",
                                    place_id=2753915549,
                                )
                            ],
                        ),
                        cfg_path,
                    )

                    backend = _ShoukoMockBackend(
                        installed_packages=["com.roblox.client", "zam.deltb", "zam.deltc"],
                        can_access_appdata=True,
                    )
                    for pkg, ck in (("com.roblox.client", ck_seed_global), ("zam.deltb", ck_seed_clone)):
                        db_seed = root / f"{pkg}.sqlite"
                        _create_chromium_cookies_db(db_seed, ck)
                        backend.push_file(db_seed, f"/data/data/{pkg}/app_webview/Default/Cookies")

                    captured_run_durations: list[int | None] = []

                    def _fake_cmd_run(args: object) -> int:
                        loaded = load_config(getattr(args, "config"))
                        captured_run_durations.append(loaded.run_duration_minutes)
                        return 0

                    prompts = iter(
                        [
                            # [1] Start Auto Rejoin -> 15 min
                            "1", "15",
                            # [2] Setup Clone Tabs -> pick [1,2], 0 stop, Game & VIP, no deploy
                            "2", "1,2", "0", "2753915549",
                            "https://www.roblox.com/games/4442272183?privateServerLinkCode=1122334455",
                            "n",
                            # [5] Freeform Multi-Window & Optimize -> enable, apply, skip optimizer edit, skip apply_now
                            "5", "y", "y", "n", "n",
                            # [7] Set up webhook -> 2 (Webhook), default path, enable, URL, 15, clear role
                            "7", "2", "", "y", "https://discord.com/api/webhooks/1234/abc", "15", "-",
                            # [8] Login via cookie -> TK:MK:CK, done, clone 2, stop, inject y
                            "8", f"alice:{mk_login}:{ck_login}", "done", "2", "0", "y",
                            # [9] Check method -> 3 (heartbeat_process)
                            "9", "3",
                            # [10] Open all roblox tabs -> freeform y
                            "10", "y",
                            # [11] Toggle auto-change account -> n, keep pool
                            "11", "n", "",
                            # [12] Delay tool settings
                            "12", "6", "3", "30", "20", "75", "10",
                            # [13] Logout roblox -> clone 2, stop, confirm y
                            "13", "2", "0", "y",
                            # [14] Auto-set Android ID -> custom 16-hex
                            "14", "2", "deadbeef00112233",
                            # [15] Fix login cookie -> clone 2, stop, TK:MK:CK
                            "15", "2", "0", f"bob:{mk_fixed}:{ck_fixed}",
                            # [16] Export cookie from package -> clone 2, stop, verify y, export path, update cfg y
                            "16", "2", "0", "y", str(export_txt), "y",
                            # [17] Edit package prefix
                            "17", "com.roblox,zam.delt,com.custom",
                            # [18] Turn on auto guard -> y, y, y, y
                            "18", "y", "y", "y", "y",
                            # [20] Exit
                            "20",
                        ]
                    )

                    out_buf = io.StringIO()
                    with (
                        mock.patch.dict(os.environ, {"POTATO_USERS_BASE_URL": srv.base_url}),
                        mock.patch.object(potato_cli, "create_backend", return_value=backend),
                        mock.patch.object(potato_cli, "_cmd_run", side_effect=_fake_cmd_run),
                        mock.patch("builtins.input", side_effect=lambda _p="": next(prompts)),
                        mock.patch("sys.stdout", out_buf),
                    ):
                        rc = run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli)

                    self.assertEqual(rc, 0)
                    self.assertEqual(list(prompts), [])
                    self.assertEqual(captured_run_durations, [15])

                    out_text = out_buf.getvalue()
                    self.assertIn("[ Potato x Shouko ]", out_text)
                    self.assertNotIn("Invalid selection", out_text)
                    self.assertNotIn("Invalid package selection", out_text)
                    self.assertNotIn(mk_login, out_text)
                    self.assertNotIn(mk_fixed, out_text)

                    # Also verify Namespace invocation works identically
                    ns_prompts = iter(["20"])
                    ns_buf = io.StringIO()
                    with (
                        mock.patch("builtins.input", side_effect=lambda _p="": next(ns_prompts)),
                        mock.patch("sys.stdout", ns_buf),
                    ):
                        self.assertEqual(
                            run_shouko_menu(
                                argparse.Namespace(config=str(cfg_path), mock=True, backend=None, adb_serial=None, rish_path=None),
                                cli_mod=potato_cli,
                            ),
                            0,
                        )
                    self.assertIn("[ Potato x Shouko ]", ns_buf.getvalue())

                    final_cfg = load_config(cfg_path)
                    self.assertTrue(final_cfg.freeform_multi_window)
                    self.assertEqual(final_cfg.check_method, CheckMethod.HEARTBEAT_PROCESS)
                    self.assertFalse(final_cfg.auto_rotate_cookie)
                    self.assertTrue(final_cfg.auto_guard)
                    self.assertTrue(final_cfg.enable_screen_check)
                    self.assertTrue(final_cfg.screen_check_tap_reconnect)
                    self.assertEqual(final_cfg.poll_interval_sec, 6.0)
                    self.assertEqual(final_cfg.launch_stagger_sec, 3.0)
                    self.assertEqual(final_cfg.startup_grace_sec, 30.0)
                    self.assertEqual(final_cfg.package_prefixes, ["com.roblox", "zam.delt", "com.custom"])
                    self.assertTrue(final_cfg.webhook.enabled)
                    self.assertEqual(get_android_id(backend), "deadbeef00112233")
                    self.assertIn(ck_fixed, export_txt.read_text(encoding="utf-8"))
                    self.assertEqual(extract_cookie("zam.deltb", backend=backend).cookie, ck_fixed)

                    # [s] dispatch from main menu
                    menu_prompts = iter(["s", "20", "0"])
                    menu_buf = io.StringIO()
                    with (
                        mock.patch("builtins.input", side_effect=lambda _p="": next(menu_prompts)),
                        mock.patch("sys.stdout", menu_buf),
                    ):
                        rc_menu = termux_menu.run_termux_menu(
                            argparse.Namespace(config=str(cfg_path), mock=True, backend=None, adb_serial=None, rish_path=None),
                            cli_mod=potato_cli,
                        )
                    self.assertEqual(rc_menu, 0)
                    self.assertIn("[ Potato x Shouko ]", menu_buf.getvalue())
            finally:
                srv.shutdown()

    def test_shouko_cli_subcommands_and_flags(self) -> None:
        ck = _make_cookie("CLI_FIX")
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cfg_path = root / "config.json"
            setup_cfg = root / "setup.json"
            db_path = root / "Cookies"
            _create_chromium_cookies_db(db_path, ck)

            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    freeform_multi_window=True,
                    launch_stagger_sec=0.0,
                    accounts=[
                        AccountProfile(
                            id="acc-1",
                            name="Acc 1",
                            package_name="zam.deltb",
                            place_id=2753915549,
                        )
                    ],
                ),
                cfg_path,
            )

            # shouko & shk
            for cmd in ("shouko", "shk"):
                buf = io.StringIO()
                with (
                    mock.patch("builtins.input", return_value="20"),
                    mock.patch("sys.stdout", buf),
                ):
                    self.assertEqual(potato_cli.main([cmd, "--mock", "--config", str(cfg_path)]), 0)
                self.assertIn("[ Potato x Shouko ]", buf.getvalue())

            # open-all-tabs
            open_buf = io.StringIO()
            with mock.patch("sys.stdout", open_buf):
                rc_open = potato_cli.main(
                    ["open-all-tabs", "--config", str(cfg_path), "--mock", "--freeform", "--stagger", "0"]
                )
            self.assertEqual(rc_open, 0)
            self.assertIn("windowing_mode=5", open_buf.getvalue())

            # fix-cookie (TK:MK:CK injection, DB-only repair, invalid input rejection) and logout-cookie
            fix_buf = io.StringIO()
            with mock.patch("sys.stdout", fix_buf):
                rc_fix = potato_cli.main(
                    [
                        "fix-cookie",
                        "--package",
                        "zam.deltb",
                        "--db-path",
                        str(db_path),
                        "--cookie",
                        f"alice:CliSecretMK:{ck}",
                    ]
                )
            self.assertEqual(rc_fix, 0)
            self.assertNotIn("CliSecretMK", fix_buf.getvalue())
            self.assertNotIn(ck, fix_buf.getvalue())
            fix_payload = json.loads(fix_buf.getvalue())
            self.assertTrue(fix_payload["ok"])
            self.assertEqual(fix_payload["username_hint"], "alice")

            repair_buf = io.StringIO()
            with mock.patch("sys.stdout", repair_buf):
                rc_rep = potato_cli.main(
                    ["fix-cookie", "--package", "zam.deltb", "--db-path", str(db_path)]
                )
            self.assertEqual(rc_rep, 0)
            self.assertEqual(json.loads(repair_buf.getvalue())["status"], "repaired")

            bad_fix_err = io.StringIO()
            with mock.patch("sys.stderr", bad_fix_err):
                rc_bad_fix = potato_cli.main(
                    [
                        "fix-cookie",
                        "--package",
                        "zam.deltb",
                        "--db-path",
                        str(db_path),
                        "--cookie",
                        "baduser:BadPassLeak:not_a_cookie",
                    ]
                )
            self.assertEqual(rc_bad_fix, 1)
            self.assertNotIn("BadPassLeak", bad_fix_err.getvalue())

            logout_buf = io.StringIO()
            with mock.patch("sys.stdout", logout_buf):
                rc_out = potato_cli.main(
                    ["logout-cookie", "--package", "zam.deltb", "--db-path", str(db_path)]
                )
            self.assertEqual(rc_out, 0)
            out_json = json.loads(logout_buf.getvalue())
            self.assertEqual(out_json["removed_rows"], 1)
            self.assertEqual(out_json["remaining_rows"], 0)

            nonroot_err = io.StringIO()
            with (
                mock.patch.object(potato_cli, "create_backend", return_value=ShizukuBackend()),
                mock.patch("sys.stderr", nonroot_err),
            ):
                rc_nr = potato_cli.main(["logout-cookie", "--package", "zam.deltb"])
            self.assertEqual(rc_nr, 1)

            # set-android-id --show and --id
            aid_show = io.StringIO()
            with mock.patch("sys.stdout", aid_show):
                potato_cli.main(["set-android-id", "--mock", "--show"])
            self.assertIn("android_id", aid_show.getvalue())

            aid_set = io.StringIO()
            with mock.patch("sys.stdout", aid_set):
                rc_aid = potato_cli.main(["set-android-id", "--mock", "--id", "0123456789abcdef"])
            self.assertEqual(rc_aid, 0)
            self.assertTrue(json.loads(aid_set.getvalue())["verified"])

            # test-rejoin --windowing-mode 5 --dry-run
            tr_buf = io.StringIO()
            with mock.patch("sys.stdout", tr_buf):
                rc_tr = potato_cli.main(
                    ["test-rejoin", "--config", str(cfg_path), "--account", "acc-1", "--windowing-mode", "5", "--dry-run"]
                )
            self.assertEqual(rc_tr, 0)
            self.assertIn("--windowingMode 5", tr_buf.getvalue())

            # scan-packages & auto-setup with --prefix com.roblox,zam.delt
            mock_b = MockBackend(installed_packages=["com.roblox.client", "zam.deltb", "com.android.chrome"])
            with mock.patch.object(potato_cli, "create_backend", return_value=mock_b):
                scan_buf = io.StringIO()
                with mock.patch("sys.stdout", scan_buf):
                    rc_scan = potato_cli.main(
                        ["scan-packages", "--mock", "--prefix", "com.roblox,zam.delt"]
                    )
                self.assertEqual(rc_scan, 0)
                self.assertIn("com.roblox.client", scan_buf.getvalue())
                self.assertIn("zam.deltb", scan_buf.getvalue())
                self.assertNotIn("com.android.chrome", scan_buf.getvalue())

                rc_auto = potato_cli.main(
                    [
                        "auto-setup",
                        "--mock",
                        "--prefix",
                        "com.roblox,zam.delt",
                        "--non-interactive",
                        "--output",
                        str(setup_cfg),
                    ]
                )
                self.assertEqual(rc_auto, 0)
                loaded_setup = load_config(setup_cfg)
                self.assertEqual(loaded_setup.package_prefixes, ["com.roblox", "zam.delt"])
                self.assertEqual(
                    {a.package_name for a in loaded_setup.accounts},
                    {"com.roblox.client", "zam.deltb"},
                )

            # run --check-method screen_process --once
            run_buf = io.StringIO()
            with mock.patch("sys.stdout", run_buf):
                rc_run = potato_cli.main(
                    [
                        "run",
                        "--config",
                        str(cfg_path),
                        "--mock",
                        "--once",
                        "--no-tui",
                        "--no-dashboard",
                        "--check-method",
                        "screen_process",
                    ]
                )
            self.assertEqual(rc_run, 0)


def _create_uncheckpointed_wal_cookies_db(
    dest_db: Path,
    *,
    wal_cookie: str | None,
    host_key: str = ROBLOX_COOKIE_HOST,
    wal_guest_value: str = "WalUser=777",
) -> None:
    """Create a SQLite Cookies DB where WAL rows remain uncheckpointed inside `-wal`."""
    dest_db.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as staging:
        src_db = Path(staging) / "Cookies"
        conn_keep = sqlite3.connect(str(src_db))
        try:
            conn_keep.execute("PRAGMA journal_mode=WAL")
            conn_keep.execute(
                """
                CREATE TABLE cookies (
                    creation_utc INTEGER NOT NULL,
                    host_key TEXT NOT NULL,
                    top_frame_site_key TEXT NOT NULL,
                    name TEXT NOT NULL,
                    value TEXT NOT NULL,
                    path TEXT NOT NULL,
                    expires_utc INTEGER NOT NULL,
                    is_secure INTEGER NOT NULL,
                    is_httponly INTEGER NOT NULL,
                    last_access_utc INTEGER NOT NULL,
                    has_expires INTEGER NOT NULL,
                    is_persistent INTEGER NOT NULL,
                    priority INTEGER NOT NULL,
                    encrypted_value BLOB NOT NULL,
                    samesite INTEGER NOT NULL,
                    source_scheme INTEGER NOT NULL,
                    source_port INTEGER NOT NULL,
                    last_update_utc INTEGER NOT NULL
                )
                """
            )
            conn_keep.commit()
            conn_keep.execute("PRAGMA wal_checkpoint(TRUNCATE)")

            conn_writer = sqlite3.connect(str(src_db))
            try:
                conn_writer.execute("PRAGMA wal_autocheckpoint=0")
                insert_sql = """
                    INSERT INTO cookies (
                        creation_utc, host_key, top_frame_site_key, name, value, path,
                        expires_utc, is_secure, is_httponly, last_access_utc, has_expires,
                        is_persistent, priority, encrypted_value, samesite, source_scheme,
                        source_port, last_update_utc
                    ) VALUES (1, ?, '', ?, ?, '/', 999999999, 1, 1, 1, 1, 1, 1, ?, 0, 2, 443, 1)
                """
                if wal_cookie is not None:
                    conn_writer.execute(insert_sql, (host_key, ROBLOX_COOKIE_NAME, wal_cookie, b""))
                conn_writer.execute(insert_sql, (".roblox.com", "GuestData", wal_guest_value, b""))
                conn_writer.commit()
            finally:
                conn_writer.close()

            shutil.copy2(src_db, dest_db)
            for ext in ("-wal", "-shm"):
                sidecar = Path(f"{src_db}{ext}")
                if sidecar.is_file():
                    shutil.copy2(sidecar, Path(f"{dest_db}{ext}"))
        finally:
            conn_keep.close()


class _FailStartMockBackend(_ShoukoMockBackend):
    """MockBackend subclass that fails `start_intent` cleanly to test `open_all_tabs` error handling."""

    def __init__(self, *args: object, fail_rc: int = 1, fail_stderr: str = "Error: failed", **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self.fail_rc = fail_rc
        self.fail_stderr = fail_stderr

    def start_intent(self, am_args: Sequence[str] | str) -> CommandResult:
        del am_args
        return CommandResult(returncode=self.fail_rc, stdout="", stderr=self.fail_stderr)


class TestWalHostKeyScreenSafetyAndApiIdempotency(unittest.TestCase):
    """Regression suite for #134/#140 vault WAL/host_key, screen safety, API mask, and engine guards."""

    def test_wal_preservation_fix_inject_logout_and_mock_extract(self) -> None:
        ck_wal = _make_cookie("WAL_ORIG")
        ck_new = _make_cookie("WAL_INJECT")
        pkg = "zam.deltb"
        remote_db = f"/data/data/{pkg}/app_webview/Default/Cookies"

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)

            # 1. Local fix_login_cookie(cookie=None) extracts WAL cookie BEFORE clearing sidecars
            local_fix_db = root / "fix" / "Cookies"
            _create_uncheckpointed_wal_cookies_db(local_fix_db, wal_cookie=ck_wal, wal_guest_value="WalKeep=1")
            self.assertTrue(Path(f"{local_fix_db}-wal").is_file())
            rep_local = fix_login_cookie(pkg, cookie=None, db_path=local_fix_db)
            self.assertTrue(rep_local["ok"])
            self.assertTrue(rep_local["readback_verified"])
            self.assertTrue(rep_local["removed_wal"])
            self.assertFalse(Path(f"{local_fix_db}-wal").exists())
            self.assertEqual(extract_cookie_sqlite(local_fix_db).cookie, ck_wal)
            conn = sqlite3.connect(str(local_fix_db))
            try:
                guest = conn.execute("SELECT value FROM cookies WHERE name='GuestData'").fetchone()
                self.assertEqual(guest, ("WalKeep=1",))
            finally:
                conn.close()

            # 2. Local inject_cookie_sqlite preserves uncheckpointed WAL GuestData rows
            local_inj_db = root / "inj" / "Cookies"
            _create_uncheckpointed_wal_cookies_db(local_inj_db, wal_cookie=ck_wal, wal_guest_value="WalKeep=2")
            inj_res = inject_cookie_sqlite(local_inj_db, ck_new)
            self.assertTrue(inj_res.readback_verified)
            self.assertTrue(inj_res.removed_wal)
            self.assertEqual(extract_cookie_sqlite(local_inj_db).cookie, ck_new)
            conn = sqlite3.connect(str(local_inj_db))
            try:
                guest = conn.execute("SELECT value FROM cookies WHERE name='GuestData'").fetchone()
                self.assertEqual(guest, ("WalKeep=2",))
            finally:
                conn.close()

            # 3. Local logout_cookie_sqlite preserves uncheckpointed WAL GuestData rows & deletes cookie
            local_out_db = root / "out" / "Cookies"
            _create_uncheckpointed_wal_cookies_db(local_out_db, wal_cookie=ck_wal, wal_guest_value="WalKeep=3")
            out_res = logout_cookie_sqlite(local_out_db)
            self.assertEqual(out_res.removed_rows, 1)
            self.assertEqual(out_res.remaining_rows, 0)
            self.assertTrue(out_res.removed_wal)
            self.assertTrue(out_res.readback_verified)
            conn = sqlite3.connect(str(local_out_db))
            try:
                guest = conn.execute("SELECT value FROM cookies WHERE name='GuestData'").fetchone()
                self.assertEqual(guest, ("WalKeep=3",))
            finally:
                conn.close()

            # 4. MockBackend WAL extract_cookie & Android fix/inject/logout WAL preservation
            backend = _ShoukoMockBackend(installed_packages=[pkg], can_access_appdata=True)
            android_seed = root / "android_seed" / "Cookies"
            _create_uncheckpointed_wal_cookies_db(android_seed, wal_cookie=ck_wal, wal_guest_value="WalKeep=4")
            backend.push_file(android_seed, remote_db)
            backend.push_file(Path(f"{android_seed}-wal"), f"{remote_db}-wal")
            if Path(f"{android_seed}-shm").is_file():
                backend.push_file(Path(f"{android_seed}-shm"), f"{remote_db}-shm")

            # Verify MockBackend extract_cookie pulls `-wal` cleanly
            extracted_wal = extract_cookie(pkg, backend=backend)
            self.assertEqual(extracted_wal.cookie, ck_wal)

            # Android fix_login_cookie(cookie=None) preserves WAL cookie & clears remote sidecars
            rep_android = fix_login_cookie(pkg, cookie=None, backend=backend)
            self.assertTrue(rep_android["ok"])
            self.assertTrue(rep_android["removed_wal"])
            self.assertEqual(extract_cookie(pkg, backend=backend).cookie, ck_wal)

            # Android inject_cookie preserves WAL GuestData when -wal is present
            _create_uncheckpointed_wal_cookies_db(android_seed, wal_cookie=ck_wal, wal_guest_value="WalKeep=5")
            backend.push_file(android_seed, remote_db)
            backend.push_file(Path(f"{android_seed}-wal"), f"{remote_db}-wal")
            inj_android = inject_cookie(pkg, ck_new, backend=backend)
            self.assertTrue(inj_android.removed_wal)
            self.assertTrue(inj_android.readback_verified)
            self.assertEqual(extract_cookie(pkg, backend=backend).cookie, ck_new)

            # Android logout_cookie on WAL DB clears cookie and sidecars
            _create_uncheckpointed_wal_cookies_db(android_seed, wal_cookie=ck_wal, wal_guest_value="WalKeep=6")
            backend.push_file(android_seed, remote_db)
            backend.push_file(Path(f"{android_seed}-wal"), f"{remote_db}-wal")
            out_android = logout_cookie(pkg, backend=backend)
            self.assertEqual(out_android.removed_rows, 1)
            self.assertEqual(out_android.remaining_rows, 0)
            self.assertTrue(out_android.removed_wal)
            with self.assertRaises(ValueError):
                extract_cookie(pkg, backend=backend)

    def test_host_key_dot_and_bare_roblox_consistency(self) -> None:
        ck_bare = _make_cookie("BARE_HOST")
        ck_dot = _make_cookie("DOT_HOST")
        ck_new = _make_cookie("CANONICAL")

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)

            # Bare host_key='roblox.com' is inspected, logged out, and cannot survive logout
            bare_db = root / "bare_Cookies"
            _create_chromium_cookies_db(bare_db, None, extra_other_cookie=True)
            conn = sqlite3.connect(str(bare_db))
            try:
                conn.execute(
                    "INSERT INTO cookies (creation_utc, host_key, top_frame_site_key, name, value, path, "
                    "expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, "
                    "priority, encrypted_value, samesite, source_scheme, source_port, last_update_utc) "
                    "VALUES (1, 'roblox.com', '', ?, ?, '/', 999999999, 1, 1, 1, 1, 1, 1, ?, 0, 2, 443, 1)",
                    (ROBLOX_COOKIE_NAME, ck_bare, b""),
                )
                conn.commit()
            finally:
                conn.close()

            insp = inspect_cookie_sqlite(bare_db)
            self.assertTrue(insp.found)
            self.assertEqual(insp.host_key, "roblox.com")

            out = logout_cookie_sqlite(bare_db)
            self.assertEqual(out.removed_rows, 1)
            self.assertEqual(out.remaining_rows, 0)
            self.assertFalse(inspect_cookie_sqlite(bare_db).found)
            with self.assertRaises(ValueError):
                extract_cookie_sqlite(bare_db)

            # Both '.roblox.com' and 'roblox.com' rows -> inject deduplicates to 1 '.roblox.com' row
            dup_db = root / "dup_Cookies"
            _create_chromium_cookies_db(dup_db, ck_dot)
            conn = sqlite3.connect(str(dup_db))
            try:
                conn.execute(
                    "INSERT INTO cookies (creation_utc, host_key, top_frame_site_key, name, value, path, "
                    "expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, "
                    "priority, encrypted_value, samesite, source_scheme, source_port, last_update_utc) "
                    "VALUES (1, 'roblox.com', '', ?, ?, '/', 999999999, 1, 1, 1, 1, 1, 1, ?, 0, 2, 443, 1)",
                    (ROBLOX_COOKIE_NAME, ck_bare, b""),
                )
                conn.commit()
            finally:
                conn.close()

            inj = inject_cookie_sqlite(dup_db, ck_new)
            self.assertTrue(inj.readback_verified)
            conn = sqlite3.connect(str(dup_db))
            try:
                rows = conn.execute(
                    "SELECT host_key, value FROM cookies WHERE name = ?",
                    (ROBLOX_COOKIE_NAME,),
                ).fetchall()
                self.assertEqual(rows, [(ROBLOX_COOKIE_HOST, ck_new)])
            finally:
                conn.close()

            # Both rows present on logout -> both deleted
            conn = sqlite3.connect(str(dup_db))
            try:
                conn.execute(
                    "INSERT INTO cookies (creation_utc, host_key, top_frame_site_key, name, value, path, "
                    "expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, "
                    "priority, encrypted_value, samesite, source_scheme, source_port, last_update_utc) "
                    "VALUES (1, 'roblox.com', '', ?, ?, '/', 999999999, 1, 1, 1, 1, 1, 1, ?, 0, 2, 443, 1)",
                    (ROBLOX_COOKIE_NAME, ck_bare, b""),
                )
                conn.commit()
            finally:
                conn.close()
            out_both = logout_cookie_sqlite(dup_db)
            self.assertEqual(out_both.removed_rows, 2)
            self.assertEqual(out_both.remaining_rows, 0)

    def test_multi_tab_screen_process_and_enable_screen_check_in_fg_none_safety(self) -> None:
        accounts = [
            AccountProfile(
                id="tab-1",
                name="Tab 1",
                package_name="zam.deltb",
                user_id=101,
                place_id=2753915549,
                executor_workspace="/sdcard/Delta/Workspace",
            ),
            AccountProfile(
                id="tab-2",
                name="Tab 2",
                package_name="zam.deltc",
                user_id=102,
                place_id=2753915549,
                executor_workspace="/sdcard/Delta/Workspace",
            ),
        ]

        # 1. SCREEN_PROCESS with check_foreground=False (in_fg=None): must NOT kill all tabs
        b_none = MockBackend(initial_running=["zam.deltb", "zam.deltc"])
        b_none.set_mock_screen(_make_disconnect_modal_png())
        cfg_scr = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            check_method=CheckMethod.SCREEN_PROCESS,
            startup_grace_sec=0.0,
            check_foreground=False,
            accounts=accounts,
        )
        eng_none = WatchdogEngine(
            cfg_scr,
            backend=b_none,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        eng_none.run_once()
        self.assertEqual(b_none.force_stopped_packages, [])
        self.assertEqual(b_none.launched_intents, [])

        # 2. HYBRID + enable_screen_check=True with empty resumed activity (in_fg=None): must NOT kill all tabs
        b_hyb = MockBackend(initial_running=["zam.deltb", "zam.deltc"])
        b_hyb.set_resumed_package(None)
        b_hyb.set_mock_screen(_make_disconnect_modal_png())
        for uid in (101, 102):
            b_hyb.write_file(
                f"/sdcard/Delta/Workspace/potato_heartbeat_{uid}.json",
                json.dumps({"timestamp": 1000.0, "userId": uid, "placeId": 2753915549, "fps": 30}),
            )
        cfg_hyb = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            check_method=CheckMethod.HYBRID,
            startup_grace_sec=0.0,
            check_foreground=True,
            enable_screen_check=True,
            accounts=accounts,
        )
        eng_hyb = WatchdogEngine(
            cfg_hyb,
            backend=b_hyb,
            presence_client=_FakePresenceClient(
                {
                    101: _make_presence(101, PresenceType.IN_GAME, place_id=2753915549),
                    102: _make_presence(102, PresenceType.IN_GAME, place_id=2753915549),
                }
            ),  # type: ignore[arg-type]
            clock=lambda: 1001.0,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        eng_hyb.run_once()
        self.assertEqual(b_hyb.force_stopped_packages, [])
        self.assertEqual(b_hyb.launched_intents, [])

        # 3. Contrast: when zam.deltb is explicitly in foreground (in_fg=True), ONLY zam.deltb is killed/rejoined
        b_fg = MockBackend(initial_running=["zam.deltb", "zam.deltc"])
        b_fg.set_resumed_package("zam.deltb")
        b_fg.set_mock_screen(_make_disconnect_modal_png())
        cfg_fg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            check_method=CheckMethod.SCREEN_PROCESS,
            startup_grace_sec=0.0,
            check_foreground=True,
            accounts=accounts,
        )
        eng_fg = WatchdogEngine(
            cfg_fg,
            backend=b_fg,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        eng_fg.run_once()
        self.assertEqual(b_fg.force_stopped_packages, ["zam.deltb"])
        self.assertEqual(len(b_fg.launched_intents), 1)
        self.assertIn("zam.deltb", b_fg.launched_intents[0])

    def test_api_config_single_mask_idempotency_and_upsert_preserves_secret(self) -> None:
        raw_ck = _make_cookie("SINGLE_MASK_999")
        expected_masked = mask_cookie(raw_ck)
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            accounts=[
                AccountProfile(
                    id="acc-mask",
                    name="Mask Account",
                    package_name="zam.deltb",
                    place_id=2753915549,
                    cookie_env_or_ref=raw_ck,
                )
            ],
        )
        eng = WatchdogEngine(cfg, backend=MockBackend(), cpu_sample_interval_sec=0.0, post_stop_delay_sec=0.0)

        san1 = eng.get_sanitized_config()
        san2 = sanitize_config_for_api(san1)
        self.assertEqual(san1["accounts"][0]["cookie_env_or_ref"], expected_masked)
        self.assertEqual(san2["accounts"][0]["cookie_env_or_ref"], expected_masked)

        with DashboardServer(config_provider=eng.get_sanitized_config) as srv:
            port = srv.port
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/config", timeout=5.0) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(body["ok"])
        self.assertEqual(body["accounts"][0]["cookie_env_or_ref"], expected_masked)
        self.assertNotIn(raw_ck, json.dumps(body))

        # Upserting back the masked value (or *** / <redacted>) preserves the original raw cookie
        for placeholder in (expected_masked, "***", "<redacted>"):
            eng.upsert_account({"id": "acc-mask", "name": "Updated", "cookie_env_or_ref": placeholder})
            self.assertEqual(eng.config.accounts[0].cookie_env_or_ref, raw_ck)

    def test_open_all_tabs_failure_windowing_rc0_empty_prefixes_and_android_id_validation(self) -> None:
        # 1. open_all_tabs when start_intent fails: ok=False, ever_seen_running remains False
        fail_backend = _FailStartMockBackend(
            installed_packages=["zam.deltb"],
            fail_rc=1,
            fail_stderr="Error: Unable to start activity",
        )
        cfg_fail = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            launch_stagger_sec=0.0,
            accounts=[AccountProfile(id="acc-f", name="Fail", package_name="zam.deltb", place_id=2753915549)],
        )
        eng_fail = WatchdogEngine(cfg_fail, backend=fail_backend, cpu_sample_interval_sec=0.0, post_stop_delay_sec=0.0)
        res_fail = eng_fail.open_all_tabs(stagger_sec=0.0)
        self.assertEqual(len(res_fail), 1)
        self.assertFalse(res_fail[0]["ok"])
        self.assertIn("Unable to start activity", res_fail[0]["error"])
        tracker = eng_fail._trackers["acc-f"]
        self.assertFalse(tracker.ever_seen_running)
        self.assertIsNone(tracker.last_launch_ts)
        self.assertEqual(tracker.status.state, "error")
        self.assertEqual(tracker.status.consecutive_failures, 1)

        # 2. _is_windowing_mode_error handles rc=0 error text without false-triggering MockBackend
        rc0_err = CommandResult(returncode=0, stdout="", stderr="Error: Unknown option --windowingMode")
        rc0_stdout_err = CommandResult(returncode=0, stdout="Error: Unknown option --windowingMode", stderr="")
        rc0_ok = CommandResult(
            returncode=0,
            stdout="Starting: Intent { act=android.intent.action.VIEW --windowingMode 5 pkg=zam.deltb }",
            stderr="",
        )
        self.assertTrue(WatchdogEngine._is_windowing_mode_error(rc0_err))
        self.assertTrue(WatchdogEngine._is_windowing_mode_error(rc0_stdout_err))
        self.assertFalse(WatchdogEngine._is_windowing_mode_error(rc0_ok))

        class _Rc0WindowingFallbackBackend(_ShoukoMockBackend):
            def start_intent(self, am_args: Sequence[str] | str) -> CommandResult:
                tokens = am_args.split() if isinstance(am_args, str) else list(am_args)
                if "--windowingMode" in tokens:
                    self._launched_intents.append(tokens)
                    return CommandResult(returncode=0, stdout="", stderr="Error: Unknown option --windowingMode")
                return super().start_intent(am_args)

        rc0_backend = _Rc0WindowingFallbackBackend(installed_packages=["zam.deltb"])
        cfg_rc0 = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            freeform_multi_window=True,
            launch_stagger_sec=0.0,
            accounts=[AccountProfile(id="acc-fb", name="FB", package_name="zam.deltb", place_id=2753915549)],
        )
        eng_rc0 = WatchdogEngine(cfg_rc0, backend=rc0_backend, cpu_sample_interval_sec=0.0, post_stop_delay_sec=0.0)
        res_rc0 = eng_rc0.open_all_tabs(stagger_sec=0.0)
        self.assertTrue(res_rc0[0]["ok"])
        self.assertTrue(res_rc0[0]["freeform_fallback"])
        self.assertIsNone(res_rc0[0]["windowing_mode"])

        # 3. config.py rejects empty package_prefixes: []
        bad_dict = config_to_dict(default_example_config())
        bad_dict["package_prefixes"] = []
        with self.assertRaises(ValueError):
            config_from_dict(bad_dict)
        with self.assertRaises(ValueError):
            validate_config(PotatoConfig(package_prefixes=[]))

        # 4. get_android_id rejects non-16-hex strings even with rc=0
        aid_backend = _ShoukoMockBackend()
        for bogus in (
            "java.lang.SecurityException: Permission denial",
            "Error: failed",
            "null",
            "deadbeef",
            "0123456789abcdeg",
        ):
            aid_backend.force_android_id_mismatch = bogus
            self.assertIsNone(get_android_id(aid_backend))


class TestShoukoUxBugRegressions(unittest.TestCase):
    """Regression suite covering all 10 #133 Shouko/Menu UX fixes from #139."""

    def test_corrupt_config_json_handled_cleanly_in_options_13_to_16(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_cfg = Path(tmpdir) / "config.json"
            bad_cfg.write_text("{corrupt json", encoding="utf-8")

            prompts = iter(["13", "14", "15", "16", "20"])
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts)),
                mock.patch("sys.stdout", out_buf),
                mock.patch("sys.stderr", err_buf),
            ):
                rc = run_shouko_menu(str(bad_cfg), mock=True, cli_mod=potato_cli)
            self.assertEqual(rc, 0)
            self.assertEqual(list(prompts), [])
            self.assertIn("[ Potato x Shouko ]", out_buf.getvalue())
            self.assertIn("Invalid JSON", err_buf.getvalue())

    def test_option_8_non_colliding_cookie_files_and_duplicate_package_safety(self) -> None:
        ck1 = _make_cookie("BATCH_1")
        ck2 = _make_cookie("BATCH_2")
        ck3 = _make_cookie("BATCH_3")

        with _MockAuthServer(
            {
                ck1: (4001, "BatchUser1", "BatchUser1"),
                ck2: (4002, "BatchUser2", "BatchUser2"),
                ck3: (4003, "BatchUser3", "BatchUser3"),
            }
        ) as srv:
            srv_thread = __import__("threading").Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    cfg_path = root / "config.json"
                    save_config(
                        PotatoConfig(
                            backend_mode=BackendMode.MOCK,
                            accounts=[
                                AccountProfile(
                                    id="acc-disabled",
                                    name="Disabled Global",
                                    package_name="com.roblox.client",
                                    enabled=False,
                                    place_id=2753915549,
                                ),
                                AccountProfile(
                                    id="acc-enabled",
                                    name="Enabled Global",
                                    package_name="com.roblox.client",
                                    enabled=True,
                                    place_id=2753915549,
                                ),
                            ],
                        ),
                        cfg_path,
                    )
                    backend = _ShoukoMockBackend(
                        installed_packages=["com.roblox.client", "zam.deltb"],
                        can_access_appdata=True,
                    )
                    for pkg in ("com.roblox.client", "zam.deltb"):
                        db = root / f"{pkg}.sqlite"
                        _create_chromium_cookies_db(db, _make_cookie("OLD"))
                        backend.push_file(db, f"/data/data/{pkg}/app_webview/Default/Cookies")

                    # First [8] run -> writes acc-1.cookie for com.roblox.client (updates enabled account cleanly)
                    p1 = iter(["8", f"u1:p1:{ck1}", "done", "1", "0", "n", "20"])
                    with (
                        mock.patch.dict(os.environ, {"POTATO_USERS_BASE_URL": srv.base_url}),
                        mock.patch.object(potato_cli, "create_backend", return_value=backend),
                        mock.patch("builtins.input", side_effect=lambda _p="": next(p1)),
                        mock.patch("sys.stdout", io.StringIO()),
                    ):
                        self.assertEqual(run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli), 0)

                    cfg1 = load_config(cfg_path)
                    first_cookie_ref = next(a.cookie_env_or_ref for a in cfg1.accounts if a.id == "acc-enabled")
                    self.assertIsNotNone(first_cookie_ref)
                    first_file = Path(str(first_cookie_ref)[len("file:") :])
                    self.assertTrue(first_file.is_file())
                    self.assertEqual(first_file.read_text(encoding="utf-8").strip(), ck1)

                    # Second [8] run assigning 2 cookies to same clone package -> non-colliding file + [WARN] + valid config
                    p2 = iter(["8", f"u2:p2:{ck2}", f"u3:p3:{ck3}", "done", "2", "2", "n", "20"])
                    out2 = io.StringIO()
                    with (
                        mock.patch.dict(os.environ, {"POTATO_USERS_BASE_URL": srv.base_url}),
                        mock.patch.object(potato_cli, "create_backend", return_value=backend),
                        mock.patch("builtins.input", side_effect=lambda _p="": next(p2)),
                        mock.patch("sys.stdout", out2),
                    ):
                        self.assertEqual(run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli), 0)

                    self.assertIn("[WARN]", out2.getvalue())
                    # First account's cookie file was NOT overwritten
                    self.assertEqual(first_file.read_text(encoding="utf-8").strip(), ck1)
                    cfg2 = load_config(cfg_path)
                    self.assertIsNone(validate_config(cfg2))
                    second_cookie_ref = next(a.cookie_env_or_ref for a in cfg2.accounts if a.package_name == "zam.deltb")
                    self.assertNotEqual(second_cookie_ref, first_cookie_ref)
                    second_file = Path(str(second_cookie_ref)[len("file:") :])
                    self.assertEqual(second_file.read_text(encoding="utf-8").strip(), ck3)
            finally:
                srv.shutdown()

    def test_option_3_quick_wizard_preserves_shouko_fields_and_catches_ctrl_c(self) -> None:
        ck = _make_cookie("QUICK_PRESERVE")
        with _MockAuthServer({ck: (5001, "QuickUser", "QuickUser")}) as srv:
            srv_thread = __import__("threading").Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    cfg_path = Path(tmpdir) / "config.json"
                    save_config(
                        PotatoConfig(
                            backend_mode=BackendMode.MOCK,
                            check_method=CheckMethod.HEARTBEAT_PROCESS,
                            package_prefixes=["custom.prefix", "zam.delt"],
                            freeform_multi_window=True,
                            auto_rotate_cookie=False,
                            auto_guard=True,
                            run_duration_minutes=45,
                            accounts=[],
                        ),
                        cfg_path,
                    )

                    seen_prefixes: list[object] = []
                    backend = _ShoukoMockBackend(
                        installed_packages=["custom.prefix.one", "zam.deltb", "com.roblox.client"],
                        can_access_appdata=True,
                    )
                    orig_list = backend.list_packages

                    def _spy_list(prefix: object = "com.roblox") -> list[str]:
                        seen_prefixes.append(prefix)
                        return orig_list(prefix)  # type: ignore[arg-type]

                    backend.list_packages = _spy_list  # type: ignore[method-assign]

                    # 1. Full quick wizard run preserves all 6 Shouko config fields & scans existing prefixes
                    q_prompts = iter(
                        [
                            f"quick:pw:{ck}",
                            "done",
                            "n",
                            "1",
                            "2753915549",
                            "30",
                            "n",
                            "",
                            "y",
                        ]
                    )
                    with (
                        mock.patch.dict(os.environ, {"POTATO_USERS_BASE_URL": srv.base_url}),
                        mock.patch.object(potato_cli, "create_backend", return_value=backend),
                        mock.patch("builtins.input", side_effect=lambda _p="": next(q_prompts)),
                        mock.patch("sys.stdout", io.StringIO()),
                    ):
                        rc = run_quick_setup_wizard(str(cfg_path), mock=True, no_run=True, cli_mod=potato_cli)
                    self.assertEqual(rc, 0)
                    self.assertEqual(seen_prefixes, [["custom.prefix", "zam.delt"]])
                    saved = load_config(cfg_path)
                    self.assertEqual(saved.check_method, CheckMethod.HEARTBEAT_PROCESS)
                    self.assertEqual(saved.package_prefixes, ["custom.prefix", "zam.delt"])
                    self.assertTrue(saved.freeform_multi_window)
                    self.assertFalse(saved.auto_rotate_cookie)
                    self.assertTrue(saved.auto_guard)
                    self.assertEqual(saved.run_duration_minutes, 45)
                    self.assertTrue(saved.enable_screen_check)

                    # 2. KeyboardInterrupt in Step 3 returns 0 cleanly without traceback
                    step3_inputs: list[object] = [
                        f"quick:pw:{ck}",
                        "done",
                        "n",
                        "1",
                        "2753915549",
                        KeyboardInterrupt(),
                    ]
                    idx_ref = [0]

                    def _step3_input(_p: str = "") -> str:
                        val = step3_inputs[idx_ref[0]]
                        idx_ref[0] += 1
                        if isinstance(val, BaseException):
                            raise val
                        return str(val)

                    out_ki = io.StringIO()
                    with (
                        mock.patch.dict(os.environ, {"POTATO_USERS_BASE_URL": srv.base_url}),
                        mock.patch.object(potato_cli, "create_backend", return_value=backend),
                        mock.patch("builtins.input", side_effect=_step3_input),
                        mock.patch("sys.stdout", out_ki),
                    ):
                        rc_ki = run_quick_setup_wizard(str(cfg_path), mock=True, no_run=True, cli_mod=potato_cli)
                    self.assertEqual(rc_ki, 0)
                    self.assertIn("cancelled", out_ki.getvalue())
            finally:
                srv.shutdown()

    def test_option_13_logout_cancel_n_preserves_cookie_in_sqlite(self) -> None:
        ck = _make_cookie("KEEP_CANCEL")
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cfg_path = root / "config.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[AccountProfile(id="a1", name="A1", package_name="zam.deltb", place_id=2753915549)],
                ),
                cfg_path,
            )
            backend = _ShoukoMockBackend(installed_packages=["zam.deltb"], can_access_appdata=True)
            db = root / "Cookies"
            _create_chromium_cookies_db(db, ck)
            backend.push_file(db, "/data/data/zam.deltb/app_webview/Default/Cookies")

            prompts = iter(["13", "1", "0", "n", "20"])
            out_buf = io.StringIO()
            with (
                mock.patch.object(potato_cli, "create_backend", return_value=backend),
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts)),
                mock.patch("sys.stdout", out_buf),
            ):
                rc = run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli)
            self.assertEqual(rc, 0)
            self.assertEqual(list(prompts), [])
            self.assertIn("Logout cancelled", out_buf.getvalue())
            self.assertEqual(extract_cookie("zam.deltb", backend=backend).cookie, ck)

    def test_option_16_export_oserror_handled_cleanly(self) -> None:
        ck = _make_cookie("EXPORT_OSERR")
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cfg_path = root / "config.json"
            bad_export_dir = root / "existing_dir"
            bad_export_dir.mkdir(parents=True, exist_ok=True)
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[AccountProfile(id="a1", name="A1", package_name="zam.deltb", place_id=2753915549)],
                ),
                cfg_path,
            )
            backend = _ShoukoMockBackend(installed_packages=["zam.deltb"], can_access_appdata=True)
            db = root / "Cookies"
            _create_chromium_cookies_db(db, ck)
            backend.push_file(db, "/data/data/zam.deltb/app_webview/Default/Cookies")

            prompts = iter(["16", "1", "0", "n", str(bad_export_dir), "n", "20"])
            err_buf = io.StringIO()
            with (
                mock.patch.object(potato_cli, "create_backend", return_value=backend),
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts)),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", err_buf),
            ):
                rc = run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli)
            self.assertEqual(rc, 0)
            self.assertEqual(list(prompts), [])
            self.assertIn("[FAIL]", err_buf.getvalue())

    def test_option_2_enter_preserves_targets_and_rejects_negative_placeid_and_fps(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[
                        AccountProfile(
                            id="acc-job",
                            name="Job Tab",
                            package_name="com.roblox.client",
                            place_id=2753915549,
                            join_mode=JoinMode.JOB_ID,
                            job_id="11111111-2222-3333-4444-555555555555",
                        ),
                        AccountProfile(
                            id="acc-share",
                            name="Share Tab",
                            package_name="zam.deltb",
                            place_id=0,
                            join_mode=JoinMode.SHARE_LINK,
                            share_code="shareCodeABC",
                        ),
                        AccountProfile(
                            id="acc-vip",
                            name="VIP Tab",
                            package_name="zam.deltc",
                            place_id=4442272183,
                            join_mode=JoinMode.PRIVATE_SERVER_LINK,
                            private_server_code="vipCodeXYZ",
                        ),
                    ],
                ),
                cfg_path,
            )
            backend = _ShoukoMockBackend(
                installed_packages=["com.roblox.client", "zam.deltb", "zam.deltc"],
                can_access_appdata=True,
            )

            # 1. Enter ("") preserves JOB_ID, SHARE_LINK, PRIVATE_SERVER_LINK; negative fps_cap (-1) fails immediately
            prompts_keep = iter(["2", "a", "", "", "", "y", "-1", "20"])
            err_fps = io.StringIO()
            with (
                mock.patch.object(potato_cli, "create_backend", return_value=backend),
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts_keep)),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", err_fps),
            ):
                rc1 = run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli)
            self.assertEqual(rc1, 0)
            self.assertEqual(list(prompts_keep), [])
            self.assertIn("FPS_CAP must be >= 0", err_fps.getvalue())

            kept = load_config(cfg_path)
            self.assertEqual(kept.accounts[0].join_mode, JoinMode.JOB_ID)
            self.assertEqual(kept.accounts[0].job_id, "11111111-2222-3333-4444-555555555555")
            self.assertEqual(kept.accounts[1].join_mode, JoinMode.SHARE_LINK)
            self.assertEqual(kept.accounts[1].share_code, "shareCodeABC")
            self.assertEqual(kept.accounts[2].join_mode, JoinMode.PRIVATE_SERVER_LINK)
            self.assertEqual(kept.accounts[2].private_server_code, "vipCodeXYZ")

            # 2. Negative PlaceId (-5) is rejected cleanly without VIP fallback
            prompts_neg = iter(["2", "1", "0", "-5", "20"])
            err_pid = io.StringIO()
            with (
                mock.patch.object(potato_cli, "create_backend", return_value=backend),
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts_neg)),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", err_pid),
            ):
                rc2 = run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli)
            self.assertEqual(rc2, 0)
            self.assertEqual(list(prompts_neg), [])
            self.assertIn("Place ID must be > 0", err_pid.getvalue())

    def test_option_11_enter_keeps_distinct_backup_pools(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    auto_rotate_cookie=True,
                    accounts=[
                        AccountProfile(
                            id="a1",
                            name="A1",
                            package_name="com.roblox.client",
                            place_id=2753915549,
                            backup_cookies_file="pool_one.txt",
                        ),
                        AccountProfile(
                            id="a2",
                            name="A2",
                            package_name="zam.deltb",
                            place_id=2753915549,
                            backup_cookies_file="pool_two.txt",
                        ),
                    ],
                ),
                cfg_path,
            )

            prompts = iter(["11", "n", "", "20"])
            with (
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts)),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc = run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli)
            self.assertEqual(rc, 0)
            self.assertEqual(list(prompts), [])
            loaded = load_config(cfg_path)
            self.assertFalse(loaded.auto_rotate_cookie)
            self.assertEqual(loaded.accounts[0].backup_cookies_file, "pool_one.txt")
            self.assertEqual(loaded.accounts[1].backup_cookies_file, "pool_two.txt")

    def test_option_6_respects_config_json_backend_without_cli_mock_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    package_prefixes=["zam.delt"],
                    accounts=[
                        AccountProfile(id="a1", name="A1", package_name="zam.deltb", place_id=2753915549)
                    ],
                ),
                cfg_path,
            )

            fake_backend = MockBackend(installed_packages=["com.roblox.client", "zam.deltb"])
            prompts = iter(["6", "20"])
            out_buf = io.StringIO()
            with (
                mock.patch.object(potato_cli, "create_backend", return_value=fake_backend) as cb_mock,
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts)),
                mock.patch("sys.stdout", out_buf),
            ):
                rc = run_shouko_menu(str(cfg_path), mock=False, cli_mod=potato_cli)
            self.assertEqual(rc, 0)
            self.assertEqual(list(prompts), [])
            self.assertGreaterEqual(cb_mock.call_count, 2)
            out_text = out_buf.getvalue()
            self.assertIn("Potato Rejoin Doctor", out_text)
            self.assertIn("Backend: mock | Prefix: 'zam.delt' | Found: 1", out_text)
            self.assertIn("zam.deltb", out_text)

    def test_option_12_negative_delays_rejected_when_accounts_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            save_config(PotatoConfig(backend_mode=BackendMode.MOCK, accounts=[]), cfg_path)

            prompts = iter(["12", "5", "5", "45", "-10", "20"])
            err_buf = io.StringIO()
            with (
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts)),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", err_buf),
            ):
                rc = run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli)
            self.assertEqual(rc, 0)
            self.assertEqual(list(prompts), [])
            self.assertIn("Invalid delay value", err_buf.getvalue())

    def test_option_19_1_2_account_manager_preserves_require_heartbeat(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[
                        AccountProfile(
                            id="acc-hb",
                            name="Heartbeat Account",
                            package_name="zam.deltb",
                            place_id=2753915549,
                            require_heartbeat=True,
                        )
                    ],
                ),
                cfg_path,
            )

            prompts = iter(
                [
                    "19",
                    "1",
                    "2",
                    str(cfg_path),
                    "acc-hb",
                    "Updated Name",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "20",
                ]
            )
            with (
                mock.patch("builtins.input", side_effect=lambda _p="": next(prompts)),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc = run_shouko_menu(str(cfg_path), mock=True, cli_mod=potato_cli)
            self.assertEqual(rc, 0)
            self.assertEqual(list(prompts), [])
            loaded = load_config(cfg_path)
            self.assertEqual(loaded.accounts[0].name, "Updated Name")
            self.assertTrue(loaded.accounts[0].require_heartbeat)


if __name__ == "__main__":
    unittest.main()
