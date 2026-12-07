"""Pass-3 perfection-sweep regression tests covering headline Pass-2 fixes across all modules."""

from __future__ import annotations

import copy
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
from typing import Any, Optional
import unittest
from unittest import mock
import urllib.error
import urllib.request
import zlib

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import potato_rejoin
from potato_rejoin import (
    backends,
    cli,
    cookie_vault,
    discord_bot,
    engine as engine_mod,
    error_policy,
    optimizer,
    parsers,
    roblox_api,
    screen_detector,
    server,
    setup_wizard,
    termux_menu,
    webhook,
)
from potato_rejoin.backends import (
    CommandResult,
    MockBackend,
    PrivilegeBackend,
    RootBackend,
    TermuxNonRootBackend,
    detect_environment,
)
from potato_rejoin.config import (
    default_example_config,
    load_config,
    save_config,
    validate_config,
)
from potato_rejoin.engine import WatchdogEngine
from potato_rejoin.error_policy import (
    HourlyCircuitBreaker,
    evaluate_recovery,
    parse_error_code_from_message,
)
from potato_rejoin.models import (
    AccountProfile,
    BackendMode,
    DetectionEvent,
    HeartbeatPayload,
    JoinMode,
    OptimizerConfig,
    PotatoConfig,
    RecoveryAction,
    ServerConfig,
    WebhookConfig,
)
from potato_rejoin.optimizer import (
    TRIM_MEMORY_LEVELS,
    send_trim_memory,
    set_freeform_multi_window,
)
from potato_rejoin.parsers import (
    parse_host_cpu_stat,
    parse_logcat_events,
    parse_meminfo_kb,
)
from potato_rejoin.roblox_api import PresenceInfo, PresenceType, ShareLinkResolver
from potato_rejoin.screen_detector import (
    PNG_SIGNATURE,
    _decode_png_rgb_bytearray,
    _png_chunk,
)
from potato_rejoin.server import DashboardState, PotatoDashboardServer

_PROD_COOKIE = (
    "_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you-"
    "and-to-steal-your-ROBUX-and-items.|_CAEaAhADGgk1MjM0NTY3ODkwABCDEF1234567890_-"
    "XYZ9876543210abcdefABCDEF0123456789"
)


class _StubShellBackend(PrivilegeBackend):
    """Deterministic shell-backed PrivilegeBackend double with zero ADB/OS calls."""

    name = "stub_shell"
    can_read_proc = True
    can_force_stop = True
    can_access_appdata = False

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.commands: list[str] = []

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        self.commands.append(cmd)
        return self._handler(cmd, timeout)

    def start_intent(self, args: Any) -> CommandResult:
        return CommandResult(returncode=0, stdout="", stderr="")


class _RaisingReadHTTPError(urllib.error.HTTPError):
    """HTTPError whose .read() raises a caller-specified transport error."""

    def __init__(
        self,
        url: str,
        code: int,
        msg: str,
        hdrs: Any,
        read_exc: BaseException,
    ) -> None:
        super().__init__(url, code, msg, hdrs, fp=None)
        self._read_exc = read_exc

    def read(self, amt: Optional[int] = None) -> bytes:
        raise self._read_exc

    def close(self) -> None:
        return None


def _make_non_contiguous_idat_png(width: int = 4, height: int = 4) -> bytes:
    """Build a valid 4x4 RGB PNG whose IDAT chunks are split by a tEXt chunk."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanlines = b"".join(b"\x00" + (b"\x10\x20\x30" * width) for _ in range(height))
    comp = zlib.compress(raw_scanlines)
    mid = max(1, len(comp) // 2)
    return (
        PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", comp[:mid])
        + _png_chunk(b"tEXt", b"Comment\x00split-idat")
        + _png_chunk(b"IDAT", comp[mid:])
        + _png_chunk(b"IEND", b"")
    )


def _make_zlib_bomb_png(width: int = 4, height: int = 4, inflated_bytes: int = 16 * 1024 * 1024) -> bytes:
    """Build a tiny compressed PNG whose IDAT expands far past expected scanline length."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    bomb = zlib.compress(b"\x00" * inflated_bytes, level=9)
    return (
        PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", bomb)
        + _png_chunk(b"IEND", b"")
    )


def _strip_lua_comments(source: str) -> str:
    no_block = re.sub(r"--\[(=*)\[.*?\]\1\]", "", source, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_block)


class CorePass2RegressionTests(unittest.TestCase):
    """Targeted regression tests for Core Pass-2 fixes (#279)."""

    def test_batch_pid_and_sample_non_timeout_failure_preserves_alive_state(self) -> None:
        backend = _StubShellBackend(
            lambda _cmd, _t: CommandResult(
                returncode=1,
                stdout="",
                stderr="error: device offline",
                timed_out=False,
            )
        )
        pids_map, complete = backend._get_pids_batch_shell_status(["com.roblox.client"])
        self.assertFalse(complete)
        self.assertEqual(pids_map, {"com.roblox.client": []})

        sampled = backend._sample_processes_batch_shell(["com.roblox.client"])
        # Unconfirmed package must be omitted so engine preserves prior alive state.
        self.assertNotIn("com.roblox.client", sampled)

    def test_termux_non_root_start_intent_whitespace_stderr_no_index_error(self) -> None:
        backend = TermuxNonRootBackend()
        ws_fail = CommandResult(returncode=1, stdout="   \n\t ", stderr="  \n ", timed_out=False)
        with mock.patch.object(backends, "_call_exec_argv", return_value=ws_fail):
            res = backend.start_intent(["am", "start", "-a", "android.intent.action.VIEW"])
        self.assertFalse(res.ok)
        self.assertEqual(res.returncode, 1)
        self.assertIn("exit 1", res.stderr)

    def test_root_backend_aosp_uid0_fallback_preserves_rc1(self) -> None:
        rb = RootBackend(su_path="/system/bin/su")
        self.assertEqual(rb._su_mode, "dash_c")
        calls: list[list[str]] = []

        def fake_exec(argv: list[str], *, timeout: float = 10.0, env: Any = None) -> CommandResult:
            calls.append(list(argv))
            if argv[:2] == ["/system/bin/su", "-c"]:
                return CommandResult(returncode=2, stdout="", stderr="usage: su [UID]", timed_out=False)
            if argv[:4] == ["/system/bin/su", "0", "sh", "-c"]:
                return CommandResult(returncode=1, stdout="", stderr="", timed_out=False)
            raise AssertionError(f"Unexpected argv: {argv!r}")

        with mock.patch.object(backends, "_call_exec_argv", side_effect=fake_exec):
            res = rb.run_shell("pidof com.roblox.client")

        self.assertEqual(res.returncode, 1)
        self.assertEqual(rb._su_mode, "aosp_uid0")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][:4], ["/system/bin/su", "0", "sh", "-c"])

    def test_parse_logcat_android11_15_tombstone_presignal_and_interleaved_fatal(self) -> None:
        # Android 11-15 main-process tombstone where `pid: >>> pkg <<<` precedes `signal 11`
        # emitted by crash_dump64 (pid 99999), followed by an Abort message and backtrace.
        tombstone_main = "\n".join(
            [
                "01-01 12:00:00.100 99999 99999 F DEBUG   : *** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***",
                "01-01 12:00:00.101 99999 99999 F DEBUG   : pid: 12345, tid: 12399, name: RenderThread  >>> com.roblox.clon1 <<<",
                "01-01 12:00:00.102 99999 99999 F DEBUG   : signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0",
                "01-01 12:00:00.103 99999 99999 F DEBUG   : Abort message: 'foo.bar.unrelated failed in helper'",
                "01-01 12:00:00.104 99999 99999 F DEBUG   :     #00 pc 0000000000123456 /data/app/com.roblox.clon1/lib/arm64/libroblox.so",
            ]
        )
        events_c1 = parse_logcat_events(tombstone_main, package_name="com.roblox.clon1")
        events_c2 = parse_logcat_events(tombstone_main, package_name="com.roblox.clon2")
        self.assertEqual(len(events_c1), 1)
        self.assertEqual(events_c1[0].kind, "native_crash")
        self.assertEqual(events_c1[0].package_name, "com.roblox.clon1")
        self.assertEqual(events_c1[0].pid, 12345)
        self.assertEqual(events_c2, [])

        # Subprocess tombstone (`>>> com.roblox.clon1:push <<<`) must be filtered out even if backtrace mentions libroblox.so.
        tombstone_subproc = "\n".join(
            [
                "01-01 12:00:05.100 99999 99999 F DEBUG   : *** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***",
                "01-01 12:00:05.101 99999 99999 F DEBUG   : pid: 22345, tid: 22399, name: PushWorker  >>> com.roblox.clon1:push <<<",
                "01-01 12:00:05.102 99999 99999 F DEBUG   : signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0",
                "01-01 12:00:05.103 99999 99999 F DEBUG   :     #00 pc 0000000000123456 /data/app/com.roblox.clon1/lib/arm64/libroblox.so",
            ]
        )
        self.assertEqual(parse_logcat_events(tombstone_subproc, package_name="com.roblox.clon1"), [])

        interleaved_fatal = "\n".join(
            [
                "01-01 12:01:00.100  1111  1112 E AndroidRuntime: FATAL EXCEPTION: main",
                "01-01 12:01:00.101  2222  2223 E AndroidRuntime: Process: com.roblox.clon2, PID: 2222",
                "01-01 12:01:00.102  1111  1112 E AndroidRuntime: Process: com.roblox.clon1, PID: 1111",
                "01-01 12:01:00.103  1111  1112 E AndroidRuntime: java.lang.RuntimeException: boom",
            ]
        )
        fatal_c1 = parse_logcat_events(interleaved_fatal, package_name="com.roblox.clon1")
        fatal_c2 = parse_logcat_events(interleaved_fatal, package_name="com.roblox.clon2")
        self.assertEqual(len(fatal_c1), 1)
        self.assertEqual(fatal_c1[0].package_name, "com.roblox.clon1")
        self.assertEqual(fatal_c1[0].pid, 1111)
        self.assertEqual(fatal_c2, [])

    def test_parse_logcat_tombstone_header_clears_prior_unfinished_sigsegv_window(self) -> None:
        # Unfinished SIGSEGV from com.other.app (no libroblox.so), followed within 50 lines
        # by a new `*** ***` tombstone header for com.roblox.client whose `>>> pkg <<<` line
        # was truncated: prior sigsegv_pkg must NOT bleed into the new tombstone.
        log_text = "\n".join(
            [
                "01-01 12:00:00.100 5000 5000 F DEBUG   : pid: 5000, tid: 5001, name: Thread-1  >>> com.other.app <<<",
                "01-01 12:00:00.101 5000 5000 F DEBUG   : signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0",
                "01-01 12:00:01.000 9999 9999 F DEBUG   : *** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***",
                "01-01 12:00:01.001 9999 9999 F DEBUG   : signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0",
                "01-01 12:00:01.002 9999 9999 F DEBUG   :     #00 pc 0000000000123456 /data/app/com.roblox.client/lib/arm64/libroblox.so",
            ]
        )
        events_roblox = parse_logcat_events(log_text, package_name="com.roblox.client")
        events_other = parse_logcat_events(log_text, package_name="com.other.app")
        self.assertEqual(len(events_roblox), 1)
        self.assertEqual(events_roblox[0].kind, "native_crash")
        self.assertEqual(events_roblox[0].package_name, "com.roblox.client")
        self.assertEqual(events_other, [])

    def test_error_policy_vietnamese_ma_loi_and_temp_ban_from_experience(self) -> None:
        self.assertEqual(parse_error_code_from_message("Đã ngắt kết nối (Mã lỗi: 277)"), 277)
        self.assertEqual(parse_error_code_from_message("MÃ LỖI: 267"), 267)
        self.assertEqual(parse_error_code_from_message("Ma loi=529"), 529)

        dec = evaluate_recovery(
            error_code=267,
            event_kind="disconnect",
            message="You were banned from this experience for 2 weeks",
        )
        self.assertNotEqual(dec.action, RecoveryAction.STOP_ALERT_RESTRICTED)
        self.assertTrue(dec.should_rejoin)

    def test_hourly_circuit_breaker_check_quota_wait_sec(self) -> None:
        cb = HourlyCircuitBreaker(window_sec=3600.0, clock=lambda: 500.0)
        for ts in (0.0, 100.0, 200.0, 300.0, 400.0):
            cb.record_rejoin("acc1", now=ts)
        allowed, wait_sec = cb.check_quota("acc1", max_rejoins_per_hour=2, now=500.0)
        self.assertFalse(allowed)
        # 5 events with quota=2 -> release_idx = 5 - 2 = 3 (ts=300.0) -> (300 + 3600) - 500 = 3400.0
        self.assertAlmostEqual(wait_sec, 3400.0, places=3)

    def test_send_trim_memory_ui_hidden_maps_to_hidden_keeping_levels_tuple(self) -> None:
        self.assertIn("UI_HIDDEN", TRIM_MEMORY_LEVELS)
        self.assertNotIn("HIDDEN", TRIM_MEMORY_LEVELS)

        backend = _StubShellBackend(lambda _cmd, _t: CommandResult(returncode=0, stdout="", stderr=""))
        res = send_trim_memory(backend, "com.roblox.client", "UI_HIDDEN")
        self.assertTrue(res.ok)
        self.assertEqual(backend.commands, ["am send-trim-memory com.roblox.client HIDDEN"])

    def test_set_freeform_multi_window_silent_security_exception_returns_fail(self) -> None:
        backend = _StubShellBackend(
            lambda _cmd, _t: CommandResult(
                returncode=0,
                stdout="",
                stderr="SecurityException: Permission denial: writing to settings requires WRITE_SECURE_SETTINGS",
            )
        )
        res = set_freeform_multi_window(backend, True)
        self.assertFalse(res.ok)
        self.assertEqual(res.returncode, 1)
        self.assertIn("SecurityException", res.detail)

    def test_parse_host_cpu_stat_sums_first_8_fields(self) -> None:
        raw = "cpu  100 20 30 400 10 5 5 10 50 25\ncpu0 50 10 15 200 5 2 2 5 25 12\n"
        parsed = parse_host_cpu_stat(raw)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        total, idle = parsed
        # sum(values[:8]) = 100+20+30+400+10+5+5+10 = 580 (excludes guest=50, guest_nice=25)
        self.assertEqual(total, 580)
        self.assertEqual(idle, 410)

    def test_parse_meminfo_kb_bare_comma_safe(self) -> None:
        raw = "\n".join(
            [
                "Applications Memory Usage (in Kilobytes):",
                "TOTAL PSS: ,   TOTAL RSS: ,   TOTAL SWAP PSS: ,",
                "TOTAL: ,",
            ]
        )
        sample = parse_meminfo_kb(raw)
        self.assertIsNone(sample.total_pss_kb)
        self.assertIsNone(sample.total_rss_kb)
        self.assertIsNone(sample.swap_pss_kb)

    def test_detect_environment_uid20000_does_not_match_shizuku_uid2000(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_rish = Path(tmp) / "rish"
            fake_rish.write_text("#!/system/bin/sh\necho id\n", encoding="utf-8")

            def fake_exec(argv: list[str], *, timeout: float = 2.5, env: Any = None) -> CommandResult:
                if argv and argv[0] == str(fake_rish):
                    return CommandResult(returncode=0, stdout="uid=20000(u0_a100) gid=20000(u0_a100)\n", stderr="")
                return CommandResult(returncode=1, stdout="", stderr="not found")

            with (
                mock.patch.object(backends, "_call_exec_argv", side_effect=fake_exec),
                mock.patch.object(backends, "_exec_argv", return_value=CommandResult(1, "", "")),
                mock.patch.object(backends.shutil, "which", return_value=None),
            ):
                rep_bad = detect_environment(rish_path=str(fake_rish), su_path="/nonexistent/su", probe=True)
                self.assertFalse(rep_bad.shizuku_available)

            def fake_exec_ok(argv: list[str], *, timeout: float = 2.5, env: Any = None) -> CommandResult:
                if argv and argv[0] == str(fake_rish):
                    return CommandResult(returncode=0, stdout="uid=2000(shell) gid=2000(shell)\n", stderr="")
                return CommandResult(returncode=1, stdout="", stderr="not found")

            with (
                mock.patch.object(backends, "_call_exec_argv", side_effect=fake_exec_ok),
                mock.patch.object(backends, "_exec_argv", return_value=CommandResult(1, "", "")),
                mock.patch.object(backends.shutil, "which", return_value=None),
            ):
                rep_ok = detect_environment(rish_path=str(fake_rish), su_path="/nonexistent/su", probe=True)
                self.assertTrue(rep_ok.shizuku_available)


class NetPass2RegressionTests(unittest.TestCase):
    """Targeted regression tests for Net Pass-2 fixes (#280)."""

    def test_production_roblosecurity_cookie_redacted_in_discord_bot_and_webhook(self) -> None:
        raw = f"Cookie header: .ROBLOSECURITY={_PROD_COOKIE}; path=/"
        bot_clean = discord_bot._scrub_bot_secrets(raw)
        wh_clean = webhook._scrub_webhook_secrets(raw)
        for cleaned in (bot_clean, wh_clean):
            self.assertNotIn("CAEaAhAD", cleaned)
            self.assertNotIn("WARNING:-DO-NOT-SHARE-THIS", cleaned)
            self.assertIn("<redacted>", cleaned)

    def test_dashboard_api_config_account_and_actions_never_leak_cookie(self) -> None:
        def upsert_handler(_body: dict[str, Any]) -> AccountProfile:
            return AccountProfile(
                id="acc1",
                name="Account 1",
                package_name="com.roblox.client",
                place_id=2753915549,
                cookie_env_or_ref=_PROD_COOKIE,
            )

        def action_handler(action: str, _body: dict[str, Any]) -> Any:
            if action == "check_cookies":
                return AccountProfile(
                    id="acc1",
                    name="Account 1",
                    package_name="com.roblox.client",
                    place_id=2753915549,
                    cookie_env_or_ref=_PROD_COOKIE,
                )
            return {
                "ok": True,
                "result": {
                    "cookie_env_or_ref": _PROD_COOKIE,
                    "discord_bot": {"bot_token_env_or_ref": "BOT_SECRET_123"},
                    "config": {
                        "accounts": [{"id": "acc1", "cookie_env_or_ref": _PROD_COOKIE}],
                    },
                },
            }

        srv = PotatoDashboardServer(
            host="127.0.0.1",
            port=0,
            account_upsert_handler=upsert_handler,
            action_handler=action_handler,
        )
        srv.start()
        try:
            for endpoint, payload in (
                (
                    "/api/config/account",
                    {"id": "acc1", "name": "Account 1", "package_name": "com.roblox.client", "place_id": 2753915549},
                ),
                ("/api/actions", {"action": "scan_packages"}),
                ("/api/actions", {"action": "check_cookies"}),
            ):
                req = urllib.request.Request(
                    f"{srv.base_url}{endpoint}",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    body_text = resp.read().decode("utf-8")
                self.assertNotIn(_PROD_COOKIE, body_text)
                self.assertNotIn("CAEaAhAD", body_text)
                self.assertNotIn("XYZ9876543210", body_text)
                self.assertNotIn("BOT_SECRET_123", body_text)
                parsed = json.loads(body_text)
                self.assertTrue(parsed.get("ok"))
                self.assertIn("result", parsed)
        finally:
            srv.stop()

    def test_webhook_send_embed_survives_httperror_read_oserror(self) -> None:
        notifier = webhook.DiscordWebhookNotifier(
            enabled=True,
            url="https://discord.com/api/webhooks/123456789/secret_token_abc",
            min_interval_sec=0.0,
            time_fn=lambda: 100.0,
        )
        err = _RaisingReadHTTPError(
            "https://discord.com/api/webhooks/123456789/secret_token_abc",
            429,
            "Too Many Requests",
            {"Retry-After": "3"},
            OSError("connection reset while reading body"),
        )
        with mock.patch.object(webhook.urllib.request, "urlopen", side_effect=err):
            res = notifier.send_embed(title="Test", description="desc", force=True)
        self.assertFalse(res.sent)
        self.assertEqual(res.status_code, 429)
        self.assertNotIn("secret_token_abc", res.error or "")

    def test_discord_bot_request_survives_httperror_read_incompleteread(self) -> None:
        bot = discord_bot.DiscordBotController(
            bot_token="FAKE_BOT_TOKEN_XYZ",
            channel_id="1234567890",
            max_rate_limit_retries=1,
            sleep_fn=lambda _s: None,
        )
        err = _RaisingReadHTTPError(
            "https://discord.com/api/v10/channels/1234567890/messages",
            429,
            "Too Many Requests",
            {"Retry-After": "0.01"},
            http.client.IncompleteRead(b"partial"),
        )

        class _OkResp:
            status = 200

            def __enter__(self) -> "_OkResp":
                return self

            def __exit__(self, *args: Any) -> bool:
                return False

            def read(self, _amt: int = -1) -> bytes:
                return b'{"ok": true}'

        with mock.patch.object(discord_bot.urllib.request, "urlopen", side_effect=[err, _OkResp()]):
            out = bot._request("GET", "/channels/1234567890/messages")
        self.assertEqual(out, {"ok": True})

    def test_dashboard_early_401_post_drain_prevents_tcp_rst(self) -> None:
        srv = PotatoDashboardServer(host="127.0.0.1", port=0, auth_token="top-secret-token")
        srv.start()
        try:
            body = json.dumps({"action": "noop", "pad": "x" * 4096}).encode("utf-8")
            headers = (
                f"POST /api/actions HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{srv.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            for _ in range(5):
                with socket.create_connection(("127.0.0.1", srv.port), timeout=5.0) as sock:
                    sock.sendall(headers)
                    sock.sendall(body)
                    chunks: list[bytes] = []
                    while True:
                        part = sock.recv(4096)
                        if not part:
                            break
                        chunks.append(part)
                raw_resp = b"".join(chunks)
                self.assertTrue(raw_resp.startswith(b"HTTP/1.1 401") or raw_resp.startswith(b"HTTP/1.0 401"))
                self.assertIn(b"Unauthorized", raw_resp)
        finally:
            srv.stop()

    def test_parse_account_entry_line_mixed_delimiter_no_password_leak(self) -> None:
        ck1, user1 = cookie_vault.parse_account_entry_line(f"myuser:SuperSecretPass|{_PROD_COOKIE}")
        self.assertEqual(ck1, _PROD_COOKIE)
        self.assertEqual(user1, "myuser")
        self.assertNotIn("SuperSecretPass", user1 or "")

        ck2, user2 = cookie_vault.parse_account_entry_line(f"myuser|SuperSecretPass:{_PROD_COOKIE}")
        self.assertEqual(ck2, _PROD_COOKIE)
        self.assertEqual(user2, "myuser")
        self.assertNotIn("SuperSecretPass", user2 or "")

        ck3, user3 = cookie_vault.parse_account_entry_line(f'"my:user":SuperSecretPass:{_PROD_COOKIE}')
        self.assertEqual(ck3, _PROD_COOKIE)
        self.assertEqual(user3, "my:user")

        with self.assertRaises(ValueError):
            cookie_vault.parse_account_entry_line(f'"unclosed:pass:{_PROD_COOKIE}')

    def test_inject_cookie_sqlite_chromium_creation_utc_pk_and_cross_site_cols(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "Cookies"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    """
                    CREATE TABLE cookies (
                        creation_utc INTEGER PRIMARY KEY,
                        host_key TEXT NOT NULL,
                        top_frame_site_key TEXT NOT NULL DEFAULT '',
                        name TEXT NOT NULL,
                        value TEXT NOT NULL,
                        encrypted_value BLOB NOT NULL DEFAULT X'',
                        path TEXT NOT NULL,
                        expires_utc INTEGER NOT NULL,
                        is_secure INTEGER NOT NULL,
                        is_httponly INTEGER NOT NULL,
                        last_access_utc INTEGER NOT NULL,
                        has_expires INTEGER NOT NULL,
                        is_persistent INTEGER NOT NULL,
                        priority INTEGER NOT NULL,
                        samesite INTEGER NOT NULL,
                        source_scheme INTEGER NOT NULL,
                        source_port INTEGER NOT NULL,
                        has_cross_site_ancestor INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

            res1 = cookie_vault.inject_cookie_sqlite(db_path, _PROD_COOKIE, create_backup=False)
            self.assertTrue(res1.readback_verified)
            self.assertEqual(res1.action, "inserted")

            conn = sqlite3.connect(str(db_path))
            try:
                row = conn.execute(
                    "SELECT creation_utc, value, top_frame_site_key, has_cross_site_ancestor "
                    "FROM cookies WHERE name = '.ROBLOSECURITY'"
                ).fetchone()
                self.assertIsNotNone(row)
                assert row is not None
                self.assertGreater(int(row[0]), 0)
                self.assertEqual(row[1], _PROD_COOKIE)
                self.assertEqual(row[2], "")
                self.assertEqual(row[3], 0)

                # Dirty the cross-site columns and verify UPDATE resets both cleanly.
                conn.execute(
                    "UPDATE cookies SET top_frame_site_key = 'https://evil.example', has_cross_site_ancestor = 1 "
                    "WHERE name = '.ROBLOSECURITY'"
                )
                conn.commit()
            finally:
                conn.close()

            new_cookie = _PROD_COOKIE + "UPDATED"
            res2 = cookie_vault.inject_cookie_sqlite(db_path, new_cookie, create_backup=False)
            self.assertTrue(res2.readback_verified)
            self.assertEqual(res2.action, "updated")

            conn = sqlite3.connect(str(db_path))
            try:
                row2 = conn.execute(
                    "SELECT value, top_frame_site_key, has_cross_site_ancestor "
                    "FROM cookies WHERE name = '.ROBLOSECURITY'"
                ).fetchone()
                self.assertEqual(row2, (new_cookie, "", 0))
            finally:
                conn.close()

    def test_share_link_resolver_code_query_and_skips_empty_nested_map(self) -> None:
        resolver = ShareLinkResolver(sleep_fn=lambda _s: None)
        captured: dict[str, Any] = {}

        def fake_request(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
            captured["method"] = method
            captured["path"] = path
            captured["json_body"] = kwargs.get("json_body")
            return {
                "privateServerInviteData": {},
                "experienceInviteData": {
                    "placeId": 2753915549,
                    "universeId": 994732206,
                    "linkCode": "   ",
                    "privateServerAccessCode": "access-code-777",
                    "status": "Valid",
                },
            }

        with mock.patch.object(resolver, "_request_json", side_effect=fake_request):
            resolved = resolver.resolve_share_link(
                "code=deadbeef123456&type=ExperienceInvite",
                cookie=_PROD_COOKIE,
            )

        self.assertEqual(captured["json_body"], {"linkId": "deadbeef123456", "linkType": "ExperienceInvite"})
        self.assertEqual(resolved.link_id, "deadbeef123456")
        self.assertEqual(resolved.link_type, "ExperienceInvite")
        self.assertEqual(resolved.place_id, 2753915549)
        self.assertEqual(resolved.private_server_access_code, "access-code-777")

    def test_scrub_webhook_secrets_strips_url_userinfo(self) -> None:
        url = "https://admin:superpass123@discord.com/api/webhooks/123456789/secretTokenXYZ"
        msg = f"HTTP error posting to {url}"
        s1 = webhook._scrub_webhook_secrets(msg, target_url=url)
        s2 = webhook._scrub_webhook_secrets(msg)
        for out in (s1, s2):
            self.assertNotIn("superpass123", out)
            self.assertNotIn("admin:", out)
            self.assertNotIn("secretTokenXYZ", out)


class EnginePass2RegressionTests(unittest.TestCase):
    """Targeted regression tests for Engine/Config/Screen/Wizard Pass-2 fixes (#282)."""

    def _make_single_account_config(
        self,
        *,
        user_id: Optional[int] = 1001,
        username: Optional[str] = "player1",
        startup_grace_sec: float = 30.0,
        heartbeat_timeout_sec: float = 60.0,
        executor_workspace: Optional[str] = None,
    ) -> PotatoConfig:
        return PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=startup_grace_sec,
            server=ServerConfig(host="127.0.0.1", port=8787),
            accounts=[
                AccountProfile(
                    id="acc1",
                    name="Account 1",
                    package_name="com.roblox.client",
                    place_id=2753915549,
                    user_id=user_id,
                    username=username,
                    heartbeat_timeout_sec=heartbeat_timeout_sec,
                    executor_workspace=executor_workspace,
                )
            ],
        )

    def test_suppressed_error_reported_heartbeat_falls_back_to_missing_or_stale(self) -> None:
        now_box = [1000.0]
        backend = MockBackend()
        cfg = self._make_single_account_config(startup_grace_sec=30.0, heartbeat_timeout_sec=60.0)
        eng = WatchdogEngine(cfg, backend=backend, clock=lambda: now_box[0], monotonic_clock=lambda: now_box[0])
        tr = eng._trackers["acc1"]
        backend.start_intent(["am", "start", "-p", "com.roblox.client"])

        # Case A: pre-launch error_reported heartbeat suppressed in Step 2b -> degrades to "missing" -> triggers recovery.
        tr.profile.require_heartbeat = True
        tr.last_launch_ts = 900.0
        tr.last_launch_wall_ts = 900.0
        tr.ever_seen_running = True
        eng.heartbeat_store.record_heartbeat(
            HeartbeatPayload(
                timestamp=850.0,
                account_id="acc1",
                package_name="com.roblox.client",
                user_id=1001,
                username="player1",
                error_code=277,
                error_message="Lost connection",
                error_timestamp=850.0,
                source="http",
            )
        )
        hb_eval_a = eng.heartbeat_store.evaluate_account(tr.profile, now=now_box[0])
        self.assertEqual(hb_eval_a.status, "error_reported")
        ev_a, dec_a, _ = eng._classify_account_incident(
            tr,
            alive=True,
            in_foreground=True,
            cpu_percent=10.0,
            hb_eval=hb_eval_a,
            lua_events=[],
            log_events=[],
            enabled_count=1,
            mono_now=now_box[0],
            wall_now=now_box[0],
        )
        self.assertIsNotNone(ev_a)
        self.assertIsNotNone(dec_a)
        assert ev_a is not None
        self.assertEqual(ev_a.kind, "heartbeat_stale")
        self.assertIn("awaiting post-launch heartbeat", ev_a.message.lower())

        # Case B: stale error_reported heartbeat on already-running account with frozen CPU -> degrades to "stale".
        tr.profile.require_heartbeat = False
        tr.last_launch_ts = None
        tr.last_launch_wall_ts = None
        tr.last_handled_hb_err_key = (277, 850.0, 850.0)
        hb_eval_b = eng.heartbeat_store.evaluate_account(tr.profile, now=now_box[0])
        self.assertEqual(hb_eval_b.status, "error_reported")
        ev_b, dec_b, _ = eng._classify_account_incident(
            tr,
            alive=True,
            in_foreground=True,
            cpu_percent=0.0,
            hb_eval=hb_eval_b,
            lua_events=[],
            log_events=[],
            enabled_count=1,
            mono_now=now_box[0],
            wall_now=now_box[0],
        )
        self.assertIsNotNone(ev_b)
        self.assertIsNotNone(dec_b)
        assert ev_b is not None
        self.assertEqual(ev_b.kind, "cpu_freeze")

    def test_live_unbound_clone_pre_running_paused_or_halted_blocks_ambiguous_cross_bind(self) -> None:
        for peer_mode in ("pre_running", "paused", "halted"):
            with self.subTest(peer_mode=peer_mode):
                now = 2000.0
                backend = MockBackend()
                cfg = PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    server=ServerConfig(host="127.0.0.1", port=8787),
                    accounts=[
                        AccountProfile(
                            id="acc1",
                            name="Clone 1",
                            package_name="com.roblox.clon1",
                            place_id=2753915549,
                            executor_workspace="/storage/emulated/0/Delta/Workspace",
                        ),
                        AccountProfile(
                            id="acc2",
                            name="Clone 2",
                            package_name="com.roblox.clon2",
                            place_id=2753915549,
                            executor_workspace="/storage/emulated/0/Delta/Workspace",
                        ),
                    ],
                )
                eng = WatchdogEngine(cfg, backend=backend, clock=lambda: now, monotonic_clock=lambda: now)
                t1 = eng._trackers["acc1"]
                t2 = eng._trackers["acc2"]
                t1.last_launch_ts = now - 5.0
                t1.last_launch_wall_ts = now - 5.0

                if peer_mode == "pre_running":
                    t2.last_launch_ts = None
                elif peer_mode == "paused":
                    t2.status.paused = True
                    t2.last_launch_ts = now - 10.0
                else:
                    t2.status.halted = True
                    t2.last_launch_ts = now - 10.0

                eng.heartbeat_store.record_heartbeat(
                    HeartbeatPayload(
                        timestamp=now,
                        account_id="user:555001",
                        user_id=555001,
                        username="UnboundPeer",
                        source="file",
                    )
                )
                samples = {
                    "acc1": (True, 1001, True, 10.0, 100_000),
                    "acc2": (True, 1002, False, 10.0, 100_000),
                }
                eng._try_bind_unmatched_heartbeats([t1, t2], wall_now=now, process_samples=samples)
                self.assertIsNone(t1.runtime_user_id)
                self.assertIsNone(t2.runtime_user_id)

    def test_recovered_in_error_backoff_rejects_dead_process_and_stale_presence(self) -> None:
        now_box = [3000.0]
        backend = MockBackend()
        cfg = self._make_single_account_config()
        eng = WatchdogEngine(cfg, backend=backend, clock=lambda: now_box[0], monotonic_clock=lambda: now_box[0])
        tr = eng._trackers["acc1"]
        tr.ever_seen_running = True
        tr.last_launch_ts = 2990.0
        tr.last_launch_wall_ts = 2990.0
        tr.launch_error_backoff = True
        tr.next_allowed_rejoin_ts = 3060.0
        tr.deferred_cooldown_set_wall_ts = 2995.0
        tr.deferred_cooldown_set_mono_ts = 2995.0
        tr.status.state = "cooldown"
        tr.status.next_allowed_rejoin_ts = 3060.0

        in_game_presence = PresenceInfo(
            user_id=1001,
            presence_type=PresenceType.IN_GAME,
            last_location="Playing",
            place_id=2753915549,
            root_place_id=2753915549,
            game_id="job-1",
            universe_id=994732206,
            last_online=None,
            location_hidden=False,
            raw={},
        )

        # Case A: process is dead, even with a fresh post-cooldown presence -> MUST NOT recover to running.
        tr.last_presence = in_game_presence
        tr.last_presence_check_ts = 2999.0
        eng.run_once()
        self.assertTrue(tr.launch_error_backoff)
        self.assertIsNotNone(tr.next_allowed_rejoin_ts)
        self.assertNotEqual(tr.status.state, "running")

        # Case B: process is alive, but presence check predates cooldown_set_mono -> MUST NOT recover.
        backend.start_intent(["am", "start", "-p", "com.roblox.client"])
        tr.last_presence = in_game_presence
        tr.last_presence_check_ts = 2990.0  # older than deferred_cooldown_set_mono_ts=2995.0
        eng.run_once()
        self.assertTrue(tr.launch_error_backoff)
        self.assertIsNotNone(tr.next_allowed_rejoin_ts)
        self.assertNotEqual(tr.status.state, "running")

    def test_operator_resume_and_rejoin_now_reset_circuit_breaker(self) -> None:
        now = 4000.0
        backend = MockBackend()
        cfg = self._make_single_account_config()
        eng = WatchdogEngine(cfg, backend=backend, clock=lambda: now, monotonic_clock=lambda: now)
        tr = eng._trackers["acc1"]

        for action in ("resume", "rejoin_now"):
            with self.subTest(action=action):
                eng.circuit_breaker.record_rejoin("acc1", now=now)
                eng.circuit_breaker.record_rejoin("acc1", now=now + 1.0)
                tr.halted_by_circuit_breaker = True
                tr.status.halted = True
                tr.status.halt_reason = "circuit breaker"
                tr.status.rejoins_last_hour = 2

                eng.enqueue_control(action, account_id="acc1")
                eng._phase1_drain_controls()

                self.assertEqual(eng.circuit_breaker.count_in_window("acc1", now=now + 2.0), 0)
                self.assertFalse(tr.halted_by_circuit_breaker)
                self.assertFalse(tr.status.halted)
                self.assertEqual(tr.status.rejoins_last_hour, 0)
                if action == "rejoin_now":
                    self.assertTrue(tr.pending_rejoin_now)

    def test_upsert_account_resets_stale_heartbeat_telemetry(self) -> None:
        now = 5000.0
        backend = MockBackend()
        cfg = self._make_single_account_config(user_id=1001, username="old_user")
        eng = WatchdogEngine(cfg, backend=backend, clock=lambda: now, monotonic_clock=lambda: now)
        tr = eng._trackers["acc1"]
        tr.status.last_heartbeat_ts = 4990.0
        tr.status.heartbeat_age_sec = 10.0
        tr.status.fps = 59.5
        tr.last_launch_hb_ts = 4980.0
        tr.last_handled_hb_err_key = (277, 4980.0, 4980.0)
        tr.deferred_cooldown_hb_ts = 4985.0

        eng.upsert_account(
            {
                "id": "acc1",
                "package_name": "com.roblox.client",
                "place_id": 2753915549,
                "user_id": 2002,
                "username": "new_user",
            }
        )
        updated = eng._trackers["acc1"]
        self.assertIsNone(updated.status.last_heartbeat_ts)
        self.assertIsNone(updated.status.heartbeat_age_sec)
        self.assertIsNone(updated.status.fps)
        self.assertIsNone(updated.last_launch_hb_ts)
        self.assertIsNone(updated.last_handled_hb_err_key)
        self.assertIsNone(updated.deferred_cooldown_hb_ts)

    def test_screen_detector_rejects_non_contiguous_idat_and_zlib_bomb_identically(self) -> None:
        split_png = _make_non_contiguous_idat_png()
        bomb_png = _make_zlib_bomb_png()

        for label, payload in (("non_contiguous_idat", split_png), ("zlib_bomb", bomb_png)):
            for use_pil in (True, False):
                with self.subTest(case=label, use_pil=use_pil):
                    with self.assertRaises(ValueError):
                        _decode_png_rgb_bytearray(payload, _use_pil=use_pil)

    def test_validate_config_rejects_webhook_url_whitespace_control_and_non_bool_optimizer_flags(self) -> None:
        for bad_url in (
            "https://discord.com/api/webhooks/1/abc def",
            "https://discord.com/api/webhooks/1/abc\ndef",
            "https://discord.com/api/webhooks/1/abc\tdef",
            "https://discord.com/api/webhooks/1/abc\x7fdef",
        ):
            cfg = default_example_config()
            cfg.webhook = WebhookConfig(enabled=True, url=bad_url)
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    validate_config(cfg)

        for field_name in ("apply_on_start", "disable_animations", "trim_caches", "wake_lock"):
            cfg = default_example_config()
            setattr(cfg.optimizer, field_name, 1)  # type: ignore[arg-type]
            with self.subTest(optimizer_field=field_name):
                with self.assertRaises(ValueError):
                    validate_config(cfg)

        cfg_wh = default_example_config()
        cfg_wh.webhook.enabled = 1  # type: ignore[assignment]
        with self.assertRaises(ValueError):
            validate_config(cfg_wh)

    def test_auto_setup_config_rejects_nan_and_negative_timings_with_zero_packages(self) -> None:
        backend = MockBackend()
        with mock.patch.object(backend, "list_packages", return_value=[]):
            for kwargs in (
                {"startup_grace_sec": float("nan")},
                {"startup_grace_sec": -1.0},
                {"launch_stagger_sec": -0.5},
                {"launch_stagger_sec": float("inf")},
                {"heartbeat_timeout_sec": 0.0},
                {"heartbeat_timeout_sec": float("nan")},
            ):
                with self.subTest(kwargs=kwargs):
                    with self.assertRaises(ValueError):
                        setup_wizard.auto_setup_config(backend, **kwargs)

    def test_s9_device_configs_lf_shared_workspace_timings_and_validation(self) -> None:
        for rel in ("configs/s9_23aa_root.json", "configs/s9_4536_shizuku.json"):
            path = PROJECT_ROOT / rel
            with self.subTest(config=rel):
                raw = path.read_bytes()
                self.assertNotIn(b"\r", raw, f"{rel} must use pure LF line endings")
                cfg = load_config(path)
                validate_config(cfg)
                self.assertEqual(len(cfg.accounts), 5)
                self.assertEqual(cfg.startup_grace_sec, 90.0)
                self.assertEqual(cfg.launch_stagger_sec, 12.0)
                for acc in cfg.accounts:
                    self.assertEqual(acc.executor_workspace, "/storage/emulated/0/Delta/Workspace")
                    self.assertEqual(acc.heartbeat_timeout_sec, 120.0)

    def test_http_event_received_at_and_post_launch_lua_event_filter_pass3(self) -> None:
        now_box = [1000.0]
        backend = MockBackend()
        cfg = self._make_single_account_config(startup_grace_sec=30.0, heartbeat_timeout_sec=60.0)
        eng = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_box[0],
            monotonic_clock=lambda: now_box[0],
        )
        tr = eng._trackers["acc1"]
        tr.last_launch_wall_ts = 1000.0
        tr.last_launch_ts = 1000.0

        # (a) Cross-module DashboardState.record_http_event stamps authoritative host received_at
        # (non-spoofable by client payload) and preserves existing details.
        dash = DashboardState(heartbeat_store=eng.heartbeat_store)
        with mock.patch("potato_rejoin.server.time.time", return_value=1005.0):
            dash.record_http_event(
                {
                    "account_id": "acc1",
                    "package_name": "com.roblox.client",
                    "kind": "disconnect",
                    "errorCode": 277,
                    "message": "Lost connection",
                    "timestamp": 880.0,  # Android clock trailing host by 125s
                    "username": "player1",
                    "teleport_result": "Flooded",
                    "received_at": 9999999999.0,  # spoof attempt must be overwritten by host now_ts
                }
            )
        drained = eng.heartbeat_store.pop_pending_events(account_id="acc1")
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0].details.get("received_at"), 1005.0)
        self.assertEqual(drained[0].details.get("username"), "player1")
        self.assertEqual(drained[0].details.get("teleport_result"), "Flooded")

        # Live cross-module acceptance: post-launch host arrival with negative-skew event timestamp > prev_hb_ts.
        tr.last_launch_hb_ts = 870.0
        accepted_live = eng._filter_post_launch_lua_events(tr, drained, mono_now=1006.0)
        self.assertEqual(len(accepted_live), 1)
        self.assertEqual(accepted_live[0].error_code, 277)

        # (b) Zero-skew pre-launch event (launch=1000, prev_hb=990, ev_ts=995, no received_at) MUST be dropped.
        tr.last_launch_hb_ts = 990.0
        ev_zero_skew_pre = DetectionEvent(
            kind="disconnect",
            account_id="acc1",
            package_name="com.roblox.client",
            error_code=279,
            message="Pre-launch error",
            source="lua_file",
            timestamp=995.0,
            details={},
        )
        self.assertEqual(eng._filter_post_launch_lua_events(tr, [ev_zero_skew_pre], mono_now=1006.0), [])

        # (c) Authoritative pre-launch ev_recv < launch_wall MUST be dropped even under negative skew,
        # and ev_recv >= launch_wall with cached ev_ts <= prev_hb_ts MUST also be dropped,
        # while bool received_at=True is safely ignored (falls back to non-recv check).
        tr.last_launch_hb_ts = 870.0
        ev_pre_recv = DetectionEvent(
            kind="disconnect",
            account_id="acc1",
            package_name="com.roblox.client",
            error_code=277,
            message="Arrived before launch",
            source="lua_http",
            timestamp=875.0,
            details={"received_at": 995.0},
        )
        self.assertEqual(eng._filter_post_launch_lua_events(tr, [ev_pre_recv], mono_now=1006.0), [])

        ev_cached_ts_post_recv = DetectionEvent(
            kind="disconnect",
            account_id="acc1",
            package_name="com.roblox.client",
            error_code=277,
            message="Cached pre-launch timestamp arriving late",
            source="lua_http",
            timestamp=870.0,
            details={"received_at": 1005.0},
        )
        self.assertEqual(eng._filter_post_launch_lua_events(tr, [ev_cached_ts_post_recv], mono_now=1006.0), [])

        tr.last_launch_hb_ts = 990.0
        ev_bool_recv = DetectionEvent(
            kind="disconnect",
            account_id="acc1",
            package_name="com.roblox.client",
            error_code=277,
            message="Bool received_at ignored",
            source="lua_http",
            timestamp=995.0,
            details={"received_at": True},
        )
        self.assertEqual(eng._filter_post_launch_lua_events(tr, [ev_bool_recv], mono_now=1006.0), [])

        # (d) Positive ADB clock skew (+60s ahead): pre-launch ev_ts=1058 <= prev_hb_ts=1060 MUST be dropped,
        # while post-launch ev_ts=1065 > prev_hb_ts=1060 MUST be accepted.
        tr.last_launch_hb_ts = 1060.0
        ev_pos_skew_pre = DetectionEvent(
            kind="disconnect",
            account_id="acc1",
            package_name="com.roblox.client",
            error_code=277,
            message="Pre-launch positive skew",
            source="lua_file",
            timestamp=1058.0,
            details={},
        )
        ev_pos_skew_post = DetectionEvent(
            kind="disconnect",
            account_id="acc1",
            package_name="com.roblox.client",
            error_code=277,
            message="Post-launch positive skew",
            source="lua_file",
            timestamp=1065.0,
            details={},
        )
        self.assertEqual(eng._filter_post_launch_lua_events(tr, [ev_pos_skew_pre], mono_now=1006.0), [])
        kept_pos = eng._filter_post_launch_lua_events(tr, [ev_pos_skew_post], mono_now=1006.0)
        self.assertEqual(len(kept_pos), 1)
        self.assertEqual(kept_pos[0].timestamp, 1065.0)


class UxScriptsLuaPass2RegressionTests(unittest.TestCase):
    """Targeted regression tests for UX, CLI, Scripts, and Lua Pass-2 fixes (#278, #281)."""

    def test_cli_run_parser_tui_style_default_none_honors_env(self) -> None:
        parser = cli.build_parser()
        ns_default = parser.parse_args(["run", "--config", "config.json"])
        self.assertIsNone(ns_default.tui_style)

        with mock.patch.dict(os.environ, {"POTATO_TUI_STYLE": "shouko"}, clear=False):
            self.assertEqual(cli._resolve_tui_style(ns_default.tui_style), "shouko")

        ns_explicit = parser.parse_args(["run", "--config", "config.json", "--tui-style", "wide"])
        self.assertEqual(ns_explicit.tui_style, "wide")
        with mock.patch.dict(os.environ, {"POTATO_TUI_STYLE": "shouko"}, clear=False):
            self.assertEqual(cli._resolve_tui_style(ns_explicit.tui_style), "wide")

    def test_cli_deploy_bridge_no_low_gfx_overrides_config_true(self) -> None:
        parser = cli.build_parser()
        self.assertIsNone(parser.parse_args(["deploy-bridge"]).low_gfx)
        self.assertFalse(parser.parse_args(["deploy-bridge", "--no-low-gfx"]).low_gfx)
        self.assertTrue(parser.parse_args(["deploy-bridge", "--low-gfx"]).low_gfx)

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cfg.json"
            out_dir = Path(tmp) / "autoexec"
            out_dir.mkdir()
            cfg = default_example_config()
            cfg.optimizer.lua_low_gfx = True
            save_config(cfg, cfg_path)

            ns_off = parser.parse_args(
                [
                    "deploy-bridge",
                    "--config",
                    str(cfg_path),
                    "--target-dir",
                    str(out_dir),
                    "--no-low-gfx",
                    "--no-both-ext",
                ]
            )
            rc = cli._cmd_deploy_bridge(ns_off)
            self.assertEqual(rc, 0)
            deployed = (out_dir / "potato_bridge.luau").read_text(encoding="utf-8")
            self.assertRegex(deployed, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*false[ \t]*,")
            self.assertIn("FPS_CAP = 0", deployed)

    def test_detect_target_from_url_with_explicit_port_443(self) -> None:
        hit1 = cli._detect_target_from_url("https://www.roblox.com:443/games/2753915549/Blox-Fruits")
        self.assertIsNotNone(hit1)
        assert hit1 is not None
        self.assertEqual(hit1["place_id"], 2753915549)
        self.assertEqual(hit1["join_mode"], JoinMode.PUBLIC.value)

        hit2 = cli._detect_target_from_url("www.roblox.com:443/games/2753915549")
        self.assertIsNotNone(hit2)
        assert hit2 is not None
        self.assertEqual(hit2["place_id"], 2753915549)

    def test_ez_cookie_replace_clears_stale_user_id_and_username(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                accounts=[
                    AccountProfile(
                        id="acc1",
                        name="Account 1",
                        package_name="com.roblox.client",
                        place_id=2753915549,
                        user_id=999999,
                        username="StaleOldUser",
                    )
                ],
            )
            save_config(cfg, cfg_path)

            # Replace with bare cookie -> clears both user_id and username
            inputs_bare = iter(["2", _PROD_COOKIE])
            with (
                mock.patch.object(termux_menu, "_prompt", side_effect=lambda *_a, **_kw: next(inputs_bare)),
                mock.patch("sys.stdout", new_callable=io.StringIO),
            ):
                termux_menu._simple_cookie_and_bridge_menu(
                    cli, str(cfg_path), "mock", None, None, True
                )
            reloaded = load_config(cfg_path)
            self.assertIsNone(reloaded.accounts[0].user_id)
            self.assertIsNone(reloaded.accounts[0].username)

            # Replace with TK:MK:CK -> user_id stays None, username updates to TK hint (not password)
            reloaded.accounts[0].user_id = 888888
            save_config(reloaded, cfg_path)
            inputs_hint = iter(["2", f"FreshUser:Pass123:{_PROD_COOKIE}"])
            with (
                mock.patch.object(termux_menu, "_prompt", side_effect=lambda *_a, **_kw: next(inputs_hint)),
                mock.patch("sys.stdout", new_callable=io.StringIO),
            ):
                termux_menu._simple_cookie_and_bridge_menu(
                    cli, str(cfg_path), "mock", None, None, True
                )
            reloaded2 = load_config(cfg_path)
            self.assertIsNone(reloaded2.accounts[0].user_id)
            self.assertEqual(reloaded2.accounts[0].username, "FreshUser")

    def test_shouko_login_via_cookie_offline_replace_clears_stale_user_id_and_username(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            ck_dir = Path(tmp) / ".cookies"
            ck_dir.mkdir()
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                accounts=[
                    AccountProfile(
                        id="acc1",
                        name="Old Account",
                        package_name="com.roblox.client",
                        place_id=2753915549,
                        user_id=777777,
                        username="StaleOldShoukoUser",
                    )
                ],
            )
            save_config(cfg, cfg_path)

            # Case 1: offline cookie replace with TK:MK:CK hint -> user_id resets to None, username -> hint.
            offline_with_hint = [
                {
                    "index": 1,
                    "valid": True,
                    "status": "offline_saved",
                    "user_id": None,
                    "username": None,
                    "username_hint": "NewOfflineUser",
                    "masked_cookie": "masked",
                    "cookie_ref": f"file:{ck_dir / 'acc1_new.cookie'}",
                }
            ]
            prompts_hint = iter([f"NewOfflineUser:Pass123:{_PROD_COOKIE}", "done", "1", "0"])
            with (
                mock.patch.object(termux_menu, "_prompt", side_effect=lambda *_a, **_kw: next(prompts_hint)),
                mock.patch.object(termux_menu, "batch_import_account_entries", return_value=offline_with_hint),
                mock.patch.object(termux_menu, "_collect_packages_for_menu", return_value=["com.roblox.client"]),
                mock.patch("sys.stdout", new_callable=io.StringIO),
            ):
                termux_menu._shouko_login_via_cookie(cli, str(cfg_path), "mock", None, None, True)

            reloaded1 = load_config(cfg_path)
            self.assertIsNone(reloaded1.accounts[0].user_id)
            self.assertEqual(reloaded1.accounts[0].username, "NewOfflineUser")

            # Case 2: offline bare cookie replace (no hint) -> both user_id and username reset to None.
            reloaded1.accounts[0].user_id = 888888
            save_config(reloaded1, cfg_path)
            offline_bare = [
                {
                    "index": 1,
                    "valid": True,
                    "status": "offline_saved",
                    "user_id": None,
                    "username": None,
                    "username_hint": None,
                    "masked_cookie": "masked",
                    "cookie_ref": f"file:{ck_dir / 'acc1_bare.cookie'}",
                }
            ]
            prompts_bare = iter([_PROD_COOKIE, "done", "1", "0"])
            with (
                mock.patch.object(termux_menu, "_prompt", side_effect=lambda *_a, **_kw: next(prompts_bare)),
                mock.patch.object(termux_menu, "batch_import_account_entries", return_value=offline_bare),
                mock.patch.object(termux_menu, "_collect_packages_for_menu", return_value=["com.roblox.client"]),
                mock.patch("sys.stdout", new_callable=io.StringIO),
            ):
                termux_menu._shouko_login_via_cookie(cli, str(cfg_path), "mock", None, None, True)

            reloaded2 = load_config(cfg_path)
            self.assertIsNone(reloaded2.accounts[0].user_id)
            self.assertIsNone(reloaded2.accounts[0].username)

    def test_install_termux_boot_script_skips_fake_termux_su_tsu_stubs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            fake_su = stub_bin / "su"
            fake_tsu = stub_bin / "tsu"
            fake_su.write_text("#!/bin/sh\necho 'No su program found on this device.' >&2\nexit 1\n", encoding="utf-8")
            # Mirror real Termux tsu v8.6.0 (~8 KiB) where "No superuser binary detected." sits past byte 4096.
            fake_tsu.write_text(
                "#!/usr/bin/env bash\n"
                + ("# tsu helper line padding\n" * 300)
                + 'printf -- "No superuser binary detected. \\n"\nexit 1\n',
                encoding="utf-8",
            )
            boot_dir = tmp_path / "boot"
            cfg_path = tmp_path / "config.json"
            save_config(default_example_config(), cfg_path)

            def fake_which(name: str) -> Optional[str]:
                if name == "su":
                    return str(fake_su)
                if name == "tsu":
                    return str(fake_tsu)
                return None

            with (
                mock.patch.object(termux_menu.shutil, "which", side_effect=fake_which),
                mock.patch.object(termux_menu, "_BOOT_SU_FALLBACK_PATHS", ()),
            ):
                self.assertTrue(termux_menu._is_fake_su_or_tsu_stub(str(fake_su)))
                self.assertTrue(termux_menu._is_fake_su_or_tsu_stub(str(fake_tsu)))
                self.assertFalse(termux_menu._has_real_su_or_tsu())
                res = termux_menu.install_termux_boot_script(
                    config_path=cfg_path,
                    boot_dir=boot_dir,
                    use_root=None,
                )
            self.assertFalse(res["root_mode"])
            script_text = Path(res["script_path"]).read_text(encoding="utf-8")
            self.assertNotIn("\r", script_text)

    def test_public_init_exports_host_cpu_helpers_and_sorted_all(self) -> None:
        self.assertIn("compute_host_cpu_percent", potato_rejoin.__all__)
        self.assertIn("parse_host_cpu_stat", potato_rejoin.__all__)
        self.assertEqual(list(potato_rejoin.__all__), sorted(potato_rejoin.__all__))
        self.assertIs(potato_rejoin.compute_host_cpu_percent, parsers.compute_host_cpu_percent)
        self.assertIs(potato_rejoin.parse_host_cpu_stat, parsers.parse_host_cpu_stat)

    @unittest.skipUnless(sys.platform == "win32", "Windows batch wrapper test")
    def test_potato_rejoin_bat_exits_nonzero_on_invalid_subcommand(self) -> None:
        bat_path = PROJECT_ROOT / "PotatoRejoin.bat"
        self.assertTrue(bat_path.is_file())
        proc = subprocess.run(
            ["cmd.exe", "/d", "/c", str(bat_path), "__invalid_perf_sweep_subcmd__"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_lua_bridge_pass2_invariants(self) -> None:
        lua_path = PROJECT_ROOT / "lua" / "potato_bridge.luau"
        pkg_path = PROJECT_ROOT / "src" / "potato_rejoin" / "data" / "potato_bridge.luau"
        lua_bytes = lua_path.read_bytes()
        pkg_bytes = pkg_path.read_bytes()
        self.assertEqual(lua_bytes, pkg_bytes)
        self.assertNotIn(b"\r", lua_bytes)

        text = lua_bytes.decode("utf-8")
        self.assertRegex(text, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")
        self.assertRegex(text, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*false[ \t]*,")

        # Mixed-case Vietnamese "Mã LỖI" and "MÃ lỗi" byte escapes in extractErrorCode
        self.assertIn(r'm\195\163%s*l\225\187\150i%s*[:=]%s*(%d+)', text)
        self.assertIn(r'm\195\131%s*l\225\187\151i%s*[:=]%s*(%d+)', text)

        # Vietnamese "Huỷ" and "HUỶ" tone variants in isRejectedButton
        self.assertIn(r'hu\225\187\183', text)
        self.assertIn(r'hu\225\187\182', text)

        # Prompt reconnect cooldown guarded on okClick and fired == true + promptReconnectInFlight guard
        self.assertIn("local promptReconnectInFlight = false", text)
        self.assertRegex(
            text,
            r"local okClick, fired = pcall\(triggerGuiButtonActivated, activeBtn\)\s+"
            r"if okClick and fired == true then\s+"
            r"disconnectState\.lastPromptReconnectClock = os\.clock\(\)",
        )

        # Zero :Destroy() calls anywhere in the Low-GFX cleaner implementation
        low_gfx_start = text.find("local lowGfxCleaner")
        if low_gfx_start < 0:
            low_gfx_start = text.find("LOW_GFX_CLEANER")
        self.assertGreaterEqual(low_gfx_start, 0)
        uncommented = _strip_lua_comments(text)
        # Ensure the Low-GFX cleaner block specifically never calls :Destroy()
        for m in re.finditer(r"local function [A-Za-z0-9_]*[Ll]ow[Gg]fx[A-Za-z0-9_]*[\s\S]*?\nend\b", uncommented):
            self.assertNotIn(":Destroy()", m.group(0))


if __name__ == "__main__":
    unittest.main()
