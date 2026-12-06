"""Tests for backup cookie pool schema & rotation, WatchdogEngine 401 failover,
new CLI subcommands/menu polish, standalone zipapp (.pyz), and PotatoRejoin.bat.
"""

from __future__ import annotations

import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
SCRIPTS_ROOT = PROJECT_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))
if str(SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_ROOT))

import build_zipapp  # type: ignore[import-not-found]
import potato_rejoin
from potato_rejoin import (
    AccountProfile,
    BackendMode,
    DetectionEvent,
    JoinMode,
    NoValidBackupCookieError,
    PotatoConfig,
    ServerConfig,
    WatchdogEngine,
    WebhookConfig,
    config_from_dict,
    config_to_dict,
    default_example_config,
    hash_cookie_token,
    load_config,
    read_bridge_template_text,
    rotate_backup_cookie,
    save_config,
    validate_config,
)
from potato_rejoin import cli as potato_cli
from potato_rejoin.backends import EnvironmentReport, MockBackend
from potato_rejoin.cookie_vault import mask_cookie
from potato_rejoin.heartbeat import HeartbeatStore
from potato_rejoin.roblox_api import AuthClient, PresenceClient

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _MockRobloxState:
    def __init__(
        self,
        cookie_users: dict[str, dict[str, object]] | None = None,
        *,
        transient_cookies: set[str] | None = None,
        share_links: dict[str, dict[str, object]] | None = None,
        presence_401_cookies: set[str] | None = None,
    ) -> None:
        self.lock = threading.Lock()
        self.cookie_users: dict[str, dict[str, object]] = dict(cookie_users or {})
        self.transient_cookies: set[str] = set(transient_cookies or set())
        self.share_links: dict[str, dict[str, object]] = dict(share_links or {})
        self.presence_401_cookies: set[str] = set(presence_401_cookies or set())
        self.seen_auth_cookies: list[str] = []
        self.seen_presence_cookies: list[str] = []
        self.resolve_requests: list[dict[str, object]] = []
        self.expected_csrf = "mock-csrf-token-777"


class _MockRobloxHandler(BaseHTTPRequestHandler):
    @property
    def state(self) -> _MockRobloxState:
        return self.server.mock_state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(
        self,
        status: int,
        payload: object,
        headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _extract_cookie(self) -> str:
        hdr = self.headers.get("Cookie", "")
        if ".ROBLOSECURITY=" in hdr:
            return hdr.split(".ROBLOSECURITY=", 1)[1].split(";", 1)[0].strip()
        return hdr.strip()

    def do_GET(self) -> None:
        if self.path == "/v1/users/authenticated":
            cookie_val = self._extract_cookie()
            with self.state.lock:
                self.state.seen_auth_cookies.append(cookie_val)
                if cookie_val in self.state.transient_cookies:
                    self._send_json(500, {"errors": [{"code": 500, "message": "Transient error"}]})
                    return
                user_info = self.state.cookie_users.get(cookie_val)
            if user_info is not None:
                self._send_json(200, user_info)
            else:
                self._send_json(401, {"errors": [{"code": 0, "message": "Authorization has been denied"}]})
            return

        self._send_json(404, {"message": "Not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length) if length > 0 else b""
        body = json.loads(raw_body.decode("utf-8")) if raw_body else {}

        if self.path == "/v1/presence/users":
            cookie_val = self._extract_cookie()
            with self.state.lock:
                self.state.seen_presence_cookies.append(cookie_val)
                force_401 = cookie_val in self.state.presence_401_cookies
                valid_user = self.state.cookie_users.get(cookie_val)
            if force_401 or valid_user is None:
                self._send_json(401, {"errors": [{"code": 0, "message": "Authorization has been denied"}]})
                return
            user_ids = body.get("userIds") or []
            presences = [
                {
                    "userId": int(uid),
                    "userPresenceType": 2,
                    "lastLocation": "Playing",
                    "placeId": 2753915549,
                    "rootPlaceId": 2753915549,
                    "gameId": "mock-job-presence",
                    "universeId": 994732206,
                }
                for uid in user_ids
            ]
            self._send_json(200, {"userPresences": presences})
            return

        if self.path == "/sharelinks/v1/resolve-link":
            csrf = self.headers.get("X-CSRF-TOKEN", "")
            cookie_val = self._extract_cookie()
            if csrf != self.state.expected_csrf:
                self._send_json(
                    403,
                    {"message": "Token Validation Failed"},
                    headers={"x-csrf-token": self.state.expected_csrf},
                )
                return

            with self.state.lock:
                self.state.resolve_requests.append(
                    {
                        "cookie": cookie_val,
                        "linkId": body.get("linkId"),
                        "linkType": body.get("linkType"),
                    }
                )
                link_id = str(body.get("linkId") or "")
                resolved_payload = self.state.share_links.get(link_id)

            if resolved_payload is None:
                self._send_json(404, {"message": "Share link not found"})
                return
            self._send_json(200, resolved_payload)
            return

        self._send_json(404, {"message": "Not found"})


class _MockRobloxServer:
    def __init__(
        self,
        cookie_users: dict[str, dict[str, object]] | None = None,
        *,
        transient_cookies: set[str] | None = None,
        share_links: dict[str, dict[str, object]] | None = None,
        presence_401_cookies: set[str] | None = None,
    ) -> None:
        self.state = _MockRobloxState(
            cookie_users,
            transient_cookies=transient_cookies,
            share_links=share_links,
            presence_401_cookies=presence_401_cookies,
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockRobloxHandler)
        self.httpd.mock_state = self.state  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> _MockRobloxServer:
        self.thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3.0)


class _WebhookCaptureHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        captured: list[dict[str, object]] = self.server.captured  # type: ignore[attr-defined]
        captured.append(json.loads(raw.decode("utf-8")))
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


class _MockWebhookServer:
    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _WebhookCaptureHandler)
        self.captured: list[dict[str, object]] = []
        self.httpd.captured = self.captured  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}/hook"

    def __enter__(self) -> _MockWebhookServer:
        self.thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3.0)


def _mock_env_report(*, recommended_mode: str = "mock") -> EnvironmentReport:
    return EnvironmentReport(
        platform_system="Windows",
        machine="AMD64",
        is_android=False,
        is_termux=False,
        termux_prefix=None,
        termux_apk_release=None,
        termux_playstore_warning=None,
        binaries={},
        has_su=False,
        has_rish=False,
        has_adb=False,
        has_termux_am=False,
        has_termux_wake_lock=False,
        root_available=False,
        shizuku_available=False,
        adb_available=False,
        adb_serial=None,
        rish_path=None,
        recommended_mode=recommended_mode,
        notes=[],
    )


class TestBackupCookieSchemaAndExports(unittest.TestCase):
    """Tests for AccountProfile.backup_cookies_file validation, roundtrip, config.example.json, and exports."""

    def test_package_exports_and_example_config_roundtrip(self) -> None:
        for sym in (
            "NoValidBackupCookieError",
            "hash_cookie_token",
            "rotate_backup_cookie",
            "read_bridge_template_text",
        ):
            self.assertIn(sym, potato_rejoin.__all__)
            self.assertTrue(hasattr(potato_rejoin, sym), msg=f"Missing export: {sym}")

        example_path = PROJECT_ROOT / "config.example.json"
        loaded_example = load_config(example_path)
        validate_config(loaded_example)
        self.assertEqual(config_to_dict(loaded_example), config_to_dict(default_example_config()))
        for acc in loaded_example.accounts:
            self.assertIsNone(acc.backup_cookies_file)

    def test_backup_cookies_file_parsing_validation_and_roundtrip(self) -> None:
        # Backward compatible when omitted or null
        cfg_omitted = config_from_dict(
            {
                "accounts": [
                    {"id": "acc-1", "name": "One", "place_id": 2753915549},
                    {"id": "acc-2", "name": "Two", "place_id": 2753915549, "backup_cookies_file": None, "enabled": False},
                ]
            }
        )
        validate_config(cfg_omitted)
        self.assertIsNone(cfg_omitted.accounts[0].backup_cookies_file)
        self.assertIsNone(cfg_omitted.accounts[1].backup_cookies_file)

        # Valid path survives save/load roundtrip
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "cfg.json"
            cfg_valid = PotatoConfig(
                accounts=[
                    AccountProfile(
                        id="acc-pool",
                        name="Pool Account",
                        place_id=2753915549,
                        backup_cookies_file=".cookies/backup_pool.txt",
                    )
                ]
            )
            validate_config(cfg_valid)
            save_config(cfg_valid, cfg_path)
            reloaded = load_config(cfg_path)
            self.assertEqual(reloaded.accounts[0].backup_cookies_file, ".cookies/backup_pool.txt")

        # Reject empty, whitespace, NUL, CR, LF, and non-string values
        for bad_val in ("", "   \t ", "pool\x00.txt", "pool\n.txt", "pool\r.txt"):
            bad_cfg = PotatoConfig(
                accounts=[
                    AccountProfile(
                        id="acc-bad",
                        name="Bad Pool",
                        place_id=2753915549,
                        backup_cookies_file=bad_val,
                    )
                ]
            )
            with self.assertRaises(ValueError, msg=f"Should reject {bad_val!r}"):
                validate_config(bad_cfg)

        with self.assertRaises(ValueError):
            config_from_dict(
                {
                    "accounts": [
                        {
                            "id": "acc-non-str",
                            "name": "Bad Type",
                            "place_id": 2753915549,
                            "backup_cookies_file": 12345,
                        }
                    ]
                }
            )


class TestRotateBackupCookie(unittest.TestCase):
    """Tests for cookie_vault.rotate_backup_cookie against local mock AuthClient."""

    def test_rotation_skips_used_excluded_dead_401_transient_writes_0600_and_exhausts(self) -> None:
        c_used = "_|WARNING:-DO-NOT-SHARE-THIS.|_POOL_ALREADY_USED_111111111111"
        c_excl = "_|WARNING:-DO-NOT-SHARE-THIS.|_POOL_EXCLUDED_OLD_222222222222"
        c_dead_401 = "_|WARNING:-DO-NOT-SHARE-THIS.|_POOL_DEAD_401_333333333333333"
        c_transient = "_|WARNING:-DO-NOT-SHARE-THIS.|_POOL_TRANSIENT_4444444444444"
        c_valid_1 = "_|WARNING:-DO-NOT-SHARE-THIS.|_POOL_VALID_ONE_55555555555555"
        c_valid_2 = "_|WARNING:-DO-NOT-SHARE-THIS.|_POOL_VALID_TWO_66666666666666"
        all_secrets = [c_used, c_excl, c_dead_401, c_transient, c_valid_1, c_valid_2]

        users = {
            c_valid_1: {"id": 7001, "name": "BackupOne", "displayName": "Backup One"},
            c_valid_2: {"id": 7002, "name": "BackupTwo", "displayName": "Backup Two"},
        }

        with (
            _MockRobloxServer(users, transient_cookies={c_transient}) as srv,
            tempfile.TemporaryDirectory() as tmpdir,
        ):
            tmp = Path(tmpdir)
            pool_path = tmp / "backup_pool.txt"
            pool_content = "\n".join(
                [
                    "# Backup pool file",
                    f".ROBLOSECURITY={c_used}",
                    c_excl,
                    c_dead_401,
                    c_transient,
                    c_valid_1,
                    c_valid_2,
                    "",
                ]
            )
            pool_path.write_text(pool_content, encoding="utf-8")
            pool_bytes_before = pool_path.read_bytes()

            used_path = Path(f"{pool_path}.used")
            used_path.write_text(f"{hash_cookie_token(c_used)}\n", encoding="utf-8")
            out_cookie = tmp / ".cookies" / "acc-1.cookie"
            client = AuthClient(base_url=srv.base_url, max_retries=0)

            with (
                mock.patch("potato_rejoin.cookie_vault.os.open", wraps=os.open) as open_spy,
                mock.patch("potato_rejoin.cookie_vault.os.chmod", wraps=os.chmod) as chmod_spy,
            ):
                res1 = rotate_backup_cookie(
                    pool_path,
                    auth_client=client,
                    out_cookie_file=out_cookie,
                    exclude_cookies=[c_excl],
                )

            # c_used and c_excl skipped before HTTP; c_dead_401 + c_transient checked -> c_valid_1 chosen
            self.assertEqual(srv.state.seen_auth_cookies, [c_dead_401, c_transient, c_valid_1])
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["cookie"], c_valid_1)
            self.assertEqual(res1["masked_cookie"], mask_cookie(c_valid_1))
            self.assertEqual(res1["cookie_file"], str(out_cookie))
            self.assertEqual(res1["cookie_ref"], f"file:{out_cookie}")
            self.assertEqual(res1["user_id"], 7001)
            self.assertEqual(res1["username"], "BackupOne")
            self.assertEqual(res1["display_name"], "Backup One")
            # remaining_candidates counts pool items not in .used: c_transient + c_valid_2 = 2
            self.assertEqual(res1["remaining_candidates"], 2)

            # Output cookie file written with 0600 permissions
            self.assertTrue(out_cookie.is_file())
            self.assertEqual(out_cookie.read_text(encoding="utf-8").strip(), c_valid_1)
            self.assertEqual([c.args[1] for c in chmod_spy.call_args_list], [0o600, 0o600])
            self.assertEqual(
                [c.args[2] for c in open_spy.call_args_list if len(c.args) >= 3],
                [0o600, 0o600],
            )
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(out_cookie.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(used_path.stat().st_mode), 0o600)

            # .used contains SHA-256 hashes (NOT transient error cookie, NOT c_valid_2, NO plaintext secrets)
            used_text = used_path.read_text(encoding="utf-8")
            used_lines = [line.strip() for line in used_text.splitlines() if line.strip()]
            for line in used_lines:
                self.assertRegex(line, _SHA256_RE)
            for secret in all_secrets:
                self.assertNotIn(secret, used_text)
                self.assertNotIn(secret.split("|_", 1)[-1], used_text)
            self.assertEqual(
                set(used_lines),
                {
                    hash_cookie_token(c_used),
                    hash_cookie_token(c_excl),
                    hash_cookie_token(c_dead_401),
                    hash_cookie_token(c_valid_1),
                },
            )
            self.assertNotIn(hash_cookie_token(c_transient), used_lines)
            self.assertNotIn(hash_cookie_token(c_valid_2), used_lines)

            # Pool file remains completely untouched
            self.assertEqual(pool_path.read_bytes(), pool_bytes_before)

            # Second rotation skips .used cookies and picks c_valid_2 (after c_transient 500)
            res2 = rotate_backup_cookie(
                pool_path,
                auth_client=client,
                out_cookie_file=out_cookie,
            )
            self.assertEqual(res2["cookie"], c_valid_2)
            self.assertEqual(res2["user_id"], 7002)
            self.assertEqual(res2["remaining_candidates"], 1)
            self.assertEqual(out_cookie.read_text(encoding="utf-8").strip(), c_valid_2)

            # Third rotation: only c_transient (still failing 500) remains -> NoValidBackupCookieError, no secret leaked
            with self.assertRaises(NoValidBackupCookieError) as ctx:
                rotate_backup_cookie(pool_path, auth_client=client, out_cookie_file=out_cookie)
            for secret in all_secrets:
                self.assertNotIn(secret, str(ctx.exception))
            self.assertEqual(pool_path.read_bytes(), pool_bytes_before)

    def test_empty_and_all_401_pool_raise_without_leaking(self) -> None:
        c_bad_1 = "_|WARNING:-DO-NOT-SHARE-THIS.|_ALL_DEAD_ALPHA_1111111111111"
        c_bad_2 = "_|WARNING:-DO-NOT-SHARE-THIS.|_ALL_DEAD_BETA_22222222222222"

        with _MockRobloxServer({}) as srv, tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            client = AuthClient(base_url=srv.base_url, max_retries=0)

            empty_pool = tmp / "empty.txt"
            empty_pool.write_text("# comments only\n   \n", encoding="utf-8")
            with self.assertRaises(NoValidBackupCookieError):
                rotate_backup_cookie(empty_pool, auth_client=client)

            dead_pool = tmp / "dead.txt"
            dead_pool.write_text(f"{c_bad_1}\n{c_bad_2}\n", encoding="utf-8")
            with self.assertRaises(NoValidBackupCookieError) as ctx:
                rotate_backup_cookie(dead_pool, auth_client=client)

            self.assertNotIn(c_bad_1, str(ctx.exception))
            self.assertNotIn(c_bad_2, str(ctx.exception))
            used_path = Path(f"{dead_pool}.used")
            self.assertTrue(used_path.is_file())
            used_text = used_path.read_text(encoding="utf-8")
            self.assertNotIn(c_bad_1, used_text)
            self.assertNotIn(c_bad_2, used_text)
            self.assertEqual(
                set(used_text.splitlines()),
                {hash_cookie_token(c_bad_1), hash_cookie_token(c_bad_2)},
            )


class TestWatchdogEngineCookieFailover(unittest.TestCase):
    """Integration tests for WatchdogEngine automatic backup cookie failover on 401."""

    def test_error_610_401_auto_rotates_persists_config_logs_event_and_rejoins(self) -> None:
        c_old = "_|WARNING:-DO-NOT-SHARE-THIS.|_ENGINE_OLD_EXPIRED_111111111"
        c_pool_dead = "_|WARNING:-DO-NOT-SHARE-THIS.|_ENGINE_POOL_DEAD_222222222"
        c_pool_live = "_|WARNING:-DO-NOT-SHARE-THIS.|_ENGINE_POOL_LIVE_333333333"
        all_secrets = [c_old, c_pool_dead, c_pool_live]

        now_wall = 1_700_100_000.0
        now_mono = 100.0

        with (
            _MockRobloxServer(
                {c_pool_live: {"id": 9001, "name": "RecoveredFarmer", "displayName": "Recovered"}}
            ) as srv,
            _MockWebhookServer() as hook_srv,
            tempfile.TemporaryDirectory() as tmpdir,
        ):
            tmp = Path(tmpdir)
            old_cookie_file = tmp / "old.cookie"
            old_cookie_file.write_text(c_old + "\n", encoding="utf-8")
            pool_file = tmp / "backup_cookies.txt"
            pool_file.write_text(f"{c_pool_dead}\n{c_pool_live}\n", encoding="utf-8")

            cfg_path = tmp / "config.json"
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                startup_grace_sec=30.0,
                launch_stagger_sec=0.0,
                accounts=[
                    AccountProfile(
                        id="acc-failover",
                        name="Failover Main",
                        package_name="com.roblox.client",
                        enabled=True,
                        place_id=2753915549,
                        cookie_env_or_ref=f"file:{old_cookie_file}",
                        backup_cookies_file=str(pool_file),
                    )
                ],
                webhook=WebhookConfig(enabled=True, url=hook_srv.url, min_interval_sec=0.0),
            )
            save_config(cfg, cfg_path)

            backend = MockBackend(initial_running=["com.roblox.client"])
            store = HeartbeatStore(cfg.accounts)
            engine = WatchdogEngine(
                cfg,
                config_path=cfg_path,
                backend=backend,
                heartbeat_store=store,
                auth_client=AuthClient(base_url=srv.base_url, max_retries=0),
                clock=lambda: now_wall,
                monotonic_clock=lambda: now_mono,
                sleeper=lambda _s: None,
                cpu_sample_interval_sec=0.01,
                post_stop_delay_sec=0.0,
            )

            store.record_event(
                DetectionEvent(
                    kind="lua_error",
                    account_id="acc-failover",
                    package_name="com.roblox.client",
                    error_code=610,
                    message="Could not join the game session (Error Code: 610)",
                    source="GuiService.ErrorMessageChanged",
                    timestamp=now_wall,
                )
            )

            # Tick 1 enters 15s deferred cooldown for Error 610
            s1 = engine.run_once()
            self.assertEqual(s1[0].state, "cooldown")
            self.assertFalse(s1[0].halted)
            self.assertEqual(backend.launched_intents, [])

            # Tick 2 executes CHECK_COOKIE_AUTH -> 401 -> rotates cookie -> rejoins
            now_wall += 20.0
            now_mono += 20.0
            s2 = engine.run_once()
            self.assertFalse(s2[0].halted)
            self.assertEqual(s2[0].total_rejoins, 1)
            self.assertEqual(s2[0].last_event_kind, "cookie_rotated")
            self.assertIn("com.roblox.client", backend.force_stopped_packages)
            self.assertEqual(len(backend.launched_intents), 1)
            self.assertIn(
                "roblox://experiences/start?placeId=2753915549",
                backend.launched_intents[0],
            )

            # Audit event logged
            recent_events = store.get_recent_events(limit=20)
            rotated_events = [e for e in recent_events if e.kind == "cookie_rotated"]
            self.assertEqual(len(rotated_events), 1)
            self.assertEqual(rotated_events[0].account_id, "acc-failover")
            self.assertEqual(rotated_events[0].details.get("user_id"), 9001)
            self.assertEqual(rotated_events[0].details.get("username"), "RecoveredFarmer")

            # Live profile & persisted config.json updated
            expected_cookie_file = cfg_path.resolve().parent / ".cookies" / "acc-failover.cookie"
            expected_ref = f"file:{expected_cookie_file}"
            self.assertEqual(engine.config.accounts[0].cookie_env_or_ref, expected_ref)
            self.assertEqual(engine.config.accounts[0].user_id, 9001)
            self.assertEqual(engine.config.accounts[0].username, "RecoveredFarmer")
            self.assertEqual(expected_cookie_file.read_text(encoding="utf-8").strip(), c_pool_live)

            persisted = load_config(cfg_path)
            self.assertEqual(persisted.accounts[0].cookie_env_or_ref, expected_ref)
            self.assertEqual(persisted.accounts[0].user_id, 9001)
            self.assertEqual(persisted.accounts[0].username, "RecoveredFarmer")

            # Never leak raw cookies in events or webhook payloads
            audit_dump = json.dumps([e.details for e in recent_events] + [e.message for e in recent_events])
            hook_dump = json.dumps(hook_srv.captured)
            for secret in all_secrets:
                self.assertNotIn(secret, audit_dump)
                self.assertNotIn(secret, hook_dump)

    def test_error_610_halts_cleanly_when_backup_pool_exhausted(self) -> None:
        c_old = "_|WARNING:-DO-NOT-SHARE-THIS.|_EXHAUST_OLD_1111111111111111"
        c_dead_pool = "_|WARNING:-DO-NOT-SHARE-THIS.|_EXHAUST_POOL_DEAD_22222222222"

        now_wall = 1_700_200_000.0
        now_mono = 200.0

        with _MockRobloxServer({}) as srv, tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pool_file = tmp / "pool.txt"
            pool_file.write_text(f"{c_dead_pool}\n", encoding="utf-8")
            cfg_path = tmp / "config.json"
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                startup_grace_sec=30.0,
                launch_stagger_sec=0.0,
                accounts=[
                    AccountProfile(
                        id="acc-exhaust",
                        name="Exhaust Account",
                        package_name="com.roblox.client",
                        enabled=True,
                        place_id=2753915549,
                        cookie_env_or_ref=c_old,
                        backup_cookies_file=str(pool_file),
                    )
                ],
            )
            save_config(cfg, cfg_path)

            backend = MockBackend(initial_running=["com.roblox.client"])
            store = HeartbeatStore(cfg.accounts)
            engine = WatchdogEngine(
                cfg,
                config_path=cfg_path,
                backend=backend,
                heartbeat_store=store,
                auth_client=AuthClient(base_url=srv.base_url, max_retries=0),
                clock=lambda: now_wall,
                monotonic_clock=lambda: now_mono,
                sleeper=lambda _s: None,
                cpu_sample_interval_sec=0.01,
                post_stop_delay_sec=0.0,
            )

            store.record_event(
                DetectionEvent(
                    kind="lua_error",
                    account_id="acc-exhaust",
                    package_name="com.roblox.client",
                    error_code=610,
                    message="Join failed Error Code: 610",
                    source="GuiService.ErrorMessageChanged",
                    timestamp=now_wall,
                )
            )
            engine.run_once()
            now_wall += 20.0
            now_mono += 20.0
            s2 = engine.run_once()

            self.assertTrue(s2[0].halted)
            self.assertEqual(s2[0].state, "halted")
            self.assertEqual(s2[0].total_rejoins, 0)
            self.assertEqual(backend.launched_intents, [])
            self.assertIsNotNone(s2[0].halt_reason)
            self.assertIn("backup failover failed", str(s2[0].halt_reason))
            self.assertNotIn(c_old, str(s2[0].halt_reason))
            self.assertNotIn(c_dead_pool, str(s2[0].halt_reason))

    def test_presence_401_auto_rotates_and_persists_config(self) -> None:
        c_old = "_|WARNING:-DO-NOT-SHARE-THIS.|_PRESENCE_OLD_11111111111111"
        c_live = "_|WARNING:-DO-NOT-SHARE-THIS.|_PRESENCE_LIVE_2222222222222"

        now_wall = 1_700_300_000.0
        now_mono = 300.0

        with (
            _MockRobloxServer(
                {c_live: {"id": 9123, "name": "PresenceRotated", "displayName": "PresenceRotated"}},
                presence_401_cookies={c_old},
            ) as srv,
            tempfile.TemporaryDirectory() as tmpdir,
        ):
            tmp = Path(tmpdir)
            pool_file = tmp / "pool.txt"
            pool_file.write_text(f"{c_live}\n", encoding="utf-8")
            cfg_path = tmp / "config.json"
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                startup_grace_sec=30.0,
                launch_stagger_sec=0.0,
                accounts=[
                    AccountProfile(
                        id="acc-pres",
                        name="Presence Failover",
                        package_name="com.roblox.client",
                        enabled=True,
                        user_id=101,
                        username="OldPresence",
                        place_id=2753915549,
                        cookie_env_or_ref=c_old,
                        backup_cookies_file=str(pool_file),
                    )
                ],
            )
            save_config(cfg, cfg_path)

            backend = MockBackend(initial_running=["com.roblox.client"])
            store = HeartbeatStore(cfg.accounts)
            engine = WatchdogEngine(
                cfg,
                config_path=cfg_path,
                backend=backend,
                heartbeat_store=store,
                auth_client=AuthClient(base_url=srv.base_url, max_retries=0),
                presence_client=PresenceClient(base_url=srv.base_url, max_retries=0),
                clock=lambda: now_wall,
                monotonic_clock=lambda: now_mono,
                sleeper=lambda _s: None,
                cpu_sample_interval_sec=0.01,
                post_stop_delay_sec=0.0,
            )

            statuses = engine.run_once()
            self.assertFalse(statuses[0].halted)
            self.assertEqual(statuses[0].last_event_kind, "cookie_rotated")
            self.assertEqual(engine.config.accounts[0].user_id, 9123)
            self.assertEqual(engine.config.accounts[0].username, "PresenceRotated")
            reloaded = load_config(cfg_path)
            self.assertEqual(reloaded.accounts[0].user_id, 9123)
            self.assertTrue((reloaded.accounts[0].cookie_env_or_ref or "").startswith("file:"))


class TestNewCliSubcommandsAndMenu(unittest.TestCase):
    """Tests for add-account, resolve-link, rotate-cookie, run --open-browser, and menu option 4."""

    def _run_cli(self, *cli_args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{SRC_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_ROOT)
        return subprocess.run(
            [sys.executable, "-m", "potato_rejoin", *cli_args],
            cwd=str(PROJECT_ROOT),
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
            check=False,
        )

    def test_cli_add_account_create_and_update(self) -> None:
        raw_cookie = "_|WARNING:-DO-NOT-SHARE-THIS.|_ADD_ACCOUNT_SECRET_9988776655"
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "accounts.json"

            # Without --create on missing file -> exits non-zero
            res_missing = self._run_cli(
                "add-account",
                "--config",
                str(cfg_path),
                "--id",
                "acc-1",
                "--place-id",
                "2753915549",
            )
            self.assertNotEqual(res_missing.returncode, 0)

            # Create new config & account
            res_create = self._run_cli(
                "add-account",
                "--config",
                str(cfg_path),
                "--create",
                "--id",
                "acc-1",
                "--name",
                "Farm Alpha",
                "--package",
                "com.roblox.client",
                "--place-id",
                "2753915549",
                "--cookie-ref",
                raw_cookie,
                "--backup-cookies-file",
                "pool.txt",
            )
            self.assertEqual(res_create.returncode, 0, msg=res_create.stderr)
            self.assertIn("Added account 'acc-1'", res_create.stdout)
            self.assertNotIn(raw_cookie, res_create.stdout + res_create.stderr)

            cfg1 = load_config(cfg_path)
            self.assertEqual(len(cfg1.accounts), 1)
            self.assertEqual(cfg1.accounts[0].name, "Farm Alpha")
            self.assertEqual(cfg1.accounts[0].place_id, 2753915549)
            self.assertEqual(cfg1.accounts[0].backup_cookies_file, "pool.txt")
            self.assertEqual(cfg1.accounts[0].cookie_env_or_ref, raw_cookie)

            # Update existing account
            res_upd = self._run_cli(
                "add-account",
                "--config",
                str(cfg_path),
                "--id",
                "acc-1",
                "--name",
                "Farm Alpha V2",
                "--join-mode",
                "auto_hop",
                "--disabled",
            )
            self.assertEqual(res_upd.returncode, 0, msg=res_upd.stderr)
            self.assertIn("Updated account 'acc-1'", res_upd.stdout)

            cfg2 = load_config(cfg_path)
            self.assertEqual(len(cfg2.accounts), 1)
            self.assertEqual(cfg2.accounts[0].name, "Farm Alpha V2")
            self.assertEqual(cfg2.accounts[0].join_mode, JoinMode.AUTO_HOP)
            self.assertFalse(cfg2.accounts[0].enabled)
            self.assertEqual(cfg2.accounts[0].place_id, 2753915549)
            self.assertEqual(cfg2.accounts[0].backup_cookies_file, "pool.txt")

    def test_cli_resolve_link_against_mock_apis_server(self) -> None:
        raw_cookie = "_|WARNING:-DO-NOT-SHARE-THIS.|_RESOLVE_LINK_COOKIE_11223344"
        share_payloads = {
            "vipShare777": {
                "privateServerInviteData": {
                    "status": "Valid",
                    "placeId": 2753915549,
                    "universeId": 994732206,
                    "privateServerAccessCode": "vip-code-888",
                    "launchData": "farm=1",
                }
            }
        }
        with _MockRobloxServer(share_links=share_payloads) as srv:
            res_text = self._run_cli(
                "resolve-link",
                "--url",
                "https://www.roblox.com/share?code=vipShare777&type=Server",
                "--cookie",
                raw_cookie,
                "--api-base-url",
                srv.base_url,
            )
            self.assertEqual(res_text.returncode, 0, msg=res_text.stderr)
            self.assertIn("place_id   : 2753915549", res_text.stdout)
            self.assertIn("link_code  : vip-code-888", res_text.stdout)
            self.assertIn(
                "roblox://experiences/start?placeId=2753915549&linkCode=vip-code-888&launchData=farm%3D1",
                res_text.stdout,
            )
            self.assertNotIn(raw_cookie, res_text.stdout + res_text.stderr)

            res_json = self._run_cli(
                "resolve-link",
                "--url",
                "vipShare777",
                "--cookie",
                raw_cookie,
                "--api-base-url",
                srv.base_url,
                "--json",
            )
            self.assertEqual(res_json.returncode, 0, msg=res_json.stderr)
            parsed = json.loads(res_json.stdout)
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["place_id"], 2753915549)
            self.assertEqual(parsed["link_code"], "vip-code-888")
            self.assertEqual(
                parsed["roblox_uri"],
                "roblox://experiences/start?placeId=2753915549&linkCode=vip-code-888&launchData=farm%3D1",
            )
            self.assertNotIn(raw_cookie, res_json.stdout + res_json.stderr)

    def test_cli_rotate_cookie_updates_config_without_printing_secret(self) -> None:
        c_old = "_|WARNING:-DO-NOT-SHARE-THIS.|_CLI_ROTATE_OLD_111111111111"
        c_dead = "_|WARNING:-DO-NOT-SHARE-THIS.|_CLI_ROTATE_DEAD_22222222222"
        c_good = "_|WARNING:-DO-NOT-SHARE-THIS.|_CLI_ROTATE_GOOD_33333333333"

        with (
            _MockRobloxServer(
                {c_good: {"id": 556677, "name": "RotatedCliUser", "displayName": "RotatedCli"}}
            ) as srv,
            tempfile.TemporaryDirectory() as tmpdir,
        ):
            tmp = Path(tmpdir)
            pool_path = tmp / "pool.txt"
            pool_path.write_text(f"{c_dead}\n{c_good}\n", encoding="utf-8")
            cfg_path = tmp / "config.json"
            save_config(
                PotatoConfig(
                    accounts=[
                        AccountProfile(
                            id="acc-rot",
                            name="Rotate CLI",
                            package_name="com.roblox.client",
                            place_id=2753915549,
                            cookie_env_or_ref=c_old,
                            backup_cookies_file="pool.txt",
                        )
                    ]
                ),
                cfg_path,
            )

            # Dry-run verifies without modifying disk config or .cookies/.used
            res_dry = self._run_cli(
                "rotate-cookie",
                "--config",
                str(cfg_path),
                "--account",
                "acc-rot",
                "--users-base-url",
                srv.base_url,
                "--dry-run",
            )
            self.assertEqual(res_dry.returncode, 0, msg=res_dry.stderr)
            self.assertIn("Dry-run rotated", res_dry.stdout)
            self.assertIn("RotatedCliUser", res_dry.stdout)
            for secret in (c_old, c_dead, c_good):
                self.assertNotIn(secret, res_dry.stdout + res_dry.stderr)
            self.assertFalse((tmp / ".cookies").exists())
            self.assertFalse(Path(f"{pool_path}.used").exists())
            self.assertEqual(load_config(cfg_path).accounts[0].cookie_env_or_ref, c_old)

            # Real rotation writes 0600 cookie file, updates config, and never prints secrets
            res_rot = self._run_cli(
                "rotate-cookie",
                "--config",
                str(cfg_path),
                "--account",
                "acc-rot",
                "--users-base-url",
                srv.base_url,
            )
            self.assertEqual(res_rot.returncode, 0, msg=res_rot.stderr)
            self.assertIn("Rotated cookie for 'acc-rot'", res_rot.stdout)
            self.assertIn("RotatedCliUser", res_rot.stdout)
            for secret in (c_old, c_dead, c_good):
                self.assertNotIn(secret, res_rot.stdout + res_rot.stderr)

            saved_cookie = tmp / ".cookies" / "acc-rot.cookie"
            self.assertTrue(saved_cookie.is_file())
            self.assertEqual(saved_cookie.read_text(encoding="utf-8").strip(), c_good)
            updated_cfg = load_config(cfg_path)
            self.assertEqual(updated_cfg.accounts[0].cookie_env_or_ref, f"file:{saved_cookie}")
            self.assertEqual(updated_cfg.accounts[0].user_id, 556677)
            self.assertEqual(updated_cfg.accounts[0].username, "RotatedCliUser")

    def test_menu_option_4_auto_creates_config_and_handles_mock_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            missing_cfg = tmp / "auto_created_config.json"
            declined_cfg = tmp / "declined_config.json"

            # 1. Declining auto-create returns cleanly without writing config
            out_declined = io.StringIO()
            err_declined = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", io.StringIO(f"4\n{declined_cfg}\nn\n0\n")),
                contextlib.redirect_stdout(out_declined),
                contextlib.redirect_stderr(err_declined),
            ):
                rc_declined = potato_cli.main(["menu", "--config", str(declined_cfg)])
            self.assertEqual(rc_declined, 0)
            self.assertFalse(declined_cfg.exists())
            self.assertIn("Config file not found", err_declined.getvalue())

            # 2. Accepting auto-create + accepting --mock fallback executes run cleanly
            def _example_with_free_port() -> PotatoConfig:
                cfg = default_example_config()
                cfg.server = ServerConfig(host="127.0.0.1", port=_find_free_port())
                return cfg

            seen_backend_modes: list[BackendMode] = []
            orig_run_forever = WatchdogEngine.run_forever

            def _single_tick_run_forever(engine_self: WatchdogEngine, *, max_ticks: int | None = None) -> None:
                seen_backend_modes.append(engine_self.config.backend_mode)
                orig_run_forever(engine_self, max_ticks=1)

            out_ok = io.StringIO()
            err_ok = io.StringIO()
            with (
                mock.patch("potato_rejoin.cli.detect_environment", return_value=_mock_env_report()),
                mock.patch("potato_rejoin.cli.default_example_config", side_effect=_example_with_free_port),
                mock.patch.object(WatchdogEngine, "run_forever", _single_tick_run_forever),
                mock.patch.object(sys, "stdin", io.StringIO(f"4\n{missing_cfg}\ny\ny\n0\n")),
                contextlib.redirect_stdout(out_ok),
                contextlib.redirect_stderr(err_ok),
            ):
                rc_ok = potato_cli.main(["menu", "--config", str(missing_cfg)])

            self.assertEqual(rc_ok, 0, msg=err_ok.getvalue())
            self.assertTrue(missing_cfg.is_file())
            created_cfg = load_config(missing_cfg)
            self.assertGreaterEqual(len(created_cfg.accounts), 1)
            self.assertEqual(seen_backend_modes, [BackendMode.MOCK])
            stdout_text = out_ok.getvalue()
            self.assertIn("Created config", stdout_text)
            self.assertIn("--mock", stdout_text)
            self.assertIn("backend=mock", stdout_text)
            self.assertIn("tick=1", stdout_text)

    def test_cli_run_open_browser_invokes_webbrowser_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "run_browser.json"
            cfg = default_example_config()
            cfg.backend_mode = BackendMode.MOCK
            cfg.launch_stagger_sec = 0.0
            cfg.server = ServerConfig(host="127.0.0.1", port=_find_free_port())
            save_config(cfg, cfg_path)

            out_buf = io.StringIO()
            with (
                mock.patch("potato_rejoin.cli.webbrowser.open") as open_mock,
                contextlib.redirect_stdout(out_buf),
            ):
                rc = potato_cli.main(
                    ["run", "--config", str(cfg_path), "--mock", "--once", "--no-tui", "--open-browser"]
                )

            self.assertEqual(rc, 0)
            open_mock.assert_called_once()
            opened_url = open_mock.call_args.args[0]
            self.assertTrue(opened_url.startswith("http://127.0.0.1:"))


class TestStandaloneZipappAndLauncher(unittest.TestCase):
    """Tests for scripts/build_zipapp.py, isolated .pyz execution, bundled data, and PotatoRejoin.bat."""

    def test_bundled_bridge_identical_to_lua_source(self) -> None:
        lua_src = PROJECT_ROOT / "lua" / "potato_bridge.luau"
        pkg_data = SRC_ROOT / "potato_rejoin" / "data" / "potato_bridge.luau"
        self.assertTrue(lua_src.is_file())
        self.assertTrue(pkg_data.is_file())
        self.assertEqual(pkg_data.read_bytes(), lua_src.read_bytes())

        text, label = read_bridge_template_text(None)
        self.assertEqual(text, lua_src.read_bytes().decode("utf-8"))
        self.assertTrue(label.endswith("potato_bridge.luau"))

    def test_zipapp_runs_isolated_outside_repo_with_cleared_pythonpath(self) -> None:
        with (
            tempfile.TemporaryDirectory() as build_dir,
            tempfile.TemporaryDirectory() as isolated_dir,
        ):
            built_pyz = Path(build_dir) / "potato-rejoin.pyz"
            rc_build = build_zipapp.main(["--output", str(built_pyz)])
            self.assertEqual(rc_build, 0)
            self.assertTrue(built_pyz.is_file())
            self.assertGreater(built_pyz.stat().st_size, 10_000)

            iso_path = Path(isolated_dir)
            iso_pyz = iso_path / "potato-rejoin.pyz"
            iso_pyz.write_bytes(built_pyz.read_bytes())

            cfg_path = iso_path / "iso_config.json"
            cfg = default_example_config()
            cfg.backend_mode = BackendMode.MOCK
            cfg.launch_stagger_sec = 0.0
            cfg.server = ServerConfig(host="127.0.0.1", port=_find_free_port())
            save_config(cfg, cfg_path)

            clean_env = os.environ.copy()
            clean_env.pop("PYTHONPATH", None)

            def _run_pyz(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, str(iso_pyz), *args],
                    cwd=str(iso_path),
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=25,
                    check=False,
                )

            # 1. --help
            res_help = _run_pyz("--help")
            self.assertEqual(res_help.returncode, 0, msg=res_help.stderr)
            self.assertIn("potato-rejoin", res_help.stdout)
            self.assertIn("add-account", res_help.stdout)
            self.assertIn("resolve-link", res_help.stdout)
            self.assertIn("rotate-cookie", res_help.stdout)

            # 2. deploy-bridge --dry-run (reads bundled data/potato_bridge.luau inside zipapp)
            res_bridge = _run_pyz("deploy-bridge", "--dry-run")
            self.assertEqual(res_bridge.returncode, 0, msg=res_bridge.stderr)
            self.assertIn("potato_bridge.luau", res_bridge.stdout)
            if "Source Template" in res_bridge.stdout:
                self.assertIn("potato-rejoin.pyz", res_bridge.stdout)

            # Also verify explicitly against a local target dir under mock so template text inside .pyz is rendered
            res_bridge_mock = _run_pyz(
                "deploy-bridge",
                "--mock",
                "--target-dir",
                str(iso_path / "mock_autoexec"),
                "--dry-run",
            )
            self.assertEqual(res_bridge_mock.returncode, 0, msg=res_bridge_mock.stderr)
            self.assertIn("potato_bridge.luau", res_bridge_mock.stdout)

            # 3. run --config <tmp_cfg> --mock --once --no-tui --no-dashboard
            res_run = _run_pyz(
                "run",
                "--config",
                str(cfg_path),
                "--mock",
                "--once",
                "--no-tui",
                "--no-dashboard",
            )
            self.assertEqual(res_run.returncode, 0, msg=res_run.stderr)
            self.assertIn("backend=mock", res_run.stdout)
            self.assertIn("tick=1", res_run.stdout)

    def test_potato_rejoin_bat_help_exits_zero(self) -> None:
        bat_path = PROJECT_ROOT / "PotatoRejoin.bat"
        self.assertTrue(bat_path.is_file())
        bat_bytes = bat_path.read_bytes()
        self.assertIn(b"\r\n", bat_bytes)

        if os.name == "nt":
            res = subprocess.run(
                ["cmd", "/c", str(bat_path), "--help"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("Usage: PotatoRejoin.bat", res.stdout)
        else:
            text = bat_bytes.decode("utf-8", errors="replace")
            self.assertIn("Usage: PotatoRejoin.bat", text)
            self.assertIn("exit /b 0", text)


if __name__ == "__main__":
    unittest.main()
