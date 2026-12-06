"""Comprehensive offline & mocked tests for Shop Quick Setup Wizard (Menu 12/q & CLI quick),
TK:MK:CK / TK|MK|CK / TK:CK cookie parsing, batch_import_account_entries offline fallback vs 401,
Root clone cookie auto-sync (Menu 5->7 & CLI sync-cookies), Luau Black Screen & Custom Script URL,
per-UserId shared Delta/Workspace multi-tab heartbeat isolation & require_heartbeat=False guard,
and Magisk Root permission warning detection.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
SCRIPTS_ROOT = PROJECT_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))
if str(SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_ROOT))

import potato_rejoin
from potato_rejoin import (
    AccountProfile,
    BackendMode,
    JoinMode,
    PotatoConfig,
    WatchdogEngine,
    batch_import_account_entries,
    build_menu_status_header,
    detect_magisk_permission_warning,
    load_account_entries_from_file,
    load_config,
    load_cookies_from_file,
    parse_account_entry_line,
    read_all_workspace_heartbeats,
    render_customized_bridge_luau,
    run_quick_setup_wizard,
    sync_cookies_from_device_clones,
)
from potato_rejoin import cli as potato_cli
from potato_rejoin import termux_menu
from potato_rejoin.backends import (
    AdbBackend,
    EnvironmentReport,
    MockBackend,
    ShizukuBackend,
    TermuxNonRootBackend,
)
from potato_rejoin.cookie_vault import (
    ROBLOX_COOKIE_HOST,
    ROBLOX_COOKIE_NAME,
    ROBLOX_COOKIE_PREFIX,
    RootRequiredError,
)
from potato_rejoin.models import HeartbeatPayload
from potato_rejoin.roblox_api import AuthClient, AuthInvalidError, RobloxApiError


def _make_cookie(tag: str) -> str:
    return f"{ROBLOX_COOKIE_PREFIX}|_TEST_COOKIE_{tag}_0123456789ABCDEF"


def _create_chromium_cookies_db(path: Path, cookie: str | None = None) -> None:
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
        if cookie is not None:
            conn.execute(
                """
                INSERT INTO cookies (
                    creation_utc, host_key, top_frame_site_key, name, value, path,
                    expires_utc, is_secure, is_httponly, last_access_utc, has_expires,
                    is_persistent, priority, encrypted_value, samesite, source_scheme,
                    source_port, last_update_utc
                ) VALUES (1, ?, '', ?, ?, '/', 999999999, 1, 1, 1, 1, 1, 1, ?, 0, 2, 443, 1)
                """,
                (ROBLOX_COOKIE_HOST, ROBLOX_COOKIE_NAME, cookie, b""),
            )
        conn.commit()
    finally:
        conn.close()


class _MockShopAuthState:
    def __init__(self, valid_map: dict[str, tuple[int, str, str]]) -> None:
        self.valid_map = valid_map
        self.transient_cookies: set[str] = set()
        self.seen_cookies: list[str] = []


class _MockShopAuthHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        state: _MockShopAuthState = self.server.auth_state  # type: ignore[attr-defined]
        cookie_hdr = self.headers.get("Cookie", "")
        state.seen_cookies.append(cookie_hdr)

        if self.path != "/v1/users/authenticated":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        for ck in state.transient_cookies:
            if ck in cookie_hdr:
                body = json.dumps({"errors": [{"code": 503, "message": "Service Unavailable"}]}).encode(
                    "utf-8"
                )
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

        body = json.dumps({"errors": [{"code": 0, "message": "Authorization has been denied"}]}).encode(
            "utf-8"
        )
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _MockShopAuthServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, valid_map: dict[str, tuple[int, str, str]]) -> None:
        self.auth_state = _MockShopAuthState(valid_map)
        super().__init__(("127.0.0.1", 0), _MockShopAuthHandler)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class _FakeAuthClient:
    """In-memory AuthClient stub supporting 200 valid, 401 unauthorized, and transient errors."""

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


class TestAccountEntryParsingAndBatchImport(unittest.TestCase):
    """Tests for TK:MK:CK / TK|MK|CK / TK:CK parsing, file loaders, and batch_import_account_entries."""

    def test_parse_account_entry_line_formats_and_discards_passwords(self) -> None:
        c1 = _make_cookie("ALPHA1")
        c2 = _make_cookie("BRAVO2")
        c3 = _make_cookie("CHARLIE3")
        c4 = _make_cookie("DELTA4")
        c5 = _make_cookie("ECHO5")

        pw1 = "S3cretPass!#991"
        pw2 = "PipePass!#882"

        ck, hint = parse_account_entry_line(f"ShopUserOne:{pw1}:{c1}")
        self.assertEqual(ck, c1)
        self.assertEqual(hint, "ShopUserOne")
        self.assertNotIn(pw1, ck)
        self.assertNotIn(pw1, hint or "")

        ck2, hint2 = parse_account_entry_line(f"ShopUserTwo|{pw2}|{c2}")
        self.assertEqual(ck2, c2)
        self.assertEqual(hint2, "ShopUserTwo")
        self.assertNotIn(pw2, ck2)
        self.assertNotIn(pw2, hint2 or "")

        ck3, hint3 = parse_account_entry_line(f"UserOnly:{c3}")
        self.assertEqual(ck3, c3)
        self.assertEqual(hint3, "UserOnly")

        ck4, hint4 = parse_account_entry_line(f".ROBLOSECURITY={c4}")
        self.assertEqual(ck4, c4)
        self.assertIsNone(hint4)

        ck5, hint5 = parse_account_entry_line(f"\ufeff  {c5}  ")
        self.assertEqual(ck5, c5)
        self.assertIsNone(hint5)

        ck6, hint6 = parse_account_entry_line(f"MixedUser:{pw1}:.ROBLOSECURITY={c1}")
        self.assertEqual(ck6, c1)
        self.assertEqual(hint6, "MixedUser")

    def test_parse_account_entry_line_rejects_garbage(self) -> None:
        bad_lines = [
            "",
            "   ",
            "# comment line",
            "user:pass:not_a_cookie",
            f"user:pass;{ROBLOX_COOKIE_PREFIX}|_TOO_SHORT",
            f"user_no_delim {ROBLOX_COOKIE_PREFIX}|_VALID_LEN_0123456789ABCDEF",
            f"user:pass:{ROBLOX_COOKIE_PREFIX}|_SHORT",
            f"user:pass:{ROBLOX_COOKIE_PREFIX}|_HAS SPACE IN COOKIE_0123456789ABCDEF",
        ]
        for raw in bad_lines:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    parse_account_entry_line(raw)

    def test_load_account_entries_and_cookies_from_file_never_leaks_mk(self) -> None:
        c1 = _make_cookie("FILE1")
        c2 = _make_cookie("FILE2")
        c3 = _make_cookie("FILE3")
        pw1 = "UltraSecretPassword111!"
        pw2 = "AnotherSecretPassword222!"

        with tempfile.TemporaryDirectory() as tmpdir:
            txt_path = Path(tmpdir) / "shop_accounts.txt"
            txt_path.write_text(
                "\n".join(
                    [
                        "# Mixed shop format file",
                        "",
                        f"SellerAcc1:{pw1}:{c1}",
                        f"SellerAcc2|{pw2}|{c2}",
                        f".ROBLOSECURITY={c3}",
                    ]
                ),
                encoding="utf-8",
            )

            entries = load_account_entries_from_file(txt_path)
            self.assertEqual(
                entries,
                [
                    {"cookie": c1, "username_hint": "SellerAcc1"},
                    {"cookie": c2, "username_hint": "SellerAcc2"},
                    {"cookie": c3, "username_hint": None},
                ],
            )
            serialized = json.dumps(entries)
            self.assertNotIn(pw1, serialized)
            self.assertNotIn(pw2, serialized)

            cookies = load_cookies_from_file(txt_path)
            self.assertEqual(cookies, [c1, c2, c3])

            bad_path = Path(tmpdir) / "bad_lines.txt"
            bad_path.write_text(f"ok:{pw1}:{c1}\nbad_garbage_without_cookie\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                load_account_entries_from_file(bad_path)
            self.assertNotIn(pw1, str(ctx.exception))

    def test_batch_import_account_entries_offline_fallback_vs_401_and_no_mk_leak(self) -> None:
        c_ok = _make_cookie("BATCH_OK")
        c_offline = _make_cookie("BATCH_OFFLINE")
        c_dead = _make_cookie("BATCH_401")
        pw_ok = "NeverLeakPass_OK!"
        pw_off = "NeverLeakPass_OFF!"
        pw_dead = "NeverLeakPass_DEAD!"

        fake_client = _FakeAuthClient(
            valid={c_ok: {"id": 1001, "name": "VerifiedApiName", "displayName": "Verified Disp"}},
            unauthorized={c_dead},
            transient={c_offline: RobloxApiError("DNS/timeout transient failure", status_code=503)},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / ".cookies"
            results = batch_import_account_entries(
                [
                    f"HintOk:{pw_ok}:{c_ok}",
                    f"HintOffline|{pw_off}|{c_offline}",
                    f"HintDead:{pw_dead}:{c_dead}",
                    f"Garbage:{pw_dead}:invalid_cookie_here",
                ],
                fake_client,
                out_dir=out_dir,
                prefix="shop",
                include_raw=False,
                allow_offline_fallback=True,
            )

            self.assertEqual(len(results), 4)

            # 1. Validated via AuthClient
            r0 = results[0]
            self.assertTrue(r0["valid"])
            self.assertEqual(r0["status"], "valid")
            self.assertEqual(r0["user_id"], 1001)
            self.assertEqual(r0["username"], "VerifiedApiName")
            self.assertNotIn("cookie", r0)
            self.assertTrue(Path(r0["cookie_file"]).is_file())
            self.assertEqual(Path(r0["cookie_file"]).read_text(encoding="utf-8").strip(), c_ok)

            # 2. Transient API error -> preserved offline_unverified with hint & 0600 file
            r1 = results[1]
            self.assertTrue(r1["valid"])
            self.assertEqual(r1["status"], "offline_unverified")
            self.assertEqual(r1["username"], "HintOffline")
            self.assertEqual(r1["username_hint"], "HintOffline")
            self.assertIsNotNone(r1["cookie_file"])
            cfile1 = Path(r1["cookie_file"])
            self.assertEqual(cfile1.read_text(encoding="utf-8").strip(), c_offline)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(cfile1.stat().st_mode), 0o600)

            # 3. HTTP 401 -> always rejected, no cookie file written
            r2 = results[2]
            self.assertFalse(r2["valid"])
            self.assertEqual(r2["status"], "unauthorized")
            self.assertEqual(r2["status_code"], 401)
            self.assertIsNone(r2["cookie_file"])
            self.assertIsNone(r2["cookie_ref"])

            # 4. Invalid cookie format -> rejected cleanly
            r3 = results[3]
            self.assertFalse(r3["valid"])
            self.assertEqual(r3["status"], "invalid_format")

            # Verify plaintext MK and raw secrets never leak into output JSON or cookie files
            dumped = json.dumps(results)
            for secret in (pw_ok, pw_off, pw_dead, c_ok, c_offline, c_dead):
                self.assertNotIn(secret, dumped)
            for p in out_dir.glob("*.cookie"):
                content = p.read_text(encoding="utf-8")
                self.assertNotIn(pw_ok, content)
                self.assertNotIn(pw_off, content)
                self.assertNotIn(pw_dead, content)

            # With allow_offline_fallback=False, transient error must fail instead of falling back
            strict_res = batch_import_account_entries(
                [f"HintOffline:{pw_off}:{c_offline}"],
                fake_client,
                out_dir=out_dir,
                allow_offline_fallback=False,
            )
            self.assertFalse(strict_res[0]["valid"])
            self.assertEqual(strict_res[0]["status"], "error")


class TestSyncCookiesFromDeviceClones(unittest.TestCase):
    """Tests for sync_cookies_from_device_clones against Root MockBackend and Non-Root refusal."""

    def test_sync_refuses_non_root_backends(self) -> None:
        for non_root in (
            MockBackend(can_access_appdata=False),
            ShizukuBackend(),
            AdbBackend(),
            TermuxNonRootBackend(),
        ):
            with self.subTest(backend=non_root.name):
                with self.assertRaises(RootRequiredError):
                    sync_cookies_from_device_clones(non_root, ["zam.deltb"])

    def test_sync_extracts_verifies_falls_back_and_writes_0600_files(self) -> None:
        c_b = _make_cookie("ZAM_B")
        c_c = _make_cookie("ZAM_C")
        c_d = _make_cookie("ZAM_D_401")

        root_mock = MockBackend(
            can_access_appdata=True,
            installed_packages=["zam.deltb", "zam.deltc", "zam.deltd", "zam.delte"],
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for pkg, ck, rel in (
                ("zam.deltb", c_b, "app_webview/Default/Network/Cookies"),
                ("zam.deltc", c_c, "app_webview/Default/Cookies"),
                ("zam.deltd", c_d, "app_webview/Default/Network/Cookies"),
            ):
                db_local = tmp / f"{pkg}.sqlite"
                _create_chromium_cookies_db(db_local, cookie=ck)
                self.assertTrue(root_mock.push_file(db_local, f"/data/data/{pkg}/{rel}").ok)

            auth_client = _FakeAuthClient(
                valid={c_b: {"id": 9001, "name": "CloneBUser", "displayName": "Clone B"}},
                unauthorized={c_d},
                transient={c_c: RobloxApiError("Timeout contacting Roblox", status_code=504)},
            )
            out_dir = tmp / "synced_cookies"
            results = sync_cookies_from_device_clones(
                root_mock,
                ["zam.deltb", "zam.deltc", "zam.deltd", "zam.delte"],
                auth_client=auth_client,
                out_dir=out_dir,
                verify_api=True,
            )

            self.assertEqual(len(results), 4)
            by_pkg = {row["package_name"]: row for row in results}

            # zam.deltb -> verified 200
            rb = by_pkg["zam.deltb"]
            self.assertTrue(rb["ok"])
            self.assertEqual(rb["status"], "valid")
            self.assertEqual(rb["user_id"], 9001)
            self.assertEqual(rb["username"], "CloneBUser")
            self.assertNotIn("cookie", rb)
            self.assertEqual(Path(rb["cookie_file"]).read_text(encoding="utf-8").strip(), c_b)
            self.assertEqual(rb["cookie_ref"], f"file:{rb['cookie_file']}")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(Path(rb["cookie_file"]).stat().st_mode), 0o600)

            # zam.deltc -> transient error -> extracted_unverified & still saved
            rc = by_pkg["zam.deltc"]
            self.assertTrue(rc["ok"])
            self.assertEqual(rc["status"], "extracted_unverified")
            self.assertEqual(Path(rc["cookie_file"]).read_text(encoding="utf-8").strip(), c_c)

            # zam.deltd -> 401 unauthorized -> rejected & not written
            rd = by_pkg["zam.deltd"]
            self.assertFalse(rd["ok"])
            self.assertEqual(rd["status"], "unauthorized")
            self.assertIsNone(rd["cookie_file"])

            # zam.delte -> not logged in / missing DB -> not_found
            re_row = by_pkg["zam.delte"]
            self.assertFalse(re_row["ok"])
            self.assertEqual(re_row["status"], "not_found")
            self.assertIsNone(re_row["cookie_file"])

            # Ensure raw cookies were never leaked in returned summary dicts
            dumped = json.dumps(results)
            for ck in (c_b, c_c, c_d):
                self.assertNotIn(ck, dumped)


class TestLuaBridgePatchAndParity(unittest.TestCase):
    """Tests for lua/potato_bridge.luau parity, pure LF, per-UserId bridge, and Black Screen/Custom URL patching."""

    def test_luau_source_and_package_data_byte_identical_pure_lf_with_features(self) -> None:
        repo_luau = PROJECT_ROOT / "lua" / "potato_bridge.luau"
        pkg_luau = SRC_ROOT / "potato_rejoin" / "data" / "potato_bridge.luau"

        repo_bytes = repo_luau.read_bytes()
        pkg_bytes = pkg_luau.read_bytes()
        self.assertEqual(repo_bytes, pkg_bytes)
        self.assertNotIn(b"\r", repo_bytes, "potato_bridge.luau must remain pure LF")

        text = repo_bytes.decode("utf-8")
        self.assertIn("BLACK_SCREEN = false,", text)
        self.assertIn('CUSTOM_SCRIPT_URL = "",', text)
        self.assertIn("FPS_CAP = 0,", text)
        self.assertIn("Set3dRenderingEnabled", text)
        self.assertIn("loadstring", text)
        self.assertIn("HttpGet", text)
        self.assertIn("buildPerUserHeartbeatFile", text)
        self.assertIn("potato_heartbeat", text)

    def test_render_customized_bridge_luau_patches_black_screen_custom_url_and_fps(self) -> None:
        repo_luau = PROJECT_ROOT / "lua" / "potato_bridge.luau"
        custom_url = "https://scripts.example.com/auto_farm.lua?v=2"
        rendered = render_customized_bridge_luau(
            repo_luau,
            http_endpoint="http://127.0.0.1:8799",
            auth_token="tok-123",
            fps_cap=30,
            account_id="acc-clone-1",
            package_hint="zam.deltb",
            black_screen=True,
            custom_script_url=custom_url,
        )
        self.assertNotIn("\r", rendered)
        self.assertIn("BLACK_SCREEN = true,", rendered)
        self.assertIn(f'CUSTOM_SCRIPT_URL = "{custom_url}",', rendered)
        self.assertIn("FPS_CAP = 30,", rendered)
        self.assertIn('ACCOUNT_ID = "acc-clone-1",', rendered)
        self.assertIn('PACKAGE_HINT = "zam.deltb",', rendered)
        self.assertIn('HTTP_ENDPOINT = "http://127.0.0.1:8799",', rendered)
        # Ensure per-UserId bridge function stayed intact after patching CONFIG
        self.assertIn("buildPerUserHeartbeatFile", rendered)
        self.assertIn('local stem, ext = string.match(baseFile, "^(.-)(%.json)$")', rendered)
        self.assertIn('stem .. "_" .. suffix .. ext', rendered)
        with self.assertRaises(ValueError):
            render_customized_bridge_luau(repo_luau, fps_cap=-1)
        with self.assertRaises(ValueError):
            render_customized_bridge_luau(repo_luau, black_screen="yes")  # type: ignore[arg-type]


class TestSharedWorkspaceMultiTabHeartbeatAndEngine(unittest.TestCase):
    """Tests for 5-clone shared /sdcard/Delta/Workspace per-UserId isolation and require_heartbeat=False."""

    def test_five_clones_shared_workspace_read_distinct_per_userid_heartbeats(self) -> None:
        now_wall = 1_700_100_000.0
        now_mono = 300.0
        shared_ws = "/storage/emulated/0/Delta/Workspace"
        pkgs = [f"zam.delt{suffix}" for suffix in ("b", "c", "d", "e", "f")]

        backend = MockBackend(
            installed_packages=pkgs,
            initial_running=pkgs,
            mock_dirs=[shared_ws],
        )

        accounts: list[AccountProfile] = []
        for idx, pkg in enumerate(pkgs, start=1):
            uid = 700000 + idx
            uname = f"FarmBot{idx}"
            accounts.append(
                AccountProfile(
                    id=f"acc-clone-{idx}",
                    name=uname,
                    package_name=pkg,
                    user_id=uid,
                    username=uname,
                    place_id=2753915549,
                    executor_workspace=shared_ws,
                    heartbeat_timeout_sec=30.0,
                    require_heartbeat=False,
                )
            )
            backend.write_file(
                f"{shared_ws}/potato_heartbeat_{uid}.json",
                json.dumps(
                    {
                        "timestamp": now_wall - 2.0,
                        "userId": uid,
                        "username": uname,
                        "placeId": 2753915549,
                        "fps": 30.0,
                    }
                ),
            )

        # Also add an older legacy potato_heartbeat.json for clone 1 to ensure newer per-UserId wins
        backend.write_file(
            f"{shared_ws}/potato_heartbeat.json",
            json.dumps(
                {
                    "timestamp": now_wall - 25.0,
                    "userId": 700001,
                    "username": "FarmBot1",
                    "placeId": 2753915549,
                    "fps": 15.0,
                }
            ),
        )

        hb_results = read_all_workspace_heartbeats(shared_ws, now=now_wall, backend=backend)
        self.assertEqual(len(hb_results), 6)
        uid_set = {res.payload.user_id for res in hb_results if res.ok and res.payload}
        self.assertEqual(uid_set, {700001, 700002, 700003, 700004, 700005})

        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=10.0,
            launch_stagger_sec=0.0,
            check_foreground=False,
            accounts=accounts,
        )
        engine = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.01,
            post_stop_delay_sec=0.0,
        )

        # Past grace period, all 5 clones share 1 workspace and stay running with 0 rejoins
        now_wall += 15.0
        now_mono += 15.0
        for idx in range(1, 6):
            uid = 700000 + idx
            backend.write_file(
                f"{shared_ws}/potato_heartbeat_{uid}.json",
                json.dumps(
                    {
                        "timestamp": now_wall - 1.0,
                        "userId": uid,
                        "username": f"FarmBot{idx}",
                        "placeId": 2753915549,
                        "fps": 30.0,
                    }
                ),
            )
        statuses = engine.run_once()
        self.assertEqual([s.state for s in statuses], ["running"] * 5)
        self.assertEqual(backend.force_stopped_packages, [])
        self.assertEqual(backend.launched_intents, [])

        # Make ONLY clone 3 (zam.deltd, userId=700003) go stale while the other 4 stay fresh
        now_wall += 45.0
        now_mono += 45.0
        for idx in (1, 2, 4, 5):
            uid = 700000 + idx
            backend.write_file(
                f"{shared_ws}/potato_heartbeat_{uid}.json",
                json.dumps(
                    {
                        "timestamp": now_wall - 1.0,
                        "userId": uid,
                        "username": f"FarmBot{idx}",
                        "placeId": 2753915549,
                        "fps": 30.0,
                    }
                ),
            )
        statuses_after = engine.run_once()
        by_id = {s.account_id: s for s in statuses_after}
        self.assertEqual(backend.force_stopped_packages, ["zam.deltd"])
        self.assertEqual(by_id["acc-clone-3"].total_rejoins, 1)
        for other_id in ("acc-clone-1", "acc-clone-2", "acc-clone-4", "acc-clone-5"):
            self.assertEqual(by_id[other_id].total_rejoins, 0)

    def test_require_heartbeat_false_avoids_missing_false_kill_but_recovers_freeze_and_true(self) -> None:
        now_wall = 1_700_200_000.0
        now_mono = 400.0
        shared_ws = "/storage/emulated/0/Delta/Workspace"

        # 1. Pre-existing active tab with require_heartbeat=False and missing heartbeat stays alive
        backend_false = MockBackend(
            installed_packages=["zam.deltb"],
            initial_running=["zam.deltb"],
            mock_dirs=[shared_ws],
        )
        cfg_false = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=10.0,
            launch_stagger_sec=0.0,
            check_foreground=False,
            accounts=[
                AccountProfile(
                    id="acc-no-hb",
                    name="NoBridgeTab",
                    package_name="zam.deltb",
                    user_id=800001,
                    place_id=2753915549,
                    executor_workspace=shared_ws,
                    heartbeat_timeout_sec=30.0,
                    require_heartbeat=False,
                )
            ],
        )
        engine_false = WatchdogEngine(
            cfg_false,
            backend=backend_false,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.01,
            post_stop_delay_sec=0.0,
        )
        engine_false.run_once()  # t=400 (grace)
        now_wall += 25.0
        now_mono += 25.0
        st_no_hb = engine_false.run_once()[0]  # t=425 (past grace, still missing heartbeat)
        self.assertEqual(st_no_hb.state, "running")
        self.assertEqual(st_no_hb.total_rejoins, 0)
        self.assertEqual(backend_false.force_stopped_packages, [])

        # CPU freeze for >= 2 ticks still triggers recovery even when require_heartbeat=False
        backend_false.simulate_freeze("zam.deltb", frozen=True)
        now_wall += 5.0
        now_mono += 5.0
        engine_false.run_once()  # consecutive_frozen = 1
        now_wall += 5.0
        now_mono += 5.0
        st_frozen = engine_false.run_once()[0]  # consecutive_frozen = 2 -> cpu_freeze recovery
        self.assertEqual(backend_false.force_stopped_packages, ["zam.deltb"])
        self.assertEqual(st_frozen.total_rejoins, 1)

        # 2. With require_heartbeat=True, missing heartbeat past grace DOES trigger recovery
        backend_true = MockBackend(
            installed_packages=["zam.deltc"],
            initial_running=["zam.deltc"],
            mock_dirs=[shared_ws],
        )
        cfg_true = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=10.0,
            launch_stagger_sec=0.0,
            check_foreground=False,
            accounts=[
                AccountProfile(
                    id="acc-req-hb",
                    name="StrictBridgeTab",
                    package_name="zam.deltc",
                    user_id=800002,
                    place_id=2753915549,
                    executor_workspace=shared_ws,
                    heartbeat_timeout_sec=30.0,
                    require_heartbeat=True,
                )
            ],
        )
        engine_true = WatchdogEngine(
            cfg_true,
            backend=backend_true,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.01,
            post_stop_delay_sec=0.0,
        )
        engine_true.run_once()
        now_wall += 25.0
        now_mono += 25.0
        st_strict = engine_true.run_once()[0]
        self.assertEqual(backend_true.force_stopped_packages, ["zam.deltc"])
        self.assertEqual(st_strict.total_rejoins, 1)

        # Previously active heartbeat that later goes missing still recovers even with require_heartbeat=False
        backend_was_active = MockBackend(
            installed_packages=["zam.deltd"],
            initial_running=["zam.deltd"],
            mock_dirs=[shared_ws],
        )
        cfg_was_active = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=10.0,
            launch_stagger_sec=0.0,
            check_foreground=False,
            accounts=[
                AccountProfile(
                    id="acc-was-active",
                    name="WasActiveTab",
                    package_name="zam.deltd",
                    user_id=800003,
                    place_id=2753915549,
                    executor_workspace=shared_ws,
                    heartbeat_timeout_sec=30.0,
                    require_heartbeat=False,
                )
            ],
        )
        engine_was_active = WatchdogEngine(
            cfg_was_active,
            backend=backend_was_active,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.01,
            post_stop_delay_sec=0.0,
        )
        backend_was_active.write_file(
            f"{shared_ws}/potato_heartbeat_800003.json",
            json.dumps({"timestamp": now_wall - 1.0, "userId": 800003, "placeId": 2753915549}),
        )
        now_wall += 15.0
        now_mono += 15.0
        self.assertEqual(engine_was_active.run_once()[0].state, "running")
        # Now simulate missing heartbeat after prior active session
        backend_was_active._files.clear()
        backend_was_active._binary_files.clear()
        engine_was_active.heartbeat_store._buckets.clear()
        now_wall += 15.0
        now_mono += 15.0
        st_lost = engine_was_active.run_once()[0]
        self.assertEqual(backend_was_active.force_stopped_packages, ["zam.deltd"])
        self.assertEqual(st_lost.total_rejoins, 1)

        # 3. Also test local filesystem read_all_workspace_heartbeats on empty vs populated dir
        with tempfile.TemporaryDirectory() as tmpdir:
            ws_dir = Path(tmpdir) / "Workspace"
            ws_dir.mkdir()
            self.assertEqual(read_all_workspace_heartbeats(ws_dir), [])
            (ws_dir / "potato_heartbeat_999.json").write_text(
                json.dumps({"timestamp": now_wall - 1.0, "userId": 999, "username": "LocalBot"}),
                encoding="utf-8",
            )
            local_res = read_all_workspace_heartbeats(ws_dir, now=now_wall)
            self.assertEqual(len(local_res), 1)
            self.assertTrue(local_res[0].ok)
            self.assertEqual(local_res[0].payload.user_id, 999)


class TestQuickWizardSyncCookiesAndMagiskWarning(unittest.TestCase):
    """End-to-end scripted tests for Menu 12/q, CLI quick, Menu 5->7, CLI sync-cookies, and Magisk su warning."""

    def test_scripted_quick_setup_wizard_tk_mk_ck_vip_black_screen_and_deploy(self) -> None:
        c1 = _make_cookie("WIZ1")
        c2 = _make_cookie("WIZ2")
        pw1 = "WizSecretPassOne#1"
        pw2 = "WizSecretPassTwo#2"

        srv = _MockShopAuthServer(
            {
                c1: (55001, "ShopWizardOne", "Shop Wizard 1"),
                c2: (55002, "ShopWizardTwo", "Shop Wizard 2"),
            }
        )
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                cfg_path = tmp / "shop_config.json"

                mock_backend = MockBackend(
                    can_access_appdata=False,
                    installed_packages=["zam.deltb", "zam.deltc"],
                    mock_dirs=[
                        "/storage/emulated/0/Delta/Workspace",
                        "/storage/emulated/0/Delta/Autoexecute",
                    ],
                )
                answers = iter(
                    [
                        f"SellerOne:{pw1}:{c1}",
                        f"SellerTwo|{pw2}|{c2}",
                        "done",
                        "3",  # Server VIP / SVV
                        "https://www.roblox.com/games/2753915549/Blox-Fruits?privateServerLinkCode=998877665544332211",
                        "30",  # FPS_CAP
                        "y",   # Black Screen
                        "https://cdn.example.com/autofarm.lua",
                        "y",   # Screen Check
                        "n",   # Start Watchdog now?
                    ]
                )
                printed: list[str] = []

                with (
                    mock.patch.object(potato_cli, "create_backend", return_value=mock_backend),
                    mock.patch.object(potato_cli, "_menu_print", side_effect=printed.append, create=True),
                    mock.patch.object(
                        potato_cli,
                        "_prompt_menu",
                        side_effect=lambda _prompt, default="": next(answers, default),
                        create=True,
                    ),
                ):
                    rc = potato_cli.main(
                        [
                            "quick",
                            "--config",
                            str(cfg_path),
                            "--mock",
                            "--users-base-url",
                            srv.base_url,
                        ]
                    )

                self.assertEqual(rc, 0)
                self.assertTrue(cfg_path.is_file())
                cfg = load_config(cfg_path)
                self.assertEqual(len(cfg.accounts), 2)
                self.assertTrue(cfg.enable_screen_check)
                self.assertEqual([a.package_name for a in cfg.accounts], ["zam.deltb", "zam.deltc"])
                for acc in cfg.accounts:
                    self.assertEqual(acc.join_mode, JoinMode.PRIVATE_SERVER_LINK)
                    self.assertEqual(acc.place_id, 2753915549)
                    self.assertEqual(acc.private_server_code, "998877665544332211")
                    self.assertEqual(acc.executor_workspace, "/storage/emulated/0/Delta/Workspace")
                    self.assertIsNotNone(acc.cookie_env_or_ref)
                    self.assertTrue(str(acc.cookie_env_or_ref).startswith("file:"))
                    cookie_file = Path(str(acc.cookie_env_or_ref)[len("file:") :])
                    self.assertTrue(cookie_file.is_file())
                    if os.name != "nt":
                        self.assertEqual(stat.S_IMODE(cookie_file.stat().st_mode), 0o600)

                # Passwords MK must NEVER appear in config.json, .cookie files, or console output
                cfg_text = cfg_path.read_text(encoding="utf-8")
                self.assertNotIn(pw1, cfg_text)
                self.assertNotIn(pw2, cfg_text)
                joined_out = "\n".join(printed)
                self.assertNotIn(pw1, joined_out)
                self.assertNotIn(pw2, joined_out)

                # Patched Lua Bridge (.luau & .lua) deployed onto Autoexecute in MockBackend
                for ext in ("luau", "lua"):
                    deployed = mock_backend.read_file(
                        f"/storage/emulated/0/Delta/Autoexecute/potato_bridge.{ext}"
                    )
                    self.assertIsNotNone(deployed, msg=f"Missing deployed potato_bridge.{ext}")
                    assert deployed is not None
                    self.assertIn("FPS_CAP = 30,", deployed)
                    self.assertIn("BLACK_SCREEN = true,", deployed)
                    self.assertIn(
                        'CUSTOM_SCRIPT_URL = "https://cdn.example.com/autofarm.lua",',
                        deployed,
                    )
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2.0)

    def test_menu_12_and_q_shortcut_launch_quick_wizard(self) -> None:
        c1 = _make_cookie("MENUQ")
        pw1 = "MenuPassSecret!"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg_path = tmp / "menu_q.json"
            mock_backend = MockBackend(
                installed_packages=["com.roblox.client"],
                mock_dirs=["/storage/emulated/0/Delta/Workspace", "/storage/emulated/0/Delta/Autoexecute"],
            )
            fake_client = _FakeAuthClient(
                valid={c1: {"id": 66001, "name": "MenuQBot", "displayName": "Menu Q"}}
            )
            # First menu choice = "q", wizard prompts, then "0" to exit menu
            menu_inputs = iter(
                [
                    "q",
                    f"MenuQBot:{pw1}:{c1}",
                    "",
                    "",  # prompt says enter twice? No, entries_for_import non-empty breaks on first blank!
                ]
            )
            # Build exact prompt flow cleanly
            answers = iter(
                [
                    "q",  # Main menu choice -> Menu 12/q Quick Setup
                    f"MenuQBot:{pw1}:{c1}",
                    "done",
                    "1",   # Public
                    "2753915549",
                    "15",  # FPS_CAP
                    "n",   # Black Screen
                    "",    # Custom Script URL
                    "n",   # Screen Check
                    "n",   # Start Watchdog now?
                    "0",   # Exit main menu
                ]
            )
            del menu_inputs

            printed: list[str] = []
            with (
                mock.patch.object(potato_cli, "create_backend", return_value=mock_backend),
                mock.patch.object(
                    potato_cli,
                    "detect_environment",
                    return_value=EnvironmentReport(
                        platform_system="Linux",
                        machine="aarch64",
                        is_android=True,
                        is_termux=True,
                        termux_prefix="/data/data/com.termux/files/usr",
                        termux_apk_release="F_DROID",
                        termux_playstore_warning=None,
                        binaries={},
                        has_su=False,
                        has_rish=False,
                        has_adb=False,
                        has_termux_am=True,
                        has_termux_wake_lock=True,
                        root_available=False,
                        shizuku_available=False,
                        adb_available=False,
                        adb_serial=None,
                        rish_path=None,
                        recommended_mode="mock",
                        notes=[],
                    ),
                ),
                mock.patch.object(termux_menu, "AuthClient", return_value=fake_client),
                mock.patch.object(potato_cli, "_menu_print", side_effect=printed.append, create=True),
                mock.patch.object(
                    potato_cli,
                    "_prompt_menu",
                    side_effect=lambda _prompt, default="": next(answers, default),
                    create=True,
                ),
            ):
                rc = potato_cli.main(["menu", "--config", str(cfg_path), "--mock"])

            self.assertEqual(rc, 0)
            out = "\n".join(printed)
            self.assertIn("12. Cài Nhanh Kiểu Shop", out)
            self.assertIn("[q]", out)
            cfg = load_config(cfg_path)
            self.assertEqual(len(cfg.accounts), 1)
            self.assertEqual(cfg.accounts[0].username, "MenuQBot")
            self.assertNotIn(pw1, cfg_path.read_text(encoding="utf-8"))

            # Also verify choice "12" + "auto" sync on Root MockBackend
            root_cfg = tmp / "menu_12_auto.json"
            c_root = _make_cookie("MENU12_AUTO")
            root_mock = MockBackend(
                can_access_appdata=True,
                installed_packages=["zam.deltb"],
                mock_dirs=["/storage/emulated/0/Delta/Workspace", "/storage/emulated/0/Delta/Autoexecute"],
            )
            db_p = tmp / "zam.deltb.sqlite"
            _create_chromium_cookies_db(db_p, cookie=c_root)
            self.assertTrue(
                root_mock.push_file(db_p, "/data/data/zam.deltb/app_webview/Default/Network/Cookies").ok
            )
            fake_root_client = _FakeAuthClient(
                valid={c_root: {"id": 66002, "name": "RootAutoClone", "displayName": "Root Auto"}}
            )
            answers_12 = iter(
                [
                    "12",    # Main menu choice 12
                    "auto",  # Auto-sync from Root clones
                    "2",     # Auto-Hop
                    "2753915549",
                    "0",     # FPS_CAP unchanged
                    "n",     # Black Screen
                    "",      # Custom Script URL
                    "n",     # Screen Check
                    "n",     # Start Watchdog now?
                    "0",     # Exit main menu
                ]
            )
            printed_12: list[str] = []
            with (
                mock.patch.object(potato_cli, "create_backend", return_value=root_mock),
                mock.patch.object(termux_menu, "AuthClient", return_value=fake_root_client),
                mock.patch.object(potato_cli, "_menu_print", side_effect=printed_12.append, create=True),
                mock.patch.object(
                    potato_cli,
                    "_prompt_menu",
                    side_effect=lambda _prompt, default="": next(answers_12, default),
                    create=True,
                ),
            ):
                rc12 = potato_cli.main(["menu", "--config", str(root_cfg), "--mock"])
            self.assertEqual(rc12, 0)
            loaded_12 = load_config(root_cfg)
            self.assertEqual(len(loaded_12.accounts), 1)
            self.assertEqual(loaded_12.accounts[0].package_name, "zam.deltb")
            self.assertEqual(loaded_12.accounts[0].join_mode, JoinMode.AUTO_HOP)
            self.assertEqual(loaded_12.accounts[0].username, "RootAutoClone")

    def test_sync_cookies_cli_and_menu_5_option_7(self) -> None:
        c_b = _make_cookie("SYNCCLI_B")
        c_c = _make_cookie("SYNCCLI_C")

        srv = _MockShopAuthServer(
            {
                c_b: (77001, "SyncBotB", "Sync B"),
                c_c: (77002, "SyncBotC", "Sync C"),
            }
        )
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)

                # 1. Non-root backend refused cleanly with exit 1
                non_root = MockBackend(can_access_appdata=False, installed_packages=["zam.deltb"])
                with mock.patch.object(potato_cli, "create_backend", return_value=non_root):
                    stderr_buf = io.StringIO()
                    with mock.patch.object(sys, "stderr", stderr_buf):
                        rc_fail = potato_cli.main(
                            ["sync-cookies", "--config", str(tmp / "nope.json"), "--mock"]
                        )
                self.assertEqual(rc_fail, 1)
                self.assertIn("requires Root", stderr_buf.getvalue())

                # 2. Root MockBackend succeeds via `sync-cookies` CLI
                root_mock = MockBackend(
                    can_access_appdata=True,
                    installed_packages=["zam.deltb", "zam.deltc"],
                    mock_dirs=["/storage/emulated/0/Delta/Workspace"],
                )
                for pkg, ck in (("zam.deltb", c_b), ("zam.deltc", c_c)):
                    db_p = tmp / f"{pkg}.sqlite"
                    _create_chromium_cookies_db(db_p, cookie=ck)
                    self.assertTrue(
                        root_mock.push_file(
                            db_p, f"/data/data/{pkg}/app_webview/Default/Network/Cookies"
                        ).ok
                    )

                cfg_cli = tmp / "synced_cli.json"
                stdout_buf = io.StringIO()
                with (
                    mock.patch.object(potato_cli, "create_backend", return_value=root_mock),
                    mock.patch.object(sys, "stdout", stdout_buf),
                ):
                    rc_ok = potato_cli.main(
                        [
                            "sync-cookies",
                            "--config",
                            str(cfg_cli),
                            "--users-base-url",
                            srv.base_url,
                            "--mock",
                        ]
                    )
                self.assertEqual(rc_ok, 0)
                self.assertIn("Synced cookies across 2 package(s)", stdout_buf.getvalue())
                self.assertNotIn("SYNCCLI_B", stdout_buf.getvalue())
                loaded = load_config(cfg_cli)
                self.assertEqual([a.username for a in loaded.accounts], ["SyncBotB", "SyncBotC"])

                # 3. Menu 5 -> 7 invokes `_cmd_sync_cookies` with `--no-verify` when user chooses `n`
                cfg_menu = tmp / "menu_sync.json"
                menu_answers = iter(["7", str(cfg_menu), "n"])
                printed: list[str] = []
                menu_stdout_buf = io.StringIO()
                with (
                    mock.patch.object(potato_cli, "create_backend", return_value=root_mock),
                    mock.patch.object(sys, "stdout", menu_stdout_buf),
                    mock.patch.object(potato_cli, "_menu_print", side_effect=printed.append, create=True),
                    mock.patch.object(
                        potato_cli,
                        "_prompt_menu",
                        side_effect=lambda _prompt, default="": next(menu_answers, default),
                        create=True,
                    ),
                ):
                    termux_menu.menu_cookie_manager(
                        str(cfg_menu),
                        default_backend="mock",
                        default_serial=None,
                        default_rish=None,
                        default_mock=True,
                        cli_mod=potato_cli,
                    )
                self.assertTrue(cfg_menu.is_file())
                loaded_menu = load_config(cfg_menu)
                self.assertEqual(len(loaded_menu.accounts), 2)
                self.assertIn("Synced cookies across 2 package(s)", menu_stdout_buf.getvalue())

                # 4. `deploy-bridge --black-screen --script-url` CLI patches Autoexecute cleanly
                autoexec_local = tmp / "Autoexecute"
                deploy_stdout = io.StringIO()
                with mock.patch.object(sys, "stdout", deploy_stdout):
                    rc_dep = potato_cli.main(
                        [
                            "deploy-bridge",
                            "--target-dir",
                            str(autoexec_local),
                            "--fps-cap",
                            "30",
                            "--black-screen",
                            "--script-url",
                            "https://cdn.example.com/custom.lua",
                            "--both-ext",
                        ]
                    )
                self.assertEqual(rc_dep, 0)
                for fname in ("potato_bridge.luau", "potato_bridge.lua"):
                    text_out = (autoexec_local / fname).read_text(encoding="utf-8")
                    self.assertIn("BLACK_SCREEN = true,", text_out)
                    self.assertIn("FPS_CAP = 30,", text_out)
                    self.assertIn('CUSTOM_SCRIPT_URL = "https://cdn.example.com/custom.lua",', text_out)
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2.0)

    def test_magisk_su_permission_warning_in_header_and_doctor(self) -> None:
        report_denied = EnvironmentReport(
            platform_system="Linux",
            machine="aarch64",
            is_android=True,
            is_termux=True,
            termux_prefix="/data/data/com.termux/files/usr",
            termux_apk_release="F_DROID",
            termux_playstore_warning=None,
            binaries={"su": "/sbin/su"},
            has_su=True,
            has_rish=False,
            has_adb=False,
            has_termux_am=True,
            has_termux_wake_lock=True,
            root_available=False,
            shizuku_available=False,
            adb_available=False,
            adb_serial=None,
            rish_path=None,
            recommended_mode="mock",
            notes=["su present at /sbin/su, but permission denied"],
        )

        # 1. Direct helper returns clear Vietnamese/English Magisk hint
        warn = detect_magisk_permission_warning(report_denied, probed=True)
        self.assertIsNotNone(warn)
        assert warn is not None
        self.assertIn("Magisk", warn)
        self.assertIn("Termux", warn)

        # 2. Also triggers when /debug_ramdisk/su exists on disk even if PATH didn't expose `su`
        report_disk_only = EnvironmentReport(
            platform_system="Linux",
            machine="aarch64",
            is_android=True,
            is_termux=True,
            termux_prefix="/data/data/com.termux/files/usr",
            termux_apk_release="F_DROID",
            termux_playstore_warning=None,
            binaries={},
            has_su=False,
            has_rish=False,
            has_adb=False,
            has_termux_am=True,
            has_termux_wake_lock=True,
            root_available=False,
            shizuku_available=False,
            adb_available=False,
            adb_serial=None,
            rish_path=None,
            recommended_mode="mock",
            notes=[],
        )
        with (
            mock.patch.object(
                termux_menu.os.path,
                "exists",
                side_effect=lambda p: p == "/debug_ramdisk/su",
            ),
            mock.patch.object(
                termux_menu.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    args=["/debug_ramdisk/su", "-c", "id"],
                    returncode=13,
                    stdout="",
                    stderr="Permission denied",
                ),
            ),
        ):
            disk_warn = detect_magisk_permission_warning(report_disk_only, probed=False)
            self.assertEqual(disk_warn, warn)

            header_lines = build_menu_status_header(
                "missing.json",
                env_report=report_disk_only,
                probe=False,
                use_color=False,
            )
            self.assertTrue(any("Magisk" in line for line in header_lines))

        # 3. `doctor` CLI includes `WARNING (Magisk)` when `su` is denied in Termux
        stdout_buf = io.StringIO()
        with (
            mock.patch.object(potato_cli, "detect_environment", return_value=report_denied),
            mock.patch.object(sys, "stdout", stdout_buf),
        ):
            rc_doc = potato_cli.main(["doctor"])
        self.assertEqual(rc_doc, 0)
        self.assertIn("WARNING (Magisk)", stdout_buf.getvalue())
        self.assertIn("Siêu người dùng", stdout_buf.getvalue())

        # 4. Top-level package exports include the new public helpers
        for name in (
            "run_quick_setup_wizard",
            "detect_magisk_permission_warning",
            "parse_account_entry_line",
            "load_account_entries_from_file",
            "batch_import_account_entries",
            "sync_cookies_from_device_clones",
            "read_all_workspace_heartbeats",
        ):
            self.assertTrue(hasattr(potato_rejoin, name), msg=f"Missing export: {name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
