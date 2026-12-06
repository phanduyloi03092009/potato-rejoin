"""Tests for screen_detector, cookie_vault extraction, optimizer cache clean, setup_wizard, config URL normalization, CLI subcommands, and full Engine + HTTP Dashboard integration."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request
import zlib

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from potato_rejoin import cli
from potato_rejoin.backends import (
    AdbBackend,
    MockBackend,
    ShizukuBackend,
    TermuxNonRootBackend,
)
from potato_rejoin.config import config_from_dict, load_config, save_config
from potato_rejoin.cookie_vault import (
    ROBLOX_COOKIE_HOST,
    ROBLOX_COOKIE_NAME,
    ROBLOX_COOKIE_PREFIX,
    RootRequiredError,
    extract_cookie,
    extract_cookie_sqlite,
    inject_cookie_sqlite,
)
from potato_rejoin.engine import WatchdogEngine
from potato_rejoin.heartbeat import DEFAULT_HEARTBEAT_FILENAME, HeartbeatStore
from potato_rejoin.models import (
    AccountProfile,
    BackendMode,
    JoinMode,
    PotatoConfig,
    ServerConfig,
)
from potato_rejoin.optimizer import clean_package_cache
from potato_rejoin.screen_detector import (
    PNG_SIGNATURE,
    analyze_roblox_screen,
    decode_png_rgba,
    encode_png_rgba,
)
from potato_rejoin.server import PotatoDashboardServer
from potato_rejoin.setup_wizard import (
    EXECUTOR_PRESETS,
    auto_setup_config,
    default_bridge_source_path,
    deploy_lua_bridge,
    discover_executor_paths,
    render_customized_bridge_luau,
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object]]:
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            return int(err.code), json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


def _make_healthy_gameplay_rgb(width: int = 200, height: int = 120) -> bytearray:
    """Create a bright, colorful synthetic gameplay frame with no dark modal."""
    buf = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 3
            if y < height // 2:
                # Sky gradient
                buf[idx] = 95
                buf[idx + 1] = 175
                buf[idx + 2] = 245
            else:
                # Green terrain with bright accent blocks
                if (x // 20 + y // 20) % 2 == 0:
                    buf[idx] = 70
                    buf[idx + 1] = 185
                    buf[idx + 2] = 85
                else:
                    buf[idx] = 225
                    buf[idx + 1] = 165
                    buf[idx + 2] = 55
    return buf


def _make_disconnect_modal_png(
    width: int = 200,
    height: int = 120,
    *,
    blue_button: bool = False,
    rgba: bool = False,
    filter_type: int = 0,
) -> bytes:
    """Synthesize a Roblox dark 'Disconnected' modal with bright Reconnect button."""
    rgb = _make_healthy_gameplay_rgb(width, height)

    # Dark Roblox prompt card inside center ROI (28%..72% X, 30%..72% Y)
    card_x0, card_x1 = int(width * 0.28), int(width * 0.72)
    card_y0, card_y1 = int(height * 0.30), int(height * 0.72)
    for y in range(card_y0, card_y1):
        for x in range(card_x0, card_x1):
            idx = (y * width + x) * 3
            rgb[idx] = 54
            rgb[idx + 1] = 57
            rgb[idx + 2] = 63

    # Simulated bright title / disconnect message text strips in upper half
    for y in range(int(height * 0.36), int(height * 0.41)):
        for x in range(int(width * 0.34), int(width * 0.66)):
            idx = (y * width + x) * 3
            rgb[idx] = 242
            rgb[idx + 1] = 242
            rgb[idx + 2] = 242

    # Bright Reconnect button in lower half: centered around (width/2, height*0.59)
    btn_x0, btn_x1 = int(width * 0.35), int(width * 0.65)
    btn_y0, btn_y1 = int(height * 0.54), int(height * 0.65)
    btn_rgb = (40, 140, 245) if blue_button else (246, 246, 246)
    for y in range(btn_y0, btn_y1):
        for x in range(btn_x0, btn_x1):
            idx = (y * width + x) * 3
            rgb[idx] = btn_rgb[0]
            rgb[idx + 1] = btn_rgb[1]
            rgb[idx + 2] = btn_rgb[2]

    if rgba:
        out = bytearray(width * height * 4)
        out[0::4] = rgb[0::3]
        out[1::4] = rgb[1::3]
        out[2::4] = rgb[2::3]
        out[3::4] = b"\xff" * (width * height)
        return encode_png_rgba(width, height, out, filter_type=filter_type)
    return encode_png_rgba(width, height, rgb, filter_type=filter_type)


def _create_chromium_cookies_db(
    path: Path,
    *,
    cookie: str | None = None,
    host_key: str = ROBLOX_COOKIE_HOST,
    encrypted_value: bytes = b"",
    with_wal: bool = False,
) -> None:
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
                (host_key, ROBLOX_COOKIE_NAME, cookie, encrypted_value),
            )
        conn.commit()
    finally:
        conn.close()

    if with_wal:
        Path(f"{path}-wal").write_bytes(b"")
        Path(f"{path}-shm").write_bytes(b"")


class _MockAuthServerState:
    def __init__(self, valid_cookie: str) -> None:
        self.valid_cookie = valid_cookie
        self.seen_cookies: list[str] = []


class _MockAuthHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        state: _MockAuthServerState = self.server.auth_state  # type: ignore[attr-defined]
        cookie_hdr = self.headers.get("Cookie", "")
        state.seen_cookies.append(cookie_hdr)

        if self.path == "/v1/users/authenticated":
            if state.valid_cookie in cookie_hdr:
                body = json.dumps(
                    {"id": 42424242, "name": "LiveAuthTester", "displayName": "LiveAuth"}
                ).encode("utf-8")
                self.send_response(200)
            else:
                body = json.dumps(
                    {"errors": [{"code": 0, "message": "Authorization has been denied"}]}
                ).encode("utf-8")
                self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b'{"error": "not found"}'
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _MockAuthHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, valid_cookie: str) -> None:
        self.auth_state = _MockAuthServerState(valid_cookie)
        super().__init__(("127.0.0.1", 0), _MockAuthHandler)


class TestScreenDetector(unittest.TestCase):
    """Test pure-stdlib PNG RGB/RGBA codec, filters 0..4, disconnect modal, frozen frame, and errors."""

    def test_png_rgb_and_rgba_roundtrip_all_filters(self) -> None:
        width, height = 13, 9
        rgb_tuples = [
            ((x * 29 + y * 17) & 0xFF, (x * 11 + y * 43) & 0xFF, (x * 7 + y * 53) & 0xFF)
            for y in range(height)
            for x in range(width)
        ]
        rgba_bytes = b"".join(
            bytes((r, g, b, (idx * 19) & 0xFF)) for idx, (r, g, b) in enumerate(rgb_tuples)
        )
        flat_rgb = b"".join(bytes(px) for px in rgb_tuples)

        for ftype in range(5):
            with self.subTest(mode="RGB", filter_type=ftype):
                encoded = encode_png_rgba(width, height, flat_rgb, filter_type=ftype)
                self.assertTrue(encoded.startswith(PNG_SIGNATURE))
                dw, dh, decoded = decode_png_rgba(encoded)
                self.assertEqual((dw, dh), (width, height))
                self.assertEqual(decoded, rgb_tuples)

            with self.subTest(mode="RGBA", filter_type=ftype):
                encoded_rgba = encode_png_rgba(width, height, rgba_bytes, filter_type=ftype)
                dw, dh, decoded = decode_png_rgba(encoded_rgba)
                self.assertEqual((dw, dh), (width, height))
                self.assertEqual(decoded, rgb_tuples)

        # Sequence of (r, g, b) tuples input also roundtrips cleanly
        encoded_tuples = encode_png_rgba(width, height, rgb_tuples, filter_type=4)
        self.assertEqual(decode_png_rgba(encoded_tuples)[2], rgb_tuples)

    def test_detect_disconnect_modal_and_reconnect_button_coordinates(self) -> None:
        for blue_btn, use_rgba in ((False, False), (True, True)):
            with self.subTest(blue_button=blue_btn, rgba=use_rgba):
                png = _make_disconnect_modal_png(
                    200,
                    120,
                    blue_button=blue_btn,
                    rgba=use_rgba,
                    filter_type=4 if use_rgba else 1,
                )
                res = analyze_roblox_screen(png)
                self.assertEqual((res.width, res.height), (200, 120))
                self.assertTrue(res.modal_detected)
                self.assertFalse(res.black_or_blank)
                self.assertFalse(res.frozen_frame)
                self.assertGreaterEqual(res.center_modal_ratio, 0.35)
                self.assertGreaterEqual(res.button_ratio, 0.025)
                self.assertGreater(res.confidence, 0.5)
                self.assertIsNotNone(res.suggested_tap_xy)
                tx, ty = res.suggested_tap_xy  # type: ignore[misc]
                # Button spans x in [70, 130), y in [64, 78)
                self.assertTrue(68 <= tx <= 132, f"tap x={tx} outside Reconnect button")
                self.assertTrue(62 <= ty <= 80, f"tap y={ty} outside Reconnect button")

    def test_healthy_gameplay_black_screen_and_frozen_frame_detection(self) -> None:
        healthy_rgb = _make_healthy_gameplay_rgb(200, 120)
        healthy_png_f0 = encode_png_rgba(200, 120, healthy_rgb, filter_type=0)
        healthy_png_f4 = encode_png_rgba(200, 120, healthy_rgb, filter_type=4)

        res_healthy = analyze_roblox_screen(healthy_png_f0)
        self.assertFalse(res_healthy.modal_detected)
        self.assertFalse(res_healthy.black_or_blank)
        self.assertFalse(res_healthy.frozen_frame)
        self.assertIsNone(res_healthy.suggested_tap_xy)

        # Identical bytes -> frozen_frame=True
        res_frozen_same = analyze_roblox_screen(healthy_png_f0, prev_png_bytes=healthy_png_f0)
        self.assertTrue(res_frozen_same.frozen_frame)
        self.assertFalse(res_frozen_same.modal_detected)

        # Different PNG bytes/filter encoding identical pixels -> frozen_frame=True
        res_frozen_reencoded = analyze_roblox_screen(healthy_png_f4, prev_png_bytes=healthy_png_f0)
        self.assertTrue(res_frozen_reencoded.frozen_frame)

        # Modified pixel frame -> frozen_frame=False
        changed_rgb = bytearray(healthy_rgb)
        changed_rgb[0] = 250
        changed_rgb[1] = 10
        changed_rgb[2] = 10
        changed_png = encode_png_rgba(200, 120, changed_rgb, filter_type=0)
        res_moved = analyze_roblox_screen(changed_png, prev_png_bytes=healthy_png_f0)
        self.assertFalse(res_moved.frozen_frame)

        # Pure black screen -> black_or_blank=True, modal_detected=False
        black_png = encode_png_rgba(80, 60, bytes(80 * 60 * 3))
        res_black = analyze_roblox_screen(black_png)
        self.assertTrue(res_black.black_or_blank)
        self.assertFalse(res_black.modal_detected)

    def test_malformed_png_rejected_with_value_error(self) -> None:
        valid = encode_png_rgba(8, 8, bytes([100, 150, 200] * 64))

        # 1. Bad signature
        with self.assertRaises(ValueError):
            decode_png_rgba(b"not-a-png-file-at-all-1234567890")

        # 2. Truncated
        with self.assertRaises(ValueError):
            decode_png_rgba(valid[:20])

        # 3. Corrupted CRC
        corrupted_crc = bytearray(valid)
        corrupted_crc[29] ^= 0xFF
        with self.assertRaises(ValueError):
            decode_png_rgba(bytes(corrupted_crc))

        # 4. Trailing data after IEND
        with self.assertRaises(ValueError):
            decode_png_rgba(valid + b"\x00\x00\x00\x00IEND\xaeB`\x82")

        # 5. Unsupported PNG filter type 9 in scanline
        bad_raw = zlib.compress(b"\x09" + b"\x00" * (4 * 3))
        ihdr = struct.pack(">IIBBBBB", 4, 1, 8, 2, 0, 0, 0)

        def _chunk(ctype: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
            return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

        bad_filter_png = b"".join(
            (PNG_SIGNATURE, _chunk(b"IHDR", ihdr), _chunk(b"IDAT", bad_raw), _chunk(b"IEND", b""))
        )
        with self.assertRaises(ValueError):
            analyze_roblox_screen(bad_filter_png)


class TestCookieExtractionAndCacheClean(unittest.TestCase):
    """Test cookie_vault extraction + masking + non-root refusal and optimizer.clean_package_cache."""

    def test_extract_cookie_sqlite_and_masking(self) -> None:
        secret_cookie = f"{ROBLOX_COOKIE_PREFIX}|_EXTRACT_TEST_TOKEN_0123456789ABCDEF"
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "Cookies"
            _create_chromium_cookies_db(db_path, cookie=secret_cookie)

            res = extract_cookie_sqlite(db_path)
            self.assertEqual(res.host_key, ROBLOX_COOKIE_HOST)
            self.assertEqual(res.name, ROBLOX_COOKIE_NAME)
            self.assertEqual(res.cookie, secret_cookie)
            self.assertTrue(res.is_valid_format)
            self.assertNotIn("EXTRACT_TEST_TOKEN", res.masked_cookie)
            self.assertTrue(res.masked_cookie.startswith(ROBLOX_COOKIE_PREFIX))

            # Encrypted-only value refuses cleanly
            enc_db = Path(tmpdir) / "EncryptedCookies"
            _create_chromium_cookies_db(enc_db, cookie="", encrypted_value=b"v10encrypted")
            with self.assertRaises(ValueError):
                extract_cookie_sqlite(enc_db)

    def test_extract_cookie_refuses_non_root_and_works_on_root_mock(self) -> None:
        secret_cookie = f"{ROBLOX_COOKIE_PREFIX}|_ROOT_MOCK_COOKIE_9876543210ABCDEF"
        with tempfile.TemporaryDirectory() as tmpdir:
            local_db = Path(tmpdir) / "Cookies"
            _create_chromium_cookies_db(local_db, cookie=secret_cookie)

            for non_root in (
                ShizukuBackend(),
                AdbBackend(),
                TermuxNonRootBackend(),
                MockBackend(can_access_appdata=False),
            ):
                with self.subTest(backend=non_root.name):
                    with self.assertRaises(RootRequiredError):
                        extract_cookie("com.roblox.client", backend=non_root, db_path=local_db)

            with self.assertRaises(RootRequiredError):
                extract_cookie("com.roblox.client", backend=None, db_path=None)

            # Root MockBackend pulling from /data/data/<pkg>/app_webview/Default/Network/Cookies
            root_mock = MockBackend(can_access_appdata=True)
            remote_cookie_db = "/data/data/com.roblox.client/app_webview/Default/Network/Cookies"
            push_res = root_mock.push_file(local_db, remote_cookie_db)
            self.assertTrue(push_res.ok)

            extracted = extract_cookie("com.roblox.client", backend=root_mock)
            self.assertEqual(extracted.source_path, remote_cookie_db)
            self.assertEqual(extracted.cookie, secret_cookie)
            self.assertTrue(extracted.is_valid_format)
            self.assertNotIn("ROOT_MOCK_COOKIE", extracted.masked_cookie)

    def test_clean_package_cache_root_vs_non_root_fallback(self) -> None:
        pkg = "com.roblox.client"
        root_mock = MockBackend(can_access_appdata=True)
        root_mock.write_file(f"/data/data/{pkg}/cache/shader_cache.bin", "stale")
        root_mock.write_file(f"/data/data/{pkg}/code_cache/jit.oat", "stale")
        root_mock.write_file(f"/data/data/{pkg}/app_webview/Default/Network/Cookies", "keep-me")
        root_mock.write_file(f"/data/data/{pkg}/shared_prefs/roblox.xml", "<prefs/>")

        res_root = clean_package_cache(root_mock, pkg)
        self.assertTrue(res_root.ok)
        self.assertTrue(
            any(
                f"/data/data/{pkg}/cache/*" in cmd and f"/data/data/{pkg}/code_cache/*" in cmd
                for cmd in root_mock.command_history
            )
        )
        self.assertFalse(root_mock.path_exists(f"/data/data/{pkg}/cache/shader_cache.bin"))
        self.assertFalse(root_mock.path_exists(f"/data/data/{pkg}/code_cache/jit.oat"))
        self.assertEqual(
            root_mock.read_file(f"/data/data/{pkg}/app_webview/Default/Network/Cookies"),
            "keep-me",
        )
        self.assertEqual(
            root_mock.read_file(f"/data/data/{pkg}/shared_prefs/roblox.xml"),
            "<prefs/>",
        )

        # Non-root Shizuku/ADB-like backend falls back to `pm trim-caches`
        shizuku_mock = MockBackend(can_access_appdata=False, can_force_stop=True)
        res_non_root = clean_package_cache(shizuku_mock, pkg)
        self.assertTrue(res_non_root.ok)
        self.assertIn("pm trim-caches 9999999999", shizuku_mock.command_history)
        self.assertIn("pm trim-caches", res_non_root.detail)

        # Unprivileged backend fails gracefully
        basic_mock = MockBackend(can_access_appdata=False, can_force_stop=False)
        res_denied = clean_package_cache(basic_mock, pkg)
        self.assertFalse(res_denied.ok)


class TestSetupWizardAndUrlConfigNormalization(unittest.TestCase):
    """Test setup_wizard, Luau config patching, bridge deployment, and config URL normalization."""

    def test_auto_setup_config_with_mock_packages_and_workspaces(self) -> None:
        mock_backend = MockBackend(
            can_access_appdata=True,
            installed_packages=[
                "com.roblox.client",
                "com.roblox.client.vnggames",
                "com.roblox.client.clone1",
            ],
            mock_dirs=[
                "/storage/emulated/0/Delta/Workspace",
                "/storage/emulated/0/Delta/Autoexecute",
                "/storage/emulated/0/Codex/Workspace",
                "/storage/emulated/0/Codex/autoexec",
            ],
        )
        secret_global = f"{ROBLOX_COOKIE_PREFIX}|_GLOBAL_WIZARD_COOKIE_1234567890"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_global = tmp / "Cookies_global"
            _create_chromium_cookies_db(db_global, cookie=secret_global)
            mock_backend.push_file(
                db_global, "/data/data/com.roblox.client/app_webview/Default/Network/Cookies"
            )

            discovered = discover_executor_paths(backend=mock_backend)
            exec_names = {entry["executor"] for entry in discovered}
            self.assertIn("Delta", exec_names)
            self.assertIn("Codex", exec_names)

            cfg, summary = auto_setup_config(
                mock_backend,
                default_place_id=2753915549,
                join_mode="private_server_link",
                share_or_vip_url="https://www.roblox.com/games/99887766/Game?privateServerLinkCode=vipcode777",
                server_port=8899,
                extract_root_cookies=True,
                cookie_output_dir=tmp / "cookies",
            )
            self.assertEqual(summary["accounts_configured"], 3)
            self.assertEqual(len(cfg.accounts), 3)
            self.assertEqual(cfg.accounts[0].package_name, "com.roblox.client")
            self.assertEqual(cfg.accounts[1].package_name, "com.roblox.client.vnggames")
            self.assertEqual(cfg.accounts[2].package_name, "com.roblox.client.clone1")
            self.assertEqual(cfg.accounts[0].join_mode, JoinMode.PRIVATE_SERVER_LINK)
            self.assertEqual(cfg.accounts[0].place_id, 99887766)
            self.assertEqual(cfg.accounts[0].private_server_code, "vipcode777")
            self.assertEqual(cfg.accounts[0].executor_workspace, "/storage/emulated/0/Delta/Workspace")
            self.assertEqual(cfg.accounts[1].executor_workspace, "/storage/emulated/0/Codex/Workspace")
            self.assertIsNone(cfg.accounts[2].executor_workspace)
            self.assertTrue(str(cfg.accounts[0].cookie_env_or_ref).startswith("file:"))
            self.assertEqual(cfg.server.port, 8899)

            saved_cookie_file = Path(str(cfg.accounts[0].cookie_env_or_ref)[5:])
            self.assertEqual(saved_cookie_file.read_text(encoding="utf-8").strip(), secret_global)

            # Share Link URL + non-root extract_root_cookies emits warning without crashing
            non_root_mock = MockBackend(can_access_appdata=False, installed_packages=["com.roblox.client"])
            cfg_share, sum_share = auto_setup_config(
                non_root_mock,
                join_mode="share_link",
                share_or_vip_url="https://www.roblox.com/share?code=shareWiz99&type=Server",
                extract_root_cookies=True,
            )
            self.assertEqual(cfg_share.accounts[0].join_mode, JoinMode.SHARE_LINK)
            self.assertEqual(cfg_share.accounts[0].share_code, "shareWiz99")
            self.assertTrue(any("lacks Root" in w for w in sum_share["warnings"]))

    def test_top_level_package_exports(self) -> None:
        import potato_rejoin

        self.assertTrue(hasattr(potato_rejoin, "WatchdogEngine"))
        self.assertTrue(hasattr(potato_rejoin, "screen_detector"))
        self.assertTrue(hasattr(potato_rejoin, "setup_wizard"))
        self.assertTrue(hasattr(potato_rejoin, "analyze_roblox_screen"))
        self.assertTrue(hasattr(potato_rejoin, "auto_setup_config"))
        self.assertTrue(hasattr(potato_rejoin, "deploy_lua_bridge"))

    def test_render_customized_bridge_luau_and_deploy_local_and_mock(self) -> None:
        source_luau = default_bridge_source_path()
        self.assertTrue(source_luau.is_file())

        rendered = render_customized_bridge_luau(
            source_luau,
            http_endpoint="http://192.168.1.50:9090/",
            auth_token='tok-"quoted"\\123',
            fps_cap=30,
            account_id="acc-delta-1",
            package_hint="com.roblox.client.vnggames",
        )
        self.assertIn('HTTP_ENDPOINT = "http://192.168.1.50:9090/",', rendered)
        self.assertIn('AUTH_TOKEN = "tok-\\"quoted\\"\\\\123",', rendered)
        self.assertIn("FPS_CAP = 30,", rendered)
        self.assertIn('ACCOUNT_ID = "acc-delta-1",', rendered)
        self.assertIn('PACKAGE_HINT = "com.roblox.client.vnggames",', rendered)
        # Ensure rest of Luau script was preserved
        self.assertIn("local CONFIG = {", rendered)
        self.assertIn("ENABLE_ANTI_AFK = true,", rendered)
        self.assertIn("_POTATO_BRIDGE_RUNNING", rendered)
        self.assertIn("GuiService.ErrorMessageChanged", rendered)

        with self.assertRaises(ValueError):
            render_customized_bridge_luau(source_luau, fps_cap=-5)

        # Deploy locally into temp dir -> both .luau and .lua written
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "Autoexecute"
            dry_res = deploy_lua_bridge(
                source_luau,
                [target],
                also_write_lua_ext=True,
                dry_run=True,
                fps_cap=20,
            )
            self.assertEqual(len(dry_res), 2)
            self.assertTrue(all(r["ok"] and r["dry_run"] and not r["written"] for r in dry_res))
            self.assertFalse(target.exists())

            local_res = deploy_lua_bridge(
                source_luau,
                [target],
                also_write_lua_ext=True,
                fps_cap=20,
                http_endpoint="http://127.0.0.1:8788",
            )
            self.assertEqual(len(local_res), 2)
            luau_file = target / "potato_bridge.luau"
            lua_file = target / "potato_bridge.lua"
            self.assertTrue(luau_file.is_file())
            self.assertTrue(lua_file.is_file())
            self.assertIn("FPS_CAP = 20,", luau_file.read_text(encoding="utf-8"))
            self.assertEqual(
                luau_file.read_text(encoding="utf-8"),
                lua_file.read_text(encoding="utf-8"),
            )

        # Deploy via MockBackend virtual filesystem
        mock_backend = MockBackend()
        mock_res = deploy_lua_bridge(
            source_luau,
            ["/storage/emulated/0/Delta/Autoexecute"],
            backend=mock_backend,
            also_write_lua_ext=True,
            fps_cap=15,
            package_hint="com.roblox.client",
        )
        self.assertEqual(len(mock_res), 2)
        self.assertTrue(all(r["ok"] and r["written"] for r in mock_res))
        written_luau = mock_backend.read_file("/storage/emulated/0/Delta/Autoexecute/potato_bridge.luau")
        written_lua = mock_backend.read_file("/storage/emulated/0/Delta/Autoexecute/potato_bridge.lua")
        self.assertIsNotNone(written_luau)
        self.assertEqual(written_luau, written_lua)
        assert written_luau is not None
        self.assertIn("FPS_CAP = 15,", written_luau)
        self.assertIn('PACKAGE_HINT = "com.roblox.client",', written_luau)
        self.assertIn("Hydrogen", EXECUTOR_PRESETS)

    def test_config_normalizes_full_vip_and_share_urls_and_screen_check_flags(self) -> None:
        cfg = config_from_dict(
            {
                "enable_screen_check": True,
                "screen_check_tap_reconnect": True,
                "accounts": [
                    {
                        "id": "vip-full-url",
                        "name": "VIP Full URL",
                        "join_mode": "private_server_link",
                        "private_server_code": "https://www.roblox.com/games/44556677/Test-Place?privateServerLinkCode=vipSecret99",
                    },
                    {
                        "id": "share-full-url",
                        "name": "Share Full URL",
                        "package_name": "com.roblox.client.vnggames",
                        "join_mode": "share_link",
                        "share_code": "https://www.roblox.com/share?code=shareCode42&type=Server",
                    },
                ],
            }
        )
        self.assertTrue(cfg.enable_screen_check)
        self.assertTrue(cfg.screen_check_tap_reconnect)
        self.assertEqual(cfg.accounts[0].place_id, 44556677)
        self.assertEqual(cfg.accounts[0].private_server_code, "vipSecret99")
        self.assertEqual(cfg.accounts[1].place_id, 0)
        self.assertEqual(cfg.accounts[1].share_code, "shareCode42")

        # Non-bool enable_screen_check rejected cleanly
        with self.assertRaises(ValueError):
            config_from_dict({"enable_screen_check": "yes"})
        with self.assertRaises(ValueError):
            config_from_dict({"screen_check_tap_reconnect": 1})


class TestNewCliSubcommandsAndLiveDashboardEngineIntegration(unittest.TestCase):
    """End-to-end tests for new CLI commands and live HTTP Dashboard + WatchdogEngine + screen fallback."""

    def _run_cli(
        self,
        *cli_args: str,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{SRC_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_ROOT)
        )
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-m", "potato_rejoin", *cli_args],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )

    def test_cli_auto_setup_deploy_bridge_extract_cookie_and_screen_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg_out = tmp / "auto_config.json"

            # 1. auto-setup --mock --non-interactive
            res_setup = self._run_cli(
                "auto-setup",
                "--mock",
                "--non-interactive",
                "--output",
                str(cfg_out),
                "--join-mode",
                "private_server_link",
                "--url",
                "https://www.roblox.com/games/2753915549/Blox-Fruits?privateServerLinkCode=cliVipCode1",
            )
            self.assertEqual(res_setup.returncode, 0, msg=res_setup.stderr)
            self.assertTrue(cfg_out.is_file())
            loaded = load_config(cfg_out)
            self.assertEqual(loaded.backend_mode, BackendMode.MOCK)
            self.assertGreaterEqual(len(loaded.accounts), 2)
            self.assertEqual(loaded.accounts[0].private_server_code, "cliVipCode1")

            # 2. deploy-bridge --dry-run (without target-dir, and with temp target-dir)
            res_dry_auto = self._run_cli("deploy-bridge", "--dry-run")
            self.assertEqual(res_dry_auto.returncode, 0, msg=res_dry_auto.stderr)

            bridge_dir = tmp / "ExecutorAutoexec"
            res_dry_dir = self._run_cli(
                "deploy-bridge",
                "--config",
                str(cfg_out),
                "--target-dir",
                str(bridge_dir),
                "--both-ext",
                "--dry-run",
            )
            self.assertEqual(res_dry_dir.returncode, 0, msg=res_dry_dir.stderr)
            self.assertFalse(bridge_dir.exists())

            res_deploy = self._run_cli(
                "deploy-bridge",
                "--config",
                str(cfg_out),
                "--target-dir",
                str(bridge_dir),
                "--endpoint",
                "http://127.0.0.1:9191",
                "--fps-cap",
                "25",
                "--both-ext",
            )
            self.assertEqual(res_deploy.returncode, 0, msg=res_deploy.stderr)
            self.assertTrue((bridge_dir / "potato_bridge.luau").is_file())
            self.assertTrue((bridge_dir / "potato_bridge.lua").is_file())
            luau_txt = (bridge_dir / "potato_bridge.luau").read_text(encoding="utf-8")
            self.assertIn('HTTP_ENDPOINT = "http://127.0.0.1:9191",', luau_txt)
            self.assertIn("FPS_CAP = 25,", luau_txt)

            # 3. extract-cookie (masked by default, --reveal, --out-file, non-root refusal)
            secret = f"{ROBLOX_COOKIE_PREFIX}|_CLI_EXTRACT_SECRET_AABBCCDDEEFF"
            db_path = tmp / "Cookies"
            _create_chromium_cookies_db(db_path, cookie=secret)
            cookie_out = tmp / "extracted.cookie"

            res_ext = self._run_cli(
                "extract-cookie",
                "--package",
                "com.roblox.client",
                "--db-path",
                str(db_path),
                "--out-file",
                str(cookie_out),
            )
            self.assertEqual(res_ext.returncode, 0, msg=res_ext.stderr)
            ext_json = json.loads(res_ext.stdout)
            self.assertTrue(ext_json["ok"])
            self.assertNotIn("cookie", ext_json)
            self.assertNotIn("CLI_EXTRACT_SECRET", res_ext.stdout)
            self.assertEqual(cookie_out.read_text(encoding="utf-8").strip(), secret)

            res_ext_rev = self._run_cli(
                "extract-cookie",
                "--package",
                "com.roblox.client",
                "--db-path",
                str(db_path),
                "--reveal",
            )
            self.assertEqual(res_ext_rev.returncode, 0, msg=res_ext_rev.stderr)
            self.assertEqual(json.loads(res_ext_rev.stdout)["cookie"], secret)

            res_ext_deny = self._run_cli(
                "extract-cookie",
                "--package",
                "com.roblox.client",
                "--db-path",
                str(db_path),
                "--backend",
                "shizuku",
            )
            self.assertNotEqual(res_ext_deny.returncode, 0)
            self.assertIn("root privileges", res_ext_deny.stderr.lower())

            # 4. screen-check --png-file (modal, healthy, corrupt) + --mock
            modal_path = tmp / "modal.png"
            healthy_path = tmp / "healthy.png"
            corrupt_path = tmp / "corrupt.png"
            modal_path.write_bytes(_make_disconnect_modal_png(200, 120))
            healthy_path.write_bytes(encode_png_rgba(200, 120, _make_healthy_gameplay_rgb(200, 120)))
            corrupt_path.write_bytes(b"not-a-png")

            res_scr_modal = self._run_cli("screen-check", "--png-file", str(modal_path))
            self.assertEqual(res_scr_modal.returncode, 0, msg=res_scr_modal.stderr)
            scr_modal_json = json.loads(res_scr_modal.stdout)
            self.assertTrue(scr_modal_json["ok"])
            self.assertTrue(scr_modal_json["modal_detected"])
            self.assertIsNotNone(scr_modal_json["suggested_tap_xy"])

            res_scr_ok = self._run_cli("screen-check", "--png-file", str(healthy_path))
            self.assertEqual(res_scr_ok.returncode, 0, msg=res_scr_ok.stderr)
            self.assertFalse(json.loads(res_scr_ok.stdout)["modal_detected"])

            res_scr_bad = self._run_cli("screen-check", "--png-file", str(corrupt_path))
            self.assertNotEqual(res_scr_bad.returncode, 0)

            res_scr_mock_empty = self._run_cli("screen-check", "--mock")
            self.assertNotEqual(res_scr_mock_empty.returncode, 0)

            # In-process `cli.main(["screen-check", "--mock"])` with populated mock screen
            mock_with_screen = MockBackend(mock_screen_png=modal_path.read_bytes())
            with mock.patch("potato_rejoin.cli.create_backend", return_value=mock_with_screen):
                buf_out: list[str] = []
                with mock.patch("builtins.print", side_effect=lambda *a, **kw: buf_out.append(" ".join(map(str, a)))):
                    rc = cli.main(["screen-check", "--mock"])
                self.assertEqual(rc, 0)
                parsed_mock = json.loads("\n".join(buf_out))
                self.assertTrue(parsed_mock["modal_detected"])
                self.assertEqual(parsed_mock["source"], "backend:mock")

    def test_cli_check_cookies_against_local_mock_auth_http_server(self) -> None:
        valid_cookie = f"{ROBLOX_COOKIE_PREFIX}|_VALID_HTTP_AUTH_COOKIE_001122334455"
        expired_cookie = f"{ROBLOX_COOKIE_PREFIX}|_EXPIRED_HTTP_AUTH_COOKIE_9988776655"
        srv = _MockAuthHttpServer(valid_cookie)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{srv.server_address[1]}"

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                ok_cfg = PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[
                        AccountProfile(
                            id="acc-valid",
                            name="Valid Acc",
                            package_name="com.roblox.client",
                            place_id=2753915549,
                            cookie_env_or_ref="env:POTATO_TEST_VALID_COOKIE",
                        )
                    ],
                )
                ok_path = tmp / "ok_cookies.json"
                save_config(ok_cfg, ok_path)

                res_ok = self._run_cli(
                    "check-cookies",
                    "--config",
                    str(ok_path),
                    "--users-base-url",
                    base_url,
                    extra_env={"POTATO_TEST_VALID_COOKIE": valid_cookie},
                )
                self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)
                self.assertIn("[VALID] acc-valid", res_ok.stdout)
                self.assertIn("user_id=42424242", res_ok.stdout)
                self.assertIn("username=LiveAuthTester", res_ok.stdout)
                self.assertNotIn("VALID_HTTP_AUTH_COOKIE", res_ok.stdout)
                self.assertNotIn("VALID_HTTP_AUTH_COOKIE", res_ok.stderr)

                mixed_cfg = PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[
                        AccountProfile(
                            id="acc-valid",
                            name="Valid Acc",
                            package_name="com.roblox.client",
                            place_id=2753915549,
                            cookie_env_or_ref="env:POTATO_TEST_VALID_COOKIE",
                        ),
                        AccountProfile(
                            id="acc-expired",
                            name="Expired Acc",
                            package_name="com.roblox.client.vnggames",
                            place_id=2753915549,
                            cookie_env_or_ref="env:POTATO_TEST_EXPIRED_COOKIE",
                        ),
                    ],
                )
                mixed_path = tmp / "mixed_cookies.json"
                save_config(mixed_cfg, mixed_path)

                res_mixed = self._run_cli(
                    "check-cookies",
                    "--config",
                    str(mixed_path),
                    "--users-base-url",
                    base_url,
                    extra_env={
                        "POTATO_TEST_VALID_COOKIE": valid_cookie,
                        "POTATO_TEST_EXPIRED_COOKIE": expired_cookie,
                    },
                )
                self.assertEqual(res_mixed.returncode, 1)
                self.assertIn("[VALID] acc-valid", res_mixed.stdout)
                self.assertIn("[401] acc-expired", res_mixed.stdout)
                self.assertNotIn("VALID_HTTP_AUTH_COOKIE", res_mixed.stdout)
                self.assertNotIn("EXPIRED_HTTP_AUTH_COOKIE", res_mixed.stdout)
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2.0)

    def test_full_engine_plus_live_http_dashboard_and_screen_check_recovery(self) -> None:
        now_wall = 1_700_050_000.0
        now_mono = 500.0
        modal_png = _make_disconnect_modal_png(200, 120)
        healthy_png = encode_png_rgba(200, 120, _make_healthy_gameplay_rgb(200, 120))

        acc = AccountProfile(
            id="acc-live",
            name="Live Dashboard & Screen Acc",
            package_name="com.roblox.client",
            place_id=2753915549,
            executor_workspace="/storage/emulated/0/Delta/Workspace",
            heartbeat_timeout_sec=30.0,
            max_rejoins_per_hour=10,
        )
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=20.0,
            launch_stagger_sec=0.0,
            enable_screen_check=True,
            screen_check_tap_reconnect=True,
            server=ServerConfig(host="127.0.0.1", port=_find_free_port(), auth_token="dash-secret"),
            accounts=[acc],
        )
        backend = MockBackend(
            initial_running=["com.roblox.client"],
            mock_screen_png=healthy_png,
        )
        # Seed workspace heartbeat file inside MockBackend virtual FS (tests MockBackend reader fix)
        backend.write_file(
            f"/storage/emulated/0/Delta/Workspace/{DEFAULT_HEARTBEAT_FILENAME}",
            json.dumps(
                {
                    "timestamp": now_wall - 1.0,
                    "accountId": "acc-live",
                    "packageName": "com.roblox.client",
                    "placeId": 2753915549,
                    "jobId": "job-ws-1",
                    "fps": 58.0,
                }
            ),
        )

        store = HeartbeatStore([acc])
        with PotatoDashboardServer(
            cfg.server,
            heartbeat_store=store,
            accounts=[acc],
            backend_mode="mock",
        ) as srv:
            engine = WatchdogEngine(
                cfg,
                backend=backend,
                heartbeat_store=store,
                dashboard_server=srv,
                clock=lambda: now_wall,
                monotonic_clock=lambda: now_mono,
                sleeper=lambda _s: None,
                cpu_sample_interval_sec=0.0,
                post_stop_delay_sec=0.0,
            )

            # 1. GET / serves HTML dashboard
            with urllib.request.urlopen(f"{srv.base_url}/", timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)
                html_body = resp.read().decode("utf-8")
            self.assertIn("Potato Rejoin", html_body)

            # 2. First tick reads MockBackend workspace file cleanly
            s1 = engine.run_once()
            self.assertEqual(s1[0].state, "running")
            self.assertEqual(s1[0].job_id, "job-ws-1")
            self.assertEqual(s1[0].total_rejoins, 0)

            # 3. POST /api/heartbeat -> run_once -> GET /api/status reflects live HTTP update
            now_wall += 25.0
            now_mono += 25.0  # Now past 20s startup grace period
            st_hb, _ = _http_json(
                f"{srv.base_url}/api/heartbeat",
                method="POST",
                body={
                    "accountId": "acc-live",
                    "packageName": "com.roblox.client",
                    "placeId": 2753915549,
                    "jobId": "job-http-2",
                    "fps": 60.0,
                    "ts": now_wall,
                },
            )
            self.assertEqual(st_hb, 200)
            engine.run_once()
            st_get, snap = _http_json(f"{srv.base_url}/api/status")
            self.assertEqual(st_get, 200)
            self.assertEqual(snap["accounts"][0]["job_id"], "job-http-2")  # type: ignore[index]
            self.assertEqual(snap["accounts"][0]["state"], "running")  # type: ignore[index]

            # 4. POST /api/control bearer auth + pause -> resume -> rejoin_now
            st_noauth, _ = _http_json(
                f"{srv.base_url}/api/control",
                method="POST",
                body={"action": "pause", "account_id": "acc-live"},
            )
            self.assertEqual(st_noauth, 401)

            auth_hdr = {"Authorization": "Bearer dash-secret"}
            st_pause, _ = _http_json(
                f"{srv.base_url}/api/control",
                method="POST",
                body={"action": "pause", "account_id": "acc-live"},
                headers=auth_hdr,
            )
            self.assertEqual(st_pause, 200)
            engine.run_once()
            _, snap_paused = _http_json(f"{srv.base_url}/api/status")
            self.assertTrue(snap_paused["accounts"][0]["paused"])  # type: ignore[index]
            self.assertEqual(snap_paused["accounts"][0]["state"], "paused")  # type: ignore[index]

            st_resume, _ = _http_json(
                f"{srv.base_url}/api/control",
                method="POST",
                body={"action": "resume", "account_id": "acc-live"},
                headers=auth_hdr,
            )
            self.assertEqual(st_resume, 200)
            # Keep heartbeat fresh across pause->resume
            now_wall += 1.0
            now_mono += 1.0
            _http_json(
                f"{srv.base_url}/api/heartbeat",
                method="POST",
                body={
                    "accountId": "acc-live",
                    "packageName": "com.roblox.client",
                    "placeId": 2753915549,
                    "jobId": "job-http-2",
                    "fps": 60.0,
                    "ts": now_wall,
                },
            )
            engine.run_once()
            _, snap_resumed = _http_json(f"{srv.base_url}/api/status")
            self.assertFalse(snap_resumed["accounts"][0]["paused"])  # type: ignore[index]

            st_rj, _ = _http_json(
                f"{srv.base_url}/api/control",
                method="POST",
                body={"action": "rejoin_now", "account_id": "acc-live"},
                headers=auth_hdr,
            )
            self.assertEqual(st_rj, 200)
            engine.run_once()
            _, snap_rj = _http_json(f"{srv.base_url}/api/status")
            self.assertEqual(snap_rj["accounts"][0]["total_rejoins"], 1)  # type: ignore[index]
            self.assertEqual(len(backend.launched_intents), 1)

            # Recover back to healthy running state past grace period (resets consecutive_failures)
            now_wall += 25.0
            now_mono += 25.0
            _http_json(
                f"{srv.base_url}/api/heartbeat",
                method="POST",
                body={
                    "accountId": "acc-live",
                    "packageName": "com.roblox.client",
                    "placeId": 2753915549,
                    "jobId": "job-http-2",
                    "fps": 60.0,
                    "ts": now_wall,
                },
            )
            s_rec = engine.run_once()
            self.assertEqual(s_rec[0].state, "running")
            self.assertEqual(s_rec[0].consecutive_failures, 0)

            # 5. enable_screen_check disconnect recovery (past grace period):
            # Step A: first tick showing Disconnected modal taps Reconnect button coordinates
            now_wall += 5.0
            now_mono += 5.0
            _http_json(
                f"{srv.base_url}/api/heartbeat",
                method="POST",
                body={
                    "accountId": "acc-live",
                    "packageName": "com.roblox.client",
                    "placeId": 2753915549,
                    "jobId": "job-http-2",
                    "fps": 60.0,
                    "ts": now_wall,
                },
            )
            backend.set_mock_screen(modal_png)
            s_tap = engine.run_once()
            self.assertEqual(s_tap[0].last_action, "tap_reconnect")
            tap_cmds = [c for c in backend.command_history if c.startswith("input tap ")]
            self.assertEqual(len(tap_cmds), 1)
            m = re.match(r"^input tap (\d+) (\d+)$", tap_cmds[0])
            self.assertIsNotNone(m)
            tx, ty = int(m.group(1)), int(m.group(2))  # type: ignore[union-attr]
            self.assertTrue(68 <= tx <= 132)
            self.assertTrue(62 <= ty <= 80)

            # Step B: if modal persists on next tick, escalates to force-stop + deep-link relaunch
            now_wall += 6.0
            now_mono += 6.0
            _http_json(
                f"{srv.base_url}/api/heartbeat",
                method="POST",
                body={
                    "accountId": "acc-live",
                    "packageName": "com.roblox.client",
                    "placeId": 2753915549,
                    "jobId": "job-http-2",
                    "fps": 60.0,
                    "ts": now_wall,
                },
            )
            s_esc = engine.run_once()
            self.assertEqual(s_esc[0].last_event_kind, "screen_disconnect")
            self.assertEqual(s_esc[0].total_rejoins, 2)
            self.assertEqual(len(backend.launched_intents), 2)

            # 6. POST /api/control restore_display triggers wm reset + wake_unlock
            st_rest, _ = _http_json(
                f"{srv.base_url}/api/control",
                method="POST",
                body={"action": "restore_display"},
                headers=auth_hdr,
            )
            self.assertEqual(st_rest, 200)

            # 7. Frozen screen across >=2 consecutive ticks triggers screen_freeze recovery
            backend.set_mock_screen(healthy_png)
            now_wall += 25.0
            now_mono += 25.0
            for idx in range(3):
                now_wall += 2.0
                now_mono += 2.0
                _http_json(
                    f"{srv.base_url}/api/heartbeat",
                    method="POST",
                    body={
                        "accountId": "acc-live",
                        "packageName": "com.roblox.client",
                        "placeId": 2753915549,
                        "jobId": "job-http-2",
                        "fps": 60.0,
                        "ts": now_wall,
                    },
                )
                st_freeze = engine.run_once()
                if idx < 2:
                    self.assertEqual(st_freeze[0].total_rejoins, 2)
                else:
                    self.assertEqual(st_freeze[0].last_event_kind, "screen_freeze")
                    self.assertEqual(st_freeze[0].total_rejoins, 3)

            self.assertIn("wm size reset", backend.command_history)
            self.assertIn("wm density reset", backend.command_history)
            self.assertIn("termux-wake-unlock", backend.command_history)

    def test_engine_screen_check_without_tap_relaunches_immediately_on_modal(self) -> None:
        now_wall = 1_700_055_000.0
        now_mono = 600.0
        modal_png = _make_disconnect_modal_png(200, 120, blue_button=True)
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=10.0,
            launch_stagger_sec=0.0,
            enable_screen_check=True,
            screen_check_tap_reconnect=False,
            accounts=[
                AccountProfile(
                    id="acc-notap",
                    name="NoTap Screen Acc",
                    package_name="com.roblox.client",
                    place_id=2753915549,
                )
            ],
        )
        backend = MockBackend(initial_running=["com.roblox.client"], mock_screen_png=modal_png)
        engine = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        # Tick 1 inside grace period -> no rejoin
        self.assertEqual(engine.run_once()[0].total_rejoins, 0)
        # Tick 2 past grace period -> immediate screen_disconnect rejoin without tapping
        now_wall += 15.0
        now_mono += 15.0
        s2 = engine.run_once()
        self.assertEqual(s2[0].last_event_kind, "screen_disconnect")
        self.assertEqual(s2[0].total_rejoins, 1)
        self.assertEqual([c for c in backend.command_history if c.startswith("input tap ")], [])
        self.assertIn("com.roblox.client", backend.force_stopped_packages)
        self.assertEqual(len(backend.launched_intents), 1)

    def test_engine_error_268_triggers_clean_package_cache_on_root_mock(self) -> None:
        now_wall = 1_700_060_000.0
        now_mono = 700.0
        acc = AccountProfile(
            id="acc-268",
            name="Cache Clean Acc",
            package_name="com.roblox.client",
            place_id=2753915549,
        )
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=30.0,
            launch_stagger_sec=0.0,
            accounts=[acc],
        )
        backend = MockBackend(can_access_appdata=True, initial_running=["com.roblox.client"])
        backend.write_file("/data/data/com.roblox.client/cache/bad.tmp", "x")
        backend.write_file("/data/data/com.roblox.client/app_webview/Default/Network/Cookies", "keep")

        engine = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        backend.simulate_crash("com.roblox.client", kind="network_disconnect", error_code=268)
        statuses = engine.run_once()
        self.assertEqual(statuses[0].last_error_code, 268)
        self.assertEqual(statuses[0].total_rejoins, 1)
        self.assertFalse(backend.path_exists("/data/data/com.roblox.client/cache/bad.tmp"))
        self.assertEqual(
            backend.read_file("/data/data/com.roblox.client/app_webview/Default/Network/Cookies"),
            "keep",
        )

    def test_root_shizuku_screencap_base64_fallback_and_adb_push_mkdir(self) -> None:
        import base64
        from unittest import mock
        from potato_rejoin.backends import AdbBackend, CommandResult, RootBackend, ShizukuBackend

        png = encode_png_rgba(64, 48, _make_healthy_gameplay_rgb(64, 48))
        b64_text = base64.b64encode(png).decode("ascii") + "\n"

        # RootBackend & ShizukuBackend fall back to base64 if raw screencap stream is CRLF-mangled
        mangled_png = b"\x89PNG\r\r\n\x1a\ncorrupted"
        for backend_cls in (RootBackend, ShizukuBackend):
            b = backend_cls()
            with mock.patch(
                "potato_rejoin.backends._exec_argv_bytes",
                return_value=(0, mangled_png, b"", False),
            ), mock.patch.object(
                b,
                "run_shell",
                return_value=CommandResult(returncode=0, stdout=b64_text, stderr=""),
            ) as mock_shell:
                captured = b.capture_screencap_png()
            self.assertEqual(captured, png)
            mock_shell.assert_called_once()
            self.assertIn("screencap -p | base64", mock_shell.call_args[0][0])

        # AdbBackend.push_file creates remote parent directory before calling `adb push`
        adb_b = AdbBackend(serial="127.0.0.1:5555")
        with tempfile.TemporaryDirectory() as tmpdir:
            local_script = Path(tmpdir) / "potato_bridge.luau"
            local_script.write_text("-- test", encoding="utf-8")
            with mock.patch(
                "potato_rejoin.backends._exec_argv",
                return_value=CommandResult(returncode=0, stdout="", stderr=""),
            ) as mock_exec:
                res = adb_b.push_file(local_script, "/storage/emulated/0/Delta/Autoexecute/potato_bridge.luau")
            self.assertTrue(res.ok)
            self.assertEqual(mock_exec.call_count, 2)
            mkdir_argv = mock_exec.call_args_list[0][0][0]
            push_argv = mock_exec.call_args_list[1][0][0]
            self.assertIn("mkdir -p /storage/emulated/0/Delta/Autoexecute", mkdir_argv[-1])
            self.assertEqual(push_argv[0:4], ["adb", "-s", "127.0.0.1:5555", "push"])


if __name__ == "__main__":
    unittest.main()
