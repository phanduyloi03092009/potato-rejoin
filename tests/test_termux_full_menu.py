"""Comprehensive unit & integration tests for the 11-section Termux interactive menu,
Account Manager, Watchdog/Discord/Optimizer configurators, Shizuku setup, Termux:Widget shortcuts,
install_termux.sh safety, and standalone zipapp menu execution.
"""

from __future__ import annotations

import argparse
import ast
from collections.abc import Iterator
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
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
    JoinMode,
    PotatoConfig,
    ServerConfig,
    build_menu_status_header,
    default_example_config,
    encode_png_rgba,
    get_responsive_menu_width,
    install_termux_shortcut_and_alias,
    load_config,
    read_tail_log_lines,
    run_builtin_wakelock_loop,
    save_config,
    setup_shizuku_pair_in_termux,
)
from potato_rejoin import cli as potato_cli
from potato_rejoin.backends import EnvironmentReport, MockBackend


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_env_report(
    *,
    recommended_mode: str = "mock",
    is_termux: bool = False,
    playstore_warning: str | None = None,
) -> EnvironmentReport:
    return EnvironmentReport(
        platform_system="Linux" if is_termux else "Windows",
        machine="aarch64" if is_termux else "AMD64",
        is_android=is_termux,
        is_termux=is_termux,
        termux_prefix="/data/data/com.termux/files/usr" if is_termux else None,
        termux_apk_release="F_DROID" if is_termux else None,
        termux_playstore_warning=playstore_warning,
        binaries={},
        has_su=False,
        has_rish=recommended_mode == "shizuku",
        has_adb=False,
        has_termux_am=is_termux,
        has_termux_wake_lock=is_termux,
        root_available=False,
        shizuku_available=recommended_mode == "shizuku",
        adb_available=False,
        adb_serial=None,
        rish_path="/data/data/com.termux/files/usr/bin/rish" if recommended_mode == "shizuku" else None,
        recommended_mode=recommended_mode,
        notes=[],
    )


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
            buf[idx] = 54
            buf[idx + 1] = 57
            buf[idx + 2] = 63

    for y in range(int(height * 0.36), int(height * 0.41)):
        for x in range(int(width * 0.34), int(width * 0.66)):
            idx = (y * width + x) * 3
            buf[idx] = 242
            buf[idx + 1] = 242
            buf[idx + 2] = 242

    for y in range(int(height * 0.54), int(height * 0.65)):
        for x in range(int(width * 0.35), int(width * 0.65)):
            idx = (y * width + x) * 3
            buf[idx] = 246
            buf[idx + 1] = 246
            buf[idx + 2] = 246

    return encode_png_rgba(width, height, buf)


class _MockShareLinkHandler(BaseHTTPRequestHandler):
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

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        body = json.loads(raw_body.decode("utf-8")) if raw_body else {}

        if self.path == "/sharelinks/v1/resolve-link":
            expected_csrf = "mock-menu-csrf-123"
            if self.headers.get("X-CSRF-TOKEN", "") != expected_csrf:
                self._send_json(
                    403,
                    {"message": "Token Validation Failed"},
                    headers={"x-csrf-token": expected_csrf},
                )
                return
            link_id = str(body.get("linkId") or "")
            share_map: dict[str, dict[str, object]] = self.server.share_links  # type: ignore[attr-defined]
            payload = share_map.get(link_id)
            if payload is None:
                self._send_json(404, {"message": "Not found"})
                return
            self._send_json(200, payload)
            return

        self._send_json(404, {"message": "Not found"})


class _MockShareLinkServer:
    def __init__(self, share_links: dict[str, dict[str, object]]) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockShareLinkHandler)
        self.httpd.share_links = dict(share_links)  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> _MockShareLinkServer:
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

    def webhook_url(self, path: str = "/api/webhooks/123456789/SecretWebhookToken_999") -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}{path}"

    def __enter__(self) -> _MockWebhookServer:
        self.thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3.0)


def _run_menu_scripted(
    stdin_lines: list[str],
    *,
    config_path: str | Path = "config.json",
    mock_mode: bool = True,
    backend: str | None = None,
) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    scripted = "\n".join(stdin_lines) + "\n"
    cli_args = ["menu", "--config", str(config_path)]
    if mock_mode:
        cli_args.append("--mock")
    if backend is not None:
        cli_args.extend(["--backend", backend])

    with (
        mock.patch.object(sys, "stdin", io.StringIO(scripted)),
        contextlib.redirect_stdout(out_buf),
        contextlib.redirect_stderr(err_buf),
    ):
        rc = potato_cli.main(cli_args)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestResponsiveMenuAndHeader(unittest.TestCase):
    """Tests for responsive terminal clamping, live header status, and top-level exports."""

    def test_package_exports_termux_menu_symbols(self) -> None:
        for symbol in (
            "termux_menu",
            "run_termux_menu",
            "build_menu_status_header",
            "get_responsive_menu_width",
            "install_termux_shortcut_and_alias",
            "setup_shizuku_pair_in_termux",
            "read_tail_log_lines",
            "run_builtin_wakelock_loop",
        ):
            self.assertTrue(hasattr(potato_rejoin, symbol), msg=f"Missing export: {symbol}")

    def test_get_responsive_menu_width_clamping(self) -> None:
        with mock.patch("potato_rejoin.termux_menu.shutil.get_terminal_size") as size_mock:
            size_mock.return_value = os.terminal_size((32, 24))
            self.assertEqual(get_responsive_menu_width(), 36)

            size_mock.return_value = os.terminal_size((48, 30))
            self.assertEqual(get_responsive_menu_width(), 48)

            size_mock.return_value = os.terminal_size((120, 40))
            self.assertEqual(get_responsive_menu_width(), 62)

            size_mock.return_value = os.terminal_size((50, 24))
            self.assertEqual(get_responsive_menu_width(max_width=30, min_width=36), 36)

    def test_build_menu_status_header_missing_valid_invalid_and_narrow(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            missing_cfg = tmp / "missing.json"

            with (
                mock.patch("potato_rejoin.termux_menu.shutil.get_terminal_size") as size_mock,
                mock.patch(
                    "potato_rejoin.cli.detect_environment",
                    return_value=_make_env_report(
                        recommended_mode="shizuku",
                        is_termux=True,
                        playstore_warning="Play Store Termux broken",
                    ),
                ),
            ):
                size_mock.return_value = os.terminal_size((32, 24))
                lines_narrow = build_menu_status_header(missing_cfg, mock=False)
                self.assertEqual(lines_narrow[0], "=" * 36)
                self.assertEqual(lines_narrow[2], "=" * 36)
                self.assertTrue(all(len(line) <= 36 for line in lines_narrow))
                joined_narrow = "\n".join(lines_narrow)
                self.assertIn("missing", joined_narrow)
                self.assertIn("shizuku (Termux)", joined_narrow)
                self.assertIn("[!]", joined_narrow)

            valid_cfg = tmp / "config.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.SHIZUKU,
                    accounts=[
                        AccountProfile(
                            id="acc-1",
                            name="Alpha",
                            package_name="com.roblox.client",
                            enabled=True,
                            place_id=2753915549,
                        ),
                        AccountProfile(
                            id="acc-2",
                            name="Beta",
                            package_name="com.roblox.client.vnggames",
                            enabled=True,
                            place_id=2753915549,
                        ),
                        AccountProfile(
                            id="acc-3",
                            name="Gamma",
                            package_name="com.roblox.client.clone",
                            enabled=False,
                            place_id=2753915549,
                        ),
                    ],
                ),
                valid_cfg,
            )

            with (
                mock.patch("potato_rejoin.termux_menu.shutil.get_terminal_size") as size_mock,
                mock.patch("potato_rejoin.cli.detect_environment", return_value=_make_env_report()),
            ):
                size_mock.return_value = os.terminal_size((120, 40))
                lines_wide = build_menu_status_header(valid_cfg, mock=False)
                self.assertEqual(lines_wide[0], "=" * 62)
                joined_wide = "\n".join(lines_wide)
                self.assertIn("Control Menu", joined_wide)
                self.assertIn("found, 2/3 active", joined_wide)
                self.assertIn("shizuku (config)", joined_wide)

                lines_mock = build_menu_status_header(valid_cfg, mock=True)
                self.assertIn("mock (simulation)", "\n".join(lines_mock))

                lines_ovr = build_menu_status_header(valid_cfg, backend_override="adb")
                self.assertIn("adb (override)", "\n".join(lines_ovr))

            bad_cfg = tmp / "invalid.json"
            bad_cfg.write_text("{not-valid-json", encoding="utf-8")
            with mock.patch("potato_rejoin.termux_menu.shutil.get_terminal_size") as size_mock:
                size_mock.return_value = os.terminal_size((80, 24))
                lines_bad = build_menu_status_header(bad_cfg, mock=True)
                self.assertIn("invalid JSON", "\n".join(lines_bad))


class TestUpgradedAutoSetupCookieAndOptimizer(unittest.TestCase):
    """Tests for Menu Option 1 (VIP/Share URL), Option 5.6, and Option 6.3/6.4."""

    def test_menu_option_1_auto_setup_vip_and_share_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vip_cfg_path = tmp / "vip_setup.json"
            rc_vip, out_vip, err_vip = _run_menu_scripted(
                [
                    "1",
                    str(vip_cfg_path),
                    "2753915549",
                    "private_server_link",
                    "https://www.roblox.com/games/2753915549/Blox-Fruits?privateServerLinkCode=vipMenuCode99",
                    "0",
                ],
                config_path=vip_cfg_path,
                mock_mode=True,
            )
            self.assertEqual(rc_vip, 0, msg=err_vip)
            self.assertTrue(vip_cfg_path.is_file(), msg=out_vip + err_vip)
            vip_cfg = load_config(vip_cfg_path)
            self.assertGreaterEqual(len(vip_cfg.accounts), 1)
            self.assertEqual(vip_cfg.accounts[0].join_mode, JoinMode.PRIVATE_SERVER_LINK)
            self.assertEqual(vip_cfg.accounts[0].private_server_code, "vipMenuCode99")
            self.assertEqual(vip_cfg.accounts[0].place_id, 2753915549)

            share_cfg_path = tmp / "share_setup.json"
            share_cfg_path.write_text("{}", encoding="utf-8")
            rc_share, out_share, err_share = _run_menu_scripted(
                [
                    "1",
                    str(share_cfg_path),
                    "2753915549",
                    "share_link",
                    "https://www.roblox.com/share?code=shareMenuCode77&type=Server",
                    "y",
                    "0",
                ],
                config_path=share_cfg_path,
                mock_mode=True,
            )
            self.assertEqual(rc_share, 0, msg=err_share)
            share_cfg = load_config(share_cfg_path)
            self.assertGreaterEqual(len(share_cfg.accounts), 1)
            self.assertEqual(share_cfg.accounts[0].join_mode, JoinMode.SHARE_LINK)
            self.assertEqual(share_cfg.accounts[0].share_code, "shareMenuCode77")

    def test_menu_option_5_6_set_and_clear_cookie_ref_and_backup_pool(self) -> None:
        raw_secret = "_|WARNING:-DO-NOT-SHARE-THIS.|_MENU56_SECRET_TOKEN_11223344"
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "cookies_cfg.json"
            save_config(
                PotatoConfig(
                    accounts=[
                        AccountProfile(
                            id="acc-1",
                            name="Farmer One",
                            package_name="com.roblox.client",
                            place_id=2753915549,
                            cookie_env_or_ref=raw_secret,
                        )
                    ]
                ),
                cfg_path,
            )

            rc_set, out_set, err_set = _run_menu_scripted(
                [
                    "5",
                    "6",
                    str(cfg_path),
                    "acc-1",
                    "env:ROBLOX_COOKIE_MAIN",
                    "backups/pool_main.txt",
                    "0",
                ],
                config_path=cfg_path,
                mock_mode=True,
            )
            self.assertEqual(rc_set, 0, msg=err_set)
            self.assertNotIn(raw_secret, out_set + err_set)
            self.assertIn("[OK]", out_set)

            updated = load_config(cfg_path)
            self.assertEqual(updated.accounts[0].cookie_env_or_ref, "env:ROBLOX_COOKIE_MAIN")
            self.assertEqual(updated.accounts[0].backup_cookies_file, "backups/pool_main.txt")

            rc_clear, out_clear, err_clear = _run_menu_scripted(
                [
                    "5",
                    "6",
                    str(cfg_path),
                    "acc-1",
                    "-",
                    "-",
                    "0",
                ],
                config_path=cfg_path,
                mock_mode=True,
            )
            self.assertEqual(rc_clear, 0, msg=err_clear)
            cleared = load_config(cfg_path)
            self.assertIsNone(cleared.accounts[0].cookie_env_or_ref)
            self.assertIsNone(cleared.accounts[0].backup_cookies_file)

    def test_menu_option_6_3_and_6_4_optimizer_fflags_and_live_screencap(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg_path = tmp / "opt_cfg.json"
            save_config(default_example_config(), cfg_path)

            rc_opt, out_opt, err_opt = _run_menu_scripted(
                [
                    "6",
                    "3",
                    str(cfg_path),
                    "y",
                    "540x960",
                    "240",
                    "y",
                    "y",
                    "y",
                    "custom",
                    "FFlagDebugSkyGray=true,DFIntTaskSchedulerTargetFps=15",
                    "y",
                    "n",
                    "0",
                ],
                config_path=cfg_path,
                mock_mode=True,
            )
            self.assertEqual(rc_opt, 0, msg=err_opt)
            self.assertIn("[EXCLUDED FFLAG] DFIntTaskSchedulerTargetFps", out_opt)
            self.assertIn("[OK]", out_opt)

            reloaded = load_config(cfg_path)
            self.assertTrue(reloaded.optimizer.apply_on_start)
            self.assertEqual(reloaded.optimizer.wm_size, "540x960")
            self.assertEqual(reloaded.optimizer.wm_density, 240)
            self.assertTrue(reloaded.optimizer.disable_animations)
            self.assertTrue(reloaded.optimizer.trim_caches)
            self.assertTrue(reloaded.optimizer.wake_lock)
            self.assertEqual(reloaded.optimizer.fflags_allowlist_safe, {"FFlagDebugSkyGray": True})
            self.assertTrue(reloaded.enable_screen_check)
            self.assertFalse(reloaded.screen_check_tap_reconnect)

            # Option 6.3 preset flow (potato_farm) keeps allowlist-safe FFlags
            rc_preset, out_preset, err_preset = _run_menu_scripted(
                [
                    "6",
                    "3",
                    str(cfg_path),
                    "y",
                    "none",
                    "none",
                    "n",
                    "n",
                    "n",
                    "potato_farm",
                    "y",
                    "y",
                    "0",
                ],
                config_path=cfg_path,
                mock_mode=True,
            )
            self.assertEqual(rc_preset, 0, msg=err_preset)
            self.assertIn("fflags=4", out_preset)
            preset_cfg = load_config(cfg_path)
            self.assertIn("DFIntTextureQualityOverride", preset_cfg.optimizer.fflags_allowlist_safe)
            self.assertTrue(preset_cfg.screen_check_tap_reconnect)

            # Option 6.4 live screencap check against MockBackend with a modal PNG
            mock_backend = MockBackend()
            mock_backend.set_mock_screen(_make_disconnect_modal_png())
            with mock.patch("potato_rejoin.cli.create_backend", return_value=mock_backend):
                rc_live, out_live, err_live = _run_menu_scripted(
                    ["6", "4", "", "0"],
                    config_path=cfg_path,
                    mock_mode=True,
                )
            self.assertEqual(rc_live, 0, msg=err_live)
            self.assertIn('"ok": true', out_live)
            self.assertIn('"modal_detected": true', out_live)
            self.assertIn('"source": "backend:mock"', out_live)

            # Option 6.4 local PNG check
            png_path = tmp / "opt_modal.png"
            png_path.write_bytes(_make_disconnect_modal_png())
            rc_png, out_png, err_png = _run_menu_scripted(
                ["6", "4", str(png_path), "0"],
                config_path=cfg_path,
                mock_mode=True,
            )
            self.assertEqual(rc_png, 0, msg=err_png)
            self.assertIn('"ok": true', out_png)
            self.assertIn('"modal_detected": true', out_png)


class TestAccountManagerMenu(unittest.TestCase):
    """Tests for Menu Option 8: list, add/edit, batch Map/VIP/Share update, toggle, remove."""

    def test_account_manager_full_lifecycle(self) -> None:
        raw_secret = "_|WARNING:-DO-NOT-SHARE-THIS.|_ACC_MGR_SECRET_77889900"
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "accounts_mgr.json"
            save_config(
                PotatoConfig(
                    accounts=[
                        AccountProfile(
                            id="acc-global-1",
                            name="Main Global",
                            package_name="com.roblox.client",
                            enabled=True,
                            place_id=2753915549,
                            cookie_env_or_ref=raw_secret,
                        ),
                        AccountProfile(
                            id="acc-disabled",
                            name="Paused Clone",
                            package_name="com.roblox.client.clone1",
                            enabled=False,
                            place_id=123456,
                            join_mode=JoinMode.PUBLIC,
                        ),
                    ]
                ),
                cfg_path,
            )

            # 8 -> 1: list accounts (masks secret)
            rc_list, out_list, err_list = _run_menu_scripted(
                ["8", "1", str(cfg_path), "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_list, 0, msg=err_list)
            self.assertIn("1/2 enabled", out_list)
            self.assertIn("acc-global-1", out_list)
            self.assertIn("[Global]", out_list)
            self.assertIn("acc-disabled", out_list)
            self.assertNotIn(raw_secret, out_list + err_list)

            # 8 -> 2: add a VNG account with private_server_link URL
            rc_add, out_add, err_add = _run_menu_scripted(
                [
                    "8",
                    "2",
                    str(cfg_path),
                    "acc-vng-2",
                    "VNG Farmer",
                    "com.roblox.client.vnggames",
                    "y",
                    "private_server_link",
                    "https://www.roblox.com/games/4442272183/Sea2?privateServerLinkCode=vipSea2Code",
                    "",
                    "team=marines",
                    "",
                    "env:ROBLOX_VNG_2",
                    "vng_pool.txt",
                    "0",
                ],
                config_path=cfg_path,
            )
            self.assertEqual(rc_add, 0, msg=err_add)
            self.assertIn("Added 'acc-vng-2'", out_add)
            cfg_after_add = load_config(cfg_path)
            self.assertEqual(len(cfg_after_add.accounts), 3)
            vng = next(a for a in cfg_after_add.accounts if a.id == "acc-vng-2")
            self.assertEqual(vng.package_name, "com.roblox.client.vnggames")
            self.assertTrue(vng.enabled)
            self.assertEqual(vng.join_mode, JoinMode.PRIVATE_SERVER_LINK)
            self.assertEqual(vng.place_id, 4442272183)
            self.assertEqual(vng.private_server_code, "vipSea2Code")
            self.assertEqual(vng.launch_data, "team=marines")
            self.assertEqual(vng.cookie_env_or_ref, "env:ROBLOX_VNG_2")
            self.assertEqual(vng.backup_cookies_file, "vng_pool.txt")

            # 8 -> 2: edit existing account (acc-vng-2) keeping secret/pool defaults
            rc_edit, out_edit, err_edit = _run_menu_scripted(
                [
                    "8",
                    "2",
                    str(cfg_path),
                    "acc-vng-2",
                    "VNG Farmer Edited",
                    "",
                    "",
                    "",
                    "",
                    "987654321",
                    "",
                    "",
                    "",
                    "",
                    "0",
                ],
                config_path=cfg_path,
            )
            self.assertEqual(rc_edit, 0, msg=err_edit)
            self.assertIn("Updated 'acc-vng-2'", out_edit)
            vng_edited = next(a for a in load_config(cfg_path).accounts if a.id == "acc-vng-2")
            self.assertEqual(vng_edited.name, "VNG Farmer Edited")
            self.assertEqual(vng_edited.place_id, 987654321)
            self.assertEqual(vng_edited.cookie_env_or_ref, "env:ROBLOX_VNG_2")
            self.assertEqual(vng_edited.backup_cookies_file, "vng_pool.txt")

            # 8 -> 3: batch update VIP URL across enabled accounts only (scope=1)
            rc_vip, out_vip, err_vip = _run_menu_scripted(
                [
                    "8",
                    "3",
                    str(cfg_path),
                    "1",
                    "private_server_link",
                    "https://www.roblox.com/games/7449423635/Sea3?privateServerLinkCode=batchVip888",
                    "",
                    "",
                    "0",
                ],
                config_path=cfg_path,
            )
            self.assertEqual(rc_vip, 0, msg=err_vip)
            self.assertIn("2 tài khoản", out_vip)
            cfg_after_vip = load_config(cfg_path)
            for acc in cfg_after_vip.accounts:
                if acc.enabled:
                    self.assertEqual(acc.join_mode, JoinMode.PRIVATE_SERVER_LINK)
                    self.assertEqual(acc.place_id, 7449423635)
                    self.assertEqual(acc.private_server_code, "batchVip888")
                else:
                    self.assertEqual(acc.place_id, 123456)
                    self.assertEqual(acc.join_mode, JoinMode.PUBLIC)

            # 8 -> 3: batch update Share Link across enabled accounts (scope=1)
            rc_share, _, err_share = _run_menu_scripted(
                [
                    "8",
                    "3",
                    str(cfg_path),
                    "1",
                    "share_link",
                    "https://www.roblox.com/share?code=batchShareCode55&type=Server",
                    "2753915549",
                    "",
                    "0",
                ],
                config_path=cfg_path,
            )
            self.assertEqual(rc_share, 0, msg=err_share)
            cfg_after_share = load_config(cfg_path)
            for acc in cfg_after_share.accounts:
                if acc.enabled:
                    self.assertEqual(acc.join_mode, JoinMode.SHARE_LINK)
                    self.assertEqual(acc.share_code, "batchShareCode55")
                    self.assertEqual(acc.place_id, 2753915549)
                    self.assertIsNone(acc.private_server_code)

            # 8 -> 3: batch update public PlaceId across all accounts (scope=2)
            rc_pub, _, err_pub = _run_menu_scripted(
                [
                    "8",
                    "3",
                    str(cfg_path),
                    "2",
                    "public",
                    "99887766",
                    "-",
                    "0",
                ],
                config_path=cfg_path,
            )
            self.assertEqual(rc_pub, 0, msg=err_pub)
            cfg_after_pub = load_config(cfg_path)
            for acc in cfg_after_pub.accounts:
                self.assertEqual(acc.join_mode, JoinMode.PUBLIC)
                self.assertEqual(acc.place_id, 99887766)
                self.assertIsNone(acc.launch_data)

            # 8 -> 4: toggle enable/disable on acc-vng-2
            rc_tog1, out_tog1, err_tog1 = _run_menu_scripted(
                ["8", "4", str(cfg_path), "acc-vng-2", "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_tog1, 0, msg=err_tog1)
            self.assertIn("TẮT (disabled)", out_tog1)
            self.assertFalse(
                next(a for a in load_config(cfg_path).accounts if a.id == "acc-vng-2").enabled
            )

            rc_tog2, out_tog2, err_tog2 = _run_menu_scripted(
                ["8", "4", str(cfg_path), "acc-vng-2", "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_tog2, 0, msg=err_tog2)
            self.assertIn("BẬT (enabled)", out_tog2)
            self.assertTrue(
                next(a for a in load_config(cfg_path).accounts if a.id == "acc-vng-2").enabled
            )

            # 8 -> 5: remove account (cancel first, then confirm)
            rc_cancel, out_cancel, err_cancel = _run_menu_scripted(
                ["8", "5", str(cfg_path), "acc-vng-2", "n", "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_cancel, 0, msg=err_cancel)
            self.assertIn("Cancelled", out_cancel)
            self.assertEqual(len(load_config(cfg_path).accounts), 3)

            rc_rm, out_rm, err_rm = _run_menu_scripted(
                ["8", "5", str(cfg_path), "acc-vng-2", "y", "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_rm, 0, msg=err_rm)
            self.assertIn("[OK]", out_rm)
            remaining_ids = [a.id for a in load_config(cfg_path).accounts]
            self.assertEqual(remaining_ids, ["acc-global-1", "acc-disabled"])


class TestUtilitiesAndSettingsMenu(unittest.TestCase):
    """Tests for Menu Option 9: test-rejoin, resolve-link, scan-packages, screen-check, settings, Shizuku."""

    def test_menu_option_9_tools_and_watchdog_settings(self) -> None:
        raw_cookie = "_|WARNING:-DO-NOT-SHARE-THIS.|_RESOLVE_MENU92_COOKIE_5566"
        share_payloads = {
            "shareMenu92": {
                "privateServerInviteData": {
                    "status": "Valid",
                    "placeId": 2753915549,
                    "universeId": 994732206,
                    "privateServerAccessCode": "vip-menu-92",
                    "launchData": "zone=92",
                }
            }
        }
        with (
            _MockShareLinkServer(share_payloads) as share_srv,
            tempfile.TemporaryDirectory() as tmpdir,
        ):
            tmp = Path(tmpdir)
            cfg_path = tmp / "tools_cfg.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    poll_interval_sec=10.0,
                    launch_stagger_sec=5.0,
                    startup_grace_sec=30.0,
                    check_foreground=True,
                    server=ServerConfig(host="127.0.0.1", port=_find_free_port()),
                    accounts=[
                        AccountProfile(
                            id="acc-test-1",
                            name="Test Target",
                            package_name="com.roblox.client",
                            place_id=2753915549,
                            join_mode=JoinMode.PUBLIC,
                        )
                    ],
                ),
                cfg_path,
            )

            # 9 -> 1: test-rejoin --dry-run
            rc_tr, out_tr, err_tr = _run_menu_scripted(
                ["9", "1", str(cfg_path), "acc-test-1", "y", "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_tr, 0, msg=err_tr)
            self.assertIn("Account     : acc-test-1", out_tr)
            self.assertIn("roblox://experiences/start?placeId=2753915549", out_tr)
            self.assertIn("Dry-run mode: no device commands executed.", out_tr)

            # 9 -> 2: resolve-link against local mock ShareLink HTTP server
            with mock.patch.dict(os.environ, {"POTATO_APIS_BASE_URL": share_srv.base_url}):
                rc_rl, out_rl, err_rl = _run_menu_scripted(
                    [
                        "9",
                        "2",
                        "https://www.roblox.com/share?code=shareMenu92&type=Server",
                        raw_cookie,
                        "0",
                    ],
                    config_path=cfg_path,
                )
            self.assertEqual(rc_rl, 0, msg=err_rl)
            self.assertIn("place_id   : 2753915549", out_rl)
            self.assertIn("link_code  : vip-menu-92", out_rl)
            self.assertIn("linkCode=vip-menu-92", out_rl)
            self.assertNotIn(raw_cookie, out_rl + err_rl)

            # 9 -> 3: scan-packages
            rc_scan, out_scan, err_scan = _run_menu_scripted(
                ["9", "3", "0"],
                config_path=cfg_path,
                mock_mode=True,
            )
            self.assertEqual(rc_scan, 0, msg=err_scan)
            self.assertIn("Backend: mock", out_scan)
            self.assertIn("com.roblox.client [Global]", out_scan)

            # 9 -> 4: screen-check PNG analysis
            png_path = tmp / "disconnect_modal.png"
            png_path.write_bytes(_make_disconnect_modal_png())
            rc_sc, out_sc, err_sc = _run_menu_scripted(
                ["9", "4", str(png_path), "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_sc, 0, msg=err_sc)
            self.assertIn('"ok": true', out_sc)
            self.assertIn('"modal_detected": true', out_sc)
            self.assertIn('"suggested_tap_xy"', out_sc)

            # 9 -> 5: edit poll_interval_sec / launch_stagger_sec / server.port / backend / token
            new_port = _find_free_port()
            rc_set, out_set, err_set = _run_menu_scripted(
                [
                    "9",
                    "5",
                    str(cfg_path),
                    "shizuku",
                    "-",
                    "/data/data/com.termux/files/usr/bin/rish",
                    "7.5",
                    "3.25",
                    "25.0",
                    "n",
                    "127.0.0.1",
                    str(new_port),
                    "dash-secret-95",
                    "0",
                ],
                config_path=cfg_path,
            )
            self.assertEqual(rc_set, 0, msg=err_set)
            self.assertIn("[OK]", out_set)

            edited = load_config(cfg_path)
            self.assertEqual(edited.backend_mode, BackendMode.SHIZUKU)
            self.assertIsNone(edited.adb_serial)
            self.assertEqual(edited.rish_path, "/data/data/com.termux/files/usr/bin/rish")
            self.assertEqual(edited.poll_interval_sec, 7.5)
            self.assertEqual(edited.launch_stagger_sec, 3.25)
            self.assertEqual(edited.startup_grace_sec, 25.0)
            self.assertFalse(edited.check_foreground)
            self.assertEqual(edited.server.host, "127.0.0.1")
            self.assertEqual(edited.server.port, new_port)
            self.assertEqual(edited.server.auth_token, "dash-secret-95")

    def test_setup_shizuku_pair_and_menu_9_6(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            export_dir = tmp / "shizuku_export"
            export_dir.mkdir(parents=True, exist_ok=True)
            rish_src = export_dir / "rish"
            dex_src = export_dir / "rish_shizuku.dex"

            rish_src.write_bytes(
                b"#!/system/bin/sh\r\n"
                b'RISH_APPLICATION_ID="PKG"\r\n'
                b'exec app_process -Djava.class.path=rish_shizuku.dex / "$@"\r\n'
            )
            dex_bytes = b"DEX035\x00mock_shizuku_dex_payload"
            dex_src.write_bytes(dex_bytes)

            bin_dir = tmp / "termux_bin"
            with mock.patch("potato_rejoin.termux_menu.os.chmod", wraps=os.chmod) as chmod_spy:
                res = setup_shizuku_pair_in_termux(
                    export_dir,
                    bin_dir=bin_dir,
                    pkg_id="com.termux.nightly",
                )

            self.assertTrue(res["ok"])
            self.assertTrue(res["cr_stripped"])
            self.assertTrue(res["pkg_replaced"])
            self.assertEqual(res["pkg_id"], "com.termux.nightly")

            rish_dst = bin_dir / "rish"
            dex_dst = bin_dir / "rish_shizuku.dex"
            self.assertTrue(rish_dst.is_file())
            self.assertTrue(dex_dst.is_file())

            rish_out = rish_dst.read_bytes()
            self.assertNotIn(b"\r", rish_out)
            self.assertNotIn(b'"PKG"', rish_out)
            self.assertIn(b'"com.termux.nightly"', rish_out)
            self.assertEqual(dex_dst.read_bytes(), dex_bytes)

            chmod_calls = [(Path(call.args[0]), call.args[1]) for call in chmod_spy.call_args_list]
            self.assertIn((rish_dst, 0o755), chmod_calls)
            self.assertIn((dex_dst, 0o400), chmod_calls)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(rish_dst.stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE(dex_dst.stat().st_mode), 0o400)
            else:
                self.assertEqual(stat.S_IMODE(dex_dst.stat().st_mode) & 0o222, 0)

            # Re-running against an already-read-only 0o400 .dex via menu 9 -> 6 succeeds cleanly
            rc_menu, out_menu, err_menu = _run_menu_scripted(
                [
                    "9",
                    "6",
                    str(export_dir),
                    "com.termux",
                    str(bin_dir),
                    "n",
                    "0",
                ],
                config_path=tmp / "unused.json",
            )
            self.assertEqual(rc_menu, 0, msg=err_menu)
            self.assertIn("[OK] rish", out_menu)
            self.assertIn("[OK] dex", out_menu)
            self.assertIn("read-only", out_menu)
            self.assertIn(b'"com.termux"', rish_dst.read_bytes())

            # Restore write bit on Windows so TemporaryDirectory cleanup never fails on read-only dex
            os.chmod(dex_dst, 0o600)


class TestDiscordMenuConfig(unittest.TestCase):
    """Tests for Menu Option 10: masking secrets, persisting config, and test ping."""

    def test_discord_configurator_masks_secrets_persists_and_sends_test_ping(self) -> None:
        raw_bot_token = "DiscordBotSecretToken_XYZ_987654321"
        raw_webhook_secret = "SecretWebhookToken_ABC_123456"

        with (
            _MockWebhookServer() as webhook_srv,
            tempfile.TemporaryDirectory() as tmpdir,
        ):
            cfg_path = Path(tmpdir) / "discord_cfg.json"
            save_config(default_example_config(), cfg_path)
            hook_url = webhook_srv.webhook_url(f"/api/webhooks/555666777/{raw_webhook_secret}")

            # 10 -> 2: configure Discord Webhook
            rc_wh, out_wh, err_wh = _run_menu_scripted(
                [
                    "10",
                    "2",
                    str(cfg_path),
                    "y",
                    hook_url,
                    "12.5",
                    "888999000",
                    "0",
                ],
                config_path=cfg_path,
            )
            self.assertEqual(rc_wh, 0, msg=err_wh)
            self.assertIn("[OK]", out_wh)
            self.assertNotIn(raw_webhook_secret, out_wh + err_wh)

            # 10 -> 3: configure Discord Bot
            rc_bot, out_bot, err_bot = _run_menu_scripted(
                [
                    "10",
                    "3",
                    str(cfg_path),
                    "y",
                    raw_bot_token,
                    "123456789012345678",
                    "111222, 333444",
                    "!",
                    "4.0",
                    "0",
                ],
                config_path=cfg_path,
            )
            self.assertEqual(rc_bot, 0, msg=err_bot)
            self.assertIn("[OK]", out_bot)
            self.assertNotIn(raw_bot_token, out_bot + err_bot)

            persisted = load_config(cfg_path)
            self.assertTrue(persisted.webhook.enabled)
            self.assertEqual(persisted.webhook.url, hook_url)
            self.assertEqual(persisted.webhook.min_interval_sec, 12.5)
            self.assertEqual(persisted.webhook.mention_role_id, "888999000")
            self.assertTrue(persisted.discord_bot.enabled)
            self.assertEqual(persisted.discord_bot.bot_token_env_or_ref, raw_bot_token)
            self.assertEqual(persisted.discord_bot.channel_id, "123456789012345678")
            self.assertEqual(persisted.discord_bot.allowed_user_ids, ["111222", "333444"])
            self.assertEqual(persisted.discord_bot.command_prefix, "!")
            self.assertEqual(persisted.discord_bot.poll_interval_sec, 4.0)

            # 10 -> 1: view current settings (must mask both webhook secret and bot token)
            rc_view, out_view, err_view = _run_menu_scripted(
                ["10", "1", str(cfg_path), "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_view, 0, msg=err_view)
            self.assertIn("/api/webhooks/555666777/***", out_view)
            self.assertIn("bot_token_ref    : ***", out_view)
            self.assertNotIn(raw_webhook_secret, out_view + err_view)
            self.assertNotIn(raw_bot_token, out_view + err_view)

            # 10 -> 4: send test notification to local mock HTTP webhook server
            rc_ping, out_ping, err_ping = _run_menu_scripted(
                ["10", "4", str(cfg_path), "0"],
                config_path=cfg_path,
            )
            self.assertEqual(rc_ping, 0, msg=err_ping)
            self.assertIn("[OK]", out_ping)
            self.assertIn("status=204", out_ping)
            self.assertNotIn(raw_webhook_secret, out_ping + err_ping)
            self.assertEqual(len(webhook_srv.captured), 1)
            embeds = webhook_srv.captured[0].get("embeds")
            self.assertIsInstance(embeds, list)
            self.assertEqual(embeds[0]["title"], "Potato Rejoin — Test Notification")  # type: ignore[index]


class TestTermux247LogsShortcutsAndInstallScript(unittest.TestCase):
    """Tests for Menu Option 11 (aliases, Termux:Widget shortcut, tail logs, 24/7 loop) and install_termux.sh."""

    def test_install_termux_shortcut_and_alias_idempotent_and_lf_chmod(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bashrc = tmp / ".bashrc"
            bashrc.write_text("# existing user shell setup\r\nexport FOO=1\r\n", encoding="utf-8")
            shortcuts_dir = tmp / ".shortcuts"

            with mock.patch("potato_rejoin.termux_menu.os.chmod", wraps=os.chmod) as chmod_spy:
                res1 = install_termux_shortcut_and_alias(
                    bashrc_path=bashrc,
                    shortcuts_dir=shortcuts_dir,
                    command_hint="python3 /data/potato-rejoin.pyz",
                )

            self.assertTrue(res1["ok"])
            self.assertTrue(res1["alias_added"])
            self.assertTrue(res1["shortcut_created"])

            bashrc_bytes = bashrc.read_bytes()
            self.assertNotIn(b"\r\n", bashrc_bytes)
            bashrc_text = bashrc_bytes.decode("utf-8")
            self.assertIn("alias prj='python3 /data/potato-rejoin.pyz'", bashrc_text)
            self.assertIn("alias potato='python3 /data/potato-rejoin.pyz'", bashrc_text)

            shortcut_path = shortcuts_dir / "PotatoRejoin.sh"
            self.assertTrue(shortcut_path.is_file())
            shortcut_bytes = shortcut_path.read_bytes()
            self.assertNotIn(b"\r\n", shortcut_bytes)
            self.assertNotIn(b"\r", shortcut_bytes)
            shortcut_text = shortcut_bytes.decode("utf-8")
            self.assertTrue(shortcut_text.startswith("#!/usr/bin/env bash\n"))
            self.assertIn('python3 /data/potato-rejoin.pyz "$@"', shortcut_text)

            chmod_modes = [call.args[1] for call in chmod_spy.call_args_list]
            self.assertIn(0o755, chmod_modes)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(shortcut_path.stat().st_mode), 0o755)

            # Idempotent re-run: no duplicate aliases added, byte-identical .bashrc
            res2 = install_termux_shortcut_and_alias(
                bashrc_path=bashrc,
                shortcuts_dir=shortcuts_dir,
                command_hint="python3 /data/potato-rejoin.pyz",
            )
            self.assertTrue(res2["ok"])
            self.assertFalse(res2["alias_added"])
            self.assertEqual(bashrc.read_bytes(), bashrc_bytes)
            self.assertEqual(bashrc.read_text(encoding="utf-8").count("alias prj="), 1)
            self.assertEqual(bashrc.read_text(encoding="utf-8").count("alias potato="), 1)

    def test_menu_11_shortcuts_tail_logs_and_wakelock_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_home = Path(tmpdir)
            cfg_path = fake_home / "config.json"
            save_config(default_example_config(), cfg_path)

            with mock.patch("potato_rejoin.termux_menu.Path.home", return_value=fake_home):
                # 11 -> 3 via menu writes into fake_home (never user's real HOME)
                rc_sc, out_sc, err_sc = _run_menu_scripted(
                    ["11", "3", "0"],
                    config_path=cfg_path,
                )
                self.assertEqual(rc_sc, 0, msg=err_sc)
                self.assertIn("[OK] Alias 'prj' & 'potato'", out_sc)
                self.assertTrue((fake_home / ".bashrc").is_file())
                self.assertTrue((fake_home / ".shortcuts" / "PotatoRejoin.sh").is_file())

                # 11 -> 2 when log file does not exist yet
                rc_nolog, out_nolog, err_nolog = _run_menu_scripted(
                    ["11", "2", "0"],
                    config_path=cfg_path,
                )
                self.assertEqual(rc_nolog, 0, msg=err_nolog)
                self.assertIn("No log file yet", out_nolog)

                # Write 45 lines and confirm 11 -> 2 returns only last 30 lines
                log_file = fake_home / ".potato_rejoin" / "logs" / "potato_rejoin.log"
                log_file.parent.mkdir(parents=True, exist_ok=True)
                log_file.write_text(
                    "\n".join(f"log-entry-{idx:02d}" for idx in range(1, 46)) + "\n",
                    encoding="utf-8",
                )
                self.assertEqual(len(read_tail_log_lines(log_file, max_lines=30)), 30)

                rc_log, out_log, err_log = _run_menu_scripted(
                    ["11", "2", "0"],
                    config_path=cfg_path,
                )
                self.assertEqual(rc_log, 0, msg=err_log)
                self.assertIn("Last 30 lines", out_log)
                self.assertIn("log-entry-16", out_log)
                self.assertIn("log-entry-45", out_log)
                self.assertNotIn("log-entry-15", out_log)

            # 11 -> 4: open Web Dashboard URL (mocked webbrowser, no real browser spawn)
            dash_cfg = default_example_config()
            dash_port = _find_free_port()
            dash_cfg.server = ServerConfig(host="127.0.0.1", port=dash_port)
            save_config(dash_cfg, cfg_path)
            with (
                mock.patch("potato_rejoin.termux_menu.shutil.which", return_value=None),
                mock.patch("potato_rejoin.termux_menu.webbrowser.open", return_value=True) as open_mock,
            ):
                rc_web, out_web, err_web = _run_menu_scripted(
                    ["11", "4", "0"],
                    config_path=cfg_path,
                )
            self.assertEqual(rc_web, 0, msg=err_web)
            self.assertIn(f"http://127.0.0.1:{dash_port}", out_web)
            open_mock.assert_called_once_with(f"http://127.0.0.1:{dash_port}")

            # Built-in 24/7 wake-lock loop: 1 failure -> backoff sleep -> 1 clean exit
            seen_sleeps: list[float] = []
            run_outcomes = iter([1, 0])
            fake_cli = mock.MagicMock()
            fake_cli._cmd_run.side_effect = lambda _ns: next(run_outcomes)

            out_loop = io.StringIO()
            with (
                mock.patch("potato_rejoin.termux_menu.shutil.which", return_value=None),
                contextlib.redirect_stdout(out_loop),
            ):
                rc_loop = run_builtin_wakelock_loop(
                    cfg_path,
                    cli_mod=fake_cli,
                    log_dir=fake_home / "loop_logs",
                    mock=True,
                    sleep_fn=seen_sleeps.append,
                )
            self.assertEqual(rc_loop, 0)
            self.assertEqual(fake_cli._cmd_run.call_count, 2)
            self.assertEqual(seen_sleeps, [2.0])
            loop_log_text = (fake_home / "loop_logs" / "potato_rejoin.log").read_text(encoding="utf-8")
            self.assertIn("Exited code=1", loop_log_text)
            self.assertIn("Watchdog exited with code=0.", loop_log_text)

    def test_install_termux_sh_lf_only_no_curl_pipe_and_help(self) -> None:
        install_sh = PROJECT_ROOT / "scripts" / "install_termux.sh"
        self.assertTrue(install_sh.is_file())
        raw = install_sh.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        self.assertNotIn(b"\r", raw)

        text = raw.decode("utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("set -euo pipefail", text)
        self.assertIsNone(re.search(r"(curl|wget)[^\n]*\|\s*(ba)?sh", text))
        self.assertIn("--install-shortcut", text)
        self.assertIn("install_termux_shortcut_and_alias", text)

        # Validate embedded Python snippet AST inside install_termux.sh
        py_match = re.search(
            r'PYTHONPATH=[^\n]*-c \'\n(.*?)\n\'\s*;',
            text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(py_match, msg="Embedded Python snippet not found in install_termux.sh")
        ast.parse(py_match.group(1))  # type: ignore[union-attr]

        bash_bin = shutil.which("bash")
        if bash_bin:
            res = subprocess.run(
                [bash_bin, str(install_sh), "--help"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("Usage: bash scripts/install_termux.sh [OPTIONS]", res.stdout)
            self.assertIn("--install-shortcut", res.stdout)
        else:
            # Windows host without bash on PATH: validate --help case block statically
            self.assertIn("-h|--help)", text)
            self.assertIn("Usage: bash scripts/install_termux.sh [OPTIONS]", text)
            self.assertIn("--install-shortcut", text)
            self.assertIn("exit 0", text)


class TestRebuiltZipappInteractiveMenu(unittest.TestCase):
    """Verify rebuilt dist/potato-rejoin.pyz runs isolated outside repo with scripted menu stdin."""

    @staticmethod
    @contextlib.contextmanager
    def _safe_tempdir(prefix: str = "potato_iso_") -> Iterator[str]:
        """Avoid Python 3.10 TemporaryDirectory RecursionError on transient WinError 32 rmdir locks."""
        path = Path(tempfile.mkdtemp(prefix=prefix))
        try:
            yield str(path)
        finally:
            for attempt in range(15):
                try:
                    shutil.rmtree(path, ignore_errors=False)
                    break
                except OSError:
                    if attempt == 14:
                        shutil.rmtree(path, ignore_errors=True)
                    else:
                        time.sleep(0.1)

    def test_rebuilt_zipapp_isolated_menu_3_8_0(self) -> None:
        with (
            self._safe_tempdir("potato_build_") as build_dir,
            self._safe_tempdir("potato_iso_") as isolated_dir,
        ):
            built_pyz = Path(build_dir) / "potato-rejoin.pyz"
            rc_build = build_zipapp.main(["--output", str(built_pyz)])
            self.assertEqual(rc_build, 0)
            self.assertTrue(built_pyz.is_file())

            iso_path = Path(isolated_dir)
            iso_pyz = iso_path / "potato-rejoin.pyz"
            iso_pyz.write_bytes(built_pyz.read_bytes())

            cfg_path = iso_path / "iso_menu_cfg.json"
            cfg = default_example_config()
            cfg.backend_mode = BackendMode.MOCK
            cfg.server = ServerConfig(host="127.0.0.1", port=_find_free_port())
            save_config(cfg, cfg_path)

            clean_env = os.environ.copy()
            clean_env.pop("PYTHONPATH", None)

            res = subprocess.run(
                [
                    sys.executable,
                    str(iso_pyz),
                    "menu",
                    "--mock",
                    "--config",
                    str(cfg_path),
                ],
                cwd=str(iso_path),
                env=clean_env,
                input="3\n8\n0\n0\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("Potato Rejoin v0.1.0", res.stdout)
            self.assertIn("Potato Rejoin Doctor", res.stdout)
            self.assertIn("com.roblox.client", res.stdout)
            self.assertIn("Account Manager", res.stdout)
            self.assertIn("Goodbye!", res.stdout)

            # Also verify Account Manager list (8 -> 1) inside isolated .pyz
            res_list = subprocess.run(
                [
                    sys.executable,
                    str(iso_pyz),
                    "menu",
                    "--mock",
                    "--config",
                    str(cfg_path),
                ],
                cwd=str(iso_path),
                env=clean_env,
                input=f"8\n1\n{cfg_path}\n0\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25,
                check=False,
            )
            self.assertEqual(res_list.returncode, 0, msg=res_list.stderr)
            self.assertIn("1/2 enabled", res_list.stdout)
            self.assertIn("acc-global-1", res_list.stdout)
            self.assertIn("acc-vng-2", res_list.stdout)
            self.assertIn("Goodbye!", res_list.stdout)


if __name__ == "__main__":
    unittest.main()
