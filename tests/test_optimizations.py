"""Regression tests for integrated P0/P1/P2 runtime, net, UI/CLI, and packaging optimizations."""

from __future__ import annotations

import argparse
import base64
from contextlib import redirect_stdout
import gzip
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Optional
import unittest
from unittest import mock
import urllib.request
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_zipapp as build_zipapp_mod  # type: ignore[import-not-found]
import potato_rejoin
from potato_rejoin import cli, cookie_vault, termux_menu
from potato_rejoin.backends import (
    CommandResult,
    EnvironmentReport,
    MockBackend,
    PrivilegeBackend,
    RootBackend,
)
from potato_rejoin.config import default_example_config, load_config, save_config
from potato_rejoin.engine import WatchdogEngine, _diff_logcat_lines
from potato_rejoin.heartbeat import HeartbeatStore, read_workspace_heartbeat
from potato_rejoin.models import (
    AccountProfile,
    BackendMode,
    HeartbeatPayload,
    PotatoConfig,
    RecoveryAction,
    RecoveryDecision,
)
from potato_rejoin.screen_detector import (
    _analyze_roblox_screen_with_digest,
    analyze_roblox_screen,
    encode_png_rgba,
)
from potato_rejoin.server import DashboardState, PotatoDashboardServer


def _make_sample_png(width: int = 32, height: int = 24, rgba: tuple[int, int, int, int] = (20, 90, 180, 255)) -> bytes:
    pixel = bytes(rgba)
    return encode_png_rgba(width, height, pixel * (width * height))


def _make_minimal_cookie_db(db_path: Path, token: str = "initial-token") -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE cookies ("
            "host_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO cookies (host_key, name, value) VALUES (?, ?, ?)",
            (".roblox.com", ".ROBLOSECURITY", token),
        )
        conn.commit()
    finally:
        conn.close()


def _naive_diff_logcat(prev_lines: list[str], curr_lines: list[str]) -> list[str]:
    if not curr_lines:
        return []
    if not prev_lines:
        return list(curr_lines)
    max_overlap = min(len(prev_lines), len(curr_lines))
    for k in range(max_overlap, 0, -1):
        if prev_lines[-k:] == curr_lines[:k]:
            return list(curr_lines[k:])
    return list(curr_lines)


def _find_posix_sh() -> Optional[str]:
    w64_sh = Path(r"C:\Users\Potato\w64devkit\bin\sh.EXE")
    if w64_sh.is_file():
        return str(w64_sh)
    return shutil.which("sh")


class _FakeRemoteCookieBase:
    """In-memory POSIX-like fake remote Android backend for cookie SQLite ops."""

    name = "root"

    def __init__(self, remote_path: str, initial_bytes: bytes) -> None:
        self.remote_path = remote_path
        self.files: dict[str, bytes] = {remote_path: bytes(initial_bytes)}
        self.shell_cmds: list[str] = []
        self.fail_base64_decode = False

    def force_stop(self, package_name: str) -> CommandResult:
        return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

    def run_shell(self, command: str, timeout: float = 15.0) -> CommandResult:
        self.shell_cmds.append(command)
        cmd = command.strip()

        if cmd.startswith("stat "):
            return CommandResult(returncode=0, stdout="10123:10123\n", stderr="", timed_out=False)

        if cmd.startswith("cp -p "):
            parts = shlex.split(cmd)
            if len(parts) >= 4 and parts[2] in self.files:
                self.files[parts[3]] = bytes(self.files[parts[2]])
                return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)
            return CommandResult(returncode=1, stdout="", stderr="missing source", timed_out=False)

        if cmd.startswith("base64 -d "):
            if self.fail_base64_decode:
                return CommandResult(returncode=1, stdout="", stderr="simulated decode error", timed_out=False)
            m = re.match(r"^base64 -d\s+(\S+)\s*>\s*(\S+)\s*&&\s*rm -f\s+(\S+)$", cmd)
            if not m:
                return CommandResult(returncode=1, stdout="", stderr=f"bad decode cmd: {cmd}", timed_out=False)
            src = shlex.split(m.group(1))[0]
            dst = shlex.split(m.group(2))[0]
            rm_target = shlex.split(m.group(3))[0]
            raw_b64 = self.files.get(src, b"").decode("ascii")
            self.files[dst] = base64.b64decode(raw_b64)
            self.files.pop(rm_target, None)
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

        if cmd.startswith("base64 "):
            parts = shlex.split(cmd)
            target = parts[1]
            if target not in self.files:
                return CommandResult(returncode=1, stdout="", stderr="No such file", timed_out=False)
            out = base64.b64encode(self.files[target]).decode("ascii")
            return CommandResult(returncode=0, stdout=out + "\n", stderr="", timed_out=False)

        if cmd.startswith(": > "):
            target = shlex.split(cmd[4:])[0]
            self.files[target] = b""
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

        if cmd.startswith("printf '%s' "):
            head, _, tail = cmd.rpartition(" >> ")
            chunk = shlex.split(head)[2].encode("ascii")
            target = shlex.split(tail)[0]
            self.files[target] = self.files.get(target, b"") + chunk
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

        if cmd.startswith("rm -f "):
            for token in shlex.split(cmd)[2:]:
                self.files.pop(token, None)
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

        if cmd.startswith(("chown ", "chmod ", "restorecon ")):
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

        if cmd.startswith("sha256sum "):
            target = shlex.split(cmd)[1]
            data = self.files.get(target)
            if data is None:
                return CommandResult(returncode=1, stdout="", stderr="missing", timed_out=False)
            digest = hashlib.sha256(data).hexdigest()
            return CommandResult(returncode=0, stdout=f"{digest}  {target}\n", stderr="", timed_out=False)

        if cmd.startswith("test -f "):
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

        # Backup prune shell script after verified readback
        if "Cookies.bak." in cmd or "for " in cmd:
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

        return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)


class _FakeRemoteCookieWithStdin(_FakeRemoteCookieBase):
    def __init__(
        self,
        remote_path: str,
        initial_bytes: bytes,
        *,
        mode: str = "ok",
    ) -> None:
        super().__init__(remote_path, initial_bytes)
        self.mode = mode
        self.stdin_calls: list[tuple[str, bytes, float]] = []

    def write_bytes_stdin(
        self,
        remote_path: str,
        data: bytes,
        timeout: float = 20.0,
    ) -> CommandResult:
        self.stdin_calls.append((remote_path, bytes(data), timeout))
        if self.mode == "raise":
            self.files[remote_path] = b"corrupted-partial"
            raise OSError("broken pipe")
        if self.mode == "nonzero":
            self.files[remote_path] = b"corrupted-partial"
            return CommandResult(returncode=1, stdout="", stderr="disk full", timed_out=False)
        if self.mode == "timeout":
            self.files[remote_path] = b"corrupted-partial"
            return CommandResult(returncode=-1, stdout="", stderr="timed out", timed_out=True)
        self.files[remote_path] = bytes(data)
        return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)


class _MinimalNonMockBackend(PrivilegeBackend):
    name = "root"
    can_force_stop = True
    can_read_proc = True
    can_access_appdata = True

    def run_shell(self, command: str, timeout: float = 15.0) -> CommandResult:
        return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

    def capture_screencap_png(self, timeout: float = 10.0) -> Optional[bytes]:
        return _make_sample_png()


class LazyInitAndCliTests(unittest.TestCase):
    def test_lazy_init_does_not_import_heavy_submodules(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR)
        code = (
            "import json, sys, potato_rejoin; "
            "mods = sorted(m for m in sys.modules if m.startswith('potato_rejoin')); "
            "print(json.dumps({'version': potato_rejoin.__version__, 'mods': mods}))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=True,
        )
        data = json.loads(proc.stdout.strip())
        self.assertEqual(data["version"], potato_rejoin.__version__)
        self.assertEqual(data["mods"], ["potato_rejoin"])

    def test_all_exports_resolve_and_unknown_raises(self) -> None:
        self.assertGreaterEqual(len(potato_rejoin.__all__), 80)
        dir_names = set(dir(potato_rejoin))
        for name in potato_rejoin.__all__:
            self.assertIn(name, dir_names)
            val = getattr(potato_rejoin, name)
            self.assertIsNotNone(val, f"Expected non-None export for {name}")
        with self.assertRaises(AttributeError):
            getattr(potato_rejoin, "__definitely_missing_export__")

    def test_cli_version_loads_only_lightweight_modules(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR)
        code = (
            "import io, json, sys; from contextlib import redirect_stdout; "
            "from potato_rejoin import cli; "
            "buf = io.StringIO()\n"
            "with redirect_stdout(buf):\n"
            "    try:\n"
            "        cli.main(['--version'])\n"
            "    except SystemExit as exc:\n"
            "        rc = exc.code\n"
            "    else:\n"
            "        rc = 0\n"
            "mods = sorted(m for m in sys.modules if m.startswith('potato_rejoin'))\n"
            "print(json.dumps({'rc': rc, 'out': buf.getvalue().strip(), 'mods': mods}))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=True,
        )
        data = json.loads(proc.stdout.strip())
        self.assertEqual(data["rc"], 0)
        self.assertIn(potato_rejoin.__version__, data["out"])
        for heavy in (
            "potato_rejoin.termux_menu",
            "potato_rejoin.backends",
            "potato_rejoin.engine",
            "potato_rejoin.server",
            "potato_rejoin.cookie_vault",
        ):
            self.assertNotIn(heavy, data["mods"])

    def test_cli_prompt_menu_paste_strip(self) -> None:
        cases = [
            ("\x1b[200~  42  \x1b[201~", "", "42"),
            ("\x1b[200~hello~", "", "hello"),
            ("^[[200~abc^[[201~", "", "abc"),
            ("\ufeff\x1b[31m  token_123 \x1b[0m", "", "token_123"),
            ("\x1b[200~   \x1b[201~", "fallback", "fallback"),
            ("~", "", "~"),
            ("\x1b[200~~", "", ""),
            ("\x1b[200~~\x1b[201~", "", "~"),
        ]
        for raw, default, expected in cases:
            with self.subTest(raw=raw, default=default):
                with mock.patch("builtins.input", return_value=raw), redirect_stdout(io.StringIO()):
                    self.assertEqual(cli._prompt_menu("Prompt", default=default), expected)


class WriteBytesStdinContractTests(unittest.TestCase):
    def test_root_backend_signature_and_su_invocation(self) -> None:
        sig = inspect.signature(RootBackend.write_bytes_stdin)
        params = list(sig.parameters.values())
        self.assertEqual([p.name for p in params], ["self", "remote_path", "data", "timeout"])
        self.assertEqual(params[3].default, 20.0)

        backend = RootBackend(su_path="/system/bin/su")
        payload = b"\x00SQLite format 3\xff"
        captured: dict[str, Any] = {}

        def _fake_exec(argv: list[str], data: bytes, *, timeout: float = 20.0) -> CommandResult:
            captured["argv"] = list(argv)
            captured["data"] = data
            captured["timeout"] = timeout
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

        with (
            mock.patch("potato_rejoin.backends._is_effective_root", return_value=False),
            mock.patch("potato_rejoin.backends._exec_argv_stdin", side_effect=_fake_exec),
        ):
            res = backend.write_bytes_stdin(
                "/data/data/com.roblox.client/app_webview/Default/Cookies",
                payload,
                timeout=20.0,
            )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(captured["argv"][:2], ["/system/bin/su", "-c"])
        self.assertIn("cat > ", captured["argv"][2])
        self.assertIn("mv -f ", captured["argv"][2])
        self.assertIn("rm -f ", captured["argv"][2])
        self.assertEqual(captured["data"], payload)
        self.assertEqual(captured["timeout"], 20.0)

        with self.assertRaises(TypeError):
            backend.write_bytes_stdin("/data/local/tmp/x", "not-bytes")  # type: ignore[arg-type]

    def test_root_backend_effective_root_atomic_write(self) -> None:
        backend = RootBackend(su_path="/system/bin/su")
        with tempfile.TemporaryDirectory(prefix="potato_root_wb_") as td:
            target = Path(td) / "sub" / "Cookies"
            with mock.patch("potato_rejoin.backends._is_effective_root", return_value=True):
                res = backend.write_bytes_stdin(str(target), b"atomic-bytes-123", timeout=5.0)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(target.read_bytes(), b"atomic-bytes-123")
            leftovers = [p.name for p in target.parent.iterdir() if ".tmp." in p.name]
            self.assertEqual(leftovers, [])

    def test_cookie_vault_uses_write_bytes_stdin_fast_path(self) -> None:
        remote = "/data/data/com.roblox.client/app_webview/Default/Cookies"
        with tempfile.TemporaryDirectory(prefix="potato_cv_fast_") as td:
            db = Path(td) / "Cookies"
            _make_minimal_cookie_db(db, "old-val")
            initial = db.read_bytes()

        backend = _FakeRemoteCookieWithStdin(remote, initial, mode="ok")

        def _transform(local_db: Path) -> str:
            conn = sqlite3.connect(str(local_db))
            try:
                conn.execute("UPDATE cookies SET value = ?", ("new-val-fast",))
                conn.commit()
            finally:
                conn.close()
            return "updated"

        _, _, _, _, out = cookie_vault._run_android_cookie_sqlite_op(
            "com.roblox.client",
            backend,
            remote,
            _transform,
            op_label="test-fast",
        )
        self.assertEqual(out, "updated")
        self.assertEqual(len(backend.stdin_calls), 1)
        call_path, call_bytes, call_timeout = backend.stdin_calls[0]
        self.assertEqual(call_path, remote)
        self.assertEqual(call_timeout, 20.0)
        self.assertEqual(backend.files[remote], call_bytes)
        self.assertFalse(any("printf '%s'" in c for c in backend.shell_cmds))
        self.assertFalse(any("base64 -d " in c for c in backend.shell_cmds))

    def test_cookie_vault_restores_backup_on_write_bytes_stdin_failures(self) -> None:
        remote = "/data/data/com.roblox.client/app_webview/Default/Cookies"
        with tempfile.TemporaryDirectory(prefix="potato_cv_fail_") as td:
            db = Path(td) / "Cookies"
            _make_minimal_cookie_db(db, "orig-val")
            initial = db.read_bytes()

        for mode in ("nonzero", "timeout", "raise"):
            with self.subTest(mode=mode):
                backend = _FakeRemoteCookieWithStdin(remote, initial, mode=mode)
                with self.assertRaises(RuntimeError) as ctx:
                    cookie_vault._run_android_cookie_sqlite_op(
                        "com.roblox.client",
                        backend,
                        remote,
                        lambda p: p.write_bytes(b"mutated-db-bytes"),
                        op_label=f"test-{mode}",
                    )
                self.assertIn("restored from", str(ctx.exception))
                self.assertEqual(backend.files[remote], initial)

    def test_cookie_vault_shell_fallback_and_restore(self) -> None:
        remote = "/data/data/com.roblox.client/app_webview/Default/Cookies"
        with tempfile.TemporaryDirectory(prefix="potato_cv_fb_") as td:
            db = Path(td) / "Cookies"
            _make_minimal_cookie_db(db, "orig-fallback")
            initial = db.read_bytes()

        backend_ok = _FakeRemoteCookieBase(remote, initial)
        cookie_vault._run_android_cookie_sqlite_op(
            "com.roblox.client",
            backend_ok,
            remote,
            lambda p: p.write_bytes(b"fallback-updated-bytes"),
            op_label="test-fb-ok",
        )
        self.assertEqual(backend_ok.files[remote], b"fallback-updated-bytes")
        self.assertTrue(any("base64 -d " in c for c in backend_ok.shell_cmds))

        backend_err = _FakeRemoteCookieBase(remote, initial)
        backend_err.fail_base64_decode = True
        with self.assertRaises(RuntimeError) as ctx:
            cookie_vault._run_android_cookie_sqlite_op(
                "com.roblox.client",
                backend_err,
                remote,
                lambda p: p.write_bytes(b"should-rollback"),
                op_label="test-fb-fail",
            )
        self.assertIn("restored from", str(ctx.exception))
        self.assertEqual(backend_err.files[remote], initial)
        self.assertFalse(any(".tmp." in k for k in backend_err.files))


class DashboardAndEngineTtlTests(unittest.TestCase):
    def test_single_flight_screencap_and_ttl_cache(self) -> None:
        png = _make_sample_png(24, 16, (10, 200, 30, 255))
        entered = threading.Event()
        release = threading.Event()
        call_count = 0
        count_lock = threading.Lock()

        def _provider() -> bytes:
            nonlocal call_count
            with count_lock:
                call_count += 1
            entered.set()
            release.wait(timeout=3.0)
            return png

        state = DashboardState(screencap_provider=_provider, screencap_cache_ttl_sec=0.0)
        results: list[tuple[Any, ...]] = []
        res_lock = threading.Lock()

        def _worker() -> None:
            r = state._capture_screencap_and_analysis()
            with res_lock:
                results.append(r)

        threads = [threading.Thread(target=_worker) for _ in range(4)]
        threads[0].start()
        self.assertTrue(entered.wait(timeout=2.0))
        for t in threads[1:]:
            t.start()
        time.sleep(0.05)
        release.set()
        for t in threads:
            t.join(timeout=3.0)

        self.assertEqual(call_count, 1)
        self.assertEqual(len(results), 4)
        for r_png, r_err, r_analysis, r_an_err in results:
            self.assertEqual(r_png, png)
            self.assertIsNone(r_err)
            self.assertIsInstance(r_analysis, dict)
            self.assertIsNone(r_an_err)

        # With ttl=0.0, a sequential call captures again.
        state._capture_screencap_and_analysis()
        self.assertEqual(call_count, 2)

        # With ttl=2.0, repeated calls reuse cache.
        state.screencap_cache_ttl_sec = 2.0
        state._capture_screencap_and_analysis()
        state._capture_screencap_and_analysis()
        self.assertEqual(call_count, 3)

    def test_engine_sets_screencap_ttl_only_for_non_mock_backend(self) -> None:
        cfg = default_example_config()
        mock_srv = PotatoDashboardServer(host="127.0.0.1", port=0)
        self.assertEqual(mock_srv.state.screencap_cache_ttl_sec, 0.0)
        mock_srv.start()
        try:
            WatchdogEngine(cfg, backend=MockBackend(), dashboard_server=mock_srv)
            self.assertEqual(mock_srv.state.screencap_cache_ttl_sec, 0.0)
        finally:
            mock_srv.stop()

        real_srv = PotatoDashboardServer(host="127.0.0.1", port=0)
        real_srv.start()
        try:
            WatchdogEngine(cfg, backend=_MinimalNonMockBackend(), dashboard_server=real_srv)
            self.assertEqual(real_srv.state.screencap_cache_ttl_sec, 2.0)
        finally:
            real_srv.stop()

        custom_srv = PotatoDashboardServer(host="127.0.0.1", port=0, screencap_cache_ttl_sec=5.0)
        custom_srv.start()
        try:
            WatchdogEngine(cfg, backend=_MinimalNonMockBackend(), dashboard_server=custom_srv)
            self.assertEqual(custom_srv.state.screencap_cache_ttl_sec, 5.0)
        finally:
            custom_srv.stop()

    def test_screencap_analysis_header_and_html_gzip(self) -> None:
        png = _make_sample_png(32, 24, (40, 120, 220, 255))
        srv = PotatoDashboardServer(
            host="127.0.0.1",
            port=0,
            screencap_provider=lambda: png,
            screencap_cache_ttl_sec=2.0,
        )
        srv.start()
        try:
            with urllib.request.urlopen(f"{srv.base_url}/api/screencap", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read()
                self.assertEqual(body, png)
                hdr_raw = resp.headers.get("X-Potato-Screen-Analysis")
                self.assertIsNotNone(hdr_raw)
                assert hdr_raw is not None
                self.assertLessEqual(len(hdr_raw), 4096)
                hdr_json = json.loads(hdr_raw)
                self.assertTrue(hdr_json["ok"])
                self.assertIn("modal_detected", hdr_json)
                self.assertIn("black_or_blank", hdr_json)

            with urllib.request.urlopen(f"{srv.base_url}/api/screencap/analyze", timeout=5) as resp:
                analyze_json = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(hdr_json, analyze_json)

            req_plain = urllib.request.Request(f"{srv.base_url}/", headers={"Accept-Encoding": "identity"})
            with urllib.request.urlopen(req_plain, timeout=5) as resp:
                self.assertIsNone(resp.headers.get("Content-Encoding"))
                raw_html = resp.read()

            req_q0 = urllib.request.Request(f"{srv.base_url}/", headers={"Accept-Encoding": "gzip;q=0"})
            with urllib.request.urlopen(req_q0, timeout=5) as resp:
                self.assertIsNone(resp.headers.get("Content-Encoding"))
                self.assertEqual(resp.read(), raw_html)

            req_gz = urllib.request.Request(f"{srv.base_url}/", headers={"Accept-Encoding": "gzip, deflate"})
            with urllib.request.urlopen(req_gz, timeout=5) as resp:
                self.assertEqual(resp.headers.get("Content-Encoding"), "gzip")
                self.assertIn("Accept-Encoding", resp.headers.get("Vary", ""))
                gz_body = resp.read()
            self.assertLess(len(gz_body), len(raw_html))
            self.assertEqual(gzip.decompress(gz_body), raw_html)
        finally:
            srv.stop()


class ConfigAndHeartbeatTests(unittest.TestCase):
    def test_save_config_skips_write_when_bytes_identical(self) -> None:
        cfg = default_example_config()
        with tempfile.TemporaryDirectory(prefix="potato_cfg_skip_") as td:
            path = Path(td) / "config.json"
            save_config(cfg, path)
            first_bytes = path.read_bytes()
            self.assertNotIn(b"\r", first_bytes)
            self.assertTrue(first_bytes.endswith(b"\n"))

            with (
                mock.patch("potato_rejoin.config.os.fsync", side_effect=AssertionError("should skip fsync")),
                mock.patch("potato_rejoin.config.os.replace", side_effect=AssertionError("should skip replace")),
            ):
                save_config(cfg, path)

            cfg.tool_name = "Potato Rejoin Updated"
            save_config(cfg, path)
            reloaded = load_config(path)
            self.assertEqual(reloaded.tool_name, "Potato Rejoin Updated")

    def test_heartbeat_store_max_buckets_lru_preserves_registered(self) -> None:
        with self.assertRaises(ValueError):
            HeartbeatStore(max_buckets=-1)
        with self.assertRaises(ValueError):
            HeartbeatStore(max_buckets=True)  # type: ignore[arg-type]

        reg = AccountProfile(
            id="reg-1",
            name="Registered",
            package_name="com.roblox.client",
            place_id=12345,
        )
        store = HeartbeatStore(accounts=[reg], max_buckets=3)
        store.record_heartbeat(HeartbeatPayload(timestamp=100.0, account_id="unreg-a", source="http"))
        store.record_heartbeat(HeartbeatPayload(timestamp=101.0, account_id="unreg-b", source="http"))
        # Touch unreg-a so unreg-b becomes the oldest unregistered bucket
        store.record_heartbeat(HeartbeatPayload(timestamp=102.0, account_id="unreg-a", source="http"))
        store.record_heartbeat(HeartbeatPayload(timestamp=103.0, account_id="unreg-c", source="http"))

        self.assertEqual(len(store._buckets), 3)
        self.assertIn("reg-1", store._buckets)
        self.assertIn("unreg-a", store._buckets)
        self.assertIn("unreg-c", store._buckets)
        self.assertNotIn("unreg-b", store._buckets)

        store.record_heartbeat(HeartbeatPayload(timestamp=104.0, account_id="unreg-d", source="http"))
        self.assertEqual(len(store._buckets), 3)
        self.assertIn("reg-1", store._buckets)
        self.assertNotIn("unreg-a", store._buckets)

    def test_local_heartbeat_mtime_cache_hit_isolation_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="potato_hb_cache_") as td:
            hb_path = Path(td) / "potato_heartbeat_101.json"
            hb_path.write_text(
                json.dumps({"accountId": "acc-1", "userId": 101, "ts": 1000.0, "fps": 30.0}),
                encoding="utf-8",
            )
            r1 = read_workspace_heartbeat(hb_path, now=1005.0)
            self.assertTrue(r1.ok)
            assert r1.payload is not None
            self.assertEqual(r1.payload.fps, 30.0)
            self.assertEqual(r1.payload.received_at, 1005.0)
            # Mutate returned payload to confirm cache copy isolation
            r1.payload.fps = 999.0

            with mock.patch("builtins.open", side_effect=AssertionError("should hit local mtime cache")):
                r2 = read_workspace_heartbeat(hb_path, now=1010.0)
            self.assertTrue(r2.ok)
            assert r2.payload is not None
            self.assertEqual(r2.payload.fps, 30.0)
            self.assertEqual(r2.payload.received_at, 1010.0)

            # Change size/content -> cache miss & fresh parse
            hb_path.write_text(
                json.dumps({"accountId": "acc-1", "userId": 101, "ts": 1020.0, "fps": 55.5, "extra": "changed"}),
                encoding="utf-8",
            )
            r3 = read_workspace_heartbeat(hb_path, now=1025.0)
            self.assertTrue(r3.ok)
            assert r3.payload is not None
            self.assertEqual(r3.payload.fps, 55.5)

            # Deleting file evicts cache cleanly
            hb_path.unlink()
            r4 = read_workspace_heartbeat(hb_path, now=1030.0)
            self.assertFalse(r4.ok)
            self.assertTrue(r4.missing)


class ScreenDetectorAndEngineTests(unittest.TestCase):
    def test_screen_detector_digest_parity(self) -> None:
        frame_a = _make_sample_png(32, 24, (15, 45, 95, 255))
        # Different PNG bytes (tEXt-like change? vary zlib via distinct object copying same RGBA pixels)
        frame_a_copy = bytes(frame_a)
        frame_b = _make_sample_png(32, 24, (16, 45, 95, 255))

        out_digest: list[tuple[int, int, bytes]] = []
        res_a_dig, dig_a = _analyze_roblox_screen_with_digest(frame_a, out_digest=out_digest)
        res_a_ref = analyze_roblox_screen(frame_a)
        self.assertEqual(res_a_dig, res_a_ref)
        self.assertEqual(out_digest, [dig_a])
        self.assertEqual(dig_a[0], 32)
        self.assertEqual(dig_a[1], 24)
        self.assertEqual(len(dig_a[2]), 16)
        self.assertFalse(res_a_dig.frozen_frame)

        res_same_dig, dig_same = _analyze_roblox_screen_with_digest(frame_a_copy, prev_digest=dig_a)
        res_same_ref = analyze_roblox_screen(frame_a_copy, prev_png_bytes=frame_a)
        self.assertEqual(res_same_dig, res_same_ref)
        self.assertEqual(dig_same, dig_a)
        self.assertTrue(res_same_dig.frozen_frame)

        res_diff_dig, dig_b = _analyze_roblox_screen_with_digest(frame_b, prev_digest=dig_a)
        res_diff_ref = analyze_roblox_screen(frame_b, prev_png_bytes=frame_a)
        self.assertEqual(res_diff_dig, res_diff_ref)
        self.assertNotEqual(dig_b, dig_a)
        self.assertFalse(res_diff_dig.frozen_frame)

    def test_diff_logcat_lines_matches_naive_oracle(self) -> None:
        cases = [
            ([], []),
            ([], ["a", "b"]),
            (["a", "b"], []),
            (["a", "b"], ["a", "b"]),
            (["a", "b"], ["a", "b", "c", "d"]),
            (["a", "b", "c"], ["b", "c", "d", "e"]),
            (["a", "b", "a", "b"], ["a", "b", "c"]),
            (["x", "a", "a", "b"], ["a", "a", "b", "a"]),
            (["a", "a", "a", "a"], ["a", "a", "a", "b"]),
            (["a", "a", "b", "a", "a"], ["a", "a", "b", "a", "c"]),
            (["1", "2", "3"], ["4", "5"]),
            (["1", "2", "3", "4", "5"], ["4", "5"]),
            (["1", "2", "3", "4", "5"], ["3", "4", "6"]),
        ]
        for prev_lines, curr_lines in cases:
            with self.subTest(prev=prev_lines, curr=curr_lines):
                self.assertEqual(
                    _diff_logcat_lines(prev_lines, curr_lines),
                    _naive_diff_logcat(prev_lines, curr_lines),
                )

    def test_engine_find_tracker_keyword_only_and_cookie_verify_path(self) -> None:
        acc = AccountProfile(
            id="acc-main",
            name="Main",
            package_name="com.roblox.client",
            place_id=2753915549,
        )
        cfg = PotatoConfig(accounts=[acc], backend_mode=BackendMode.MOCK)
        engine = WatchdogEngine(cfg, backend=MockBackend())

        t_by_id = engine._find_tracker(account_id="acc-main")
        self.assertIsNotNone(t_by_id)
        assert t_by_id is not None
        self.assertEqual(t_by_id.profile.id, "acc-main")
        self.assertIs(engine._find_tracker(package_name="com.roblox.client"), t_by_id)
        self.assertIsNone(engine._find_tracker(account_id="missing"))
        with self.assertRaises(TypeError):
            engine._find_tracker("acc-main")  # type: ignore[misc]

        decision = RecoveryDecision(
            action=RecoveryAction.CHECK_COOKIE_AUTH,
            should_rejoin=False,
            reason="error 610",
            error_code=610,
        )
        # tracker=None exercises `_find_tracker(account_id=acc.id)` cleanly without TypeError
        result = engine._maybe_verify_or_inject_cookie(acc, decision, None, tracker=None, error_code=610)
        self.assertEqual(result, "Error 610 auth check failed: no cookie configured")


class TermuxMenuLoopCacheTests(unittest.TestCase):
    def test_shouko_menu_loop_caches_env_magisk_and_config_until_invalidated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="potato_menu_cache_") as td:
            cfg_path = Path(td) / "config.json"
            save_config(default_example_config(), cfg_path)

            fake_report = EnvironmentReport(
                platform_system="Linux",
                machine="aarch64",
                is_android=True,
                is_termux=True,
                termux_prefix="/data/data/com.termux/files/usr",
                termux_apk_release="F_DROID",
                termux_playstore_warning=False,
                binaries={"su": "/sbin/su"},
                has_su=True,
                has_rish=False,
                has_adb=False,
                has_termux_am=False,
                has_termux_wake_lock=False,
                root_available=False,
                shizuku_available=False,
                adb_available=False,
                adb_serial=None,
                rish_path=None,
                recommended_mode=BackendMode.TERMUX_BASIC,
            )
            detect_calls = 0
            magisk_calls = 0
            load_calls = 0
            real_load = termux_menu.load_config

            def _fake_detect(*, probe: bool = False, **kwargs: Any) -> EnvironmentReport:
                nonlocal detect_calls
                detect_calls += 1
                return fake_report

            def _fake_magisk(report: Any, *, probed: bool = True) -> Optional[str]:
                nonlocal magisk_calls
                magisk_calls += 1
                return None

            def _counting_load(p: str | Path) -> PotatoConfig:
                nonlocal load_calls
                load_calls += 1
                return real_load(p)

            fake_cli = mock.MagicMock()
            fake_cli.detect_environment = _fake_detect
            fake_cli._menu_print = lambda *a, **kw: None
            # Two invalid choices -> 3 total loop redraws before exit "0"
            prompts = iter(["99", "99", "0"])
            fake_cli._prompt_menu = lambda *a, **kw: next(prompts)

            with (
                mock.patch.object(termux_menu, "detect_magisk_permission_warning", side_effect=_fake_magisk),
                mock.patch.object(termux_menu, "load_config", side_effect=_counting_load),
            ):
                rc = termux_menu.run_shouko_menu(str(cfg_path), cli_mod=fake_cli)
            self.assertEqual(rc, 0)
            self.assertEqual(detect_calls, 1)
            self.assertEqual(magisk_calls, 1)
            self.assertEqual(load_calls, 1)

            # TTL expiry triggers fresh probe inside _get_cached_menu_env
            env_cache: dict[str, Any] = {}
            fake_clock = [100.0]
            with (
                mock.patch.object(termux_menu, "detect_magisk_permission_warning", side_effect=_fake_magisk),
                mock.patch.object(termux_menu.time, "monotonic", side_effect=lambda: fake_clock[0]),
            ):
                termux_menu._get_cached_menu_env(fake_cli, env_cache, ttl_sec=60.0)
                fake_clock[0] = 130.0
                termux_menu._get_cached_menu_env(fake_cli, env_cache, ttl_sec=60.0)
                self.assertEqual(detect_calls, 2)
                fake_clock[0] = 161.0
                termux_menu._get_cached_menu_env(fake_cli, env_cache, ttl_sec=60.0)
                self.assertEqual(detect_calls, 3)

            # Direct detect_magisk_permission_warning stays uncached globally
            su_proc = subprocess.CompletedProcess(args=["/sbin/su", "-c", "id"], returncode=0, stdout="uid=0(root)\n", stderr="")
            with mock.patch.object(termux_menu.subprocess, "run", return_value=su_proc) as run_mock:
                self.assertIsNone(termux_menu.detect_magisk_permission_warning(fake_report, probed=False))
                self.assertIsNone(termux_menu.detect_magisk_permission_warning(fake_report, probed=False))
                self.assertEqual(run_mock.call_count, 2)

            # Passing precomputed magisk_warning & width avoids re-probing in build_menu_status_header
            cfg_cache: dict[str, Any] = {}
            with (
                mock.patch.object(
                    termux_menu,
                    "detect_magisk_permission_warning",
                    side_effect=AssertionError("should not re-probe when magisk_warning supplied"),
                ),
                mock.patch.object(termux_menu, "load_config", side_effect=_counting_load),
            ):
                before_loads = load_calls
                termux_menu.build_menu_status_header(
                    str(cfg_path),
                    probe=False,
                    cli_mod=fake_cli,
                    env_report=fake_report,
                    include_magisk_warning=True,
                    magisk_warning="Grant Root in Magisk",
                    width=100,
                    config_cache=cfg_cache,
                )
                termux_menu.build_menu_status_header(
                    str(cfg_path),
                    probe=False,
                    cli_mod=fake_cli,
                    env_report=fake_report,
                    include_magisk_warning=True,
                    magisk_warning="Grant Root in Magisk",
                    width=100,
                    config_cache=cfg_cache,
                )
                self.assertEqual(load_calls - before_loads, 1)


class PackagingAndSetupTests(unittest.TestCase):
    def test_lua_bridge_copies_byte_identical_and_lf(self) -> None:
        src_luau = (REPO_ROOT / "lua" / "potato_bridge.luau").read_bytes()
        pkg_luau = (REPO_ROOT / "src" / "potato_rejoin" / "data" / "potato_bridge.luau").read_bytes()
        self.assertEqual(src_luau, pkg_luau)
        self.assertNotIn(b"\r", src_luau)

    def test_build_zipapp_reproducible_deterministic_sha256(self) -> None:
        expected_bridge = (REPO_ROOT / "lua" / "potato_bridge.luau").read_bytes()
        with tempfile.TemporaryDirectory(prefix="potato_repro_pyz_") as td:
            pyz1 = build_zipapp_mod.build_zipapp(Path(td) / "a.pyz", project_root=REPO_ROOT)
            time.sleep(0.05)
            pyz2 = build_zipapp_mod.build_zipapp(Path(td) / "b.pyz", project_root=REPO_ROOT)
            b1 = pyz1.read_bytes()
            b2 = pyz2.read_bytes()
            self.assertEqual(len(b1), len(b2))
            self.assertEqual(hashlib.sha256(b1).hexdigest(), hashlib.sha256(b2).hexdigest())
            self.assertTrue(b1.startswith(b"#!/usr/bin/env python3\n"))

            with zipfile.ZipFile(pyz1, "r") as zf:
                infos = zf.infolist()
                names = [i.filename for i in infos]
                self.assertEqual(names, sorted(names))
                self.assertIn("__main__.py", names)
                self.assertIn("potato_rejoin/data/potato_bridge.luau", names)
                for info in infos:
                    self.assertFalse(info.is_dir(), f"Unexpected dir entry: {info.filename}")
                    self.assertNotIn("__pycache__", info.filename)
                    self.assertFalse(info.filename.endswith((".pyc", ".pyo")))
                    self.assertEqual(info.date_time, (2025, 1, 1, 0, 0, 0))
                    self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
                self.assertEqual(zf.read("potato_rejoin/data/potato_bridge.luau"), expected_bridge)

    def test_setup_sh_fast_path_force_pkg_and_cmp_skip(self) -> None:
        setup_path = REPO_ROOT / "setup.sh"
        raw = setup_path.read_bytes()
        self.assertNotIn(b"\r", raw)
        text = raw.decode("utf-8")
        self.assertIn("--force-pkg)", text)
        self.assertIn("skipping pkg install (pass --force-pkg to force)", text)
        self.assertIn('cmp -s "$pyz_target" "$dl_pyz"', text)
        self.assertIn('cmp -s "$shouko_tmp" "$shouko_shim"', text)

        sh_bin = _find_posix_sh()
        if sh_bin is None:
            return

        syn = subprocess.run([sh_bin, "-n", str(setup_path)], capture_output=True, text=True, timeout=15)
        self.assertEqual(syn.returncode, 0, syn.stderr)

        with tempfile.TemporaryDirectory(prefix="potato_setup_smoke_") as td:
            td_p = Path(td)
            fake_home = td_p / "home"
            fake_dl = td_p / "download"
            fake_prefix = td_p / "com.termux" / "files" / "usr"
            fake_bin = fake_prefix / "bin"
            fake_home.mkdir(parents=True)
            fake_dl.mkdir(parents=True)
            fake_bin.mkdir(parents=True)

            pkg_log = td_p / "pkg_called.log"
            py_exe_posix = Path(sys.executable).as_posix()
            pkg_log_posix = pkg_log.as_posix()

            # Stubs simulating a healthy Termux runtime (python >= 3.10 + curl + openssl + tsu + pkg)
            for name, body in {
                "python": f'#!/bin/sh\nexec "{py_exe_posix}" "$@"\n',
                "curl": "#!/bin/sh\necho 'curl 8.0.0'\nexit 0\n",
                "openssl": "#!/bin/sh\necho 'OpenSSL 3.0.0'\nexit 0\n",
                "tsu": "#!/bin/sh\nexit 0\n",
                "pkg": f'#!/bin/sh\necho "$*" >> "{pkg_log_posix}"\nexit 0\n',
            }.items():
                stub = fake_bin / name
                stub.write_bytes(body.encode("utf-8"))
                os.chmod(stub, 0o755)

            local_pyz = build_zipapp_mod.build_zipapp(td_p / "source.pyz", project_root=REPO_ROOT)

            env = dict(os.environ)
            env["HOME"] = fake_home.as_posix()
            env["PREFIX"] = fake_prefix.as_posix()
            env["TERMUX_VERSION"] = "0.118.1"
            sh_dir = str(Path(sh_bin).parent)
            env["PATH"] = f"{fake_bin}{os.pathsep}{sh_dir}"

            base_args = [
                sh_bin,
                setup_path.as_posix(),
                "--local-pyz",
                local_pyz.as_posix(),
                "--download-dir",
                fake_dl.as_posix(),
                "--skip-storage",
                "--no-launch",
            ]
            # Run 1: healthy runtime skips pkg and installs pyz + shouko.py
            r1 = subprocess.run(base_args, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r1.returncode, 0, f"stdout={r1.stdout}\nstderr={r1.stderr}")
            self.assertIn("skipping pkg install", r1.stdout)
            self.assertFalse(
                pkg_log.exists(),
                f"pkg should not be invoked when runtime probe is healthy; log={pkg_log.read_text(encoding='utf-8') if pkg_log.exists() else ''}",
            )
            self.assertTrue((fake_dl / "potato-rejoin.pyz").is_file())
            self.assertTrue((fake_dl / "shouko.py").is_file())

            # Run 2: unchanged artifacts hit cmp -s fast path for both files
            r2 = subprocess.run(base_args, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r2.returncode, 0, f"stdout={r2.stdout}\nstderr={r2.stderr}")
            self.assertEqual(r2.stdout.count("[OK] Up-to-date"), 2, r2.stdout)
            self.assertFalse(pkg_log.exists())

            # Run 3: --force-pkg bypasses healthy probe and invokes pkg
            r3 = subprocess.run(base_args + ["--force-pkg"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r3.returncode, 0, f"stdout={r3.stdout}\nstderr={r3.stderr}")
            self.assertNotIn("skipping pkg install", r3.stdout)
            self.assertTrue(pkg_log.is_file(), "--force-pkg must invoke pkg even when runtime is healthy")
            pkg_calls = pkg_log.read_text(encoding="utf-8")
            self.assertIn("update -y", pkg_calls)
            self.assertIn("python curl openssl", pkg_calls)


if __name__ == "__main__":
    unittest.main()
