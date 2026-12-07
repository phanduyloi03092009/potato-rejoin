"""Comprehensive regression suite covering the parallel audit fix wave and Simple UX."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request
import zlib

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from potato_rejoin import backends, cli, run_simple_menu, termux_menu
from potato_rejoin.backends import (
    CommandResult,
    MockBackend,
    TermuxNonRootBackend,
    _is_termux_su_stub,
    _iter_su_candidates,
    _normalize_intent_result,
    _probe_su_candidate,
    detect_environment,
)
from potato_rejoin.config import load_config
from potato_rejoin.engine import WatchdogEngine
from potato_rejoin.heartbeat import HeartbeatStore
from potato_rejoin.models import (
    AccountProfile,
    BackendMode,
    HeartbeatPayload,
    JoinMode,
    PotatoConfig,
    WebhookConfig,
)
from potato_rejoin.roblox_api import PresenceInfo, PresenceType
from potato_rejoin.screen_detector import _decode_png_rgb_pure, _png_chunk, analyze_roblox_screen
from potato_rejoin.server import DashboardState, PotatoDashboardServer
from potato_rejoin.setup_wizard import auto_setup_config
from potato_rejoin.webhook import DiscordWebhookNotifier, _scrub_webhook_secrets

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_TERMUX_STUB_SU = "/data/data/com.termux/files/usr/bin/su"
_TERMUX_TSU = "/data/data/com.termux/files/usr/bin/tsu"


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text)


def _make_fake_termux_basic_backend(
    packages: list[str],
    *,
    start_results: list[CommandResult] | None = None,
) -> MockBackend:
    """Create a deterministic MockBackend behaving like `termux_basic` (`can_read_proc=False`)."""

    class _FakeTermuxBasicBackend(MockBackend):
        name = "termux_basic"
        can_read_proc = False
        can_force_stop = False
        can_read_logcat = False
        can_access_appdata = False

        def __init__(self, pkgs: list[str], results: list[CommandResult] | None) -> None:
            super().__init__(installed_packages=pkgs)
            self._queued_results = list(results) if results is not None else []
            self.launched_packages: list[str] = []

        def start_intent(self, args) -> CommandResult:  # type: ignore[override]
            tokens = list(args) if not isinstance(args, str) else args.split()
            pkg = None
            for idx, tok in enumerate(tokens):
                if tok == "-p" and idx + 1 < len(tokens):
                    pkg = tokens[idx + 1]
                    break
            if pkg:
                self.launched_packages.append(pkg)
            if self._queued_results:
                return self._queued_results.pop(0)
            return CommandResult(returncode=0, stdout="Starting: Intent { act=android.intent.action.VIEW }", stderr="")

    return _FakeTermuxBasicBackend(packages, start_results)


def _make_shared_delta_backend(packages: list[str], shared_ws: str) -> MockBackend:
    """MockBackend exposing *packages* (workspace discovery is patched in test)."""
    _ = shared_ws
    return MockBackend(installed_packages=packages)


class TestB1CloudPhoneSuStubSkipping(unittest.TestCase):
    """B1: Termux `su` stub detection, Cloud Phone diagnostics, and fallback modes."""

    def test_termux_su_stub_vs_tsu_and_real_elf(self) -> None:
        self.assertFalse(_is_termux_su_stub(_TERMUX_TSU))
        self.assertFalse(_is_termux_su_stub("/system/xbin/su"))

        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "com.termux" / "files" / "usr"
            bin_dir = prefix / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            stub = bin_dir / "su"
            stub.write_text("#!/bin/sh\necho 'No su program found on this device.' >&2\nexit 1\n", encoding="utf-8")
            tsu = bin_dir / "tsu"
            tsu.write_text("#!/bin/sh\nexec /sbin/su \"$@\"\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"PREFIX": str(prefix)}, clear=False):
                self.assertTrue(_is_termux_su_stub(str(stub)))
                self.assertFalse(_is_termux_su_stub(str(tsu)))

                stub.write_bytes(b"\x7fELF" + b"\x00" * 64)
                self.assertFalse(_is_termux_su_stub(str(stub)))

    def test_detect_environment_only_termux_stub_reports_no_su_no_denied_note(self) -> None:
        def _fake_which(name: str):
            return _TERMUX_STUB_SU if name == "su" else None

        def _fake_exec(argv, timeout=2.5, **_kwargs):
            return CommandResult(
                returncode=1,
                stdout="",
                stderr="No su program found on this device. Termux does not supply tools for rooting.",
            )

        with (
            mock.patch.dict(
                os.environ,
                {"TERMUX_VERSION": "0.118.0", "PREFIX": "/data/data/com.termux/files/usr"},
                clear=False,
            ),
            mock.patch.object(backends, "_is_effective_root", return_value=False),
            mock.patch.object(backends, "_su_candidate_exists", return_value=False),
            mock.patch.object(backends.shutil, "which", side_effect=_fake_which),
            mock.patch.object(backends, "_resolve_adb_binary", return_value=None),
            mock.patch.object(backends, "_resolve_rish_binary", return_value=None),
            mock.patch.object(backends, "_exec_argv", side_effect=_fake_exec),
        ):
            report = detect_environment(probe=True)

        self.assertFalse(report.has_su)
        self.assertFalse(report.root_available)
        self.assertIsNone(report.binaries.get("su"))
        joined = " | ".join(report.notes).lower()
        self.assertNotIn("denied", joined)
        self.assertIn("no su program found", joined)
        self.assertIn("cloud phone", joined)

    def test_iter_candidates_demotes_stub_and_detects_real_fallback(self) -> None:
        real_su = "/system/xbin/su"

        def _fake_which(name: str):
            if name == "su":
                return _TERMUX_STUB_SU
            if name == "tsu":
                return _TERMUX_TSU
            return None

        with (
            mock.patch.object(backends.shutil, "which", side_effect=_fake_which),
            mock.patch.object(backends, "_su_candidate_exists", side_effect=lambda p: p == real_su),
        ):
            cands = _iter_su_candidates()

        self.assertEqual(cands[0], _TERMUX_TSU)
        self.assertIn(real_su, cands)
        self.assertEqual(cands[-1], _TERMUX_STUB_SU)

        def _fake_exec(argv, timeout=2.5, **_kwargs):
            if argv[0] == real_su:
                return CommandResult(returncode=0, stdout="uid=0(root) gid=0(root)\n", stderr="")
            return CommandResult(returncode=1, stdout="", stderr="No su program found")

        with (
            mock.patch.dict(
                os.environ,
                {"TERMUX_VERSION": "0.118.0", "PREFIX": "/data/data/com.termux/files/usr"},
                clear=False,
            ),
            mock.patch.object(backends, "_is_effective_root", return_value=False),
            mock.patch.object(backends, "_su_candidate_exists", side_effect=lambda p: p == real_su),
            mock.patch.object(backends.shutil, "which", side_effect=lambda n: _TERMUX_STUB_SU if n == "su" else None),
            mock.patch.object(backends, "_resolve_adb_binary", return_value=None),
            mock.patch.object(backends, "_resolve_rish_binary", return_value=None),
            mock.patch.object(backends, "_exec_argv", side_effect=_fake_exec),
        ):
            report = detect_environment(probe=True)

        self.assertTrue(report.has_su)
        self.assertTrue(report.root_available)
        self.assertEqual(report.binaries.get("su"), real_su)

    def test_probe_su_magisk_applet_and_aosp_uid0_fallback(self) -> None:
        calls: list[list[str]] = []

        def _magisk_exec(argv, timeout=2.5, **_kwargs):
            calls.append(list(argv))
            return CommandResult(returncode=0, stdout="uid=0(root)\n", stderr="")

        with mock.patch.object(backends, "_exec_argv", side_effect=_magisk_exec):
            ok, mode, _ = _probe_su_candidate("/sbin/magisk")
        self.assertTrue(ok)
        self.assertEqual(mode, "magisk_su_c")
        self.assertEqual(calls[0], ["/sbin/magisk", "su", "-c", "id"])

        aosp_calls: list[list[str]] = []

        def _aosp_exec(argv, timeout=2.5, **_kwargs):
            aosp_calls.append(list(argv))
            if argv == ["/system/xbin/su", "-c", "id"]:
                return CommandResult(returncode=1, stdout="", stderr="su: invalid option -- c")
            if argv == ["/system/xbin/su", "0", "sh", "-c", "id"]:
                return CommandResult(returncode=0, stdout="uid=0(root)\n", stderr="")
            return CommandResult(returncode=1, stdout="", stderr="unexpected")

        with mock.patch.object(backends, "_exec_argv", side_effect=_aosp_exec):
            ok2, mode2, _ = _probe_su_candidate("/system/xbin/su")
        self.assertTrue(ok2)
        self.assertEqual(mode2, "aosp_uid0")
        self.assertEqual(
            aosp_calls,
            [
                ["/system/xbin/su", "-c", "id"],
                ["/system/xbin/su", "0", "sh", "-c", "id"],
            ],
        )


class TestB2TermuxNonRootStartIntent(unittest.TestCase):
    """B2: Socket retry, system am/cmd fallbacks, clone isolation, and silent rc=0 error detection."""

    def test_socket_error_retries_once_and_succeeds(self) -> None:
        backend = TermuxNonRootBackend(termux_am_path="termux-am")
        seen: list[list[str]] = []

        def _fake_exec(argv, timeout=10.0, **_kwargs):
            seen.append(list(argv))
            if len(seen) == 1:
                return CommandResult(returncode=1, stdout="", stderr="Could not connect to socket")
            return CommandResult(returncode=0, stdout="Starting: Intent { }", stderr="")

        with (
            mock.patch.object(backends.time, "sleep") as sleep_mock,
            mock.patch.object(backends.shutil, "which", return_value=None),
            mock.patch.object(backends, "_exec_argv", side_effect=_fake_exec),
        ):
            res = backend.start_intent(
                ["am", "start", "-a", "android.intent.action.VIEW", "-d", "roblox://experiences/start?placeId=1", "-p", "com.roblox.client"]
            )

        self.assertTrue(res.ok)
        self.assertEqual(len(seen), 2)
        sleep_mock.assert_called_once_with(0.25)

    def test_fallbacks_to_system_am_and_cmd_and_never_uses_open_url_with_package(self) -> None:
        backend = TermuxNonRootBackend(termux_am_path="termux-am")
        seen_am: list[tuple[list[str], dict | None]] = []

        def _exec_system_am_ok(argv, timeout=10.0, env=None):
            seen_am.append((list(argv), env))
            if argv[0] == "/system/bin/am":
                return CommandResult(returncode=0, stdout="Starting: Intent { }", stderr="")
            return CommandResult(returncode=1, stdout="", stderr="Could not connect to socket")

        with (
            mock.patch.dict(os.environ, {"LD_PRELOAD": "/fake/libtermux-exec.so", "LD_LIBRARY_PATH": "/fake/lib"}, clear=False),
            mock.patch.object(backends.time, "sleep"),
            mock.patch.object(backends.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}" if n == "termux-open-url" else None),
            mock.patch.object(backends, "_call_exec_argv", side_effect=_exec_system_am_ok),
        ):
            res = backend.start_intent(
                ["am", "start", "-a", "android.intent.action.VIEW", "-d", "roblox://experiences/start?placeId=1", "-p", "zam.deltb"]
            )

        self.assertTrue(res.ok)
        self.assertEqual(seen_am[-1][0][0], "/system/bin/am")
        sanitized_env = seen_am[-1][1]
        self.assertIsNotNone(sanitized_env)
        assert sanitized_env is not None
        self.assertNotIn("LD_PRELOAD", sanitized_env)
        self.assertNotIn("LD_LIBRARY_PATH", sanitized_env)
        self.assertIn("ANDROID_ROOT", sanitized_env)
        self.assertIn("ANDROID_DATA", sanitized_env)

        # Fail both termux-am and /system/bin/am -> succeeds via /system/bin/cmd activity start-activity
        seen_cmd: list[list[str]] = []

        def _exec_cmd_ok(argv, timeout=10.0, env=None):
            seen_cmd.append(list(argv))
            if argv[:3] == ["/system/bin/cmd", "activity", "start-activity"]:
                return CommandResult(returncode=0, stdout="Status: ok", stderr="")
            return CommandResult(returncode=1, stdout="", stderr="Could not connect to socket")

        with (
            mock.patch.object(backends.time, "sleep"),
            mock.patch.object(backends.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}" if n == "termux-open-url" else None),
            mock.patch.object(backends, "_call_exec_argv", side_effect=_exec_cmd_ok),
        ):
            res2 = backend.start_intent(
                ["am", "start", "-a", "android.intent.action.VIEW", "-d", "roblox://experiences/start?placeId=1", "-p", "zam.deltb"]
            )
        self.assertTrue(res2.ok)
        self.assertEqual(seen_cmd[-1][:3], ["/system/bin/cmd", "activity", "start-activity"])

        # Fail ALL with -p present -> termux-open-url must NEVER be invoked
        seen_all_fail: list[list[str]] = []

        def _exec_all_fail(argv, timeout=10.0, env=None):
            seen_all_fail.append(list(argv))
            return CommandResult(returncode=1, stdout="", stderr="Could not connect to socket")

        with (
            mock.patch.object(backends.time, "sleep"),
            mock.patch.object(backends.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}" if n in ("termux-open-url", "termux-open") else None),
            mock.patch.object(backends, "_call_exec_argv", side_effect=_exec_all_fail),
        ):
            res3 = backend.start_intent(
                ["am", "start", "-a", "android.intent.action.VIEW", "-d", "roblox://experiences/start?placeId=1", "-p", "zam.deltb"]
            )
        self.assertFalse(res3.ok)
        self.assertFalse(any("termux-open" in argv[0] for argv in seen_all_fail))

    def test_silent_rc0_error_text_and_bad_shlex_syntax(self) -> None:
        for msg in (
            "Error: Activity not started, unable to resolve Intent",
            "android.content.ActivityNotFoundException: No Activity found",
            "java.lang.SecurityException: Permission Denial: starting Intent",
            "Could not connect to socket /data/data/com.termux/files/apps/am.sock",
        ):
            raw = CommandResult(returncode=0, stdout=msg, stderr="")
            norm = _normalize_intent_result(raw)
            self.assertEqual(norm.returncode, 1, msg=msg)
            self.assertIn(msg.split()[0], norm.stderr)

        backend = TermuxNonRootBackend(termux_am_path="termux-am")
        bad_res = backend.start_intent('am start -d "unterminated')
        self.assertEqual(bad_res.returncode, 1)
        self.assertIn("Invalid intent command syntax", bad_res.stderr)


class TestEngine202AndTermuxBasic(unittest.TestCase):
    """Engine #202 failed launch tracking and termux_basic (`can_read_proc=False`) lifecycle."""

    def test_failed_launch_stays_error_no_last_launch_ts_stdout_fallback_and_breaker(self) -> None:
        now_mono = 1000.0
        now_wall = 1_700_000_000.0

        def _mono() -> float:
            return now_mono

        def _wall() -> float:
            return now_wall

        backend = _make_fake_termux_basic_backend(
            ["com.roblox.client"],
            start_results=[
                CommandResult(returncode=1, stdout="Error: Activity not started (stdout only)", stderr=""),
                CommandResult(returncode=1, stdout="Error: Second failure stdout", stderr=""),
            ],
        )
        cfg = PotatoConfig(
            backend_mode=BackendMode.TERMUX_BASIC,
            launch_stagger_sec=0.0,
            startup_grace_sec=30.0,
            accounts=[
                AccountProfile(
                    id="acc1",
                    name="Acc 1",
                    package_name="com.roblox.client",
                    place_id=2753915549,
                    heartbeat_timeout_sec=60.0,
                    max_rejoins_per_hour=2,
                )
            ],
        )
        engine = WatchdogEngine(
            cfg,
            backend=backend,
            clock=_wall,
            monotonic_clock=_mono,
            sleeper=lambda _s: None,
        )

        # First tick: launch fails with stdout-only error -> state="error", never "launching"
        engine.run_once()
        st = engine.get_account_statuses()[0]
        self.assertEqual(st.state, "error")
        self.assertIsNone(st.last_launch_ts)
        self.assertEqual(st.total_rejoins, 1)
        self.assertEqual(st.rejoins_last_hour, 1)
        self.assertIn("Activity not started (stdout only)", st.last_error_message or "")
        self.assertFalse(st.halted)

        # During backoff (5s later): stays "error" and does not relaunch yet
        now_mono += 5.0
        now_wall += 5.0
        engine.run_once()
        st = engine.get_account_statuses()[0]
        self.assertEqual(st.state, "error")
        self.assertIsNone(st.last_launch_ts)
        self.assertEqual(len(backend.launched_packages), 1)

        # Past backoff (15s later): retries, hits 2nd failure -> trips max_rejoins_per_hour=2 -> halted
        now_mono += 15.0
        now_wall += 15.0
        engine.run_once()
        st = engine.get_account_statuses()[0]
        self.assertTrue(st.halted)
        self.assertEqual(st.state, "halted")
        self.assertEqual(st.total_rejoins, 2)
        self.assertEqual(st.rejoins_last_hour, 2)
        self.assertIsNone(st.last_launch_ts)
        self.assertIn("circuit breaker", (st.halt_reason or "").lower())

    def test_termux_basic_sequential_autolaunch_honest_states_promotion_and_stale_rejoin(self) -> None:
        now_mono = 500.0
        now_wall = 1_700_001_000.0

        def _mono() -> float:
            return now_mono

        def _wall() -> float:
            return now_wall

        backend = _make_fake_termux_basic_backend(["com.roblox.client", "zam.deltb"])
        cfg = PotatoConfig(
            backend_mode=BackendMode.TERMUX_BASIC,
            launch_stagger_sec=0.0,
            startup_grace_sec=20.0,
            accounts=[
                AccountProfile(
                    id="acc1",
                    name="Acc 1",
                    package_name="com.roblox.client",
                    user_id=101,
                    place_id=2753915549,
                    heartbeat_timeout_sec=30.0,
                    max_rejoins_per_hour=10,
                ),
                AccountProfile(
                    id="acc2",
                    name="Acc 2",
                    package_name="zam.deltb",
                    user_id=202,
                    place_id=2753915549,
                    cookie_env_or_ref="env:POTATO_TEST_PRESENCE_CK",
                    heartbeat_timeout_sec=30.0,
                    max_rejoins_per_hour=10,
                ),
            ],
        )

        class _FakePresenceClient:
            def __init__(self) -> None:
                self.mapping: dict[int, PresenceInfo] = {}

            def get_presences(self, user_ids, cookie=""):
                return {uid: self.mapping[uid] for uid in user_ids if uid in self.mapping}

        presence_client = _FakePresenceClient()
        hb_store = HeartbeatStore(cfg.accounts)
        fake_cookie = "_|WARNING:-DO-NOT-SHARE-THIS.|_" + ("A" * 80)
        with mock.patch.dict(os.environ, {"POTATO_TEST_PRESENCE_CK": fake_cookie}, clear=False):
            engine = WatchdogEngine(
                cfg,
                backend=backend,
                heartbeat_store=hb_store,
                presence_client=presence_client,
                clock=_wall,
                monotonic_clock=_mono,
                sleeper=lambda _s: None,
            )

            # Tick 1: sequentially auto-launches both clones -> "launching", healthy=0
            engine.run_once()
            self.assertEqual(backend.launched_packages, ["com.roblox.client", "zam.deltb"])
            snap1 = engine.get_status_snapshot()
            self.assertEqual(snap1["summary"]["healthy"], 0)
            states1 = {a["account_id"]: a["state"] for a in snap1["accounts"]}
            self.assertEqual(states1, {"acc1": "launching", "acc2": "launching"})

            # Tick 2 (after 20s startup grace, no heartbeat/presence): honest "awaiting_hb", healthy=0
            now_mono += 25.0
            now_wall += 25.0
            engine.run_once()
            snap2 = engine.get_status_snapshot()
            self.assertEqual(snap2["summary"]["healthy"], 0)
            states2 = {a["account_id"]: a["state"] for a in snap2["accounts"]}
            self.assertEqual(states2, {"acc1": "awaiting_hb", "acc2": "awaiting_hb"})

            # Tick 3 (advance >= check_interval_sec=15s so presence client is polled):
            # promote acc1 via fresh post-launch heartbeat, acc2 via IN_GAME Presence
            now_mono += 16.0
            now_wall += 16.0
            hb_store.record_heartbeat(
                HeartbeatPayload(
                    account_id="acc1",
                    package_name="com.roblox.client",
                    user_id=101,
                    place_id=2753915549,
                    timestamp=now_wall,
                    fps=60.0,
                    source="http",
                    received_at=now_wall,
                )
            )
            presence_client.mapping[202] = PresenceInfo(
                user_id=202,
                presence_type=PresenceType.IN_GAME,
                last_location="Playing",
                place_id=2753915549,
                root_place_id=2753915549,
                game_id="job-202",
                universe_id=994732206,
                last_online=None,
                location_hidden=False,
                raw={"userId": 202, "userPresenceType": 2, "placeId": 2753915549, "gameId": "job-202"},
            )
            engine.run_once()
            snap3 = engine.get_status_snapshot()
            states3 = {a["account_id"]: a["state"] for a in snap3["accounts"]}
            self.assertEqual(states3, {"acc1": "running", "acc2": "running"})
            self.assertEqual(snap3["summary"]["healthy"], 2)

            # Tick 4: advance past heartbeat_timeout_sec (30s) without updating acc1 -> auto-rejoins acc1
            now_mono += 40.0
            now_wall += 40.0
            launches_before = backend.launched_packages.count("com.roblox.client")
            engine.run_once()
            self.assertEqual(backend.launched_packages.count("com.roblox.client"), launches_before + 1)
            st_acc1 = {s.account_id: s for s in engine.get_account_statuses()}["acc1"]
            self.assertEqual(st_acc1.total_rejoins, 1)


class TestSharedDeltaWorkspaceRouting(unittest.TestCase):
    """Shared `Delta/Workspace` assignment, anti-hijack, 1-to-1 binding, and multi-file eval."""

    def test_auto_setup_assigns_single_shared_delta_workspace_to_all_5_clones(self) -> None:
        clones = [
            "com.roblox.client",
            "zam.deltb",
            "zam.deltc",
            "zam.deltd",
            "zam.delte",
        ]
        shared_ws = "/sdcard/Delta/Workspace"
        backend = _make_shared_delta_backend(clones, shared_ws)
        with mock.patch(
            "potato_rejoin.setup_wizard.discover_executor_paths",
            return_value=[
                {
                    "executor": "Delta",
                    "workspace": shared_ws,
                    "autoexecute": "/sdcard/Delta/Autoexecute",
                    "scoped_storage": False,
                    "package_name": None,
                }
            ],
        ):
            cfg, _summary = auto_setup_config(backend, default_place_id=2753915549)

        self.assertEqual(len(cfg.accounts), 5)
        for acc in cfg.accounts:
            self.assertEqual(acc.executor_workspace, shared_ws)
            self.assertFalse(acc.require_heartbeat)

    def test_multifile_evaluate_account_and_anti_hijack_and_unambiguous_1to1_binding(self) -> None:
        now_wall = 1_700_002_000.0
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            (ws / "potato_heartbeat_1001.json").write_text(
                json.dumps({"userId": 1001, "username": "Alpha", "placeId": 2753915549, "timestamp": now_wall, "fps": 55.0}),
                encoding="utf-8",
            )
            (ws / "potato_heartbeat_2002.json").write_text(
                json.dumps({"userId": 2002, "username": "Beta", "placeId": 2753915549, "timestamp": now_wall, "fps": 30.0}),
                encoding="utf-8",
            )

            acc_a = AccountProfile(
                id="acc-a", name="A", package_name="zam.deltb", user_id=1001, executor_workspace=str(ws), place_id=2753915549
            )
            acc_b = AccountProfile(
                id="acc-b", name="B", package_name="zam.deltc", user_id=2002, executor_workspace=str(ws), place_id=2753915549
            )
            store = HeartbeatStore([acc_a, acc_b])
            ev_a = store.evaluate_account(acc_a, now=now_wall + 1.0, poll_workspace=True)
            ev_b = store.evaluate_account(acc_b, now=now_wall + 1.0, poll_workspace=True)
            self.assertTrue(ev_a.healthy)
            self.assertTrue(ev_b.healthy)
            self.assertEqual(ev_a.payload.user_id if ev_a.payload else None, 1001)
            self.assertEqual(ev_b.payload.user_id if ev_b.payload else None, 2002)

            # Anti-hijack: two unbound clones sharing one workspace must NOT steal each other's file
            unbound_1 = AccountProfile(
                id="u1", name="U1", package_name="zam.deltb", executor_workspace=str(ws), place_id=2753915549
            )
            unbound_2 = AccountProfile(
                id="u2", name="U2", package_name="zam.deltc", executor_workspace=str(ws), place_id=2753915549
            )
            store_u = HeartbeatStore([unbound_1, unbound_2])
            ev_u1 = store_u.evaluate_account(unbound_1, now=now_wall + 1.0, poll_workspace=True)
            ev_u2 = store_u.evaluate_account(unbound_2, now=now_wall + 1.0, poll_workspace=True)
            self.assertFalse(ev_u1.healthy)
            self.assertFalse(ev_u2.healthy)

            # Unambiguous 1-to-1 binding in engine: 2 clones share ws_single, clone 2 is paused,
            # so only 1 unbound clone is awaiting first heartbeat -> 1 new post-launch UID binds cleanly.
            ws_single = Path(tmp) / "DeltaSingle" / "Workspace"
            ws_single.mkdir(parents=True, exist_ok=True)
            solo_acc = AccountProfile(
                id="solo",
                name="Solo",
                package_name="zam.deltb",
                executor_workspace=str(ws_single),
                place_id=2753915549,
            )
            peer_acc = AccountProfile(
                id="peer",
                name="Peer",
                package_name="zam.deltc",
                executor_workspace=str(ws_single),
                place_id=2753915549,
            )

            class _LocalTermuxBasicBackend(TermuxNonRootBackend):
                def __init__(self) -> None:
                    super().__init__(termux_am_path="termux-am")
                    self.launched: list[str] = []

                def start_intent(self, args) -> CommandResult:  # type: ignore[override]
                    self.launched.append(str(args))
                    return CommandResult(returncode=0, stdout="Starting: Intent { }", stderr="")

            mono = 100.0
            wall = now_wall
            local_backend = _LocalTermuxBasicBackend()
            engine = WatchdogEngine(
                PotatoConfig(
                    backend_mode=BackendMode.TERMUX_BASIC,
                    launch_stagger_sec=0.0,
                    startup_grace_sec=10.0,
                    accounts=[solo_acc, peer_acc],
                ),
                backend=local_backend,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )
            engine._trackers["peer"].status.paused = True
            engine.run_once()
            mono += 2.0
            wall += 2.0
            (ws_single / "potato_heartbeat_9009.json").write_text(
                json.dumps({"userId": 9009, "username": "SoloUser", "placeId": 2753915549, "timestamp": wall, "fps": 60.0}),
                encoding="utf-8",
            )
            engine.run_once()
            st_solo = {s.account_id: s for s in engine.get_account_statuses()}["solo"]
            self.assertEqual(st_solo.state, "running")
            self.assertEqual(engine.heartbeat_store._uid_to_account.get(9009), "solo")
            # Already-bound UID cannot be hijacked by another enabled account
            self.assertFalse(engine.heartbeat_store.bind_identity_to_account("peer", user_id=9009))

            # Ambiguous 2-concurrent-unbound clones must NOT guess arrival order
            ws_ambig = Path(tmp) / "DeltaAmbig" / "Workspace"
            ws_ambig.mkdir(parents=True, exist_ok=True)
            ambig_engine = WatchdogEngine(
                PotatoConfig(
                    backend_mode=BackendMode.TERMUX_BASIC,
                    launch_stagger_sec=0.0,
                    startup_grace_sec=10.0,
                    accounts=[
                        AccountProfile(id="a1", name="A1", package_name="zam.deltb", executor_workspace=str(ws_ambig), place_id=2753915549),
                        AccountProfile(id="a2", name="A2", package_name="zam.deltc", executor_workspace=str(ws_ambig), place_id=2753915549),
                    ],
                ),
                backend=_LocalTermuxBasicBackend(),
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )
            ambig_engine.run_once()
            # C1 gates initial launch to 1 unbound shared-workspace clone until the bind window
            # expires; advance past min(max(startup_grace_sec, 30), 60) so both clones are
            # concurrently awaiting their first heartbeat before verifying anti-hijack refusal.
            self.assertIsNotNone(ambig_engine._trackers["a1"].last_launch_ts)
            self.assertIsNone(ambig_engine._trackers["a2"].last_launch_ts)
            mono += 31.0
            wall += 31.0
            ambig_engine.run_once()
            self.assertIsNotNone(ambig_engine._trackers["a2"].last_launch_ts)
            mono += 2.0
            wall += 2.0
            (ws_ambig / "potato_heartbeat_7007.json").write_text(
                json.dumps({"userId": 7007, "username": "WhoAmI", "placeId": 2753915549, "timestamp": wall, "fps": 60.0}),
                encoding="utf-8",
            )
            ambig_engine.run_once()
            self.assertNotIn(7007, ambig_engine.heartbeat_store._uid_to_account)
            self.assertEqual(ambig_engine.get_status_snapshot()["summary"]["healthy"], 0)


class TestDashboardServerSafety(unittest.TestCase):
    """Unstarted stop(), non-ASCII Bearer auth, and NaN/Infinity JSON rejection."""

    def test_unstarted_stop_completes_quickly(self) -> None:
        server = PotatoDashboardServer(host="127.0.0.1", port=0)
        t0 = time.perf_counter()
        server.stop()
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 2.0)

    def test_non_ascii_bearer_auth_no_typeerror_and_rejects_nan_infinity(self) -> None:
        state = DashboardState(auth_token="secret-token")
        self.assertFalse(state.check_bearer_auth("Bearer \xe9"))
        self.assertFalse(state.check_bearer_auth("Bearer secret-\xe9"))
        self.assertTrue(state.check_bearer_auth("Bearer secret-token"))

        server = PotatoDashboardServer(host="127.0.0.1", port=0, auth_token="secret-token")
        server.start(background=True)
        try:
            base = f"http://127.0.0.1:{server.port}"
            # Non-ASCII Bearer header over HTTP returns 401 (no 500/TypeError)
            req_auth = urllib.request.Request(
                f"{base}/api/control",
                data=b'{"action":"pause","account_id":"a1"}',
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer \xe9",
                },
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_auth:
                urllib.request.urlopen(req_auth, timeout=3.0)
            self.assertEqual(ctx_auth.exception.code, 401)
            ctx_auth.exception.close()

            # NaN and Infinity rejected with HTTP 400
            for bad_body in (
                b'{"account_id":"a1","fps":NaN,"timestamp":1}',
                b'{"account_id":"a1","fps":Infinity,"timestamp":1}',
                b'{"account_id":"a1","fps":-Infinity,"timestamp":1}',
            ):
                req_nan = urllib.request.Request(
                    f"{base}/api/heartbeat",
                    data=bad_body,
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bearer secret-token",
                    },
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_nan:
                    urllib.request.urlopen(req_nan, timeout=3.0)
                self.assertEqual(ctx_nan.exception.code, 400)
                ctx_nan.exception.close()
        finally:
            server.stop()


class TestTuiWidthSweep(unittest.TestCase):
    """TUI width sweep cols=24..160 produces zero lines exceeding cols."""

    def test_render_tui_snapshot_zero_overflows_24_to_160(self) -> None:
        snapshot = {
            "tool_name": "Potato Rejoin VeryLongTitleCheck",
            "backend_mode": "termux_basic",
            "uptime_sec": 98765.0,
            "tick_count": 123456,
            "system_ram_percent": 78.45,
            "summary": {
                "total_accounts": 4,
                "healthy": 1,
                "rejoining": 1,
                "paused": 0,
                "halted": 0,
            },
            "accounts": [
                {
                    "account_id": "acc-delta-very-long-1",
                    "package_name": "com.roblox.client.vnggames.extra",
                    "state": "running",
                    "pid": 1234567,
                    "cpu_percent": 123.4,
                    "memory_pss_kb": 1536000,
                    "fps": 60.0,
                    "heartbeat_age_sec": 3.2,
                    "rejoins_last_hour": 2,
                    "total_rejoins": 15,
                    "last_action": "monitor",
                },
                {
                    "account_id": "acc-2",
                    "package_name": "zam.deltb",
                    "state": "awaiting_hb",
                    "pid": None,
                    "heartbeat_age_sec": None,
                    "rejoins_last_hour": 0,
                    "total_rejoins": 0,
                    "last_action": "rejoin_same",
                },
                {
                    "account_id": "acc-3",
                    "package_name": "zam.deltc",
                    "state": "launching",
                    "pid": 4321,
                    "rejoins_last_hour": 1,
                    "total_rejoins": 1,
                    "last_action": "open_all_tabs",
                },
                {
                    "account_id": "acc-4",
                    "package_name": "zam.deltd",
                    "state": "error",
                    "pid": None,
                    "last_error_code": 277,
                    "last_error_message": "Could not connect to socket /data/data/com.termux/files/apps/am.sock very long diagnostic message",
                    "rejoins_last_hour": 5,
                    "total_rejoins": 99,
                },
            ],
            "unmatched_heartbeats": [
                {"key": "user:999888777", "user_id": 999888777, "username": "LongUnmatchedName", "age_sec": 2.0}
            ],
            "events": [
                {"account_id": "acc-4", "kind": "launch_failed", "message": "Very long error message " * 5},
                {"account_id": "acc-1", "kind": "rejoin", "message": "Recovered cleanly after disconnect 277"},
            ],
        }
        dash_url = "http://127.0.0.1:8787/?token=superlongdashboardurlparameter1234567890"
        overflows: list[tuple[int, int, str]] = []
        for cols in range(24, 161):
            with mock.patch.dict(os.environ, {"POTATO_TUI_WIDTH": str(cols)}, clear=False):
                rendered = cli.render_tui_snapshot(snapshot, dashboard_url=dash_url, use_ansi=True)
            for raw_line in rendered.splitlines():
                plain = _strip_ansi(raw_line)
                if len(plain) > cols:
                    overflows.append((cols, len(plain), plain))
            if cols in (85, 89, 103, 119):
                self.assertIn("+", _strip_ansi(rendered), msg=f"Expected compact box at cols={cols}")
            if cols in (120, 140):
                self.assertIn("LAST ACTION/ERR", _strip_ansi(rendered), msg=f"Expected wide table at cols={cols}")

        self.assertEqual(overflows, [], msg=f"Found TUI overflows: {overflows[:5]}")


class TestAutoSetupUrlAndSimpleMenu(unittest.TestCase):
    """URL case preservation, scheme-less URLs, prefix typo split, and 6-option Simple Menu."""

    def test_detect_target_url_case_schemeless_and_prefix_typo_split(self) -> None:
        det_share = cli._detect_target_from_url("www.roblox.com/share?code=AbCd1234&type=Server")
        self.assertIsNotNone(det_share)
        assert det_share is not None
        self.assertEqual(det_share["join_mode"], "share_link")
        self.assertEqual(det_share["share_code"], "AbCd1234")
        self.assertEqual(det_share["place_id"], 0)

        det_vip = cli._detect_target_from_url(
            "roblox.com/games/2753915549/Blox-Fruits?privateServerLinkCode=XyZ987AbC"
        )
        self.assertIsNotNone(det_vip)
        assert det_vip is not None
        self.assertEqual(det_vip["join_mode"], "private_server_link")
        self.assertEqual(det_vip["place_id"], 2753915549)
        self.assertEqual(det_vip["private_server_code"], "XyZ987AbC")

        prefixes, hint = cli._split_package_prefixes("com.roblox.zam.delt")
        self.assertEqual(prefixes, ["com.roblox", "zam.delt"])
        self.assertIsNotNone(hint)

        clean_prefixes, clean_hint = cli._split_package_prefixes("com.roblox,zam.delt")
        self.assertEqual(clean_prefixes, ["com.roblox", "zam.delt"])
        self.assertIsNone(clean_hint)

    def test_auto_setup_interactive_preserves_code_case_in_placeid_and_join_mode_prompts(self) -> None:
        class _FakeTty(io.StringIO):
            def isatty(self) -> bool:
                return True

        url_mixed = "https://www.roblox.com/share?code=AbCd1234&type=Server"
        with tempfile.TemporaryDirectory() as tmp:
            out_place = Path(tmp) / "from_place.json"
            answers_place = iter([url_mixed, "n"])
            with (
                mock.patch.object(sys, "stdin", _FakeTty()),
                mock.patch.object(cli, "_prompt_with_default", side_effect=lambda _p, _d="": next(answers_place)),
                mock.patch("sys.stdout", new_callable=io.StringIO),
            ):
                rc1 = cli.main(["auto-setup", "--mock", "--output", str(out_place), "--force"])
            self.assertEqual(rc1, 0)
            cfg1 = load_config(out_place)
            self.assertEqual(cfg1.accounts[0].join_mode, JoinMode.SHARE_LINK)
            self.assertEqual(cfg1.accounts[0].share_code, "AbCd1234")
            self.assertEqual(cfg1.accounts[0].place_id, 0)

            out_mode = Path(tmp) / "from_mode.json"
            answers_mode = iter(["2753915549", "www.roblox.com/share?code=AbCd1234&type=Server", "n"])
            with (
                mock.patch.object(sys, "stdin", _FakeTty()),
                mock.patch.object(cli, "_prompt_with_default", side_effect=lambda _p, _d="": next(answers_mode)),
                mock.patch("sys.stdout", new_callable=io.StringIO),
            ):
                rc2 = cli.main(["auto-setup", "--mock", "--output", str(out_mode), "--force"])
            self.assertEqual(rc2, 0)
            cfg2 = load_config(out_mode)
            self.assertEqual(cfg2.accounts[0].join_mode, JoinMode.SHARE_LINK)
            self.assertEqual(cfg2.accounts[0].share_code, "AbCd1234")

    def test_simple_menu_6_options_zero_wrap_at_36_and_44_cols_and_cli_registration(self) -> None:
        parser = cli.build_parser()
        ns_simple = parser.parse_args(["simple"])
        self.assertEqual(ns_simple.command, "simple")
        ns_target = parser.parse_args(["simple", "www.roblox.com/share?code=AbCd1234&type=Server"])
        self.assertEqual(ns_target.target, "www.roblox.com/share?code=AbCd1234&type=Server")
        ns_ez = parser.parse_args(["ez"])
        self.assertEqual(ns_ez.command, "ez")

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "missing.json"
            for width in (36, 44):
                buf = io.StringIO()
                with (
                    mock.patch.object(termux_menu, "get_responsive_menu_width", return_value=width),
                    mock.patch.object(termux_menu, "_get_cached_menu_env", return_value=(None, None, False)),
                    mock.patch.object(termux_menu, "_prompt", return_value="0"),
                    mock.patch.object(termux_menu, "_print", side_effect=lambda _c, s="": buf.write(f"{s}\n")),
                ):
                    rc = run_simple_menu(cfg_path, mock=True)
                self.assertEqual(rc, 0)
                lines = [_strip_ansi(ln) for ln in buf.getvalue().splitlines()]
                overflows = [(len(ln), ln) for ln in lines if len(ln) > width]
                self.assertEqual(overflows, [], msg=f"Simple menu overflowed width={width}: {overflows}")
                rendered_text = "\n".join(lines)
                for digit in ("1.", "2.", "3.", "4.", "5.", "6."):
                    self.assertIn(digit, rendered_text, msg=f"Missing option {digit} at width={width}")
                self.assertIn("a.", rendered_text)
                self.assertIn("s.", rendered_text)
                self.assertIn("0.", rendered_text)


class TestLuauParitySetupShScreenAndWebhook(unittest.TestCase):
    """Luau byte parity, setup.sh POSIX safety, bounded PNG inflate, and webhook scrubbing."""

    def test_luau_bridge_byte_parity_and_pure_lf(self) -> None:
        src_luau = (REPO_ROOT / "lua" / "potato_bridge.luau").read_bytes()
        pkg_luau = (REPO_ROOT / "src" / "potato_rejoin" / "data" / "potato_bridge.luau").read_bytes()
        self.assertEqual(src_luau, pkg_luau)
        self.assertEqual(hashlib.sha256(src_luau).hexdigest(), hashlib.sha256(pkg_luau).hexdigest())
        self.assertNotIn(b"\r", src_luau)

    def test_setup_sh_no_raw_bash_source_and_posix_sh_syntax(self) -> None:
        setup_path = REPO_ROOT / "setup.sh"
        raw = setup_path.read_bytes()
        self.assertNotIn(b"\r", raw)
        lines = raw.decode("utf-8").splitlines()
        bash_source_lines = [
            (idx + 1, ln.strip()) for idx, ln in enumerate(lines) if "BASH_SOURCE" in ln and not ln.strip().startswith("#")
        ]
        for lineno, content in bash_source_lines:
            self.assertIn(
                "eval '",
                content,
                msg=f"setup.sh:{lineno} uses raw BASH_SOURCE outside single-quoted eval guard: {content}",
            )
            window = "\n".join(lines[max(0, lineno - 4) : lineno])
            self.assertIn(
                "BASH_VERSION",
                window,
                msg=f"setup.sh:{lineno} BASH_SOURCE eval missing BASH_VERSION guard",
            )

        sh_bin = Path(r"C:\Users\Potato\w64devkit\bin\sh.EXE")
        sh_cmd = str(sh_bin) if sh_bin.is_file() else shutil.which("sh")
        if sh_cmd:
            proc = subprocess.run(
                [sh_cmd, "-n", str(setup_path)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"sh -n setup.sh failed: {proc.stderr}")

    def test_screen_detector_rejects_png_zlib_bomb_bounded(self) -> None:
        # 1x1 RGB PNG expects only 4 bytes (1 filter byte + 3 RGB bytes), feed a 16 MiB zero bomb
        bomb_compressed = zlib.compress(b"\x00" * (16 * 1024 * 1024), level=9)
        with self.assertRaises(ValueError) as ctx_pure:
            _decode_png_rgb_pure(1, 1, 2, [bomb_compressed])
        self.assertIn("exceeds expected", str(ctx_pure.exception).lower())

        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
        bomb_png = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", bomb_compressed)
            + _png_chunk(b"IEND", b"")
        )
        with mock.patch("potato_rejoin.screen_detector._PIL_IMAGE", None):
            with self.assertRaises(ValueError):
                analyze_roblox_screen(bomb_png)

    def test_webhook_invalid_ipv6_never_raises_and_scrubs_token(self) -> None:
        secret_tok = "SUPER_SECRET_WEBHOOK_TOKEN_987654321"
        bad_ipv6_url = f"https://[bad::ipv6/api/webhooks/123456789/{secret_tok}"
        notifier = DiscordWebhookNotifier(WebhookConfig(enabled=True, url=bad_ipv6_url, min_interval_sec=0.0))
        res = notifier.send_embed(title="Test", description="Hello")
        self.assertFalse(res.sent)
        self.assertNotIn(secret_tok, res.error or "")

        valid_url = f"https://discord.com/api/webhooks/123456789/{secret_tok}"
        notifier_ok = DiscordWebhookNotifier(WebhookConfig(enabled=True, url=valid_url, min_interval_sec=0.0))
        with mock.patch(
            "potato_rejoin.webhook.urllib.request.urlopen",
            side_effect=urllib.error.URLError(f"boom calling {valid_url}"),
        ):
            res_err = notifier_ok.send_embed(title="Test", description="Err")
        self.assertFalse(res_err.sent)
        self.assertNotIn(secret_tok, res_err.error or "")
        self.assertNotIn(secret_tok, _scrub_webhook_secrets(f"failed: {valid_url}", valid_url))


if __name__ == "__main__":
    unittest.main()
