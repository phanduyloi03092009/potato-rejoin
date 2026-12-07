"""Deterministic post-launch rejoin regression tests covering #238-#241."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
from typing import Any, Optional, Sequence
import unittest
from unittest import mock
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from potato_rejoin import backends as backends_mod
from potato_rejoin import cli, termux_menu
from potato_rejoin.backends import (
    CommandResult,
    EnvironmentReport,
    MockBackend,
    PrivilegeBackend,
    RootBackend,
    ShizukuBackend,
    TermuxNonRootBackend,
    _normalize_intent_result,
    _sanitized_system_env,
    detect_environment,
)
from potato_rejoin.config import load_config, save_config
from potato_rejoin.engine import WatchdogEngine
from potato_rejoin.error_policy import HourlyCircuitBreaker, evaluate_recovery
from potato_rejoin.heartbeat import HeartbeatStore, check_heartbeat_freshness
from potato_rejoin.launcher import build_am_start_args, build_am_start_shell
from potato_rejoin.models import (
    AccountProfile,
    BackendMode,
    DetectionEvent,
    HeartbeatPayload,
    JoinMode,
    PotatoConfig,
    _normalize_epoch_seconds,
)
from potato_rejoin.roblox_api import PresenceInfo, ShareLinkResolver
from potato_rejoin.server import DashboardState
from potato_rejoin.setup_wizard import deploy_lua_bridge, render_customized_bridge_luau

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _write_hb_file(
    ws: Path,
    uid: int,
    *,
    ts: float,
    username: Optional[str] = None,
    status: str = "ok",
    error_code: Optional[int] = None,
    error_message: Optional[str] = None,
    error_timestamp: Optional[float] = None,
    place_id: int = 2753915549,
) -> Path:
    payload: dict[str, Any] = {
        "userId": uid,
        "username": username or f"User{uid}",
        "placeId": place_id,
        "timestamp": ts,
        "fps": 60.0,
        "status": status,
    }
    if error_code is not None:
        payload["errorCode"] = error_code
    if error_message is not None:
        payload["errorMessage"] = error_message
    if error_timestamp is not None:
        payload["errorTimestamp"] = error_timestamp
    path = ws / f"potato_heartbeat_{uid}.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    os.utime(path, (ts, ts))
    return path


class _RecordingTermuxBasicBackend(TermuxNonRootBackend):
    """Non-root Termux backend double recording exact intent argv lists."""

    def __init__(self) -> None:
        super().__init__(termux_am_path="termux-am")
        self.calls: list[list[str]] = []

    def start_intent(self, args: Any) -> CommandResult:  # type: ignore[override]
        argv = list(args) if isinstance(args, (list, tuple)) else [str(args)]
        self.calls.append(argv)
        return CommandResult(returncode=0, stdout="Starting: Intent { }", stderr="")

    def calls_for_pkg(self, pkg: str) -> list[list[str]]:
        return [c for c in self.calls if pkg in c]


class _FakePrivilegeBackend(PrivilegeBackend):
    """Minimal concrete PrivilegeBackend for strip-and-retry tests."""

    name = "fake_priv"
    can_force_stop = True
    can_read_proc = True
    can_access_appdata = True

    def __init__(self, responses: list[CommandResult]) -> None:
        self._responses = list(responses)
        self.commands: list[str] = []

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        self.commands.append(cmd)
        if self._responses:
            return self._responses.pop(0)
        return CommandResult(returncode=0, stdout="Starting: Intent { }", stderr="")


class _StubPresenceClient:
    def __init__(self, results: dict[int, PresenceInfo]) -> None:
        self._results = dict(results)
        self.requested: list[tuple[list[int], str]] = []

    def get_presences(self, user_ids: Sequence[int], cookie: str) -> dict[int, PresenceInfo]:
        ids = [int(u) for u in user_ids]
        self.requested.append((ids, cookie))
        return {u: self._results[u] for u in ids if u in self._results}


class TestC1C4SharedWorkspaceBindingAndRestart(unittest.TestCase):
    """C1 sequential launch-and-bind, config persistence, timeout fallback, and C4 stale restart."""

    def test_c1_sequential_launch_bind_and_config_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            cfg_path = Path(tmp) / "config.json"
            cfg = PotatoConfig(
                backend_mode=BackendMode.TERMUX_BASIC,
                launch_stagger_sec=0.0,
                startup_grace_sec=30.0,
                accounts=[
                    AccountProfile(
                        id=f"c{i}",
                        name=f"Clone{i}",
                        package_name=f"zam.delt{chr(ord('b') + i - 1)}",
                        executor_workspace=str(ws),
                        join_mode=JoinMode.SHARE_LINK,
                        share_code="abc123",
                        require_heartbeat=False,
                    )
                    for i in range(1, 6)
                ],
            )
            save_config(cfg, cfg_path)

            wall = 1700001000.0
            mono = 100.0
            backend = _RecordingTermuxBasicBackend()
            engine = WatchdogEngine(
                cfg,
                config_path=cfg_path,
                backend=backend,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )

            # Bind all 5 clones sequentially (1 launched per cycle before its UID arrives).
            for i in range(1, 6):
                engine.run_once()
                self.assertEqual(len(backend.calls), i)
                expected_pkg = f"zam.delt{chr(ord('b') + i - 1)}"
                self.assertIn(expected_pkg, backend.calls[-1])
                self.assertNotIn("--activity-clear-task", backend.calls[-1])
                # Unlaunched peers stay deferred while clone i is inside the bind window.
                for j in range(i + 1, 6):
                    self.assertIsNone(engine._trackers[f"c{j}"].last_launch_ts)

                mono += 3.0
                wall += 3.0
                for k in range(1, i + 1):
                    _write_hb_file(ws, 1000 + k, ts=wall, username=f"Player{k}")

            # Final tick binds clone 5.
            engine.run_once()
            for i in range(1, 6):
                self.assertEqual(engine.heartbeat_store._uid_to_account.get(1000 + i), f"c{i}")
                self.assertEqual(engine._trackers[f"c{i}"].runtime_user_id, 1000 + i)

            # Persisted identities reload cleanly from config.json.
            reloaded = load_config(cfg_path)
            by_id = {a.id: a for a in reloaded.accounts}
            for i in range(1, 6):
                self.assertEqual(by_id[f"c{i}"].user_id, 1000 + i)
                self.assertEqual(by_id[f"c{i}"].username, f"Player{i}")

            # Post-bind VIP-1 end-to-end rejoins:
            # c2 -> Error 277, c3 -> Error 267 (non-ban kick), c4 -> Error 610 (cookieless), c5 -> stale crash.
            mono += 40.0
            wall += 40.0
            _write_hb_file(ws, 1001, ts=wall, username="Player1")
            _write_hb_file(
                ws,
                1002,
                ts=wall,
                username="Player2",
                status="error",
                error_code=277,
                error_message="Lost connection (Error Code: 277)",
                error_timestamp=wall,
            )
            _write_hb_file(
                ws,
                1003,
                ts=wall,
                username="Player3",
                status="error",
                error_code=267,
                error_message="Kicked: AFK warning, spamming will get you banned (Error Code: 267)",
                error_timestamp=wall,
            )
            _write_hb_file(
                ws,
                1004,
                ts=wall,
                username="Player4",
                status="error",
                error_code=610,
                error_message="Cannot join private server right now (Error Code: 610)",
                error_timestamp=wall,
            )
            # Leave c5's file untouched so after heartbeat_timeout_sec (90s) it crashes/expires.
            engine.run_once()

            # Advance past default error backoff delays and past c5 heartbeat_timeout_sec (90s).
            mono += 100.0
            wall += 100.0
            _write_hb_file(ws, 1001, ts=wall, username="Player1")
            engine.run_once()

            # Allow any second-step deferred cooldown to fire cleanly if backoff scheduled later.
            mono += 60.0
            wall += 60.0
            _write_hb_file(ws, 1001, ts=wall, username="Player1")
            engine.run_once()

            self.assertEqual(len(backend.calls_for_pkg("zam.deltb")), 1)
            for pkg in ("zam.deltc", "zam.deltd", "zam.delte", "zam.deltf"):
                pkg_calls = backend.calls_for_pkg(pkg)
                self.assertGreaterEqual(len(pkg_calls), 2, f"{pkg} should have rejoined")
                warm_call = pkg_calls[-1]
                self.assertNotIn("--activity-new-task", warm_call)
                self.assertIn("--activity-clear-task", warm_call)
            self.assertFalse(engine._trackers["c4"].status.halted)
            self.assertFalse(engine._trackers["c3"].status.halted)

    def test_c1_bind_window_timeout_launches_all_without_lua_and_refuses_guess(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            cfg = PotatoConfig(
                backend_mode=BackendMode.TERMUX_BASIC,
                launch_stagger_sec=0.0,
                startup_grace_sec=120.0,  # Clamped to max 60s bind window
                accounts=[
                    AccountProfile(id="a1", name="A1", package_name="zam.deltb", executor_workspace=str(ws), place_id=123),
                    AccountProfile(id="a2", name="A2", package_name="zam.deltc", executor_workspace=str(ws), place_id=123),
                    AccountProfile(id="a3", name="A3", package_name="zam.deltd", executor_workspace=str(ws), place_id=123),
                ],
            )
            wall = 1700002000.0
            mono = 50.0
            backend = _RecordingTermuxBasicBackend()
            engine = WatchdogEngine(
                cfg,
                backend=backend,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )

            engine.run_once()
            self.assertEqual(len(backend.calls), 1)
            # Still inside 60s clamped bind window -> a2 stays deferred.
            mono += 59.0
            wall += 59.0
            engine.run_once()
            self.assertEqual(len(backend.calls), 1)
            # Past 60s bind window -> a2 launches.
            mono += 2.0
            wall += 2.0
            engine.run_once()
            self.assertEqual(len(backend.calls), 2)
            # Past next 60s bind window -> a3 launches.
            mono += 61.0
            wall += 61.0
            engine.run_once()
            self.assertEqual(len(backend.calls), 3)

            # With 3 unbound clones concurrently awaiting, a single incoming UID must NOT bind.
            mono += 2.0
            wall += 2.0
            _write_hb_file(ws, 8888, ts=wall, username="Ambig")
            engine.run_once()
            self.assertNotIn(8888, engine.heartbeat_store._uid_to_account)

    def test_c4_restart_trap_ignores_stale_disk_hb_until_ts_advances(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            wall = 1700003000.0
            mono = 100.0
            # Pre-existing heartbeat files left on disk before watchdog restarted.
            stale_ts_1 = wall - 5.0
            stale_ts_2 = wall - 3.0
            _write_hb_file(ws, 4001, ts=stale_ts_1, username="StaleOne")
            _write_hb_file(ws, 4002, ts=stale_ts_2, username="StaleTwo")

            cfg = PotatoConfig(
                backend_mode=BackendMode.TERMUX_BASIC,
                launch_stagger_sec=0.0,
                startup_grace_sec=30.0,
                accounts=[
                    AccountProfile(id="a1", name="A1", package_name="zam.deltb", executor_workspace=str(ws), place_id=123),
                    AccountProfile(id="a2", name="A2", package_name="zam.deltc", executor_workspace=str(ws), place_id=123),
                ],
            )
            backend = _RecordingTermuxBasicBackend()
            engine = WatchdogEngine(
                cfg,
                backend=backend,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )

            # Tick 1 launches a1 and snapshots pre_launch_unmatched_ts.
            engine.run_once()
            self.assertEqual(len(backend.calls), 1)
            self.assertNotIn(4001, engine.heartbeat_store._uid_to_account)
            self.assertNotIn(4002, engine.heartbeat_store._uid_to_account)

            # Tick 2 re-reads the SAME stale disk files (refreshing received_at) -> still NOT bound.
            mono += 4.0
            wall += 4.0
            engine.run_once()
            self.assertNotIn(4001, engine.heartbeat_store._uid_to_account)
            self.assertNotIn(4002, engine.heartbeat_store._uid_to_account)

            # Once clone 1 genuinely updates its file timestamp > pre_ts, it binds cleanly.
            mono += 2.0
            wall += 2.0
            _write_hb_file(ws, 4001, ts=wall, username="FreshOne")
            engine.run_once()
            self.assertEqual(engine.heartbeat_store._uid_to_account.get(4001), "a1")
            self.assertNotIn(4002, engine.heartbeat_store._uid_to_account)
            # Clone 2 launches on the next tick and binds only after 4002 advances.
            mono += 1.0
            wall += 1.0
            engine.run_once()
            self.assertEqual(len(backend.calls), 2)
            self.assertNotIn(4002, engine.heartbeat_store._uid_to_account)
            mono += 2.0
            wall += 2.0
            _write_hb_file(ws, 4002, ts=wall, username="FreshTwo")
            engine.run_once()
            self.assertEqual(engine.heartbeat_store._uid_to_account.get(4002), "a2")


class TestC3EventRoutingAndTuiTruncation(unittest.TestCase):
    """C3 float/str userId routing, packageHint fallback, unmatched_error_events, TUI 24..160 cols."""

    def test_float_and_str_userid_routing_and_invalid_rejections(self) -> None:
        acc = AccountProfile(id="acc1", name="Acc1", package_name="zam.deltb", user_id=1001, place_id=123)
        store = HeartbeatStore([acc])
        now = 1700004000.0

        for raw_uid in (1001.0, "1001", "1001.0"):
            ev = DetectionEvent(
                kind="lua_error",
                source="http_event",
                timestamp=now,
                error_code=277,
                message="Disconnected (277)",
                details={"userId": raw_uid},
            )
            key = store.record_event(ev)
            self.assertEqual(key, "acc1", f"userId={raw_uid!r} should route to acc1")

        # Invalid userId values must NOT coerce into acc1.
        for bad_uid in (True, False, float("nan"), float("inf"), 1001.5, "1001.5", "notanint"):
            ev = DetectionEvent(
                kind="lua_error",
                source="http_event",
                timestamp=now,
                error_code=277,
                message="Bad UID",
                details={"userId": bad_uid},
            )
            key = store.record_event(ev)
            self.assertNotEqual(key, "acc1", f"userId={bad_uid!r} must be rejected")

    def test_record_http_event_package_hint_and_account_id_fallback(self) -> None:
        acc = AccountProfile(id="acc_pkg", name="PkgAcc", package_name="zam.deltc", place_id=123)
        store = HeartbeatStore([acc])
        state = DashboardState(heartbeat_store=store)
        now_ms = 1700004100_500.0

        key, ev = state.record_http_event(
            {
                "packageName": "   ",
                "package_name": "",
                "packageHint": "zam.deltc",
                "errorCode": 279,
                "message": "Failed to connect (Error Code: 279)",
                "timestamp": now_ms,
            }
        )
        self.assertEqual(key, "acc_pkg")
        self.assertEqual(ev.package_name, "zam.deltc")
        self.assertAlmostEqual(ev.timestamp, 1700004100.5, places=3)

        key2, _ev2 = state.record_http_event(
            {
                "accountId": "",
                "account_id": "acc_pkg",
                "errorCode": 277,
                "message": "Error Code: 277",
                "timestamp": 1700004105.0,
            }
        )
        self.assertEqual(key2, "acc_pkg")

    def test_unmatched_error_events_snapshot_and_tui_width_sweep(self) -> None:
        cfg = PotatoConfig(
            backend_mode=BackendMode.TERMUX_BASIC,
            accounts=[AccountProfile(id="a1", name="A1", package_name="zam.deltb", place_id=123)],
        )
        wall = 1700004200.0
        mono = 10.0
        engine = WatchdogEngine(
            cfg,
            backend=_RecordingTermuxBasicBackend(),
            clock=lambda: wall,
            monotonic_clock=lambda: mono,
            sleeper=lambda _s: None,
        )
        engine.heartbeat_store.record_heartbeat(
            HeartbeatPayload(
                user_id=9991,
                username="GhostUser",
                place_id=123,
                timestamp=wall,
                error_code=277,
                error_message="Lost connection (Error Code: 277)",
                source="http",
                received_at=wall,
            )
        )
        engine.heartbeat_store.record_event(
            DetectionEvent(
                kind="lua_error",
                source="http_event",
                timestamp=wall,
                error_code=529,
                message="Service down (Error Code: 529)",
                details={"userId": 9992, "username": "GhostTwo"},
            )
        )

        snap = engine.get_status_snapshot()
        self.assertEqual(snap["unmatched_error_events_count"], 2)
        unmatched_codes = {item["error_code"] for item in snap["unmatched_error_events"]}
        self.assertEqual(unmatched_codes, {277, 529})
        hb_codes = {item.get("error_code") for item in snap["unmatched_heartbeats"]}
        self.assertIn(277, hb_codes)

        # Warning helper handles list[dict], dict, int, str, and empty/bool inputs.
        self.assertIsNone(cli._format_unmatched_error_warning(None))
        self.assertIsNone(cli._format_unmatched_error_warning(False))
        self.assertIn("E277", cli._format_unmatched_error_warning(snap["unmatched_error_events"]) or "")
        self.assertIn("E529", cli._format_unmatched_error_warning({"count": 2, "error_code": 529}) or "")
        self.assertIsNotNone(cli._format_unmatched_error_warning(3))
        self.assertIsNotNone(cli._format_unmatched_error_warning("277"))

        # Sweep 24..160 columns in ANSI TUI mode (compact <120 and wide >=120): zero line overflows.
        for cols in range(24, 161):
            with mock.patch.object(cli, "_get_tui_columns", return_value=cols):
                rendered = cli.render_tui_snapshot(
                    snap,
                    dashboard_url="http://127.0.0.1:8787",
                    use_ansi=True,
                )
                for line in rendered.splitlines():
                    visible = _strip_ansi(line)
                    self.assertLessEqual(
                        len(visible),
                        cols,
                        f"TUI overflow at cols={cols}: {visible!r} ({len(visible)})",
                    )
        # Plain text mode includes the single-line unmatched error warning without ANSI codes.
        plain = cli.render_tui_snapshot(snap, dashboard_url="http://127.0.0.1:8787", use_ansi=False)
        self.assertNotIn("\x1b[", plain)
        self.assertIn("E277", plain)


class TestC2WarmRelaunchFlagsStripRetryAndBal(unittest.TestCase):
    """C2 clear_task flags, unknown-option strip-retry, BAL denial detection, and Shizuku env."""

    def test_build_am_start_clear_task_flag_placement(self) -> None:
        base_args = build_am_start_args("zam.deltb", uri="roblox://experiences/start?placeId=1")
        self.assertNotIn("--activity-new-task", base_args)
        self.assertNotIn("--activity-clear-task", base_args)

        clear_args = build_am_start_args(
            "zam.deltb",
            uri="roblox://experiences/start?placeId=1",
            windowing_mode=5,
            clear_task=True,
        )
        wm_idx = clear_args.index("--windowingMode")
        ct_idx = clear_args.index("--activity-clear-task")
        act_idx = clear_args.index("-a")
        self.assertNotIn("--activity-new-task", clear_args)
        self.assertLess(wm_idx, ct_idx)
        self.assertLess(ct_idx, act_idx)

        shell_cmd = build_am_start_shell("zam.deltb", uri="roblox://x", clear_task=True)
        self.assertNotIn("--activity-new-task", shell_cmd)
        self.assertIn("--activity-clear-task", shell_cmd)

    def test_privilege_and_termux_backend_strip_retry_on_unknown_option(self) -> None:
        args = build_am_start_args("zam.deltb", uri="roblox://x", clear_task=True)
        priv = _FakePrivilegeBackend(
            [
                CommandResult(returncode=1, stdout="", stderr="Error: Unknown option: --activity-clear-task"),
                CommandResult(returncode=0, stdout="Starting: Intent { }", stderr=""),
            ]
        )
        res = priv.start_intent(args)
        self.assertTrue(res.ok)
        self.assertEqual(len(priv.commands), 2)
        self.assertIn("--activity-clear-task", priv.commands[0])
        self.assertNotIn("--activity-clear-task", priv.commands[1])
        self.assertNotIn("--activity-new-task", priv.commands[1])

        # TermuxNonRootBackend stays on termux-am and strips clear_task flags on unknown option.
        seen_argv: list[list[str]] = []

        def _fake_exec(argv: Sequence[str], timeout: float = 10.0, **_kw: Any) -> CommandResult:
            seen_argv.append(list(argv))
            if "--activity-clear-task" in argv:
                return CommandResult(returncode=1, stdout="", stderr="Error: unknown flag --activity-clear-task")
            return CommandResult(returncode=0, stdout="Starting: Intent { }", stderr="")

        t_backend = TermuxNonRootBackend(termux_am_path="/data/data/com.termux/files/usr/bin/termux-am")
        with mock.patch.object(backends_mod, "_exec_argv", side_effect=_fake_exec):
            t_res = t_backend.start_intent(args)
        self.assertTrue(t_res.ok)
        self.assertEqual(len(seen_argv), 2)
        self.assertIn("termux-am", seen_argv[0][0])
        self.assertIn("termux-am", seen_argv[1][0])
        self.assertNotIn("--activity-clear-task", seen_argv[1])
        self.assertNotIn("--activity-new-task", seen_argv[1])

    def test_bal_denial_hint_and_task_brought_to_front_warning(self) -> None:
        for marker in (
            "Background activity start from com.termux denied",
            "Aborting background activity start",
            "BAL_BLOCKED for caller",
            "Not allowed to start activity from background",
        ):
            raw = CommandResult(returncode=0, stdout="", stderr=marker)
            norm = _normalize_intent_result(raw)
            self.assertEqual(norm.returncode, 1, f"BAL marker should fail: {marker}")
            self.assertIn("SYSTEM_ALERT_WINDOW", norm.stderr)
            # Re-normalizing stays idempotent (hint not duplicated).
            norm2 = _normalize_intent_result(norm)
            self.assertEqual(norm2.stderr.count("SYSTEM_ALERT_WINDOW"), 1)

        brought = CommandResult(
            returncode=0,
            stdout="Warning: Activity not started, its current task has been brought to the front",
            stderr="",
        )
        norm_front = _normalize_intent_result(brought)
        self.assertEqual(norm_front.returncode, 0)
        norm_front2 = _normalize_intent_result(norm_front)
        self.assertEqual(norm_front.stdout, norm_front2.stdout)

        # detect_environment emits SYSTEM_ALERT_WINDOW note on Android termux_basic without altering mode.
        fake_env = {"PREFIX": "/data/data/com.termux/files/usr", "TERMUX_VERSION": "0.118.0"}
        with (
            mock.patch.dict(os.environ, fake_env, clear=False),
            mock.patch.object(backends_mod, "_is_effective_root", return_value=False),
            mock.patch.object(backends_mod, "_resolve_su_binary", return_value=None),
            mock.patch.object(backends_mod, "_resolve_rish_binary", return_value=None),
            mock.patch.object(backends_mod, "_resolve_adb_binary", return_value=None),
            mock.patch.object(
                backends_mod.shutil,
                "which",
                side_effect=lambda b: "/usr/bin/termux-am" if b == "termux-am" else None,
            ),
        ):
            report = detect_environment(probe=False)
        self.assertEqual(report.recommended_mode, "termux_basic")
        joined_notes = "\n".join(report.notes)
        self.assertIn("SYSTEM_ALERT_WINDOW", joined_notes)
        self.assertNotIn("denied", joined_notes.lower())

    def test_shizuku_backend_sanitizes_ld_env_even_under_termux_prefix(self) -> None:
        prefix = "/data/data/com.termux/files/usr"
        rish_path = f"{prefix}/bin/rish"
        with mock.patch.dict(
            os.environ,
            {
                "PREFIX": prefix,
                "LD_PRELOAD": f"{prefix}/lib/libtermux-exec.so",
                "LD_LIBRARY_PATH": f"{prefix}/lib",
                "PATH": f"{prefix}/bin:/system/bin",
            },
            clear=False,
        ):
            clean = _sanitized_system_env(rish_path, force=True)
            self.assertIsNotNone(clean)
            assert clean is not None
            self.assertNotIn("LD_PRELOAD", clean)
            self.assertNotIn("LD_LIBRARY_PATH", clean)

            captured_env: list[Optional[dict[str, str]]] = []

            def _fake_exec(argv: Sequence[str], timeout: float = 10.0, env: Optional[dict[str, str]] = None) -> CommandResult:
                captured_env.append(env)
                return CommandResult(returncode=0, stdout="ok", stderr="")

            sb = ShizukuBackend(rish_path=rish_path)
            with mock.patch.object(backends_mod, "_exec_argv", side_effect=_fake_exec):
                res = sb.run_shell("echo hi")
            self.assertTrue(res.ok)
            self.assertEqual(len(captured_env), 1)
            self.assertIsNotNone(captured_env[0])
            assert captured_env[0] is not None
            self.assertNotIn("LD_PRELOAD", captured_env[0])
            self.assertNotIn("LD_LIBRARY_PATH", captured_env[0])


class TestH1ToH6EngineAndWizardFixes(unittest.TestCase):
    """H1 runtime_user_id presence, H2 scoped autoexec + world_readable, H3-H6 policy/engine."""

    def test_h1_presence_polling_uses_runtime_user_id(self) -> None:
        acc = AccountProfile(
            id="a1",
            name="A1",
            package_name="zam.deltb",
            user_id=None,
            cookie_env_or_ref="env:POTATO_TEST_H1_COOKIE",
            place_id=2753915549,
        )
        stub = _StubPresenceClient(
            {
                7788: PresenceInfo(
                    user_id=7788,
                    presence_type=2,
                    last_location="Playing",
                    place_id=2753915549,
                    root_place_id=2753915549,
                    game_id="job-1",
                    universe_id=994732206,
                    last_online=None,
                    location_hidden=False,
                    raw={},
                )
            }
        )
        engine = WatchdogEngine(
            PotatoConfig(backend_mode=BackendMode.MOCK, accounts=[acc]),
            backend=MockBackend(),
            presence_client=stub,
            sleeper=lambda _s: None,
        )
        tr = engine._trackers["a1"]
        tr.runtime_user_id = 7788
        tr.runtime_username = "RuntimeHero"

        with mock.patch.dict(os.environ, {"POTATO_TEST_H1_COOKIE": "_|WARNING:dummy-cookie"}, clear=False):
            engine._poll_presences([tr], mono_now=500.0)

        self.assertEqual(len(stub.requested), 1)
        self.assertEqual(stub.requested[0][0], [7788])
        self.assertIsNotNone(tr.last_presence)
        self.assertEqual(tr.last_presence.user_id, 7788)

    def test_h2_scoped_autoexecute_hints_and_world_readable(self) -> None:
        class _WriteRecordingBackend(MockBackend):
            def __init__(self) -> None:
                super().__init__()
                self.writes: list[tuple[str, str, bool]] = []

            def write_file(self, path: str, content: str, world_readable: bool = False) -> bool:
                self.writes.append((path, content, world_readable))
                return True

        rec = _WriteRecordingBackend()
        scoped_b = "/storage/emulated/0/Android/data/zam.deltb/files/Delta/Autoexecute"
        scoped_c = "/storage/emulated/0/Android/data/zam.deltc/files/Delta/Autoexecute"
        shared = "/storage/emulated/0/Delta/Autoexecute"
        results = deploy_lua_bridge(
            PROJECT_ROOT / "lua" / "potato_bridge.luau",
            [scoped_b, scoped_c, shared],
            backend=rec,
            also_write_lua_ext=True,
            package_accounts={"zam.deltb": "acc_b", "zam.deltc": "acc_c"},
        )
        self.assertTrue(results)
        self.assertTrue(all(wr for _, _, wr in rec.writes))

        by_dir: dict[str, str] = {}
        for path, content, _wr in rec.writes:
            if path.endswith(".luau"):
                by_dir[path.rsplit("/", 1)[0]] = content

        self.assertIn('ACCOUNT_ID = "acc_b"', by_dir[scoped_b])
        self.assertIn('PACKAGE_HINT = "zam.deltb"', by_dir[scoped_b])
        self.assertIn('ACCOUNT_ID = "acc_c"', by_dir[scoped_c])
        self.assertIn('PACKAGE_HINT = "zam.deltc"', by_dir[scoped_c])
        self.assertIn('ACCOUNT_ID = ""', by_dir[shared])
        self.assertIn('PACKAGE_HINT = ""', by_dir[shared])

        # RootBackend emits chmod 0644 only when world_readable=True.
        root_b = RootBackend(su_path="su")
        cmds_no_wr: list[str] = []
        with mock.patch.object(
            root_b,
            "run_shell",
            side_effect=lambda cmd, timeout=10.0: (cmds_no_wr.append(cmd), CommandResult(0, "", ""))[1],
        ):
            self.assertTrue(root_b.write_file("/sdcard/a.luau", "local x = 1\n", world_readable=False))
        cmds_wr: list[str] = []
        with mock.patch.object(
            root_b,
            "run_shell",
            side_effect=lambda cmd, timeout=10.0: (cmds_wr.append(cmd), CommandResult(0, "", ""))[1],
        ):
            self.assertTrue(root_b.write_file("/sdcard/b.luau", "local x = 1\n", world_readable=True))
        self.assertNotIn("0644", "\n".join(cmds_no_wr))
        self.assertIn("0644", "\n".join(cmds_wr))

    def test_h3_cookieless_error_610_rejoins_without_permanent_halt(self) -> None:
        wall = 1700005000.0
        mono = 100.0
        backend = MockBackend()
        acc = AccountProfile(
            id="cookieless",
            name="NoCookie",
            package_name="com.roblox.client",
            user_id=5050,
            cookie_env_or_ref="",
            backup_cookies_file=None,
            place_id=2753915549,
        )
        engine = WatchdogEngine(
            PotatoConfig(backend_mode=BackendMode.MOCK, startup_grace_sec=10.0, accounts=[acc]),
            backend=backend,
            clock=lambda: wall,
            monotonic_clock=lambda: mono,
            sleeper=lambda _s: None,
        )
        engine.run_once()
        initial_starts = len(backend.launched_intents)

        mono += 20.0
        wall += 20.0
        engine.heartbeat_store.record_event(
            DetectionEvent(
                kind="lua_error",
                source="http_event",
                timestamp=wall,
                error_code=610,
                message="Join Error 610 (Error Code: 610)",
                details={"account_id": "cookieless", "userId": 5050},
            )
        )
        engine.run_once()
        # Advance past any backoff delay and run again so deferred rejoin executes.
        mono += 120.0
        wall += 120.0
        engine.run_once()

        after_starts = len(backend.launched_intents)
        tr = engine._trackers["cookieless"]
        self.assertFalse(tr.status.halted)
        self.assertGreater(after_starts, initial_starts)

    def test_h4_circuit_breaker_auto_resumes_after_hour_while_ban_and_280_stay_halted(self) -> None:
        wall = 1700006000.0
        mono = 100.0
        backend = MockBackend()
        breaker = HourlyCircuitBreaker()
        acc_cb = AccountProfile(
            id="cb_acc",
            name="CB",
            package_name="zam.deltb",
            user_id=6001,
            place_id=123,
            max_rejoins_per_hour=2,
        )
        acc_280 = AccountProfile(
            id="err280",
            name="Outdated",
            package_name="zam.deltc",
            user_id=6002,
            place_id=123,
            max_rejoins_per_hour=12,
        )
        acc_ban = AccountProfile(
            id="banned",
            name="Banned",
            package_name="zam.deltd",
            user_id=6003,
            place_id=123,
            max_rejoins_per_hour=12,
        )
        engine = WatchdogEngine(
            PotatoConfig(
                backend_mode=BackendMode.MOCK,
                launch_stagger_sec=0.0,
                startup_grace_sec=5.0,
                accounts=[acc_cb, acc_280, acc_ban],
            ),
            backend=backend,
            circuit_breaker=breaker,
            clock=lambda: wall,
            monotonic_clock=lambda: mono,
            sleeper=lambda _s: None,
        )
        engine.run_once()

        # Pre-fill cb_acc hourly budget (2/2) using monotonic clock matching WatchdogEngine.
        breaker.record_rejoin("cb_acc", now=mono)
        breaker.record_rejoin("cb_acc", now=mono + 1.0)

        mono += 10.0
        wall += 10.0
        for acc_id, uid, code, msg in (
            ("cb_acc", 6001, 277, "Lost connection (Error Code: 277)"),
            ("err280", 6002, 280, "Your version of Roblox is out of date (Error Code: 280)"),
            ("banned", 6003, 267, "You have been permanently banned from this experience (Error Code: 267)"),
        ):
            engine.heartbeat_store.record_event(
                DetectionEvent(
                    kind="lua_error",
                    source="http_event",
                    timestamp=wall,
                    error_code=code,
                    message=msg,
                    details={"account_id": acc_id, "userId": uid},
                )
            )
        engine.run_once()

        self.assertTrue(engine._trackers["cb_acc"].status.halted)
        self.assertTrue(engine._trackers["cb_acc"].halted_by_circuit_breaker)
        self.assertTrue(engine._trackers["err280"].status.halted)
        self.assertFalse(engine._trackers["err280"].halted_by_circuit_breaker)
        self.assertTrue(engine._trackers["banned"].status.halted)
        self.assertFalse(engine._trackers["banned"].halted_by_circuit_breaker)

        # Advance +61 minutes: circuit breaker account auto-resumes; 280 and permanent ban remain halted.
        mono += 3660.0
        wall += 3660.0
        engine.run_once()
        self.assertFalse(engine._trackers["cb_acc"].status.halted)
        self.assertFalse(engine._trackers["cb_acc"].halted_by_circuit_breaker)
        self.assertTrue(engine._trackers["err280"].status.halted)
        self.assertTrue(engine._trackers["banned"].status.halted)

    def test_h5_delayed_prompt_dedup_and_frozen_error_timestamp_storm_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            wall = 1700007000.0
            mono = 100.0
            backend = _RecordingTermuxBasicBackend()
            acc = AccountProfile(
                id="storm",
                name="Storm",
                package_name="zam.deltb",
                user_id=7001,
                executor_workspace=str(ws),
                place_id=123,
            )
            engine = WatchdogEngine(
                PotatoConfig(backend_mode=BackendMode.TERMUX_BASIC, startup_grace_sec=10.0, accounts=[acc]),
                backend=backend,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )
            engine.run_once()
            tr = engine._trackers["storm"]

            # Pre-launch event & 0.25s delayed same-code ErrorPrompt secondary event are both dropped.
            tr.last_launch_wall_ts = 1700007010.5
            tr.last_launch_ts = 110.0
            tr.last_rejoin_error_code = 277
            stale_ev = DetectionEvent(kind="lua_error", source="http_event", timestamp=1700007009.0, error_code=277, message="old")
            dup_ev = DetectionEvent(kind="lua_error", source="http_event", timestamp=1700007010.75, error_code=277, message="ErrorPrompt 277")
            diff_ev = DetectionEvent(kind="lua_error", source="http_event", timestamp=1700007010.75, error_code=279, message="New 279")
            kept = engine._filter_post_launch_lua_events(tr, [stale_ev, dup_ev, diff_ev], mono_now=110.25)
            self.assertEqual([e.error_code for e in kept], [279])

            # Frozen error_timestamp across repeated error heartbeat ticks must NOT storm-rejoin.
            mono = 130.0
            wall = 1700007030.0
            frozen_err_ts = wall
            _write_hb_file(
                ws,
                7001,
                ts=wall,
                status="error",
                error_code=277,
                error_message="Lost connection (Error Code: 277)",
                error_timestamp=frozen_err_ts,
            )
            engine.run_once()
            # Trigger the first rejoin after backoff if deferred.
            mono += 20.0
            wall += 20.0
            _write_hb_file(
                ws,
                7001,
                ts=wall,
                status="error",
                error_code=277,
                error_message="Lost connection (Error Code: 277)",
                error_timestamp=frozen_err_ts,
            )
            engine.run_once()
            rejoins_after_first = len(backend.calls)
            self.assertEqual(rejoins_after_first, 2)

            # Repeated ticks with advancing heartbeat timestamp but IDENTICAL frozen error_timestamp -> no storm.
            for _ in range(4):
                mono += 20.0
                wall += 20.0
                _write_hb_file(
                    ws,
                    7001,
                    ts=wall,
                    status="error",
                    error_code=277,
                    error_message="Lost connection (Error Code: 277)",
                    error_timestamp=frozen_err_ts,
                )
                engine.run_once()
            self.assertEqual(len(backend.calls), rejoins_after_first)

            # A genuinely NEW error_timestamp triggers a new rejoin.
            mono += 25.0
            wall += 25.0
            new_err_ts = wall
            _write_hb_file(
                ws,
                7001,
                ts=wall,
                status="error",
                error_code=277,
                error_message="Lost connection again (Error Code: 277)",
                error_timestamp=new_err_ts,
            )
            engine.run_once()
            mono += 25.0
            wall += 25.0
            _write_hb_file(
                ws,
                7001,
                ts=wall,
                status="error",
                error_code=277,
                error_message="Lost connection again (Error Code: 277)",
                error_timestamp=new_err_ts,
            )
            engine.run_once()
            self.assertGreater(len(backend.calls), rejoins_after_first)

    def test_h6_ostime_truncation_ms_normalization_and_negative_skew(self) -> None:
        self.assertAlmostEqual(_normalize_epoch_seconds(1700000123_456.0) or 0.0, 1700000123.456, places=3)
        self.assertAlmostEqual(_normalize_epoch_seconds(1700000123.5) or 0.0, 1700000123.5, places=3)

        hb_ms = HeartbeatPayload.from_dict(
            {
                "account_id": "a1",
                "timestamp": 1700008000_000,
                "errorTimestamp": 1700007995_500,
                "fps": 60,
            }
        )
        self.assertAlmostEqual(hb_ms.timestamp, 1700008000.0, places=3)
        self.assertAlmostEqual(hb_ms.error_timestamp or 0.0, 1700007995.5, places=3)
        fresh, age = check_heartbeat_freshness(hb_ms, timeout_sec=30.0, now=1700008010.0)
        self.assertTrue(fresh)
        self.assertAlmostEqual(age or 0.0, 10.0, places=3)

        acc = AccountProfile(id="a1", name="A1", package_name="zam.deltb", place_id=123)
        engine = WatchdogEngine(
            PotatoConfig(backend_mode=BackendMode.MOCK, accounts=[acc]),
            backend=MockBackend(),
            sleeper=lambda _s: None,
        )
        tr = engine._trackers["a1"]
        tr.last_launch_wall_ts = 1700008100.85
        tr.last_launch_hb_ts = 1700008095.0

        # Sub-second os.time() truncation (1700008100.0 < 1700008100.85) is accepted.
        trunc_hb = HeartbeatPayload(account_id="a1", timestamp=1700008100.0)
        self.assertTrue(WatchdogEngine._is_post_launch_heartbeat(tr, trunc_hb))

        # Unchanged pre-launch heartbeat inside floor window is rejected.
        tr.last_launch_hb_ts = 1700008100.0
        self.assertFalse(WatchdogEngine._is_post_launch_heartbeat(tr, HeartbeatPayload(account_id="a1", timestamp=1700008100.0)))

        # Negative ADB clock skew (device trails host by 120s) accepted when ts strictly advances.
        tr.last_launch_hb_ts = 1700007980.0
        self.assertFalse(WatchdogEngine._is_post_launch_heartbeat(tr, HeartbeatPayload(account_id="a1", timestamp=1700007980.0)))
        self.assertTrue(WatchdogEngine._is_post_launch_heartbeat(tr, HeartbeatPayload(account_id="a1", timestamp=1700007985.0)))


class TestM1ToM5MediumFixes(unittest.TestCase):
    """M1 partial timeout preserve, M2 failure reset, M3 logcat sibling buffer, M4 267 ban regex, M5 cooldown clear."""

    def test_m1_partial_batch_timeout_preserves_prior_alive_state(self) -> None:
        acc1 = AccountProfile(id="a1", name="A1", package_name="zam.deltb", place_id=123)
        acc2 = AccountProfile(id="a2", name="A2", package_name="zam.deltc", place_id=123)
        backend = MockBackend()
        wall = 1700009000.0
        mono = 100.0
        engine = WatchdogEngine(
            PotatoConfig(backend_mode=BackendMode.MOCK, launch_stagger_sec=0.0, accounts=[acc1, acc2]),
            backend=backend,
            clock=lambda: wall,
            monotonic_clock=lambda: mono,
            sleeper=lambda _s: None,
        )
        engine.run_once()
        # Seed known running PIDs on both trackers.
        tr2 = engine._trackers["a2"]
        tr2.status.pid = 4242
        tr2.ever_seen_running = True
        tr2.status.in_foreground = False
        tr2.last_pss_kb = 250_000

        # Batch returns only zam.deltb (zam.deltc omitted due to partial timeout).
        with mock.patch.object(
            backend,
            "sample_processes_batch",
            return_value={"zam.deltb": {"pids": [1111], "meminfo": "", "stat": None}},
        ):
            sampled = engine._sample_processes_batch([acc1, acc2], "", mono_now=mono + 5.0)
        alive2, pid2, fg2, _cpu2, pss2 = sampled["a2"]
        self.assertTrue(alive2)
        self.assertEqual(pid2, 4242)
        self.assertFalse(fg2)
        self.assertEqual(pss2, 250_000)

    def test_m2_consecutive_failures_resets_after_sustained_uptime(self) -> None:
        wall = 1700009100.0
        mono = 100.0
        backend = MockBackend()
        acc = AccountProfile(id="a1", name="A1", package_name="zam.deltb", place_id=123)
        engine = WatchdogEngine(
            PotatoConfig(backend_mode=BackendMode.MOCK, startup_grace_sec=10.0, accounts=[acc]),
            backend=backend,
            clock=lambda: wall,
            monotonic_clock=lambda: mono,
            sleeper=lambda _s: None,
        )
        engine.run_once()
        tr = engine._trackers["a1"]
        tr.status.consecutive_failures = 4
        tr.alive_since_mono = mono
        tr.consecutive_frozen = 0

        # Still under max(startup_grace_sec, 60.0) = 60s -> stays 4.
        mono += 30.0
        wall += 30.0
        engine.run_once()
        self.assertEqual(tr.status.consecutive_failures, 4)

        # Past 60s sustained alive uptime with consecutive_frozen == 0 -> resets to 0.
        mono += 35.0
        wall += 35.0
        engine.run_once()
        self.assertEqual(tr.status.consecutive_failures, 0)

    def test_m3_snapshot_logcat_cursor_buffers_sibling_events_across_stagger(self) -> None:
        backend = MockBackend()
        acc1 = AccountProfile(id="a1", name="A1", package_name="zam.deltb", place_id=123)
        acc2 = AccountProfile(id="a2", name="A2", package_name="zam.deltc", place_id=123)
        engine = WatchdogEngine(
            PotatoConfig(backend_mode=BackendMode.MOCK, accounts=[acc1, acc2]),
            backend=backend,
            sleeper=lambda _s: None,
        )
        line0 = "06-07 10:00:00.000  1000  1000 I ActivityManager: baseline"
        line_win = "06-07 10:00:02.000  1000  1000 I WindowManager: WIN DEATH: Window{1234 u0 zam.deltc/com.roblox.client.ActivityNativeMain}"
        line_net = "06-07 10:00:03.000  5555  5566 E FLog::Network: Connection lost, Error Code: 277"
        engine._prev_logcat_lines = [line0]

        with mock.patch.object(backend, "read_logcat", return_value="\n".join([line0, line_win, line_net])):
            engine._snapshot_logcat_cursor(
                sibling_packages={"zam.deltc"},
                pid_to_packages={5555: ["zam.deltc"]},
            )

        buffered = engine._buffered_logcat_events.get("zam.deltc") or []
        self.assertGreaterEqual(len(buffered), 1)
        raws = "\n".join(ev.raw_line or ev.message for ev in buffered)
        self.assertIn("WIN DEATH", raws)

    def test_m4_error_267_warning_non_halt_vs_permanent_ban_halt(self) -> None:
        warnings = (
            "Kicked: Exploiting will get you banned (Error Code: 267)",
            "Notice: Repeated AFK farming may get you banned",
            "Please rejoin to avoid getting banned by anti-cheat",
            "Removed: You equipped a banned item in this lobby",
        )
        for msg in warnings:
            dec = evaluate_recovery(error_code=267, event_kind="lua_error", message=msg)
            self.assertFalse(dec.halt_account, f"Warning text must NOT halt: {msg!r}")
            self.assertTrue(dec.should_rejoin, f"Warning text should rejoin: {msg!r}")

        real_bans = (
            "You have been permanently banned from this experience (Error Code: 267)",
            "Your account is banned from this game",
            "Kicked: Permanently banned for exploiting",
        )
        for msg in real_bans:
            dec = evaluate_recovery(error_code=267, event_kind="lua_error", message=msg)
            self.assertTrue(dec.halt_account, f"Permanent ban must halt: {msg!r}")
            self.assertFalse(dec.should_rejoin, f"Permanent ban must NOT rejoin: {msg!r}")

    def test_m5_cooldown_cleared_early_on_fresh_healthy_heartbeat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            wall = 1700009500.0
            mono = 100.0
            backend = _RecordingTermuxBasicBackend()
            acc = AccountProfile(
                id="cd1",
                name="CD1",
                package_name="zam.deltb",
                user_id=9501,
                executor_workspace=str(ws),
                place_id=123,
            )
            engine = WatchdogEngine(
                PotatoConfig(backend_mode=BackendMode.TERMUX_BASIC, startup_grace_sec=10.0, accounts=[acc]),
                backend=backend,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )
            engine.run_once()
            tr = engine._trackers["cd1"]
            # Simulate an active normal deferred cooldown set at wall=1700009510.
            mono = 110.0
            wall = 1700009510.0
            tr.next_allowed_rejoin_ts = mono + 300.0
            tr.status.next_allowed_rejoin_ts = wall + 300.0
            tr.deferred_cooldown_set_wall_ts = wall
            tr.deferred_cooldown_hb_ts = wall - 1.0
            tr.status.consecutive_failures = 2
            tr.status.last_error_code = 277
            tr.status.state = "cooldown"

            # Fresh post-error healthy heartbeat arrives before the 300s cooldown ends.
            mono = 115.0
            wall = 1700009515.0
            _write_hb_file(ws, 9501, ts=wall, status="ok", place_id=123)
            engine.run_once()

            self.assertIsNone(tr.next_allowed_rejoin_ts)
            self.assertEqual(tr.status.consecutive_failures, 0)
            self.assertIsNone(tr.status.last_error_code)
            self.assertEqual(tr.status.state, "running")


class TestCliUxAndLuaBridgeAnchors(unittest.TestCase):
    """#232 #8 deploy-bridge --both-ext default, #232 #9 AUTO/upgrade, and Lua bridge checks."""

    def test_cli_deploy_bridge_defaults_both_ext_true_and_supports_no_both_ext(self) -> None:
        parser = cli.build_parser()
        args_default = parser.parse_args(["deploy-bridge"])
        self.assertTrue(args_default.both_ext)
        args_on = parser.parse_args(["deploy-bridge", "--both-ext"])
        self.assertTrue(args_on.both_ext)
        args_off = parser.parse_args(["deploy-bridge", "--no-both-ext"])
        self.assertFalse(args_off.both_ext)

    def test_ez_menu_resolve_upgrades_termux_basic_and_saves_auto(self) -> None:
        created: list[Any] = []
        fake_root = SimpleNamespace(name="root", can_force_stop=True, can_read_proc=True)
        fake_cli = SimpleNamespace(
            create_backend=lambda mode, **_kw: (created.append(mode), fake_root)[1],
            detect_environment=lambda **_kw: SimpleNamespace(recommended_mode="root", root_available=True),
        )
        cfg = PotatoConfig(backend_mode=BackendMode.TERMUX_BASIC, accounts=[])
        backend, err = termux_menu._resolve_menu_backend(fake_cli, cfg, None, None, None, False)
        self.assertIsNone(err)
        self.assertIs(backend, fake_root)
        self.assertEqual(created, ["root"])

        # Explicit --backend termux_basic override is honored (no unwanted upgrade).
        created.clear()
        fake_tb = SimpleNamespace(name="termux_basic", can_force_stop=False, can_read_proc=False)
        fake_cli_explicit = SimpleNamespace(
            create_backend=lambda mode, **_kw: (created.append(mode), fake_tb)[1],
            detect_environment=lambda **_kw: SimpleNamespace(recommended_mode="root", root_available=True),
        )
        backend_exp, err_exp = termux_menu._resolve_menu_backend(
            fake_cli_explicit, cfg, "termux_basic", None, None, False
        )
        self.assertIsNone(err_exp)
        self.assertEqual(created, ["termux_basic"])

        # ez -> [1] source saves BackendMode.AUTO when no explicit override and not mock.
        tm_src = (PROJECT_ROOT / "src" / "potato_rejoin" / "termux_menu.py").read_text(encoding="utf-8")
        self.assertRegex(
            tm_src,
            r"if use_mock_now or getattr\(backend_inst, \"name\", \"\"\) == BackendMode\.MOCK\.value:\s+"
            r"cfg_backend = BackendMode\.MOCK\s+"
            r"elif explicit_backend and explicit_backend != BackendMode\.AUTO\.value:[\s\S]+?"
            r"else:\s+cfg_backend = BackendMode\.AUTO",
        )

    def test_lua_early_hooks_vietnamese_error_code_reconnect_anchor_and_parity(self) -> None:
        lua_path = PROJECT_ROOT / "lua" / "potato_bridge.luau"
        pkg_path = PROJECT_ROOT / "src" / "potato_rejoin" / "data" / "potato_bridge.luau"
        lua_bytes = lua_path.read_bytes()
        pkg_bytes = pkg_path.read_bytes()
        self.assertEqual(lua_bytes, pkg_bytes)
        self.assertNotIn(b"\r", lua_bytes)

        pyz_path = PROJECT_ROOT / "dist" / "potato-rejoin.pyz"
        self.assertTrue(pyz_path.is_file(), "dist/potato-rejoin.pyz must exist")
        with zipfile.ZipFile(pyz_path, "r") as zf:
            pyz_bridge = zf.read("potato_rejoin/data/potato_bridge.luau")
        self.assertEqual(
            hashlib.sha256(pyz_bridge).hexdigest(),
            hashlib.sha256(lua_bytes).hexdigest(),
        )

        text = lua_bytes.decode("utf-8")

        # Anchor placement: ENABLE_PROMPT_RECONNECT_CLICK = false directly below ENABLE_IN_GAME_TELEPORT_FALLBACK = false.
        self.assertRegex(
            text,
            r"(?m)^[ \t]*ENABLE_IN_GAME_TELEPORT_FALLBACK[ \t]*=[ \t]*false[ \t]*,\n"
            r"[ \t]*ENABLE_PROMPT_RECONNECT_CLICK[ \t]*=[ \t]*false[ \t]*,",
        )
        rendered_true = render_customized_bridge_luau(lua_path, prompt_reconnect_click=True)
        self.assertRegex(rendered_true, r"(?m)^[ \t]*ENABLE_PROMPT_RECONNECT_CLICK[ \t]*=[ \t]*true[ \t]*,")
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "legacy.luau"
            legacy_text = re.sub(
                r"(?m)^[ \t]*ENABLE_PROMPT_RECONNECT_CLICK[ \t]*=[ \t]*false[ \t]*,\n",
                "",
                text,
            )
            legacy.write_text(legacy_text, encoding="utf-8")
            self.assertIn("FPS_CAP = 0", render_customized_bridge_luau(legacy, prompt_reconnect_click=False))
            with self.assertRaises(ValueError):
                render_customized_bridge_luau(legacy, prompt_reconnect_click=True)

        # Early error-hook registrations MUST occur before the executable game.Loaded:Wait().
        code_no_comments = re.sub(r"--[^\n]*", "", text)
        wait_pos = code_no_comments.index("game.Loaded:Wait()")
        for hook_token in (
            "gs.ErrorMessageChanged:Connect",
            "ts.TeleportInitFailed:Connect",
            "ensureNetworkClientWatcher()",
            "RobloxPromptGui",
        ):
            hook_pos = code_no_comments.index(hook_token)
            self.assertLess(hook_pos, wait_pos, f"{hook_token} must be registered before game.Loaded:Wait()")

        # Vietnamese "Mã lỗi: 277" / "MÃ LỖI: 529" / ASCII "Ma loi: 773" byte-escaped patterns in extractErrorCode.
        self.assertIn(r'm\195\163%s*l\225\187\151i%s*[:=]%s*(%d+)', text)
        self.assertIn(r'm\195\131%s*l\225\187\150i%s*[:=]%s*(%d+)', text)
        self.assertIn(r'ma%s*loi%s*[:=]%s*(%d+)', text)
        # Confirm the exact decimal escapes decode to UTF-8 "mã" / "lỗi" and "MÃ" / "LỖI".
        self.assertEqual(b"m\xc3\xa3 l\xe1\xbb\x97i".decode("utf-8"), "mã lỗi")
        self.assertEqual(b"m\xc3\x83 l\xe1\xbb\x96i".decode("utf-8"), "mÃ lỖi")
        self.assertIn('FindFirstAncestorOfClass("ScreenGui")', text)


class _LocalRootBackend(PrivilegeBackend):
    """Lightweight privileged 'root' backend double backed by the local filesystem."""

    name = "root"
    can_force_stop = True
    can_read_proc = True
    can_access_appdata = True

    def __init__(self) -> None:
        self._pids: dict[str, int] = {}
        self._next_pid = 3000
        self.launched_intents: list[list[str]] = []

    def seed_running(self, pkg: str, pid: Optional[int] = None) -> int:
        assigned = pid if pid is not None else self._next_pid
        self._next_pid = max(self._next_pid + 1, assigned + 1)
        self._pids[pkg] = assigned
        return assigned

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        return CommandResult(returncode=0, stdout="", stderr="")

    def get_pids(self, package_name: str) -> list[int]:
        pid = self._pids.get(package_name)
        return [pid] if pid is not None else []

    def force_stop(self, package_name: str) -> CommandResult:
        self._pids.pop(package_name, None)
        return CommandResult(returncode=0, stdout="", stderr="")

    def start_intent(self, args: Any) -> CommandResult:  # type: ignore[override]
        argv = list(args) if isinstance(args, (list, tuple)) else [str(args)]
        self.launched_intents.append(argv)
        if "-p" in argv:
            idx = argv.index("-p")
            if idx + 1 < len(argv):
                self.seed_running(argv[idx + 1])
        return CommandResult(returncode=0, stdout="Starting: Intent { }", stderr="")

    def read_logcat(self, lines: int = 200) -> str:
        return ""

    def get_meminfo(self, package_name: str) -> str:
        return ""

    def read_proc_stat(self, pid: int) -> Optional[str]:
        return None

    def get_resumed_activity(self) -> str:
        return ""

    def sample_processes_batch(self, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        return None

    def path_exists(self, path: str) -> bool:
        return Path(path).exists()

    def read_file(self, path: str) -> Optional[str]:
        local = Path(path)
        return local.read_text(encoding="utf-8") if local.is_file() else None


class TestRound2AuditRegressions(unittest.TestCase):
    """Round-2 #245 regressions: Bugs #1, #2, #3, #4, and #5."""

    def test_bug1_circuit_breaker_resume_rejoins_with_frozen_error_timestamp_both_backends(self) -> None:
        for mode_label in ("termux_basic", "root"):
            with self.subTest(backend=mode_label), tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp) / "Delta" / "Workspace"
                ws.mkdir(parents=True, exist_ok=True)
                wall = 1700010000.0
                mono = 100.0
                breaker = HourlyCircuitBreaker()

                if mode_label == "termux_basic":
                    backend: PrivilegeBackend = _RecordingTermuxBasicBackend()
                    count_launches = lambda b=backend: len(b.calls)  # type: ignore[attr-defined]
                    bmode = BackendMode.TERMUX_BASIC
                else:
                    root_backend = _LocalRootBackend()
                    backend = root_backend
                    count_launches = lambda b=root_backend: len(b.launched_intents)
                    bmode = BackendMode.ROOT

                acc = AccountProfile(
                    id="cb_frozen",
                    name="CBFrozen",
                    package_name="zam.deltb",
                    user_id=8101,
                    executor_workspace=str(ws),
                    place_id=2753915549,
                    max_rejoins_per_hour=2,
                )
                engine = WatchdogEngine(
                    PotatoConfig(
                        backend_mode=bmode,
                        launch_stagger_sec=0.0,
                        startup_grace_sec=5.0,
                        accounts=[acc],
                    ),
                    backend=backend,
                    circuit_breaker=breaker,
                    clock=lambda: wall,
                    monotonic_clock=lambda: mono,
                    sleeper=lambda _s: None,
                )
                engine.run_once()
                self.assertEqual(count_launches(), 1)

                # Fill hourly quota (2/2) using monotonic clock matching WatchdogEngine.
                breaker.record_rejoin("cb_frozen", now=mono)
                breaker.record_rejoin("cb_frozen", now=mono + 1.0)

                mono += 10.0
                wall += 10.0
                frozen_err_ts = wall
                _write_hb_file(
                    ws,
                    8101,
                    ts=wall,
                    status="error",
                    error_code=277,
                    error_message="Lost connection (Error Code: 277)",
                    error_timestamp=frozen_err_ts,
                )
                engine.run_once()

                tr = engine._trackers["cb_frozen"]
                self.assertTrue(tr.status.halted)
                self.assertTrue(tr.halted_by_circuit_breaker)
                self.assertIsNotNone(tr.last_handled_hb_err_key)
                launches_at_halt = count_launches()

                # Advance +61 min keeping the SAME frozen errorTimestamp on a fresh heartbeat.
                mono += 3660.0
                wall += 3660.0
                _write_hb_file(
                    ws,
                    8101,
                    ts=wall,
                    status="error",
                    error_code=277,
                    error_message="Lost connection (Error Code: 277)",
                    error_timestamp=frozen_err_ts,
                )
                engine.run_once()
                self.assertFalse(tr.status.halted)
                self.assertFalse(tr.halted_by_circuit_breaker)

                # Advance past backoff delay (keeping identical frozen errorTimestamp) so rejoin executes.
                mono += 60.0
                wall += 60.0
                _write_hb_file(
                    ws,
                    8101,
                    ts=wall,
                    status="error",
                    error_code=277,
                    error_message="Lost connection (Error Code: 277)",
                    error_timestamp=frozen_err_ts,
                )
                engine.run_once()
                self.assertGreater(
                    count_launches(),
                    launches_at_halt,
                    f"{mode_label}: must rejoin after circuit-breaker resume even with frozen errorTimestamp",
                )

    def test_bug2_stale_pre_restart_disk_error_hb_ignored_while_live_e280_halts(self) -> None:
        # Part A: termux_basic with 180s-old disk error heartbeats (> heartbeat_timeout_sec=60).
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            wall = 1700020000.0
            mono = 100.0
            stale_ts = wall - 180.0
            _write_hb_file(
                ws,
                1001,
                ts=stale_ts,
                status="error",
                error_code=277,
                error_message="Lost connection (Error Code: 277)",
                error_timestamp=stale_ts,
            )
            _write_hb_file(
                ws,
                1002,
                ts=stale_ts,
                status="error",
                error_code=280,
                error_message="Roblox out of date (Error Code: 280)",
                error_timestamp=stale_ts,
            )
            _write_hb_file(ws, 1003, ts=stale_ts, status="ok")

            tb = _RecordingTermuxBasicBackend()
            cfg = PotatoConfig(
                backend_mode=BackendMode.TERMUX_BASIC,
                launch_stagger_sec=0.0,
                startup_grace_sec=10.0,
                accounts=[
                    AccountProfile(
                        id="acc1",
                        name="A1",
                        package_name="zam.deltb",
                        user_id=1001,
                        executor_workspace=str(ws),
                        place_id=2753915549,
                        heartbeat_timeout_sec=60.0,
                    ),
                    AccountProfile(
                        id="acc2",
                        name="A2",
                        package_name="zam.deltc",
                        user_id=1002,
                        executor_workspace=str(ws),
                        place_id=2753915549,
                        heartbeat_timeout_sec=60.0,
                    ),
                    AccountProfile(
                        id="acc3",
                        name="A3",
                        package_name="zam.deltd",
                        user_id=1003,
                        executor_workspace=str(ws),
                        place_id=2753915549,
                        heartbeat_timeout_sec=60.0,
                    ),
                ],
            )
            engine = WatchdogEngine(
                cfg,
                backend=tb,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )
            engine.run_once()
            for acc_id, pkg in (("acc1", "zam.deltb"), ("acc2", "zam.deltc"), ("acc3", "zam.deltd")):
                st = engine._trackers[acc_id].status
                self.assertFalse(st.halted, f"{acc_id} must not halt on stale pre-restart heartbeat")
                self.assertEqual(st.total_rejoins, 0, f"{acc_id} must launch as initial_launch")
                pkg_calls = tb.calls_for_pkg(pkg)
                self.assertEqual(len(pkg_calls), 1)
                self.assertNotIn("--activity-clear-task", pkg_calls[0])

        # Part B: root (can_read_proc=True) with 10s-old E280/E277 when process is dead (alive=False)
        # must launch cleanly as initial_launch; live running (alive=True) fresh E280 must halt.
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            wall = 1700021000.0
            mono = 100.0
            _write_hb_file(
                ws,
                2001,
                ts=wall - 10.0,
                status="error",
                error_code=277,
                error_message="Lost connection (Error Code: 277)",
                error_timestamp=wall - 10.0,
            )
            _write_hb_file(
                ws,
                2002,
                ts=wall - 10.0,
                status="error",
                error_code=280,
                error_message="Roblox out of date (Error Code: 280)",
                error_timestamp=wall - 10.0,
            )
            _write_hb_file(
                ws,
                2003,
                ts=wall - 5.0,
                status="error",
                error_code=280,
                error_message="Roblox out of date (Error Code: 280)",
                error_timestamp=wall - 5.0,
            )
            root_mock = _LocalRootBackend()
            # Pre-seed only zam.deltd (2003) as already running live.
            root_mock.seed_running("zam.deltd", pid=4500)

            cfg_root = PotatoConfig(
                backend_mode=BackendMode.ROOT,
                launch_stagger_sec=0.0,
                startup_grace_sec=10.0,
                accounts=[
                    AccountProfile(
                        id="dead277",
                        name="Dead277",
                        package_name="zam.deltb",
                        user_id=2001,
                        executor_workspace=str(ws),
                        place_id=2753915549,
                        heartbeat_timeout_sec=60.0,
                    ),
                    AccountProfile(
                        id="dead280",
                        name="Dead280",
                        package_name="zam.deltc",
                        user_id=2002,
                        executor_workspace=str(ws),
                        place_id=2753915549,
                        heartbeat_timeout_sec=60.0,
                    ),
                    AccountProfile(
                        id="live280",
                        name="Live280",
                        package_name="zam.deltd",
                        user_id=2003,
                        executor_workspace=str(ws),
                        place_id=2753915549,
                        heartbeat_timeout_sec=60.0,
                    ),
                ],
            )
            eng_root = WatchdogEngine(
                cfg_root,
                backend=root_mock,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )
            eng_root.run_once()

            self.assertFalse(eng_root._trackers["dead277"].status.halted)
            self.assertEqual(eng_root._trackers["dead277"].status.total_rejoins, 0)
            self.assertFalse(eng_root._trackers["dead280"].status.halted)
            self.assertEqual(eng_root._trackers["dead280"].status.total_rejoins, 0)
            self.assertTrue(eng_root._trackers["live280"].status.halted)
            self.assertEqual(eng_root._trackers["live280"].status.last_error_code, 280)

    def test_bug3_delayed_pre_error_subsecond_ok_hb_does_not_cancel_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "Delta" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            wall = 1700030200.0
            mono = 200.0
            tb = _RecordingTermuxBasicBackend()
            acc = AccountProfile(
                id="subsec",
                name="SubSec",
                package_name="zam.deltb",
                user_id=9601,
                executor_workspace=str(ws),
                place_id=2753915549,
            )
            engine = WatchdogEngine(
                PotatoConfig(backend_mode=BackendMode.TERMUX_BASIC, startup_grace_sec=10.0, accounts=[acc]),
                backend=tb,
                clock=lambda: wall,
                monotonic_clock=lambda: mono,
                sleeper=lambda _s: None,
            )
            engine.run_once()
            tr = engine._trackers["subsec"]

            # E267 enters 30s cooldown at wall=250.4 (previous heartbeat ts=248.0).
            cd_wall = 1700030250.4
            mono = 250.4
            wall = cd_wall
            tr.next_allowed_rejoin_ts = mono + 30.0
            tr.status.next_allowed_rejoin_ts = wall + 30.0
            tr.deferred_cooldown_set_wall_ts = cd_wall
            tr.deferred_cooldown_hb_ts = 1700030248.0
            tr.status.consecutive_failures = 1
            tr.status.last_error_code = 267
            tr.status.state = "cooldown"

            # Delayed pre-error sub-second ok heartbeat stamped 250.1 (< 250.4, though > 248.0 and >= floor(250.4)).
            mono = 250.6
            wall = 1700030250.6
            engine.heartbeat_store.record_heartbeat(
                HeartbeatPayload(
                    account_id="subsec",
                    user_id=9601,
                    place_id=2753915549,
                    timestamp=1700030250.1,
                    fps=60.0,
                    source="http",
                    received_at=wall,
                )
            )
            engine.run_once()
            self.assertIsNotNone(tr.next_allowed_rejoin_ts)
            self.assertEqual(tr.status.state, "cooldown")
            self.assertEqual(tr.status.consecutive_failures, 1)
            self.assertEqual(tr.status.last_error_code, 267)

            # Post-error sub-second ok heartbeat stamped 250.6 (>= 250.4) clears cooldown to running.
            mono = 250.8
            wall = 1700030250.8
            engine.heartbeat_store.record_heartbeat(
                HeartbeatPayload(
                    account_id="subsec",
                    user_id=9601,
                    place_id=2753915549,
                    timestamp=1700030250.6,
                    fps=60.0,
                    source="http",
                    received_at=wall,
                )
            )
            engine.run_once()
            self.assertIsNone(tr.next_allowed_rejoin_ts)
            self.assertEqual(tr.status.state, "running")
            self.assertEqual(tr.status.consecutive_failures, 0)
            self.assertIsNone(tr.status.last_error_code)

    def test_bug4_and_5_share_link_priority_valueerror_fallback_and_lua_round2_guards(self) -> None:
        resolver = ShareLinkResolver()
        cases = (
            (
                {
                    "privateServerInviteData": {
                        "placeId": 2753915549,
                        "linkCode": "NESTED_LINK_CODE",
                        "privateServerAccessCode": "NESTED_PS_ACCESS",
                        "accessCode": "NESTED_ACCESS",
                    },
                    "linkCode": "TOP_LINK_CODE",
                },
                "NESTED_LINK_CODE",
            ),
            (
                {
                    "privateServerInviteData": {
                        "placeId": 2753915549,
                        "privateServerAccessCode": "NESTED_PS_ACCESS",
                        "accessCode": "NESTED_ACCESS",
                    },
                    "linkCode": "TOP_LINK_CODE",
                },
                "TOP_LINK_CODE",
            ),
            (
                {
                    "privateServerInviteData": {
                        "placeId": 2753915549,
                        "privateServerAccessCode": "ONLY_PS_ACCESS",
                    }
                },
                "ONLY_PS_ACCESS",
            ),
            (
                {"placeId": 2753915549, "accessCode": "ONLY_TOP_ACCESS"},
                "ONLY_TOP_ACCESS",
            ),
        )
        for payload, expected_code in cases:
            with mock.patch.object(resolver, "_request_json", return_value=payload):
                resolved = resolver.resolve_share_link("AbCd1234", "_|WARNING:dummy")
            self.assertEqual(resolved.private_server_access_code, expected_code)

        # ValueError from ShareLinkResolver falls back cleanly in both _build_recovery_uri and _resolve_test_rejoin_uri.
        class _RaisingResolver(ShareLinkResolver):
            def resolve_share_link(self, link_id: str, cookie: str, link_type: str = "Server") -> Any:
                raise ValueError("malformed share link response")

        acc = AccountProfile(
            id="sl1",
            name="SL1",
            package_name="zam.deltb",
            join_mode=JoinMode.SHARE_LINK,
            share_code="AbCd1234",
            cookie_env_or_ref="env:POTATO_TEST_SL_COOKIE",
        )
        expected_fallback = "roblox://navigation/share_links?code=AbCd1234&type=Server"
        engine = WatchdogEngine(
            PotatoConfig(backend_mode=BackendMode.MOCK, accounts=[acc]),
            backend=MockBackend(),
            share_link_resolver=_RaisingResolver(),
            sleeper=lambda _s: None,
        )
        dec = evaluate_recovery(error_code=277, event_kind="lua_error", message="Lost connection")
        uri_eng, _ = engine._build_recovery_uri(engine._trackers["sl1"], dec, "_|WARNING:dummy")
        self.assertEqual(uri_eng, expected_fallback)

        with (
            mock.patch.dict(os.environ, {"POTATO_TEST_SL_COOKIE": "_|WARNING:dummy"}, clear=False),
            mock.patch.object(ShareLinkResolver, "resolve_share_link", side_effect=ValueError("bad share link")),
        ):
            uri_cli = cli._resolve_test_rejoin_uri(acc, dry_run=False)
        self.assertEqual(uri_cli, expected_fallback)

        # Lua Round-2 guards: inspectErrorPrompt preserves lastErrorCode unconditionally,
        # bindPromptGui wraps ov:GetChildren() in pcall, and ALL-CAPS Vietnamese button escapes exist.
        lua_text = (PROJECT_ROOT / "lua" / "potato_bridge.luau").read_text(encoding="utf-8")
        self.assertRegex(
            lua_text,
            r"local code = extractErrorCode\(combinedMsg, guiCodeEnum\) or guiCode\n"
            r"[ \t]*if code == nil and lastErrorCode ~= nil then\n"
            r"[ \t]*code = lastErrorCode\n"
            r"[ \t]*end",
        )
        self.assertRegex(
            lua_text,
            r'GetPropertyChangedSignal\("Enabled"\):Connect\(function\(\)[\s\S]{0,400}'
            r"local ov = disconnectState\.boundPromptOverlay\n"
            r"[ \t]*if ov ~= nil then\n"
            r"[ \t]*pcall\(function\(\)\n"
            r"[ \t]*for _, child in ipairs\(ov:GetChildren\(\)\) do",
        )

        # Pure-ASCII decimal byte escapes for ALL-CAPS Vietnamese labels after ASCII string.lower().
        expected_escapes = (
            (r"r\225\187\156i kh\225\187\142i", "RỜI KHỎI"),
            (r"tho\195\129t", "THOÁT"),
            (r"h\225\187\166y", "HỦY"),
            (r"\196\144\195\147ng", "ĐÓNG"),
            (r"k\225\186\190t n\225\187\144i l\225\186\160i", "KẾT NỐI LẠI"),
            (r"th\225\187\172 l\225\186\160i", "THỬ LẠI"),
        )
        for lua_lit, original_upper in expected_escapes:
            self.assertIn(f'"{lua_lit}"', lua_text)
            decoded = re.sub(
                r"\\(\d{1,3})",
                lambda m: chr(int(m.group(1))),
                lua_lit,
            ).encode("latin-1").decode("utf-8")
            ascii_lowered = "".join(c.lower() if "A" <= c <= "Z" else c for c in original_upper)
            self.assertEqual(decoded, ascii_lowered)


class TestVip1RootKillLoopAndLandscapeShouko(unittest.TestCase):
    """Regressions from live VIP-1 backend=root screenshot (#260/#261)."""

    def test_post_launch_missing_heartbeat_defers_for_alive_and_high_cpu_clones(self) -> None:
        from potato_rejoin.heartbeat import HeartbeatEvaluation
        from potato_rejoin.models import HeartbeatPayload

        for req_hb, cpu_pct, age_deferred, age_fires in (
            (False, 12.0, 60.0, 110.0),   # grace=45 + timeout=60 = 105s
            (True, 172.5, 80.0, 140.0),   # high-CPU loading extends to max(135, 105)=135s
            (True, 10.0, None, 50.0),     # idle CPU with explicit require_heartbeat fires post-grace
        ):
            backend = MockBackend(installed_packages=["zam.deltc"])
            cfg = PotatoConfig(
                accounts=[
                    AccountProfile(
                        id="c2",
                        name="c2",
                        package_name="zam.deltc",
                        place_id=1537690962,
                        user_id=2002,
                        heartbeat_timeout_sec=60.0,
                        require_heartbeat=req_hb,
                    )
                ],
                startup_grace_sec=45.0,
            )
            eng = WatchdogEngine(cfg, backend=backend)
            tr = eng._trackers["c2"]
            tr.last_launch_ts = 100.0
            tr.last_launch_wall_ts = 1000.0
            tr.runtime_user_id = 2002
            pre_payload = HeartbeatPayload(
                account_id="c2",
                package_name="zam.deltc",
                user_id=2002,
                timestamp=985.0,
                source="file",
                received_at=985.0,
            )
            hb_eval = HeartbeatEvaluation(
                healthy=True,
                status="fresh",
                age_sec=60.0,
                payload=pre_payload,
            )
            if age_deferred is not None:
                ev, _dec, _init = eng._classify_account_incident(
                    tr,
                    alive=True,
                    cpu_percent=cpu_pct,
                    in_foreground=True,
                    hb_eval=hb_eval,
                    lua_events=[],
                    log_events=[],
                    enabled_count=5,
                    mono_now=100.0 + age_deferred,
                    wall_now=1000.0 + age_deferred,
                )
                self.assertIsNone(ev, f"Should defer missing HB for req_hb={req_hb} cpu={cpu_pct} at +{age_deferred}s")

            ev2, _dec2, _init2 = eng._classify_account_incident(
                tr,
                alive=True,
                cpu_percent=cpu_pct,
                in_foreground=True,
                hb_eval=hb_eval,
                lua_events=[],
                log_events=[],
                enabled_count=5,
                mono_now=100.0 + age_fires,
                wall_now=1000.0 + age_fires,
            )
            self.assertIsNotNone(ev2)
            assert ev2 is not None
            self.assertEqual(ev2.kind, "heartbeat_stale")
            self.assertIn("Awaiting post-launch heartbeat", ev2.message)

    def test_root_auto_bind_ignores_dead_and_cooldown_peers(self) -> None:
        ws = "/storage/emulated/0/Delta/Workspace"
        backend = MockBackend(installed_packages=["zam.delte", "zam.deltf"])
        cfg = PotatoConfig(
            accounts=[
                AccountProfile(id="c4", name="c4", package_name="zam.delte", place_id=1, executor_workspace=ws),
                AccountProfile(id="c5", name="c5", package_name="zam.deltf", place_id=1, executor_workspace=ws),
            ],
            startup_grace_sec=45.0,
        )
        eng = WatchdogEngine(cfg, backend=backend)
        t4, t5 = eng._trackers["c4"], eng._trackers["c5"]
        t4.last_launch_ts = 10.0
        t4.last_launch_wall_ts = 1000.0
        t4.status.pid = None  # dead / cooldown
        t4.status.state = "cooldown"
        t5.last_launch_ts = 20.0
        t5.last_launch_wall_ts = 1010.0
        t5.status.pid = 33333  # sole alive unbound peer
        t5.status.state = "launching"

        from potato_rejoin.models import HeartbeatPayload

        eng.heartbeat_store.record_heartbeat(
            HeartbeatPayload(
                account_id="",
                package_name="",
                user_id=5005,
                username="CloneFiveLive",
                timestamp=1025.0,
                source="file",
                received_at=1025.0,
            )
        )
        eng._try_bind_unmatched_heartbeats([t4, t5], wall_now=1026.0)
        self.assertEqual(t5.runtime_user_id, 5005)
        self.assertIsNone(t4.runtime_user_id)

    def test_sticky_e285_cleared_and_in_grace_alive_285_suppressed(self) -> None:
        from potato_rejoin.error_policy import RecoveryAction, RecoveryDecision
        from potato_rejoin.heartbeat import HeartbeatEvaluation
        from potato_rejoin.models import DetectionEvent
        from potato_rejoin.parsers import LogEvent

        backend = MockBackend(installed_packages=["zam.deltb"])
        cfg = PotatoConfig(
            accounts=[AccountProfile(id="c1", name="c1", package_name="zam.deltb", place_id=1)],
            startup_grace_sec=45.0,
        )
        eng = WatchdogEngine(cfg, backend=backend)
        tr = eng._trackers["c1"]
        tr.last_launch_ts = 100.0
        tr.last_launch_wall_ts = 1000.0
        hb_empty = HeartbeatEvaluation(healthy=False, status="missing", age_sec=None, payload=None)

        ev_285 = LogEvent(
            kind="flog_disconnect",
            package_name="zam.deltb",
            pid=111,
            error_code=285,
            detail="Sending disconnect with reason: 285",
            raw_line="Sending disconnect with reason: 285",
        )
        ev_none, _d, _i = eng._classify_account_incident(
            tr,
            alive=True,
            cpu_percent=50.0,
            in_foreground=True,
            hb_eval=hb_empty,
            lua_events=[],
            log_events=[ev_285],
            enabled_count=1,
            mono_now=110.0,
            wall_now=1010.0,
        )
        self.assertIsNone(ev_none)

        # Sticky error_code must clear when subsequent incident has error_code=None.
        tr.status.last_error_code = 285
        eng._phase4_handle_decision(
            tr,
            DetectionEvent(
                kind="process_died",
                account_id="c1",
                package_name="zam.deltb",
                error_code=None,
                message="Process zam.deltb is no longer running",
                source="proc",
                timestamp=1060.0,
            ),
            RecoveryDecision(
                action=RecoveryAction.REJOIN_SAME,
                should_rejoin=True,
                force_stop=False,
                cooldown_sec=30.0,
                reason="test",
            ),
            is_initial_launch=False,
            mono_now=160.0,
            wall_now=1060.0,
        )
        self.assertIsNone(tr.status.last_error_code)

    def test_landscape_shouko_tui_style_and_multiclone_wizard_defaults(self) -> None:
        from potato_rejoin import setup_wizard as sw_mod

        backend = MockBackend(
            installed_packages=["zam.deltb", "zam.deltc", "zam.deltd", "zam.delte", "zam.deltf"]
        )
        cfg, _summary = sw_mod.auto_setup_config(backend, default_place_id=1537690962)
        self.assertEqual(cfg.startup_grace_sec, 90.0)
        self.assertEqual(cfg.launch_stagger_sec, 12.0)
        self.assertTrue(all(a.heartbeat_timeout_sec == 120.0 for a in cfg.accounts))
        self.assertTrue(all(a.require_heartbeat is False for a in cfg.accounts))

        snap = {
            "tool_name": "Potato Rejoin",
            "backend_mode": "root",
            "tick_count": 93,
            "uptime_sec": 489.0,
            "system_cpu_percent": 56.9,
            "system_ram_percent": 41.9,
            "check_method": "hybrid",
            "summary": {"total_accounts": 1, "healthy": 1, "rejoining": 0, "paused": 0, "halted": 0},
            "accounts": [
                {
                    "account_id": "c1",
                    "package_name": "zam.deltb",
                    "username": "RobloxPlayer12345678",
                    "state": "running",
                    "total_rejoins": 3,
                }
            ],
            "events": [],
        }
        with mock.patch.dict(os.environ, {"POTATO_TUI_WIDTH": "136"}):
            rendered = cli.render_tui_snapshot(snap, use_ansi=True, tui_style="shouko")
            plain = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", rendered)
            self.assertIn("CPU: 56.9% | RAM: 41.90%", plain)
            self.assertIn("RobloxPlayer12345678", plain)
            self.assertIn("rj=3", plain)
            self.assertNotIn("HB AGE", plain)
            for line in plain.splitlines():
                self.assertLessEqual(len(line), 136)


if __name__ == "__main__":
    unittest.main()
