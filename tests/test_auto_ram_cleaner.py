"""Regression tests for Auto RAM Cleaner & non-destructive Lua Low-GFX Cleaner."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import math
from pathlib import Path
import re
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import potato_rejoin
from potato_rejoin import cli, engine as engine_mod, optimizer, termux_menu
from potato_rejoin.backends import CommandResult, MockBackend
from potato_rejoin.config import (
    config_to_dict,
    default_example_config,
    load_config,
    config_from_dict,
    save_config,
    validate_config,
)
from potato_rejoin.engine import WatchdogEngine
from potato_rejoin.error_policy import HourlyCircuitBreaker, evaluate_recovery
from potato_rejoin.models import (
    AccountProfile,
    BackendMode,
    HeartbeatPayload,
    OptimizerConfig,
    PotatoConfig,
    RecoveryAction,
)
from potato_rejoin.optimizer import (
    TRIM_MEMORY_LEVELS,
    send_trim_memory,
    trim_running_packages_memory,
)
from potato_rejoin.setup_wizard import deploy_lua_bridge, render_customized_bridge_luau
from potato_rejoin.termux_menu import run_simple_menu

EXPECTED_BRIDGE_SHA256 = "8b4cc73e0d5ff073ffcaf97d675421efa5a5a7468c234a72868dd64817667948"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _strip_lua_comments(source: str) -> str:
    """Strip Luau long comments (`--[[...]]`) and single-line comments (`--...`)."""
    no_block = re.sub(r"--\[(=*)\[.*?\]\1\]", "", source, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_block)


def _set_mock_pss_kb(backend: MockBackend, pkg: str, pss_kb: int) -> None:
    with backend._lock:
        proc = backend._running[pkg]
        proc.pss_kb = pss_kb
        proc.rss_kb = max(proc.rss_kb, pss_kb + 32_768)


def _set_mock_pid(backend: MockBackend, pkg: str, new_pid: int, pss_kb: int) -> None:
    with backend._lock:
        proc = backend._running[pkg]
        proc.pid = new_pid
        proc.pss_kb = pss_kb
        proc.rss_kb = max(proc.rss_kb, pss_kb + 32_768)


class _RecordingBackend:
    """Minimal shell backend double for optimizer trim tests."""

    def __init__(
        self,
        *,
        can_force_stop: bool = True,
        responses: dict[str, CommandResult] | None = None,
        name: str = "root",
    ) -> None:
        self.can_force_stop = can_force_stop
        self.can_read_proc = can_force_stop
        self.name = name
        self._responses = dict(responses or {})
        self.commands: list[str] = []
        self.written_files: dict[str, str] = {}

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        del timeout
        self.commands.append(cmd)
        if cmd in self._responses:
            return self._responses[cmd]
        return CommandResult(returncode=0, stdout="", stderr="")

    def write_file(self, path: str, content: str) -> bool:
        self.written_files[path] = content
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content.encode("utf-8"))
        return True


class TestOptimizerConfigAndExample(unittest.TestCase):
    """OptimizerConfig defaults, legacy migration, strict validation, and config.example.json parity."""

    def test_defaults_and_legacy_config_loading(self) -> None:
        opt = OptimizerConfig()
        self.assertIs(opt.auto_ram_cleaner, False)
        self.assertEqual(opt.ram_trim_threshold_percent, 82.0)
        self.assertEqual(opt.ram_trim_interval_sec, 900.0)
        self.assertEqual(opt.max_account_ram_mb, 0)
        self.assertIs(opt.lua_low_gfx, False)

        base_dict = config_to_dict(default_example_config())
        legacy_dict = copy.deepcopy(base_dict)
        for key in (
            "auto_ram_cleaner",
            "ram_trim_threshold_percent",
            "ram_trim_interval_sec",
            "max_account_ram_mb",
            "lua_low_gfx",
        ):
            self.assertIn(key, legacy_dict["optimizer"])
            del legacy_dict["optimizer"][key]

        legacy_cfg = config_from_dict(legacy_dict)
        validate_config(legacy_cfg)
        self.assertIs(legacy_cfg.optimizer.auto_ram_cleaner, False)
        self.assertEqual(legacy_cfg.optimizer.ram_trim_threshold_percent, 82.0)
        self.assertEqual(legacy_cfg.optimizer.ram_trim_interval_sec, 900.0)
        self.assertEqual(legacy_cfg.optimizer.max_account_ram_mb, 0)
        self.assertIs(legacy_cfg.optimizer.lua_low_gfx, False)

        no_opt_dict = copy.deepcopy(base_dict)
        del no_opt_dict["optimizer"]
        no_opt_cfg = config_from_dict(no_opt_dict)
        validate_config(no_opt_cfg)
        self.assertEqual(no_opt_cfg.optimizer, OptimizerConfig())

    def test_validation_and_parsing_reject_invalid_values(self) -> None:
        base_dict = config_to_dict(default_example_config())

        # Valid boundary values pass
        for thr, iv, max_mb in (
            (50.0, 60.0, 0),
            (99.0, 86400.0, 256),
            (82, 900, 16384),
        ):
            d = copy.deepcopy(base_dict)
            d["optimizer"].update(
                {
                    "auto_ram_cleaner": True,
                    "lua_low_gfx": True,
                    "ram_trim_threshold_percent": thr,
                    "ram_trim_interval_sec": iv,
                    "max_account_ram_mb": max_mb,
                }
            )
            cfg = config_from_dict(d)
            validate_config(cfg)

        # config_from_dict rejects bool / NaN / ±Inf / huge int / float for int
        parse_bad: list[tuple[str, Any]] = [
            ("auto_ram_cleaner", 1),
            ("auto_ram_cleaner", "true"),
            ("lua_low_gfx", 0),
            ("lua_low_gfx", "yes"),
            ("ram_trim_threshold_percent", True),
            ("ram_trim_threshold_percent", False),
            ("ram_trim_threshold_percent", float("nan")),
            ("ram_trim_threshold_percent", float("inf")),
            ("ram_trim_threshold_percent", float("-inf")),
            ("ram_trim_threshold_percent", 10**400),
            ("ram_trim_threshold_percent", "82"),
            ("ram_trim_interval_sec", True),
            ("ram_trim_interval_sec", False),
            ("ram_trim_interval_sec", float("nan")),
            ("ram_trim_interval_sec", float("inf")),
            ("ram_trim_interval_sec", float("-inf")),
            ("ram_trim_interval_sec", 10**400),
            ("max_account_ram_mb", True),
            ("max_account_ram_mb", False),
            ("max_account_ram_mb", 1400.0),
            ("max_account_ram_mb", 1400.5),
            ("max_account_ram_mb", float("nan")),
            ("max_account_ram_mb", float("inf")),
            ("max_account_ram_mb", "1400"),
        ]
        for field_name, bad_val in parse_bad:
            d = copy.deepcopy(base_dict)
            d["optimizer"][field_name] = bad_val
            with self.subTest(phase="parse", field=field_name, value=repr(bad_val)):
                with self.assertRaises(ValueError):
                    config_from_dict(d)

        # validate_config rejects direct dataclass mutations: bool / NaN / ±Inf / out-of-range
        validate_bad: list[tuple[str, Any]] = [
            ("auto_ram_cleaner", 1),
            ("lua_low_gfx", "false"),
            ("ram_trim_threshold_percent", True),
            ("ram_trim_threshold_percent", math.nan),
            ("ram_trim_threshold_percent", math.inf),
            ("ram_trim_threshold_percent", -math.inf),
            ("ram_trim_threshold_percent", 10**400),
            ("ram_trim_threshold_percent", 49.9),
            ("ram_trim_threshold_percent", 99.1),
            ("ram_trim_threshold_percent", -10.0),
            ("ram_trim_interval_sec", False),
            ("ram_trim_interval_sec", math.nan),
            ("ram_trim_interval_sec", math.inf),
            ("ram_trim_interval_sec", -math.inf),
            ("ram_trim_interval_sec", 10**400),
            ("ram_trim_interval_sec", 59.9),
            ("ram_trim_interval_sec", 86400.1),
            ("ram_trim_interval_sec", 0.0),
            ("max_account_ram_mb", True),
            ("max_account_ram_mb", 512.0),
            ("max_account_ram_mb", math.nan),
            ("max_account_ram_mb", math.inf),
            ("max_account_ram_mb", -1),
            ("max_account_ram_mb", 1),
            ("max_account_ram_mb", 255),
            ("max_account_ram_mb", 16385),
        ]
        for field_name, bad_val in validate_bad:
            cfg = default_example_config()
            setattr(cfg.optimizer, field_name, bad_val)
            with self.subTest(phase="validate", field=field_name, value=repr(bad_val)):
                with self.assertRaises(ValueError) as ctx:
                    validate_config(cfg)
                self.assertIn(f"optimizer.{field_name}", str(ctx.exception))

    def test_config_example_json_parity_and_pure_lf(self) -> None:
        example_path = PROJECT_ROOT / "config.example.json"
        raw_bytes = example_path.read_bytes()
        self.assertNotIn(b"\r", raw_bytes, "config.example.json must be pure LF (CR=0)")
        loaded_json = json.loads(raw_bytes.decode("utf-8"))
        self.assertEqual(loaded_json, config_to_dict(default_example_config()))
        validate_config(load_config(example_path))


class TestSendTrimMemoryOptimizer(unittest.TestCase):
    """send_trim_memory, trim_running_packages_memory, and no kernel reclaim/drop_caches."""

    def test_level_validation_and_bare_string_rejected(self) -> None:
        self.assertEqual(
            TRIM_MEMORY_LEVELS,
            (
                "RUNNING_MODERATE",
                "RUNNING_LOW",
                "RUNNING_CRITICAL",
                "UI_HIDDEN",
                "BACKGROUND",
                "MODERATE",
                "COMPLETE",
            ),
        )
        backend = _RecordingBackend(can_force_stop=True)

        # Case-insensitive & trimmed level accepted
        res = send_trim_memory(backend, "com.roblox.client", level=" running_low ")
        self.assertTrue(res.ok)
        self.assertEqual(backend.commands, ["am send-trim-memory com.roblox.client RUNNING_LOW"])

        for bad_level in ("", "INVALID", "LOW", "CRITICAL; rm -rf /", 15, None, True):
            with self.subTest(bad_level=bad_level):
                with self.assertRaises(ValueError):
                    send_trim_memory(backend, "com.roblox.client", level=bad_level)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    trim_running_packages_memory(backend, ["com.roblox.client"], level=bad_level)  # type: ignore[arg-type]

        for bad_pkg in ("", "com.roblox;id", "../evil"):
            with self.assertRaises(ValueError):
                send_trim_memory(backend, bad_pkg)

        for bare in ("com.roblox.client", b"com.roblox.client", bytearray(b"com.roblox.client")):
            with self.subTest(bare_type=type(bare).__name__):
                with self.assertRaises(TypeError):
                    trim_running_packages_memory(backend, bare)  # type: ignore[arg-type]

    def test_dedup_order_and_non_privileged_zero_shell_calls(self) -> None:
        unpriv = _RecordingBackend(can_force_stop=False, name="termux_basic")
        single = send_trim_memory(unpriv, "com.roblox.client")
        self.assertFalse(single.ok)
        self.assertEqual(single.detail, "requires Root/Shizuku/ADB")
        self.assertEqual(unpriv.commands, [])

        batch_unpriv = trim_running_packages_memory(
            unpriv,
            ["zam.deltb", "com.roblox.client", "zam.deltb", "", "   "],
            level="COMPLETE",
            kill_background=True,
        )
        self.assertEqual(unpriv.commands, [])
        self.assertEqual(
            [r.step for r in batch_unpriv],
            ["trim_memory:zam.deltb", "trim_memory:com.roblox.client", "kill_background"],
        )
        self.assertTrue(all(not r.ok and r.detail == "requires Root/Shizuku/ADB" for r in batch_unpriv))

        priv = _RecordingBackend(can_force_stop=True)
        batch_priv = trim_running_packages_memory(
            priv,
            ["zam.deltb", "", "com.roblox.client", "zam.deltb", "com.roblox.client.vnggames", "  "],
            level="running_critical",
            kill_background=True,
        )
        self.assertEqual(
            priv.commands,
            [
                "am send-trim-memory zam.deltb RUNNING_CRITICAL",
                "am send-trim-memory com.roblox.client RUNNING_CRITICAL",
                "am send-trim-memory com.roblox.client.vnggames RUNNING_CRITICAL",
                "am kill-all",
            ],
        )
        self.assertTrue(all(r.ok for r in batch_priv))

        priv_no_kill = _RecordingBackend(can_force_stop=True)
        batch_no_kill = trim_running_packages_memory(
            priv_no_kill,
            ["com.roblox.client", "com.roblox.client"],
            kill_background=False,
        )
        self.assertEqual(
            priv_no_kill.commands,
            ["am send-trim-memory com.roblox.client RUNNING_CRITICAL"],
        )
        self.assertEqual(len(batch_no_kill), 1)
        self.assertTrue(batch_no_kill[0].ok)

    def test_silent_rc0_am_errors_fail_cleanly(self) -> None:
        error_payloads = [
            ("stdout", "Error: unknown process com.roblox.client\n"),
            ("stderr", "Exception occurred while executing 'send-trim-memory':\n"),
            ("stdout", "java.lang.SecurityException: Permission Denial\n"),
            ("stderr", "Permission Denial: sendTrimMemory from pid=123\n"),
            ("stdout", "Can't find service: activity\n"),
        ]
        for stream, msg in error_payloads:
            with self.subTest(stream=stream, msg=msg.strip()):
                res_obj = CommandResult(
                    returncode=0,
                    stdout=msg if stream == "stdout" else "",
                    stderr=msg if stream == "stderr" else "",
                )
                backend = _RecordingBackend(
                    can_force_stop=True,
                    responses={
                        "am send-trim-memory com.roblox.client RUNNING_CRITICAL": res_obj,
                        "am kill-all": res_obj,
                    },
                )
                steps = trim_running_packages_memory(
                    backend,
                    ["com.roblox.client"],
                    level="RUNNING_CRITICAL",
                    kill_background=True,
                )
                self.assertEqual(len(steps), 2)
                for step in steps:
                    self.assertFalse(step.ok)
                    self.assertEqual(step.returncode, 1)
                    self.assertTrue(step.detail)

        timeout_backend = _RecordingBackend(
            can_force_stop=True,
            responses={
                "am send-trim-memory com.roblox.client RUNNING_CRITICAL": CommandResult(
                    returncode=124, stdout="", stderr="", timed_out=True
                ),
            },
        )
        t_step = send_trim_memory(timeout_backend, "com.roblox.client")
        self.assertFalse(t_step.ok)
        self.assertIn("timed out", t_step.detail)

    def test_no_drop_caches_or_proc_reclaim_in_optimizer_or_engine(self) -> None:
        for rel in ("src/potato_rejoin/optimizer.py", "src/potato_rejoin/engine.py"):
            src = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("drop_caches", src, msg=f"Forbidden drop_caches in {rel}")
            self.assertIsNone(
                re.search(r"/proc/[^\s\"']*reclaim", src, flags=re.IGNORECASE),
                msg=f"Forbidden /proc/.../reclaim in {rel}",
            )


class TestRamLimitErrorPolicy(unittest.TestCase):
    """error_policy handling for ram_limit incidents."""

    def test_ram_limit_maps_to_force_stop_clean_wait_without_code_misparse(self) -> None:
        messages = [
            "PSS RAM 1536 MB >= 1400 MB (single-tab leak recycle)",
            "PSS RAM 277 MB >= 256 MB (single-tab leak recycle)",
            "PSS RAM 529 MB >= 512 MB (single-tab leak recycle)",
            "PSS RAM 267 MB >= 256 MB",
        ]
        for msg in messages:
            with self.subTest(message=msg):
                dec = evaluate_recovery(
                    event_kind="ram_limit",
                    message=msg,
                    consecutive_failures=5,
                )
                self.assertEqual(dec.action, RecoveryAction.FORCE_STOP_CLEAN_WAIT)
                self.assertIsNone(dec.error_code)
                self.assertTrue(dec.should_rejoin)
                self.assertFalse(dec.halt_account)
                self.assertTrue(dec.force_stop)
                self.assertTrue(dec.clean_cache)
                self.assertFalse(dec.alert_required)

    def test_ram_limit_only_halts_when_hourly_circuit_breaker_trips(self) -> None:
        now = 1000.0
        cb = HourlyCircuitBreaker(window_sec=3600.0, clock=lambda: now)
        dec_ok = evaluate_recovery(
            event_kind="ram_limit",
            message="PSS RAM 1536 MB >= 1400 MB",
            consecutive_failures=0,
            account_id="acc-1",
            max_rejoins_per_hour=2,
            circuit_breaker=cb,
            now=now,
        )
        self.assertFalse(dec_ok.halt_account)
        self.assertTrue(dec_ok.should_rejoin)

        cb.record_rejoin("acc-1", now=now + 10.0)
        cb.record_rejoin("acc-1", now=now + 20.0)

        dec_tripped = evaluate_recovery(
            event_kind="ram_limit",
            message="PSS RAM 1536 MB >= 1400 MB",
            consecutive_failures=0,
            account_id="acc-1",
            max_rejoins_per_hour=2,
            circuit_breaker=cb,
            now=now + 30.0,
        )
        self.assertTrue(dec_tripped.halt_account)
        self.assertFalse(dec_tripped.should_rejoin)
        self.assertIsNone(dec_tripped.error_code)


class TestLuaLowGfxBridgeAndRenderer(unittest.TestCase):
    """Luau bridge parity, SHA-256, non-destructive Low-GFX code, and renderer patching."""

    def test_bridge_parity_lf_sha256_defaults_and_zero_destroy(self) -> None:
        lua_path = PROJECT_ROOT / "lua" / "potato_bridge.luau"
        pkg_path = PROJECT_ROOT / "src" / "potato_rejoin" / "data" / "potato_bridge.luau"
        lua_bytes = lua_path.read_bytes()
        pkg_bytes = pkg_path.read_bytes()
        self.assertEqual(lua_bytes, pkg_bytes)
        self.assertNotIn(b"\r", lua_bytes)
        self.assertEqual(hashlib.sha256(lua_bytes).hexdigest(), EXPECTED_BRIDGE_SHA256)

        text = lua_bytes.decode("utf-8")
        self.assertRegex(text, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")
        self.assertRegex(text, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*false[ \t]*,")
        self.assertRegex(text, r"(?m)^[ \t]*LOW_GFX_SWEEP_INTERVAL_SEC[ \t]*=[ \t]*180[ \t]*,")

        start_marker = "local LOW_GFX_SWEEP_BATCH_SIZE"
        end_marker = "if CONFIG.LOW_GFX_CLEANER == true then"
        start_idx = text.index(start_marker)
        end_idx = text.index(end_marker) + 120
        low_gfx_code = _strip_lua_comments(text[start_idx:end_idx])
        self.assertNotIn(":Destroy(", low_gfx_code)
        self.assertNotRegex(low_gfx_code, r"\bDestroy\b")

    def test_render_and_deploy_low_gfx_preserves_fps_cap_zero(self) -> None:
        lua_path = PROJECT_ROOT / "lua" / "potato_bridge.luau"
        rendered_on = render_customized_bridge_luau(lua_path, low_gfx=True)
        self.assertRegex(rendered_on, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*true[ \t]*,")
        self.assertRegex(rendered_on, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")
        self.assertRegex(rendered_on, r"(?m)^[ \t]*BLACK_SCREEN[ \t]*=[ \t]*false[ \t]*,")
        self.assertNotIn("\r", rendered_on)

        rendered_off = render_customized_bridge_luau(lua_path, low_gfx=False)
        self.assertRegex(rendered_off, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*false[ \t]*,")
        self.assertRegex(rendered_off, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")

        with self.assertRaises(ValueError):
            render_customized_bridge_luau(lua_path, low_gfx=1)  # type: ignore[arg-type]

        # Legacy template without LOW_GFX_CLEANER anchor
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "legacy.luau"
            legacy.write_text(
                "\n".join(
                    [
                        "local CONFIG = {",
                        '    HTTP_ENDPOINT = "http://127.0.0.1:8787",',
                        '    AUTH_TOKEN = "",',
                        "    FPS_CAP = 0,",
                        "    BLACK_SCREEN = false,",
                        '    CUSTOM_SCRIPT_URL = "",',
                        '    ACCOUNT_ID = "",',
                        '    PACKAGE_HINT = "",',
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            legacy_out = render_customized_bridge_luau(legacy, low_gfx=False)
            self.assertIn("FPS_CAP = 0,", legacy_out)
            with self.assertRaises(ValueError):
                render_customized_bridge_luau(legacy, low_gfx=True)

            out_dir = Path(tmp) / "autoexec"
            results = deploy_lua_bridge(lua_path, [out_dir], low_gfx=True, also_write_lua_ext=True)
            self.assertTrue(results and all(r.get("ok") for r in results))
            for fname in ("potato_bridge.luau", "potato_bridge.lua"):
                deployed_text = (out_dir / fname).read_text(encoding="utf-8")
                self.assertRegex(deployed_text, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*true[ \t]*,")
                self.assertRegex(deployed_text, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")


class TestWatchdogEngineRamCleaner(unittest.TestCase):
    """WatchdogEngine host-RAM trim gate, single-tab leak recycler, and deploy_bridge."""

    @staticmethod
    def _make_account(acc_id: str, pkg: str, *, max_rejoins_per_hour: int = 12) -> AccountProfile:
        return AccountProfile(
            id=acc_id,
            name=acc_id,
            package_name=pkg,
            place_id=2753915549,
            heartbeat_timeout_sec=600.0,
            require_heartbeat=False,
            max_rejoins_per_hour=max_rejoins_per_hour,
        )

    def _record_fresh_hb(self, eng: WatchdogEngine, acc: AccountProfile, wall_now: float) -> None:
        eng.heartbeat_store.record_heartbeat(
            HeartbeatPayload(
                timestamp=wall_now,
                account_id=acc.id,
                package_name=acc.package_name,
                place_id=acc.place_id,
            )
        )

    def test_host_ram_trim_threshold_cooldown_snapshot_and_exception_isolation(self) -> None:
        now_wall = 1_700_000_000.0
        now_mono = 100.0
        ram_pct: Any = 81.9

        acc1 = self._make_account("acc-1", "com.roblox.client")
        acc2 = self._make_account("acc-2", "zam.deltb")
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=0.0,
            launch_stagger_sec=0.0,
            check_foreground=False,
            optimizer=OptimizerConfig(
                auto_ram_cleaner=True,
                ram_trim_threshold_percent=82.0,
                ram_trim_interval_sec=300.0,
            ),
            accounts=[acc1, acc2],
        )
        backend = MockBackend(initial_running=["com.roblox.client", "zam.deltb"])
        eng = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )

        with mock.patch.object(engine_mod, "get_system_memory_percent", side_effect=lambda _b: ram_pct):
            # Below threshold -> no trim
            eng.run_once()
            self.assertEqual(
                [c for c in backend.command_history if c.startswith("am send-trim-memory") or c == "am kill-all"],
                [],
            )
            snap0 = eng.get_status_snapshot()
            self.assertEqual(snap0["ram_trim_count"], 0)
            self.assertIsNone(snap0["last_ram_trim_age_sec"])

            # Non-finite RAM value -> ignored
            ram_pct = float("nan")
            now_mono += 10.0
            now_wall += 10.0
            eng.run_once()
            self.assertEqual(eng.get_status_snapshot()["ram_trim_count"], 0)

            # At threshold -> triggers trim + am kill-all
            ram_pct = 82.0
            now_mono += 10.0
            now_wall += 10.0
            eng.run_once()
            trim_cmds = [
                c for c in backend.command_history if c.startswith("am send-trim-memory") or c == "am kill-all"
            ]
            self.assertEqual(
                trim_cmds,
                [
                    "am send-trim-memory com.roblox.client RUNNING_CRITICAL",
                    "am send-trim-memory zam.deltb RUNNING_CRITICAL",
                    "am kill-all",
                ],
            )
            snap1 = eng.get_status_snapshot()
            self.assertEqual(snap1["ram_trim_count"], 1)
            self.assertEqual(snap1["last_ram_trim_age_sec"], 0.0)
            self.assertTrue(any(ev.get("kind") == "ram_trim" for ev in snap1["events"]))

            # Inside 300s cooldown -> skipped, age updates
            now_mono += 120.0
            now_wall += 120.0
            ram_pct = 95.0
            eng.run_once()
            self.assertEqual(eng.get_status_snapshot()["ram_trim_count"], 1)
            self.assertEqual(eng.get_status_snapshot()["last_ram_trim_age_sec"], 120.0)

            # After cooldown -> trims again
            now_mono += 180.0
            now_wall += 180.0
            eng.run_once()
            self.assertEqual(eng.get_status_snapshot()["ram_trim_count"], 2)
            self.assertEqual(eng.get_status_snapshot()["last_ram_trim_age_sec"], 0.0)

            # Exception isolation inside trim_running_packages_memory
            now_mono += 305.0
            now_wall += 305.0
            prev_ticks = eng.get_status_snapshot()["tick_count"]
            with mock.patch.object(
                engine_mod, "trim_running_packages_memory", side_effect=RuntimeError("boom")
            ):
                eng.run_once()
            snap_err = eng.get_status_snapshot()
            self.assertEqual(snap_err["tick_count"], prev_ticks + 1)
            self.assertEqual(snap_err["ram_trim_count"], 2)
            self.assertEqual(snap_err["last_ram_trim_age_sec"], 0.0)

    def test_host_ram_trim_disabled_when_flag_off_or_unprivileged(self) -> None:
        acc = self._make_account("acc-1", "com.roblox.client")

        # auto_ram_cleaner=False
        cfg_off = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=0.0,
            check_foreground=False,
            optimizer=OptimizerConfig(auto_ram_cleaner=False, ram_trim_threshold_percent=50.0),
            accounts=[acc],
        )
        backend_off = MockBackend(initial_running=["com.roblox.client"])
        eng_off = WatchdogEngine(
            cfg_off,
            backend=backend_off,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        with mock.patch.object(engine_mod, "get_system_memory_percent", return_value=95.0):
            eng_off.run_once()
        self.assertEqual(eng_off.get_status_snapshot()["ram_trim_count"], 0)
        self.assertFalse(any("send-trim-memory" in c or c == "am kill-all" for c in backend_off.command_history))

        # can_force_stop=False
        cfg_on = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=0.0,
            check_foreground=False,
            optimizer=OptimizerConfig(auto_ram_cleaner=True, ram_trim_threshold_percent=50.0),
            accounts=[acc],
        )
        backend_unpriv = MockBackend(initial_running=["com.roblox.client"], can_force_stop=False)
        eng_unpriv = WatchdogEngine(
            cfg_on,
            backend=backend_unpriv,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        with mock.patch.object(engine_mod, "get_system_memory_percent", return_value=95.0):
            eng_unpriv.run_once()
        self.assertEqual(eng_unpriv.get_status_snapshot()["ram_trim_count"], 0)
        self.assertFalse(any("send-trim-memory" in c or c == "am kill-all" for c in backend_unpriv.command_history))

    def test_single_tab_recycler_counts_only_fresh_meminfo_and_resets(self) -> None:
        now_wall = 1_700_000_000.0
        now_mono = 100.0
        acc = self._make_account("acc-1", "com.roblox.client")
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=0.0,
            launch_stagger_sec=0.0,
            check_foreground=False,
            optimizer=OptimizerConfig(max_account_ram_mb=1400),
            accounts=[acc],
        )
        backend = MockBackend(initial_running=["com.roblox.client"])
        _set_mock_pss_kb(backend, "com.roblox.client", 1500 * 1024)
        eng = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        eng._meminfo_refresh_interval_sec = 30.0
        tr = eng._trackers["acc-1"]

        # Tick 1 (t=100): fresh high sample -> count = 1, no recycle yet
        self._record_fresh_hb(eng, acc, now_wall)
        eng.run_once()
        self.assertEqual(tr.consecutive_high_ram_samples, 1)
        self.assertEqual(backend.force_stopped_packages, [])

        # Tick 2 (t=110): throttled cache hit (< 30s) -> MUST NOT increment
        now_mono += 10.0
        now_wall += 10.0
        self._record_fresh_hb(eng, acc, now_wall)
        eng.run_once()
        self.assertEqual(tr.consecutive_high_ram_samples, 1)
        self.assertEqual(backend.force_stopped_packages, [])

        # Tick 3 (t=135): refresh due, empty meminfo falls back to cached PSS -> MUST NOT increment
        now_mono += 25.0
        now_wall += 25.0
        self._record_fresh_hb(eng, acc, now_wall)
        with mock.patch.object(backend, "get_meminfo", return_value=""):
            eng.run_once()
        self.assertEqual(tr.consecutive_high_ram_samples, 1)
        self.assertEqual(backend.force_stopped_packages, [])

        # Tick 4 (t=170): fresh reading BELOW threshold -> resets to 0
        now_mono += 35.0
        now_wall += 35.0
        _set_mock_pss_kb(backend, "com.roblox.client", 1200 * 1024)
        self._record_fresh_hb(eng, acc, now_wall)
        eng.run_once()
        self.assertEqual(tr.consecutive_high_ram_samples, 0)

        # Tick 5 (t=205): fresh high reading -> count = 1
        now_mono += 35.0
        now_wall += 35.0
        _set_mock_pss_kb(backend, "com.roblox.client", 1500 * 1024)
        self._record_fresh_hb(eng, acc, now_wall)
        eng.run_once()
        self.assertEqual(tr.consecutive_high_ram_samples, 1)

        # Tick 6 (t=215): PID change between throttled intervals with high PSS -> resets then counts 1 (not 2!)
        now_mono += 10.0
        now_wall += 10.0
        _set_mock_pid(backend, "com.roblox.client", 99991, 1550 * 1024)
        self._record_fresh_hb(eng, acc, now_wall)
        eng.run_once()
        self.assertEqual(tr.consecutive_high_ram_samples, 1)
        self.assertEqual(backend.force_stopped_packages, [])

        # Dead process resets counter directly in _sample_processes_batch
        backend.simulate_crash("com.roblox.client")
        eng._sample_processes_batch([acc], "", mono_now=now_mono + 5.0)
        self.assertEqual(tr.consecutive_high_ram_samples, 0)

        # Launch via open_all_tabs resets counter
        backend.spawn_process("com.roblox.client")
        tr.consecutive_high_ram_samples = 2
        eng.open_all_tabs(stagger_sec=0.0)
        self.assertEqual(tr.consecutive_high_ram_samples, 0)

        # Two consecutive fresh high readings past refresh interval trigger recycle
        _set_mock_pss_kb(backend, "com.roblox.client", 1536 * 1024)
        now_mono += 40.0
        now_wall += 40.0
        self._record_fresh_hb(eng, acc, now_wall)
        eng.run_once()
        self.assertEqual(tr.consecutive_high_ram_samples, 1)
        self.assertEqual(backend.force_stopped_packages, [])

        now_mono += 40.0
        now_wall += 40.0
        self._record_fresh_hb(eng, acc, now_wall)
        eng.run_once()
        self.assertEqual(backend.force_stopped_packages, ["com.roblox.client"])
        self.assertEqual(tr.consecutive_high_ram_samples, 0)
        snap = eng.get_status_snapshot()
        self.assertTrue(any(ev.get("kind") == "ram_limit" for ev in snap["events"]))

    def test_single_tab_recycler_skips_when_any_account_busy_and_picks_highest_pss(self) -> None:
        now_wall = 1_700_000_000.0
        now_mono = 500.0
        acc_low = self._make_account("acc-low", "com.roblox.client")
        acc_high = self._make_account("acc-high", "zam.deltb")
        acc_other = self._make_account("acc-other", "zam.deltc")
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=30.0,
            launch_stagger_sec=0.0,
            check_foreground=False,
            optimizer=OptimizerConfig(max_account_ram_mb=1400),
            accounts=[acc_low, acc_high, acc_other],
        )
        backend = MockBackend(initial_running=["com.roblox.client", "zam.deltb", "zam.deltc"])
        _set_mock_pss_kb(backend, "com.roblox.client", 1500 * 1024)
        _set_mock_pss_kb(backend, "zam.deltb", 1850 * 1024)
        _set_mock_pss_kb(backend, "zam.deltc", 700 * 1024)

        eng = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        # Clear initial startup grace for acc_low & acc_high, keep acc_other inside grace
        eng._trackers["acc-low"].last_launch_ts = now_mono - 100.0
        eng._trackers["acc-high"].last_launch_ts = now_mono - 100.0
        eng._trackers["acc-other"].last_launch_ts = now_mono - 5.0
        eng._trackers["acc-low"].consecutive_high_ram_samples = 2
        eng._trackers["acc-high"].consecutive_high_ram_samples = 2

        samples = {
            "acc-low": (True, 101, None, 10.0, 1500 * 1024),
            "acc-high": (True, 102, None, 10.0, 1850 * 1024),
            "acc-other": (True, 103, None, 10.0, 700 * 1024),
        }
        eng._trackers["acc-low"].last_pss_kb = 1500 * 1024
        eng._trackers["acc-high"].last_pss_kb = 1850 * 1024
        eng._trackers["acc-other"].last_pss_kb = 700 * 1024

        # Busy via startup grace -> skips
        self.assertFalse(
            eng._maybe_recycle_leaking_account(samples, any_launched=False, mono_now=now_mono, wall_now=now_wall)
        )
        self.assertEqual(backend.force_stopped_packages, [])

        # Clear grace, test launching and cooldown states -> skips
        eng._trackers["acc-other"].last_launch_ts = now_mono - 100.0
        for busy_state in ("launching", "cooldown"):
            eng._trackers["acc-other"].status.state = busy_state
            self.assertFalse(
                eng._maybe_recycle_leaking_account(samples, any_launched=False, mono_now=now_mono, wall_now=now_wall),
                msg=f"Should skip when another account is in state={busy_state}",
            )
        self.assertEqual(backend.force_stopped_packages, [])

        # All accounts steady -> recycles ONLY single highest-PSS tab (zam.deltb)
        eng._trackers["acc-other"].status.state = "running"
        recycled = eng._maybe_recycle_leaking_account(
            samples, any_launched=False, mono_now=now_mono, wall_now=now_wall
        )
        self.assertTrue(recycled)
        self.assertEqual(backend.force_stopped_packages, ["zam.deltb"])
        self.assertEqual(eng._trackers["acc-high"].consecutive_high_ram_samples, 0)
        self.assertEqual(eng._trackers["acc-low"].consecutive_high_ram_samples, 2)

    def test_single_tab_recycler_honors_circuit_breaker_and_deploy_bridge(self) -> None:
        now_wall = 1_700_000_000.0
        now_mono = 500.0
        acc = self._make_account("acc-cb", "com.roblox.client", max_rejoins_per_hour=1)
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=0.0,
            launch_stagger_sec=0.0,
            check_foreground=False,
            optimizer=OptimizerConfig(max_account_ram_mb=1400, lua_low_gfx=True),
            accounts=[acc],
        )
        backend = MockBackend(initial_running=["com.roblox.client"])
        _set_mock_pss_kb(backend, "com.roblox.client", 1600 * 1024)
        cb = HourlyCircuitBreaker(window_sec=3600.0, clock=lambda: now_mono)
        cb.record_rejoin("acc-cb", now=now_mono - 10.0)

        eng = WatchdogEngine(
            cfg,
            backend=backend,
            circuit_breaker=cb,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )
        self._record_fresh_hb(eng, acc, now_wall)
        eng.run_once()
        now_mono += 20.0
        now_wall += 20.0
        self._record_fresh_hb(eng, acc, now_wall)
        statuses = eng.run_once()
        self.assertTrue(statuses[0].halted)
        self.assertEqual(statuses[0].state, "halted")
        self.assertEqual(backend.launched_intents, [])

        # WatchdogEngine.deploy_bridge inherits lua_low_gfx=True and supports explicit low_gfx=False
        backend.add_mock_dir("/storage/emulated/0/Delta/Autoexecute")
        res_inherit = eng.deploy_bridge(target_dirs=["/storage/emulated/0/Delta/Autoexecute"])
        self.assertTrue(res_inherit["ok"])
        inherited_txt = backend.read_file("/storage/emulated/0/Delta/Autoexecute/potato_bridge.luau") or ""
        self.assertRegex(inherited_txt, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*true[ \t]*,")
        self.assertRegex(inherited_txt, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")

        res_override = eng.deploy_bridge(
            target_dirs=["/storage/emulated/0/Delta/Autoexecute"],
            low_gfx=False,
        )
        self.assertTrue(res_override["ok"])
        overridden_txt = backend.read_file("/storage/emulated/0/Delta/Autoexecute/potato_bridge.luau") or ""
        self.assertRegex(overridden_txt, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*false[ \t]*,")
        self.assertRegex(overridden_txt, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")


class TestLazyExportsAndCliDeployBridge(unittest.TestCase):
    """Package lazy exports and CLI deploy-bridge --low-gfx + config inheritance."""

    def test_lazy_exports_and_all_sorted_unique(self) -> None:
        self.assertIn("send_trim_memory", potato_rejoin.__all__)
        self.assertIn("trim_running_packages_memory", potato_rejoin.__all__)
        self.assertEqual(potato_rejoin.__all__, sorted(set(potato_rejoin.__all__)))
        self.assertIs(potato_rejoin.send_trim_memory, optimizer.send_trim_memory)
        self.assertIs(
            potato_rejoin.trim_running_packages_memory,
            optimizer.trim_running_packages_memory,
        )

    def test_cli_deploy_bridge_low_gfx_flag_and_config_inheritance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_on_path = tmp_path / "cfg_on.json"
            cfg_off_path = tmp_path / "cfg_off.json"

            cfg_on = default_example_config()
            cfg_on.optimizer.lua_low_gfx = True
            save_config(cfg_on, cfg_on_path)

            cfg_off = default_example_config()
            cfg_off.optimizer.lua_low_gfx = False
            save_config(cfg_off, cfg_off_path)

            # 1) Inherit lua_low_gfx=True from config (FPS_CAP = 0 preserved)
            dir_inherit = tmp_path / "inherit_on"
            out_buf = io.StringIO()
            with mock.patch("sys.stdout", out_buf):
                rc = cli.main(
                    ["deploy-bridge", "--config", str(cfg_on_path), "--target-dir", str(dir_inherit)]
                )
            self.assertEqual(rc, 0)
            self.assertIn("low_gfx=True", out_buf.getvalue())
            self.assertIn("fps_cap=0", out_buf.getvalue())
            txt_inherit = (dir_inherit / "potato_bridge.luau").read_text(encoding="utf-8")
            self.assertRegex(txt_inherit, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*true[ \t]*,")
            self.assertRegex(txt_inherit, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")

            # 2) Inherit lua_low_gfx=False from config when flag omitted
            dir_off = tmp_path / "inherit_off"
            with mock.patch("sys.stdout", io.StringIO()):
                rc_off = cli.main(
                    ["deploy-bridge", "--config", str(cfg_off_path), "--target-dir", str(dir_off)]
                )
            self.assertEqual(rc_off, 0)
            txt_off = (dir_off / "potato_bridge.luau").read_text(encoding="utf-8")
            self.assertRegex(txt_off, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*false[ \t]*,")
            self.assertRegex(txt_off, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")

            # 3) Explicit --low-gfx overrides config lua_low_gfx=False
            dir_flag = tmp_path / "flag_on"
            with mock.patch("sys.stdout", io.StringIO()):
                rc_flag = cli.main(
                    [
                        "deploy-bridge",
                        "--config",
                        str(cfg_off_path),
                        "--low-gfx",
                        "--target-dir",
                        str(dir_flag),
                    ]
                )
            self.assertEqual(rc_flag, 0)
            txt_flag = (dir_flag / "potato_bridge.luau").read_text(encoding="utf-8")
            self.assertRegex(txt_flag, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*true[ \t]*,")
            self.assertRegex(txt_flag, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")

            # 4) --dry-run with no detected autoexec displays Low-GFX Cleaner : True and FPS Cap : 0
            dry_buf = io.StringIO()
            with (
                mock.patch.object(cli, "discover_executor_paths", return_value=[]),
                mock.patch("sys.stdout", dry_buf),
            ):
                rc_dry = cli.main(["deploy-bridge", "--mock", "--low-gfx", "--dry-run"])
            self.assertEqual(rc_dry, 0)
            self.assertIn("Low-GFX Cleaner : True", dry_buf.getvalue())
            self.assertIn("FPS Cap         : 0", dry_buf.getvalue())


class TestSimpleMenuRamCleanerUx(unittest.TestCase):
    """run_simple_menu (`ez`) 6 options, zero wrap at 32/36/44/62 cols, RAM badge, and `r` flow."""

    def test_simple_menu_6_options_zero_wrap_and_ram_badge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            for ram_on, expected_badge in ((False, "RAM:OFF"), (True, "RAM:ON")):
                cfg = default_example_config()
                cfg.backend_mode = BackendMode.TERMUX_BASIC
                cfg.optimizer.auto_ram_cleaner = ram_on
                cfg.optimizer.lua_low_gfx = ram_on
                save_config(cfg, cfg_path)

                for width in (32, 36, 44, 62):
                    buf = io.StringIO()
                    with (
                        mock.patch.object(termux_menu, "get_responsive_menu_width", return_value=width),
                        mock.patch.object(
                            termux_menu, "_get_cached_menu_env", return_value=(None, None, False)
                        ),
                        mock.patch.object(termux_menu, "_prompt", return_value="0"),
                        mock.patch.object(
                            termux_menu, "_print", side_effect=lambda _c, s="": buf.write(f"{s}\n")
                        ),
                    ):
                        rc = run_simple_menu(cfg_path, mock=False)
                    self.assertEqual(rc, 0)
                    lines = [_strip_ansi(ln) for ln in buf.getvalue().splitlines()]
                    overflows = [(len(ln), ln) for ln in lines if len(ln) > width]
                    self.assertEqual(
                        overflows,
                        [],
                        msg=f"Overflow at width={width} (ram_on={ram_on}): {overflows}",
                    )
                    rendered = "\n".join(lines)
                    numbered = re.findall(r"(?m)^\s*([1-9])\.", rendered)
                    self.assertEqual(
                        numbered,
                        ["1", "2", "3", "4", "5", "6"],
                        msg=f"Expected strictly 6 numbered options at width={width}, got {numbered}",
                    )
                    self.assertIn(expected_badge, rendered, msg=f"Missing {expected_badge} at width={width}")
                    self.assertIn("r.", rendered)
                    self.assertIn("a.", rendered)
                    self.assertIn("s.", rendered)
                    self.assertIn("0.", rendered)

    def test_simple_menu_r_toggle_off_to_on_non_root_note_trim_and_off(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_path = tmp_path / "config.json"
            autoexec_dir = tmp_path / "Delta" / "Autoexecute"
            autoexec_dir.mkdir(parents=True)

            cfg = default_example_config()
            cfg.backend_mode = BackendMode.TERMUX_BASIC
            cfg.accounts = [
                AccountProfile(
                    id="acc-1",
                    name="Main",
                    package_name="com.roblox.client",
                    place_id=2753915549,
                )
            ]
            save_config(cfg, cfg_path)

            unpriv_backend = _RecordingBackend(can_force_stop=False, name="termux_basic")
            discovered = [{"name": "Delta", "autoexec": str(autoexec_dir)}]

            # 1) OFF -> ON on termux_basic: saves config, deploys Lua low_gfx=True / fps_cap=0, prints Non-Root note
            buf_on = io.StringIO()
            prompts_on = iter(["r", "0"])
            opt_prompts_on = iter(["1400"])
            with (
                mock.patch.object(termux_menu, "get_responsive_menu_width", return_value=62),
                mock.patch.object(termux_menu, "_get_cached_menu_env", return_value=(None, None, False)),
                mock.patch.object(termux_menu, "_resolve_menu_backend", return_value=(unpriv_backend, None)),
                mock.patch.object(termux_menu, "discover_executor_paths", return_value=discovered),
                mock.patch.object(termux_menu, "_prompt", side_effect=lambda _c, _p, _d="": next(prompts_on)),
                mock.patch.object(
                    termux_menu,
                    "_prompt_optional_with_eof",
                    side_effect=lambda _c, _p, _d="": next(opt_prompts_on),
                ),
                mock.patch.object(
                    termux_menu, "_print", side_effect=lambda _c, s="": buf_on.write(f"{s}\n")
                ),
            ):
                rc_on = run_simple_menu(cfg_path, mock=False)
            self.assertEqual(rc_on, 0)
            out_on = _strip_ansi(buf_on.getvalue())
            self.assertIn("RAM:OFF", out_on)
            self.assertIn("RAM:ON", out_on)
            self.assertIn("Non-Root", out_on)
            self.assertIn("termux_basic", out_on)
            self.assertEqual(unpriv_backend.commands, [])

            saved_on = load_config(cfg_path)
            self.assertTrue(saved_on.optimizer.auto_ram_cleaner)
            self.assertTrue(saved_on.optimizer.lua_low_gfx)
            self.assertEqual(saved_on.optimizer.ram_trim_threshold_percent, 82.0)
            self.assertEqual(saved_on.optimizer.ram_trim_interval_sec, 900.0)
            self.assertEqual(saved_on.optimizer.max_account_ram_mb, 1400)

            bridge_txt_on = (autoexec_dir / "potato_bridge.luau").read_text(encoding="utf-8")
            self.assertRegex(bridge_txt_on, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*true[ \t]*,")
            self.assertRegex(bridge_txt_on, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")

            # 2) ON -> 2 (update max_account_ram_mb & trim now) on privileged backend
            priv_backend = _RecordingBackend(can_force_stop=True, name="root")
            buf_trim = io.StringIO()
            prompts_trim = iter(["r", "2", "0"])
            opt_prompts_trim = iter(["1600", "y"])
            with (
                mock.patch.object(termux_menu, "get_responsive_menu_width", return_value=62),
                mock.patch.object(termux_menu, "_get_cached_menu_env", return_value=(None, None, False)),
                mock.patch.object(termux_menu, "_resolve_menu_backend", return_value=(priv_backend, None)),
                mock.patch.object(termux_menu, "_prompt", side_effect=lambda _c, _p, _d="": next(prompts_trim)),
                mock.patch.object(
                    termux_menu,
                    "_prompt_optional_with_eof",
                    side_effect=lambda _c, _p, _d="": next(opt_prompts_trim),
                ),
                mock.patch.object(
                    termux_menu, "_print", side_effect=lambda _c, s="": buf_trim.write(f"{s}\n")
                ),
            ):
                rc_trim = run_simple_menu(cfg_path, mock=False)
            self.assertEqual(rc_trim, 0)
            self.assertEqual(load_config(cfg_path).optimizer.max_account_ram_mb, 1600)
            self.assertEqual(
                priv_backend.commands,
                [
                    "am send-trim-memory com.roblox.client RUNNING_CRITICAL",
                    "am kill-all",
                ],
            )
            self.assertIn("2/2", _strip_ansi(buf_trim.getvalue()))

            # 3) ON -> 1 (turn OFF & re-deploy Lua bridge with low_gfx=False, fps_cap=0)
            buf_off = io.StringIO()
            prompts_off = iter(["r", "1", "0"])
            with (
                mock.patch.object(termux_menu, "get_responsive_menu_width", return_value=62),
                mock.patch.object(termux_menu, "_get_cached_menu_env", return_value=(None, None, False)),
                mock.patch.object(termux_menu, "_resolve_menu_backend", return_value=(unpriv_backend, None)),
                mock.patch.object(termux_menu, "discover_executor_paths", return_value=discovered),
                mock.patch.object(termux_menu, "_prompt", side_effect=lambda _c, _p, _d="": next(prompts_off)),
                mock.patch.object(
                    termux_menu, "_print", side_effect=lambda _c, s="": buf_off.write(f"{s}\n")
                ),
            ):
                rc_off = run_simple_menu(cfg_path, mock=False)
            self.assertEqual(rc_off, 0)
            saved_off = load_config(cfg_path)
            self.assertFalse(saved_off.optimizer.auto_ram_cleaner)
            self.assertFalse(saved_off.optimizer.lua_low_gfx)
            self.assertEqual(saved_off.optimizer.max_account_ram_mb, 1600)
            bridge_txt_off = (autoexec_dir / "potato_bridge.luau").read_text(encoding="utf-8")
            self.assertRegex(bridge_txt_off, r"(?m)^[ \t]*LOW_GFX_CLEANER[ \t]*=[ \t]*false[ \t]*,")
            self.assertRegex(bridge_txt_off, r"(?m)^[ \t]*FPS_CAP[ \t]*=[ \t]*0[ \t]*,")


if __name__ == "__main__":
    unittest.main()
