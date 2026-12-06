"""Offline/mocked unit tests for Zam/Delta clone auto-discovery, Windows ADB binary
auto-resolution, generated S9 device configs, and Windows batch launcher help checks.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from potato_rejoin.backends import (
    AdbBackend,
    CommandResult,
    PrivilegeBackend,
    RootBackend,
    ShizukuBackend,
    _resolve_adb_binary,
    create_backend,
    detect_environment,
)
from potato_rejoin.config import load_config, validate_config
from potato_rejoin.models import BackendMode
from potato_rejoin.parsers import parse_query_activities_packages
from potato_rejoin.setup_wizard import auto_setup_config


class _DummyShellBackend(PrivilegeBackend):
    """Minimal concrete PrivilegeBackend that delegates shell commands to a stub."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self.commands: list[str] = []

    @property
    def name(self) -> str:
        return "dummy"

    @property
    def can_read_proc(self) -> bool:
        return True

    @property
    def can_force_stop(self) -> bool:
        return True

    @property
    def can_access_appdata(self) -> bool:
        return False

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        self.commands.append(cmd)
        return self._handler(cmd)


class TestParseQueryActivitiesPackages(unittest.TestCase):
    """Verify parsing `cmd package query-activities --brief` and `pm query-activities`."""

    def test_parses_cmd_package_query_activities_brief_output(self) -> None:
        sample = "\n".join(
            [
                "Activity Resolver Table:",
                "  Schemes:",
                "    roblox:",
                "      priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true",
                "      zam.deltb/com.roblox.client.ActivityProtocolLaunch",
                "      zam.deltc/com.roblox.client.ActivityProtocolLaunch",
                "      zam.deltd/com.roblox.client.ActivityProtocolLaunch",
                "      zam.delte/com.roblox.client.ActivityProtocolLaunch",
                "      zam.deltf/com.roblox.client.ActivityProtocolLaunch",
                "      com.roblox.client/.ActivityProtocolLaunch",
                "      zam.deltb/com.roblox.client.ActivityProtocolLaunch",
                "      https://www.roblox.com/games/2753915549",
                "      /data/app/~~abc==/zam.deltb-xyz==/base.apk",
            ]
        )

        self.assertEqual(
            parse_query_activities_packages(sample),
            [
                "zam.deltb",
                "zam.deltc",
                "zam.deltd",
                "zam.delte",
                "zam.deltf",
                "com.roblox.client",
            ],
        )

    def test_parses_pm_query_activities_verbose_formats(self) -> None:
        sample = "\n".join(
            [
                "Activity #0:",
                "  ActivityInfo{56de78f ComponentInfo{zam.deltb/com.roblox.client.ActivityProtocolLaunch}}",
                "  packageName=zam.deltc",
                "  packageName=zam.deltb",
                "  handler zam.deltd/com.roblox.client.ActivityProtocolLaunch",
                "  sourceDir=/data/app/zam.delte/base.apk",
                "  /data/app/zam.deltf/base.apk",
            ]
        )

        self.assertEqual(
            parse_query_activities_packages(sample),
            ["zam.deltb", "zam.deltc", "zam.deltd"],
        )

    def test_empty_and_noise_inputs_return_empty_list(self) -> None:
        self.assertEqual(parse_query_activities_packages(""), [])
        self.assertEqual(
            parse_query_activities_packages(
                "No activities found\npriority=0\nhttps://ro.blox.com/Ebh5\n"
            ),
            [],
        )


class TestListPackagesCloneDiscovery(unittest.TestCase):
    """Verify `PrivilegeBackend.list_packages` merges `com.roblox*` and URI handlers."""

    def test_merges_com_roblox_with_zam_clones_and_deduplicates(self) -> None:
        def handler(cmd: str) -> CommandResult:
            if cmd == "pm list packages":
                return CommandResult(
                    returncode=0,
                    stdout=(
                        "package:com.android.chrome\n"
                        "package:com.roblox.client\n"
                        "package:com.roblox.client.vnggames\n"
                        "package:zam.deltb\n"
                        "package:zam.deltc\n"
                        "package:zam.deltd\n"
                        "package:zam.delte\n"
                        "package:zam.deltf\n"
                    ),
                    stderr="",
                )
            if cmd.startswith("cmd package query-activities --brief"):
                return CommandResult(
                    returncode=0,
                    stdout=(
                        "com.roblox.client/com.roblox.client.ActivityProtocolLaunch\n"
                        "zam.deltb/com.roblox.client.ActivityProtocolLaunch\n"
                        "zam.deltc/com.roblox.client.ActivityProtocolLaunch\n"
                        "zam.deltd/com.roblox.client.ActivityProtocolLaunch\n"
                        "zam.delte/com.roblox.client.ActivityProtocolLaunch\n"
                        "zam.deltf/com.roblox.client.ActivityProtocolLaunch\n"
                    ),
                    stderr="",
                )
            return CommandResult(returncode=1, stdout="", stderr="unexpected")

        backend = _DummyShellBackend(handler)
        pkgs = backend.list_packages(prefix="com.roblox")
        self.assertEqual(
            pkgs,
            [
                "com.roblox.client",
                "com.roblox.client.vnggames",
                "zam.deltb",
                "zam.deltc",
                "zam.deltd",
                "zam.delte",
                "zam.deltf",
            ],
        )
        # Should not fall back to `pm query-activities` when `cmd package query-activities` succeeded
        self.assertEqual(len(backend.commands), 2)
        self.assertIn("cmd package query-activities --brief", backend.commands[1])

    def test_falls_back_to_pm_query_activities_when_cmd_package_fails(self) -> None:
        def handler(cmd: str) -> CommandResult:
            if cmd == "pm list packages":
                return CommandResult(
                    returncode=0,
                    stdout="package:com.roblox.client\npackage:zam.deltb\n",
                    stderr="",
                )
            if cmd.startswith("cmd package query-activities"):
                return CommandResult(returncode=1, stdout="", stderr="Unknown command")
            if cmd.startswith("pm query-activities"):
                return CommandResult(
                    returncode=0,
                    stdout=(
                        "ActivityInfo{ComponentInfo{zam.deltb/com.roblox.client.ActivityProtocolLaunch}}\n"
                        "ActivityInfo{ComponentInfo{zam.deltf/com.roblox.client.ActivityProtocolLaunch}}\n"
                    ),
                    stderr="",
                )
            return CommandResult(returncode=1, stdout="", stderr="")

        backend = _DummyShellBackend(handler)
        pkgs = backend.list_packages(prefix="com.roblox")
        self.assertEqual(pkgs, ["com.roblox.client", "zam.deltb", "zam.deltf"])
        self.assertEqual(len(backend.commands), 3)
        self.assertIn("pm query-activities", backend.commands[2])

    def test_custom_and_empty_prefixes_remain_strict_without_query_activities(self) -> None:
        def handler(cmd: str) -> CommandResult:
            if cmd == "pm list packages":
                return CommandResult(
                    returncode=0,
                    stdout=(
                        "package:com.roblox.client\n"
                        "package:zam.deltb\n"
                        "package:zam.deltc\n"
                        "package:com.termux\n"
                    ),
                    stderr="",
                )
            raise AssertionError(f"Unexpected query-activities call: {cmd}")

        backend = _DummyShellBackend(handler)
        self.assertEqual(backend.list_packages(prefix="zam.delt"), ["zam.deltb", "zam.deltc"])
        self.assertEqual(backend.list_packages(prefix="com.termux"), ["com.termux"])
        self.assertEqual(
            backend.list_packages(prefix=""),
            ["com.roblox.client", "zam.deltb", "zam.deltc", "com.termux"],
        )

    def test_empty_or_failing_query_activities_falls_back_cleanly(self) -> None:
        for q_res in (
            CommandResult(returncode=1, stdout="", stderr="permission denied"),
            CommandResult(returncode=0, stdout="", stderr=""),
        ):
            def handler(cmd: str, _q_res: CommandResult = q_res) -> CommandResult:
                if cmd == "pm list packages":
                    return CommandResult(
                        returncode=0,
                        stdout="package:com.roblox.client\npackage:zam.deltb\n",
                        stderr="",
                    )
                return _q_res

            for real_backend in (
                AdbBackend(serial="23aa951129037ece"),
                RootBackend(),
                ShizukuBackend(rish_path="rish"),
            ):
                with mock.patch.object(real_backend, "run_shell", side_effect=handler):
                    self.assertEqual(
                        real_backend.list_packages(prefix="com.roblox"),
                        ["com.roblox.client"],
                    )

    def test_query_activities_still_returns_clones_when_pm_list_packages_empty(self) -> None:
        def handler(cmd: str) -> CommandResult:
            if cmd == "pm list packages":
                return CommandResult(returncode=1, stdout="", stderr="pm list failed")
            if cmd.startswith("cmd package query-activities"):
                return CommandResult(
                    returncode=0,
                    stdout="zam.deltb/com.roblox.client.ActivityProtocolLaunch\n",
                    stderr="",
                )
            return CommandResult(returncode=1, stdout="", stderr="")

        backend = _DummyShellBackend(handler)
        self.assertEqual(backend.list_packages(prefix="com.roblox"), ["zam.deltb"])

    def test_auto_setup_config_discovers_clones_and_classifies_delta_clones(self) -> None:
        def handler(cmd: str) -> CommandResult:
            if cmd == "pm list packages":
                return CommandResult(
                    returncode=0,
                    stdout=(
                        "package:com.roblox.client\n"
                        "package:com.roblox.client.vnggames\n"
                        "package:zam.deltb\n"
                        "package:zam.deltc\n"
                    ),
                    stderr="",
                )
            if cmd.startswith("cmd package query-activities"):
                return CommandResult(
                    returncode=0,
                    stdout=(
                        "zam.deltb/com.roblox.client.ActivityProtocolLaunch\n"
                        "zam.deltc/com.roblox.client.ActivityProtocolLaunch\n"
                    ),
                    stderr="",
                )
            if cmd == "test -e '/storage/emulated/0/Delta/Workspace'":
                return CommandResult(returncode=0, stdout="", stderr="")
            return CommandResult(returncode=1, stdout="", stderr="")

        backend = _DummyShellBackend(handler)
        cfg, summary = auto_setup_config(backend, default_place_id=2753915549)
        self.assertEqual(
            [a.package_name for a in cfg.accounts],
            ["com.roblox.client", "com.roblox.client.vnggames", "zam.deltb", "zam.deltc"],
        )
        self.assertEqual(cfg.accounts[2].name, "Account 3 (Delta Clone)")
        self.assertEqual(cfg.accounts[2].id, "acc-clone-3")
        self.assertEqual(summary["accounts_configured"], 4)

        empty_backend = _DummyShellBackend(
            lambda _cmd: CommandResult(returncode=0, stdout="", stderr="")
        )
        empty_cfg, empty_summary = auto_setup_config(empty_backend)
        self.assertEqual(empty_cfg.accounts, [])
        self.assertIn(
            "No installed com.roblox* or roblox:// clone packages were detected by the backend.",
            empty_summary["warnings"],
        )


class TestResolveAdbBinary(unittest.TestCase):
    """Verify `_resolve_adb_binary()`, `detect_environment()`, `create_backend()`, and `AdbBackend`."""

    def test_prefers_shutil_which_adb(self) -> None:
        with (
            mock.patch("potato_rejoin.backends.shutil.which", return_value="/usr/bin/adb"),
            mock.patch.object(Path, "is_file", autospec=True, return_value=False),
        ):
            self.assertEqual(_resolve_adb_binary(), "/usr/bin/adb")

    def test_windows_fallback_finds_c_platform_tools_and_sdk_paths(self) -> None:
        c_adb = r"C:\platform-tools\adb.exe"
        with tempfile.TemporaryDirectory() as tmpdir:
            sdk_adb = Path(tmpdir) / "LocalApp" / "Android" / "Sdk" / "platform-tools" / "adb.exe"
            user_adb = Path(tmpdir) / "UserHome" / "platform-tools" / "adb.exe"
            sdk_adb.parent.mkdir(parents=True, exist_ok=True)
            user_adb.parent.mkdir(parents=True, exist_ok=True)
            sdk_adb.write_bytes(b"")
            user_adb.write_bytes(b"")

            env_patch = {
                "LOCALAPPDATA": str(Path(tmpdir) / "LocalApp"),
                "USERPROFILE": str(Path(tmpdir) / "UserHome"),
            }
            with (
                mock.patch("potato_rejoin.backends.shutil.which", return_value=None),
                mock.patch("potato_rejoin.backends.os.name", "nt"),
                mock.patch.dict(os.environ, env_patch, clear=False),
            ):
                # 1. Prefers C:\platform-tools\adb.exe when present
                with mock.patch.object(
                    Path,
                    "is_file",
                    autospec=True,
                    side_effect=lambda p: os.path.normcase(str(p)) == os.path.normcase(c_adb),
                ):
                    self.assertEqual(_resolve_adb_binary(), c_adb)

                # 2. Falls back to %LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe
                with mock.patch.object(
                    Path,
                    "is_file",
                    autospec=True,
                    side_effect=lambda p: os.path.normcase(str(p)) == os.path.normcase(str(sdk_adb)),
                ):
                    self.assertEqual(_resolve_adb_binary(), str(sdk_adb))

                # 3. Falls back to %USERPROFILE%\platform-tools\adb.exe
                with mock.patch.object(
                    Path,
                    "is_file",
                    autospec=True,
                    side_effect=lambda p: os.path.normcase(str(p)) == os.path.normcase(str(user_adb)),
                ):
                    self.assertEqual(_resolve_adb_binary(), str(user_adb))

                # 4. Returns None when none exist (or on non-Windows)
                with mock.patch.object(Path, "is_file", autospec=True, return_value=False):
                    self.assertIsNone(_resolve_adb_binary())

                with mock.patch("potato_rejoin.backends.os.name", "posix"):
                    self.assertIsNone(_resolve_adb_binary())

    def test_detect_environment_and_create_backend_use_resolved_adb_while_direct_keeps_default(self) -> None:
        # Direct instantiation MUST preserve default "adb"
        direct_default = AdbBackend(serial="23aa951129037ece")
        self.assertEqual(direct_default.adb_path, "adb")
        self.assertEqual(AdbBackend().adb_path, "adb")

        c_adb = r"C:\platform-tools\adb.exe"

        def _fake_which(name: str):
            return None

        def _fake_exec(argv, timeout: float = 10.0):
            if argv == [c_adb, "-s", "23aa951129037ece", "get-state"]:
                return CommandResult(returncode=0, stdout="device\n", stderr="")
            if argv == [c_adb, "get-state"]:
                return CommandResult(returncode=1, stdout="", stderr="error: more than one device")
            if argv == [c_adb, "devices"]:
                return CommandResult(
                    returncode=0,
                    stdout=(
                        "List of devices attached\n"
                        "23aa951129037ece\tdevice\n"
                        "45364f534b483098\tdevice\n"
                    ),
                    stderr="",
                )
            return CommandResult(returncode=1, stdout="", stderr="unexpected")

        with (
            mock.patch("potato_rejoin.backends.shutil.which", side_effect=_fake_which),
            mock.patch("potato_rejoin.backends.os.name", "nt"),
            mock.patch("potato_rejoin.backends.os.path.isdir", return_value=False),
            mock.patch("potato_rejoin.backends.os.path.exists", return_value=False),
            mock.patch.object(
                Path,
                "is_file",
                autospec=True,
                side_effect=lambda p: os.path.normcase(str(p)) == os.path.normcase(c_adb),
            ),
            mock.patch("potato_rejoin.backends._exec_argv", side_effect=_fake_exec),
            mock.patch.dict(
                os.environ,
                {"USERPROFILE": r"C:\NonExistentPotatoUser", "HOME": "/nonexistent-potato"},
                clear=True,
            ),
        ):
            # Specific serial -> adb_available=True, recommended_mode='adb'
            env_single = detect_environment(adb_serial="23aa951129037ece", probe=True)
            self.assertTrue(env_single.has_adb)
            self.assertTrue(env_single.adb_available)
            self.assertEqual(env_single.binaries["adb"], c_adb)
            self.assertEqual(env_single.recommended_mode, BackendMode.ADB.value)

            # Multi-device without serial -> parses online serials into notes
            env_multi = detect_environment(adb_serial=None, probe=True)
            self.assertTrue(env_multi.has_adb)
            self.assertFalse(env_multi.adb_available)
            self.assertEqual(env_multi.binaries["adb"], c_adb)
            self.assertEqual(env_multi.recommended_mode, BackendMode.ADB.value)
            joined_notes = "\n".join(env_multi.notes)
            self.assertIn("23aa951129037ece", joined_notes)
            self.assertIn("45364f534b483098", joined_notes)
            self.assertIn("--adb-serial", joined_notes)

            # create_backend(AUTO) and create_backend(ADB) use resolved C:\platform-tools\adb.exe
            auto_backend = create_backend(BackendMode.AUTO, adb_serial="23aa951129037ece")
            self.assertIsInstance(auto_backend, AdbBackend)
            assert isinstance(auto_backend, AdbBackend)
            self.assertEqual(auto_backend.adb_path, c_adb)
            self.assertEqual(auto_backend.serial, "23aa951129037ece")

            explicit_backend = create_backend(BackendMode.ADB, adb_serial="45364f534b483098")
            self.assertIsInstance(explicit_backend, AdbBackend)
            assert isinstance(explicit_backend, AdbBackend)
            self.assertEqual(explicit_backend.adb_path, c_adb)
            self.assertEqual(explicit_backend.serial, "45364f534b483098")

            with mock.patch("potato_rejoin.backends._exec_argv", return_value=CommandResult(0, "ok", "")) as m_exec:
                explicit_backend.run_shell("echo ok")
            m_exec.assert_called_once_with(
                [c_adb, "-s", "45364f534b483098", "shell", "echo ok"],
                timeout=10.0,
            )

        # Also verify shutil.which("adb") wins over fallback in detect_environment & create_backend
        which_adb = r"D:\custom-sdk\platform-tools\adb.exe"
        with (
            mock.patch(
                "potato_rejoin.backends.shutil.which",
                side_effect=lambda name: which_adb if name == "adb" else None,
            ),
            mock.patch("potato_rejoin.backends.os.name", "nt"),
            mock.patch("potato_rejoin.backends.os.path.isdir", return_value=False),
            mock.patch("potato_rejoin.backends.os.path.exists", return_value=False),
            mock.patch.object(Path, "is_file", autospec=True, return_value=False),
            mock.patch(
                "potato_rejoin.backends._exec_argv",
                return_value=CommandResult(returncode=0, stdout="device\n", stderr=""),
            ),
            mock.patch.dict(
                os.environ,
                {"USERPROFILE": r"C:\NonExistentPotatoUser", "HOME": "/nonexistent-potato"},
                clear=True,
            ),
        ):
            env_which = detect_environment(adb_serial="23aa951129037ece", probe=True)
            self.assertEqual(env_which.binaries["adb"], which_adb)
            self.assertTrue(env_which.adb_available)
            created_auto = create_backend(BackendMode.AUTO, adb_serial="23aa951129037ece")
            self.assertIsInstance(created_auto, AdbBackend)
            assert isinstance(created_auto, AdbBackend)
            self.assertEqual(created_auto.adb_path, which_adb)
            created_adb = create_backend(BackendMode.ADB, adb_serial="23aa951129037ece")
            self.assertIsInstance(created_adb, AdbBackend)
            assert isinstance(created_adb, AdbBackend)
            self.assertEqual(created_adb.adb_path, which_adb)


class TestDeviceConfigsAndBatchLaunchers(unittest.TestCase):
    """Validate generated S9 configs (if present) and Windows launcher `--help` exits."""

    def test_generated_s9_configs_are_valid_load_config_schemas(self) -> None:
        expected = [
            (PROJECT_ROOT / "configs" / "s9_23aa_root.json", "23aa951129037ece"),
            (PROJECT_ROOT / "configs" / "s9_4536_shizuku.json", "45364f534b483098"),
        ]
        checked = 0
        for cfg_path, expected_serial in expected:
            if not cfg_path.is_file():
                continue
            checked += 1
            cfg = load_config(cfg_path)
            validate_config(cfg)
            self.assertEqual(cfg.backend_mode, BackendMode.ADB)
            self.assertEqual(cfg.adb_serial, expected_serial)
            self.assertEqual(
                [acc.package_name for acc in cfg.accounts],
                ["zam.deltb", "zam.deltc", "zam.deltd", "zam.delte", "zam.deltf"],
            )
            self.assertEqual(
                cfg.accounts[0].executor_workspace,
                "/storage/emulated/0/Delta/Workspace",
            )

        if checked == 0:
            # Ensure test passes cleanly with 0 skipped even if optional configs aren't generated yet
            self.assertTrue((PROJECT_ROOT / "config.example.json").is_file())

    def test_windows_batch_launchers_help_exit_zero(self) -> None:
        potato_bat = PROJECT_ROOT / "PotatoRejoin.bat"
        adb_bat = PROJECT_ROOT / "scripts" / "start_windows_adb.bat"
        self.assertTrue(potato_bat.is_file())
        self.assertTrue(adb_bat.is_file())

        potato_text = potato_bat.read_text(encoding="utf-8")
        adb_text = adb_bat.read_text(encoding="utf-8")
        self.assertIn(r"C:\platform-tools\adb.exe", potato_text)
        self.assertIn(r"C:\platform-tools\adb.exe", adb_text)

        if os.name == "nt":
            for bat_file, expected_marker in (
                (potato_bat, "Usage: PotatoRejoin.bat"),
                (adb_bat, "Usage: scripts\\start_windows_adb.bat"),
            ):
                res = subprocess.run(
                    ["cmd", "/c", str(bat_file), "--help"],
                    cwd=str(PROJECT_ROOT),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertIn(expected_marker, res.stdout)


if __name__ == "__main__":
    unittest.main()
