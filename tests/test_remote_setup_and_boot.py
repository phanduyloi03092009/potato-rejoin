"""Tests for .gitignore, universal remote setup.sh, shouko.py shim, and Termux:Boot integration."""

from __future__ import annotations

import ast
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import serve_termux  # type: ignore[import-not-found]
from potato_rejoin import cli, install_termux_boot_script, termux_menu


def _extract_shouko_shim_source(setup_text: str) -> str:
    match = re.search(
        r"cat > \"\$shouko_tmp\" <<'PYEOF'[^\n]*\n(.*?)\nPYEOF\n",
        setup_text,
        flags=re.DOTALL,
    )
    if not match:
        raise AssertionError("Could not locate shouko.py heredoc inside setup.sh")
    return match.group(1) + "\n"


class RemoteSetupAndBootTests(unittest.TestCase):
    def _assert_noninteractive_pkg_and_apt(self, script_text: str) -> None:
        pkg_python_lines = [
            line
            for line in script_text.splitlines()
            if "pkg install -y" in line and "python" in line
        ]
        self.assertGreaterEqual(len(pkg_python_lines), 1)
        for line in pkg_python_lines:
            self.assertIn('-o Dpkg::Options::="--force-confdef"', line)
            self.assertIn('-o Dpkg::Options::="--force-confold"', line)
            self.assertIn("python curl openssl", line)
            self.assertIn("</dev/null", line)

        pkg_tsu_lines = [
            line
            for line in script_text.splitlines()
            if "TERMUX_PKG_NO_MIRROR_SELECT=1" in line and "pkg install -y" in line and "tsu" in line
        ]
        self.assertGreaterEqual(len(pkg_tsu_lines), 1)
        for line in pkg_tsu_lines:
            self.assertIn('-o Dpkg::Options::="--force-confdef"', line)
            self.assertIn('-o Dpkg::Options::="--force-confold"', line)
            self.assertIn("</dev/null", line)

        for line in script_text.splitlines():
            if "pkg update -y" in line or "apt-get update -y" in line:
                self.assertIn("</dev/null", line)

        apt_python_lines = [
            line
            for line in script_text.splitlines()
            if "apt-get install -y" in line and "python" in line
        ]
        self.assertGreaterEqual(len(apt_python_lines), 2)
        for line in apt_python_lines:
            self.assertIn('-o Dpkg::Options::="--force-confdef"', line)
            self.assertIn('-o Dpkg::Options::="--force-confold"', line)
            self.assertIn("python curl openssl", line)
            self.assertIn("</dev/null", line)

    def test_gitignore_blocks_secrets_and_large_apks_while_tracking_pyz(self) -> None:
        gi_path = REPO_ROOT / ".gitignore"
        self.assertTrue(gi_path.is_file(), ".gitignore missing at repo root")
        raw = gi_path.read_bytes()
        self.assertNotIn(b"\r", raw, ".gitignore must use LF line endings")
        text = raw.decode("utf-8")

        for required in (
            ".cookies/",
            "*.cookie",
            "config.json",
            "apk/*.apk",
            "*.apk",
            "__pycache__/",
            "!dist/",
            "!dist/potato-rejoin.pyz",
            "!config.example.json",
        ):
            self.assertIn(required, text, f"Missing rule {required!r} in .gitignore")

    def test_setup_sh_pure_lf_and_source_safe(self) -> None:
        setup_path = REPO_ROOT / "setup.sh"
        self.assertTrue(setup_path.is_file(), "setup.sh missing at repo root")
        raw = setup_path.read_bytes()
        self.assertNotIn(b"\r", raw, "setup.sh must contain pure LF bytes only")
        text = raw.decode("utf-8")

        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("POTATO_GITHUB_REPO", text)
        self.assertIn("_potato_rejoin_remote_setup()", text)
        self.assertIn("packages-cf.termux.dev", text)
        self.assertIn("rinarin", text)
        self.assertIn("install_termux_shortcut_and_alias", text)
        self.assertIn("setup_shizuku_pair_in_termux", text)
        self.assertIn("shouko.py", text)
        self._assert_noninteractive_pkg_and_apt(text)
        # Sourcing `. <(curl ...)` must never execute set -eu at top level.
        for line in text.splitlines():
            stripped = line.strip()
            self.assertFalse(
                stripped.startswith("set -e") or stripped.startswith("set -u"),
                f"setup.sh must stay safe when sourced via `. <(curl ...)`; found {line!r}",
            )

    def test_serve_termux_installer_script_uses_noninteractive_dpkg_options(self) -> None:
        script = serve_termux.build_installer_script("http://192.168.1.42:8090")
        self.assertNotIn("\r", script)
        self._assert_noninteractive_pkg_and_apt(script)

    def test_shouko_shim_in_setup_sh_forwards_args_and_defaults_to_shouko(self) -> None:
        pyz_path = REPO_ROOT / "dist" / "potato-rejoin.pyz"
        if not pyz_path.is_file():
            self.skipTest("dist/potato-rejoin.pyz not built yet")

        setup_text = (REPO_ROOT / "setup.sh").read_text(encoding="utf-8")
        shim_code = _extract_shouko_shim_source(setup_text)
        ast.parse(shim_code)

        with tempfile.TemporaryDirectory(prefix="potato_shim_") as tmpdir:
            tmp = Path(tmpdir)
            shutil.copy2(pyz_path, tmp / "potato-rejoin.pyz")
            shim_file = tmp / "shouko.py"
            shim_file.write_text(shim_code, encoding="utf-8")

            res_ver = subprocess.run(
                [sys.executable, str(shim_file), "--version"],
                cwd=str(tmp),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(res_ver.returncode, 0, res_ver.stderr)
            self.assertIn("potato-rejoin", res_ver.stdout.lower())

            # Running `python shouko.py` with NO CLI args defaults to `shouko` menu
            # and exits cleanly on `0` using config.json in cwd.
            (tmp / "config.json").write_text(
                '{"schema_version": 1, "backend_mode": "mock", "accounts": []}\n',
                encoding="utf-8",
            )
            res_default = subprocess.run(
                [sys.executable, str(shim_file)],
                cwd=str(tmp),
                input="0\n",
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(res_default.returncode, 0, res_default.stderr)
            self.assertIn("Shouko", res_default.stdout)

    def test_install_termux_boot_script_root_and_non_root_modes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="potato_boot_") as tmpdir:
            tmp = Path(tmpdir)
            cfg_file = tmp / "my config" / "config.json"
            cfg_file.parent.mkdir(parents=True, exist_ok=True)
            cfg_file.write_text('{"accounts": []}\n', encoding="utf-8")
            boot_dir = tmp / "termux_boot"

            root_res = install_termux_boot_script(
                config_path=cfg_file,
                boot_dir=boot_dir,
                use_root=True,
                use_wakelock=True,
                startup_delay_sec=10,
            )
            self.assertTrue(root_res["ok"])
            self.assertTrue(root_res["root_mode"])
            self.assertEqual(root_res["backend_mode"], "root")
            root_path = Path(root_res["script_path"])
            root_bytes = root_path.read_bytes()
            self.assertNotIn(b"\r", root_bytes)
            root_text = root_bytes.decode("utf-8")
            self.assertTrue(root_text.startswith("#!/usr/bin/env bash\n"))
            self.assertIn("termux-wake-lock", root_text)
            self.assertIn("sleep 10", root_text)
            self.assertIn("su -c", root_text)
            self.assertIn("--no-tui", root_text)
            self.assertIn("--backend root", root_text)
            self.assertIn("my config", root_text)
            self.assertNotIn("ROBLOSECURITY", root_text)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(root_path.stat().st_mode), 0o700)

            non_root_res = install_termux_boot_script(
                config_path=cfg_file,
                boot_dir=boot_dir,
                script_name="potato_shizuku.sh",
                use_root=False,
                use_wakelock=False,
                startup_delay_sec=0,
                backend_mode="shizuku",
                no_dashboard=True,
            )
            self.assertTrue(non_root_res["ok"])
            self.assertFalse(non_root_res["root_mode"])
            self.assertEqual(non_root_res["backend_mode"], "shizuku")
            non_root_bytes = Path(non_root_res["script_path"]).read_bytes()
            self.assertNotIn(b"\r", non_root_bytes)
            non_root_text = non_root_bytes.decode("utf-8")
            self.assertNotIn("su -c", non_root_text)
            self.assertNotIn("termux-wake-lock", non_root_text)
            self.assertNotIn("sleep ", non_root_text)
            self.assertIn("--backend shizuku", non_root_text)
            self.assertIn("--no-dashboard", non_root_text)

    def test_install_termux_boot_script_validation_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="potato_boot_val_") as tmpdir:
            boot_dir = Path(tmpdir) / "boot"
            for bad_name in ("", "../evil.sh", "sub/evil.sh", "bad space.sh"):
                with self.assertRaises(ValueError):
                    install_termux_boot_script(boot_dir=boot_dir, script_name=bad_name)
            for bad_delay in (-1, 301):
                with self.assertRaises(ValueError):
                    install_termux_boot_script(boot_dir=boot_dir, startup_delay_sec=bad_delay)
            with self.assertRaises(ValueError):
                install_termux_boot_script(boot_dir=boot_dir, backend_mode="invalid_mode")

    def test_cli_install_boot_command_and_menu_11_option_6(self) -> None:
        with tempfile.TemporaryDirectory(prefix="potato_cli_boot_") as tmpdir:
            tmp = Path(tmpdir)
            boot_dir = tmp / "boot_cli"
            cfg = tmp / "config.json"
            cfg.write_text('{"schema_version": 1, "accounts": []}\n', encoding="utf-8")

            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                rc = cli.main(
                    [
                        "install-boot",
                        "--config",
                        str(cfg),
                        "--boot-dir",
                        str(boot_dir),
                        "--non-root",
                        "--backend",
                        "termux_basic",
                        "--delay-sec",
                        "5",
                        "--no-wakelock",
                        "--no-dashboard",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(stdout_buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertFalse(payload["root_mode"])
            self.assertEqual(payload["startup_delay_sec"], 5)
            self.assertTrue(Path(payload["script_path"]).is_file())

            # Test bad delay returns exit code 1 cleanly without traceback
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                rc_bad = cli.main(
                    ["install-boot", "--boot-dir", str(boot_dir), "--delay-sec", "999"]
                )
            self.assertEqual(rc_bad, 1)
            self.assertIn("install-boot failed", stderr_buf.getvalue())

            # Test Menu 11 -> 6 interactive flow in isolated HOME
            fake_home = tmp / "home"
            fake_home.mkdir(parents=True, exist_ok=True)
            inputs = iter(["6", str(cfg), "y", "12"])
            menu_out = io.StringIO()
            with (
                mock.patch.object(Path, "home", return_value=fake_home),
                mock.patch("potato_rejoin.termux_menu._prompt", side_effect=lambda _c, _p, default="": next(inputs)),
                redirect_stdout(menu_out),
            ):
                termux_menu._menu_termux_background_and_shortcuts(
                    cli,
                    default_cfg=str(cfg),
                    default_backend="root",
                    default_serial=None,
                    default_rish=None,
                    default_mock=False,
                )

            written_boot = fake_home / ".termux" / "boot" / "potato_rejoin.sh"
            self.assertTrue(written_boot.is_file())
            self.assertIn("Termux:Boot", menu_out.getvalue())
            self.assertIn("su -c", written_boot.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
