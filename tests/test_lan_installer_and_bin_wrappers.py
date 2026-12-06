"""Unit & integration tests for the 1-line Termux LAN installer server,
$PREFIX/bin global wrappers (`prj`, `potato`), ANSI menu color gating,
and PotatoRejoin.bat option [5] help output.
"""

from __future__ import annotations

import contextlib
import io
import ipaddress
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
import unittest
from unittest import mock
import urllib.error
import urllib.request

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
SCRIPTS_ROOT = PROJECT_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))
if str(SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_ROOT))

import serve_termux  # type: ignore[import-not-found]
from potato_rejoin import (
    AccountProfile,
    BackendMode,
    DiscordBotConfig,
    JoinMode,
    PotatoConfig,
    ServerConfig,
    WebhookConfig,
    build_menu_status_header,
    cli as potato_cli,
    config_from_dict,
    install_termux_shortcut_and_alias,
    save_config,
    validate_config,
)
from potato_rejoin import termux_menu


class _FakeTtyBuffer(io.StringIO):
    """In-memory stream reporting ``isatty() == True`` for color detection tests."""

    def isatty(self) -> bool:
        return True


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, resp.read()
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        body = exc.read()
        exc.close()
        return int(exc.code), hdrs, body


def _make_secret_bearing_config() -> PotatoConfig:
    return PotatoConfig(
        backend_mode=BackendMode.ROOT,
        server=ServerConfig(
            host="127.0.0.1",
            port=8765,
            auth_token="RAW_SERVER_AUTH_SECRET_888",
        ),
        webhook=WebhookConfig(
            enabled=True,
            url="https://discord.com/api/webhooks/123456789/RAW_WEBHOOK_SECRET_777",
            min_interval_sec=30.0,
        ),
        discord_bot=DiscordBotConfig(
            enabled=True,
            bot_token_env_or_ref="MTIzNDU2Nzg5.RAW_DISCORD_BOT_SECRET_666",
            channel_id="123456789012345678",
        ),
        accounts=[
            AccountProfile(
                id="acc-inline",
                name="Account Inline Secret",
                package_name="com.roblox.client",
                place_id=2753915549,
                join_mode=JoinMode.PUBLIC,
                cookie_env_or_ref="_|WARNING:-DO-NOT-SHARE-THIS.--_|_RAW_ROBLOSECURITY_999",
            ),
            AccountProfile(
                id="acc-env-ref",
                name="Account Safe Env Ref",
                package_name="zam.deltb",
                place_id=2753915549,
                join_mode=JoinMode.PUBLIC,
                cookie_env_or_ref="env:ROBLOX_SAFE_2",
            ),
        ],
    )


class TestServeTermuxLanInstaller(unittest.TestCase):
    """Unit & live loopback HTTP tests for ``scripts/serve_termux.py``."""

    def test_build_installer_script_lf_syntax_rinarin_and_wrappers(self) -> None:
        script_no_cfg = serve_termux.build_installer_script(
            "http://192.168.1.42:8090",
            include_config=False,
        )
        script_with_cfg = serve_termux.build_installer_script(
            "http://192.168.1.42:8090/",
            include_config=True,
        )

        for script in (script_no_cfg, script_with_cfg):
            self.assertNotIn("\r\n", script)
            self.assertNotIn("\r", script)
            self.assertTrue(script.startswith("#!/usr/bin/env bash\n"))
            self.assertIn("http://192.168.1.42:8090", script)
            self.assertIn("rinarin.dev", script)
            self.assertIn("packages-cf.termux.dev", script)
            self.assertIn("install_termux_shortcut_and_alias", script)
            self.assertIn("prj", script)
            self.assertIn("potato", script)
            self.assertIn("shouko", script)
            self.assertIn("shouko_wrapper", script)
            if_lines = re.findall(r"(?m)^\s*if\b", script)
            fi_lines = re.findall(r"(?m)^\s*fi\b", script)
            self.assertGreater(len(if_lines), 0)
            self.assertEqual(len(if_lines), len(fi_lines))

        self.assertNotIn("/config.json", script_no_cfg)
        self.assertIn("/config.json", script_with_cfg)
        self.assertIn('if [ ! -e "$CFG_TARGET" ]; then', script_with_cfg)

        # Validate real shell parser syntax when sh/bash is installed on the host.
        with tempfile.TemporaryDirectory() as tmpdir:
            sh_file = Path(tmpdir) / "lan_install.sh"
            sh_file.write_bytes(script_with_cfg.encode("utf-8"))
            for shell_name in ("sh", "bash"):
                shell_bin = shutil.which(shell_name)
                if not shell_bin:
                    continue
                res = subprocess.run(
                    [shell_bin, "-n", str(sh_file)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    msg=f"{shell_bin} -n failed: {res.stderr or res.stdout}",
                )

    def test_build_installer_script_rejects_unsafe_base_urls(self) -> None:
        for bad_url in (
            "",
            "   ",
            "ftp://192.168.1.10:8090",
            "http://192.168.1.10:8090;id",
            "http://192.168.1.10:8090\nrm -rf /",
            "http://",
        ):
            with self.assertRaises(ValueError, msg=f"Expected rejection for {bad_url!r}"):
                serve_termux.build_installer_script(bad_url)

    def test_detect_lan_ipv4_returns_valid_ipv4_and_offline_fallback(self) -> None:
        detected = serve_termux.detect_lan_ipv4()
        ipaddress.IPv4Address(detected)

        with (
            mock.patch("serve_termux.socket.socket", side_effect=OSError("network down")),
            mock.patch("serve_termux.socket.gethostbyname", side_effect=OSError("no dns")),
        ):
            self.assertEqual(serve_termux.detect_lan_ipv4(), "127.0.0.1")

    def test_sanitize_config_for_lan_strips_inline_secrets_and_preserves_safe_refs(self) -> None:
        cfg = _make_secret_bearing_config()
        sanitized = serve_termux.sanitize_config_for_lan(cfg)
        dumped = json.dumps(sanitized, ensure_ascii=False)

        for secret in (
            "RAW_SERVER_AUTH_SECRET_888",
            "RAW_WEBHOOK_SECRET_777",
            "RAW_DISCORD_BOT_SECRET_666",
            "RAW_ROBLOSECURITY_999",
            "WARNING:-DO-NOT-SHARE-THIS.",
        ):
            self.assertNotIn(secret, dumped)

        self.assertIsNone(sanitized["server"]["auth_token"])
        self.assertIsNone(sanitized["webhook"]["url"])
        self.assertFalse(sanitized["webhook"]["enabled"])
        self.assertIsNone(sanitized["discord_bot"]["bot_token_env_or_ref"])
        self.assertFalse(sanitized["discord_bot"]["enabled"])
        self.assertIsNone(sanitized["accounts"][0]["cookie_env_or_ref"])
        self.assertEqual(sanitized["accounts"][1]["cookie_env_or_ref"], "env:ROBLOX_SAFE_2")

        # Safe env: / file: references on Discord bot token are preserved.
        cfg_env_bot = _make_secret_bearing_config()
        cfg_env_bot.discord_bot.bot_token_env_or_ref = "env:DISCORD_BOT_TOKEN"
        sanitized_env_bot = serve_termux.sanitize_config_for_lan(cfg_env_bot)
        self.assertEqual(
            sanitized_env_bot["discord_bot"]["bot_token_env_or_ref"],
            "env:DISCORD_BOT_TOKEN",
        )
        self.assertTrue(sanitized_env_bot["discord_bot"]["enabled"])

        # Result must remain schema-valid for Termux load_config / validate_config.
        parsed = config_from_dict(sanitized)
        self.assertIsNone(validate_config(parsed))

    def test_live_http_server_routes_pyz_bytes_and_redacted_config(self) -> None:
        expected_pyz_path = PROJECT_ROOT / "dist" / "potato-rejoin.pyz"
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "secret_config.json"
            save_config(_make_secret_bearing_config(), cfg_path)

            with serve_termux.TermuxLanInstallerServer(
                host="127.0.0.1",
                port=0,
                config_path=cfg_path,
                project_root=PROJECT_ROOT,
                quiet=True,
            ) as srv:
                self.assertTrue(expected_pyz_path.is_file())
                expected_pyz_bytes = expected_pyz_path.read_bytes()
                base = f"http://127.0.0.1:{srv.port}"

                # GET /
                st_root, hdr_root, body_root = _http_request(f"{base}/")
                self.assertEqual(st_root, 200)
                self.assertIn("text/plain", hdr_root.get("content-type", ""))
                root_text = body_root.decode("utf-8")
                self.assertIn(f"curl -fsSL {base}/go -o ~/p.sh && bash ~/p.sh", root_text)
                self.assertIn("pkg install -y curl", root_text)

                # GET /go and GET /install.sh
                st_go, hdr_go, body_go = _http_request(f"{base}/go")
                st_sh, hdr_sh, body_sh = _http_request(f"{base}/install.sh")
                self.assertEqual(st_go, 200)
                self.assertEqual(st_sh, 200)
                self.assertIn("text/x-shellscript", hdr_go.get("content-type", ""))
                self.assertIn("text/x-shellscript", hdr_sh.get("content-type", ""))
                self.assertEqual(body_go, body_sh)
                self.assertNotIn(b"\r", body_go)
                go_text = body_go.decode("utf-8")
                self.assertIn(f"BASE_URL={base}", go_text)
                self.assertIn("rinarin.dev", go_text)
                self.assertIn("prj", go_text)
                self.assertIn("potato", go_text)
                self.assertIn("shouko", go_text)
                self.assertIn("shouko_wrapper", go_text)
                self.assertIn("/config.json", go_text)

                # Host header propagates into rendered LAN base URL
                st_host, _, body_host = _http_request(
                    f"{base}/go",
                    headers={"Host": "192.168.50.77:8090"},
                )
                self.assertEqual(st_host, 200)
                self.assertIn("BASE_URL=http://192.168.50.77:8090", body_host.decode("utf-8"))

                # GET /potato-rejoin.pyz matches dist/potato-rejoin.pyz byte-for-byte
                st_pyz, hdr_pyz, body_pyz = _http_request(f"{base}/potato-rejoin.pyz")
                self.assertEqual(st_pyz, 200)
                self.assertIn("application/octet-stream", hdr_pyz.get("content-type", ""))
                self.assertEqual(body_pyz, expected_pyz_bytes)

                # HEAD /potato-rejoin.pyz reports exact Content-Length with empty body
                st_head, hdr_head, body_head = _http_request(
                    f"{base}/potato-rejoin.pyz",
                    method="HEAD",
                )
                self.assertEqual(st_head, 200)
                self.assertEqual(int(hdr_head["content-length"]), len(expected_pyz_bytes))
                self.assertEqual(body_head, b"")

                # GET /config.json masks/strips all inline secrets while remaining valid JSON
                st_cfg, hdr_cfg, body_cfg = _http_request(f"{base}/config.json")
                self.assertEqual(st_cfg, 200)
                self.assertIn("application/json", hdr_cfg.get("content-type", ""))
                cfg_text = body_cfg.decode("utf-8")
                for secret in (
                    "RAW_SERVER_AUTH_SECRET_888",
                    "RAW_WEBHOOK_SECRET_777",
                    "RAW_DISCORD_BOT_SECRET_666",
                    "RAW_ROBLOSECURITY_999",
                    "WARNING:-DO-NOT-SHARE-THIS.",
                ):
                    self.assertNotIn(secret, cfg_text)

                parsed_dict = json.loads(cfg_text)
                self.assertIsNone(parsed_dict["server"]["auth_token"])
                self.assertIsNone(parsed_dict["accounts"][0]["cookie_env_or_ref"])
                self.assertEqual(parsed_dict["accounts"][1]["cookie_env_or_ref"], "env:ROBLOX_SAFE_2")
                self.assertIsNone(validate_config(config_from_dict(parsed_dict)))

                # Unknown route -> 404 JSON
                st_404, _, _ = _http_request(f"{base}/unknown-route")
                self.assertEqual(st_404, 404)

    def test_live_http_server_without_config_returns_404_on_config_json(self) -> None:
        with serve_termux.TermuxLanInstallerServer(
            host="127.0.0.1",
            port=0,
            config_path=None,
            project_root=PROJECT_ROOT,
            quiet=True,
        ) as srv:
            base = f"http://127.0.0.1:{srv.port}"
            st_cfg, _, body_cfg = _http_request(f"{base}/config.json")
            self.assertEqual(st_cfg, 404)
            self.assertIn("error", json.loads(body_cfg.decode("utf-8")))

            st_go, _, body_go = _http_request(f"{base}/go")
            self.assertEqual(st_go, 200)
            self.assertNotIn(b"/config.json", body_go)

    def test_serve_termux_cli_help_exits_zero(self) -> None:
        res = subprocess.run(
            [sys.executable, str(SCRIPTS_ROOT / "serve_termux.py"), "--help"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("--port", res.stdout)
        self.assertIn("--config", res.stdout)
        self.assertIn("--advertise-host", res.stdout)


class TestBinWrappersAndShortcuts(unittest.TestCase):
    """Tests for `$PREFIX/bin` `prj`/`potato`/`potato-rejoin` wrapper generation."""

    def test_install_bin_wrappers_lf_executable_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bashrc = tmp / ".bashrc"
            sdir = tmp / ".shortcuts"
            bin_dir = tmp / "prefix" / "bin"

            with mock.patch("potato_rejoin.termux_menu.os.chmod", wraps=os.chmod) as chmod_spy:
                res1 = install_termux_shortcut_and_alias(
                    bashrc_path=bashrc,
                    shortcuts_dir=sdir,
                    bin_dir=bin_dir,
                    command_hint="python /data/potato-rejoin.pyz",
                )

            self.assertTrue(res1["ok"])
            self.assertEqual(res1["bin_dir"], str(bin_dir))
            expected_names = ("prj", "potato", "potato-rejoin")
            self.assertEqual(
                res1["bin_wrappers"],
                [str(bin_dir / name) for name in expected_names],
            )
            self.assertEqual(res1["shouko_wrapper"], str(bin_dir / "shouko"))

            expected_shebang = termux_menu._resolve_wrapper_shebang()
            self.assertIn(expected_shebang, ("#!/bin/sh", "#!/data/data/com.termux/files/usr/bin/sh"))

            snapshot: dict[str, bytes] = {}
            all_wrapper_names = (*expected_names, "shouko")
            for name in all_wrapper_names:
                wrapper_path = bin_dir / name
                self.assertTrue(wrapper_path.is_file(), msg=f"Missing wrapper: {wrapper_path}")
                raw = wrapper_path.read_bytes()
                snapshot[name] = raw
                self.assertNotIn(b"\r\n", raw)
                self.assertNotIn(b"\r", raw)
                text = raw.decode("utf-8")
                self.assertFalse(text.startswith("#!/usr/bin/env sh"))
                self.assertTrue(text.startswith(f"{expected_shebang}\n"))
                self.assertIn("# potato-rejoin wrapper", text)
                if name == "shouko":
                    self.assertIn('shouko "$@"\n', text)
                    self.assertIn("/data/potato-rejoin.pyz shouko", text)
                else:
                    self.assertIn('/data/potato-rejoin.pyz "$@"\n', text)
                if not termux_menu._is_termux_shell_env():
                    expected_exec = (
                        'exec python /data/potato-rejoin.pyz shouko "$@"'
                        if name == "shouko"
                        else 'exec python /data/potato-rejoin.pyz "$@"'
                    )
                    self.assertIn(expected_exec, text)

                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(wrapper_path.stat().st_mode), 0o755)

            chmod_targets = {(Path(c.args[0]), c.args[1]) for c in chmod_spy.call_args_list}
            for name in all_wrapper_names:
                self.assertIn((bin_dir / name, 0o755), chmod_targets)

            # Idempotent re-run keeps wrappers and .bashrc byte-identical.
            bashrc_bytes_before = bashrc.read_bytes()
            res2 = install_termux_shortcut_and_alias(
                bashrc_path=bashrc,
                shortcuts_dir=sdir,
                bin_dir=bin_dir,
                command_hint="python /data/potato-rejoin.pyz",
            )
            self.assertTrue(res2["ok"])
            self.assertFalse(res2["alias_added"])
            self.assertEqual(bashrc.read_bytes(), bashrc_bytes_before)
            for name in all_wrapper_names:
                self.assertEqual((bin_dir / name).read_bytes(), snapshot[name])

    def test_termux_wrappers_use_termux_shebang_full_python_and_install_sh_mentions_shouko(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            termux_prefix = tmp / "com.termux" / "files" / "usr"
            termux_bin = termux_prefix / "bin"
            termux_bin.mkdir(parents=True, exist_ok=True)
            fake_sh = termux_bin / "sh"
            fake_py = termux_bin / "python"
            fake_sh.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_py.write_text("", encoding="utf-8")

            bashrc = tmp / ".bashrc"
            sdir = tmp / ".shortcuts"

            with mock.patch.dict(
                os.environ,
                {"PREFIX": str(termux_prefix), "TERMUX_VERSION": "0.118.3"},
                clear=False,
            ):
                res = install_termux_shortcut_and_alias(
                    bashrc_path=bashrc,
                    shortcuts_dir=sdir,
                    bin_dir=termux_bin,
                    command_hint="python3 ~/potato-rejoin.pyz",
                )

            self.assertTrue(res["ok"])
            expected_shebang = (
                "#!/data/data/com.termux/files/usr/bin/sh"
                if Path("/data/data/com.termux/files/usr/bin/sh").is_file()
                else f"#!{fake_sh}"
            )
            for name in ("prj", "potato", "potato-rejoin", "shouko"):
                text = (termux_bin / name).read_text(encoding="utf-8")
                self.assertFalse(text.startswith("#!/usr/bin/env sh"))
                self.assertTrue(text.startswith(f"{expected_shebang}\n"))
                self.assertIn(str(fake_py), text)
                if name == "shouko":
                    self.assertIn('shouko "$@"\n', text)

            rc_text = bashrc.read_text(encoding="utf-8")
            self.assertIn("alias shouko=", rc_text)
            self.assertIn(str(fake_py), rc_text)

        install_sh = (PROJECT_ROOT / "scripts" / "install_termux.sh").read_text(encoding="utf-8")
        self.assertIn("prj/potato/shouko", install_sh)
        self.assertIn("shouko_wrapper", install_sh)
        self.assertIn("Type 'prj', 'potato', or 'shouko'", install_sh)

    def test_preserves_existing_non_wrapper_potato_rejoin_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bashrc = tmp / ".bashrc"
            sdir = tmp / ".shortcuts"
            bin_dir = tmp / "usr" / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)

            existing_entry = bin_dir / "potato-rejoin"
            original_bytes = b"#!/usr/bin/python3\n# EASY-INSTALL-ENTRY-SCRIPT\nprint('system')\n"
            existing_entry.write_bytes(original_bytes)

            res = install_termux_shortcut_and_alias(
                bashrc_path=bashrc,
                shortcuts_dir=sdir,
                bin_dir=bin_dir,
                command_hint="python3 -m potato_rejoin",
            )

            self.assertEqual(existing_entry.read_bytes(), original_bytes)
            self.assertNotIn(str(existing_entry), res["bin_wrappers"])
            self.assertEqual(
                res["bin_wrappers"],
                [str(bin_dir / "prj"), str(bin_dir / "potato")],
            )
            for name in ("prj", "potato"):
                raw = (bin_dir / name).read_bytes()
                self.assertNotIn(b"\r", raw)
                self.assertIn(b"# potato-rejoin wrapper", raw)
                self.assertIn(b'exec python3 -m potato_rejoin "$@"', raw)

    def test_default_bin_dir_skips_unset_prefix_and_avoids_wrapper_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bashrc = tmp / ".bashrc"
            sdir = tmp / ".shortcuts"

            with mock.patch.dict(os.environ, {"PREFIX": "", "TERMUX_VERSION": ""}, clear=False):
                self.assertIsNone(termux_menu._resolve_default_bin_dir())
                res_no_prefix = install_termux_shortcut_and_alias(
                    bashrc_path=bashrc,
                    shortcuts_dir=sdir,
                    bin_dir=None,
                    command_hint="python3 -m potato_rejoin",
                )
                self.assertIsNone(res_no_prefix["bin_dir"])
                self.assertEqual(res_no_prefix["bin_wrappers"], [])

            custom_prefix = tmp / "termux_usr"
            custom_prefix.mkdir(parents=True, exist_ok=True)
            with mock.patch.dict(os.environ, {"PREFIX": str(custom_prefix)}, clear=False):
                self.assertEqual(termux_menu._resolve_default_bin_dir(), custom_prefix / "bin")
                res_with_prefix = install_termux_shortcut_and_alias(
                    bashrc_path=bashrc,
                    shortcuts_dir=sdir,
                    bin_dir=None,
                    command_hint="python3 -m potato_rejoin",
                )
                self.assertEqual(res_with_prefix["bin_dir"], str(custom_prefix / "bin"))
                self.assertTrue((custom_prefix / "bin" / "prj").is_file())
                self.assertTrue((custom_prefix / "bin" / "potato").is_file())

            # Wrapper detection prevents _detect_default_launch_command() self-loop.
            wrapper_bin = custom_prefix / "bin" / "potato-rejoin"
            self.assertTrue(termux_menu._is_wrapper_file(wrapper_bin))
            with (
                mock.patch("potato_rejoin.termux_menu.shutil.which", return_value=str(wrapper_bin)),
                mock.patch("potato_rejoin.termux_menu.Path.home", return_value=tmp),
                mock.patch.object(sys, "argv", ["menu"]),
            ):
                cmd = termux_menu._detect_default_launch_command()
                self.assertNotEqual(cmd, "potato-rejoin")
                self.assertIn("-m potato_rejoin", cmd)


class TestMenuColorAndBatHelp(unittest.TestCase):
    """Tests for ANSI color gating, clean piped output, and PotatoRejoin.bat [5]."""

    def test_use_menu_color_non_tty_vs_tty_and_no_color(self) -> None:
        self.assertFalse(termux_menu._use_menu_color(io.StringIO()))

        fake_tty = _FakeTtyBuffer()
        clean_env = dict(os.environ)
        clean_env.pop("NO_COLOR", None)
        clean_env["TERM"] = "xterm-256color"
        clean_env["WT_SESSION"] = "test-wt-session"

        with mock.patch.dict(os.environ, clean_env, clear=True):
            self.assertTrue(termux_menu._use_menu_color(fake_tty))

        with mock.patch.dict(os.environ, {**clean_env, "NO_COLOR": "1"}, clear=True):
            self.assertFalse(termux_menu._use_menu_color(fake_tty))

        with mock.patch.dict(os.environ, {**clean_env, "TERM": "dumb"}, clear=True):
            self.assertFalse(termux_menu._use_menu_color(fake_tty))

    def test_header_color_toggle_and_piped_menu_zero_ansi(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "missing_config.json"
            plain_lines = build_menu_status_header(cfg_path, mock=True, use_color=False)
            color_lines = build_menu_status_header(cfg_path, mock=True, use_color=True)

            self.assertFalse(any("\x1b" in line for line in plain_lines))
            self.assertTrue(any("\x1b[" in line for line in color_lines))

            # In-process non-TTY stdin/stdout run produces 0 ANSI escapes.
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", io.StringIO("0\n")),
                contextlib.redirect_stdout(out_buf),
                contextlib.redirect_stderr(err_buf),
            ):
                rc = potato_cli.main(["menu", "--config", str(cfg_path), "--mock"])

            self.assertEqual(rc, 0, msg=err_buf.getvalue())
            out_text = out_buf.getvalue()
            self.assertNotIn("\x1b", out_text)
            self.assertNotIn("\x1b", err_buf.getvalue())
            self.assertIn("1.", out_text)
            self.assertIn("11.", out_text)
            self.assertIn("0.", out_text)

            # Real piped subprocess run also produces 0 ANSI escapes.
            env = dict(os.environ)
            env["PYTHONPATH"] = str(SRC_ROOT)
            proc = subprocess.run(
                [sys.executable, "-m", "potato_rejoin", "menu", "--config", str(cfg_path), "--mock"],
                input="0\n",
                cwd=str(PROJECT_ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertNotIn("\x1b", proc.stdout)
            self.assertNotIn("\x1b", proc.stderr)
            self.assertIn("Tạm biệt / Goodbye!", proc.stdout)

    def test_potato_rejoin_bat_help_mentions_option_5_lan_installer(self) -> None:
        bat_path = PROJECT_ROOT / "PotatoRejoin.bat"
        self.assertTrue(bat_path.is_file())
        bat_text = bat_path.read_text(encoding="utf-8", errors="replace")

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
            help_text = res.stdout
        else:
            help_text = bat_text

        self.assertIn("[5]", help_text)
        self.assertIn("LAN Installer", help_text)
        self.assertIn("serve_termux.py", help_text)
        for opt in ("[1]", "[2]", "[3]", "[4]", "[0]"):
            self.assertIn(opt, help_text)


if __name__ == "__main__":
    unittest.main()
