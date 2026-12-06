"""Regression tests for Termux, cookie_vault, termux_menu, and backends bugfixes (#160-#162)."""

from __future__ import annotations

import base64
import hashlib
import io
import os
from pathlib import Path
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from potato_rejoin import termux_menu
from potato_rejoin.backends import (
    CommandResult,
    EnvironmentReport,
    MockBackend,
    PrivilegeBackend,
    RootBackend,
    _exec_argv,
    _resolve_su_binary,
    create_backend,
    detect_environment,
)
from potato_rejoin.config import load_config, save_config
from potato_rejoin.cookie_vault import (
    ROBLOX_COOKIE_NAME,
    ROBLOX_COOKIE_PREFIX,
    _run_android_cookie_sqlite_op,
    candidate_android_cookie_paths,
    extract_cookie,
    extract_cookie_sqlite,
    inject_cookie_sqlite,
    parse_account_entry_line,
)
from potato_rejoin.models import AccountProfile, BackendMode, PotatoConfig


def _make_cookie(tag: str) -> str:
    return f"{ROBLOX_COOKIE_PREFIX}|_BUGFIX_TEST_{tag}_0123456789ABCDEF"


def _create_cookies_db(
    path: Path,
    rows: list[tuple[str, str, str, bytes, int]] | None = None,
    *,
    wal_bytes: bytes | None = None,
) -> None:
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
        for host_key, name, value, enc_val, last_update in rows or []:
            conn.execute(
                """
                INSERT INTO cookies (
                    creation_utc, host_key, top_frame_site_key, name, value, path,
                    expires_utc, is_secure, is_httponly, last_access_utc, has_expires,
                    is_persistent, priority, encrypted_value, samesite, source_scheme,
                    source_port, last_update_utc
                ) VALUES (1, ?, '', ?, ?, '/', 999999999, 1, 1, 1, 1, 1, 1, ?, 0, 2, 443, ?)
                """,
                (host_key, name, value, enc_val, last_update),
            )
        conn.commit()
    finally:
        conn.close()
    if wal_bytes is not None:
        Path(f"{path}-wal").write_bytes(wal_bytes)


class _FakeCli:
    """Minimal CLI stub capturing printed lines and feeding scripted `_prompt_menu` inputs."""

    def __init__(self, responses: list[str] | None = None) -> None:
        self._iter = iter(responses or [])
        self.lines: list[str] = []
        self.cmd_run_calls: list[object] = []

    def _menu_print(self, text: str = "") -> None:
        self.lines.append(text)

    def _prompt_menu(self, prompt: str, default: str = "") -> str:
        try:
            return next(self._iter)
        except StopIteration:
            raise EOFError("No more scripted prompt inputs") from None

    def _cmd_run(self, ns: object) -> int:
        self.cmd_run_calls.append(ns)
        return 0

    def default_example_config(self) -> PotatoConfig:
        return PotatoConfig()

    @property
    def output(self) -> str:
        return "\n".join(self.lines)


class _FakeRemoteRootBackend(PrivilegeBackend):
    """Non-MockBackend root stub simulating Android shell file ops in memory."""

    def __init__(
        self,
        *,
        files: dict[str, bytes] | None = None,
        corrupt_pull_b64: bool = False,
        fail_base64_decode: bool = False,
        fail_chmod: bool = False,
        sha256sum_missing: bool = False,
        sha256sum_empty_out: bool = False,
        readback_mismatch: bool = False,
        corrupt_readback_b64: bool = False,
    ) -> None:
        self.files: dict[str, bytes] = dict(files or {})
        self.corrupt_pull_b64 = corrupt_pull_b64
        self.fail_base64_decode = fail_base64_decode
        self.fail_chmod = fail_chmod
        self.sha256sum_missing = sha256sum_missing
        self.sha256sum_empty_out = sha256sum_empty_out
        self.readback_mismatch = readback_mismatch
        self.corrupt_readback_b64 = corrupt_readback_b64
        self.shell_calls: list[tuple[str, float]] = []
        self._pull_count = 0

    @property
    def name(self) -> str:
        return "root"

    @property
    def can_read_proc(self) -> bool:
        return True

    @property
    def can_force_stop(self) -> bool:
        return True

    @property
    def can_access_appdata(self) -> bool:
        return True

    def force_stop(self, package_name: str) -> CommandResult:
        return CommandResult(0, "", "")

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        self.shell_calls.append((cmd, timeout))
        tokens = shlex.split(cmd)

        if cmd.startswith("test -f ") and cmd.endswith(" && echo FOUND"):
            target = tokens[2]
            return CommandResult(0, "FOUND\n", "") if target in self.files else CommandResult(1, "", "")

        if cmd.startswith("test -e ") and cmd.endswith(" && echo YES"):
            target = tokens[2]
            return CommandResult(0, "YES\n", "") if target in self.files else CommandResult(1, "", "")

        if cmd.startswith("stat -c "):
            return CommandResult(0, "10234:10234\n", "")

        if cmd.startswith("cp -p "):
            src, dst = tokens[2], tokens[3]
            if src not in self.files:
                return CommandResult(1, "", f"cp: {src}: No such file")
            self.files[dst] = self.files[src]
            return CommandResult(0, "", "")

        if cmd.startswith("test -f ") and " && cp -p " in cmd:
            src = tokens[2]
            dst = tokens[6]
            if src in self.files:
                self.files[dst] = self.files[src]
            return CommandResult(0, "", "")

        if cmd.startswith("base64 -d "):
            if self.fail_base64_decode:
                return CommandResult(1, "", "base64: invalid input")
            tmp_src = tokens[2]
            redir_idx = tokens.index(">")
            dst = tokens[redir_idx + 1]
            raw_b64 = self.files.get(tmp_src, b"").decode("ascii", errors="replace")
            self.files[dst] = base64.b64decode("".join(raw_b64.split()))
            self.files.pop(tmp_src, None)
            return CommandResult(0, "", "")

        if cmd.startswith("base64 "):
            target = tokens[1]
            if target not in self.files:
                return CommandResult(1, "", f"base64: {target}: No such file")
            is_sidecar = target.endswith(("-wal", "-shm", "-journal"))
            if not is_sidecar:
                self._pull_count += 1
                if self.corrupt_pull_b64:
                    return CommandResult(0, "!!!CORRUPT_BASE64_DATA!!!\n", "")
                if self._pull_count > 1:
                    if self.corrupt_readback_b64:
                        return CommandResult(0, "%%%BAD_READBACK%%%\n", "")
                    if self.readback_mismatch:
                        bad_b64 = base64.b64encode(b"tampered-remote-bytes").decode("ascii")
                        return CommandResult(0, f"{bad_b64}\n", "")
            enc = base64.b64encode(self.files[target]).decode("ascii")
            return CommandResult(0, f"{enc}\n", "")

        if cmd.startswith(": > "):
            target = tokens[2]
            self.files[target] = b""
            return CommandResult(0, "", "")

        if cmd.startswith("printf "):
            chunk = tokens[2].encode("ascii")
            dst = tokens[4]
            self.files[dst] = self.files.get(dst, b"") + chunk
            return CommandResult(0, "", "")

        if cmd.startswith("rm -f "):
            for item in tokens[2:]:
                self.files.pop(item, None)
            return CommandResult(0, "", "")

        if cmd.startswith("chown "):
            return CommandResult(0, "", "")

        if cmd.startswith("chmod 600 "):
            if self.fail_chmod:
                return CommandResult(1, "", "chmod: Operation not permitted")
            return CommandResult(0, "", "")

        if cmd.startswith("sha256sum "):
            if self.sha256sum_missing:
                return CommandResult(127, "", "sh: sha256sum: not found")
            if self.sha256sum_empty_out:
                return CommandResult(0, "", "")
            target = tokens[1]
            if self.readback_mismatch:
                return CommandResult(0, f"{'0' * 64}  {target}\n", "")
            digest = hashlib.sha256(self.files[target]).hexdigest()
            return CommandResult(0, f"{digest}  {target}\n", "")

        return CommandResult(0, "", "")


def _make_env_report(
    *,
    recommended_mode: str = "mock",
    is_termux: bool = False,
    root_available: bool = False,
    shizuku_available: bool = False,
    adb_available: bool = False,
    has_termux_am: bool = False,
) -> EnvironmentReport:
    return EnvironmentReport(
        platform_system="Linux" if is_termux else "Windows",
        machine="aarch64" if is_termux else "AMD64",
        is_android=is_termux,
        is_termux=is_termux,
        termux_prefix="/data/data/com.termux/files/usr" if is_termux else None,
        termux_apk_release="F_DROID" if is_termux else None,
        termux_playstore_warning=None,
        binaries={},
        has_su=root_available,
        has_rish=shizuku_available,
        has_adb=adb_available,
        has_termux_am=has_termux_am,
        has_termux_wake_lock=is_termux,
        root_available=root_available,
        shizuku_available=shizuku_available,
        adb_available=adb_available,
        adb_serial=None,
        rish_path="/data/data/com.termux/files/usr/bin/rish" if shizuku_available else None,
        recommended_mode=recommended_mode,
        notes=[],
    )


class TestCookieVaultBugfixes(unittest.TestCase):
    """Regression tests for `cookie_vault.py` fixes (#160)."""

    def test_parse_account_entry_line_paste_csi_quotes_and_unmatched_rejection(self) -> None:
        ck = _make_cookie("PASTE")

        # Bracketed-paste CSI wrappers, literal ^[[200~/^[[201~, mouse CSI, and trailing stray ~
        self.assertEqual(parse_account_entry_line(f"\x1b[200~{ck}\x1b[201~"), (ck, None))
        self.assertEqual(parse_account_entry_line(f"^[[200~{ck}^[[201~"), (ck, None))
        self.assertEqual(parse_account_entry_line(f"\x1b[200~{ck}~"), (ck, None))
        self.assertEqual(parse_account_entry_line(f"^[[200~acc1:pass1:{ck}~"), (ck, "acc1"))
        self.assertEqual(parse_account_entry_line(f"[200~{ck}[201~"), (ck, None))
        self.assertEqual(parse_account_entry_line(f"[<0;12;34M{ck}[<0;12;34m"), (ck, None))

        # Matching outer quotes around full entry, cookie segment, or username segment
        self.assertEqual(parse_account_entry_line(f'"{ck}"'), (ck, None))
        self.assertEqual(parse_account_entry_line(f"'{ck}'"), (ck, None))
        self.assertEqual(parse_account_entry_line(f'"user_a:secret_pw:{ck}"'), (ck, "user_a"))
        self.assertEqual(parse_account_entry_line(f"'user_b|secret_pw|{ck}'"), (ck, "user_b"))
        self.assertEqual(parse_account_entry_line(f'user_c:secret_pw:"{ck}"'), (ck, "user_c"))
        self.assertEqual(parse_account_entry_line(f'user_d:.ROBLOSECURITY="{ck}"'), (ck, "user_d"))
        self.assertEqual(parse_account_entry_line(f'"user_e":secret_pw:{ck}'), (ck, "user_e"))

        # Unmatched quotes must be rejected with ValueError
        invalid_entries = [
            f'"{ck}',
            f'{ck}"',
            f"'{ck}",
            f"{ck}'",
            f'user1:pass1:"{ck}',
            f"user1:pass1:{ck}'",
            f'"user1:pass1:{ck}',
            f'user1":pass1:{ck}',
            f"'user1:pass1:{ck}",
        ]
        for bad in invalid_entries:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_account_entry_line(bad)

    def test_candidate_android_cookie_paths_includes_data_user_0(self) -> None:
        paths = candidate_android_cookie_paths("zam.deltb")
        self.assertEqual(
            paths,
            [
                "/data/data/zam.deltb/app_webview/Default/Network/Cookies",
                "/data/data/zam.deltb/app_webview/Default/Cookies",
                "/data/data/zam.deltb/app_webview/Network/Cookies",
                "/data/data/zam.deltb/app_webview/Cookies",
                "/data/user/0/zam.deltb/app_webview/Default/Network/Cookies",
                "/data/user/0/zam.deltb/app_webview/Default/Cookies",
                "/data/user/0/zam.deltb/app_webview/Network/Cookies",
                "/data/user/0/zam.deltb/app_webview/Cookies",
            ],
        )

    def test_extract_cookie_sqlite_prefers_non_empty_value_and_handles_guest_or_encrypted(self) -> None:
        ck = _make_cookie("NONEMPTY")
        with tempfile.TemporaryDirectory() as tmpdir:
            db_pref = Path(tmpdir) / "Cookies_pref"
            _create_cookies_db(
                db_pref,
                rows=[
                    ("roblox.com", ROBLOX_COOKIE_NAME, ck, b"", 10),
                    (".roblox.com", ROBLOX_COOKIE_NAME, "", b"v10encrypted_newer", 999999),
                ],
            )
            res = extract_cookie_sqlite(db_pref)
            self.assertEqual(res.cookie, ck)
            self.assertEqual(res.host_key, "roblox.com")
            self.assertTrue(res.is_valid_format)

            db_enc = Path(tmpdir) / "Cookies_enc"
            _create_cookies_db(
                db_enc,
                rows=[(".roblox.com", ROBLOX_COOKIE_NAME, "", b"v10onlyencrypted", 500)],
            )
            with self.assertRaisesRegex(ValueError, "encrypted"):
                extract_cookie_sqlite(db_enc)

            db_guest = Path(tmpdir) / "Cookies_guest"
            _create_cookies_db(db_guest, rows=[])
            with self.assertRaisesRegex(ValueError, r"No \.ROBLOSECURITY cookie found.*guest"):
                extract_cookie_sqlite(db_guest)

    def test_run_android_cookie_sqlite_op_decode_error_restore_and_base64_fallback(self) -> None:
        old_ck = _make_cookie("OLD_DB")
        new_ck = _make_cookie("NEW_DB")
        remote_cookie_path = "/data/user/0/com.roblox.client/app_webview/Default/Network/Cookies"

        with tempfile.TemporaryDirectory() as tmpdir:
            seed_db = Path(tmpdir) / "Cookies"
            _create_cookies_db(
                seed_db,
                rows=[(".roblox.com", ROBLOX_COOKIE_NAME, old_ck, b"", 100)],
                wal_bytes=b"orig-wal-bytes",
            )
            orig_bytes = seed_db.read_bytes()
            orig_wal_bytes = Path(f"{seed_db}-wal").read_bytes()

            # 1. Corrupt remote base64 -> binascii.Error wrapped as RuntimeError
            corrupt_backend = _FakeRemoteRootBackend(
                files={remote_cookie_path: orig_bytes},
                corrupt_pull_b64=True,
            )
            with self.assertRaisesRegex(RuntimeError, "Failed to decode base64"):
                _run_android_cookie_sqlite_op(
                    "com.roblox.client",
                    corrupt_backend,
                    remote_cookie_path,
                    lambda p: inject_cookie_sqlite(p, new_ck, create_backup=False),
                    op_label="cookie injection",
                )
            with self.assertRaisesRegex(RuntimeError, "Failed to decode base64"):
                extract_cookie(
                    "com.roblox.client",
                    backend=corrupt_backend,
                    db_path=remote_cookie_path,
                )

            # 2a. Backup restore on base64 -d failure (and verify timeout=20.0 on base64 -d)
            decode_fail_backend = _FakeRemoteRootBackend(
                files={
                    remote_cookie_path: orig_bytes,
                    f"{remote_cookie_path}-wal": orig_wal_bytes,
                },
                fail_base64_decode=True,
            )
            with self.assertRaisesRegex(RuntimeError, r"restored from .*\.bak\."):
                _run_android_cookie_sqlite_op(
                    "com.roblox.client",
                    decode_fail_backend,
                    remote_cookie_path,
                    lambda p: inject_cookie_sqlite(p, new_ck, create_backup=False),
                    op_label="cookie injection",
                )
            self.assertEqual(decode_fail_backend.files[remote_cookie_path], orig_bytes)
            self.assertEqual(decode_fail_backend.files[f"{remote_cookie_path}-wal"], orig_wal_bytes)
            decode_cmds = [
                (c, t) for c, t in decode_fail_backend.shell_calls if c.startswith("base64 -d ")
            ]
            self.assertTrue(decode_cmds)
            self.assertEqual(decode_cmds[0][1], 20.0)

            # 2b. Backup restore on chmod/permission failure
            perm_fail_backend = _FakeRemoteRootBackend(
                files={remote_cookie_path: orig_bytes},
                fail_chmod=True,
            )
            with self.assertRaisesRegex(RuntimeError, r"restored from .*\.bak\."):
                _run_android_cookie_sqlite_op(
                    "com.roblox.client",
                    perm_fail_backend,
                    remote_cookie_path,
                    lambda p: inject_cookie_sqlite(p, new_ck, create_backup=False),
                    op_label="cookie injection",
                )
            self.assertEqual(perm_fail_backend.files[remote_cookie_path], orig_bytes)

            # 2c. Backup restore on readback SHA-256 mismatch
            mismatch_backend = _FakeRemoteRootBackend(
                files={remote_cookie_path: orig_bytes},
                sha256sum_missing=True,
                readback_mismatch=True,
            )
            with self.assertRaisesRegex(RuntimeError, r"SHA-256 verification failed.*restored from"):
                _run_android_cookie_sqlite_op(
                    "com.roblox.client",
                    mismatch_backend,
                    remote_cookie_path,
                    lambda p: inject_cookie_sqlite(p, new_ck, create_backup=False),
                    op_label="cookie injection",
                )
            self.assertEqual(mismatch_backend.files[remote_cookie_path], orig_bytes)

            # 3. Fallback to base64 readback when sha256sum is missing (also auto-resolving /data/user/0 path)
            fallback_backend = _FakeRemoteRootBackend(
                files={remote_cookie_path: orig_bytes},
                sha256sum_missing=True,
            )
            remote_path, backup_remote, owner_spec, _sidecars, local_res = _run_android_cookie_sqlite_op(
                "com.roblox.client",
                fallback_backend,
                None,
                lambda p: inject_cookie_sqlite(p, new_ck, create_backup=False),
                op_label="cookie injection",
            )
            self.assertEqual(remote_path, remote_cookie_path)
            self.assertTrue(backup_remote.startswith(f"{remote_cookie_path}.bak."))
            self.assertEqual(owner_spec, "10234:10234")
            self.assertEqual(local_res.action, "updated")
            readback_b64_cmds = [
                (c, t)
                for c, t in fallback_backend.shell_calls
                if c == f"base64 {shlex.quote(remote_cookie_path)}"
            ]
            self.assertEqual(len(readback_b64_cmds), 2)
            self.assertTrue(all(t == 20.0 for _, t in readback_b64_cmds))

            # Verify fallback base64 corrupt readback also raises RuntimeError + restores backup
            corrupt_readback_backend = _FakeRemoteRootBackend(
                files={remote_cookie_path: orig_bytes},
                sha256sum_empty_out=True,
                corrupt_readback_b64=True,
            )
            with self.assertRaisesRegex(RuntimeError, r"Failed to decode base64.*restored from"):
                _run_android_cookie_sqlite_op(
                    "com.roblox.client",
                    corrupt_readback_backend,
                    remote_cookie_path,
                    lambda p: inject_cookie_sqlite(p, new_ck, create_backup=False),
                    op_label="cookie injection",
                )
            self.assertEqual(corrupt_readback_backend.files[remote_cookie_path], orig_bytes)


class TestTermuxMenuBugfixes(unittest.TestCase):
    """Regression tests for `termux_menu.py` fixes (#161)."""

    def test_prompt_paste_sanitization_both_prompter_and_input_branches(self) -> None:
        cli = _FakeCli(
            [
                "\x1b[200~hello\x1b[201~",
                "^[[200~world^[[201~",
                "\x1b[200~token~",
                "^[[200~token2~",
                "\x1b[200~~/storage/downloads/acc.txt\x1b[201~",
                "~/storage/downloads/acc.txt",
                "~",
                "foo~",
                "\x1b[200~\x1b[201~",
            ]
        )
        self.assertEqual(termux_menu._prompt(cli, "P1"), "hello")
        self.assertEqual(termux_menu._prompt(cli, "P2"), "world")
        self.assertEqual(termux_menu._prompt(cli, "P3"), "token")
        self.assertEqual(termux_menu._prompt(cli, "P4"), "token2")
        self.assertEqual(termux_menu._prompt(cli, "P5"), "~/storage/downloads/acc.txt")
        self.assertEqual(termux_menu._prompt(cli, "P6"), "~/storage/downloads/acc.txt")
        self.assertEqual(termux_menu._prompt(cli, "P7"), "~")
        self.assertEqual(termux_menu._prompt(cli, "P8"), "foo~")
        self.assertEqual(termux_menu._prompt(cli, "P9", "fallback"), "fallback")

        # Direct builtins.input() branch when cli has no _prompt_menu
        class _InputOnlyCli:
            def __init__(self) -> None:
                self.lines: list[str] = []

            def _menu_print(self, text: str = "") -> None:
                self.lines.append(text)

        input_cli = _InputOnlyCli()
        with mock.patch("builtins.input", side_effect=["\x1b[200~pasted_val~", "^[[200~^[[201~"]):
            self.assertEqual(termux_menu._prompt(input_cli, "Direct", "defval"), "pasted_val")
            self.assertEqual(termux_menu._prompt(input_cli, "Direct2", "defval"), "defval")

    def test_option_8_and_3_missing_file_permission_error_and_quoted_file_prefix(self) -> None:
        ck1 = _make_cookie("FILE1")
        ck2 = _make_cookie("FILE2")
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            save_config(PotatoConfig(backend_mode=BackendMode.MOCK, accounts=[]), cfg_path)

            txt1 = Path(tmpdir) / "accounts one.txt"
            txt1.write_text(f"alice:pw1:{ck1}\n", encoding="utf-8")
            txt2 = Path(tmpdir) / "accounts_two.cookie"
            txt2.write_text(f"bob:pw2:{ck2}\n", encoding="utf-8")

            # [8] Missing file -> clear missing file warning, NOT format error
            cli_missing = _FakeCli(['"/no/such/dir/missing_list.txt"', "done"])
            termux_menu._shouko_login_via_cookie(
                cli_missing, str(cfg_path), None, None, None, True
            )
            self.assertIn("Không tìm thấy file:", cli_missing.output)
            self.assertNotIn("không đúng định dạng cookie/TK:MK:CK", cli_missing.output)

            # [8] PermissionError -> termux-setup-storage & ~/storage/downloads/ hint
            cli_perm = _FakeCli(["/storage/emulated/0/Download/cookies.txt", "done"])
            with mock.patch.object(Path, "is_file", autospec=True) as mock_is_file:
                def _is_file_side_effect(self_path: Path) -> bool:
                    if str(self_path).replace("\\", "/").endswith("/Download/cookies.txt"):
                        raise PermissionError("Operation not permitted")
                    return os.path.isfile(self_path)

                mock_is_file.side_effect = _is_file_side_effect
                termux_menu._shouko_login_via_cookie(
                    cli_perm, str(cfg_path), None, None, None, True
                )
            self.assertIn("termux-setup-storage", cli_perm.output)
            self.assertIn("~/storage/downloads/", cli_perm.output)
            self.assertNotIn("không đúng định dạng cookie/TK:MK:CK", cli_perm.output)

            # [8] Quoted path & file: URI path -> loads entries and saves config cleanly
            file_uri = txt2.as_uri()
            cli_ok8 = _FakeCli([f'"{txt1}"', file_uri, "done", "1", "2"])
            with mock.patch.object(
                termux_menu,
                "batch_import_account_entries",
                side_effect=lambda entries, _client, **_kw: [
                    {
                        "index": i + 1,
                        "valid": True,
                        "status": "offline_unverified",
                        "user_id": 1000 + i,
                        "username": item.get("username_hint"),
                        "username_hint": item.get("username_hint"),
                        "masked_cookie": f"masked_{i + 1}",
                        "cookie_ref": f"file:{Path(tmpdir) / f'c{i + 1}.cookie'}",
                    }
                    for i, item in enumerate(entries)
                ],
            ):
                termux_menu._shouko_login_via_cookie(
                    cli_ok8, str(cfg_path), None, None, None, True
                )
            loaded8 = load_config(cfg_path)
            self.assertEqual([a.username for a in loaded8.accounts], ["alice", "bob"])

            # [3] _wizard_collect_accounts: missing file, PermissionError, and quoted file path
            cli_wiz = _FakeCli(
                [
                    "file:///missing/path/list.txt",
                    "~/locked/accs.txt",
                    f"'{txt1}'",
                    "done",
                ]
            )
            with (
                mock.patch.object(
                    termux_menu,
                    "load_account_entries_from_file",
                    side_effect=[
                        PermissionError("Permission denied"),
                        [{"cookie": ck1, "username_hint": "alice"}],
                    ],
                ),
                mock.patch.object(Path, "is_file", autospec=True) as mock_wiz_isfile,
                mock.patch.object(
                    termux_menu,
                    "batch_import_account_entries",
                    return_value=[
                        {
                            "index": 1,
                            "valid": True,
                            "status": "offline_unverified",
                            "user_id": 5001,
                            "username": "alice",
                            "username_hint": "alice",
                            "masked_cookie": "masked_alice",
                            "cookie_ref": f"file:{Path(tmpdir) / 'alice.cookie'}",
                        }
                    ],
                ),
            ):
                def _wiz_isfile(self_path: Path) -> bool:
                    s = str(self_path).replace("\\", "/")
                    if s.endswith("/locked/accs.txt"):
                        return True
                    return os.path.isfile(self_path)

                mock_wiz_isfile.side_effect = _wiz_isfile
                accounts, cancelled = termux_menu._wizard_collect_accounts(
                    cli_wiz,
                    backend_inst=MockBackend(),
                    packages=["com.roblox.client"],
                    discovered=[],
                    can_root=False,
                    auth_client=mock.Mock(),
                    cookie_out_dir=Path(tmpdir) / ".cookies",
                )
            self.assertFalse(cancelled)
            self.assertEqual(len(accounts), 1)
            self.assertEqual(accounts[0].username, "alice")
            self.assertIn("Không tìm thấy file:", cli_wiz.output)
            self.assertIn("termux-setup-storage", cli_wiz.output)
            self.assertIn("~/storage/downloads/", cli_wiz.output)

    def test_termux_desktop_adb_fallback_in_resolve_menu_backend_and_option_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            cfg_adb = PotatoConfig(
                backend_mode=BackendMode.ADB,
                accounts=[
                    AccountProfile(
                        id="acc-1",
                        name="Acc 1",
                        package_name="com.roblox.client",
                        enabled=True,
                        place_id=2753915549,
                        cookie_env_or_ref=f"file:{Path(tmpdir) / 'c1.cookie'}",
                    )
                ],
            )
            save_config(cfg_adb, cfg_path)

            class _FakeCliWithEnv(_FakeCli):
                def detect_environment(self, **_kw):
                    return _make_env_report(
                        recommended_mode="root",
                        is_termux=True,
                        root_available=True,
                    )

                def create_backend(self, mode, **_kw):
                    mode_val = mode.value if isinstance(mode, BackendMode) else str(mode).lower()
                    if mode_val == "adb":
                        raise AssertionError("Should not instantiate AdbBackend on Termux without adb")
                    if mode_val == "mock":
                        return MockBackend()
                    return RootBackend(su_path="/sbin/su")

            cli_env = _FakeCliWithEnv(["0"])
            with (
                mock.patch.object(termux_menu, "_is_termux_shell_env", return_value=True),
                mock.patch.object(termux_menu.shutil, "which", return_value=None),
            ):
                resolved, err = termux_menu._resolve_menu_backend(
                    cli_env, cfg_adb, None, None, None, False
                )
                self.assertIsNone(err)
                self.assertIsInstance(resolved, RootBackend)

                # BackendMode.MOCK in config.json must NOT be overridden even on Termux without adb
                cfg_mock = PotatoConfig(backend_mode=BackendMode.MOCK, accounts=[])
                resolved_mock, err_mock = termux_menu._resolve_menu_backend(
                    cli_env, cfg_mock, None, None, None, False
                )
                self.assertIsNone(err_mock)
                self.assertIsInstance(resolved_mock, MockBackend)

                # Option [1] _shouko_start_auto_rejoin passes resolved backend ("root") to _cmd_run
                termux_menu._shouko_start_auto_rejoin(
                    cli_env, str(cfg_path), None, None, None, False
                )

            self.assertEqual(len(cli_env.cmd_run_calls), 1)
            ns = cli_env.cmd_run_calls[0]
            self.assertFalse(ns.mock)
            self.assertEqual(ns.backend, "root")
            self.assertIn("Termux không có adb", cli_env.output)

    def test_guest_clone_hints_in_option_16_and_option_3_auto(self) -> None:
        guest_rows = [
            {
                "package_name": "com.roblox.client",
                "ok": False,
                "status": "extract_error",
                "error": "No .ROBLOSECURITY cookie found in Cookies (app may be in a guest/logged-out session)",
            },
            {
                "package_name": "zam.deltb",
                "ok": False,
                "status": "not_found",
                "error": "No WebView Cookies database found",
            },
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            save_config(PotatoConfig(backend_mode=BackendMode.MOCK, accounts=[]), cfg_path)

            # [3] auto
            cli_wiz = _FakeCli(["auto"])
            with mock.patch.object(
                termux_menu, "sync_cookies_from_device_clones", return_value=guest_rows
            ):
                accounts, cancelled = termux_menu._wizard_collect_accounts(
                    cli_wiz,
                    backend_inst=MockBackend(can_access_appdata=True),
                    packages=["com.roblox.client", "zam.deltb"],
                    discovered=[],
                    can_root=True,
                    auth_client=mock.Mock(),
                    cookie_out_dir=Path(tmpdir) / ".cookies",
                )
            self.assertFalse(cancelled)
            self.assertEqual(accounts, [])
            self.assertIn("[HINT] 2/2 app Clone chưa đăng nhập", cli_wiz.output)
            self.assertIn("trạng thái Guest", cli_wiz.output)

            # [16] export cookies
            cli_exp = _FakeCli(["a", "n", ""])
            root_mock = MockBackend(
                can_access_appdata=True,
                installed_packages=["com.roblox.client", "zam.deltb"],
            )
            with (
                mock.patch.object(
                    termux_menu, "_resolve_menu_backend", return_value=(root_mock, None)
                ),
                mock.patch.object(
                    termux_menu, "sync_cookies_from_device_clones", return_value=guest_rows
                ),
            ):
                termux_menu._shouko_export_cookies(
                    cli_exp, str(cfg_path), None, None, None, True
                )
            self.assertIn("[HINT] 2/2 app Clone chưa đăng nhập", cli_exp.output)
            self.assertIn("trạng thái Guest", cli_exp.output)

    def test_option_1_warns_on_zero_enabled_accounts_and_unset_env_cookie_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # Case 1: 0 enabled accounts
            cfg_zero = Path(tmpdir) / "cfg_zero.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[
                        AccountProfile(
                            id="acc-off",
                            name="Disabled",
                            package_name="com.roblox.client",
                            enabled=False,
                            place_id=2753915549,
                        )
                    ],
                ),
                cfg_zero,
            )
            cli_zero = _FakeCli(["0"])
            termux_menu._shouko_start_auto_rejoin(cli_zero, str(cfg_zero), None, None, None, True)
            self.assertIn("0 tài khoản đang bật (enabled=true)", cli_zero.output)

            # Case 2: enabled account with unset env:ROBLOX_COOKIE_TEST_MISSING
            cfg_env = Path(tmpdir) / "cfg_env.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[
                        AccountProfile(
                            id="acc-env",
                            name="EnvAcc",
                            package_name="com.roblox.client",
                            enabled=True,
                            place_id=2753915549,
                            cookie_env_or_ref="env:ROBLOX_COOKIE_TEST_MISSING",
                        )
                    ],
                ),
                cfg_env,
            )
            cli_unset = _FakeCli(["0"])
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ROBLOX_COOKIE_TEST_MISSING", None)
                termux_menu._shouko_start_auto_rejoin(cli_unset, str(cfg_env), None, None, None, True)
            self.assertIn("ROBLOX_COOKIE_TEST_MISSING", cli_unset.output)
            self.assertIn("biến môi trường chưa được gán giá trị", cli_unset.output)

            # Case 3: bare ROBLOX_COOKIE_1 ref when unset also warns
            cfg_bare = Path(tmpdir) / "cfg_bare.json"
            save_config(
                PotatoConfig(
                    backend_mode=BackendMode.MOCK,
                    accounts=[
                        AccountProfile(
                            id="acc-bare",
                            name="BareEnvAcc",
                            package_name="com.roblox.client",
                            enabled=True,
                            place_id=2753915549,
                            cookie_env_or_ref="ROBLOX_COOKIE_TEST_BARE",
                        )
                    ],
                ),
                cfg_bare,
            )
            cli_bare = _FakeCli(["0"])
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ROBLOX_COOKIE_TEST_BARE", None)
                termux_menu._shouko_start_auto_rejoin(cli_bare, str(cfg_bare), None, None, None, True)
            self.assertIn("ROBLOX_COOKIE_TEST_BARE", cli_bare.output)
            self.assertIn("biến môi trường chưa được gán giá trị", cli_bare.output)

            # Case 4: when env var IS set, no unset placeholder warning
            cli_set = _FakeCli(["0"])
            with mock.patch.dict(os.environ, {"ROBLOX_COOKIE_TEST_MISSING": _make_cookie("SET")}):
                termux_menu._shouko_start_auto_rejoin(cli_set, str(cfg_env), None, None, None, True)
            self.assertNotIn("biến môi trường chưa được gán giá trị", cli_set.output)


class TestBackendsBugfixes(unittest.TestCase):
    """Regression tests for `backends.py` fixes (#162)."""

    def test_root_backend_euid_zero_uses_sh_c_bypass(self) -> None:
        rb = RootBackend(su_path="/sbin/su")

        with (
            mock.patch.object(os, "geteuid", return_value=0, create=True),
            mock.patch(
                "potato_rejoin.backends._exec_argv",
                return_value=CommandResult(0, "ok\n", ""),
            ) as exec_mock,
            mock.patch(
                "potato_rejoin.backends._exec_argv_bytes",
                return_value=(0, b"\x89PNG\r\n\x1a\nfake", b"", False),
            ) as exec_bytes_mock,
        ):
            res = rb.run_shell("id", timeout=7.0)
            png = rb.capture_screencap_png()

        self.assertTrue(res.ok)
        exec_mock.assert_called_once_with(["sh", "-c", "id"], timeout=7.0)
        self.assertEqual(png, b"\x89PNG\r\n\x1a\nfake")
        exec_bytes_mock.assert_called_once_with(["sh", "-c", "screencap -p"], timeout=15.0)

        with (
            mock.patch.object(os, "geteuid", return_value=10234, create=True),
            mock.patch(
                "potato_rejoin.backends._exec_argv",
                return_value=CommandResult(0, "ok\n", ""),
            ) as exec_nonroot,
        ):
            rb.run_shell("id", timeout=5.0)
        exec_nonroot.assert_called_once_with(["/sbin/su", "-c", "id"], timeout=5.0)

    def test_su_resolution_tsu_and_sbin_su_fallbacks(self) -> None:
        # 1. tsu on PATH when su missing
        with (
            mock.patch(
                "potato_rejoin.backends.shutil.which",
                side_effect=lambda name: "/data/data/com.termux/files/usr/bin/tsu" if name == "tsu" else None,
            ),
            mock.patch("potato_rejoin.backends._su_candidate_exists", return_value=False),
        ):
            self.assertEqual(_resolve_su_binary("su"), "/data/data/com.termux/files/usr/bin/tsu")
            rb_tsu = RootBackend()
            self.assertEqual(rb_tsu.su_path, "/data/data/com.termux/files/usr/bin/tsu")

        # 2. /sbin/su fallback when neither su nor tsu is on PATH
        with (
            mock.patch("potato_rejoin.backends.shutil.which", return_value=None),
            mock.patch(
                "potato_rejoin.backends._su_candidate_exists",
                side_effect=lambda p: p == "/sbin/su",
            ),
        ):
            self.assertEqual(_resolve_su_binary(None), "/sbin/su")
            rb_sbin = create_backend("root")
            self.assertIsInstance(rb_sbin, RootBackend)
            self.assertEqual(rb_sbin.su_path, "/sbin/su")

        # 3. /debug_ramdisk/su fallback & explicit custom su_path preservation
        with (
            mock.patch("potato_rejoin.backends.shutil.which", return_value=None),
            mock.patch(
                "potato_rejoin.backends._su_candidate_exists",
                side_effect=lambda p: p == "/debug_ramdisk/su",
            ),
        ):
            self.assertEqual(_resolve_su_binary("su"), "/debug_ramdisk/su")
            self.assertEqual(_resolve_su_binary("/custom/bin/my_su"), "/custom/bin/my_su")

        # 4. detect_environment with euid == 0 detects root without spawning `su -c id`
        with (
            mock.patch.object(os, "geteuid", return_value=0, create=True),
            mock.patch("potato_rejoin.backends._resolve_su_binary", return_value="/sbin/su"),
            mock.patch("potato_rejoin.backends._resolve_rish_binary", return_value=None),
            mock.patch("potato_rejoin.backends._resolve_adb_binary", return_value=None),
            mock.patch("potato_rejoin.backends.shutil.which", return_value=None),
            mock.patch("potato_rejoin.backends._exec_argv") as exec_mock,
        ):
            env_root = detect_environment(probe=True)
        self.assertTrue(env_root.root_available)
        self.assertEqual(env_root.recommended_mode, "root")
        exec_mock.assert_not_called()

    def test_detect_environment_never_recommends_unavailable_shizuku_or_adb(self) -> None:
        def _fake_which(name: str) -> str | None:
            mapping = {
                "rish": "/data/data/com.termux/files/usr/bin/rish",
                "adb": "/data/data/com.termux/files/usr/bin/adb",
                "termux-am": "/data/data/com.termux/files/usr/bin/termux-am",
            }
            return mapping.get(name)

        def _failing_exec(argv, *, timeout=10.0):
            if argv[0].endswith("adb") and "devices" in argv:
                # Even if an online serial appears in Termux adb devices, adb get-state failed
                return CommandResult(0, "List of devices attached\nemulator-5554\tdevice\n", "")
            return CommandResult(1, "", "daemon not running")

        # Case A: Termux with dead rish, unready adb, and termux-am present -> termux_basic (never shizuku/adb)
        with (
            mock.patch.dict(os.environ, {"TERMUX_VERSION": "0.118.3"}, clear=False),
            mock.patch("potato_rejoin.backends._is_effective_root", return_value=False),
            mock.patch("potato_rejoin.backends._resolve_su_binary", return_value=None),
            mock.patch("potato_rejoin.backends._resolve_rish_binary", return_value="/data/data/com.termux/files/usr/bin/rish"),
            mock.patch("potato_rejoin.backends._resolve_adb_binary", return_value="/data/data/com.termux/files/usr/bin/adb"),
            mock.patch("potato_rejoin.backends.os.path.isfile", return_value=True),
            mock.patch("potato_rejoin.backends.shutil.which", side_effect=_fake_which),
            mock.patch("potato_rejoin.backends._exec_argv", side_effect=_failing_exec),
        ):
            report_termux = detect_environment(probe=True)

        self.assertFalse(report_termux.shizuku_available)
        self.assertFalse(report_termux.adb_available)
        self.assertEqual(report_termux.recommended_mode, "termux_basic")

        # Case B: Non-Termux with dead rish and no adb devices -> mock (never shizuku/adb)
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("potato_rejoin.backends._is_effective_root", return_value=False),
            mock.patch("potato_rejoin.backends._resolve_su_binary", return_value=None),
            mock.patch("potato_rejoin.backends._resolve_rish_binary", return_value="/usr/local/bin/rish"),
            mock.patch("potato_rejoin.backends._resolve_adb_binary", return_value="/usr/bin/adb"),
            mock.patch("potato_rejoin.backends.os.path.isfile", return_value=True),
            mock.patch("potato_rejoin.backends.os.path.isdir", return_value=False),
            mock.patch("potato_rejoin.backends.os.path.exists", return_value=False),
            mock.patch("potato_rejoin.backends.shutil.which", return_value=None),
            mock.patch(
                "potato_rejoin.backends._exec_argv",
                return_value=CommandResult(1, "", "no devices/emulators found"),
            ),
        ):
            report_desktop = detect_environment(probe=True)

        self.assertFalse(report_desktop.shizuku_available)
        self.assertFalse(report_desktop.adb_available)
        self.assertEqual(report_desktop.recommended_mode, "mock")

    def test_exec_argv_preserves_partial_stderr_on_timeout(self) -> None:
        exc_partial = subprocess.TimeoutExpired(
            cmd=["su", "-c", "sleep 30"],
            timeout=2.5,
            output=b"partial stdout",
            stderr=b"su: permission warning\n",
        )
        with mock.patch("potato_rejoin.backends.subprocess.run", side_effect=exc_partial):
            res = _exec_argv(["su", "-c", "sleep 30"], timeout=2.5)
        self.assertTrue(res.timed_out)
        self.assertEqual(res.returncode, -1)
        self.assertEqual(res.stdout, "partial stdout")
        self.assertIn("su: permission warning", res.stderr)
        self.assertIn("Command timed out after 2.5s", res.stderr)

        exc_empty = subprocess.TimeoutExpired(
            cmd=["su", "-c", "sleep 30"],
            timeout=3.0,
            output=None,
            stderr=None,
        )
        with mock.patch("potato_rejoin.backends.subprocess.run", side_effect=exc_empty):
            res_empty = _exec_argv(["su", "-c", "sleep 30"], timeout=3.0)
        self.assertTrue(res_empty.timed_out)
        self.assertEqual(res_empty.stderr, "Command timed out after 3.0s")


if __name__ == "__main__":
    unittest.main()
