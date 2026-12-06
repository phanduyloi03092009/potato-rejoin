"""Privilege backends (`Root`, `Shizuku`, `ADB`, `TermuxNonRoot`, `Mock`) and env detection."""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
from collections.abc import Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path
import platform
import posixpath
import shlex
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Optional, Union

from .launcher import validate_package_name
from .models import BackendMode
from .parsers import (
    parse_meminfo_percent,
    parse_pm_packages,
    parse_query_activities_packages,
)


class BackendUnavailableError(RuntimeError):
    """Raised when an execution backend cannot run in the current environment."""


@dataclass(slots=True)
class CommandResult:
    """Standardized subprocess/backend command execution outcome."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        """True when command exited cleanly with status 0 and did not time out."""
        return not self.timed_out and self.returncode == 0


@dataclass(slots=True)
class EnvironmentReport:
    """Detected OS/Termux capabilities, available binaries, and recommended backend mode."""

    platform_system: str
    machine: str
    is_android: bool
    is_termux: bool
    termux_prefix: Optional[str]
    termux_apk_release: Optional[str]
    termux_playstore_warning: Optional[str]
    binaries: dict[str, Optional[str]]
    has_su: bool
    has_rish: bool
    has_adb: bool
    has_termux_am: bool
    has_termux_wake_lock: bool
    root_available: bool
    shizuku_available: bool
    adb_available: bool
    adb_serial: Optional[str]
    rish_path: Optional[str]
    recommended_mode: str
    notes: list[str] = field(default_factory=list)


def _exec_argv(argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
    """Execute an argument vector without a host shell, handling timeout/missing binary."""
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        timeout_msg = f"Command timed out after {timeout}s"
        err_stripped = err.rstrip()
        if err_stripped:
            combined_err = err if timeout_msg in err else f"{err_stripped}\n{timeout_msg}"
        else:
            combined_err = timeout_msg
        return CommandResult(
            returncode=-1,
            stdout=out,
            stderr=combined_err,
            timed_out=True,
        )
    except FileNotFoundError:
        return CommandResult(
            returncode=127,
            stdout="",
            stderr=f"Binary not found: {argv[0]}",
            timed_out=False,
        )
    except OSError as exc:
        return CommandResult(
            returncode=-1,
            stdout="",
            stderr=str(exc),
            timed_out=False,
        )


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _exec_argv_bytes(argv: Sequence[str], *, timeout: float = 15.0) -> tuple[int, bytes, bytes, bool]:
    """Execute an argument vector without a host shell, returning raw stdout/stderr bytes."""
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or b"", proc.stderr or b"", False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, bytes) else b""
        err = exc.stderr if isinstance(exc.stderr, bytes) else b""
        return -1, out, err, True
    except (FileNotFoundError, OSError):
        return 127, b"", b"", False


def _validate_path_arg(path: str) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("Invalid file path")
    return path


def _resolve_rish_binary(rish_path: Optional[str]) -> Optional[str]:
    if rish_path:
        expanded = os.path.expanduser(rish_path)
        if os.path.isfile(expanded):
            return expanded
        found = shutil.which(rish_path)
        if found:
            return found
        return expanded

    found = shutil.which("rish")
    if found:
        return found

    candidates = [
        Path.cwd() / "rish",
        Path.home() / "rish",
        Path.home() / ".local" / "bin" / "rish",
    ]
    prefix = os.environ.get("PREFIX")
    if prefix:
        candidates.append(Path(prefix) / "bin" / "rish")
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def _resolve_adb_binary() -> Optional[str]:
    """Locate `adb` on PATH or in standard Windows Platform-Tools locations."""
    found = shutil.which("adb")
    if found:
        return found

    if os.name == "nt":
        candidates: list[Path] = [Path(r"C:\platform-tools\adb.exe")]
        local_appdata = os.environ.get("LOCALAPPDATA")
        if local_appdata:
            candidates.append(
                Path(local_appdata) / "Android" / "Sdk" / "platform-tools" / "adb.exe"
            )
        userprofile = os.environ.get("USERPROFILE")
        if userprofile:
            candidates.append(Path(userprofile) / "platform-tools" / "adb.exe")

        for cand in candidates:
            try:
                if cand.is_file():
                    return str(cand)
            except OSError:
                continue

    return None


_SU_FALLBACK_PATHS: tuple[str, ...] = ("/sbin/su", "/debug_ramdisk/su")


def _is_effective_root() -> bool:
    """Return True when the current POSIX process already runs with effective UID 0."""
    if os.name == "nt" and sys.platform != "win32":
        return False
    geteuid = getattr(os, "geteuid", None)
    if not callable(geteuid):
        return False
    try:
        return int(geteuid()) == 0
    except OSError:
        return False


def _su_candidate_exists(path: str) -> bool:
    """Check whether *path* is an existing file/binary without touching `Path.is_file`."""
    try:
        if os.path.isfile(path):
            return True
        return os.path.exists(path) and not os.path.isdir(path)
    except OSError:
        return False


def _resolve_su_binary(su_path: Optional[str] = None) -> Optional[str]:
    """Locate `su`/`tsu` on PATH or Magisk fallback paths (`/sbin/su`, `/debug_ramdisk/su`)."""
    raw = su_path.strip() if isinstance(su_path, str) else ""
    if raw and raw != "su":
        expanded = os.path.expanduser(raw)
        if _su_candidate_exists(expanded):
            return expanded
        found = shutil.which(raw)
        if found:
            return found
        return expanded

    for name in ("su", "tsu"):
        found = shutil.which(name)
        if found:
            return found

    for cand in _SU_FALLBACK_PATHS:
        if _su_candidate_exists(cand):
            return cand

    return None


def _normalize_package_prefixes(
    prefix: Union[str, Sequence[str]],
) -> tuple[list[str], bool, bool]:
    """Normalize a prefix string, comma-list, or sequence into `(prefixes, match_all, query_uri)`."""
    if isinstance(prefix, str):
        if not prefix.strip():
            return [], True, False
        if "," in prefix:
            prefixes: list[str] = []
            for raw_part in prefix.split(","):
                part = raw_part.strip()
                if part and part not in prefixes:
                    prefixes.append(part)
            return prefixes, False, ("com.roblox" in prefixes)
        single = prefix.strip()
        return [single], False, (single == "com.roblox")

    if isinstance(prefix, Sequence) and not isinstance(prefix, (bytes, bytearray)):
        prefixes = []
        for item in prefix:
            if not isinstance(item, str):
                raise TypeError(
                    f"prefix sequence items must be strings, got {type(item).__name__}"
                )
            for raw_part in item.split(","):
                part = raw_part.strip()
                if part and part not in prefixes:
                    prefixes.append(part)
        return prefixes, False, ("com.roblox" in prefixes)

    raise TypeError(f"prefix must be a str or Sequence[str], got {type(prefix).__name__}")


class PrivilegeBackend(ABC):
    """Abstract interface for Android shell, process, dumpsys, and intent operations."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Backend identifier matching `BackendMode`."""

    @property
    @abstractmethod
    def can_read_proc(self) -> bool:
        """Whether reading `/proc/<pid>/stat` and `pidof` for other apps is permitted."""

    @property
    @abstractmethod
    def can_force_stop(self) -> bool:
        """Whether `am force-stop <pkg>` and system `dumpsys`/`logcat` are permitted."""

    @property
    @abstractmethod
    def can_access_appdata(self) -> bool:
        """Whether reading/writing `/data/data/<pkg>/...` (Root UID 0) is permitted."""

    @abstractmethod
    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        """Execute a POSIX shell command in the backend's privilege context."""

    def read_file(self, path: str) -> Optional[str]:
        """Read a UTF-8 text file in the backend's context; returns None if unreadable."""
        safe_path = _validate_path_arg(path)
        res = self.run_shell(f"cat {shlex.quote(safe_path)}")
        if not res.ok:
            return None
        return res.stdout

    def path_exists(self, path: str) -> bool:
        """Return True when *path* exists in the backend's filesystem context."""
        safe_path = _validate_path_arg(path)
        return self.run_shell(f"test -e {shlex.quote(safe_path)}").ok

    def write_file(self, path: str, content: str) -> bool:
        """Write UTF-8 *content* to *path* in the backend's context, creating parent dirs."""
        safe_path = _validate_path_arg(path)
        if not isinstance(content, str):
            raise TypeError("content must be a string")

        parent = posixpath.dirname(safe_path)
        if parent and parent not in ("/", "."):
            mk_res = self.run_shell(f"mkdir -p {shlex.quote(parent)}")
            if not mk_res.ok:
                return False

        raw_bytes = content.encode("utf-8")
        return self._write_bytes_shell(safe_path, raw_bytes).ok

    def _write_bytes_shell(self, remote_path: str, raw_bytes: bytes) -> CommandResult:
        q_remote = shlex.quote(remote_path)
        if not raw_bytes:
            return self.run_shell(f": > {q_remote}")

        encoded = base64.b64encode(raw_bytes).decode("ascii")
        if len(encoded) <= 16384:
            return self.run_shell(
                f"printf '%s' {shlex.quote(encoded)} | base64 -d > {q_remote}",
                timeout=20.0,
            )

        tmp_path = f"{remote_path}.tmp.{os.getpid()}"
        q_tmp = shlex.quote(tmp_path)
        init_res = self.run_shell(f": > {q_tmp}")
        if not init_res.ok:
            return init_res

        for offset in range(0, len(encoded), 16384):
            chunk = encoded[offset : offset + 16384]
            app_res = self.run_shell(f"printf '%s' {shlex.quote(chunk)} >> {q_tmp}")
            if not app_res.ok:
                self.run_shell(f"rm -f {q_tmp}")
                return app_res

        dec_res = self.run_shell(
            f"base64 -d {q_tmp} > {q_remote} && rm -f {q_tmp}",
            timeout=20.0,
        )
        if not dec_res.ok:
            self.run_shell(f"rm -f {q_tmp}")
        return dec_res

    def push_file(self, local_path: Union[str, Path], remote_path: str) -> CommandResult:
        """Push a local file to *remote_path* in the backend's context."""
        safe_remote = _validate_path_arg(remote_path)
        local_p = Path(local_path)
        if not local_p.is_file():
            return CommandResult(
                returncode=1,
                stdout="",
                stderr=f"Local file not found: {local_p}",
                timed_out=False,
            )
        parent = posixpath.dirname(safe_remote)
        if parent and parent not in ("/", "."):
            mk_res = self.run_shell(f"mkdir -p {shlex.quote(parent)}")
            if not mk_res.ok:
                return mk_res
        try:
            raw_bytes = local_p.read_bytes()
        except OSError as exc:
            return CommandResult(returncode=1, stdout="", stderr=str(exc), timed_out=False)
        return self._write_bytes_shell(safe_remote, raw_bytes)

    def capture_screencap_png(self) -> Optional[bytes]:
        """Capture device display as raw PNG bytes, or None if unavailable."""
        return None

    def _capture_screencap_base64(self) -> Optional[bytes]:
        """Fallback screencap over base64 text pipe to avoid PTY CRLF corruption."""
        res = self.run_shell("screencap -p | base64", timeout=15.0)
        if not res.ok or not res.stdout.strip():
            return None
        try:
            decoded = base64.b64decode("".join(res.stdout.split()), validate=False)
        except Exception:
            return None
        if not decoded.startswith(_PNG_SIGNATURE):
            return None
        return decoded

    def list_packages(self, prefix: Union[str, Sequence[str]] = "com.roblox") -> list[str]:
        """List installed Android packages filtered by prefix(es), plus Roblox URI handlers."""
        prefixes, match_all, include_uri_handlers = _normalize_package_prefixes(prefix)
        if not match_all and not prefixes:
            return []

        res = self.run_shell("pm list packages")
        pkgs = parse_pm_packages(res.stdout) if res.ok and res.stdout else []
        if match_all:
            filtered = list(pkgs)
        else:
            filtered = [
                pkg for pkg in pkgs if any(pkg.startswith(px) for px in prefixes)
            ]

        if not include_uri_handlers:
            return filtered

        uri_pkgs: list[str] = []
        for q_cmd in (
            'cmd package query-activities --brief -a android.intent.action.VIEW -d "roblox://experiences/start?placeId=2753915549"',
            'pm query-activities -a android.intent.action.VIEW -d "roblox://experiences/start?placeId=2753915549"',
        ):
            q_res = self.run_shell(q_cmd)
            if q_res.ok and q_res.stdout:
                parsed = parse_query_activities_packages(q_res.stdout)
                if parsed:
                    uri_pkgs = parsed
                    break

        if not uri_pkgs:
            return filtered

        merged = list(filtered)
        seen = set(merged)
        for pkg in uri_pkgs:
            if pkg not in seen:
                seen.add(pkg)
                merged.append(pkg)
        return merged

    def get_pids(self, pkg: str) -> list[int]:
        """Return active PIDs for `pkg`, falling back to `ps -A` if `pidof` is empty."""
        safe_pkg = validate_package_name(pkg)
        if not self.can_read_proc:
            return []

        res = self.run_shell(f"pidof {shlex.quote(safe_pkg)}")
        pids: list[int] = []
        if res.ok and res.stdout.strip():
            for tok in res.stdout.split():
                if tok.isdigit():
                    pids.append(int(tok))
        if pids:
            return sorted(set(pids))

        # Fallback: toybox `ps -A` matches exact package process name in final column
        ps_res = self.run_shell("ps -A")
        if ps_res.ok and ps_res.stdout:
            for line in ps_res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[-1] == safe_pkg:
                    for col in parts[:3]:
                        if col.isdigit():
                            pids.append(int(col))
                            break
        return sorted(set(pids))

    def force_stop(self, pkg: str) -> CommandResult:
        """Terminate `pkg` via `am force-stop <pkg>`."""
        safe_pkg = validate_package_name(pkg)
        return self.run_shell(f"am force-stop {shlex.quote(safe_pkg)}")

    def start_intent(self, args: Union[Sequence[str], str]) -> CommandResult:
        """Launch an Android Activity/Intent (`am start ...` or `monkey ...`)."""
        if isinstance(args, str):
            return self.run_shell(args)
        if not args:
            raise ValueError("start_intent args must not be empty")
        return self.run_shell(shlex.join(args))

    def get_resumed_activity(self) -> str:
        """Fetch raw `dumpsys activity activities` output for resumed-activity parsing."""
        if not self.can_force_stop:
            return ""
        res = self.run_shell("dumpsys activity activities", timeout=10.0)
        if res.ok and res.stdout:
            return res.stdout
        fallback = self.run_shell("dumpsys window windows", timeout=10.0)
        return fallback.stdout if fallback.ok else ""

    def get_meminfo(self, pkg: str) -> str:
        """Fetch raw `dumpsys meminfo <pkg>` text for PSS/RSS parsing."""
        safe_pkg = validate_package_name(pkg)
        if not self.can_force_stop:
            return ""
        res = self.run_shell(f"dumpsys meminfo {shlex.quote(safe_pkg)}", timeout=10.0)
        return res.stdout if res.ok else ""

    def read_logcat(self, lines: int = 200) -> str:
        """Read recent Android `logcat` lines (`logcat -d -t <lines> -v time`)."""
        if not self.can_force_stop:
            return ""
        count = max(1, min(int(lines), 5000))
        res = self.run_shell(f"logcat -d -t {count} -v time", timeout=10.0)
        return res.stdout if res.ok else ""

    def read_proc_stat(self, pid: int) -> Optional[str]:
        """Read raw `/proc/<pid>/stat` line for CPU freeze detection."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError(f"pid must be a positive integer, got {pid!r}")
        if not self.can_read_proc:
            return None
        return self.read_file(f"/proc/{pid}/stat")


class RootBackend(PrivilegeBackend):
    """Android Root backend (`su -c ...`), full UID 0 privileges."""

    def __init__(self, su_path: Optional[str] = "su") -> None:
        resolved = _resolve_su_binary(su_path)
        fallback = su_path.strip() if isinstance(su_path, str) and su_path.strip() else "su"
        self._su_path = resolved or fallback

    @property
    def su_path(self) -> str:
        return self._su_path

    @property
    def name(self) -> str:
        return BackendMode.ROOT.value

    @property
    def can_read_proc(self) -> bool:
        return True

    @property
    def can_force_stop(self) -> bool:
        return True

    @property
    def can_access_appdata(self) -> bool:
        return True

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        argv = (
            ["sh", "-c", cmd]
            if getattr(os, "geteuid", lambda: -1)() == 0
            else [self._su_path, "-c", cmd]
        )
        return _exec_argv(argv, timeout=timeout)

    def capture_screencap_png(self) -> Optional[bytes]:
        argv = (
            ["sh", "-c", "screencap -p"]
            if getattr(os, "geteuid", lambda: -1)() == 0
            else [self._su_path, "-c", "screencap -p"]
        )
        rc, stdout, _stderr, timed_out = _exec_argv_bytes(argv, timeout=15.0)
        if not timed_out and rc == 0 and stdout.startswith(_PNG_SIGNATURE):
            return stdout
        return self._capture_screencap_base64()


class ShizukuBackend(PrivilegeBackend):
    """Android Non-Root Shizuku `rish` backend (`UID 2000` shell privileges)."""

    def __init__(self, rish_path: Optional[str] = None) -> None:
        self._rish_path = _resolve_rish_binary(rish_path) or "rish"

    @property
    def rish_path(self) -> str:
        return self._rish_path

    @property
    def name(self) -> str:
        return BackendMode.SHIZUKU.value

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
        return _exec_argv([self._rish_path, "-c", cmd], timeout=timeout)

    def capture_screencap_png(self) -> Optional[bytes]:
        rc, stdout, _stderr, timed_out = _exec_argv_bytes(
            [self._rish_path, "-c", "screencap -p"],
            timeout=15.0,
        )
        if not timed_out and rc == 0 and stdout.startswith(_PNG_SIGNATURE):
            return stdout
        return self._capture_screencap_base64()


class AdbBackend(PrivilegeBackend):
    """ADB backend (`adb [-s serial] shell ...`), host-to-device or local wireless ADB."""

    def __init__(self, serial: Optional[str] = None, adb_path: str = "adb") -> None:
        self._serial = serial.strip() if serial and serial.strip() else None
        self._adb_path = adb_path

    @property
    def serial(self) -> Optional[str]:
        return self._serial

    @property
    def adb_path(self) -> str:
        return self._adb_path

    @property
    def name(self) -> str:
        return BackendMode.ADB.value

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
        argv = [self._adb_path]
        if self._serial:
            argv.extend(["-s", self._serial])
        argv.extend(["shell", cmd])
        return _exec_argv(argv, timeout=timeout)

    def push_file(self, local_path: Union[str, Path], remote_path: str) -> CommandResult:
        safe_remote = _validate_path_arg(remote_path)
        local_p = Path(local_path)
        if not local_p.is_file():
            return CommandResult(
                returncode=1,
                stdout="",
                stderr=f"Local file not found: {local_p}",
                timed_out=False,
            )
        parent = posixpath.dirname(safe_remote)
        if parent and parent not in ("/", "."):
            mk_res = self.run_shell(f"mkdir -p {shlex.quote(parent)}")
            if not mk_res.ok:
                return mk_res
        argv = [self._adb_path]
        if self._serial:
            argv.extend(["-s", self._serial])
        argv.extend(["push", str(local_p), safe_remote])
        return _exec_argv(argv, timeout=30.0)

    def capture_screencap_png(self) -> Optional[bytes]:
        argv = [self._adb_path]
        if self._serial:
            argv.extend(["-s", self._serial])
        argv.extend(["exec-out", "screencap", "-p"])
        rc, stdout, _stderr, timed_out = _exec_argv_bytes(argv, timeout=15.0)
        if timed_out or rc != 0 or not stdout.startswith(_PNG_SIGNATURE):
            return None
        return stdout


class TermuxNonRootBackend(PrivilegeBackend):
    """Fallback Termux Non-Root backend using `termux-am` for intent launch only."""

    def __init__(
        self,
        termux_am_path: str = "termux-am",
        shell_path: str = "sh",
    ) -> None:
        self._termux_am_path = termux_am_path
        self._shell_path = shell_path

    @property
    def name(self) -> str:
        return BackendMode.TERMUX_BASIC.value

    @property
    def can_read_proc(self) -> bool:
        return False

    @property
    def can_force_stop(self) -> bool:
        return False

    @property
    def can_access_appdata(self) -> bool:
        return False

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        return _exec_argv([self._shell_path, "-c", cmd], timeout=timeout)

    def read_file(self, path: str) -> Optional[str]:
        safe_path = _validate_path_arg(path)
        try:
            return Path(safe_path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None

    def path_exists(self, path: str) -> bool:
        safe_path = _validate_path_arg(path)
        try:
            return os.path.exists(safe_path)
        except OSError:
            return False

    def write_file(self, path: str, content: str) -> bool:
        safe_path = _validate_path_arg(path)
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        try:
            target = Path(safe_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            return True
        except OSError:
            return False

    def push_file(self, local_path: Union[str, Path], remote_path: str) -> CommandResult:
        safe_remote = _validate_path_arg(remote_path)
        local_p = Path(local_path)
        if not local_p.is_file():
            return CommandResult(
                returncode=1,
                stdout="",
                stderr=f"Local file not found: {local_p}",
                timed_out=False,
            )
        try:
            dst = Path(safe_remote)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(local_p, dst)
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)
        except OSError as exc:
            return CommandResult(returncode=1, stdout="", stderr=str(exc), timed_out=False)

    def capture_screencap_png(self) -> Optional[bytes]:
        return None

    def force_stop(self, pkg: str) -> CommandResult:
        validate_package_name(pkg)
        return CommandResult(
            returncode=1,
            stdout="",
            stderr=(
                "force-stop requires Root, Shizuku, or ADB; unavailable in Termux non-root mode"
            ),
            timed_out=False,
        )

    def start_intent(self, args: Union[Sequence[str], str]) -> CommandResult:
        if isinstance(args, str):
            tokens = shlex.split(args)
        else:
            tokens = list(args)
        if not tokens:
            raise ValueError("start_intent args must not be empty")

        if tokens[0] == "monkey":
            return CommandResult(
                returncode=1,
                stdout="",
                stderr="monkey launcher is not permitted in Termux non-root mode",
                timed_out=False,
            )

        if tokens[0] == "am":
            argv = [self._termux_am_path, *tokens[1:]]
        else:
            argv = tokens
        return _exec_argv(argv, timeout=10.0)


@dataclass(slots=True)
class MockProcessState:
    """Mutable process state tracked inside `MockBackend`."""

    pid: int
    package_name: str
    utime: int = 120
    stime: int = 30
    frozen: bool = False
    pss_kb: int = 640000
    rss_kb: int = 810000
    activity: str = "com.roblox.client.ActivityNativeMain"


class MockBackend(PrivilegeBackend):
    """Deterministic stateful simulation backend for tests and `--mock` CLI mode."""

    def __init__(
        self,
        *,
        can_read_proc: bool = True,
        can_force_stop: bool = True,
        can_access_appdata: bool = False,
        installed_packages: Optional[Sequence[str]] = None,
        initial_running: Optional[Sequence[str]] = None,
        mock_screen_png: Optional[bytes] = None,
        mock_dirs: Optional[Sequence[str]] = None,
    ) -> None:
        self._can_read_proc = bool(can_read_proc)
        self._can_force_stop = bool(can_force_stop)
        self._can_access_appdata = bool(can_access_appdata)
        self._lock = threading.RLock()
        self._next_pid = 10001
        self._packages: list[str] = list(
            installed_packages
            if installed_packages is not None
            else ["com.roblox.client", "com.roblox.client.vnggames"]
        )
        self._running: dict[str, MockProcessState] = {}
        self._resumed_package: Optional[str] = None
        self._logcat_lines: list[str] = []
        self._files: dict[str, str] = {}
        self._binary_files: dict[str, bytes] = {}
        self._dirs: set[str] = set()
        self._mock_screen_png: Optional[bytes] = (
            bytes(mock_screen_png) if mock_screen_png is not None else None
        )
        self._command_history: list[str] = []
        self._launched_intents: list[list[str]] = []
        self._force_stopped_packages: list[str] = []
        self._applied_settings: dict[str, str] = {}
        self._secure_settings: dict[str, str] = {"android_id": "0123456789abcdef"}
        self._wake_locked: bool = False

        if mock_dirs:
            for dir_path in mock_dirs:
                self.add_mock_dir(dir_path)

        if initial_running:
            for pkg in initial_running:
                self.spawn_process(pkg)

    @property
    def name(self) -> str:
        return BackendMode.MOCK.value

    @property
    def can_read_proc(self) -> bool:
        return self._can_read_proc

    @property
    def can_force_stop(self) -> bool:
        return self._can_force_stop

    @property
    def can_access_appdata(self) -> bool:
        return self._can_access_appdata

    @property
    def command_history(self) -> list[str]:
        with self._lock:
            return list(self._command_history)

    @property
    def launched_intents(self) -> list[list[str]]:
        with self._lock:
            return [list(item) for item in self._launched_intents]

    @property
    def force_stopped_packages(self) -> list[str]:
        with self._lock:
            return list(self._force_stopped_packages)

    @property
    def applied_settings(self) -> dict[str, str]:
        with self._lock:
            return dict(self._applied_settings)

    @property
    def wake_locked(self) -> bool:
        with self._lock:
            return self._wake_locked

    def set_installed_packages(self, packages: Sequence[str]) -> None:
        with self._lock:
            self._packages = [validate_package_name(p) for p in packages]

    def spawn_process(
        self,
        pkg: str,
        *,
        frozen: bool = False,
        pss_kb: int = 640000,
        rss_kb: int = 810000,
        make_resumed: bool = True,
    ) -> MockProcessState:
        safe_pkg = validate_package_name(pkg)
        with self._lock:
            if safe_pkg not in self._packages:
                self._packages.append(safe_pkg)
            pid = self._next_pid
            self._next_pid += 1
            proc = MockProcessState(
                pid=pid,
                package_name=safe_pkg,
                frozen=frozen,
                pss_kb=pss_kb,
                rss_kb=rss_kb,
            )
            self._running[safe_pkg] = proc
            if make_resumed:
                self._resumed_package = safe_pkg
            return proc

    def simulate_crash(
        self,
        pkg: str,
        *,
        kind: str = "process_died",
        error_code: Optional[int] = None,
    ) -> None:
        safe_pkg = validate_package_name(pkg)
        with self._lock:
            proc = self._running.pop(safe_pkg, None)
            pid = proc.pid if proc else 9999
            if self._resumed_package == safe_pkg:
                self._resumed_package = None
            if kind == "lmkd_kill":
                self._logcat_lines.append(
                    f"12-04 12:00:00.000   512   512 I lmkd    : Kill '{safe_pkg}' ({pid}), adj 906"
                )
            elif kind == "win_death":
                self._logcat_lines.append(
                    f"12-04 12:00:00.000  1000  1050 W WindowManager: WIN DEATH: Window{{abc u0 {safe_pkg}/com.roblox.client.ActivityNativeMain}}"
                )
            elif kind == "native_crash":
                self._logcat_lines.append(
                    f"12-04 12:00:00.000  {pid}  {pid} F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR) in libroblox.so >>> {safe_pkg} <<<"
                )
            elif kind == "network_disconnect":
                code = 277 if error_code is None else int(error_code)
                self._logcat_lines.append(
                    f"12-04 12:00:00.000  {pid}  {pid} I roblox  : [FLog::Network] Disconnect reason received: {code}"
                )
            else:
                self._logcat_lines.append(
                    f"12-04 12:00:00.000  1000  1020 I ActivityManager: Process {safe_pkg} (pid {pid}) has died: fg TOP"
                )

    def simulate_freeze(self, pkg: str, frozen: bool = True) -> None:
        safe_pkg = validate_package_name(pkg)
        with self._lock:
            proc = self._running.get(safe_pkg)
            if proc is None:
                proc = self.spawn_process(safe_pkg, frozen=frozen)
            else:
                proc.frozen = frozen

    def set_resumed_package(self, pkg: Optional[str]) -> None:
        with self._lock:
            self._resumed_package = validate_package_name(pkg) if pkg else None

    def push_logcat(self, line: str) -> None:
        with self._lock:
            self._logcat_lines.append(line)

    def clear_logcat(self) -> None:
        with self._lock:
            self._logcat_lines.clear()

    @staticmethod
    def _normalize_mock_path(path: str) -> str:
        safe = _validate_path_arg(path)
        norm = posixpath.normpath(safe)
        return norm

    def _record_dir_chain(self, dir_path: str) -> None:
        curr = self._normalize_mock_path(dir_path)
        while curr and curr not in ("/", "."):
            self._dirs.add(curr)
            parent = posixpath.dirname(curr)
            if parent == curr:
                break
            curr = parent

    def add_mock_dir(self, path: str) -> None:
        """Register a virtual directory path inside `MockBackend`."""
        with self._lock:
            self._record_dir_chain(path)

    def set_mock_screen(self, png_bytes: Optional[bytes]) -> None:
        """Configure PNG screenshot bytes returned by `capture_screencap_png()`."""
        if png_bytes is not None and not isinstance(png_bytes, (bytes, bytearray, memoryview)):
            raise TypeError("png_bytes must be bytes-like or None")
        with self._lock:
            self._mock_screen_png = bytes(png_bytes) if png_bytes is not None else None

    def capture_screencap_png(self) -> Optional[bytes]:
        with self._lock:
            return self._mock_screen_png

    def _is_appdata_denied(self, norm_path: str) -> bool:
        return norm_path.startswith(("/data/data/", "/data/user/")) and not self._can_access_appdata

    def _mock_file_exists(self, norm_path: str) -> bool:
        return norm_path in self._files or norm_path in self._binary_files

    def _mock_dir_exists(self, norm_path: str) -> bool:
        if norm_path in self._dirs:
            return True
        prefix = norm_path.rstrip("/") + "/"
        return any(k.startswith(prefix) for k in self._files) or any(
            k.startswith(prefix) for k in self._binary_files
        )

    def path_exists(self, path: str) -> bool:
        norm = self._normalize_mock_path(path)
        with self._lock:
            if self._is_appdata_denied(norm):
                return False
            return self._mock_file_exists(norm) or self._mock_dir_exists(norm)

    def read_file(self, path: str) -> Optional[str]:
        norm = self._normalize_mock_path(path)
        with self._lock:
            if self._is_appdata_denied(norm):
                return None
            if norm in self._files:
                return self._files[norm]
            if path in self._files:
                return self._files[path]
            return None

    def write_file(self, path: str, content: str) -> bool:
        norm = self._normalize_mock_path(path)
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        with self._lock:
            if self._is_appdata_denied(norm):
                return False
            parent = posixpath.dirname(norm)
            if parent and parent not in ("/", "."):
                self._record_dir_chain(parent)
            self._files[norm] = content
            self._binary_files[norm] = content.encode("utf-8")
            return True

    def push_file(self, local_path: Union[str, Path], remote_path: str) -> CommandResult:
        norm = self._normalize_mock_path(remote_path)
        local_p = Path(local_path)
        if not local_p.is_file():
            return CommandResult(
                returncode=1,
                stdout="",
                stderr=f"Local file not found: {local_p}",
                timed_out=False,
            )
        try:
            raw = local_p.read_bytes()
        except OSError as exc:
            return CommandResult(returncode=1, stdout="", stderr=str(exc), timed_out=False)

        with self._lock:
            if self._is_appdata_denied(norm):
                return CommandResult(
                    returncode=1,
                    stdout="",
                    stderr=f"Permission denied: {norm}",
                    timed_out=False,
                )
            parent = posixpath.dirname(norm)
            if parent and parent not in ("/", "."):
                self._record_dir_chain(parent)
            self._binary_files[norm] = raw
            self._files[norm] = raw.decode("utf-8", errors="replace")
            return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        del timeout
        with self._lock:
            self._command_history.append(cmd)
            stripped = cmd.strip()

            if stripped == "pm list packages":
                out = "\n".join(f"package:{p}" for p in self._packages)
                return CommandResult(returncode=0, stdout=out + ("\n" if out else ""), stderr="")

            if stripped.startswith("pidof "):
                target = stripped[len("pidof ") :].strip().strip("'\"")
                proc = self._running.get(target)
                if proc is None:
                    return CommandResult(returncode=1, stdout="", stderr="")
                return CommandResult(returncode=0, stdout=f"{proc.pid}\n", stderr="")

            if stripped.startswith("am force-stop "):
                if not self._can_force_stop:
                    return CommandResult(returncode=1, stdout="", stderr="force-stop denied")
                target = stripped[len("am force-stop ") :].strip().strip("'\"")
                self._running.pop(target, None)
                if self._resumed_package == target:
                    self._resumed_package = None
                self._force_stopped_packages.append(target)
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("am start ") or stripped.startswith("monkey "):
                return self.start_intent(stripped)

            if stripped.startswith("wm size "):
                val = stripped[len("wm size ") :].strip()
                if val == "reset":
                    self._applied_settings.pop("wm_size", None)
                else:
                    self._applied_settings["wm_size"] = val
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("wm density "):
                val = stripped[len("wm density ") :].strip()
                if val == "reset":
                    self._applied_settings.pop("wm_density", None)
                else:
                    self._applied_settings["wm_density"] = val
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("settings put global "):
                rest = shlex.split(stripped[len("settings put global ") :])
                if len(rest) == 2:
                    self._applied_settings[rest[0]] = rest[1]
                    return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("settings get global "):
                key = stripped[len("settings get global ") :].strip().strip("'\"")
                val = self._applied_settings.get(key, "null")
                return CommandResult(returncode=0, stdout=f"{val}\n", stderr="")

            if stripped.startswith("settings put secure "):
                rest = shlex.split(stripped[len("settings put secure ") :])
                if len(rest) == 2:
                    self._secure_settings[rest[0]] = rest[1]
                    self._applied_settings[rest[0]] = rest[1]
                    return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("settings get secure "):
                key = stripped[len("settings get secure ") :].strip().strip("'\"")
                val = self._secure_settings.get(key, "null")
                return CommandResult(returncode=0, stdout=f"{val}\n", stderr="")

            if stripped in {"am kill-all", "pm trim-caches"} or stripped.startswith("pm trim-caches "):
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped == "termux-wake-lock":
                self._wake_locked = True
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped == "termux-wake-unlock":
                self._wake_locked = False
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("mkdir "):
                tokens = shlex.split(stripped)[1:]
                for tok in tokens:
                    if not tok.startswith("-"):
                        norm = self._normalize_mock_path(tok)
                        if self._is_appdata_denied(norm):
                            return CommandResult(returncode=1, stdout="", stderr="Permission denied")
                        self._record_dir_chain(norm)
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("test "):
                echo_suffix = ""
                test_part = stripped
                if " && echo " in stripped:
                    test_part, echo_suffix = stripped.split(" && echo ", 1)
                    echo_suffix = echo_suffix.strip().strip("'\"")
                tokens = shlex.split(test_part.strip())
                if len(tokens) >= 3 and tokens[1] in ("-e", "-f", "-d"):
                    flag, raw_target = tokens[1], tokens[2]
                    norm = self._normalize_mock_path(raw_target)
                    if self._is_appdata_denied(norm):
                        return CommandResult(returncode=1, stdout="", stderr="")
                    if flag == "-f":
                        ok = self._mock_file_exists(norm)
                    elif flag == "-d":
                        ok = self._mock_dir_exists(norm)
                    else:
                        ok = self._mock_file_exists(norm) or self._mock_dir_exists(norm)
                    if ok:
                        out = f"{echo_suffix}\n" if echo_suffix else ""
                        return CommandResult(returncode=0, stdout=out, stderr="")
                    return CommandResult(returncode=1, stdout="", stderr="")

            if stripped.startswith("base64 ") and ">" not in stripped:
                tokens = shlex.split(stripped)
                if len(tokens) >= 2 and not tokens[1].startswith("-"):
                    norm = self._normalize_mock_path(tokens[1])
                    if self._is_appdata_denied(norm):
                        return CommandResult(returncode=1, stdout="", stderr="Permission denied")
                    if norm in self._binary_files:
                        raw = self._binary_files[norm]
                        return CommandResult(
                            returncode=0,
                            stdout=base64.b64encode(raw).decode("ascii") + "\n",
                            stderr="",
                        )
                    if norm in self._files:
                        raw = self._files[norm].encode("utf-8")
                        return CommandResult(
                            returncode=0,
                            stdout=base64.b64encode(raw).decode("ascii") + "\n",
                            stderr="",
                        )
                    return CommandResult(returncode=1, stdout="", stderr=f"No such file: {norm}")

            if stripped.startswith("rm "):
                tokens = shlex.split(stripped)[1:]
                for tok in tokens:
                    if tok.startswith("-"):
                        continue
                    if tok.endswith("/*"):
                        prefix = self._normalize_mock_path(tok[:-2]).rstrip("/") + "/"
                        if self._is_appdata_denied(prefix):
                            return CommandResult(returncode=1, stdout="", stderr="Permission denied")
                        for k in [k for k in self._files if k.startswith(prefix)]:
                            del self._files[k]
                        for k in [k for k in self._binary_files if k.startswith(prefix)]:
                            del self._binary_files[k]
                        for d in [d for d in self._dirs if d.startswith(prefix)]:
                            self._dirs.discard(d)
                    else:
                        norm = self._normalize_mock_path(tok)
                        if self._is_appdata_denied(norm):
                            return CommandResult(returncode=1, stdout="", stderr="Permission denied")
                        self._files.pop(norm, None)
                        self._binary_files.pop(norm, None)
                        self._dirs.discard(norm)
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("cat "):
                path = stripped[len("cat ") :].strip().strip("'\"")
                norm = self._normalize_mock_path(path)
                if not self._is_appdata_denied(norm):
                    if norm in self._files:
                        return CommandResult(returncode=0, stdout=self._files[norm], stderr="")
                    if path in self._files:
                        return CommandResult(returncode=0, stdout=self._files[path], stderr="")
                if path.startswith("/proc/") and path.endswith("/stat"):
                    parts = path.split("/")
                    if len(parts) == 4 and parts[2].isdigit():
                        stat = self.read_proc_stat(int(parts[2]))
                        if stat is not None:
                            return CommandResult(returncode=0, stdout=stat, stderr="")
                return CommandResult(returncode=1, stdout="", stderr=f"No such file: {path}")

            # Handle writing ClientAppSettings.json via printf
            if "ClientAppSettings.json" in stripped:
                return CommandResult(returncode=0, stdout="", stderr="")

            return CommandResult(returncode=0, stdout="", stderr="")

    def list_packages(self, prefix: Union[str, Sequence[str]] = "com.roblox") -> list[str]:
        prefixes, match_all, _include_uri = _normalize_package_prefixes(prefix)
        with self._lock:
            if match_all:
                return list(self._packages)
            if not prefixes:
                return []
            result: list[str] = []
            seen: set[str] = set()
            for pkg in self._packages:
                if any(pkg.startswith(px) for px in prefixes) and pkg not in seen:
                    seen.add(pkg)
                    result.append(pkg)
            return result

    def get_pids(self, pkg: str) -> list[int]:
        safe_pkg = validate_package_name(pkg)
        if not self._can_read_proc:
            return []
        with self._lock:
            proc = self._running.get(safe_pkg)
            return [proc.pid] if proc is not None else []

    def force_stop(self, pkg: str) -> CommandResult:
        safe_pkg = validate_package_name(pkg)
        return self.run_shell(f"am force-stop {shlex.quote(safe_pkg)}")

    def start_intent(self, args: Union[Sequence[str], str]) -> CommandResult:
        tokens = shlex.split(args) if isinstance(args, str) else list(args)
        if not tokens:
            raise ValueError("start_intent args must not be empty")

        target_pkg: Optional[str] = None
        for idx, tok in enumerate(tokens):
            if tok == "-p" and idx + 1 < len(tokens):
                target_pkg = tokens[idx + 1]
                break
            if tok == "-n" and idx + 1 < len(tokens):
                target_pkg = tokens[idx + 1].split("/", 1)[0]
                break

        with self._lock:
            self._launched_intents.append(tokens)
            self._command_history.append(shlex.join(tokens))
            if target_pkg:
                self.spawn_process(target_pkg, make_resumed=True)

        return CommandResult(returncode=0, stdout=f"Starting: Intent {{ {shlex.join(tokens)} }}\n", stderr="")

    def get_resumed_activity(self) -> str:
        if not self._can_force_stop:
            return ""
        with self._lock:
            if not self._resumed_package:
                return "mResumedActivity: null\n"
            proc = self._running.get(self._resumed_package)
            act = proc.activity if proc else "com.roblox.client.ActivityNativeMain"
            return (
                f"mResumedActivity: ActivityRecord{{mock u0 {self._resumed_package}/{act} t1}}\n"
            )

    def get_meminfo(self, pkg: str) -> str:
        safe_pkg = validate_package_name(pkg)
        if not self._can_force_stop:
            return ""
        with self._lock:
            proc = self._running.get(safe_pkg)
            if proc is None:
                return f"No process found for: {safe_pkg}\n"
            return (
                f"Applications Memory Usage (in Kilobytes):\n"
                f"** MEMINFO in pid {proc.pid} [{safe_pkg}] **\n"
                f"        TOTAL PSS:   {proc.pss_kb}            TOTAL RSS:  {proc.rss_kb}      TOTAL SWAP PSS:        0\n"
            )

    def read_logcat(self, lines: int = 200) -> str:
        if not self._can_force_stop:
            return ""
        count = max(1, min(int(lines), 5000))
        with self._lock:
            if not self._logcat_lines:
                return ""
            return "\n".join(self._logcat_lines[-count:]) + "\n"

    def read_proc_stat(self, pid: int) -> Optional[str]:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError(f"pid must be a positive integer, got {pid!r}")
        if not self._can_read_proc:
            return None
        with self._lock:
            for proc in self._running.values():
                if proc.pid == pid:
                    if not proc.frozen:
                        proc.utime += 45
                        proc.stime += 10
                    return (
                        f"{proc.pid} ({proc.package_name}) S 1 1 1 0 -1 4194304 "
                        f"0 0 0 0 {proc.utime} {proc.stime} 0 0 20 0 16 0 1000 "
                        f"0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
                    )
        return None


DEFAULT_MOCK_SYSTEM_MEMORY_PERCENT: float = 38.5


def get_system_memory_percent(backend: Optional[PrivilegeBackend]) -> Optional[float]:
    """Read `/proc/meminfo` via *backend* and return used host RAM percentage (0..100)."""
    if backend is None:
        return None
    raw = backend.read_file("/proc/meminfo")
    if raw is None:
        if isinstance(backend, MockBackend):
            return DEFAULT_MOCK_SYSTEM_MEMORY_PERCENT
        return None
    return parse_meminfo_percent(raw)


def detect_environment(
    adb_serial: Optional[str] = None,
    rish_path: Optional[str] = None,
    *,
    probe: bool = True,
) -> EnvironmentReport:
    """Inspect OS, Termux status, binaries (`su`, `rish`, `adb`, `termux-am`), and recommend mode."""
    sys_name = platform.system()
    machine = platform.machine()

    termux_prefix = os.environ.get("PREFIX")
    termux_version = os.environ.get("TERMUX_VERSION")
    termux_apk_release = (
        os.environ.get("TERMUX_APP__APK_RELEASE")
        or os.environ.get("TERMUX_APK_RELEASE")
    )
    is_termux = bool(
        termux_version
        or os.environ.get("TERMUX_APP__PACKAGE_NAME")
        or termux_apk_release
        or (termux_prefix and "com.termux" in termux_prefix)
        or os.path.isdir("/data/data/com.termux/files/usr")
    )
    is_android = is_termux or os.path.exists("/system/build.prop") or "android" in platform.release().lower()

    playstore_warning: Optional[str] = None
    notes: list[str] = []
    if is_termux and termux_apk_release and "PLAY" in termux_apk_release.upper():
        playstore_warning = (
            "Termux Play Store release detected; F-Droid / GitHub release is recommended for full compatibility."
        )
        notes.append(playstore_warning)

    is_effective_root = _is_effective_root()

    resolved_su = _resolve_su_binary(None)
    resolved_rish = _resolve_rish_binary(rish_path)
    resolved_adb = _resolve_adb_binary()
    resolved_termux_am = shutil.which("termux-am")
    resolved_wakelock = shutil.which("termux-wake-lock")

    binaries: dict[str, Optional[str]] = {
        "su": resolved_su,
        "rish": resolved_rish,
        "adb": resolved_adb,
        "termux-am": resolved_termux_am,
        "termux-wake-lock": resolved_wakelock,
    }

    has_su = resolved_su is not None
    has_rish = resolved_rish is not None and (os.path.isfile(resolved_rish) or shutil.which(resolved_rish) is not None)
    has_adb = resolved_adb is not None
    has_termux_am = resolved_termux_am is not None
    has_termux_wake_lock = resolved_wakelock is not None

    root_available = is_effective_root
    shizuku_available = False
    adb_available = False
    online_serials: list[str] = []

    if probe:
        if not root_available and has_su and is_android and resolved_su:
            su_res = _exec_argv([resolved_su, "-c", "id"], timeout=2.5)
            root_available = su_res.ok and "uid=0" in su_res.stdout
            if not root_available:
                notes.append("`su` binary exists but root access was denied or inactive.")

        if has_rish and resolved_rish:
            rish_res = _exec_argv([resolved_rish, "-c", "id"], timeout=2.5)
            shizuku_available = rish_res.ok and ("uid=2000" in rish_res.stdout or "uid=0" in rish_res.stdout)
            if not shizuku_available:
                notes.append("`rish` found but Shizuku daemon is not responding.")

        if has_adb and resolved_adb:
            target_serial = adb_serial.strip() if adb_serial and adb_serial.strip() else None
            argv = [resolved_adb]
            if target_serial:
                argv.extend(["-s", target_serial])
            argv.append("get-state")
            adb_res = _exec_argv(argv, timeout=5.0)
            adb_available = adb_res.ok and "device" in adb_res.stdout
            if not adb_available:
                err_lower = f"{adb_res.stderr}\n{adb_res.stdout}".lower()
                is_cold_start = adb_res.timed_out or (
                    "daemon" in err_lower
                    or "cannot connect to" in err_lower
                    or "protocol fault" in err_lower
                    or "server didn't ack" in err_lower
                    or "failed to read response" in err_lower
                )
                if is_cold_start:
                    adb_res = _exec_argv(argv, timeout=5.0)
                    adb_available = adb_res.ok and "device" in adb_res.stdout
            if not adb_available:
                if target_serial is None:
                    dev_res = _exec_argv([resolved_adb, "devices"], timeout=5.0)
                    if dev_res.ok and dev_res.stdout:
                        for raw_line in dev_res.stdout.splitlines():
                            line = raw_line.strip()
                            if not line or line.lower().startswith("list of devices"):
                                continue
                            parts = line.split()
                            if len(parts) >= 2 and parts[1] == "device":
                                online_serials.append(parts[0])
                if online_serials:
                    notes.append(
                        "`adb` binary found with online devices ("
                        + ", ".join(online_serials)
                        + "); pass `--adb-serial <serial>` to target a specific device."
                    )
                else:
                    notes.append("`adb` binary found, no ready device detected.")

    if root_available:
        recommended_mode = BackendMode.ROOT.value
    elif shizuku_available:
        recommended_mode = BackendMode.SHIZUKU.value
    elif adb_available or (not is_termux and bool(online_serials)):
        recommended_mode = BackendMode.ADB.value
    elif is_termux and has_termux_am:
        recommended_mode = BackendMode.TERMUX_BASIC.value
    else:
        recommended_mode = BackendMode.MOCK.value
        notes.append(
            "No usable Android privilege backend (su/rish/adb/termux-am) ready; use `--mock` for simulation."
            if (has_su or has_rish or has_adb or has_termux_am)
            else "No Android privilege binary (su/rish/adb/termux-am) found; use `--mock` for simulation."
        )

    return EnvironmentReport(
        platform_system=sys_name,
        machine=machine,
        is_android=is_android,
        is_termux=is_termux,
        termux_prefix=termux_prefix,
        termux_apk_release=termux_apk_release,
        termux_playstore_warning=playstore_warning,
        binaries=binaries,
        has_su=has_su,
        has_rish=has_rish,
        has_adb=has_adb,
        has_termux_am=has_termux_am,
        has_termux_wake_lock=has_termux_wake_lock,
        root_available=root_available,
        shizuku_available=shizuku_available,
        adb_available=adb_available,
        adb_serial=adb_serial,
        rish_path=resolved_rish,
        recommended_mode=recommended_mode,
        notes=notes,
    )


def create_backend(
    mode: Union[str, BackendMode] = BackendMode.AUTO,
    *,
    adb_serial: Optional[str] = None,
    rish_path: Optional[str] = None,
    su_path: str = "su",
    allow_mock_on_auto: bool = False,
    **mock_kwargs: Any,
) -> PrivilegeBackend:
    """Instantiate the requested `PrivilegeBackend` or resolve `BackendMode.AUTO`."""
    raw = mode.value if isinstance(mode, BackendMode) else str(mode).strip().lower()

    resolved_su_path = su_path
    resolved_adb_path: Optional[str] = None
    if raw == BackendMode.AUTO.value:
        env = detect_environment(adb_serial=adb_serial, rish_path=rish_path, probe=True)
        chosen = env.recommended_mode
        if chosen == BackendMode.MOCK.value and not allow_mock_on_auto:
            raise BackendUnavailableError(
                "No live Android privilege backend detected (su, rish, adb, or termux-am). "
                "Run with `--mock` for simulation or configure ADB/Shizuku/Root."
            )
        raw = chosen
        if chosen == BackendMode.ROOT.value and resolved_su_path == "su" and env.binaries.get("su"):
            resolved_su_path = str(env.binaries["su"])
        if chosen == BackendMode.ADB.value and env.binaries.get("adb"):
            resolved_adb_path = str(env.binaries["adb"])

    if raw == BackendMode.ROOT.value:
        su_bin = _resolve_su_binary(resolved_su_path) or resolved_su_path or "su"
        return RootBackend(su_path=su_bin)
    if raw == BackendMode.SHIZUKU.value:
        return ShizukuBackend(rish_path=rish_path)
    if raw == BackendMode.ADB.value:
        adb_bin = resolved_adb_path or _resolve_adb_binary() or "adb"
        return AdbBackend(serial=adb_serial, adb_path=adb_bin)
    if raw == BackendMode.TERMUX_BASIC.value:
        return TermuxNonRootBackend()
    if raw == BackendMode.MOCK.value:
        return MockBackend(**mock_kwargs)

    raise ValueError(f"Unsupported backend mode: {mode!r}")
