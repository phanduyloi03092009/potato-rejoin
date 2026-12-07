"""Privilege backends (`Root`, `Shizuku`, `ADB`, `TermuxNonRoot`, `Mock`) and env detection."""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from itertools import islice
import logging
import os
from pathlib import Path
import platform
import posixpath
import re
import shlex
import shutil
import subprocess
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

LOGGER = logging.getLogger(__name__)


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


def _is_ascii_digits(token: str) -> bool:
    return bool(token) and token.isascii() and token.isdigit()


def _exec_argv(
    argv: Sequence[str],
    *,
    timeout: float = 10.0,
    env: Optional[Mapping[str, str]] = None,
) -> CommandResult:
    """Execute an argument vector without a host shell, handling timeout/missing binary."""
    argv_list = list(argv)
    if not argv_list:
        return CommandResult(
            returncode=1,
            stdout="",
            stderr="Command argv must not be empty",
            timed_out=False,
        )
    run_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
        "check": False,
    }
    if env is not None:
        run_kwargs["env"] = dict(env)
    try:
        proc = subprocess.run(argv_list, **run_kwargs)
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
            stderr=f"Binary not found: {argv_list[0]}",
            timed_out=False,
        )
    except OSError as exc:
        return CommandResult(
            returncode=-1,
            stdout="",
            stderr=str(exc),
            timed_out=False,
        )


def _call_exec_argv(
    argv: Sequence[str],
    *,
    timeout: float = 10.0,
    env: Optional[Mapping[str, str]] = None,
) -> CommandResult:
    """Invoke `_exec_argv`, omitting `env` when None and staying compatible with 2-arg mocks."""
    if env is None:
        return _exec_argv(argv, timeout=timeout)
    try:
        return _exec_argv(argv, timeout=timeout, env=env)
    except TypeError as exc:
        if "unexpected keyword argument 'env'" in str(exc):
            return _exec_argv(argv, timeout=timeout)
        raise


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _exec_argv_bytes(
    argv: Sequence[str],
    *,
    timeout: float = 15.0,
    env: Optional[Mapping[str, str]] = None,
) -> tuple[int, bytes, bytes, bool]:
    """Execute an argument vector without a host shell, returning raw stdout/stderr bytes."""
    argv_list = list(argv)
    if not argv_list:
        return 1, b"", b"Command argv must not be empty", False
    run_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "text": False,
        "timeout": timeout,
        "check": False,
    }
    if env is not None:
        run_kwargs["env"] = dict(env)
    try:
        proc = subprocess.run(argv_list, **run_kwargs)
        return proc.returncode, proc.stdout or b"", proc.stderr or b"", False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, bytes) else b""
        err = exc.stderr if isinstance(exc.stderr, bytes) else b""
        return -1, out, err, True
    except FileNotFoundError:
        return 127, b"", f"Binary not found: {argv_list[0]}".encode("utf-8", errors="replace"), False
    except OSError as exc:
        return -1, b"", str(exc).encode("utf-8", errors="replace"), False


def _call_exec_argv_bytes(
    argv: Sequence[str],
    *,
    timeout: float = 15.0,
    env: Optional[Mapping[str, str]] = None,
) -> tuple[int, bytes, bytes, bool]:
    if env is None:
        return _exec_argv_bytes(argv, timeout=timeout)
    try:
        return _exec_argv_bytes(argv, timeout=timeout, env=env)
    except TypeError as exc:
        if "unexpected keyword argument 'env'" in str(exc):
            return _exec_argv_bytes(argv, timeout=timeout)
        raise


def _exec_argv_stdin(
    argv: Sequence[str],
    data: bytes,
    *,
    timeout: float = 20.0,
    env: Optional[Mapping[str, str]] = None,
) -> CommandResult:
    """Execute an argument vector without a host shell, piping raw *data* to stdin."""
    argv_list = list(argv)
    if not argv_list:
        return CommandResult(
            returncode=1,
            stdout="",
            stderr="Command argv must not be empty",
            timed_out=False,
        )
    run_kwargs: dict[str, Any] = {
        "input": data,
        "capture_output": True,
        "text": False,
        "timeout": timeout,
        "check": False,
    }
    if env is not None:
        run_kwargs["env"] = dict(env)
    try:
        proc = subprocess.run(argv_list, **run_kwargs)
        return CommandResult(
            returncode=proc.returncode,
            stdout=(proc.stdout or b"").decode("utf-8", errors="replace"),
            stderr=(proc.stderr or b"").decode("utf-8", errors="replace"),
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
            stderr=f"Binary not found: {argv_list[0]}",
            timed_out=False,
        )
    except OSError as exc:
        return CommandResult(
            returncode=-1,
            stdout="",
            stderr=str(exc),
            timed_out=False,
        )


def _call_exec_argv_stdin(
    argv: Sequence[str],
    data: bytes,
    *,
    timeout: float = 20.0,
    env: Optional[Mapping[str, str]] = None,
) -> CommandResult:
    if env is None:
        return _exec_argv_stdin(argv, data, timeout=timeout)
    try:
        return _exec_argv_stdin(argv, data, timeout=timeout, env=env)
    except TypeError as exc:
        if "unexpected keyword argument 'env'" in str(exc):
            return _exec_argv_stdin(argv, data, timeout=timeout)
        raise


def _validate_path_arg(path: str) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("Invalid file path")
    return path


def _validate_file_target_path(path: str) -> str:
    safe_path = _validate_path_arg(path)
    if safe_path.endswith("/"):
        raise ValueError("Invalid target file path: must not end with '/'")
    return safe_path


def _resolve_rish_binary(rish_path: Optional[str]) -> Optional[str]:
    raw = rish_path.strip() if isinstance(rish_path, str) else ""
    if raw:
        try:
            expanded = os.path.expanduser(raw)
        except OSError:
            expanded = raw
        try:
            if os.path.isfile(expanded):
                return expanded
        except OSError:
            pass
        found = shutil.which(raw)
        if found:
            return found
        return expanded

    found = shutil.which("rish")
    if found:
        return found

    candidates: list[Path] = []
    for base_fn, rel in (
        (Path.cwd, ("rish",)),
        (Path.home, ("rish",)),
        (Path.home, (".local", "bin", "rish")),
    ):
        try:
            candidates.append(base_fn().joinpath(*rel))
        except (OSError, RuntimeError):
            continue
    prefix = (os.environ.get("PREFIX") or "").strip()
    if prefix:
        candidates.append(Path(prefix) / "bin" / "rish")
    for cand in candidates:
        try:
            if cand.is_file():
                return str(cand)
        except OSError:
            continue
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


_SU_FALLBACK_PATHS: tuple[str, ...] = (
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/debug_ramdisk/su",
    "/su/bin/su",
    "/vendor/bin/su",
    "/system_ext/bin/su",
    "/product/bin/su",
    "/odm/bin/su",
    "/data/adb/ksu/bin/su",
    "/data/adb/ap/bin/su",
    "/data/adb/magisk/su",
    "/data/adb/magisk/magisk",
    "/sbin/magisk",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/data/local/tmp/su",
    "/system/xbin/daemonsu",
    "/system/bin/.ext/.su",
    "/system/bin/failsafe/su",
)

_UID0_RE = re.compile(r"\buid=0(?:\D|$)")
_UID2000_RE = re.compile(r"\buid=2000(?:\D|$)")
_TERMUX_SU_STUB_MARKER = "no su program found"
_TERMUX_TSU_MISSING_MARKER = "no superuser binary detected"
_SU_SYNTAX_ERR_MARKERS: tuple[str, ...] = (
    "invalid option",
    "unrecognized option",
    "illegal option",
    "option requires",
    "unknown id",
    "unknown user",
    "bad uid",
    "usage:",
)
_AM_BAL_DENIAL_MARKERS: tuple[str, ...] = (
    "background activity start",
    "aborting background activity",
    "bal_blocked",
    "not allowed to start activity from background",
)
_AM_BAL_HINT = (
    'Hint: Android 10+ blocked background activity launch — grant Termux '
    '"Display over other apps" (SYSTEM_ALERT_WINDOW) in Android Settings '
    "(or use Root, Shizuku, or ADB)."
)
_AM_TASK_BROUGHT_TO_FRONT_MARKER = (
    "warning: activity not started, its current task has been brought to the front"
)
_AM_TASK_BROUGHT_TO_FRONT_NOTE = (
    "Note: existing task brought to front without reload "
    "(use --activity-clear-task or force-stop if stuck)."
)
_AM_CLEAR_TASK_FLAGS: frozenset[str] = frozenset(
    ("--activity-new-task", "--activity-clear-task")
)
_AM_VALUE_OPTIONS: frozenset[str] = frozenset(
    ("-a", "-d", "-t", "-c", "-n", "-p", "-f", "--user", "--display", "--windowingMode")
)
_AM_UNKNOWN_OPTION_MARKERS: tuple[str, ...] = (
    "unknown option",
    "error: unknown flag",
    "unknown flag",
    "unrecognized option",
    "invalid option",
    "illegal option",
)
_AM_ERROR_MARKERS: tuple[str, ...] = (
    "error: activity not started",
    "error type ",
    "error: unknown option",
    "error: unknown flag",
    "unknown option:",
    "activitynotfoundexception",
    "securityexception",
    "permission denial",
    "could not connect to socket",
    "can't find service: activity",
    "unable to resolve intent",
    "exception occurred while executing",
    *_AM_BAL_DENIAL_MARKERS,
)


def _has_bal_denial_text(text_low: str) -> bool:
    return any(marker in text_low for marker in _AM_BAL_DENIAL_MARKERS)


def _strip_clear_task_flags(tokens: Sequence[str]) -> tuple[list[str], bool]:
    """Remove `--activity-new-task` / `--activity-clear-task` flags from an `am`/`cmd` argv."""
    out: list[str] = []
    changed = False
    skip_next = False
    for tok in tokens:
        if skip_next:
            out.append(tok)
            skip_next = False
            continue
        if tok in _AM_CLEAR_TASK_FLAGS:
            changed = True
            continue
        out.append(tok)
        if tok in _AM_VALUE_OPTIONS:
            skip_next = True
    return out, changed


def _is_unknown_clear_task_option(res: CommandResult) -> bool:
    """Return True when `am`/`cmd` failed because it does not support task-restart flags."""
    if res.timed_out:
        return False
    combined_low = f"{res.stdout}\n{res.stderr}".lower()
    if not any(marker in combined_low for marker in _AM_UNKNOWN_OPTION_MARKERS):
        return False
    if "--windowingmode" in combined_low and "activity-" not in combined_low:
        return False
    return True


def _is_inside_termux_prefix(path: str) -> bool:
    if not path:
        return False
    norm = path.replace("\\", "/")
    prefixes: list[str] = []
    env_prefix = (os.environ.get("PREFIX") or "").strip().rstrip("/")
    if env_prefix:
        prefixes.append(env_prefix.replace("\\", "/"))
    prefixes.append("/data/data/com.termux/files/usr")
    return any(norm == px or norm.startswith(px + "/") for px in prefixes)


def _sanitized_system_env(
    binary_path: str,
    *,
    ensure_android_vars: bool = False,
    force: bool = False,
) -> Optional[dict[str, str]]:
    """Strip Termux `LD_PRELOAD`/`LD_LIBRARY_PATH` when invoking Android system binaries."""
    if not force and _is_inside_termux_prefix(binary_path):
        return None
    has_ld = "LD_PRELOAD" in os.environ or "LD_LIBRARY_PATH" in os.environ
    need_android = ensure_android_vars and (
        not (os.environ.get("ANDROID_ROOT") or "").strip()
        or not (os.environ.get("ANDROID_DATA") or "").strip()
    )
    if not has_ld and not need_android:
        return None
    clean = dict(os.environ)
    clean.pop("LD_PRELOAD", None)
    clean.pop("LD_LIBRARY_PATH", None)
    if ensure_android_vars:
        if not (clean.get("ANDROID_ROOT") or "").strip():
            clean["ANDROID_ROOT"] = "/system"
        if not (clean.get("ANDROID_DATA") or "").strip():
            clean["ANDROID_DATA"] = "/data"
    return clean


def _is_magisk_applet(path: str) -> bool:
    if not path:
        return False
    return posixpath.basename(path.replace("\\", "/")).lower() == "magisk"


def _is_termux_su_stub(path: str) -> bool:
    """Return True when *path* is Termux's fake `su` wrapper stub (NEVER rejects `tsu`)."""
    if not isinstance(path, str) or not path.strip():
        return False
    norm = path.strip().replace("\\", "/")
    base = posixpath.basename(norm).lower()
    if base == "tsu" or base != "su":
        return False

    stub_paths: set[str] = {
        "/data/data/com.termux/files/usr/bin/su",
        "/data/data/com.termux/files/usr/bin/applets/su",
    }
    env_prefix = (os.environ.get("PREFIX") or "").strip().rstrip("/").replace("\\", "/")
    if env_prefix:
        stub_paths.add(f"{env_prefix}/bin/su")
        stub_paths.add(f"{env_prefix}/bin/applets/su")

    is_termux_loc = (
        norm in stub_paths
        or norm.endswith("/com.termux/files/usr/bin/su")
        or norm.endswith("/com.termux/files/usr/bin/applets/su")
    )
    if not is_termux_loc:
        return False

    try:
        with open(path, "rb") as handle:
            head = handle.read(4097)
        if head.startswith(b"\x7fELF"):
            return False
        if len(head) <= 4096 and _TERMUX_SU_STUB_MARKER.encode("ascii") in head.lower():
            return True
        if len(head) <= 4096:
            return b"termux" in head.lower() and b"su" in head.lower()
        return False
    except OSError:
        # Unreadable or mocked Termux `$PREFIX/bin/su` path: demote behind `tsu` and real fallbacks.
        return True


def _is_effective_root() -> bool:
    """Return True when the current POSIX process already runs with effective UID 0."""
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


def _iter_su_candidates(su_path: Optional[str] = None) -> list[str]:
    """Return ordered unique `su`/`tsu`/`magisk` candidates, demoting Termux's fake `su` stub last."""
    raw = su_path.strip() if isinstance(su_path, str) else ""
    if raw and raw != "su":
        try:
            expanded = os.path.expanduser(raw)
        except OSError:
            expanded = raw
        if _su_candidate_exists(expanded):
            return [expanded]
        found = shutil.which(raw)
        if found:
            return [found]
        return [expanded]

    primary: list[str] = []
    demoted: list[str] = []
    seen: set[str] = set()

    def _push(cand: Optional[str]) -> None:
        if not cand or cand in seen:
            return
        seen.add(cand)
        if _is_termux_su_stub(cand):
            demoted.append(cand)
        else:
            primary.append(cand)

    _push(shutil.which("su"))
    _push(shutil.which("tsu"))
    for cand in _SU_FALLBACK_PATHS:
        if _su_candidate_exists(cand):
            _push(cand)

    return primary + demoted


def _resolve_su_binary(su_path: Optional[str] = None) -> Optional[str]:
    """Locate `su`/`tsu` on PATH or Android/CloudPhone fallback paths, skipping Termux's fake stub when real `su` exists."""
    cands = _iter_su_candidates(su_path)
    return cands[0] if cands else None


def _is_su_dash_c_syntax_error(res: CommandResult) -> bool:
    combined = f"{res.stdout}\n{res.stderr}".lower()
    if _TERMUX_SU_STUB_MARKER in combined:
        return False
    return any(marker in combined for marker in _SU_SYNTAX_ERR_MARKERS)


def _probe_su_candidate(cand: str, *, timeout: float = 2.5) -> tuple[bool, str, CommandResult]:
    """Probe a single `su`/`tsu`/`magisk` candidate and return `(ok, mode, result)`."""
    clean_env = _sanitized_system_env(cand)
    if _is_magisk_applet(cand):
        res = _call_exec_argv([cand, "su", "-c", "id"], timeout=timeout, env=clean_env)
        return (res.ok and bool(_UID0_RE.search(res.stdout))), "magisk_su_c", res

    res = _call_exec_argv([cand, "-c", "id"], timeout=timeout, env=clean_env)
    if res.ok and _UID0_RE.search(res.stdout):
        return True, "dash_c", res
    if not res.timed_out and res.returncode != 127 and _is_su_dash_c_syntax_error(res):
        res_uid0 = _call_exec_argv([cand, "0", "sh", "-c", "id"], timeout=timeout, env=clean_env)
        if res_uid0.ok and _UID0_RE.search(res_uid0.stdout):
            return True, "aosp_uid0", res_uid0
    return False, "dash_c", res


def _normalize_intent_result(res: CommandResult) -> CommandResult:
    """Turn silent `rc=0` AOSP/termux-am errors & BAL denials into `rc=1`, and note task reuse warnings."""
    if res.timed_out:
        return res
    stdout = res.stdout or ""
    stderr = res.stderr or ""
    combined_low = f"{stdout}\n{stderr}".lower()
    is_bal = _has_bal_denial_text(combined_low)

    if res.returncode == 0 and any(marker in combined_low for marker in _AM_ERROR_MARKERS):
        err_text = stderr.strip()
        if not err_text:
            matched_lines = [
                ln.strip()
                for ln in stdout.splitlines()
                if any(marker in ln.lower() for marker in _AM_ERROR_MARKERS)
            ]
            err_text = "\n".join(matched_lines) if matched_lines else stdout.strip()
        if is_bal and "SYSTEM_ALERT_WINDOW" not in err_text:
            err_text = f"{err_text} ({_AM_BAL_HINT})" if err_text else _AM_BAL_HINT
        return CommandResult(returncode=1, stdout=stdout, stderr=err_text, timed_out=False)

    if res.returncode != 0:
        if is_bal:
            err_text = stderr.strip() or stdout.strip()
            if "SYSTEM_ALERT_WINDOW" not in err_text:
                err_text = f"{err_text} ({_AM_BAL_HINT})" if err_text else _AM_BAL_HINT
                return CommandResult(
                    returncode=res.returncode,
                    stdout=stdout,
                    stderr=err_text,
                    timed_out=False,
                )
        if not stderr.strip() and stdout.strip():
            return CommandResult(
                returncode=res.returncode,
                stdout=stdout,
                stderr=stdout.strip(),
                timed_out=False,
            )
        return res

    if _AM_TASK_BROUGHT_TO_FRONT_MARKER in combined_low:
        LOGGER.warning(
            "am start did not create a fresh activity; existing task was brought to the front "
            "(stuck disconnect modal may remain without --activity-clear-task or force-stop)."
        )
        if _AM_TASK_BROUGHT_TO_FRONT_NOTE not in stdout:
            sep = "" if (not stdout or stdout.endswith("\n")) else "\n"
            return CommandResult(
                returncode=0,
                stdout=f"{stdout}{sep}{_AM_TASK_BROUGHT_TO_FRONT_NOTE}\n",
                stderr=stderr,
                timed_out=False,
            )
    return res


def _parse_ps_pids(ps_lines: Sequence[str], target_pkgs: set[str]) -> dict[str, list[int]]:
    """Extract PIDs keyed by exact process name from `ps -A` / `ps` output without confusing UID for PID."""
    hits: dict[str, list[int]] = {}
    if not target_pkgs:
        return hits
    pid_col: Optional[int] = None
    for line in ps_lines:
        cols = line.split()
        if not cols:
            continue
        if pid_col is None:
            upper_cols = [c.upper() for c in cols]
            if "PID" in upper_cols and any(
                h in upper_cols for h in ("USER", "UID", "PPID", "NAME", "CMD", "COMMAND", "ARGS")
            ):
                pid_col = upper_cols.index("PID")
                continue
        proc_name = cols[-1]
        if proc_name not in target_pkgs or len(cols) < 2:
            continue
        effective_col = pid_col if pid_col is not None else (0 if len(cols) == 2 else 1)
        if effective_col < len(cols) - 1 and _is_ascii_digits(cols[effective_col]):
            pid_val = int(cols[effective_col])
            if pid_val > 0:
                hits.setdefault(proc_name, []).append(pid_val)
    return hits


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
            if not prefixes:
                return [], True, False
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

    def write_file(
        self,
        path: str,
        content: str,
        world_readable: bool = False,
    ) -> bool:
        """Write UTF-8 *content* to *path* in the backend's context, creating parent dirs.

        By default files are created with `umask 077` (`0600`). Pass `world_readable=True`
        to apply best-effort `chmod 0644` (tolerating FUSE/sdcardfs) for shared scripts such
        as Lua Autoexecute files accessed by Android app UIDs (`u0_aXXX`).
        """
        safe_path = _validate_file_target_path(path)
        if not isinstance(content, str):
            raise TypeError("content must be a string")

        parent = posixpath.dirname(safe_path)
        if parent and parent not in ("/", "."):
            mk_res = self.run_shell(f"mkdir -p {shlex.quote(parent)}")
            if not mk_res.ok:
                return False

        raw_bytes = content.encode("utf-8")
        return self._write_bytes_shell(
            safe_path,
            raw_bytes,
            world_readable=world_readable,
        ).ok

    def _write_bytes_shell(
        self,
        remote_path: str,
        raw_bytes: bytes,
        *,
        world_readable: bool = False,
    ) -> CommandResult:
        safe_remote = _validate_file_target_path(remote_path)
        q_remote = shlex.quote(safe_remote)
        if not raw_bytes:
            if world_readable:
                return self.run_shell(
                    f"umask 077; if : > {q_remote}; then chmod 0644 {q_remote} 2>/dev/null || true; "
                    f"else exit $?; fi"
                )
            return self.run_shell(f"umask 077; : > {q_remote}")

        encoded = base64.b64encode(raw_bytes).decode("ascii")
        expected_len = len(raw_bytes)
        nonce = f"{os.getpid()}.{threading.get_ident()}.{os.urandom(4).hex()}"
        dec_tmp = f"{safe_remote}.dec.{nonce}"
        q_dec = shlex.quote(dec_tmp)

        if len(encoded) <= 16384:
            then_body = f"chmod 0644 {q_remote} 2>/dev/null || true" if world_readable else ":"
            res = self.run_shell(
                f"umask 077; if printf '%s' {shlex.quote(encoded)} | base64 -d > {q_dec} "
                f'&& [ "$(wc -c < {q_dec} | tr -d \' \\t\\r\\n\')" = "{expected_len}" ] '
                f"&& mv -f {q_dec} {q_remote}; then {then_body}; "
                f'else rc=$?; [ "$rc" = 0 ] && rc=1; rm -f {q_dec}; exit $rc; fi',
                timeout=20.0,
            )
            if res.timed_out:
                self.run_shell(f"rm -f {q_dec}", timeout=3.0)
            return res

        b64_tmp = f"{safe_remote}.tmp.{nonce}"
        q_b64 = shlex.quote(b64_tmp)
        init_res = self.run_shell(f"umask 077; : > {q_b64}")
        if not init_res.ok:
            return init_res

        for offset in range(0, len(encoded), 16384):
            chunk = encoded[offset : offset + 16384]
            app_res = self.run_shell(f"printf '%s' {shlex.quote(chunk)} >> {q_b64}")
            if not app_res.ok:
                self.run_shell(f"rm -f {q_b64}")
                return app_res

        chmod_tail = f"; chmod 0644 {q_remote} 2>/dev/null || true" if world_readable else ""
        dec_res = self.run_shell(
            f"umask 077; if base64 -d {q_b64} > {q_dec} "
            f'&& [ "$(wc -c < {q_dec} | tr -d \' \\t\\r\\n\')" = "{expected_len}" ] '
            f"&& mv -f {q_dec} {q_remote}; then rm -f {q_b64}{chmod_tail}; "
            f'else rc=$?; [ "$rc" = 0 ] && rc=1; rm -f {q_b64} {q_dec}; exit $rc; fi',
            timeout=20.0,
        )
        if not dec_res.ok:
            self.run_shell(f"rm -f {q_b64} {q_dec}", timeout=3.0)
        return dec_res

    def push_file(self, local_path: Union[str, Path], remote_path: str) -> CommandResult:
        """Push a local file to *remote_path* in the backend's context."""
        safe_remote = _validate_file_target_path(remote_path)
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

        allow_system_uri = any(
            px.startswith(("com.android", "android")) for px in prefixes
        )
        merged = list(filtered)
        seen = set(merged)
        for pkg in uri_pkgs:
            if not allow_system_uri and pkg.startswith(("com.android.", "android.")):
                continue
            if pkg not in seen:
                seen.add(pkg)
                merged.append(pkg)
        return merged

    def get_pids(self, pkg: str) -> list[int]:
        """Return active PIDs for `pkg`, falling back to `ps -A`/`ps` if `pidof` is empty."""
        safe_pkg = validate_package_name(pkg)
        if not self.can_read_proc:
            return []

        res = self.run_shell(f"pidof {shlex.quote(safe_pkg)}")
        pids: list[int] = []
        if res.ok and res.stdout.strip():
            for tok in res.stdout.split():
                if _is_ascii_digits(tok):
                    pid_val = int(tok)
                    if pid_val > 0:
                        pids.append(pid_val)
        if pids:
            return sorted(set(pids))

        # Fallback: toybox `ps -A` (or Android 6/7 toolbox `ps`) using PID header column
        ps_res = self.run_shell("ps -A 2>/dev/null || ps 2>/dev/null")
        if ps_res.ok and ps_res.stdout:
            hits = _parse_ps_pids(ps_res.stdout.splitlines(), {safe_pkg})
            pids.extend(hits.get(safe_pkg, ()))
        return sorted(set(pids))

    def force_stop(self, pkg: str) -> CommandResult:
        """Terminate `pkg` via `am force-stop <pkg>`."""
        safe_pkg = validate_package_name(pkg)
        return self.run_shell(f"am force-stop {shlex.quote(safe_pkg)}")

    def start_intent(self, args: Union[Sequence[str], str]) -> CommandResult:
        """Launch an Android Activity/Intent (`am start ...` or `monkey ...`)."""
        if isinstance(args, str):
            res = _normalize_intent_result(self.run_shell(args))
            if (
                not res.ok
                and _is_unknown_clear_task_option(res)
                and not any(op in args for op in ("&&", "||", ";", "|", "\n"))
            ):
                try:
                    parsed = shlex.split(args)
                except ValueError:
                    return res
                stripped, changed = _strip_clear_task_flags(parsed)
                if changed:
                    LOGGER.warning(
                        "`am` rejected --activity-new-task/--activity-clear-task; retrying without task-restart flags."
                    )
                    return _normalize_intent_result(self.run_shell(shlex.join(stripped)))
            return res
        if not args:
            raise ValueError("start_intent args must not be empty")
        tokens = list(args)
        res = _normalize_intent_result(self.run_shell(shlex.join(tokens)))
        if not res.ok and _is_unknown_clear_task_option(res):
            stripped, changed = _strip_clear_task_flags(tokens)
            if changed:
                LOGGER.warning(
                    "`am` rejected --activity-new-task/--activity-clear-task; retrying without task-restart flags."
                )
                return _normalize_intent_result(self.run_shell(shlex.join(stripped)))
        return res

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
        """Read recent Android `logcat` lines (`logcat -d -t <lines> -v threadtime`)."""
        if not self.can_force_stop:
            return ""
        count = max(1, min(int(lines), 5000))
        res = self.run_shell(f"logcat -d -t {count} -v threadtime", timeout=10.0)
        return res.stdout if res.ok else ""

    def read_proc_stat(self, pid: int) -> Optional[str]:
        """Read raw `/proc/<pid>/stat` line for CPU freeze detection."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError(f"pid must be a positive integer, got {pid!r}")
        if not self.can_read_proc:
            return None
        return self.read_file(f"/proc/{pid}/stat")

    def get_pids_batch(self, packages: Sequence[str]) -> dict[str, list[int]]:
        """Return active PIDs for multiple packages; default delegates to `get_pids`."""
        unique_pkgs = list(dict.fromkeys(validate_package_name(p) for p in packages))
        if not self.can_read_proc:
            return {pkg: [] for pkg in unique_pkgs}
        return {pkg: self.get_pids(pkg) for pkg in unique_pkgs}

    def read_proc_stats_batch(self, pids: Sequence[int]) -> dict[int, Optional[str]]:
        """Read `/proc/<pid>/stat` lines for multiple PIDs; default delegates to `read_proc_stat`."""
        unique_pids: list[int] = []
        seen: set[int] = set()
        for pid in pids:
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                raise ValueError(f"pid must be a positive integer, got {pid!r}")
            if pid not in seen:
                seen.add(pid)
                unique_pids.append(pid)
        if not self.can_read_proc:
            return {pid: None for pid in unique_pids}
        return {pid: self.read_proc_stat(pid) for pid in unique_pids}

    def sample_processes_batch(
        self,
        packages: Sequence[str],
        *,
        meminfo_packages: Optional[Sequence[str]] = None,
        include_meminfo: bool = True,
        include_stat: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """Batch-collect PIDs, optional `/proc/<pid>/stat`, and optional `dumpsys meminfo`.

        Default implementation delegates to `get_pids`, `get_meminfo`, and `read_proc_stat`
        so `MockBackend` and lightweight test doubles work unchanged.
        """
        unique_pkgs = list(dict.fromkeys(validate_package_name(p) for p in packages))
        out: dict[str, dict[str, Any]] = {}
        if not self.can_read_proc:
            for pkg in unique_pkgs:
                out[pkg] = {"pids": [], "stat": None, "meminfo": ""}
            return out

        if meminfo_packages is not None:
            want_mem = {validate_package_name(p) for p in meminfo_packages}
        elif include_meminfo:
            want_mem = set(unique_pkgs)
        else:
            want_mem = set()

        for pkg in unique_pkgs:
            pids = self.get_pids(pkg)
            if not pids:
                out[pkg] = {"pids": [], "stat": None, "meminfo": ""}
                continue
            mem_raw = ""
            if pkg in want_mem and self.can_force_stop:
                mem_raw = self.get_meminfo(pkg)
            stat_raw: Optional[str] = self.read_proc_stat(pids[0]) if include_stat else None
            out[pkg] = {"pids": pids, "stat": stat_raw, "meminfo": mem_raw}
        return out

    def _get_resumed_activity_filtered(self) -> str:
        """Pipe-filter `dumpsys` output on real shell backends to avoid 100-400 KB transfers."""
        if not self.can_force_stop:
            return ""
        grep_expr = (
            "grep -iE -A 8 "
            "'resumedactivity|mfocusedapp|resumed activities in task display areas|\\* resumed:|^[[:space:]]*resumed:'"
        )
        res = self.run_shell(f"dumpsys activity activities | {grep_expr}", timeout=10.0)
        if res.ok and res.stdout:
            return res.stdout
        if not res.timed_out and (res.returncode not in (0, 1) or bool(res.stderr.strip())):
            raw_res = self.run_shell("dumpsys activity activities", timeout=10.0)
            if raw_res.ok and raw_res.stdout:
                return raw_res.stdout
        fallback = self.run_shell(f"dumpsys window windows | {grep_expr}", timeout=10.0)
        if fallback.ok and fallback.stdout:
            return fallback.stdout
        if not fallback.timed_out and (fallback.returncode not in (0, 1) or bool(fallback.stderr.strip())):
            raw_fb = self.run_shell("dumpsys window windows", timeout=10.0)
            return raw_fb.stdout if raw_fb.ok else ""
        return ""

    def _get_pids_batch_shell_status(
        self, packages: Sequence[str]
    ) -> tuple[dict[str, list[int]], bool]:
        """Collect PIDs for multiple packages in one shell call, returning `(pids_map, complete)`."""
        unique_pkgs = list(dict.fromkeys(validate_package_name(p) for p in packages))
        out: dict[str, list[int]] = {pkg: [] for pkg in unique_pkgs}
        if not unique_pkgs or not self.can_read_proc:
            return out, True

        q_pkgs = " ".join(shlex.quote(p) for p in unique_pkgs)
        script = "\n".join(
            (
                "miss=0",
                f"for p in {q_pkgs}; do",
                '  out=$(pidof "$p" 2>/dev/null | tr \'\\r\\n\' \'  \')',
                '  case "$out" in',
                '    *[0-9]*) printf \'__PR_PID__\\t%s\\t%s\\n\' "$p" "$out" ;;',
                "    *) miss=1 ;;",
                "  esac",
                "done",
                'if [ "$miss" = 1 ]; then',
                "  printf '__PR_PS__\\n'",
                "  (ps -A 2>/dev/null || ps 2>/dev/null)",
                "fi",
                "printf '__PR_PIDS_DONE__\\n'",
                ":",
            )
        )
        res = self.run_shell(script, timeout=10.0)
        if not res.stdout:
            return out, (not res.timed_out and res.ok)

        in_ps = False
        done_seen = False
        ps_missing: set[str] = set()
        ps_lines: list[str] = []
        for line in res.stdout.splitlines():
            if line == "__PR_PIDS_DONE__":
                done_seen = True
                in_ps = False
                continue
            if line == "__PR_PS__":
                in_ps = True
                ps_missing = {p for p in unique_pkgs if not out[p]}
                continue
            if not in_ps:
                if line.startswith("__PR_PID__\t"):
                    parts = line.split("\t", 2)
                    if len(parts) == 3 and parts[1] in out:
                        pids = [
                            int(tok)
                            for tok in parts[2].split()
                            if _is_ascii_digits(tok) and int(tok) > 0
                        ]
                        if pids:
                            out[parts[1]] = sorted(set(pids))
            elif ps_missing:
                ps_lines.append(line)
        if ps_lines and ps_missing:
            for pkg, pids in _parse_ps_pids(ps_lines, ps_missing).items():
                out[pkg] = sorted(set(pids))
        complete = done_seen or (not res.timed_out and res.ok)
        return out, complete

    def _get_pids_batch_shell(self, packages: Sequence[str]) -> dict[str, list[int]]:
        """Collect PIDs for multiple packages in a single compound POSIX shell invocation."""
        out, _complete = self._get_pids_batch_shell_status(packages)
        return out

    def _read_proc_stats_batch_shell(self, pids: Sequence[int]) -> dict[int, Optional[str]]:
        """Read multiple `/proc/<pid>/stat` lines in a single compound POSIX shell invocation."""
        unique_pids: list[int] = []
        seen: set[int] = set()
        for pid in pids:
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                raise ValueError(f"pid must be a positive integer, got {pid!r}")
            if pid not in seen:
                seen.add(pid)
                unique_pids.append(pid)
        out: dict[int, Optional[str]] = {pid: None for pid in unique_pids}
        if not unique_pids or not self.can_read_proc:
            return out

        pid_args = " ".join(str(pid) for pid in unique_pids)
        script = "\n".join(
            (
                f"for id in {pid_args}; do",
                '  if [ -r "/proc/$id/stat" ]; then',
                "    printf '__PR_STAT_B__\\t%s\\n' \"$id\"",
                '    cat "/proc/$id/stat" 2>/dev/null',
                "    printf '\\n__PR_STAT_E__\\n'",
                "  fi",
                "done",
                ":",
            )
        )
        res = self.run_shell(script, timeout=10.0)
        if not res.stdout:
            return out

        cur_pid: Optional[int] = None
        buf: list[str] = []
        for line in res.stdout.splitlines():
            if line.startswith("__PR_STAT_B__\t"):
                pid_tok = line.split("\t", 1)[1].strip()
                cur_pid = int(pid_tok) if _is_ascii_digits(pid_tok) else None
                buf = []
                continue
            if line == "__PR_STAT_E__":
                if cur_pid is not None and cur_pid in out:
                    joined = "\n".join(buf).strip()
                    if joined:
                        out[cur_pid] = joined + "\n"
                cur_pid = None
                buf = []
                continue
            if cur_pid is not None:
                buf.append(line)
        return out

    def _sample_processes_batch_shell(
        self,
        packages: Sequence[str],
        *,
        meminfo_packages: Optional[Sequence[str]] = None,
        include_meminfo: bool = True,
        include_stat: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """Collect PIDs and `/proc/<pid>/stat` (phase 1) before `dumpsys meminfo` (phase 2)."""
        unique_pkgs = list(dict.fromkeys(validate_package_name(p) for p in packages))
        out: dict[str, dict[str, Any]] = {
            pkg: {"pids": [], "stat": None, "meminfo": ""} for pkg in unique_pkgs
        }
        if not unique_pkgs or not self.can_read_proc:
            return out

        if meminfo_packages is not None:
            want_mem = {validate_package_name(p) for p in meminfo_packages} & set(unique_pkgs)
        elif include_meminfo:
            want_mem = set(unique_pkgs)
        else:
            want_mem = set()

        q_pkgs = " ".join(shlex.quote(p) for p in unique_pkgs)
        lines: list[str] = [
            "miss=0",
            "alive_mem=''",
            f"for p in {q_pkgs}; do",
            '  out=$(pidof "$p" 2>/dev/null | tr \'\\r\\n\' \'  \')',
            "  minpid=''",
            "  for _id in $out; do",
            '    case "$_id" in \'\'|*[!0-9]*) continue ;; esac',
            '    if [ "$_id" -gt 0 ] 2>/dev/null; then',
            '      if [ -z "$minpid" ] || [ "$_id" -lt "$minpid" ]; then minpid="$_id"; fi',
            "    fi",
            "  done",
            '  if [ -n "$minpid" ]; then',
            "    printf '__PR_PID__\\t%s\\t%s\\n' \"$p\" \"$out\"",
        ]
        if include_stat:
            lines.extend(
                (
                    "    printf '__PR_STAT_B__\\t%s\\n' \"$p\"",
                    '    cat "/proc/$minpid/stat" 2>/dev/null',
                    "    printf '\\n__PR_STAT_E__\\n'",
                )
            )
        if want_mem and self.can_force_stop:
            mem_case = "|".join(shlex.quote(p) for p in sorted(want_mem))
            lines.extend(
                (
                    f'    case "$p" in {mem_case}) alive_mem="$alive_mem $p" ;; esac',
                )
            )
        lines.extend(
            (
                "  else",
                "    miss=1",
                "  fi",
                "done",
                'if [ "$miss" = 1 ]; then',
                "  printf '__PR_PS__\\n'",
                "  (ps -A 2>/dev/null || ps 2>/dev/null)",
                "  printf '__PR_PS_E__\\n'",
                "fi",
                "printf '__PR_P1_DONE__\\n'",
            )
        )
        if want_mem and self.can_force_stop:
            lines.extend(
                (
                    'if [ -n "$alive_mem" ]; then',
                    "  _has_to=0",
                    "  if command -v timeout >/dev/null 2>&1 && timeout 2 true 2>/dev/null; then _has_to=1; fi",
                    "  _has_egrep=0",
                    "  if printf 'TOTAL\\n' | grep -iE 'MEMINFO in pid|TOTAL' >/dev/null 2>&1; then _has_egrep=1; fi",
                    "  for p in $alive_mem; do",
                    "    printf '__PR_MEM_B__\\t%s\\n' \"$p\"",
                    '    if [ "$_has_to" = 1 ]; then',
                    '      if [ "$_has_egrep" = 1 ]; then',
                    '        timeout 4 dumpsys meminfo "$p" 2>/dev/null | grep -iE \'MEMINFO in pid|TOTAL\'',
                    "      else",
                    '        timeout 4 dumpsys meminfo "$p" 2>/dev/null',
                    "      fi",
                    "    else",
                    '      if [ "$_has_egrep" = 1 ]; then',
                    '        dumpsys meminfo "$p" 2>/dev/null | grep -iE \'MEMINFO in pid|TOTAL\'',
                    "      else",
                    '        dumpsys meminfo "$p" 2>/dev/null',
                    "      fi",
                    "    fi",
                    "    printf '__PR_MEM_E__\\n'",
                    "  done",
                    "fi",
                )
            )
        lines.append(":")

        timeout = min(25.0, max(10.0, 5.0 + 4.0 * len(want_mem))) if want_mem else 10.0
        res = self.run_shell("\n".join(lines), timeout=timeout)

        mode: Optional[str] = None
        cur_pkg: Optional[str] = None
        buf: list[str] = []
        ps_missing: set[str] = set()
        ps_lines: list[str] = []
        phase1_done = False

        if res.stdout:
            for line in res.stdout.splitlines():
                if mode == "stat":
                    if line == "__PR_STAT_E__":
                        if cur_pkg in out:
                            joined = "\n".join(buf).strip()
                            if joined:
                                out[cur_pkg]["stat"] = joined + "\n"
                        mode = None
                        cur_pkg = None
                        buf = []
                    else:
                        buf.append(line)
                    continue
                if mode == "mem":
                    if line == "__PR_MEM_E__":
                        if cur_pkg in out and buf:
                            out[cur_pkg]["meminfo"] = "\n".join(buf) + "\n"
                        mode = None
                        cur_pkg = None
                        buf = []
                    else:
                        buf.append(line)
                    continue
                if mode == "ps":
                    if line == "__PR_PS_E__":
                        mode = None
                    elif line == "__PR_P1_DONE__":
                        mode = None
                        phase1_done = True
                    elif ps_missing:
                        ps_lines.append(line)
                    continue

                if line == "__PR_P1_DONE__":
                    phase1_done = True
                elif line == "__PR_PS__":
                    mode = "ps"
                    ps_missing = {p for p in unique_pkgs if not out[p]["pids"]}
                elif line.startswith("__PR_PID__\t"):
                    parts = line.split("\t", 2)
                    if len(parts) == 3 and parts[1] in out:
                        pids = [
                            int(tok)
                            for tok in parts[2].split()
                            if _is_ascii_digits(tok) and int(tok) > 0
                        ]
                        if pids:
                            out[parts[1]]["pids"] = sorted(set(pids))
                elif line.startswith("__PR_STAT_B__\t"):
                    cur_pkg = line.split("\t", 1)[1]
                    buf = []
                    mode = "stat"
                elif line.startswith("__PR_MEM_B__\t"):
                    cur_pkg = line.split("\t", 1)[1]
                    buf = []
                    mode = "mem"

        ps_hits = _parse_ps_pids(ps_lines, ps_missing) if (ps_lines and ps_missing) else {}

        # B3: Never treat unvisited clones as confirmed dead after a partial timeout or shell error in phase 1.
        recovered_pkgs: set[str] = set()
        if (res.timed_out or not res.ok) and not phase1_done:
            unconfirmed = [p for p in unique_pkgs if not out[p]["pids"] and p not in ps_hits]
            if unconfirmed:
                fb_pids, fb_complete = self._get_pids_batch_shell_status(unconfirmed)
                for pkg in unconfirmed:
                    found_pids = fb_pids.get(pkg) or []
                    if found_pids:
                        out[pkg]["pids"] = found_pids
                        recovered_pkgs.add(pkg)
                    elif not fb_complete:
                        out.pop(pkg, None)

        if ps_hits or recovered_pkgs:
            fallback_stat_pids: list[int] = []
            for pkg, pids in ps_hits.items():
                sorted_pids = sorted(set(pids))
                out[pkg]["pids"] = sorted_pids
                if include_stat and sorted_pids:
                    fallback_stat_pids.append(sorted_pids[0])
            for pkg in recovered_pkgs:
                if include_stat and out[pkg]["pids"] and out[pkg]["stat"] is None:
                    fallback_stat_pids.append(out[pkg]["pids"][0])
            if fallback_stat_pids:
                fb_stats = self.read_proc_stats_batch(fallback_stat_pids)
                for pkg in set(ps_hits) | recovered_pkgs:
                    if pkg in out and out[pkg]["pids"] and out[pkg]["stat"] is None:
                        out[pkg]["stat"] = fb_stats.get(out[pkg]["pids"][0])
            if want_mem and self.can_force_stop and not res.timed_out:
                for pkg in ps_hits:
                    if pkg in want_mem and pkg in out:
                        out[pkg]["meminfo"] = self.get_meminfo(pkg)

        return out


class RootBackend(PrivilegeBackend):
    """Android Root backend (`su -c ...`, `magisk su -c ...`, or AOSP `su 0 sh -c ...`), full UID 0 privileges."""

    def __init__(
        self,
        su_path: Optional[str] = "su",
        *,
        su_mode: Optional[str] = None,
    ) -> None:
        resolved = _resolve_su_binary(su_path)
        fallback = su_path.strip() if isinstance(su_path, str) and su_path.strip() else "su"
        self._su_path = resolved or fallback
        if su_mode in ("dash_c", "magisk_su_c", "aosp_uid0"):
            self._su_mode = su_mode
        elif _is_magisk_applet(self._su_path):
            self._su_mode = "magisk_su_c"
        else:
            self._su_mode = "dash_c"

    @property
    def su_path(self) -> str:
        return self._su_path

    @property
    def su_mode(self) -> str:
        return self._su_mode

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

    def _su_argv(self, cmd: str) -> list[str]:
        if _is_effective_root():
            return ["sh", "-c", cmd]
        if self._su_mode == "magisk_su_c":
            return [self._su_path, "su", "-c", cmd]
        if self._su_mode == "aosp_uid0":
            return [self._su_path, "0", "sh", "-c", cmd]
        return [self._su_path, "-c", cmd]

    def run_shell(self, cmd: str, timeout: float = 10.0) -> CommandResult:
        argv = self._su_argv(cmd)
        clean_env = None if argv[0] == "sh" else _sanitized_system_env(self._su_path)
        res = _call_exec_argv(argv, timeout=timeout, env=clean_env)
        if (
            not res.ok
            and argv[0] != "sh"
            and self._su_mode == "dash_c"
            and not res.timed_out
            and res.returncode != 127
            and _is_su_dash_c_syntax_error(res)
        ):
            res_uid0 = _call_exec_argv(
                [self._su_path, "0", "sh", "-c", cmd],
                timeout=timeout,
                env=clean_env,
            )
            if (
                not res_uid0.timed_out
                and res_uid0.returncode != 127
                and not _is_su_dash_c_syntax_error(res_uid0)
            ):
                self._su_mode = "aosp_uid0"
                return res_uid0
        return res

    def read_file(self, path: str) -> Optional[str]:
        """Read a UTF-8 text file directly when already effective UID 0, else via shell."""
        safe_path = _validate_path_arg(path)
        if _is_effective_root():
            try:
                return Path(safe_path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
        return super().read_file(safe_path)

    def write_file(
        self,
        path: str,
        content: str,
        world_readable: bool = False,
    ) -> bool:
        """Write UTF-8 *content* to *path* as UID 0 (`0600` default; best-effort `0644` if `world_readable`)."""
        safe_path = _validate_file_target_path(path)
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        if _is_effective_root():
            res = self.write_bytes_stdin(safe_path, content.encode("utf-8"))
            if not res.ok:
                return False
            if world_readable:
                try:
                    os.chmod(safe_path, 0o644)
                except OSError:
                    pass
            return True
        return super().write_file(safe_path, content, world_readable=world_readable)

    def write_bytes_stdin(
        self,
        remote_path: str,
        data: bytes,
        timeout: float = 20.0,
    ) -> CommandResult:
        """Atomically write *data* via a sibling temp file with exact byte-count verification."""
        safe_path = _validate_file_target_path(remote_path)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        raw = bytes(data)
        nonce = f"{os.getpid()}.{threading.get_ident()}.{os.urandom(4).hex()}"
        tmp_path = f"{safe_path}.tmp.{nonce}"

        if _is_effective_root():
            target_p = Path(safe_path)
            tmp_p = Path(tmp_path)
            fd: Optional[int] = None
            try:
                if str(target_p.parent) not in ("", ".", "/"):
                    target_p.parent.mkdir(parents=True, exist_ok=True)
                flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
                fd = os.open(tmp_p, flags, 0o600)
                handle = os.fdopen(fd, "wb")
                fd = None
                with handle:
                    handle.write(raw)
                    handle.flush()
                    try:
                        os.fsync(handle.fileno())
                    except OSError:
                        pass
                os.replace(tmp_p, target_p)
                return CommandResult(returncode=0, stdout="", stderr="", timed_out=False)
            except OSError as exc:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                try:
                    tmp_p.unlink(missing_ok=True)
                except OSError:
                    pass
                return CommandResult(returncode=1, stdout="", stderr=str(exc), timed_out=False)

        parent = posixpath.dirname(safe_path)
        q_tmp = shlex.quote(tmp_path)
        q_dst = shlex.quote(safe_path)
        mk_prefix = (
            f"mkdir -p {shlex.quote(parent)} && "
            if parent and parent not in ("/", ".")
            else ""
        )
        expected_len = len(raw)
        cmd = (
            f"umask 077; {mk_prefix}"
            f"if cat > {q_tmp} "
            f'&& [ "$(wc -c < {q_tmp} | tr -d \' \\t\\r\\n\')" = "{expected_len}" ] '
            f"&& mv -f {q_tmp} {q_dst}; then :; "
            f'else rc=$?; [ "$rc" = 0 ] && rc=1; rm -f {q_tmp}; exit $rc; fi'
        )
        argv = self._su_argv(cmd)
        clean_env = None if argv[0] == "sh" else _sanitized_system_env(self._su_path)
        res = _call_exec_argv_stdin(argv, raw, timeout=timeout, env=clean_env)
        if (
            not res.ok
            and argv[0] != "sh"
            and self._su_mode == "dash_c"
            and not res.timed_out
            and res.returncode != 127
            and _is_su_dash_c_syntax_error(res)
        ):
            res_uid0 = _call_exec_argv_stdin(
                [self._su_path, "0", "sh", "-c", cmd],
                raw,
                timeout=timeout,
                env=clean_env,
            )
            if (
                not res_uid0.timed_out
                and res_uid0.returncode != 127
                and not _is_su_dash_c_syntax_error(res_uid0)
            ):
                self._su_mode = "aosp_uid0"
                res = res_uid0
            elif res_uid0.timed_out:
                self.run_shell(f"rm -f {q_tmp}", timeout=3.0)
                return res_uid0
        if res.timed_out:
            self.run_shell(f"rm -f {q_tmp}", timeout=3.0)
        return res

    def get_resumed_activity(self) -> str:
        return self._get_resumed_activity_filtered()

    def get_pids_batch(self, packages: Sequence[str]) -> dict[str, list[int]]:
        return self._get_pids_batch_shell(packages)

    def read_proc_stats_batch(self, pids: Sequence[int]) -> dict[int, Optional[str]]:
        if _is_effective_root():
            return super().read_proc_stats_batch(pids)
        return self._read_proc_stats_batch_shell(pids)

    def sample_processes_batch(
        self,
        packages: Sequence[str],
        *,
        meminfo_packages: Optional[Sequence[str]] = None,
        include_meminfo: bool = True,
        include_stat: bool = True,
    ) -> dict[str, dict[str, Any]]:
        return self._sample_processes_batch_shell(
            packages,
            meminfo_packages=meminfo_packages,
            include_meminfo=include_meminfo,
            include_stat=include_stat,
        )

    def capture_screencap_png(self) -> Optional[bytes]:
        argv = self._su_argv("screencap -p")
        clean_env = None if argv[0] == "sh" else _sanitized_system_env(self._su_path)
        rc, stdout, _stderr, timed_out = _call_exec_argv_bytes(argv, timeout=15.0, env=clean_env)
        if not timed_out and rc == 0 and stdout.startswith(_PNG_SIGNATURE):
            return stdout
        if timed_out or rc == 127:
            return None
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
        # `rish` execs `/system/bin/app_process` even when installed under `$PREFIX/bin/rish`.
        clean_env = _sanitized_system_env(self._rish_path, ensure_android_vars=True, force=True)
        return _call_exec_argv([self._rish_path, "-c", cmd], timeout=timeout, env=clean_env)

    def get_resumed_activity(self) -> str:
        return self._get_resumed_activity_filtered()

    def get_pids_batch(self, packages: Sequence[str]) -> dict[str, list[int]]:
        return self._get_pids_batch_shell(packages)

    def read_proc_stats_batch(self, pids: Sequence[int]) -> dict[int, Optional[str]]:
        return self._read_proc_stats_batch_shell(pids)

    def sample_processes_batch(
        self,
        packages: Sequence[str],
        *,
        meminfo_packages: Optional[Sequence[str]] = None,
        include_meminfo: bool = True,
        include_stat: bool = True,
    ) -> dict[str, dict[str, Any]]:
        return self._sample_processes_batch_shell(
            packages,
            meminfo_packages=meminfo_packages,
            include_meminfo=include_meminfo,
            include_stat=include_stat,
        )

    def capture_screencap_png(self) -> Optional[bytes]:
        clean_env = _sanitized_system_env(self._rish_path, ensure_android_vars=True, force=True)
        rc, stdout, _stderr, timed_out = _call_exec_argv_bytes(
            [self._rish_path, "-c", "screencap -p"],
            timeout=15.0,
            env=clean_env,
        )
        if not timed_out and rc == 0 and stdout.startswith(_PNG_SIGNATURE):
            return stdout
        if timed_out or rc == 127:
            return None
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

    def get_resumed_activity(self) -> str:
        return self._get_resumed_activity_filtered()

    def get_pids_batch(self, packages: Sequence[str]) -> dict[str, list[int]]:
        return self._get_pids_batch_shell(packages)

    def read_proc_stats_batch(self, pids: Sequence[int]) -> dict[int, Optional[str]]:
        return self._read_proc_stats_batch_shell(pids)

    def sample_processes_batch(
        self,
        packages: Sequence[str],
        *,
        meminfo_packages: Optional[Sequence[str]] = None,
        include_meminfo: bool = True,
        include_stat: bool = True,
    ) -> dict[str, dict[str, Any]]:
        return self._sample_processes_batch_shell(
            packages,
            meminfo_packages=meminfo_packages,
            include_meminfo=include_meminfo,
            include_stat=include_stat,
        )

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
    def termux_am_path(self) -> str:
        return self._termux_am_path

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
            return Path(safe_path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def path_exists(self, path: str) -> bool:
        safe_path = _validate_path_arg(path)
        try:
            return os.path.exists(safe_path)
        except OSError:
            return False

    def write_file(
        self,
        path: str,
        content: str,
        world_readable: bool = False,
    ) -> bool:
        safe_path = _validate_path_arg(path)
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        try:
            target = Path(safe_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            if world_readable:
                try:
                    os.chmod(target, 0o644)
                except OSError:
                    pass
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
        except shutil.SameFileError:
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
            try:
                tokens = shlex.split(args)
            except ValueError as exc:
                return CommandResult(
                    returncode=1,
                    stdout="",
                    stderr=f"Invalid intent command syntax: {exc}",
                    timed_out=False,
                )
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

        if tokens[0] != "am":
            direct_res = _normalize_intent_result(_call_exec_argv(tokens, timeout=10.0))
            if not direct_res.ok and _is_unknown_clear_task_option(direct_res):
                stripped, changed = _strip_clear_task_flags(tokens)
                if changed:
                    LOGGER.warning(
                        "%s rejected --activity-new-task/--activity-clear-task; retrying without task-restart flags.",
                        tokens[0],
                    )
                    return _normalize_intent_result(_call_exec_argv(stripped, timeout=10.0))
            return direct_res

        rest = tokens[1:]
        has_target = any(tok in ("-p", "-n") for tok in rest)
        intent_uri: Optional[str] = None
        for idx, tok in enumerate(rest):
            if tok == "-d" and idx + 1 < len(rest):
                intent_uri = rest[idx + 1]
                break

        def _canon(bin_path: str) -> str:
            resolved = shutil.which(bin_path) if ("/" not in bin_path and "\\" not in bin_path) else bin_path
            target = resolved or bin_path
            try:
                return os.path.realpath(target)
            except OSError:
                return target

        seen_bins: set[str] = set()
        attempts: list[tuple[str, list[str], Optional[dict[str, str]], bool]] = []

        def _add_attempt(
            label: str,
            bin_path: str,
            argv: list[str],
            *,
            ensure_android: bool = False,
            retry_socket: bool = False,
        ) -> None:
            key = _canon(bin_path)
            if key in seen_bins:
                return
            seen_bins.add(key)
            env = _sanitized_system_env(bin_path, ensure_android_vars=ensure_android)
            attempts.append((label, argv, env, retry_socket))

        # 1. Primary `termux-am` (retry once briefly on transient socket contention)
        _add_attempt(
            self._termux_am_path,
            self._termux_am_path,
            [self._termux_am_path, *rest],
            retry_socket=True,
        )
        # Direct `/system/bin/am start` and `/system/bin/cmd activity start-activity`
        # default to UserHandle.USER_CURRENT (-2), which fails with
        # `SecurityException: INTERACT_ACROSS_USERS_FULL` under unprivileged Termux UIDs
        # unless `--user <current_android_user>` is explicitly supplied.
        sys_rest = list(rest)
        if sys_rest and sys_rest[0] == "start" and "--user" not in sys_rest:
            android_user = str(getattr(os, "getuid", lambda: 0)() // 100000)
            sys_rest = ["start", "--user", android_user, *sys_rest[1:]]
        # 2. `$PREFIX/bin/am` if distinct from `termux-am` (e.g. Java `app_process` termux-am pkg)
        which_am = shutil.which("am")
        if which_am:
            is_sys_am = not _is_inside_termux_prefix(which_am)
            _add_attempt(
                which_am,
                which_am,
                [which_am, *(sys_rest if is_sys_am else rest)],
                ensure_android=is_sys_am,
            )
        # 3. `/system/bin/am` with clean Android env (`LD_PRELOAD`/`LD_LIBRARY_PATH` stripped)
        _add_attempt("/system/bin/am", "/system/bin/am", ["/system/bin/am", *sys_rest], ensure_android=True)
        # 4. `/system/bin/cmd activity start-activity` when subcommand is `start`
        if sys_rest and sys_rest[0] == "start":
            _add_attempt(
                "/system/bin/cmd",
                "/system/bin/cmd",
                ["/system/bin/cmd", "activity", "start-activity", *sys_rest[1:]],
                ensure_android=True,
            )
        # 5. `termux-open-url` / `termux-open` ONLY when no `-p`/`-n` target (preserves clone isolation)
        if not has_target and intent_uri:
            for opener in ("termux-open-url", "termux-open"):
                opener_bin = shutil.which(opener)
                if opener_bin:
                    _add_attempt(opener, opener_bin, [opener_bin, intent_uri])

        primary_res: Optional[CommandResult] = None
        primary_socket_err = False
        saw_bal_err = False
        failure_parts: list[str] = []

        for idx, (label, argv, clean_env, retry_socket) in enumerate(attempts):
            res = _normalize_intent_result(_call_exec_argv(argv, timeout=10.0, env=clean_env))
            if res.ok:
                return res
            if retry_socket and not res.timed_out:
                combined_low = f"{res.stderr}\n{res.stdout}".lower()
                if "could not connect to socket" in combined_low:
                    primary_socket_err = True
                    time.sleep(0.25)
                    retry_res = _normalize_intent_result(
                        _call_exec_argv(argv, timeout=10.0, env=clean_env)
                    )
                    if retry_res.ok:
                        return retry_res
                    res = retry_res

            if not res.ok and _is_unknown_clear_task_option(res):
                stripped_argv, changed = _strip_clear_task_flags(argv)
                if changed:
                    LOGGER.warning(
                        "%s rejected --activity-new-task/--activity-clear-task; retrying without task-restart flags.",
                        label,
                    )
                    retry_plain = _normalize_intent_result(
                        _call_exec_argv(stripped_argv, timeout=10.0, env=clean_env)
                    )
                    if retry_plain.ok:
                        return retry_plain
                    if retry_socket and not retry_plain.timed_out:
                        if "could not connect to socket" in f"{retry_plain.stderr}\n{retry_plain.stdout}".lower():
                            primary_socket_err = True
                            time.sleep(0.25)
                            retry_plain_sock = _normalize_intent_result(
                                _call_exec_argv(stripped_argv, timeout=10.0, env=clean_env)
                            )
                            if retry_plain_sock.ok:
                                return retry_plain_sock
                            retry_plain = retry_plain_sock
                    res = retry_plain

            res_low = f"{res.stderr}\n{res.stdout}".lower()
            if _has_bal_denial_text(res_low):
                saw_bal_err = True
            raw_detail = (
                (res.stderr or "").strip()
                or (res.stdout or "").strip()
                or f"exit {res.returncode}"
            )
            detail = raw_detail.splitlines()[0]
            if idx == 0:
                primary_res = res
                if "could not connect to socket" in res_low:
                    primary_socket_err = True
                failure_parts.append(f"{label}: {detail}")
            elif res.returncode != 127:
                failure_parts.append(f"{label}: {detail}")

        assert primary_res is not None
        if len(failure_parts) == 1 and primary_res.returncode == 127:
            combined_err = primary_res.stderr or failure_parts[0]
        else:
            combined_err = "; ".join(failure_parts)
        if primary_socket_err:
            combined_err += (
                " (Hint: keep F-Droid/GitHub Termux awake with wake-lock, "
                "or enable Root/Shizuku/ADB `127.0.0.1:5555`.)"
            )
        if saw_bal_err and "SYSTEM_ALERT_WINDOW" not in combined_err:
            combined_err += f" ({_AM_BAL_HINT})"
        return CommandResult(
            returncode=primary_res.returncode if primary_res.returncode != 0 else 1,
            stdout=primary_res.stdout,
            stderr=combined_err,
            timed_out=primary_res.timed_out,
        )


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
        max_history: Optional[int] = None,
    ) -> None:
        if max_history is not None:
            if isinstance(max_history, bool) or not isinstance(max_history, int) or max_history < 0:
                raise ValueError(f"max_history must be a non-negative integer or None, got {max_history!r}")
        self._max_history = max_history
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
        self._logcat_lines: Union[list[str], deque[str]] = (
            deque(maxlen=max_history) if max_history is not None else []
        )
        self._files: dict[str, str] = {}
        self._binary_files: dict[str, bytes] = {}
        self._dirs: set[str] = set()
        self._mock_screen_png: Optional[bytes] = (
            bytes(mock_screen_png) if mock_screen_png is not None else None
        )
        self._command_history: Union[list[str], deque[str]] = (
            deque(maxlen=max_history) if max_history is not None else []
        )
        self._launched_intents: Union[list[list[str]], deque[list[str]]] = (
            deque(maxlen=max_history) if max_history is not None else []
        )
        self._force_stopped_packages: Union[list[str], deque[str]] = (
            deque(maxlen=max_history) if max_history is not None else []
        )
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

    def write_file(
        self,
        path: str,
        content: str,
        world_readable: bool = False,
    ) -> bool:
        del world_readable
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
                return self._start_intent_impl(stripped, record_history=False)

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
                try:
                    rest = shlex.split(stripped[len("settings put global ") :])
                except ValueError as exc:
                    return CommandResult(returncode=1, stdout="", stderr=f"Invalid shell syntax: {exc}")
                if len(rest) == 2:
                    self._applied_settings[rest[0]] = rest[1]
                    return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("settings get global "):
                key = stripped[len("settings get global ") :].strip().strip("'\"")
                val = self._applied_settings.get(key, "null")
                return CommandResult(returncode=0, stdout=f"{val}\n", stderr="")

            if stripped.startswith("settings put secure "):
                try:
                    rest = shlex.split(stripped[len("settings put secure ") :])
                except ValueError as exc:
                    return CommandResult(returncode=1, stdout="", stderr=f"Invalid shell syntax: {exc}")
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

            # Handle compound `clean_package_cache` command (`find <dirs> -mindepth 1 ... || rm -rf ...`)
            if "find " in stripped and "-mindepth 1" in stripped and "-exec rm -rf" in stripped:
                find_m = re.search(r"\bfind\s+(.+?)\s+-mindepth\s+1\b", stripped)
                if find_m:
                    try:
                        dir_tokens = shlex.split(find_m.group(1))
                    except ValueError as exc:
                        return CommandResult(returncode=1, stdout="", stderr=f"Invalid shell syntax: {exc}")
                    for dtok in dir_tokens:
                        prefix = self._normalize_mock_path(dtok).rstrip("/") + "/"
                        if self._is_appdata_denied(prefix):
                            return CommandResult(returncode=1, stdout="", stderr="Permission denied")
                        for k in [k for k in self._files if k.startswith(prefix)]:
                            del self._files[k]
                        for k in [k for k in self._binary_files if k.startswith(prefix)]:
                            del self._binary_files[k]
                        for d in [d for d in self._dirs if d.startswith(prefix)]:
                            self._dirs.discard(d)
                    return CommandResult(returncode=0, stdout="", stderr="")

            # Handle writing ClientAppSettings.json via compound mkdir/printf BEFORE simple `mkdir `
            if "ClientAppSettings.json" in stripped:
                path_m = re.search(r"(/[^\s'\";&|<>]+/ClientAppSettings\.json)", stripped)
                if path_m:
                    norm_target = self._normalize_mock_path(path_m.group(1))
                    if self._is_appdata_denied(norm_target):
                        return CommandResult(returncode=1, stdout="", stderr="Permission denied")
                    parent = posixpath.dirname(norm_target)
                    if parent and parent not in ("/", "."):
                        self._record_dir_chain(parent)
                return CommandResult(returncode=0, stdout="", stderr="")

            if stripped.startswith("mkdir ") and not any(op in stripped for op in ("&&", "||", ";", "|", ">")):
                try:
                    tokens = shlex.split(stripped)[1:]
                except ValueError as exc:
                    return CommandResult(returncode=1, stdout="", stderr=f"Invalid shell syntax: {exc}")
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
                try:
                    tokens = shlex.split(test_part.strip())
                except ValueError as exc:
                    return CommandResult(returncode=1, stdout="", stderr=f"Invalid shell syntax: {exc}")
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
                try:
                    tokens = shlex.split(stripped)
                except ValueError as exc:
                    return CommandResult(returncode=1, stdout="", stderr=f"Invalid shell syntax: {exc}")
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
                try:
                    tokens = shlex.split(stripped)[1:]
                except ValueError as exc:
                    return CommandResult(returncode=1, stdout="", stderr=f"Invalid shell syntax: {exc}")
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
                    if len(parts) == 4 and _is_ascii_digits(parts[2]):
                        stat = self.read_proc_stat(int(parts[2]))
                        if stat is not None:
                            return CommandResult(returncode=0, stdout=stat, stderr="")
                return CommandResult(returncode=1, stdout="", stderr=f"No such file: {path}")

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

    def _start_intent_impl(
        self, args: Union[Sequence[str], str], *, record_history: bool
    ) -> CommandResult:
        if isinstance(args, str):
            try:
                tokens = shlex.split(args)
            except ValueError as exc:
                return CommandResult(
                    returncode=1,
                    stdout="",
                    stderr=f"Invalid intent command syntax: {exc}",
                    timed_out=False,
                )
        else:
            tokens = list(args)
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
            if record_history:
                self._command_history.append(shlex.join(tokens))
            if target_pkg:
                self.spawn_process(target_pkg, make_resumed=True)

        return CommandResult(returncode=0, stdout=f"Starting: Intent {{ {shlex.join(tokens)} }}\n", stderr="")

    def start_intent(self, args: Union[Sequence[str], str]) -> CommandResult:
        return self._start_intent_impl(args, record_history=True)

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
            if isinstance(self._logcat_lines, deque):
                start = max(0, len(self._logcat_lines) - count)
                return "\n".join(islice(self._logcat_lines, start, None)) + "\n"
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


def _adb_state_is_device(stdout: str) -> bool:
    return any(line.strip() == "device" for line in (stdout or "").splitlines())


def _detect_environment_details(
    adb_serial: Optional[str] = None,
    rish_path: Optional[str] = None,
    su_path: Optional[str] = None,
    *,
    probe: bool = True,
    short_circuit: bool = False,
) -> tuple[EnvironmentReport, Optional[str], list[str]]:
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
    is_android = (
        is_termux
        or os.path.exists("/system/build.prop")
        or os.path.exists("/system/bin/app_process")
        or os.path.exists("/system/bin/app_process64")
        or os.path.isdir("/data/data")
        or bool(os.environ.get("ANDROID_ROOT") or os.environ.get("ANDROID_DATA"))
        or "android" in platform.release().lower()
    )

    playstore_warning: Optional[str] = None
    notes: list[str] = []
    if is_termux and termux_apk_release and "PLAY" in termux_apk_release.upper():
        playstore_warning = (
            "Termux Play Store release detected; F-Droid / GitHub release is recommended for full compatibility."
        )
        notes.append(playstore_warning)

    is_effective_root = _is_effective_root()

    explicit_su = su_path.strip() if isinstance(su_path, str) else ""
    resolved_su_raw = _resolve_su_binary(su_path)
    resolved_rish_raw = _resolve_rish_binary(rish_path)
    resolved_adb = _resolve_adb_binary()
    resolved_termux_am = shutil.which("termux-am")
    resolved_wakelock = shutil.which("termux-wake-lock")

    if resolved_su_raw and explicit_su and explicit_su != "su":
        has_su = bool(
            _su_candidate_exists(resolved_su_raw)
            or shutil.which(resolved_su_raw) is not None
            or shutil.which(explicit_su) is not None
        )
    else:
        has_su = resolved_su_raw is not None
    resolved_su = resolved_su_raw if has_su else None
    try:
        rish_is_file = bool(resolved_rish_raw and os.path.isfile(resolved_rish_raw))
    except OSError:
        rish_is_file = False
    has_rish = bool(
        resolved_rish_raw and (rish_is_file or shutil.which(resolved_rish_raw) is not None)
    )
    resolved_rish = resolved_rish_raw if has_rish else None
    has_adb = resolved_adb is not None
    has_termux_am = resolved_termux_am is not None
    has_termux_wake_lock = resolved_wakelock is not None

    binaries: dict[str, Optional[str]] = {
        "su": resolved_su,
        "rish": resolved_rish,
        "adb": resolved_adb,
        "termux-am": resolved_termux_am,
        "termux-wake-lock": resolved_wakelock,
    }

    root_available = is_effective_root
    winning_su_mode: Optional[str] = None
    shizuku_available = False
    adb_available = False
    online_serials: list[str] = []

    if probe:
        if not root_available and has_su and is_android and resolved_su:
            probe_candidates: list[str] = [resolved_su]
            for extra in _iter_su_candidates(su_path):
                if extra not in probe_candidates:
                    probe_candidates.append(extra)

            saw_real_su = False
            saw_stub_missing = False
            for cand in probe_candidates:
                ok, mode, su_res = _probe_su_candidate(cand, timeout=2.5)
                if ok:
                    root_available = True
                    winning_su_mode = mode
                    binaries["su"] = cand
                    break
                combined_low = f"{su_res.stdout}\n{su_res.stderr}".lower()
                if (
                    _TERMUX_SU_STUB_MARKER in combined_low
                    or _TERMUX_TSU_MISSING_MARKER in combined_low
                ) and (
                    _is_termux_su_stub(cand) or _is_inside_termux_prefix(cand)
                ):
                    saw_stub_missing = True
                else:
                    saw_real_su = True

            if not root_available:
                if saw_stub_missing and not saw_real_su:
                    has_su = False
                    binaries["su"] = None
                    notes.append(
                        "Only Termux's `su` wrapper stub was found (`No su program found`); "
                        "no real root binary is active. On Cloud Phone, enable the R/ROOT toggle "
                        "and reboot the instance, or use Shizuku / local ADB (`127.0.0.1:5555`)."
                    )
                else:
                    notes.append("`su` binary exists but root access was denied or inactive.")

        if has_rish and resolved_rish and not (short_circuit and root_available):
            rish_env = _sanitized_system_env(
                resolved_rish,
                ensure_android_vars=is_android,
                force=True,
            )
            rish_res = _call_exec_argv([resolved_rish, "-c", "id"], timeout=2.5, env=rish_env)
            shizuku_available = rish_res.ok and (
                bool(_UID2000_RE.search(rish_res.stdout)) or bool(_UID0_RE.search(rish_res.stdout))
            )
            if not shizuku_available:
                notes.append("`rish` found but Shizuku daemon is not responding.")

        if has_adb and resolved_adb and not (short_circuit and (root_available or shizuku_available)):
            target_serial = adb_serial.strip() if adb_serial and adb_serial.strip() else None
            argv = [resolved_adb]
            if target_serial:
                argv.extend(["-s", target_serial])
            argv.append("get-state")
            adb_res = _exec_argv(argv, timeout=5.0)
            adb_available = adb_res.ok and _adb_state_is_device(adb_res.stdout)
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
                    adb_available = adb_res.ok and _adb_state_is_device(adb_res.stdout)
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
                    notes.append(
                        "`adb` binary found, no ready device detected"
                        + (" (try `adb connect 127.0.0.1:5555` for local/wireless ADB)." if is_termux else ".")
                    )

        if is_termux and has_termux_am and not (root_available or shizuku_available or adb_available):
            files_root = (
                posixpath.dirname(termux_prefix.rstrip("/"))
                if termux_prefix and "com.termux" in termux_prefix
                else "/data/data/com.termux/files"
            )
            sock_path = f"{files_root}/apps/com.termux/termux-am/am.sock"
            try:
                sock_exists = os.path.exists(sock_path)
            except OSError:
                sock_exists = False
            if not sock_exists:
                notes.append(
                    "`termux-am` socket (`am.sock`) was not found; intent launches will fall back "
                    "to `/system/bin/am` or `/system/bin/cmd` if socket connection fails."
                )

    if root_available:
        recommended_mode = BackendMode.ROOT.value
    elif shizuku_available:
        recommended_mode = BackendMode.SHIZUKU.value
    elif adb_available or (not is_termux and bool(online_serials)):
        recommended_mode = BackendMode.ADB.value
    elif is_termux and has_termux_am:
        recommended_mode = BackendMode.TERMUX_BASIC.value
        if is_android:
            notes.append(
                'Running in `termux_basic` mode: grant Termux "Display over other apps" '
                "(SYSTEM_ALERT_WINDOW) in Android Settings so Android 10+ allows background "
                "auto-rejoin after launch #1 (or enable Root, Shizuku, or ADB)."
            )
    else:
        recommended_mode = BackendMode.MOCK.value
        notes.append(
            "No usable Android privilege backend (su/rish/adb/termux-am) ready; use `--mock` for simulation."
            if (has_su or has_rish or has_adb or has_termux_am)
            else "No Android privilege binary (su/rish/adb/termux-am) found; use `--mock` for simulation."
        )

    report = EnvironmentReport(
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
    return report, winning_su_mode, online_serials


def detect_environment(
    adb_serial: Optional[str] = None,
    rish_path: Optional[str] = None,
    *,
    su_path: Optional[str] = None,
    probe: bool = True,
    short_circuit: bool = False,
) -> EnvironmentReport:
    """Inspect OS, Termux status, binaries (`su`, `rish`, `adb`, `termux-am`), and recommend mode."""
    report, _su_mode, _serials = _detect_environment_details(
        adb_serial=adb_serial,
        rish_path=rish_path,
        su_path=su_path,
        probe=probe,
        short_circuit=short_circuit,
    )
    return report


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
    resolved_su_mode: Optional[str] = None
    resolved_adb_path: Optional[str] = None
    resolved_adb_serial: Optional[str] = adb_serial
    resolved_termux_am_path: Optional[str] = None

    if raw == BackendMode.AUTO.value:
        env, winning_su_mode, online_serials = _detect_environment_details(
            adb_serial=adb_serial,
            rish_path=rish_path,
            su_path=su_path,
            probe=True,
            short_circuit=True,
        )
        chosen = env.recommended_mode
        if chosen == BackendMode.MOCK.value and not allow_mock_on_auto:
            raise BackendUnavailableError(
                "No live Android privilege backend detected (su, rish, adb, or termux-am). "
                "Run with `--mock` for simulation or configure ADB/Shizuku/Root."
            )
        if (
            chosen == BackendMode.ADB.value
            and not env.adb_available
            and not (adb_serial and adb_serial.strip())
        ):
            if len(online_serials) == 1:
                resolved_adb_serial = online_serials[0]
            else:
                serial_list = ", ".join(online_serials) if online_serials else "none"
                raise BackendUnavailableError(
                    f"Multiple ADB devices detected ({serial_list}); pass `--adb-serial <serial>` "
                    "to select a target device."
                )
        raw = chosen
        if chosen == BackendMode.ROOT.value:
            if env.binaries.get("su"):
                resolved_su_path = str(env.binaries["su"])
            resolved_su_mode = winning_su_mode
        if chosen == BackendMode.ADB.value and env.binaries.get("adb"):
            resolved_adb_path = str(env.binaries["adb"])
        if chosen == BackendMode.TERMUX_BASIC.value and env.binaries.get("termux-am"):
            resolved_termux_am_path = str(env.binaries["termux-am"])

    if raw == BackendMode.ROOT.value:
        su_bin = _resolve_su_binary(resolved_su_path) or resolved_su_path or "su"
        return RootBackend(su_path=su_bin, su_mode=resolved_su_mode)
    if raw == BackendMode.SHIZUKU.value:
        return ShizukuBackend(rish_path=rish_path)
    if raw == BackendMode.ADB.value:
        adb_bin = resolved_adb_path or _resolve_adb_binary() or "adb"
        return AdbBackend(serial=resolved_adb_serial, adb_path=adb_bin)
    if raw == BackendMode.TERMUX_BASIC.value:
        return TermuxNonRootBackend(termux_am_path=resolved_termux_am_path or "termux-am")
    if raw == BackendMode.MOCK.value:
        return MockBackend(**mock_kwargs)

    raise ValueError(f"Unsupported backend mode: {mode!r}")
