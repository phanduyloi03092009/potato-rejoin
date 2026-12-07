"""Executor Workspace file and HTTP heartbeat store for Potato Rejoin."""

from __future__ import annotations

from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass, field, replace
import json
import math
import os
from pathlib import Path
import posixpath
import shlex
import stat as stat_mod
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence

from .models import (
    AccountProfile,
    DetectionEvent,
    HeartbeatPayload,
    _coerce_optional_int,
    _normalize_epoch_seconds,
)

DEFAULT_HEARTBEAT_FILENAME = "potato_heartbeat.json"

_LOCAL_HB_CACHE_MAX = 256
_LOCAL_HB_CACHE_LOCK = threading.Lock()
_LOCAL_HB_CACHE: dict[str, tuple[int, int, int, int, float, HeartbeatPayload]] = {}


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant in heartbeat: {token!r}")


def _coerce_event_user_id(details: Mapping[str, Any]) -> Optional[int]:
    """Extract a positive integer Roblox userId from event details (handles float/str, rejects bool/non-finite)."""
    raw_uid = details.get("user_id")
    if raw_uid is None:
        raw_uid = details.get("userId")
    if raw_uid is None or isinstance(raw_uid, bool):
        return None
    try:
        if isinstance(raw_uid, str):
            stripped = raw_uid.strip()
            if not stripped:
                return None
            if "." in stripped:
                fval = float(stripped)
                parsed = int(fval) if math.isfinite(fval) and fval.is_integer() else None
            else:
                parsed = _coerce_optional_int(stripped)
        elif isinstance(raw_uid, float):
            parsed = _coerce_optional_int(raw_uid) if math.isfinite(raw_uid) and raw_uid.is_integer() else None
        else:
            parsed = _coerce_optional_int(raw_uid)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if (parsed is not None and parsed > 0) else None


def _is_scoped_workspace_path(workspace: str, package_name: str) -> bool:
    if not workspace or not package_name:
        return False
    norm = workspace.replace("\\", "/").lower()
    return f"/android/data/{package_name.strip().lower()}/" in norm


def _normalize_workspace_key(workspace: Optional[str]) -> Optional[str]:
    raw = (workspace or "").strip().replace("\\", "/")
    if not raw:
        return None
    stripped = raw.rstrip("/")
    return stripped or "/"


def _is_mock_backend(backend: Any) -> bool:
    return hasattr(backend, "_files")


def _is_adb_backend(backend: Any) -> bool:
    return getattr(backend, "name", None) == "adb" or type(backend).__name__ == "AdbBackend"


def _evict_local_hb_cache(cache_key: str) -> None:
    with _LOCAL_HB_CACHE_LOCK:
        _LOCAL_HB_CACHE.pop(cache_key, None)


def _scan_local_workspace_heartbeats(ws_str: str) -> list[str]:
    """Scan a local workspace path with minimal syscalls; raises OSError if inaccessible."""
    st = os.stat(ws_str)
    if stat_mod.S_ISREG(st.st_mode):
        base = os.path.basename(ws_str)
        if base.startswith("potato_heartbeat") and base.lower().endswith(".json"):
            with open(ws_str, "rb"):
                pass
            return [ws_str]
        return []
    if stat_mod.S_ISDIR(st.st_mode):
        matched: list[str] = []
        with os.scandir(ws_str) as entries:
            for entry in entries:
                name = entry.name
                if name.startswith("potato_heartbeat") and name.lower().endswith(".json"):
                    try:
                        if entry.is_file():
                            matched.append(entry.path)
                    except OSError:
                        continue
        matched.sort()
        return matched
    return []


@dataclass(frozen=True)
class HeartbeatReadResult:
    """Outcome of reading and parsing an executor Workspace heartbeat file."""

    ok: bool
    payload: Optional[HeartbeatPayload]
    path: str
    file_mtime: Optional[float] = None
    error: Optional[str] = None
    malformed: bool = False
    missing: bool = False


@dataclass(frozen=True)
class HeartbeatEvaluation:
    """Evaluated freshness, identity consistency, and Lua error state for an account."""

    status: str  # "healthy" | "stale" | "mismatch" | "error_reported" | "missing"
    healthy: bool
    age_sec: Optional[float]
    payload: Optional[HeartbeatPayload]
    mismatch_reason: Optional[str] = None
    error_code: Optional[int] = None
    error_message: Optional[str] = None
    file_read_error: Optional[str] = None


def resolve_heartbeat_path(
    workspace_or_file: str | Path,
    filename: str = DEFAULT_HEARTBEAT_FILENAME,
) -> str:
    """Resolve a workspace directory or explicit JSON file path to a heartbeat path string.

    Preserves POSIX forward-slash formatting when given an Android path starting with ``/``
    so Windows hosts talking over ADB/Shizuku never mangle Android paths with backslashes.
    """
    if isinstance(workspace_or_file, Path):
        if workspace_or_file.suffix.lower() == ".json":
            return str(workspace_or_file)
        return str(workspace_or_file / filename)

    raw = str(workspace_or_file).strip()
    if not raw:
        raise ValueError("workspace_or_file must not be empty")
    if raw.lower().endswith(".json"):
        return raw
    if raw.startswith("/"):
        return f"{raw.rstrip('/')}/{filename}"
    return str(Path(raw) / filename)


def parse_heartbeat_json(
    raw_text: str,
    *,
    source: str = "workspace_file",
    received_at: Optional[float] = None,
    fallback_ts: Optional[float] = None,
) -> HeartbeatPayload:
    """Parse raw JSON text into a ``HeartbeatPayload``, rejecting non-object payloads."""
    cleaned = raw_text.replace("\x00", "").lstrip("\ufeff").strip()
    if not cleaned:
        raise ValueError("Heartbeat JSON is empty")

    data = json.loads(cleaned, parse_constant=_reject_non_finite_json)
    if not isinstance(data, Mapping):
        raise ValueError(f"Expected JSON object for heartbeat, got {type(data).__name__}")

    payload = HeartbeatPayload.from_dict(data, source=source, received_at=received_at)
    if (
        "timestamp" not in data
        and "ts" not in data
        and payload.timestamp == 0.0
        and fallback_ts is not None
    ):
        payload.timestamp = float(fallback_ts)
    return payload


def read_workspace_heartbeat(
    workspace_or_file: str | Path,
    *,
    filename: str = DEFAULT_HEARTBEAT_FILENAME,
    retries: int = 3,
    retry_delay_sec: float = 0.05,
    now: Optional[float] = None,
    file_reader: Optional[Callable[[str], Optional[str]]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> HeartbeatReadResult:
    """Read and parse ``<workspace>/potato_heartbeat.json`` with partial-write retry tolerance.

    When *file_reader* is provided (e.g., ``backend.read_file``), it is used instead of local
    filesystem I/O so ADB/Shizuku/Root backends can read Android Workspace paths seamlessly.
    """
    if retries < 0:
        raise ValueError("retries must be >= 0")

    target_str = resolve_heartbeat_path(workspace_or_file, filename=filename)
    cache_key = os.path.abspath(target_str) if file_reader is None else ""
    last_error: Optional[str] = None
    last_mtime: Optional[float] = None

    for attempt in range(retries + 1):
        read_time = time.time() if now is None else float(now)
        try:
            if file_reader is not None:
                raw_text = file_reader(target_str)
                if raw_text is None:
                    return HeartbeatReadResult(
                        ok=False,
                        payload=None,
                        path=target_str,
                        missing=True,
                        error=f"Heartbeat file not readable or missing: {target_str}",
                    )
                payload = parse_heartbeat_json(
                    raw_text,
                    source="workspace_file",
                    received_at=read_time,
                    fallback_ts=None,
                )
                return HeartbeatReadResult(
                    ok=True,
                    payload=payload,
                    path=target_str,
                    file_mtime=None,
                )

            stat_res = os.stat(target_str)
            mtime_ns = stat_res.st_mtime_ns
            ctime_ns = stat_res.st_ctime_ns
            size = stat_res.st_size
            ino = stat_res.st_ino
            last_mtime = float(stat_res.st_mtime)

            with _LOCAL_HB_CACHE_LOCK:
                cached = _LOCAL_HB_CACHE.get(cache_key)
                if (
                    cached is not None
                    and cached[0] == mtime_ns
                    and cached[1] == ctime_ns
                    and cached[2] == size
                    and cached[3] == ino
                ):
                    del _LOCAL_HB_CACHE[cache_key]
                    _LOCAL_HB_CACHE[cache_key] = cached
                    return HeartbeatReadResult(
                        ok=True,
                        payload=replace(cached[5], received_at=read_time),
                        path=target_str,
                        file_mtime=cached[4],
                    )

            with open(target_str, "rb") as handle:
                fstat_before = os.fstat(handle.fileno())
                raw_bytes = handle.read()
                fstat_after = os.fstat(handle.fileno())

            last_mtime = float(fstat_after.st_mtime)
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            payload = parse_heartbeat_json(
                raw_text,
                source="workspace_file",
                received_at=read_time,
                fallback_ts=last_mtime,
            )
            before_key = (
                fstat_before.st_mtime_ns,
                fstat_before.st_ctime_ns,
                fstat_before.st_size,
                fstat_before.st_ino,
            )
            after_key = (
                fstat_after.st_mtime_ns,
                fstat_after.st_ctime_ns,
                fstat_after.st_size,
                fstat_after.st_ino,
            )
            if before_key == after_key and len(raw_bytes) == fstat_before.st_size:
                snapshot_payload = replace(payload)
                with _LOCAL_HB_CACHE_LOCK:
                    _LOCAL_HB_CACHE.pop(cache_key, None)
                    if len(_LOCAL_HB_CACHE) >= _LOCAL_HB_CACHE_MAX:
                        oldest_key = next(iter(_LOCAL_HB_CACHE))
                        del _LOCAL_HB_CACHE[oldest_key]
                    _LOCAL_HB_CACHE[cache_key] = (
                        after_key[0],
                        after_key[1],
                        after_key[2],
                        after_key[3],
                        last_mtime,
                        snapshot_payload,
                    )
            return HeartbeatReadResult(
                ok=True,
                payload=payload,
                path=target_str,
                file_mtime=last_mtime,
            )
        except FileNotFoundError:
            if cache_key:
                _evict_local_hb_cache(cache_key)
            return HeartbeatReadResult(
                ok=False,
                payload=None,
                path=target_str,
                missing=True,
                error=f"Heartbeat file not found: {target_str}",
            )
        except PermissionError as exc:
            if cache_key:
                _evict_local_hb_cache(cache_key)
            last_error = str(exc)
            break
        except (json.JSONDecodeError, ValueError, OverflowError, OSError) as exc:
            if cache_key:
                _evict_local_hb_cache(cache_key)
            last_error = str(exc)
            if attempt < retries and retry_delay_sec > 0:
                sleep_fn(retry_delay_sec)

    return HeartbeatReadResult(
        ok=False,
        payload=None,
        path=target_str,
        file_mtime=last_mtime,
        malformed=True,
        error=f"Malformed or unreadable heartbeat after {retries + 1} attempts: {last_error}",
    )


def _discover_workspace_heartbeat_files(
    workspace_dir: str | Path,
    *,
    file_reader: Optional[Callable[[str], Optional[str]]] = None,
    backend: Optional[Any] = None,
) -> tuple[list[str], Optional[Callable[[str], Optional[str]]]]:
    """Locate ``potato_heartbeat*.json`` files across local FS, ``MockBackend``, or shell backends."""
    if isinstance(workspace_dir, Path):
        ws_str = str(workspace_dir)
    else:
        ws_str = str(workspace_dir).strip()
        if not ws_str:
            raise ValueError("workspace_dir must not be empty")

    effective_backend = backend
    if effective_backend is None and file_reader is not None:
        owner = getattr(file_reader, "__self__", None)
        if owner is not None and (hasattr(owner, "_files") or hasattr(owner, "run_shell")):
            effective_backend = owner

    effective_reader = file_reader
    if effective_reader is None and effective_backend is not None:
        if _is_mock_backend(effective_backend) or _is_adb_backend(effective_backend):
            effective_reader = getattr(effective_backend, "read_file", None)

    # 1. MockBackend virtual filesystem (supports multiple per-UserId JSON files without shell glob)
    if effective_backend is not None and _is_mock_backend(effective_backend):
        virtual_files = getattr(effective_backend, "_files", None)
        if isinstance(virtual_files, Mapping):
            norm_ws = posixpath.normpath(ws_str)
            matched: list[str] = []
            backend_lock = getattr(effective_backend, "_lock", None)
            with backend_lock if backend_lock is not None else nullcontext():
                keys_snapshot = list(virtual_files.keys())
            for raw_key in keys_snapshot:
                norm_key = posixpath.normpath(str(raw_key))
                fname = posixpath.basename(norm_key)
                if not (fname.startswith("potato_heartbeat") and fname.lower().endswith(".json")):
                    continue
                if norm_key == norm_ws or posixpath.dirname(norm_key) == norm_ws:
                    matched.append(norm_key)
            return sorted(set(matched)), effective_reader or getattr(
                effective_backend, "read_file", None
            )

    # 2. Local filesystem (host tests, Termux direct storage access for `/...` paths on non-Mock/non-ADB)
    if effective_reader is None:
        try:
            matched_local = _scan_local_workspace_heartbeats(ws_str)
            if matched_local:
                return matched_local, None
            # Android 11+ FUSE without MANAGE_EXTERNAL_STORAGE can return 0 entries with no OSError;
            # fall back to privileged shell `ls -1` when a Root/Shizuku backend is available.
            geteuid = getattr(os, "geteuid", None)
            is_effective_root = callable(geteuid) and geteuid() == 0
            if (
                ws_str.startswith("/")
                and effective_backend is not None
                and bool(getattr(effective_backend, "can_force_stop", False))
                and not is_effective_root
            ):
                effective_reader = getattr(effective_backend, "read_file", None)
            else:
                return matched_local, None
        except OSError:
            if effective_backend is None:
                return [], None
            effective_reader = getattr(effective_backend, "read_file", None)

    # 3. Root / Shizuku / ADB backend via shell `ls -1 <workspace>/potato_heartbeat*.json`
    if effective_backend is not None and callable(getattr(effective_backend, "run_shell", None)):
        ws_clean = ws_str.rstrip("/") or "/"
        if ws_clean.lower().endswith(".json") and posixpath.basename(ws_clean).startswith(
            "potato_heartbeat"
        ):
            return [ws_clean], effective_reader
        try:
            res = effective_backend.run_shell(
                f"ls -1 {shlex.quote(ws_clean)}/potato_heartbeat*.json 2>/dev/null"
            )
        except Exception:
            return [], effective_reader

        stdout = getattr(res, "stdout", "") or ""
        matched_remote: list[str] = []
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            lower = line.lower()
            if "no such file" in lower or "cannot access" in lower:
                continue
            fname = posixpath.basename(line)
            if not (fname.startswith("potato_heartbeat") and fname.lower().endswith(".json")):
                continue
            full_path = line if line.startswith("/") else f"{ws_clean}/{fname}"
            matched_remote.append(full_path)
        return sorted(set(matched_remote)), effective_reader

    # 4. Plain custom callable file_reader without backend -> fall back to default filename
    return [resolve_heartbeat_path(ws_str)], effective_reader


def read_all_workspace_heartbeats(
    workspace_dir: str | Path,
    *,
    retries: int = 1,
    retry_delay_sec: float = 0.02,
    now: Optional[float] = None,
    file_reader: Optional[Callable[[str], Optional[str]]] = None,
    backend: Optional[Any] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> list[HeartbeatReadResult]:
    """Discover and parse all ``potato_heartbeat*.json`` files in an executor Workspace."""
    if retries < 0:
        raise ValueError("retries must be >= 0")

    matched_paths, effective_reader = _discover_workspace_heartbeat_files(
        workspace_dir,
        file_reader=file_reader,
        backend=backend,
    )
    fallback_reader: Optional[Callable[[str], Optional[str]]] = None
    if (
        effective_reader is None
        and backend is not None
        and not _is_mock_backend(backend)
        and not _is_adb_backend(backend)
    ):
        cand_reader = getattr(backend, "read_file", None)
        if callable(cand_reader):
            fallback_reader = cand_reader

    results: list[HeartbeatReadResult] = []
    for path_str in matched_paths:
        read_res = read_workspace_heartbeat(
            path_str,
            retries=retries,
            retry_delay_sec=retry_delay_sec,
            now=now,
            file_reader=effective_reader,
            sleep_fn=sleep_fn,
        )
        if not read_res.ok and not read_res.missing and fallback_reader is not None:
            try:
                with open(path_str, "rb"):
                    pass
            except OSError:
                read_res = read_workspace_heartbeat(
                    path_str,
                    retries=retries,
                    retry_delay_sec=retry_delay_sec,
                    now=now,
                    file_reader=fallback_reader,
                    sleep_fn=sleep_fn,
                )
        if not read_res.missing:
            results.append(read_res)
    return results


def check_heartbeat_freshness(
    payload: HeartbeatPayload,
    timeout_sec: float,
    *,
    now: Optional[float] = None,
) -> tuple[bool, Optional[float]]:
    """Validate ``now - ts <= timeout_sec`` and return ``(is_fresh, age_sec)``."""
    timeout_val = float(timeout_sec)
    if not math.isfinite(timeout_val) or timeout_val < 0.0:
        raise ValueError("timeout_sec must be finite and >= 0")

    current = time.time() if now is None else float(now)
    ts = float(payload.timestamp)
    if not math.isfinite(current) or not math.isfinite(ts) or ts <= 0.0:
        return False, None
    ts = float(_normalize_epoch_seconds(ts) or 0.0)

    raw_age = current - ts
    age_sec = max(0.0, raw_age)
    return raw_age <= timeout_val, age_sec


def validate_heartbeat_identity(
    payload: HeartbeatPayload,
    *,
    expected_place_id: Optional[int] = None,
    expected_user_id: Optional[int] = None,
    expected_username: Optional[str] = None,
) -> Optional[str]:
    """Return a human-readable mismatch reason if payload identity conflicts with expectations."""
    if (
        expected_user_id is not None
        and expected_user_id > 0
        and payload.user_id is not None
        and payload.user_id != expected_user_id
    ):
        return f"userId mismatch: expected {expected_user_id}, got {payload.user_id}"

    if (
        expected_place_id is not None
        and expected_place_id > 0
        and payload.place_id is not None
        and payload.place_id != expected_place_id
    ):
        return f"placeId mismatch: expected {expected_place_id}, got {payload.place_id}"

    if (
        expected_username
        and expected_username.strip()
        and payload.username
        and payload.username.strip()
        and payload.username.strip().lower() != expected_username.strip().lower()
    ):
        return f"username mismatch: expected {expected_username!r}, got {payload.username!r}"

    return None


def _heartbeat_sort_key(payload: HeartbeatPayload) -> tuple[float, float]:
    ts = float(payload.timestamp)
    recv = float(payload.received_at or 0.0)
    return (
        ts if math.isfinite(ts) else float("-inf"),
        recv if math.isfinite(recv) else float("-inf"),
    )


@dataclass
class _AccountHeartbeatBucket:
    latest_http: Optional[HeartbeatPayload] = None
    latest_file: Optional[HeartbeatPayload] = None
    pending_events: deque[DetectionEvent] = field(default_factory=lambda: deque(maxlen=100))
    recent_events: deque[DetectionEvent] = field(default_factory=lambda: deque(maxlen=100))
    last_seq: int = 0

    def latest(self) -> Optional[HeartbeatPayload]:
        if self.latest_http is None:
            return self.latest_file
        if self.latest_file is None:
            return self.latest_http
        return (
            self.latest_http
            if _heartbeat_sort_key(self.latest_http) >= _heartbeat_sort_key(self.latest_file)
            else self.latest_file
        )


class HeartbeatStore:
    """Thread-safe store tracking HTTP heartbeats, Workspace file heartbeats, and Lua error events."""

    def __init__(
        self,
        accounts: Optional[Sequence[AccountProfile]] = None,
        *,
        max_buckets: int = 128,
    ) -> None:
        if isinstance(max_buckets, bool) or not isinstance(max_buckets, int) or max_buckets < 0:
            raise ValueError(f"max_buckets must be a non-negative integer, got {max_buckets!r}")
        self._lock = threading.RLock()
        self._max_buckets = max_buckets
        self._touch_seq = 0
        self._registered_accounts: set[str] = set()
        self._enabled_accounts: set[str] = set()
        self._account_workspaces: dict[str, Optional[str]] = {}
        self._account_has_identity: dict[str, bool] = {}
        self._buckets: dict[str, _AccountHeartbeatBucket] = {}
        self._global_events: deque[DetectionEvent] = deque(maxlen=200)
        self._pkg_to_account: dict[str, str] = {}
        self._uid_to_account: dict[int, str] = {}
        self._uname_to_account: dict[str, str] = {}
        if accounts:
            self.register_accounts(accounts)

    def _evict_unregistered_if_needed(self, *, keep_key: Optional[str] = None) -> None:
        while len(self._buckets) > self._max_buckets:
            victim_key: Optional[str] = None
            victim_seq: Optional[int] = None
            for k, bucket in self._buckets.items():
                if k == keep_key or k in self._registered_accounts:
                    continue
                if victim_seq is None or bucket.last_seq < victim_seq:
                    victim_key = k
                    victim_seq = bucket.last_seq
            if victim_key is None:
                break
            del self._buckets[victim_key]

    def _get_or_create_bucket(self, key: str) -> _AccountHeartbeatBucket:
        self._touch_seq += 1
        bucket = self._buckets.get(key)
        if bucket is not None:
            bucket.last_seq = self._touch_seq
            return bucket
        bucket = _AccountHeartbeatBucket(last_seq=self._touch_seq)
        self._buckets[key] = bucket
        self._evict_unregistered_if_needed(keep_key=key)
        return bucket

    def _should_claim_mapping(self, existing_owner: Optional[str], account: AccountProfile) -> bool:
        if existing_owner is None or existing_owner == account.id:
            return True
        if account.enabled:
            return True
        return existing_owner not in self._enabled_accounts

    def _migrate_bucket_locked(self, old_key: str, account_id: str) -> None:
        if not old_key or old_key == account_id or old_key in self._registered_accounts:
            return
        old_bucket = self._buckets.pop(old_key, None)
        if old_bucket is None:
            return
        target = self._get_or_create_bucket(account_id)
        if old_bucket.latest_http is not None:
            if not old_bucket.latest_http.account_id:
                old_bucket.latest_http.account_id = account_id
            if target.latest_http is None or _heartbeat_sort_key(
                old_bucket.latest_http
            ) >= _heartbeat_sort_key(target.latest_http):
                target.latest_http = old_bucket.latest_http
        if old_bucket.latest_file is not None:
            if not old_bucket.latest_file.account_id:
                old_bucket.latest_file.account_id = account_id
            if target.latest_file is None or _heartbeat_sort_key(
                old_bucket.latest_file
            ) >= _heartbeat_sort_key(target.latest_file):
                target.latest_file = old_bucket.latest_file
        for ev in old_bucket.pending_events:
            if not ev.account_id:
                ev.account_id = account_id
            target.pending_events.append(ev)
        existing_recent = {id(e) for e in target.recent_events}
        for ev in old_bucket.recent_events:
            if not ev.account_id:
                ev.account_id = account_id
            if id(ev) not in existing_recent:
                target.recent_events.append(ev)

    def register_account(self, account: AccountProfile) -> None:
        """Register an ``AccountProfile`` so package/userId/username map to its ``account.id``."""
        with self._lock:
            self._registered_accounts.add(account.id)
            if account.enabled:
                self._enabled_accounts.add(account.id)
            else:
                self._enabled_accounts.discard(account.id)
            ws_norm = _normalize_workspace_key(account.executor_workspace)
            self._account_workspaces[account.id] = ws_norm
            valid_uid = (
                int(account.user_id)
                if (
                    account.user_id is not None
                    and not isinstance(account.user_id, bool)
                    and account.user_id > 0
                )
                else None
            )
            self._account_has_identity[account.id] = bool(
                valid_uid is not None
                or (account.username and account.username.strip())
            )
            self._get_or_create_bucket(account.id)
            if account.package_name and self._should_claim_mapping(
                self._pkg_to_account.get(account.package_name), account
            ):
                self._pkg_to_account[account.package_name] = account.id
                self._migrate_bucket_locked(account.package_name, account.id)
            if valid_uid is not None:
                if self._should_claim_mapping(self._uid_to_account.get(valid_uid), account):
                    self._uid_to_account[valid_uid] = account.id
                    self._migrate_bucket_locked(f"user:{valid_uid}", account.id)
            if account.username and account.username.strip():
                uname = account.username.strip().lower()
                if self._should_claim_mapping(self._uname_to_account.get(uname), account):
                    self._uname_to_account[uname] = account.id
                    self._migrate_bucket_locked(f"username:{uname}", account.id)

    def register_accounts(self, accounts: Sequence[AccountProfile]) -> None:
        """Register multiple ``AccountProfile`` instances."""
        with self._lock:
            for account in accounts:
                self.register_account(account)

    def bind_identity_to_account(
        self,
        account_id: str,
        *,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
    ) -> bool:
        """Bind a discovered ``user_id``/``username`` to a registered account and migrate its bucket."""
        with self._lock:
            if account_id not in self._registered_accounts:
                return False
            uid_int = (
                int(user_id)
                if (user_id is not None and not isinstance(user_id, bool) and user_id > 0)
                else None
            )
            uname_clean = username.strip().lower() if (username and username.strip()) else None
            if uid_int is None and uname_clean is None:
                return False

            if uid_int is not None:
                cur_uid_owner = self._uid_to_account.get(uid_int)
                if (
                    cur_uid_owner is not None
                    and cur_uid_owner != account_id
                    and cur_uid_owner in self._enabled_accounts
                ):
                    return False
            if uname_clean is not None:
                cur_uname_owner = self._uname_to_account.get(uname_clean)
                if (
                    cur_uname_owner is not None
                    and cur_uname_owner != account_id
                    and cur_uname_owner in self._enabled_accounts
                ):
                    return False

            migrate_keys: list[str] = []
            if uid_int is not None:
                self._uid_to_account[uid_int] = account_id
                migrate_keys.append(f"user:{uid_int}")
            if uname_clean is not None:
                self._uname_to_account[uname_clean] = account_id
                migrate_keys.append(f"username:{uname_clean}")
            self._account_has_identity[account_id] = True

            self._get_or_create_bucket(account_id)
            for old_key in migrate_keys:
                self._migrate_bucket_locked(old_key, account_id)
            return True

    def get_unmatched_heartbeats(self) -> list[tuple[str, HeartbeatPayload]]:
        """Return ``(bucket_key, latest_payload)`` for unregistered heartbeat buckets."""
        with self._lock:
            items: list[tuple[str, HeartbeatPayload]] = []
            for key, bucket in self._buckets.items():
                if key in self._registered_accounts:
                    continue
                latest = bucket.latest()
                if latest is not None:
                    items.append((key, latest))
            items.sort(key=lambda pair: _heartbeat_sort_key(pair[1]), reverse=True)
            return items

    def get_unmatched_error_events(self) -> list[dict[str, Any]]:
        """Summarize disconnect/error events or error heartbeats sitting in unregistered buckets."""
        with self._lock:
            summaries: list[dict[str, Any]] = []
            for key, bucket in self._buckets.items():
                if key in self._registered_accounts:
                    continue
                pending_errs = [
                    ev
                    for ev in bucket.pending_events
                    if ev.error_code is not None or (ev.message and ev.message.strip())
                ]
                latest_hb = bucket.latest()
                if pending_errs:
                    latest_ev = max(
                        pending_errs,
                        key=lambda e: float(e.timestamp) if math.isfinite(float(e.timestamp)) else 0.0,
                    )
                    details = latest_ev.details if isinstance(latest_ev.details, Mapping) else {}
                    uid_val = _coerce_event_user_id(details)
                    if uid_val is None and latest_hb is not None and latest_hb.user_id:
                        uid_val = int(latest_hb.user_id)
                    uname_val = details.get("username")
                    if not (isinstance(uname_val, str) and uname_val.strip()) and latest_hb is not None:
                        uname_val = latest_hb.username
                    summaries.append(
                        {
                            "key": key,
                            "user_id": uid_val,
                            "username": str(uname_val).strip()
                            if isinstance(uname_val, str) and uname_val.strip()
                            else None,
                            "error_code": latest_ev.error_code,
                            "message": latest_ev.message,
                            "kind": latest_ev.kind,
                            "source": latest_ev.source,
                            "timestamp": float(latest_ev.timestamp),
                            "count": len(pending_errs),
                        }
                    )
                elif latest_hb is not None and (
                    latest_hb.error_code is not None
                    or (latest_hb.error_message and latest_hb.error_message.strip())
                ):
                    summaries.append(
                        {
                            "key": key,
                            "user_id": latest_hb.user_id,
                            "username": latest_hb.username,
                            "error_code": latest_hb.error_code,
                            "message": latest_hb.error_message or "",
                            "kind": "heartbeat_error",
                            "source": latest_hb.source,
                            "timestamp": float(latest_hb.timestamp),
                            "count": 1,
                        }
                    )
            summaries.sort(
                key=lambda item: float(item.get("timestamp") or 0.0),
                reverse=True,
            )
            return summaries

    def _resolve_key(
        self,
        *,
        account_id: Optional[str] = None,
        package_name: Optional[str] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
    ) -> str:
        if account_id and account_id.strip():
            return account_id.strip()
        if package_name and package_name.strip():
            pkg = package_name.strip()
            if pkg in self._pkg_to_account:
                return self._pkg_to_account[pkg]
        if user_id is not None and user_id > 0 and int(user_id) in self._uid_to_account:
            return self._uid_to_account[int(user_id)]
        if username and username.strip():
            uname = username.strip().lower()
            if uname in self._uname_to_account:
                return self._uname_to_account[uname]
        if package_name and package_name.strip():
            return package_name.strip()
        if user_id is not None and user_id > 0:
            return f"user:{int(user_id)}"
        if username and username.strip():
            return f"username:{username.strip().lower()}"
        return "default"

    def _candidate_keys(
        self,
        account_id: Optional[str] = None,
        *,
        package_name: Optional[str] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
    ) -> list[str]:
        acc_clean = account_id.strip() if account_id else ""
        pkg_clean = package_name.strip() if package_name else ""
        uid_int = int(user_id) if user_id is not None and user_id > 0 else None
        uname_clean = username.strip().lower() if username else ""
        keys: list[str] = []
        for candidate in (
            acc_clean or None,
            pkg_clean or None,
            self._pkg_to_account.get(pkg_clean) if pkg_clean else None,
            self._uid_to_account.get(uid_int) if uid_int is not None else None,
            self._uname_to_account.get(uname_clean) if uname_clean else None,
            f"user:{uid_int}" if uid_int is not None else None,
            f"username:{uname_clean}" if uname_clean else None,
        ):
            if candidate and candidate not in keys:
                keys.append(candidate)
        return keys

    def record_heartbeat(self, payload: HeartbeatPayload) -> str:
        """Store a heartbeat payload (HTTP or workspace file) under its resolved account key."""
        with self._lock:
            now = time.time()
            if math.isfinite(float(payload.timestamp)) and float(payload.timestamp) > 1e11:
                payload.timestamp = float(_normalize_epoch_seconds(float(payload.timestamp)) or 0.0)
            if (
                payload.error_timestamp is not None
                and math.isfinite(float(payload.error_timestamp))
                and float(payload.error_timestamp) > 1e11
            ):
                payload.error_timestamp = _normalize_epoch_seconds(float(payload.error_timestamp))
            if payload.received_at is None:
                payload.received_at = now
            key = self._resolve_key(
                account_id=payload.account_id,
                package_name=payload.package_name,
                user_id=payload.user_id,
                username=payload.username,
            )
            if not payload.account_id and key in self._registered_accounts:
                payload.account_id = key

            bucket = self._get_or_create_bucket(key)
            src = (payload.source or "").lower()
            if "file" in src:
                bucket.latest_file = payload
            else:
                bucket.latest_http = payload
            return key

    def record_event(
        self,
        event: DetectionEvent,
        *,
        enqueue_pending: bool = True,
    ) -> str:
        """Record an immediate Lua or watchdog ``DetectionEvent``."""
        with self._lock:
            try:
                ev_ts = float(event.timestamp)
            except (TypeError, ValueError):
                ev_ts = float("nan")
            if not math.isfinite(ev_ts) or ev_ts <= 0.0:
                event.timestamp = time.time()
            elif ev_ts > 1e11:
                event.timestamp = float(_normalize_epoch_seconds(ev_ts) or time.time())
            details = event.details if isinstance(event.details, Mapping) else {}
            username = details.get("username")
            uid_int = _coerce_event_user_id(details)
            uname_str = str(username) if isinstance(username, str) else None

            key = self._resolve_key(
                account_id=event.account_id,
                package_name=event.package_name,
                user_id=uid_int,
                username=uname_str,
            )
            if not event.account_id and key in self._registered_accounts:
                event.account_id = key

            bucket = self._get_or_create_bucket(key)
            if enqueue_pending:
                bucket.pending_events.append(event)
            bucket.recent_events.append(event)
            self._global_events.append(event)
            return key

    def _get_buckets_for(
        self,
        account_id: Optional[str] = None,
        *,
        package_name: Optional[str] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
    ) -> list[_AccountHeartbeatBucket]:
        keys = self._candidate_keys(
            account_id,
            package_name=package_name,
            user_id=user_id,
            username=username,
        )
        return [self._buckets[k] for k in keys if k in self._buckets]

    def get_latest_heartbeat(
        self,
        account_id: Optional[str] = None,
        *,
        package_name: Optional[str] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
    ) -> Optional[HeartbeatPayload]:
        """Return the newest heartbeat across HTTP and Workspace file sources."""
        with self._lock:
            candidates: list[HeartbeatPayload] = []
            for bucket in self._get_buckets_for(
                account_id,
                package_name=package_name,
                user_id=user_id,
                username=username,
            ):
                hb = bucket.latest()
                if hb is not None:
                    candidates.append(hb)
            if not candidates:
                return None
            if len(candidates) == 1:
                return candidates[0]
            return max(candidates, key=_heartbeat_sort_key)

    def get_http_heartbeat(
        self,
        account_id: Optional[str] = None,
        *,
        package_name: Optional[str] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
    ) -> Optional[HeartbeatPayload]:
        """Return the latest HTTP-pushed heartbeat for the account/package."""
        with self._lock:
            candidates = [
                b.latest_http
                for b in self._get_buckets_for(
                    account_id,
                    package_name=package_name,
                    user_id=user_id,
                    username=username,
                )
                if b.latest_http is not None
            ]
            if not candidates:
                return None
            if len(candidates) == 1:
                return candidates[0]
            return max(candidates, key=_heartbeat_sort_key)

    def get_file_heartbeat(
        self,
        account_id: Optional[str] = None,
        *,
        package_name: Optional[str] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
    ) -> Optional[HeartbeatPayload]:
        """Return the latest Workspace file heartbeat for the account/package."""
        with self._lock:
            candidates = [
                b.latest_file
                for b in self._get_buckets_for(
                    account_id,
                    package_name=package_name,
                    user_id=user_id,
                    username=username,
                )
                if b.latest_file is not None
            ]
            if not candidates:
                return None
            if len(candidates) == 1:
                return candidates[0]
            return max(candidates, key=_heartbeat_sort_key)

    def pop_pending_events(
        self,
        account_id: Optional[str] = None,
        *,
        package_name: Optional[str] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
    ) -> list[DetectionEvent]:
        """Consume and return queued unacknowledged ``DetectionEvent``s for an account."""
        with self._lock:
            events: list[DetectionEvent] = []
            for bucket in self._get_buckets_for(
                account_id,
                package_name=package_name,
                user_id=user_id,
                username=username,
            ):
                while bucket.pending_events:
                    events.append(bucket.pending_events.popleft())
            events.sort(key=lambda e: e.timestamp)
            return events

    def get_recent_events(
        self,
        account_id: Optional[str] = None,
        *,
        package_name: Optional[str] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
        limit: int = 50,
    ) -> list[DetectionEvent]:
        """Return recent ``DetectionEvent``s (newest first) without consuming them."""
        if limit <= 0:
            return []
        with self._lock:
            if account_id is None and package_name is None and user_id is None and username is None:
                return list(reversed(self._global_events))[:limit]

            collected: list[DetectionEvent] = []
            seen_ids: set[int] = set()
            for bucket in self._get_buckets_for(
                account_id,
                package_name=package_name,
                user_id=user_id,
                username=username,
            ):
                for ev in bucket.recent_events:
                    obj_id = id(ev)
                    if obj_id not in seen_ids:
                        seen_ids.add(obj_id)
                        collected.append(ev)
            collected.sort(key=lambda e: e.timestamp, reverse=True)
            return collected[:limit]

    def snapshot_accounts(self) -> dict[str, dict[str, Any]]:
        """Return a thread-safe mapping of tracked keys to latest heartbeats and event counts."""
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            for key, bucket in self._buckets.items():
                out[key] = {
                    "latest": bucket.latest(),
                    "latest_http": bucket.latest_http,
                    "latest_file": bucket.latest_file,
                    "pending_event_count": len(bucket.pending_events),
                    "recent_event_count": len(bucket.recent_events),
                }
            return out

    def evaluate_account(
        self,
        account: AccountProfile,
        *,
        now: Optional[float] = None,
        poll_workspace: bool = False,
        file_reader: Optional[Callable[[str], Optional[str]]] = None,
    ) -> HeartbeatEvaluation:
        """Evaluate combined HTTP + Workspace file heartbeat health for an ``AccountProfile``."""
        current = time.time() if now is None else float(now)
        file_read_error: Optional[str] = None

        if poll_workspace and account.executor_workspace:
            read_results = read_all_workspace_heartbeats(
                account.executor_workspace,
                now=current,
                file_reader=file_reader,
            )
            valid_payloads: list[HeartbeatPayload] = []
            for read_res in read_results:
                if read_res.ok and read_res.payload is not None:
                    valid_payloads.append(read_res.payload)
                elif read_res.malformed and file_read_error is None:
                    file_read_error = read_res.error

            valid_payloads.sort(key=_heartbeat_sort_key)
            ws_norm = _normalize_workspace_key(account.executor_workspace)
            acc_uname_lower = (account.username or "").strip().lower()
            is_scoped = _is_scoped_workspace_path(ws_norm or "", account.package_name)
            with self._lock:
                sole_registered = (
                    len(self._registered_accounts) == 0
                    or self._registered_accounts == {account.id}
                )
                other_unbound_sharing = any(
                    aid != account.id
                    and aid in self._enabled_accounts
                    and not self._account_has_identity.get(aid, False)
                    and self._account_workspaces.get(aid) in (ws_norm, None)
                    for aid in self._registered_accounts
                )
                uid_map_snapshot = dict(self._uid_to_account)
                uname_map_snapshot = dict(self._uname_to_account)
                pkg_map_snapshot = dict(self._pkg_to_account)
            safe_single_claim = sole_registered or is_scoped or not other_unbound_sharing

            for candidate in valid_payloads:
                cand_acc_id = (candidate.account_id or "").strip() or None
                cand_pkg = (candidate.package_name or "").strip() or None
                cand_uid = (
                    int(candidate.user_id)
                    if candidate.user_id is not None and candidate.user_id > 0
                    else None
                )
                cand_uname = (
                    candidate.username.strip().lower()
                    if candidate.username and candidate.username.strip()
                    else None
                )
                mapped_pkg_acc = pkg_map_snapshot.get(cand_pkg) if cand_pkg else None
                mapped_uid_acc = uid_map_snapshot.get(cand_uid) if cand_uid is not None else None
                mapped_uname_acc = uname_map_snapshot.get(cand_uname) if cand_uname else None

                belongs_to_other = (
                    (cand_acc_id is not None and cand_acc_id != account.id)
                    or (mapped_pkg_acc is not None and mapped_pkg_acc != account.id)
                    or (cand_pkg is not None and cand_pkg != account.package_name)
                    or (mapped_uid_acc is not None and mapped_uid_acc != account.id)
                    or (mapped_uname_acc is not None and mapped_uname_acc != account.id)
                )
                matches_self = (
                    cand_acc_id == account.id
                    or (cand_pkg is not None and cand_pkg == account.package_name)
                    or (mapped_uid_acc == account.id)
                    or (mapped_uname_acc == account.id)
                    or (
                        account.user_id is not None
                        and account.user_id > 0
                        and cand_uid == int(account.user_id)
                    )
                    or (bool(acc_uname_lower) and cand_uname == acc_uname_lower)
                )
                has_no_user_identity = cand_uid is None and cand_uname is None
                if not belongs_to_other and (
                    matches_self
                    or (safe_single_claim and (has_no_user_identity or len(valid_payloads) == 1))
                ):
                    if not candidate.account_id:
                        candidate.account_id = account.id
                    if not candidate.package_name:
                        candidate.package_name = account.package_name

                existing_file_hb = self.get_file_heartbeat(
                    candidate.account_id,
                    package_name=candidate.package_name,
                    user_id=candidate.user_id,
                    username=candidate.username,
                )
                if (
                    existing_file_hb is not None
                    and math.isfinite(existing_file_hb.timestamp)
                    and math.isfinite(candidate.timestamp)
                    and existing_file_hb.timestamp > 0.0
                    and candidate.timestamp > 0.0
                    and candidate.timestamp < existing_file_hb.timestamp
                ):
                    continue
                self.record_heartbeat(candidate)

        payload = self.get_latest_heartbeat(
            account.id,
            package_name=account.package_name,
            user_id=account.user_id,
            username=account.username,
        )
        if payload is None:
            return HeartbeatEvaluation(
                status="missing",
                healthy=False,
                age_sec=None,
                payload=None,
                file_read_error=file_read_error,
            )

        is_fresh, age_sec = check_heartbeat_freshness(
            payload,
            account.heartbeat_timeout_sec,
            now=current,
        )
        mismatch = validate_heartbeat_identity(
            payload,
            expected_place_id=account.place_id if account.place_id > 0 else None,
            expected_user_id=account.user_id,
            expected_username=account.username,
        )

        if payload.error_code is not None or (payload.error_message and payload.error_message.strip()):
            return HeartbeatEvaluation(
                status="error_reported",
                healthy=False,
                age_sec=age_sec,
                payload=payload,
                mismatch_reason=mismatch,
                error_code=payload.error_code,
                error_message=payload.error_message,
                file_read_error=file_read_error,
            )

        if not is_fresh:
            return HeartbeatEvaluation(
                status="stale",
                healthy=False,
                age_sec=age_sec,
                payload=payload,
                mismatch_reason=mismatch,
                file_read_error=file_read_error,
            )

        if mismatch is not None:
            return HeartbeatEvaluation(
                status="mismatch",
                healthy=False,
                age_sec=age_sec,
                payload=payload,
                mismatch_reason=mismatch,
                file_read_error=file_read_error,
            )

        return HeartbeatEvaluation(
            status="healthy",
            healthy=True,
            age_sec=age_sec,
            payload=payload,
            file_read_error=file_read_error,
        )


__all__ = [
    "DEFAULT_HEARTBEAT_FILENAME",
    "HeartbeatEvaluation",
    "HeartbeatReadResult",
    "HeartbeatStore",
    "check_heartbeat_freshness",
    "parse_heartbeat_json",
    "read_all_workspace_heartbeats",
    "read_workspace_heartbeat",
    "resolve_heartbeat_path",
    "validate_heartbeat_identity",
]
