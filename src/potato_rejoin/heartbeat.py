"""Executor Workspace file and HTTP heartbeat store for Potato Rejoin."""

from __future__ import annotations

from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass, field
import json
from pathlib import Path
import posixpath
import shlex
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence

from .models import AccountProfile, DetectionEvent, HeartbeatPayload

DEFAULT_HEARTBEAT_FILENAME = "potato_heartbeat.json"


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

    data = json.loads(cleaned)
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
    local_path = None if file_reader is not None else Path(target_str)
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
            else:
                assert local_path is not None
                if not local_path.exists():
                    return HeartbeatReadResult(
                        ok=False,
                        payload=None,
                        path=target_str,
                        missing=True,
                        error=f"Heartbeat file not found: {target_str}",
                    )
                stat_res = local_path.stat()
                last_mtime = float(stat_res.st_mtime)
                raw_text = local_path.read_text(encoding="utf-8", errors="replace")

            payload = parse_heartbeat_json(
                raw_text,
                source="workspace_file",
                received_at=read_time,
                fallback_ts=last_mtime,
            )
            return HeartbeatReadResult(
                ok=True,
                payload=payload,
                path=target_str,
                file_mtime=last_mtime,
            )
        except FileNotFoundError:
            return HeartbeatReadResult(
                ok=False,
                payload=None,
                path=target_str,
                missing=True,
                error=f"Heartbeat file not found: {target_str}",
            )
        except (json.JSONDecodeError, ValueError, OSError) as exc:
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
        if hasattr(effective_backend, "_files"):
            effective_reader = getattr(effective_backend, "read_file", None)
        elif ws_str.startswith("/") or not Path(ws_str).exists():
            effective_reader = getattr(effective_backend, "read_file", None)

    # 1. MockBackend virtual filesystem (supports multiple per-UserId JSON files without shell glob)
    if effective_backend is not None and hasattr(effective_backend, "_files"):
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
                if not (fname.startswith("potato_heartbeat") and fname.endswith(".json")):
                    continue
                if norm_key == norm_ws or posixpath.dirname(norm_key) == norm_ws:
                    matched.append(norm_key)
            return sorted(set(matched)), effective_reader or getattr(
                effective_backend, "read_file", None
            )

    # 2. Local filesystem (host tests, Termux direct storage access, or non-virtual paths)
    if effective_reader is None:
        ws_path = Path(ws_str)
        try:
            if ws_path.is_file():
                if (
                    ws_path.name.startswith("potato_heartbeat")
                    and ws_path.suffix.lower() == ".json"
                ):
                    return [str(ws_path)], None
                return [], None
            if ws_path.is_dir():
                matched_local = [
                    str(p)
                    for p in sorted(ws_path.glob("potato_heartbeat*.json"))
                    if p.is_file()
                ]
                return matched_local, None
        except OSError:
            return [], None
        return [], None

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
            if not (fname.startswith("potato_heartbeat") and fname.endswith(".json")):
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
    if timeout_sec < 0:
        raise ValueError("timeout_sec must be >= 0")

    current = time.time() if now is None else float(now)
    ts = float(payload.timestamp)
    if ts <= 0.0:
        return False, None

    raw_age = current - ts
    age_sec = max(0.0, raw_age)
    return raw_age <= float(timeout_sec), age_sec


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
    return (float(payload.timestamp), float(payload.received_at or 0.0))


@dataclass
class _AccountHeartbeatBucket:
    latest_http: Optional[HeartbeatPayload] = None
    latest_file: Optional[HeartbeatPayload] = None
    pending_events: deque[DetectionEvent] = field(default_factory=lambda: deque(maxlen=100))
    recent_events: deque[DetectionEvent] = field(default_factory=lambda: deque(maxlen=100))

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

    def __init__(self, accounts: Optional[Sequence[AccountProfile]] = None) -> None:
        self._lock = threading.RLock()
        self._buckets: dict[str, _AccountHeartbeatBucket] = {}
        self._global_events: deque[DetectionEvent] = deque(maxlen=200)
        self._pkg_to_account: dict[str, str] = {}
        self._uid_to_account: dict[int, str] = {}
        self._uname_to_account: dict[str, str] = {}
        if accounts:
            self.register_accounts(accounts)

    def register_account(self, account: AccountProfile) -> None:
        """Register an ``AccountProfile`` so package/userId/username map to its ``account.id``."""
        with self._lock:
            self._buckets.setdefault(account.id, _AccountHeartbeatBucket())
            if account.package_name:
                self._pkg_to_account[account.package_name] = account.id
            if account.user_id is not None and account.user_id > 0:
                self._uid_to_account[int(account.user_id)] = account.id
            if account.username and account.username.strip():
                self._uname_to_account[account.username.strip().lower()] = account.id

    def register_accounts(self, accounts: Sequence[AccountProfile]) -> None:
        """Register multiple ``AccountProfile`` instances."""
        with self._lock:
            for account in accounts:
                self.register_account(account)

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
        keys: list[str] = []
        for candidate in (
            account_id.strip() if account_id and account_id.strip() else None,
            package_name.strip() if package_name and package_name.strip() else None,
            self._pkg_to_account.get(package_name.strip()) if package_name and package_name.strip() else None,
            self._uid_to_account.get(int(user_id)) if user_id is not None and user_id > 0 else None,
            self._uname_to_account.get(username.strip().lower()) if username and username.strip() else None,
            f"user:{int(user_id)}" if user_id is not None and user_id > 0 else None,
            f"username:{username.strip().lower()}" if username and username.strip() else None,
        ):
            if candidate and candidate not in keys:
                keys.append(candidate)
        return keys

    def record_heartbeat(self, payload: HeartbeatPayload) -> str:
        """Store a heartbeat payload (HTTP or workspace file) under its resolved account key."""
        with self._lock:
            now = time.time()
            if payload.received_at is None:
                payload.received_at = now
            key = self._resolve_key(
                account_id=payload.account_id,
                package_name=payload.package_name,
                user_id=payload.user_id,
                username=payload.username,
            )
            if not payload.account_id and key in self._buckets:
                payload.account_id = key

            bucket = self._buckets.setdefault(key, _AccountHeartbeatBucket())
            src = (payload.source or "").lower()
            if "file" in src:
                bucket.latest_file = payload
            else:
                bucket.latest_http = payload
            return key

    def record_event(self, event: DetectionEvent) -> str:
        """Record an immediate Lua or watchdog ``DetectionEvent``."""
        with self._lock:
            if event.timestamp <= 0.0:
                event.timestamp = time.time()
            details = event.details if isinstance(event.details, Mapping) else {}
            user_id = details.get("user_id") or details.get("userId")
            username = details.get("username")
            uid_int = int(user_id) if isinstance(user_id, int) and not isinstance(user_id, bool) else None
            uname_str = str(username) if isinstance(username, str) else None

            key = self._resolve_key(
                account_id=event.account_id,
                package_name=event.package_name,
                user_id=uid_int,
                username=uname_str,
            )
            if not event.account_id and key in self._buckets:
                event.account_id = key

            bucket = self._buckets.setdefault(key, _AccountHeartbeatBucket())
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
            candidates.sort(key=_heartbeat_sort_key, reverse=True)
            return candidates[0]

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
            candidates.sort(key=_heartbeat_sort_key, reverse=True)
            return candidates[0]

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
            candidates.sort(key=_heartbeat_sort_key, reverse=True)
            return candidates[0]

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
            read_res = read_workspace_heartbeat(
                account.executor_workspace,
                now=current,
                file_reader=file_reader,
            )
            if read_res.ok and read_res.payload is not None:
                with self._lock:
                    mapped_uid_acc = (
                        self._uid_to_account.get(int(read_res.payload.user_id))
                        if read_res.payload.user_id is not None and read_res.payload.user_id > 0
                        else None
                    )
                    mapped_uname_acc = (
                        self._uname_to_account.get(read_res.payload.username.strip().lower())
                        if read_res.payload.username and read_res.payload.username.strip()
                        else None
                    )
                belongs_to_other = (
                    (mapped_uid_acc is not None and mapped_uid_acc != account.id)
                    or (mapped_uname_acc is not None and mapped_uname_acc != account.id)
                )
                if not belongs_to_other:
                    if not read_res.payload.account_id:
                        read_res.payload.account_id = account.id
                    if not read_res.payload.package_name:
                        read_res.payload.package_name = account.package_name
                self.record_heartbeat(read_res.payload)
            elif read_res.malformed:
                file_read_error = read_res.error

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
