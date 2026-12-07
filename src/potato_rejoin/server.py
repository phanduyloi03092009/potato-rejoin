"""Stdlib ThreadingHTTPServer for Lua bridge ingestion, control API, and Web Dashboard."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import gzip
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import html
import json
import logging
import math
import re
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import urllib.parse

from .cookie_vault import _is_masked_cookie_placeholder, mask_cookie
from .error_policy import parse_error_code_from_message
from .heartbeat import HeartbeatStore
from .models import (
    AccountProfile,
    AccountRuntimeStatus,
    DetectionEvent,
    HeartbeatPayload,
    ServerConfig,
    to_serializable,
)
from .screen_detector import analyze_roblox_screen

LOGGER = logging.getLogger(__name__)

MAX_REQUEST_BODY_BYTES = 1_048_576
_DRAIN_BODY_MAX_BYTES = 65_536
_GZIP_MIN_BYTES = 1024
_DEFAULT_REQUEST_TIMEOUT_SEC = 15.0
_HTML_CACHE_MAX_ENTRIES = 8
_MAX_ANALYSIS_HEADER_BYTES = 4096
_SCREENCAP_WAIT_TIMEOUT_SEC = 35.0
VALID_CONTROL_ACTIONS = frozenset({"pause", "resume", "rejoin_now", "restore_display"})
VALID_DASHBOARD_ACTIONS = frozenset({"scan_packages", "check_cookies", "deploy_bridge"})
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_ACTION_ALIASES = {
    "pause": "pause",
    "resume": "resume",
    "rejoin_now": "rejoin_now",
    "rejoin": "rejoin_now",
    "restore_display": "restore_display",
}


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _sanitize_json_value(value: Any) -> Any:
    """Recursively replace non-finite floats (NaN/Infinity) with None for RFC 8259 JSON."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_json_value(item) for item in value]
    return value


def _dumps_strict_json(payload: Any, *, ensure_ascii: bool = False) -> str:
    try:
        return json.dumps(
            payload,
            ensure_ascii=ensure_ascii,
            separators=(",", ":"),
            allow_nan=False,
        )
    except ValueError:
        return json.dumps(
            _sanitize_json_value(payload),
            ensure_ascii=ensure_ascii,
            separators=(",", ":"),
            allow_nan=False,
        )


def _mask_cookie_ref(value: Optional[str]) -> Optional[str]:
    """Keep env:/file: references intact; mask raw `.ROBLOSECURITY` cookies idempotently."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.startswith(("env:", "file:")):
        return text
    if _ENV_NAME_RE.match(text) and "WARNING" not in text and "ROBLOSECURITY" not in text:
        return text
    if _is_masked_cookie_placeholder(text):
        return text
    return mask_cookie(text)


def _mask_token_ref(value: Optional[str]) -> Optional[str]:
    """Keep env:/file: references intact; redact raw bot tokens."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.startswith(("env:", "file:")):
        return text
    return "***"


def _mask_webhook_url(url: Optional[str]) -> Optional[str]:
    """Redact Discord webhook secret path token and query string from URLs."""
    if url is None:
        return None
    text = str(url).strip()
    if not text:
        return None
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return "***"
    path = parts.path or ""
    lower_path = path.lower()
    if "/webhooks/" in lower_path:
        idx = lower_path.find("/webhooks/")
        prefix = path[:idx]
        after = path[idx + len("/webhooks/") :]
        segs = [seg for seg in after.split("/") if seg]
        if len(segs) >= 2:
            masked_path = f"{prefix}/webhooks/{segs[0]}/***"
        else:
            masked_path = f"{prefix}/webhooks/***"
    else:
        segs = [seg for seg in path.split("/") if seg]
        if len(segs) >= 2:
            masked_path = "/" + "/".join(segs[:-1]) + "/***"
        elif len(segs) == 1:
            masked_path = "/***"
        else:
            masked_path = ""
    masked_query = "***" if parts.query else ""
    netloc = parts.netloc.rsplit("@", 1)[1] if "@" in parts.netloc else parts.netloc
    return urllib.parse.urlunsplit((parts.scheme, netloc, masked_path, masked_query, ""))


def _sanitize_config_block(block: dict[str, Any]) -> None:
    if block.get("auth_token"):
        block["auth_token"] = "***"

    srv = block.get("server")
    if isinstance(srv, dict) and srv.get("auth_token"):
        srv["auth_token"] = "***"

    wh = block.get("webhook")
    if isinstance(wh, dict) and wh.get("url"):
        wh["url"] = _mask_webhook_url(str(wh["url"]))

    db = block.get("discord_bot")
    if isinstance(db, dict) and db.get("bot_token_env_or_ref"):
        db["bot_token_env_or_ref"] = _mask_token_ref(str(db["bot_token_env_or_ref"]))

    accounts = block.get("accounts")
    if isinstance(accounts, list):
        for acc in accounts:
            if isinstance(acc, dict) and acc.get("cookie_env_or_ref"):
                acc["cookie_env_or_ref"] = _mask_cookie_ref(str(acc["cookie_env_or_ref"]))


def sanitize_config_for_api(raw_config: Any) -> dict[str, Any]:
    """Return a deep-copied, secret-masked dictionary safe for ``GET /api/config``."""
    serialized = to_serializable(raw_config)
    if not isinstance(serialized, Mapping):
        raise TypeError(
            f"config_provider must return a mapping or config object, got {type(raw_config).__name__}"
        )
    cloned: dict[str, Any] = serialized if isinstance(serialized, dict) else dict(serialized)
    _sanitize_config_block(cloned)
    nested = cloned.get("config")
    if isinstance(nested, dict):
        _sanitize_config_block(nested)
    return cloned


def _sanitize_api_response_block(block: dict[str, Any]) -> None:
    """Recursively mask cookies, bearer tokens, webhook URLs, and bot tokens in API response dicts."""
    if block.get("cookie_env_or_ref"):
        block["cookie_env_or_ref"] = _mask_cookie_ref(str(block["cookie_env_or_ref"]))
    _sanitize_config_block(block)
    for nested_key in ("account", "config", "result"):
        nested = block.get(nested_key)
        if isinstance(nested, dict):
            if nested.get("cookie_env_or_ref"):
                nested["cookie_env_or_ref"] = _mask_cookie_ref(str(nested["cookie_env_or_ref"]))
            _sanitize_config_block(nested)
            if isinstance(nested.get("account"), dict) and nested["account"].get("cookie_env_or_ref"):
                nested["account"]["cookie_env_or_ref"] = _mask_cookie_ref(
                    str(nested["account"]["cookie_env_or_ref"])
                )
            if isinstance(nested.get("config"), dict):
                _sanitize_config_block(nested["config"])
        elif isinstance(nested, list):
            for item in nested:
                if isinstance(item, dict):
                    if item.get("cookie_env_or_ref"):
                        item["cookie_env_or_ref"] = _mask_cookie_ref(str(item["cookie_env_or_ref"]))
                    _sanitize_config_block(item)


@dataclass(frozen=True)
class ControlCommand:
    """Control action queued from POST /api/control for WatchdogEngine."""

    command_id: int
    action: str
    account_id: Optional[str] = None
    package_name: Optional[str] = None
    requested_at: float = 0.0
    params: dict[str, Any] = field(default_factory=dict)


class _ScreencapFlight:
    """Per-flight single-flight result cell shared only with active waiters."""

    __slots__ = ("provider", "done", "result")

    def __init__(self, provider: Any) -> None:
        self.provider = provider
        self.done = False
        self.result: Optional[
            tuple[
                Optional[bytes],
                Optional[tuple[int, str]],
                Optional[dict[str, Any]],
                Optional[str],
            ]
        ] = None


class DashboardState:
    """Thread-safe shared state backing the HTTP API and Web Dashboard."""

    def __init__(
        self,
        *,
        heartbeat_store: Optional[HeartbeatStore] = None,
        accounts: Optional[Sequence[AccountProfile]] = None,
        tool_name: str = "Potato Rejoin",
        backend_mode: str = "auto",
        auth_token: Optional[str] = None,
        status_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        on_control: Optional[Callable[[ControlCommand], None]] = None,
        screencap_provider: Optional[Callable[[], Optional[bytes]]] = None,
        config_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        account_upsert_handler: Optional[Callable[[Mapping[str, Any]], Mapping[str, Any]]] = None,
        account_delete_handler: Optional[Callable[[str], Mapping[str, Any]]] = None,
        action_handler: Optional[Callable[[str, Mapping[str, Any]], Mapping[str, Any]]] = None,
        started_at: Optional[float] = None,
        screencap_cache_ttl_sec: float = 0.0,
    ) -> None:
        self.heartbeat_store = heartbeat_store or HeartbeatStore(accounts)
        if accounts and heartbeat_store is not None:
            self.heartbeat_store.register_accounts(accounts)

        self._lock = threading.RLock()
        self.tool_name = tool_name
        self.backend_mode = backend_mode
        self.auth_token = auth_token.strip() if auth_token and auth_token.strip() else None
        self.status_provider = status_provider
        self.on_control = on_control
        self.screencap_provider = screencap_provider
        self.config_provider = config_provider
        self.account_upsert_handler = account_upsert_handler
        self.account_delete_handler = account_delete_handler
        self.action_handler = action_handler
        self.started_at = time.monotonic() if started_at is None else float(started_at)
        raw_ttl = float(screencap_cache_ttl_sec)
        self.screencap_cache_ttl_sec = raw_ttl if math.isfinite(raw_ttl) and raw_ttl > 0.0 else 0.0

        self._screencap_lock = threading.Lock()
        self._screencap_cond = threading.Condition(self._screencap_lock)
        self._screencap_flight: Optional[_ScreencapFlight] = None
        self._screencap_cache: Optional[
            tuple[
                float,
                Any,
                bytes,
                Optional[dict[str, Any]],
                Optional[str],
            ]
        ] = None

        self._account_statuses: dict[str, AccountRuntimeStatus] = {}
        self._registered_account_ids: set[str] = set()
        self._status_seq = 0
        self._status_touch_seq: dict[str, int] = {}
        self._control_queue: deque[ControlCommand] = deque(maxlen=256)
        self._next_cmd_id = 1

        if accounts:
            for acc in accounts:
                self._registered_account_ids.add(acc.id)
                self._account_statuses[acc.id] = AccountRuntimeStatus(
                    account_id=acc.id,
                    name=acc.name,
                    package_name=acc.package_name,
                    enabled=acc.enabled,
                    place_id=acc.place_id if acc.place_id > 0 else None,
                    job_id=acc.job_id,
                    state="initializing" if acc.enabled else "disabled",
                    updated_at=time.time(),
                )

    def set_backend_mode(self, mode: str) -> None:
        with self._lock:
            self.backend_mode = str(mode)

    def set_tool_name(self, name: str) -> None:
        with self._lock:
            self.tool_name = str(name)

    def _effective_screencap_ttl(self) -> float:
        raw_ttl = self.screencap_cache_ttl_sec
        if not raw_ttl or isinstance(raw_ttl, bool):
            return 0.0
        try:
            ttl = float(raw_ttl)
        except (TypeError, ValueError):
            return 0.0
        return ttl if math.isfinite(ttl) and ttl > 0.0 else 0.0

    def _capture_screencap_and_analysis(
        self,
    ) -> tuple[
        Optional[bytes],
        Optional[tuple[int, str]],
        Optional[dict[str, Any]],
        Optional[str],
    ]:
        """Single-flight screencap capture + PNG analysis with optional TTL cache."""
        provider = self.screencap_provider
        if provider is None:
            with self._screencap_cond:
                self._screencap_cache = None
            return None, (HTTPStatus.NOT_FOUND, "Screencap provider is not configured"), None, None

        with self._screencap_cond:
            while True:
                ttl = self._effective_screencap_ttl()
                if ttl > 0.0:
                    if self._screencap_cache is not None:
                        c_ts, c_prov, c_bytes, c_analysis, c_an_err = self._screencap_cache
                        if c_prov is provider and (time.monotonic() - c_ts) < ttl:
                            return c_bytes, None, c_analysis, c_an_err
                elif self._screencap_cache is not None:
                    self._screencap_cache = None

                active = self._screencap_flight
                if active is not None and active.provider is provider:
                    deadline = time.monotonic() + _SCREENCAP_WAIT_TIMEOUT_SEC
                    while not active.done:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0.0:
                            return (
                                None,
                                (HTTPStatus.GATEWAY_TIMEOUT, "Timed out waiting for in-flight screencap"),
                                None,
                                None,
                            )
                        self._screencap_cond.wait(timeout=remaining)
                    if active.result is not None and self.screencap_provider is provider:
                        return active.result
                    current_provider = self.screencap_provider
                    if current_provider is None:
                        self._screencap_cache = None
                        return None, (HTTPStatus.NOT_FOUND, "Screencap provider is not configured"), None, None
                    provider = current_provider
                    continue

                flight = _ScreencapFlight(provider)
                self._screencap_flight = flight
                break

        png_bytes: Optional[bytes] = None
        capture_err: Optional[tuple[int, str]] = (HTTPStatus.NOT_FOUND, "Screencap unavailable")
        analysis_dict: Optional[dict[str, Any]] = None
        analysis_err: Optional[str] = None
        try:
            try:
                raw = provider()
            except Exception as exc:
                capture_err = (HTTPStatus.NOT_FOUND, f"Screencap unavailable: {exc}")
            else:
                if not raw or not isinstance(raw, (bytes, bytearray, memoryview)):
                    capture_err = (HTTPStatus.NOT_FOUND, "Screencap unavailable")
                else:
                    data = bytes(raw)
                    if not data:
                        capture_err = (HTTPStatus.NOT_FOUND, "Screencap unavailable (empty frame)")
                    else:
                        png_bytes = data
                        capture_err = None
                        try:
                            analysis = analyze_roblox_screen(png_bytes)
                            serialized = to_serializable(analysis)
                            if isinstance(serialized, dict):
                                analysis_dict = serialized
                            else:
                                analysis_err = "Invalid screen analysis result"
                        except Exception as exc:
                            analysis_err = str(exc) or type(exc).__name__
        finally:
            result = (png_bytes, capture_err, analysis_dict, analysis_err)
            with self._screencap_cond:
                flight.result = result
                flight.done = True
                if (
                    png_bytes is not None
                    and capture_err is None
                    and (analysis_dict is not None or analysis_err is not None)
                    and self.screencap_provider is provider
                    and self._effective_screencap_ttl() > 0.0
                ):
                    self._screencap_cache = (
                        time.monotonic(),
                        provider,
                        png_bytes,
                        analysis_dict,
                        analysis_err,
                    )
                elif self._effective_screencap_ttl() <= 0.0 or self.screencap_provider is provider:
                    self._screencap_cache = None
                if self._screencap_flight is flight:
                    self._screencap_flight = None
                self._screencap_cond.notify_all()
        return result

    def _capture_screencap_bytes(self) -> tuple[Optional[bytes], Optional[tuple[int, str]]]:
        """Single-flight screencap capture returning ``(png_bytes, error_tuple)``."""
        png_bytes, err, _analysis, _an_err = self._capture_screencap_and_analysis()
        return png_bytes, err

    def update_account_status(self, status: AccountRuntimeStatus) -> None:
        with self._lock:
            self._account_statuses[status.account_id] = status

    def set_account_statuses(self, statuses: Sequence[AccountRuntimeStatus]) -> None:
        with self._lock:
            self._account_statuses = {st.account_id: st for st in statuses}

    def enqueue_control(
        self,
        action: str,
        *,
        account_id: Optional[str] = None,
        package_name: Optional[str] = None,
        params: Optional[Mapping[str, Any]] = None,
    ) -> ControlCommand:
        with self._lock:
            cmd = ControlCommand(
                command_id=self._next_cmd_id,
                action=action,
                account_id=account_id,
                package_name=package_name,
                requested_at=time.time(),
                params=dict(params) if params else {},
            )
            self._next_cmd_id += 1
            self._control_queue.append(cmd)

            # Update standalone fallback runtime state when applicable so standalone tests
            # immediately reflect pause/resume in GET /api/status even without WatchdogEngine.
            target_status = self._find_status_locked(account_id=account_id, package_name=package_name)
            if target_status is not None:
                if action == "pause":
                    target_status.paused = True
                    target_status.state = "paused"
                    target_status.last_action = "pause"
                    target_status.updated_at = time.time()
                elif action == "resume":
                    target_status.paused = False
                    target_status.halted = False
                    target_status.halt_reason = None
                    if target_status.state in ("paused", "halted"):
                        target_status.state = "monitoring"
                    target_status.last_action = "resume"
                    target_status.updated_at = time.time()
                elif action == "rejoin_now":
                    target_status.last_action = "rejoin_now"
                    target_status.updated_at = time.time()

            callback = self.on_control

        if callback is not None:
            callback(cmd)
        return cmd

    def drain_control_commands(self) -> list[ControlCommand]:
        with self._lock:
            items = list(self._control_queue)
            self._control_queue.clear()
            return items

    def _find_status_locked(
        self,
        *,
        account_id: Optional[str] = None,
        package_name: Optional[str] = None,
    ) -> Optional[AccountRuntimeStatus]:
        if account_id and account_id in self._account_statuses:
            return self._account_statuses[account_id]
        if package_name:
            for st in self._account_statuses.values():
                if st.package_name == package_name:
                    return st
        return None

    def _max_standalone_statuses(self) -> int:
        raw = getattr(self.heartbeat_store, "_max_buckets", 128)
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            return raw
        return 128

    def _evict_unregistered_statuses_locked(self, *, keep_key: Optional[str] = None) -> None:
        cap = self._max_standalone_statuses()
        store_registered = getattr(self.heartbeat_store, "_registered_accounts", ())
        registered = self._registered_account_ids | set(store_registered)
        while len(self._account_statuses) > cap:
            victim_key: Optional[str] = None
            victim_seq: Optional[int] = None
            for k in self._account_statuses:
                if k == keep_key or k in registered:
                    continue
                seq = self._status_touch_seq.get(k, 0)
                if victim_seq is None or seq < victim_seq:
                    victim_seq = seq
                    victim_key = k
            if victim_key is None:
                break
            self._account_statuses.pop(victim_key, None)
            self._status_touch_seq.pop(victim_key, None)

    def _touch_status_locked(self, account_key: str) -> None:
        self._status_seq += 1
        self._status_touch_seq[account_key] = self._status_seq
        self._evict_unregistered_statuses_locked(keep_key=account_key)

    def record_http_heartbeat(self, data: Mapping[str, Any], *, now: Optional[float] = None) -> tuple[str, HeartbeatPayload]:
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts):
            now_ts = time.time()
        clean_data = _sanitize_json_value(dict(data))
        if clean_data.get("timestamp") is None and clean_data.get("ts") is not None:
            clean_data.pop("timestamp", None)
        payload = HeartbeatPayload.from_dict(clean_data, source="http", received_at=now_ts)
        if not math.isfinite(payload.timestamp) or payload.timestamp <= 0.0:
            payload.timestamp = now_ts
        if not math.isfinite(payload.received_at):
            payload.received_at = now_ts
        if payload.fps is not None and not math.isfinite(payload.fps):
            payload.fps = None

        key = self.heartbeat_store.record_heartbeat(payload)
        with self._lock:
            st = self._find_status_locked(
                account_id=payload.account_id or key,
                package_name=payload.package_name,
            )
            if st is None and self.status_provider is None:
                st = AccountRuntimeStatus(
                    account_id=key,
                    name=payload.username or key,
                    package_name=payload.package_name or "unknown",
                    state="running",
                )
                self._account_statuses[key] = st
            if st is not None:
                st.last_heartbeat_ts = (
                    payload.timestamp
                    if math.isfinite(payload.timestamp) and payload.timestamp > 0
                    else now_ts
                )
                st.heartbeat_age_sec = max(0.0, now_ts - st.last_heartbeat_ts)
                if payload.place_id is not None:
                    st.place_id = payload.place_id
                if payload.job_id is not None:
                    st.job_id = payload.job_id
                if payload.fps is not None and math.isfinite(payload.fps):
                    st.fps = payload.fps
                if payload.error_code is not None:
                    st.last_error_code = payload.error_code
                if payload.error_message:
                    st.last_error_message = payload.error_message
                if (
                    not st.paused
                    and not st.halted
                    and st.state in ("initializing", "monitoring", "unknown", "launching", "awaiting_hb")
                ):
                    st.state = "running"
                st.updated_at = now_ts
                self._touch_status_locked(st.account_id)
        return key, payload

    def record_http_event(self, data: Mapping[str, Any], *, now: Optional[float] = None) -> tuple[str, DetectionEvent]:
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts):
            now_ts = time.time()
        raw_code = data.get("errorCode") if "errorCode" in data else data.get("error_code")
        error_code: Optional[int] = None
        if raw_code is not None and not isinstance(raw_code, bool):
            try:
                error_code = int(raw_code)
            except (TypeError, ValueError, OverflowError):
                error_code = None

        raw_msg = data.get("message")
        if raw_msg is None:
            raw_msg = data.get("errorMessage") if "errorMessage" in data else data.get("error_message")
        message = str(raw_msg) if raw_msg is not None else ""

        if error_code is None and message:
            error_code = parse_error_code_from_message(message)

        source = str(data.get("source") or "lua_bridge")
        teleport_res = data.get("teleportResult") or data.get("teleport_result")
        default_kind = "teleport_failed" if teleport_res else "lua_error"
        kind = str(data.get("kind") or default_kind)

        raw_acc = data.get("accountId")
        if raw_acc is None or (isinstance(raw_acc, str) and not raw_acc.strip()):
            raw_acc = data.get("account_id")
        raw_pkg = data.get("packageName")
        if raw_pkg is None or (isinstance(raw_pkg, str) and not raw_pkg.strip()):
            raw_pkg = data.get("package_name")
        if raw_pkg is None or (isinstance(raw_pkg, str) and not raw_pkg.strip()):
            raw_pkg = data.get("packageHint")
        raw_ts = data.get("ts") if "ts" in data else data.get("timestamp")
        event_ts = now_ts
        if raw_ts is not None and not isinstance(raw_ts, bool):
            try:
                parsed_ts = float(raw_ts)
                if math.isfinite(parsed_ts) and parsed_ts > 0:
                    event_ts = parsed_ts / 1000.0 if parsed_ts > 1e11 else parsed_ts
            except (TypeError, ValueError):
                pass

        details: dict[str, Any] = {}
        for k in (
            "username",
            "userId",
            "user_id",
            "placeId",
            "place_id",
            "jobId",
            "job_id",
            "teleportResult",
            "teleport_result",
        ):
            if k in data and data[k] is not None:
                clean_val = _sanitize_json_value(data[k])
                if clean_val is not None:
                    details[k] = clean_val
        details["received_at"] = now_ts

        acc_str = str(raw_acc).strip() if raw_acc is not None else ""
        pkg_str = str(raw_pkg).strip() if raw_pkg is not None else ""
        event = DetectionEvent(
            kind=kind,
            account_id=acc_str or None,
            package_name=pkg_str or None,
            error_code=error_code,
            message=message,
            source=source,
            timestamp=event_ts,
            details=details,
        )
        key = self.heartbeat_store.record_event(event)

        with self._lock:
            st = self._find_status_locked(
                account_id=event.account_id or key,
                package_name=event.package_name,
            )
            if st is None and self.status_provider is None:
                st = AccountRuntimeStatus(
                    account_id=key,
                    name=str(details.get("username") or key),
                    package_name=event.package_name or "unknown",
                    state="error",
                )
                self._account_statuses[key] = st
            if st is not None:
                if event.error_code is not None:
                    st.last_error_code = event.error_code
                st.last_error_message = event.message or st.last_error_message
                st.last_event_kind = event.kind
                st.updated_at = now_ts
                self._touch_status_locked(st.account_id)
        return key, event

    def check_bearer_auth(self, authorization_header: Optional[str]) -> bool:
        """Verify Authorization: Bearer <token> when auth_token is configured."""
        with self._lock:
            expected = self.auth_token
        if not expected:
            return True
        if not authorization_header:
            return False
        parts = authorization_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        supplied = parts[1].strip()
        return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))

    def build_status_snapshot(self, *, now: Optional[float] = None) -> dict[str, Any]:
        """Build the live JSON payload returned by GET /api/status."""
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts):
            now_ts = time.time()
        provider = self.status_provider
        if provider is not None:
            provided = dict(provider())
            provided.setdefault("ok", True)
            provided.setdefault("tool_name", self.tool_name)
            provided.setdefault("uptime_sec", round(max(0.0, time.monotonic() - self.started_at), 2))
            provided.setdefault("timestamp", now_ts)
            provided.setdefault("backend_mode", self.backend_mode)
            provided["auth_required"] = self.auth_token is not None
            if "events" not in provided:
                provided["events"] = to_serializable(self.heartbeat_store.get_recent_events(limit=50))
            return provided

        with self._lock:
            uptime = round(max(0.0, time.monotonic() - self.started_at), 2)
            accounts_out: list[dict[str, Any]] = []
            for st in self._account_statuses.values():
                entry = to_serializable(st)
                hb = self.heartbeat_store.get_latest_heartbeat(
                    st.account_id,
                    package_name=st.package_name,
                )
                if hb is not None and math.isfinite(hb.timestamp) and hb.timestamp > 0:
                    entry["last_heartbeat_ts"] = hb.timestamp
                    entry["heartbeat_age_sec"] = round(max(0.0, now_ts - hb.timestamp), 2)
                    if hb.fps is not None and math.isfinite(hb.fps):
                        entry["fps"] = hb.fps
                    if hb.place_id is not None:
                        entry["place_id"] = hb.place_id
                    if hb.job_id is not None:
                        entry["job_id"] = hb.job_id
                elif entry.get("last_heartbeat_ts"):
                    try:
                        last_hb_val = float(entry["last_heartbeat_ts"])
                    except (TypeError, ValueError):
                        last_hb_val = float("nan")
                    if math.isfinite(last_hb_val):
                        entry["heartbeat_age_sec"] = round(max(0.0, now_ts - last_hb_val), 2)
                    else:
                        entry["last_heartbeat_ts"] = None
                        entry["heartbeat_age_sec"] = None
                accounts_out.append(entry)

            summary = {
                "total_accounts": len(accounts_out),
                "healthy": sum(1 for a in accounts_out if a.get("state") in ("running", "healthy")),
                "rejoining": sum(1 for a in accounts_out if a.get("state") in ("rejoining", "launching")),
                "paused": sum(1 for a in accounts_out if a.get("paused")),
                "halted": sum(1 for a in accounts_out if a.get("halted")),
                "errors": sum(
                    1
                    for a in accounts_out
                    if a.get("state") == "error" or a.get("last_error_code") is not None
                ),
            }
            events_out = to_serializable(self.heartbeat_store.get_recent_events(limit=50))
            return {
                "ok": True,
                "tool_name": self.tool_name,
                "uptime_sec": uptime,
                "timestamp": now_ts,
                "backend_mode": self.backend_mode,
                "auth_required": self.auth_token is not None,
                "summary": summary,
                "accounts": accounts_out,
                "events": events_out,
            }


_DASHBOARD_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__POTATO_TOOL_NAME__ — Web Dashboard</title>
<style>
  :root {
    --bg: #0b101b;
    --panel: #131b2e;
    --panel-alt: #18233b;
    --border: #253454;
    --text: #e6edf7;
    --muted: #93a4c3;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --danger: #ef4444;
    --purple: #a855f7;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  .wrap { max-width: 1280px; margin: 0 auto; padding: 20px 16px 40px; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 16px 20px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    margin-bottom: 16px;
  }
  .brand h1 { margin: 0; font-size: 1.3rem; letter-spacing: 0.2px; }
  .brand .sub { color: var(--muted); font-size: 0.85rem; margin-top: 2px; }
  .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  input, select {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 7px 10px;
    font-size: 0.85rem;
  }
  input[type="password"] { min-width: 170px; }
  input[type="checkbox"] { width: 16px; height: 16px; accent-color: var(--accent); padding: 0; }
  button {
    border: 1px solid var(--border);
    background: var(--panel-alt);
    color: var(--text);
    border-radius: 8px;
    padding: 7px 12px;
    font-size: 0.84rem;
    font-weight: 600;
    cursor: pointer;
    transition: opacity 0.15s, border-color 0.15s;
  }
  button:hover { border-color: var(--accent); }
  button.primary { background: #0ea5e9; border-color: #0ea5e9; color: #051320; }
  button.warn { background: rgba(245, 158, 11, 0.16); border-color: var(--warn); color: #fcd34d; }
  button.danger { background: rgba(239, 68, 68, 0.16); border-color: var(--danger); color: #fca5a5; }
  button.ok { background: rgba(34, 197, 94, 0.16); border-color: var(--ok); color: #86efac; }
  button.purple { background: rgba(168, 85, 247, 0.16); border-color: var(--purple); color: #d8b4fe; }
  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    margin-bottom: 14px;
  }
  .stat-card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 12px 14px;
  }
  .stat-label { color: var(--muted); font-size: 0.78rem; }
  .stat-val { font-size: 1.25rem; font-weight: 700; margin-top: 4px; }
  .banner {
    display: none;
    padding: 10px 14px;
    border-radius: 10px;
    margin-bottom: 14px;
    font-size: 0.88rem;
    border: 1px solid var(--border);
    background: var(--panel-alt);
  }
  .banner.show { display: block; }
  .quick-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 12px 16px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    margin-bottom: 14px;
  }
  .quick-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .action-output {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 12px 14px;
    margin-bottom: 14px;
  }
  .action-output-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
    font-size: 0.85rem;
    font-weight: 600;
    color: var(--accent);
  }
  .action-output pre {
    margin: 0;
    padding: 10px;
    background: var(--bg);
    border: 1px solid #1d2840;
    border-radius: 8px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.79rem;
    max-height: 240px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }
  details.panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    margin-bottom: 16px;
    overflow: hidden;
  }
  details.panel > summary {
    list-style: none;
    cursor: pointer;
    padding: 13px 16px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    font-weight: 700;
    font-size: 0.96rem;
    background: var(--panel-alt);
    user-select: none;
  }
  details.panel > summary::-webkit-details-marker { display: none; }
  .panel-body { padding: 14px 16px; border-top: 1px solid var(--border); }
  .screen-controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    margin-bottom: 12px;
  }
  .screen-meta { color: var(--muted); font-size: 0.82rem; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .screen-stage {
    background: var(--bg);
    border: 1px solid #1d2840;
    border-radius: 10px;
    min-height: 120px;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 10px;
    overflow: auto;
  }
  .screen-stage img {
    max-width: 100%;
    max-height: 440px;
    border-radius: 8px;
    border: 1px solid var(--border);
    object-fit: contain;
  }
  .form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 10px 12px;
  }
  .field { display: flex; flex-direction: column; gap: 4px; }
  .field label { font-size: 0.77rem; color: var(--muted); font-weight: 600; }
  .field-check {
    display: flex;
    align-items: center;
    gap: 8px;
    padding-top: 18px;
    font-size: 0.85rem;
    font-weight: 600;
  }
  .form-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; align-items: center; }
  .section-title {
    font-size: 1rem;
    font-weight: 700;
    margin: 18px 0 10px;
    color: var(--text);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
    gap: 14px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 15px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
  .acc-name { font-weight: 700; font-size: 1.02rem; }
  .acc-pkg { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; color: var(--muted); }
  .badge {
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .b-ok { background: rgba(34, 197, 94, 0.16); color: #86efac; border-color: rgba(34, 197, 94, 0.45); }
  .b-warn { background: rgba(245, 158, 11, 0.16); color: #fcd34d; border-color: rgba(245, 158, 11, 0.45); }
  .b-danger { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border-color: rgba(239, 68, 68, 0.45); }
  .b-info { background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.45); }
  .b-muted { background: rgba(147, 164, 195, 0.14); color: var(--muted); border-color: var(--border); }
  .kv-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px 10px;
    font-size: 0.82rem;
    background: var(--bg);
    padding: 10px;
    border-radius: 10px;
    border: 1px solid #1d2840;
  }
  .kv span.k { color: var(--muted); display: block; font-size: 0.74rem; }
  .kv span.v { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
  .err-box {
    font-size: 0.8rem;
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid rgba(239, 68, 68, 0.35);
    color: #fecaca;
    padding: 8px 10px;
    border-radius: 8px;
  }
  .card-actions { display: flex; gap: 8px; flex-wrap: wrap; }
  .log-panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    overflow: hidden;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  th, td { padding: 9px 12px; text-align: left; border-bottom: 1px solid #1e2a45; }
  th { background: var(--panel-alt); color: var(--muted); font-weight: 600; font-size: 0.76rem; }
  td.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .empty { padding: 20px; text-align: center; color: var(--muted); font-size: 0.88rem; }
  @media (max-width: 640px) {
    .toolbar, .quick-actions { width: 100%; }
    input[type="password"] { flex: 1 1 100%; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>__POTATO_TOOL_NAME__ — Bảng điều khiển / Dashboard</h1>
      <div class="sub">Giám sát Roblox Mobile Watchdog &amp; Cầu nối Lua / Live Watchdog &amp; Lua Bridge Monitor</div>
    </div>
    <div class="toolbar">
      <input id="tokenInput" type="password" placeholder="Bearer Token (tùy chọn / optional)" aria-label="Bearer Token">
      <button onclick="refreshAll()">Làm mới / Refresh</button>
      <button class="warn" onclick="sendControl('restore_display', null)">Khôi phục màn hình / Restore Display</button>
    </div>
  </header>

  <div id="banner" class="banner"></div>
  <div id="unmatchedAlert" class="banner" style="border-color:var(--warn);color:#fde68a;" hidden></div>

  <section class="stats">
    <div class="stat-card"><div class="stat-label">Thời gian chạy / Uptime</div><div id="statUptime" class="stat-val">-</div></div>
    <div class="stat-card"><div class="stat-label">Chế độ / Backend</div><div id="statBackend" class="stat-val">-</div></div>
    <div class="stat-card"><div class="stat-label">Thiết bị / Host CPU &amp; RAM</div><div id="statSystem" class="stat-val">-</div></div>
    <div class="stat-card"><div class="stat-label">Tối ưu / Optimizer</div><div id="statOptimizer" class="stat-val" style="font-size:0.9rem;">-</div></div>
    <div class="stat-card"><div class="stat-label">Tài khoản / Accounts</div><div id="statAccounts" class="stat-val">0</div></div>
    <div class="stat-card"><div class="stat-label">Đang khỏe / Healthy</div><div id="statHealthy" class="stat-val">0</div></div>
    <div class="stat-card"><div class="stat-label">Cảnh báo &amp; Dừng / Errors</div><div id="statErrors" class="stat-val">0</div></div>
    <div class="stat-card"><div class="stat-label">Cập nhật / Last Sync</div><div id="statSync" class="stat-val">-</div></div>
  </section>

  <section class="quick-bar" aria-label="Quick Actions">
    <span style="font-weight:700;font-size:0.9rem;">Thao tác nhanh / Quick Actions</span>
    <div class="quick-actions">
      <button id="btnScanPackages" class="primary" onclick="runQuickAction('scan_packages')">Quét Packages / Scan Packages</button>
      <button id="btnCheckCookies" class="ok" onclick="runQuickAction('check_cookies')">Kiểm tra Cookies / Check Cookies</button>
      <button id="btnDeployBridge" class="purple" onclick="runQuickAction('deploy_bridge')">Cài Lua Bridge / Deploy Bridge</button>
      <button id="btnCaptureScreenTop" onclick="captureScreen()">Chụp màn hình / Capture Screen</button>
      <button id="btnAddAccountTop" class="ok" onclick="openAddAccountForm()">+ Thêm tài khoản / Add Account</button>
    </div>
  </section>

  <section id="actionOutputWrap" class="action-output" hidden>
    <div class="action-output-head">
      <span id="actionOutputTitle">Kết quả thao tác / Action Output</span>
      <button onclick="document.getElementById('actionOutputWrap').hidden = true">Đóng / Close</button>
    </div>
    <pre id="actionOutputPre"></pre>
  </section>

  <details id="screenPreviewPanel" class="panel">
    <summary>
      <span>Xem màn hình thiết bị / Live Device Screen Preview</span>
      <span id="screenBadge" class="badge b-muted">Chưa chụp / Idle</span>
    </summary>
    <div class="panel-body">
      <div class="screen-controls">
        <button id="btnCaptureScreen" class="primary" onclick="captureScreen()">Chụp màn hình / Capture Screen</button>
        <label style="display:flex;align-items:center;gap:6px;font-size:0.83rem;color:var(--muted);">
          <input id="autoCaptureToggle" type="checkbox"> Tự động chụp 5s / Auto-capture 5s
        </label>
        <span id="screenMeta" class="screen-meta">Nhấn Capture Screen để kiểm tra modal / black screen.</span>
      </div>
      <div class="screen-stage">
        <img id="screenPreviewImg" alt="Live Device Screen Preview" hidden>
        <div id="screenPlaceholder" class="empty">Chưa có ảnh chụp màn hình / No screen capture loaded yet.</div>
      </div>
    </div>
  </details>

  <details id="accountEditorPanel" class="panel">
    <summary>
      <span id="editorModeSummary">Quản lý tài khoản / Add &amp; Edit Account</span>
      <span id="configStatusBadge" class="badge b-info">Config</span>
    </summary>
    <div class="panel-body">
      <form id="accountForm" onsubmit="submitAccountForm(event)">
        <div class="form-grid">
          <div class="field">
            <label for="accId">Account ID *</label>
            <input id="accId" name="id" type="text" required placeholder="acc-global-1">
          </div>
          <div class="field">
            <label for="accName">Tên hiển thị / Name *</label>
            <input id="accName" name="name" type="text" required placeholder="Main Farm (Global)">
          </div>
          <div class="field">
            <label for="accPackage">Android Package *</label>
            <input id="accPackage" name="package_name" list="pkgSuggestions" value="com.roblox.client" required>
            <datalist id="pkgSuggestions">
              <option value="com.roblox.client">
              <option value="com.roblox.client.vnggames">
            </datalist>
          </div>
          <div class="field">
            <label for="accPlaceId">Place ID</label>
            <input id="accPlaceId" name="place_id" type="number" min="0" value="2753915549">
          </div>
          <div class="field">
            <label for="accJoinMode">Join Mode</label>
            <select id="accJoinMode" name="join_mode">
              <option value="public">public</option>
              <option value="job_id">job_id</option>
              <option value="private_server_link">private_server_link</option>
              <option value="share_link">share_link</option>
              <option value="auto_hop">auto_hop</option>
            </select>
          </div>
          <div class="field">
            <label for="accJobId">Job ID</label>
            <input id="accJobId" name="job_id" type="text" placeholder="Optional UUID">
          </div>
          <div class="field">
            <label for="accPrivateServer">VIP Link / Code</label>
            <input id="accPrivateServer" name="private_server_code" type="text" placeholder="privateServerLinkCode or URL">
          </div>
          <div class="field">
            <label for="accShareCode">Share Link / Code</label>
            <input id="accShareCode" name="share_code" type="text" placeholder="Share code or URL">
          </div>
          <div class="field">
            <label for="accLaunchData">Launch Data (&lt;=200 bytes)</label>
            <input id="accLaunchData" name="launch_data" type="text" placeholder="mode=afk">
          </div>
          <div class="field">
            <label for="accWorkspace">Executor Workspace</label>
            <input id="accWorkspace" name="executor_workspace" list="wsSuggestions" placeholder="/storage/emulated/0/Delta/Workspace">
            <datalist id="wsSuggestions">
              <option value="/storage/emulated/0/Delta/Workspace">
              <option value="/storage/emulated/0/Codex/Workspace">
              <option value="/storage/emulated/0/Arceus X/Workspace">
              <option value="/storage/emulated/0/Fluxus/Workspace">
              <option value="/storage/emulated/0/Hydrogen/Workspace">
            </datalist>
          </div>
          <div class="field">
            <label for="accCookieRef">Cookie Ref (env:/file:)</label>
            <input id="accCookieRef" name="cookie_env_or_ref" type="text" placeholder="env:ROBLOX_COOKIE_1">
          </div>
          <div class="field">
            <label for="accBackupCookies">Backup Cookies File (optional)</label>
            <input id="accBackupCookies" name="backup_cookies_file" type="text" placeholder="/path/to/backup_cookies.txt">
          </div>
          <div class="field">
            <label for="accUserId">Roblox User ID (optional)</label>
            <input id="accUserId" name="user_id" type="number" min="1" placeholder="Optional">
          </div>
          <div class="field">
            <label for="accUsername">Roblox Username (optional)</label>
            <input id="accUsername" name="username" type="text" placeholder="Optional">
          </div>
          <div class="field">
            <label for="accCheckInterval">Check Interval (sec)</label>
            <input id="accCheckInterval" name="check_interval_sec" type="number" step="0.5" min="1" value="15">
          </div>
          <div class="field">
            <label for="accHeartbeatTimeout">Heartbeat Timeout (sec)</label>
            <input id="accHeartbeatTimeout" name="heartbeat_timeout_sec" type="number" step="1" min="5" value="60">
          </div>
          <div class="field">
            <label for="accMaxRejoins">Max Rejoins / Hour</label>
            <input id="accMaxRejoins" name="max_rejoins_per_hour" type="number" min="0" value="12">
          </div>
          <div class="field-check">
            <input id="accRequireHeartbeat" name="require_heartbeat" type="checkbox">
            <label for="accRequireHeartbeat">Bắt buộc Heartbeat / Require Heartbeat</label>
          </div>
          <div class="field-check">
            <input id="accEnabled" name="enabled" type="checkbox" checked>
            <label for="accEnabled">Kích hoạt tài khoản / Enabled</label>
          </div>
        </div>
        <div class="form-actions">
          <button id="btnSaveAccount" type="submit" class="primary">Lưu tài khoản / Save Account</button>
          <button type="button" onclick="resetAccountForm()">Xóa form / Reset</button>
          <span id="editorHint" style="font-size:0.8rem;color:var(--muted);"></span>
        </div>
      </form>
    </div>
  </details>

  <div class="section-title">
    <span>Danh sách tài khoản / Monitored Accounts</span>
    <span id="autoStatus" style="font-size:0.78rem;color:var(--muted);">Tự động cập nhật mỗi 2s / Auto-refresh 2s</span>
  </div>
  <section id="cards" class="cards">
    <div class="empty">Đang tải dữ liệu... / Loading telemetry...</div>
  </section>

  <div class="section-title">
    <span>Nhật ký sự cố &amp; Lỗi / Error &amp; Event Log</span>
  </div>
  <section class="log-panel">
    <table>
      <thead>
        <tr>
          <th>Thời gian / Time</th>
          <th>Tài khoản / Account</th>
          <th>Nguồn / Source</th>
          <th>Mã lỗi / Code</th>
          <th>Chi tiết / Message</th>
        </tr>
      </thead>
      <tbody id="eventsBody">
        <tr><td colspan="5" class="empty">Chưa có sự cố nào / No events recorded.</td></tr>
      </tbody>
    </table>
  </section>
</div>

<script>
const tokenInput = document.getElementById("tokenInput");
const savedToken = sessionStorage.getItem("potato_auth_token") || "";
if (savedToken) tokenInput.value = savedToken;
tokenInput.addEventListener("change", () => {
  sessionStorage.setItem("potato_auth_token", tokenInput.value.trim());
});

let configAccountsById = Object.create(null);
let configLoaded = false;
let editingAccountId = null;
let editingHasMaskedCookie = false;
let editingHasFullConfig = false;
let lastScreenUrl = null;
let autoCaptureTimer = null;
let bannerTimer = null;
let screenCaptureInFlight = false;
let statusRefreshInFlight = false;
let statusRefreshQueued = false;
let statusRefreshPromise = null;
let editOpenSeq = 0;

function buildAuthHeaders(extra) {
  const headers = Object.assign({}, extra || {});
  const tok = tokenInput.value.trim();
  if (tok) headers["Authorization"] = "Bearer " + tok;
  return headers;
}

function esc(val) {
  if (val === null || val === undefined) return "";
  return String(val)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtDuration(sec) {
  if (sec === null || sec === undefined || Number.isNaN(Number(sec))) return "-";
  const s = Math.max(0, Math.floor(Number(sec)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return h + "h " + m + "m " + rem + "s";
  if (m > 0) return m + "m " + rem + "s";
  return rem + "s";
}

function fmtTime(ts) {
  if (!ts) return "-";
  try {
    return new Date(Number(ts) * 1000).toLocaleTimeString();
  } catch (_) {
    return String(ts);
  }
}

function showBanner(msg, isError) {
  const el = document.getElementById("banner");
  el.textContent = msg;
  el.style.borderColor = isError ? "var(--danger)" : "var(--ok)";
  el.style.color = isError ? "#fecaca" : "#bbf7d0";
  el.classList.add("show");
  if (bannerTimer !== null) {
    clearTimeout(bannerTimer);
  }
  bannerTimer = setTimeout(() => {
    bannerTimer = null;
    el.classList.remove("show");
  }, 5000);
}

function badgeClass(acc) {
  if (acc.halted || acc.state === "halted" || acc.state === "error") return "b-danger";
  if (acc.paused || acc.state === "paused" || acc.state === "disabled" || acc.enabled === false) return "b-muted";
  if (acc.state === "rejoining" || acc.state === "launching" || acc.state === "awaiting_hb" || acc.state === "cooldown") return "b-warn";
  if (acc.state === "running" || acc.state === "healthy") return "b-ok";
  return "b-info";
}

function isMaskedSecret(val) {
  if (!val) return false;
  return val === "<redacted>" || val.startsWith("<redacted ") || val === "***" || (val.indexOf("...") !== -1 && val.indexOf("(len=") !== -1);
}

async function sendControl(action, accountId) {
  const payload = { action };
  if (accountId) payload.account_id = accountId;

  try {
    const res = await fetch("/api/control", {
      method: "POST",
      headers: buildAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showBanner("Lỗi điều khiển / Control error: " + (data.error || res.status), true);
    } else {
      showBanner("Đã gửi lệnh / Queued: " + action + (accountId ? " (" + accountId + ")" : ""), false);
      refreshStatus();
    }
  } catch (err) {
    showBanner("Không kết nối được server / Request failed: " + err, true);
  }
}

async function runQuickAction(action) {
  const wrap = document.getElementById("actionOutputWrap");
  const titleEl = document.getElementById("actionOutputTitle");
  const preEl = document.getElementById("actionOutputPre");
  wrap.hidden = false;
  titleEl.textContent = "Đang chạy / Running: " + action + "...";
  preEl.textContent = "...";

  try {
    const res = await fetch("/api/actions", {
      method: "POST",
      headers: buildAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ action }),
    });
    const data = await res.json();
    titleEl.textContent = "Kết quả / Action: " + action + " (HTTP " + res.status + ")";
    preEl.textContent = JSON.stringify(data, null, 2);
    if (!res.ok || !data.ok) {
      showBanner("Thao tác lỗi / Action failed: " + (data.error || res.status), true);
    } else {
      showBanner("Hoàn tất / Action completed: " + action, false);
    }
  } catch (err) {
    titleEl.textContent = "Lỗi / Action error: " + action;
    preEl.textContent = String(err);
    showBanner("Không chạy được thao tác / Action request failed: " + err, true);
  }
}

async function captureScreen() {
  if (document.hidden || screenCaptureInFlight) return;
  screenCaptureInFlight = true;
  const panel = document.getElementById("screenPreviewPanel");
  const img = document.getElementById("screenPreviewImg");
  const placeholder = document.getElementById("screenPlaceholder");
  const badge = document.getElementById("screenBadge");
  const meta = document.getElementById("screenMeta");
  panel.open = true;
  badge.className = "badge b-info";
  badge.textContent = "Đang chụp... / Capturing";

  try {
    const ts = Date.now();
    const res = await fetch("/api/screencap?t=" + ts, { cache: "no-store", headers: buildAuthHeaders() });
    if (!res.ok) {
      let errMsg = "HTTP " + res.status;
      try {
        const errJson = await res.json();
        errMsg = errJson.error || errMsg;
      } catch (_) {}
      img.hidden = true;
      placeholder.hidden = false;
      placeholder.textContent = "Không khả dụng / Screencap unavailable: " + errMsg;
      badge.className = "badge b-warn";
      badge.textContent = "Unavailable";
      meta.textContent = errMsg;
      return;
    }

    const blob = await res.blob();
    if (lastScreenUrl) URL.revokeObjectURL(lastScreenUrl);
    lastScreenUrl = URL.createObjectURL(blob);
    img.src = lastScreenUrl;
    img.hidden = false;
    placeholder.hidden = true;

    const modalHdr = res.headers.get("X-Potato-Modal-Detected");
    const blackHdr = res.headers.get("X-Potato-Black");
    const analysisHdr = res.headers.get("X-Potato-Screen-Analysis");
    let badgeText = "OK";
    let badgeCls = "b-ok";
    let metaText = "Size: " + blob.size + " bytes";
    let aData = null;

    if (analysisHdr) {
      try {
        aData = JSON.parse(analysisHdr);
      } catch (_) {
        aData = null;
      }
    }

    try {
      let analyzeError = null;
      if (!aData) {
        const aRes = await fetch("/api/screencap/analyze?t=" + ts, { cache: "no-store", headers: buildAuthHeaders() });
        if (aRes.ok) {
          aData = await aRes.json();
        } else {
          analyzeError = "HTTP " + aRes.status;
          try {
            const errBody = await aRes.json();
            if (errBody && errBody.error) analyzeError = String(errBody.error);
          } catch (_) {}
        }
      }
      if (aData) {
        const tapInfo = aData.suggested_tap_xy ? " | tap=" + JSON.stringify(aData.suggested_tap_xy) : "";
        metaText = (aData.width || "?") + "x" + (aData.height || "?") +
          " | conf=" + (aData.confidence ?? "-") +
          tapInfo + " | " + (aData.reason || "ok");
        if (aData.modal_detected) {
          badgeText = "DISCONNECT MODAL";
          badgeCls = "b-danger";
        } else if (aData.black_or_blank) {
          badgeText = "BLACK / BLANK";
          badgeCls = "b-warn";
        } else if (aData.frozen_frame) {
          badgeText = "FROZEN";
          badgeCls = "b-warn";
        } else {
          badgeText = "HEALTHY";
          badgeCls = "b-ok";
        }
      } else if (analyzeError) {
        badgeText = "INVALID IMAGE";
        badgeCls = "b-warn";
        metaText = "Size: " + blob.size + " bytes | " + analyzeError;
      } else if (modalHdr === "true") {
        badgeText = "DISCONNECT MODAL";
        badgeCls = "b-danger";
      } else if (blackHdr === "true") {
        badgeText = "BLACK / BLANK";
        badgeCls = "b-warn";
      }
    } catch (_) {}

    badge.className = "badge " + badgeCls;
    badge.textContent = badgeText;
    meta.textContent = metaText;
  } catch (err) {
    img.hidden = true;
    placeholder.hidden = false;
    placeholder.textContent = "Lỗi tải ảnh màn hình / Screencap failed: " + err;
    badge.className = "badge b-danger";
    badge.textContent = "Error";
  } finally {
    screenCaptureInFlight = false;
  }
}

document.getElementById("autoCaptureToggle").addEventListener("change", (ev) => {
  if (autoCaptureTimer) {
    clearInterval(autoCaptureTimer);
    autoCaptureTimer = null;
  }
  if (ev.target.checked) {
    captureScreen();
    autoCaptureTimer = setInterval(() => {
      if (document.hidden) return;
      captureScreen();
    }, 5000);
  }
});

function resetAccountForm() {
  editOpenSeq += 1;
  editingAccountId = null;
  editingHasMaskedCookie = false;
  editingHasFullConfig = false;
  document.getElementById("accountForm").reset();
  const idEl = document.getElementById("accId");
  idEl.readOnly = false;
  idEl.value = "";
  document.getElementById("accPackage").value = "com.roblox.client";
  document.getElementById("accPlaceId").value = "2753915549";
  document.getElementById("accJoinMode").value = "public";
  document.getElementById("accUserId").value = "";
  document.getElementById("accUsername").value = "";
  document.getElementById("accCookieRef").placeholder = "env:ROBLOX_COOKIE_1";
  document.getElementById("accBackupCookies").value = "";
  document.getElementById("accCheckInterval").value = "15";
  document.getElementById("accHeartbeatTimeout").value = "60";
  document.getElementById("accMaxRejoins").value = "12";
  document.getElementById("accRequireHeartbeat").checked = false;
  document.getElementById("accEnabled").checked = true;
  document.getElementById("editorModeSummary").textContent = "Quản lý tài khoản / Add Account";
  document.getElementById("editorHint").textContent = "";
}

function openAddAccountForm() {
  resetAccountForm();
  const panel = document.getElementById("accountEditorPanel");
  panel.open = true;
  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  document.getElementById("accId").focus();
}

async function openEditAccountForm(accountId, fallbackRuntime) {
  const seq = ++editOpenSeq;
  await refreshConfig();
  if (seq !== editOpenSeq) return;
  const hasCfg = Object.prototype.hasOwnProperty.call(configAccountsById, accountId);
  if (!hasCfg && !configLoaded) {
    showBanner("Chưa tải được /api/config — thử lại trước khi sửa để tránh mất cấu hình / Config not loaded yet; cannot safely edit account.", true);
    return;
  }
  const cfgAcc = hasCfg ? configAccountsById[accountId] : (fallbackRuntime || {});
  editingAccountId = accountId;
  editingHasFullConfig = hasCfg;
  const panel = document.getElementById("accountEditorPanel");
  panel.open = true;

  const idEl = document.getElementById("accId");
  idEl.value = cfgAcc.id || cfgAcc.account_id || accountId;
  idEl.readOnly = true;

  document.getElementById("accName").value = cfgAcc.name || accountId;
  document.getElementById("accPackage").value = cfgAcc.package_name || "com.roblox.client";
  document.getElementById("accPlaceId").value = cfgAcc.place_id ?? 0;
  document.getElementById("accJoinMode").value = cfgAcc.join_mode || "public";
  document.getElementById("accJobId").value = cfgAcc.job_id || "";
  document.getElementById("accPrivateServer").value = cfgAcc.private_server_code || "";
  document.getElementById("accShareCode").value = cfgAcc.share_code || "";
  document.getElementById("accLaunchData").value = cfgAcc.launch_data || "";
  document.getElementById("accWorkspace").value = cfgAcc.executor_workspace || "";
  document.getElementById("accBackupCookies").value = cfgAcc.backup_cookies_file || "";
  document.getElementById("accUserId").value = cfgAcc.user_id ?? "";
  document.getElementById("accUsername").value = cfgAcc.username || "";
  document.getElementById("accCheckInterval").value = cfgAcc.check_interval_sec ?? 15;
  document.getElementById("accHeartbeatTimeout").value = cfgAcc.heartbeat_timeout_sec ?? 60;
  document.getElementById("accMaxRejoins").value = cfgAcc.max_rejoins_per_hour ?? 12;
  document.getElementById("accRequireHeartbeat").checked = Boolean(cfgAcc.require_heartbeat);
  document.getElementById("accEnabled").checked = cfgAcc.enabled !== false;

  const cookieEl = document.getElementById("accCookieRef");
  const rawRef = cfgAcc.cookie_env_or_ref || "";
  if (isMaskedSecret(rawRef)) {
    editingHasMaskedCookie = true;
    cookieEl.value = "";
    cookieEl.placeholder = "Đã ẩn / Masked (" + rawRef + ") — để trống để giữ nguyên";
  } else {
    editingHasMaskedCookie = false;
    cookieEl.value = rawRef;
    cookieEl.placeholder = "env:ROBLOX_COOKIE_1";
  }

  document.getElementById("editorModeSummary").textContent = "Chỉnh sửa tài khoản / Edit Account: " + accountId;
  document.getElementById("editorHint").textContent = "Đang sửa " + accountId + " (nhấn Reset để thêm mới)";
  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function submitAccountForm(ev) {
  ev.preventDefault();
  const idVal = document.getElementById("accId").value.trim();
  const nameVal = document.getElementById("accName").value.trim();
  const pkgVal = document.getElementById("accPackage").value.trim() || "com.roblox.client";
  const placeVal = Number(document.getElementById("accPlaceId").value || 0);
  const joinMode = document.getElementById("accJoinMode").value;
  const jobId = document.getElementById("accJobId").value.trim() || null;
  const psCode = document.getElementById("accPrivateServer").value.trim() || null;
  const shareCode = document.getElementById("accShareCode").value.trim() || null;
  const launchData = document.getElementById("accLaunchData").value.trim() || null;
  const workspace = document.getElementById("accWorkspace").value.trim() || null;
  const backupCookiesFile = document.getElementById("accBackupCookies").value.trim() || null;
  const rawUserId = document.getElementById("accUserId").value.trim();
  const userId = rawUserId ? Math.trunc(Number(rawUserId)) : null;
  const username = document.getElementById("accUsername").value.trim() || null;
  const cookieInput = document.getElementById("accCookieRef").value.trim();
  const checkInterval = Number(document.getElementById("accCheckInterval").value || 15);
  const hbTimeout = Number(document.getElementById("accHeartbeatTimeout").value || 60);
  const maxRejoins = Number(document.getElementById("accMaxRejoins").value || 12);
  const requireHeartbeat = document.getElementById("accRequireHeartbeat").checked;
  const enabled = document.getElementById("accEnabled").checked;

  const partialEdit = Boolean(editingAccountId && !editingHasFullConfig);
  const payload = {
    id: idVal,
    name: nameVal,
    package_name: pkgVal,
    enabled: enabled,
    place_id: Number.isFinite(placeVal) ? Math.trunc(placeVal) : 0,
    job_id: jobId,
    check_interval_sec: Number.isFinite(checkInterval) ? checkInterval : 15,
    heartbeat_timeout_sec: Number.isFinite(hbTimeout) ? hbTimeout : 60,
    max_rejoins_per_hour: Number.isFinite(maxRejoins) ? Math.trunc(maxRejoins) : 12,
  };
  const cleanUserId = userId && Number.isFinite(userId) ? userId : null;
  if (!partialEdit) {
    payload.user_id = cleanUserId;
    payload.username = username;
    payload.join_mode = joinMode;
    payload.private_server_code = psCode;
    payload.share_code = shareCode;
    payload.launch_data = launchData;
    payload.executor_workspace = workspace;
    payload.backup_cookies_file = backupCookiesFile;
    payload.require_heartbeat = requireHeartbeat;
  } else {
    if (cleanUserId !== null) payload.user_id = cleanUserId;
    if (username !== null) payload.username = username;
    if (joinMode && joinMode !== "public") payload.join_mode = joinMode;
    if (psCode !== null) payload.private_server_code = psCode;
    if (shareCode !== null) payload.share_code = shareCode;
    if (launchData !== null) payload.launch_data = launchData;
    if (workspace !== null) payload.executor_workspace = workspace;
    if (backupCookiesFile !== null) payload.backup_cookies_file = backupCookiesFile;
    if (requireHeartbeat) payload.require_heartbeat = true;
  }
  if (cookieInput) {
    payload.cookie_env_or_ref = cookieInput;
  } else if (!partialEdit && !(editingAccountId && editingHasMaskedCookie)) {
    payload.cookie_env_or_ref = null;
  }

  try {
    const res = await fetch("/api/config/account", {
      method: "POST",
      headers: buildAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showBanner("Lỗi lưu tài khoản / Save failed: " + (data.error || res.status), true);
      return;
    }
    showBanner("Đã lưu tài khoản / Saved account: " + idVal, false);
    resetAccountForm();
    await refreshAll();
  } catch (err) {
    showBanner("Không lưu được tài khoản / Save request failed: " + err, true);
  }
}

async function deleteAccount(accountId) {
  if (!accountId) return;
  if (!window.confirm("Xóa tài khoản / Delete account '" + accountId + "'?")) return;
  try {
    const res = await fetch("/api/config/account?id=" + encodeURIComponent(accountId), {
      method: "DELETE",
      headers: buildAuthHeaders(),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showBanner("Lỗi xóa tài khoản / Delete failed: " + (data.error || res.status), true);
      return;
    }
    if (editingAccountId === accountId) resetAccountForm();
    showBanner("Đã xóa tài khoản / Deleted account: " + accountId, false);
    await refreshAll();
  } catch (err) {
    showBanner("Không xóa được tài khoản / Delete request failed: " + err, true);
  }
}

function renderAccounts(accounts) {
  const root = document.getElementById("cards");
  if (!accounts || accounts.length === 0) {
    root.innerHTML = '<div class="empty">Chưa có tài khoản nào được cấu hình hoặc gửi heartbeat / No accounts active yet.</div>';
    return;
  }
  root.innerHTML = accounts.map(acc => {
    const age = acc.heartbeat_age_sec !== null && acc.heartbeat_age_sec !== undefined ? fmtDuration(acc.heartbeat_age_sec) : "-";
    const fps = acc.fps !== null && acc.fps !== undefined ? Number(acc.fps).toFixed(1) : "-";
    const ram = acc.memory_pss_kb ? Math.round(acc.memory_pss_kb / 1024) + " MB" : "-";
    const cpu = acc.cpu_percent !== null && acc.cpu_percent !== undefined ? Number(acc.cpu_percent).toFixed(1) + "%" : "-";
    const errHtml = (acc.last_error_code !== null && acc.last_error_code !== undefined) || acc.last_error_message || acc.halt_reason
      ? '<div class="err-box"><b>Lỗi gần nhất / Last Error:</b> ' +
        (acc.last_error_code !== null && acc.last_error_code !== undefined ? '[Code ' + esc(acc.last_error_code) + '] ' : '') +
        esc(acc.last_error_message || acc.halt_reason || '') + '</div>'
      : '';
    const toggleBtn = (acc.paused || acc.halted)
      ? '<button class="ok" data-action="resume" data-account="' + esc(acc.account_id) + '">Tiếp tục / Resume</button>'
      : '<button class="warn" data-action="pause" data-account="' + esc(acc.account_id) + '">Tạm dừng / Pause</button>';

    return '<article class="card">' +
      '<div class="card-head">' +
        '<div>' +
          '<div class="acc-name">' + esc(acc.name || acc.account_id) + ' <span style="color:var(--muted);font-weight:400;font-size:0.8rem;">(' + esc(acc.account_id) + ')</span></div>' +
          '<div class="acc-pkg">' + esc(acc.package_name) + '</div>' +
        '</div>' +
        '<span class="badge ' + badgeClass(acc) + '">' + esc(acc.state || "unknown") + '</span>' +
      '</div>' +
      '<div class="kv-grid">' +
        '<div class="kv"><span class="k">PID / Foreground</span><span class="v">' + esc(acc.pid ?? "-") + ' / ' + (acc.in_foreground === true ? "FG" : acc.in_foreground === false ? "BG" : "-") + '</span></div>' +
        '<div class="kv"><span class="k">FPS / CPU / RAM</span><span class="v">' + esc(fps) + ' / ' + esc(cpu) + ' / ' + esc(ram) + '</span></div>' +
        '<div class="kv"><span class="k">Place ID</span><span class="v">' + esc(acc.place_id ?? "-") + '</span></div>' +
        '<div class="kv"><span class="k">Heartbeat Age</span><span class="v">' + esc(age) + '</span></div>' +
        '<div class="kv"><span class="k">Rejoins (1h / Total)</span><span class="v">' + esc(acc.rejoins_last_hour ?? 0) + ' / ' + esc(acc.total_rejoins ?? 0) + '</span></div>' +
        '<div class="kv"><span class="k">Job ID</span><span class="v">' + esc(acc.job_id || "-") + '</span></div>' +
      '</div>' +
      errHtml +
      '<div class="card-actions">' +
        toggleBtn +
        '<button class="primary" data-action="rejoin_now" data-account="' + esc(acc.account_id) + '">Rejoin ngay / Rejoin Now</button>' +
        '<button data-edit-account="' + esc(acc.account_id) + '">Sửa / Edit</button>' +
        '<button class="danger" data-delete-account="' + esc(acc.account_id) + '">Xóa / Delete</button>' +
      '</div>' +
    '</article>';
  }).join("");
}

let lastRuntimeAccounts = Object.create(null);

document.getElementById("cards").addEventListener("click", (ev) => {
  const actBtn = ev.target.closest("button[data-action]");
  if (actBtn) {
    sendControl(actBtn.getAttribute("data-action"), actBtn.getAttribute("data-account"));
    return;
  }
  const editBtn = ev.target.closest("button[data-edit-account]");
  if (editBtn) {
    const id = editBtn.getAttribute("data-edit-account");
    openEditAccountForm(id, lastRuntimeAccounts[id]);
    return;
  }
  const delBtn = ev.target.closest("button[data-delete-account]");
  if (delBtn) {
    deleteAccount(delBtn.getAttribute("data-delete-account"));
  }
});

function renderEvents(events) {
  const tbody = document.getElementById("eventsBody");
  if (!events || events.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty">Chưa có sự cố nào / No events recorded.</td></tr>';
    return;
  }
  tbody.innerHTML = events.slice(0, 50).map(ev => {
    return '<tr>' +
      '<td class="mono">' + esc(fmtTime(ev.timestamp)) + '</td>' +
      '<td class="mono">' + esc(ev.account_id || ev.package_name || "-") + '</td>' +
      '<td class="mono">' + esc(ev.source || ev.kind || "-") + '</td>' +
      '<td class="mono">' + esc(ev.error_code ?? "-") + '</td>' +
      '<td>' + esc(ev.message || ev.kind || "") + '</td>' +
    '</tr>';
  }).join("");
}

function renderOptimizerSummary(opt) {
  const el = document.getElementById("statOptimizer");
  if (!el) return;
  if (!opt || typeof opt !== "object") {
    el.textContent = "-";
    return;
  }
  const flags = [];
  if (opt.auto_ram_cleaner) {
    const thr = opt.ram_trim_threshold_percent !== undefined && opt.ram_trim_threshold_percent !== null
      ? opt.ram_trim_threshold_percent + "%"
      : "";
    flags.push("RAM Cleaner" + (thr ? " @" + thr : ""));
  }
  if (opt.lua_low_gfx) flags.push("Low-GFX");
  if (opt.wake_lock) flags.push("WakeLock");
  if (opt.disable_animations) flags.push("NoAnim");
  if (opt.trim_caches) flags.push("TrimCache");
  if (opt.max_account_ram_mb && Number(opt.max_account_ram_mb) > 0) {
    flags.push("Max " + opt.max_account_ram_mb + "MB");
  }
  el.textContent = flags.length > 0 ? flags.join(", ") : "Off";
}

function renderUnmatchedErrors(items, totalCount) {
  const el = document.getElementById("unmatchedAlert");
  if (!el) return;
  const list = Array.isArray(items) ? items : [];
  const count = typeof totalCount === "number" && Number.isFinite(totalCount) ? totalCount : list.length;
  if (list.length === 0 && count <= 0) {
    el.hidden = true;
    el.classList.remove("show");
    el.textContent = "";
    return;
  }
  const parts = list.slice(0, 3).map(ev => {
    const who = ev.username || (ev.user_id ? "uid:" + ev.user_id : (ev.key || "unknown"));
    const code = ev.error_code !== null && ev.error_code !== undefined ? " [Code " + ev.error_code + "]" : "";
    const msg = ev.message ? " " + String(ev.message).slice(0, 80) : "";
    return who + code + msg;
  });
  el.textContent = "Cảnh báo lỗi chưa khớp tài khoản / Unmatched errors (" + count + "): " + parts.join(" ; ");
  el.hidden = false;
  el.classList.add("show");
}

async function refreshConfig() {
  const badge = document.getElementById("configStatusBadge");
  try {
    const res = await fetch("/api/config", { cache: "no-store", headers: buildAuthHeaders() });
    if (!res.ok) {
      configLoaded = false;
      badge.className = "badge b-muted";
      badge.textContent = "Standalone";
      renderOptimizerSummary(null);
      return;
    }
    const cfg = await res.json();
    const list = Array.isArray(cfg && cfg.accounts)
      ? cfg.accounts
      : (cfg && cfg.config && Array.isArray(cfg.config.accounts) ? cfg.config.accounts : []);
    const opt = (cfg && typeof cfg.optimizer === "object" && cfg.optimizer)
      ? cfg.optimizer
      : (cfg && cfg.config && typeof cfg.config.optimizer === "object" && cfg.config.optimizer ? cfg.config.optimizer : null);
    const nextMap = Object.create(null);
    for (const acc of list) {
      if (acc && acc.id) nextMap[acc.id] = acc;
    }
    configAccountsById = nextMap;
    configLoaded = true;
    badge.className = "badge b-ok";
    badge.textContent = list.length + " configured";
    renderOptimizerSummary(opt);
  } catch (_) {
    configLoaded = false;
    badge.className = "badge b-muted";
    badge.textContent = "Offline";
    renderOptimizerSummary(null);
  }
}

async function _runStatusRefreshLoop() {
  statusRefreshInFlight = true;
  try {
    do {
      statusRefreshQueued = false;
      try {
        const res = await fetch("/api/status", { cache: "no-store", headers: buildAuthHeaders() });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        document.getElementById("statUptime").textContent = fmtDuration(data.uptime_sec);
        document.getElementById("statBackend").textContent = data.backend_mode || "-";
        const sysCpu = typeof data.system_cpu_percent === "number" && Number.isFinite(data.system_cpu_percent)
          ? data.system_cpu_percent.toFixed(1) + "%"
          : "-";
        const sysRam = typeof data.system_ram_percent === "number" && Number.isFinite(data.system_ram_percent)
          ? data.system_ram_percent.toFixed(1) + "%"
          : "-";
        const sysEl = document.getElementById("statSystem");
        if (sysEl) sysEl.textContent = "CPU " + sysCpu + " | RAM " + sysRam;
        const summary = data.summary || {};
        const accList = Array.isArray(data.accounts) ? data.accounts : [];
        const rtMap = Object.create(null);
        let uniqueErrOrHalted = 0;
        for (const acc of accList) {
          if (acc && acc.account_id) rtMap[acc.account_id] = acc;
          if (acc && (acc.halted || acc.state === "halted" || acc.state === "error" || (acc.last_error_code !== null && acc.last_error_code !== undefined))) {
            uniqueErrOrHalted += 1;
          }
        }
        lastRuntimeAccounts = rtMap;
        document.getElementById("statAccounts").textContent = String(summary.total_accounts ?? accList.length);
        document.getElementById("statHealthy").textContent = String(summary.healthy ?? 0);
        const errCount = accList.length > 0 ? uniqueErrOrHalted : Math.max(summary.errors ?? 0, summary.halted ?? 0);
        document.getElementById("statErrors").textContent = String(errCount);
        document.getElementById("statSync").textContent = fmtTime(data.timestamp);
        document.getElementById("autoStatus").textContent = "Tự động cập nhật mỗi 2s / Auto-refresh 2s";
        tokenInput.placeholder = data.auth_required ? "Bearer Token (bắt buộc / required)" : "Bearer Token (tùy chọn / optional)";
        renderUnmatchedErrors(data.unmatched_error_events, data.unmatched_error_events_count);
        renderAccounts(accList);
        renderEvents(data.events || []);
      } catch (err) {
        document.getElementById("autoStatus").textContent = "Mất kết nối / Disconnected";
      }
    } while (statusRefreshQueued);
  } finally {
    statusRefreshInFlight = false;
    statusRefreshPromise = null;
  }
}

function refreshStatus() {
  if (statusRefreshInFlight) {
    statusRefreshQueued = true;
    return statusRefreshPromise || Promise.resolve();
  }
  statusRefreshPromise = _runStatusRefreshLoop();
  return statusRefreshPromise;
}

async function refreshAll() {
  await Promise.all([refreshStatus(), refreshConfig()]);
}

refreshAll();
setInterval(() => {
  if (document.hidden) return;
  refreshStatus();
}, 2000);
</script>
</body>
</html>
"""


_HTML_CACHE_LOCK = threading.Lock()
_HTML_CACHE: dict[str, tuple[bytes, bytes]] = {}


def _get_cached_dashboard_html_bytes(tool_name: str = "Potato Rejoin") -> tuple[bytes, bytes]:
    """Return cached ``(raw_utf8_bytes, gzip_bytes)`` for *tool_name*."""
    key = str(tool_name)
    with _HTML_CACHE_LOCK:
        cached = _HTML_CACHE.get(key)
        if cached is not None:
            return cached
    raw = render_dashboard_html(key).encode("utf-8")
    gz = gzip.compress(raw, compresslevel=6)
    with _HTML_CACHE_LOCK:
        if len(_HTML_CACHE) >= _HTML_CACHE_MAX_ENTRIES:
            _HTML_CACHE.clear()
        _HTML_CACHE[key] = (raw, gz)
    return raw, gz


def _client_accepts_gzip(accept_encoding: Optional[str]) -> bool:
    if not accept_encoding:
        return False
    for item in accept_encoding.split(","):
        parts = [seg.strip().lower() for seg in item.split(";") if seg.strip()]
        if not parts:
            continue
        coding = parts[0]
        if coding not in ("gzip", "x-gzip"):
            continue
        q_val = 1.0
        for param in parts[1:]:
            if "=" in param:
                p_key, p_val = param.split("=", 1)
                if p_key.strip() == "q":
                    try:
                        q_val = float(p_val.strip())
                    except ValueError:
                        q_val = 0.0
                    break
        if math.isfinite(q_val) and q_val > 0.0:
            return True
    return False


def render_dashboard_html(tool_name: str = "Potato Rejoin") -> str:
    """Return a self-contained dark-mode Vietnamese/English Web Dashboard HTML page."""
    safe_title = html.escape(tool_name)
    return _DASHBOARD_HTML_TEMPLATE.replace("__POTATO_TOOL_NAME__", safe_title)


class _DashboardRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler for heartbeat ingestion, control, screencap, config editor, and dashboard."""

    server_version = "PotatoRejoinHTTP/1.0"
    timeout = _DEFAULT_REQUEST_TIMEOUT_SEC

    @property
    def state(self) -> DashboardState:
        return self.server.dashboard_state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        LOGGER.debug("HTTP %s - " + format, self.address_string(), *args)

    def _send_bytes_maybe_gzip(
        self,
        status: int,
        content_type: str,
        raw: bytes,
        *,
        precompressed_gz: Optional[bytes] = None,
    ) -> None:
        use_negotiation = len(raw) >= _GZIP_MIN_BYTES
        body = raw
        compressed = False
        ae_headers = self.headers.get_all("Accept-Encoding") if hasattr(self.headers, "get_all") else None
        accept_encoding = ", ".join(ae_headers) if ae_headers else self.headers.get("Accept-Encoding")
        if use_negotiation and _client_accepts_gzip(accept_encoding):
            body = precompressed_gz if precompressed_gz is not None else gzip.compress(raw, compresslevel=6)
            compressed = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        if use_negotiation:
            self.send_header("Vary", "Accept-Encoding")
        if compressed:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        raw = _dumps_strict_json(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes_maybe_gzip(status, "application/json; charset=utf-8", raw)

    def _send_html(self, status: int, body: str) -> None:
        raw = body.encode("utf-8")
        self._send_bytes_maybe_gzip(status, "text/html; charset=utf-8", raw)

    def _send_html_bytes(self, status: int, raw: bytes, gz: Optional[bytes] = None) -> None:
        self._send_bytes_maybe_gzip(status, "text/html; charset=utf-8", raw, precompressed_gz=gz)

    def _send_png(
        self,
        status: int,
        png_bytes: bytes,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "image/png")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(png_bytes)))
        if extra_headers:
            for key, val in extra_headers.items():
                self.send_header(str(key), str(val))
        self.end_headers()
        self.wfile.write(png_bytes)

    def _parse_content_length_headers(self) -> tuple[Optional[int], Optional[tuple[int, str]]]:
        cl_values = self.headers.get_all("Content-Length") or []
        if not cl_values:
            return None, None
        parsed_lengths: list[int] = []
        for raw_cl in cl_values:
            for part in raw_cl.split(","):
                tok = part.strip()
                if not tok or not tok.isascii() or not tok.isdigit():
                    return None, (HTTPStatus.BAD_REQUEST, "Invalid Content-Length header")
                parsed_lengths.append(int(tok))
        if not parsed_lengths or len(set(parsed_lengths)) != 1:
            return None, (HTTPStatus.BAD_REQUEST, "Conflicting Content-Length headers")
        return parsed_lengths[0], None

    def _read_chunked_bytes(
        self,
        max_bytes: int,
    ) -> tuple[Optional[bytes], Optional[tuple[int, str]]]:
        chunks = bytearray()
        total = 0
        while True:
            size_line = self.rfile.readline(4096)
            if not size_line or not size_line.endswith(b"\n"):
                return None, (HTTPStatus.BAD_REQUEST, "Malformed chunked transfer encoding")
            size_part = size_line.split(b";", 1)[0].strip()
            if not size_part or not all(ch in b"0123456789abcdefABCDEF" for ch in size_part):
                return None, (HTTPStatus.BAD_REQUEST, "Invalid chunk size")
            chunk_len = int(size_part, 16)
            if chunk_len == 0:
                for _ in range(64):
                    trailer = self.rfile.readline(4096)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                else:
                    return None, (HTTPStatus.BAD_REQUEST, "Too many chunked trailers")
                self._body_consumed = True
                return bytes(chunks), None
            if total + chunk_len > max_bytes:
                return None, (HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload exceeds 1 MiB limit")
            data = self.rfile.read(chunk_len)
            if len(data) < chunk_len:
                return None, (HTTPStatus.BAD_REQUEST, "Truncated chunked body")
            crlf = self.rfile.read(2)
            if crlf != b"\r\n":
                return None, (HTTPStatus.BAD_REQUEST, "Malformed chunk terminator")
            chunks.extend(data)
            total += chunk_len

    def _drain_unread_body(self, max_bytes: int = _DRAIN_BODY_MAX_BYTES) -> None:
        """Drain small unread POST/DELETE bodies before early responses to avoid TCP RST."""
        if getattr(self, "_body_consumed", False):
            return
        expect = (self.headers.get("Expect") or "").strip().lower()
        if "100-continue" in expect:
            return
        te_values = self.headers.get_all("Transfer-Encoding") or []
        cl_values = self.headers.get_all("Content-Length") or []
        if te_values and cl_values:
            return
        if te_values:
            codings = [
                part.strip().lower()
                for val in te_values
                for part in val.split(",")
                if part.strip()
            ]
            if codings == ["chunked"]:
                try:
                    self._read_chunked_bytes(max_bytes)
                except (OSError, TimeoutError):
                    pass
                self._body_consumed = True
            return
        length, cl_err = self._parse_content_length_headers()
        if cl_err is not None or length is None or length <= 0 or length > max_bytes:
            return
        remaining = length
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 8192))
                if not chunk:
                    break
                remaining -= len(chunk)
        except (OSError, TimeoutError):
            pass
        self._body_consumed = True

    def _require_bearer_auth(self) -> bool:
        if self.state.check_bearer_auth(self.headers.get("Authorization")):
            return True
        self._drain_unread_body()
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"ok": False, "error": "Unauthorized: invalid or missing bearer token"},
        )
        return False

    def _capture_screencap_bytes(self) -> tuple[Optional[bytes], Optional[tuple[int, str]]]:
        return self.state._capture_screencap_bytes()

    def _read_json_body(self) -> tuple[Optional[dict[str, Any]], Optional[tuple[int, str]]]:
        te_values = self.headers.get_all("Transfer-Encoding") or []
        cl_values = self.headers.get_all("Content-Length") or []
        if te_values and cl_values:
            return None, (
                HTTPStatus.BAD_REQUEST,
                "Conflicting Transfer-Encoding and Content-Length headers",
            )

        if te_values:
            codings = [
                part.strip().lower()
                for val in te_values
                for part in val.split(",")
                if part.strip()
            ]
            if codings != ["chunked"]:
                return None, (HTTPStatus.BAD_REQUEST, "Unsupported Transfer-Encoding header")
            raw_bytes, chunk_err = self._read_chunked_bytes(MAX_REQUEST_BODY_BYTES)
            if chunk_err is not None:
                return None, chunk_err
            assert raw_bytes is not None
            if not raw_bytes:
                return {}, None
        else:
            if not cl_values:
                return None, (HTTPStatus.LENGTH_REQUIRED, "Missing Content-Length header")
            length, cl_err = self._parse_content_length_headers()
            if cl_err is not None:
                return None, cl_err
            assert length is not None
            if length > MAX_REQUEST_BODY_BYTES:
                return None, (HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload exceeds 1 MiB limit")
            if length == 0:
                self._body_consumed = True
                return {}, None
            raw_bytes = self.rfile.read(length)
            self._body_consumed = True
            if len(raw_bytes) < length:
                return None, (HTTPStatus.BAD_REQUEST, "Truncated JSON body")

        try:
            parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return None, (HTTPStatus.BAD_REQUEST, f"Invalid JSON body: {exc}")
        if not isinstance(parsed, dict):
            return None, (HTTPStatus.BAD_REQUEST, "JSON body must be an object")
        return parsed, None

    def _handle_delete_account(
        self,
        parsed: urllib.parse.ParseResult,
        *,
        path_account_id: Optional[str] = None,
        allow_body: bool = True,
    ) -> None:
        if not self._require_bearer_auth():
            return

        qs = urllib.parse.parse_qs(parsed.query)
        raw_id: Any = qs.get("id", [None])[0] or qs.get("account_id", [None])[0] or path_account_id
        has_body_header = (
            self.headers.get("Content-Length") is not None
            or self.headers.get("Transfer-Encoding") is not None
        )
        if raw_id is None and allow_body and has_body_header:
            body, err = self._read_json_body()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert body is not None
            raw_id = body.get("id") if "id" in body else body.get("account_id")
        elif has_body_header:
            self._drain_unread_body()

        handler = self.state.account_delete_handler
        if handler is None:
            self._send_json(
                HTTPStatus.NOT_IMPLEMENTED,
                {"ok": False, "error": "Account delete handler is not configured"},
            )
            return

        account_id = str(raw_id).strip() if raw_id is not None else ""
        if not account_id:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "Missing account id (?id=<account_id> or JSON id)"},
            )
            return

        try:
            res = handler(account_id)
        except KeyError:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "error": f"Account {account_id!r} not found"},
            )
            return
        except (TypeError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
            return

        out = (
            to_serializable(dict(res))
            if isinstance(res, Mapping)
            else {"ok": True, "result": to_serializable(res)}
        )
        out.setdefault("ok", True)
        _sanitize_api_response_block(out)
        if out.get("ok") is False:
            err_msg = str(out.get("error") or "")
            status = HTTPStatus.NOT_FOUND if "not found" in err_msg.lower() else HTTPStatus.BAD_REQUEST
        else:
            status = HTTPStatus.OK
        self._send_json(status, out)

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            raw_html, gz_html = _get_cached_dashboard_html_bytes(self.state.tool_name)
            self._send_html_bytes(HTTPStatus.OK, raw_html, gz=gz_html)
            return
        if path == "/api/status":
            try:
                snapshot = self.state.build_status_snapshot()
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, snapshot)
            return
        if path == "/api/screencap":
            png_bytes, err, analysis_dict, _an_err = self.state._capture_screencap_and_analysis()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert png_bytes is not None
            headers: dict[str, str] = {}
            if analysis_dict is not None:
                headers["X-Potato-Modal-Detected"] = (
                    "true" if analysis_dict.get("modal_detected") else "false"
                )
                headers["X-Potato-Black"] = (
                    "true" if analysis_dict.get("black_or_blank") else "false"
                )
                header_payload = dict(analysis_dict)
                header_payload["ok"] = True
                encoded_analysis = _dumps_strict_json(header_payload, ensure_ascii=True)
                if len(encoded_analysis) <= _MAX_ANALYSIS_HEADER_BYTES:
                    headers["X-Potato-Screen-Analysis"] = encoded_analysis
            self._send_png(HTTPStatus.OK, png_bytes, extra_headers=headers)
            return
        if path == "/api/screencap/analyze":
            png_bytes, err, analysis_dict, an_err = self.state._capture_screencap_and_analysis()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert png_bytes is not None
            if analysis_dict is None:
                self._send_json(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    {"ok": False, "error": f"Invalid PNG frame: {an_err or 'invalid image'}"},
                )
                return
            payload = dict(analysis_dict)
            payload["ok"] = True
            self._send_json(HTTPStatus.OK, payload)
            return
        if path == "/api/config":
            provider = self.state.config_provider
            if provider is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": "Config provider is not configured"},
                )
                return
            try:
                raw_cfg = provider()
                sanitized = sanitize_config_for_api(raw_cfg)
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return
            sanitized["ok"] = True
            self._send_json(HTTPStatus.OK, sanitized)
            return
        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})

    def do_POST(self) -> None:
        self._body_consumed = False
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/heartbeat":
            body, err = self._read_json_body()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert body is not None
            try:
                key, payload = self.state.record_http_heartbeat(body)
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "account_key": key,
                    "timestamp": payload.timestamp,
                    "received_at": payload.received_at,
                },
            )
            return

        if path == "/api/event":
            body, err = self._read_json_body()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert body is not None
            try:
                key, event = self.state.record_http_event(body)
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "account_key": key,
                    "kind": event.kind,
                    "error_code": event.error_code,
                    "timestamp": event.timestamp,
                },
            )
            return

        if path == "/api/control":
            if not self._require_bearer_auth():
                return

            body, err = self._read_json_body()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert body is not None

            raw_action = body.get("action") or body.get("command")
            if not isinstance(raw_action, str) or not raw_action.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Missing action"})
                return

            action = _ACTION_ALIASES.get(raw_action.strip().lower())
            if action not in VALID_CONTROL_ACTIONS:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": f"Unsupported action {raw_action!r}; expected one of {sorted(VALID_CONTROL_ACTIONS)}",
                    },
                )
                return

            raw_acc = body.get("account_id") if "account_id" in body else body.get("accountId")
            raw_pkg = body.get("package_name") if "package_name" in body else body.get("packageName")
            account_id = str(raw_acc).strip() if raw_acc is not None and str(raw_acc).strip() else None
            package_name = str(raw_pkg).strip() if raw_pkg is not None and str(raw_pkg).strip() else None

            if action != "restore_display" and account_id is None and package_name is None:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": f"Action {action!r} requires account_id or package_name"},
                )
                return

            extra_params = {
                k: v
                for k, v in body.items()
                if k not in ("action", "command", "account_id", "accountId", "package_name", "packageName")
            }
            try:
                cmd = self.state.enqueue_control(
                    action,
                    account_id=account_id,
                    package_name=package_name,
                    params=extra_params,
                )
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "queued": True, "command": to_serializable(cmd)},
            )
            return

        if path == "/api/config/account":
            if not self._require_bearer_auth():
                return

            body, err = self._read_json_body()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert body is not None

            handler = self.state.account_upsert_handler
            if handler is None:
                self._send_json(
                    HTTPStatus.NOT_IMPLEMENTED,
                    {"ok": False, "error": "Account upsert handler is not configured"},
                )
                return

            try:
                res = handler(body)
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            except KeyError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": f"Missing required field: {exc}"},
                )
                return
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return

            out = (
                to_serializable(dict(res))
                if isinstance(res, Mapping)
                else {"ok": True, "result": to_serializable(res)}
            )
            out.setdefault("ok", True)
            _sanitize_api_response_block(out)
            status = HTTPStatus.BAD_REQUEST if out.get("ok") is False else HTTPStatus.OK
            self._send_json(status, out)
            return

        if path == "/api/config/account/delete":
            self._handle_delete_account(parsed, allow_body=True)
            return

        if path == "/api/actions":
            if not self._require_bearer_auth():
                return

            body, err = self._read_json_body()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert body is not None

            raw_action = body.get("action")
            if not isinstance(raw_action, str) or not raw_action.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Missing action"})
                return
            action = raw_action.strip().lower()
            if action not in VALID_DASHBOARD_ACTIONS:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": f"Unsupported action {raw_action!r}; expected one of {sorted(VALID_DASHBOARD_ACTIONS)}",
                    },
                )
                return

            handler = self.state.action_handler
            if handler is None:
                self._send_json(
                    HTTPStatus.NOT_IMPLEMENTED,
                    {"ok": False, "error": "Action handler is not configured"},
                )
                return

            try:
                res = handler(action, body)
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return

            out = (
                to_serializable(dict(res))
                if isinstance(res, Mapping)
                else {"ok": True, "result": to_serializable(res)}
            )
            out.setdefault("ok", True)
            _sanitize_api_response_block(out)
            status = HTTPStatus.BAD_REQUEST if out.get("ok") is False else HTTPStatus.OK
            self._send_json(status, out)
            return

        self._drain_unread_body()
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})

    def do_DELETE(self) -> None:
        self._body_consumed = False
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/api/config/account" or path.startswith("/api/config/account/"):
            path_id: Optional[str] = None
            if path.startswith("/api/config/account/"):
                raw_suffix = urllib.parse.unquote(path[len("/api/config/account/") :]).strip()
                path_id = raw_suffix or None
            self._handle_delete_account(parsed, path_account_id=path_id, allow_body=True)
            return
        self._drain_unread_body()
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})


class _PotatoThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[BaseHTTPRequestHandler],
        dashboard_state: DashboardState,
    ) -> None:
        self.dashboard_state = dashboard_state
        super().__init__(server_address, request_handler_class)


class PotatoDashboardServer:
    """Lifecycle wrapper around ThreadingHTTPServer for Potato Rejoin."""

    def __init__(
        self,
        config: Optional[ServerConfig] = None,
        *,
        host: Optional[str] = None,
        port: Optional[int] = None,
        auth_token: Optional[str] = None,
        heartbeat_store: Optional[HeartbeatStore] = None,
        state: Optional[DashboardState] = None,
        accounts: Optional[Sequence[AccountProfile]] = None,
        tool_name: Optional[str] = None,
        backend_mode: Optional[str] = None,
        status_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        on_control: Optional[Callable[[ControlCommand], None]] = None,
        screencap_provider: Optional[Callable[[], Optional[bytes]]] = None,
        config_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        account_upsert_handler: Optional[Callable[[Mapping[str, Any]], Mapping[str, Any]]] = None,
        account_delete_handler: Optional[Callable[[str], Mapping[str, Any]]] = None,
        action_handler: Optional[Callable[[str, Mapping[str, Any]], Mapping[str, Any]]] = None,
        screencap_cache_ttl_sec: Optional[float] = None,
    ) -> None:
        base_cfg = config or ServerConfig()
        bind_host = base_cfg.host if host is None else host
        bind_port = base_cfg.port if port is None else int(port)
        resolved_token = base_cfg.auth_token if auth_token is None else auth_token

        if state is not None:
            self.state = state
            if auth_token is not None:
                with self.state._lock:
                    self.state.auth_token = auth_token.strip() if auth_token.strip() else None
            elif config is not None and config.auth_token is not None and self.state.auth_token is None:
                with self.state._lock:
                    self.state.auth_token = (
                        config.auth_token.strip() if config.auth_token.strip() else None
                    )
            if tool_name is not None:
                self.state.set_tool_name(tool_name)
            if backend_mode is not None:
                self.state.set_backend_mode(backend_mode)
            if status_provider is not None:
                self.state.status_provider = status_provider
            if on_control is not None:
                self.state.on_control = on_control
            if screencap_provider is not None:
                self.state.screencap_provider = screencap_provider
            if config_provider is not None:
                self.state.config_provider = config_provider
            if account_upsert_handler is not None:
                self.state.account_upsert_handler = account_upsert_handler
            if account_delete_handler is not None:
                self.state.account_delete_handler = account_delete_handler
            if action_handler is not None:
                self.state.action_handler = action_handler
            if screencap_cache_ttl_sec is not None:
                parsed_ttl = float(screencap_cache_ttl_sec)
                self.state.screencap_cache_ttl_sec = (
                    parsed_ttl if math.isfinite(parsed_ttl) and parsed_ttl > 0.0 else 0.0
                )
        else:
            parsed_ttl = 0.0 if screencap_cache_ttl_sec is None else float(screencap_cache_ttl_sec)
            self.state = DashboardState(
                heartbeat_store=heartbeat_store,
                accounts=accounts,
                tool_name="Potato Rejoin" if tool_name is None else tool_name,
                backend_mode="auto" if backend_mode is None else backend_mode,
                auth_token=resolved_token,
                status_provider=status_provider,
                on_control=on_control,
                screencap_provider=screencap_provider,
                config_provider=config_provider,
                account_upsert_handler=account_upsert_handler,
                account_delete_handler=account_delete_handler,
                action_handler=action_handler,
                screencap_cache_ttl_sec=(
                    parsed_ttl if math.isfinite(parsed_ttl) and parsed_ttl > 0.0 else 0.0
                ),
            )

        self._httpd = _PotatoThreadingHTTPServer(
            (bind_host, bind_port),
            _DashboardRequestHandler,
            self.state,
        )
        self._lifecycle_lock = threading.Lock()
        self._serving = False
        self._serve_thread: Optional[threading.Thread] = None
        self._thread: Optional[threading.Thread] = None
        self._closed = False

    @property
    def host(self) -> str:
        return str(self._httpd.server_address[0])

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        display_host = "127.0.0.1" if self.host == "0.0.0.0" else self.host
        return f"http://{display_host}:{self.port}"

    @property
    def heartbeat_store(self) -> HeartbeatStore:
        return self.state.heartbeat_store

    @property
    def status_provider(self) -> Optional[Callable[[], Mapping[str, Any]]]:
        return self.state.status_provider

    @status_provider.setter
    def status_provider(self, fn: Optional[Callable[[], Mapping[str, Any]]]) -> None:
        self.state.status_provider = fn

    @property
    def on_control(self) -> Optional[Callable[[ControlCommand], None]]:
        return self.state.on_control

    @on_control.setter
    def on_control(self, fn: Optional[Callable[[ControlCommand], None]]) -> None:
        self.state.on_control = fn

    @property
    def screencap_provider(self) -> Optional[Callable[[], Optional[bytes]]]:
        return self.state.screencap_provider

    @screencap_provider.setter
    def screencap_provider(self, fn: Optional[Callable[[], Optional[bytes]]]) -> None:
        self.state.screencap_provider = fn

    @property
    def config_provider(self) -> Optional[Callable[[], Mapping[str, Any]]]:
        return self.state.config_provider

    @config_provider.setter
    def config_provider(self, fn: Optional[Callable[[], Mapping[str, Any]]]) -> None:
        self.state.config_provider = fn

    @property
    def account_upsert_handler(self) -> Optional[Callable[[Mapping[str, Any]], Mapping[str, Any]]]:
        return self.state.account_upsert_handler

    @account_upsert_handler.setter
    def account_upsert_handler(
        self, fn: Optional[Callable[[Mapping[str, Any]], Mapping[str, Any]]]
    ) -> None:
        self.state.account_upsert_handler = fn

    @property
    def account_delete_handler(self) -> Optional[Callable[[str], Mapping[str, Any]]]:
        return self.state.account_delete_handler

    @account_delete_handler.setter
    def account_delete_handler(self, fn: Optional[Callable[[str], Mapping[str, Any]]]) -> None:
        self.state.account_delete_handler = fn

    @property
    def action_handler(self) -> Optional[Callable[[str, Mapping[str, Any]], Mapping[str, Any]]]:
        return self.state.action_handler

    @action_handler.setter
    def action_handler(
        self, fn: Optional[Callable[[str, Mapping[str, Any]], Mapping[str, Any]]]
    ) -> None:
        self.state.action_handler = fn

    def _serve_forever_tracked(self) -> None:
        try:
            self._httpd.serve_forever()
        finally:
            with self._lifecycle_lock:
                self._serving = False
                self._serve_thread = None

    def start(self, *, background: bool = True) -> None:
        """Start serving HTTP requests (in a daemon thread by default)."""
        if not background:
            with self._lifecycle_lock:
                if self._closed:
                    raise RuntimeError("Cannot restart a closed PotatoDashboardServer")
                if self._serving:
                    return
                self._serve_thread = threading.current_thread()
                self._serving = True
            self._serve_forever_tracked()
            return
        with self._lifecycle_lock:
            if self._closed:
                raise RuntimeError("Cannot restart a closed PotatoDashboardServer")
            if self._serving or (self._thread is not None and self._thread.is_alive()):
                return
            thread = threading.Thread(
                target=self._serve_forever_tracked,
                name="potato-rejoin-http",
                daemon=True,
            )
            self._thread = thread
            self._serve_thread = thread
            self._serving = True
            try:
                thread.start()
            except BaseException:
                self._serving = False
                self._serve_thread = None
                self._thread = None
                raise

    def stop(self) -> None:
        """Shut down the HTTP server and release its listening socket cleanly."""
        with self._lifecycle_lock:
            if self._closed:
                return
            self._closed = True
            serving = self._serving
            serve_thread = self._serve_thread
            thread = self._thread
        current = threading.current_thread()
        if serving and current is not serve_thread:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
        elif serving:
            try:
                self._httpd._BaseServer__shutdown_request = True  # type: ignore[attr-defined]
            except Exception:
                pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
        if thread is not None and thread is not current and thread.is_alive():
            thread.join(timeout=3.0)

    def drain_control_commands(self) -> list[ControlCommand]:
        return self.state.drain_control_commands()

    def update_account_status(self, status: AccountRuntimeStatus) -> None:
        self.state.update_account_status(status)

    def set_account_statuses(self, statuses: Sequence[AccountRuntimeStatus]) -> None:
        self.state.set_account_statuses(statuses)

    def set_backend_mode(self, mode: str) -> None:
        self.state.set_backend_mode(mode)

    def __enter__(self) -> PotatoDashboardServer:
        self.start(background=True)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


DashboardServer = PotatoDashboardServer


def create_dashboard_server(
    config: Optional[ServerConfig] = None,
    **kwargs: Any,
) -> PotatoDashboardServer:
    """Create a ``PotatoDashboardServer`` instance from ``ServerConfig`` and optional overrides."""
    return PotatoDashboardServer(config=config, **kwargs)


__all__ = [
    "ControlCommand",
    "DashboardServer",
    "DashboardState",
    "MAX_REQUEST_BODY_BYTES",
    "PotatoDashboardServer",
    "VALID_CONTROL_ACTIONS",
    "VALID_DASHBOARD_ACTIONS",
    "create_dashboard_server",
    "render_dashboard_html",
    "sanitize_config_for_api",
]
