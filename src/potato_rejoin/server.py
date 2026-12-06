"""Stdlib ThreadingHTTPServer for Lua bridge ingestion, control API, and Web Dashboard."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import html
import json
import logging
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
VALID_CONTROL_ACTIONS = frozenset({"pause", "resume", "rejoin_now", "restore_display"})
VALID_DASHBOARD_ACTIONS = frozenset({"scan_packages", "check_cookies", "deploy_bridge"})
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
_ACTION_ALIASES = {
    "pause": "pause",
    "resume": "resume",
    "rejoin_now": "rejoin_now",
    "rejoin": "rejoin_now",
    "restore_display": "restore_display",
}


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
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, masked_path, masked_query, ""))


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
    cloned: dict[str, Any] = json.loads(json.dumps(dict(serialized), ensure_ascii=False))
    _sanitize_config_block(cloned)
    nested = cloned.get("config")
    if isinstance(nested, dict):
        _sanitize_config_block(nested)
    return cloned


@dataclass(frozen=True)
class ControlCommand:
    """Control action queued from POST /api/control for WatchdogEngine."""

    command_id: int
    action: str
    account_id: Optional[str] = None
    package_name: Optional[str] = None
    requested_at: float = 0.0
    params: dict[str, Any] = field(default_factory=dict)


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

        self._account_statuses: dict[str, AccountRuntimeStatus] = {}
        self._control_queue: deque[ControlCommand] = deque(maxlen=256)
        self._next_cmd_id = 1

        if accounts:
            for acc in accounts:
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

    def record_http_heartbeat(self, data: Mapping[str, Any], *, now: Optional[float] = None) -> tuple[str, HeartbeatPayload]:
        now_ts = time.time() if now is None else float(now)
        payload = HeartbeatPayload.from_dict(data, source="http", received_at=now_ts)
        if "timestamp" not in data and "ts" not in data:
            payload.timestamp = now_ts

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
                st.last_heartbeat_ts = payload.timestamp if payload.timestamp > 0 else now_ts
                st.heartbeat_age_sec = max(0.0, now_ts - st.last_heartbeat_ts)
                if payload.place_id is not None:
                    st.place_id = payload.place_id
                if payload.job_id is not None:
                    st.job_id = payload.job_id
                if payload.fps is not None:
                    st.fps = payload.fps
                if payload.error_code is not None:
                    st.last_error_code = payload.error_code
                if payload.error_message:
                    st.last_error_message = payload.error_message
                if not st.paused and not st.halted and st.state in ("initializing", "monitoring", "unknown"):
                    st.state = "running"
                st.updated_at = now_ts
        return key, payload

    def record_http_event(self, data: Mapping[str, Any], *, now: Optional[float] = None) -> tuple[str, DetectionEvent]:
        now_ts = time.time() if now is None else float(now)
        raw_code = data.get("errorCode") if "errorCode" in data else data.get("error_code")
        error_code: Optional[int] = None
        if raw_code is not None and not isinstance(raw_code, bool):
            try:
                error_code = int(raw_code)
            except (TypeError, ValueError):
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

        raw_acc = data.get("accountId") if "accountId" in data else data.get("account_id")
        raw_pkg = (
            data.get("packageName")
            if "packageName" in data
            else data.get("package_name") or data.get("packageHint")
        )
        raw_ts = data.get("ts") if "ts" in data else data.get("timestamp")
        event_ts = now_ts
        if raw_ts is not None and not isinstance(raw_ts, bool):
            try:
                parsed_ts = float(raw_ts)
                if parsed_ts > 0:
                    event_ts = parsed_ts
            except (TypeError, ValueError):
                pass

        details: dict[str, Any] = {}
        for k in ("username", "userId", "user_id", "placeId", "place_id", "jobId", "job_id", "teleportResult"):
            if k in data and data[k] is not None:
                details[k] = data[k]

        event = DetectionEvent(
            kind=kind,
            account_id=str(raw_acc) if raw_acc is not None else None,
            package_name=str(raw_pkg) if raw_pkg is not None else None,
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
                st.last_error_code = event.error_code
                st.last_error_message = event.message or st.last_error_message
                st.last_event_kind = event.kind
                st.updated_at = now_ts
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
        return hmac.compare_digest(supplied, expected)

    def build_status_snapshot(self, *, now: Optional[float] = None) -> dict[str, Any]:
        """Build the live JSON payload returned by GET /api/status."""
        now_ts = time.time() if now is None else float(now)
        if self.status_provider is not None:
            provided = dict(self.status_provider())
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
                if hb is not None and hb.timestamp > 0:
                    entry["last_heartbeat_ts"] = hb.timestamp
                    entry["heartbeat_age_sec"] = round(max(0.0, now_ts - hb.timestamp), 2)
                    if hb.fps is not None:
                        entry["fps"] = hb.fps
                    if hb.place_id is not None:
                        entry["place_id"] = hb.place_id
                    if hb.job_id is not None:
                        entry["job_id"] = hb.job_id
                elif entry.get("last_heartbeat_ts"):
                    entry["heartbeat_age_sec"] = round(
                        max(0.0, now_ts - float(entry["last_heartbeat_ts"])), 2
                    )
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

  <section class="stats">
    <div class="stat-card"><div class="stat-label">Thời gian chạy / Uptime</div><div id="statUptime" class="stat-val">-</div></div>
    <div class="stat-card"><div class="stat-label">Chế độ / Backend</div><div id="statBackend" class="stat-val">-</div></div>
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

let configAccountsById = {};
let editingAccountId = null;
let editingHasMaskedCookie = false;
let lastScreenUrl = null;
let autoCaptureTimer = null;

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
  setTimeout(() => el.classList.remove("show"), 5000);
}

function badgeClass(acc) {
  if (acc.halted || acc.state === "halted" || acc.state === "error") return "b-danger";
  if (acc.paused || acc.state === "paused") return "b-muted";
  if (acc.state === "rejoining" || acc.state === "launching") return "b-warn";
  if (acc.state === "running" || acc.state === "healthy") return "b-ok";
  return "b-info";
}

function isMaskedSecret(val) {
  if (!val) return false;
  return val === "<redacted>" || val === "***" || (val.indexOf("...") !== -1 && val.indexOf("(len=") !== -1);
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
    const res = await fetch("/api/screencap?t=" + ts, { cache: "no-store" });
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
    let badgeText = "OK";
    let badgeCls = "b-ok";
    let metaText = "Size: " + blob.size + " bytes";

    try {
      const aRes = await fetch("/api/screencap/analyze?t=" + ts, { cache: "no-store" });
      if (aRes.ok) {
        const aData = await aRes.json();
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
  }
}

document.getElementById("autoCaptureToggle").addEventListener("change", (ev) => {
  if (autoCaptureTimer) {
    clearInterval(autoCaptureTimer);
    autoCaptureTimer = null;
  }
  if (ev.target.checked) {
    captureScreen();
    autoCaptureTimer = setInterval(captureScreen, 5000);
  }
});

function resetAccountForm() {
  editingAccountId = null;
  editingHasMaskedCookie = false;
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
  document.getElementById("accCheckInterval").value = "15";
  document.getElementById("accHeartbeatTimeout").value = "60";
  document.getElementById("accMaxRejoins").value = "12";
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

function openEditAccountForm(accountId, fallbackRuntime) {
  const cfgAcc = configAccountsById[accountId] || fallbackRuntime || {};
  editingAccountId = accountId;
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
  document.getElementById("accUserId").value = cfgAcc.user_id ?? "";
  document.getElementById("accUsername").value = cfgAcc.username || "";
  document.getElementById("accCheckInterval").value = cfgAcc.check_interval_sec ?? 15;
  document.getElementById("accHeartbeatTimeout").value = cfgAcc.heartbeat_timeout_sec ?? 60;
  document.getElementById("accMaxRejoins").value = cfgAcc.max_rejoins_per_hour ?? 12;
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
  const rawUserId = document.getElementById("accUserId").value.trim();
  const userId = rawUserId ? Math.trunc(Number(rawUserId)) : null;
  const username = document.getElementById("accUsername").value.trim() || null;
  const cookieInput = document.getElementById("accCookieRef").value.trim();
  const checkInterval = Number(document.getElementById("accCheckInterval").value || 15);
  const hbTimeout = Number(document.getElementById("accHeartbeatTimeout").value || 60);
  const maxRejoins = Number(document.getElementById("accMaxRejoins").value || 12);
  const enabled = document.getElementById("accEnabled").checked;

  const payload = {
    id: idVal,
    name: nameVal,
    package_name: pkgVal,
    enabled: enabled,
    user_id: userId && Number.isFinite(userId) ? userId : null,
    username: username,
    place_id: Number.isFinite(placeVal) ? Math.trunc(placeVal) : 0,
    join_mode: joinMode,
    job_id: jobId,
    private_server_code: psCode,
    share_code: shareCode,
    launch_data: launchData,
    executor_workspace: workspace,
    check_interval_sec: checkInterval,
    heartbeat_timeout_sec: hbTimeout,
    max_rejoins_per_hour: Number.isFinite(maxRejoins) ? Math.trunc(maxRejoins) : 12,
  };
  if (cookieInput) {
    payload.cookie_env_or_ref = cookieInput;
  } else if (!(editingAccountId && editingHasMaskedCookie)) {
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
    const errHtml = (acc.last_error_code !== null && acc.last_error_code !== undefined) || acc.last_error_message
      ? '<div class="err-box"><b>Lỗi gần nhất / Last Error:</b> ' +
        (acc.last_error_code !== null && acc.last_error_code !== undefined ? '[Code ' + esc(acc.last_error_code) + '] ' : '') +
        esc(acc.last_error_message || acc.halt_reason || '') + '</div>'
      : '';
    const toggleBtn = acc.paused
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

let lastRuntimeAccounts = {};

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

async function refreshConfig() {
  const badge = document.getElementById("configStatusBadge");
  try {
    const res = await fetch("/api/config", { cache: "no-store" });
    if (!res.ok) {
      badge.className = "badge b-muted";
      badge.textContent = "Standalone";
      return;
    }
    const cfg = await res.json();
    const list = Array.isArray(cfg.accounts) ? cfg.accounts : [];
    const nextMap = {};
    for (const acc of list) {
      if (acc && acc.id) nextMap[acc.id] = acc;
    }
    configAccountsById = nextMap;
    badge.className = "badge b-ok";
    badge.textContent = list.length + " configured";
  } catch (_) {
    badge.className = "badge b-muted";
    badge.textContent = "Offline";
  }
}

async function refreshStatus() {
  try {
    const res = await fetch("/api/status", { cache: "no-store" });
    const data = await res.json();
    document.getElementById("statUptime").textContent = fmtDuration(data.uptime_sec);
    document.getElementById("statBackend").textContent = data.backend_mode || "-";
    const summary = data.summary || {};
    const accList = data.accounts || [];
    const rtMap = {};
    for (const acc of accList) {
      if (acc && acc.account_id) rtMap[acc.account_id] = acc;
    }
    lastRuntimeAccounts = rtMap;
    document.getElementById("statAccounts").textContent = String(summary.total_accounts ?? accList.length);
    document.getElementById("statHealthy").textContent = String(summary.healthy ?? 0);
    document.getElementById("statErrors").textContent = String((summary.errors ?? 0) + (summary.halted ?? 0));
    document.getElementById("statSync").textContent = fmtTime(data.timestamp);
    document.getElementById("autoStatus").textContent = "Tự động cập nhật mỗi 2s / Auto-refresh 2s";
    tokenInput.placeholder = data.auth_required ? "Bearer Token (bắt buộc / required)" : "Bearer Token (tùy chọn / optional)";
    renderAccounts(accList);
    renderEvents(data.events || []);
  } catch (err) {
    document.getElementById("autoStatus").textContent = "Mất kết nối / Disconnected";
  }
}

async function refreshAll() {
  await Promise.all([refreshStatus(), refreshConfig()]);
}

refreshAll();
setInterval(refreshStatus, 2000);
</script>
</body>
</html>
"""


def render_dashboard_html(tool_name: str = "Potato Rejoin") -> str:
    """Return a self-contained dark-mode Vietnamese/English Web Dashboard HTML page."""
    safe_title = html.escape(tool_name)
    return _DASHBOARD_HTML_TEMPLATE.replace("__POTATO_TOOL_NAME__", safe_title)


class _DashboardRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler for heartbeat ingestion, control, screencap, config editor, and dashboard."""

    server_version = "PotatoRejoinHTTP/1.0"

    @property
    def state(self) -> DashboardState:
        return self.server.dashboard_state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        LOGGER.debug("HTTP %s - " + format, self.address_string(), *args)

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, status: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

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

    def _require_bearer_auth(self) -> bool:
        if self.state.check_bearer_auth(self.headers.get("Authorization")):
            return True
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"ok": False, "error": "Unauthorized: invalid or missing bearer token"},
        )
        return False

    def _capture_screencap_bytes(self) -> tuple[Optional[bytes], Optional[tuple[int, str]]]:
        provider = self.state.screencap_provider
        if provider is None:
            return None, (HTTPStatus.NOT_FOUND, "Screencap provider is not configured")
        try:
            raw = provider()
        except Exception as exc:
            return None, (HTTPStatus.NOT_FOUND, f"Screencap unavailable: {exc}")
        if not raw or not isinstance(raw, (bytes, bytearray, memoryview)):
            return None, (HTTPStatus.NOT_FOUND, "Screencap unavailable")
        data = bytes(raw)
        if not data:
            return None, (HTTPStatus.NOT_FOUND, "Screencap unavailable (empty frame)")
        return data, None

    def _read_json_body(self) -> tuple[Optional[dict[str, Any]], Optional[tuple[int, str]]]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return None, (HTTPStatus.LENGTH_REQUIRED, "Missing Content-Length header")
        try:
            length = int(raw_len.strip())
        except ValueError:
            return None, (HTTPStatus.BAD_REQUEST, "Invalid Content-Length header")
        if length < 0:
            return None, (HTTPStatus.BAD_REQUEST, "Negative Content-Length")
        if length > MAX_REQUEST_BODY_BYTES:
            return None, (HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload exceeds 1 MiB limit")
        if length == 0:
            return {}, None

        raw_bytes = self.rfile.read(length)
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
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
        if raw_id is None and allow_body and self.headers.get("Content-Length") is not None:
            body, err = self._read_json_body()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert body is not None
            raw_id = body.get("id") if "id" in body else body.get("account_id")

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
        if out.get("ok") is False:
            err_msg = str(out.get("error") or "")
            status = HTTPStatus.NOT_FOUND if "not found" in err_msg.lower() else HTTPStatus.BAD_REQUEST
        else:
            status = HTTPStatus.OK
        self._send_json(status, out)

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            self._send_html(HTTPStatus.OK, render_dashboard_html(self.state.tool_name))
            return
        if path == "/api/status":
            snapshot = self.state.build_status_snapshot()
            self._send_json(HTTPStatus.OK, snapshot)
            return
        if path == "/api/screencap":
            png_bytes, err = self._capture_screencap_bytes()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert png_bytes is not None
            headers: dict[str, str] = {}
            try:
                analysis = analyze_roblox_screen(png_bytes)
                headers["X-Potato-Modal-Detected"] = "true" if analysis.modal_detected else "false"
                headers["X-Potato-Black"] = "true" if analysis.black_or_blank else "false"
            except ValueError:
                pass
            self._send_png(HTTPStatus.OK, png_bytes, extra_headers=headers)
            return
        if path == "/api/screencap/analyze":
            png_bytes, err = self._capture_screencap_bytes()
            if err is not None:
                self._send_json(err[0], {"ok": False, "error": err[1]})
                return
            assert png_bytes is not None
            try:
                analysis = analyze_roblox_screen(png_bytes)
            except ValueError as exc:
                self._send_json(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    {"ok": False, "error": f"Invalid PNG frame: {exc}"},
                )
                return
            payload = to_serializable(analysis)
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
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return
            sanitized = sanitize_config_for_api(raw_cfg)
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
            cmd = self.state.enqueue_control(
                action,
                account_id=account_id,
                package_name=package_name,
                params=extra_params,
            )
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
            if isinstance(out.get("account"), dict) and out["account"].get("cookie_env_or_ref"):
                out["account"]["cookie_env_or_ref"] = _mask_cookie_ref(
                    str(out["account"]["cookie_env_or_ref"])
                )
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
            status = HTTPStatus.BAD_REQUEST if out.get("ok") is False else HTTPStatus.OK
            self._send_json(status, out)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/api/config/account" or path.startswith("/api/config/account/"):
            path_id: Optional[str] = None
            if path.startswith("/api/config/account/"):
                raw_suffix = urllib.parse.unquote(path[len("/api/config/account/") :]).strip()
                path_id = raw_suffix or None
            self._handle_delete_account(parsed, path_account_id=path_id, allow_body=True)
            return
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
        tool_name: str = "Potato Rejoin",
        backend_mode: str = "auto",
        status_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        on_control: Optional[Callable[[ControlCommand], None]] = None,
        screencap_provider: Optional[Callable[[], Optional[bytes]]] = None,
        config_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        account_upsert_handler: Optional[Callable[[Mapping[str, Any]], Mapping[str, Any]]] = None,
        account_delete_handler: Optional[Callable[[str], Mapping[str, Any]]] = None,
        action_handler: Optional[Callable[[str, Mapping[str, Any]], Mapping[str, Any]]] = None,
    ) -> None:
        base_cfg = config or ServerConfig()
        bind_host = base_cfg.host if host is None else host
        bind_port = base_cfg.port if port is None else int(port)
        resolved_token = base_cfg.auth_token if auth_token is None else auth_token

        if state is not None:
            self.state = state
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
        else:
            self.state = DashboardState(
                heartbeat_store=heartbeat_store,
                accounts=accounts,
                tool_name=tool_name,
                backend_mode=backend_mode,
                auth_token=resolved_token,
                status_provider=status_provider,
                on_control=on_control,
                screencap_provider=screencap_provider,
                config_provider=config_provider,
                account_upsert_handler=account_upsert_handler,
                account_delete_handler=account_delete_handler,
                action_handler=action_handler,
            )

        self._httpd = _PotatoThreadingHTTPServer(
            (bind_host, bind_port),
            _DashboardRequestHandler,
            self.state,
        )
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

    def start(self, *, background: bool = True) -> None:
        """Start serving HTTP requests (in a daemon thread by default)."""
        if self._closed:
            raise RuntimeError("Cannot restart a closed PotatoDashboardServer")
        if not background:
            self._httpd.serve_forever()
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="potato-rejoin-http",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Shut down the HTTP server and release its listening socket cleanly."""
        if self._closed:
            return
        self._closed = True
        try:
            self._httpd.shutdown()
        except Exception:
            pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)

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
