"""WatchdogEngine 5-phase control loop for Potato Rejoin."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field, replace
import logging
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence

from .backends import (
    CommandResult,
    MockBackend,
    PrivilegeBackend,
    create_backend,
    get_system_memory_percent,
)
from .config import config_from_dict, config_to_dict, save_config, validate_config
from .cookie_vault import (
    NoValidBackupCookieError,
    RootRequiredError,
    _is_masked_cookie_placeholder,
    inject_cookie,
    mask_cookie,
    rotate_backup_cookie,
    validate_roblosecurity,
)
from .discord_bot import DiscordBotController
from .error_policy import (
    HourlyCircuitBreaker,
    compute_backoff_delay,
    evaluate_recovery,
    parse_error_code_from_message,
)
from .heartbeat import (
    HeartbeatEvaluation,
    HeartbeatStore,
    read_all_workspace_heartbeats,
    resolve_heartbeat_path,
)
from .launcher import (
    SequentialLaunchScheduler,
    build_am_start_args,
    build_roblox_uri,
)
from .models import (
    AccountProfile,
    AccountRuntimeStatus,
    CheckMethod,
    DetectionEvent,
    HeartbeatPayload,
    JoinMode,
    PotatoConfig,
    RecoveryAction,
    RecoveryDecision,
    to_serializable,
)
from .optimizer import (
    apply_optimizer,
    clean_package_cache,
    release_wake_lock,
    restore_display,
    restore_optimizer,
)
from .parsers import (
    LogEvent,
    ProcStatSample,
    compute_cpu_percent,
    parse_logcat_events,
    parse_meminfo_kb,
    parse_proc_stat,
    parse_resumed_activity,
)
from .roblox_api import (
    AuthClient,
    AuthInvalidError,
    GamesClient,
    PresenceClient,
    PresenceInfo,
    PresenceType,
    RobloxApiError,
    ShareLinkResolver,
)
from .screen_detector import (
    FrameDigest,
    ScreenAnalysisResult,
    _analyze_roblox_screen_with_digest,
    analyze_roblox_screen,
)
from .server import ControlCommand, PotatoDashboardServer, sanitize_config_for_api
from .setup_wizard import (
    default_bridge_source_path,
    deploy_lua_bridge,
    discover_executor_paths,
    read_bridge_template_text,
)
from .webhook import DiscordWebhookNotifier

LOGGER = logging.getLogger(__name__)

_CRITICAL_LOGCAT_KINDS = frozenset(
    {
        "lmkd_kill",
        "win_death",
        "native_crash",
        "fatal_exception",
        "process_died",
        "network_disconnect",
    }
)
_LOGCAT_TIME_PID_RE = re.compile(r"^\S+\s+\S+\s+[VDIWEFA]/[^(]+\(\s*(\d+)\):")


def _is_scoped_workspace(workspace: str, package_name: str) -> bool:
    if not workspace or not package_name:
        return False
    norm = workspace.replace("\\", "/").lower()
    return f"/android/data/{package_name.strip().lower()}/" in norm


def _is_any_scoped_workspace(workspace: str) -> bool:
    if not workspace:
        return False
    return "/android/data/" in workspace.replace("\\", "/").lower()


def _resolve_env_or_file_prefix(raw: str) -> tuple[bool, Optional[str]]:
    if raw.startswith("env:"):
        var_name = raw[4:].strip()
        if not var_name:
            return True, None
        val = os.environ.get(var_name, "").strip()
        return True, (val or None)
    if raw.startswith("file:"):
        path_str = raw[5:].strip()
        if not path_str:
            return True, None
        file_path = Path(path_str).expanduser()
        try:
            val = file_path.read_text(encoding="utf-8").strip()
            return True, (val or None)
        except OSError:
            return True, None
    return False, None


def resolve_cookie_ref(cookie_env_or_ref: Optional[str]) -> Optional[str]:
    """Resolve an `AccountProfile.cookie_env_or_ref` value into a `.ROBLOSECURITY` string.

    Supports ``env:VAR_NAME``, ``file:/path/to/cookie``, raw ``_|WARNING:...`` cookies,
    or a bare environment variable name. Returns ``None`` when unset or unresolvable.
    """
    if not cookie_env_or_ref or not cookie_env_or_ref.strip():
        return None
    raw = cookie_env_or_ref.strip()
    handled, resolved = _resolve_env_or_file_prefix(raw)
    if handled:
        return resolved
    if raw.startswith("_|WARNING:-DO-NOT-SHARE-THIS."):
        return raw
    env_val = os.environ.get(raw, "").strip()
    if env_val:
        return env_val
    return None


def resolve_secret_ref(ref: Optional[str]) -> Optional[str]:
    """Resolve a secret reference (``env:VAR``, ``file:/path``, env var, or raw token)."""
    if not ref or not ref.strip():
        return None
    raw = ref.strip()
    handled, resolved = _resolve_env_or_file_prefix(raw)
    if handled:
        return resolved
    env_val = os.environ.get(raw, "").strip()
    if env_val:
        return env_val
    return raw


@dataclass
class _AccountTracker:
    """Mutable per-account watchdog tracking state."""

    profile: AccountProfile
    status: AccountRuntimeStatus
    first_seen_ts: Optional[float] = None
    last_launch_ts: Optional[float] = None
    last_launch_wall_ts: Optional[float] = None
    next_allowed_rejoin_ts: Optional[float] = None
    last_presence_check_ts: Optional[float] = None
    last_presence: Optional[PresenceInfo] = None
    ever_seen_running: bool = False
    consecutive_frozen: int = 0
    pending_rejoin_now: bool = False
    pending_decision: Optional[RecoveryDecision] = None
    pending_event: Optional[DetectionEvent] = None
    last_job_id: Optional[str] = None
    screen_tap_attempted: bool = False
    last_meminfo_ts: Optional[float] = None
    last_meminfo_pid: Optional[int] = None
    last_pss_kb: Optional[int] = None
    last_proc_stat: Optional[ProcStatSample] = None
    last_launch_hb_ts: Optional[float] = None
    last_launch_hb_err_code: Optional[int] = None
    last_launch_hb_err_msg: Optional[str] = None
    launch_error_backoff: bool = False
    pending_is_initial_launch: bool = False
    runtime_user_id: Optional[int] = None
    runtime_username: Optional[str] = None
    pre_launch_unmatched_uids: frozenset[int] = frozenset()


def _diff_logcat_lines(previous_lines: Sequence[str], current_lines: Sequence[str]) -> list[str]:
    """Return only lines in *current_lines* that appeared after *previous_lines* in O(L) time."""
    if not current_lines:
        return []
    if not previous_lines:
        return list(current_lines)

    prev_len = len(previous_lines)
    m = min(prev_len, len(current_lines))
    prev_start = prev_len - m

    # Fast path for unchanged / pure-append snapshots
    if previous_lines[prev_len - 1] == current_lines[m - 1]:
        if all(previous_lines[prev_start + i] == current_lines[i] for i in range(m)):
            return list(current_lines[m:])

    # KMP prefix function finds the longest prefix of current_lines[:m]
    # matching a suffix of previous_lines[-m:] in guaranteed O(m) time.
    pi = [0] * m
    k = 0
    for i in range(1, m):
        line_i = current_lines[i]
        while k > 0 and current_lines[k] != line_i:
            k = pi[k - 1]
        if current_lines[k] == line_i:
            k += 1
            pi[i] = k

    q = 0
    for i in range(prev_start, prev_len):
        line_p = previous_lines[i]
        while q > 0 and current_lines[q] != line_p:
            q = pi[q - 1]
        if current_lines[q] == line_p:
            q += 1
    return list(current_lines[q:])


def _priority_log_event(events: Sequence[LogEvent]) -> Optional[LogEvent]:
    """Choose the highest-signal logcat event from a slice of new events."""
    if not events:
        return None
    priority = {
        "network_disconnect": 5,
        "native_crash": 4,
        "lmkd_kill": 3,
        "win_death": 2,
        "fatal_exception": 2,
        "process_died": 1,
    }
    best = events[0]
    best_rank = priority.get(best.kind, 0)
    for ev in events[1:]:
        rank = priority.get(ev.kind, 0)
        if rank > best_rank or (rank == best_rank and ev.error_code is not None):
            best = ev
            best_rank = rank
    return best


class WatchdogEngine:
    """5-phase Roblox Mobile watchdog and auto-rejoin orchestrator."""

    def __init__(
        self,
        config: PotatoConfig,
        *,
        config_path: Optional[str | Path] = None,
        backend: Optional[PrivilegeBackend] = None,
        heartbeat_store: Optional[HeartbeatStore] = None,
        dashboard_server: Optional[PotatoDashboardServer] = None,
        webhook_notifier: Optional[DiscordWebhookNotifier] = None,
        discord_bot: Optional[DiscordBotController] = None,
        discord_api_base_url: Optional[str] = None,
        presence_client: Optional[PresenceClient] = None,
        games_client: Optional[GamesClient] = None,
        share_link_resolver: Optional[ShareLinkResolver] = None,
        auth_client: Optional[AuthClient] = None,
        launch_scheduler: Optional[SequentialLaunchScheduler] = None,
        circuit_breaker: Optional[HourlyCircuitBreaker] = None,
        clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] = time.monotonic,
        sleeper: Optional[Callable[[float], None]] = None,
        cpu_sample_interval_sec: float = 0.15,
        cpu_freeze_threshold_percent: float = 0.2,
        post_stop_delay_sec: Optional[float] = None,
        auto_inject_cookie: bool = False,
        on_tick: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        validate_config(config)
        self.config = config
        self.config_path: Optional[Path] = Path(config_path) if config_path is not None else None
        self.backend: PrivilegeBackend = backend or create_backend(
            config.backend_mode,
            adb_serial=config.adb_serial,
            rish_path=config.rish_path,
        )
        self.heartbeat_store = heartbeat_store or HeartbeatStore(config.accounts)
        self.heartbeat_store.register_accounts(config.accounts)

        self.dashboard_server = dashboard_server
        self.webhook_notifier = webhook_notifier or DiscordWebhookNotifier(
            config.webhook,
            time_fn=monotonic_clock,
        )
        self.discord_bot: Optional[DiscordBotController] = discord_bot
        self._discord_api_base_url: Optional[str] = discord_api_base_url
        self.presence_client = presence_client or PresenceClient()
        self.games_client = games_client or GamesClient()
        self.share_link_resolver = share_link_resolver or ShareLinkResolver()
        self.auth_client = auth_client or AuthClient()

        self._clock = clock
        self._monotonic = monotonic_clock
        self._stop_event = threading.Event()
        self._sleeper: Callable[[float], None] = sleeper or self._interruptible_sleep
        self._cpu_sample_interval_sec = max(0.0, float(cpu_sample_interval_sec))
        self._cpu_freeze_threshold_percent = max(0.0, float(cpu_freeze_threshold_percent))
        if post_stop_delay_sec is not None:
            self._post_stop_delay_sec = max(0.0, float(post_stop_delay_sec))
        else:
            self._post_stop_delay_sec = 0.0 if isinstance(self.backend, MockBackend) else 1.0
        self._auto_inject_cookie = bool(auto_inject_cookie)
        self._on_tick = on_tick

        self.launch_scheduler = launch_scheduler or SequentialLaunchScheduler(
            stagger_sec=config.launch_stagger_sec,
            clock=monotonic_clock,
            sleeper=self._sleeper,
        )
        self.circuit_breaker = circuit_breaker or HourlyCircuitBreaker(
            window_sec=3600.0,
            clock=monotonic_clock,
        )

        self._lock = threading.RLock()
        self._config_write_lock = threading.Lock()
        self._is_mock_backend = isinstance(self.backend, MockBackend)
        self._ram_cache_ttl_sec: float = 0.0 if self._is_mock_backend else 4.0
        self._ram_cache_ts: Optional[float] = None
        self._ram_cache_value: Optional[float] = None
        self._meminfo_refresh_interval_sec: float = 0.0 if self._is_mock_backend else 15.0
        self._started_monotonic = float(self._monotonic())
        self._tick_count = 0
        self._optimizer_applied = False
        self._wake_lock_attempted = False
        self._prev_logcat_lines: list[str] = []
        self._prev_screen_digest: Optional[FrameDigest] = None
        self._consecutive_screen_frozen: int = 0
        self._local_control_queue: deque[ControlCommand] = deque(maxlen=128)
        self._trackers: dict[str, _AccountTracker] = {}

        now_wall = float(self._clock())
        for acc in config.accounts:
            status = AccountRuntimeStatus(
                account_id=acc.id,
                name=acc.name,
                package_name=acc.package_name,
                enabled=acc.enabled,
                place_id=acc.place_id if acc.place_id > 0 else None,
                job_id=acc.job_id,
                state="initializing" if acc.enabled else "disabled",
                updated_at=now_wall,
            )
            self._trackers[acc.id] = _AccountTracker(
                profile=acc,
                status=status,
                last_job_id=acc.job_id,
            )

        if self.dashboard_server is not None:
            self.dashboard_server.set_backend_mode(self.backend.name)
            self.dashboard_server.status_provider = self.get_status_snapshot
            self.dashboard_server.screencap_provider = self.backend.capture_screencap_png
            if not self._is_mock_backend:
                dash_state = getattr(self.dashboard_server, "state", None)
                if dash_state is not None:
                    try:
                        cur_ttl = float(getattr(dash_state, "screencap_cache_ttl_sec", 0.0) or 0.0)
                    except (TypeError, ValueError):
                        cur_ttl = 0.0
                    if cur_ttl <= 0.0:
                        try:
                            setattr(dash_state, "screencap_cache_ttl_sec", 2.0)
                        except (AttributeError, TypeError):
                            pass
            self.dashboard_server.config_provider = self.get_sanitized_config
            self.dashboard_server.account_upsert_handler = self._dashboard_upsert_account
            self.dashboard_server.account_delete_handler = self._dashboard_delete_account
            self.dashboard_server.action_handler = self._dashboard_action_handler
            self.dashboard_server.set_account_statuses(self.get_account_statuses())

        if self.discord_bot is not None:
            if self.discord_bot.status_provider is None:
                self.discord_bot.status_provider = self.get_status_snapshot
            if self.discord_bot.screencap_provider is None:
                self.discord_bot.screencap_provider = self.backend.capture_screencap_png
            if self.discord_bot.control_callback is None:
                self.discord_bot.control_callback = self._discord_control_callback

    def _interruptible_sleep(self, seconds: float) -> None:
        if seconds > 0.0:
            self._stop_event.wait(timeout=seconds)

    @property
    def is_stopped(self) -> bool:
        return self._stop_event.is_set()

    def stop(self) -> None:
        """Signal the continuous control loop to terminate cleanly."""
        self._stop_event.set()

    def enqueue_control(
        self,
        action: str,
        *,
        account_id: Optional[str] = None,
        package_name: Optional[str] = None,
        params: Optional[Mapping[str, Any]] = None,
    ) -> None:
        """Queue a control action directly when no HTTP dashboard server is attached."""
        with self._lock:
            self._local_control_queue.append(
                ControlCommand(
                    command_id=0,
                    action=action,
                    account_id=account_id,
                    package_name=package_name,
                    requested_at=float(self._clock()),
                    params=dict(params) if params else {},
                )
            )

    def get_account_statuses(self) -> list[AccountRuntimeStatus]:
        """Return a thread-safe copy of every account's current ``AccountRuntimeStatus``."""
        with self._lock:
            return [
                AccountRuntimeStatus(**vars(tracker.status))
                for tracker in self._trackers.values()
            ]

    def _get_cached_system_ram_percent(self, mono_now: float) -> Optional[float]:
        if self._ram_cache_ttl_sec > 0.0:
            with self._lock:
                if (
                    self._ram_cache_ts is not None
                    and (mono_now - self._ram_cache_ts) < self._ram_cache_ttl_sec
                ):
                    return self._ram_cache_value
        try:
            value = get_system_memory_percent(self.backend)
        except Exception as exc:
            LOGGER.debug("get_system_memory_percent failed: %s", exc)
            return None
        if self._ram_cache_ttl_sec > 0.0:
            with self._lock:
                self._ram_cache_ts = mono_now
                self._ram_cache_value = value
        return value

    @staticmethod
    def _effective_identity(tracker: _AccountTracker) -> tuple[Optional[int], Optional[str]]:
        prof = tracker.profile
        uid = (
            int(prof.user_id)
            if (prof.user_id is not None and prof.user_id > 0)
            else tracker.runtime_user_id
        )
        uname = (
            prof.username
            if (prof.username and prof.username.strip())
            else tracker.runtime_username
        )
        return uid, uname

    @staticmethod
    def _presence_confirms_in_game(
        acc: AccountProfile,
        pres: Optional[PresenceInfo],
    ) -> bool:
        return (
            pres is not None
            and pres.presence_type == PresenceType.IN_GAME
            and (
                pres.location_hidden
                or pres.place_id is None
                or acc.place_id <= 0
                or pres.place_id == acc.place_id
            )
        )

    @staticmethod
    def _is_post_launch_heartbeat(
        tracker: _AccountTracker,
        payload: HeartbeatPayload,
        *,
        is_error_hb: bool = False,
    ) -> bool:
        if tracker.last_launch_wall_ts is None:
            return True
        ts = float(payload.timestamp)
        if not math.isfinite(ts):
            return False
        if ts > 0.0 and ts < tracker.last_launch_wall_ts:
            return False
        prev_ts = tracker.last_launch_hb_ts
        if prev_ts is not None and math.isfinite(prev_ts):
            if ts > 0.0 and prev_ts > 0.0:
                if ts < prev_ts:
                    return False
                # Cross-host ADB clock skew (Android clock ahead of host clock):
                # ignore any heartbeat timestamp at or before the pre-launch device timestamp.
                if prev_ts > tracker.last_launch_wall_ts and ts <= prev_ts:
                    return False
                if (
                    is_error_hb
                    and ts <= prev_ts
                    and payload.error_code == tracker.last_launch_hb_err_code
                    and payload.error_message == tracker.last_launch_hb_err_msg
                ):
                    return False
            elif (
                is_error_hb
                and ts <= 0.0
                and prev_ts <= 0.0
                and payload.error_code == tracker.last_launch_hb_err_code
                and payload.error_message == tracker.last_launch_hb_err_msg
            ):
                return False
        return True

    def _capture_pre_launch_state(
        self,
        tracker: _AccountTracker,
    ) -> tuple[Optional[float], Optional[int], Optional[str], frozenset[int]]:
        with self._lock:
            acc = tracker.profile
            eff_uid, eff_uname = self._effective_identity(tracker)
        latest_hb = self.heartbeat_store.get_latest_heartbeat(
            acc.id,
            package_name=acc.package_name,
            user_id=eff_uid,
            username=eff_uname,
        )
        hb_ts = float(latest_hb.timestamp) if latest_hb is not None else None
        hb_err_code = latest_hb.error_code if latest_hb is not None else None
        hb_err_msg = latest_hb.error_message if latest_hb is not None else None
        pre_uids = frozenset(
            int(hb.user_id)
            for _, hb in self.heartbeat_store.get_unmatched_heartbeats()
            if hb.user_id is not None and hb.user_id > 0
        )
        return hb_ts, hb_err_code, hb_err_msg, pre_uids

    def get_status_snapshot(self) -> dict[str, Any]:
        """Return a dashboard-compatible JSON-serializable runtime snapshot."""
        now_wall = float(self._clock())
        mono_now = float(self._monotonic())
        system_ram_percent = self._get_cached_system_ram_percent(mono_now)

        with self._lock:
            accounts_out: list[dict[str, Any]] = []
            for tracker in self._trackers.values():
                entry = to_serializable(tracker.status)
                eff_uid, eff_uname = self._effective_identity(tracker)
                latest_hb = self.heartbeat_store.get_latest_heartbeat(
                    tracker.profile.id,
                    package_name=tracker.profile.package_name,
                    user_id=eff_uid,
                    username=eff_uname,
                )
                if (
                    latest_hb is not None
                    and latest_hb.timestamp > float(entry.get("last_heartbeat_ts") or 0.0)
                    and self._is_post_launch_heartbeat(tracker, latest_hb)
                ):
                    entry["last_heartbeat_ts"] = latest_hb.timestamp
                    if latest_hb.fps is not None:
                        entry["fps"] = latest_hb.fps
                    if latest_hb.place_id is not None:
                        entry["place_id"] = latest_hb.place_id
                    if latest_hb.job_id is not None:
                        entry["job_id"] = latest_hb.job_id
                if entry.get("last_heartbeat_ts"):
                    entry["heartbeat_age_sec"] = round(
                        max(0.0, now_wall - float(entry["last_heartbeat_ts"])),
                        2,
                    )
                accounts_out.append(entry)

            summary = {
                "total_accounts": len(accounts_out),
                "healthy": sum(
                    1 for a in accounts_out if a.get("state") in ("running", "healthy")
                ),
                "rejoining": sum(
                    1
                    for a in accounts_out
                    if a.get("state") in ("rejoining", "launching", "cooldown")
                ),
                "paused": sum(1 for a in accounts_out if a.get("paused")),
                "halted": sum(1 for a in accounts_out if a.get("halted")),
                "errors": sum(
                    1
                    for a in accounts_out
                    if a.get("state") == "error" or a.get("last_error_code") is not None
                ),
            }
            events_out = to_serializable(self.heartbeat_store.get_recent_events(limit=50))
            unmatched_out = [
                {
                    "key": key,
                    "user_id": hb.user_id,
                    "username": hb.username,
                    "place_id": hb.place_id,
                    "job_id": hb.job_id,
                    "fps": hb.fps,
                    "timestamp": hb.timestamp,
                    "age_sec": (
                        round(max(0.0, now_wall - float(hb.timestamp)), 2)
                        if (math.isfinite(float(hb.timestamp)) and float(hb.timestamp) > 0.0)
                        else None
                    ),
                    "source": hb.source,
                }
                for key, hb in self.heartbeat_store.get_unmatched_heartbeats()
            ]
            return {
                "ok": True,
                "tool_name": self.config.tool_name,
                "uptime_sec": round(max(0.0, mono_now - self._started_monotonic), 2),
                "timestamp": now_wall,
                "backend_mode": self.backend.name,
                "tick_count": self._tick_count,
                "system_ram_percent": system_ram_percent,
                "summary": summary,
                "accounts": accounts_out,
                "unmatched_heartbeats": unmatched_out,
                "events": events_out,
            }

    def _find_tracker(
        self,
        *,
        account_id: Optional[str] = None,
        package_name: Optional[str] = None,
    ) -> Optional[_AccountTracker]:
        with self._lock:
            if account_id and account_id in self._trackers:
                return self._trackers[account_id]
            if package_name:
                for tracker in self._trackers.values():
                    if tracker.profile.package_name == package_name:
                        return tracker
            return None

    def get_sanitized_config(self) -> dict[str, Any]:
        """Return a thread-safe, secret-masked dictionary copy of the active config."""
        with self._lock:
            return sanitize_config_for_api(config_to_dict(self.config))

    def _sync_heartbeat_store_accounts(
        self,
        accounts: Sequence[AccountProfile],
        *,
        cleared_account_id: Optional[str] = None,
        delete_bucket: bool = False,
    ) -> None:
        hb_lock = getattr(self.heartbeat_store, "_lock", None)
        if hb_lock is not None:
            with hb_lock:
                if cleared_account_id:
                    for mapping_name in ("_pkg_to_account", "_uid_to_account", "_uname_to_account"):
                        mapping = getattr(self.heartbeat_store, mapping_name, None)
                        if isinstance(mapping, dict):
                            stale_keys = [k for k, v in mapping.items() if v == cleared_account_id]
                            for k in stale_keys:
                                del mapping[k]
                    if delete_bucket:
                        buckets = getattr(self.heartbeat_store, "_buckets", None)
                        if isinstance(buckets, dict):
                            buckets.pop(cleared_account_id, None)
                        registered = getattr(self.heartbeat_store, "_registered_accounts", None)
                        if isinstance(registered, set):
                            registered.discard(cleared_account_id)
                        enabled_set = getattr(self.heartbeat_store, "_enabled_accounts", None)
                        if isinstance(enabled_set, set):
                            enabled_set.discard(cleared_account_id)
                        ws_map = getattr(self.heartbeat_store, "_account_workspaces", None)
                        if isinstance(ws_map, dict):
                            ws_map.pop(cleared_account_id, None)
                        id_map = getattr(self.heartbeat_store, "_account_has_identity", None)
                        if isinstance(id_map, dict):
                            id_map.pop(cleared_account_id, None)
                self.heartbeat_store.register_accounts(accounts)
                bind_fn = getattr(self.heartbeat_store, "bind_identity_to_account", None)
                if callable(bind_fn):
                    for tracker in self._trackers.values():
                        if tracker.profile.enabled and (
                            tracker.runtime_user_id is not None or tracker.runtime_username
                        ):
                            bind_fn(
                                tracker.profile.id,
                                user_id=tracker.runtime_user_id,
                                username=tracker.runtime_username,
                            )
        else:
            self.heartbeat_store.register_accounts(accounts)

    def upsert_account(self, account_data: Mapping[str, Any]) -> AccountProfile:
        """Validate, hot-reload, and optionally persist an added or updated account."""
        if not isinstance(account_data, Mapping):
            raise ValueError(f"account_data must be a mapping, got {type(account_data).__name__}")

        raw_item = dict(to_serializable(account_data))
        if "id" not in raw_item and "account_id" in raw_item:
            raw_item["id"] = raw_item.pop("account_id")

        raw_id = raw_item.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise ValueError("Account 'id' must be a non-empty string")
        account_id = raw_id.strip()
        raw_item["id"] = account_id

        with self._config_write_lock:
            with self._lock:
                cfg_dict = config_to_dict(self.config)
                cfg_path = self.config_path

            accounts_list = list(cfg_dict.get("accounts") or [])
            existing_idx: Optional[int] = None
            for idx, existing in enumerate(accounts_list):
                if isinstance(existing, Mapping) and existing.get("id") == account_id:
                    existing_idx = idx
                    break

            if existing_idx is not None:
                merged = dict(accounts_list[existing_idx])
                existing_cookie = merged.get("cookie_env_or_ref")
                for key, val in raw_item.items():
                    if key == "cookie_env_or_ref" and isinstance(val, str):
                        stripped_val = val.strip()
                        if _is_masked_cookie_placeholder(stripped_val) or (
                            isinstance(existing_cookie, str)
                            and existing_cookie
                            and stripped_val == mask_cookie(existing_cookie)
                        ):
                            continue
                    merged[key] = val
                accounts_list[existing_idx] = merged
            else:
                accounts_list.append(raw_item)

            cfg_dict["accounts"] = accounts_list
            new_cfg = config_from_dict(cfg_dict)
            validate_config(new_cfg)

            if cfg_path is not None:
                save_config(new_cfg, cfg_path)

            new_profile = next(acc for acc in new_cfg.accounts if acc.id == account_id)
            now_wall = float(self._clock())

            with self._lock:
                self.config = new_cfg
                tracker = self._trackers.get(account_id)
                if tracker is not None:
                    old_profile = tracker.profile
                    old_job_id = old_profile.job_id
                    identity_changed = (
                        new_profile.user_id != old_profile.user_id
                        or (new_profile.username or "").strip().lower()
                        != (old_profile.username or "").strip().lower()
                        or new_profile.package_name != old_profile.package_name
                    )
                    pkg_changed = new_profile.package_name != old_profile.package_name
                    tracker.profile = new_profile
                    tracker.status.name = new_profile.name
                    tracker.status.package_name = new_profile.package_name
                    tracker.status.enabled = new_profile.enabled
                    tracker.status.place_id = (
                        new_profile.place_id if new_profile.place_id > 0 else None
                    )
                    if identity_changed:
                        tracker.last_presence = None
                        tracker.last_presence_check_ts = None
                        tracker.runtime_user_id = None
                        tracker.runtime_username = None
                    if pkg_changed:
                        tracker.last_proc_stat = None
                        tracker.last_meminfo_ts = None
                        tracker.last_meminfo_pid = None
                        tracker.last_pss_kb = None
                        tracker.status.pid = None
                    if new_profile.job_id != old_job_id:
                        tracker.status.job_id = new_profile.job_id
                        tracker.last_job_id = new_profile.job_id
                    if not new_profile.enabled:
                        tracker.status.state = "disabled"
                        tracker.pending_rejoin_now = False
                        tracker.pending_decision = None
                        tracker.pending_event = None
                        tracker.next_allowed_rejoin_ts = None
                        tracker.launch_error_backoff = False
                        tracker.pending_is_initial_launch = False
                        tracker.status.next_allowed_rejoin_ts = None
                    elif tracker.status.state == "disabled":
                        tracker.status.state = "initializing"
                    tracker.status.updated_at = now_wall
                else:
                    status = AccountRuntimeStatus(
                        account_id=new_profile.id,
                        name=new_profile.name,
                        package_name=new_profile.package_name,
                        enabled=new_profile.enabled,
                        place_id=new_profile.place_id if new_profile.place_id > 0 else None,
                        job_id=new_profile.job_id,
                        state="initializing" if new_profile.enabled else "disabled",
                        updated_at=now_wall,
                    )
                    self._trackers[new_profile.id] = _AccountTracker(
                        profile=new_profile,
                        status=status,
                        last_job_id=new_profile.job_id,
                    )

                self._sync_heartbeat_store_accounts(
                    new_cfg.accounts,
                    cleared_account_id=account_id,
                    delete_bucket=False,
                )
                statuses = self.get_account_statuses()

            if self.dashboard_server is not None:
                self.dashboard_server.set_account_statuses(statuses)
        return new_profile

    def remove_account(self, account_id: str) -> bool:
        """Remove an account from live tracking and optionally persist the updated config."""
        aid = str(account_id or "").strip()
        if not aid:
            return False

        with self._config_write_lock:
            with self._lock:
                if aid not in self._trackers and not any(a.id == aid for a in self.config.accounts):
                    return False
                cfg_dict = config_to_dict(self.config)
                cfg_path = self.config_path

            cfg_dict["accounts"] = [
                item
                for item in (cfg_dict.get("accounts") or [])
                if not (isinstance(item, Mapping) and item.get("id") == aid)
            ]
            new_cfg = config_from_dict(cfg_dict)
            validate_config(new_cfg)

            if cfg_path is not None:
                save_config(new_cfg, cfg_path)

            with self._lock:
                self.config = new_cfg
                self._trackers.pop(aid, None)
                self.circuit_breaker.reset(aid)
                self._sync_heartbeat_store_accounts(
                    new_cfg.accounts,
                    cleared_account_id=aid,
                    delete_bucket=True,
                )
                statuses = self.get_account_statuses()

            if self.dashboard_server is not None:
                self.dashboard_server.set_account_statuses(statuses)
        return True

    def _dashboard_upsert_account(self, account_data: Mapping[str, Any]) -> dict[str, Any]:
        profile = self.upsert_account(account_data)
        return {
            "ok": True,
            "persisted": self.config_path is not None,
            "account": to_serializable(profile),
        }

    def _dashboard_delete_account(self, account_id: str) -> dict[str, Any]:
        removed = self.remove_account(account_id)
        if not removed:
            raise KeyError(account_id)
        return {
            "ok": True,
            "deleted": str(account_id).strip(),
            "persisted": self.config_path is not None,
        }

    def _dashboard_action_handler(self, action: str, body: Mapping[str, Any]) -> dict[str, Any]:
        act = action.strip().lower()
        if act == "scan_packages":
            with self._lock:
                default_prefixes = list(self.config.package_prefixes) or ["com.roblox", "zam.delt"]
            raw_prefix = body.get("prefix")
            prefix_arg: str | tuple[str, ...]
            if isinstance(raw_prefix, (list, tuple)):
                cleaned_prefixes = [str(p).strip() for p in raw_prefix if str(p).strip()]
                prefix_arg = tuple(cleaned_prefixes) if cleaned_prefixes else tuple(default_prefixes)
            elif isinstance(raw_prefix, str) and raw_prefix.strip():
                prefix_arg = raw_prefix.strip()
            else:
                prefix_arg = tuple(default_prefixes)
            try:
                packages = self.backend.list_packages(prefix=prefix_arg)
            except TypeError:
                if isinstance(prefix_arg, tuple):
                    seen_pkgs: set[str] = set()
                    packages = []
                    for pref in prefix_arg:
                        for pkg in self.backend.list_packages(prefix=pref):
                            if pkg not in seen_pkgs:
                                seen_pkgs.add(pkg)
                                packages.append(pkg)
                else:
                    raise
            executors = discover_executor_paths(backend=self.backend, packages=packages)
            return {
                "ok": True,
                "action": "scan_packages",
                "backend": self.backend.name,
                "packages": packages,
                "executors": executors,
            }

        if act == "check_cookies":
            with self._lock:
                accounts = list(self.config.accounts)
            base_url = body.get("users_base_url") or os.environ.get("POTATO_USERS_BASE_URL")
            client = AuthClient(base_url=str(base_url)) if base_url else self.auth_client
            results: list[dict[str, Any]] = []
            valid_count = 0

            for acc in accounts:
                cookie = resolve_cookie_ref(acc.cookie_env_or_ref)
                if not cookie:
                    results.append(
                        {
                            "account_id": acc.id,
                            "package_name": acc.package_name,
                            "valid": False,
                            "status": "missing",
                            "masked_cookie": None,
                            "user_id": None,
                            "username": None,
                        }
                    )
                    continue
                masked = mask_cookie(cookie)
                if not validate_roblosecurity(cookie):
                    results.append(
                        {
                            "account_id": acc.id,
                            "package_name": acc.package_name,
                            "valid": False,
                            "status": "invalid_format",
                            "masked_cookie": masked,
                            "user_id": None,
                            "username": None,
                        }
                    )
                    continue
                try:
                    user = client.check_cookie_authenticated(cookie)
                    valid_count += 1
                    results.append(
                        {
                            "account_id": acc.id,
                            "package_name": acc.package_name,
                            "valid": True,
                            "status": "valid",
                            "masked_cookie": masked,
                            "user_id": user.get("id"),
                            "username": user.get("name"),
                            "display_name": user.get("displayName"),
                        }
                    )
                except AuthInvalidError:
                    results.append(
                        {
                            "account_id": acc.id,
                            "package_name": acc.package_name,
                            "valid": False,
                            "status": "unauthorized",
                            "status_code": 401,
                            "masked_cookie": masked,
                            "user_id": None,
                            "username": None,
                        }
                    )
                except RobloxApiError as exc:
                    results.append(
                        {
                            "account_id": acc.id,
                            "package_name": acc.package_name,
                            "valid": False,
                            "status": "api_error",
                            "status_code": exc.status_code,
                            "masked_cookie": masked,
                            "error": exc.message,
                        }
                    )

            return {
                "ok": True,
                "action": "check_cookies",
                "total": len(results),
                "valid_count": valid_count,
                "results": results,
            }

        if act == "deploy_bridge":
            source_luau = default_bridge_source_path()
            template_arg: Optional[Path] = source_luau if source_luau.is_file() else None
            try:
                read_bridge_template_text(template_arg)
            except (FileNotFoundError, OSError, ValueError) as exc:
                raise ValueError(f"Luau bridge template not found: {exc}") from exc

            raw_dirs = body.get("target_dirs")
            if isinstance(raw_dirs, str):
                target_dirs = [raw_dirs] if raw_dirs.strip() else []
            elif isinstance(raw_dirs, list):
                target_dirs = [str(d) for d in raw_dirs if str(d).strip()]
            else:
                with self._lock:
                    account_pkgs = list(
                        dict.fromkeys(acc.package_name for acc in self.config.accounts if acc.package_name)
                    )
                discovered = discover_executor_paths(
                    backend=self.backend,
                    packages=account_pkgs or None,
                )
                target_dirs = [str(d["autoexec"]) for d in discovered if d.get("autoexec")]

            dry_run = bool(body.get("dry_run", False))
            both_ext = bool(body.get("both_ext", True))
            raw_fps = body.get("fps_cap", 0)
            if raw_fps is None:
                fps_cap = 0
            elif isinstance(raw_fps, bool):
                raise ValueError("fps_cap must be a non-negative integer")
            else:
                try:
                    fps_cap = int(raw_fps)
                except (TypeError, ValueError) as exc:
                    raise ValueError(
                        f"fps_cap must be a non-negative integer, got {raw_fps!r}"
                    ) from exc

            raw_black_screen = body.get("black_screen", False)
            if raw_black_screen is None:
                black_screen = False
            elif not isinstance(raw_black_screen, bool):
                raise ValueError("black_screen must be a boolean")
            else:
                black_screen = raw_black_screen

            raw_script_url = body.get("custom_script_url", "")
            if raw_script_url is None:
                custom_script_url = ""
            elif not isinstance(raw_script_url, str):
                raise ValueError("custom_script_url must be a string")
            else:
                custom_script_url = raw_script_url.strip()

            if not target_dirs:
                return {
                    "ok": False,
                    "action": "deploy_bridge",
                    "error": "No executor Autoexecute directories found",
                    "deployed": [],
                }

            with self._lock:
                srv_cfg = self.config.server
            if self.dashboard_server is not None:
                endpoint = self.dashboard_server.base_url
            else:
                host = "127.0.0.1" if srv_cfg.host in ("0.0.0.0", "::", "") else srv_cfg.host
                endpoint = f"http://{host}:{srv_cfg.port}"

            deployed = deploy_lua_bridge(
                template_arg,
                target_dirs,
                backend=self.backend,
                also_write_lua_ext=both_ext,
                dry_run=dry_run,
                http_endpoint=endpoint,
                auth_token=srv_cfg.auth_token or "",
                fps_cap=fps_cap,
                black_screen=black_screen,
                custom_script_url=custom_script_url,
            )
            return {
                "ok": all(bool(r.get("ok")) for r in deployed),
                "action": "deploy_bridge",
                "endpoint": endpoint,
                "deployed": deployed,
            }

        raise ValueError(f"Unsupported dashboard action: {action!r}")

    def _discord_control_callback(
        self,
        action: str,
        *,
        account_id: Optional[str] = None,
        package_name: Optional[str] = None,
    ) -> dict[str, Any]:
        act = str(action or "").strip().lower()
        if act != "restore_display":
            tracker = self._find_tracker(account_id=account_id, package_name=package_name)
            if tracker is None:
                target = account_id or package_name or "-"
                return {"ok": False, "error": f"Account {target!r} not found"}
        self.enqueue_control(act, account_id=account_id, package_name=package_name)
        target_label = account_id or package_name
        msg = f"Queued `{act}`" + (f" for `{target_label}`" if target_label else "") + "."
        return {"ok": True, "message": msg}

    def _phase1_drain_controls(self) -> None:
        commands: list[ControlCommand] = []
        if self.dashboard_server is not None:
            commands.extend(self.dashboard_server.drain_control_commands())
        with self._lock:
            while self._local_control_queue:
                commands.append(self._local_control_queue.popleft())

        for cmd in commands:
            action = (cmd.action or "").strip().lower()
            if action == "restore_display":
                try:
                    restore_display(self.backend)
                    release_wake_lock(self.backend)
                except Exception as exc:
                    LOGGER.warning("restore_display command failed: %s", exc)
                continue

            tracker = self._find_tracker(
                account_id=cmd.account_id,
                package_name=cmd.package_name,
            )
            if tracker is None:
                continue

            with self._lock:
                st = tracker.status
                if action == "pause":
                    st.paused = True
                    st.state = "paused"
                    st.last_action = "pause"
                    tracker.pending_rejoin_now = False
                    tracker.pending_decision = None
                    tracker.pending_event = None
                    tracker.next_allowed_rejoin_ts = None
                    tracker.launch_error_backoff = False
                    tracker.pending_is_initial_launch = False
                    st.next_allowed_rejoin_ts = None
                elif action == "resume":
                    st.paused = False
                    st.halted = False
                    st.halt_reason = None
                    st.consecutive_failures = 0
                    tracker.pending_decision = None
                    tracker.pending_event = None
                    tracker.next_allowed_rejoin_ts = None
                    tracker.launch_error_backoff = False
                    tracker.pending_is_initial_launch = False
                    st.next_allowed_rejoin_ts = None
                    st.state = "monitoring" if tracker.profile.enabled else "disabled"
                    st.last_action = "resume"
                elif action == "rejoin_now":
                    st.paused = False
                    st.halted = False
                    st.halt_reason = None
                    st.consecutive_failures = 0
                    tracker.pending_decision = None
                    tracker.pending_event = None
                    tracker.next_allowed_rejoin_ts = None
                    tracker.launch_error_backoff = False
                    tracker.pending_is_initial_launch = False
                    st.next_allowed_rejoin_ts = None
                    tracker.pending_rejoin_now = True
                    st.last_action = "rejoin_now"
                st.updated_at = float(self._clock())

    def _poll_new_logcat_events(
        self,
        enabled_packages: set[str],
        *,
        pid_to_packages: Optional[Mapping[int, Sequence[str]]] = None,
    ) -> dict[str, list[LogEvent]]:
        grouped: dict[str, list[LogEvent]] = {pkg: [] for pkg in enabled_packages}
        if not enabled_packages or not self.backend.can_force_stop:
            return grouped

        try:
            raw_logcat = self.backend.read_logcat(lines=250)
        except Exception as exc:
            LOGGER.debug("read_logcat failed: %s", exc)
            return grouped

        current_lines = [line for line in raw_logcat.splitlines() if line.strip()]
        new_lines = _diff_logcat_lines(self._prev_logcat_lines, current_lines)
        self._prev_logcat_lines = current_lines[-500:]
        if not new_lines:
            return grouped

        delta_text = "\n".join(new_lines)
        events = parse_logcat_events(delta_text, package_name=None)
        for ev in events:
            if ev.kind not in _CRITICAL_LOGCAT_KINDS:
                continue
            if ev.package_name:
                if ev.package_name in grouped:
                    grouped[ev.package_name].append(ev)
                continue
            ev_pid = ev.pid
            if ev_pid is None and ev.raw_line:
                time_match = _LOGCAT_TIME_PID_RE.match(ev.raw_line)
                if time_match:
                    ev_pid = int(time_match.group(1))
            if ev_pid is not None:
                if pid_to_packages:
                    matched_pkgs = pid_to_packages.get(ev_pid)
                    if matched_pkgs:
                        for pkg in matched_pkgs:
                            if pkg in grouped:
                                grouped[pkg].append(ev)
                elif len(enabled_packages) == 1:
                    only_pkg = next(iter(enabled_packages))
                    grouped[only_pkg].append(ev)
            elif len(enabled_packages) == 1:
                only_pkg = next(iter(enabled_packages))
                grouped[only_pkg].append(ev)
        return grouped

    def _snapshot_logcat_cursor(self) -> None:
        """Advance logcat cursor to current buffer head after recovery launches."""
        if not self.backend.can_force_stop:
            return
        try:
            raw_logcat = self.backend.read_logcat(lines=250)
            self._prev_logcat_lines = [line for line in raw_logcat.splitlines() if line.strip()][-500:]
        except Exception:
            pass

    def _poll_presences(
        self,
        enabled_trackers: Sequence[_AccountTracker],
        mono_now: float,
    ) -> None:
        by_cookie: dict[str, list[_AccountTracker]] = {}
        for tracker in enabled_trackers:
            acc = tracker.profile
            if acc.user_id is None or acc.user_id <= 0:
                continue
            if (
                tracker.last_presence_check_ts is not None
                and (mono_now - tracker.last_presence_check_ts) < acc.check_interval_sec
            ):
                continue
            cookie = resolve_cookie_ref(acc.cookie_env_or_ref)
            if not cookie:
                continue
            by_cookie.setdefault(cookie, []).append(tracker)

        for cookie, group in by_cookie.items():
            user_ids = [int(t.profile.user_id) for t in group if t.profile.user_id is not None]
            for tracker in group:
                tracker.last_presence_check_ts = mono_now
            try:
                presences = self.presence_client.get_presences(user_ids, cookie)
                for tracker in group:
                    uid = int(tracker.profile.user_id)  # type: ignore[arg-type]
                    if uid in presences:
                        tracker.last_presence = presences[uid]
            except AuthInvalidError as exc:
                LOGGER.warning("Presence auth failed (401): %s", exc)
                with self._lock:
                    auto_rotate = bool(getattr(self.config, "auto_rotate_cookie", True))
                for tracker in group:
                    tracker.last_presence = None
                    if auto_rotate and tracker.profile.backup_cookies_file:
                        rot_ok, _, rot_err = self._attempt_backup_cookie_failover(
                            tracker,
                            old_cookie=cookie,
                            reason="Presence API returned HTTP 401 (unauthorized)",
                            inject_if_root=True,
                        )
                        if not rot_ok:
                            LOGGER.warning(
                                "Backup cookie failover failed after presence 401 for %s: %s",
                                tracker.profile.id,
                                rot_err,
                            )
            except RobloxApiError as exc:
                LOGGER.debug("Presence lookup failed: %s", exc)

    def _choose_file_reader(self, workspace: str) -> Optional[Callable[[str], Optional[str]]]:
        """Use backend reader for Mock/ADB; else local I/O when path exists on host."""
        if self._is_mock_backend or getattr(self.backend, "name", None) == "adb":
            return self.backend.read_file
        target = resolve_heartbeat_path(workspace)
        try:
            if os.path.exists(target) or os.path.exists(workspace):
                return None
        except OSError:
            pass
        return self.backend.read_file

    def _poll_workspaces_batch(
        self,
        ws_accounts: Mapping[str, Sequence[AccountProfile]],
        *,
        wall_now: float,
    ) -> None:
        """Scan each unique executor workspace once per tick and record all valid heartbeats."""
        with self._lock:
            enabled_trackers = [t for t in self._trackers.values() if t.profile.enabled]
            enabled_ids = {t.profile.id for t in enabled_trackers}
            registered_uid_to_acc: dict[int, str] = {}
            registered_uname_to_acc: dict[str, str] = {}
            # Prefer enabled accounts over disabled backups so backups never hijack mappings.
            ordered_trackers = sorted(
                self._trackers.values(),
                key=lambda tr: (0 if not tr.profile.enabled else 1),
            )
            for tracker in ordered_trackers:
                profile = tracker.profile
                eff_uid, eff_uname = self._effective_identity(tracker)
                if eff_uid is not None and eff_uid > 0:
                    prev = registered_uid_to_acc.get(int(eff_uid))
                    if prev is None or profile.enabled or prev not in enabled_ids:
                        registered_uid_to_acc[int(eff_uid)] = profile.id
                if eff_uname and eff_uname.strip():
                    uname_low = eff_uname.strip().lower()
                    prev = registered_uname_to_acc.get(uname_low)
                    if prev is None or profile.enabled or prev not in enabled_ids:
                        registered_uname_to_acc[uname_low] = profile.id
            unbound_enabled_ids = {
                t.profile.id
                for t in enabled_trackers
                if self._effective_identity(t) == (None, None)
            }
            total_enabled = len(enabled_trackers)

        for ws, sharing_accounts in ws_accounts.items():
            file_reader = self._choose_file_reader(ws)
            results = read_all_workspace_heartbeats(
                ws,
                now=wall_now,
                file_reader=file_reader,
                backend=self.backend,
                sleep_fn=self._sleeper,
            )
            valid_payloads = [
                res.payload for res in results if res.ok and res.payload is not None
            ]
            # Sort oldest -> newest so fresh per-UserId files always win over older shared files
            valid_payloads.sort(
                key=lambda p: (
                    float(p.timestamp) if math.isfinite(float(p.timestamp)) else float("-inf"),
                    float(p.received_at or 0.0)
                    if math.isfinite(float(p.received_at or 0.0))
                    else float("-inf"),
                )
            )

            sole_acc = sharing_accounts[0] if len(sharing_accounts) == 1 else None
            sole_can_claim_anonymous = False
            if sole_acc is not None:
                other_unbound_exist = any(aid != sole_acc.id for aid in unbound_enabled_ids)
                sole_can_claim_anonymous = (
                    total_enabled <= 1
                    or _is_scoped_workspace(ws, sole_acc.package_name)
                    or not other_unbound_exist
                )
            for payload in valid_payloads:
                if (
                    sole_acc is not None
                    and sole_can_claim_anonymous
                    and not payload.account_id
                    and not payload.package_name
                ):
                    uid_owner = (
                        registered_uid_to_acc.get(int(payload.user_id))
                        if payload.user_id is not None and payload.user_id > 0
                        else None
                    )
                    uname_owner = (
                        registered_uname_to_acc.get(payload.username.strip().lower())
                        if payload.username and payload.username.strip()
                        else None
                    )
                    belongs_to_other = (
                        (uid_owner is not None and uid_owner != sole_acc.id)
                        or (uname_owner is not None and uname_owner != sole_acc.id)
                    )
                    has_no_user_identity = (
                        (payload.user_id is None or payload.user_id <= 0)
                        and not (payload.username and payload.username.strip())
                    )
                    if has_no_user_identity or (
                        len(valid_payloads) == 1 and not belongs_to_other
                    ):
                        payload.account_id = sole_acc.id
                        payload.package_name = sole_acc.package_name

                existing_file_hb = self.heartbeat_store.get_file_heartbeat(
                    payload.account_id,
                    package_name=payload.package_name,
                    user_id=payload.user_id,
                    username=payload.username,
                )
                if (
                    existing_file_hb is not None
                    and math.isfinite(existing_file_hb.timestamp)
                    and math.isfinite(payload.timestamp)
                    and existing_file_hb.timestamp > 0.0
                    and payload.timestamp > 0.0
                    and payload.timestamp < existing_file_hb.timestamp
                ):
                    continue

                self.heartbeat_store.record_heartbeat(payload)

    def _try_bind_unmatched_heartbeats(
        self,
        enabled_trackers: Sequence[_AccountTracker],
        *,
        wall_now: float,
    ) -> None:
        """Safely bind a single newly observed ``user:<uid>`` only when 1-to-1 unambiguous."""
        get_unmatched = getattr(self.heartbeat_store, "get_unmatched_heartbeats", None)
        bind_fn = getattr(self.heartbeat_store, "bind_identity_to_account", None)
        if not callable(get_unmatched) or not callable(bind_fn):
            return

        with self._lock:
            awaiting_unbound: list[_AccountTracker] = []
            for tr in enabled_trackers:
                if not tr.profile.enabled or tr.status.paused or tr.status.halted:
                    continue
                eff_uid, eff_uname = self._effective_identity(tr)
                if eff_uid is not None or (eff_uname and eff_uname.strip()):
                    continue
                if tr.status.last_heartbeat_ts is not None:
                    continue
                if tr.last_launch_ts is not None and tr.last_launch_wall_ts is not None:
                    awaiting_unbound.append(tr)

        # Never guess arrival order when 2+ unbound clones are concurrently awaiting first heartbeat.
        if len(awaiting_unbound) != 1:
            return

        cand = awaiting_unbound[0]
        with self._lock:
            launch_wall = cand.last_launch_wall_ts
            pre_uids = cand.pre_launch_unmatched_uids
            hb_timeout = float(cand.profile.heartbeat_timeout_sec)
            cand_id = cand.profile.id
        if launch_wall is None:
            return

        unmatched = get_unmatched()
        new_by_uid: dict[int, HeartbeatPayload] = {}
        for _key, hb in unmatched:
            if hb.user_id is None or hb.user_id <= 0:
                continue
            uid = int(hb.user_id)
            if uid in pre_uids:
                continue
            ts = float(hb.timestamp)
            recv = float(hb.received_at) if hb.received_at is not None else 0.0
            if not math.isfinite(ts):
                continue
            is_post = (ts >= launch_wall) or (math.isfinite(recv) and recv >= launch_wall)
            is_fresh = ts > 0.0 and (wall_now - ts) <= hb_timeout
            if is_post and (is_fresh or hb.error_code is not None):
                prev_hb = new_by_uid.get(uid)
                if prev_hb is None or ts >= float(prev_hb.timestamp):
                    new_by_uid[uid] = hb

        if len(new_by_uid) != 1:
            return

        bound_uid, bound_hb = next(iter(new_by_uid.items()))
        bound_uname = (
            bound_hb.username.strip()
            if (bound_hb.username and bound_hb.username.strip())
            else None
        )
        if bind_fn(cand_id, user_id=bound_uid, username=bound_uname):
            with self._lock:
                if cand.profile.user_id is None:
                    cand.runtime_user_id = bound_uid
                if not (cand.profile.username and cand.profile.username.strip()):
                    cand.runtime_username = bound_uname

    def _sample_processes_batch(
        self,
        accounts: Sequence[AccountProfile],
        resumed_raw: str,
        *,
        mono_now: Optional[float] = None,
    ) -> dict[str, tuple[bool, Optional[int], Optional[bool], Optional[float], Optional[int]]]:
        """Collect PID, foreground state, throttled PSS KB, and batched/inter-tick CPU%."""
        results: dict[str, tuple[bool, Optional[int], Optional[bool], Optional[float], Optional[int]]] = {}
        if not self.backend.can_read_proc:
            for acc in accounts:
                results[acc.id] = (False, None, None, None, None)
            return results
        if not accounts:
            return results

        now_mono = float(self._monotonic()) if mono_now is None else float(mono_now)
        mem_interval = self._meminfo_refresh_interval_sec
        with self._lock:
            trackers_by_id = {acc.id: self._trackers.get(acc.id) for acc in accounts}

        mem_pkgs_needed: set[str] = set()
        if self.backend.can_force_stop:
            for acc in accounts:
                tr = trackers_by_id.get(acc.id)
                if (
                    mem_interval <= 0.0
                    or tr is None
                    or tr.last_meminfo_ts is None
                    or tr.last_meminfo_pid is None
                    or (now_mono - tr.last_meminfo_ts) >= mem_interval
                ):
                    mem_pkgs_needed.add(acc.package_name)

        unique_pkgs = list(dict.fromkeys(acc.package_name for acc in accounts))
        batch_fn = getattr(self.backend, "sample_processes_batch", None)
        batch_data: Optional[dict[str, dict[str, Any]]] = None
        if callable(batch_fn):
            try:
                batch_data = batch_fn(
                    unique_pkgs,
                    meminfo_packages=sorted(mem_pkgs_needed),
                    include_stat=True,
                )
            except Exception as exc:
                LOGGER.debug("sample_processes_batch failed; falling back to per-package: %s", exc)
                batch_data = None
            t1_batch = time.perf_counter()
        else:
            t1_batch = time.perf_counter()

        pending_stat1: list[
            tuple[AccountProfile, Optional[_AccountTracker], int, Optional[bool], Optional[int], ProcStatSample, float]
        ] = []
        for acc in accounts:
            tr = trackers_by_id.get(acc.id)
            if batch_data is not None:
                entry = batch_data.get(acc.package_name) or {}
                pids = entry.get("pids") or []
                mem_raw = entry.get("meminfo") or ""
                stat_raw_1 = entry.get("stat")
                t1 = t1_batch
            else:
                pids = self.backend.get_pids(acc.package_name)
                mem_raw = (
                    self.backend.get_meminfo(acc.package_name)
                    if (pids and acc.package_name in mem_pkgs_needed and self.backend.can_force_stop)
                    else ""
                )
                stat_raw_1 = self.backend.read_proc_stat(pids[0]) if pids else None
                t1 = time.perf_counter()

            if not pids:
                if tr is not None:
                    tr.last_proc_stat = None
                    tr.last_meminfo_ts = None
                    tr.last_meminfo_pid = None
                    tr.last_pss_kb = None
                fg = False if self.config.check_foreground else None
                results[acc.id] = (False, None, fg, None, None)
                continue

            pid = pids[0]
            in_fg: Optional[bool] = None
            if self.config.check_foreground and self.backend.can_force_stop and resumed_raw:
                in_fg = bool(parse_resumed_activity(resumed_raw, acc.package_name))

            pss_kb: Optional[int] = None
            if self.backend.can_force_stop:
                if acc.package_name in mem_pkgs_needed:
                    if mem_raw:
                        pss_kb = parse_meminfo_kb(mem_raw).total_pss_kb
                    if tr is not None:
                        if (
                            pss_kb is None
                            and mem_interval > 0.0
                            and tr.last_meminfo_pid == pid
                            and tr.last_pss_kb is not None
                        ):
                            pss_kb = tr.last_pss_kb
                        else:
                            tr.last_pss_kb = pss_kb
                        tr.last_meminfo_ts = now_mono
                        tr.last_meminfo_pid = pid
                elif tr is not None and tr.last_meminfo_pid == pid:
                    pss_kb = tr.last_pss_kb
                else:
                    # Process restarted with a new PID between throttled meminfo intervals
                    fresh_mem = self.backend.get_meminfo(acc.package_name)
                    if fresh_mem:
                        pss_kb = parse_meminfo_kb(fresh_mem).total_pss_kb
                    if tr is not None:
                        tr.last_meminfo_ts = now_mono
                        tr.last_meminfo_pid = pid
                        tr.last_pss_kb = pss_kb

            if stat_raw_1:
                try:
                    sample1 = parse_proc_stat(stat_raw_1, captured_at=t1)
                    if (
                        not self._is_mock_backend
                        and tr is not None
                        and tr.last_proc_stat is not None
                        and tr.last_proc_stat.pid == sample1.pid
                        and sample1.starttime is not None
                        and tr.last_proc_stat.starttime == sample1.starttime
                    ):
                        prev_s = tr.last_proc_stat
                        dt = t1 - prev_s.captured_at
                        if 0.05 <= dt <= 120.0:
                            cpu_pct = compute_cpu_percent(prev_s, sample1, elapsed_sec=dt)
                            tr.last_proc_stat = sample1
                            results[acc.id] = (True, pid, in_fg, cpu_pct, pss_kb)
                            continue
                    pending_stat1.append((acc, tr, pid, in_fg, pss_kb, sample1, t1))
                    continue
                except ValueError as exc:
                    LOGGER.debug("Failed parsing /proc/%s/stat: %s", pid, exc)

            results[acc.id] = (True, pid, in_fg, None, pss_kb)

        if pending_stat1 and self._cpu_sample_interval_sec > 0.0:
            self._sleeper(self._cpu_sample_interval_sec)

        stat2_map: Optional[dict[int, Optional[str]]] = None
        t2_batch = 0.0
        if pending_stat1:
            read_batch_fn = getattr(self.backend, "read_proc_stats_batch", None)
            if callable(read_batch_fn):
                try:
                    stat2_map = read_batch_fn([item[2] for item in pending_stat1])
                except Exception as exc:
                    LOGGER.debug("read_proc_stats_batch failed; falling back to per-pid: %s", exc)
                    stat2_map = None
                t2_batch = time.perf_counter()

        for acc, tr, pid, in_fg, pss_kb, sample1, t1 in pending_stat1:
            cpu_percent: Optional[float] = None
            if stat2_map is not None:
                stat_raw_2 = stat2_map.get(pid)
                t2 = t2_batch
            else:
                stat_raw_2 = self.backend.read_proc_stat(pid)
                t2 = time.perf_counter()
            if stat_raw_2:
                try:
                    sample2 = parse_proc_stat(stat_raw_2, captured_at=t2)
                    elapsed = max(t2 - t1, self._cpu_sample_interval_sec, 1e-4)
                    cpu_percent = compute_cpu_percent(sample1, sample2, elapsed_sec=elapsed)
                    if tr is not None:
                        tr.last_proc_stat = sample2
                except ValueError as exc:
                    LOGGER.debug("Failed parsing second /proc/%s/stat: %s", pid, exc)
            results[acc.id] = (True, pid, in_fg, cpu_percent, pss_kb)

        return results

    def _record_audit_event(self, event: DetectionEvent) -> None:
        """Persist watchdog-originated event into HeartbeatStore history without leaving it pending."""
        if event.source in ("lua_bridge", "lua", "http"):
            return
        self.heartbeat_store.record_event(event, enqueue_pending=False)

    def _is_in_startup_grace(self, tracker: _AccountTracker, mono_now: float) -> bool:
        """Return True if *tracker* is currently inside `startup_grace_sec`."""
        grace_anchor = (
            tracker.last_launch_ts
            if tracker.last_launch_ts is not None
            else tracker.first_seen_ts
        )
        return (
            self.config.startup_grace_sec > 0.0
            and grace_anchor is not None
            and (mono_now - grace_anchor) < self.config.startup_grace_sec
        )

    def _classify_account_incident(
        self,
        tracker: _AccountTracker,
        *,
        alive: bool,
        in_foreground: Optional[bool],
        cpu_percent: Optional[float],
        hb_eval: HeartbeatEvaluation,
        lua_events: Sequence[DetectionEvent],
        log_events: Sequence[LogEvent],
        enabled_count: int,
        mono_now: float,
        wall_now: float,
        check_method: CheckMethod = CheckMethod.HYBRID,
    ) -> tuple[Optional[DetectionEvent], Optional[RecoveryDecision], bool]:
        """Classify signals for an enabled account into `(event, decision, is_initial_launch)`."""
        acc = tracker.profile
        st = tracker.status
        use_heartbeat = check_method in (CheckMethod.HYBRID, CheckMethod.HEARTBEAT_PROCESS)
        use_presence = check_method in (CheckMethod.HYBRID, CheckMethod.PRESENCE_PROCESS)

        if tracker.first_seen_ts is None:
            tracker.first_seen_ts = mono_now

        in_grace = self._is_in_startup_grace(tracker, mono_now)

        # 1. Explicit manual rejoin request
        if tracker.pending_rejoin_now:
            tracker.pending_rejoin_now = False
            ev = DetectionEvent(
                kind="manual_rejoin",
                account_id=acc.id,
                package_name=acc.package_name,
                message="Manual rejoin triggered via control API",
                source="control",
                timestamp=wall_now,
            )
            dec = RecoveryDecision(
                action=RecoveryAction.REJOIN_SAME,
                should_rejoin=True,
                cooldown_sec=0.0,
                reason="Manual rejoin_now requested",
                force_stop=True,
            )
            return ev, dec, False

        # 2. Immediate Lua ErrorEvent(s) or error embedded in heartbeat
        # Prioritize halting codes (e.g. 280/523/524/770/773 or permanent ban) over transient ones.
        if use_heartbeat and lua_events:
            chosen_lua: Optional[DetectionEvent] = None
            chosen_dec: Optional[RecoveryDecision] = None
            for lua_ev in lua_events:
                code = lua_ev.error_code
                if code is None and lua_ev.message:
                    code = parse_error_code_from_message(lua_ev.message)
                cand_dec = evaluate_recovery(
                    error_code=code,
                    event_kind=lua_ev.kind or "lua_error",
                    message=lua_ev.message,
                    consecutive_failures=st.consecutive_failures,
                    account_id=acc.id,
                    max_rejoins_per_hour=acc.max_rejoins_per_hour,
                    circuit_breaker=self.circuit_breaker,
                    now=mono_now,
                )
                is_halt = cand_dec.halt_account or not cand_dec.should_rejoin
                prev_is_halt = chosen_dec is not None and (
                    chosen_dec.halt_account or not chosen_dec.should_rejoin
                )
                if chosen_dec is None or is_halt or not prev_is_halt:
                    chosen_lua = lua_ev
                    chosen_dec = cand_dec
            if chosen_lua is not None and chosen_dec is not None:
                return chosen_lua, chosen_dec, False

        if use_heartbeat and hb_eval.status == "error_reported" and hb_eval.payload is not None:
            if self._is_post_launch_heartbeat(tracker, hb_eval.payload, is_error_hb=True):
                ev = DetectionEvent(
                    kind="heartbeat_error",
                    account_id=acc.id,
                    package_name=acc.package_name,
                    error_code=hb_eval.error_code,
                    message=hb_eval.error_message or "Lua heartbeat reported an error",
                    source=hb_eval.payload.source,
                    timestamp=wall_now,
                )
                dec = evaluate_recovery(
                    error_code=hb_eval.error_code,
                    event_kind="lua_error",
                    message=ev.message,
                    consecutive_failures=st.consecutive_failures,
                    account_id=acc.id,
                    max_rejoins_per_hour=acc.max_rejoins_per_hour,
                    circuit_breaker=self.circuit_breaker,
                    now=mono_now,
                )
                return ev, dec, False

        # 3. Critical logcat events (FLog::Network disconnect, lmkd, WIN DEATH, SIGSEGV, etc.)
        top_log = _priority_log_event(log_events)
        if top_log is not None:
            ev = DetectionEvent(
                kind=top_log.kind,
                account_id=acc.id,
                package_name=acc.package_name,
                error_code=top_log.error_code,
                message=top_log.detail or top_log.raw_line,
                source="logcat",
                timestamp=wall_now,
            )
            dec = evaluate_recovery(
                error_code=top_log.error_code,
                event_kind=top_log.kind,
                message=top_log.raw_line,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        hb_post_launch = (
            hb_eval.payload is not None
            and self._is_post_launch_heartbeat(tracker, hb_eval.payload)
        )
        hb_confirmed_alive = use_heartbeat and hb_eval.healthy and hb_post_launch
        presence_confirmed_alive = use_presence and self._presence_confirms_in_game(
            acc, tracker.last_presence
        )

        # 4. Process not alive (or unlaunched under can_read_proc=False e.g. termux_basic)
        if self.backend.can_read_proc and not alive:
            if tracker.last_launch_ts is None and not tracker.ever_seen_running:
                ev = DetectionEvent(
                    kind="initial_launch",
                    account_id=acc.id,
                    package_name=acc.package_name,
                    message=f"Launching {acc.package_name} (not running at startup)",
                    source="watchdog",
                    timestamp=wall_now,
                )
                dec = RecoveryDecision(
                    action=RecoveryAction.REJOIN_SAME,
                    should_rejoin=True,
                    cooldown_sec=0.0,
                    reason="Initial process launch",
                    force_stop=False,
                )
                return ev, dec, True

            ev = DetectionEvent(
                kind="process_died",
                account_id=acc.id,
                package_name=acc.package_name,
                message=f"Process {acc.package_name} is no longer running",
                source="proc",
                timestamp=wall_now,
            )
            dec = evaluate_recovery(
                event_kind="process_died",
                message=ev.message,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        if (
            not self.backend.can_read_proc
            and tracker.last_launch_ts is None
            and not tracker.ever_seen_running
            and not hb_confirmed_alive
            and not presence_confirmed_alive
        ):
            ev = DetectionEvent(
                kind="initial_launch",
                account_id=acc.id,
                package_name=acc.package_name,
                message=f"Launching {acc.package_name} (unverified startup on {self.backend.name})",
                source="watchdog",
                timestamp=wall_now,
            )
            dec = RecoveryDecision(
                action=RecoveryAction.REJOIN_SAME,
                should_rejoin=True,
                cooldown_sec=0.0,
                reason="Initial process launch",
                force_stop=False,
            )
            return ev, dec, True

        # Only mark ever_seen_running when confirmed by /proc, fresh heartbeat, or IN_GAME Presence.
        if (self.backend.can_read_proc and alive) or (
            not self.backend.can_read_proc and (hb_confirmed_alive or presence_confirmed_alive)
        ):
            tracker.ever_seen_running = True

        # Treat stale workspace/HTTP heartbeats predating the latest launch as awaiting new session
        effective_hb_status = hb_eval.status
        if hb_eval.payload is not None and not hb_post_launch:
            effective_hb_status = "missing"

        cpu_frozen = (
            cpu_percent is not None
            and cpu_percent <= self._cpu_freeze_threshold_percent
        )
        if cpu_frozen:
            tracker.consecutive_frozen += 1
        else:
            tracker.consecutive_frozen = 0

        # 5. Frozen CPU + stale heartbeat (even if engine just started monitoring a pre-frozen instance)
        if (
            use_heartbeat
            and cpu_frozen
            and effective_hb_status == "stale"
            and (tracker.last_launch_ts is None or not in_grace)
        ):
            age_desc = f"{hb_eval.age_sec:.1f}s" if hb_eval.age_sec is not None else "unknown"
            ev = DetectionEvent(
                kind="cpu_freeze",
                account_id=acc.id,
                package_name=acc.package_name,
                message=(
                    f"Process CPU frozen ({cpu_percent:.2f}%) with stale heartbeat (age={age_desc})"
                ),
                source="proc+heartbeat",
                timestamp=wall_now,
            )
            dec = evaluate_recovery(
                event_kind="cpu_freeze",
                message=ev.message,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        # During startup grace period, do not false-kill loading instances for missing/low signals
        if in_grace:
            return None, None, False

        # 6. Heartbeat identity mismatch (wrong placeId/userId/username)
        if use_heartbeat and effective_hb_status == "mismatch" and hb_eval.mismatch_reason:
            ev = DetectionEvent(
                kind="heartbeat_mismatch",
                account_id=acc.id,
                package_name=acc.package_name,
                message=hb_eval.mismatch_reason,
                source="heartbeat",
                timestamp=wall_now,
            )
            dec = evaluate_recovery(
                event_kind="heartbeat_mismatch",
                message=hb_eval.mismatch_reason,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        # 7. CPU freeze outside grace (when heartbeat missing/stale or sustained >=2 ticks)
        heartbeat_expected = use_heartbeat and (
            bool(getattr(acc, "require_heartbeat", False)) or (st.last_heartbeat_ts is not None)
        )
        if cpu_frozen and (
            (use_heartbeat and effective_hb_status == "stale")
            or (heartbeat_expected and effective_hb_status == "missing")
            or tracker.consecutive_frozen >= 2
        ):
            ev = DetectionEvent(
                kind="cpu_freeze",
                account_id=acc.id,
                package_name=acc.package_name,
                message=f"Process CPU frozen at {cpu_percent:.2f}% outside grace period",
                source="proc",
                timestamp=wall_now,
            )
            dec = evaluate_recovery(
                event_kind="cpu_freeze",
                message=ev.message,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        # 8. Stale or missing executor heartbeat when Lua bridge is required or was previously active
        if use_heartbeat and (
            effective_hb_status == "stale" or (heartbeat_expected and effective_hb_status == "missing")
        ):
            age_desc = f"{hb_eval.age_sec:.1f}s" if hb_eval.age_sec is not None else "missing"
            ev = DetectionEvent(
                kind="heartbeat_stale",
                account_id=acc.id,
                package_name=acc.package_name,
                message=f"Executor heartbeat {effective_hb_status} (age={age_desc})",
                source="heartbeat",
                timestamp=wall_now,
            )
            dec = evaluate_recovery(
                event_kind="heartbeat_stale",
                message=ev.message,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        hb_healthy = hb_confirmed_alive

        # 9. Single-account backgrounded check when not actively heartbeating
        if (
            enabled_count == 1
            and self.config.check_foreground
            and in_foreground is False
            and not hb_healthy
        ):
            ev = DetectionEvent(
                kind="not_in_foreground",
                account_id=acc.id,
                package_name=acc.package_name,
                message=f"Single-tab package {acc.package_name} is not in foreground",
                source="dumpsys",
                timestamp=wall_now,
            )
            dec = evaluate_recovery(
                event_kind="not_in_foreground",
                message=ev.message,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        # 10. Roblox Presence API cross-check (only when no fresh Lua heartbeat proves in-game)
        if use_presence and tracker.last_presence is not None and not hb_healthy:
            pres = tracker.last_presence
            if pres.presence_type in (PresenceType.OFFLINE, PresenceType.ONLINE):
                ev = DetectionEvent(
                    kind="presence_not_in_game",
                    account_id=acc.id,
                    package_name=acc.package_name,
                    user_presence_type=int(pres.presence_type),
                    message=(
                        f"Presence reports {pres.presence_type.name} (expected IN_GAME)"
                    ),
                    source="presence_api",
                    timestamp=wall_now,
                )
                dec = evaluate_recovery(
                    event_kind="presence_not_in_game",
                    message=ev.message,
                    consecutive_failures=st.consecutive_failures,
                    account_id=acc.id,
                    max_rejoins_per_hour=acc.max_rejoins_per_hour,
                    circuit_breaker=self.circuit_breaker,
                    now=mono_now,
                )
                return ev, dec, False
            if (
                pres.presence_type == PresenceType.IN_GAME
                and not pres.location_hidden
                and pres.place_id is not None
                and acc.place_id > 0
                and pres.place_id != acc.place_id
            ):
                ev = DetectionEvent(
                    kind="presence_wrong_place",
                    account_id=acc.id,
                    package_name=acc.package_name,
                    user_presence_type=int(pres.presence_type),
                    message=(
                        f"Presence placeId={pres.place_id} does not match expected {acc.place_id}"
                    ),
                    source="presence_api",
                    timestamp=wall_now,
                )
                dec = evaluate_recovery(
                    event_kind="presence_wrong_place",
                    message=ev.message,
                    consecutive_failures=st.consecutive_failures,
                    account_id=acc.id,
                    max_rejoins_per_hour=acc.max_rejoins_per_hour,
                    circuit_breaker=self.circuit_breaker,
                    now=mono_now,
                )
                return ev, dec, False

        return None, None, False

    def _capture_and_analyze_screen(self) -> Optional[ScreenAnalysisResult]:
        """Capture one device screenshot via backend and update frozen-frame tracking."""
        try:
            png_bytes = self.backend.capture_screencap_png()
        except Exception as exc:
            LOGGER.debug("capture_screencap_png failed: %s", exc)
            self._consecutive_screen_frozen = 0
            return None

        if not png_bytes:
            self._consecutive_screen_frozen = 0
            return None

        try:
            analysis, curr_digest = _analyze_roblox_screen_with_digest(
                png_bytes,
                prev_digest=self._prev_screen_digest,
            )
        except ValueError as exc:
            LOGGER.debug("analyze_roblox_screen failed: %s", exc)
            self._prev_screen_digest = None
            self._consecutive_screen_frozen = 0
            return None

        self._prev_screen_digest = curr_digest
        if analysis.frozen_frame:
            self._consecutive_screen_frozen += 1
        else:
            self._consecutive_screen_frozen = 0
        return analysis

    def _evaluate_screen_analysis(
        self,
        tracker: _AccountTracker,
        analysis: ScreenAnalysisResult,
        *,
        mono_now: float,
        wall_now: float,
        suppress_black_freeze: bool = False,
    ) -> tuple[Optional[DetectionEvent], Optional[RecoveryDecision], bool]:
        """Convert screen analysis into an optional Reconnect tap OR a recovery incident."""
        acc = tracker.profile
        st = tracker.status

        if not analysis.modal_detected:
            tracker.screen_tap_attempted = False

        if analysis.modal_detected:
            tap_reconnect_enabled = bool(
                self.config.screen_check_tap_reconnect
                or getattr(self.config, "auto_guard", False)
            )
            if (
                tap_reconnect_enabled
                and analysis.suggested_tap_xy is not None
                and not tracker.screen_tap_attempted
                and self.backend.can_force_stop
            ):
                tx, ty = analysis.suggested_tap_xy
                tap_res = self.backend.run_shell(f"input tap {int(tx)} {int(ty)}")
                if tap_res.ok:
                    tracker.screen_tap_attempted = True
                    tap_ev = DetectionEvent(
                        kind="screen_disconnect",
                        account_id=acc.id,
                        package_name=acc.package_name,
                        message=(
                            f"Tapped Reconnect button at ({int(tx)}, {int(ty)}): {analysis.reason}"
                        ),
                        source="screen_detector",
                        timestamp=wall_now,
                        details={
                            "tap_xy": [int(tx), int(ty)],
                            "confidence": analysis.confidence,
                            "center_modal_ratio": analysis.center_modal_ratio,
                            "button_ratio": analysis.button_ratio,
                        },
                    )
                    self._record_audit_event(tap_ev)
                    with self._lock:
                        st.last_event_kind = "screen_disconnect"
                        st.last_action = "tap_reconnect"
                        st.last_error_message = tap_ev.message
                        st.state = "rejoining"
                        st.updated_at = wall_now
                    return None, None, True

            ev = DetectionEvent(
                kind="screen_disconnect",
                account_id=acc.id,
                package_name=acc.package_name,
                message=f"Screen disconnect modal detected ({analysis.reason})",
                source="screen_detector",
                timestamp=wall_now,
                details={
                    "confidence": analysis.confidence,
                    "center_modal_ratio": analysis.center_modal_ratio,
                    "button_ratio": analysis.button_ratio,
                    "suggested_tap_xy": (
                        list(analysis.suggested_tap_xy)
                        if analysis.suggested_tap_xy is not None
                        else None
                    ),
                },
            )
            dec = evaluate_recovery(
                event_kind="screen_disconnect",
                message=ev.message,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        if self._consecutive_screen_frozen >= 2 and not (
            suppress_black_freeze and analysis.black_or_blank
        ):
            ev = DetectionEvent(
                kind="screen_freeze",
                account_id=acc.id,
                package_name=acc.package_name,
                message=(
                    f"Screen frozen across {self._consecutive_screen_frozen} consecutive captures "
                    f"({analysis.reason})"
                ),
                source="screen_detector",
                timestamp=wall_now,
                details={
                    "confidence": analysis.confidence,
                    "consecutive_frozen_frames": self._consecutive_screen_frozen,
                    "black_or_blank": analysis.black_or_blank,
                },
            )
            dec = evaluate_recovery(
                event_kind="screen_freeze",
                message=ev.message,
                consecutive_failures=st.consecutive_failures,
                account_id=acc.id,
                max_rejoins_per_hour=acc.max_rejoins_per_hour,
                circuit_breaker=self.circuit_breaker,
                now=mono_now,
            )
            return ev, dec, False

        return None, None, False

    def _build_recovery_uri(
        self,
        tracker: _AccountTracker,
        decision: RecoveryDecision,
        cookie: Optional[str],
    ) -> tuple[str, Optional[str]]:
        """Resolve server hop / share link / deep link URI and chosen JobId."""
        acc = tracker.profile
        can_public_hop = acc.join_mode in (
            JoinMode.PUBLIC,
            JoinMode.AUTO_HOP,
            JoinMode.JOB_ID,
        )
        need_hop = can_public_hop and (
            acc.join_mode == JoinMode.AUTO_HOP
            or decision.action == RecoveryAction.SERVER_HOP
            or decision.clear_job_id
        )

        chosen_job_id: Optional[str] = None
        if need_hop and acc.place_id > 0:
            exclude_id = tracker.last_job_id or acc.job_id
            try:
                servers = self.games_client.get_public_servers(
                    acc.place_id,
                    cookie=cookie,
                )
                best = self.games_client.pick_best_server(
                    servers,
                    exclude_job_id=exclude_id,
                )
                if best is not None:
                    chosen_job_id = best.id
            except RobloxApiError as exc:
                LOGGER.debug("Server hop query failed for %s: %s", acc.id, exc)

            if chosen_job_id is not None:
                if acc.join_mode == JoinMode.JOB_ID:
                    return (
                        build_roblox_uri(acc, override_job_id=chosen_job_id),
                        chosen_job_id,
                    )
                return (
                    build_roblox_uri(
                        {
                            "join_mode": JoinMode.PUBLIC.value,
                            "place_id": acc.place_id,
                            "launch_data": acc.launch_data,
                        },
                        override_job_id=chosen_job_id,
                    ),
                    chosen_job_id,
                )

            if decision.clear_job_id and acc.join_mode == JoinMode.JOB_ID and acc.place_id > 0:
                return (
                    build_roblox_uri(
                        {
                            "join_mode": JoinMode.PUBLIC.value,
                            "place_id": acc.place_id,
                            "launch_data": acc.launch_data,
                        }
                    ),
                    None,
                )

        if acc.join_mode == JoinMode.SHARE_LINK and acc.share_code and cookie:
            try:
                resolved = self.share_link_resolver.resolve_share_link(
                    acc.share_code,
                    cookie,
                )
                target_place = resolved.place_id or (acc.place_id if acc.place_id > 0 else None)
                if resolved.private_server_access_code and target_place:
                    uri = build_roblox_uri(
                        {
                            "join_mode": JoinMode.PRIVATE_SERVER_LINK.value,
                            "place_id": target_place,
                            "private_server_code": resolved.private_server_access_code,
                            "launch_data": resolved.launch_data or acc.launch_data,
                        }
                    )
                    return uri, resolved.game_instance_id
                if resolved.game_instance_id and target_place:
                    uri = build_roblox_uri(
                        {
                            "join_mode": JoinMode.JOB_ID.value,
                            "place_id": target_place,
                            "job_id": resolved.game_instance_id,
                            "launch_data": resolved.launch_data or acc.launch_data,
                        }
                    )
                    return uri, resolved.game_instance_id
            except RobloxApiError as exc:
                LOGGER.debug("ShareLinkResolver fallback for %s: %s", acc.id, exc)

        return build_roblox_uri(acc), acc.job_id if acc.join_mode == JoinMode.JOB_ID else None

    def _resolve_backup_pool_path(self, raw_pool: Optional[str]) -> Optional[Path]:
        cleaned = (raw_pool or "").strip()
        if not cleaned:
            return None
        pool_path = Path(cleaned).expanduser()
        if not pool_path.is_file() and not pool_path.is_absolute() and self.config_path is not None:
            candidate = self.config_path.resolve().parent / pool_path
            if candidate.is_file():
                return candidate
        return pool_path

    def _attempt_backup_cookie_failover(
        self,
        tracker: _AccountTracker,
        *,
        old_cookie: Optional[str],
        reason: str,
        error_code: Optional[int] = None,
        wall_now: Optional[float] = None,
        inject_if_root: bool = False,
    ) -> tuple[bool, Optional[str], str]:
        acc = tracker.profile
        pool_path = self._resolve_backup_pool_path(acc.backup_cookies_file)
        if pool_path is None or not pool_path.is_file():
            return False, None, f"backup cookie pool file not readable: {acc.backup_cookies_file!r}"

        safe_id = (
            "".join(ch if (ch.isalnum() or ch in "_.-") else "_" for ch in acc.id).strip("._")
            or "acc"
        )
        cookie_dir = (
            self.config_path.resolve().parent / ".cookies"
            if self.config_path is not None
            else pool_path.resolve().parent / ".cookies"
        )
        out_cookie_file = cookie_dir / f"{safe_id}.cookie"
        exclude = (old_cookie,) if (old_cookie and old_cookie.strip()) else ()

        try:
            rotation = rotate_backup_cookie(
                pool_path,
                auth_client=self.auth_client,
                out_cookie_file=out_cookie_file,
                exclude_cookies=exclude,
                validate_auth=True,
            )
        except (NoValidBackupCookieError, FileNotFoundError, ValueError, OSError) as exc:
            detail = str(exc)
            if old_cookie and old_cookie.strip():
                detail = detail.replace(old_cookie.strip(), mask_cookie(old_cookie.strip()))
            return False, None, detail

        new_cookie = str(rotation["cookie"])
        update_payload: dict[str, Any] = {
            "id": acc.id,
            "cookie_env_or_ref": str(rotation["cookie_ref"]),
        }
        if rotation.get("user_id") is not None:
            update_payload["user_id"] = rotation["user_id"]
        if rotation.get("username") is not None:
            update_payload["username"] = rotation["username"]
        updated_profile = self.upsert_account(update_payload)

        if inject_if_root and self._auto_inject_cookie and self.backend.can_access_appdata:
            if validate_roblosecurity(new_cookie):
                try:
                    inject_cookie(updated_profile.package_name, new_cookie, backend=self.backend)
                except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
                    LOGGER.warning(
                        "Root cookie injection after rotation failed for %s: %s",
                        updated_profile.id,
                        exc,
                    )

        now_ts = float(self._clock()) if wall_now is None else float(wall_now)
        masked = str(rotation["masked_cookie"])
        remaining = int(rotation.get("remaining_candidates", 0))
        rot_msg = (
            f"Auto-rotated backup cookie for {updated_profile.id} "
            f"({masked}; user_id={updated_profile.user_id or '-'}, "
            f"username={updated_profile.username or '-'}, remaining={remaining}): {reason}"
        )
        rot_event = DetectionEvent(
            kind="cookie_rotated",
            account_id=updated_profile.id,
            package_name=updated_profile.package_name,
            error_code=error_code,
            message=rot_msg,
            source="cookie_vault",
            timestamp=now_ts,
            details={
                "masked_cookie": masked,
                "cookie_ref": str(rotation["cookie_ref"]),
                "user_id": updated_profile.user_id,
                "username": updated_profile.username,
                "remaining_candidates": remaining,
            },
        )
        self._record_audit_event(rot_event)
        with self._lock:
            tracker.status.last_event_kind = "cookie_rotated"
        LOGGER.warning("%s", rot_msg)
        self.webhook_notifier.send_embed(
            account_key=f"{updated_profile.id}:cookie_rotated",
            title=f"[Cookie Rotated] {updated_profile.name}",
            description=rot_msg,
            color=0xF39C12,
            fields=[
                ("Account", f"{updated_profile.name} (`{updated_profile.id}`)", True),
                ("Package", f"`{updated_profile.package_name}`", True),
                ("Masked Cookie", f"`{masked}`", True),
                ("Username", str(updated_profile.username or "-"), True),
                ("Remaining Pool", str(remaining), True),
            ],
            ping_role=False,
        )
        return True, new_cookie, ""

    def _maybe_verify_or_inject_cookie(
        self,
        acc: AccountProfile,
        decision: RecoveryDecision,
        cookie: Optional[str],
        *,
        tracker: Optional[_AccountTracker] = None,
        error_code: Optional[int] = None,
        wall_now: Optional[float] = None,
    ) -> Optional[str]:
        """Validate/inject cookie on explicit auth checks or explicit Root auto-inject."""
        active_tracker = tracker or self._find_tracker(account_id=acc.id)
        active_acc = active_tracker.profile if active_tracker is not None else acc
        active_cookie = cookie

        if decision.action == RecoveryAction.CHECK_COOKIE_AUTH:
            fail_reason: Optional[str] = None
            if not active_cookie:
                fail_reason = "Error 610 auth check failed: no cookie configured"
            elif not validate_roblosecurity(active_cookie):
                fail_reason = "Configured .ROBLOSECURITY cookie failed format validation"
            else:
                try:
                    self.auth_client.check_cookie_authenticated(active_cookie)
                except AuthInvalidError:
                    fail_reason = "Configured .ROBLOSECURITY cookie rejected (HTTP 401)"
                except RobloxApiError as exc:
                    LOGGER.debug("Auth check skipped due to API error: %s", exc)

            if fail_reason is not None:
                with self._lock:
                    auto_rotate = bool(getattr(self.config, "auto_rotate_cookie", True))
                if auto_rotate and active_tracker is not None and active_acc.backup_cookies_file:
                    rotated_ok, new_cookie, rot_err = self._attempt_backup_cookie_failover(
                        active_tracker,
                        old_cookie=active_cookie,
                        reason=fail_reason,
                        error_code=error_code,
                        wall_now=wall_now,
                        inject_if_root=False,
                    )
                    if rotated_ok and new_cookie:
                        active_cookie = new_cookie
                        active_acc = active_tracker.profile
                    else:
                        return f"{fail_reason}; backup failover failed: {rot_err}"
                else:
                    return fail_reason

        if not active_cookie:
            return None

        should_inject = self._auto_inject_cookie and self.backend.can_access_appdata
        if should_inject:
            if not validate_roblosecurity(active_cookie):
                return "Refused Root cookie injection: invalid .ROBLOSECURITY format"
            try:
                inject_cookie(active_acc.package_name, active_cookie, backend=self.backend)
            except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
                LOGGER.warning("Cookie injection failed for %s: %s", active_acc.id, exc)
        return None

    @staticmethod
    def _is_windowing_mode_error(res: Any) -> bool:
        if getattr(res, "timed_out", False):
            return False
        rc = getattr(res, "returncode", 0)
        stderr_text = (getattr(res, "stderr", "") or "").lower()
        stdout_text = (getattr(res, "stdout", "") or "").lower()
        combined = f"{stderr_text}\n{stdout_text}"
        if rc != 0:
            return (
                "windowingmode" in combined
                or "windowing mode" in combined
                or "unknown option" in combined
                or "unrecognized option" in combined
            )
        if "unknown option" in combined or "unrecognized option" in combined:
            return True
        if "error:" in stderr_text:
            return True
        if "error:" in stdout_text and (
            "windowingmode" in stdout_text
            or "windowing mode" in stdout_text
            or "starting: intent" not in stdout_text
        ):
            return True
        return False

    def _launch_with_freeform_fallback(
        self,
        package_name: str,
        *,
        uri: Optional[str],
        use_freeform: bool,
    ) -> tuple[CommandResult, Optional[int], bool]:
        if use_freeform:
            args = build_am_start_args(package_name, uri=uri, windowing_mode=5)
            res = self.backend.start_intent(args)
            if self._is_windowing_mode_error(res):
                LOGGER.warning(
                    "Freeform --windowingMode 5 rejected for %s (%s); falling back to standard launch.",
                    package_name,
                    (res.stderr or res.stdout).strip(),
                )
                fallback_args = build_am_start_args(package_name, uri=uri)
                fallback_res = self.backend.start_intent(fallback_args)
                return fallback_res, None, True
            return res, 5, False

        args = build_am_start_args(package_name, uri=uri)
        return self.backend.start_intent(args), None, False

    def open_all_tabs(
        self,
        *,
        stagger_sec: Optional[float] = None,
        freeform: Optional[bool] = None,
    ) -> list[dict[str, Any]]:
        """Sequentially launch all enabled accounts cleanly, optionally in Freeform mode."""
        if stagger_sec is not None:
            if isinstance(stagger_sec, bool) or not isinstance(stagger_sec, (int, float)):
                raise ValueError(f"stagger_sec must be a non-negative number, got {stagger_sec!r}")
            eff_stagger = float(stagger_sec)
            if eff_stagger < 0.0:
                raise ValueError(f"stagger_sec must be >= 0, got {stagger_sec!r}")
            scheduler = SequentialLaunchScheduler(
                stagger_sec=eff_stagger,
                clock=self._monotonic,
                sleeper=self._sleeper,
            )
        else:
            scheduler = self.launch_scheduler

        with self._lock:
            enabled_trackers = [t for t in self._trackers.values() if t.profile.enabled]
            use_freeform = (
                bool(getattr(self.config, "freeform_multi_window", False))
                if freeform is None
                else bool(freeform)
            )

        decision = RecoveryDecision(
            action=RecoveryAction.REJOIN_SAME,
            should_rejoin=True,
            cooldown_sec=0.0,
            reason="open_all_tabs",
            force_stop=False,
        )
        results: list[dict[str, Any]] = []

        for tracker in enabled_trackers:
            if self._stop_event.is_set():
                break
            with self._lock:
                acc = tracker.profile
                st = tracker.status
            cookie = resolve_cookie_ref(acc.cookie_env_or_ref)

            if (
                self._auto_inject_cookie
                and self.backend.can_access_appdata
                and cookie
                and validate_roblosecurity(cookie)
            ):
                try:
                    inject_cookie(acc.package_name, cookie, backend=self.backend)
                except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
                    LOGGER.warning("open_all_tabs cookie inject failed for %s: %s", acc.id, exc)

            try:
                uri, target_job_id = self._build_recovery_uri(tracker, decision, cookie)
            except Exception as exc:
                wall_now = float(self._clock())
                with self._lock:
                    st.state = "error"
                    st.last_action = "open_all_tabs"
                    st.last_error_message = str(exc)
                    st.updated_at = wall_now
                results.append(
                    {
                        "account_id": acc.id,
                        "name": acc.name,
                        "package_name": acc.package_name,
                        "ok": False,
                        "uri": None,
                        "target_job_id": None,
                        "windowing_mode": None,
                        "freeform_fallback": False,
                        "returncode": 1,
                        "pid": None,
                        "error": str(exc),
                    }
                )
                continue

            scheduler.wait_for_slot(acc.package_name)
            if self._stop_event.is_set():
                break

            pre_hb_ts, pre_hb_err_code, pre_hb_err_msg, pre_uids = self._capture_pre_launch_state(
                tracker
            )
            launch_res, used_wmode, used_fallback = self._launch_with_freeform_fallback(
                acc.package_name,
                uri=uri,
                use_freeform=use_freeform,
            )
            launched_mono = float(self._monotonic())
            launched_wall = float(self._clock())
            new_pids: Optional[list[int]] = None
            if self.backend.can_read_proc:
                new_pids = self.backend.get_pids(acc.package_name)

            err_msg: Optional[str] = None
            with self._lock:
                st.last_action = "open_all_tabs"
                if new_pids is not None:
                    st.pid = new_pids[0] if new_pids else None

                if launch_res.ok:
                    tracker.last_launch_ts = launched_mono
                    tracker.last_launch_wall_ts = launched_wall
                    tracker.last_launch_hb_ts = pre_hb_ts
                    tracker.last_launch_hb_err_code = pre_hb_err_code
                    tracker.last_launch_hb_err_msg = pre_hb_err_msg
                    tracker.pre_launch_unmatched_uids = pre_uids
                    if self.backend.can_read_proc:
                        tracker.ever_seen_running = True
                    tracker.last_presence = None
                    tracker.last_presence_check_ts = None
                    tracker.consecutive_frozen = 0
                    tracker.screen_tap_attempted = False
                    tracker.pending_decision = None
                    tracker.pending_event = None
                    tracker.next_allowed_rejoin_ts = None
                    tracker.launch_error_backoff = False
                    tracker.pending_is_initial_launch = False
                    tracker.last_proc_stat = None
                    tracker.last_meminfo_ts = None
                    tracker.last_meminfo_pid = None
                    tracker.last_pss_kb = None

                    st.last_launch_ts = launched_wall
                    st.next_allowed_rejoin_ts = None
                    if target_job_id:
                        tracker.last_job_id = target_job_id
                        st.job_id = target_job_id
                    st.state = "launching"
                else:
                    err_msg = (
                        (launch_res.stderr or "").strip()
                        or (launch_res.stdout or "").strip()
                        or f"start_intent exited {launch_res.returncode}"
                    )
                    st.consecutive_failures += 1
                    st.state = "error"
                    st.last_error_message = err_msg
                st.updated_at = launched_wall
                pid_out = st.pid

            results.append(
                {
                    "account_id": acc.id,
                    "name": acc.name,
                    "package_name": acc.package_name,
                    "ok": launch_res.ok,
                    "uri": uri,
                    "target_job_id": target_job_id,
                    "windowing_mode": used_wmode,
                    "freeform_fallback": used_fallback,
                    "returncode": launch_res.returncode,
                    "pid": pid_out,
                    "error": err_msg,
                }
            )

        self._snapshot_logcat_cursor()
        if self.dashboard_server is not None:
            self.dashboard_server.set_account_statuses(self.get_account_statuses())
        return results

    def _record_failed_launch(
        self,
        tracker: _AccountTracker,
        event: DetectionEvent,
        decision: RecoveryDecision,
        *,
        is_initial_launch: bool,
        err_msg: str,
        launched_mono: float,
        launched_wall: float,
        target_job_id: Optional[str] = None,
    ) -> None:
        """Record a failed launch/URI build with exponential backoff and circuit-breaker tracking."""
        with self._lock:
            acc = tracker.profile
            st = tracker.status
            if acc.id not in self._trackers or not acc.enabled:
                return
            st.consecutive_failures += 1
            hourly_count = self.circuit_breaker.record_rejoin(acc.id, now=launched_mono)
            st.rejoins_last_hour = hourly_count
            st.total_rejoins += 1
            st.last_error_message = err_msg
            st.updated_at = launched_wall
            total_rejoins = st.total_rejoins

            breaker_open = not self.circuit_breaker.can_rejoin(
                acc.id,
                acc.max_rejoins_per_hour,
                now=launched_mono,
            )
            if breaker_open:
                halt_reason = (
                    f"Launch failed {hourly_count}/{acc.max_rejoins_per_hour} times in 1h "
                    f"(circuit breaker tripped): {err_msg}"
                )
                st.halted = True
                st.halt_reason = halt_reason
                st.state = "halted"
                st.next_allowed_rejoin_ts = None
                tracker.pending_decision = None
                tracker.pending_event = None
                tracker.next_allowed_rejoin_ts = None
                tracker.launch_error_backoff = False
                tracker.pending_is_initial_launch = False
            else:
                retry_delay = compute_backoff_delay(
                    attempt=max(0, st.consecutive_failures - 1),
                    base_sec=10.0,
                    max_sec=300.0,
                    factor=2.0,
                    jitter_ratio=0.0,
                )
                tracker.pending_decision = decision
                tracker.pending_event = event
                tracker.pending_is_initial_launch = is_initial_launch
                tracker.launch_error_backoff = True
                tracker.next_allowed_rejoin_ts = launched_mono + retry_delay
                st.next_allowed_rejoin_ts = launched_wall + retry_delay
                st.state = "error"

        notify_dec = (
            RecoveryDecision(
                action=decision.action,
                should_rejoin=False,
                reason=f"Launch failed: {err_msg}",
                error_code=event.error_code,
                halt_account=True,
                alert_required=True,
                circuit_breaker_tripped=True,
            )
            if breaker_open
            else decision
        )
        self.webhook_notifier.notify_incident(
            acc,
            event,
            notify_dec,
            rejoins_last_hour=hourly_count,
            total_rejoins=total_rejoins,
            target_job_id=target_job_id,
        )

    def _execute_rejoin(
        self,
        tracker: _AccountTracker,
        event: DetectionEvent,
        decision: RecoveryDecision,
        *,
        is_initial_launch: bool,
        mono_now: float,
        wall_now: float,
        snapshot_logcat: bool = True,
    ) -> bool:
        with self._lock:
            acc = tracker.profile
            st = tracker.status
            if acc.id not in self._trackers or not acc.enabled:
                return False
            prev_cookie_ref = acc.cookie_env_or_ref
        cookie = resolve_cookie_ref(prev_cookie_ref)

        auth_halt_msg = self._maybe_verify_or_inject_cookie(
            acc,
            decision,
            cookie,
            tracker=tracker,
            error_code=event.error_code,
            wall_now=wall_now,
        )
        with self._lock:
            acc = tracker.profile
            if acc.id not in self._trackers or not acc.enabled:
                return False
            curr_cookie_ref = acc.cookie_env_or_ref
        if curr_cookie_ref != prev_cookie_ref:
            cookie = resolve_cookie_ref(curr_cookie_ref)
        if auth_halt_msg:
            with self._lock:
                st.halted = True
                st.halt_reason = auth_halt_msg
                st.state = "halted"
                st.last_action = RecoveryAction.CHECK_COOKIE_AUTH.value
                st.last_error_message = auth_halt_msg
                st.next_allowed_rejoin_ts = None
                st.updated_at = wall_now
                tracker.pending_decision = None
                tracker.pending_event = None
                tracker.next_allowed_rejoin_ts = None
                tracker.launch_error_backoff = False
                tracker.pending_is_initial_launch = False
                rj_hour = st.rejoins_last_hour
                rj_tot = st.total_rejoins
            self.webhook_notifier.notify_incident(
                acc,
                event,
                RecoveryDecision(
                    action=RecoveryAction.CHECK_COOKIE_AUTH,
                    should_rejoin=False,
                    reason=auth_halt_msg,
                    error_code=event.error_code,
                    halt_account=True,
                    alert_required=True,
                ),
                rejoins_last_hour=rj_hour,
                total_rejoins=rj_tot,
            )
            return False

        with self._lock:
            if tracker.profile.id not in self._trackers or not tracker.profile.enabled:
                return False
            st.state = "launching" if is_initial_launch else "rejoining"
            st.last_action = decision.action.value

        if decision.force_stop and self.backend.can_force_stop:
            self.backend.force_stop(acc.package_name)
            if decision.clean_cache:
                try:
                    cache_res = clean_package_cache(self.backend, acc.package_name)
                    if not cache_res.ok:
                        LOGGER.debug(
                            "clean_package_cache failed for %s: %s",
                            acc.package_name,
                            cache_res.detail,
                        )
                except Exception as exc:
                    LOGGER.debug("clean_package_cache failed: %s", exc)
            if self._post_stop_delay_sec > 0.0:
                self._sleeper(self._post_stop_delay_sec)

        try:
            uri, target_job_id = self._build_recovery_uri(tracker, decision, cookie)
        except Exception as exc:
            LOGGER.warning("_build_recovery_uri failed for %s: %s", acc.id, exc)
            self._record_failed_launch(
                tracker,
                event,
                decision,
                is_initial_launch=is_initial_launch,
                err_msg=str(exc) or f"{type(exc).__name__} building recovery URI",
                launched_mono=float(self._monotonic()),
                launched_wall=float(self._clock()),
                target_job_id=None,
            )
            return False

        with self._lock:
            if tracker.profile.id not in self._trackers or not tracker.profile.enabled:
                return False
            acc = tracker.profile
            use_freeform = bool(getattr(self.config, "freeform_multi_window", False))

        if self._stop_event.is_set():
            return False
        self.launch_scheduler.wait_for_slot(acc.package_name)
        if self._stop_event.is_set():
            return False
        with self._lock:
            if tracker.profile.id not in self._trackers or not tracker.profile.enabled:
                return False
            acc = tracker.profile

        pre_hb_ts, pre_hb_err_code, pre_hb_err_msg, pre_uids = self._capture_pre_launch_state(
            tracker
        )
        launch_res, _used_wmode, _used_fb = self._launch_with_freeform_fallback(
            acc.package_name,
            uri=uri,
            use_freeform=use_freeform,
        )
        launched_mono = float(self._monotonic())
        launched_wall = float(self._clock())

        new_pids: Optional[list[int]] = None
        if self.backend.can_read_proc:
            new_pids = self.backend.get_pids(acc.package_name)

        if not launch_res.ok:
            err_msg = (
                (launch_res.stderr or "").strip()
                or (launch_res.stdout or "").strip()
                or f"start_intent exited {launch_res.returncode}"
            )
            if new_pids is not None:
                with self._lock:
                    st.pid = new_pids[0] if new_pids else None
            self._record_failed_launch(
                tracker,
                event,
                decision,
                is_initial_launch=is_initial_launch,
                err_msg=err_msg,
                launched_mono=launched_mono,
                launched_wall=launched_wall,
                target_job_id=target_job_id,
            )
            return False

        with self._lock:
            tracker.last_launch_ts = launched_mono
            tracker.last_launch_wall_ts = launched_wall
            tracker.last_launch_hb_ts = pre_hb_ts
            tracker.last_launch_hb_err_code = pre_hb_err_code
            tracker.last_launch_hb_err_msg = pre_hb_err_msg
            tracker.pre_launch_unmatched_uids = pre_uids
            if self.backend.can_read_proc:
                tracker.ever_seen_running = True
            tracker.last_presence = None
            tracker.last_presence_check_ts = None
            tracker.consecutive_frozen = 0
            tracker.screen_tap_attempted = False
            tracker.pending_decision = None
            tracker.pending_event = None
            tracker.next_allowed_rejoin_ts = None
            tracker.launch_error_backoff = False
            tracker.pending_is_initial_launch = False
            tracker.last_proc_stat = None
            tracker.last_meminfo_ts = None
            tracker.last_meminfo_pid = None
            tracker.last_pss_kb = None
            self._prev_screen_digest = None
            self._consecutive_screen_frozen = 0

            st.last_launch_ts = launched_wall
            st.next_allowed_rejoin_ts = None
            if new_pids is not None:
                st.pid = new_pids[0] if new_pids else None
            if target_job_id:
                tracker.last_job_id = target_job_id
                st.job_id = target_job_id

            if not is_initial_launch:
                hourly_count = self.circuit_breaker.record_rejoin(acc.id, now=launched_mono)
                st.rejoins_last_hour = hourly_count
                st.total_rejoins += 1
                st.consecutive_failures += 1
            rj_hour = st.rejoins_last_hour
            rj_tot = st.total_rejoins
            if tracker.profile.enabled and tracker.profile.id in self._trackers:
                st.state = "launching"
            st.updated_at = launched_wall

        if snapshot_logcat:
            self._snapshot_logcat_cursor()

        if not is_initial_launch:
            if decision.alert_required:
                self.webhook_notifier.notify_incident(
                    acc,
                    event,
                    decision,
                    rejoins_last_hour=rj_hour,
                    total_rejoins=rj_tot,
                    target_job_id=target_job_id,
                )
            else:
                self.webhook_notifier.notify_rejoin(
                    acc,
                    reason=f"{event.kind}: {decision.reason}",
                    target_job_id=target_job_id,
                    error_code=event.error_code,
                    rejoins_last_hour=rj_hour,
                    total_rejoins=rj_tot,
                )

        return True

    def _phase4_handle_decision(
        self,
        tracker: _AccountTracker,
        event: DetectionEvent,
        decision: RecoveryDecision,
        *,
        is_initial_launch: bool,
        mono_now: float,
        wall_now: float,
        snapshot_logcat: bool = True,
        already_recorded: bool = False,
    ) -> bool:
        with self._lock:
            acc = tracker.profile
            st = tracker.status
            if acc.id not in self._trackers or not acc.enabled:
                return False

        if not is_initial_launch:
            if not already_recorded:
                self._record_audit_event(event)
            with self._lock:
                st.last_event_kind = event.kind
                if event.error_code is not None:
                    st.last_error_code = event.error_code
                if event.message:
                    st.last_error_message = event.message

        if decision.halt_account or not decision.should_rejoin:
            with self._lock:
                st.halted = True
                st.halt_reason = decision.reason
                st.state = "halted"
                st.last_action = decision.action.value
                st.next_allowed_rejoin_ts = None
                st.updated_at = wall_now
                tracker.pending_decision = None
                tracker.pending_event = None
                tracker.next_allowed_rejoin_ts = None
                tracker.launch_error_backoff = False
                tracker.pending_is_initial_launch = False
                rj_hour = st.rejoins_last_hour
                rj_tot = st.total_rejoins
            if decision.force_stop and self.backend.can_force_stop:
                self.backend.force_stop(acc.package_name)
            self.webhook_notifier.notify_incident(
                acc,
                event,
                decision,
                rejoins_last_hour=rj_hour,
                total_rejoins=rj_tot,
            )
            return False

        # Defer long-cooldown or repeated-failure rejoins without blocking other accounts
        with self._lock:
            consec_fail = st.consecutive_failures
        needs_deferred_cooldown = (
            not is_initial_launch
            and decision.cooldown_sec > 0.0
            and (
                consec_fail > 0
                or decision.action
                in (
                    RecoveryAction.REJOIN_COOLDOWN,
                    RecoveryAction.BACKOFF_EXPONENTIAL,
                    RecoveryAction.CHECK_COOKIE_AUTH,
                )
            )
        )
        if needs_deferred_cooldown:
            if decision.force_stop and self.backend.can_force_stop:
                self.backend.force_stop(acc.package_name)
            with self._lock:
                tracker.pending_decision = decision
                tracker.pending_event = event
                tracker.next_allowed_rejoin_ts = mono_now + decision.cooldown_sec
                tracker.launch_error_backoff = False
                tracker.pending_is_initial_launch = False
                st.next_allowed_rejoin_ts = wall_now + decision.cooldown_sec
                st.state = "cooldown"
                st.last_action = decision.action.value
                st.updated_at = wall_now
                rj_hour = st.rejoins_last_hour
                rj_tot = st.total_rejoins
            if decision.alert_required:
                self.webhook_notifier.notify_incident(
                    acc,
                    event,
                    decision,
                    rejoins_last_hour=rj_hour,
                    total_rejoins=rj_tot,
                )
            return False

        return self._execute_rejoin(
            tracker,
            event,
            decision,
            is_initial_launch=is_initial_launch,
            mono_now=mono_now,
            wall_now=wall_now,
            snapshot_logcat=snapshot_logcat,
        )

    def run_once(self) -> list[AccountRuntimeStatus]:
        """Execute one deterministic 5-phase watchdog tick across all configured accounts."""
        wall_now = float(self._clock())
        mono_now = float(self._monotonic())

        # Phase 1: Drain queued control commands & gather global device/API telemetry
        self._phase1_drain_controls()

        with self._lock:
            all_trackers = list(self._trackers.values())
            check_foreground = self.config.check_foreground
            enable_screen_check = self.config.enable_screen_check
            check_method = getattr(self.config, "check_method", CheckMethod.HYBRID)
            auto_guard = bool(getattr(self.config, "auto_guard", False))

        if not isinstance(check_method, CheckMethod):
            check_method = CheckMethod(str(check_method))
        use_heartbeat = check_method in (CheckMethod.HYBRID, CheckMethod.HEARTBEAT_PROCESS)
        use_presence = check_method in (CheckMethod.HYBRID, CheckMethod.PRESENCE_PROCESS)
        effective_screen_check = bool(
            enable_screen_check
            or auto_guard
            or check_method == CheckMethod.SCREEN_PROCESS
        )

        with self._lock:
            enabled_trackers = [t for t in all_trackers if t.profile.enabled]
            enabled_packages = {t.profile.package_name for t in enabled_trackers}
            enabled_count = len(enabled_trackers)

        resumed_raw = ""
        if check_foreground and self.backend.can_force_stop and enabled_trackers:
            try:
                resumed_raw = self.backend.get_resumed_activity()
            except Exception as exc:
                LOGGER.debug("get_resumed_activity failed: %s", exc)

        if use_presence:
            self._poll_presences(enabled_trackers, mono_now)
        with self._lock:
            active_profiles = [
                t.profile
                for t in enabled_trackers
                if t.profile.enabled
                and not t.status.paused
                and (not t.status.halted or t.pending_rejoin_now)
            ]
        process_samples = self._sample_processes_batch(
            active_profiles,
            resumed_raw,
            mono_now=mono_now,
        )
        pid_to_packages: dict[int, list[str]] = {}
        with self._lock:
            for t in enabled_trackers:
                pkg = t.profile.package_name
                sample_pid = process_samples.get(
                    t.profile.id, (False, None, None, None, None)
                )[1]
                for known_pid in (t.status.pid, sample_pid):
                    if known_pid is not None and known_pid > 0:
                        bucket_pkgs = pid_to_packages.setdefault(known_pid, [])
                        if pkg not in bucket_pkgs:
                            bucket_pkgs.append(pkg)
        log_events_by_pkg = self._poll_new_logcat_events(
            enabled_packages,
            pid_to_packages=pid_to_packages,
        )

        ws_accounts: dict[str, list[AccountProfile]] = {}
        if use_heartbeat:
            has_active_without_ws = False
            with self._lock:
                for t in enabled_trackers:
                    if not t.profile.enabled:
                        continue
                    if t.status.paused or (t.status.halted and not t.pending_rejoin_now):
                        continue
                    ws = (t.profile.executor_workspace or "").strip()
                    if ws:
                        ws_accounts.setdefault(ws, []).append(t.profile)
                    else:
                        has_active_without_ws = True
                # If a legacy config only placed the shared Delta/Workspace on a paused/disabled
                # account (e.g. acc-clone-1), keep polling that shared folder for active clones.
                if has_active_without_ws:
                    for t in all_trackers:
                        ws = (t.profile.executor_workspace or "").strip()
                        if ws and ws not in ws_accounts and not _is_any_scoped_workspace(ws):
                            ws_accounts[ws] = []
            if ws_accounts:
                self._poll_workspaces_batch(ws_accounts, wall_now=wall_now)
            self._try_bind_unmatched_heartbeats(enabled_trackers, wall_now=wall_now)

        # Phases 2..4: Evaluate signals, classify incidents, execute recovery per account
        tick_screen_checked = False
        tick_screen_analysis: Optional[ScreenAnalysisResult] = None
        any_launched = False
        for tracker in all_trackers:
            with self._lock:
                if tracker.profile.id not in self._trackers:
                    continue
                acc = tracker.profile
                st = tracker.status

                if not acc.enabled:
                    st.enabled = False
                    st.state = "disabled"
                    st.updated_at = wall_now
                    continue

                st.enabled = True
                st.rejoins_last_hour = self.circuit_breaker.count_in_window(acc.id, now=mono_now)

                if st.paused:
                    st.state = "paused"
                    st.updated_at = wall_now
                    continue

                if st.halted and not tracker.pending_rejoin_now:
                    st.state = "halted"
                    st.updated_at = wall_now
                    continue

                eff_uid, eff_uname = self._effective_identity(tracker)

            eval_profile = (
                replace(acc, user_id=eff_uid, username=eff_uname)
                if (eff_uid != acc.user_id or eff_uname != acc.username)
                else acc
            )
            alive, pid, in_fg, cpu_pct, pss_kb = process_samples.get(
                acc.id, (False, None, None, None, None)
            )
            hb_eval = self.heartbeat_store.evaluate_account(
                eval_profile,
                now=wall_now,
                poll_workspace=False,
            )
            lua_events = self.heartbeat_store.pop_pending_events(
                acc.id,
                package_name=acc.package_name,
                user_id=eff_uid,
                username=eff_uname,
            )
            pkg_log_events = log_events_by_pkg.get(acc.package_name, [])

            hb_post_launch = (
                hb_eval.payload is not None
                and self._is_post_launch_heartbeat(tracker, hb_eval.payload)
            )
            hb_confirmed_alive = use_heartbeat and hb_eval.healthy and hb_post_launch
            presence_confirmed_alive = use_presence and self._presence_confirms_in_game(
                acc, tracker.last_presence
            )

            # Update live telemetry fields on AccountRuntimeStatus (never overwrite post-hop
            # fields with a stale heartbeat predating the latest launch).
            with self._lock:
                if tracker.profile.id not in self._trackers or not tracker.profile.enabled:
                    continue
                st.pid = pid
                st.in_foreground = in_fg
                st.cpu_percent = round(cpu_pct, 2) if cpu_pct is not None else None
                st.memory_pss_kb = pss_kb
                if hb_eval.payload is not None and hb_post_launch:
                    if hb_eval.payload.timestamp > 0.0:
                        st.last_heartbeat_ts = hb_eval.payload.timestamp
                    st.heartbeat_age_sec = (
                        round(hb_eval.age_sec, 2) if hb_eval.age_sec is not None else None
                    )
                    if hb_eval.payload.place_id is not None:
                        st.place_id = hb_eval.payload.place_id
                    if hb_eval.payload.job_id is not None:
                        st.job_id = hb_eval.payload.job_id
                        tracker.last_job_id = hb_eval.payload.job_id
                    if hb_eval.payload.fps is not None:
                        st.fps = hb_eval.payload.fps
                next_rejoin_ts = tracker.next_allowed_rejoin_ts
                pending_now = tracker.pending_rejoin_now
                in_error_backoff = tracker.launch_error_backoff

            # Process pending deferred cooldown if active and no new manual/halt event overrides it
            if next_rejoin_ts is not None and not pending_now:
                if in_error_backoff and (hb_confirmed_alive or presence_confirmed_alive):
                    with self._lock:
                        tracker.next_allowed_rejoin_ts = None
                        tracker.pending_decision = None
                        tracker.pending_event = None
                        tracker.launch_error_backoff = False
                        tracker.pending_is_initial_launch = False
                        tracker.ever_seen_running = True
                        st.next_allowed_rejoin_ts = None
                        st.consecutive_failures = 0
                        st.last_error_code = None
                        st.state = "running"
                        st.updated_at = wall_now
                    continue

                if use_heartbeat and lua_events:
                    # Only escalate fatal/halting Lua errors (e.g. 280/524) out of active cooldown;
                    # secondary non-fatal events (e.g. CoreGui.ErrorPrompt after ErrorMessageChanged)
                    # must NOT prematurely clear a cooldown window.
                    event, decision, is_init = self._classify_account_incident(
                        tracker,
                        alive=alive,
                        in_foreground=in_fg,
                        cpu_percent=cpu_pct,
                        hb_eval=hb_eval,
                        lua_events=lua_events,
                        log_events=pkg_log_events,
                        enabled_count=enabled_count,
                        mono_now=mono_now,
                        wall_now=wall_now,
                        check_method=check_method,
                    )
                    if (
                        event is not None
                        and decision is not None
                        and (decision.halt_account or not decision.should_rejoin)
                    ):
                        if self._phase4_handle_decision(
                            tracker,
                            event,
                            decision,
                            is_initial_launch=is_init,
                            mono_now=mono_now,
                            wall_now=wall_now,
                            snapshot_logcat=False,
                            already_recorded=any(event is le for le in lua_events),
                        ):
                            any_launched = True
                        continue

                if mono_now < next_rejoin_ts:
                    with self._lock:
                        if tracker.profile.enabled and not st.paused and not st.halted:
                            st.state = "error" if tracker.launch_error_backoff else "cooldown"
                            st.next_allowed_rejoin_ts = wall_now + (
                                next_rejoin_ts - mono_now
                            )
                            st.updated_at = wall_now
                    continue

                # Cooldown expired -> execute deferred rejoin now
                if not self.circuit_breaker.can_rejoin(
                    acc.id,
                    acc.max_rejoins_per_hour,
                    now=mono_now,
                ):
                    breaker_dec = evaluate_recovery(
                        error_code=st.last_error_code,
                        event_kind=st.last_event_kind or "cooldown_expired",
                        message=st.last_error_message or "",
                        consecutive_failures=st.consecutive_failures,
                        account_id=acc.id,
                        max_rejoins_per_hour=acc.max_rejoins_per_hour,
                        circuit_breaker=self.circuit_breaker,
                        now=mono_now,
                    )
                    breaker_ev = tracker.pending_event or DetectionEvent(
                        kind="circuit_breaker",
                        account_id=acc.id,
                        package_name=acc.package_name,
                        message=breaker_dec.reason,
                        source="watchdog",
                        timestamp=wall_now,
                    )
                    if self._phase4_handle_decision(
                        tracker,
                        breaker_ev,
                        breaker_dec,
                        is_initial_launch=False,
                        mono_now=mono_now,
                        wall_now=wall_now,
                        snapshot_logcat=False,
                    ):
                        any_launched = True
                    continue

                with self._lock:
                    deferred_ev = tracker.pending_event or DetectionEvent(
                        kind=st.last_event_kind or "cooldown_rejoin",
                        account_id=acc.id,
                        package_name=acc.package_name,
                        error_code=st.last_error_code,
                        message=st.last_error_message or "Cooldown elapsed; executing rejoin",
                        source="watchdog",
                        timestamp=wall_now,
                    )
                    deferred_dec = tracker.pending_decision or RecoveryDecision(
                        action=RecoveryAction.REJOIN_COOLDOWN,
                        should_rejoin=True,
                        cooldown_sec=0.0,
                        reason="Cooldown elapsed",
                    )
                    deferred_is_init = tracker.pending_is_initial_launch
                if self._execute_rejoin(
                    tracker,
                    deferred_ev,
                    deferred_dec,
                    is_initial_launch=deferred_is_init,
                    mono_now=mono_now,
                    wall_now=wall_now,
                    snapshot_logcat=False,
                ):
                    any_launched = True
                continue

            event, decision, is_init = self._classify_account_incident(
                tracker,
                alive=alive,
                in_foreground=in_fg,
                cpu_percent=cpu_pct,
                hb_eval=hb_eval,
                lua_events=lua_events,
                log_events=pkg_log_events,
                enabled_count=enabled_count,
                mono_now=mono_now,
                wall_now=wall_now,
                check_method=check_method,
            )

            screen_tap_sent = False
            screen_eligible = (in_fg is True) or (enabled_count == 1 and in_fg is not False)
            screen_alive_ok = alive if self.backend.can_read_proc else (tracker.last_launch_ts is not None)
            if (
                event is None
                and decision is None
                and effective_screen_check
                and screen_alive_ok
                and screen_eligible
                and not self._is_in_startup_grace(tracker, mono_now)
            ):
                if not tick_screen_checked:
                    tick_screen_checked = True
                    tick_screen_analysis = self._capture_and_analyze_screen()
                if tick_screen_analysis is not None:
                    event, decision, screen_tap_sent = self._evaluate_screen_analysis(
                        tracker,
                        tick_screen_analysis,
                        mono_now=mono_now,
                        wall_now=wall_now,
                        suppress_black_freeze=hb_confirmed_alive,
                    )

            if event is not None and decision is not None:
                if self._phase4_handle_decision(
                    tracker,
                    event,
                    decision,
                    is_initial_launch=is_init,
                    mono_now=mono_now,
                    wall_now=wall_now,
                    snapshot_logcat=False,
                    already_recorded=any(event is le for le in lua_events),
                ):
                    any_launched = True
            elif not screen_tap_sent:
                with self._lock:
                    if (
                        tracker.profile.id not in self._trackers
                        or not tracker.profile.enabled
                        or st.paused
                        or st.halted
                    ):
                        continue
                    if hb_confirmed_alive:
                        st.consecutive_failures = 0
                        st.last_error_code = None
                        tracker.ever_seen_running = True
                        st.state = "running"
                    elif not self.backend.can_read_proc:
                        in_grace = self._is_in_startup_grace(tracker, mono_now)
                        if presence_confirmed_alive:
                            st.consecutive_failures = 0
                            st.last_error_code = None
                            tracker.ever_seen_running = True
                            st.state = "running"
                        elif in_grace and tracker.last_launch_ts is not None:
                            st.state = "launching"
                        elif tracker.last_launch_ts is not None:
                            st.state = "awaiting_hb"
                        elif st.state == "error":
                            st.state = "error"
                        else:
                            st.state = "starting"
                    elif alive:
                        in_grace = self._is_in_startup_grace(tracker, mono_now)
                        if not in_grace:
                            if presence_confirmed_alive or (
                                check_method == CheckMethod.SCREEN_PROCESS
                                and screen_eligible
                                and tick_screen_analysis is not None
                                and not tick_screen_analysis.modal_detected
                                and not tick_screen_analysis.frozen_frame
                            ):
                                st.consecutive_failures = 0
                            st.last_error_code = None
                        st.state = (
                            "launching"
                            if (in_grace and tracker.last_launch_ts is not None)
                            else "running"
                        )
                    else:
                        st.state = "monitoring"
                    st.updated_at = wall_now

        if any_launched:
            self._snapshot_logcat_cursor()

        # Phase 5: Update thread-safe dashboard snapshot
        with self._lock:
            self._tick_count += 1
        statuses = self.get_account_statuses()
        if self.dashboard_server is not None:
            self.dashboard_server.set_account_statuses(statuses)
        if self._on_tick is not None:
            try:
                self._on_tick(self.get_status_snapshot())
            except Exception as exc:
                LOGGER.debug("on_tick callback failed: %s", exc)
        return statuses

    def _build_discord_bot(self) -> Optional[DiscordBotController]:
        with self._lock:
            bot_cfg = self.config.discord_bot
        if not bot_cfg.enabled:
            return None
        token = resolve_secret_ref(bot_cfg.bot_token_env_or_ref)
        channel_id = (bot_cfg.channel_id or "").strip()
        if not token or not channel_id:
            LOGGER.warning(
                "discord_bot.enabled is true but bot token or channel_id is missing/unresolved; "
                "Discord bot controller will not start."
            )
            return None
        kwargs: dict[str, Any] = {
            "allowed_user_ids": list(bot_cfg.allowed_user_ids),
            "command_prefix": bot_cfg.command_prefix,
            "poll_interval_sec": bot_cfg.poll_interval_sec,
            "status_provider": self.get_status_snapshot,
            "screencap_provider": self.backend.capture_screencap_png,
            "control_callback": self._discord_control_callback,
        }
        if self._discord_api_base_url:
            kwargs["api_base_url"] = self._discord_api_base_url
        return DiscordBotController(token, channel_id, **kwargs)

    def run_forever(self, *, max_ticks: Optional[int] = None) -> None:
        """Run the watchdog continuously until `stop()` (or `max_ticks`/`run_duration_minutes`) with clean restore."""
        self._stop_event.clear()
        with self._lock:
            enabled_pkgs = [acc.package_name for acc in self.config.accounts if acc.enabled]
            opt_cfg = self.config.optimizer
            auto_guard = bool(getattr(self.config, "auto_guard", False))
            dur_min = getattr(self.config, "run_duration_minutes", None)

        has_optimizer_settings = bool(
            opt_cfg.wm_size
            or opt_cfg.wm_density is not None
            or opt_cfg.disable_animations
            or opt_cfg.trim_caches
            or opt_cfg.wake_lock
            or opt_cfg.fflags_allowlist_safe
        )
        if opt_cfg.apply_on_start or (auto_guard and has_optimizer_settings):
            if opt_cfg.wake_lock:
                self._wake_lock_attempted = True
            try:
                apply_optimizer(
                    self.backend,
                    opt_cfg,
                    package_names=enabled_pkgs,
                )
                self._optimizer_applied = True
            except Exception as exc:
                LOGGER.warning("Failed applying startup optimizer settings: %s", exc)

        if self.dashboard_server is not None:
            self.dashboard_server.start(background=True)

        bot_to_stop: Optional[DiscordBotController] = None
        active_bot = self.discord_bot
        if active_bot is None:
            try:
                active_bot = self._build_discord_bot()
                if active_bot is not None:
                    self.discord_bot = active_bot
            except Exception as exc:
                LOGGER.warning("Failed initializing Discord bot controller: %s", exc)
                active_bot = None

        if active_bot is not None:
            try:
                active_bot.start(background=True)
                bot_to_stop = active_bot
            except Exception as exc:
                LOGGER.warning("Failed starting Discord bot controller: %s", exc)

        start_mono = float(self._monotonic())
        duration_limit_sec: Optional[float] = (
            float(dur_min) * 60.0
            if (max_ticks is None and dur_min is not None and dur_min > 0)
            else None
        )
        ticks = 0
        try:
            while not self._stop_event.is_set():
                tick_start_mono = float(self._monotonic())
                try:
                    self.run_once()
                except Exception:
                    LOGGER.exception("Unexpected error during watchdog tick")

                ticks += 1
                if max_ticks is not None and ticks >= max_ticks:
                    break

                with self._lock:
                    poll_sec = max(0.0, float(self.config.poll_interval_sec))
                    curr_dur = getattr(self.config, "run_duration_minutes", None)
                if max_ticks is None and curr_dur is not None and curr_dur > 0:
                    duration_limit_sec = float(curr_dur) * 60.0
                else:
                    duration_limit_sec = None

                tick_elapsed = max(0.0, float(self._monotonic()) - tick_start_mono)
                sleep_floor = 0.0 if poll_sec <= 0.0 else min(0.05, poll_sec * 0.1)
                target_wait = max(sleep_floor, poll_sec - tick_elapsed)

                if duration_limit_sec is not None:
                    elapsed_mono = float(self._monotonic()) - start_mono
                    if elapsed_mono >= duration_limit_sec:
                        break
                    wait_sec = min(target_wait, max(0.0, duration_limit_sec - elapsed_mono))
                else:
                    wait_sec = target_wait

                self._sleeper(wait_sec)
                if (
                    duration_limit_sec is not None
                    and (float(self._monotonic()) - start_mono) >= duration_limit_sec
                ):
                    break
        finally:
            if bot_to_stop is not None:
                try:
                    bot_to_stop.stop()
                except Exception as exc:
                    LOGGER.debug("Error stopping Discord bot controller: %s", exc)

            try:
                with self._lock:
                    final_opt = self.config.optimizer
                if self._optimizer_applied:
                    restore_optimizer(self.backend, final_opt)
                elif self._wake_lock_attempted:
                    release_wake_lock(self.backend)
            except Exception as exc:
                LOGGER.warning("Failed restoring display/wakelock on shutdown: %s", exc)

            if self.dashboard_server is not None:
                try:
                    self.dashboard_server.stop()
                except Exception as exc:
                    LOGGER.debug("Error stopping dashboard server: %s", exc)


__all__ = ["WatchdogEngine", "resolve_cookie_ref", "resolve_secret_ref"]
