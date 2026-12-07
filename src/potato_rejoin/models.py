"""Core domain models, sentinel values, config schemas, and telemetry types."""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
import math
from typing import Any, Mapping, Optional, TypeVar, Union

CONFIG_SCHEMA_VERSION: int = 1
MAX_LAUNCH_DATA_BYTES: int = 200


class _UnsetType:
    """Singleton sentinel type distinguishing an omitted/unset field from ``None`` or ``0``."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<UNSET>"

    def __bool__(self) -> bool:
        return False

    def __copy__(self) -> _UnsetType:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> _UnsetType:
        return self


UNSET: _UnsetType = _UnsetType()
UnsetType = _UnsetType
T = TypeVar("T")
MaybeUnset = Union[T, _UnsetType]


def is_unset(value: Any) -> bool:
    """Return True if *value* is the ``UNSET`` sentinel (not ``None`` and not ``0``)."""
    return value is UNSET


def is_set(value: Any) -> bool:
    """Return True if *value* is not ``UNSET`` (``None`` and ``0`` are considered set)."""
    return value is not UNSET


def coalesce_unset(value: MaybeUnset[T], default: T) -> T:
    """Return *default* only when *value* is ``UNSET``; preserves ``None``, ``0``, and ``False``."""
    return default if value is UNSET else value


class BackendMode(str, Enum):
    """Execution backend privilege level for interacting with Android/Roblox."""

    AUTO = "auto"
    ROOT = "root"
    SHIZUKU = "shizuku"
    ADB = "adb"
    TERMUX_BASIC = "termux_basic"
    MOCK = "mock"

    def __str__(self) -> str:
        return self.value


class JoinMode(str, Enum):
    """Target join strategy used when constructing Roblox launch deep links."""

    PUBLIC = "public"
    JOB_ID = "job_id"
    PRIVATE_SERVER_LINK = "private_server_link"
    SHARE_LINK = "share_link"
    AUTO_HOP = "auto_hop"

    def __str__(self) -> str:
        return self.value


class RecoveryAction(str, Enum):
    """Policy decision describing how the watchdog responds to a disconnect or error."""

    REJOIN_SAME = "rejoin_same"
    REJOIN_COOLDOWN = "rejoin_cooldown"
    SERVER_HOP = "server_hop"
    FORCE_STOP_CLEAN_WAIT = "force_stop_clean_wait"
    STOP_ALERT_OUTDATED = "stop_alert_outdated"
    STOP_ALERT_RESTRICTED = "stop_alert_restricted"
    BACKOFF_EXPONENTIAL = "backoff_exponential"
    CHECK_COOKIE_AUTH = "check_cookie_auth"

    def __str__(self) -> str:
        return self.value


class CheckMethod(str, Enum):
    """Primary health-check strategy used by the watchdog loop."""

    HYBRID = "hybrid"
    PRESENCE_PROCESS = "presence_process"
    HEARTBEAT_PROCESS = "heartbeat_process"
    SCREEN_PROCESS = "screen_process"

    def __str__(self) -> str:
        return self.value


@dataclass
class AccountProfile:
    """Configuration for a single monitored Roblox account / Android package instance."""

    id: str
    name: str
    package_name: str = "com.roblox.client"
    enabled: bool = True
    user_id: Optional[int] = None
    username: Optional[str] = None
    place_id: int = 0
    join_mode: JoinMode = JoinMode.PUBLIC
    job_id: Optional[str] = None
    private_server_code: Optional[str] = None
    share_code: Optional[str] = None
    launch_data: Optional[str] = None
    executor_workspace: Optional[str] = None
    cookie_env_or_ref: Optional[str] = None
    backup_cookies_file: Optional[str] = None
    check_interval_sec: float = 15.0
    heartbeat_timeout_sec: float = 60.0
    max_rejoins_per_hour: int = 12
    require_heartbeat: bool = False


@dataclass
class OptimizerConfig:
    """Android display, animation, wakelock, RAM cleaner, and allowlist-safe FFlag optimizations."""

    apply_on_start: bool = False
    wm_size: Optional[str] = None
    wm_density: Optional[int] = None
    disable_animations: bool = False
    trim_caches: bool = False
    wake_lock: bool = False
    fflags_allowlist_safe: dict[str, Any] = field(default_factory=dict)
    auto_ram_cleaner: bool = False
    ram_trim_threshold_percent: float = 82.0
    ram_trim_interval_sec: float = 900.0
    max_account_ram_mb: int = 0
    lua_low_gfx: bool = False


@dataclass
class ServerConfig:
    """Local HTTP heartbeat receiver and web dashboard server settings."""

    host: str = "127.0.0.1"
    port: int = 8787
    auth_token: Optional[str] = None


@dataclass
class WebhookConfig:
    """Discord webhook notification configuration."""

    enabled: bool = False
    url: Optional[str] = None
    min_interval_sec: float = 30.0
    mention_role_id: Optional[str] = None


@dataclass
class DiscordBotConfig:
    """Discord bot remote-control and telemetry polling configuration."""

    enabled: bool = False
    bot_token_env_or_ref: Optional[str] = None
    channel_id: Optional[str] = None
    allowed_user_ids: list[str] = field(default_factory=list)
    poll_interval_sec: float = 5.0
    command_prefix: str = "!"


@dataclass
class PotatoConfig:
    """Top-level configuration schema for Potato Rejoin."""

    schema_version: int = CONFIG_SCHEMA_VERSION
    tool_name: str = "Potato Rejoin"
    backend_mode: BackendMode = BackendMode.AUTO
    adb_serial: Optional[str] = None
    rish_path: Optional[str] = None
    poll_interval_sec: float = 5.0
    launch_stagger_sec: float = 5.0
    check_foreground: bool = True
    accounts: list[AccountProfile] = field(default_factory=list)
    optimizer: OptimizerConfig = field(default_factory=OptimizerConfig)
    server: ServerConfig = field(default_factory=ServerConfig)
    webhook: WebhookConfig = field(default_factory=WebhookConfig)
    discord_bot: DiscordBotConfig = field(default_factory=DiscordBotConfig)
    startup_grace_sec: float = 45.0
    enable_screen_check: bool = False
    screen_check_tap_reconnect: bool = False
    check_method: CheckMethod = CheckMethod.HYBRID
    package_prefixes: list[str] = field(default_factory=lambda: ["com.roblox", "zam.delt"])
    freeform_multi_window: bool = False
    auto_rotate_cookie: bool = True
    auto_guard: bool = False
    run_duration_minutes: Optional[int] = None


def _pick_key(data: Mapping[str, Any], *keys: str) -> Any:
    """Return the first present key from *data* or ``UNSET`` if none exist."""
    for key in keys:
        if key in data:
            return data[key]
    return UNSET


def _coerce_optional_int(value: Any) -> Optional[int]:
    """Convert non-unset, non-None finite numeric values to int while preserving 0 vs None."""
    if value is UNSET or value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"Expected int, got bool ({value!r})")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"Expected finite int, got {value!r}")
    try:
        return int(value)
    except OverflowError:
        raise ValueError(f"Expected finite int, got {value!r}") from None


def _coerce_optional_float(value: Any) -> Optional[float]:
    """Convert non-unset, non-None finite numeric values to float while preserving 0.0 vs None."""
    if value is UNSET or value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"Expected float, got bool ({value!r})")
    try:
        result = float(value)
    except OverflowError:
        raise ValueError(f"Expected finite float, got {value!r}") from None
    if not math.isfinite(result):
        raise ValueError(f"Expected finite float, got {value!r}")
    return result


def _normalize_epoch_seconds(value: Optional[float]) -> Optional[float]:
    """Normalize Unix millisecond timestamps (> 1e11) to seconds."""
    if value is None:
        return None
    if value > 1e11:
        return value / 1000.0
    return value


def _coerce_optional_str(value: Any) -> Optional[str]:
    """Convert non-unset, non-None values to str."""
    if value is UNSET or value is None:
        return None
    return str(value)


@dataclass
class HeartbeatPayload:
    """Heartbeat message produced by the Luau executor bridge (HTTP POST or Workspace file)."""

    timestamp: float
    account_id: Optional[str] = None
    package_name: Optional[str] = None
    username: Optional[str] = None
    user_id: Optional[int] = None
    place_id: Optional[int] = None
    job_id: Optional[str] = None
    fps: Optional[float] = None
    error_code: Optional[int] = None
    error_message: Optional[str] = None
    source: str = "unknown"
    received_at: Optional[float] = None
    error_timestamp: Optional[float] = None

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        source: str = "unknown",
        received_at: Optional[float] = None,
    ) -> HeartbeatPayload:
        """Build a ``HeartbeatPayload`` from snake_case or camelCase JSON payloads."""
        raw_ts = _pick_key(data, "timestamp", "ts")
        ts_val = _normalize_epoch_seconds(_coerce_optional_float(raw_ts))
        ts = 0.0 if ts_val is None else ts_val
        raw_account = _pick_key(data, "account_id", "accountId")
        raw_package = _pick_key(data, "package_name", "packageName", "packageHint")
        raw_username = _pick_key(data, "username", "playerName")
        raw_user_id = _pick_key(data, "user_id", "userId")
        raw_place_id = _pick_key(data, "place_id", "placeId")
        raw_job_id = _pick_key(data, "job_id", "jobId")
        raw_fps = _pick_key(data, "fps")
        raw_error_code = _pick_key(data, "error_code", "errorCode")
        raw_error_msg = _pick_key(data, "error_message", "errorMessage", "message")
        raw_error_ts = _pick_key(data, "error_timestamp", "errorTimestamp", "lastErrorTimestamp")
        raw_source = _pick_key(data, "source")

        src_lower = (source or "").lower()
        preserve_transport = "file" in src_lower or src_lower == "http"
        resolved_source = (
            source
            if (preserve_transport or raw_source in (UNSET, None))
            else str(raw_source)
        )

        return cls(
            timestamp=ts,
            account_id=_coerce_optional_str(raw_account),
            package_name=_coerce_optional_str(raw_package),
            username=_coerce_optional_str(raw_username),
            user_id=_coerce_optional_int(raw_user_id),
            place_id=_coerce_optional_int(raw_place_id),
            job_id=_coerce_optional_str(raw_job_id),
            fps=_coerce_optional_float(raw_fps),
            error_code=_coerce_optional_int(raw_error_code),
            error_message=_coerce_optional_str(raw_error_msg),
            source=resolved_source,
            received_at=received_at,
            error_timestamp=_normalize_epoch_seconds(_coerce_optional_float(raw_error_ts)),
        )


@dataclass
class ProcessSample:
    """Point-in-time Android process, foreground, CPU, and memory measurement."""

    pid: Optional[int] = None
    package_name: str = ""
    alive: bool = False
    in_foreground: Optional[bool] = None
    cpu_percent: Optional[float] = None
    memory_pss_kb: Optional[int] = None
    memory_rss_kb: Optional[int] = None
    utime: Optional[int] = None
    stime: Optional[int] = None
    state: Optional[str] = None
    sampled_at: float = 0.0


@dataclass
class DetectionEvent:
    """Structured incident or diagnostic event gathered from watchdog signals."""

    kind: str
    account_id: Optional[str] = None
    package_name: Optional[str] = None
    error_code: Optional[int] = None
    message: str = ""
    source: str = "watchdog"
    user_presence_type: Optional[int] = None
    timestamp: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class RecoveryDecision:
    """Evaluated recovery directive produced by ``error_policy`` for the watchdog."""

    action: RecoveryAction
    should_rejoin: bool
    cooldown_sec: float = 0.0
    reason: str = ""
    error_code: Optional[int] = None
    clear_job_id: bool = False
    force_stop: bool = True
    clean_cache: bool = False
    halt_account: bool = False
    alert_required: bool = False
    circuit_breaker_tripped: bool = False
    backoff_attempt: int = 0


@dataclass
class AccountRuntimeStatus:
    """Thread-safe runtime snapshot of an account displayed in TUI and Web Dashboard."""

    account_id: str
    name: str
    package_name: str
    enabled: bool = True
    paused: bool = False
    halted: bool = False
    halt_reason: Optional[str] = None
    state: str = "initializing"
    pid: Optional[int] = None
    in_foreground: Optional[bool] = None
    cpu_percent: Optional[float] = None
    memory_pss_kb: Optional[int] = None
    place_id: Optional[int] = None
    job_id: Optional[str] = None
    fps: Optional[float] = None
    last_heartbeat_ts: Optional[float] = None
    heartbeat_age_sec: Optional[float] = None
    last_launch_ts: Optional[float] = None
    next_allowed_rejoin_ts: Optional[float] = None
    rejoins_last_hour: int = 0
    total_rejoins: int = 0
    consecutive_failures: int = 0
    last_error_code: Optional[int] = None
    last_error_message: Optional[str] = None
    last_event_kind: Optional[str] = None
    last_action: Optional[str] = None
    updated_at: float = 0.0


def to_serializable(value: Any) -> Any:
    """Recursively convert dataclasses and Enums to JSON-serializable primitives."""
    if value is UNSET:
        return None
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        result: dict[str, Any] = {}
        for f in fields(value):
            raw = getattr(value, f.name)
            if raw is UNSET:
                continue
            result[f.name] = to_serializable(raw)
        return result
    if isinstance(value, Mapping):
        return {
            str(k): to_serializable(v)
            for k, v in value.items()
            if v is not UNSET
        }
    if isinstance(value, (list, tuple)):
        return [to_serializable(item) for item in value if item is not UNSET]
    return value


__all__ = [
    "AccountProfile",
    "AccountRuntimeStatus",
    "BackendMode",
    "CONFIG_SCHEMA_VERSION",
    "CheckMethod",
    "DetectionEvent",
    "DiscordBotConfig",
    "HeartbeatPayload",
    "JoinMode",
    "MAX_LAUNCH_DATA_BYTES",
    "MaybeUnset",
    "OptimizerConfig",
    "PotatoConfig",
    "ProcessSample",
    "RecoveryAction",
    "RecoveryDecision",
    "ServerConfig",
    "UNSET",
    "UnsetType",
    "WebhookConfig",
    "coalesce_unset",
    "is_set",
    "is_unset",
    "to_serializable",
]
