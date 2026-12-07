"""Verified Roblox disconnect/teleport error policy table, backoff math, and circuit breaker."""

from __future__ import annotations

from bisect import insort
from collections import deque
from dataclasses import dataclass
import math
import random
import re
import threading
import time
from typing import Callable, Optional

from .models import RecoveryAction, RecoveryDecision

_FATAL_SIGNAL_LINE_RE = re.compile(
    r"\b(?:fatal\s+signal|signal\s+\d+\s*\(\s*SIG[A-Z]+\s*\)|SIG(?:SEGV|ABRT|BUS|ILL|FPE|KILL|TERM))\b",
    re.IGNORECASE,
)
_NON_ROBLOX_CODE_PREFIX_RE = re.compile(
    r"(?:\b(?:exit|return|status|http|response|errno|signal)\s+$|[?&]$)",
    re.IGNORECASE,
)
_ERROR_CODE_RE = re.compile(
    r"\b(?:error\s*code|reason(?:\s+received|\s+with\s+reason)?|code|mã\s*lỗi|ma\s*loi)\s*[:=#]?\s*(\d{3,4})\b",
    re.IGNORECASE,
)
_EXPLICIT_PERM_BAN_RE = re.compile(
    r"\b(?:perm(?:anent(?:ly)?)?\s*ban(?:ned)?|permaban(?:ned)?)\b",
    re.IGNORECASE,
)
_EXPLICIT_TEMP_BAN_RE = re.compile(
    r"\btemp(?:orary|orarily)?\s+ban(?:ned)?\b",
    re.IGNORECASE,
)
_PERMANENT_BAN_RE = re.compile(
    r"(?:"
    r"\bperm(?:anent(?:ly)?)?\s*ban(?:ned)?\b"
    r"|\bpermaban(?:ned)?\b"
    r"|\b(?:you(?:'ve|'re)?|account|player|user)\s+(?:have\s+been\s+|has\s+been\s+|been\s+|were\s+|was\s+|are\s+|is\s+|got\s+)?banned\b"
    r"|\bbeen\s+banned\b"
    r"|\bbanned\s+from\s+(?:this\s+)?(?:game|experience|server|place)\b"
    r"|^\s*banned(?:\s*[:!\-.]|\s*$)"
    r")",
    re.IGNORECASE,
)
_NEGATED_OR_TEMP_BAN_RE = re.compile(
    r"\b(?:"
    r"not\s+(?:been\s+)?(?:permanently\s+)?banned"
    r"|temp(?:orary|orarily)?\s+ban(?:ned)?"
    r"|banned(?:\s+from\s+(?:this\s+)?(?:game|experience|server|place))?\s+for\s+\d+\s*(?:s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks)"
    r"|kicked\s+or\s+banned\s+from\s+an\s+experience"
    r"|(?:will|may|might|can|could|would|should)\s+(?:get\s+(?:you|your\s+account)\s+|be\s+|result\s+in\s+(?:you\s+)?(?:being\s+|getting\s+)?)?(?:permanently\s+)?banned(?:\s+from\s+(?:this\s+)?(?:game|experience|server|place))?"
    r"|(?:avoid|prevent|risk(?:ing)?|before)\s+(?:being\s+|getting\s+|you\s+get\s+)?(?:permanently\s+)?banned(?:\s+from\s+(?:this\s+)?(?:game|experience|server|place))?"
    r"|(?:get|getting|be|being)\s+(?:permanently\s+)?banned\s+if\b"
    r"|if\s+you\s+[^.!?\n]{0,60}\b(?:get|be)\s+(?:permanently\s+)?banned(?:\s+from\s+(?:this\s+)?(?:game|experience|server|place))?"
    r")\b",
    re.IGNORECASE,
)


def _is_permanent_ban_message(text: str) -> bool:
    if not text or not _PERMANENT_BAN_RE.search(text):
        return False
    if _EXPLICIT_TEMP_BAN_RE.search(text) and not _EXPLICIT_PERM_BAN_RE.search(text):
        return False
    cleaned = _NEGATED_OR_TEMP_BAN_RE.sub("", text)
    return bool(_PERMANENT_BAN_RE.search(cleaned))


@dataclass(frozen=True)
class ErrorPolicyEntry:
    """Verified Roblox error code metadata and default recovery policy."""

    code: int
    name: str
    official_meaning: str
    category: str
    action: RecoveryAction
    base_cooldown_sec: float
    max_cooldown_sec: float
    clear_job_id: bool = False
    force_stop: bool = True
    clean_cache: bool = False
    halt_account: bool = False
    alert_required: bool = False


# Verified against Roblox Help Center Error Codes & tech_internals.md
ERROR_POLICY_TABLE: dict[int, ErrorPolicyEntry] = {
    260: ErrorPolicyEntry(
        code=260,
        name="ErrorReceivingData",
        official_meaning="Problem receiving data from the server",
        category="network",
        action=RecoveryAction.REJOIN_SAME,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
    ),
    261: ErrorPolicyEntry(
        code=261,
        name="ErrorWhileReceivingData",
        official_meaning="Error while receiving data, please reconnect",
        category="network",
        action=RecoveryAction.REJOIN_SAME,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
    ),
    262: ErrorPolicyEntry(
        code=262,
        name="ProblemSendingData",
        official_meaning="Problem sending data, please reconnect",
        category="network",
        action=RecoveryAction.REJOIN_SAME,
        base_cooldown_sec=8.0,
        max_cooldown_sec=90.0,
    ),
    264: ErrorPolicyEntry(
        code=264,
        name="ConcurrentDeviceLaunch",
        official_meaning="Same account launched experience from different devices",
        category="session_conflict",
        action=RecoveryAction.REJOIN_COOLDOWN,
        base_cooldown_sec=60.0,
        max_cooldown_sec=180.0,
        alert_required=True,
    ),
    266: ErrorPolicyEntry(
        code=266,
        name="ConnectionTimedOut",
        official_meaning="Your connection timed out",
        category="network",
        action=RecoveryAction.REJOIN_SAME,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
    ),
    267: ErrorPolicyEntry(
        code=267,
        name="KickedOrBanned",
        official_meaning="Kicked or banned from an experience",
        category="moderation",
        action=RecoveryAction.REJOIN_COOLDOWN,
        base_cooldown_sec=30.0,
        max_cooldown_sec=300.0,
        clear_job_id=True,
        alert_required=True,
    ),
    268: ErrorPolicyEntry(
        code=268,
        name="UnexpectedClientBehavior",
        official_meaning="Kicked due to unexpected client behavior",
        category="anti_tamper",
        action=RecoveryAction.FORCE_STOP_CLEAN_WAIT,
        base_cooldown_sec=30.0,
        max_cooldown_sec=180.0,
        force_stop=True,
        clean_cache=True,
        alert_required=True,
    ),
    271: ErrorPolicyEntry(
        code=271,
        name="KickedFromServer",
        official_meaning="Kicked from server / Server issue / Inactivity",
        category="server",
        action=RecoveryAction.REJOIN_SAME,
        base_cooldown_sec=10.0,
        max_cooldown_sec=90.0,
    ),
    272: ErrorPolicyEntry(
        code=272,
        name="LostConnectionSecurityMismatch",
        official_meaning="Lost connection due to an error / Security Key Mismatch",
        category="anti_tamper",
        action=RecoveryAction.FORCE_STOP_CLEAN_WAIT,
        base_cooldown_sec=20.0,
        max_cooldown_sec=180.0,
        force_stop=True,
        clean_cache=True,
        alert_required=True,
    ),
    273: ErrorPolicyEntry(
        code=273,
        name="SessionConflictDifferentDevice",
        official_meaning="Same account launched experience from different device",
        category="session_conflict",
        action=RecoveryAction.REJOIN_COOLDOWN,
        base_cooldown_sec=60.0,
        max_cooldown_sec=180.0,
        alert_required=True,
    ),
    274: ErrorPolicyEntry(
        code=274,
        name="ServerShutDown",
        official_meaning="Game server shut down or disconnected / game offline",
        category="server_shutdown",
        action=RecoveryAction.SERVER_HOP,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
        clear_job_id=True,
    ),
    275: ErrorPolicyEntry(
        code=275,
        name="MaintenanceShutDown",
        official_meaning="Server shut down for maintenance / developer update",
        category="server_shutdown",
        action=RecoveryAction.SERVER_HOP,
        base_cooldown_sec=15.0,
        max_cooldown_sec=120.0,
        clear_job_id=True,
    ),
    277: ErrorPolicyEntry(
        code=277,
        name="LostConnection",
        official_meaning="Lost connection to the game server, please reconnect",
        category="network",
        action=RecoveryAction.REJOIN_SAME,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
    ),
    278: ErrorPolicyEntry(
        code=278,
        name="IdleTimeoutAFK",
        official_meaning="Disconnected due to being idle (AFK) for too long",
        category="afk",
        action=RecoveryAction.REJOIN_SAME,
        base_cooldown_sec=3.0,
        max_cooldown_sec=30.0,
    ),
    279: ErrorPolicyEntry(
        code=279,
        name="FailedToConnectID17",
        official_meaning="Failed to connect to the game (ID=17 UDP handshake failure)",
        category="network",
        action=RecoveryAction.BACKOFF_EXPONENTIAL,
        base_cooldown_sec=10.0,
        max_cooldown_sec=300.0,
        clear_job_id=True,
    ),
    280: ErrorPolicyEntry(
        code=280,
        name="OutdatedClientVersion",
        official_meaning="Your version of Roblox may be out of date",
        category="outdated",
        action=RecoveryAction.STOP_ALERT_OUTDATED,
        base_cooldown_sec=0.0,
        max_cooldown_sec=0.0,
        force_stop=False,
        halt_account=True,
        alert_required=True,
    ),
    285: ErrorPolicyEntry(
        code=285,
        name="ClientServerDisconnect",
        official_meaning="Client-initiated disconnect / server closure (FLog::Network)",
        category="network",
        action=RecoveryAction.REJOIN_SAME,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
    ),
    291: ErrorPolicyEntry(
        code=291,
        name="PlayerRemovedFromDataModel",
        official_meaning="Player has been removed from the DataModel",
        category="server",
        action=RecoveryAction.SERVER_HOP,
        base_cooldown_sec=10.0,
        max_cooldown_sec=90.0,
        clear_job_id=True,
    ),
    292: ErrorPolicyEntry(
        code=292,
        name="LowMemoryWarning",
        official_meaning="Low Memory Warning / resource exhaustion",
        category="memory",
        action=RecoveryAction.FORCE_STOP_CLEAN_WAIT,
        base_cooldown_sec=15.0,
        max_cooldown_sec=120.0,
        force_stop=True,
        clean_cache=True,
        alert_required=True,
    ),
    517: ErrorPolicyEntry(
        code=517,
        name="GameInstanceEnding",
        official_meaning="Game instance is ending / shutting down",
        category="server_shutdown",
        action=RecoveryAction.SERVER_HOP,
        base_cooldown_sec=10.0,
        max_cooldown_sec=90.0,
        clear_job_id=True,
    ),
    522: ErrorPolicyEntry(
        code=522,
        name="TargetUserLeftGame",
        official_meaning="The user you attempted to join has left the game",
        category="join_target",
        action=RecoveryAction.SERVER_HOP,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
        clear_job_id=True,
    ),
    523: ErrorPolicyEntry(
        code=523,
        name="ExperienceAccessChanged",
        official_meaning="Status/access settings of the experience changed",
        category="permission",
        action=RecoveryAction.STOP_ALERT_RESTRICTED,
        base_cooldown_sec=0.0,
        max_cooldown_sec=0.0,
        force_stop=False,
        halt_account=True,
        alert_required=True,
    ),
    524: ErrorPolicyEntry(
        code=524,
        name="NoPermissionToJoin",
        official_meaning="You do not have permission to join this game",
        category="permission",
        action=RecoveryAction.STOP_ALERT_RESTRICTED,
        base_cooldown_sec=0.0,
        max_cooldown_sec=0.0,
        force_stop=False,
        halt_account=True,
        alert_required=True,
    ),
    529: ErrorPolicyEntry(
        code=529,
        name="RobloxTechnicalDifficulties",
        official_meaning="Technical difficulties on Roblox's end (HTTP/service outage)",
        category="service_outage",
        action=RecoveryAction.BACKOFF_EXPONENTIAL,
        base_cooldown_sec=60.0,
        max_cooldown_sec=300.0,
        alert_required=True,
    ),
    610: ErrorPolicyEntry(
        code=610,
        name="JoinSessionAuthError",
        official_meaning="Could not join the game session (token/backend auth glitch)",
        category="auth",
        action=RecoveryAction.CHECK_COOKIE_AUTH,
        base_cooldown_sec=15.0,
        max_cooldown_sec=180.0,
        alert_required=True,
    ),
    769: ErrorPolicyEntry(
        code=769,
        name="TeleportDestinationUnreachable",
        official_meaning="Teleport failed: destination place could not be reached",
        category="teleport",
        action=RecoveryAction.REJOIN_COOLDOWN,
        base_cooldown_sec=10.0,
        max_cooldown_sec=120.0,
        clear_job_id=True,
    ),
    770: ErrorPolicyEntry(
        code=770,
        name="RootPlaceNotActive",
        official_meaning="Game's root place is not active",
        category="permission",
        action=RecoveryAction.STOP_ALERT_RESTRICTED,
        base_cooldown_sec=0.0,
        max_cooldown_sec=0.0,
        force_stop=False,
        halt_account=True,
        alert_required=True,
    ),
    771: ErrorPolicyEntry(
        code=771,
        name="TeleportServerNoLongerAvailable",
        official_meaning="Teleport failed; server is no longer available",
        category="teleport",
        action=RecoveryAction.SERVER_HOP,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
        clear_job_id=True,
    ),
    772: ErrorPolicyEntry(
        code=772,
        name="TeleportServerFullOrClosed",
        official_meaning="Teleport failed because target server is full or closed",
        category="teleport",
        action=RecoveryAction.SERVER_HOP,
        base_cooldown_sec=5.0,
        max_cooldown_sec=60.0,
        clear_job_id=True,
    ),
    773: ErrorPolicyEntry(
        code=773,
        name="TeleportPlaceRestricted",
        official_meaning="Attempted to teleport to a place that is restricted",
        category="permission",
        action=RecoveryAction.STOP_ALERT_RESTRICTED,
        base_cooldown_sec=0.0,
        max_cooldown_sec=0.0,
        force_stop=False,
        halt_account=True,
        alert_required=True,
    ),
}


def get_error_policy(code: int) -> Optional[ErrorPolicyEntry]:
    """Return the verified policy entry for Roblox *code*, or ``None`` if unknown."""
    return ERROR_POLICY_TABLE.get(code)


def parse_error_code_from_message(text: str) -> Optional[int]:
    """Extract an integer Roblox error code from an error string or log line, if present."""
    if not text or not isinstance(text, str):
        return None
    if _FATAL_SIGNAL_LINE_RE.search(text):
        return None
    for match in _ERROR_CODE_RE.finditer(text):
        prefix = text[: match.start()]
        if _NON_ROBLOX_CODE_PREFIX_RE.search(prefix):
            continue
        return int(match.group(1))
    return None


def compute_backoff_delay(
    attempt: int,
    base_sec: float = 5.0,
    max_sec: float = 300.0,
    factor: float = 2.0,
    jitter_ratio: float = 0.0,
) -> float:
    """Compute bounded exponential backoff delay in seconds.

    *attempt* is 0-indexed (attempt 0 returns *base_sec*, capped at *max_sec*).
    When *jitter_ratio* is 0.0, the result is completely deterministic.
    """
    if base_sec < 0 or not math.isfinite(base_sec):
        raise ValueError(f"base_sec must be finite and >= 0 (got {base_sec!r})")
    if max_sec < 0 or not math.isfinite(max_sec):
        raise ValueError(f"max_sec must be finite and >= 0 (got {max_sec!r})")
    if factor < 1.0 or not math.isfinite(factor):
        raise ValueError(f"factor must be finite and >= 1.0 (got {factor!r})")
    if jitter_ratio < 0.0 or jitter_ratio > 1.0 or not math.isfinite(jitter_ratio):
        raise ValueError(f"jitter_ratio must be in [0.0, 1.0] (got {jitter_ratio!r})")

    if base_sec == 0.0 or max_sec == 0.0:
        return 0.0

    clamped_attempt = max(0, int(attempt))
    capped_exp = min(clamped_attempt, 60)
    try:
        raw_delay = base_sec * (factor ** capped_exp)
    except OverflowError:
        raw_delay = max_sec
    delay = float(max_sec) if (not math.isfinite(raw_delay) or raw_delay > max_sec) else float(raw_delay)

    if jitter_ratio > 0.0:
        low = delay * (1.0 - jitter_ratio)
        delay = random.uniform(low, delay)
    return float(delay)


class HourlyCircuitBreaker:
    """Thread-safe sliding 1-hour rejoin rate limiter per account."""

    def __init__(
        self,
        window_sec: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if window_sec <= 0 or not math.isfinite(window_sec):
            raise ValueError(f"window_sec must be > 0 (got {window_sec!r})")
        self._window_sec = float(window_sec)
        self._clock = clock
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _now(self, now: Optional[float]) -> float:
        return self._clock() if now is None else float(now)

    def _prune_locked(self, account_id: str, current_now: float) -> Optional[deque[float]]:
        dq = self._events.get(account_id)
        if dq is None:
            return None
        cutoff = current_now - self._window_sec
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if not dq:
            self._events.pop(account_id, None)
            return None
        return dq

    def count_in_window(self, account_id: str, now: Optional[float] = None) -> int:
        """Return the number of recorded rejoins for *account_id* inside the active window."""
        current_now = self._now(now)
        with self._lock:
            dq = self._prune_locked(account_id, current_now)
            return len(dq) if dq is not None else 0

    def check_quota(
        self,
        account_id: str,
        max_rejoins_per_hour: int,
        now: Optional[float] = None,
    ) -> tuple[bool, float]:
        """Atomically return `(allowed, wait_sec)` under one lock and timestamp snapshot."""
        if max_rejoins_per_hour <= 0:
            return False, self._window_sec
        current_now = self._now(now)
        with self._lock:
            dq = self._prune_locked(account_id, current_now)
            if dq is None or len(dq) < max_rejoins_per_hour:
                return True, 0.0
            release_idx = len(dq) - max_rejoins_per_hour
            wait_sec = max(0.0, (dq[release_idx] + self._window_sec) - current_now)
            return False, wait_sec

    def can_rejoin(
        self,
        account_id: str,
        max_rejoins_per_hour: int,
        now: Optional[float] = None,
    ) -> bool:
        """Return True if *account_id* has remaining rejoin budget inside the sliding window."""
        allowed, _ = self.check_quota(account_id, max_rejoins_per_hour, now=now)
        return allowed

    def remaining_quota(
        self,
        account_id: str,
        max_rejoins_per_hour: int,
        now: Optional[float] = None,
    ) -> int:
        """Return how many rejoins remain for *account_id* in the current window."""
        if max_rejoins_per_hour <= 0:
            return 0
        used = self.count_in_window(account_id, now=now)
        return max(0, max_rejoins_per_hour - used)

    def record_rejoin(self, account_id: str, now: Optional[float] = None) -> int:
        """Record a rejoin timestamp for *account_id* and return the updated window count."""
        current_now = self._now(now)
        with self._lock:
            dq = self._prune_locked(account_id, current_now)
            if dq is None:
                dq = deque([current_now])
                self._events[account_id] = dq
                return 1
            if current_now >= dq[-1]:
                dq.append(current_now)
            else:
                ordered = list(dq)
                insort(ordered, current_now)
                dq = deque(ordered)
                self._events[account_id] = dq
            return len(dq)

    def seconds_until_next_slot(
        self,
        account_id: str,
        max_rejoins_per_hour: int,
        now: Optional[float] = None,
    ) -> float:
        """Return seconds until the oldest rejoin expires, or 0.0 if a slot is open."""
        allowed, wait_sec = self.check_quota(account_id, max_rejoins_per_hour, now=now)
        return 0.0 if allowed else wait_sec

    def reset(self, account_id: Optional[str] = None) -> None:
        """Clear recorded rejoin history for one account or all accounts."""
        with self._lock:
            if account_id is None:
                self._events.clear()
            else:
                self._events.pop(account_id, None)


def evaluate_recovery(
    *,
    error_code: Optional[int] = None,
    event_kind: str = "disconnect",
    message: str = "",
    consecutive_failures: int = 0,
    account_id: Optional[str] = None,
    max_rejoins_per_hour: Optional[int] = None,
    circuit_breaker: Optional[HourlyCircuitBreaker] = None,
    now: Optional[float] = None,
) -> RecoveryDecision:
    """Resolve an incident signal into a concrete ``RecoveryDecision``.

    Explicitly treats ``error_code == 0`` as an unknown numeric code rather than ``None``.
    """
    if isinstance(error_code, bool):
        raise ValueError(f"error_code must be an integer or None, got {error_code!r}")
    if isinstance(consecutive_failures, bool):
        raise ValueError(f"consecutive_failures must be an integer, got {consecutive_failures!r}")
    attempt = max(0, int(consecutive_failures))

    kind_lower = (event_kind or "disconnect").lower()
    resolved_code = error_code
    if resolved_code is None and message and kind_lower not in ("native_crash", "sigsegv", "ram_limit"):
        resolved_code = parse_error_code_from_message(message)

    entry: Optional[ErrorPolicyEntry] = (
        get_error_policy(resolved_code) if resolved_code is not None else None
    )

    if entry is not None:
        action = entry.action
        halt_account = entry.halt_account
        alert_required = entry.alert_required
        clear_job_id = entry.clear_job_id
        force_stop = entry.force_stop
        clean_cache = entry.clean_cache
        base_cd = entry.base_cooldown_sec
        max_cd = entry.max_cooldown_sec
        reason = f"Roblox error {entry.code} ({entry.name}): {entry.official_meaning}"

        # Escalate code 267 to a permanent stop if message explicitly indicates a permanent ban.
        if entry.code == 267 and message and _is_permanent_ban_message(message):
            action = RecoveryAction.STOP_ALERT_RESTRICTED
            halt_account = True
            force_stop = False
            alert_required = True
            reason = f"Roblox error 267 permanent ban detected: {message}"
    elif resolved_code is not None:
        action = RecoveryAction.REJOIN_COOLDOWN
        halt_account = False
        alert_required = True
        clear_job_id = False
        force_stop = True
        clean_cache = False
        base_cd = 15.0
        max_cd = 180.0
        reason = f"Unknown Roblox error code {resolved_code}: {message or event_kind}"
    else:
        if kind_lower in ("cpu_freeze", "heartbeat_stale", "anr", "sigsegv", "native_crash", "ram_limit"):
            action = RecoveryAction.FORCE_STOP_CLEAN_WAIT
            base_cd = 10.0
            max_cd = 120.0
            clean_cache = kind_lower in ("sigsegv", "native_crash", "ram_limit")
            alert_required = kind_lower in ("sigsegv", "native_crash")
        else:
            action = RecoveryAction.REJOIN_SAME
            base_cd = 5.0
            max_cd = 120.0
            clean_cache = False
            alert_required = False
        halt_account = False
        clear_job_id = False
        force_stop = True
        reason = f"Incident {event_kind}" + (f": {message}" if message else "")

    if halt_account:
        return RecoveryDecision(
            action=action,
            should_rejoin=False,
            cooldown_sec=0.0,
            reason=reason,
            error_code=resolved_code,
            clear_job_id=clear_job_id,
            force_stop=force_stop,
            clean_cache=clean_cache,
            halt_account=True,
            alert_required=True,
            circuit_breaker_tripped=False,
            backoff_attempt=attempt,
        )

    if (
        circuit_breaker is not None
        and account_id is not None
        and max_rejoins_per_hour is not None
    ):
        allowed, wait_sec = circuit_breaker.check_quota(
            account_id, max_rejoins_per_hour, now=now
        )
        if not allowed:
            return RecoveryDecision(
                action=RecoveryAction.REJOIN_COOLDOWN,
                should_rejoin=False,
                cooldown_sec=wait_sec,
                reason=(
                    f"Hourly circuit breaker tripped for {account_id} "
                    f"(limit={max_rejoins_per_hour}/hr); {reason}"
                ),
                error_code=resolved_code,
                clear_job_id=clear_job_id,
                force_stop=False,
                clean_cache=False,
                halt_account=True,
                alert_required=True,
                circuit_breaker_tripped=True,
                backoff_attempt=attempt,
            )

    if action == RecoveryAction.BACKOFF_EXPONENTIAL or attempt > 0:
        cooldown_sec = compute_backoff_delay(
            attempt=attempt,
            base_sec=base_cd,
            max_sec=max(base_cd, max_cd),
            factor=2.0,
            jitter_ratio=0.0,
        )
    else:
        cooldown_sec = float(base_cd)

    return RecoveryDecision(
        action=action,
        should_rejoin=True,
        cooldown_sec=cooldown_sec,
        reason=reason,
        error_code=resolved_code,
        clear_job_id=clear_job_id,
        force_stop=force_stop,
        clean_cache=clean_cache,
        halt_account=False,
        alert_required=alert_required,
        circuit_breaker_tripped=False,
        backoff_attempt=attempt,
    )


__all__ = [
    "ERROR_POLICY_TABLE",
    "ErrorPolicyEntry",
    "HourlyCircuitBreaker",
    "RecoveryAction",
    "RecoveryDecision",
    "compute_backoff_delay",
    "evaluate_recovery",
    "get_error_policy",
    "parse_error_code_from_message",
]
