"""Discord webhook notifier with per-account cooldown throttling and safe failure handling."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

from .models import AccountProfile, DetectionEvent, RecoveryDecision, WebhookConfig

LOGGER = logging.getLogger(__name__)

COLOR_INFO = 0x5865F2
COLOR_SUCCESS = 0x2ECC71
COLOR_WARNING = 0xF39C12
COLOR_DANGER = 0xE74C3C


@dataclass(frozen=True)
class WebhookSendResult:
    """Result of an attempted Discord webhook delivery."""

    sent: bool
    throttled: bool = False
    disabled: bool = False
    status_code: Optional[int] = None
    error: Optional[str] = None

    def __bool__(self) -> bool:
        return self.sent


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def _is_valid_http_url(url: Optional[str]) -> bool:
    if not url or not url.strip():
        return False
    parsed = urllib.parse.urlparse(url.strip())
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


class DiscordWebhookNotifier:
    """Sends Discord webhook embeds with per-account cooldowns and safe error isolation."""

    def __init__(
        self,
        config: Optional[WebhookConfig] = None,
        *,
        enabled: Optional[bool] = None,
        url: Optional[str] = None,
        min_interval_sec: Optional[float] = None,
        mention_role_id: Optional[str] = None,
        timeout: float = 8.0,
        user_agent: str = "PotatoRejoin/1.0",
        time_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        base = config or WebhookConfig()
        self.enabled: bool = base.enabled if enabled is None else bool(enabled)
        self.url: Optional[str] = base.url if url is None else url
        self.min_interval_sec: float = (
            float(base.min_interval_sec) if min_interval_sec is None else float(min_interval_sec)
        )
        self.mention_role_id: Optional[str] = (
            base.mention_role_id if mention_role_id is None else mention_role_id
        )
        self.timeout = max(0.5, float(timeout))
        self.user_agent = user_agent
        self._time = time_fn
        self._lock = threading.Lock()
        self._last_sent_by_account: dict[str, float] = {}

    def update_config(self, config: WebhookConfig) -> None:
        """Update webhook settings atomically."""
        with self._lock:
            self.enabled = bool(config.enabled)
            self.url = config.url
            self.min_interval_sec = float(config.min_interval_sec)
            self.mention_role_id = config.mention_role_id

    def _can_send_and_mark(self, account_key: str, *, force: bool = False) -> bool:
        now = float(self._time())
        with self._lock:
            if not force and self.min_interval_sec > 0:
                last = self._last_sent_by_account.get(account_key)
                if last is not None and (now - last) < self.min_interval_sec:
                    return False
            self._last_sent_by_account[account_key] = now
            return True

    def _rollback_mark(self, account_key: str, sent_time_before: Optional[float]) -> None:
        with self._lock:
            if sent_time_before is None:
                self._last_sent_by_account.pop(account_key, None)
            else:
                self._last_sent_by_account[account_key] = sent_time_before

    def remaining_cooldown(self, account_key: str) -> float:
        """Return remaining cooldown seconds for *account_key*."""
        now = float(self._time())
        with self._lock:
            if self.min_interval_sec <= 0:
                return 0.0
            last = self._last_sent_by_account.get(account_key)
            if last is None:
                return 0.0
            return max(0.0, self.min_interval_sec - (now - last))

    def send_embed(
        self,
        *,
        account_key: str = "global",
        title: str,
        description: str = "",
        color: int = COLOR_INFO,
        fields: Optional[Sequence[tuple[str, str, bool]]] = None,
        ping_role: bool = False,
        force: bool = False,
        username: str = "Potato Rejoin",
    ) -> WebhookSendResult:
        """Send one Discord embed respecting per-account cooldowns. Never raises."""
        if not self.enabled:
            return WebhookSendResult(sent=False, disabled=True)
        if not _is_valid_http_url(self.url):
            return WebhookSendResult(
                sent=False,
                error="Webhook enabled but URL is invalid or unset",
            )

        target_url = str(self.url).strip()
        key = account_key.strip() or "global"

        with self._lock:
            previous_ts = self._last_sent_by_account.get(key)
        if not self._can_send_and_mark(key, force=force):
            return WebhookSendResult(sent=False, throttled=True)

        embed_fields: list[dict[str, Any]] = []
        if fields:
            for name, value, inline in fields[:25]:
                name_str = _truncate(str(name).strip() or "-", 256)
                val_str = _truncate(str(value).strip() or "-", 1024)
                embed_fields.append({"name": name_str, "value": val_str, "inline": bool(inline)})

        embed: dict[str, Any] = {
            "title": _truncate(str(title), 256),
            "description": _truncate(str(description), 4096),
            "color": int(color),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "footer": {"text": "Potato Rejoin Watchdog"},
        }
        if embed_fields:
            embed["fields"] = embed_fields

        body_obj: dict[str, Any] = {
            "username": username,
            "embeds": [embed],
            "allowed_mentions": {"parse": []},
        }

        role_id = self.mention_role_id.strip() if self.mention_role_id else ""
        if ping_role and role_id:
            body_obj["content"] = f"<@&{role_id}>"
            body_obj["allowed_mentions"] = {"roles": [role_id]}

        raw_body = json.dumps(body_obj).encode("utf-8")
        req = urllib.request.Request(
            target_url,
            data=raw_body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": self.user_agent,
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = int(resp.status)
                resp.read()
                return WebhookSendResult(sent=200 <= status < 300, status_code=status)
        except urllib.error.HTTPError as err:
            try:
                err_text = err.read().decode("utf-8", errors="replace")
                status_code = int(err.code)
            finally:
                err.close()
            if status_code >= 500 or status_code == 429:
                # Preserve throttle on repeated failure so an outage doesn't flood logs;
                # only log warning cleanly.
                pass
            LOGGER.warning("Discord webhook HTTP %s for %s: %s", status_code, key, err_text[:200])
            return WebhookSendResult(
                sent=False,
                status_code=status_code,
                error=f"HTTP {status_code}: {err_text[:200]}",
            )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            LOGGER.warning("Discord webhook failed for %s: %s", key, exc)
            return WebhookSendResult(sent=False, error=str(exc))
        except Exception as exc:  # pragma: no cover - defensive guard for watchdog isolation
            self._rollback_mark(key, previous_ts)
            LOGGER.exception("Unexpected webhook error for %s: %s", key, exc)
            return WebhookSendResult(sent=False, error=str(exc))

    def notify_incident(
        self,
        account: AccountProfile,
        event: DetectionEvent,
        decision: Optional[RecoveryDecision] = None,
        *,
        rejoins_last_hour: Optional[int] = None,
        total_rejoins: Optional[int] = None,
        target_job_id: Optional[str] = None,
        force: bool = False,
    ) -> WebhookSendResult:
        """Send a structured incident / recovery notification for an ``AccountProfile``."""
        is_critical = bool(
            decision is not None
            and (decision.halt_account or decision.alert_required or decision.circuit_breaker_tripped)
        )
        color = COLOR_DANGER if is_critical else COLOR_WARNING

        action_label = decision.action.value if decision is not None else "detected"
        title = f"[{account.name}] {event.kind}"
        if decision is not None and decision.halt_account:
            title = f"[HALTED] {account.name} — {event.kind}"

        desc = event.message or (decision.reason if decision is not None else "Watchdog incident")
        fields: list[tuple[str, str, bool]] = [
            ("Account", f"{account.name} (`{account.id}`)", True),
            ("Package", f"`{account.package_name}`", True),
            ("Place ID", str(account.place_id), True),
        ]
        if event.error_code is not None:
            fields.append(("Error Code", str(event.error_code), True))
        if decision is not None:
            fields.append(("Action", f"`{action_label}`", True))
            if decision.cooldown_sec > 0:
                fields.append(("Cooldown", f"{decision.cooldown_sec:.1f}s", True))
        if target_job_id:
            fields.append(("Target JobId", f"`{target_job_id}`", False))
        if rejoins_last_hour is not None or total_rejoins is not None:
            hourly = rejoins_last_hour if rejoins_last_hour is not None else 0
            total = total_rejoins if total_rejoins is not None else 0
            fields.append(("Rejoins", f"{hourly}/hr (total {total})", True))

        return self.send_embed(
            account_key=account.id,
            title=title,
            description=desc,
            color=color,
            fields=fields,
            ping_role=is_critical,
            force=force,
        )

    def notify_rejoin(
        self,
        account: AccountProfile,
        *,
        reason: str,
        target_job_id: Optional[str] = None,
        error_code: Optional[int] = None,
        rejoins_last_hour: int = 0,
        total_rejoins: int = 0,
        force: bool = False,
    ) -> WebhookSendResult:
        """Send a concise rejoin confirmation embed."""
        fields: list[tuple[str, str, bool]] = [
            ("Account", f"{account.name} (`{account.id}`)", True),
            ("Package", f"`{account.package_name}`", True),
            ("Join Mode", f"`{account.join_mode.value}`", True),
            ("Place ID", str(account.place_id), True),
            ("Rejoins", f"{rejoins_last_hour}/hr (total {total_rejoins})", True),
        ]
        if error_code is not None:
            fields.append(("Error Code", str(error_code), True))
        if target_job_id:
            fields.append(("Job ID", f"`{target_job_id}`", False))

        return self.send_embed(
            account_key=account.id,
            title=f"[Rejoin] {account.name}",
            description=reason,
            color=COLOR_SUCCESS,
            fields=fields,
            ping_role=False,
            force=force,
        )


__all__ = [
    "COLOR_DANGER",
    "COLOR_INFO",
    "COLOR_SUCCESS",
    "COLOR_WARNING",
    "DiscordWebhookNotifier",
    "WebhookSendResult",
]
