"""Discord webhook notifier with per-account cooldown throttling and safe failure handling."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import http.client
import json
import logging
import math
import re
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

from .models import AccountProfile, DetectionEvent, RecoveryDecision, WebhookConfig

LOGGER = logging.getLogger(__name__)

_MAX_RESPONSE_BYTES = 64 * 1024
_MAX_RETRY_AFTER_SEC = 300.0
_WEBHOOK_TOKEN_PATH_RE = re.compile(r"(/webhooks/[^/\s\"'?#]+/)[^\s\"'?#]+", re.IGNORECASE)
_WEBHOOK_URL_USERINFO_RE = re.compile(
    r"(https?://)[^\s/@\"'<>]+@([^\s\"'<>]*/webhooks/[^/\s\"'?#]+/)[^\s\"'?#]+",
    re.IGNORECASE,
)
_ROBLOX_COOKIE_RE = re.compile(r"_\|WARNING:-DO-NOT-SHARE-THIS\.[^\s\"';]+")

COLOR_INFO = 0x5865F2
COLOR_SUCCESS = 0x2ECC71
COLOR_WARNING = 0xF39C12
COLOR_DANGER = 0xE74C3C


@dataclass(frozen=True, slots=True)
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
    if not isinstance(url, str):
        return False
    text = url.strip()
    if not text or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return False
    try:
        parsed = urllib.parse.urlparse(text)
        host = parsed.hostname
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc) and bool(host)


def _mask_webhook_url_for_scrub(raw_url: str) -> str:
    masked = _WEBHOOK_TOKEN_PATH_RE.sub(r"\1***", raw_url)
    if masked == raw_url:
        return "<webhook-url>"
    try:
        parts = urllib.parse.urlsplit(masked)
    except ValueError:
        return "<webhook-url>"
    if parts.scheme and parts.netloc and "@" in parts.netloc:
        clean_netloc = parts.netloc.rsplit("@", 1)[1]
        masked = urllib.parse.urlunsplit(
            (parts.scheme, clean_netloc, parts.path, parts.query, parts.fragment)
        )
    return masked


def _scrub_webhook_secrets(text: str, target_url: Optional[str] = None) -> str:
    """Redact webhook URLs/tokens, URL userinfo, and raw `.ROBLOSECURITY` cookies from logs and errors."""
    if not text:
        return text
    cleaned = text
    if target_url:
        raw = str(target_url)
        stripped = raw.strip()
        for candidate in (raw, stripped):
            if candidate:
                masked = _mask_webhook_url_for_scrub(candidate)
                cleaned = cleaned.replace(candidate, masked)
                escaped = repr(candidate)[1:-1]
                if escaped and escaped != candidate:
                    cleaned = cleaned.replace(escaped, "<webhook-url>")
        try:
            parsed_target = urllib.parse.urlsplit(stripped)
        except ValueError:
            parsed_target = None
        if parsed_target is not None and "@" in parsed_target.netloc:
            userinfo = parsed_target.netloc.rsplit("@", 1)[0]
            if userinfo:
                cleaned = cleaned.replace(f"{userinfo}@", "")
        lower_s = stripped.lower()
        marker = "/webhooks/"
        idx = lower_s.find(marker)
        if idx >= 0:
            after = stripped[idx + len(marker) :]
            segs = [seg for seg in after.split("/") if seg]
            if len(segs) >= 2:
                tok = segs[1].split("?", 1)[0].split("#", 1)[0]
                if tok:
                    cleaned = cleaned.replace(tok, "***")
                    esc_tok = repr(tok)[1:-1]
                    if esc_tok and esc_tok != tok:
                        cleaned = cleaned.replace(esc_tok, "***")
    cleaned = _WEBHOOK_URL_USERINFO_RE.sub(r"\1\2***", cleaned)
    cleaned = _WEBHOOK_TOKEN_PATH_RE.sub(r"\1***", cleaned)
    cleaned = _ROBLOX_COOKIE_RE.sub("<redacted>", cleaned)
    return cleaned


def _parse_retry_after_delay(
    headers: Optional[Mapping[str, str]],
    body_text: str,
    *,
    status_code: int,
    max_delay: float = _MAX_RETRY_AFTER_SEC,
) -> Optional[float]:
    """Parse explicit Retry-After delay (or Discord 429 JSON retry_after) clamped to [0, max_delay]."""
    safe_max = max_delay if math.isfinite(max_delay) and max_delay >= 0.0 else _MAX_RETRY_AFTER_SEC
    if headers is not None:
        for header_name in ("retry-after", "x-ratelimit-reset-after"):
            raw: Optional[str] = None
            for key, val in headers.items():
                if key.lower() == header_name:
                    raw = val
                    break
            if raw and raw.strip():
                text = raw.strip()
                try:
                    seconds = float(text)
                    if math.isfinite(seconds):
                        return min(max(seconds, 0.0), safe_max)
                except ValueError:
                    pass
                if header_name == "retry-after":
                    try:
                        dt = parsedate_to_datetime(text)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        delta = (dt - datetime.now(timezone.utc)).total_seconds()
                        if math.isfinite(delta):
                            return min(max(delta, 0.0), safe_max)
                    except (TypeError, ValueError):
                        pass

    if status_code == 429 and body_text.strip():
        try:
            parsed = json.loads(body_text)
            if isinstance(parsed, Mapping) and "retry_after" in parsed:
                raw_val = parsed["retry_after"]
                if not isinstance(raw_val, bool):
                    val = float(raw_val)
                    if math.isfinite(val):
                        return min(max(val, 0.0), safe_max)
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    return None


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
        raw_interval = (
            float(base.min_interval_sec) if min_interval_sec is None else float(min_interval_sec)
        )
        self.min_interval_sec: float = (
            raw_interval if math.isfinite(raw_interval) and raw_interval > 0.0 else 0.0
        )
        self.mention_role_id: Optional[str] = (
            base.mention_role_id if mention_role_id is None else mention_role_id
        )
        raw_timeout = float(timeout)
        self.timeout = max(0.5, raw_timeout) if math.isfinite(raw_timeout) else 8.0
        self.user_agent = user_agent
        self._time = time_fn
        self._lock = threading.Lock()
        self._last_sent_by_account: dict[str, float] = {}
        self._retry_after_until: dict[str, float] = {}
        self._global_retry_after_until: Optional[float] = None

    def update_config(self, config: WebhookConfig) -> None:
        """Update webhook settings atomically."""
        with self._lock:
            old_url = self.url.strip() if isinstance(self.url, str) else ""
            new_url = config.url.strip() if isinstance(config.url, str) else ""
            self.enabled = bool(config.enabled)
            self.url = config.url
            raw_interval = float(config.min_interval_sec)
            self.min_interval_sec = (
                raw_interval if math.isfinite(raw_interval) and raw_interval > 0.0 else 0.0
            )
            self.mention_role_id = config.mention_role_id
            if new_url != old_url:
                self._global_retry_after_until = None
                self._retry_after_until.clear()

    def _prune_expired_locked(self, now: float) -> None:
        if self.min_interval_sec <= 0:
            self._last_sent_by_account.clear()
        elif self._last_sent_by_account:
            cutoff = now - self.min_interval_sec
            expired = [k for k, ts in self._last_sent_by_account.items() if ts <= cutoff]
            for k in expired:
                del self._last_sent_by_account[k]
        if self._retry_after_until:
            expired_ra = [k for k, until in self._retry_after_until.items() if until <= now]
            for k in expired_ra:
                del self._retry_after_until[k]
        if self._global_retry_after_until is not None and self._global_retry_after_until <= now:
            self._global_retry_after_until = None

    def _can_send_and_mark(self, account_key: str, *, force: bool = False) -> bool:
        with self._lock:
            now = float(self._time())
            self._prune_expired_locked(now)
            if not force:
                if self.min_interval_sec > 0:
                    last = self._last_sent_by_account.get(account_key)
                    if last is not None and (now - last) < self.min_interval_sec:
                        return False
                if self._global_retry_after_until is not None and now < self._global_retry_after_until:
                    return False
                retry_until = self._retry_after_until.get(account_key)
                if retry_until is not None and now < retry_until:
                    return False
            if self.min_interval_sec > 0:
                self._last_sent_by_account[account_key] = now
            return True

    def _extend_cooldown_locked(
        self,
        account_key: str,
        now: float,
        retry_delay: float,
        *,
        apply_global: bool = False,
    ) -> None:
        if not math.isfinite(retry_delay) or retry_delay <= 0.0:
            return
        retry_until = now + retry_delay
        prev_until = self._retry_after_until.get(account_key)
        if prev_until is None or retry_until > prev_until:
            self._retry_after_until[account_key] = retry_until
        if apply_global:
            prev_global = self._global_retry_after_until
            if prev_global is None or retry_until > prev_global:
                self._global_retry_after_until = retry_until

    def _rollback_mark(
        self,
        account_key: str,
        sent_time_before: Optional[float],
        *,
        expected_ts: Optional[float] = None,
    ) -> None:
        with self._lock:
            if self.min_interval_sec <= 0:
                return
            if expected_ts is not None and self._last_sent_by_account.get(account_key) != expected_ts:
                return
            if sent_time_before is None:
                self._last_sent_by_account.pop(account_key, None)
            else:
                self._last_sent_by_account[account_key] = sent_time_before

    def remaining_cooldown(self, account_key: str) -> float:
        """Return remaining cooldown seconds for *account_key*."""
        with self._lock:
            now = float(self._time())
            self._prune_expired_locked(now)
            rem = 0.0
            if self.min_interval_sec > 0:
                last = self._last_sent_by_account.get(account_key)
                if last is not None:
                    rem = max(rem, self.min_interval_sec - (now - last))
            if self._global_retry_after_until is not None:
                rem = max(rem, self._global_retry_after_until - now)
            retry_until = self._retry_after_until.get(account_key)
            if retry_until is not None:
                rem = max(rem, retry_until - now)
            return rem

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
        key = str(account_key or "").strip() or "global"
        marked = False
        now = 0.0
        previous_ts: Optional[float] = None
        raw_url: Optional[str] = None
        try:
            with self._lock:
                enabled = self.enabled
                raw_url = self.url
                min_interval = self.min_interval_sec
                raw_role = self.mention_role_id
                if not enabled:
                    return WebhookSendResult(sent=False, disabled=True)
                if not _is_valid_http_url(raw_url):
                    return WebhookSendResult(
                        sent=False,
                        error="Webhook enabled but URL is invalid or unset",
                    )
                now = float(self._time())
                self._prune_expired_locked(now)
                previous_ts = self._last_sent_by_account.get(key)
                if not force:
                    if (
                        min_interval > 0
                        and previous_ts is not None
                        and (now - previous_ts) < min_interval
                    ):
                        return WebhookSendResult(sent=False, throttled=True)
                    if (
                        self._global_retry_after_until is not None
                        and now < self._global_retry_after_until
                    ):
                        return WebhookSendResult(sent=False, throttled=True)
                    retry_until = self._retry_after_until.get(key)
                    if retry_until is not None and now < retry_until:
                        return WebhookSendResult(sent=False, throttled=True)
                if min_interval > 0:
                    self._last_sent_by_account[key] = now
                    marked = True
        except Exception as exc:
            safe_exc = _scrub_webhook_secrets(str(exc), raw_url)
            LOGGER.warning("Discord webhook setup error for %s: %s", key, safe_exc)
            return WebhookSendResult(sent=False, error=safe_exc)

        target_url = str(raw_url).strip()

        try:
            embed_fields: list[dict[str, Any]] = []
            if fields:
                for name, value, inline in list(fields)[:25]:
                    name_str = _truncate(str(name).strip() or "-", 256)
                    val_str = _truncate(str(value).strip() or "-", 1024)
                    embed_fields.append(
                        {"name": name_str, "value": val_str, "inline": bool(inline)}
                    )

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
                "username": str(username),
                "embeds": [embed],
                "allowed_mentions": {"parse": []},
            }

            role_id = str(raw_role).strip() if raw_role else ""
            if ping_role and role_id:
                body_obj["content"] = f"<@&{role_id}>"
                body_obj["allowed_mentions"] = {"roles": [role_id]}

            raw_body = json.dumps(body_obj, allow_nan=False).encode("utf-8")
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
        except Exception as exc:
            if marked:
                self._rollback_mark(key, previous_ts, expected_ts=now)
            safe_exc = _scrub_webhook_secrets(str(exc), target_url)
            LOGGER.warning("Invalid Discord webhook payload for %s: %s", key, safe_exc)
            return WebhookSendResult(sent=False, error=safe_exc)

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = int(resp.status)
                resp.read(_MAX_RESPONSE_BYTES)
                return WebhookSendResult(sent=200 <= status < 300, status_code=status)
        except urllib.error.HTTPError as err:
            err_headers: Optional[dict[str, str]] = None
            err_text = ""
            status_code: Optional[int] = None
            try:
                if err.headers:
                    try:
                        err_headers = {k: v for k, v in err.headers.items()}
                    except Exception:
                        err_headers = None
                try:
                    raw_status = err.code
                    status_code = int(raw_status) if raw_status is not None else None
                except (TypeError, ValueError):
                    status_code = None
                try:
                    raw_err = err.read(_MAX_RESPONSE_BYTES)
                    err_text = (
                        raw_err.decode("utf-8", errors="replace")
                        if isinstance(raw_err, (bytes, bytearray))
                        else str(raw_err or "")
                    )
                except (http.client.HTTPException, TimeoutError, OSError):
                    err_text = ""
            finally:
                try:
                    err.close()
                except Exception:
                    pass
            try:
                if status_code is not None and (status_code >= 500 or status_code == 429):
                    retry_delay = _parse_retry_after_delay(
                        err_headers,
                        err_text,
                        status_code=status_code,
                    )
                    if retry_delay is not None and retry_delay > 0.0:
                        with self._lock:
                            cur_url = self.url.strip() if isinstance(self.url, str) else ""
                            if cur_url == target_url:
                                try:
                                    fail_now = float(self._time())
                                except Exception:
                                    fail_now = now
                                if not math.isfinite(fail_now):
                                    fail_now = now
                                self._extend_cooldown_locked(
                                    key,
                                    fail_now,
                                    retry_delay,
                                    apply_global=(status_code == 429),
                                )
                safe_text = _scrub_webhook_secrets(err_text[:200], target_url)
                LOGGER.warning("Discord webhook HTTP %s for %s: %s", status_code, key, safe_text)
                err_msg = f"HTTP {status_code}: {safe_text}" if status_code is not None else safe_text
                return WebhookSendResult(
                    sent=False,
                    status_code=status_code,
                    error=err_msg,
                )
            except Exception as exc:
                safe_exc = _scrub_webhook_secrets(str(exc), target_url)
                LOGGER.warning(
                    "Discord webhook HTTP %s post-processing failed for %s: %s",
                    status_code,
                    key,
                    safe_exc,
                )
                return WebhookSendResult(
                    sent=False,
                    status_code=status_code,
                    error=safe_exc,
                )
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            ValueError,
        ) as exc:
            safe_exc = _scrub_webhook_secrets(str(exc), target_url)
            LOGGER.warning("Discord webhook failed for %s: %s", key, safe_exc)
            return WebhookSendResult(sent=False, error=safe_exc)
        except Exception as exc:  # pragma: no cover - defensive guard for watchdog isolation
            if marked:
                self._rollback_mark(key, previous_ts, expected_ts=now)
            safe_exc = _scrub_webhook_secrets(str(exc), target_url)
            LOGGER.warning(
                "Unexpected webhook error (%s) for %s: %s",
                type(exc).__name__,
                key,
                safe_exc,
            )
            return WebhookSendResult(sent=False, error=safe_exc)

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
