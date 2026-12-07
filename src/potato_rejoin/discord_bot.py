"""Pure-stdlib Discord REST Bot controller for remote monitoring, control, and screencaps."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import http.client
import json
import logging
import math
import re
import threading
import time
from typing import Any, Optional
import urllib.error
import urllib.parse
import urllib.request
import uuid

from .launcher import validate_package_name
from .screen_detector import ScreenAnalysisResult, analyze_roblox_screen

LOGGER = logging.getLogger(__name__)

DEFAULT_DISCORD_API_BASE_URL = "https://discord.com/api/v10"
DEFAULT_BOT_USER_AGENT = "PotatoRejoinBot/1.0"
MAX_DISCORD_CONTENT_LENGTH = 2000
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_ERROR_BYTES = 64 * 1024
_MAX_POLL_BACKOFF_SEC = 60.0
_MAX_AUTH_POLL_BACKOFF_SEC = 300.0
_ROBLOX_COOKIE_RE = re.compile(r"_\|WARNING:-DO-NOT-SHARE-THIS\.[^\s\"';]+")
_WEBHOOK_TOKEN_RE = re.compile(r"(/webhooks/[^/\s\"'?#]+/)[^\s\"'?#]+", re.IGNORECASE)


def _scrub_bot_secrets(text: str, bot_token: Optional[str] = None) -> str:
    """Remove bot token, raw `.ROBLOSECURITY` cookies, and webhook tokens from text."""
    if not text:
        return text
    cleaned = text
    if bot_token:
        cleaned = cleaned.replace(bot_token, "<redacted>")
    cleaned = _ROBLOX_COOKIE_RE.sub("<redacted>", cleaned)
    cleaned = _WEBHOOK_TOKEN_RE.sub(r"\1***", cleaned)
    return cleaned


class _DiscordHttpError(RuntimeError):
    """Internal HTTP error wrapper carrying status code and response details."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        body: str = "",
        retry_after: Optional[float] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body
        self.retry_after = retry_after


def _snowflake_sort_key(message_id: str) -> tuple[int, int, str]:
    cleaned = message_id.strip()
    if cleaned.isascii() and cleaned.isdigit():
        return (1, int(cleaned), cleaned)
    return (0, 0, cleaned)


def _is_id_greater(candidate_id: str, anchor_id: Optional[str]) -> bool:
    if anchor_id is None:
        return True
    return _snowflake_sort_key(candidate_id) > _snowflake_sort_key(anchor_id)


def _truncate_discord_content(text: str, limit: int = MAX_DISCORD_CONTENT_LENGTH) -> str:
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def _get_header_ci(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None


def _parse_retry_after(
    headers: Mapping[str, str],
    body_text: str,
    *,
    default_delay: float = 1.0,
    max_delay: float = 60.0,
) -> float:
    """Parse Discord 429 retry delay from Retry-After, X-RateLimit-Reset-After, or JSON body."""
    safe_max = max_delay if math.isfinite(max_delay) and max_delay >= 0.0 else 60.0
    safe_default = default_delay if math.isfinite(default_delay) and default_delay >= 0.0 else 1.0
    for header_name in ("retry-after", "x-ratelimit-reset-after"):
        raw = _get_header_ci(headers, header_name)
        if raw and raw.strip():
            text = raw.strip()
            try:
                val = float(text)
                if math.isfinite(val):
                    return min(max(val, 0.0), safe_max)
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

    if body_text.strip():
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

    return min(max(safe_default, 0.0), safe_max)


def _encode_multipart_form_data(
    payload_json: Mapping[str, Any],
    file_field: str,
    filename: str,
    file_bytes: bytes,
    *,
    content_type: str = "image/png",
    boundary: Optional[str] = None,
) -> tuple[bytes, str]:
    """Encode Discord REST v10 `payload_json` + `files[0]` multipart/form-data body."""
    bnd = boundary or f"----PotatoRejoinBot{uuid.uuid4().hex}"
    json_bytes = json.dumps(payload_json, ensure_ascii=False).encode("utf-8")
    safe_filename = (
        filename.replace("\\", "").replace('"', "").replace("\r", "").replace("\n", "")
        or "screencap.png"
    )

    parts = [
        f"--{bnd}\r\n".encode("ascii"),
        b'Content-Disposition: form-data; name="payload_json"\r\n',
        b"Content-Type: application/json; charset=utf-8\r\n\r\n",
        json_bytes,
        b"\r\n",
        f"--{bnd}\r\n".encode("ascii"),
        (
            f'Content-Disposition: form-data; name="{file_field}"; '
            f'filename="{safe_filename}"\r\n'
        ).encode("utf-8"),
        f"Content-Type: {content_type}\r\n\r\n".encode("ascii"),
        file_bytes,
        b"\r\n",
        f"--{bnd}--\r\n".encode("ascii"),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={bnd}"


def _looks_like_package_name(target: str) -> bool:
    if not target or any(ch.isspace() for ch in target):
        return False
    if target.startswith("com.roblox"):
        return True
    if target.count(".") < 2:
        return False
    try:
        validate_package_name(target)
        return True
    except ValueError:
        return False


def _fmt_optional_float(val: Any, suffix: str = "", precision: int = 1) -> str:
    if val is None or isinstance(val, bool):
        return "-"
    try:
        num = float(val)
    except (TypeError, ValueError):
        return "-"
    if not math.isfinite(num):
        return "-"
    return f"{num:.{precision}f}{suffix}"


class DiscordBotController:
    """Stdlib-only REST polling Discord Bot controller (no discord.py or websockets)."""

    def __init__(
        self,
        bot_token: str,
        channel_id: str,
        *,
        allowed_user_ids: Optional[Sequence[str | int]] = None,
        command_prefix: str = "!",
        poll_interval_sec: float = 5.0,
        api_base_url: str = DEFAULT_DISCORD_API_BASE_URL,
        since_id: Optional[str | int] = None,
        status_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        screencap_provider: Optional[Callable[[], Optional[bytes]]] = None,
        control_callback: Optional[Callable[..., Any]] = None,
        notify_unauthorized: bool = False,
        require_allowlist: bool = False,
        timeout: float = 10.0,
        max_rate_limit_retries: int = 2,
        max_retry_after_sec: float = 60.0,
        user_agent: str = DEFAULT_BOT_USER_AGENT,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        """Initialize the Discord REST bot controller.

        Note: When *allowed_user_ids* is empty and *require_allowlist* is ``False``,
        any non-bot user in *channel_id* may execute control/screencap commands.
        Configure *allowed_user_ids* or pass ``require_allowlist=True`` to enforce an allowlist.
        """
        token = str(bot_token or "").strip()
        if token.startswith("Bot "):
            token = token[4:].strip()
        if not token:
            raise ValueError("bot_token must be a non-empty string")
        if any(ord(ch) < 32 or ord(ch) >= 127 for ch in token):
            raise ValueError("bot_token must contain only printable ASCII characters without CR/LF")

        chan = str(channel_id or "").strip()
        if not chan:
            raise ValueError("channel_id must be a non-empty string")

        prefix = str(command_prefix or "")
        if not prefix.strip() or any(ch.isspace() for ch in prefix):
            raise ValueError(f"command_prefix must be non-empty without whitespace, got {command_prefix!r}")

        interval = float(poll_interval_sec)
        if not math.isfinite(interval) or interval <= 0.0:
            raise ValueError(f"poll_interval_sec must be finite and > 0, got {poll_interval_sec!r}")

        base = str(api_base_url or DEFAULT_DISCORD_API_BASE_URL).strip().rstrip("/")
        parsed = urllib.parse.urlparse(base)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"api_base_url must be a valid http(s) URL, got {api_base_url!r}")

        timeout_val = float(timeout)
        if not math.isfinite(timeout_val) or timeout_val <= 0.0:
            raise ValueError(f"timeout must be finite and > 0, got {timeout!r}")

        max_ra_val = float(max_retry_after_sec)
        if not math.isfinite(max_ra_val) or max_ra_val < 0.0:
            raise ValueError(
                f"max_retry_after_sec must be finite and >= 0, got {max_retry_after_sec!r}"
            )

        self._bot_token = token
        self.channel_id = chan
        self.allowed_user_ids: frozenset[str] = frozenset(
            str(uid).strip() for uid in (allowed_user_ids or ()) if str(uid).strip()
        )
        self.require_allowlist = bool(require_allowlist)
        if not self.allowed_user_ids and not self.require_allowlist:
            LOGGER.warning(
                "DiscordBotController started with empty allowed_user_ids for channel %s; "
                "all non-bot users in the channel can run commands.",
                chan,
            )
        self.command_prefix = prefix
        self.poll_interval_sec = interval
        self.api_base_url = base
        self.status_provider = status_provider
        self.screencap_provider = screencap_provider
        self.control_callback = control_callback
        self.notify_unauthorized = bool(notify_unauthorized)
        self.timeout = timeout_val
        self.max_rate_limit_retries = max(0, int(max_rate_limit_retries))
        self.max_retry_after_sec = max_ra_val
        self.user_agent = user_agent.strip() or DEFAULT_BOT_USER_AGENT

        self._stop_event = threading.Event()
        self._sleep: Callable[[float], None] = sleep_fn or self._interruptible_sleep
        self._poll_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._thread: Optional[threading.Thread] = None
        self._foreground_running = False
        self._last_error: Optional[str] = None
        self._poll_reply_failed = False

        if since_id is not None and str(since_id).strip():
            self._last_message_id: Optional[str] = str(since_id).strip()
            self._seeded = True
        else:
            self._last_message_id = None
            self._seeded = False

    @property
    def last_message_id(self) -> Optional[str]:
        with self._state_lock:
            return self._last_message_id

    @property
    def last_error(self) -> Optional[str]:
        with self._state_lock:
            return self._last_error

    @property
    def is_running(self) -> bool:
        with self._state_lock:
            active = self._foreground_running or (self._thread is not None and self._thread.is_alive())
            return active and not self._stop_event.is_set()

    def _interruptible_sleep(self, seconds: float) -> None:
        if seconds > 0.0:
            self._stop_event.wait(timeout=seconds)

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Mapping[str, Any]] = None,
        json_body: Optional[Mapping[str, Any]] = None,
        raw_body: Optional[bytes] = None,
        content_type: Optional[str] = None,
    ) -> Any:
        url = f"{self.api_base_url}{path}"
        if query:
            pairs = [(k, str(v)) for k, v in query.items() if v is not None]
            if pairs:
                url = f"{url}?{urllib.parse.urlencode(pairs)}"

        headers: dict[str, str] = {
            "Authorization": f"Bot {self._bot_token}",
            "User-Agent": self.user_agent,
            "Accept": "application/json",
        }
        body_bytes: Optional[bytes] = None
        if raw_body is not None:
            body_bytes = raw_body
            if content_type:
                headers["Content-Type"] = content_type
        elif json_body is not None:
            body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        attempt = 0
        while True:
            req = urllib.request.Request(
                url,
                data=body_bytes,
                headers=headers,
                method=method.upper(),
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw_bytes = resp.read(_MAX_RESPONSE_BYTES + 1)
                    if len(raw_bytes) > _MAX_RESPONSE_BYTES:
                        raise _DiscordHttpError(
                            f"Discord response exceeded {_MAX_RESPONSE_BYTES} bytes on {method} {path}",
                            status_code=int(resp.status),
                        )
                    remaining_len = getattr(resp, "length", None)
                    if (
                        not getattr(resp, "chunked", False)
                        and isinstance(remaining_len, int)
                        and not isinstance(remaining_len, bool)
                        and remaining_len > 0
                    ):
                        raise http.client.IncompleteRead(raw_bytes, remaining_len)
                    raw_text = raw_bytes.decode("utf-8", errors="replace")
                    if not raw_text.strip():
                        return {}
                    try:
                        return json.loads(raw_text)
                    except json.JSONDecodeError as exc:
                        raise _DiscordHttpError(
                            f"Invalid JSON from Discord {method} {path}: {exc}",
                            status_code=int(resp.status),
                            body=_scrub_bot_secrets(raw_text[:250], self._bot_token),
                        ) from exc
            except urllib.error.HTTPError as err:
                err_headers: dict[str, str] = {}
                err_body = ""
                status_code = int(err.code) if err.code is not None else 0
                try:
                    err_headers = {k: v for k, v in err.headers.items()} if err.headers else {}
                    try:
                        raw_err = err.read(_MAX_ERROR_BYTES)
                        err_body = (
                            raw_err.decode("utf-8", errors="replace")
                            if isinstance(raw_err, (bytes, bytearray))
                            else str(raw_err or "")
                        )
                    except (http.client.HTTPException, TimeoutError, OSError):
                        err_body = ""
                finally:
                    try:
                        err.close()
                    except Exception:
                        pass

                safe_err_body = _scrub_bot_secrets(err_body[:250], self._bot_token)
                if status_code == 429:
                    delay = _parse_retry_after(
                        err_headers,
                        err_body,
                        default_delay=1.0 * (attempt + 1),
                        max_delay=self.max_retry_after_sec,
                    )
                    if attempt < self.max_rate_limit_retries:
                        if delay > 0.0:
                            self._sleep(delay)
                        if self._stop_event.is_set():
                            raise _DiscordHttpError(
                                f"Discord 429 interrupted by stop on {method} {path}",
                                status_code=429,
                                body=safe_err_body,
                                retry_after=delay,
                            )
                        attempt += 1
                        continue
                    raise _DiscordHttpError(
                        f"Discord HTTP 429 on {method} {path}",
                        status_code=429,
                        body=safe_err_body,
                        retry_after=delay,
                    )

                raise _DiscordHttpError(
                    f"Discord HTTP {status_code} on {method} {path}",
                    status_code=status_code,
                    body=safe_err_body,
                )
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                safe_exc = _scrub_bot_secrets(str(exc), self._bot_token)
                raise _DiscordHttpError(
                    f"Network error calling Discord {method} {path}: {safe_exc}"
                ) from exc

    def send_message(
        self,
        content: str,
        *,
        reply_to_message_id: Optional[str] = None,
        png_bytes: Optional[bytes] = None,
        filename: str = "screencap.png",
    ) -> dict[str, Any]:
        """Send a plain text or PNG multipart message to the configured Discord channel."""
        safe_content = _truncate_discord_content(str(content or ""))
        payload: dict[str, Any] = {
            "content": safe_content,
            "allowed_mentions": {"parse": []},
        }
        if reply_to_message_id:
            payload["message_reference"] = {
                "message_id": str(reply_to_message_id),
                "fail_if_not_exists": False,
            }

        path = f"/channels/{urllib.parse.quote(self.channel_id, safe='')}/messages"
        if png_bytes is not None:
            raw_body, ctype = _encode_multipart_form_data(
                payload,
                "files[0]",
                filename,
                png_bytes,
                content_type="image/png",
            )
            result = self._request("POST", path, raw_body=raw_body, content_type=ctype)
        else:
            result = self._request("POST", path, json_body=payload)

        return dict(result) if isinstance(result, Mapping) else {}

    def _safe_reply(
        self,
        content: str,
        *,
        reply_to_message_id: Optional[str] = None,
        png_bytes: Optional[bytes] = None,
        filename: str = "screencap.png",
    ) -> bool:
        try:
            self.send_message(
                content,
                reply_to_message_id=reply_to_message_id,
                png_bytes=png_bytes,
                filename=filename,
            )
            return True
        except Exception as exc:
            safe_err = _scrub_bot_secrets(str(exc), self._bot_token)
            LOGGER.warning("Failed sending Discord bot reply: %s", safe_err)
            with self._state_lock:
                self._last_error = safe_err
                self._poll_reply_failed = True
            return False

    def seed_last_message_id(self) -> Optional[str]:
        """Seed `last_message_id` from the latest channel message so startup skips old chat."""
        path = f"/channels/{urllib.parse.quote(self.channel_id, safe='')}/messages"
        raw = self._request("GET", path, query={"limit": 5})
        if not isinstance(raw, list):
            raise _DiscordHttpError(
                f"Expected list from Discord messages endpoint, got {type(raw).__name__}"
            )

        candidate_ids: list[str] = []
        for msg in raw:
            if not isinstance(msg, Mapping):
                continue
            msg_chan = msg.get("channel_id")
            if msg_chan is not None and str(msg_chan).strip() != self.channel_id:
                continue
            raw_id = msg.get("id")
            if raw_id is not None and str(raw_id).strip():
                candidate_ids.append(str(raw_id).strip())

        latest_id = max(candidate_ids, key=_snowflake_sort_key) if candidate_ids else "0"
        with self._state_lock:
            self._last_message_id = latest_id
            self._seeded = True
        return latest_id

    def _resolve_target(self, target: str) -> tuple[Optional[str], Optional[str]]:
        """Resolve `<account_id_or_pkg>` into `(account_id, package_name)`."""
        cleaned = target.strip()
        if self.status_provider is not None:
            try:
                snap = self.status_provider()
                accounts = snap.get("accounts") if isinstance(snap, Mapping) else None
                if isinstance(accounts, Sequence) and not isinstance(accounts, (str, bytes, bytearray)):
                    for acc in accounts:
                        if not isinstance(acc, Mapping):
                            continue
                        acc_id = str(acc.get("account_id") or acc.get("id") or "").strip()
                        pkg = str(acc.get("package_name") or "").strip()
                        if acc_id and cleaned == acc_id:
                            return acc_id, None
                        if pkg and cleaned == pkg:
                            return None, pkg
            except Exception as exc:
                LOGGER.debug(
                    "status_provider lookup failed while resolving target %r: %s",
                    cleaned,
                    _scrub_bot_secrets(str(exc), self._bot_token),
                )

        if _looks_like_package_name(cleaned):
            return None, cleaned
        return cleaned, None

    def _format_help_message(self) -> str:
        p = self.command_prefix
        return "\n".join(
            [
                "**Potato Rejoin Bot Commands**",
                f"- `{p}help` — Show available bot commands",
                f"- `{p}status` — Show watchdog summary and per-account status",
                f"- `{p}rejoin <account_id_or_pkg>` — Queue immediate rejoin",
                f"- `{p}pause <account_id_or_pkg>` — Pause monitoring for an account",
                f"- `{p}resume <account_id_or_pkg>` — Resume a paused/halted account",
                f"- `{p}restore` — Reset device display (`wm size`/`density`) & wake lock",
                f"- `{p}screencap` — Capture device screen and analyze disconnect/freeze",
            ]
        )

    def _format_status_message(self) -> str:
        if self.status_provider is None:
            return "Status provider is not configured."

        snap = self.status_provider()
        if not isinstance(snap, Mapping):
            return "Status provider returned an invalid snapshot."

        tool_name = str(snap.get("tool_name") or "Potato Rejoin")
        backend = str(snap.get("backend_mode") or "unknown")
        uptime = _fmt_optional_float(snap.get("uptime_sec"), "s", 0)
        summary = snap.get("summary") if isinstance(snap.get("summary"), Mapping) else {}
        raw_accounts = snap.get("accounts")
        accounts = (
            raw_accounts
            if isinstance(raw_accounts, Sequence) and not isinstance(raw_accounts, (str, bytes, bytearray))
            else []
        )

        total = summary.get("total_accounts", len(accounts))
        healthy = summary.get("healthy", 0)
        rejoining = summary.get("rejoining", 0)
        paused = summary.get("paused", 0)
        halted = summary.get("halted", 0)
        errors = summary.get("errors", 0)

        lines = [
            (
                f"**{tool_name}** | backend=`{backend}` | uptime={uptime} | "
                f"accounts={total} (healthy={healthy}, rejoining={rejoining}, "
                f"paused={paused}, halted={halted}, errors={errors})"
            )
        ]

        if not accounts:
            lines.append("No accounts configured.")
            return "\n".join(lines)

        total_len = len(lines[0]) + 1
        max_body_len = MAX_DISCORD_CONTENT_LENGTH - 30
        for acc in accounts:
            if not isinstance(acc, Mapping):
                continue
            acc_id = str(acc.get("account_id") or acc.get("id") or "-")
            pkg = str(acc.get("package_name") or "-")
            state = str(acc.get("state") or "unknown")
            pid = acc.get("pid") if acc.get("pid") is not None else "-"
            fps = _fmt_optional_float(acc.get("fps"), "", 1)
            hb = _fmt_optional_float(acc.get("heartbeat_age_sec"), "s", 1)
            rj_1h = acc.get("rejoins_last_hour", 0)
            rj_tot = acc.get("total_rejoins", 0)
            err_code = acc.get("last_error_code")
            err_part = f" | err={err_code}" if err_code is not None else ""
            candidate = (
                f"- `{acc_id}` (`{pkg}`): state=`{state}` | pid={pid} | "
                f"fps={fps} | hb={hb} | rejoins={rj_1h}/h (total {rj_tot}){err_part}"
            )
            if total_len + len(candidate) > max_body_len:
                lines.append("... (truncated)")
                break
            lines.append(candidate)
            total_len += len(candidate) + 1

        return "\n".join(lines)

    def _handle_control_command(
        self,
        cmd: str,
        args: Sequence[str],
        msg_id: Optional[str],
    ) -> None:
        if self.control_callback is None:
            self._safe_reply("Control callback is not configured.", reply_to_message_id=msg_id)
            return

        if cmd == "restore":
            result = self.control_callback("restore_display", account_id=None, package_name=None)
            text = self._format_control_result("restore_display", None, result)
            self._safe_reply(text, reply_to_message_id=msg_id)
            return

        if not args:
            self._safe_reply(
                f"Usage: `{self.command_prefix}{cmd} <account_id_or_pkg>`",
                reply_to_message_id=msg_id,
            )
            return

        target = args[0].strip()
        if not target:
            self._safe_reply(
                f"Usage: `{self.command_prefix}{cmd} <account_id_or_pkg>`",
                reply_to_message_id=msg_id,
            )
            return

        action_map = {
            "rejoin": "rejoin_now",
            "pause": "pause",
            "resume": "resume",
        }
        action = action_map[cmd]
        account_id, package_name = self._resolve_target(target)
        result = self.control_callback(action, account_id=account_id, package_name=package_name)
        text = self._format_control_result(action, target, result)
        self._safe_reply(text, reply_to_message_id=msg_id)

    @staticmethod
    def _format_control_result(action: str, target: Optional[str], result: Any) -> str:
        target_label = f" for `{target}`" if target else ""
        if isinstance(result, Mapping):
            if result.get("ok") is False:
                return f"Control `{action}` failed{target_label}: {result.get('error') or 'unknown error'}"
            if result.get("message"):
                return str(result["message"])
        elif isinstance(result, str) and result.strip():
            return result.strip()
        return f"Queued `{action}`{target_label}."

    def _handle_screencap_command(self, msg_id: Optional[str]) -> None:
        if self.screencap_provider is None:
            self._safe_reply("Screencap provider is not configured.", reply_to_message_id=msg_id)
            return

        png_bytes = self.screencap_provider()
        if not png_bytes:
            self._safe_reply(
                "Screencap unavailable or returned an empty image.",
                reply_to_message_id=msg_id,
            )
            return

        try:
            analysis: ScreenAnalysisResult = analyze_roblox_screen(png_bytes)
        except ValueError as exc:
            self._safe_reply(
                f"Captured screenshot is not a valid PNG: {exc}",
                reply_to_message_id=msg_id,
            )
            return

        tap_str = (
            f"({analysis.suggested_tap_xy[0]}, {analysis.suggested_tap_xy[1]})"
            if analysis.suggested_tap_xy is not None
            else "none"
        )
        summary_text = "\n".join(
            [
                f"**Device Screencap** ({analysis.width}x{analysis.height})",
                (
                    f"- modal_detected=`{analysis.modal_detected}` | "
                    f"black_or_blank=`{analysis.black_or_blank}` | "
                    f"confidence={analysis.confidence:.2f}"
                ),
                f"- suggested_tap_xy=`{tap_str}`",
                f"- reason: {analysis.reason}",
            ]
        )
        self._safe_reply(
            summary_text,
            reply_to_message_id=msg_id,
            png_bytes=png_bytes,
            filename="screencap.png",
        )

    def _dispatch_command(self, cmd: str, args: Sequence[str], msg: Mapping[str, Any]) -> bool:
        msg_id = str(msg.get("id")).strip() if msg.get("id") is not None else None
        if cmd == "help":
            self._safe_reply(self._format_help_message(), reply_to_message_id=msg_id)
            return True
        if cmd == "status":
            try:
                text = self._format_status_message()
            except Exception as exc:
                text = f"Failed reading status: {_scrub_bot_secrets(str(exc), self._bot_token)}"
            self._safe_reply(text, reply_to_message_id=msg_id)
            return True
        if cmd in ("rejoin", "pause", "resume", "restore"):
            try:
                self._handle_control_command(cmd, args, msg_id)
            except Exception as exc:
                self._safe_reply(
                    f"Control `{cmd}` error: {_scrub_bot_secrets(str(exc), self._bot_token)}",
                    reply_to_message_id=msg_id,
                )
            return True
        if cmd == "screencap":
            try:
                self._handle_screencap_command(msg_id)
            except Exception as exc:
                self._safe_reply(
                    f"Screencap error: {_scrub_bot_secrets(str(exc), self._bot_token)}",
                    reply_to_message_id=msg_id,
                )
            return True
        return False

    def poll_once(self) -> dict[str, Any]:
        """Poll Discord REST once for new commands. Never raises on HTTP 429 or network errors."""
        with self._poll_lock:
            try:
                with self._state_lock:
                    self._poll_reply_failed = False
                    is_seeded = self._seeded
                    anchor_id = self._last_message_id

                if not is_seeded:
                    seeded_id = self.seed_last_message_id()
                    with self._state_lock:
                        self._last_error = None
                    return {
                        "ok": True,
                        "seeded": True,
                        "last_message_id": seeded_id,
                        "fetched": 0,
                        "processed": 0,
                        "commands": [],
                        "ignored_bot": 0,
                        "ignored_wrong_channel": 0,
                        "blocked_unauthorized": 0,
                    }

                path = f"/channels/{urllib.parse.quote(self.channel_id, safe='')}/messages"
                query = {"after": anchor_id or "0", "limit": 50}
                raw = self._request("GET", path, query=query)
                if not isinstance(raw, list):
                    raise _DiscordHttpError(
                        f"Expected list from Discord messages endpoint, got {type(raw).__name__}"
                    )

                new_messages: list[tuple[str, Mapping[str, Any]]] = []
                for item in raw:
                    if not isinstance(item, Mapping):
                        continue
                    raw_id = item.get("id")
                    if raw_id is None:
                        continue
                    msg_id = str(raw_id).strip()
                    if not msg_id:
                        continue
                    if _is_id_greater(msg_id, anchor_id):
                        new_messages.append((msg_id, item))

                new_messages.sort(key=lambda pair: _snowflake_sort_key(pair[0]))

                executed_commands: list[str] = []
                ignored_bot = 0
                ignored_wrong_channel = 0
                blocked_unauthorized = 0

                for msg_id, msg in new_messages:
                    if self._stop_event.is_set():
                        break

                    msg_chan = msg.get("channel_id")
                    if msg_chan is not None and str(msg_chan).strip() != self.channel_id:
                        ignored_wrong_channel += 1
                        continue

                    with self._state_lock:
                        if _is_id_greater(msg_id, self._last_message_id):
                            self._last_message_id = msg_id

                    author = msg.get("author")
                    author_map = author if isinstance(author, Mapping) else {}
                    if bool(author_map.get("bot")):
                        ignored_bot += 1
                        continue

                    content = str(msg.get("content") or "").strip()
                    if not content.startswith(self.command_prefix):
                        continue

                    body = content[len(self.command_prefix) :].strip()
                    if not body:
                        continue
                    parts = body.split()
                    cmd = parts[0].lower()
                    args = parts[1:]

                    if self.allowed_user_ids or self.require_allowlist:
                        author_id = str(author_map.get("id") or "").strip()
                        if author_id not in self.allowed_user_ids:
                            blocked_unauthorized += 1
                            LOGGER.warning(
                                "Blocked unauthorized Discord command %r from user_id=%r",
                                cmd,
                                author_id,
                            )
                            if self.notify_unauthorized:
                                self._safe_reply(
                                    "Unauthorized user for Potato Rejoin commands.",
                                    reply_to_message_id=msg_id,
                                )
                            continue

                    if self._dispatch_command(cmd, args, msg):
                        executed_commands.append(cmd)

                with self._state_lock:
                    if not self._poll_reply_failed:
                        self._last_error = None
                    final_last_id = self._last_message_id

                return {
                    "ok": True,
                    "seeded": False,
                    "last_message_id": final_last_id,
                    "fetched": len(raw),
                    "processed": len(executed_commands),
                    "commands": executed_commands,
                    "ignored_bot": ignored_bot,
                    "ignored_wrong_channel": ignored_wrong_channel,
                    "blocked_unauthorized": blocked_unauthorized,
                }
            except Exception as exc:
                safe_err = _scrub_bot_secrets(str(exc), self._bot_token)
                LOGGER.warning("Discord bot poll error (isolated): %s", safe_err)
                err_status = getattr(exc, "status_code", None)
                err_retry_after = getattr(exc, "retry_after", None)
                with self._state_lock:
                    self._last_error = safe_err
                    final_last_id = self._last_message_id
                err_payload: dict[str, Any] = {
                    "ok": False,
                    "seeded": False,
                    "last_message_id": final_last_id,
                    "fetched": 0,
                    "processed": 0,
                    "commands": [],
                    "ignored_bot": 0,
                    "ignored_wrong_channel": 0,
                    "blocked_unauthorized": 0,
                    "error": safe_err,
                }
                if isinstance(err_status, int):
                    err_payload["status_code"] = err_status
                if (
                    isinstance(err_retry_after, (int, float))
                    and not isinstance(err_retry_after, bool)
                    and math.isfinite(float(err_retry_after))
                ):
                    err_payload["retry_after"] = float(err_retry_after)
                return err_payload

    def _compute_poll_delay(
        self,
        consecutive_errors: int,
        *,
        status_code: Optional[int] = None,
    ) -> float:
        base = self.poll_interval_sec
        if consecutive_errors <= 0:
            return base
        cap = (
            max(base, _MAX_AUTH_POLL_BACKOFF_SEC)
            if status_code in (401, 403)
            else max(base, _MAX_POLL_BACKOFF_SEC)
        )
        exponent = min(consecutive_errors, 10)
        return min(base * (2**exponent), cap)

    def _run_loop(self) -> None:
        consecutive_errors = 0
        while not self._stop_event.is_set():
            err_status: Optional[int] = None
            explicit_retry_after: Optional[float] = None
            try:
                res = self.poll_once()
                if isinstance(res, Mapping) and res.get("ok") is False:
                    consecutive_errors += 1
                    raw_status = res.get("status_code")
                    if isinstance(raw_status, int):
                        err_status = raw_status
                    raw_ra = res.get("retry_after")
                    if (
                        isinstance(raw_ra, (int, float))
                        and not isinstance(raw_ra, bool)
                        and math.isfinite(float(raw_ra))
                        and float(raw_ra) > 0.0
                    ):
                        explicit_retry_after = min(float(raw_ra), self.max_retry_after_sec)
                else:
                    consecutive_errors = 0
            except Exception as exc:  # pragma: no cover - defensive loop isolation
                consecutive_errors += 1
                LOGGER.warning(
                    "Unexpected error in Discord bot loop: %s",
                    _scrub_bot_secrets(str(exc), self._bot_token),
                )
            delay = self._compute_poll_delay(consecutive_errors, status_code=err_status)
            if explicit_retry_after is not None and explicit_retry_after > delay:
                delay = explicit_retry_after
            self._stop_event.wait(timeout=delay)

    def start(self, background: bool = True) -> None:
        """Start polling Discord REST messages in a daemon thread or foreground loop."""
        old_thread: Optional[threading.Thread] = None
        with self._state_lock:
            if self._foreground_running:
                return
            if self._thread is not None and self._thread.is_alive():
                if not self._stop_event.is_set():
                    return
                old_thread = self._thread
        if old_thread is not None and threading.current_thread() is not old_thread:
            old_thread.join(timeout=3.0)

        with self._state_lock:
            if self._foreground_running:
                return
            if self._thread is not None and self._thread.is_alive():
                if not self._stop_event.is_set():
                    return
                raise RuntimeError("Previous Discord bot polling thread has not finished stopping")
            self._stop_event.clear()
            if not background:
                self._foreground_running = True
            else:
                thread = threading.Thread(
                    target=self._run_loop,
                    name="potato-discord-bot",
                    daemon=True,
                )
                self._thread = thread
                try:
                    thread.start()
                except Exception:
                    self._thread = None
                    raise
                return

        try:
            self._run_loop()
        finally:
            with self._state_lock:
                self._foreground_running = False

    def stop(self, timeout: float = 3.0) -> None:
        """Signal the polling loop to exit cleanly and join the background thread."""
        self._stop_event.set()
        with self._state_lock:
            thread = self._thread
        if thread is not None and thread.is_alive() and threading.current_thread() is not thread:
            thread.join(timeout=timeout)
        with self._state_lock:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None

    def __enter__(self) -> DiscordBotController:
        self.start(background=True)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


__all__ = [
    "DEFAULT_BOT_USER_AGENT",
    "DEFAULT_DISCORD_API_BASE_URL",
    "DiscordBotController",
    "MAX_DISCORD_CONTENT_LENGTH",
]
