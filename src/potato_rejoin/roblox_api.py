"""Pure-stdlib Roblox Web API clients for Potato Rejoin.

Implements Auth, Presence, Public Servers (Games), and Share-Link resolution
using only Python's standard ``urllib`` stack so the package installs and runs
cleanly on Termux ARM64 and Windows without native dependencies.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import IntEnum
import hashlib
import http.client
import json
import math
import random
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request
import zlib

DEFAULT_USERS_BASE_URL = "https://users.roblox.com"
DEFAULT_PRESENCE_BASE_URL = "https://presence.roblox.com"
DEFAULT_GAMES_BASE_URL = "https://games.roblox.com"
DEFAULT_APIS_BASE_URL = "https://apis.roblox.com"
DEFAULT_USER_AGENT = "PotatoRejoin/1.0"
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_ERROR_BYTES = 64 * 1024
_DEFAULT_CSRF_CACHE_MAX_ENTRIES = 64


class RobloxApiError(Exception):
    """Base exception raised on Roblox HTTP API failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        body: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.body = body
        self.headers = dict(headers) if headers is not None else {}


class AuthInvalidError(RobloxApiError):
    """Raised when a .ROBLOSECURITY cookie is missing, expired, or rejected (HTTP 401)."""


class RateLimitError(RobloxApiError):
    """Raised when HTTP 429 rate limits persist after all configured retries."""


class CsrfChallengeError(RobloxApiError):
    """Raised when X-CSRF-TOKEN challenge resolution fails (HTTP 403)."""


class PresenceType(IntEnum):
    """Roblox Presence API userPresenceType enum values."""

    OFFLINE = 0
    ONLINE = 1
    IN_GAME = 2
    IN_STUDIO = 3
    INVISIBLE = 4


@dataclass(frozen=True, slots=True)
class PresenceInfo:
    """Parsed presence entry from POST /v1/presence/users."""

    user_id: int
    presence_type: PresenceType
    last_location: str | None
    place_id: int | None
    root_place_id: int | None
    game_id: str | None
    universe_id: int | None
    last_online: str | None
    location_hidden: bool
    raw: dict[str, Any]


@dataclass(frozen=True, slots=True)
class PublicServerInfo:
    """Parsed public server entry from GET /v1/games/{placeId}/servers/Public."""

    id: str
    max_players: int
    playing: int
    player_tokens: tuple[str, ...]
    fps: float | None
    ping: int | None
    raw: dict[str, Any]

    @property
    def is_full(self) -> bool:
        return self.max_players > 0 and self.playing >= self.max_players

    @property
    def free_slots(self) -> int:
        if self.max_players <= 0:
            return 0
        return max(0, self.max_players - self.playing)


@dataclass(frozen=True, slots=True)
class ResolvedShareLink:
    """Parsed response from POST /sharelinks/v1/resolve-link."""

    link_id: str
    link_type: str
    status: str | None
    place_id: int | None
    universe_id: int | None
    private_server_access_code: str | None
    game_instance_id: str | None
    launch_data: str | None
    raw: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _HttpResponse:
    status: int
    headers: dict[str, str]
    body: str


def _normalize_cookie_header(cookie: str) -> str:
    """Validate and format a .ROBLOSECURITY cookie header value."""
    if not isinstance(cookie, str):
        raise AuthInvalidError("Missing .ROBLOSECURITY cookie", status_code=401)
    cleaned = cookie.strip()
    if not cleaned:
        raise AuthInvalidError("Missing .ROBLOSECURITY cookie", status_code=401)
    if cleaned.startswith(".ROBLOSECURITY="):
        value = cleaned[len(".ROBLOSECURITY=") :].strip()
        if not value:
            raise AuthInvalidError("Empty .ROBLOSECURITY cookie", status_code=401)
    else:
        value = cleaned
    if any(ord(ch) < 32 or ord(ch) >= 127 for ch in value):
        raise AuthInvalidError(
            "Invalid control or non-ASCII characters in .ROBLOSECURITY cookie",
            status_code=401,
        )
    return f".ROBLOSECURITY={value}"


def _scrub_cookie_headers_from_text(text: str, headers: Mapping[str, str] | None) -> str:
    if not text or not headers:
        return text
    cleaned = text
    for key, val in headers.items():
        if key.lower() == "cookie" and val:
            cleaned = cleaned.replace(val, "<redacted>")
            if val.startswith(".ROBLOSECURITY="):
                raw_tok = val[len(".ROBLOSECURITY=") :]
                if raw_tok:
                    cleaned = cleaned.replace(raw_tok, "<redacted>")
        elif key.lower() == "x-csrf-token" and val:
            cleaned = cleaned.replace(val, "<redacted>")
    return cleaned


def _parse_optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isascii() and stripped.isdigit():
            return int(stripped)
    return None


def _parse_optional_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value) if isinstance(value, (int, float)) else float(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if math.isfinite(parsed) else None


def _parse_optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None


def _parse_explicit_retry_after(raw_value: str | None, *, max_delay: float) -> float | None:
    """Parse an explicit HTTP Retry-After header, or return None if absent/invalid."""
    if raw_value is None:
        return None
    text = raw_value.strip()
    if not text:
        return None
    try:
        seconds = float(text)
        if math.isfinite(seconds):
            return min(max(seconds, 0.0), max_delay)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        if math.isfinite(delta):
            return min(max(delta, 0.0), max_delay)
    except (TypeError, ValueError):
        pass
    return None


def _parse_retry_after(raw_value: str | None, *, default_delay: float, max_delay: float) -> float:
    """Parse HTTP Retry-After (seconds or HTTP-date) clamped to [0, max_delay]."""
    explicit = _parse_explicit_retry_after(raw_value, max_delay=max_delay)
    if explicit is not None:
        return explicit
    return min(max(default_delay, 0.0), max_delay)


def _apply_retry_jitter(delay: float, max_delay: float) -> float:
    """Apply bounded +-25% jitter to computed retry delays."""
    if delay <= 0.0 or max_delay <= 0.0:
        return 0.0
    jittered = delay * random.uniform(0.75, 1.25)
    return min(max(jittered, 0.0), max_delay)


def _is_gzip_content_encoding(headers: Mapping[str, str]) -> bool:
    raw = _get_header_ci(headers, "content-encoding")
    if not raw:
        return False
    tokens = [part.strip().lower() for part in raw.split(",") if part.strip()]
    return bool(tokens) and tokens[-1] in ("gzip", "x-gzip")


def _decompress_gzip_bounded(raw: bytes, max_bytes: int, *, truncate: bool = False) -> bytes:
    """Safely decompress gzip bytes with a hard output size cap against zip bombs."""
    if not raw:
        return b""
    chunks: list[bytes] = []
    total = 0
    remaining = raw
    limit = max_bytes if truncate else max_bytes + 1
    while remaining:
        if truncate and total >= max_bytes:
            return b"".join(chunks)[:max_bytes]
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        part = dec.decompress(remaining, limit - total)
        if part:
            chunks.append(part)
            total += len(part)
        if total > max_bytes or dec.unconsumed_tail:
            if truncate:
                return b"".join(chunks)[:max_bytes]
            raise RobloxApiError(f"Decompressed gzip response exceeded {max_bytes} bytes limit")
        tail = dec.flush()
        if tail:
            chunks.append(tail)
            total += len(tail)
            if total > max_bytes:
                if truncate:
                    return b"".join(chunks)[:max_bytes]
                raise RobloxApiError(f"Decompressed gzip response exceeded {max_bytes} bytes limit")
        if not dec.eof:
            if truncate:
                break
            raise zlib.error("Truncated gzip response stream")
        remaining = dec.unused_data
    return b"".join(chunks)


def _decode_response_body(
    raw: bytes,
    headers: Mapping[str, str],
    *,
    max_bytes: int,
    status_code: int,
    is_error: bool,
) -> str:
    payload = raw
    if payload and _is_gzip_content_encoding(headers):
        try:
            payload = _decompress_gzip_bounded(payload, max_bytes, truncate=is_error)
        except RobloxApiError as exc:
            if exc.status_code is None:
                raise RobloxApiError(
                    exc.message,
                    status_code=status_code,
                    headers=headers,
                ) from exc
            raise
        except (zlib.error, OSError, EOFError) as exc:
            if not is_error:
                raise RobloxApiError(
                    f"Invalid gzip response body (HTTP {status_code}): {exc}",
                    status_code=status_code,
                    headers=headers,
                ) from exc
    return payload.decode("utf-8", errors="replace")


class _BaseRobloxClient:
    """Shared urllib HTTP transport with timeout, 429 Retry-After, and transient retries."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        max_retries: int = 2,
        backoff_base_sec: float = 0.5,
        max_retry_after_sec: float = 60.0,
        user_agent: str = DEFAULT_USER_AGENT,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        timeout_val = float(timeout)
        backoff_val = float(backoff_base_sec)
        max_retry_val = float(max_retry_after_sec)
        if not math.isfinite(timeout_val) or timeout_val <= 0:
            raise ValueError("timeout must be a positive finite number")
        if isinstance(max_retries, bool) or int(max_retries) < 0:
            raise ValueError("max_retries must be >= 0")
        if not math.isfinite(backoff_val) or backoff_val < 0:
            raise ValueError("backoff_base_sec must be a finite number >= 0")
        if not math.isfinite(max_retry_val) or max_retry_val < 0:
            raise ValueError("max_retry_after_sec must be a finite number >= 0")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout_val
        self.max_retries = int(max_retries)
        self.backoff_base_sec = backoff_val
        self.max_retry_after_sec = max_retry_val
        self.user_agent = user_agent
        self._sleep = sleep_fn

    def _send_once(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
    ) -> _HttpResponse:
        url = f"{self.base_url}{path}"
        if query:
            encoded_pairs = [
                (k, str(v).lower() if isinstance(v, bool) else str(v))
                for k, v in query.items()
                if v is not None
            ]
            if encoded_pairs:
                url = f"{url}?{urllib.parse.urlencode(encoded_pairs)}"

        req_headers: dict[str, str] = {
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
            "User-Agent": self.user_agent,
        }
        if headers:
            req_headers.update(headers)

        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")

        req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp_headers = {k: v for k, v in resp.headers.items()}
                status = int(resp.status)
                raw_bytes = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw_bytes) > _MAX_RESPONSE_BYTES:
                    raise RobloxApiError(
                        f"Response body exceeded {_MAX_RESPONSE_BYTES} bytes on {method} {path}",
                        status_code=status,
                        headers=resp_headers,
                    )
                remaining_len = getattr(resp, "length", None)
                if (
                    not getattr(resp, "chunked", False)
                    and isinstance(remaining_len, int)
                    and not isinstance(remaining_len, bool)
                    and remaining_len > 0
                ):
                    raise http.client.IncompleteRead(raw_bytes, remaining_len)
                body_text = _decode_response_body(
                    raw_bytes,
                    resp_headers,
                    max_bytes=_MAX_RESPONSE_BYTES,
                    status_code=status,
                    is_error=False,
                )
                return _HttpResponse(status=status, headers=resp_headers, body=body_text)
        except urllib.error.HTTPError as err:
            try:
                err_headers = {k: v for k, v in err.headers.items()} if err.headers else {}
                status = int(err.code)
                err_raw = err.read(_MAX_ERROR_BYTES)
                err_body = _decode_response_body(
                    err_raw,
                    err_headers,
                    max_bytes=_MAX_ERROR_BYTES,
                    status_code=status,
                    is_error=True,
                )
                return _HttpResponse(status=status, headers=err_headers, body=err_body)
            finally:
                err.close()

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        retry_403_csrf: bool = False,
        csrf_holder: _CsrfTokenCache | None = None,
        csrf_key: str = "",
    ) -> Any:
        attempt = 0
        csrf_refreshed = False
        override_csrf: str | None = None

        while True:
            req_headers = dict(headers) if headers else {}
            if override_csrf is not None:
                req_headers["X-CSRF-TOKEN"] = override_csrf
            elif csrf_holder is not None:
                token = csrf_holder.get(csrf_key)
                if token:
                    req_headers["X-CSRF-TOKEN"] = token

            try:
                resp = self._send_once(
                    method,
                    path,
                    query=query,
                    headers=req_headers,
                    json_body=json_body,
                )
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                if attempt < self.max_retries:
                    raw_delay = min(
                        self.backoff_base_sec * (2 ** min(attempt, 30)),
                        self.max_retry_after_sec,
                    )
                    delay = _apply_retry_jitter(raw_delay, self.max_retry_after_sec)
                    if delay > 0:
                        self._sleep(delay)
                    attempt += 1
                    continue
                safe_exc = _scrub_cookie_headers_from_text(str(exc), req_headers)
                raise RobloxApiError(f"Network error calling {method} {path}: {safe_exc}") from exc

            if 200 <= resp.status < 300:
                if not resp.body.strip():
                    return {}
                try:
                    return json.loads(resp.body)
                except json.JSONDecodeError as exc:
                    raise RobloxApiError(
                        f"Invalid JSON from {method} {path}: {exc}",
                        status_code=resp.status,
                        body=resp.body,
                        headers=resp.headers,
                    ) from exc

            if resp.status == 401:
                raise AuthInvalidError(
                    f"Roblox authentication rejected (401) on {method} {path}",
                    status_code=401,
                    body=resp.body,
                    headers=resp.headers,
                )

            if resp.status == 403 and retry_403_csrf:
                raw_csrf = _get_header_ci(resp.headers, "x-csrf-token")
                new_csrf = raw_csrf.strip() if isinstance(raw_csrf, str) else ""
                if (
                    new_csrf
                    and not any(ord(ch) < 32 or ord(ch) >= 127 for ch in new_csrf)
                    and not csrf_refreshed
                ):
                    override_csrf = new_csrf
                    if csrf_holder is not None:
                        csrf_holder.set(new_csrf, csrf_key)
                    csrf_refreshed = True
                    continue
                raise CsrfChallengeError(
                    f"Roblox CSRF/permission rejected (403) on {method} {path}",
                    status_code=403,
                    body=resp.body,
                    headers=resp.headers,
                )

            if resp.status == 429:
                if attempt < self.max_retries:
                    retry_after = _get_header_ci(resp.headers, "retry-after")
                    explicit_delay = _parse_explicit_retry_after(
                        retry_after,
                        max_delay=self.max_retry_after_sec,
                    )
                    if explicit_delay is not None:
                        delay = explicit_delay
                    else:
                        default_delay = min(
                            self.backoff_base_sec * (2 ** min(attempt, 30)),
                            self.max_retry_after_sec,
                        )
                        delay = _apply_retry_jitter(default_delay, self.max_retry_after_sec)
                    if delay > 0:
                        self._sleep(delay)
                    attempt += 1
                    continue
                raise RateLimitError(
                    f"Roblox rate limit exceeded (429) on {method} {path}",
                    status_code=429,
                    body=resp.body,
                    headers=resp.headers,
                )

            if 500 <= resp.status < 600 and attempt < self.max_retries:
                explicit_503: float | None = None
                if resp.status == 503:
                    explicit_503 = _parse_explicit_retry_after(
                        _get_header_ci(resp.headers, "retry-after"),
                        max_delay=self.max_retry_after_sec,
                    )
                if explicit_503 is not None:
                    delay = explicit_503
                else:
                    raw_delay = min(
                        self.backoff_base_sec * (2 ** min(attempt, 30)),
                        self.max_retry_after_sec,
                    )
                    delay = _apply_retry_jitter(raw_delay, self.max_retry_after_sec)
                if delay > 0:
                    self._sleep(delay)
                attempt += 1
                continue

            raise RobloxApiError(
                f"Roblox API error {resp.status} on {method} {path}",
                status_code=resp.status,
                body=resp.body,
                headers=resp.headers,
            )


class _CsrfTokenCache:
    """Thread-safe bounded LRU cache for X-CSRF-TOKEN values keyed by cookie hash."""

    def __init__(self, max_entries: int = _DEFAULT_CSRF_CACHE_MAX_ENTRIES) -> None:
        self._lock = threading.Lock()
        self._max_entries = max(1, int(max_entries))
        self._tokens: OrderedDict[str, str] = OrderedDict()

    def get(self, key: str = "") -> str | None:
        with self._lock:
            token = self._tokens.get(key)
            if token is not None:
                self._tokens.move_to_end(key)
            return token

    def set(self, token: str, key: str = "") -> None:
        with self._lock:
            self._tokens[key] = token
            self._tokens.move_to_end(key)
            while len(self._tokens) > self._max_entries:
                self._tokens.popitem(last=False)

    def __len__(self) -> int:
        with self._lock:
            return len(self._tokens)


class AuthClient(_BaseRobloxClient):
    """Client for https://users.roblox.com authentication & username lookups."""

    def __init__(
        self,
        base_url: str = DEFAULT_USERS_BASE_URL,
        *,
        timeout: float = 10.0,
        max_retries: int = 2,
        backoff_base_sec: float = 0.5,
        max_retry_after_sec: float = 60.0,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base_sec=backoff_base_sec,
            max_retry_after_sec=max_retry_after_sec,
            sleep_fn=sleep_fn,
        )

    def check_cookie_authenticated(self, cookie: str) -> dict[str, Any]:
        """Validate .ROBLOSECURITY against GET /v1/users/authenticated.

        Returns the parsed user dictionary (id, name, displayName) on HTTP 200,
        or raises AuthInvalidError on HTTP 401.
        """
        cookie_header = _normalize_cookie_header(cookie)
        payload = self._request_json(
            "GET",
            "/v1/users/authenticated",
            headers={"Cookie": cookie_header},
        )
        if not isinstance(payload, dict) or "id" not in payload:
            raise RobloxApiError(
                "Unexpected response shape from /v1/users/authenticated",
                status_code=200,
                body=json.dumps(payload),
            )
        return payload

    def resolve_usernames(
        self,
        usernames: Sequence[str],
        exclude_banned_users: bool = True,
    ) -> list[dict[str, Any]]:
        """Resolve Roblox usernames to user objects via POST /v1/usernames/users."""
        cleaned = [u.strip() for u in usernames if u and u.strip()]
        if not cleaned:
            return []

        results: list[dict[str, Any]] = []
        for idx in range(0, len(cleaned), 100):
            chunk = cleaned[idx : idx + 100]
            payload = self._request_json(
                "POST",
                "/v1/usernames/users",
                json_body={
                    "usernames": chunk,
                    "excludeBannedUsers": bool(exclude_banned_users),
                },
            )
            if isinstance(payload, dict):
                data = payload.get("data")
                if isinstance(data, list):
                    results.extend(item for item in data if isinstance(item, dict))
        return results


class PresenceClient(_BaseRobloxClient):
    """Client for https://presence.roblox.com/v1/presence/users."""

    MAX_BATCH_SIZE = 100

    def __init__(
        self,
        base_url: str = DEFAULT_PRESENCE_BASE_URL,
        *,
        timeout: float = 10.0,
        max_retries: int = 2,
        backoff_base_sec: float = 0.5,
        max_retry_after_sec: float = 60.0,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base_sec=backoff_base_sec,
            max_retry_after_sec=max_retry_after_sec,
            sleep_fn=sleep_fn,
        )

    @staticmethod
    def _parse_presence_entry(entry: Mapping[str, Any]) -> PresenceInfo | None:
        user_id = _parse_optional_int(entry.get("userId"))
        if user_id is None:
            return None

        raw_type = _parse_optional_int(entry.get("userPresenceType"))
        try:
            presence_type = PresenceType(raw_type if raw_type is not None else 0)
        except ValueError:
            presence_type = PresenceType.OFFLINE

        place_id = _parse_optional_int(entry.get("placeId"))
        root_place_id = _parse_optional_int(entry.get("rootPlaceId"))
        game_id = _parse_optional_str(entry.get("gameId"))
        universe_id = _parse_optional_int(entry.get("universeId"))
        last_location = _parse_optional_str(entry.get("lastLocation"))
        last_online = _parse_optional_str(entry.get("lastOnline"))

        # Privacy settings can yield userPresenceType=InGame (2) with null placeId/gameId.
        location_hidden = (
            presence_type == PresenceType.IN_GAME
            and place_id is None
            and game_id is None
        )

        return PresenceInfo(
            user_id=user_id,
            presence_type=presence_type,
            last_location=last_location,
            place_id=place_id,
            root_place_id=root_place_id,
            game_id=game_id,
            universe_id=universe_id,
            last_online=last_online,
            location_hidden=location_hidden,
            raw=dict(entry),
        )

    def get_presences(
        self,
        user_ids: Sequence[int],
        cookie: str,
    ) -> dict[int, PresenceInfo]:
        """Fetch user presences chunked in batches of 100 IDs.

        Requires a valid .ROBLOSECURITY cookie (Roblox returns 401 without it).
        Handles null placeId/gameId cleanly when privacy hides in-game location.
        """
        cookie_header = _normalize_cookie_header(cookie)
        unique_ids: list[int] = []
        seen: set[int] = set()
        for uid in user_ids:
            parsed = _parse_optional_int(uid)
            if parsed is not None and parsed > 0 and parsed not in seen:
                seen.add(parsed)
                unique_ids.append(parsed)

        if not unique_ids:
            return {}

        presences: dict[int, PresenceInfo] = {}
        for idx in range(0, len(unique_ids), self.MAX_BATCH_SIZE):
            chunk = unique_ids[idx : idx + self.MAX_BATCH_SIZE]
            payload = self._request_json(
                "POST",
                "/v1/presence/users",
                headers={"Cookie": cookie_header},
                json_body={"userIds": chunk},
            )
            if not isinstance(payload, dict):
                continue
            entries = payload.get("userPresences")
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if isinstance(entry, Mapping):
                    info = self._parse_presence_entry(entry)
                    if info is not None:
                        presences[info.user_id] = info
        return presences


class GamesClient(_BaseRobloxClient):
    """Client for https://games.roblox.com public server queries and selection."""

    def __init__(
        self,
        base_url: str = DEFAULT_GAMES_BASE_URL,
        *,
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff_base_sec: float = 1.0,
        max_retry_after_sec: float = 60.0,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base_sec=backoff_base_sec,
            max_retry_after_sec=max_retry_after_sec,
            sleep_fn=sleep_fn,
        )

    @staticmethod
    def _normalize_sort_order(sort_order: str | int) -> str:
        if sort_order in ("Asc", "asc", 1, "1"):
            return "Asc"
        if sort_order in ("Desc", "desc", 2, "2"):
            return "Desc"
        raise ValueError(f"Invalid sort_order {sort_order!r}; expected 'Asc' or 'Desc'")

    @staticmethod
    def _parse_server(entry: Mapping[str, Any]) -> PublicServerInfo | None:
        server_id = _parse_optional_str(entry.get("id"))
        if not server_id:
            return None
        max_players = _parse_optional_int(entry.get("maxPlayers")) or 0
        playing = _parse_optional_int(entry.get("playing")) or 0
        raw_tokens = entry.get("playerTokens")
        tokens: tuple[str, ...] = ()
        if isinstance(raw_tokens, list):
            tokens = tuple(str(tok) for tok in raw_tokens if tok is not None)
        fps = _parse_optional_float(entry.get("fps"))
        ping = _parse_optional_int(entry.get("ping"))
        return PublicServerInfo(
            id=server_id,
            max_players=max_players,
            playing=playing,
            player_tokens=tokens,
            fps=fps,
            ping=ping,
            raw=dict(entry),
        )

    def get_public_servers_page(
        self,
        place_id: int,
        sort_order: str | int = "Asc",
        exclude_full: bool = True,
        limit: int = 100,
        cursor: str | None = None,
        cookie: str | None = None,
    ) -> tuple[list[PublicServerInfo], str | None]:
        """Fetch one page from GET /v1/games/{placeId}/servers/Public."""
        if place_id <= 0:
            raise ValueError(f"place_id must be positive, got {place_id!r}")
        if limit <= 0:
            raise ValueError(f"limit must be positive, got {limit!r}")

        normalized_sort = self._normalize_sort_order(sort_order)
        headers: dict[str, str] = {}
        if cookie and cookie.strip():
            headers["Cookie"] = _normalize_cookie_header(cookie)

        query: dict[str, Any] = {
            "sortOrder": normalized_sort,
            "excludeFullGames": bool(exclude_full),
            "limit": int(limit),
        }
        if cursor:
            query["cursor"] = cursor

        payload = self._request_json(
            "GET",
            f"/v1/games/{int(place_id)}/servers/Public",
            query=query,
            headers=headers or None,
        )
        if not isinstance(payload, dict):
            return [], None

        raw_servers = payload.get("data")
        servers: list[PublicServerInfo] = []
        if isinstance(raw_servers, list):
            for entry in raw_servers:
                if isinstance(entry, Mapping):
                    parsed = self._parse_server(entry)
                    if parsed is not None:
                        servers.append(parsed)
        next_cursor = _parse_optional_str(payload.get("nextPageCursor"))
        return servers, next_cursor

    def get_public_servers(
        self,
        place_id: int,
        sort_order: str | int = "Asc",
        exclude_full: bool = True,
        limit: int = 100,
        cursor: str | None = None,
        cookie: str | None = None,
    ) -> list[PublicServerInfo]:
        """Fetch public servers for a placeId, honoring HTTP 429 Retry-After."""
        servers, _ = self.get_public_servers_page(
            place_id,
            sort_order=sort_order,
            exclude_full=exclude_full,
            limit=limit,
            cursor=cursor,
            cookie=cookie,
        )
        return servers

    @staticmethod
    def pick_best_server(
        servers: Sequence[PublicServerInfo | Mapping[str, Any]],
        exclude_job_id: str | None = None,
        prefer_low_population: bool = True,
    ) -> PublicServerInfo | None:
        """Select the best joinable public server, excluding full servers and exclude_job_id."""
        candidates: list[PublicServerInfo] = []
        excluded = exclude_job_id.strip() if exclude_job_id else None

        for item in servers:
            if isinstance(item, PublicServerInfo):
                srv = item
            elif isinstance(item, Mapping):
                parsed = GamesClient._parse_server(item)
                if parsed is None:
                    continue
                srv = parsed
            else:
                continue

            if excluded and srv.id == excluded:
                continue
            if srv.is_full:
                continue
            candidates.append(srv)

        if not candidates:
            return None

        if prefer_low_population:
            return min(
                candidates,
                key=lambda s: (
                    s.playing,
                    s.ping if s.ping is not None else 999999,
                    -(s.fps if s.fps is not None and math.isfinite(s.fps) else 0.0),
                ),
            )
        return min(
            candidates,
            key=lambda s: (
                -s.playing,
                s.ping if s.ping is not None else 999999,
                -(s.fps if s.fps is not None and math.isfinite(s.fps) else 0.0),
            ),
        )


class ShareLinkResolver(_BaseRobloxClient):
    """Client for POST https://apis.roblox.com/sharelinks/v1/resolve-link."""

    def __init__(
        self,
        base_url: str = DEFAULT_APIS_BASE_URL,
        *,
        timeout: float = 10.0,
        max_retries: int = 2,
        backoff_base_sec: float = 0.5,
        max_retry_after_sec: float = 60.0,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base_sec=backoff_base_sec,
            max_retry_after_sec=max_retry_after_sec,
            sleep_fn=sleep_fn,
        )
        self._csrf_cache = _CsrfTokenCache(max_entries=_DEFAULT_CSRF_CACHE_MAX_ENTRIES)

    def resolve_share_link(
        self,
        link_id: str,
        cookie: str,
        link_type: str = "Server",
    ) -> ResolvedShareLink:
        """Resolve a Roblox share link code via POST /sharelinks/v1/resolve-link.

        Automatically handles the HTTP 403 X-CSRF-TOKEN challenge handshake and retries once.
        """
        cleaned_id = link_id.strip()
        if not cleaned_id:
            raise ValueError("link_id must not be empty")
        raw_type = link_type.strip()
        cleaned_type = raw_type or "Server"

        lower_id = cleaned_id.lower()
        if "://" in cleaned_id or lower_id.startswith(("www.roblox.com/", "roblox.com/", "web.roblox.com/", "m.roblox.com/")):
            url_to_parse = cleaned_id if "://" in cleaned_id else f"https://{cleaned_id}"
            try:
                parsed_url = urllib.parse.urlparse(url_to_parse)
            except ValueError as exc:
                raise ValueError(f"Invalid Roblox share link URL: {exc}") from exc
            qs = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=False)
            extracted_code = ""
            for q_key, q_vals in qs.items():
                if q_key.lower() == "code" and q_vals and q_vals[0].strip():
                    extracted_code = q_vals[0].strip()
                    break
            if not extracted_code:
                raise ValueError("Share link URL is missing required 'code' parameter")
            cleaned_id = extracted_code
            if not raw_type or raw_type == "Server":
                for q_key, q_vals in qs.items():
                    if q_key.lower() == "type" and q_vals and q_vals[0].strip():
                        cleaned_type = q_vals[0].strip()
                        break

        cookie_header = _normalize_cookie_header(cookie)
        csrf_key = hashlib.sha256(cookie_header.encode("utf-8")).hexdigest()

        payload = self._request_json(
            "POST",
            "/sharelinks/v1/resolve-link",
            headers={"Cookie": cookie_header},
            json_body={"linkId": cleaned_id, "linkType": cleaned_type},
            retry_403_csrf=True,
            csrf_holder=self._csrf_cache,
            csrf_key=csrf_key,
        )
        if not isinstance(payload, dict):
            raise RobloxApiError(
                "Unexpected non-object JSON from /sharelinks/v1/resolve-link",
                status_code=200,
                body=str(payload),
            )

        invite_data: Mapping[str, Any] = {}
        for key in ("privateServerInviteData", "experienceInviteData"):
            nested = payload.get(key)
            if isinstance(nested, Mapping):
                invite_data = nested
                break

        place_id = _parse_optional_int(invite_data.get("placeId"))
        if place_id is None:
            place_id = _parse_optional_int(payload.get("placeId"))
        universe_id = _parse_optional_int(invite_data.get("universeId"))
        if universe_id is None:
            universe_id = _parse_optional_int(payload.get("universeId"))
        access_code = _parse_optional_str(
            invite_data.get("linkCode")
            or payload.get("linkCode")
            or invite_data.get("privateServerAccessCode")
            or invite_data.get("accessCode")
            or payload.get("privateServerAccessCode")
            or payload.get("accessCode")
        )
        instance_id = _parse_optional_str(
            invite_data.get("gameInstanceId")
            or invite_data.get("instanceId")
            or payload.get("gameInstanceId")
            or payload.get("instanceId")
        )
        launch_data = _parse_optional_str(
            invite_data.get("launchData") or payload.get("launchData")
        )
        status = _parse_optional_str(invite_data.get("status") or payload.get("status"))

        return ResolvedShareLink(
            link_id=cleaned_id,
            link_type=cleaned_type,
            status=status,
            place_id=place_id,
            universe_id=universe_id,
            private_server_access_code=access_code,
            game_instance_id=instance_id,
            launch_data=launch_data,
            raw=payload,
        )
