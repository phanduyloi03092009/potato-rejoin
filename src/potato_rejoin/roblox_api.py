"""Pure-stdlib Roblox Web API clients for Potato Rejoin.

Implements Auth, Presence, Public Servers (Games), and Share-Link resolution
using only Python's standard ``urllib`` stack so the package installs and runs
cleanly on Termux ARM64 and Windows without native dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import IntEnum
import json
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_USERS_BASE_URL = "https://users.roblox.com"
DEFAULT_PRESENCE_BASE_URL = "https://presence.roblox.com"
DEFAULT_GAMES_BASE_URL = "https://games.roblox.com"
DEFAULT_APIS_BASE_URL = "https://apis.roblox.com"
DEFAULT_USER_AGENT = "PotatoRejoin/1.0"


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


@dataclass(frozen=True)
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


@dataclass(frozen=True)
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


@dataclass(frozen=True)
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


@dataclass(frozen=True)
class _HttpResponse:
    status: int
    headers: dict[str, str]
    body: str


def _normalize_cookie_header(cookie: str) -> str:
    """Validate and format a .ROBLOSECURITY cookie header value."""
    cleaned = cookie.strip()
    if not cleaned:
        raise AuthInvalidError("Missing .ROBLOSECURITY cookie", status_code=401)
    if cleaned.startswith(".ROBLOSECURITY="):
        value = cleaned[len(".ROBLOSECURITY=") :].strip()
        if not value:
            raise AuthInvalidError("Empty .ROBLOSECURITY cookie", status_code=401)
        return f".ROBLOSECURITY={value}"
    return f".ROBLOSECURITY={cleaned}"


def _parse_optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _parse_optional_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return None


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


def _parse_retry_after(raw_value: str | None, *, default_delay: float, max_delay: float) -> float:
    """Parse HTTP Retry-After (seconds or HTTP-date) clamped to [0, max_delay]."""
    if raw_value is None:
        return min(max(default_delay, 0.0), max_delay)
    text = raw_value.strip()
    if not text:
        return min(max(default_delay, 0.0), max_delay)
    try:
        seconds = float(text)
        return min(max(seconds, 0.0), max_delay)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return min(max(delta, 0.0), max_delay)
    except (TypeError, ValueError):
        return min(max(default_delay, 0.0), max_delay)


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
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self.backoff_base_sec = float(backoff_base_sec)
        self.max_retry_after_sec = float(max_retry_after_sec)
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
                body_text = resp.read().decode("utf-8", errors="replace")
                return _HttpResponse(status=int(resp.status), headers=resp_headers, body=body_text)
        except urllib.error.HTTPError as err:
            try:
                err_headers = {k: v for k, v in err.headers.items()} if err.headers else {}
                err_body = err.read().decode("utf-8", errors="replace")
                return _HttpResponse(status=int(err.code), headers=err_headers, body=err_body)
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
    ) -> Any:
        attempt = 0
        csrf_refreshed = False

        while True:
            req_headers = dict(headers) if headers else {}
            if csrf_holder is not None:
                token = csrf_holder.get()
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
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt < self.max_retries:
                    delay = min(self.backoff_base_sec * (2**attempt), self.max_retry_after_sec)
                    if delay > 0:
                        self._sleep(delay)
                    attempt += 1
                    continue
                raise RobloxApiError(f"Network error calling {method} {path}: {exc}") from exc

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
                new_csrf = _get_header_ci(resp.headers, "x-csrf-token")
                if new_csrf and not csrf_refreshed:
                    if csrf_holder is not None:
                        csrf_holder.set(new_csrf)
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
                    default_delay = self.backoff_base_sec * (2**attempt)
                    retry_after = _get_header_ci(resp.headers, "retry-after")
                    delay = _parse_retry_after(
                        retry_after,
                        default_delay=default_delay,
                        max_delay=self.max_retry_after_sec,
                    )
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
                delay = min(self.backoff_base_sec * (2**attempt), self.max_retry_after_sec)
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
    """Thread-safe container for the latest X-CSRF-TOKEN."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._token: str | None = None

    def get(self) -> str | None:
        with self._lock:
            return self._token

    def set(self, token: str) -> None:
        with self._lock:
            self._token = token


class AuthClient(_BaseRobloxClient):
    """Client for https://users.roblox.com authentication & username lookups."""

    def __init__(
        self,
        base_url: str = DEFAULT_USERS_BASE_URL,
        *,
        timeout: float = 10.0,
        max_retries: int = 2,
        backoff_base_sec: float = 0.5,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base_sec=backoff_base_sec,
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
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base_sec=backoff_base_sec,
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
            candidates.sort(
                key=lambda s: (
                    s.playing,
                    s.ping if s.ping is not None else 999999,
                    -(s.fps if s.fps is not None else 0.0),
                )
            )
        else:
            candidates.sort(
                key=lambda s: (
                    -s.playing,
                    s.ping if s.ping is not None else 999999,
                    -(s.fps if s.fps is not None else 0.0),
                )
            )
        return candidates[0]


class ShareLinkResolver(_BaseRobloxClient):
    """Client for POST https://apis.roblox.com/sharelinks/v1/resolve-link."""

    def __init__(
        self,
        base_url: str = DEFAULT_APIS_BASE_URL,
        *,
        timeout: float = 10.0,
        max_retries: int = 2,
        backoff_base_sec: float = 0.5,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base_sec=backoff_base_sec,
            sleep_fn=sleep_fn,
        )
        self._csrf_cache = _CsrfTokenCache()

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
        cleaned_type = link_type.strip() or "Server"
        cookie_header = _normalize_cookie_header(cookie)

        payload = self._request_json(
            "POST",
            "/sharelinks/v1/resolve-link",
            headers={"Cookie": cookie_header},
            json_body={"linkId": cleaned_id, "linkType": cleaned_type},
            retry_403_csrf=True,
            csrf_holder=self._csrf_cache,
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

        place_id = _parse_optional_int(
            invite_data.get("placeId") if "placeId" in invite_data else payload.get("placeId")
        )
        universe_id = _parse_optional_int(
            invite_data.get("universeId")
            if "universeId" in invite_data
            else payload.get("universeId")
        )
        access_code = _parse_optional_str(
            invite_data.get("privateServerAccessCode")
            or invite_data.get("accessCode")
            or invite_data.get("linkCode")
            or payload.get("privateServerAccessCode")
            or payload.get("accessCode")
            or payload.get("linkCode")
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
