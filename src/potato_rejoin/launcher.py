"""Deep-link URI builder, safe `am start` / `monkey` command builders, and stagger scheduler."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import re
import shlex
import threading
import time
from typing import Any, Optional
from urllib.parse import parse_qs, quote, urlencode, urlparse

MAX_LAUNCH_DATA_BYTES = 200
DEFAULT_PROTOCOL_ACTIVITY = "com.roblox.client.ActivityProtocolLaunch"
DEFAULT_SPLASH_ACTIVITY = "com.roblox.client.startup.ActivitySplash"

_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_ACTIVITY_RE = re.compile(r"^[A-Za-z0-9_.$]+(?:/[A-Za-z0-9_.$]+)?$")


def validate_package_name(package_name: str) -> str:
    """Validate an Android package identifier to prevent shell injection."""
    if not isinstance(package_name, str):
        raise ValueError("package_name must be a string")
    pkg = package_name.strip()
    if not _PACKAGE_NAME_RE.match(pkg):
        raise ValueError(f"Invalid Android package_name: {package_name!r}")
    return pkg


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _normalize_join_mode(raw_mode: Any) -> str:
    if raw_mode is None:
        return "public"
    if hasattr(raw_mode, "value"):
        raw_mode = raw_mode.value
    return str(raw_mode).strip().lower()


def validate_launch_data(launch_data: str) -> str:
    """Validate Roblox `launchData` fits within the 200-byte UTF-8 decoded limit."""
    if not isinstance(launch_data, str):
        raise ValueError("launch_data must be a string")
    byte_len = len(launch_data.encode("utf-8"))
    if byte_len > MAX_LAUNCH_DATA_BYTES:
        raise ValueError(
            f"launch_data exceeds {MAX_LAUNCH_DATA_BYTES} bytes UTF-8 (got {byte_len} bytes)"
        )
    return launch_data


def parse_private_server_input(raw_value: str) -> tuple[Optional[int], str]:
    """Extract `(optional_place_id, link_code)` from either a raw code or full URL."""
    raw = raw_value.strip()
    if not raw:
        raise ValueError("private_server_code must not be empty")
    if "://" in raw:
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        code = (qs.get("privateServerLinkCode") or qs.get("linkCode") or [""])[0].strip()
        if not code:
            raise ValueError(f"No privateServerLinkCode found in URL: {raw_value!r}")
        place_id: Optional[int] = None
        m = re.search(r"/games/(\d+)", parsed.path)
        if m:
            place_id = int(m.group(1))
        return place_id, code
    return None, raw


def parse_share_link_input(raw_value: str) -> tuple[str, str]:
    """Extract `(code, type)` from either a raw share code or a `/share?code=...` URL."""
    raw = raw_value.strip()
    if not raw:
        raise ValueError("share_code must not be empty")
    if "://" in raw:
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        code = (qs.get("code") or [""])[0].strip()
        link_type = (qs.get("type") or ["Server"])[0].strip() or "Server"
        if not code:
            raise ValueError(f"No share `code` found in URL: {raw_value!r}")
        return code, link_type
    return raw, "Server"


def build_roblox_uri(
    profile: Any,
    *,
    override_job_id: Optional[str] = None,
    override_place_id: Optional[int] = None,
) -> str:
    """Construct a verified `roblox://` deep link URI for an `AccountProfile` or mapping."""
    join_mode = _normalize_join_mode(_get_field(profile, "join_mode", "public"))
    raw_place_id = override_place_id if override_place_id is not None else _get_field(profile, "place_id", 0)
    place_id = int(raw_place_id) if raw_place_id is not None else 0

    launch_data = _get_field(profile, "launch_data", None)
    encoded_launch_data: Optional[str] = None
    if launch_data is not None and launch_data != "":
        validate_launch_data(launch_data)
        encoded_launch_data = quote(launch_data, safe="")

    if join_mode == "share_link" and override_place_id is None and override_job_id is None:
        raw_share = _get_field(profile, "share_code", None)
        if not raw_share or not str(raw_share).strip():
            raise ValueError("share_code is required when join_mode is 'share_link'")
        code, link_type = parse_share_link_input(str(raw_share))
        return (
            f"roblox://navigation/share_links"
            f"?code={quote(code, safe='')}&type={quote(link_type, safe='')}"
        )

    if join_mode == "private_server_link":
        raw_ps = _get_field(profile, "private_server_code", None)
        if not raw_ps or not str(raw_ps).strip():
            raise ValueError(
                "private_server_code is required when join_mode is 'private_server_link'"
            )
        parsed_place, link_code = parse_private_server_input(str(raw_ps))
        if place_id <= 0 and parsed_place:
            place_id = parsed_place
        if place_id <= 0:
            raise ValueError("place_id must be a positive integer")
        params = [
            f"placeId={place_id}",
            f"linkCode={quote(link_code, safe='')}",
        ]
        if encoded_launch_data is not None:
            params.append(f"launchData={encoded_launch_data}")
        return f"roblox://experiences/start?{'&'.join(params)}"

    if place_id <= 0:
        raise ValueError(f"place_id must be a positive integer, got {place_id}")

    if join_mode == "job_id":
        job_id = (
            override_job_id
            if override_job_id is not None
            else _get_field(profile, "job_id", None)
        )
        if not job_id or not str(job_id).strip():
            raise ValueError("job_id is required when join_mode is 'job_id'")
        params = [
            f"placeId={place_id}",
            f"gameInstanceId={quote(str(job_id).strip(), safe='')}",
        ]
        if encoded_launch_data is not None:
            params.append(f"launchData={encoded_launch_data}")
        return f"roblox://experiences/start?{'&'.join(params)}"

    if join_mode in {"public", "auto_hop", "share_link"}:
        params = [f"placeId={place_id}"]
        if override_job_id and str(override_job_id).strip():
            params.append(f"gameInstanceId={quote(str(override_job_id).strip(), safe='')}")
        if encoded_launch_data is not None:
            params.append(f"launchData={encoded_launch_data}")
        return f"roblox://experiences/start?{'&'.join(params)}"

    raise ValueError(f"Unsupported join_mode: {join_mode!r}")


def build_ios_shortcut_links(
    profile: Any,
    *,
    override_job_id: Optional[str] = None,
    override_place_id: Optional[int] = None,
) -> dict[str, Optional[str]]:
    """Build iOS / Apple Shortcuts launch URIs and AppsFlyer universal link for *profile*."""
    direct_uri = build_roblox_uri(
        profile,
        override_job_id=override_job_id,
        override_place_id=override_place_id,
    )

    join_mode = _normalize_join_mode(_get_field(profile, "join_mode", "public"))
    raw_place_id = (
        override_place_id if override_place_id is not None else _get_field(profile, "place_id", 0)
    )
    place_id = int(raw_place_id) if raw_place_id is not None else 0

    launch_data = _get_field(profile, "launch_data", None)
    encoded_launch_data = (
        quote(launch_data, safe="") if (launch_data is not None and launch_data != "") else None
    )

    if join_mode == "share_link" and override_place_id is None and override_job_id is None:
        raw_share = _get_field(profile, "share_code", None)
        code, link_type = parse_share_link_input(str(raw_share))
        web_url = (
            f"https://www.roblox.com/share"
            f"?code={quote(code, safe='')}&type={quote(link_type, safe='')}"
        )
    else:
        params: list[str] = []
        if join_mode == "private_server_link":
            raw_ps = _get_field(profile, "private_server_code", None)
            parsed_place, link_code = parse_private_server_input(str(raw_ps))
            if place_id <= 0 and parsed_place:
                place_id = parsed_place
            params.append(f"placeId={place_id}")
            params.append(f"linkCode={quote(link_code, safe='')}")
        else:
            params.append(f"placeId={place_id}")
            effective_job_id = (
                override_job_id
                if override_job_id is not None
                else (_get_field(profile, "job_id", None) if join_mode == "job_id" else None)
            )
            if effective_job_id and str(effective_job_id).strip():
                params.append(f"gameInstanceId={quote(str(effective_job_id).strip(), safe='')}")
        if encoded_launch_data is not None:
            params.append(f"launchData={encoded_launch_data}")
        web_url = f"https://www.roblox.com/games/start?{'&'.join(params)}"

    legacy_uri: Optional[str] = f"robloxmobile://placeID={place_id}" if place_id > 0 else None
    universal_query = urlencode({"af_dp": direct_uri, "af_web_dp": web_url})
    universal_link = f"https://ro.blox.com/Ebh5?{universal_query}"

    return {
        "direct_uri": direct_uri,
        "legacy_uri": legacy_uri,
        "web_url": web_url,
        "universal_link": universal_link,
    }


def _validate_uri_safe(uri: str) -> str:
    if not isinstance(uri, str) or not uri.strip():
        raise ValueError("URI must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in uri):
        raise ValueError("URI must not contain whitespace or control characters")
    if not (uri.startswith("roblox://") or uri.startswith("robloxmobile://") or uri.startswith("https://")):
        raise ValueError(f"Unsupported URI scheme for launch: {uri!r}")
    return uri


def _validate_windowing_mode(windowing_mode: Optional[int]) -> Optional[int]:
    if windowing_mode is None:
        return None
    if isinstance(windowing_mode, bool) or not isinstance(windowing_mode, int):
        raise ValueError(
            f"windowing_mode must be an integer in 1..10, got {windowing_mode!r}"
        )
    if not (1 <= windowing_mode <= 10):
        raise ValueError(
            f"windowing_mode must be an integer in 1..10, got {windowing_mode}"
        )
    return int(windowing_mode)


def build_am_start_args(
    package_name: str,
    uri: Optional[str] = None,
    activity: Optional[str] = None,
    use_monkey: bool = False,
    windowing_mode: Optional[int] = None,
) -> list[str]:
    """Build a safe argument list for `am start` or `monkey` targeting a specific package."""
    pkg = validate_package_name(package_name)
    validated_windowing_mode = _validate_windowing_mode(windowing_mode)

    if use_monkey:
        return [
            "monkey",
            "-p",
            pkg,
            "-c",
            "android.intent.category.LAUNCHER",
            "1",
        ]

    component: Optional[str] = None
    if activity is not None and activity.strip():
        act = activity.strip()
        if not _ACTIVITY_RE.match(act):
            raise ValueError(f"Invalid Android activity name: {activity!r}")
        component = act if "/" in act else f"{pkg}/{act}"

    args = ["am", "start"]
    if validated_windowing_mode is not None:
        args.extend(["--windowingMode", str(validated_windowing_mode)])

    if uri is not None:
        safe_uri = _validate_uri_safe(uri)
        args.extend(["-a", "android.intent.action.VIEW", "-d", safe_uri])
        if component is not None:
            args.extend(["-n", component])
        else:
            args.extend(["-p", pkg])
        return args

    if component is not None:
        args.extend(["-n", component])
        return args

    args.extend(
        [
            "-a",
            "android.intent.action.MAIN",
            "-c",
            "android.intent.category.LAUNCHER",
            "-p",
            pkg,
        ]
    )
    return args


def escape_posix_double_quoted(value: str) -> str:
    """Escape special characters and `&` (`\\&`) for POSIX double-quoted shell strings."""
    out = value.replace("\\", "\\\\")
    out = out.replace('"', '\\"')
    out = out.replace("$", "\\$")
    out = out.replace("`", "\\`")
    out = out.replace("&", "\\&")
    return f'"{out}"'


def build_am_start_shell(
    package_name: str,
    uri: Optional[str] = None,
    activity: Optional[str] = None,
    use_monkey: bool = False,
    windowing_mode: Optional[int] = None,
) -> str:
    """Build a POSIX shell command string with double-quoted URI and escaped `\\&`."""
    args = build_am_start_args(
        package_name=package_name,
        uri=uri,
        activity=activity,
        use_monkey=use_monkey,
        windowing_mode=windowing_mode,
    )
    parts: list[str] = []
    for idx, token in enumerate(args):
        if idx > 0 and args[idx - 1] == "-d":
            parts.append(escape_posix_double_quoted(token))
        elif "&" in token or any(ch in token for ch in ' \t\n"\'$`();|<>'):
            parts.append(escape_posix_double_quoted(token))
        else:
            parts.append(token)
    return " ".join(parts)


def quote_posix_shell_args(args: Sequence[str]) -> str:
    """Join an argv sequence with strict POSIX single-quoting for `sh -c` wrappers."""
    return shlex.join(args)


class SequentialLaunchScheduler:
    """Enforces sequential stagger delays between multi-package Roblox launches."""

    def __init__(
        self,
        stagger_sec: float = 8.0,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if stagger_sec < 0:
            raise ValueError(f"stagger_sec must be >= 0, got {stagger_sec}")
        self._stagger_sec = float(stagger_sec)
        self._clock = clock
        self._sleeper = sleeper
        self._lock = threading.Lock()
        self._last_launch_at: Optional[float] = None
        self._last_launch_by_package: dict[str, float] = {}

    @property
    def stagger_sec(self) -> float:
        return self._stagger_sec

    @property
    def last_launch_at(self) -> Optional[float]:
        with self._lock:
            return self._last_launch_at

    def delay_needed(
        self,
        package_name: Optional[str] = None,
        now: Optional[float] = None,
    ) -> float:
        """Return seconds remaining until the next launch slot opens."""
        del package_name  # Global device-wide stagger protects CPU/RAM/thermal across all tabs.
        with self._lock:
            if self._last_launch_at is None or self._stagger_sec <= 0.0:
                return 0.0
            current = self._clock() if now is None else float(now)
            remaining = (self._last_launch_at + self._stagger_sec) - current
            return remaining if remaining > 0.0 else 0.0

    def wait_for_slot(self, package_name: Optional[str] = None) -> float:
        """Sleep if needed until stagger elapsed, record launch timestamp, and return waited seconds."""
        waited = 0.0
        with self._lock:
            if self._last_launch_at is not None and self._stagger_sec > 0.0:
                now = self._clock()
                remaining = (self._last_launch_at + self._stagger_sec) - now
                if remaining > 0.0:
                    self._sleeper(remaining)
                    waited = remaining
            recorded = self._clock()
            self._last_launch_at = recorded
            if package_name:
                self._last_launch_by_package[package_name] = recorded
        return waited

    def record_launch(
        self,
        package_name: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        """Record a launch timestamp manually without sleeping."""
        with self._lock:
            ts = self._clock() if timestamp is None else float(timestamp)
            self._last_launch_at = ts
            if package_name:
                self._last_launch_by_package[package_name] = ts

    def reset(self) -> None:
        """Clear launch history."""
        with self._lock:
            self._last_launch_at = None
            self._last_launch_by_package.clear()
