"""Deep-link URI builder, safe `am start` / `monkey` command builders, and stagger scheduler."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import math
import re
import shlex
import threading
import time
from typing import Any, Optional
from urllib.parse import ParseResult, parse_qs, quote, urlencode, urlparse

MAX_LAUNCH_DATA_BYTES = 200
DEFAULT_PROTOCOL_ACTIVITY = "com.roblox.client.ActivityProtocolLaunch"
DEFAULT_SPLASH_ACTIVITY = "com.roblox.client.startup.ActivitySplash"

_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_ACTIVITY_RE = re.compile(r"^[A-Za-z0-9_.$]+(?:/[A-Za-z0-9_.$]+)?$")
_SCHEMELESS_URL_RE = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d+)?(?:/|\?)")
_RELATIVE_URL_PREFIXES = ("/share", "/games", "/navigation/", "share?", "games/", "navigation/share_links")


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


def _parse_url_like(raw: str) -> Optional[ParseResult]:
    """Parse full, protocol-relative, scheme-less domain, or known relative Roblox URLs."""
    if "://" in raw:
        return urlparse(raw)
    if raw.startswith("//"):
        return urlparse(f"https:{raw}")
    if _SCHEMELESS_URL_RE.match(raw):
        return urlparse(f"https://{raw}")
    lower = raw.lower()
    if lower.startswith(_RELATIVE_URL_PREFIXES):
        path = raw if raw.startswith("/") else f"/{raw}"
        return urlparse(f"https://www.roblox.com{path}")
    return None


def _get_qs_first(qs: Mapping[str, list[str]], *keys: str) -> str:
    for key in keys:
        vals = qs.get(key)
        if vals:
            return vals[0].strip()
    wanted = {k.lower() for k in keys}
    for k, vals in qs.items():
        if k.lower() in wanted and vals:
            return vals[0].strip()
    return ""


def _has_qs_key(qs: Mapping[str, list[str]], *keys: str) -> bool:
    wanted = {k.lower() for k in keys}
    return any(k.lower() in wanted for k in qs)


def _extract_place_id_from_qs(qs: Mapping[str, list[str]]) -> Optional[int]:
    raw_pid = _get_qs_first(qs, "placeId", "placeID", "placeid")
    if raw_pid and raw_pid.isascii() and raw_pid.isdigit():
        val = int(raw_pid)
        return val if val > 0 else None
    return None


def _coerce_place_id(raw_place_id: Any) -> int:
    if raw_place_id is None:
        return 0
    if isinstance(raw_place_id, bool):
        raise ValueError(f"place_id must be an integer, got {raw_place_id!r}")
    if isinstance(raw_place_id, int):
        return raw_place_id
    if isinstance(raw_place_id, float):
        if not math.isfinite(raw_place_id) or not raw_place_id.is_integer():
            raise ValueError(f"place_id must be a finite integer, got {raw_place_id!r}")
        return int(raw_place_id)
    if isinstance(raw_place_id, str):
        cleaned = raw_place_id.strip()
        if not cleaned:
            return 0
        body = cleaned[1:] if cleaned[0] in "+-" else cleaned
        if not (body and body.isascii() and body.isdigit()):
            raise ValueError(f"place_id must be an integer, got {raw_place_id!r}")
        return int(cleaned)
    raise ValueError(f"place_id must be an integer, got {raw_place_id!r}")


def parse_private_server_input(raw_value: str) -> tuple[Optional[int], str]:
    """Extract `(optional_place_id, link_code)` from either a raw code, query fragment, or URL."""
    if not isinstance(raw_value, str):
        raise ValueError("private_server_code must be a string")
    raw = raw_value.strip()
    if not raw:
        raise ValueError("private_server_code must not be empty")
    parsed = _parse_url_like(raw)
    if parsed is not None:
        qs = parse_qs(parsed.query, keep_blank_values=True)
        code = _get_qs_first(qs, "privateServerLinkCode", "linkCode")
        if not code:
            raise ValueError(f"No privateServerLinkCode found in URL: {raw_value!r}")
        place_id: Optional[int] = None
        m = re.search(r"/games/(\d+)", parsed.path)
        if m:
            parsed_val = int(m.group(1))
            if parsed_val > 0:
                place_id = parsed_val
        if place_id is None:
            place_id = _extract_place_id_from_qs(qs)
        return place_id, code
    if "=" in raw:
        qs = parse_qs(raw.lstrip("?"), keep_blank_values=True)
        if _has_qs_key(qs, "privateServerLinkCode", "linkCode"):
            code = _get_qs_first(qs, "privateServerLinkCode", "linkCode")
            if not code:
                raise ValueError(f"No privateServerLinkCode found in input: {raw_value!r}")
            return _extract_place_id_from_qs(qs), code
    return None, raw


def parse_share_link_input(raw_value: str) -> tuple[str, str]:
    """Extract `(code, type)` from either a raw share code, query fragment, or `/share?code=...` URL."""
    if not isinstance(raw_value, str):
        raise ValueError("share_code must be a string")
    raw = raw_value.strip()
    if not raw:
        raise ValueError("share_code must not be empty")
    parsed = _parse_url_like(raw)
    if parsed is not None:
        qs = parse_qs(parsed.query, keep_blank_values=True)
        code = _get_qs_first(qs, "code")
        link_type = _get_qs_first(qs, "type") or "Server"
        if not code:
            raise ValueError(f"No share `code` found in URL: {raw_value!r}")
        return code, link_type
    if "=" in raw:
        qs = parse_qs(raw.lstrip("?"), keep_blank_values=True)
        if _has_qs_key(qs, "code"):
            code = _get_qs_first(qs, "code")
            if not code:
                raise ValueError(f"No share `code` found in input: {raw_value!r}")
            link_type = _get_qs_first(qs, "type") or "Server"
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
    place_id = _coerce_place_id(raw_place_id)

    launch_data = _get_field(profile, "launch_data", None)
    encoded_launch_data: Optional[str] = None
    if launch_data is not None and launch_data != "":
        validate_launch_data(launch_data)
        encoded_launch_data = quote(launch_data, safe="")

    effective_override_job = (
        str(override_job_id).strip() if override_job_id is not None else ""
    )
    has_override_job = bool(effective_override_job)

    if join_mode == "share_link" and override_place_id is None and not has_override_job:
        raw_share = _get_field(profile, "share_code", None)
        if not raw_share or not str(raw_share).strip():
            raise ValueError("share_code is required when join_mode is 'share_link'")
        code, link_type = parse_share_link_input(str(raw_share))
        params = [
            f"code={quote(code, safe='')}",
            f"type={quote(link_type, safe='')}",
        ]
        if encoded_launch_data is not None:
            params.append(f"launchData={encoded_launch_data}")
        return f"roblox://navigation/share_links?{'&'.join(params)}"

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
    place_id = _coerce_place_id(raw_place_id)

    launch_data = _get_field(profile, "launch_data", None)
    encoded_launch_data = (
        quote(launch_data, safe="") if (launch_data is not None and launch_data != "") else None
    )

    effective_override_job = (
        str(override_job_id).strip() if override_job_id is not None else ""
    )
    has_override_job = bool(effective_override_job)

    if join_mode == "share_link" and override_place_id is None and not has_override_job:
        raw_share = _get_field(profile, "share_code", None)
        code, link_type = parse_share_link_input(str(raw_share))
        share_params = [
            f"code={quote(code, safe='')}",
            f"type={quote(link_type, safe='')}",
        ]
        if encoded_launch_data is not None:
            share_params.append(f"launchData={encoded_launch_data}")
        web_url = f"https://www.roblox.com/share?{'&'.join(share_params)}"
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
    lower = uri.lower()
    matched_scheme: Optional[str] = None
    for scheme in ("roblox://", "robloxmobile://", "https://"):
        if lower.startswith(scheme):
            matched_scheme = scheme
            break
    if matched_scheme is None:
        raise ValueError(f"Unsupported URI scheme for launch: {uri!r}")
    if len(uri) <= len(matched_scheme):
        raise ValueError(f"URI missing target after scheme: {uri!r}")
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
    clear_task: bool = False,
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
    if activity is not None:
        if not isinstance(activity, str):
            raise ValueError(f"activity must be a string, got {activity!r}")
        act = activity.strip()
        if act:
            if not _ACTIVITY_RE.match(act):
                raise ValueError(f"Invalid Android activity name: {activity!r}")
            component = act if "/" in act else f"{pkg}/{act}"

    args = ["am", "start"]
    if validated_windowing_mode is not None:
        args.extend(["--windowingMode", str(validated_windowing_mode)])
    if clear_task:
        # AOSP Intent.parseCommandArgs rejects nonexistent `--activity-new-task`;
        # `am start` automatically ORs FLAG_ACTIVITY_NEW_TASK (0x10000000) with
        # `--activity-clear-task` (0x8000) -> flg=0x10008000 (verified on Android 10).
        args.append("--activity-clear-task")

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


_SHELL_QUOTE_TRIGGER_CHARS = frozenset(' \t\n"\'$`();|<>&*?[]~#\\!')


def escape_posix_double_quoted(value: str) -> str:
    """Escape characters special inside POSIX double quotes (`\\`, `"`, `$`, `` ` ``).

    Per POSIX.1-2017 §2.2.3, `&` is literal inside double quotes; prefixing it with
    `\\` would preserve a literal backslash and corrupt URI query parameters.
    """
    out = value.replace("\\", "\\\\")
    out = out.replace('"', '\\"')
    out = out.replace("$", "\\$")
    out = out.replace("`", "\\`")
    return f'"{out}"'


def build_am_start_shell(
    package_name: str,
    uri: Optional[str] = None,
    activity: Optional[str] = None,
    use_monkey: bool = False,
    windowing_mode: Optional[int] = None,
    clear_task: bool = False,
) -> str:
    """Build a POSIX shell command string with double-quoted URI (no spurious `\\&`)."""
    args = build_am_start_args(
        package_name=package_name,
        uri=uri,
        activity=activity,
        use_monkey=use_monkey,
        windowing_mode=windowing_mode,
        clear_task=clear_task,
    )
    parts: list[str] = []
    for idx, token in enumerate(args):
        if idx > 0 and args[idx - 1] == "-d":
            parts.append(escape_posix_double_quoted(token))
        elif any(ch in _SHELL_QUOTE_TRIGGER_CHARS for ch in token):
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
        if (
            isinstance(stagger_sec, bool)
            or not isinstance(stagger_sec, (int, float))
            or not math.isfinite(stagger_sec)
            or stagger_sec < 0
        ):
            raise ValueError(f"stagger_sec must be a finite number >= 0, got {stagger_sec!r}")
        self._stagger_sec = float(stagger_sec)
        self._clock = clock
        self._sleeper = sleeper
        self._lock = threading.Lock()
        self._last_launch_at: Optional[float] = None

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
        del package_name  # Global device-wide stagger protects CPU/RAM/thermal across all tabs.
        with self._lock:
            now = self._clock()
            if self._last_launch_at is not None and self._stagger_sec > 0.0:
                remaining = (self._last_launch_at + self._stagger_sec) - now
            else:
                remaining = 0.0
            if remaining > 0.0:
                assert self._last_launch_at is not None
                reserved = self._last_launch_at + self._stagger_sec
                self._last_launch_at = reserved
            else:
                self._last_launch_at = now
                return 0.0

        self._sleeper(remaining)
        with self._lock:
            recorded = self._clock()
            if self._last_launch_at is not None and recorded > self._last_launch_at:
                self._last_launch_at = recorded
        return remaining

    def record_launch(
        self,
        package_name: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        """Record a launch timestamp manually without sleeping."""
        del package_name
        with self._lock:
            ts = self._clock() if timestamp is None else float(timestamp)
            self._last_launch_at = ts

    def reset(self) -> None:
        """Clear launch history."""
        with self._lock:
            self._last_launch_at = None
