"""Command-line interface and ANSI TUI status renderer for Potato Rejoin."""

from __future__ import annotations

import argparse
from datetime import datetime
import importlib
import json
import logging
import os
from pathlib import Path
import re
import sys
from typing import TYPE_CHECKING, Any, Mapping, Optional, Sequence, TextIO

from . import __version__

if TYPE_CHECKING:
    from .backends import EnvironmentReport, PrivilegeBackend
    from .models import AccountProfile, BackendMode, JoinMode, PotatoConfig
    from .roblox_api import AuthClient
    from .server import PotatoDashboardServer

_MISSING = object()

_LAZY_ATTRS: dict[str, tuple[str, Optional[str]]] = {
    # stdlib modules loaded on demand
    "shutil": ("shutil", None),
    "signal": ("signal", None),
    "tempfile": ("tempfile", None),
    "threading": ("threading", None),
    "unicodedata": ("unicodedata", None),
    "webbrowser": ("webbrowser", None),
    # internal submodules
    "termux_menu": (".termux_menu", None),
    # backends
    "BackendUnavailableError": (".backends", "BackendUnavailableError"),
    "EnvironmentReport": (".backends", "EnvironmentReport"),
    "PrivilegeBackend": (".backends", "PrivilegeBackend"),
    "create_backend": (".backends", "create_backend"),
    "detect_environment": (".backends", "detect_environment"),
    # config
    "config_from_dict": (".config", "config_from_dict"),
    "config_to_dict": (".config", "config_to_dict"),
    "default_example_config": (".config", "default_example_config"),
    "load_config": (".config", "load_config"),
    "save_config": (".config", "save_config"),
    "validate_config": (".config", "validate_config"),
    # cookie_vault
    "NoValidBackupCookieError": (".cookie_vault", "NoValidBackupCookieError"),
    "RootRequiredError": (".cookie_vault", "RootRequiredError"),
    "batch_import_and_verify_cookies": (".cookie_vault", "batch_import_and_verify_cookies"),
    "extract_cookie": (".cookie_vault", "extract_cookie"),
    "fix_login_cookie": (".cookie_vault", "fix_login_cookie"),
    "inject_cookie": (".cookie_vault", "inject_cookie"),
    "load_cookies_from_file": (".cookie_vault", "load_cookies_from_file"),
    "logout_cookie": (".cookie_vault", "logout_cookie"),
    "mask_cookie": (".cookie_vault", "mask_cookie"),
    "parse_account_entry_line": (".cookie_vault", "parse_account_entry_line"),
    "rotate_backup_cookie": (".cookie_vault", "rotate_backup_cookie"),
    "sync_cookies_from_device_clones": (".cookie_vault", "sync_cookies_from_device_clones"),
    "validate_roblosecurity": (".cookie_vault", "validate_roblosecurity"),
    # engine
    "WatchdogEngine": (".engine", "WatchdogEngine"),
    "resolve_cookie_ref": (".engine", "resolve_cookie_ref"),
    # heartbeat
    "HeartbeatStore": (".heartbeat", "HeartbeatStore"),
    # launcher
    "build_am_start_args": (".launcher", "build_am_start_args"),
    "build_am_start_shell": (".launcher", "build_am_start_shell"),
    "build_ios_shortcut_links": (".launcher", "build_ios_shortcut_links"),
    "build_roblox_uri": (".launcher", "build_roblox_uri"),
    "parse_private_server_input": (".launcher", "parse_private_server_input"),
    "parse_share_link_input": (".launcher", "parse_share_link_input"),
    "validate_package_name": (".launcher", "validate_package_name"),
    # models
    "AccountProfile": (".models", "AccountProfile"),
    "BackendMode": (".models", "BackendMode"),
    "CheckMethod": (".models", "CheckMethod"),
    "JoinMode": (".models", "JoinMode"),
    "PotatoConfig": (".models", "PotatoConfig"),
    "to_serializable": (".models", "to_serializable"),
    # optimizer
    "apply_optimizer": (".optimizer", "apply_optimizer"),
    "get_android_id": (".optimizer", "get_android_id"),
    "restore_optimizer": (".optimizer", "restore_optimizer"),
    "set_android_id": (".optimizer", "set_android_id"),
    # roblox_api
    "AuthClient": (".roblox_api", "AuthClient"),
    "AuthInvalidError": (".roblox_api", "AuthInvalidError"),
    "GamesClient": (".roblox_api", "GamesClient"),
    "RobloxApiError": (".roblox_api", "RobloxApiError"),
    "ShareLinkResolver": (".roblox_api", "ShareLinkResolver"),
    # screen_detector
    "analyze_roblox_screen": (".screen_detector", "analyze_roblox_screen"),
    # server
    "PotatoDashboardServer": (".server", "PotatoDashboardServer"),
    # setup_wizard
    "EXECUTOR_PRESETS": (".setup_wizard", "EXECUTOR_PRESETS"),
    "auto_setup_config": (".setup_wizard", "auto_setup_config"),
    "default_bridge_source_path": (".setup_wizard", "default_bridge_source_path"),
    "deploy_lua_bridge": (".setup_wizard", "deploy_lua_bridge"),
    "discover_executor_paths": (".setup_wizard", "discover_executor_paths"),
    "read_bridge_template_text": (".setup_wizard", "read_bridge_template_text"),
    "render_customized_bridge_luau": (".setup_wizard", "render_customized_bridge_luau"),
}


def __getattr__(name: str) -> Any:
    spec = _LAZY_ATTRS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_path, attr_name = spec
    mod = (
        importlib.import_module(mod_path, __package__)
        if mod_path.startswith(".")
        else importlib.import_module(mod_path)
    )
    val = mod if attr_name is None else getattr(mod, attr_name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_ATTRS) | set(__all__))


def _lazy(name: str) -> Any:
    """Resolve a lazily imported symbol while respecting `mock.patch` on `cli.*`."""
    val = globals().get(name, _MISSING)
    if val is not _MISSING:
        return val
    return __getattr__(name)


_PASTE_PREFIX_SEQUENCES = ("\x1b[200~", "^[[200~")
_PASTE_SUFFIX_SEQUENCES = ("\x1b[201~", "^[[201~")
_CSI_SEQ_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _sanitize_terminal_paste_input(raw: str) -> str:
    """Strip bracketed-paste wrappers, ANSI CSI control sequences, BOM, and stray trailing `~`."""
    text = raw
    has_paste_prefix = any(seq in text for seq in _PASTE_PREFIX_SEQUENCES)
    has_paste_suffix = any(seq in text for seq in _PASTE_SUFFIX_SEQUENCES)
    for seq in (*_PASTE_PREFIX_SEQUENCES, *_PASTE_SUFFIX_SEQUENCES):
        text = text.replace(seq, "")
    if "\x1b[" in text:
        text = _CSI_SEQ_RE.sub("", text)
    text = text.strip().lstrip("\ufeff").strip()
    if has_paste_prefix and text.endswith("~"):
        if len(text) > 1 or not has_paste_suffix:
            text = text[:-1].strip()
    return text


LOGGER = logging.getLogger("potato_rejoin.cli")


def _classify_roblox_package(pkg: str) -> str:
    if pkg == "com.roblox.client":
        return "Global"
    if pkg == "com.roblox.client.vnggames":
        return "VNG"
    if "delt" in pkg.lower():
        return "Delta Clone"
    return "Clone/Mod"


def _fmt_duration(sec: Optional[float]) -> str:
    if sec is None:
        return "-"
    total = max(0, int(sec))
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return f"{h}h{m:02d}m{s:02d}s"
    if m > 0:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def _truncate_cell(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _collapse_ws(value: Any, default: str = "") -> str:
    text = " ".join(str(value).split())
    return text if text else default


def _format_http_endpoint(raw_host: Optional[str], port: int) -> str:
    host = str(raw_host or "").strip()
    if host in ("", "0.0.0.0", "::", "[::]"):
        host = "127.0.0.1"
    elif ":" in host and not (host.startswith("[") and host.endswith("]")):
        host = f"[{host}]"
    return f"http://{host}:{port}"


def _state_color_code(state: str, halted: bool, paused: bool) -> str:
    if halted or state in ("halted", "error"):
        return "\x1b[31m"  # red
    if paused or state == "paused":
        return "\x1b[90m"  # bright black / dim
    if state in ("rejoining", "launching", "cooldown"):
        return "\x1b[33m"  # yellow
    if state in ("running", "healthy"):
        return "\x1b[32m"  # green
    if state in ("awaiting_hb", "starting"):
        return "\x1b[36m"  # cyan
    return "\x1b[36m"      # cyan


def _probe_terminal_columns_fallback() -> Optional[int]:
    """Probe `os.get_terminal_size` across stdio streams and POSIX `/dev/tty`."""
    for stream in (sys.stdout, sys.stderr, sys.stdin):
        if stream is None:
            continue
        try:
            fd = stream.fileno()
            cols = os.get_terminal_size(fd).columns
            if cols > 0:
                return int(cols)
        except Exception:
            continue
    if os.name == "posix":
        tty_fd: Optional[int] = None
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOCTTY", 0)
            tty_fd = os.open("/dev/tty", flags)
            cols = os.get_terminal_size(tty_fd).columns
            if cols > 0:
                return int(cols)
        except Exception:
            pass
        finally:
            if tty_fd is not None:
                try:
                    os.close(tty_fd)
                except OSError:
                    pass
    return None


def _get_tui_columns(default: int = 120) -> int:
    raw = os.environ.get("POTATO_TUI_WIDTH")
    if raw is not None and str(raw).strip():
        try:
            parsed = int(str(raw).strip())
            if parsed > 0:
                return max(24, min(parsed, 400))
        except ValueError:
            pass
    try:
        cols = _lazy("shutil").get_terminal_size((-1, -1)).columns
        if cols > 0:
            return max(24, int(cols))
    except Exception:
        pass
    probed = _probe_terminal_columns_fallback()
    if probed is not None and probed > 0:
        return max(24, probed)
    return default


def _parse_system_ram_percent(snapshot: Mapping[str, Any]) -> Optional[float]:
    raw = snapshot.get("system_ram_percent")
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if val != val or val == float("inf") or val == float("-inf") or val < 0.0:
        return None
    return val


def _parse_system_cpu_percent(snapshot: Mapping[str, Any]) -> Optional[float]:
    raw = snapshot.get("system_cpu_percent")
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if val != val or val == float("inf") or val == float("-inf"):
        return None
    if val < 0.0:
        return 0.0
    if val > 100.0:
        return 100.0
    return val


def _format_shouko_username(
    username: Any,
    *,
    user_id: Any = None,
    fallback: str = "-",
) -> str:
    """Return full unmasked public Roblox username, or ``uid:<id>`` fallback."""
    if isinstance(username, str):
        cleaned = " ".join(username.split())
        if cleaned:
            upper = cleaned.upper()
            if "WARNING:-DO-NOT-SHARE" not in upper and ".ROBLOSECURITY" not in upper:
                return cleaned
    if isinstance(user_id, int) and not isinstance(user_id, bool) and user_id > 0:
        return f"uid:{user_id}"
    return fallback


def _normalize_shouko_error_code(error_code: Any) -> Optional[str]:
    if error_code is None or isinstance(error_code, bool):
        return None
    if isinstance(error_code, int):
        return str(error_code)
    if isinstance(error_code, float):
        if error_code != error_code or error_code == float("inf") or error_code == float("-inf"):
            return None
        return str(int(error_code)) if error_code.is_integer() else f"{error_code:g}"
    cleaned = " ".join(str(error_code).split())
    return cleaned or None


def _format_shouko_status_label(
    state: Any,
    *,
    paused: bool = False,
    halted: bool = False,
    error_code: Any = None,
) -> str:
    """Format an account watchdog state into a crisp Shouko Status Box label."""
    if hasattr(state, "value") and isinstance(state.value, str):
        state = state.value
    raw_state = " ".join(str(state or "").split())
    norm = raw_state.lower()
    code_str = _normalize_shouko_error_code(error_code)

    if halted or norm == "halted":
        if code_str is not None:
            cand = f"Halt E{code_str}"
            if len(cand) <= 12:
                return cand
        return "Halted"
    if paused or norm == "paused":
        return "Paused"
    if norm == "disabled":
        return "Disabled"
    if norm in ("", "starting", "unknown", "init", "initializing"):
        return "Initializing"
    if norm == "launching":
        return "Launching"
    if norm == "awaiting_hb":
        return "Awaiting HB"
    if norm in ("running", "healthy"):
        return "Running"
    if norm == "rejoining":
        return "Rejoining"
    if norm == "cooldown":
        return "Cooldown"
    if norm == "error":
        return f"Error {code_str}" if code_str is not None else "Error"
    return raw_state.replace("_", " ").title()


def _shouko_status_color(label: str) -> str:
    low = label.lower()
    if low in ("initializing", "launching", "awaiting hb"):
        return "\x1b[36m"  # cyan
    if low == "running":
        return "\x1b[32m"  # green
    if low in ("rejoining", "cooldown"):
        return "\x1b[33m"  # yellow
    if low.startswith("error") or low == "halted" or low.startswith("halt "):
        return "\x1b[31m"  # red
    if low in ("paused", "disabled"):
        return "\x1b[2m"   # dim
    return "\x1b[36m"      # cyan


def _format_shouko_check_method(raw: Any) -> str:
    if raw is None or isinstance(raw, bool):
        return "hybrid"
    if hasattr(raw, "value") and isinstance(raw.value, str):
        raw = raw.value
    cleaned = " ".join(str(raw).split()).lower()
    if not cleaned:
        return "hybrid"
    if cleaned in ("heartbeat", "heartbeat_process"):
        return "executor"
    if cleaned in ("presence", "presence_process"):
        return "presence"
    if cleaned in ("screen", "screen_process"):
        return "screen"
    return cleaned


def _format_shouko_check_ui_time(raw: Any) -> str:
    if raw is None or isinstance(raw, bool):
        return "-"
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return "-"
    if val != val or val == float("inf") or val == float("-inf") or val < 0.0:
        return "-"
    if val.is_integer():
        return str(int(val))
    return f"{val:.1f}"


def _is_shouko_flag_enabled(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "enable", "enabled")
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (
            value != value or value == float("inf") or value == float("-inf")
        ):
            return False
        return value != 0
    return False


def _format_kv_ansi_line(
    label: str,
    value: str,
    *,
    label_color: str,
    value_color: str,
    width: int,
    reset: str = "\x1b[0m",
) -> str:
    full = f"{label}{value}"
    if len(full) <= width:
        return f"{label_color}{label}{value_color}{value}{reset}"
    clipped = _truncate_cell(full, width)
    if len(clipped) <= len(label):
        return f"{label_color}{clipped}{reset}"
    return f"{label_color}{label}{value_color}{clipped[len(label):]}{reset}"


def _compute_shouko_box_layout(box_width: int) -> tuple[int, int, int, int]:
    """Return ``(w_pkg, w_user, w_stat, pad)`` fitting ``box_width`` exactly."""
    if box_width < 34:
        pad = 0
        inner = max(3, box_width - 4)
        w_pkg = (inner * 10) // 34
        w_user = (inner * 12) // 34
        w_stat = (inner * 12) // 34
        rem = inner - (w_pkg + w_user + w_stat)
        if rem > 0:
            w_user += 1
            rem -= 1
        if rem > 0:
            w_stat += 1
            rem -= 1
        if rem > 0:
            w_pkg += rem
        return (w_pkg, w_user, w_stat, pad)

    pad = 1
    inner = box_width - 10
    if box_width <= 44:
        w_pkg = (inner * 10) // 34
        w_user = (inner * 12) // 34
        w_stat = (inner * 12) // 34
        rem = inner - (w_pkg + w_user + w_stat)
        if rem > 0:
            w_user += 1
            rem -= 1
        if rem > 0:
            w_stat += 1
            rem -= 1
        if rem > 0:
            w_pkg += rem
        return (w_pkg, w_user, w_stat, pad)

    # Above 44 cols, grow Username to 20 first so full Roblox usernames fit untruncated (cols >= 52).
    w_pkg, w_user, w_stat = 10, 12, 12
    extra = inner - 34

    add_user = min(extra, 20 - w_user)
    w_user += add_user
    extra -= add_user

    add_pkg = min(extra, 26 - w_pkg)
    w_pkg += add_pkg
    extra -= add_pkg

    add_stat = min(extra, 16 - w_stat)
    w_stat += add_stat
    extra -= add_stat

    if extra > 0:
        ex_pkg = (extra * 50) // 100
        ex_user = (extra * 35) // 100
        ex_stat = (extra * 15) // 100
        rem = extra - (ex_pkg + ex_user + ex_stat)
        if rem > 0:
            ex_pkg += 1
            rem -= 1
        if rem > 0:
            ex_user += 1
            rem -= 1
        if rem > 0:
            ex_stat += rem
        w_pkg += ex_pkg
        w_user += ex_user
        w_stat += ex_stat

    return (w_pkg, w_user, w_stat, pad)


def _format_unmatched_error_warning(raw: Any) -> Optional[str]:
    """Summarize ``snapshot['unmatched_error_events']`` as a single-line warning text."""
    if not raw or isinstance(raw, bool):
        return None
    codes: list[str] = []

    def _add_code(val: Any) -> None:
        if val is None or isinstance(val, bool):
            return
        if isinstance(val, (int, float)):
            fval = float(val)
            if fval != fval or fval == float("inf") or fval == float("-inf"):
                return
            tag = f"E{int(fval)}"
        else:
            cleaned = " ".join(str(val).split())
            if not cleaned:
                return
            tag = cleaned if cleaned.startswith("E") else f"E{cleaned}"
        if tag not in codes and len(codes) < 3:
            codes.append(tag)

    total = 0
    if isinstance(raw, int):
        total = raw
    elif isinstance(raw, Mapping):
        raw_cnt = raw.get("count")
        if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool):
            total = raw_cnt
        else:
            int_sum = sum(
                v for v in raw.values() if isinstance(v, int) and not isinstance(v, bool) and v > 0
            )
            total = int_sum if int_sum > 0 else len(raw)
        for c_key in ("error_code", "errorCode"):
            _add_code(raw.get(c_key))
        raw_codes = raw.get("codes") or raw.get("error_codes")
        if isinstance(raw_codes, (list, tuple, set)):
            for c_val in raw_codes:
                _add_code(c_val)
        raw_items = raw.get("events") or raw.get("buckets") or raw.get("items")
        if isinstance(raw_items, (list, tuple)):
            for item in raw_items:
                if isinstance(item, Mapping):
                    c_val = item.get("error_code")
                    if c_val is None:
                        c_val = item.get("errorCode")
                    _add_code(c_val)
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, Mapping):
                cnt = item.get("count")
                total += cnt if (isinstance(cnt, int) and not isinstance(cnt, bool) and cnt > 0) else 1
                c_val = item.get("error_code")
                if c_val is None:
                    c_val = item.get("errorCode")
                _add_code(c_val)
                item_codes = item.get("error_codes") or item.get("codes")
                if isinstance(item_codes, (list, tuple, set)):
                    for ic in item_codes:
                        _add_code(ic)
            else:
                total += 1
    else:
        one_line = " ".join(str(raw).split())
        if not one_line:
            return None
        return f"Unbound error: {one_line}"

    if total <= 0:
        return None
    code_part = f" ({','.join(codes)})" if codes else ""
    return f"{total} unbound error(s){code_part}: bind user_id/cookie"


_VALID_TUI_STYLES: tuple[str, ...] = ("auto", "shouko", "wide")


def _resolve_tui_style(tui_style: Optional[str]) -> str:
    """Resolve effective TUI style from explicit arg or ``POTATO_TUI_STYLE`` env var."""
    raw = os.environ.get("POTATO_TUI_STYLE", "auto") if tui_style is None else str(tui_style)
    cleaned = raw.strip().lower()
    if cleaned in _VALID_TUI_STYLES:
        return cleaned
    return "auto"


def _render_compact_shouko_tui(
    snapshot: Mapping[str, Any],
    *,
    cols: int,
    ram_pct: Optional[float],
    dashboard_url: Optional[str],
    now_str: str,
    cpu_pct: Optional[float] = None,
) -> str:
    """Render compact Shouko 3-column Status Box fitting strictly within ``cols`` columns."""
    _ = now_str
    reset = "\x1b[0m"
    bold = "\x1b[1m"
    green = "\x1b[32m"
    cyan = "\x1b[36m"
    yellow = "\x1b[33m"
    dim = "\x1b[2m"

    uptime = _fmt_duration(snapshot.get("uptime_sec"))
    tick_count = snapshot.get("tick_count", 0)
    summary = snapshot.get("summary") or {}
    accounts = snapshot.get("accounts") or []
    events = snapshot.get("events") or []
    unmatched = snapshot.get("unmatched_heartbeats") or []
    unmatched_err_msg = _format_unmatched_error_warning(snapshot.get("unmatched_error_events"))

    box_width = max(24, min(cols, 96))
    inner_box = box_width - 2

    method_label = _format_shouko_check_method(snapshot.get("check_method"))
    chg_acc_on = _is_shouko_flag_enabled(snapshot.get("auto_rotate_cookie"))
    chg_custom_on = _is_shouko_flag_enabled(snapshot.get("has_custom_backup_cookies"))
    check_ui_str = _format_shouko_check_ui_time(snapshot.get("check_ui_time_sec"))
    auto_guard_on = _is_shouko_flag_enabled(snapshot.get("auto_guard"))

    out: list[str] = [
        f"{green}{_truncate_cell(f'Check {method_label} method', box_width)}{reset}",
        _format_kv_ansi_line(
            "Change accounts: ",
            "Enable" if chg_acc_on else "Disable",
            label_color=green,
            value_color=green if chg_acc_on else yellow,
            width=box_width,
            reset=reset,
        ),
        _format_kv_ansi_line(
            "Change accounts custom: ",
            "Enable" if chg_custom_on else "Disable",
            label_color=green,
            value_color=green if chg_custom_on else yellow,
            width=box_width,
            reset=reset,
        ),
        _format_kv_ansi_line(
            "Check UI time: ",
            check_ui_str,
            label_color=green,
            value_color=yellow,
            width=box_width,
            reset=reset,
        ),
        _format_kv_ansi_line(
            "Auto guard: ",
            "Enable" if auto_guard_on else "Disable",
            label_color=green,
            value_color=green if auto_guard_on else yellow,
            width=box_width,
            reset=reset,
        ),
    ]

    top_border = "+" + "-" * inner_box + "+"
    cpu_text = f"{cpu_pct:.1f}%" if cpu_pct is not None else "-"
    ram_text = f"{ram_pct:.2f}%" if ram_pct is not None else "-"
    telemetry = f"CPU: {cpu_text} | RAM: {ram_text}"
    if len(telemetry) > inner_box:
        telemetry = f"CPU:{cpu_text}|RAM:{ram_text}"
    telemetry_cell = _truncate_cell(telemetry, inner_box).center(inner_box)

    w_pkg, w_user, w_stat, pad = _compute_shouko_box_layout(box_width)
    sp = " " * pad
    col_border = (
        "+"
        + "-" * (w_pkg + pad * 2)
        + "+"
        + "-" * (w_user + pad * 2)
        + "+"
        + "-" * (w_stat + pad * 2)
        + "+"
    )
    h_pkg = _truncate_cell("Package" if w_pkg >= 7 else "Pkg", w_pkg).ljust(w_pkg)
    h_user = _truncate_cell("Username" if w_user >= 8 else "User", w_user).ljust(w_user)
    h_stat = _truncate_cell("Status" if w_stat >= 6 else "Stat", w_stat).ljust(w_stat)

    out.append(top_border)
    out.append(f"|{telemetry_cell}|")
    out.append(col_border)
    out.append(f"|{sp}{bold}{h_pkg}{reset}{sp}|{sp}{bold}{h_user}{reset}{sp}|{sp}{bold}{h_stat}{reset}{sp}|")
    out.append(col_border)

    if not accounts:
        empty_cell = _truncate_cell("(no accounts)", inner_box).center(inner_box)
        out.append(f"|{dim}{empty_cell}{reset}|")
        out.append(top_border)
    else:
        for acc in accounts:
            pkg_raw = " ".join(str(acc.get("package_name") or acc.get("account_id") or "-").split()) or "-"
            user_raw = _format_shouko_username(acc.get("username"), user_id=acc.get("user_id"))
            stat_raw = _format_shouko_status_label(
                acc.get("state"),
                paused=bool(acc.get("paused")),
                halted=bool(acc.get("halted")),
                error_code=acc.get("last_error_code"),
            )
            stat_color = _shouko_status_color(stat_raw)
            pkg_cell = _truncate_cell(pkg_raw, w_pkg).ljust(w_pkg)
            user_cell = _truncate_cell(user_raw, w_user).ljust(w_user)
            stat_cell = _truncate_cell(stat_raw, w_stat).ljust(w_stat)
            out.append(
                f"|{sp}{pkg_cell}{sp}|{sp}{user_cell}{sp}|{sp}{stat_color}{stat_cell}{reset}{sp}|"
            )
        out.append(col_border)

    if dashboard_url:
        dash_clean = " ".join(str(dashboard_url).split())
        if dash_clean:
            dash_plain = _truncate_cell(f"Web: {dash_clean}", box_width)
            out.append(f"{cyan}{dash_plain}{reset}")

    sum_total_rejoins = 0
    for acc in accounts:
        if not isinstance(acc, Mapping):
            continue
        raw_rj = acc.get("total_rejoins")
        if raw_rj is None or isinstance(raw_rj, bool):
            continue
        try:
            rj_val = raw_rj if isinstance(raw_rj, int) else int(float(raw_rj))
        except (TypeError, ValueError, OverflowError):
            continue
        if rj_val > 0:
            sum_total_rejoins += rj_val
    rj_part = f" rj={sum_total_rejoins}" if sum_total_rejoins > 0 else ""

    meta_plain = _truncate_cell(
        f"t={tick_count} up={uptime} "
        f"ok={summary.get('healthy', 0)}/{summary.get('total_accounts', len(accounts))}{rj_part}",
        box_width,
    )
    out.append(f"{dim}{meta_plain}{reset}")

    if unmatched:
        ub_plain = _truncate_cell(
            f"? {len(unmatched)} unbound heartbeat(s): set user_id/cookie",
            box_width,
        )
        out.append(f"{dim}{ub_plain}{reset}")

    if unmatched_err_msg:
        ue_plain = _truncate_cell(f"! {unmatched_err_msg}", box_width)
        out.append(f"{dim}{yellow}{ue_plain}{reset}")

    if events:
        for ev in events[:2]:
            who = " ".join(str(ev.get("account_id") or ev.get("package_name") or "-").split()) or "-"
            msg = " ".join(str(ev.get("message") or ev.get("kind") or "").split())
            ev_plain = _truncate_cell(f"! {who}: {msg}", box_width)
            out.append(f"{dim}{ev_plain}{reset}")

    hint_plain = _truncate_cell("Ctrl+C: stop cleanly & restore.", box_width)
    out.append(f"{dim}{hint_plain}{reset}")
    margin = max(0, (cols - box_width) // 2)
    if margin > 0:
        left_pad = " " * margin
        out = [f"{left_pad}{line}" for line in out]
    return "\x1b[H" + "\x1b[K\n".join(out) + "\x1b[K\x1b[J"


def render_tui_snapshot(
    snapshot: Mapping[str, Any],
    *,
    dashboard_url: Optional[str] = None,
    use_ansi: bool = True,
    tui_style: Optional[str] = None,
) -> str:
    """Format a live status snapshot as an ANSI TUI view or plain structured text."""
    tool_name = str(snapshot.get("tool_name") or "Potato Rejoin")
    backend_mode = str(snapshot.get("backend_mode") or "unknown")
    uptime = _fmt_duration(snapshot.get("uptime_sec"))
    tick_count = snapshot.get("tick_count", 0)
    summary = snapshot.get("summary") or {}
    accounts = snapshot.get("accounts") or []
    events = snapshot.get("events") or []
    unmatched = snapshot.get("unmatched_heartbeats") or []
    unmatched_err_msg = _format_unmatched_error_warning(snapshot.get("unmatched_error_events"))
    cpu_pct = _parse_system_cpu_percent(snapshot)
    ram_pct = _parse_system_ram_percent(snapshot)

    now_str = datetime.now().strftime("%H:%M:%S")

    if not use_ansi:
        cpu_plain = f" | Host CPU: {cpu_pct:.1f}%" if cpu_pct is not None else ""
        ram_plain = f" | Host RAM: {ram_pct:.2f}%" if ram_pct is not None else ""
        lines: list[str] = [
            (
                f"[{now_str}] {tool_name} | backend={backend_mode} | tick={tick_count} | "
                f"uptime={uptime}{cpu_plain}{ram_plain} | accounts={summary.get('total_accounts', len(accounts))} "
                f"(healthy={summary.get('healthy', 0)}, rejoining={summary.get('rejoining', 0)}, "
                f"paused={summary.get('paused', 0)}, halted={summary.get('halted', 0)})"
                + (f" | dashboard={dashboard_url}" if dashboard_url else "")
            )
        ]
        for acc in accounts:
            age = _fmt_duration(acc.get("heartbeat_age_sec"))
            cpu = f"{acc['cpu_percent']:.1f}%" if acc.get("cpu_percent") is not None else "-"
            pss = f"{round(acc['memory_pss_kb'] / 1024)}MB" if acc.get("memory_pss_kb") else "-"
            fps = f"{acc['fps']:.1f}" if acc.get("fps") is not None else "-"
            err = ""
            if acc.get("last_error_code") is not None or acc.get("last_error_message"):
                err = f" err=[{acc.get('last_error_code')}] {acc.get('last_error_message') or ''}"
            lines.append(
                f"  - {acc.get('account_id')} ({acc.get('package_name')}): "
                f"state={acc.get('state')} pid={acc.get('pid') or '-'} "
                f"cpu={cpu} ram={pss} fps={fps} hb_age={age} "
                f"rejoins={acc.get('rejoins_last_hour', 0)}/h({acc.get('total_rejoins', 0)}){err}"
            )
        if unmatched_err_msg:
            lines.append(f"  [WARN] {unmatched_err_msg}")
        return "\n".join(lines)

    resolved_style = _resolve_tui_style(tui_style)
    cols = _get_tui_columns()
    if resolved_style == "shouko" or (resolved_style == "auto" and cols < 120):
        return _render_compact_shouko_tui(
            snapshot,
            cols=cols,
            ram_pct=ram_pct,
            cpu_pct=cpu_pct,
            dashboard_url=dashboard_url,
            now_str=now_str,
        )

    reset = "\x1b[0m"
    bold = "\x1b[1m"
    cyan = "\x1b[36m"
    yellow = "\x1b[33m"
    dim = "\x1b[2m"

    detail_width = max(15, min(40, cols - 104))
    table_width = min(cols, 104 + detail_width)
    divider = "-" * table_width
    cpu_part = f"  Host CPU: {cpu_pct:.1f}%" if cpu_pct is not None else ""
    ram_part = f"  Host RAM: {ram_pct:.2f}%" if ram_pct is not None else ""
    tool_name_clean = _collapse_ws(tool_name, "Potato Rejoin")
    backend_clean = _collapse_ws(backend_mode, "unknown")
    title_plain = _truncate_cell(f"=== {tool_name_clean} v{__version__} ===", cols)
    meta_raw = f"[{now_str}] backend={backend_clean} tick={tick_count} uptime={uptime}{cpu_part}{ram_part}"
    meta_budget = cols - len(title_plain) - 2
    if meta_budget >= 8:
        meta_plain = _truncate_cell(meta_raw, meta_budget)
        title_line = f"{bold}{cyan}{title_plain}{reset}  {dim}{meta_plain}{reset}"
    else:
        title_line = f"{bold}{cyan}{title_plain}{reset}"

    out: list[str] = [title_line]
    if dashboard_url:
        dash_clean = _collapse_ws(dashboard_url)
        if dash_clean:
            dash_label = "Dashboard: "
            dash_val = _truncate_cell(dash_clean, max(1, cols - len(dash_label)))
            out.append(f"{dash_label}{cyan}{dash_val}{reset}")
    out.append(
        _truncate_cell(
            f"Summary: total={summary.get('total_accounts', len(accounts))} | "
            f"healthy={summary.get('healthy', 0)} | "
            f"rejoining={summary.get('rejoining', 0)} | "
            f"paused={summary.get('paused', 0)} | "
            f"halted={summary.get('halted', 0)}",
            cols,
        )
    )
    out.append(divider)
    out.append(
        _truncate_cell(
            f"{'ID':<14} {'PACKAGE':<26} {'STATE':<11} {'PID':<7} {'CPU':<7} "
            f"{'RAM':<7} {'FPS':<6} {'HB AGE':<8} {'RJ 1H/TOT':<9} {'LAST ACTION/ERR'}",
            table_width,
        )
    )
    out.append(divider)

    for acc in accounts:
        state = _collapse_ws(acc.get("state") or "unknown", "unknown")
        color = _state_color_code(state, bool(acc.get("halted")), bool(acc.get("paused")))
        pid_str = _truncate_cell(_collapse_ws(acc.get("pid") if acc.get("pid") is not None else "-", "-"), 7)
        cpu_str = _truncate_cell(
            f"{acc['cpu_percent']:.1f}%" if acc.get("cpu_percent") is not None else "-",
            7,
        )
        ram_str = _truncate_cell(
            f"{round(acc['memory_pss_kb'] / 1024)}M" if acc.get("memory_pss_kb") else "-",
            7,
        )
        fps_str = _truncate_cell(
            f"{acc['fps']:.0f}" if acc.get("fps") is not None else "-",
            6,
        )
        hb_str = _truncate_cell(_fmt_duration(acc.get("heartbeat_age_sec")), 8)
        rj_str = _truncate_cell(
            f"{acc.get('rejoins_last_hour', 0)}/{acc.get('total_rejoins', 0)}",
            9,
        )
        detail_msg = (
            _collapse_ws(acc.get("halt_reason") or "")
            or _collapse_ws(acc.get("last_error_message") or "")
            or _collapse_ws(acc.get("last_action") or "")
            or "-"
        )
        if acc.get("last_error_code") is not None:
            detail = _collapse_ws(f"E{acc['last_error_code']} {detail_msg}", "-")
        else:
            detail = detail_msg

        acc_id_str = _collapse_ws(acc.get("account_id") if acc.get("account_id") is not None else "-", "-")
        pkg_name_str = _collapse_ws(acc.get("package_name") if acc.get("package_name") is not None else "-", "-")
        row_prefix = (
            f"{_truncate_cell(acc_id_str, 14):<14} "
            f"{_truncate_cell(pkg_name_str, 26):<26} "
        )
        row_state = f"{_truncate_cell(state, 11):<11}"
        row_suffix = (
            f" {pid_str:<7} {cpu_str:<7} {ram_str:<7} {fps_str:<6} {hb_str:<8} {rj_str:<9} "
            f"{_truncate_cell(detail, detail_width)}"
        )
        row_plain = f"{row_prefix}{row_state}{row_suffix}"
        if len(row_plain) <= table_width:
            out.append(f"{row_prefix}{color}{row_state}{reset}{row_suffix}")
        else:
            clipped = _truncate_cell(row_plain, table_width)
            p_end = len(row_prefix)
            s_end = p_end + len(row_state)
            if len(clipped) <= p_end:
                out.append(clipped)
            elif len(clipped) <= s_end:
                out.append(f"{clipped[:p_end]}{color}{clipped[p_end:]}{reset}")
            else:
                out.append(
                    f"{clipped[:p_end]}{color}{clipped[p_end:s_end]}{reset}{clipped[s_end:]}"
                )

    if unmatched:
        out.append(
            f"{dim}"
            + _truncate_cell(
                f"Note: {len(unmatched)} unmatched workspace heartbeat(s) — set user_id/username or sync cookies.",
                cols,
            )
            + f"{reset}"
        )

    if unmatched_err_msg:
        out.append(
            f"{dim}{yellow}"
            + _truncate_cell(f"WARN: {_collapse_ws(unmatched_err_msg)}", cols)
            + f"{reset}"
        )

    if events:
        out.append(divider)
        out.append(f"{bold}Recent Events:{reset}")
        for ev in events[:5]:
            code_part = f" [code={_collapse_ws(ev['error_code'])}]" if ev.get("error_code") is not None else ""
            ev_who = _collapse_ws(ev.get("account_id") or ev.get("package_name") or "-", "-")
            ev_kind = _collapse_ws(ev.get("kind"))
            ev_msg = _collapse_ws(ev.get("message") or "")
            ev_line = f"  - {ev_who} ({ev_kind}){code_part}: {ev_msg}"
            out.append(_truncate_cell(ev_line, cols))

    out.append("")
    footer_plain = _truncate_cell(
        "Press Ctrl+C to stop cleanly and restore display/wakelock.",
        cols,
    )
    out.append(f"{dim}{footer_plain}{reset}")
    return "\x1b[H" + "\x1b[K\n".join(out) + "\x1b[K\x1b[J"


def _enable_windows_ansi(stream: TextIO) -> bool:
    if not getattr(stream, "isatty", lambda: False)():
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
            return True
    except Exception:
        pass
    return False


def _format_doctor_report(
    report: EnvironmentReport,
    packages: Sequence[str],
    pkg_error: Optional[str] = None,
) -> str:
    lines = [
        f"Potato Rejoin Doctor (v{__version__})",
        "=" * 46,
        f"OS / Arch        : {report.platform_system} ({report.machine})",
        f"Android detected : {'Yes' if report.is_android else 'No'}",
        f"Termux detected  : {'Yes' if report.is_termux else 'No'}"
        + (f" (PREFIX={report.termux_prefix})" if report.termux_prefix else ""),
    ]
    if report.termux_apk_release:
        lines.append(f"Termux release   : {report.termux_apk_release}")
    if report.termux_playstore_warning:
        lines.append(f"WARNING          : {report.termux_playstore_warning}")
    magisk_warn = _lazy("termux_menu").detect_magisk_permission_warning(report, probed=True)
    if magisk_warn:
        lines.append(f"WARNING (Magisk) : {magisk_warn}")

    lines.extend(
        [
            "",
            "Privilege Backends:",
            f"  Root (su)        : {'AVAILABLE' if report.root_available else 'unavailable'} "
            f"(binary: {report.binaries.get('su') or 'not found'})",
            f"  Shizuku (rish)   : {'AVAILABLE' if report.shizuku_available else 'unavailable'} "
            f"(binary: {report.rish_path or 'not found'})",
            f"  ADB (adb)        : {'AVAILABLE' if report.adb_available else 'unavailable'} "
            f"(binary: {report.binaries.get('adb') or 'not found'}"
            + (f", serial={report.adb_serial}" if report.adb_serial else "")
            + ")",
            f"  Termux AM        : {'found' if report.has_termux_am else 'not found'} "
            f"({report.binaries.get('termux-am') or '-'})",
            f"  Termux WakeLock  : {'found' if report.has_termux_wake_lock else 'not found'} "
            f"({report.binaries.get('termux-wake-lock') or '-'})",
            f"  Recommended mode : {report.recommended_mode}",
            "",
            "Detected Roblox Packages:",
        ]
    )

    if packages:
        for pkg in packages:
            lines.append(f"  - {pkg} [{_classify_roblox_package(pkg)}]")
    elif pkg_error:
        lines.append(f"  (not scanned: {pkg_error})")
    else:
        lines.append("  (none found matching prefix 'com.roblox')")

    if report.notes:
        lines.append("")
        lines.append("Notes:")
        for note in report.notes:
            lines.append(f"  * {note}")
    if (
        not report.root_available
        and report.is_termux
        and any("no su program found" in str(n).lower() for n in (report.notes or ()))
    ):
        lines.append(
            "  * Cloud Phone Root hint: Termux 'su' stub found no real su binary. "
            "Toggle 'R ROOT' on in your Cloud Phone panel and reboot the device, "
            "or use Shizuku / local ADB (127.0.0.1:5555)."
        )
    return "\n".join(lines)


def _cmd_init_config(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if output.exists() and output.stat().st_size > 0 and not args.force:
        print(
            f"Refusing to overwrite non-empty config file {output}; pass --force to replace.",
            file=sys.stderr,
        )
        return 1
    cfg = _lazy("default_example_config")()
    saved = _lazy("save_config")(cfg, output)
    print(f"Wrote default configuration to {saved}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    detect_environment = _lazy("detect_environment")
    create_backend = _lazy("create_backend")
    BackendMode = _lazy("BackendMode")
    report = detect_environment(
        adb_serial=args.adb_serial,
        rish_path=args.rish_path,
        probe=True,
    )
    packages: list[str] = []
    pkg_error: Optional[str] = None
    if report.recommended_mode != BackendMode.MOCK.value:
        try:
            backend = create_backend(
                report.recommended_mode,
                adb_serial=args.adb_serial,
                rish_path=args.rish_path,
            )
            packages = backend.list_packages(prefix=["com.roblox", "zam.delt"])
        except Exception as exc:
            pkg_error = str(exc)
    else:
        pkg_error = "no live Android backend active"

    print(_format_doctor_report(report, packages, pkg_error))
    return 0


def _cmd_scan_packages(args: argparse.Namespace) -> int:
    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    mode: str | BackendMode = (
        BackendMode.MOCK if getattr(args, "mock", False) else args.backend
    )
    try:
        backend = create_backend(
            mode,
            adb_serial=args.adb_serial,
            rish_path=args.rish_path,
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    prefixes, prefix_hint = _split_package_prefixes(args.prefix, default=("com.roblox",))
    if prefix_hint:
        print(f"[INFO] {prefix_hint}")
    eff_prefix: str | list[str] = prefixes[0] if len(prefixes) == 1 else prefixes
    packages = backend.list_packages(prefix=eff_prefix)
    print(f"Backend: {backend.name} | Prefix: {','.join(prefixes)!r} | Found: {len(packages)}")
    for pkg in packages:
        print(f"  {pkg} [{_classify_roblox_package(pkg)}]")
    return 0


def _resolve_test_rejoin_uri(acc: AccountProfile, *, dry_run: bool) -> str:
    build_roblox_uri = _lazy("build_roblox_uri")
    JoinMode = _lazy("JoinMode")
    cookie = _lazy("resolve_cookie_ref")(acc.cookie_env_or_ref)
    if not dry_run:
        if acc.join_mode == JoinMode.AUTO_HOP and acc.place_id > 0:
            GamesClient = _lazy("GamesClient")
            RobloxApiError = _lazy("RobloxApiError")
            try:
                client = GamesClient()
                servers = client.get_public_servers(acc.place_id, cookie=cookie)
                best = client.pick_best_server(servers, exclude_job_id=acc.job_id)
                if best is not None:
                    return build_roblox_uri(acc, override_job_id=best.id)
            except RobloxApiError as exc:
                LOGGER.warning("Server hop lookup failed during test-rejoin: %s", exc)
        if acc.join_mode == JoinMode.SHARE_LINK and acc.share_code and cookie:
            ShareLinkResolver = _lazy("ShareLinkResolver")
            RobloxApiError = _lazy("RobloxApiError")
            try:
                resolved = ShareLinkResolver().resolve_share_link(acc.share_code, cookie)
                target_place = resolved.place_id or (acc.place_id if acc.place_id > 0 else None)
                if resolved.private_server_access_code and target_place:
                    return build_roblox_uri(
                        {
                            "join_mode": JoinMode.PRIVATE_SERVER_LINK.value,
                            "place_id": target_place,
                            "private_server_code": resolved.private_server_access_code,
                            "launch_data": resolved.launch_data or acc.launch_data,
                        }
                    )
                if resolved.game_instance_id and target_place:
                    return build_roblox_uri(
                        {
                            "join_mode": JoinMode.JOB_ID.value,
                            "place_id": target_place,
                            "job_id": resolved.game_instance_id,
                            "launch_data": resolved.launch_data or acc.launch_data,
                        }
                    )
            except (RobloxApiError, ValueError) as exc:
                LOGGER.warning("ShareLinkResolver fallback during test-rejoin: %s", exc)
    return build_roblox_uri(acc)


def _cmd_test_rejoin(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    build_am_start_args = _lazy("build_am_start_args")
    build_am_start_shell = _lazy("build_am_start_shell")
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"Failed to load config: {exc}", file=sys.stderr)
        return 1

    target: Optional[AccountProfile] = None
    for acc in cfg.accounts:
        if acc.id == args.account:
            target = acc
            break
    if target is None:
        available = ", ".join(a.id for a in cfg.accounts) or "(none)"
        print(
            f"Account {args.account!r} not found in {args.config}. Available: {available}",
            file=sys.stderr,
        )
        return 1

    win_mode = getattr(args, "windowing_mode", None)
    uri = _resolve_test_rejoin_uri(target, dry_run=args.dry_run)
    try:
        am_args = build_am_start_args(target.package_name, uri=uri, windowing_mode=win_mode)
        shell_cmd = build_am_start_shell(target.package_name, uri=uri, windowing_mode=win_mode)
    except ValueError as exc:
        print(f"Invalid launch option: {exc}", file=sys.stderr)
        return 1

    print(f"Account     : {target.id} ({target.name})")
    print(f"Package     : {target.package_name}")
    print(f"Join Mode   : {target.join_mode.value}")
    if win_mode is not None:
        print(f"Windowing   : {win_mode}")
    print(f"URI         : {uri}")
    print(f"Shell Cmd   : {shell_cmd}")

    if args.dry_run:
        print("Dry-run mode: no device commands executed.")
        return 0

    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    mode: str | BackendMode = BackendMode.MOCK if args.mock else (args.backend or cfg.backend_mode)
    try:
        backend = create_backend(
            mode,
            adb_serial=args.adb_serial or cfg.adb_serial,
            rish_path=args.rish_path or cfg.rish_path,
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    if backend.can_force_stop:
        stop_res = backend.force_stop(target.package_name)
        print(f"force-stop  : rc={stop_res.returncode}")

    launch_res = backend.start_intent(am_args)
    print(f"start_intent: rc={launch_res.returncode}")
    if launch_res.stdout.strip():
        print(launch_res.stdout.strip())
    if launch_res.stderr.strip():
        print(launch_res.stderr.strip(), file=sys.stderr)
    return 0 if launch_res.ok else 1


def _cmd_inject_cookie(args: argparse.Namespace) -> int:
    validate_package_name = _lazy("validate_package_name")
    resolve_cookie_ref = _lazy("resolve_cookie_ref")
    validate_roblosecurity = _lazy("validate_roblosecurity")
    inject_cookie = _lazy("inject_cookie")
    RootRequiredError = _lazy("RootRequiredError")
    try:
        pkg = validate_package_name(args.package)
    except ValueError as exc:
        print(f"Invalid package name: {exc}", file=sys.stderr)
        return 1

    resolved = resolve_cookie_ref(args.cookie)
    cookie_val = resolved if resolved is not None else args.cookie.strip()
    if not validate_roblosecurity(cookie_val):
        print(
            "Invalid .ROBLOSECURITY cookie format (expected '_|WARNING:-DO-NOT-SHARE-THIS....').",
            file=sys.stderr,
        )
        return 1

    db_path: Optional[str] = args.db_path
    is_local_db = db_path is not None and not str(db_path).startswith(("/data/data/", "/data/user/"))

    backend: Optional[PrivilegeBackend] = None
    if args.backend is not None or not is_local_db:
        BackendMode = _lazy("BackendMode")
        BackendUnavailableError = _lazy("BackendUnavailableError")
        create_backend = _lazy("create_backend")
        try:
            backend = create_backend(
                args.backend or BackendMode.AUTO,
                adb_serial=args.adb_serial,
                rish_path=args.rish_path,
            )
        except (BackendUnavailableError, ValueError) as exc:
            print(f"Backend error: {exc}", file=sys.stderr)
            return 1

    try:
        result = inject_cookie(pkg, cookie_val, backend=backend, db_path=db_path)
    except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"Cookie injection failed: {exc}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "ok": True,
                "package": pkg,
                "target_path": result.target_path,
                "backup_path": result.backup_path,
                "action": result.action,
                "removed_wal": result.removed_wal,
                "removed_shm": result.removed_shm,
                "readback_verified": result.readback_verified,
                "masked_cookie": result.masked_cookie,
            },
            indent=2,
        )
    )
    return 0


def _cmd_optimize(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    apply_optimizer = _lazy("apply_optimizer")
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"Failed to load config: {exc}", file=sys.stderr)
        return 1

    mode: str | BackendMode = BackendMode.MOCK if args.mock else (args.backend or cfg.backend_mode)
    try:
        backend = create_backend(
            mode,
            adb_serial=args.adb_serial or cfg.adb_serial,
            rish_path=args.rish_path or cfg.rish_path,
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    pkgs = [acc.package_name for acc in cfg.accounts if acc.enabled] or [
        acc.package_name for acc in cfg.accounts
    ]
    report = apply_optimizer(backend, cfg.optimizer, package_names=pkgs)
    print(f"Applied optimizer via {backend.name}:")
    for step in report.steps:
        mark = "OK" if step.ok else "FAIL"
        print(f"  [{mark}] {step.step}: {step.detail} (rc={step.returncode})")
    for excl in report.excluded_fflags:
        print(f"  [EXCLUDED FFLAG] {excl['flag']}: {excl['reason']}")
    return 0 if report.all_ok else 1


def _cmd_restore_display(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    restore_optimizer = _lazy("restore_optimizer")
    cfg: Optional[PotatoConfig] = None
    if args.config:
        try:
            cfg = load_config(args.config)
        except (OSError, ValueError) as exc:
            print(f"Failed to load config: {exc}", file=sys.stderr)
            return 1

    if args.mock:
        mode: str | BackendMode = BackendMode.MOCK
    elif args.backend:
        mode = args.backend
    elif cfg is not None:
        mode = cfg.backend_mode
    else:
        mode = BackendMode.AUTO

    try:
        backend = create_backend(
            mode,
            adb_serial=args.adb_serial or (cfg.adb_serial if cfg else None),
            rish_path=args.rish_path or (cfg.rish_path if cfg else None),
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    report = restore_optimizer(backend, cfg.optimizer if cfg else None)
    print(f"Restored display/wakelock via {backend.name}:")
    for step in report.steps:
        mark = "OK" if step.ok else "FAIL"
        print(f"  [{mark}] {step.step}: {step.detail} (rc={step.returncode})")
    return 0 if report.all_ok else 1


def _cmd_run(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    BackendMode = _lazy("BackendMode")
    CheckMethod = _lazy("CheckMethod")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    HeartbeatStore = _lazy("HeartbeatStore")
    WatchdogEngine = _lazy("WatchdogEngine")
    signal = _lazy("signal")
    threading = _lazy("threading")
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"Failed to load config: {exc}", file=sys.stderr)
        return 1

    if args.mock:
        cfg.backend_mode = BackendMode.MOCK
    elif args.backend:
        cfg.backend_mode = BackendMode(args.backend)
    if getattr(args, "check_method", None):
        cfg.check_method = CheckMethod(args.check_method)
    if args.adb_serial:
        cfg.adb_serial = args.adb_serial
    if args.rish_path:
        cfg.rish_path = args.rish_path

    try:
        backend = create_backend(
            cfg.backend_mode,
            adb_serial=cfg.adb_serial,
            rish_path=cfg.rish_path,
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    store = HeartbeatStore(cfg.accounts)
    server: Optional[PotatoDashboardServer] = None
    dashboard_url: Optional[str] = None
    if not args.no_dashboard:
        PotatoDashboardServer = _lazy("PotatoDashboardServer")
        try:
            server = PotatoDashboardServer(
                cfg.server,
                heartbeat_store=store,
                accounts=cfg.accounts,
                tool_name=cfg.tool_name,
                backend_mode=backend.name,
            )
            dashboard_url = server.base_url
        except OSError as exc:
            print(f"Failed to bind dashboard server on {cfg.server.host}:{cfg.server.port}: {exc}", file=sys.stderr)
            return 1

    use_ansi = (not args.no_tui) and _enable_windows_ansi(sys.stdout)
    tui_style = getattr(args, "tui_style", None)
    ansi_cleared = False

    def _on_tick(snapshot: Mapping[str, Any]) -> None:
        nonlocal ansi_cleared
        frame = render_tui_snapshot(
            snapshot,
            dashboard_url=dashboard_url,
            use_ansi=use_ansi,
            tui_style=tui_style,
        )
        if use_ansi:
            if not ansi_cleared:
                sys.stdout.write("\x1b[2J")
                ansi_cleared = True
            try:
                sys.stdout.write(frame)
            except UnicodeEncodeError:
                enc = getattr(sys.stdout, "encoding", None) or "ascii"
                sys.stdout.write(frame.encode(enc, errors="replace").decode(enc, errors="replace"))
            sys.stdout.flush()
        else:
            try:
                print(frame, flush=True)
            except UnicodeEncodeError:
                enc = getattr(sys.stdout, "encoding", None) or "ascii"
                print(frame.encode(enc, errors="replace").decode(enc, errors="replace"), flush=True)

    engine = WatchdogEngine(
        cfg,
        config_path=Path(args.config),
        backend=backend,
        heartbeat_store=store,
        dashboard_server=server,
        on_tick=_on_tick,
    )

    prev_handlers: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        def _handle_signal(_signum: int, _frame: Any) -> None:
            engine.stop()

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, _handle_signal)
                except (OSError, ValueError):
                    pass

    cursor_hidden = False
    try:
        if server is not None and getattr(args, "open_browser", False) and dashboard_url:
            server.start(background=True)
            try:
                _lazy("webbrowser").open(dashboard_url)
            except Exception as exc:
                LOGGER.debug("Failed opening dashboard URL %s in browser: %s", dashboard_url, exc)
        if use_ansi:
            try:
                sys.stdout.write("\x1b[?25l")
                sys.stdout.flush()
                cursor_hidden = True
            except OSError:
                pass
        engine.run_forever(max_ticks=1 if args.once else None)
    finally:
        if cursor_hidden:
            try:
                sys.stdout.write("\x1b[?25h\n")
                sys.stdout.flush()
            except OSError:
                pass
        for sig, handler in prev_handlers.items():
            try:
                signal.signal(sig, handler)
            except (OSError, ValueError):
                pass
    return 0


def _prompt_with_default(prompt: str, default: str) -> str:
    try:
        entered = _sanitize_terminal_paste_input(input(f"{prompt} [{default}]: "))
    except EOFError:
        return default
    return entered if entered else default


def _write_secret_file_0600(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    finally:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


_SCHEMELESS_ROBLOX_URL_RE = re.compile(
    r"^(?:(?:www|web|m|share)\.)?roblox\.com(?::\d+)?(?:/|\?|$)|^ro\.blox\.com(?::\d+)?(?:/|\?|$)|^/(?:share(?:[-_]links)?|games)(?:/|\?|$)",
    flags=re.IGNORECASE,
)
_ROBLOX_GAMES_PATH_RE = re.compile(r"/games/(\d+)", flags=re.IGNORECASE)
_ROBLOX_MOBILE_PID_RE = re.compile(r"(?:^|[?&/])placeid=(\d+)", flags=re.IGNORECASE)
_PREFIX_TYPO_ROBLOX_DELT_RE = re.compile(r"^com\.roblox\.+(zam\.delt.*)$", flags=re.IGNORECASE)
_PREFIX_TYPO_DELT_ROBLOX_RE = re.compile(r"^zam\.delt\.+(com\.roblox.*)$", flags=re.IGNORECASE)


def _strip_url_wrappers(raw: str) -> str:
    text = _sanitize_terminal_paste_input(str(raw))
    while len(text) >= 2 and (
        (text[0] == text[-1] and text[0] in ('"', "'"))
        or (text[0] == "<" and text[-1] == ">")
    ):
        text = text[1:-1].strip()
    return text


def _detect_target_from_url(raw: str, *, _depth: int = 0) -> Optional[dict[str, Any]]:
    """Auto-detect a Roblox Share, VIP Private Server, JobId, or Public game URL.

    Preserves the exact original case of `code=`, `privateServerLinkCode=`,
    `linkCode=`, and `gameInstanceId=` while matching hosts, paths, and query
    parameter names case-insensitively. Handles scheme-less `www.roblox.com/...`
    and `roblox.com/...` URLs. Returns ``None`` if *raw* does not look like a
    recognized Roblox URL; raises ``ValueError`` for malformed Share/VIP URLs.
    """
    text = _strip_url_wrappers(raw)
    if not text:
        return None
    has_scheme = "://" in text
    is_schemeless = (not has_scheme) and bool(_SCHEMELESS_ROBLOX_URL_RE.match(text))
    if not has_scheme and not is_schemeless:
        return None

    from urllib.parse import parse_qs, quote, urlsplit

    if is_schemeless:
        normalized = f"https://www.roblox.com{text}" if text.startswith("/") else f"https://{text}"
    else:
        normalized = text

    try:
        parsed = urlsplit(normalized)
    except ValueError:
        return None

    scheme_low = parsed.scheme.lower()
    host_low = (parsed.hostname or "").lower()
    if scheme_low not in ("http", "https") and not host_low:
        host_low = parsed.netloc.lower()
    path_low = parsed.path.lower()

    if scheme_low in ("http", "https"):
        is_roblox_host = (
            host_low == "roblox.com"
            or host_low.endswith(".roblox.com")
            or host_low == "ro.blox.com"
        )
        if not is_roblox_host:
            return None
    elif scheme_low not in ("roblox", "robloxmobile"):
        return None

    raw_qs = parse_qs(parsed.query, keep_blank_values=True)
    qs_ci: dict[str, list[str]] = {}
    for k, vals in raw_qs.items():
        qs_ci.setdefault(k.lower(), []).extend(vals)

    # Unwrap AppsFlyer ro.blox.com redirects (at most once)
    if host_low == "ro.blox.com" and _depth < 1:
        for nested_key in ("af_dp", "af_web_dp", "url"):
            nested_vals = qs_ci.get(nested_key)
            if nested_vals and nested_vals[0].strip():
                inner = _detect_target_from_url(nested_vals[0].strip(), _depth=_depth + 1)
                if inner is not None:
                    return inner

    def _first_non_empty(key_low: str) -> str:
        for val in qs_ci.get(key_low, ()):
            cleaned = val.strip()
            if cleaned:
                return cleaned
        return ""

    # 1. Share link markers ALWAYS take priority over VIP/games/requested mode.
    combined_low = f"{host_low}{path_low}"
    if (
        "/share" in path_low
        or "share_links" in combined_low
        or "share-links" in combined_low
    ):
        share_code = _first_non_empty("code")
        if not share_code:
            raise ValueError(f"No share `code` found in URL: {raw!r}")
        share_type = _first_non_empty("type") or "Server"
        canonical = (
            f"https://www.roblox.com/share?code={quote(share_code, safe='')}"
            f"&type={quote(share_type, safe='')}"
        )
        return {
            "join_mode": "share_link",
            "place_id": 0,
            "share_code": share_code,
            "share_type": share_type,
            "private_server_code": None,
            "job_id": None,
            "canonical_url": canonical,
        }

    # Extract optional place_id from `/games/<id>` or `?placeId=<id>` or `robloxmobile://placeID=<id>`
    place_id: Optional[int] = None
    m_games = _ROBLOX_GAMES_PATH_RE.search(parsed.path)
    if m_games:
        cand_pid = int(m_games.group(1))
        if cand_pid > 0:
            place_id = cand_pid
    if place_id is None:
        raw_pid_q = _first_non_empty("placeid")
        if raw_pid_q.isdigit():
            cand_pid = int(raw_pid_q)
            if cand_pid > 0:
                place_id = cand_pid
    if place_id is None and scheme_low == "robloxmobile":
        m_mob = _ROBLOX_MOBILE_PID_RE.search(text)
        if m_mob:
            cand_pid = int(m_mob.group(1))
            if cand_pid > 0:
                place_id = cand_pid

    # 2. VIP / Private Server link (case-insensitive query key, original-case code!)
    has_vip_key = ("privateserverlinkcode" in qs_ci) or ("linkcode" in qs_ci)
    if has_vip_key:
        ps_code = _first_non_empty("privateserverlinkcode") or _first_non_empty("linkcode")
        if not ps_code:
            raise ValueError(f"No privateServerLinkCode found in URL: {raw!r}")
        if place_id is not None and place_id > 0:
            canonical = f"https://www.roblox.com/games/{place_id}?privateServerLinkCode={quote(ps_code, safe='')}"
        else:
            canonical = f"https://www.roblox.com/?privateServerLinkCode={quote(ps_code, safe='')}"
        return {
            "join_mode": "private_server_link",
            "place_id": place_id,
            "share_code": None,
            "share_type": None,
            "private_server_code": ps_code,
            "job_id": None,
            "canonical_url": canonical,
        }

    # 3. JobId deep link (`gameInstanceId=` / `jobId=`)
    job_id = _first_non_empty("gameinstanceid") or _first_non_empty("jobid")
    if job_id:
        return {
            "join_mode": "job_id",
            "place_id": place_id,
            "share_code": None,
            "share_type": None,
            "private_server_code": None,
            "job_id": job_id,
            "canonical_url": None,
        }

    # 4. Plain public game URL (`/games/<id>/...` or `placeId=<id>`)
    if place_id is not None and place_id > 0:
        return {
            "join_mode": "public",
            "place_id": place_id,
            "share_code": None,
            "share_type": None,
            "private_server_code": None,
            "job_id": None,
            "canonical_url": None,
        }

    return None


def _split_package_prefixes(
    raw: Optional[str],
    *,
    default: Sequence[str] = ("com.roblox",),
) -> tuple[list[str], Optional[str]]:
    """Parse package prefixes and safely split common dot-joined typos like `com.roblox.zam.delt`."""
    if not raw or not str(raw).strip():
        return list(default), None
    tokens = [part.strip() for part in re.split(r"[,;\s]+", str(raw)) if part.strip()]
    parsed: list[str] = []
    seen: set[str] = set()
    typo_notes: list[str] = []
    for tok in tokens:
        expanded: list[str]
        m_rd = _PREFIX_TYPO_ROBLOX_DELT_RE.match(tok)
        m_dr = _PREFIX_TYPO_DELT_ROBLOX_RE.match(tok)
        if m_rd:
            expanded = ["com.roblox", m_rd.group(1)]
            typo_notes.append(f"{tok!r} -> {', '.join(expanded)}")
        elif m_dr:
            expanded = ["zam.delt", m_dr.group(1)]
            typo_notes.append(f"{tok!r} -> {', '.join(expanded)}")
        else:
            expanded = [tok]
        for item in expanded:
            if item and item not in seen:
                seen.add(item)
                parsed.append(item)
    hint = (
        f"Auto-split combined prefix typo ({'; '.join(typo_notes)}); separate prefixes with commas."
        if typo_notes
        else None
    )
    return (parsed or list(default)), hint


def _parse_prefixes_arg(raw: Optional[str]) -> list[str]:
    prefixes, _ = _split_package_prefixes(raw, default=("com.roblox",))
    return prefixes


def _resolve_prefix_join_target(
    cfg: PotatoConfig,
    *,
    default_place_id: int,
    join_mode: str,
    url: Optional[str],
) -> tuple[JoinMode, int, Optional[str], Optional[str]]:
    if cfg.accounts:
        ref = cfg.accounts[0]
        return ref.join_mode, ref.place_id, ref.private_server_code, ref.share_code
    JoinMode = _lazy("JoinMode")
    req_mode = JoinMode(str(join_mode).strip().lower())
    if url is not None and url.strip():
        raw_url = url.strip()
        detected = _detect_target_from_url(raw_url)
        if detected is not None:
            d_mode = detected["join_mode"]
            if d_mode == JoinMode.SHARE_LINK.value:
                pid = default_place_id if (default_place_id > 0 and default_place_id != 2753915549) else 0
                return JoinMode.SHARE_LINK, pid, None, detected["share_code"]
            if d_mode == JoinMode.PRIVATE_SERVER_LINK.value:
                parsed_pid = detected.get("place_id")
                resolved_pid = parsed_pid if (parsed_pid and parsed_pid > 0) else default_place_id
                return JoinMode.PRIVATE_SERVER_LINK, resolved_pid, detected["private_server_code"], None
            if d_mode == JoinMode.PUBLIC.value:
                return JoinMode.PUBLIC, int(detected["place_id"]), None, None
        lower_url = raw_url.lower()
        has_share = "/share" in lower_url or "share_links" in lower_url
        has_vip = "privateserverlinkcode=" in lower_url or "linkcode=" in lower_url
        if has_share or (req_mode == JoinMode.SHARE_LINK and not has_vip):
            share_code, _ = _lazy("parse_share_link_input")(raw_url)
            pid = default_place_id if (default_place_id > 0 and default_place_id != 2753915549) else 0
            return JoinMode.SHARE_LINK, pid, None, share_code
        parsed_place, ps_code = _lazy("parse_private_server_input")(raw_url)
        resolved_pid = parsed_place if (parsed_place and parsed_place > 0) else default_place_id
        return JoinMode.PRIVATE_SERVER_LINK, resolved_pid, ps_code, None
    return req_mode, default_place_id, None, None


def _apply_prefixes_to_auto_setup(
    cfg: PotatoConfig,
    summary: dict[str, Any],
    *,
    backend: PrivilegeBackend,
    prefixes: list[str],
    default_place_id: int,
    join_mode: str,
    url: Optional[str],
    extract_cookies: bool,
    cookie_out_dir: Optional[Path],
) -> None:
    cfg.package_prefixes = list(prefixes)
    if prefixes == ["com.roblox"]:
        return

    discover_executor_paths = _lazy("discover_executor_paths")
    AccountProfile = _lazy("AccountProfile")
    validate_config = _lazy("validate_config")
    extract_cookie = _lazy("extract_cookie") if extract_cookies else None

    raw_pkgs = backend.list_packages(prefix=prefixes)
    packages = sorted(
        list(dict.fromkeys(raw_pkgs)),
        key=lambda p: (0 if p == "com.roblox.client" else (1 if p == "com.roblox.client.vnggames" else 2), p),
    )
    resolved_mode, resolved_place_id, ps_code, share_code = _resolve_prefix_join_target(
        cfg,
        default_place_id=default_place_id,
        join_mode=join_mode,
        url=url,
    )
    pkg_set = set(packages)
    kept_by_pkg = {acc.package_name: acc for acc in cfg.accounts if acc.package_name in pkg_set}
    used_ids = {acc.id for acc in kept_by_pkg.values()}

    if isinstance(summary.get("cookies"), list):
        summary["cookies"] = [
            row for row in summary["cookies"] if row.get("package_name") in pkg_set
        ]

    discovered = discover_executor_paths(backend=backend, packages=packages)
    scoped_ws_by_pkg: dict[str, str] = {}
    shared_ws: list[str] = []
    for entry in discovered:
        ws = entry.get("workspace")
        if not ws:
            continue
        ws_str = str(ws)
        if entry.get("scoped_storage") and entry.get("package_name"):
            scoped_ws_by_pkg.setdefault(str(entry["package_name"]), ws_str)
        elif ws_str not in shared_ws:
            shared_ws.append(ws_str)

    shared_ws_idx = 0
    for acc in kept_by_pkg.values():
        if acc.executor_workspace and acc.executor_workspace in shared_ws:
            shared_ws_idx += 1

    new_accounts: list[AccountProfile] = []
    can_extract = bool(getattr(backend, "can_access_appdata", False))
    for idx, pkg in enumerate(packages):
        existing = kept_by_pkg.get(pkg)
        if existing is not None:
            if not existing.executor_workspace:
                if pkg in scoped_ws_by_pkg:
                    existing.executor_workspace = scoped_ws_by_pkg[pkg]
                elif len(shared_ws) == 1:
                    existing.executor_workspace = shared_ws[0]
                elif shared_ws_idx < len(shared_ws):
                    existing.executor_workspace = shared_ws[shared_ws_idx]
                    shared_ws_idx += 1
            new_accounts.append(existing)
            continue
        label = _classify_roblox_package(pkg)
        tag = "global" if label == "Global" else ("vng" if label == "VNG" else "clone")
        acc_id = f"acc-{tag}-{idx + 1}"
        while acc_id in used_ids:
            acc_id = f"{acc_id}-x"
        used_ids.add(acc_id)
        if pkg in scoped_ws_by_pkg:
            workspace: Optional[str] = scoped_ws_by_pkg[pkg]
        elif len(shared_ws) == 1:
            workspace = shared_ws[0]
        elif shared_ws_idx < len(shared_ws):
            workspace = shared_ws[shared_ws_idx]
            shared_ws_idx += 1
        else:
            workspace = None
        cookie_ref = f"env:ROBLOX_COOKIE_{idx + 1}"
        if extract_cookies and can_extract:
            try:
                extracted = extract_cookie(pkg, backend=backend)
                ck_row: dict[str, Any] = {
                    "account_id": acc_id,
                    "package_name": pkg,
                    "ok": True,
                    "source_path": extracted.source_path,
                    "masked_cookie": extracted.masked_cookie,
                    "is_valid_format": extracted.is_valid_format,
                }
                if cookie_out_dir is not None and extracted.cookie:
                    cookie_file = cookie_out_dir / f"{acc_id}.cookie"
                    _write_secret_file_0600(cookie_file, extracted.cookie + "\n")
                    cookie_ref = f"file:{cookie_file}"
                    ck_row["cookie_file"] = str(cookie_file)
                ck_row["cookie_ref"] = cookie_ref
                summary.setdefault("cookies", []).append(ck_row)
            except Exception as exc:
                summary.setdefault("cookies", []).append(
                    {"account_id": acc_id, "package_name": pkg, "ok": False, "error": str(exc)}
                )
        new_accounts.append(
            AccountProfile(
                id=acc_id,
                name=f"Account {idx + 1} ({label})",
                package_name=pkg,
                enabled=True,
                place_id=resolved_place_id,
                join_mode=resolved_mode,
                private_server_code=ps_code,
                share_code=share_code,
                executor_workspace=workspace,
                cookie_env_or_ref=cookie_ref,
            )
        )

    cfg.accounts = new_accounts
    if len(new_accounts) >= 3:
        cfg.startup_grace_sec = max(cfg.startup_grace_sec, 90.0)
        cfg.launch_stagger_sec = max(cfg.launch_stagger_sec, 12.0)
        for acc in cfg.accounts:
            acc.heartbeat_timeout_sec = max(acc.heartbeat_timeout_sec, 120.0)
    summary["packages_found"] = packages
    summary["accounts_configured"] = len(cfg.accounts)
    summary["executors_discovered"] = discovered
    if packages:
        summary["warnings"] = [
            w for w in (summary.get("warnings") or [])
            if "No installed com.roblox*" not in w
        ]
    validate_config(cfg)


def _cmd_auto_setup(args: argparse.Namespace) -> int:
    JoinMode = _lazy("JoinMode")
    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    auto_setup_config = _lazy("auto_setup_config")
    save_config = _lazy("save_config")
    output = Path(args.output)
    is_interactive = (not args.non_interactive) and sys.stdin is not None and sys.stdin.isatty()
    if output.exists() and output.stat().st_size > 0 and not args.force:
        if is_interactive:
            ans_ov = _prompt_with_default(
                f"Config {output} already exists. Overwrite? (y/N)",
                "n",
            ).lower()
            if ans_ov not in ("y", "yes"):
                print(
                    f"Refusing to overwrite non-empty config file {output}; pass --force to replace.",
                    file=sys.stderr,
                )
                return 1
        else:
            print(
                f"Refusing to overwrite non-empty config file {output}; pass --force to replace.",
                file=sys.stderr,
            )
            return 1

    place_id: int = args.place_id
    join_mode: str = args.join_mode
    url: Optional[str] = args.url
    job_id_override: Optional[str] = None
    extract_cookies: bool = bool(args.extract_cookies)
    prefixes, prefix_hint = _split_package_prefixes(
        getattr(args, "prefix", None),
        default=("com.roblox", "zam.delt"),
    )
    if prefix_hint:
        print(f"[INFO] {prefix_hint}")

    if is_interactive:
        print("=== Potato Rejoin Interactive Setup ===")
        raw_pid = _prompt_with_default("Default Roblox PlaceId or URL", str(place_id))
        auto_detected_target: Optional[dict[str, Any]] = None
        try:
            auto_detected_target = _detect_target_from_url(raw_pid)
        except ValueError as exc:
            print(f"Auto-setup failed: {exc}", file=sys.stderr)
            return 1

        if auto_detected_target is not None:
            det_mode = str(auto_detected_target["join_mode"])
            if not (det_mode == JoinMode.PUBLIC.value and str(join_mode).strip().lower() == JoinMode.AUTO_HOP.value):
                join_mode = det_mode
            if auto_detected_target.get("place_id") is not None:
                place_id = int(auto_detected_target["place_id"])
            elif join_mode == JoinMode.SHARE_LINK.value:
                place_id = 0
            url = auto_detected_target.get("canonical_url")
            job_id_override = auto_detected_target.get("job_id")
            print(f"  [AUTO] Detected {join_mode} from URL (place_id={place_id}).")
        else:
            try:
                place_id = int(raw_pid)
            except ValueError:
                print(f"Invalid PlaceId: {raw_pid!r}", file=sys.stderr)
                return 1
            raw_mode = _prompt_with_default(
                "Join mode (public/private_server_link/share_link/auto_hop) or paste URL",
                join_mode,
            )
            try:
                mode_url = _detect_target_from_url(raw_mode)
            except ValueError as exc:
                print(f"Auto-setup failed: {exc}", file=sys.stderr)
                return 1
            if mode_url is not None:
                det_mode = str(mode_url["join_mode"])
                if not (det_mode == JoinMode.PUBLIC.value and str(join_mode).strip().lower() == JoinMode.AUTO_HOP.value):
                    join_mode = det_mode
                if mode_url.get("place_id") is not None and (
                    int(mode_url["place_id"]) > 0 or join_mode == JoinMode.SHARE_LINK.value
                ):
                    if join_mode == JoinMode.SHARE_LINK.value and place_id != 2753915549:
                        pass
                    else:
                        place_id = int(mode_url["place_id"])
                url = mode_url.get("canonical_url")
                job_id_override = mode_url.get("job_id")
                print(f"  [AUTO] Detected {join_mode} from URL (place_id={place_id}).")
            else:
                join_mode = raw_mode.strip().lower()
                if join_mode in (JoinMode.PRIVATE_SERVER_LINK.value, JoinMode.SHARE_LINK.value) or url:
                    entered_url = _prompt_with_default(
                        "Private server or share link URL",
                        url or "",
                    )
                    url = entered_url or None
        if not extract_cookies:
            ans = _prompt_with_default("Extract Root WebView cookies if available? (y/N)", "n")
            extract_cookies = ans.lower() in ("y", "yes")

    # Normalize explicit/entered URLs while preserving original case of share/VIP codes.
    if url is not None and url.strip():
        try:
            detected_url = _detect_target_from_url(url)
        except ValueError as exc:
            print(f"Auto-setup failed: {exc}", file=sys.stderr)
            return 1
        if detected_url is not None:
            detected_mode = str(detected_url["join_mode"])
            if detected_mode == JoinMode.SHARE_LINK.value:
                join_mode = detected_mode
                if place_id == 2753915549:
                    place_id = 0
                url = detected_url.get("canonical_url")
            elif detected_mode == JoinMode.PRIVATE_SERVER_LINK.value:
                join_mode = detected_mode
                if detected_url.get("place_id"):
                    place_id = int(detected_url["place_id"])
                url = detected_url.get("canonical_url")
            elif detected_mode == JoinMode.JOB_ID.value:
                join_mode = detected_mode
                if detected_url.get("place_id"):
                    place_id = int(detected_url["place_id"])
                job_id_override = detected_url.get("job_id")
                url = None
            elif detected_mode == JoinMode.PUBLIC.value:
                if str(join_mode).strip().lower() != JoinMode.AUTO_HOP.value:
                    join_mode = JoinMode.PUBLIC.value
                place_id = int(detected_url["place_id"])
                url = None

    mode: str | BackendMode = BackendMode.MOCK if args.mock else args.backend
    try:
        backend = create_backend(
            mode,
            adb_serial=args.adb_serial,
            rish_path=args.rish_path,
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    cookie_out_dir = (output.resolve().parent / ".cookies") if extract_cookies else None
    effective_setup_mode = JoinMode.PUBLIC.value if job_id_override else join_mode
    try:
        supports_prefixes = False
        try:
            import inspect

            sig = inspect.signature(auto_setup_config)
            supports_prefixes = "package_prefixes" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            supports_prefixes = False

        if supports_prefixes:
            cfg, summary = auto_setup_config(
                backend,
                default_place_id=place_id,
                join_mode=effective_setup_mode,
                share_or_vip_url=url,
                extract_root_cookies=extract_cookies,
                cookie_output_dir=cookie_out_dir,
                package_prefixes=prefixes,
            )
        else:
            cfg, summary = auto_setup_config(
                backend,
                default_place_id=place_id,
                join_mode=effective_setup_mode,
                share_or_vip_url=url,
                extract_root_cookies=extract_cookies,
                cookie_output_dir=cookie_out_dir,
            )
            _apply_prefixes_to_auto_setup(
                cfg,
                summary,
                backend=backend,
                prefixes=prefixes,
                default_place_id=place_id,
                join_mode=effective_setup_mode,
                url=url,
                extract_cookies=extract_cookies,
                cookie_out_dir=cookie_out_dir,
            )
        if job_id_override:
            for acc in cfg.accounts:
                acc.join_mode = JoinMode.JOB_ID
                acc.job_id = job_id_override
            summary["join_mode"] = JoinMode.JOB_ID.value
            _lazy("validate_config")(cfg)
        saved = save_config(cfg, output)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"Auto-setup failed: {exc}", file=sys.stderr)
        return 1

    print(f"Wrote auto-configured settings to {saved}")
    print(f"  Backend          : {summary['backend']}")
    print(f"  Join Mode        : {summary['join_mode']} (place_id={summary['place_id']})")
    print(f"  Packages Found   : {', '.join(summary['packages_found']) or '(none)'}")
    print(f"  Accounts Created : {summary['accounts_configured']}")
    if summary.get("executors_discovered"):
        print("  Executors Found  :")
        for item in summary["executors_discovered"]:
            print(
                f"    - {item.get('executor')}: workspace={item.get('workspace') or '-'} "
                f"autoexec={item.get('autoexec') or '-'}"
            )
    if summary.get("cookies"):
        print("  Cookie Extraction:")
        for ck in summary["cookies"]:
            if ck.get("ok"):
                print(
                    f"    - {ck.get('account_id')} ({ck.get('package_name')}): "
                    f"OK {ck.get('masked_cookie')} -> {ck.get('cookie_ref')}"
                )
            else:
                print(
                    f"    - {ck.get('account_id')} ({ck.get('package_name')}): "
                    f"FAIL {ck.get('error')}"
                )
    if summary.get("warnings"):
        print("  Warnings:")
        for warn in summary["warnings"]:
            print(f"    * {warn}")
    return 0


def _cmd_deploy_bridge(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    detect_environment = _lazy("detect_environment")
    default_bridge_source_path = _lazy("default_bridge_source_path")
    read_bridge_template_text = _lazy("read_bridge_template_text")
    discover_executor_paths = _lazy("discover_executor_paths")
    render_customized_bridge_luau = _lazy("render_customized_bridge_luau")
    EXECUTOR_PRESETS = _lazy("EXECUTOR_PRESETS")
    deploy_lua_bridge = _lazy("deploy_lua_bridge")
    cfg: Optional[PotatoConfig] = None
    if args.config:
        try:
            cfg = load_config(args.config)
        except (OSError, ValueError) as exc:
            print(f"Failed to load config: {exc}", file=sys.stderr)
            return 1

    if args.endpoint:
        endpoint = args.endpoint
    elif cfg is not None:
        endpoint = _format_http_endpoint(cfg.server.host, cfg.server.port)
    else:
        endpoint = "http://127.0.0.1:8787"
    auth_token = (cfg.server.auth_token or "") if cfg is not None else ""

    backend: Optional[PrivilegeBackend] = None
    explicit_targets = list(args.target_dir or [])
    if args.mock:
        try:
            backend = create_backend(BackendMode.MOCK)
        except (BackendUnavailableError, ValueError) as exc:
            print(f"Backend error: {exc}", file=sys.stderr)
            return 1
    elif args.backend:
        try:
            backend = create_backend(
                args.backend,
                adb_serial=args.adb_serial or (cfg.adb_serial if cfg else None),
                rish_path=args.rish_path or (cfg.rish_path if cfg else None),
            )
        except (BackendUnavailableError, ValueError) as exc:
            print(f"Backend error: {exc}", file=sys.stderr)
            return 1
    elif not explicit_targets:
        if cfg is not None and cfg.backend_mode != BackendMode.AUTO:
            try:
                backend = create_backend(
                    cfg.backend_mode,
                    adb_serial=args.adb_serial or cfg.adb_serial,
                    rish_path=args.rish_path or cfg.rish_path,
                )
            except (BackendUnavailableError, ValueError) as exc:
                print(f"Backend error: {exc}", file=sys.stderr)
                return 1
        else:
            report = detect_environment(
                adb_serial=args.adb_serial,
                rish_path=args.rish_path,
                probe=True,
            )
            if report.recommended_mode != BackendMode.MOCK.value:
                try:
                    backend = create_backend(
                        report.recommended_mode,
                        adb_serial=args.adb_serial,
                        rish_path=args.rish_path,
                    )
                except (BackendUnavailableError, ValueError):
                    backend = None

    source_luau = default_bridge_source_path()
    template_arg: Optional[Path] = source_luau if source_luau.is_file() else None
    try:
        _, source_label = read_bridge_template_text(template_arg)
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"Bridge template not found: {exc}", file=sys.stderr)
        return 1

    target_dirs = explicit_targets
    discovered: list[Mapping[str, Any]] = []
    if not target_dirs:
        cfg_packages = (
            list(dict.fromkeys(a.package_name for a in cfg.accounts if a.package_name))
            if cfg is not None
            else []
        )
        if cfg_packages:
            discovered = list(discover_executor_paths(backend=backend, packages=cfg_packages))
        else:
            discovered = list(discover_executor_paths(backend=backend))
        target_dirs = list(dict.fromkeys(str(d["autoexec"]) for d in discovered if d.get("autoexec")))

    raw_fps_cap = getattr(args, "fps_cap", 0)
    fps_cap = 0 if raw_fps_cap is None else raw_fps_cap
    black_screen = bool(getattr(args, "black_screen", False))
    both_ext = bool(getattr(args, "both_ext", True))
    raw_low_gfx = getattr(args, "low_gfx", None)
    if raw_low_gfx is None:
        low_gfx = bool(getattr(cfg.optimizer, "lua_low_gfx", False)) if cfg is not None else False
    else:
        low_gfx = bool(raw_low_gfx)
    script_url = str(getattr(args, "script_url", "") or "").strip()

    if not target_dirs:
        if args.dry_run:
            try:
                rendered = render_customized_bridge_luau(
                    template_arg,
                    http_endpoint=endpoint,
                    auth_token=auth_token,
                    fps_cap=fps_cap,
                    black_screen=black_screen,
                    low_gfx=low_gfx,
                    custom_script_url=script_url,
                )
            except (OSError, ValueError) as exc:
                print(f"Failed rendering bridge script: {exc}", file=sys.stderr)
                return 1
            print("Dry-run: no Autoexecute directories detected on target.")
            print(f"  Source Template : {source_label}")
            print(f"  HTTP Endpoint   : {endpoint}")
            print(f"  FPS Cap         : {fps_cap}")
            print(f"  Black Screen    : {black_screen}")
            print(f"  Low-GFX Cleaner : {low_gfx}")
            print(f"  Custom Script   : {script_url or '-'}")
            print(f"  Both Extensions : {both_ext}")
            print(f"  Rendered Bytes  : {len(rendered.encode('utf-8'))}")
            print("  Preset Candidate Autoexecute Folders:")
            for exec_name, meta in EXECUTOR_PRESETS.items():
                print(f"    - {exec_name}: {meta['autoexec']}")
            return 0

        print(
            "No executor Autoexecute directories found; pass --target-dir <dir> or run your executor once first.",
            file=sys.stderr,
        )
        return 1

    acc_by_pkg: dict[str, AccountProfile] = {}
    if cfg is not None:
        for acc in cfg.accounts:
            pkg_key = (acc.package_name or "").strip()
            if not pkg_key:
                continue
            if pkg_key not in acc_by_pkg or acc.enabled:
                acc_by_pkg[pkg_key] = acc
    package_accounts: dict[str, str] = {pkg: acc.id for pkg, acc in acc_by_pkg.items()}

    scoped_by_dir: dict[str, tuple[str, str]] = {}
    if not explicit_targets and acc_by_pkg and discovered:
        for entry in discovered:
            raw_ae = entry.get("autoexec")
            if raw_ae and entry.get("scoped_storage") and entry.get("package_name"):
                ae_dir = str(raw_ae).strip()
                pkg_name = str(entry["package_name"]).strip()
                matched_acc = acc_by_pkg.get(pkg_name)
                if ae_dir and matched_acc is not None:
                    scoped_by_dir[ae_dir] = (matched_acc.id, pkg_name)

    common_deploy_opts: dict[str, Any] = {
        "backend": backend,
        "also_write_lua_ext": both_ext,
        "dry_run": bool(args.dry_run),
        "http_endpoint": endpoint,
        "auth_token": auth_token,
        "fps_cap": fps_cap,
        "black_screen": black_screen,
        "low_gfx": low_gfx,
        "custom_script_url": script_url,
    }
    if package_accounts:
        common_deploy_opts["package_accounts"] = package_accounts
    try:
        if scoped_by_dir:
            shared_dirs = [d for d in target_dirs if d not in scoped_by_dir]
            results: list[dict[str, Any]] = []
            if shared_dirs:
                results.extend(deploy_lua_bridge(template_arg, shared_dirs, **common_deploy_opts))
            for ae_dir in target_dirs:
                if ae_dir in scoped_by_dir:
                    acc_id, pkg_name = scoped_by_dir[ae_dir]
                    results.extend(
                        deploy_lua_bridge(
                            template_arg,
                            [ae_dir],
                            account_id=acc_id,
                            package_hint=pkg_name,
                            **common_deploy_opts,
                        )
                    )
        else:
            results = deploy_lua_bridge(template_arg, target_dirs, **common_deploy_opts)
    except (OSError, ValueError) as exc:
        print(f"Bridge deployment failed: {exc}", file=sys.stderr)
        return 1

    mode_label = backend.name if backend is not None else "local"
    prefix = "Dry-run bridge deployment" if args.dry_run else "Deployed Luau bridge"
    print(
        f"{prefix} (mode={mode_label}, endpoint={endpoint}, fps_cap={fps_cap}, "
        f"black_screen={black_screen}, low_gfx={low_gfx}, script_url={script_url or '-'}):"
    )
    for row in results:
        mark = "OK" if row.get("ok") else "FAIL"
        detail = f"{row.get('bytes', 0)} bytes"
        if row.get("error"):
            detail = f"{detail}, {row['error']}"
        print(f"  [{mark}] {row.get('path')} ({detail})")
    return 0 if all(bool(r.get("ok")) for r in results) else 1


def _cmd_extract_cookie(args: argparse.Namespace) -> int:
    validate_package_name = _lazy("validate_package_name")
    extract_cookie = _lazy("extract_cookie")
    RootRequiredError = _lazy("RootRequiredError")
    try:
        pkg = validate_package_name(args.package)
    except ValueError as exc:
        print(f"Invalid package name: {exc}", file=sys.stderr)
        return 1

    db_path: Optional[str] = args.db_path
    is_local_db = db_path is not None and not str(db_path).startswith(("/data/data/", "/data/user/"))

    backend: Optional[PrivilegeBackend] = None
    if args.backend is not None or not is_local_db:
        BackendMode = _lazy("BackendMode")
        BackendUnavailableError = _lazy("BackendUnavailableError")
        create_backend = _lazy("create_backend")
        try:
            backend = create_backend(
                args.backend or BackendMode.AUTO,
                adb_serial=args.adb_serial,
                rish_path=args.rish_path,
            )
        except (BackendUnavailableError, ValueError) as exc:
            print(f"Backend error: {exc}", file=sys.stderr)
            return 1

    try:
        result = extract_cookie(pkg, backend=backend, db_path=db_path)
    except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"Cookie extraction failed: {exc}", file=sys.stderr)
        return 1

    out_file_str: Optional[str] = None
    if args.out_file:
        out_path = Path(args.out_file)
        try:
            _write_secret_file_0600(out_path, result.cookie + "\n")
            out_file_str = str(out_path)
        except OSError as exc:
            print(f"Failed writing extracted cookie file {out_path}: {exc}", file=sys.stderr)
            return 1

    payload: dict[str, Any] = {
        "ok": True,
        "package": pkg,
        "source_path": result.source_path,
        "host_key": result.host_key,
        "name": result.name,
        "is_valid_format": result.is_valid_format,
        "masked_cookie": result.masked_cookie,
    }
    if out_file_str is not None:
        payload["out_file"] = out_file_str
    if args.reveal:
        payload["cookie"] = result.cookie
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_check_cookies(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    AuthClient = _lazy("AuthClient")
    AuthInvalidError = _lazy("AuthInvalidError")
    RobloxApiError = _lazy("RobloxApiError")
    resolve_cookie_ref = _lazy("resolve_cookie_ref")
    mask_cookie = _lazy("mask_cookie")
    validate_roblosecurity = _lazy("validate_roblosecurity")
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"Failed to load config: {exc}", file=sys.stderr)
        return 1

    if not cfg.accounts:
        print("No accounts configured.")
        return 0

    effective_url = args.users_base_url or os.environ.get("POTATO_USERS_BASE_URL")
    client = AuthClient(base_url=effective_url) if effective_url else AuthClient()

    all_valid = True
    print(f"Checking cookies for {len(cfg.accounts)} account(s):")
    for acc in cfg.accounts:
        enabled_note = "" if acc.enabled else " [disabled]"
        cookie = resolve_cookie_ref(acc.cookie_env_or_ref)
        if not cookie:
            all_valid = False
            print(
                f"  [MISSING] {acc.id} ({acc.package_name}){enabled_note}: "
                f"status=missing user_id=- username=- cookie=none "
                f"(ref={acc.cookie_env_or_ref!r})"
            )
            continue

        masked = mask_cookie(cookie)
        if not validate_roblosecurity(cookie):
            all_valid = False
            print(
                f"  [INVALID] {acc.id} ({acc.package_name}){enabled_note}: "
                f"status=invalid_format user_id=- username=- cookie={masked}"
            )
            continue

        try:
            user = client.check_cookie_authenticated(cookie)
            uid = user.get("id")
            uname = user.get("name") or "-"
            dname = user.get("displayName")
            display_part = f" displayName={dname}" if dname else ""
            print(
                f"  [VALID] {acc.id} ({acc.package_name}){enabled_note}: "
                f"status=valid user_id={uid} username={uname}{display_part} cookie={masked}"
            )
        except AuthInvalidError:
            all_valid = False
            print(
                f"  [401] {acc.id} ({acc.package_name}){enabled_note}: "
                f"status=unauthorized (401) user_id=- username=- cookie={masked}"
            )
        except RobloxApiError as exc:
            all_valid = False
            print(
                f"  [ERROR] {acc.id} ({acc.package_name}){enabled_note}: "
                f"status=api_error ({exc.status_code or 'network'}) user_id=- username=- "
                f"cookie={masked} detail={exc.message}"
            )

    return 0 if all_valid else 1


def _cmd_screen_check(args: argparse.Namespace) -> int:
    analyze_roblox_screen = _lazy("analyze_roblox_screen")
    to_serializable = _lazy("to_serializable")
    png_bytes: Optional[bytes] = None
    source_label: str = ""

    if args.png_file:
        png_path = Path(args.png_file)
        try:
            png_bytes = png_path.read_bytes()
        except OSError as exc:
            print(f"Failed to read PNG file {png_path}: {exc}", file=sys.stderr)
            return 1
        source_label = str(png_path)
    else:
        BackendMode = _lazy("BackendMode")
        BackendUnavailableError = _lazy("BackendUnavailableError")
        create_backend = _lazy("create_backend")
        mode: str | BackendMode = BackendMode.MOCK if args.mock else args.backend
        try:
            backend = create_backend(
                mode,
                adb_serial=args.adb_serial,
                rish_path=args.rish_path,
            )
        except (BackendUnavailableError, ValueError) as exc:
            print(f"Backend error: {exc}", file=sys.stderr)
            return 1

        png_bytes = backend.capture_screencap_png()
        source_label = f"backend:{backend.name}"
        if not png_bytes:
            print(
                f"Failed to capture screenshot via backend '{backend.name}' (screencap unavailable or empty).",
                file=sys.stderr,
            )
            return 1

    try:
        result = analyze_roblox_screen(png_bytes)
    except ValueError as exc:
        print(f"Invalid PNG image ({source_label}): {exc}", file=sys.stderr)
        return 1

    payload = to_serializable(result)
    payload["ok"] = True
    payload["source"] = source_label
    print(json.dumps(payload, indent=2))
    return 0


def _ascii_fallback(text: str) -> str:
    unicodedata = _lazy("unicodedata")
    replaced = text.replace("đ", "d").replace("Đ", "D")
    normalized = unicodedata.normalize("NFKD", replaced)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def _menu_print(text: str = "") -> None:
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    if enc.lower().replace("-", "").replace("_", "") == "utf8":
        try:
            print(text)
            return
        except UnicodeEncodeError:
            pass
    try:
        text.encode(enc)
        print(text)
    except (UnicodeEncodeError, LookupError):
        print(_ascii_fallback(text).encode(enc, errors="replace").decode(enc, errors="replace"))


def _prompt_menu(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    _menu_print(f"{prompt}{suffix}: ")
    entered = _sanitize_terminal_paste_input(input())
    return entered if entered else default


def _unique_account_id(base_id: str, existing_ids: set[str]) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "_.-") else "_" for ch in base_id).strip("._")
    if not cleaned:
        cleaned = "acc-import"
    if cleaned not in existing_ids:
        return cleaned
    suffix = 2
    while f"{cleaned}-{suffix}" in existing_ids:
        suffix += 1
    return f"{cleaned}-{suffix}"


def _cmd_import_cookies(args: argparse.Namespace) -> int:
    load_cookies_from_file = _lazy("load_cookies_from_file")
    load_config = _lazy("load_config")
    PotatoConfig = _lazy("PotatoConfig")
    AuthClient = _lazy("AuthClient")
    batch_import_and_verify_cookies = _lazy("batch_import_and_verify_cookies")
    validate_package_name = _lazy("validate_package_name")
    AccountProfile = _lazy("AccountProfile")
    JoinMode = _lazy("JoinMode")
    save_config = _lazy("save_config")
    cookie_file = Path(args.file)
    try:
        cookies = load_cookies_from_file(cookie_file)
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"Failed reading cookie file {cookie_file}: {exc}", file=sys.stderr)
        return 1

    if not cookies:
        print(f"No .ROBLOSECURITY cookies found in {cookie_file}.", file=sys.stderr)
        return 1

    cfg_path = Path(args.config)
    if cfg_path.is_file():
        try:
            cfg = load_config(cfg_path)
        except (OSError, ValueError) as exc:
            print(f"Failed to load config {cfg_path}: {exc}", file=sys.stderr)
            return 1
    else:
        cfg = PotatoConfig(accounts=[])

    effective_url = args.users_base_url or os.environ.get("POTATO_USERS_BASE_URL")
    client = AuthClient(base_url=effective_url) if effective_url else AuthClient()

    out_dir: Optional[Path]
    if args.dry_run:
        out_dir = None
    elif args.out_dir:
        out_dir = Path(args.out_dir)
    else:
        out_dir = cfg_path.resolve().parent / ".cookies"

    try:
        results = batch_import_and_verify_cookies(
            cookies,
            client,
            out_dir=out_dir,
            prefix="acc",
            include_raw=False,
        )
    except (OSError, ValueError) as exc:
        print(f"Batch cookie verification failed: {exc}", file=sys.stderr)
        return 1

    try:
        default_pkg = validate_package_name(getattr(args, "package", None) or "com.roblox.client")
    except ValueError as exc:
        print(f"Invalid --package: {exc}", file=sys.stderr)
        return 1

    raw_place_id_arg = getattr(args, "place_id", None)
    default_place_id = 2753915549 if raw_place_id_arg is None else int(raw_place_id_arg)
    if default_place_id <= 0:
        print("--place-id must be > 0", file=sys.stderr)
        return 1

    existing_ids: set[str] = {acc.id for acc in cfg.accounts}
    used_account_ids: set[str] = set()
    enabled_packages: set[str] = {acc.package_name for acc in cfg.accounts if acc.enabled}

    valid_count = 0
    print(f"Imported & checked {len(results)} cookie(s) from {cookie_file}:")
    for entry in results:
        idx = entry["index"]
        masked = entry.get("masked_cookie") or "<redacted>"
        if not entry.get("valid"):
            status = str(entry.get("status") or "error")
            code = entry.get("status_code")
            tag = "401" if code == 401 else status.upper()
            err_detail = entry.get("error") or status
            print(f"  [{tag}] #{idx}: status={status} cookie={masked} detail={err_detail}")
            continue

        valid_count += 1
        uid = entry.get("user_id")
        uname = entry.get("username")
        cookie_ref = entry.get("cookie_ref")

        matched_acc: Optional[AccountProfile] = None
        if uid is not None:
            for acc in cfg.accounts:
                if acc.id not in used_account_ids and acc.user_id == uid:
                    matched_acc = acc
                    break
        if matched_acc is None and uname:
            uname_low = str(uname).strip().lower()
            for acc in cfg.accounts:
                if (
                    acc.id not in used_account_ids
                    and acc.username
                    and acc.username.strip().lower() == uname_low
                ):
                    matched_acc = acc
                    break
        if matched_acc is None:
            for acc in cfg.accounts:
                if (
                    acc.id not in used_account_ids
                    and acc.user_id is None
                    and not acc.username
                ):
                    matched_acc = acc
                    break

        if matched_acc is not None:
            matched_acc.user_id = uid
            matched_acc.username = uname
            if cookie_ref:
                matched_acc.cookie_env_or_ref = cookie_ref
            used_account_ids.add(matched_acc.id)
            action_note = f"updated account '{matched_acc.id}'"
        else:
            candidate_base = f"acc-{uid}" if uid is not None else f"acc-import-{idx}"
            new_id = _unique_account_id(candidate_base, existing_ids)
            existing_ids.add(new_id)
            used_account_ids.add(new_id)
            can_enable = default_pkg not in enabled_packages
            if can_enable:
                enabled_packages.add(default_pkg)
            new_acc = AccountProfile(
                id=new_id,
                name=str(uname or f"Imported {idx}"),
                package_name=default_pkg,
                enabled=can_enable,
                user_id=uid,
                username=uname,
                place_id=default_place_id,
                join_mode=JoinMode.PUBLIC,
                cookie_env_or_ref=cookie_ref,
            )
            cfg.accounts.append(new_acc)
            action_note = (
                f"created account '{new_id}'"
                if can_enable
                else f"created account '{new_id}' (disabled: duplicate package {default_pkg})"
            )

        ref_display = cookie_ref or "(dry-run)"
        print(
            f"  [VALID] #{idx}: user_id={uid} username={uname or '-'} "
            f"cookie={masked} ref={ref_display} -> {action_note}"
        )

    if args.dry_run:
        print(
            f"Dry-run complete: {valid_count}/{len(results)} valid "
            "(config and .cookie files not written)."
        )
    elif valid_count > 0:
        try:
            saved = save_config(cfg, cfg_path)
        except (OSError, ValueError) as exc:
            print(f"Failed saving updated config {cfg_path}: {exc}", file=sys.stderr)
            return 1
        print(f"Saved {valid_count}/{len(results)} verified account(s) to {saved}")
    else:
        print("No valid cookies verified; config was not modified.", file=sys.stderr)

    return 0 if valid_count > 0 else 1


def _cmd_ios_link(args: argparse.Namespace) -> int:
    JoinMode = _lazy("JoinMode")
    build_ios_shortcut_links = _lazy("build_ios_shortcut_links")
    load_config = _lazy("load_config")
    to_serializable = _lazy("to_serializable")
    profile: Any
    label = "Custom Target"

    if args.config:
        try:
            cfg = load_config(args.config)
        except (OSError, ValueError) as exc:
            print(f"Failed to load config: {exc}", file=sys.stderr)
            return 1
        if not cfg.accounts:
            print(f"No accounts found in {args.config}.", file=sys.stderr)
            return 1

        target_acc: Optional[AccountProfile] = None
        if args.account:
            for acc in cfg.accounts:
                if acc.id == args.account:
                    target_acc = acc
                    break
            if target_acc is None:
                available = ", ".join(a.id for a in cfg.accounts)
                print(
                    f"Account {args.account!r} not found in {args.config}. Available: {available}",
                    file=sys.stderr,
                )
                return 1
        else:
            target_acc = cfg.accounts[0]

        profile_dict = dict(to_serializable(target_acc))
        if args.join_mode:
            profile_dict["join_mode"] = args.join_mode
        if args.place_id is not None:
            profile_dict["place_id"] = args.place_id
        if args.job_id is not None:
            profile_dict["job_id"] = args.job_id
            if not args.join_mode:
                profile_dict["join_mode"] = JoinMode.JOB_ID.value
        if args.private_server is not None:
            profile_dict["private_server_code"] = args.private_server
            if not args.join_mode:
                profile_dict["join_mode"] = JoinMode.PRIVATE_SERVER_LINK.value
        if args.share_code is not None:
            profile_dict["share_code"] = args.share_code
            if not args.join_mode:
                profile_dict["join_mode"] = JoinMode.SHARE_LINK.value
        if args.launch_data is not None:
            profile_dict["launch_data"] = args.launch_data
        profile = profile_dict
        label = f"Account {target_acc.id} ({target_acc.name})"
    else:
        if args.account:
            print("--account requires --config <path>.", file=sys.stderr)
            return 1
        if args.place_id is None and not args.private_server and not args.share_code:
            print(
                "Specify --config [--account] or --place-id (or --private-server / --share-code).",
                file=sys.stderr,
            )
            return 1

        if args.join_mode:
            join_mode = args.join_mode
        elif args.share_code:
            join_mode = JoinMode.SHARE_LINK.value
        elif args.private_server:
            join_mode = JoinMode.PRIVATE_SERVER_LINK.value
        elif args.job_id:
            join_mode = JoinMode.JOB_ID.value
        else:
            join_mode = JoinMode.PUBLIC.value

        profile = {
            "place_id": args.place_id if args.place_id is not None else 0,
            "join_mode": join_mode,
            "job_id": args.job_id,
            "private_server_code": args.private_server,
            "share_code": args.share_code,
            "launch_data": args.launch_data,
        }

    try:
        links = build_ios_shortcut_links(profile)
    except ValueError as exc:
        print(f"Failed generating iOS links: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "target": label, **links}, indent=2))
        return 0

    print(f"iOS / Apple Shortcuts Links ({label}):")
    print(f"  direct_uri     : {links['direct_uri']}")
    print(f"  legacy_uri     : {links['legacy_uri'] or '-'}")
    print(f"  web_url        : {links['web_url']}")
    print(f"  universal_link : {links['universal_link']}")
    return 0


def _cmd_add_account(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    PotatoConfig = _lazy("PotatoConfig")
    config_to_dict = _lazy("config_to_dict")
    JoinMode = _lazy("JoinMode")
    config_from_dict = _lazy("config_from_dict")
    validate_config = _lazy("validate_config")
    save_config = _lazy("save_config")
    validate_roblosecurity = _lazy("validate_roblosecurity")
    mask_cookie = _lazy("mask_cookie")
    cfg_path = Path(args.config)
    if cfg_path.is_file():
        try:
            cfg = load_config(cfg_path)
        except (OSError, ValueError) as exc:
            print(f"Failed to load config {cfg_path}: {exc}", file=sys.stderr)
            return 1
    elif getattr(args, "create", False):
        cfg = PotatoConfig(accounts=[])
    else:
        print(
            f"Config file not found: {cfg_path} (pass --create to create a new config).",
            file=sys.stderr,
        )
        return 1

    acc_id = str(args.id).strip()
    if not acc_id:
        print("Account --id must not be empty.", file=sys.stderr)
        return 1

    cfg_dict = config_to_dict(cfg)
    accounts_list = list(cfg_dict.get("accounts") or [])
    existing_idx: Optional[int] = None
    for idx, existing in enumerate(accounts_list):
        if isinstance(existing, Mapping) and existing.get("id") == acc_id:
            existing_idx = idx
            break

    if existing_idx is not None:
        entry = dict(accounts_list[existing_idx])
        if args.name is not None:
            entry["name"] = args.name
        if args.package is not None:
            entry["package_name"] = args.package
        if args.place_id is not None:
            entry["place_id"] = args.place_id
        if args.join_mode is not None:
            new_mode = str(args.join_mode).strip().lower()
            entry["join_mode"] = args.join_mode
            if new_mode != JoinMode.PRIVATE_SERVER_LINK.value and args.private_server is None:
                entry["private_server_code"] = None
            if new_mode != JoinMode.SHARE_LINK.value and args.share_code is None:
                entry["share_code"] = None
            if new_mode != JoinMode.JOB_ID.value and args.job_id is None:
                entry["job_id"] = None
        if args.job_id is not None:
            entry["job_id"] = args.job_id
        if args.private_server is not None:
            entry["private_server_code"] = args.private_server
        if args.share_code is not None:
            entry["share_code"] = args.share_code
        if args.launch_data is not None:
            entry["launch_data"] = args.launch_data
        if args.executor_workspace is not None:
            entry["executor_workspace"] = args.executor_workspace
        if args.cookie_ref is not None:
            entry["cookie_env_or_ref"] = args.cookie_ref
        if getattr(args, "backup_cookies_file", None) is not None:
            entry["backup_cookies_file"] = args.backup_cookies_file
        if getattr(args, "disabled", False):
            entry["enabled"] = False
        accounts_list[existing_idx] = entry
        verb = "Updated"
    else:
        if args.join_mode:
            inferred_mode = args.join_mode
        elif args.share_code:
            inferred_mode = JoinMode.SHARE_LINK.value
        elif args.private_server:
            inferred_mode = JoinMode.PRIVATE_SERVER_LINK.value
        elif args.job_id:
            inferred_mode = JoinMode.JOB_ID.value
        else:
            inferred_mode = JoinMode.PUBLIC.value

        entry = {
            "id": acc_id,
            "name": args.name if args.name is not None else acc_id,
            "package_name": args.package if args.package is not None else "com.roblox.client",
            "enabled": not bool(getattr(args, "disabled", False)),
            "join_mode": inferred_mode,
        }
        if args.place_id is not None:
            entry["place_id"] = args.place_id
        elif inferred_mode == JoinMode.SHARE_LINK.value:
            entry["place_id"] = 0
        if args.job_id is not None:
            entry["job_id"] = args.job_id
        if args.private_server is not None:
            entry["private_server_code"] = args.private_server
        if args.share_code is not None:
            entry["share_code"] = args.share_code
        if args.launch_data is not None:
            entry["launch_data"] = args.launch_data
        if args.executor_workspace is not None:
            entry["executor_workspace"] = args.executor_workspace
        if args.cookie_ref is not None:
            entry["cookie_env_or_ref"] = args.cookie_ref
        if getattr(args, "backup_cookies_file", None) is not None:
            entry["backup_cookies_file"] = args.backup_cookies_file
        accounts_list.append(entry)
        verb = "Added"

    cfg_dict["accounts"] = accounts_list
    try:
        new_cfg = config_from_dict(cfg_dict)
        validate_config(new_cfg)
        saved = save_config(new_cfg, cfg_path)
    except (ValueError, OSError) as exc:
        print(f"Account validation/save failed: {exc}", file=sys.stderr)
        return 1

    saved_acc = next(a for a in new_cfg.accounts if a.id == acc_id)
    cookie_display = saved_acc.cookie_env_or_ref or "-"
    if saved_acc.cookie_env_or_ref and validate_roblosecurity(saved_acc.cookie_env_or_ref):
        cookie_display = mask_cookie(saved_acc.cookie_env_or_ref)
    print(
        f"{verb} account '{saved_acc.id}' ({saved_acc.name}) in {saved}: "
        f"pkg={saved_acc.package_name} mode={saved_acc.join_mode.value} "
        f"place_id={saved_acc.place_id} enabled={saved_acc.enabled} cookie={cookie_display}"
    )
    return 0


def _cmd_resolve_link(args: argparse.Namespace) -> int:
    parse_share_link_input = _lazy("parse_share_link_input")
    resolve_cookie_ref = _lazy("resolve_cookie_ref")
    ShareLinkResolver = _lazy("ShareLinkResolver")
    RobloxApiError = _lazy("RobloxApiError")
    build_roblox_uri = _lazy("build_roblox_uri")
    JoinMode = _lazy("JoinMode")
    try:
        link_id, link_type = parse_share_link_input(args.url)
    except ValueError as exc:
        print(f"Invalid share URL/code: {exc}", file=sys.stderr)
        return 1

    cookie_val: Optional[str] = None
    if args.cookie:
        raw_cookie = args.cookie.strip()
        resolved_ck = resolve_cookie_ref(raw_cookie)
        if raw_cookie.startswith(("env:", "file:")) and not resolved_ck:
            print(f"Failed resolving cookie reference: {raw_cookie}", file=sys.stderr)
            return 1
        cookie_val = resolved_ck if resolved_ck is not None else raw_cookie
    else:
        env_ck = (
            os.environ.get("ROBLOX_COOKIE")
            or os.environ.get("ROBLOX_COOKIE_1")
            or ""
        ).strip()
        if env_ck:
            cookie_val = env_ck

    if not cookie_val:
        print(
            "Missing .ROBLOSECURITY cookie: pass --cookie <val|env:VAR|file:PATH> or set ROBLOX_COOKIE.",
            file=sys.stderr,
        )
        return 1

    effective_api_url = args.api_base_url or os.environ.get("POTATO_APIS_BASE_URL")
    resolver = ShareLinkResolver(base_url=effective_api_url) if effective_api_url else ShareLinkResolver()
    try:
        resolved = resolver.resolve_share_link(link_id, cookie_val, link_type=link_type)
    except (RobloxApiError, ValueError) as exc:
        print(f"Failed resolving share link {link_id!r}: {exc}", file=sys.stderr)
        return 1

    target_place = resolved.place_id
    link_code = resolved.private_server_access_code
    try:
        if link_code and target_place:
            roblox_uri = build_roblox_uri(
                {
                    "join_mode": JoinMode.PRIVATE_SERVER_LINK.value,
                    "place_id": target_place,
                    "private_server_code": link_code,
                    "launch_data": resolved.launch_data,
                }
            )
        elif resolved.game_instance_id and target_place:
            roblox_uri = build_roblox_uri(
                {
                    "join_mode": JoinMode.JOB_ID.value,
                    "place_id": target_place,
                    "job_id": resolved.game_instance_id,
                    "launch_data": resolved.launch_data,
                }
            )
        elif target_place:
            roblox_uri = build_roblox_uri(
                {
                    "join_mode": JoinMode.PUBLIC.value,
                    "place_id": target_place,
                    "launch_data": resolved.launch_data,
                }
            )
        else:
            roblox_uri = build_roblox_uri(
                {
                    "join_mode": JoinMode.SHARE_LINK.value,
                    "share_code": resolved.link_id,
                    "launch_data": resolved.launch_data,
                }
            )
    except ValueError as exc:
        print(f"Resolved share link, but failed building URI: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "ok": True,
                    "link_id": resolved.link_id,
                    "link_type": resolved.link_type,
                    "status": resolved.status,
                    "place_id": target_place,
                    "universe_id": resolved.universe_id,
                    "link_code": link_code,
                    "game_instance_id": resolved.game_instance_id,
                    "launch_data": resolved.launch_data,
                    "roblox_uri": roblox_uri,
                },
                indent=2,
            )
        )
        return 0

    print("Resolved Share Link:")
    print(f"  link_id    : {resolved.link_id}")
    print(f"  link_type  : {resolved.link_type}")
    print(f"  status     : {resolved.status or '-'}")
    print(f"  place_id   : {target_place if target_place is not None else '-'}")
    print(f"  link_code  : {link_code or '-'}")
    print(f"  job_id     : {resolved.game_instance_id or '-'}")
    print(f"  roblox_uri : {roblox_uri}")
    return 0


def _cmd_rotate_cookie(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    AuthClient = _lazy("AuthClient")
    resolve_cookie_ref = _lazy("resolve_cookie_ref")
    tempfile = _lazy("tempfile")
    rotate_backup_cookie = _lazy("rotate_backup_cookie")
    NoValidBackupCookieError = _lazy("NoValidBackupCookieError")
    mask_cookie = _lazy("mask_cookie")
    validate_config = _lazy("validate_config")
    save_config = _lazy("save_config")
    create_backend = _lazy("create_backend")
    inject_cookie = _lazy("inject_cookie")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    RootRequiredError = _lazy("RootRequiredError")
    cfg_path = Path(args.config)
    try:
        cfg = load_config(cfg_path)
    except (OSError, ValueError) as exc:
        print(f"Failed to load config {cfg_path}: {exc}", file=sys.stderr)
        return 1

    target_acc: Optional[AccountProfile] = None
    for acc in cfg.accounts:
        if acc.id == args.account:
            target_acc = acc
            break
    if target_acc is None:
        available = ", ".join(a.id for a in cfg.accounts) or "(none)"
        print(
            f"Account {args.account!r} not found in {cfg_path}. Available: {available}",
            file=sys.stderr,
        )
        return 1

    raw_pool = (args.pool_file or target_acc.backup_cookies_file or "").strip()
    if not raw_pool:
        print(
            f"No backup cookie pool configured for {target_acc.id}; pass --pool-file or set backup_cookies_file.",
            file=sys.stderr,
        )
        return 1

    pool_path = Path(raw_pool).expanduser()
    if not pool_path.is_file() and not pool_path.is_absolute():
        candidate = cfg_path.resolve().parent / pool_path
        if candidate.is_file():
            pool_path = candidate

    effective_url = args.users_base_url or os.environ.get("POTATO_USERS_BASE_URL")
    client = AuthClient(base_url=effective_url) if effective_url else AuthClient()

    current_cookie = resolve_cookie_ref(target_acc.cookie_env_or_ref)
    exclude = (current_cookie,) if (current_cookie and current_cookie.strip()) else ()

    safe_id = (
        "".join(ch if (ch.isalnum() or ch in "_.-") else "_" for ch in target_acc.id).strip("._")
        or "acc"
    )
    out_cookie_file = (
        Path(args.out_file)
        if args.out_file
        else (cfg_path.resolve().parent / ".cookies" / f"{safe_id}.cookie")
    )

    try:
        if getattr(args, "dry_run", False):
            real_used = Path(f"{pool_path}.used")
            with tempfile.TemporaryDirectory(prefix="potato_rotate_dry_") as tmpdir:
                preview_used = Path(tmpdir) / "preview.used"
                if real_used.is_file():
                    preview_used.write_bytes(real_used.read_bytes())
                result = rotate_backup_cookie(
                    pool_path,
                    auth_client=client,
                    out_cookie_file=None,
                    exclude_cookies=exclude,
                    exhausted_log_path=preview_used,
                    validate_auth=True,
                )
        else:
            result = rotate_backup_cookie(
                pool_path,
                auth_client=client,
                out_cookie_file=out_cookie_file,
                exclude_cookies=exclude,
                validate_auth=True,
            )
    except (NoValidBackupCookieError, FileNotFoundError, OSError, ValueError) as exc:
        msg = str(exc)
        if current_cookie and current_cookie.strip():
            msg = msg.replace(current_cookie.strip(), mask_cookie(current_cookie.strip()))
        print(f"Cookie rotation failed: {msg}", file=sys.stderr)
        return 1

    injected = False
    if not getattr(args, "dry_run", False):
        target_acc.cookie_env_or_ref = str(result["cookie_ref"])
        if result.get("user_id") is not None:
            target_acc.user_id = result["user_id"]
        if result.get("username") is not None:
            target_acc.username = result["username"]
        try:
            validate_config(cfg)
            save_config(cfg, cfg_path)
        except (OSError, ValueError) as exc:
            print(f"Rotated cookie written, but failed saving config {cfg_path}: {exc}", file=sys.stderr)
            return 1

        if getattr(args, "inject", False):
            backend_mode = args.backend or cfg.backend_mode
            try:
                backend = create_backend(
                    backend_mode,
                    adb_serial=args.adb_serial or cfg.adb_serial,
                    rish_path=args.rish_path or cfg.rish_path,
                )
                inject_cookie(target_acc.package_name, str(result["cookie"]), backend=backend)
                injected = True
            except (BackendUnavailableError, RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
                print(f"Rotated & saved cookie, but Root injection failed: {exc}", file=sys.stderr)
                return 1

    prefix = "Dry-run rotated" if getattr(args, "dry_run", False) else "Rotated"
    print(
        f"{prefix} cookie for '{target_acc.id}' ({target_acc.package_name}): "
        f"cookie={result['masked_cookie']} user_id={result.get('user_id') or '-'} "
        f"username={result.get('username') or '-'} "
        f"ref={result.get('cookie_ref') or '(dry-run)'} "
        f"remaining={result.get('remaining_candidates', 0)} "
        f"injected={injected}"
    )
    return 0


def _menu_cookie_manager(
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    _lazy("termux_menu").menu_cookie_manager(
        default_cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
        cli_mod=sys.modules[__name__],
    )


def _menu_display_optimizer(
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    _lazy("termux_menu").menu_display_optimizer(
        default_cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
        cli_mod=sys.modules[__name__],
    )


def _menu_ios_links(default_cfg: str) -> None:
    JoinMode = _lazy("JoinMode")
    _menu_print("")
    _menu_print("--- Tạo link iOS Shortcuts / Generate iOS Shortcuts Links ---")
    raw_target = _prompt_menu(
        "Nhập Place ID, VIP/Share URL, hoặc 'config' / Place ID, URL, or 'config'",
        "2753915549",
    )
    if raw_target.lower() == "config":
        cfg_file = _prompt_menu("Đường dẫn config.json / Config path", default_cfg)
        acc_id = ""
        if sys.stdin is not None and sys.stdin.isatty():
            acc_id = _prompt_menu("Account ID (bỏ trống lấy đầu tiên) / Account ID (blank=first)", "")
        _cmd_ios_link(
            argparse.Namespace(
                config=cfg_file,
                account=acc_id or None,
                place_id=None,
                join_mode=None,
                job_id=None,
                private_server=None,
                share_code=None,
                launch_data=None,
                json=False,
            )
        )
        return

    try:
        detected_target = _detect_target_from_url(raw_target)
    except ValueError as exc:
        print(f"Invalid URL: {exc}", file=sys.stderr)
        return

    if detected_target is not None:
        d_mode = str(detected_target["join_mode"])
        _cmd_ios_link(
            argparse.Namespace(
                config=None,
                account=None,
                place_id=detected_target.get("place_id") if d_mode != JoinMode.SHARE_LINK.value else None,
                join_mode=d_mode,
                job_id=detected_target.get("job_id"),
                private_server=detected_target.get("private_server_code"),
                share_code=detected_target.get("canonical_url") if d_mode == JoinMode.SHARE_LINK.value else None,
                launch_data=None,
                json=False,
            )
        )
        return

    if "://" in raw_target:
        lower = raw_target.lower()
        is_share = "/share" in lower or "share_links" in lower
        _cmd_ios_link(
            argparse.Namespace(
                config=None,
                account=None,
                place_id=None,
                join_mode=JoinMode.SHARE_LINK.value if is_share else JoinMode.PRIVATE_SERVER_LINK.value,
                job_id=None,
                private_server=None if is_share else raw_target,
                share_code=raw_target if is_share else None,
                launch_data=None,
                json=False,
            )
        )
        return

    try:
        place_id = int(raw_target)
    except ValueError:
        print(f"Invalid Place ID: {raw_target!r}", file=sys.stderr)
        return

    job_id: Optional[str] = None
    private_server: Optional[str] = None
    share_code: Optional[str] = None
    join_mode = JoinMode.PUBLIC.value

    if sys.stdin is not None and sys.stdin.isatty():
        raw_mode_in = _prompt_menu(
            "Join mode (public/job_id/private_server_link/share_link) or paste URL",
            JoinMode.PUBLIC.value,
        )
        try:
            mode_url = _detect_target_from_url(raw_mode_in)
        except ValueError as exc:
            print(f"Invalid URL: {exc}", file=sys.stderr)
            return
        if mode_url is not None:
            join_mode = str(mode_url["join_mode"])
            if mode_url.get("place_id"):
                place_id = int(mode_url["place_id"])
            job_id = mode_url.get("job_id")
            private_server = mode_url.get("private_server_code")
            share_code = mode_url.get("canonical_url") if join_mode == JoinMode.SHARE_LINK.value else None
        else:
            mode_in = raw_mode_in.strip().lower()
            join_mode = mode_in
            if mode_in == JoinMode.JOB_ID.value:
                job_id = _prompt_menu("Job ID", "")
            elif mode_in == JoinMode.PRIVATE_SERVER_LINK.value:
                ps_in = _prompt_menu("Private server code or URL", "")
                try:
                    ps_url = _detect_target_from_url(ps_in)
                except ValueError as exc:
                    print(f"Invalid URL: {exc}", file=sys.stderr)
                    return
                if ps_url is not None:
                    join_mode = str(ps_url["join_mode"])
                    if ps_url.get("place_id"):
                        place_id = int(ps_url["place_id"])
                    private_server = ps_url.get("private_server_code")
                    share_code = ps_url.get("canonical_url") if join_mode == JoinMode.SHARE_LINK.value else None
                else:
                    private_server = ps_in
            elif mode_in == JoinMode.SHARE_LINK.value:
                sh_in = _prompt_menu("Share code or URL", "")
                try:
                    sh_url = _detect_target_from_url(sh_in)
                except ValueError as exc:
                    print(f"Invalid URL: {exc}", file=sys.stderr)
                    return
                if sh_url is not None:
                    join_mode = str(sh_url["join_mode"])
                    if sh_url.get("place_id"):
                        place_id = int(sh_url["place_id"])
                    private_server = sh_url.get("private_server_code")
                    share_code = sh_url.get("canonical_url") if join_mode == JoinMode.SHARE_LINK.value else None
                else:
                    share_code = sh_in

    _cmd_ios_link(
        argparse.Namespace(
            config=None,
            account=None,
            place_id=place_id,
            join_mode=join_mode,
            job_id=job_id or None,
            private_server=private_server or None,
            share_code=share_code or None,
            launch_data=None,
            json=False,
        )
    )


def _cmd_sync_cookies(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    PotatoConfig = _lazy("PotatoConfig")
    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    detect_environment = _lazy("detect_environment")
    termux_menu = _lazy("termux_menu")
    AuthClient = _lazy("AuthClient")
    sync_cookies_from_device_clones = _lazy("sync_cookies_from_device_clones")
    RootRequiredError = _lazy("RootRequiredError")
    discover_executor_paths = _lazy("discover_executor_paths")
    AccountProfile = _lazy("AccountProfile")
    JoinMode = _lazy("JoinMode")
    validate_config = _lazy("validate_config")
    save_config = _lazy("save_config")
    cfg_path = Path(args.config)
    creating_new = not cfg_path.is_file()
    if not creating_new:
        try:
            cfg = load_config(cfg_path)
        except (OSError, ValueError) as exc:
            print(f"Failed to load config {cfg_path}: {exc}", file=sys.stderr)
            return 1
    else:
        cfg = PotatoConfig(accounts=[])

    if getattr(args, "mock", False):
        mode: str | BackendMode = BackendMode.MOCK
    elif getattr(args, "backend", None):
        mode = args.backend
    elif not creating_new and cfg.backend_mode != BackendMode.AUTO:
        mode = cfg.backend_mode
    else:
        mode = BackendMode.AUTO

    try:
        backend = create_backend(
            mode,
            adb_serial=getattr(args, "adb_serial", None) or cfg.adb_serial,
            rish_path=getattr(args, "rish_path", None) or cfg.rish_path,
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    if not getattr(backend, "can_access_appdata", False):
        try:
            env = detect_environment(
                adb_serial=getattr(args, "adb_serial", None),
                rish_path=getattr(args, "rish_path", None),
                probe=False,
            )
            magisk_warn = termux_menu.detect_magisk_permission_warning(env, probed=False)
            if magisk_warn:
                print(f"[!] {magisk_warn}", file=sys.stderr)
        except Exception:
            pass
        print(
            f"sync-cookies requires Root (/data/data access); backend '{backend.name}' is non-root.",
            file=sys.stderr,
        )
        return 1

    packages = termux_menu._list_roblox_and_clone_packages(backend, prefixes=cfg.package_prefixes)
    if not packages:
        print("No Roblox or Clone packages detected on device.", file=sys.stderr)
        return 1

    verify_api = not bool(getattr(args, "no_verify", False))
    effective_url = getattr(args, "users_base_url", None) or os.environ.get("POTATO_USERS_BASE_URL")
    auth_client = (AuthClient(base_url=effective_url) if effective_url else AuthClient()) if verify_api else None
    out_dir = (
        Path(args.out_dir)
        if getattr(args, "out_dir", None)
        else (cfg_path.resolve().parent / ".cookies")
    )

    try:
        results = sync_cookies_from_device_clones(
            backend,
            packages,
            auth_client=auth_client,
            out_dir=out_dir,
            verify_api=verify_api,
            include_raw=False,
        )
    except (RootRequiredError, OSError, ValueError) as exc:
        print(f"Clone cookie sync failed: {exc}", file=sys.stderr)
        return 1

    raw_sync_pid = getattr(args, "place_id", None)
    default_place_id = 2753915549 if raw_sync_pid is None else int(raw_sync_pid)
    if default_place_id <= 0:
        print("--place-id must be > 0", file=sys.stderr)
        return 1

    discovered = discover_executor_paths(backend=backend, packages=packages)
    existing_ids: set[str] = {acc.id for acc in cfg.accounts}
    enabled_packages: set[str] = {acc.package_name for acc in cfg.accounts if acc.enabled}
    ok_count = 0

    print(f"Synced cookies across {len(results)} package(s) via {backend.name}:")
    for idx, row in enumerate(results):
        pkg = str(row.get("package_name") or "")
        if not row.get("ok"):
            print(
                f"  [FAIL] {pkg}: status={row.get('status')} error={row.get('error') or '-'}"
            )
            continue

        ok_count += 1
        uid = row.get("user_id")
        uname = row.get("username")
        dname = row.get("display_name")
        cookie_ref = row.get("cookie_ref")
        masked = row.get("masked_cookie") or "<redacted>"
        ws = termux_menu._assign_workspace_for_package(pkg, discovered, idx)

        matched: Optional[AccountProfile] = next(
            (a for a in cfg.accounts if a.package_name == pkg and a.enabled),
            None,
        ) or next(
            (a for a in cfg.accounts if a.package_name == pkg),
            None,
        )
        if matched is not None:
            if cookie_ref:
                matched.cookie_env_or_ref = str(cookie_ref)
            if uid is not None:
                matched.user_id = uid
            if uname:
                matched.username = uname
            if not matched.executor_workspace and ws:
                matched.executor_workspace = ws
            action_note = f"updated account '{matched.id}'"
        else:
            tag = (
                "global"
                if pkg == "com.roblox.client"
                else ("vng" if pkg == "com.roblox.client.vnggames" else "clone")
            )
            new_id = _unique_account_id(f"acc-{tag}-{idx + 1}", existing_ids)
            existing_ids.add(new_id)
            can_enable = pkg not in enabled_packages
            if can_enable:
                enabled_packages.add(pkg)
            new_acc = AccountProfile(
                id=new_id,
                name=str(uname or dname or f"Account {idx + 1} ({_classify_roblox_package(pkg)})"),
                package_name=pkg,
                enabled=can_enable,
                user_id=uid,
                username=uname,
                place_id=default_place_id,
                join_mode=JoinMode.PUBLIC,
                executor_workspace=ws,
                cookie_env_or_ref=cookie_ref,
            )
            cfg.accounts.append(new_acc)
            action_note = f"created account '{new_id}'"

        print(
            f"  [OK] {pkg} [{_classify_roblox_package(pkg)}]: status={row.get('status')} "
            f"user_id={uid if uid is not None else '-'} username={uname or '-'} "
            f"cookie={masked} -> {action_note}"
        )

    if ok_count == 0:
        print("No clone cookies were extracted/synced; config was not modified.", file=sys.stderr)
        return 1

    if creating_new:
        try:
            cfg.backend_mode = BackendMode(backend.name)
        except ValueError:
            cfg.backend_mode = BackendMode.AUTO
        if getattr(args, "adb_serial", None):
            cfg.adb_serial = args.adb_serial
        if getattr(args, "rish_path", None):
            cfg.rish_path = args.rish_path

    try:
        validate_config(cfg)
        saved = save_config(cfg, cfg_path)
    except (OSError, ValueError) as exc:
        print(f"Failed saving synced config {cfg_path}: {exc}", file=sys.stderr)
        return 1

    print(f"Saved {ok_count}/{len(results)} synced clone account(s) to {saved}")
    return 0


def _cmd_quick(args: argparse.Namespace) -> int:
    return int(_lazy("termux_menu").run_quick_setup_wizard(args, cli_mod=sys.modules[__name__]))


def _cmd_menu(args: argparse.Namespace) -> int:
    if getattr(args, "simple", False) and not getattr(args, "full", False):
        return int(_lazy("termux_menu").run_simple_menu(args, cli_mod=sys.modules[__name__]))
    return int(_lazy("termux_menu").run_termux_menu(args, cli_mod=sys.modules[__name__]))


def _cmd_simple(args: argparse.Namespace) -> int:
    return int(_lazy("termux_menu").run_simple_menu(args, cli_mod=sys.modules[__name__]))


def _cmd_shouko(args: argparse.Namespace) -> int:
    return int(_lazy("termux_menu").run_shouko_menu(args, cli_mod=sys.modules[__name__]))


def _cmd_open_all_tabs(args: argparse.Namespace) -> int:
    load_config = _lazy("load_config")
    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    HeartbeatStore = _lazy("HeartbeatStore")
    WatchdogEngine = _lazy("WatchdogEngine")
    if args.stagger is not None and args.stagger < 0:
        print(f"--stagger must be >= 0 (got {args.stagger!r})", file=sys.stderr)
        return 1

    cfg_path = Path(args.config)
    try:
        cfg = load_config(cfg_path)
    except (OSError, ValueError) as exc:
        print(f"Failed to load config: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "mock", False):
        cfg.backend_mode = BackendMode.MOCK
    elif getattr(args, "backend", None):
        cfg.backend_mode = BackendMode(args.backend)
    if getattr(args, "adb_serial", None):
        cfg.adb_serial = args.adb_serial
    if getattr(args, "rish_path", None):
        cfg.rish_path = args.rish_path

    try:
        backend = create_backend(
            cfg.backend_mode,
            adb_serial=cfg.adb_serial,
            rish_path=cfg.rish_path,
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    store = HeartbeatStore(cfg.accounts)
    engine = WatchdogEngine(
        cfg,
        config_path=cfg_path,
        backend=backend,
        heartbeat_store=store,
    )
    results = engine.open_all_tabs(
        stagger_sec=getattr(args, "stagger", None),
        freeform=getattr(args, "freeform", None),
    )
    if not results:
        print("No enabled accounts found in config.", file=sys.stderr)
        return 1

    ok_count = sum(1 for row in results if row.get("ok"))
    for row in results:
        tag = "OK" if row.get("ok") else "FAIL"
        win_info = (
            f" windowing_mode={row['windowing_mode']}"
            if row.get("windowing_mode") is not None
            else ""
        )
        fb_info = " (freeform_fallback)" if row.get("freeform_fallback") else ""
        err_info = f" err={row['error']}" if row.get("error") else ""
        print(
            f"[{tag}] {row.get('account_id')} ({row.get('package_name')})"
            f"{win_info}{fb_info} rc={row.get('returncode')}{err_info}"
        )
    print(f"Opened {ok_count}/{len(results)} enabled Roblox tab(s).")
    return 0 if ok_count == len(results) else 1


def _resolve_cookie_cli_backend(
    args: argparse.Namespace,
    *,
    db_path: Optional[str],
) -> Optional[PrivilegeBackend]:
    create_backend = _lazy("create_backend")
    BackendMode = _lazy("BackendMode")
    is_local_db = db_path is not None and not str(db_path).startswith(("/data/data/", "/data/user/"))
    if getattr(args, "mock", False):
        return create_backend(BackendMode.MOCK)
    if getattr(args, "backend", None) is not None or not is_local_db:
        return create_backend(
            getattr(args, "backend", None) or BackendMode.AUTO,
            adb_serial=getattr(args, "adb_serial", None),
            rish_path=getattr(args, "rish_path", None),
        )
    return None


def _cmd_logout_cookie(args: argparse.Namespace) -> int:
    validate_package_name = _lazy("validate_package_name")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    logout_cookie = _lazy("logout_cookie")
    RootRequiredError = _lazy("RootRequiredError")
    try:
        pkg = validate_package_name(args.package)
    except ValueError as exc:
        print(f"Invalid package name: {exc}", file=sys.stderr)
        return 1

    db_path: Optional[str] = getattr(args, "db_path", None)
    try:
        backend = _resolve_cookie_cli_backend(args, db_path=db_path)
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    try:
        result = logout_cookie(pkg, backend=backend, db_path=db_path)
    except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"Cookie logout failed: {exc}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "ok": True,
                "package": pkg,
                "target_path": result.target_path,
                "backup_path": result.backup_path,
                "removed_rows": result.removed_rows,
                "remaining_rows": result.remaining_rows,
                "removed_wal": result.removed_wal,
                "removed_shm": result.removed_shm,
                "removed_journal": result.removed_journal,
                "readback_verified": result.readback_verified,
                "owner": result.owner,
            },
            indent=2,
        )
    )
    return 0


def _cmd_fix_cookie(args: argparse.Namespace) -> int:
    validate_package_name = _lazy("validate_package_name")
    resolve_cookie_ref = _lazy("resolve_cookie_ref")
    parse_account_entry_line = _lazy("parse_account_entry_line")
    validate_roblosecurity = _lazy("validate_roblosecurity")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    AuthClient = _lazy("AuthClient")
    fix_login_cookie = _lazy("fix_login_cookie")
    RootRequiredError = _lazy("RootRequiredError")
    try:
        pkg = validate_package_name(args.package)
    except ValueError as exc:
        print(f"Invalid package name: {exc}", file=sys.stderr)
        return 1

    cookie_val: Optional[str] = None
    raw_input = getattr(args, "cookie", None)
    if raw_input is not None and str(raw_input).strip():
        raw_str = str(raw_input).strip()
        resolved = resolve_cookie_ref(raw_str)
        candidate = resolved if resolved is not None else raw_str
        try:
            parsed_cookie, _ = parse_account_entry_line(candidate)
        except ValueError:
            print(
                "Invalid .ROBLOSECURITY / TK:MK:CK cookie format (expected '_|WARNING:-DO-NOT-SHARE-THIS....').",
                file=sys.stderr,
            )
            return 1
        if not validate_roblosecurity(parsed_cookie):
            print(
                "Invalid .ROBLOSECURITY cookie format (expected '_|WARNING:-DO-NOT-SHARE-THIS....').",
                file=sys.stderr,
            )
            return 1
        cookie_val = candidate

    db_path: Optional[str] = getattr(args, "db_path", None)
    try:
        backend = _resolve_cookie_cli_backend(args, db_path=db_path)
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    auth_client: Optional[AuthClient] = None
    effective_url = getattr(args, "users_base_url", None) or os.environ.get("POTATO_USERS_BASE_URL")
    if getattr(args, "verify", False) or getattr(args, "users_base_url", None):
        auth_client = AuthClient(base_url=effective_url) if effective_url else AuthClient()

    try:
        result = fix_login_cookie(
            pkg,
            cookie=cookie_val,
            backend=backend,
            db_path=db_path,
            auth_client=auth_client,
        )
    except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"Fix login cookie failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


def _cmd_set_android_id(args: argparse.Namespace) -> int:
    BackendMode = _lazy("BackendMode")
    BackendUnavailableError = _lazy("BackendUnavailableError")
    create_backend = _lazy("create_backend")
    get_android_id = _lazy("get_android_id")
    set_android_id = _lazy("set_android_id")
    mode: str | BackendMode = (
        BackendMode.MOCK if getattr(args, "mock", False) else args.backend
    )
    try:
        backend = create_backend(
            mode,
            adb_serial=getattr(args, "adb_serial", None),
            rish_path=getattr(args, "rish_path", None),
        )
    except (BackendUnavailableError, ValueError) as exc:
        print(f"Backend error: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "show", False):
        cur = get_android_id(backend)
        print(
            json.dumps(
                {
                    "ok": cur is not None,
                    "backend": backend.name,
                    "android_id": cur,
                },
                indent=2,
            )
        )
        return 0 if cur is not None else 1

    try:
        res = set_android_id(
            backend,
            new_id=getattr(args, "android_id", None),
            dry_run=bool(getattr(args, "dry_run", False)),
        )
    except (ValueError, RuntimeError) as exc:
        print(f"set-android-id failed: {exc}", file=sys.stderr)
        return 1

    payload = dict(res)
    payload.setdefault("backend", backend.name)
    print(json.dumps(payload, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_install_boot(args: argparse.Namespace) -> int:
    use_root: Optional[bool] = None
    if getattr(args, "root", False):
        use_root = True
    elif getattr(args, "non_root", False):
        use_root = False
    try:
        res = _lazy("termux_menu").install_termux_boot_script(
            config_path=getattr(args, "config", "config.json"),
            boot_dir=getattr(args, "boot_dir", None),
            script_name=getattr(args, "name", "potato_rejoin.sh"),
            use_root=use_root,
            use_wakelock=not bool(getattr(args, "no_wakelock", False)),
            startup_delay_sec=int(getattr(args, "delay_sec", 8)),
            backend_mode=getattr(args, "backend", None),
            no_dashboard=bool(getattr(args, "no_dashboard", False)),
            command_hint=getattr(args, "command_hint", None),
        )
    except (OSError, ValueError) as exc:
        print(f"install-boot failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level `potato-rejoin` CLI parser."""
    BackendMode = _lazy("BackendMode")
    CheckMethod = _lazy("CheckMethod")
    JoinMode = _lazy("JoinMode")
    parser = argparse.ArgumentParser(
        prog="potato-rejoin",
        description="Potato Rejoin — Roblox Mobile watchdog, auto-rejoin, and web dashboard",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    parser.add_argument(
        "--mock",
        dest="top_mock",
        action="store_true",
        help="Use MockBackend simulation mode (applies to menu/run)",
    )

    sub = parser.add_subparsers(dest="command", required=False)

    # run
    p_run = sub.add_parser("run", help="Run the 5-phase watchdog loop and web dashboard")
    p_run.add_argument("--config", required=True, help="Path to JSON configuration file")
    p_run.add_argument(
        "--check-method",
        choices=[m.value for m in CheckMethod],
        default=None,
        help="Override configured liveness check method (hybrid, presence_process, heartbeat_process, screen_process)",
    )
    p_run.add_argument("--mock", action="store_true", help="Force MockBackend simulation mode")
    p_run.add_argument("--once", action="store_true", help="Execute a single watchdog tick and exit")
    p_run.add_argument("--no-tui", action="store_true", help="Disable ANSI TUI and emit plain logs")
    p_run.add_argument(
        "--tui-style",
        choices=_VALID_TUI_STYLES,
        default=None,
        help="Live ANSI TUI layout style (auto, shouko, wide; defaults to POTATO_TUI_STYLE or auto)",
    )
    p_run.add_argument("--no-dashboard", action="store_true", help="Disable HTTP Web Dashboard server")
    p_run.add_argument(
        "--open-browser",
        action="store_true",
        help="Open the Web Dashboard URL in the default browser on start",
    )
    p_run.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Override configured backend mode",
    )
    p_run.add_argument("--adb-serial", default=None, help="ADB device serial override")
    p_run.add_argument("--rish-path", default=None, help="Shizuku rish binary path override")
    p_run.set_defaults(func=_cmd_run)

    # init-config
    p_init = sub.add_parser("init-config", help="Write an example configuration JSON file")
    p_init.add_argument("--output", required=True, help="Destination JSON file path")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing non-empty file")
    p_init.set_defaults(func=_cmd_init_config)

    # doctor
    p_doc = sub.add_parser("doctor", help="Inspect OS, Termux, Root/Shizuku/ADB, and Roblox packages")
    p_doc.add_argument("--adb-serial", default=None, help="Optional ADB serial to probe")
    p_doc.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_doc.set_defaults(func=_cmd_doctor)

    # scan-packages
    p_scan = sub.add_parser("scan-packages", help="Scan installed Roblox Global/VNG/Clone packages")
    p_scan.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=BackendMode.AUTO.value,
        help="Backend mode used to run `pm list packages`",
    )
    p_scan.add_argument("--mock", action="store_true", help="Scan MockBackend simulation packages")
    p_scan.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_scan.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_scan.add_argument(
        "--prefix",
        default="com.roblox",
        help="Package prefix or comma-separated prefixes to scan (default: com.roblox)",
    )
    p_scan.set_defaults(func=_cmd_scan_packages)

    # test-rejoin
    p_test = sub.add_parser("test-rejoin", help="Test deep link URI and launch intent for one account")
    p_test.add_argument("--config", required=True, help="Path to JSON configuration file")
    p_test.add_argument("--account", required=True, help="Account id to test")
    p_test.add_argument(
        "--windowing-mode",
        type=int,
        default=None,
        help="Optional Android ActivityOptions windowing mode (e.g. 5 for Freeform)",
    )
    p_test.add_argument("--dry-run", action="store_true", help="Print URI/command without executing")
    p_test.add_argument("--mock", action="store_true", help="Execute against MockBackend")
    p_test.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Override configured backend mode",
    )
    p_test.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_test.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_test.set_defaults(func=_cmd_test_rejoin)

    # inject-cookie
    p_inj = sub.add_parser("inject-cookie", help="Inject .ROBLOSECURITY into WebView Cookies SQLite (Root-only for /data/data)")
    p_inj.add_argument("--package", required=True, help="Target Roblox package name")
    p_inj.add_argument("--cookie", required=True, help="Cookie value or env:VAR / file:PATH reference")
    p_inj.add_argument("--db-path", default=None, help="Optional direct SQLite Cookies DB path")
    p_inj.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override (non-root backends are rejected for /data/data)",
    )
    p_inj.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_inj.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_inj.set_defaults(func=_cmd_inject_cookie)

    # optimize
    p_opt = sub.add_parser("optimize", help="Apply configured display/animation/wakelock/FFlag optimizations")
    p_opt.add_argument("--config", required=True, help="Path to JSON configuration file")
    p_opt.add_argument("--mock", action="store_true", help="Run against MockBackend")
    p_opt.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Override configured backend mode",
    )
    p_opt.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_opt.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_opt.set_defaults(func=_cmd_optimize)

    # restore-display
    p_rest = sub.add_parser("restore-display", help="Reset wm size/density and release termux-wake-lock")
    p_rest.add_argument("--config", default=None, help="Optional path to JSON configuration file")
    p_rest.add_argument("--mock", action="store_true", help="Run against MockBackend")
    p_rest.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Override backend mode",
    )
    p_rest.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_rest.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_rest.set_defaults(func=_cmd_restore_display)

    # auto-setup
    p_setup = sub.add_parser(
        "auto-setup",
        help="Scan Roblox packages and executor folders to generate config.json",
    )
    p_setup.add_argument(
        "--output",
        default="config.json",
        help="Destination JSON file path (default: config.json)",
    )
    p_setup.add_argument(
        "--place-id",
        type=int,
        default=2753915549,
        help="Default Roblox PlaceId (default: 2753915549)",
    )
    p_setup.add_argument(
        "--join-mode",
        choices=[m.value for m in JoinMode],
        default=JoinMode.PUBLIC.value,
        help="Join mode (default: public)",
    )
    p_setup.add_argument(
        "--url",
        default=None,
        help="Optional Roblox Private Server URL or Share Link URL",
    )
    p_setup.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=BackendMode.AUTO.value,
        help="Backend mode for scanning packages/executors (default: auto)",
    )
    p_setup.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_setup.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_setup.add_argument("--mock", action="store_true", help="Run setup wizard against MockBackend")
    p_setup.add_argument(
        "--extract-cookies",
        action="store_true",
        help="Extract WebView .ROBLOSECURITY cookies when running with Root backend",
    )
    p_setup.add_argument(
        "--prefix",
        default="com.roblox,zam.delt",
        help="Package prefix or comma-separated prefixes to scan (default: com.roblox,zam.delt)",
    )
    p_setup.add_argument(
        "--non-interactive",
        action="store_true",
        help="Skip interactive prompts and use CLI defaults/flags",
    )
    p_setup.add_argument("--force", action="store_true", help="Overwrite existing non-empty file")
    p_setup.set_defaults(func=_cmd_auto_setup)

    # deploy-bridge
    p_dep = sub.add_parser(
        "deploy-bridge",
        help="Customize and deploy lua/potato_bridge.luau into executor Autoexecute folders",
    )
    p_dep.add_argument("--config", default=None, help="Optional config.json path for endpoint/token/backend")
    p_dep.add_argument(
        "--target-dir",
        action="append",
        default=None,
        help="Target Autoexecute directory (repeatable; auto-discovers if omitted)",
    )
    p_dep.add_argument(
        "--endpoint",
        default=None,
        help="HTTP dashboard endpoint written into CONFIG.HTTP_ENDPOINT (default: http://127.0.0.1:8787)",
    )
    p_dep.add_argument(
        "--fps-cap",
        type=int,
        default=0,
        help="FPS cap written into CONFIG.FPS_CAP (0 = unchanged)",
    )
    p_dep.add_argument(
        "--black-screen",
        action="store_true",
        help="Set CONFIG.BLACK_SCREEN = true to disable 3D rendering and cut GPU/heat",
    )
    p_dep.add_argument(
        "--low-gfx",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable/disable CONFIG.LOW_GFX_CLEANER (--low-gfx / --no-low-gfx; inherits config optimizer.lua_low_gfx when omitted, keeps FPS_CAP unchanged)",
    )
    p_dep.add_argument(
        "--script-url",
        default="",
        help="Optional HTTPS loadstring URL written into CONFIG.CUSTOM_SCRIPT_URL",
    )
    p_dep.add_argument(
        "--both-ext",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Write both potato_bridge.luau and potato_bridge.lua (default: enabled; --no-both-ext for .luau only)",
    )
    p_dep.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview target paths and rendered bytes without writing files",
    )
    p_dep.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Backend mode used for device discovery/file writing",
    )
    p_dep.add_argument("--mock", action="store_true", help="Run against MockBackend")
    p_dep.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_dep.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_dep.set_defaults(func=_cmd_deploy_bridge)

    # extract-cookie
    p_ext = sub.add_parser(
        "extract-cookie",
        help="Extract .ROBLOSECURITY from WebView Cookies SQLite (Root-only for /data/data)",
    )
    p_ext.add_argument("--package", required=True, help="Target Roblox package name")
    p_ext.add_argument("--db-path", default=None, help="Optional local or remote SQLite Cookies DB path")
    p_ext.add_argument(
        "--out-file",
        default=None,
        help="Optional destination file to write cookie with chmod 0600",
    )
    p_ext.add_argument(
        "--reveal",
        action="store_true",
        help="Include full raw cookie in stdout JSON (masked by default)",
    )
    p_ext.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override (non-root backends are rejected for /data/data)",
    )
    p_ext.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_ext.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_ext.set_defaults(func=_cmd_extract_cookie)

    # check-cookies
    p_chk = sub.add_parser(
        "check-cookies",
        help="Validate configured .ROBLOSECURITY cookies and live Roblox auth status",
    )
    p_chk.add_argument("--config", required=True, help="Path to JSON configuration file")
    p_chk.add_argument(
        "--users-base-url",
        default=None,
        help="Optional override for users.roblox.com API base URL",
    )
    p_chk.set_defaults(func=_cmd_check_cookies)

    # screen-check
    p_scr = sub.add_parser(
        "screen-check",
        help="Analyze a PNG file or device screenshot for Roblox disconnect modals or freezes",
    )
    p_scr.add_argument(
        "--png-file",
        default=None,
        help="Optional PNG screenshot file path to analyze instead of live screencap",
    )
    p_scr.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=BackendMode.AUTO.value,
        help="Backend mode for live device screencap (default: auto)",
    )
    p_scr.add_argument("--mock", action="store_true", help="Capture mock screen from MockBackend")
    p_scr.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_scr.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_scr.set_defaults(func=_cmd_screen_check)

    # import-cookies
    p_imp = sub.add_parser(
        "import-cookies",
        help="Batch import & verify .ROBLOSECURITY cookies (raw, .ROBLOSECURITY=, TK:MK:CK, TK|MK|CK, TK:CK) and update config.json",
    )
    p_imp.add_argument(
        "--file",
        required=True,
        help="Path to text file with one cookie or TK:MK:CK / TK|MK|CK / TK:CK entry per line",
    )
    p_imp.add_argument("--config", required=True, help="Path to config.json to update")
    p_imp.add_argument(
        "--out-dir",
        default=None,
        help="Directory for 0600 per-account .cookie files (default: <config_dir>/.cookies)",
    )
    p_imp.add_argument(
        "--users-base-url",
        default=None,
        help="Optional override for users.roblox.com API base URL",
    )
    p_imp.add_argument(
        "--place-id",
        type=int,
        default=2753915549,
        help="Default Place ID for newly created accounts (default: 2753915549)",
    )
    p_imp.add_argument(
        "--package",
        default="com.roblox.client",
        help="Default Android package for newly created accounts (default: com.roblox.client)",
    )
    p_imp.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify cookies without writing .cookie files or updating config.json",
    )
    p_imp.set_defaults(func=_cmd_import_cookies)

    # ios-link
    p_ios = sub.add_parser(
        "ios-link",
        help="Generate direct, legacy, web, and AppsFlyer universal links for Apple Shortcuts / iOS",
    )
    p_ios.add_argument("--config", default=None, help="Optional config.json path")
    p_ios.add_argument("--account", default=None, help="Optional account id inside --config")
    p_ios.add_argument("--place-id", type=int, default=None, help="Roblox Place ID")
    p_ios.add_argument(
        "--join-mode",
        choices=[m.value for m in JoinMode],
        default=None,
        help="Optional join mode override",
    )
    p_ios.add_argument("--job-id", default=None, help="Specific server JobId (gameInstanceId)")
    p_ios.add_argument("--private-server", default=None, help="Private server code or VIP URL")
    p_ios.add_argument("--share-code", default=None, help="Share link code or /share URL")
    p_ios.add_argument("--launch-data", default=None, help="Optional launchData (<=200 UTF-8 bytes)")
    p_ios.add_argument("--json", action="store_true", help="Output links as JSON")
    p_ios.set_defaults(func=_cmd_ios_link)

    # add-account
    p_add = sub.add_parser(
        "add-account",
        help="Add or update a Roblox account entry in config.json",
    )
    p_add.add_argument("--config", required=True, help="Path to JSON configuration file")
    p_add.add_argument("--create", action="store_true", help="Create config file if it does not exist")
    p_add.add_argument("--id", required=True, help="Unique account identifier")
    p_add.add_argument("--name", default=None, help="Display name for the account")
    p_add.add_argument("--package", default=None, help="Target Android package (default: com.roblox.client)")
    p_add.add_argument("--place-id", type=int, default=None, help="Target Roblox Place ID")
    p_add.add_argument(
        "--join-mode",
        choices=[m.value for m in JoinMode],
        default=None,
        help="Target join mode (public/job_id/private_server_link/share_link/auto_hop)",
    )
    p_add.add_argument("--job-id", default=None, help="Target server JobId (gameInstanceId)")
    p_add.add_argument("--private-server", default=None, help="Private server linkCode or VIP URL")
    p_add.add_argument("--share-code", default=None, help="Share link code or /share URL")
    p_add.add_argument("--launch-data", default=None, help="Optional launchData (<=200 UTF-8 bytes)")
    p_add.add_argument("--executor-workspace", default=None, help="Executor workspace path for heartbeat file")
    p_add.add_argument("--cookie-ref", default=None, help="Cookie reference (env:VAR, file:PATH, or cookie)")
    p_add.add_argument("--backup-cookies-file", default=None, help="Path to backup cookie pool file for 401 failover")
    p_add.add_argument("--disabled", action="store_true", help="Add or mark this account as disabled")
    p_add.set_defaults(func=_cmd_add_account)

    # resolve-link
    p_res = sub.add_parser(
        "resolve-link",
        help="Resolve a Roblox /share link URL or code to PlaceId, linkCode, and roblox:// URI",
    )
    p_res.add_argument("--url", required=True, help="Roblox share link URL or raw share code")
    p_res.add_argument("--cookie", default=None, help="Cookie value or env:VAR / file:PATH reference")
    p_res.add_argument("--api-base-url", default=None, help="Optional override for apis.roblox.com base URL")
    p_res.add_argument("--json", action="store_true", help="Output resolved result as JSON")
    p_res.set_defaults(func=_cmd_resolve_link)

    # rotate-cookie
    p_rot = sub.add_parser(
        "rotate-cookie",
        help="Rotate an account's .ROBLOSECURITY cookie from a backup pool file and verify via AuthClient",
    )
    p_rot.add_argument("--config", required=True, help="Path to JSON configuration file")
    p_rot.add_argument("--account", required=True, help="Account id to rotate")
    p_rot.add_argument("--pool-file", default=None, help="Backup cookie pool text file (defaults to account.backup_cookies_file)")
    p_rot.add_argument("--out-file", default=None, help="Destination 0600 .cookie file (default: <config_dir>/.cookies/<account>.cookie)")
    p_rot.add_argument("--users-base-url", default=None, help="Optional override for users.roblox.com API base URL")
    p_rot.add_argument("--inject", action="store_true", help="Also inject rotated cookie into WebView SQLite (Root-only)")
    p_rot.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override for --inject",
    )
    p_rot.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_rot.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_rot.add_argument("--dry-run", action="store_true", help="Verify next valid backup cookie without writing files or config")
    p_rot.set_defaults(func=_cmd_rotate_cookie)

    # sync-cookies
    p_sync = sub.add_parser(
        "sync-cookies",
        help="Auto-extract cookies from all logged-in Roblox/Clone apps (Root) into config.json",
    )
    p_sync.add_argument(
        "--config",
        default="config.json",
        help="Path to config.json to populate or update (default: config.json)",
    )
    p_sync.add_argument(
        "--out-dir",
        default=None,
        help="Directory for 0600 per-package .cookie files (default: <config_dir>/.cookies)",
    )
    p_sync.add_argument(
        "--users-base-url",
        default=None,
        help="Optional override for users.roblox.com API base URL",
    )
    p_sync.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip online Roblox AuthClient verification for extracted cookies",
    )
    p_sync.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Backend mode override (Root required for /data/data cookie extraction)",
    )
    p_sync.add_argument("--mock", action="store_true", help="Run against MockBackend")
    p_sync.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_sync.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_sync.add_argument(
        "--place-id",
        type=int,
        default=2753915549,
        help="Default Place ID for newly discovered packages (default: 2753915549)",
    )
    p_sync.set_defaults(func=_cmd_sync_cookies)

    # quick / wizard
    p_quick = sub.add_parser(
        "quick",
        aliases=["wizard"],
        help="Commercial shop-style 3-step Quick Setup Wizard (TK:MK:CK -> Game/SVV -> Deploy -> Run)",
    )
    p_quick.add_argument("--config", default="config.json", help="Destination config.json path (default: config.json)")
    p_quick.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override",
    )
    p_quick.add_argument("--mock", action="store_true", help="Run wizard against MockBackend")
    p_quick.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_quick.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_quick.add_argument(
        "--users-base-url",
        default=None,
        help="Optional override for users.roblox.com API base URL",
    )
    p_quick.add_argument(
        "--no-run",
        action="store_true",
        help="Skip 'Start Watchdog now?' prompt after setup completes",
    )
    p_quick.set_defaults(func=_cmd_quick)

    # menu
    p_menu = sub.add_parser(
        "menu",
        help=(
            "Launch full Termux & Desktop interactive menu (1..11, 12/q Quick Setup, 0; "
            "also default when invoked with no arguments)"
        ),
        description=(
            "Full Termux & Desktop interactive control suite (1..11, 12/q, 0): "
            "12/q Shop Quick Setup Wizard (TK:MK:CK -> Game/SVV -> Deploy -> Run), "
            "1 Auto-Setup (with VIP/Share URL), 2 Deploy Lua Bridge, 3 Doctor & Scan Packages, "
            "4 Run Watchdog + Web Dashboard, 5 Cookie Manager (Import/Check/Extract/Inject/Rotate/Assign/Sync), "
            "6 Optimizer, FFlags & Screen-Check, 7 iOS Shortcuts Links, "
            "8 Account Manager & Batch Map/VIP Switcher, "
            "9 Test Rejoin / Resolve Link / Watchdog Settings / Shizuku Setup, "
            "10 Discord Webhook & 2-Way Bot Configurator, "
            "11 Termux 24/7 Runner, Tail Logs & Termux:Widget Shortcut, 0 Exit."
        ),
    )
    p_menu.add_argument("--config", default="config.json", help="Default config.json path in menu")
    p_menu.add_argument("--mock", action="store_true", help="Use MockBackend in menu actions")
    p_menu.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override for menu actions",
    )
    p_menu.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_menu.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    menu_mode_grp = p_menu.add_mutually_exclusive_group()
    menu_mode_grp.add_argument(
        "--simple",
        action="store_true",
        help="Launch minimalist 6-option Simple Menu (1-step paste-URL-and-go)",
    )
    menu_mode_grp.add_argument(
        "--full",
        action="store_true",
        help="Launch full 12-option interactive menu (default for `menu`)",
    )
    p_menu.set_defaults(func=_cmd_menu)

    # simple / ez
    p_simple = sub.add_parser(
        "simple",
        aliases=["ez"],
        help="Launch minimalist 6-option Simple Menu with 1-step paste-URL-and-go setup",
    )
    p_simple.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Optional PlaceId / VIP URL / Share Link URL to start 1-step setup directly",
    )
    p_simple.add_argument("--config", default="config.json", help="Default config.json path in Simple menu")
    p_simple.add_argument("--mock", action="store_true", help="Use MockBackend in Simple menu")
    p_simple.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override for Simple menu",
    )
    p_simple.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_simple.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_simple.set_defaults(func=_cmd_simple)

    # shouko / shk
    p_shouko = sub.add_parser(
        "shouko",
        aliases=["shk"],
        help="Launch Shouko Rejoin interface [1..20] across Termux and Desktop (no key/paywall)",
    )
    p_shouko.add_argument("--config", default="config.json", help="Default config.json path in Shouko menu")
    p_shouko.add_argument("--mock", action="store_true", help="Use MockBackend in Shouko menu")
    p_shouko.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override for Shouko menu",
    )
    p_shouko.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_shouko.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_shouko.set_defaults(func=_cmd_shouko)

    # open-all-tabs
    p_open_tabs = sub.add_parser(
        "open-all-tabs",
        help="Launch all enabled Roblox/Clone accounts sequentially (optional Freeform Multi-Window)",
    )
    p_open_tabs.add_argument("--config", required=True, help="Path to JSON configuration file")
    p_open_tabs.add_argument(
        "--freeform",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Force Freeform Multi-Window mode (defaults to config freeform_multi_window)",
    )
    p_open_tabs.add_argument(
        "--stagger",
        type=float,
        default=None,
        help="Override stagger delay in seconds between tab launches",
    )
    p_open_tabs.add_argument("--mock", action="store_true", help="Execute launches via MockBackend")
    p_open_tabs.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override",
    )
    p_open_tabs.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_open_tabs.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_open_tabs.set_defaults(func=_cmd_open_all_tabs)

    # logout-cookie
    p_logout_ck = sub.add_parser(
        "logout-cookie",
        help="Remove .ROBLOSECURITY rows from WebView SQLite Cookies DB (Root required for /data/data)",
    )
    p_logout_ck.add_argument("--package", required=True, help="Target Roblox/Clone package name")
    p_logout_ck.add_argument("--db-path", default=None, help="Optional direct SQLite Cookies DB path")
    p_logout_ck.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override (Root required for /data/data)",
    )
    p_logout_ck.add_argument("--mock", action="store_true", help="Run against MockBackend")
    p_logout_ck.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_logout_ck.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_logout_ck.set_defaults(func=_cmd_logout_cookie)

    # fix-cookie
    p_fix_ck = sub.add_parser(
        "fix-cookie",
        help="Repair WebView SQLite Cookies permissions/WAL/SHM and normalize/verify .ROBLOSECURITY",
    )
    p_fix_ck.add_argument("--package", required=True, help="Target Roblox/Clone package name")
    p_fix_ck.add_argument(
        "--cookie",
        default=None,
        help="Optional cookie / TK:MK:CK / env:VAR / file:PATH to re-inject while repairing",
    )
    p_fix_ck.add_argument("--db-path", default=None, help="Optional direct SQLite Cookies DB path")
    p_fix_ck.add_argument(
        "--verify",
        action="store_true",
        help="Verify repaired cookie against Roblox AuthClient",
    )
    p_fix_ck.add_argument(
        "--users-base-url",
        default=None,
        help="Optional override for users.roblox.com API base URL",
    )
    p_fix_ck.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend override (Root required for /data/data)",
    )
    p_fix_ck.add_argument("--mock", action="store_true", help="Run against MockBackend")
    p_fix_ck.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_fix_ck.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_fix_ck.set_defaults(func=_cmd_fix_cookie)

    # set-android-id
    p_android_id = sub.add_parser(
        "set-android-id",
        help="Read (--show) or update settings_secure_android_id (16-hex random or custom)",
    )
    p_android_id.add_argument(
        "--id",
        dest="android_id",
        default=None,
        help="Explicit 16-hex Android ID (random valid 16-hex generated if omitted)",
    )
    p_android_id.add_argument(
        "--show",
        action="store_true",
        help="Read and display current android_id without modifying",
    )
    p_android_id.add_argument("--dry-run", action="store_true", help="Compute target ID without applying")
    p_android_id.add_argument("--mock", action="store_true", help="Execute against MockBackend")
    p_android_id.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=BackendMode.AUTO.value,
        help="Backend mode (default: auto)",
    )
    p_android_id.add_argument("--adb-serial", default=None, help="Optional ADB device serial")
    p_android_id.add_argument("--rish-path", default=None, help="Optional path to Shizuku rish binary")
    p_android_id.set_defaults(func=_cmd_set_android_id)

    # install-boot
    p_boot = sub.add_parser("install-boot", help="Install ~/.termux/boot/ auto-start script for Termux:Boot")
    p_boot.add_argument("--config", default="config.json", help="Path to JSON configuration file (default: config.json)")
    p_boot.add_argument("--boot-dir", default=None, help="Override Termux:Boot directory (default: ~/.termux/boot)")
    p_boot.add_argument("--name", default="potato_rejoin.sh", help="Boot script filename (default: potato_rejoin.sh)")
    boot_root_grp = p_boot.add_mutually_exclusive_group()
    boot_root_grp.add_argument("--root", action="store_true", help="Launch via Root su -c inside Termux:Boot script")
    boot_root_grp.add_argument("--non-root", action="store_true", help="Launch directly without Root su inside Termux:Boot script")
    p_boot.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=None,
        help="Optional backend mode passed to `potato-rejoin run`",
    )
    p_boot.add_argument("--delay-sec", type=int, default=8, help="Boot startup delay in seconds 0..300 (default: 8)")
    p_boot.add_argument("--no-wakelock", action="store_true", help="Do not call termux-wake-lock in the boot script")
    p_boot.add_argument("--no-dashboard", action="store_true", help="Disable Web Dashboard when launching at boot")
    p_boot.add_argument("--command-hint", default=None, help="Optional explicit launcher prefix command")
    p_boot.set_defaults(func=_cmd_install_boot)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point for `potato-rejoin` CLI and `python -m potato_rejoin`."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if getattr(args, "top_mock", False):
        args.mock = True

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    func = getattr(args, "func", None)
    if func is None:
        return int(_cmd_menu(args))
    return int(func(args))


__all__ = [
    "build_parser",
    "main",
    "render_tui_snapshot",
]
