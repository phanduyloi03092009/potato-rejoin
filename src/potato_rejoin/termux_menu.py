"""Market-grade mobile-Termux-friendly interactive control menu for Potato Rejoin."""

from __future__ import annotations

import argparse
from collections import deque
import importlib
import inspect
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import textwrap
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import urllib.parse
import webbrowser

from .backends import (
    BackendUnavailableError,
    PrivilegeBackend,
    create_backend,
    get_system_memory_percent,
)
from .config import (
    config_from_dict,
    config_to_dict,
    load_config,
    save_config,
    validate_config,
)
from .cookie_vault import (
    ROBLOX_COOKIE_PREFIX,
    RootRequiredError,
    batch_import_account_entries,
    fix_login_cookie,
    inject_cookie,
    load_account_entries_from_file,
    logout_cookie,
    mask_cookie,
    parse_account_entry_line,
    sync_cookies_from_device_clones,
    validate_roblosecurity,
)
from .engine import WatchdogEngine
from .launcher import (
    parse_private_server_input,
    parse_share_link_input,
    validate_package_name,
)
from .models import (
    AccountProfile,
    BackendMode,
    CheckMethod,
    DiscordBotConfig,
    JoinMode,
    OptimizerConfig,
    PotatoConfig,
    ServerConfig,
    WebhookConfig,
)
from .optimizer import (
    FFLAG_PRESETS,
    apply_optimizer,
    filter_allowlisted_fflags,
    generate_allowlisted_fflags,
    get_android_id,
    set_android_id,
    set_freeform_multi_window,
    trim_running_packages_memory,
    validate_wm_density,
    validate_wm_size,
)
from .roblox_api import AuthClient
from .setup_wizard import (
    auto_setup_config,
    default_bridge_source_path,
    deploy_lua_bridge,
    discover_executor_paths,
)
from .webhook import COLOR_INFO, DiscordWebhookNotifier

_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
_ANDROID_PKG_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_KEEP_SENTINEL = "*** (keep)"
_ALIAS_BLOCK_START = "# >>> potato-rejoin aliases >>>"
_ALIAS_BLOCK_END = "# <<< potato-rejoin aliases <<<"
_DEFAULT_PLACE_ID = 2753915549
_WRAPPER_MARKER = "# potato-rejoin wrapper"

_ANSI_RESET = "\x1b[0m"
_ANSI_BOLD = "\x1b[1m"
_ANSI_DIM = "\x1b[2m"
_ANSI_RED = "\x1b[31m"
_ANSI_GREEN = "\x1b[32m"
_ANSI_YELLOW = "\x1b[33m"
_ANSI_CYAN = "\x1b[36m"


def _use_menu_color(stream: Any = None) -> bool:
    """Return True when ANSI colors are safe to emit on *stream* (TTY & NO_COLOR unset)."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    target = sys.stdout if stream is None else stream
    if target is None:
        return False
    try:
        is_tty = bool(getattr(target, "isatty", lambda: False)())
    except Exception:
        return False
    if not is_tty:
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            std_id = -12 if target is sys.stderr else -11
            handle = kernel32.GetStdHandle(std_id)
            mode = ctypes.c_uint32()
            if handle not in (0, -1) and kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                if (mode.value & 0x0004) or kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                    return True
                return bool(
                    os.environ.get("WT_SESSION")
                    or os.environ.get("TERM_PROGRAM")
                    or os.environ.get("ANSICON")
                )
        except Exception:
            return False
        return bool(
            os.environ.get("WT_SESSION")
            or os.environ.get("TERM_PROGRAM")
            or os.environ.get("ANSICON")
        )
    return True


def _menu_color_active() -> bool:
    return _use_menu_color() and _is_interactive_stdin()


def _style_menu_heading(heading: str, *, use_color: bool) -> str:
    if not use_color:
        return heading
    return f"{_ANSI_BOLD}{_ANSI_CYAN}{heading}{_ANSI_RESET}"


def _style_menu_option(
    prefix_num: str,
    label: str,
    *,
    use_color: bool,
    num_color: str = _ANSI_CYAN,
    highlight_label: bool = False,
) -> str:
    if not use_color:
        return f"{prefix_num}. {label}"
    styled_num = f"{_ANSI_BOLD}{num_color}{prefix_num}.{_ANSI_RESET}"
    if highlight_label:
        return f"{styled_num} {_ANSI_BOLD}{num_color}{label}{_ANSI_RESET}"
    return f"{styled_num} {label}"


def _print_menu_block(
    cli: Any,
    heading: Optional[str],
    items: Sequence[tuple[str, str, str, bool]],
    *,
    use_color: bool,
    max_width: Optional[int] = None,
) -> None:
    if heading is not None:
        _print(cli, "")
        shown_heading = _truncate_line(heading, max_width) if max_width is not None else heading
        _print(cli, _style_menu_heading(shown_heading, use_color=use_color))
    for prefix_num, label, num_color, highlight in items:
        shown_label = label
        if max_width is not None:
            label_budget = max(4, max_width - len(prefix_num) - 2)
            shown_label = _truncate_line(label, label_budget)
        _print(
            cli,
            _style_menu_option(
                prefix_num,
                shown_label,
                use_color=use_color,
                num_color=num_color,
                highlight_label=highlight,
            ),
        )


def _detect_url_target(cli: Any, raw: str) -> Optional[dict[str, Any]]:
    """Delegate Roblox URL auto-detection to `cli._detect_target_from_url`."""
    detector = getattr(cli, "_detect_target_from_url", None)
    if callable(detector):
        return detector(raw)
    return _resolve_cli(None)._detect_target_from_url(raw)


def _split_prefixes(
    cli: Any,
    raw: Optional[str],
    *,
    default: Sequence[str] = ("com.roblox", "zam.delt"),
) -> tuple[list[str], Optional[str]]:
    """Delegate package-prefix splitting and typo repair to `cli._split_package_prefixes`."""
    splitter = getattr(cli, "_split_package_prefixes", None)
    if callable(splitter):
        return splitter(raw, default=default)
    return _resolve_cli(None)._split_package_prefixes(raw, default=default)


def _resolve_cli(cli_mod: Any = None) -> Any:
    """Resolve `potato_rejoin.cli` dynamically so unit test mocks on `cli.*` work."""
    if cli_mod is not None:
        return cli_mod
    mod = sys.modules.get("potato_rejoin.cli")
    if mod is not None:
        return mod
    return importlib.import_module("potato_rejoin.cli")


def _print(cli: Any, text: str = "") -> None:
    printer = getattr(cli, "_menu_print", None)
    if callable(printer):
        printer(text)
    else:
        print(text)


_PASTE_PREFIX_SEQUENCES = ("\x1b[200~", "^[[200~")
_PASTE_SUFFIX_SEQUENCES = ("\x1b[201~", "^[[201~")
_CSI_SEQ_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_WINDOWS_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_COOKIE_LIST_FILE_EXTS = (".txt", ".cookie", ".list")


def _sanitize_terminal_paste_input(raw: str) -> str:
    """Strip ANSI/XTerm bracketed-paste wrappers, CSI escapes, BOM, and stray trailing `~`."""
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


def _normalize_user_path_input(raw: str) -> tuple[str, bool]:
    """Strip matching surrounding quotes and optional `file:` prefix from a path input."""
    text = raw.strip()
    while len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        text = text[1:-1].strip()
    had_file_prefix = False
    if text.lower().startswith("file:"):
        had_file_prefix = True
        rest = text[5:].strip()
        if rest.startswith("///"):
            tail = rest[3:]
            if len(tail) >= 2 and tail[0].isalpha() and tail[1] == ":":
                text = tail
            else:
                text = "/" + tail
        elif rest.startswith("//"):
            text = rest[2:]
        else:
            text = rest
        while len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
            text = text[1:-1].strip()
    return text, had_file_prefix


def _looks_like_file_path(path_text: str, *, had_file_prefix: bool = False) -> bool:
    if not path_text or len(path_text) >= 512 or ROBLOX_COOKIE_PREFIX in path_text:
        return False
    if had_file_prefix:
        return True
    if "://" in path_text:
        return False
    if path_text.startswith(("/", "./", "../", "~/", ".\\", "..\\", "~\\")):
        return True
    if _WINDOWS_DRIVE_PATH_RE.match(path_text):
        return True
    return path_text.lower().endswith(_COOKIE_LIST_FILE_EXTS)


def _try_read_account_file_input(
    cli: Any,
    raw_line: str,
) -> tuple[bool, list[dict[str, Optional[str]]], Optional[Path]]:
    """Read an account/cookie file if *raw_line* is a path or existing file.

    Returns ``(handled, entries, loaded_path)`` so callers skip ``parse_account_entry_line``
    whenever the input was handled as a file path (success, missing, or permission error).
    """
    cand_str, had_file_prefix = _normalize_user_path_input(raw_line)
    if (
        not cand_str
        or ROBLOX_COOKIE_PREFIX in raw_line
        or ROBLOX_COOKIE_PREFIX in cand_str
        or len(cand_str) >= 512
    ):
        return False, [], None

    looks_like_path = _looks_like_file_path(cand_str, had_file_prefix=had_file_prefix)
    try:
        cand_path = Path(cand_str).expanduser()
        is_file = cand_path.is_file()
    except PermissionError as exc:
        _print(
            cli,
            f"[WARN] Không có quyền đọc file {cand_str} ({exc}). "
            "Trên Termux hãy chạy 'termux-setup-storage' hoặc chép file vào ~/storage/downloads/ rồi thử lại.",
        )
        return True, [], None
    except (OSError, RuntimeError) as exc:
        if looks_like_path:
            _print(cli, f"[WARN] Không truy cập được file {cand_str}: {exc}")
            return True, [], None
        return False, [], None

    if not is_file:
        if looks_like_path:
            _print(cli, f"[WARN] Không tìm thấy file: {cand_str}")
            return True, [], None
        return False, [], None

    try:
        file_entries = load_account_entries_from_file(cand_path)
    except PermissionError as exc:
        _print(
            cli,
            f"[WARN] Không có quyền đọc file {cand_str} ({exc}). "
            "Trên Termux hãy chạy 'termux-setup-storage' hoặc chép file vào ~/storage/downloads/ rồi thử lại.",
        )
        return True, [], None
    except (OSError, ValueError) as exc:
        _print(cli, f"[WARN] Không đọc được file {cand_str}: {exc}")
        return True, [], None

    if not file_entries:
        _print(cli, f"[WARN] File {cand_str} không chứa cookie/tài khoản nào.")
        return True, [], None
    return True, file_entries, cand_path


def _is_guest_or_missing_cookie_extract(row: Mapping[str, Any]) -> bool:
    if row.get("ok"):
        return False
    status = str(row.get("status") or "").strip().lower()
    err = str(row.get("error") or "").lower()
    if status == "not_found":
        return True
    if status == "extract_error" and (
        "no .roblosecurity" in err or "guest" in err or "not logged" in err
    ):
        return True
    return False


def _print_guest_clone_cookie_hint(
    cli: Any,
    missing_pkgs: Sequence[str],
    total_count: int,
) -> None:
    if not missing_pkgs:
        return
    _print(
        cli,
        f"[HINT] {len(missing_pkgs)}/{total_count} app Clone chưa đăng nhập tài khoản Roblox nào "
        "(đang ở trạng thái Guest, chưa có .ROBLOSECURITY trong WebView).",
    )
    _print(
        cli,
        "       Hãy mở app Clone để đăng nhập trực tiếp trong app, hoặc dán TK:MK:CK / .ROBLOSECURITY "
        "qua mục Cookie / Cài nhanh (Simple [1]/[5], Menu [12]/[q]/[5], Shouko [3]/[8]).",
    )


def _prompt(cli: Any, prompt: str, default: str = "") -> str:
    prompter = getattr(cli, "_prompt_menu", None)
    if callable(prompter):
        raw = str(prompter(prompt, default))
    else:
        suffix = f" [{default}]" if default else ""
        _print(cli, f"{prompt}{suffix}: ")
        raw = input()
    entered = _sanitize_terminal_paste_input(raw)
    return entered if entered else default


def _is_interactive_stdin() -> bool:
    stdin = sys.stdin
    if stdin is None:
        return False
    try:
        return bool(stdin.isatty())
    except Exception:
        return False


def _parse_bool_input(raw: str, *, default: Optional[bool] = None) -> bool:
    low = raw.strip().lower()
    if not low and default is not None:
        return default
    if low in ("y", "yes", "1", "true", "on", "bat", "bật"):
        return True
    if low in ("n", "no", "0", "false", "off", "tat", "tắt"):
        return False
    raise ValueError(f"Expected yes/no (y/n), got {raw!r}")


def _classify_package(pkg: str) -> str:
    if pkg == "com.roblox.client":
        return "Global"
    if pkg == "com.roblox.client.vnggames":
        return "VNG"
    if "delt" in pkg.lower():
        return "Delta Clone"
    return "Clone/Mod"


_DEFAULT_MAGISK_SU_DISK_PATHS: tuple[str, ...] = ("/sbin/su", "/debug_ramdisk/su")
try:
    from .backends import _SU_FALLBACK_PATHS as _BACKEND_SU_FALLBACK_PATHS
except ImportError:
    _BACKEND_SU_FALLBACK_PATHS = _DEFAULT_MAGISK_SU_DISK_PATHS
_MAGISK_SU_DISK_PATHS: tuple[str, ...] = tuple(
    dict.fromkeys((*_DEFAULT_MAGISK_SU_DISK_PATHS, *_BACKEND_SU_FALLBACK_PATHS))
)
_MAGISK_ROOT_WARNING = (
    "Magisk chưa cấp Root cho Termux — mở Magisk -> Siêu người dùng -> gạt BẬT Termux!"
)
_CLOUD_PHONE_ROOT_HINT = (
    "Termux 'su' stub báo 'No su program found' (chưa có su thật). "
    "Trên Cloud Phone hãy bật nút 'R ROOT' rồi khởi động lại máy, hoặc dùng Shizuku / ADB 127.0.0.1:5555."
)


def _safe_path_exists(path: str) -> bool:
    try:
        return os.path.exists(path)
    except OSError:
        return False


_UNSET_ARG = object()
_MENU_ENV_CACHE_TTL_SEC = 60.0


def _probe_magisk_permission(
    report: Any,
    *,
    probed: bool = True,
) -> tuple[Optional[str], bool]:
    """Return ``(warning, root_uid0_confirmed)`` without any global caching."""
    if report is None:
        return None, False
    if bool(getattr(report, "root_available", False)):
        return None, True
    if not bool(getattr(report, "is_termux", False)):
        return None, False

    disk_su = [p for p in _MAGISK_SU_DISK_PATHS if _safe_path_exists(p)]
    binaries = getattr(report, "binaries", None)
    bin_su = binaries.get("su") if isinstance(binaries, Mapping) else None
    has_su = bool(getattr(report, "has_su", False))

    if not disk_su and not bin_su and not has_su:
        return None, False

    notes = getattr(report, "notes", None) or []
    if probed and has_su and any("denied" in str(n).lower() for n in notes):
        return _MAGISK_ROOT_WARNING, False
    if (
        probed
        and not has_su
        and not disk_su
        and any("no su program found" in str(n).lower() for n in notes)
    ):
        return None, False

    candidates: list[str] = []
    for cand in [bin_su, *disk_su]:
        if isinstance(cand, str) and cand.strip() and cand not in candidates:
            candidates.append(cand)

    if not candidates:
        return (_MAGISK_ROOT_WARNING if (probed and has_su) else None), False

    saw_real_su_failure = False
    for su_cmd in candidates:
        cmd_argv = (
            [su_cmd, "su", "-c", "id"]
            if os.path.basename(su_cmd).lower() == "magisk"
            else [su_cmd, "-c", "id"]
        )
        try:
            proc = subprocess.run(
                cmd_argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            out_txt = proc.stdout or ""
            err_txt = proc.stderr or ""
            if proc.returncode == 0 and "uid=0" in out_txt:
                return None, True
            combined_low = f"{out_txt}\n{err_txt}".lower()
            if (
                "no su program found" in combined_low
                or "no superuser binary detected" in combined_low
            ):
                continue
            saw_real_su_failure = True
        except FileNotFoundError:
            continue
        except (OSError, subprocess.SubprocessError):
            saw_real_su_failure = True
            continue

    if not saw_real_su_failure:
        return None, False
    return _MAGISK_ROOT_WARNING, False


def detect_magisk_permission_warning(
    report: Any,
    *,
    probed: bool = True,
) -> Optional[str]:
    """Return a clear Magisk warning when Termux sees `su` on disk without Root uid=0."""
    warning, _ = _probe_magisk_permission(report, probed=probed)
    return warning


_DEFAULT_DETECT_MAGISK = detect_magisk_permission_warning


def _resolve_magisk_probe(
    report: Any,
    *,
    probed: bool = False,
) -> tuple[Optional[str], bool]:
    """Probe Magisk permission while respecting monkeypatches on `detect_magisk_permission_warning`."""
    if detect_magisk_permission_warning is _DEFAULT_DETECT_MAGISK:
        return _probe_magisk_permission(report, probed=probed)
    warning = detect_magisk_permission_warning(report, probed=probed)
    return warning, bool(report is not None and getattr(report, "root_available", False))


def _load_config_for_header(
    cfg_p: Path,
    config_cache: Optional[dict[str, Any]] = None,
) -> tuple[Optional[PotatoConfig], Optional[str]]:
    """Load *cfg_p* for menu headers, caching per loop on ``(path, st_mtime_ns, st_size)``."""
    try:
        st = cfg_p.stat()
    except OSError:
        if config_cache is not None:
            config_cache.clear()
        return None, None
    if not stat.S_ISREG(st.st_mode):
        if config_cache is not None:
            config_cache.clear()
        return None, None

    cache_key = (str(cfg_p), st.st_mtime_ns, st.st_size)
    if config_cache is not None and config_cache.get("key") == cache_key:
        return config_cache.get("cfg"), config_cache.get("error")

    cfg: Optional[PotatoConfig] = None
    cfg_error: Optional[str] = None
    try:
        cfg = load_config(cfg_p)
    except (OSError, ValueError) as exc:
        cfg_error = str(exc)

    if config_cache is not None:
        config_cache["key"] = cache_key
        config_cache["cfg"] = cfg
        config_cache["error"] = cfg_error
    return cfg, cfg_error


def _get_cached_menu_env(
    cli: Any,
    cache: dict[str, Any],
    *,
    ttl_sec: float = _MENU_ENV_CACHE_TTL_SEC,
) -> tuple[Any, Optional[str], bool]:
    """Return loop-scoped ``(env_report, magisk_warn, root_confirmed)`` cached for *ttl_sec*."""
    now = time.monotonic()
    ts = cache.get("ts")
    if ts is not None and (now - ts) < ttl_sec:
        return (
            cache.get("env_report"),
            cache.get("magisk_warn"),
            bool(cache.get("root_confirmed", False)),
        )

    env_report: Any = None
    detect_fn = getattr(cli, "detect_environment", None)
    if callable(detect_fn):
        try:
            env_report = detect_fn(probe=False)
        except Exception:
            env_report = None
    magisk_warn, root_confirmed = _resolve_magisk_probe(env_report, probed=False)
    cache["ts"] = now
    cache["env_report"] = env_report
    cache["magisk_warn"] = magisk_warn
    cache["root_confirmed"] = root_confirmed
    return env_report, magisk_warn, root_confirmed


def _wrap_warning_lines(warning: str, width: int) -> list[str]:
    body_width = max(16, width - 6)
    wrapped = textwrap.wrap(warning, width=body_width) or [warning]
    lines = [_truncate_line(f"  [!] {wrapped[0]}", width)]
    for extra in wrapped[1:]:
        lines.append(_truncate_line(f"      {extra}", width))
    return lines


def _mask_cookie_display(value: Optional[str]) -> str:
    if value is None:
        return "-"
    text = str(value).strip()
    if not text:
        return "-"
    if text.startswith(("env:", "file:")):
        return text
    if _ENV_NAME_RE.match(text) and "WARNING" not in text and "ROBLOSECURITY" not in text:
        return text
    return mask_cookie(text)


def _mask_token_display(value: Optional[str]) -> str:
    if value is None:
        return "-"
    text = str(value).strip()
    if not text:
        return "-"
    if text.startswith(("env:", "file:")):
        return text
    if _ENV_NAME_RE.match(text):
        return text
    return "***"


def _mask_webhook_display(url: Optional[str]) -> str:
    if url is None:
        return "-"
    text = str(url).strip()
    if not text:
        return "-"
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return "***"
    path = parts.path or ""
    lower_path = path.lower()
    if "/webhooks/" in lower_path:
        idx = lower_path.find("/webhooks/")
        prefix = path[:idx]
        after = path[idx + len("/webhooks/") :]
        segs = [seg for seg in after.split("/") if seg]
        if len(segs) >= 2:
            masked_path = f"{prefix}/webhooks/{segs[0]}/***"
        else:
            masked_path = f"{prefix}/webhooks/***"
    else:
        segs = [seg for seg in path.split("/") if seg]
        if len(segs) >= 2:
            masked_path = "/" + "/".join(segs[:-1]) + "/***"
        elif len(segs) == 1:
            masked_path = "/***"
        else:
            masked_path = ""
    masked_query = "***" if parts.query else ""
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, masked_path, masked_query, ""))


def _truncate_line(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def get_responsive_menu_width(max_width: int = 62, min_width: int = 36) -> int:
    """Return terminal banner width clamped cleanly for narrow Termux screens."""
    if max_width < min_width:
        max_width = min_width
    cols = -1
    try:
        cols = int(shutil.get_terminal_size((-1, -1)).columns)
    except Exception:
        cols = -1
    if cols <= 0:
        for stream in (sys.stdout, sys.stderr, sys.stdin):
            if stream is None:
                continue
            try:
                probed = os.get_terminal_size(stream.fileno()).columns
                if probed > 0:
                    cols = int(probed)
                    break
            except Exception:
                continue
    if cols <= 0 and os.name == "posix":
        tty_fd: Optional[int] = None
        try:
            tty_fd = os.open("/dev/tty", os.O_RDONLY | getattr(os, "O_NOCTTY", 0))
            probed = os.get_terminal_size(tty_fd).columns
            if probed > 0:
                cols = int(probed)
        except Exception:
            pass
        finally:
            if tty_fd is not None:
                try:
                    os.close(tty_fd)
                except OSError:
                    pass
    if cols <= 0:
        cols = 44
    return max(min_width, min(max_width, cols))


def build_menu_status_header(
    config_path: str | Path,
    *,
    mock: bool = False,
    backend_override: Optional[str] = None,
    probe: bool = False,
    cli_mod: Any = None,
    use_color: bool = False,
    env_report: Any = None,
    include_magisk_warning: bool = True,
    magisk_warning: Any = _UNSET_ARG,
    width: Optional[int] = None,
    root_confirmed: Optional[bool] = None,
    config_cache: Optional[dict[str, Any]] = None,
) -> list[str]:
    """Build responsive header lines showing version, backend tier, and config status."""
    cli = _resolve_cli(cli_mod)
    if width is None:
        width = get_responsive_menu_width()
    border = "=" * width
    version = str(getattr(cli, "__version__", "0.1.0"))

    cfg_p = Path(config_path)
    cfg, cfg_error = _load_config_for_header(cfg_p, config_cache)

    if env_report is None:
        detect_fn = getattr(cli, "detect_environment", None)
        if callable(detect_fn):
            try:
                env_report = detect_fn(probe=probe)
            except Exception:
                env_report = None

    probe_root_ok = bool(root_confirmed)
    if magisk_warning is not _UNSET_ARG:
        magisk_warn = magisk_warning if include_magisk_warning else None
    elif include_magisk_warning:
        magisk_warn, probed_root = _resolve_magisk_probe(env_report, probed=probe)
        probe_root_ok = probe_root_ok or probed_root
    else:
        magisk_warn = None

    if mock:
        backend_label = "mock (simulation)"
    elif backend_override:
        backend_label = f"{backend_override} (override)"
    elif cfg is not None and cfg.backend_mode != BackendMode.AUTO:
        backend_label = f"{cfg.backend_mode.value} (config)"
    elif env_report is not None:
        rec = getattr(env_report, "recommended_mode", "auto")
        if probe_root_ok and not getattr(env_report, "root_available", False):
            rec = BackendMode.ROOT.value
        if getattr(env_report, "is_termux", False):
            backend_label = f"{rec} (Termux)"
        else:
            backend_label = f"{rec} (auto)"
    else:
        backend_label = "auto"

    max_path_len = max(14, width - 24)
    cfg_name = str(cfg_p) if len(str(cfg_p)) <= max_path_len else cfg_p.name
    enabled = 0
    if cfg is not None:
        total = len(cfg.accounts)
        enabled = sum(1 for acc in cfg.accounts if acc.enabled)
        cfg_status = f"{cfg_name} (found, {enabled}/{total} active)"
    elif cfg_error is not None:
        cfg_status = f"{cfg_name} (found, invalid JSON)"
    else:
        cfg_status = f"{cfg_name} (missing)"

    title = (
        f"  Potato Rejoin v{version} — Control Menu"
        if width >= 46
        else f"  Potato Rejoin v{version}"
    )

    title_plain = _truncate_line(title, width)
    backend_plain = _truncate_line(f"  Backend: {backend_label}", width)
    cfg_plain = _truncate_line(f"  Config : {cfg_status}", width)
    play_warn = getattr(env_report, "termux_playstore_warning", None) if env_report else None
    warn_plain = _truncate_line(f"  [!] {play_warn}", width) if play_warn else None
    magisk_lines = _wrap_warning_lines(magisk_warn, width) if magisk_warn else []

    if not use_color:
        lines = [
            border,
            title_plain,
            border,
            backend_plain,
            cfg_plain,
        ]
        if warn_plain is not None:
            lines.append(warn_plain)
        lines.extend(magisk_lines)
        return lines

    backend_color = (
        _ANSI_YELLOW
        if (mock or backend_label == "auto" or backend_label.startswith("mock "))
        else _ANSI_GREEN
    )
    if cfg is not None:
        cfg_color = _ANSI_GREEN if enabled > 0 else _ANSI_YELLOW
    elif cfg_error is not None:
        cfg_color = _ANSI_RED
    else:
        cfg_color = _ANSI_YELLOW

    border_styled = f"{_ANSI_CYAN}{border}{_ANSI_RESET}"
    title_styled = f"{_ANSI_BOLD}{_ANSI_CYAN}{title_plain}{_ANSI_RESET}"
    backend_styled = (
        f"{_ANSI_DIM}{backend_plain[:11]}{_ANSI_RESET}"
        f"{_ANSI_BOLD}{backend_color}{backend_plain[11:]}{_ANSI_RESET}"
    )
    cfg_styled = (
        f"{_ANSI_DIM}{cfg_plain[:11]}{_ANSI_RESET}"
        f"{_ANSI_BOLD}{cfg_color}{cfg_plain[11:]}{_ANSI_RESET}"
    )

    lines = [
        border_styled,
        title_styled,
        border_styled,
        backend_styled,
        cfg_styled,
    ]
    if warn_plain is not None:
        lines.append(f"{_ANSI_BOLD}{_ANSI_RED}{warn_plain}{_ANSI_RESET}")
    for mline in magisk_lines:
        lines.append(f"{_ANSI_BOLD}{_ANSI_YELLOW}{mline}{_ANSI_RESET}")
    return lines


def _is_wrapper_file(path: Path) -> bool:
    try:
        return _WRAPPER_MARKER.encode("ascii") in path.read_bytes()
    except OSError:
        return False


def _resolve_default_bin_dir() -> Optional[Path]:
    prefix = os.environ.get("PREFIX", "").strip()
    if not prefix:
        return None
    is_termux_prefix = "com.termux" in prefix or bool(os.environ.get("TERMUX_VERSION", "").strip())
    pref_path = Path(prefix)
    if not is_termux_prefix:
        try:
            resolved_str = str(pref_path.resolve())
        except OSError:
            resolved_str = str(pref_path)
        if resolved_str in ("/", "/usr", "/usr/local", "/bin", "/opt"):
            return None
        check_dir = pref_path if pref_path.exists() else pref_path.parent
        if not check_dir.exists() or not os.access(check_dir, os.W_OK):
            return None
    return pref_path / "bin"


def _is_termux_shell_env() -> bool:
    if Path("/data/data/com.termux/files/usr/bin/sh").is_file():
        return True
    prefix = os.environ.get("PREFIX", "").strip()
    return "com.termux" in prefix or bool(os.environ.get("TERMUX_VERSION", "").strip())


def _resolve_wrapper_shebang() -> str:
    termux_sh = Path("/data/data/com.termux/files/usr/bin/sh")
    if termux_sh.is_file():
        return f"#!{termux_sh}"
    prefix = os.environ.get("PREFIX", "").strip()
    if prefix and "com.termux" in prefix:
        prefix_sh = Path(prefix) / "bin" / "sh"
        if prefix_sh.is_file():
            return f"#!{prefix_sh}"
    return "#!/bin/sh"


def _resolve_python_executable() -> str:
    prefix = os.environ.get("PREFIX", "").strip()
    candidates: list[Optional[str]] = []
    if prefix:
        for name in ("python", "python3"):
            cand = Path(prefix) / "bin" / name
            if cand.is_file():
                candidates.append(str(cand))
    for name in ("python", "python3"):
        cand = Path("/data/data/com.termux/files/usr/bin") / name
        if cand.is_file():
            candidates.append(str(cand))
    candidates.append(shutil.which("python"))
    candidates.append(shutil.which("python3"))
    candidates.append(sys.executable or None)
    for cand in candidates:
        if cand and str(cand).strip():
            return str(cand).strip()
    return "python3"


def _normalize_termux_launch_cmd(cmd: str) -> str:
    stripped = cmd.strip()
    if not stripped:
        return cmd
    resolved_py = shlex.quote(_resolve_python_executable())
    parts = stripped.split(None, 1)
    head = parts[0]
    rest = parts[1] if len(parts) > 1 else ""
    if head in ("python", "python3"):
        return f"{resolved_py} {rest}".strip()
    if head == "potato-rejoin":
        return f"{resolved_py} -m potato_rejoin" + (f" {rest}" if rest else "")
    return stripped


def _detect_default_launch_command() -> str:
    py_bin = shlex.quote(_resolve_python_executable())
    loader_archive = getattr(globals().get("__loader__"), "archive", None)
    if isinstance(loader_archive, str) and loader_archive.endswith(".pyz"):
        return f"{py_bin} {shlex.quote(loader_archive)}"
    argv0 = sys.argv[0] if sys.argv else ""
    if argv0.endswith(".pyz") and Path(argv0).is_file():
        return f"{py_bin} {shlex.quote(str(Path(argv0).resolve()))}"
    which_cmd = shutil.which("potato-rejoin")
    if which_cmd and not _is_wrapper_file(Path(which_cmd)):
        return f"{py_bin} -m potato_rejoin"
    home_pyz = Path.home() / "potato-rejoin.pyz"
    if home_pyz.is_file():
        return f"{py_bin} {shlex.quote(str(home_pyz))}"
    return f"{py_bin} -m potato_rejoin"


def install_termux_shortcut_and_alias(
    *,
    bashrc_path: Optional[Path] = None,
    shortcuts_dir: Optional[Path] = None,
    bin_dir: Optional[Path] = None,
    command_hint: Optional[str] = None,
    add_alias: bool = True,
    create_widget_shortcut: bool = True,
    create_bin_wrappers: bool = True,
) -> dict[str, Any]:
    """Install `prj`/`potato` aliases in `~/.bashrc`, `$PREFIX/bin` wrappers, and `~/.shortcuts/PotatoRejoin.sh` (LF, 0755)."""
    home = Path.home()
    bashrc = Path(bashrc_path) if bashrc_path is not None else (home / ".bashrc")
    sdir = Path(shortcuts_dir) if shortcuts_dir is not None else (home / ".shortcuts")

    explicit_cmd = command_hint.strip() if (command_hint and command_hint.strip()) else None
    effective_cmd = explicit_cmd or _detect_default_launch_command()
    if _is_termux_shell_env():
        effective_cmd = _normalize_termux_launch_cmd(effective_cmd)
    alias_value = shlex.quote(effective_cmd)

    alias_added = False
    aliases_written: list[str] = []
    if add_alias:
        bashrc.parent.mkdir(parents=True, exist_ok=True)
        existing = bashrc.read_text(encoding="utf-8", errors="replace") if bashrc.is_file() else ""
        existing_lf = existing.replace("\r\n", "\n")

        has_block = _ALIAS_BLOCK_START in existing_lf and _ALIAS_BLOCK_END in existing_lf
        has_prj = bool(re.search(r"(?m)^\s*alias\s+prj=", existing_lf))
        has_potato = bool(re.search(r"(?m)^\s*alias\s+potato=", existing_lf))
        has_shouko = bool(re.search(r"(?m)^\s*alias\s+shouko=", existing_lf))
        has_ez = bool(re.search(r"(?m)^\s*alias\s+ez=", existing_lf))

        shouko_cmd = "potato-rejoin shouko" if effective_cmd == "potato-rejoin" else f"{effective_cmd} shouko"
        shouko_alias_value = shlex.quote(shouko_cmd)
        ez_cmd = "potato-rejoin simple" if effective_cmd == "potato-rejoin" else f"{effective_cmd} simple"
        ez_alias_value = shlex.quote(ez_cmd)

        block_lines = [_ALIAS_BLOCK_START]
        if has_block or not has_prj:
            block_lines.append(f"alias prj={alias_value}")
            aliases_written.append("prj")
        if has_block or not has_potato:
            block_lines.append(f"alias potato={alias_value}")
            aliases_written.append("potato")
        if has_block or not has_shouko:
            block_lines.append(f"alias shouko={shouko_alias_value}")
            aliases_written.append("shouko")
        if has_block or not has_ez:
            block_lines.append(f"alias ez={ez_alias_value}")
            aliases_written.append("ez")
        block_lines.append(_ALIAS_BLOCK_END)
        new_block = "\n".join(block_lines) + "\n"

        if has_block:
            pattern = re.compile(
                re.escape(_ALIAS_BLOCK_START) + r".*?" + re.escape(_ALIAS_BLOCK_END) + r"\n?",
                flags=re.DOTALL,
            )
            updated_lf = pattern.sub(lambda _m: new_block, existing_lf, count=1)
            if updated_lf != existing_lf:
                bashrc.write_bytes(updated_lf.encode("utf-8"))
                alias_added = True
        elif len(block_lines) > 2:
            prefix = existing_lf
            if prefix and not prefix.endswith("\n"):
                prefix += "\n"
            if prefix:
                prefix += "\n"
            updated_lf = prefix + new_block
            bashrc.write_bytes(updated_lf.encode("utf-8"))
            alias_added = True

    shortcut_path: Optional[Path] = None
    shortcut_created = False
    if create_widget_shortcut:
        sdir.mkdir(parents=True, exist_ok=True)
        shortcut_path = sdir / "PotatoRejoin.sh"
        if explicit_cmd:
            launch_body = f"{effective_cmd} \"$@\""
        else:
            launch_body = (
                "if command -v potato-rejoin >/dev/null 2>&1; then\n"
                "  potato-rejoin \"$@\"\n"
                "elif [ -f \"$HOME/potato-rejoin.pyz\" ]; then\n"
                "  python3 \"$HOME/potato-rejoin.pyz\" \"$@\"\n"
                "elif [ -f \"./dist/potato-rejoin.pyz\" ]; then\n"
                "  python3 \"./dist/potato-rejoin.pyz\" \"$@\"\n"
                "elif command -v python3 >/dev/null 2>&1; then\n"
                "  python3 -m potato_rejoin \"$@\"\n"
                "else\n"
                "  python -m potato_rejoin \"$@\"\n"
                "fi"
            )
        script_lines = [
            "#!/usr/bin/env bash",
            "# Potato Rejoin - Termux:Widget 1-tap launcher",
            "set -u",
            "",
            launch_body,
            "rc=$?",
            "if [ \"$rc\" -ne 0 ] && [ -t 0 ]; then",
            "  printf '\\n[Potato Rejoin exited with code %s] Press Enter to close...' \"$rc\"",
            "  read -r _",
            "fi",
            "exit \"$rc\"",
            "",
        ]
        script_bytes = ("\n".join(script_lines)).replace("\r\n", "\n").encode("utf-8")
        shortcut_path.write_bytes(script_bytes)
        os.chmod(shortcut_path, 0o755)
        shortcut_created = True

    target_bin: Optional[Path] = None
    bin_wrappers: list[str] = []
    shouko_wrapper: Optional[str] = None
    ez_wrapper: Optional[str] = None
    if create_bin_wrappers:
        target_bin = Path(bin_dir) if bin_dir is not None else _resolve_default_bin_dir()
        if target_bin is not None:
            target_bin.mkdir(parents=True, exist_ok=True)
            shebang = _resolve_wrapper_shebang()
            resolved_py = _resolve_python_executable()
            wrapper_cmd = effective_cmd.replace("\r\n", " ").replace("\r", "").replace("\n", " ").strip()
            wrapper_lines = [
                shebang,
                _WRAPPER_MARKER,
                f'exec {wrapper_cmd} "$@"',
                "",
            ]
            wrapper_bytes = ("\n".join(wrapper_lines)).replace("\r\n", "\n").replace("\r", "").encode("utf-8")

            for cmd_name in ("prj", "potato", "potato-rejoin"):
                wrapper_path = target_bin / cmd_name
                if cmd_name == "potato-rejoin" and wrapper_path.exists() and not _is_wrapper_file(wrapper_path):
                    # Preserve an existing pip/system potato-rejoin binary or console script.
                    continue
                if cmd_name == "potato-rejoin" and wrapper_cmd == "potato-rejoin":
                    # Avoid writing a self-referential `exec potato-rejoin "$@"` loop when no real
                    # non-wrapper target exists inside `target_bin`.
                    py_fallback = f"{shlex.quote(resolved_py)} -m potato_rejoin"
                    self_lines = [
                        shebang,
                        _WRAPPER_MARKER,
                        f'exec {py_fallback} "$@"',
                        "",
                    ]
                    bytes_to_write = ("\n".join(self_lines)).replace("\r\n", "\n").replace("\r", "").encode("utf-8")
                else:
                    bytes_to_write = wrapper_bytes

                if not wrapper_path.is_file() or wrapper_path.read_bytes() != bytes_to_write:
                    wrapper_path.write_bytes(bytes_to_write)
                os.chmod(wrapper_path, 0o755)
                bin_wrappers.append(str(wrapper_path))

            has_real_potato_rejoin = (
                (target_bin / "potato-rejoin").exists()
                and not _is_wrapper_file(target_bin / "potato-rejoin")
            )
            if wrapper_cmd == "potato-rejoin" and not has_real_potato_rejoin:
                shouko_target_cmd = f"{shlex.quote(resolved_py)} -m potato_rejoin"
            elif wrapper_cmd == "potato-rejoin" and has_real_potato_rejoin:
                shouko_target_cmd = shlex.quote(str(target_bin / "potato-rejoin"))
            else:
                shouko_target_cmd = wrapper_cmd
            shouko_lines = [
                shebang,
                _WRAPPER_MARKER,
                f'exec {shouko_target_cmd} shouko "$@"',
                "",
            ]
            shouko_bytes = ("\n".join(shouko_lines)).replace("\r\n", "\n").replace("\r", "").encode("utf-8")
            shouko_path = target_bin / "shouko"
            if not shouko_path.is_file() or shouko_path.read_bytes() != shouko_bytes:
                shouko_path.write_bytes(shouko_bytes)
            os.chmod(shouko_path, 0o755)
            shouko_wrapper = str(shouko_path)

            ez_lines = [
                shebang,
                _WRAPPER_MARKER,
                f'exec {shouko_target_cmd} simple "$@"',
                "",
            ]
            ez_bytes = ("\n".join(ez_lines)).replace("\r\n", "\n").replace("\r", "").encode("utf-8")
            ez_path = target_bin / "ez"
            if not ez_path.is_file() or ez_path.read_bytes() != ez_bytes:
                ez_path.write_bytes(ez_bytes)
            os.chmod(ez_path, 0o755)
            ez_wrapper = str(ez_path)

    return {
        "ok": True,
        "command": effective_cmd,
        "bashrc_path": str(bashrc) if add_alias else None,
        "alias_added": alias_added,
        "aliases": aliases_written if alias_added else (["prj", "potato", "shouko", "ez"] if add_alias else []),
        "shortcut_path": str(shortcut_path) if shortcut_path is not None else None,
        "shortcut_created": shortcut_created,
        "bin_dir": str(target_bin) if target_bin is not None else None,
        "bin_wrappers": bin_wrappers,
        "shouko_wrapper": shouko_wrapper,
        "ez_wrapper": ez_wrapper,
    }


def _format_http_endpoint(raw_host: Optional[str], port: int) -> str:
    host = str(raw_host or "").strip()
    if host in ("", "0.0.0.0", "::", "[::]"):
        host = "127.0.0.1"
    elif ":" in host and not (host.startswith("[") and host.endswith("]")):
        host = f"[{host}]"
    return f"http://{host}:{port}"


def _is_fake_su_or_tsu_stub(path: str) -> bool:
    """Return True if *path* is Termux's fake `su`/`tsu` wrapper stub."""
    if not path:
        return False
    norm = str(path).strip().replace("\\", "/")
    base = norm.rsplit("/", 1)[-1].lower()
    try:
        with open(path, "rb") as handle:
            head = handle.read(65537)
    except OSError:
        env_prefix = (os.environ.get("PREFIX") or "").strip().rstrip("/").replace("\\", "/")
        return base == "su" and (
            norm.endswith("/com.termux/files/usr/bin/su")
            or norm.endswith("/com.termux/files/usr/bin/applets/su")
            or (bool(env_prefix) and norm in (f"{env_prefix}/bin/su", f"{env_prefix}/bin/applets/su"))
        )
    if head.startswith(b"\x7fELF"):
        return False
    if len(head) <= 65536:
        low = head.lower()
        if b"no su program found" in low or b"no superuser binary" in low:
            return True
    return False


_BOOT_SU_FALLBACK_PATHS: tuple[str, ...] = (
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/debug_ramdisk/su",
    "/su/bin/su",
    "/vendor/bin/su",
    "/system_ext/bin/su",
    "/product/bin/su",
    "/odm/bin/su",
    "/data/adb/ksu/bin/su",
    "/data/adb/ap/bin/su",
    "/data/adb/magisk/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/data/local/tmp/su",
    "/system/xbin/daemonsu",
    "/system/bin/.ext/.su",
    "/system/bin/failsafe/su",
)


def _has_real_su_or_tsu() -> bool:
    """Return True when a non-stub `su` or `tsu` binary is available."""
    for name in ("su", "tsu"):
        cand = shutil.which(name)
        if cand and not _is_fake_su_or_tsu_stub(cand):
            return True
    if os.name != "nt":
        for cand in _BOOT_SU_FALLBACK_PATHS:
            try:
                if os.path.isfile(cand) and os.access(cand, os.X_OK) and not _is_fake_su_or_tsu_stub(cand):
                    return True
            except OSError:
                continue
    return False


def _run_watchdog_with_wakelock(
    cli: Any,
    run_args: argparse.Namespace,
    *,
    acquire_wakelock: bool,
) -> Any:
    """Invoke ``cli._cmd_run`` with a guarded ``termux-wake-lock``/``unlock`` lifecycle."""
    wake_lock_active = False
    if acquire_wakelock and shutil.which("termux-wake-lock"):
        try:
            res = subprocess.run(
                ["termux-wake-lock"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            wake_lock_active = res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            wake_lock_active = False
    try:
        return cli._cmd_run(run_args)
    finally:
        if wake_lock_active and shutil.which("termux-wake-unlock"):
            try:
                subprocess.run(
                    ["termux-wake-unlock"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass


def _escape_double_quoted_shell_arg(text: str) -> str:
    """Escape a shell snippet for safe embedding inside double quotes (`su -c "..."`)."""
    return (
        str(text)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("`", "\\`")
    )


def install_termux_boot_script(
    *,
    config_path: str | Path = "config.json",
    boot_dir: Optional[str | Path] = None,
    script_name: str = "potato_rejoin.sh",
    use_root: Optional[bool] = None,
    use_wakelock: bool = True,
    startup_delay_sec: int = 8,
    backend_mode: Optional[str] = None,
    no_dashboard: bool = False,
    command_hint: Optional[str] = None,
) -> dict[str, Any]:
    """Create an executable pure-LF (`0700`) `~/.termux/boot/` script for Termux:Boot auto-start."""
    clean_name = str(script_name).strip()
    if (
        not clean_name
        or "/" in clean_name
        or "\\" in clean_name
        or ".." in clean_name
        or not re.fullmatch(r"[A-Za-z0-9._-]+", clean_name)
    ):
        raise ValueError(f"Invalid Termux:Boot script name: {script_name!r}")

    delay = int(startup_delay_sec)
    if delay < 0 or delay > 300:
        raise ValueError(f"startup_delay_sec must be between 0 and 300 (got {startup_delay_sec!r})")

    effective_backend: Optional[str] = None
    if backend_mode is not None and str(backend_mode).strip():
        cand_backend = str(backend_mode).strip().lower()
        valid_backends = {m.value for m in BackendMode}
        if cand_backend not in valid_backends:
            raise ValueError(f"Unknown backend_mode: {backend_mode!r}")
        effective_backend = cand_backend

    resolved_cfg = Path(config_path).expanduser().resolve(strict=False)
    if use_root is not None:
        root_mode = bool(use_root)
    elif effective_backend == BackendMode.ROOT.value:
        root_mode = True
    elif effective_backend in (
        BackendMode.SHIZUKU.value,
        BackendMode.ADB.value,
        BackendMode.TERMUX_BASIC.value,
        BackendMode.MOCK.value,
    ):
        root_mode = False
    else:
        root_mode = _has_real_su_or_tsu()

    if root_mode and effective_backend is None:
        effective_backend = BackendMode.ROOT.value

    target_boot_dir = (
        Path(boot_dir).expanduser() if boot_dir is not None else (Path.home() / ".termux" / "boot")
    )
    target_boot_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target_boot_dir, 0o700)
    except OSError:
        pass

    explicit_hint = command_hint.strip() if (command_hint and command_hint.strip()) else None
    run_flags: list[str] = ["run", "--config", shlex.quote(str(resolved_cfg)), "--no-tui"]
    if effective_backend:
        run_flags.extend(["--backend", shlex.quote(effective_backend)])
    if no_dashboard:
        run_flags.append("--no-dashboard")
    run_args_str = " ".join(run_flags)

    termux_bin = "/data/data/com.termux/files/usr/bin"
    lines: list[str] = [
        "#!/usr/bin/env bash",
        "# Potato Rejoin - Termux:Boot auto-start script (Root & Non-Root)",
        "set -u",
        "",
        'export HOME="${HOME:-/data/data/com.termux/files/home}"',
        'TERMUX_PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"',
        f'export PATH="${{TERMUX_PREFIX}}/bin:{termux_bin}:${{PATH:-/system/bin}}"',
        'export TERM="${TERM:-xterm-256color}"',
        "",
    ]

    if use_wakelock:
        lines.extend(
            [
                "if command -v termux-wake-lock >/dev/null 2>&1; then",
                "    termux-wake-lock || true",
                "fi",
                "",
            ]
        )

    if delay > 0:
        lines.extend(
            [
                f"sleep {delay}",
                "",
            ]
        )

    lines.extend(
        [
            'LOG_DIR="$HOME/.potato_rejoin/logs"',
            'mkdir -p "$LOG_DIR"',
            'LOG_FILE="$LOG_DIR/termux_boot.log"',
            "",
            f"CFG_FILE={shlex.quote(str(resolved_cfg))}",
            'if [ ! -f "$CFG_FILE" ]; then',
            '    printf "[WARN] Potato Rejoin boot config not found: %s\\n" "$CFG_FILE" >>"$LOG_FILE"',
            "fi",
            "",
        ]
    )

    if root_mode:
        su_fallback_str = " ".join(_BOOT_SU_FALLBACK_PATHS)
        lines.extend(
            [
                'SU_BIN=""',
                f'for su_cand in "$(command -v su 2>/dev/null || true)" {su_fallback_str} "$(command -v tsu 2>/dev/null || true)"; do',
                '    [ -n "$su_cand" ] && [ -x "$su_cand" ] || continue',
                "    if [ -f \"$su_cand\" ] && { grep -q 'No su program found' \"$su_cand\" 2>/dev/null || grep -q 'No superuser binary' \"$su_cand\" 2>/dev/null; }; then",
                "        continue",
                "    fi",
                '    SU_BIN="$su_cand"',
                "    break",
                "done",
                "_run_as_root() {",
                '    if [ "$(basename "$SU_BIN")" = "su" ]; then',
                '        PATH="$(dirname "$SU_BIN"):$PATH" su -c "$1"',
                "    else",
                '        "$SU_BIN" -c "$1"',
                "    fi",
                "}",
                "",
            ]
        )

    home_export = 'export HOME=\\"${HOME:-/data/data/com.termux/files/home}\\"'
    if explicit_hint:
        inner_cmd = f"{explicit_hint} {run_args_str}"
        if root_mode:
            escaped_inner = _escape_double_quoted_shell_arg(inner_cmd)
            lines.extend(
                [
                    'if [ -n "$SU_BIN" ]; then',
                    f'    _run_as_root "{home_export} && export PATH=\\$PATH:${{TERMUX_PREFIX}}/bin && export TERM=xterm-256color && {escaped_inner}" >>"$LOG_FILE" 2>&1 &',
                    "else",
                    '    printf "[WARN] su binary not found; launching directly\\n" >>"$LOG_FILE"',
                    f'    {inner_cmd} >>"$LOG_FILE" 2>&1 &',
                    "fi",
                ]
            )
        else:
            lines.append(f'{inner_cmd} >>"$LOG_FILE" 2>&1 &')
    else:
        lines.extend(
            [
                'PY_BIN=""',
                'for py_cand in "${TERMUX_PREFIX}/bin/python" "${TERMUX_PREFIX}/bin/python3" "$(command -v python3 2>/dev/null || true)" "$(command -v python 2>/dev/null || true)"; do',
                '    if [ -n "$py_cand" ] && [ -x "$py_cand" ]; then',
                '        PY_BIN="$py_cand"',
                "        break",
                "    fi",
                "done",
                "",
                'BOOT_ENTRY=""',
                'if [ -n "$PY_BIN" ] && [ -f "$HOME/potato-rejoin.pyz" ]; then',
                '    BOOT_ENTRY="$HOME/potato-rejoin.pyz"',
                'elif [ -n "$PY_BIN" ] && [ -f "/sdcard/Download/potato-rejoin.pyz" ]; then',
                '    BOOT_ENTRY="/sdcard/Download/potato-rejoin.pyz"',
                'elif [ -n "$PY_BIN" ] && [ -f "/sdcard/Download/shouko.py" ]; then',
                '    BOOT_ENTRY="/sdcard/Download/shouko.py"',
                "fi",
                "",
            ]
        )
        if root_mode:
            escaped_args = _escape_double_quoted_shell_arg(run_args_str)
            lines.extend(
                [
                    'if [ -n "$SU_BIN" ]; then',
                    '    if [ -n "$PY_BIN" ] && [ -n "$BOOT_ENTRY" ]; then',
                    f'        _run_as_root "{home_export} && export PATH=\\$PATH:${{TERMUX_PREFIX}}/bin:{termux_bin} && export TERM=xterm-256color && \\"$PY_BIN\\" \\"$BOOT_ENTRY\\" {escaped_args}" >>"$LOG_FILE" 2>&1 &',
                    "    elif command -v potato-rejoin >/dev/null 2>&1; then",
                    f'        _run_as_root "{home_export} && export PATH=\\$PATH:${{TERMUX_PREFIX}}/bin:{termux_bin} && export TERM=xterm-256color && potato-rejoin {escaped_args}" >>"$LOG_FILE" 2>&1 &',
                    '    elif [ -n "$PY_BIN" ]; then',
                    f'        _run_as_root "{home_export} && export PATH=\\$PATH:${{TERMUX_PREFIX}}/bin:{termux_bin} && export TERM=xterm-256color && \\"$PY_BIN\\" -m potato_rejoin {escaped_args}" >>"$LOG_FILE" 2>&1 &',
                    "    else",
                    '        printf "[ERROR] Neither potato-rejoin nor python3 found on PATH=%s\\n" "$PATH" >>"$LOG_FILE"',
                    "        exit 1",
                    "    fi",
                    "else",
                    '    printf "[WARN] su binary not found; launching without su\\n" >>"$LOG_FILE"',
                    '    if [ -n "$PY_BIN" ] && [ -n "$BOOT_ENTRY" ]; then',
                    f'        "$PY_BIN" "$BOOT_ENTRY" {run_args_str} >>"$LOG_FILE" 2>&1 &',
                    "    elif command -v potato-rejoin >/dev/null 2>&1; then",
                    f'        potato-rejoin {run_args_str} >>"$LOG_FILE" 2>&1 &',
                    '    elif [ -n "$PY_BIN" ]; then',
                    f'        "$PY_BIN" -m potato_rejoin {run_args_str} >>"$LOG_FILE" 2>&1 &',
                    "    else",
                    '        printf "[ERROR] Neither potato-rejoin nor python3 found on PATH=%s\\n" "$PATH" >>"$LOG_FILE"',
                    "        exit 1",
                    "    fi",
                    "fi",
                ]
            )
        else:
            lines.extend(
                [
                    'if [ -n "$PY_BIN" ] && [ -n "$BOOT_ENTRY" ]; then',
                    f'    "$PY_BIN" "$BOOT_ENTRY" {run_args_str} >>"$LOG_FILE" 2>&1 &',
                    "elif command -v potato-rejoin >/dev/null 2>&1; then",
                    f'    potato-rejoin {run_args_str} >>"$LOG_FILE" 2>&1 &',
                    'elif [ -n "$PY_BIN" ]; then',
                    f'    "$PY_BIN" -m potato_rejoin {run_args_str} >>"$LOG_FILE" 2>&1 &',
                    "else",
                    '    printf "[ERROR] Neither potato-rejoin nor python3 found on PATH=%s\\n" "$PATH" >>"$LOG_FILE"',
                    "    exit 1",
                    "fi",
                ]
            )

    lines.append("")
    script_bytes = ("\n".join(lines)).replace("\r\n", "\n").replace("\r", "").encode("utf-8")
    target_path = target_boot_dir / clean_name
    target_path.write_bytes(script_bytes)
    try:
        os.chmod(target_path, 0o700)
    except OSError:
        pass

    return {
        "ok": True,
        "script_path": str(target_path),
        "boot_dir": str(target_boot_dir),
        "config_path": str(resolved_cfg),
        "root_mode": root_mode,
        "use_wakelock": bool(use_wakelock),
        "startup_delay_sec": delay,
        "backend_mode": effective_backend,
        "no_dashboard": bool(no_dashboard),
        "log_file": "$HOME/.potato_rejoin/logs/termux_boot.log",
    }


def setup_shizuku_pair_in_termux(
    source_dir: str | Path,
    *,
    bin_dir: Optional[Path] = None,
    pkg_id: str = "com.termux",
) -> dict[str, Any]:
    """Pure-Python Shizuku setup: copies `rish` + `.dex`, strips CR, patches PKG, sets 0755/0400."""
    clean_pkg = str(pkg_id).strip()
    if not clean_pkg or not _ANDROID_PKG_ID_RE.fullmatch(clean_pkg):
        raise ValueError(f"Invalid Termux pkg_id: {pkg_id!r}")

    if bin_dir is not None:
        target_bin = Path(bin_dir)
    else:
        prefix = os.environ.get("PREFIX", "").strip()
        target_bin = (Path(prefix) / "bin") if prefix else (Path.home() / ".local" / "bin")

    raw_src = str(source_dir).strip() if source_dir is not None else ""
    src_path: Optional[Path] = None
    if raw_src:
        cand = Path(raw_src).expanduser()
        if not ((cand / "rish").is_file() and (cand / "rish_shizuku.dex").is_file()):
            raise FileNotFoundError(
                f"Both 'rish' and 'rish_shizuku.dex' must exist in {cand}. "
                "Export them from Shizuku -> 'Use Shizuku in terminal apps' -> 'Export files'."
            )
        src_path = cand
    else:
        candidates = [
            target_bin,
            Path.home(),
            Path.home() / "storage" / "downloads",
            Path("/sdcard/Download"),
            Path("/storage/emulated/0/Download"),
            Path("/sdcard"),
        ]
        for cand in candidates:
            try:
                if (cand / "rish").is_file() and (cand / "rish_shizuku.dex").is_file():
                    src_path = cand
                    break
            except OSError:
                continue
        if src_path is None:
            raise FileNotFoundError(
                "Could not locate 'rish' and 'rish_shizuku.dex' automatically. "
                "Export both from Shizuku app and provide their folder path."
            )

    target_bin.mkdir(parents=True, exist_ok=True)
    rish_src = src_path / "rish"
    dex_src = src_path / "rish_shizuku.dex"
    rish_target = target_bin / "rish"
    dex_target = target_bin / "rish_shizuku.dex"

    rish_raw = rish_src.read_bytes()
    dex_raw = dex_src.read_bytes()

    cr_stripped = b"\r" in rish_raw
    rish_text = rish_raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "")
    pkg_replaced = '"PKG"' in rish_text
    if pkg_replaced:
        rish_text = rish_text.replace('"PKG"', f'"{clean_pkg}"')

    for existing_target in (rish_target, dex_target):
        if existing_target.exists():
            try:
                os.chmod(existing_target, 0o600)
            except OSError:
                pass

    rish_target.write_bytes(rish_text.encode("utf-8"))
    dex_target.write_bytes(dex_raw)

    # Android 14+ (API 34+) blocks loading writable .dex files; enforce 0400 read-only on .dex
    os.chmod(rish_target, 0o755)
    os.chmod(dex_target, 0o400)

    return {
        "ok": True,
        "source_dir": str(src_path),
        "bin_dir": str(target_bin),
        "rish_path": str(rish_target),
        "dex_path": str(dex_target),
        "pkg_id": clean_pkg,
        "pkg_replaced": pkg_replaced,
        "cr_stripped": cr_stripped,
        "rish_mode": oct(stat.S_IMODE(rish_target.stat().st_mode)),
        "dex_mode": oct(stat.S_IMODE(dex_target.stat().st_mode)),
    }


def read_tail_log_lines(log_path: Optional[Path] = None, max_lines: int = 30) -> list[str]:
    """Read up to the last *max_lines* lines from the Termux runner log file."""
    target = (
        Path(log_path)
        if log_path is not None
        else (Path.home() / ".potato_rejoin" / "logs" / "potato_rejoin.log")
    )
    if not target.is_file():
        return []
    count = max(1, int(max_lines))
    with target.open("r", encoding="utf-8", errors="replace") as handle:
        return [line.rstrip("\r\n") for line in deque(handle, maxlen=count)]


def _rotate_log_if_needed(log_file: Path, *, max_bytes: int = 5 * 1024 * 1024, max_files: int = 5) -> None:
    if not log_file.is_file():
        return
    try:
        if log_file.stat().st_size < max_bytes:
            return
    except OSError:
        return
    for idx in range(max_files, 1, -1):
        prev = Path(f"{log_file}.{idx - 1}")
        nxt = Path(f"{log_file}.{idx}")
        if prev.is_file():
            try:
                os.replace(prev, nxt)
            except OSError:
                pass
    try:
        os.replace(log_file, Path(f"{log_file}.1"))
    except OSError:
        pass


def _append_runner_log(log_file: Path, message: str) -> None:
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        with log_file.open("a", encoding="utf-8") as handle:
            handle.write(f"[{ts}] {message}\n")
    except OSError:
        pass


def run_builtin_wakelock_loop(
    config_path: str | Path,
    *,
    cli_mod: Any = None,
    log_dir: Optional[Path] = None,
    mock: bool = False,
    backend: Optional[str] = None,
    adb_serial: Optional[str] = None,
    rish_path: Optional[str] = None,
    no_tui: bool = False,
    no_dashboard: bool = False,
    open_browser: bool = False,
    once: bool = False,
    max_restarts: Optional[int] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    """Built-in Python 24/7 wake-lock restart loop (works inside standalone `.pyz`)."""
    cli = _resolve_cli(cli_mod)
    effective_log_dir = (
        Path(log_dir)
        if log_dir is not None
        else (Path.home() / ".potato_rejoin" / "logs")
    )
    effective_log_dir.mkdir(parents=True, exist_ok=True)
    log_file = effective_log_dir / "potato_rejoin.log"

    wake_lock_active = False
    if shutil.which("termux-wake-lock"):
        try:
            res = subprocess.run(["termux-wake-lock"], capture_output=True, text=True, check=False)
            wake_lock_active = res.returncode == 0
            _append_runner_log(
                log_file,
                "Acquired termux-wake-lock." if wake_lock_active else "[WARN] termux-wake-lock failed.",
            )
        except OSError as exc:
            _append_runner_log(log_file, f"[WARN] termux-wake-lock error: {exc}")

    backoff = 2.0
    max_backoff = 60.0
    restarts = 0
    last_rc = 1

    try:
        while True:
            _rotate_log_if_needed(log_file)
            _append_runner_log(log_file, f"Starting watchdog loop (config={config_path})")
            started_at = time.monotonic()
            try:
                last_rc = int(
                    cli._cmd_run(
                        argparse.Namespace(
                            config=str(config_path),
                            check_method=None,
                            mock=mock,
                            once=once,
                            no_tui=no_tui,
                            no_dashboard=no_dashboard,
                            open_browser=open_browser,
                            backend=backend,
                            adb_serial=adb_serial,
                            rish_path=rish_path,
                        )
                    )
                )
            except KeyboardInterrupt:
                _append_runner_log(log_file, "Stopped by KeyboardInterrupt.")
                return 0
            except Exception as exc:
                last_rc = 1
                _append_runner_log(log_file, f"[ERROR] Watchdog raised exception: {exc}")

            if last_rc == 0 or once:
                _append_runner_log(log_file, f"Watchdog exited with code={last_rc}.")
                return last_rc

            if max_restarts is not None and restarts >= max_restarts:
                _append_runner_log(log_file, f"Reached max_restarts={max_restarts}; exiting code={last_rc}.")
                return last_rc

            runtime = time.monotonic() - started_at
            if runtime >= 120.0:
                backoff = 2.0

            _append_runner_log(
                log_file,
                f"[WARN] Exited code={last_rc} after {runtime:.1f}s; restarting in {backoff:.0f}s...",
            )
            _print(cli, f"[24/7 Runner] Exited code={last_rc}; restarting in {backoff:.0f}s (Ctrl+C to stop)...")
            sleep_fn(backoff)
            backoff = min(max_backoff, backoff * 2.0)
            restarts += 1
    finally:
        if wake_lock_active and shutil.which("termux-wake-unlock"):
            try:
                subprocess.run(["termux-wake-unlock"], capture_output=True, text=True, check=False)
                _append_runner_log(log_file, "Released termux-wake-unlock.")
            except OSError:
                pass


def _load_config_or_print(cli: Any, cfg_file: str) -> Optional[PotatoConfig]:
    path = Path(cfg_file)
    if not path.is_file():
        print(f"Config file not found: {cfg_file}", file=sys.stderr)
        return None
    try:
        return load_config(path)
    except (OSError, ValueError) as exc:
        print(f"Failed to load config {cfg_file}: {exc}", file=sys.stderr)
        return None


def _save_config_or_print(cli: Any, cfg: PotatoConfig, cfg_file: str) -> Optional[Path]:
    try:
        validate_config(cfg)
        return save_config(cfg, cfg_file)
    except (OSError, ValueError) as exc:
        print(f"Failed validating/saving config {cfg_file}: {exc}", file=sys.stderr)
        return None


def _apply_optional_secret_edit(current: Optional[str], entered: str) -> Optional[str]:
    cleaned = entered.strip()
    if not cleaned or cleaned == _KEEP_SENTINEL:
        return current
    if cleaned.lower() in ("-", "none", "clear"):
        return None
    return cleaned


def _apply_optional_text_edit(current: Optional[str], entered: str) -> Optional[str]:
    cleaned = entered.strip()
    if not cleaned:
        return current
    if cleaned.lower() in ("-", "none", "clear"):
        return None
    return cleaned


def _cfg_prefixes_csv(cfg_file: Optional[str], *, default: str = "com.roblox,zam.delt") -> str:
    if cfg_file:
        p = Path(cfg_file)
        if p.is_file():
            try:
                loaded = load_config(p)
                if loaded.package_prefixes:
                    return ",".join(loaded.package_prefixes)
            except (OSError, ValueError):
                pass
    return default


def _warn_watchdog_config_readiness(cli: Any, cfg: PotatoConfig, *, mode_hint: str) -> None:
    """Print non-blocking warnings when config has 0 enabled accounts or unset env cookies."""
    enabled_accounts = [acc for acc in cfg.accounts if acc.enabled]
    if not enabled_accounts:
        _print(
            cli,
            f"[WARN] Config hiện có 0 tài khoản đang bật (enabled=true). {mode_hint}",
        )
        return
    unset_cookie_refs: list[str] = []
    for acc in enabled_accounts:
        ref = str(acc.cookie_env_or_ref or "").strip()
        env_name: Optional[str] = None
        if ref.startswith("env:"):
            env_name = ref[4:].strip()
        elif _ENV_NAME_RE.match(ref) and ref.startswith("ROBLOX_COOKIE"):
            env_name = ref
        if env_name and not os.environ.get(env_name, "").strip():
            unset_cookie_refs.append(f"{acc.id} ({ref})")
    if unset_cookie_refs:
        preview = ", ".join(unset_cookie_refs[:3])
        extra = f" (+{len(unset_cookie_refs) - 3} khác)" if len(unset_cookie_refs) > 3 else ""
        _print(
            cli,
            f"[WARN] {len(unset_cookie_refs)}/{len(enabled_accounts)} tài khoản đang dùng placeholder "
            f"{preview}{extra} chưa có cookie thật. {mode_hint}",
        )


def _normalize_shared_workspace_key(workspace: Optional[str]) -> str:
    raw = (workspace or "").strip().replace("\\", "/")
    if not raw:
        return ""
    stripped = raw.rstrip("/")
    return stripped or "/"


def _warn_shared_workspace_require_heartbeat(cli: Any, cfg: PotatoConfig) -> None:
    """Warn in 1 line if a shared workspace has unbound enabled accounts with require_heartbeat=True."""
    groups: dict[str, list[AccountProfile]] = {}
    for acc in cfg.accounts:
        if not acc.enabled:
            continue
        ws_key = _normalize_shared_workspace_key(acc.executor_workspace)
        if not ws_key:
            continue
        groups.setdefault(ws_key, []).append(acc)

    poisoned = 0
    for members in groups.values():
        if len(members) < 2:
            continue
        for acc in members:
            has_username = bool(acc.username and str(acc.username).strip())
            if acc.user_id is None and not has_username and bool(acc.require_heartbeat):
                poisoned += 1
    if poisoned > 0:
        _print(
            cli,
            f"[WARN] {poisoned} tab dùng chung workspace chưa gắn user_id/username đang bật "
            "require_heartbeat=true (dễ lặp rejoin) — chạy ez -> [1] hoặc tắt require_heartbeat.",
        )


def _handle_auto_setup(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    out_path = _prompt(cli, "File config đầu ra / Output config path", default_cfg)
    raw_pid = _prompt(cli, "Place ID mặc định hoặc link URL / Default Place ID or URL", str(_DEFAULT_PLACE_ID))

    pid = _DEFAULT_PLACE_ID
    jmode = JoinMode.PUBLIC.value
    url_val: Optional[str] = None
    job_id_val: Optional[str] = None
    auto_detected = False

    try:
        pid_url = _detect_url_target(cli, raw_pid)
    except ValueError as exc:
        print(f"Invalid URL: {exc}", file=sys.stderr)
        return

    if pid_url is not None:
        jmode = str(pid_url["join_mode"])
        if pid_url.get("place_id") is not None:
            pid = int(pid_url["place_id"])
        elif jmode == JoinMode.SHARE_LINK.value:
            pid = 0
        url_val = pid_url.get("canonical_url")
        job_id_val = pid_url.get("job_id")
        auto_detected = True
        _print(cli, f"  [AUTO] Nhận diện {jmode} từ URL (place_id={pid}).")
    else:
        try:
            pid = int(raw_pid)
        except ValueError:
            print(f"Invalid Place ID: {raw_pid!r}", file=sys.stderr)
            return

    if not auto_detected:
        raw_jmode = _prompt(
            cli,
            "Join mode (public/job_id/private_server_link/share_link/auto_hop) hoặc dán URL",
            JoinMode.PUBLIC.value,
        )
        try:
            mode_url = _detect_url_target(cli, raw_jmode)
        except ValueError as exc:
            print(f"Invalid URL: {exc}", file=sys.stderr)
            return
        if mode_url is not None:
            jmode = str(mode_url["join_mode"])
            if mode_url.get("place_id") is not None and (
                int(mode_url["place_id"]) > 0 or jmode == JoinMode.SHARE_LINK.value
            ):
                if jmode == JoinMode.SHARE_LINK.value and pid != _DEFAULT_PLACE_ID:
                    pass
                else:
                    pid = int(mode_url["place_id"])
            url_val = mode_url.get("canonical_url")
            job_id_val = mode_url.get("job_id")
            _print(cli, f"  [AUTO] Nhận diện {jmode} từ URL (place_id={pid}).")
        else:
            jmode = raw_jmode.strip().lower()
            allowed_modes = {m.value for m in JoinMode}
            if jmode not in allowed_modes:
                print(
                    f"Invalid join mode {jmode!r}; expected one of {sorted(allowed_modes)}",
                    file=sys.stderr,
                )
                return
            if jmode in (JoinMode.PRIVATE_SERVER_LINK.value, JoinMode.SHARE_LINK.value):
                entered_url = _prompt(cli, "Link VIP hoặc Share Link URL / VIP or Share URL", "") or ""
                if entered_url.strip():
                    try:
                        det_url = _detect_url_target(cli, entered_url)
                    except ValueError as exc:
                        print(f"Invalid URL: {exc}", file=sys.stderr)
                        return
                    if det_url is not None:
                        jmode = str(det_url["join_mode"])
                        if jmode == JoinMode.SHARE_LINK.value:
                            if pid == _DEFAULT_PLACE_ID:
                                pid = 0
                            url_val = det_url.get("canonical_url")
                        elif jmode == JoinMode.PRIVATE_SERVER_LINK.value:
                            if det_url.get("place_id"):
                                pid = int(det_url["place_id"])
                            url_val = det_url.get("canonical_url")
                        elif jmode == JoinMode.JOB_ID.value:
                            if det_url.get("place_id"):
                                pid = int(det_url["place_id"])
                            job_id_val = det_url.get("job_id")
                            url_val = None
                        else:
                            pid = int(det_url["place_id"])
                            url_val = None
                    else:
                        url_val = entered_url.strip()
            elif jmode == JoinMode.JOB_ID.value:
                job_id_val = _prompt(cli, "Server Job ID (gameInstanceId)", "") or None
                if not job_id_val:
                    print("Job ID is required when join_mode='job_id'.", file=sys.stderr)
                    return

    extract_cookies = False
    if _is_interactive_stdin():
        extract_cookies = (
            _prompt(cli, "Trích xuất cookie WebView (chỉ Root)? / Extract Root cookies? (y/N)", "n").lower()
            in ("y", "yes")
        )

    force = False
    if Path(out_path).exists():
        force = (
            _prompt(cli, "Ghi đè file đã có? / Overwrite existing? (y/N)", "n").lower()
            in ("y", "yes")
        )

    if jmode == JoinMode.JOB_ID.value:
        rc = cli._cmd_auto_setup(
            argparse.Namespace(
                output=out_path,
                place_id=pid,
                join_mode=JoinMode.PUBLIC.value,
                url=None,
                backend=default_backend or BackendMode.AUTO.value,
                adb_serial=default_serial,
                rish_path=default_rish,
                mock=default_mock,
                extract_cookies=extract_cookies,
                non_interactive=True,
                force=force,
            )
        )
        if rc == 0 and job_id_val:
            cfg = _load_config_or_print(cli, out_path)
            if cfg is not None:
                for acc in cfg.accounts:
                    acc.join_mode = JoinMode.JOB_ID
                    acc.job_id = job_id_val
                _save_config_or_print(cli, cfg, out_path)
        return

    cli._cmd_auto_setup(
        argparse.Namespace(
            output=out_path,
            place_id=pid,
            join_mode=jmode,
            url=url_val,
            backend=default_backend or BackendMode.AUTO.value,
            adb_serial=default_serial,
            rish_path=default_rish,
            mock=default_mock,
            extract_cookies=extract_cookies,
            non_interactive=True,
            force=force,
        )
    )


def _handle_deploy_bridge(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg_in = _prompt(
        cli,
        "Đường dẫn config.json (tùy chọn) / Config path (optional)",
        default_cfg if Path(default_cfg).is_file() else "",
    )
    raw_fps = _prompt(cli, "Giới hạn FPS / FPS cap (0=unchanged)", "0")
    try:
        fps_cap = int(raw_fps)
        if fps_cap < 0:
            raise ValueError("FPS cap must be >= 0")
    except ValueError:
        print(f"Invalid FPS cap: {raw_fps!r}", file=sys.stderr)
        return
    try:
        black_screen = _parse_bool_input(
            _prompt(cli, "Bật Black Screen tắt 3D giảm lag/nóng? / Black Screen? (y/N)", "n"),
            default=False,
        )
        script_url = _prompt(
            cli,
            "Custom Script URL (loadstring, bỏ trống=không) / Script URL (optional)",
            "",
        ).strip()
        dry_ans = _parse_bool_input(
            _prompt(cli, "Chạy thử dry-run? / Dry-run only? (y/N)", "n"),
            default=False,
        )
    except ValueError as exc:
        print(f"Invalid Lua Bridge input: {exc}", file=sys.stderr)
        return
    low_gfx = False
    if cfg_in and Path(cfg_in).is_file():
        try:
            loaded_bridge_cfg = load_config(cfg_in)
            low_gfx = bool(getattr(loaded_bridge_cfg.optimizer, "lua_low_gfx", False))
        except (OSError, ValueError):
            low_gfx = False
    cli._cmd_deploy_bridge(
        argparse.Namespace(
            config=cfg_in or None,
            target_dir=None,
            endpoint=None,
            fps_cap=fps_cap,
            black_screen=black_screen,
            low_gfx=low_gfx,
            script_url=script_url,
            both_ext=True,
            dry_run=dry_ans,
            backend=default_backend,
            mock=default_mock,
            adb_serial=default_serial,
            rish_path=default_rish,
        )
    )


def _handle_doctor_and_scan(
    cli: Any,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
    *,
    default_cfg: Optional[str] = None,
) -> None:
    cli._cmd_doctor(
        argparse.Namespace(
            adb_serial=default_serial,
            rish_path=default_rish,
        )
    )
    if default_mock or default_backend:
        cli._cmd_scan_packages(
            argparse.Namespace(
                backend=(
                    BackendMode.MOCK.value
                    if default_mock
                    else (default_backend or BackendMode.AUTO.value)
                ),
                adb_serial=default_serial,
                rish_path=default_rish,
                prefix=_cfg_prefixes_csv(default_cfg),
            )
        )


def _handle_run_watchdog(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    create_backend_fn = getattr(cli, "create_backend", create_backend)
    cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
    cfg_target = Path(cfg_file)
    created_probe: Any = None
    loaded_cfg: Optional[PotatoConfig] = None
    if not cfg_target.is_file():
        create_ans = _prompt(
            cli,
            "File config chưa tồn tại. Tạo tự động? / Config not found. Create automatically? (Y/n)",
            "y",
        ).lower()
        if create_ans not in ("", "y", "yes"):
            print(f"Config file not found: {cfg_file}", file=sys.stderr)
            return
        try:
            created_via = "default_example_config"
            if default_mock or (default_backend and default_backend != BackendMode.AUTO.value):
                b_mode = BackendMode.MOCK if default_mock else default_backend
                b_inst = create_backend_fn(
                    b_mode,
                    adb_serial=default_serial,
                    rish_path=default_rish,
                )
                new_cfg, _ = auto_setup_config(b_inst)
                if not new_cfg.accounts:
                    new_cfg = cli.default_example_config()
                else:
                    created_via = f"auto_setup ({b_inst.name})"
            else:
                probe = cli.detect_environment(
                    adb_serial=default_serial,
                    rish_path=default_rish,
                    probe=True,
                )
                created_probe = probe
                if probe.recommended_mode != BackendMode.MOCK.value:
                    b_inst = create_backend_fn(
                        probe.recommended_mode,
                        adb_serial=default_serial,
                        rish_path=default_rish,
                    )
                    new_cfg, _ = auto_setup_config(b_inst)
                    if not new_cfg.accounts:
                        new_cfg = cli.default_example_config()
                    else:
                        created_via = f"auto_setup ({b_inst.name})"
                else:
                    new_cfg = cli.default_example_config()
            saved_cfg = save_config(new_cfg, cfg_target)
            loaded_cfg = new_cfg
            _print(cli, f"Đã tạo config ({created_via}) tại / Created config at: {saved_cfg}")
        except (OSError, ValueError, BackendUnavailableError) as exc:
            print(f"Failed creating config {cfg_file}: {exc}", file=sys.stderr)
            return
    else:
        try:
            loaded_cfg = load_config(cfg_target)
        except (OSError, ValueError):
            loaded_cfg = None

    if loaded_cfg is not None:
        _warn_watchdog_config_readiness(
            cli,
            loaded_cfg,
            mode_hint="Dùng [12]/[q] Cài nhanh hoặc [5] Quản lý Cookie để bổ sung.",
        )
        _warn_shared_workspace_require_heartbeat(cli, loaded_cfg)

    adb_unavailable_on_termux = bool(
        loaded_cfg is not None
        and loaded_cfg.backend_mode == BackendMode.ADB
        and _is_termux_shell_env()
        and shutil.which("adb") is None
    )

    run_mock = default_mock
    env_report: Any = created_probe
    if not run_mock and (not default_backend or default_backend == BackendMode.AUTO.value):
        if env_report is None:
            env_report = cli.detect_environment(
                adb_serial=default_serial,
                rish_path=default_rish,
                probe=True,
            )
        if env_report.recommended_mode == BackendMode.MOCK.value:
            _print(
                cli,
                "Không phát hiện thiết bị Root/Shizuku/ADB/Termux. / "
                "No Root/Shizuku/ADB/Termux backend detected.",
            )
            mock_ans = _prompt(
                cli,
                "Chạy ở chế độ mô phỏng (--mock)? / Run in --mock simulation mode? (Y/n)",
                "y",
            ).lower()
            if mock_ans in ("", "y", "yes"):
                run_mock = True

    eff_backend = default_backend
    if not run_mock and not eff_backend:
        rec_mode = getattr(env_report, "recommended_mode", None) if env_report is not None else None
        if adb_unavailable_on_termux:
            if rec_mode and rec_mode not in (BackendMode.ADB.value, BackendMode.MOCK.value):
                eff_backend = str(rec_mode)
                _print(
                    cli,
                    f"[INFO] Config dùng backend 'adb' nhưng Termux không có adb; chuyển sang backend '{eff_backend}'.",
                )
        elif loaded_cfg is not None and loaded_cfg.backend_mode == BackendMode.TERMUX_BASIC:
            if rec_mode in (BackendMode.ROOT.value, BackendMode.SHIZUKU.value):
                eff_backend = str(rec_mode)
                _print(
                    cli,
                    f"[INFO] Phát hiện '{eff_backend}' — tự nâng cấp từ 'termux_basic'.",
                )
            elif env_report is None:
                resolved_b, _ = _resolve_menu_backend(
                    cli,
                    loaded_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                    probe_env=True,
                )
                if resolved_b is not None and resolved_b.name.strip().lower() in (
                    BackendMode.ROOT.value,
                    BackendMode.SHIZUKU.value,
                ):
                    eff_backend = resolved_b.name
                    _print(
                        cli,
                        f"[INFO] Phát hiện '{eff_backend}' — tự nâng cấp từ 'termux_basic'.",
                    )

    active_backend_name = (
        eff_backend
        or (loaded_cfg.backend_mode.value if loaded_cfg is not None else BackendMode.AUTO.value)
    ).strip().lower()
    _run_watchdog_with_wakelock(
        cli,
        argparse.Namespace(
            config=cfg_file,
            check_method=None,
            mock=run_mock,
            once=False,
            no_tui=False,
            tui_style="shouko",
            no_dashboard=False,
            open_browser=False,
            backend=eff_backend,
            adb_serial=default_serial,
            rish_path=default_rish,
        ),
        acquire_wakelock=bool(not run_mock and active_backend_name != BackendMode.MOCK.value),
    )


def menu_cookie_manager(
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
    *,
    cli_mod: Any = None,
) -> None:
    """Option 5: Cookie Manager submenu (`1..9, 0`)."""
    cli = _resolve_cli(cli_mod)
    _print_menu_block(
        cli,
        "--- Quản lý Cookie / Cookie Manager ---",
        [
            ("  1", "Nhập & kiểm tra hàng loạt từ file / Import & verify cookies.txt", _ANSI_CYAN, False),
            ("  2", "Kiểm tra cookie trong config / Check config cookies", _ANSI_CYAN, False),
            ("  3", "Trích xuất cookie từ WebView SQLite / Extract cookie (Root)", _ANSI_CYAN, False),
            ("  4", "Tiêm cookie vào WebView SQLite / Inject cookie (Root)", _ANSI_CYAN, False),
            ("  5", "Xoay vòng cookie dự phòng / Rotate cookie from backup pool", _ANSI_CYAN, False),
            ("  6", "Gắn cookie ref hoặc backup pool / Set account cookie ref & pool", _ANSI_CYAN, False),
            ("  7", "Đồng bộ cookie từ app Clone (Root) / Sync cookies from clones", _ANSI_GREEN, False),
            ("  8", "Đăng xuất cookie Roblox / Logout cookie (Root)", _ANSI_YELLOW, False),
            ("  9", "Sửa lỗi cookie đăng nhập / Fix login cookie (Root)", _ANSI_YELLOW, False),
            ("  0", "Quay lại / Back", _ANSI_YELLOW, False),
        ],
        use_color=_menu_color_active(),
    )

    choice = _prompt(cli, "Chọn mục cookie / Cookie option", "0")
    if choice == "0":
        return
    if choice == "1":
        cookie_file = _prompt(cli, "Đường dẫn file cookies / Cookie file path", "cookies.txt")
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cli._cmd_import_cookies(
            argparse.Namespace(
                file=cookie_file,
                config=cfg_file,
                out_dir=None,
                users_base_url=None,
                place_id=_DEFAULT_PLACE_ID,
                package="com.roblox.client",
                dry_run=False,
            )
        )
        return
    if choice == "2":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cli._cmd_check_cookies(argparse.Namespace(config=cfg_file, users_base_url=None))
        return
    if choice == "3":
        pkg = _prompt(cli, "Tên gói Roblox / Package name", "com.roblox.client")
        out_file = _prompt(cli, "Lưu ra file (tùy chọn) / Out file (optional)", "")
        cli._cmd_extract_cookie(
            argparse.Namespace(
                package=pkg,
                db_path=None,
                out_file=out_file or None,
                reveal=False,
                backend=BackendMode.MOCK.value if default_mock else default_backend,
                adb_serial=default_serial,
                rish_path=default_rish,
            )
        )
        return
    if choice == "4":
        pkg = _prompt(cli, "Tên gói Roblox / Package name", "com.roblox.client")
        cookie_ref = _prompt(cli, "Cookie hoặc env:/file: / Cookie or env:/file: ref", "env:ROBLOX_COOKIE_1")
        cli._cmd_inject_cookie(
            argparse.Namespace(
                package=pkg,
                cookie=cookie_ref,
                db_path=None,
                backend=BackendMode.MOCK.value if default_mock else default_backend,
                adb_serial=default_serial,
                rish_path=default_rish,
            )
        )
        return
    if choice == "5":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        default_acc = "acc-global-1"
        try:
            loaded_cfg = load_config(cfg_file)
            if loaded_cfg.accounts:
                default_acc = loaded_cfg.accounts[0].id
        except (OSError, ValueError):
            pass
        acc_id = _prompt(cli, "Account ID cần xoay cookie / Account ID", default_acc)
        pool_file = _prompt(cli, "File backup cookies (tùy chọn) / Backup pool file (optional)", "")
        dry_ans = _prompt(cli, "Chạy thử dry-run? / Dry-run only? (y/N)", "n").lower() in ("y", "yes")
        cli._cmd_rotate_cookie(
            argparse.Namespace(
                config=cfg_file,
                account=acc_id,
                pool_file=pool_file or None,
                out_file=None,
                users_base_url=None,
                inject=False,
                backend=BackendMode.MOCK.value if default_mock else default_backend,
                adb_serial=default_serial,
                rish_path=default_rish,
                dry_run=dry_ans,
            )
        )
        return
    if choice == "6":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        if not cfg.accounts:
            _print(cli, "Chưa có tài khoản nào trong config / No accounts in config.")
            return
        for acc in cfg.accounts:
            _print(
                cli,
                f"  - {acc.id} ({acc.package_name}): cookie={_mask_cookie_display(acc.cookie_env_or_ref)} "
                f"pool={acc.backup_cookies_file or '-'}",
            )
        acc_id = _prompt(cli, "Account ID cần cập nhật / Account ID", cfg.accounts[0].id)
        target = next((a for a in cfg.accounts if a.id == acc_id), None)
        if target is None:
            print(f"Account {acc_id!r} not found in {cfg_file}.", file=sys.stderr)
            return

        cur_cookie = target.cookie_env_or_ref
        if cur_cookie and (cur_cookie.startswith(("env:", "file:")) or _ENV_NAME_RE.match(cur_cookie)):
            cookie_default = cur_cookie
        elif cur_cookie:
            cookie_default = _KEEP_SENTINEL
        else:
            cookie_default = ""

        entered_ref = _prompt(
            cli,
            "Cookie ref (env:VAR / file:PATH / raw, '-'=xóa) / Cookie ref ('-'=clear)",
            cookie_default,
        )
        target.cookie_env_or_ref = _apply_optional_secret_edit(cur_cookie, entered_ref)

        entered_pool = _prompt(
            cli,
            "Backup cookies pool file (bỏ trống=giữ, '-'=xóa) / Backup pool file ('-'=clear)",
            target.backup_cookies_file or "",
        )
        target.backup_cookies_file = _apply_optional_text_edit(target.backup_cookies_file, entered_pool)

        saved = _save_config_or_print(cli, cfg, cfg_file)
        if saved is not None:
            _print(
                cli,
                f"[OK] Đã lưu cookie ref cho '{target.id}': "
                f"cookie={_mask_cookie_display(target.cookie_env_or_ref)}, "
                f"pool={target.backup_cookies_file or '-'} ({saved})",
            )
        return
    if choice == "7":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        try:
            verify_api = _parse_bool_input(
                _prompt(cli, "Xác thực cookie qua Roblox API? / Verify cookies via API? (Y/n)", "y"),
                default=True,
            )
        except ValueError as exc:
            print(f"Invalid selection: {exc}", file=sys.stderr)
            return
        cli._cmd_sync_cookies(
            argparse.Namespace(
                config=cfg_file,
                out_dir=None,
                users_base_url=None,
                no_verify=not verify_api,
                backend=BackendMode.MOCK.value if default_mock else default_backend,
                mock=default_mock,
                adb_serial=default_serial,
                rish_path=default_rish,
                place_id=_DEFAULT_PLACE_ID,
            )
        )
        return
    if choice == "8":
        _shouko_logout_roblox(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return
    if choice == "9":
        _shouko_fix_login_cookie(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return

    _print(cli, f"Lựa chọn không hợp lệ / Unknown choice: {choice!r}")


def _parse_custom_fflags(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if not text:
        return {}
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("Custom FFlags JSON must be an object/dict")
        return parsed

    flags: dict[str, Any] = {}
    for pair in text.split(","):
        pair = pair.strip()
        if not pair:
            continue
        if "=" not in pair:
            raise ValueError(f"Expected KEY=VALUE in {pair!r}")
        k, v = pair.split("=", 1)
        key = k.strip()
        val_raw = v.strip()
        low = val_raw.lower()
        if low == "true":
            val: Any = True
        elif low == "false":
            val = False
        else:
            try:
                val = int(val_raw)
            except ValueError:
                try:
                    val = float(val_raw)
                except ValueError:
                    val = val_raw
        flags[key] = val
    return flags


def menu_display_optimizer(
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
    *,
    cli_mod: Any = None,
) -> None:
    """Option 6: Farm Optimization, FFlags, RAM Cleaner & Screen-Check submenu (`1..6, 0`)."""
    cli = _resolve_cli(cli_mod)
    _print_menu_block(
        cli,
        "--- Tối ưu, FFlags & Screen-Check / Optimize & Screen-Check ---",
        [
            ("  1", "Áp dụng tối ưu ngay / Apply optimizer now", _ANSI_CYAN, False),
            ("  2", "Khôi phục hiển thị & wake lock / Restore display & wake lock", _ANSI_CYAN, False),
            ("  3", "Cấu hình Optimizer, FFlags (allowlist-safe) & Screen-Check", _ANSI_CYAN, False),
            ("  4", "Kiểm tra màn hình ngay (screencap hoặc PNG) / Run Screen Check", _ANSI_CYAN, False),
            ("  5", "Auto RAM Cleaner (Low-GFX + Auto Trim) / Bật-Tắt (giữ FPS)", _ANSI_GREEN, False),
            ("  6", "Xả RAM ngay (am send-trim-memory) / Trim running RAM now", _ANSI_CYAN, False),
            ("  0", "Quay lại / Back", _ANSI_YELLOW, False),
        ],
        use_color=_menu_color_active(),
    )

    choice = _prompt(cli, "Chọn mục / Select", "0")
    if choice == "0":
        return
    if choice == "1":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cli._cmd_optimize(
            argparse.Namespace(
                config=cfg_file,
                mock=default_mock,
                backend=default_backend,
                adb_serial=default_serial,
                rish_path=default_rish,
            )
        )
        return
    if choice == "2":
        cfg_file = _prompt(cli, "Đường dẫn config.json (tùy chọn) / Optional config path", "")
        cli._cmd_restore_display(
            argparse.Namespace(
                config=cfg_file or None,
                mock=default_mock,
                backend=default_backend,
                adb_serial=default_serial,
                rish_path=default_rish,
            )
        )
        return
    if choice == "3":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        opt = cfg.optimizer
        _print(
            cli,
            f"Hiện tại: apply_on_start={opt.apply_on_start}, wm_size={opt.wm_size or 'none'}, "
            f"wm_density={opt.wm_density or 'none'}, disable_animations={opt.disable_animations}, "
            f"trim_caches={opt.trim_caches}, wake_lock={opt.wake_lock}, "
            f"fflags={len(opt.fflags_allowlist_safe)}, "
            f"enable_screen_check={cfg.enable_screen_check}, "
            f"screen_check_tap_reconnect={cfg.screen_check_tap_reconnect}",
        )
        try:
            apply_start = _parse_bool_input(
                _prompt(cli, "apply_on_start (y/n)", "y" if opt.apply_on_start else "n"),
                default=opt.apply_on_start,
            )
            raw_size = _prompt(cli, "wm_size (vd 540x960, 'none'=tắt)", opt.wm_size or "none").strip()
            wm_size = None if raw_size.lower() in ("none", "off", "-", "clear", "") else validate_wm_size(raw_size)

            raw_density = _prompt(
                cli,
                "wm_density (120..640, 'none'=tắt)",
                str(opt.wm_density) if opt.wm_density is not None else "none",
            ).strip()
            wm_density = (
                None
                if raw_density.lower() in ("none", "off", "-", "clear", "")
                else validate_wm_density(int(raw_density))
            )

            dis_anim = _parse_bool_input(
                _prompt(cli, "disable_animations (y/n)", "y" if opt.disable_animations else "n"),
                default=opt.disable_animations,
            )
            trim_c = _parse_bool_input(
                _prompt(cli, "trim_caches (y/n)", "y" if opt.trim_caches else "n"),
                default=opt.trim_caches,
            )
            w_lock = _parse_bool_input(
                _prompt(cli, "wake_lock (y/n)", "y" if opt.wake_lock else "n"),
                default=opt.wake_lock,
            )

            preset_choices = "/".join(["keep", *sorted(FFLAG_PRESETS.keys()), "custom", "clear"])
            preset = _prompt(cli, f"FFlags preset ({preset_choices})", "keep").strip().lower()
            if preset == "keep":
                fflags, excluded = filter_allowlisted_fflags(opt.fflags_allowlist_safe)
            elif preset in ("clear", "none", "-"):
                fflags, excluded = {}, []
            elif preset in FFLAG_PRESETS:
                fflags = generate_allowlisted_fflags(preset)
                excluded = []
            elif preset == "custom":
                raw_custom = _prompt(
                    cli,
                    "Nhập FFlags (JSON hoặc KEY=VAL,KEY2=VAL2)",
                    "{}",
                )
                parsed_custom = _parse_custom_fflags(raw_custom)
                fflags, excluded = filter_allowlisted_fflags(parsed_custom)
            else:
                print(f"Unknown FFlags preset: {preset!r}", file=sys.stderr)
                return

            for item in excluded:
                _print(cli, f"  [EXCLUDED FFLAG] {item['flag']}: {item['reason']}")

            enable_sc = _parse_bool_input(
                _prompt(
                    cli,
                    "Bật Screen-Check? / enable_screen_check (y/n)",
                    "y" if cfg.enable_screen_check else "n",
                ),
                default=cfg.enable_screen_check,
            )
            tap_sc = _parse_bool_input(
                _prompt(
                    cli,
                    "Tự bấm Reconnect trên màn hình? / screen_check_tap_reconnect (y/n)",
                    "y" if cfg.screen_check_tap_reconnect else "n",
                ),
                default=cfg.screen_check_tap_reconnect,
            )
        except (ValueError, json.JSONDecodeError) as exc:
            print(f"Invalid optimizer/screen-check value: {exc}", file=sys.stderr)
            return

        cfg.optimizer = _preserve_ram_cleaner_fields(
            OptimizerConfig(
                apply_on_start=apply_start,
                wm_size=wm_size,
                wm_density=wm_density,
                disable_animations=dis_anim,
                trim_caches=trim_c,
                wake_lock=w_lock,
                fflags_allowlist_safe=fflags,
            ),
            opt,
        )
        cfg.enable_screen_check = enable_sc
        cfg.screen_check_tap_reconnect = tap_sc
        saved = _save_config_or_print(cli, cfg, cfg_file)
        if saved is not None:
            _print(
                cli,
                f"[OK] Đã lưu Optimizer & Screen-Check vào {saved} "
                f"(fflags={len(cfg.optimizer.fflags_allowlist_safe)}, "
                f"screen_check={cfg.enable_screen_check})",
            )
            try:
                deploy_ans = _parse_bool_input(
                    _prompt(
                        cli,
                        "Triển khai Lua Bridge (Black Screen / Script URL) ngay? / Also deploy Lua Bridge? (y/N)",
                        "n",
                    ),
                    default=False,
                )
            except (EOFError, ValueError):
                deploy_ans = False
            if deploy_ans:
                try:
                    raw_fps = _prompt(cli, "FPS_CAP (0=unchanged, 15/30)", "0")
                    fps_cap = int(raw_fps)
                    if fps_cap < 0:
                        raise ValueError("FPS_CAP must be >= 0")
                    black_screen = _parse_bool_input(
                        _prompt(cli, "Bật Black Screen tắt 3D giảm lag/nóng? / Black Screen? (y/N)", "n"),
                        default=False,
                    )
                    script_url = _prompt(
                        cli,
                        "Custom Script URL (loadstring, optional)",
                        "",
                    ).strip()
                    dry_ans = _parse_bool_input(
                        _prompt(cli, "Chạy thử dry-run? / Dry-run only? (y/N)", "n"),
                        default=False,
                    )
                except (EOFError, ValueError) as exc:
                    print(f"Invalid Lua Bridge setting: {exc}", file=sys.stderr)
                    return
                cli._cmd_deploy_bridge(
                    argparse.Namespace(
                        config=cfg_file,
                        target_dir=None,
                        endpoint=None,
                        fps_cap=fps_cap,
                        black_screen=black_screen,
                        low_gfx=bool(getattr(cfg.optimizer, "lua_low_gfx", False)),
                        script_url=script_url,
                        both_ext=True,
                        dry_run=dry_ans,
                        backend=default_backend,
                        mock=default_mock,
                        adb_serial=default_serial,
                        rish_path=default_rish,
                    )
                )
        return
    if choice == "4":
        png_file = _prompt(
            cli,
            "Đường dẫn file PNG (bỏ trống=chụp trực tiếp) / PNG file (blank=screencap)",
            "",
        )
        cli._cmd_screen_check(
            argparse.Namespace(
                png_file=png_file or None,
                backend=default_backend or BackendMode.AUTO.value,
                mock=default_mock,
                adb_serial=default_serial,
                rish_path=default_rish,
            )
        )
        return
    if choice == "5":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        _simple_ram_cleaner_action(
            cli,
            cfg_file,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return
    if choice == "6":
        width = get_responsive_menu_width(max_width=62, min_width=32)
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        backend_inst, backend_err = _resolve_menu_backend(
            cli,
            cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
            probe_env=True,
        )
        if backend_inst is None:
            _print(cli, _truncate_line(f"[WARN] {backend_err or 'Không có backend khả dụng.'}", width))
            return
        _run_one_shot_ram_trim(cli, cfg, backend_inst, width)
        return

    _print(cli, f"Lựa chọn không hợp lệ / Unknown choice: {choice!r}")


def _describe_account_target(acc: AccountProfile) -> str:
    mode = acc.join_mode
    if mode == JoinMode.PRIVATE_SERVER_LINK:
        return f"VIP(place={acc.place_id}, code={acc.private_server_code or '-'})"
    if mode == JoinMode.SHARE_LINK:
        return f"Share(code={acc.share_code or '-'}, place={acc.place_id})"
    if mode == JoinMode.JOB_ID:
        return f"JobId(place={acc.place_id}, job={acc.job_id or '-'})"
    return f"{mode.value}(place={acc.place_id})"


def _menu_account_manager(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str] = None,
    default_serial: Optional[str] = None,
    default_rish: Optional[str] = None,
    default_mock: bool = False,
) -> None:
    _print_menu_block(
        cli,
        "--- Quản lý Tài khoản & Đổi Map/VIP / Account Manager ---",
        [
            ("  1", "Danh sách tài khoản / List accounts", _ANSI_CYAN, False),
            ("  2", "Thêm hoặc sửa tài khoản / Add or edit account", _ANSI_CYAN, False),
            ("  3", "Đổi Map / VIP / Share Link hàng loạt / Batch update target", _ANSI_CYAN, False),
            ("  4", "Bật / Tắt tài khoản / Toggle enable/disable", _ANSI_CYAN, False),
            ("  5", "Xóa tài khoản / Remove account", _ANSI_CYAN, False),
            ("  6", "Setup Clone kiểu Shouko (1,2,0 -> Game/SVV từng tab)", _ANSI_GREEN, False),
            ("  0", "Quay lại / Back", _ANSI_YELLOW, False),
        ],
        use_color=_menu_color_active(),
    )

    choice = _prompt(cli, "Chọn mục tài khoản / Account option", "0")
    if choice == "0":
        return

    if choice == "1":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        enabled_cnt = sum(1 for a in cfg.accounts if a.enabled)
        _print(cli, f"Tài khoản / Accounts ({enabled_cnt}/{len(cfg.accounts)} enabled):")
        if not cfg.accounts:
            _print(cli, "  (trống / none)")
            return
        for idx, acc in enumerate(cfg.accounts, start=1):
            state_tag = "ON" if acc.enabled else "OFF"
            pkg_tag = _classify_package(acc.package_name)
            _print(
                cli,
                f"  [{idx}] {acc.id} | {acc.name} | [{state_tag}] | {acc.package_name} [{pkg_tag}]",
            )
            _print(
                cli,
                f"      Target: {_describe_account_target(acc)} | "
                f"Cookie: {_mask_cookie_display(acc.cookie_env_or_ref)} | "
                f"Pool: {acc.backup_cookies_file or '-'}",
            )
        return

    if choice == "2":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg_path = Path(cfg_file)
        if cfg_path.is_file():
            cfg = _load_config_or_print(cli, cfg_file)
            if cfg is None:
                return
        else:
            create_ans = _prompt(
                cli,
                "File config chưa có. Tạo mới? / Create new config? (Y/n)",
                "y",
            ).lower()
            if create_ans not in ("", "y", "yes"):
                print(f"Config file not found: {cfg_file}", file=sys.stderr)
                return
            cfg = PotatoConfig(accounts=[])

        if cfg.accounts:
            _print(cli, "Hiện có / Existing IDs: " + ", ".join(a.id for a in cfg.accounts))
        default_id = f"acc-{len(cfg.accounts) + 1}"
        acc_id = _prompt(cli, "Account ID", default_id).strip()
        if not acc_id:
            print("Account ID must not be empty.", file=sys.stderr)
            return

        existing = next((a for a in cfg.accounts if a.id == acc_id), None)
        if existing is not None:
            _print(cli, f"[Đang sửa tài khoản / Editing '{acc_id}']")
        else:
            _print(cli, f"[Thêm tài khoản mới / Adding '{acc_id}']")

        name = _prompt(cli, "Tên hiển thị / Display name", existing.name if existing else acc_id)
        pkg = _prompt(
            cli,
            "Package (Global=com.roblox.client, VNG=com.roblox.client.vnggames)",
            existing.package_name if existing else "com.roblox.client",
        )
        try:
            pkg = validate_package_name(pkg)
            enabled = _parse_bool_input(
                _prompt(
                    cli,
                    "Bật tài khoản? / Enabled? (y/n)",
                    ("y" if existing.enabled else "n") if existing else "y",
                ),
                default=existing.enabled if existing else True,
            )
            jmode_input = _prompt(
                cli,
                "Join mode (public/job_id/private_server_link/share_link/auto_hop) hoặc dán URL",
                existing.join_mode.value if existing else JoinMode.PUBLIC.value,
            )
            job_id: Optional[str] = None
            ps_code: Optional[str] = None
            share_code: Optional[str] = None
            mode_url = _detect_url_target(cli, jmode_input)
            if mode_url is not None:
                jmode = JoinMode(str(mode_url["join_mode"]))
                ps_code = mode_url.get("private_server_code")
                share_code = mode_url.get("share_code")
                job_id = mode_url.get("job_id")
                det_pid = mode_url.get("place_id")
                if jmode == JoinMode.SHARE_LINK:
                    place_id = existing.place_id if existing else 0
                elif det_pid and int(det_pid) > 0:
                    place_id = int(det_pid)
                else:
                    pid_default = existing.place_id if existing and existing.place_id > 0 else _DEFAULT_PLACE_ID
                    place_id = int(_prompt(cli, "Place ID", str(pid_default)))
                _print(cli, f"  [AUTO] Nhận diện {jmode.value} từ URL (place_id={place_id}).")
            else:
                jmode = JoinMode(jmode_input.strip().lower())
                if jmode == JoinMode.PRIVATE_SERVER_LINK:
                    vip_in = _prompt(
                        cli,
                        "VIP Server URL hoặc linkCode / VIP URL or code",
                        (existing.private_server_code or "") if existing else "",
                    )
                    vip_url = _detect_url_target(cli, vip_in)
                    if vip_url is not None and vip_url["join_mode"] == JoinMode.SHARE_LINK.value:
                        jmode = JoinMode.SHARE_LINK
                        share_code = vip_url["share_code"]
                        pid_default = existing.place_id if existing else 0
                        place_id = int(_prompt(cli, "Place ID (0=tự nhận từ link)", str(pid_default)))
                    elif vip_url is not None and vip_url["join_mode"] == JoinMode.PUBLIC.value:
                        jmode = JoinMode.PUBLIC
                        place_id = int(vip_url["place_id"])
                    elif vip_url is not None and vip_url["join_mode"] == JoinMode.PRIVATE_SERVER_LINK.value:
                        parsed_pid = vip_url.get("place_id")
                        ps_code = vip_url["private_server_code"]
                        pid_default = (
                            parsed_pid
                            if parsed_pid
                            else (existing.place_id if existing and existing.place_id > 0 else _DEFAULT_PLACE_ID)
                        )
                        place_id = int(_prompt(cli, "Place ID", str(pid_default)))
                    else:
                        parsed_pid, ps_code = parse_private_server_input(vip_in)
                        pid_default = (
                            parsed_pid
                            if parsed_pid
                            else (existing.place_id if existing and existing.place_id > 0 else _DEFAULT_PLACE_ID)
                        )
                        place_id = int(_prompt(cli, "Place ID", str(pid_default)))
                elif jmode == JoinMode.SHARE_LINK:
                    share_in = _prompt(
                        cli,
                        "Share Link URL hoặc code / Share URL or code",
                        (existing.share_code or "") if existing else "",
                    )
                    sh_url = _detect_url_target(cli, share_in)
                    if sh_url is not None and sh_url["join_mode"] == JoinMode.SHARE_LINK.value:
                        share_code = sh_url["share_code"]
                    else:
                        share_code, _ = parse_share_link_input(share_in)
                    pid_default = existing.place_id if existing else 0
                    place_id = int(_prompt(cli, "Place ID (0=tự nhận từ link)", str(pid_default)))
                elif jmode == JoinMode.JOB_ID:
                    pid_default = existing.place_id if existing and existing.place_id > 0 else _DEFAULT_PLACE_ID
                    place_id = int(_prompt(cli, "Place ID", str(pid_default)))
                    job_id = _prompt(
                        cli,
                        "Job ID (gameInstanceId)",
                        (existing.job_id or "") if existing else "",
                    ).strip()
                else:
                    pid_default = existing.place_id if existing and existing.place_id > 0 else _DEFAULT_PLACE_ID
                    raw_pid_in = _prompt(cli, "Place ID", str(pid_default))
                    pid_url = _detect_url_target(cli, raw_pid_in)
                    if pid_url is not None:
                        jmode = JoinMode(str(pid_url["join_mode"]))
                        ps_code = pid_url.get("private_server_code")
                        share_code = pid_url.get("share_code")
                        job_id = pid_url.get("job_id")
                        place_id = int(pid_url["place_id"]) if pid_url.get("place_id") else (0 if jmode == JoinMode.SHARE_LINK else pid_default)
                    else:
                        place_id = int(raw_pid_in)
        except ValueError as exc:
            print(f"Invalid account field: {exc}", file=sys.stderr)
            return

        launch_data = _apply_optional_text_edit(
            existing.launch_data if existing else None,
            _prompt(
                cli,
                "Launch data (bỏ trống=giữ, '-'=xóa)",
                (existing.launch_data or "") if existing else "",
            ),
        )
        exec_ws = _apply_optional_text_edit(
            existing.executor_workspace if existing else None,
            _prompt(
                cli,
                "Executor workspace (bỏ trống=giữ, '-'=xóa)",
                (existing.executor_workspace or "") if existing else "",
            ),
        )

        cur_cookie = existing.cookie_env_or_ref if existing else None
        if cur_cookie and (cur_cookie.startswith(("env:", "file:")) or _ENV_NAME_RE.match(cur_cookie)):
            cookie_def = cur_cookie
        elif cur_cookie:
            cookie_def = _KEEP_SENTINEL
        else:
            cookie_def = ""
        cookie_ref = _apply_optional_secret_edit(
            cur_cookie,
            _prompt(cli, "Cookie ref (env:/file:/raw, '-'=xóa)", cookie_def),
        )
        backup_pool = _apply_optional_text_edit(
            existing.backup_cookies_file if existing else None,
            _prompt(
                cli,
                "Backup cookies pool file (bỏ trống=giữ, '-'=xóa)",
                (existing.backup_cookies_file or "") if existing else "",
            ),
        )

        cfg_dict = config_to_dict(cfg)
        entry: dict[str, Any] = {
            "id": acc_id,
            "name": name,
            "package_name": pkg,
            "enabled": enabled,
            "place_id": place_id,
            "join_mode": jmode.value,
            "job_id": job_id,
            "private_server_code": ps_code,
            "share_code": share_code,
            "launch_data": launch_data,
            "executor_workspace": exec_ws,
            "cookie_env_or_ref": cookie_ref,
            "backup_cookies_file": backup_pool,
        }
        if existing is not None:
            entry["user_id"] = existing.user_id
            entry["username"] = existing.username
            entry["check_interval_sec"] = existing.check_interval_sec
            entry["heartbeat_timeout_sec"] = existing.heartbeat_timeout_sec
            entry["max_rejoins_per_hour"] = existing.max_rejoins_per_hour
            entry["require_heartbeat"] = existing.require_heartbeat

        accounts_list = list(cfg_dict.get("accounts") or [])
        replaced = False
        for i, row in enumerate(accounts_list):
            if isinstance(row, Mapping) and row.get("id") == acc_id:
                accounts_list[i] = entry
                replaced = True
                break
        if not replaced:
            accounts_list.append(entry)
        cfg_dict["accounts"] = accounts_list

        try:
            new_cfg = config_from_dict(cfg_dict)
            validate_config(new_cfg)
            saved = save_config(new_cfg, cfg_path)
        except (OSError, ValueError) as exc:
            print(f"Failed saving account '{acc_id}': {exc}", file=sys.stderr)
            return

        saved_acc = next(a for a in new_cfg.accounts if a.id == acc_id)
        _print(
            cli,
            f"[OK] {'Updated' if replaced else 'Added'} '{saved_acc.id}' -> "
            f"{_describe_account_target(saved_acc)}, "
            f"cookie={_mask_cookie_display(saved_acc.cookie_env_or_ref)} ({saved})",
        )
        return

    if choice == "3":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        if not cfg.accounts:
            _print(cli, "Chưa có tài khoản nào trong config / No accounts in config.")
            return

        scope = _prompt(
            cli,
            "Áp dụng cho / Scope ([1]=Nick đang bật, [2]=Tất cả nick)",
            "1",
        ).strip().lower()
        if scope in ("1", "enabled"):
            targets = [a for a in cfg.accounts if a.enabled]
        elif scope in ("2", "all"):
            targets = list(cfg.accounts)
        else:
            print(f"Invalid scope selection: {scope!r}", file=sys.stderr)
            return

        if not targets:
            _print(cli, "Không có tài khoản phù hợp để cập nhật / No matching accounts.")
            return

        try:
            jmode_input = _prompt(
                cli,
                "Join mode mới (public/job_id/private_server_link/share_link/auto_hop) hoặc dán URL",
                JoinMode.PUBLIC.value,
            )
            new_job_id: Optional[str] = None
            new_ps_code: Optional[str] = None
            new_share_code: Optional[str] = None
            mode_url = _detect_url_target(cli, jmode_input)
            if mode_url is not None:
                jmode = JoinMode(str(mode_url["join_mode"]))
                new_ps_code = mode_url.get("private_server_code")
                new_share_code = mode_url.get("share_code")
                new_job_id = mode_url.get("job_id")
                det_pid = mode_url.get("place_id")
                if jmode == JoinMode.SHARE_LINK:
                    new_pid = 0
                elif det_pid and int(det_pid) > 0:
                    new_pid = int(det_pid)
                else:
                    new_pid = int(_prompt(cli, "Place ID", str(_DEFAULT_PLACE_ID)))
                _print(cli, f"  [AUTO] Nhận diện {jmode.value} từ URL (place_id={new_pid}).")
            else:
                jmode = JoinMode(jmode_input.strip().lower())
                if jmode == JoinMode.PRIVATE_SERVER_LINK:
                    vip_in = _prompt(cli, "VIP Server URL hoặc linkCode / VIP URL or code", "")
                    vip_url = _detect_url_target(cli, vip_in)
                    if vip_url is not None and vip_url["join_mode"] == JoinMode.SHARE_LINK.value:
                        jmode = JoinMode.SHARE_LINK
                        new_share_code = vip_url["share_code"]
                        new_pid = int(_prompt(cli, "Place ID (0=tự nhận từ link)", "0"))
                    elif vip_url is not None and vip_url["join_mode"] == JoinMode.PUBLIC.value:
                        jmode = JoinMode.PUBLIC
                        new_pid = int(vip_url["place_id"])
                    elif vip_url is not None and vip_url["join_mode"] == JoinMode.PRIVATE_SERVER_LINK.value:
                        parsed_pid = vip_url.get("place_id")
                        new_ps_code = vip_url["private_server_code"]
                        new_pid = int(
                            _prompt(cli, "Place ID", str(parsed_pid if parsed_pid else _DEFAULT_PLACE_ID))
                        )
                    else:
                        parsed_pid, new_ps_code = parse_private_server_input(vip_in)
                        new_pid = int(
                            _prompt(cli, "Place ID", str(parsed_pid if parsed_pid else _DEFAULT_PLACE_ID))
                        )
                elif jmode == JoinMode.SHARE_LINK:
                    share_in = _prompt(cli, "Share Link URL hoặc code / Share URL or code", "")
                    sh_url = _detect_url_target(cli, share_in)
                    if sh_url is not None and sh_url["join_mode"] == JoinMode.SHARE_LINK.value:
                        new_share_code = sh_url["share_code"]
                    else:
                        new_share_code, _ = parse_share_link_input(share_in)
                    new_pid = int(_prompt(cli, "Place ID (0=tự nhận từ link)", "0"))
                elif jmode == JoinMode.JOB_ID:
                    new_pid = int(_prompt(cli, "Place ID", str(_DEFAULT_PLACE_ID)))
                    new_job_id = _prompt(cli, "Job ID (gameInstanceId)", "").strip()
                else:
                    raw_pid_in = _prompt(cli, "Place ID mới / New Place ID", str(_DEFAULT_PLACE_ID))
                    pid_url = _detect_url_target(cli, raw_pid_in)
                    if pid_url is not None:
                        jmode = JoinMode(str(pid_url["join_mode"]))
                        new_ps_code = pid_url.get("private_server_code")
                        new_share_code = pid_url.get("share_code")
                        new_job_id = pid_url.get("job_id")
                        new_pid = int(pid_url["place_id"]) if pid_url.get("place_id") else (0 if jmode == JoinMode.SHARE_LINK else _DEFAULT_PLACE_ID)
                    else:
                        new_pid = int(raw_pid_in)
        except ValueError as exc:
            print(f"Invalid target value: {exc}", file=sys.stderr)
            return

        launch_in = _prompt(cli, "Launch data mới (bỏ trống=giữ nguyên, '-'=xóa)", "")
        for acc in targets:
            acc.join_mode = jmode
            acc.place_id = new_pid
            acc.job_id = new_job_id
            acc.private_server_code = new_ps_code
            acc.share_code = new_share_code
            if launch_in.strip():
                acc.launch_data = _apply_optional_text_edit(acc.launch_data, launch_in)

        saved = _save_config_or_print(cli, cfg, cfg_file)
        if saved is not None:
            ids = ", ".join(a.id for a in targets)
            _print(
                cli,
                f"[OK] Đã cập nhật {len(targets)} tài khoản ({ids}) -> "
                f"{_describe_account_target(targets[0])} ({saved})",
            )
        return

    if choice == "4":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        if not cfg.accounts:
            _print(cli, "Chưa có tài khoản nào trong config / No accounts in config.")
            return
        for acc in cfg.accounts:
            _print(cli, f"  - {acc.id} ({'ON' if acc.enabled else 'OFF'}) [{acc.package_name}]")
        acc_id = _prompt(cli, "Account ID cần bật/tắt / Account ID to toggle", cfg.accounts[0].id)
        target = next((a for a in cfg.accounts if a.id == acc_id), None)
        if target is None:
            print(f"Account {acc_id!r} not found in {cfg_file}.", file=sys.stderr)
            return
        target.enabled = not target.enabled
        saved = _save_config_or_print(cli, cfg, cfg_file)
        if saved is not None:
            _print(
                cli,
                f"[OK] '{target.id}' hiện đang {'BẬT (enabled)' if target.enabled else 'TẮT (disabled)'} ({saved})",
            )
        return

    if choice == "5":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        if not cfg.accounts:
            _print(cli, "Chưa có tài khoản nào trong config / No accounts in config.")
            return
        for acc in cfg.accounts:
            _print(cli, f"  - {acc.id} ({acc.name})")
        acc_id = _prompt(cli, "Account ID cần xóa / Account ID to remove", "")
        idx = next((i for i, a in enumerate(cfg.accounts) if a.id == acc_id), None)
        if idx is None:
            print(f"Account {acc_id!r} not found in {cfg_file}.", file=sys.stderr)
            return
        confirm = _prompt(cli, f"Xác nhận xóa '{acc_id}'? / Confirm remove '{acc_id}'? (y/N)", "n").lower()
        if confirm not in ("y", "yes"):
            _print(cli, "Đã hủy thao tác xóa / Cancelled.")
            return
        cfg.accounts.pop(idx)
        saved = _save_config_or_print(cli, cfg, cfg_file)
        if saved is not None:
            _print(cli, f"[OK] Đã xóa '{acc_id}' khỏi {saved}")
        return

    if choice == "6":
        _shouko_setup_clone_tabs(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return

    _print(cli, f"Lựa chọn không hợp lệ / Unknown choice: {choice!r}")


def _menu_utilities_and_settings(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    _print_menu_block(
        cli,
        "--- Kiểm thử, Share Link, Cài đặt & Shizuku / Tools & Settings ---",
        [
            ("  1", "Test Rejoin 1 tài khoản / Test Rejoin 1 account", _ANSI_CYAN, False),
            ("  2", "Giải mã Share Link / Resolve Share Link", _ANSI_CYAN, False),
            ("  3", "Quét gói Roblox / Scan Roblox Packages", _ANSI_CYAN, False),
            ("  4", "Kiểm tra màn hình / Screen Check PNG or screencap", _ANSI_CYAN, False),
            ("  5", "Chỉnh cài đặt Watchdog & Server / Edit Watchdog & Server", _ANSI_CYAN, False),
            ("  6", "Cài đặt & kiểm tra Shizuku (rish) / Setup Shizuku pair", _ANSI_CYAN, False),
            ("  7", "Chọn phương thức check (hybrid/presence/heartbeat/screen)", _ANSI_GREEN, False),
            ("  8", "Bật/tắt Freeform Multi-Window / Toggle Freeform", _ANSI_GREEN, False),
            ("  9", "Xem / đổi Android ID / Get or set Android ID", _ANSI_GREEN, False),
            (" 10", "Sửa package prefix / Edit package prefixes", _ANSI_GREEN, False),
            ("  0", "Quay lại / Back", _ANSI_YELLOW, False),
        ],
        use_color=_menu_color_active(),
    )

    choice = _prompt(cli, "Chọn mục / Select", "0")
    if choice == "0":
        return

    if choice == "1":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        default_acc = "acc-global-1"
        try:
            loaded = load_config(cfg_file)
            if loaded.accounts:
                default_acc = loaded.accounts[0].id
        except (OSError, ValueError):
            pass
        acc_id = _prompt(cli, "Account ID cần test / Account ID", default_acc)
        dry_run = _prompt(cli, "Chạy thử dry-run? / Dry-run only? (Y/n)", "y").lower() in ("", "y", "yes")
        cli._cmd_test_rejoin(
            argparse.Namespace(
                config=cfg_file,
                account=acc_id,
                dry_run=dry_run,
                mock=default_mock,
                backend=default_backend,
                adb_serial=default_serial,
                rish_path=default_rish,
            )
        )
        return

    if choice == "2":
        url_val = _prompt(cli, "Share Link URL hoặc code / Share URL or code", "")
        cookie_val = _prompt(
            cli,
            "Cookie hoặc env:/file: (bỏ trống=env ROBLOX_COOKIE)",
            "",
        )
        cli._cmd_resolve_link(
            argparse.Namespace(
                url=url_val,
                cookie=cookie_val or None,
                api_base_url=None,
                json=False,
            )
        )
        return

    if choice == "3":
        cli._cmd_scan_packages(
            argparse.Namespace(
                backend=(
                    BackendMode.MOCK.value
                    if default_mock
                    else (default_backend or BackendMode.AUTO.value)
                ),
                adb_serial=default_serial,
                rish_path=default_rish,
                prefix=_cfg_prefixes_csv(default_cfg),
            )
        )
        return

    if choice == "4":
        png_file = _prompt(
            cli,
            "Đường dẫn file PNG (bỏ trống=chụp trực tiếp) / PNG path (blank=screencap)",
            "",
        )
        cli._cmd_screen_check(
            argparse.Namespace(
                png_file=png_file or None,
                backend=default_backend or BackendMode.AUTO.value,
                mock=default_mock,
                adb_serial=default_serial,
                rish_path=default_rish,
            )
        )
        return

    if choice == "5":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        _print(
            cli,
            f"Hiện tại: backend={cfg.backend_mode.value}, poll={cfg.poll_interval_sec}s, "
            f"stagger={cfg.launch_stagger_sec}s, grace={cfg.startup_grace_sec}s, "
            f"fg={cfg.check_foreground}, server={cfg.server.host}:{cfg.server.port}, "
            f"auth_token={'***' if cfg.server.auth_token else 'none'}",
        )
        try:
            mode_str = _prompt(
                cli,
                "backend_mode (auto/root/shizuku/adb/termux_basic/mock)",
                cfg.backend_mode.value,
            ).strip().lower()
            cfg.backend_mode = BackendMode(mode_str)
            cfg.adb_serial = _apply_optional_text_edit(
                cfg.adb_serial,
                _prompt(cli, "adb_serial (bỏ trống=giữ, '-'=xóa)", cfg.adb_serial or ""),
            )
            cfg.rish_path = _apply_optional_text_edit(
                cfg.rish_path,
                _prompt(cli, "rish_path (bỏ trống=giữ, '-'=xóa)", cfg.rish_path or ""),
            )
            cfg.poll_interval_sec = float(
                _prompt(cli, "poll_interval_sec (>0)", str(cfg.poll_interval_sec))
            )
            cfg.launch_stagger_sec = float(
                _prompt(cli, "launch_stagger_sec (>=0)", str(cfg.launch_stagger_sec))
            )
            cfg.startup_grace_sec = float(
                _prompt(cli, "startup_grace_sec (>=0)", str(cfg.startup_grace_sec))
            )
            cfg.check_foreground = _parse_bool_input(
                _prompt(cli, "check_foreground (y/n)", "y" if cfg.check_foreground else "n"),
                default=cfg.check_foreground,
            )
            s_host = _prompt(cli, "server.host", cfg.server.host).strip()
            s_port = int(_prompt(cli, "server.port (1..65535)", str(cfg.server.port)))
            s_token = _apply_optional_secret_edit(
                cfg.server.auth_token,
                _prompt(
                    cli,
                    "server.auth_token (bỏ trống=giữ, '-'=xóa)",
                    _KEEP_SENTINEL if cfg.server.auth_token else "",
                ),
            )
            cfg.server = ServerConfig(host=s_host, port=s_port, auth_token=s_token)
        except ValueError as exc:
            print(f"Invalid setting value: {exc}", file=sys.stderr)
            return

        saved = _save_config_or_print(cli, cfg, cfg_file)
        if saved is not None:
            _print(
                cli,
                f"[OK] Đã lưu cài đặt Watchdog & Server vào {saved} "
                f"(backend={cfg.backend_mode.value}, poll={cfg.poll_interval_sec}s, "
                f"stagger={cfg.launch_stagger_sec}s, server={cfg.server.host}:{cfg.server.port})",
            )
        return

    if choice == "6":
        _print(cli, "Hướng dẫn Shizuku (Android 14+):")
        _print(cli, "  1. Mở app Shizuku -> 'Use Shizuku in terminal apps' -> 'Export files'.")
        _print(cli, "  2. Android 14+ yêu cầu rish (0755) và rish_shizuku.dex (0400 read-only).")
        src_dir = _prompt(
            cli,
            "Thư mục chứa rish & rish_shizuku.dex (bỏ trống=tự tìm) / Source folder",
            "",
        )
        pkg_id = _prompt(
            cli,
            "Termux package ID (RISH_APPLICATION_ID)",
            os.environ.get("RISH_APPLICATION_ID") or "com.termux",
        )
        default_bin = (
            str(Path(os.environ["PREFIX"]) / "bin")
            if os.environ.get("PREFIX", "").strip()
            else str(Path.home() / ".local" / "bin")
        )
        target_bin = _prompt(cli, "Thư mục bin đích / Target bin dir", default_bin)
        try:
            res = setup_shizuku_pair_in_termux(
                src_dir,
                bin_dir=Path(target_bin) if target_bin.strip() else None,
                pkg_id=pkg_id,
            )
        except (FileNotFoundError, OSError, ValueError) as exc:
            print(f"Shizuku setup failed: {exc}", file=sys.stderr)
            return

        _print(cli, f"[OK] rish      -> {res['rish_path']} (mode={res['rish_mode']})")
        _print(cli, f"[OK] dex       -> {res['dex_path']} (mode={res['dex_mode']}, read-only)")
        _print(cli, f"[OK] pkg_id    -> {res['pkg_id']} (replaced={res['pkg_replaced']}, cr_stripped={res['cr_stripped']})")

        probe_ans = _prompt(cli, "Chạy thử 'rish -c id' ngay? / Probe 'rish -c id'? (y/N)", "n").lower()
        if probe_ans in ("y", "yes"):
            try:
                proc = subprocess.run(
                    [res["rish_path"], "-c", "id"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    check=False,
                )
                if proc.returncode == 0:
                    _print(cli, f"[OK] rish -c id -> {proc.stdout.strip()}")
                else:
                    print(f"[FAIL] rish -c id (rc={proc.returncode}): {proc.stderr.strip()}", file=sys.stderr)
            except (OSError, subprocess.SubprocessError) as exc:
                print(f"[FAIL] Could not execute rish probe: {exc}", file=sys.stderr)
        return

    if choice == "7":
        _shouko_select_check_method(cli, default_cfg)
        return

    if choice == "8":
        _shouko_freeform_and_optimize(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
            freeform_only=True,
        )
        return

    if choice == "9":
        _shouko_android_id(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return

    if choice == "10":
        _shouko_edit_package_prefix(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return

    _print(cli, f"Lựa chọn không hợp lệ / Unknown choice: {choice!r}")


def _menu_discord_config(cli: Any, default_cfg: str) -> None:
    _print_menu_block(
        cli,
        "--- Cấu hình Discord Webhook & Bot 2 Chiều / Discord Config ---",
        [
            ("  1", "Xem cấu hình Webhook & Bot hiện tại / View settings (masked)", _ANSI_CYAN, False),
            ("  2", "Cấu hình Discord Webhook / Configure Webhook", _ANSI_CYAN, False),
            ("  3", "Cấu hình Discord Bot 2 chiều / Configure Discord Bot", _ANSI_CYAN, False),
            ("  4", "Gửi thông báo thử nghiệm / Send Test Webhook Notification", _ANSI_CYAN, False),
            ("  0", "Quay lại / Back", _ANSI_YELLOW, False),
        ],
        use_color=_menu_color_active(),
    )

    choice = _prompt(cli, "Chọn mục Discord / Discord option", "0")
    if choice == "0":
        return

    if choice == "1":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        wh = cfg.webhook
        db = cfg.discord_bot
        _print(cli, "Discord Webhook:")
        _print(cli, f"  enabled          : {wh.enabled}")
        _print(cli, f"  url              : {_mask_webhook_display(wh.url)}")
        _print(cli, f"  min_interval_sec : {wh.min_interval_sec}")
        _print(cli, f"  mention_role_id  : {wh.mention_role_id or '-'}")
        _print(cli, "Discord Bot (2-way):")
        _print(cli, f"  enabled          : {db.enabled}")
        _print(cli, f"  bot_token_ref    : {_mask_token_display(db.bot_token_env_or_ref)}")
        _print(cli, f"  channel_id       : {db.channel_id or '-'}")
        _print(cli, f"  allowed_user_ids : {', '.join(db.allowed_user_ids) or '(any)'}")
        _print(cli, f"  command_prefix   : {db.command_prefix}")
        _print(cli, f"  poll_interval_sec: {db.poll_interval_sec}")
        return

    if choice == "2":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        wh = cfg.webhook
        try:
            enabled = _parse_bool_input(
                _prompt(cli, "Bật Discord Webhook? / Enable Webhook? (y/n)", "y" if wh.enabled else "n"),
                default=wh.enabled,
            )
            url_val = _apply_optional_secret_edit(
                wh.url,
                _prompt(
                    cli,
                    "Webhook URL (bỏ trống=giữ, '-'=xóa)",
                    _KEEP_SENTINEL if wh.url else "",
                ),
            )
            interval = float(
                _prompt(cli, "min_interval_sec (>=0)", str(wh.min_interval_sec))
            )
            role_id = _apply_optional_text_edit(
                wh.mention_role_id,
                _prompt(
                    cli,
                    "mention_role_id (bỏ trống=giữ, '-'=xóa)",
                    wh.mention_role_id or "",
                ),
            )
        except ValueError as exc:
            print(f"Invalid webhook setting: {exc}", file=sys.stderr)
            return

        cfg.webhook = WebhookConfig(
            enabled=enabled,
            url=url_val,
            min_interval_sec=interval,
            mention_role_id=role_id,
        )
        saved = _save_config_or_print(cli, cfg, cfg_file)
        if saved is not None:
            _print(
                cli,
                f"[OK] Đã lưu Webhook vào {saved}: enabled={cfg.webhook.enabled}, "
                f"url={_mask_webhook_display(cfg.webhook.url)}",
            )
        return

    if choice == "3":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        db = cfg.discord_bot
        cur_tok = db.bot_token_env_or_ref
        if cur_tok and (cur_tok.startswith(("env:", "file:")) or _ENV_NAME_RE.match(cur_tok)):
            tok_default = cur_tok
        elif cur_tok:
            tok_default = _KEEP_SENTINEL
        else:
            tok_default = ""
        try:
            enabled = _parse_bool_input(
                _prompt(cli, "Bật Discord Bot? / Enable Bot? (y/n)", "y" if db.enabled else "n"),
                default=db.enabled,
            )
            tok_ref = _apply_optional_secret_edit(
                cur_tok,
                _prompt(cli, "bot_token_env_or_ref (env:/file:/raw, '-'=xóa)", tok_default),
            )
            chan_id = _apply_optional_text_edit(
                db.channel_id,
                _prompt(cli, "channel_id (bỏ trống=giữ, '-'=xóa)", db.channel_id or ""),
            )
            raw_users = _prompt(
                cli,
                "allowed_user_ids (phân cách dấu phẩy, '-'=xóa)",
                ",".join(db.allowed_user_ids),
            ).strip()
            if raw_users.lower() in ("-", "none", "clear"):
                allowed_ids: list[str] = []
            elif raw_users:
                allowed_ids = [u.strip() for u in raw_users.split(",") if u.strip()]
            else:
                allowed_ids = list(db.allowed_user_ids)
            prefix = _prompt(cli, "command_prefix", db.command_prefix).strip() or db.command_prefix
            poll_sec = float(
                _prompt(cli, "poll_interval_sec (>=1.0)", str(db.poll_interval_sec))
            )
        except ValueError as exc:
            print(f"Invalid Discord Bot setting: {exc}", file=sys.stderr)
            return

        cfg.discord_bot = DiscordBotConfig(
            enabled=enabled,
            bot_token_env_or_ref=tok_ref,
            channel_id=chan_id,
            allowed_user_ids=allowed_ids,
            poll_interval_sec=poll_sec,
            command_prefix=prefix,
        )
        saved = _save_config_or_print(cli, cfg, cfg_file)
        if saved is not None:
            _print(
                cli,
                f"[OK] Đã lưu Discord Bot vào {saved}: enabled={cfg.discord_bot.enabled}, "
                f"channel={cfg.discord_bot.channel_id or '-'}, "
                f"token={_mask_token_display(cfg.discord_bot.bot_token_env_or_ref)}",
            )
        return

    if choice == "4":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        cfg = _load_config_or_print(cli, cfg_file)
        if cfg is None:
            return
        if not cfg.webhook.url:
            print("Webhook URL is not configured.", file=sys.stderr)
            return
        if not cfg.webhook.enabled:
            print("Webhook is currently disabled (webhook.enabled=false); enable it in 10 -> 2 first.", file=sys.stderr)
            return
        try:
            notifier = DiscordWebhookNotifier(cfg.webhook)
            res = notifier.send_embed(
                account_key="menu-test",
                title="Potato Rejoin — Test Notification",
                description="Test message sent from Potato Rejoin Termux interactive menu.",
                color=COLOR_INFO,
                fields=[
                    ("Config", Path(cfg_file).name, True),
                    ("Accounts", str(len(cfg.accounts)), True),
                ],
                force=True,
            )
        except Exception as exc:
            print(f"Webhook test failed: {exc}", file=sys.stderr)
            return

        if res.sent:
            _print(
                cli,
                f"[OK] Đã gửi thông báo thử nghiệm thành công (status={res.status_code}, "
                f"url={_mask_webhook_display(cfg.webhook.url)}).",
            )
        else:
            print(
                f"Webhook test failed (status={res.status_code}, error={res.error or 'unknown'})",
                file=sys.stderr,
            )
        return

    _print(cli, f"Lựa chọn không hợp lệ / Unknown choice: {choice!r}")


def menu_discord_configurator(
    default_cfg: str = "config.json",
    *,
    cli_mod: Any = None,
) -> None:
    """Public wrapper for configuring Discord Webhook & 2-way Bot."""
    _menu_discord_config(_resolve_cli(cli_mod), default_cfg)


def _find_start_potato_script() -> Optional[Path]:
    candidates = [
        Path(__file__).resolve().parents[2] / "scripts" / "start_potato.sh",
        Path.cwd() / "scripts" / "start_potato.sh",
    ]
    for cand in candidates:
        try:
            if cand.is_file():
                return cand
        except OSError:
            continue
    return None


def _menu_termux_background_and_shortcuts(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    _print_menu_block(
        cli,
        "--- Treo nền Termux 24/7, Xem Log & Phím tắt / 24/7 & Shortcuts ---",
        [
            ("  1", "Chạy treo nền Termux 24/7 (Wake-Lock + Auto-Restart)", _ANSI_GREEN, False),
            ("  2", "Xem 30 dòng log cuối (~/.potato_rejoin/logs/potato_rejoin.log)", _ANSI_CYAN, False),
            ("  3", "Cài alias (prj/potato/shouko) & phím tắt Termux:Widget", _ANSI_CYAN, False),
            ("  4", "Mở Web Dashboard URL / Open Web Dashboard", _ANSI_CYAN, False),
            ("  5", "Mở tất cả tab Roblox / Open all Roblox tabs", _ANSI_GREEN, False),
            ("  6", "Cài tự chạy khi bật máy (Termux:Boot) / Install Termux:Boot auto-start", _ANSI_CYAN, False),
            ("  0", "Quay lại / Back", _ANSI_YELLOW, False),
        ],
        use_color=_menu_color_active(),
    )

    choice = _prompt(cli, "Chọn mục / Select", "0")
    if choice == "0":
        return

    if choice == "1":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        if not Path(cfg_file).is_file():
            print(f"Config file not found: {cfg_file}", file=sys.stderr)
            return

        script_path = _find_start_potato_script()
        if script_path is not None and os.name != "nt" and shutil.which("bash"):
            cmd = ["bash", str(script_path), "--config", cfg_file, "--"]
            if default_mock:
                cmd.append("--mock")
            elif default_backend:
                cmd.extend(["--backend", default_backend])
            if default_serial:
                cmd.extend(["--adb-serial", default_serial])
            if default_rish:
                cmd.extend(["--rish-path", default_rish])
            _print(cli, f"Launching 24/7 wrapper: {' '.join(cmd)}")
            try:
                subprocess.run(cmd, check=False)
            except (OSError, KeyboardInterrupt):
                pass
            return

        _print(cli, "Khởi chạy vòng lặp treo nền 24/7 (Python wake-lock runner)...")
        run_builtin_wakelock_loop(
            cfg_file,
            cli_mod=cli,
            mock=default_mock,
            backend=default_backend,
            adb_serial=default_serial,
            rish_path=default_rish,
        )
        return

    if choice == "2":
        log_path = Path.home() / ".potato_rejoin" / "logs" / "potato_rejoin.log"
        lines = read_tail_log_lines(log_path, max_lines=30)
        if not lines:
            _print(cli, f"Chưa có log tại / No log file yet: {log_path}")
            return
        _print(cli, f"--- 30 dòng cuối / Last {len(lines)} lines ({log_path}) ---")
        for line in lines:
            _print(cli, line)
        return

    if choice == "3":
        try:
            res = install_termux_shortcut_and_alias()
        except OSError as exc:
            print(f"Failed installing shortcuts/aliases: {exc}", file=sys.stderr)
            return
        _print(
            cli,
            f"[OK] Alias 'prj' & 'potato' (& 'shouko', 'ez') -> {res['bashrc_path']} (added={res['alias_added']})",
        )
        _print(cli, f"[OK] Termux:Widget script  -> {res['shortcut_path']} (chmod 755, LF)")
        wrappers = list(res.get("bin_wrappers") or [])
        if res.get("shouko_wrapper"):
            wrappers.append(str(res["shouko_wrapper"]))
        if res.get("ez_wrapper"):
            wrappers.append(str(res["ez_wrapper"]))
        if wrappers:
            _print(cli, f"[OK] Global commands       -> {', '.join(wrappers)} (chmod 755, LF)")
            _print(cli, "     Type 'ez' (simple), 'prj', 'potato', or 'shouko' anywhere!")
        _print(cli, "     Chạy `source ~/.bashrc` hoặc thêm Widget Termux trên màn hình chính.")
        return

    if choice == "4":
        host = "127.0.0.1"
        port = 8787
        if Path(default_cfg).is_file():
            try:
                cfg = load_config(default_cfg)
                host = cfg.server.host
                port = cfg.server.port
            except (OSError, ValueError):
                pass
        url = _format_http_endpoint(host, port)
        _print(cli, f"Web Dashboard URL: {url}")
        opened = False
        if shutil.which("termux-open-url"):
            try:
                proc = subprocess.run(["termux-open-url", url], capture_output=True, text=True, check=False)
                opened = proc.returncode == 0
            except OSError:
                opened = False
        if not opened:
            try:
                opened = bool(webbrowser.open(url))
            except Exception:
                opened = False
        if not opened:
            _print(cli, "Mở link trên trong trình duyệt điện thoại / Open the URL above in your browser.")
        return

    if choice == "5":
        _shouko_open_all_tabs(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return

    if choice == "6":
        cfg_file = _prompt(cli, "Đường dẫn config.json / Config path", default_cfg)
        if not Path(cfg_file).is_file():
            _print(
                cli,
                f"[WARN] Chưa thấy file cấu hình: {cfg_file} (sẽ vẫn tạo script boot, nhớ Setup trước khi reboot).",
            )
        auto_root = (default_backend == BackendMode.ROOT.value) or _has_real_su_or_tsu()
        root_ans = _prompt(
            cli,
            "Chạy dưới quyền Root su -c? (y/n) / Run with Root su -c?",
            "y" if auto_root else "n",
        ).strip().lower()
        use_root_flag = root_ans in ("y", "yes", "1", "true")
        delay_raw = _prompt(cli, "Chờ sau khi bật máy (giây) / Boot startup delay (sec)", "8").strip()
        try:
            delay_val = max(0, min(300, int(delay_raw)))
        except ValueError:
            delay_val = 8
        try:
            boot_res = install_termux_boot_script(
                config_path=cfg_file,
                use_root=use_root_flag,
                startup_delay_sec=delay_val,
                backend_mode=default_backend,
            )
        except (OSError, ValueError) as exc:
            print(f"Failed installing Termux:Boot script: {exc}", file=sys.stderr)
            return
        _print(cli, f"[OK] Termux:Boot script -> {boot_res['script_path']} (chmod 700, LF)")
        _print(cli, f"     Config={boot_res['config_path']} | Root su={boot_res['root_mode']} | Delay={boot_res['startup_delay_sec']}s")
        _print(cli, "     Cài app Termux:Boot (F-Droid/GitHub), mở app 1 lần và tắt Tối ưu pin cho Termux + Termux:Boot.")
        return

    _print(cli, f"Lựa chọn không hợp lệ / Unknown choice: {choice!r}")


def _sort_packages(packages: Sequence[str]) -> list[str]:
    unique = list(dict.fromkeys(packages))

    def _key(pkg: str) -> tuple[int, str]:
        if pkg == "com.roblox.client":
            return (0, pkg)
        if pkg == "com.roblox.client.vnggames":
            return (1, pkg)
        return (2, pkg)

    return sorted(unique, key=_key)


def _list_roblox_and_clone_packages(
    backend: PrivilegeBackend,
    prefixes: Optional[Sequence[str]] = None,
) -> list[str]:
    eff_prefixes = list(prefixes) if prefixes else ["com.roblox", "zam.delt"]
    pkgs = list(backend.list_packages(prefix=eff_prefixes))
    if prefixes is None and getattr(backend, "name", "") == BackendMode.MOCK.value:
        try:
            for cand in backend.list_packages(prefix=""):
                low = cand.lower()
                if cand not in pkgs and (
                    cand.startswith("com.roblox")
                    or "roblox" in low
                    or "delt" in low
                    or low.startswith("zam.")
                ):
                    pkgs.append(cand)
        except Exception:
            pass
    return _sort_packages(pkgs)


def _unique_account_id(base_id: str, existing_ids: set[str]) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "_.-") else "_" for ch in base_id).strip("._")
    if not cleaned:
        cleaned = "acc-shop"
    if cleaned not in existing_ids:
        return cleaned
    suffix = 2
    while f"{cleaned}-{suffix}" in existing_ids:
        suffix += 1
    return f"{cleaned}-{suffix}"


def _assign_workspace_for_package(
    pkg: str,
    discovered: Sequence[Mapping[str, Any]],
    pkg_index: int,
) -> Optional[str]:
    scoped_ws: dict[str, str] = {}
    shared_ws: list[str] = []
    for item in discovered:
        ws = item.get("workspace")
        if not ws:
            continue
        ws_str = str(ws)
        if item.get("scoped_storage") and item.get("package_name"):
            scoped_ws.setdefault(str(item["package_name"]), ws_str)
        elif ws_str not in shared_ws:
            shared_ws.append(ws_str)

    if pkg in scoped_ws:
        return scoped_ws[pkg]
    if not shared_ws:
        return None
    if len(shared_ws) == 1:
        return shared_ws[0]
    if "delt" in pkg.lower():
        delta_shared_ws = next((w for w in shared_ws if "delta" in w.lower()), None)
        if delta_shared_ws is not None:
            return delta_shared_ws
    if pkg_index < len(shared_ws):
        return shared_ws[pkg_index]
    return shared_ws[0]


def _extract_place_id_from_url_query(raw_url: str) -> Optional[int]:
    if "://" not in raw_url:
        return None
    try:
        parsed = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return None
    qs = urllib.parse.parse_qs(parsed.query)
    for key in ("placeId", "placeid"):
        vals = qs.get(key)
        if vals and vals[0].strip().isdigit():
            pid = int(vals[0].strip())
            if pid > 0:
                return pid
    return None


def _prompt_optional_with_eof(cli: Any, prompt: str, default: str = "") -> str:
    try:
        return _prompt(cli, prompt, default)
    except EOFError:
        return default


def _wizard_collect_accounts(
    cli: Any,
    *,
    backend_inst: Optional[PrivilegeBackend],
    packages: Sequence[str],
    discovered: Sequence[Mapping[str, Any]],
    can_root: bool,
    auth_client: AuthClient,
    cookie_out_dir: Path,
) -> tuple[list[AccountProfile], bool]:
    """Run Step 1 of the Shop Quick Wizard: TK:MK:CK / file / Root auto-sync -> AccountProfiles."""
    _print(cli, "")
    _print(cli, "=== BƯỚC 1/3 — NHẬP TÀI KHOẢN (TK:MK:CK / Cookie) ===")
    _print(cli, "  Dán 1 hoặc nhiều dòng (TK:MK:CK, TK|MK|CK, TK:CK, .ROBLOSECURITY=..., hoặc cookie thô)")
    _print(cli, "  Hoặc nhập đường dẫn file .txt" + (", hoặc gõ 'auto' để lấy cookie từ các app Clone (Root)" if can_root else ""))
    _print(cli, "  Bấm Enter dòng trống hoặc gõ 'done' khi nhập xong.")

    entries_for_import: list[dict[str, Optional[str]]] = []
    raw_cookies_by_input_idx: list[str] = []
    sync_results: list[dict[str, Any]] = []
    used_auto_sync = False
    blank_count = 0
    line_num = 0

    while True:
        line_num += 1
        try:
            raw_line = _prompt(cli, f"Tài khoản #{len(entries_for_import) + 1} (Enter/'done'=xong)", "")
        except EOFError:
            break

        stripped = raw_line.strip()
        low = stripped.lower()

        if not stripped or low == "done":
            if entries_for_import:
                break
            if low == "done" or blank_count >= 1:
                _print(cli, "Đã hủy Cài Nhanh / Quick Setup cancelled.")
                return [], True
            blank_count += 1
            _print(cli, "Chưa có dòng nào — dán TK:MK:CK, đường dẫn .txt, hoặc Enter/'done' lần nữa để thoát.")
            continue

        blank_count = 0
        if low in ("0", "q", "quit", "exit") and not entries_for_import:
            _print(cli, "Đã hủy Cài Nhanh / Quick Setup cancelled.")
            return [], True

        if low == "auto" and not entries_for_import:
            if not can_root or backend_inst is None:
                _print(cli, "[WARN] Chế độ 'auto' chỉ dùng được khi có Root (su). Vui lòng dán TK:MK:CK hoặc đường dẫn .txt.")
                continue
            if not packages:
                print("No Roblox/Clone packages detected for 'auto' cookie sync.", file=sys.stderr)
                return [], False
            _print(cli, f"[INFO] Đang đồng bộ cookie từ {len(packages)} app Clone...")
            try:
                sync_results = sync_cookies_from_device_clones(
                    backend_inst,
                    packages,
                    auth_client=auth_client,
                    out_dir=cookie_out_dir,
                    verify_api=True,
                    include_raw=False,
                )
            except (RootRequiredError, OSError, ValueError) as exc:
                print(f"Clone cookie sync failed: {exc}", file=sys.stderr)
                return [], False
            used_auto_sync = True
            break

        # Support pasting a path to a .txt/.cookie/.list file containing TK:MK:CK or cookies.
        handled_file, file_entries, loaded_path = _try_read_account_file_input(cli, stripped)
        if handled_file:
            if loaded_path is not None:
                for item in file_entries:
                    entries_for_import.append(item)
                    raw_cookies_by_input_idx.append(str(item["cookie"]))
                _print(cli, f"[OK] Đã đọc {len(file_entries)} tài khoản từ {loaded_path}")
            continue

        try:
            cookie, username_hint = parse_account_entry_line(stripped)
        except ValueError:
            _print(cli, f"[WARN] Dòng #{line_num} không đúng định dạng cookie/TK:MK:CK (bỏ qua).")
            continue

        entries_for_import.append({"cookie": cookie, "username_hint": username_hint})
        raw_cookies_by_input_idx.append(cookie)
        hint_label = f" ({username_hint})" if username_hint else ""
        _print(cli, f"  + Đã nhận tài khoản #{len(entries_for_import)}{hint_label}")

    accounts: list[AccountProfile] = []
    existing_ids: set[str] = set()
    enabled_packages: set[str] = set()
    pkg_pool = list(packages) if packages else ["com.roblox.client"]

    if used_auto_sync:
        for idx, row in enumerate(sync_results):
            pkg = str(row.get("package_name") or "com.roblox.client")
            masked = row.get("masked_cookie") or "-"
            if not row.get("ok"):
                _print(cli, f"  [FAIL] {pkg}: status={row.get('status')} error={row.get('error')}")
                continue
            tag = "global" if pkg == "com.roblox.client" else ("vng" if pkg == "com.roblox.client.vnggames" else "clone")
            acc_id = _unique_account_id(f"acc-{tag}-{idx + 1}", existing_ids)
            existing_ids.add(acc_id)
            can_enable = pkg not in enabled_packages
            if can_enable:
                enabled_packages.add(pkg)
            uname = row.get("username")
            dname = row.get("display_name")
            acc_name = str(uname or dname or f"Account {idx + 1} ({_classify_package(pkg)})")
            ws = _assign_workspace_for_package(pkg, discovered, idx)
            accounts.append(
                AccountProfile(
                    id=acc_id,
                    name=acc_name,
                    package_name=pkg,
                    enabled=can_enable,
                    user_id=row.get("user_id"),
                    username=uname,
                    place_id=_DEFAULT_PLACE_ID,
                    join_mode=JoinMode.PUBLIC,
                    executor_workspace=ws,
                    cookie_env_or_ref=row.get("cookie_ref"),
                )
            )
            _print(
                cli,
                f"  [OK] {pkg} -> {acc_id} (user={uname or '-'}, status={row.get('status')}, cookie={masked})",
            )
        guest_pkgs = [
            str(row.get("package_name") or "")
            for row in sync_results
            if _is_guest_or_missing_cookie_extract(row)
        ]
        _print_guest_clone_cookie_hint(cli, guest_pkgs, len(sync_results))
        return accounts, False

    if not entries_for_import:
        print("No valid account entries were provided.", file=sys.stderr)
        return [], False

    _print(cli, f"[INFO] Đang kiểm tra & lưu {len(entries_for_import)} cookie (offline fallback bật)...")
    try:
        verify_results = batch_import_account_entries(
            entries_for_import,
            auth_client,
            out_dir=cookie_out_dir,
            prefix="acc",
            include_raw=False,
            allow_offline_fallback=True,
        )
    except (OSError, BackendUnavailableError, RuntimeError) as exc:
        _print(cli, f"[WARN] Không thể lưu/kiểm tra cookie: {exc}")
        return [], False

    valid_pairs: list[tuple[dict[str, Any], str]] = []
    for idx, entry in enumerate(verify_results):
        masked = entry.get("masked_cookie") or "<redacted>"
        status = str(entry.get("status") or "error")
        if not entry.get("valid"):
            tag = "401 DEAD" if entry.get("status_code") == 401 else status.upper()
            _print(cli, f"  [{tag}] #{entry['index']}: cookie={masked} ({entry.get('error') or status})")
            continue
        raw_ck = raw_cookies_by_input_idx[idx] if idx < len(raw_cookies_by_input_idx) else ""
        valid_pairs.append((entry, raw_ck))

    if not valid_pairs:
        print("No valid cookies passed verification (all 401 or invalid).", file=sys.stderr)
        return [], False

    inject_candidates: list[tuple[AccountProfile, str]] = []
    for idx, (entry, raw_ck) in enumerate(valid_pairs):
        pkg = pkg_pool[idx] if idx < len(pkg_pool) else pkg_pool[-1]
        can_enable = pkg not in enabled_packages
        if can_enable:
            enabled_packages.add(pkg)
        else:
            _print(
                cli,
                f"[WARN] Không còn gói Clone trống; tài khoản #{idx + 1} gắn vào {pkg} (enabled=false).",
            )

        tag = "global" if pkg == "com.roblox.client" else ("vng" if pkg == "com.roblox.client.vnggames" else "clone")
        acc_id = _unique_account_id(f"acc-{tag}-{idx + 1}", existing_ids)
        existing_ids.add(acc_id)

        uname = entry.get("username") or entry.get("username_hint")
        dname = entry.get("display_name")
        acc_name = str(uname or dname or f"Account {idx + 1} ({_classify_package(pkg)})")
        ws = _assign_workspace_for_package(pkg, discovered, idx)

        acc = AccountProfile(
            id=acc_id,
            name=acc_name,
            package_name=pkg,
            enabled=can_enable,
            user_id=entry.get("user_id"),
            username=uname,
            place_id=_DEFAULT_PLACE_ID,
            join_mode=JoinMode.PUBLIC,
            executor_workspace=ws,
            cookie_env_or_ref=entry.get("cookie_ref"),
        )
        accounts.append(acc)
        if can_enable and raw_ck:
            inject_candidates.append((acc, raw_ck))

        status_tag = "VALID" if entry.get("status") == "valid" else "OFFLINE-OK"
        _print(
            cli,
            f"  [{status_tag}] {acc_id} -> {pkg} [{_classify_package(pkg)}] | "
            f"user={uname or '-'} | cookie={entry.get('masked_cookie')}",
        )

    if can_root and backend_inst is not None and inject_candidates:
        try:
            do_inject = _parse_bool_input(
                _prompt_optional_with_eof(
                    cli,
                    "Tiêm cookie trực tiếp vào các app clone? / Inject cookies directly into clone apps? (y/N)",
                    "n",
                ),
                default=False,
            )
        except ValueError:
            do_inject = False
        if do_inject:
            for acc, raw_ck in inject_candidates:
                try:
                    inj = inject_cookie(acc.package_name, raw_ck, backend=backend_inst)
                    _print(
                        cli,
                        f"  [INJECT OK] {acc.package_name}: {inj.action} ({inj.masked_cookie})",
                    )
                except Exception as exc:
                    _print(cli, f"  [INJECT WARN] {acc.package_name}: {exc}")

    return accounts, False


def _wizard_select_game_target(
    cli: Any,
) -> tuple[JoinMode, int, Optional[str], Optional[str], Optional[str]]:
    """Run Step 2 of the Shop Quick Wizard: Game & Join Mode / SVV."""
    _print(cli, "")
    _print(cli, "=== BƯỚC 2/3 — CHỌN GAME & KIỂU VÀO (SVV / PlaceId) ===")
    _print(cli, "  [1] Public (PlaceId)")
    _print(cli, "  [2] Auto-Hop (PlaceId)")
    _print(cli, "  [3] Server VIP / SVV (VIP Link hoặc linkCode)")
    _print(cli, "  [4] Share Link (/share?code=...)")
    _print(cli, "  [5] Specific JobId")

    raw_mode_input = _prompt_optional_with_eof(
        cli,
        "Chọn kiểu vào game [1-5] hoặc dán link URL / Select join mode or URL",
        "1",
    ).strip()

    direct_url = _detect_url_target(cli, raw_mode_input)
    if direct_url is not None:
        d_mode = JoinMode(str(direct_url["join_mode"]))
        if d_mode == JoinMode.SHARE_LINK:
            return JoinMode.SHARE_LINK, 0, None, None, direct_url["share_code"]
        if d_mode == JoinMode.PRIVATE_SERVER_LINK:
            det_pid = direct_url.get("place_id")
            if det_pid is None or int(det_pid) <= 0:
                place_id = int(_prompt_optional_with_eof(cli, "Place ID", str(_DEFAULT_PLACE_ID)))
            else:
                place_id = int(det_pid)
            if place_id <= 0:
                raise ValueError(f"Place ID must be > 0, got {place_id}")
            return JoinMode.PRIVATE_SERVER_LINK, place_id, None, direct_url["private_server_code"], None
        if d_mode == JoinMode.JOB_ID:
            det_pid = direct_url.get("place_id")
            place_id = int(det_pid) if (det_pid and int(det_pid) > 0) else int(
                _prompt_optional_with_eof(cli, "Place ID", str(_DEFAULT_PLACE_ID))
            )
            if place_id <= 0:
                raise ValueError(f"Place ID must be > 0, got {place_id}")
            return JoinMode.JOB_ID, place_id, direct_url["job_id"], None, None
        return JoinMode.PUBLIC, int(direct_url["place_id"]), None, None, None

    raw_mode = raw_mode_input.lower()

    if raw_mode in ("1", "public"):
        raw_pid = _prompt_optional_with_eof(cli, "Place ID hoặc link URL", str(_DEFAULT_PLACE_ID))
        pid_url = _detect_url_target(cli, raw_pid)
        if pid_url is not None:
            d_mode = JoinMode(str(pid_url["join_mode"]))
            if d_mode == JoinMode.SHARE_LINK:
                return JoinMode.SHARE_LINK, 0, None, None, pid_url["share_code"]
            if d_mode == JoinMode.PRIVATE_SERVER_LINK:
                det_pid = pid_url.get("place_id") or _DEFAULT_PLACE_ID
                return JoinMode.PRIVATE_SERVER_LINK, int(det_pid), None, pid_url["private_server_code"], None
            if d_mode == JoinMode.JOB_ID:
                det_pid = pid_url.get("place_id") or _DEFAULT_PLACE_ID
                return JoinMode.JOB_ID, int(det_pid), pid_url["job_id"], None, None
            return JoinMode.PUBLIC, int(pid_url["place_id"]), None, None, None
        place_id = int(raw_pid)
        if place_id <= 0:
            raise ValueError(f"Place ID must be > 0, got {place_id}")
        return JoinMode.PUBLIC, place_id, None, None, None

    if raw_mode in ("2", "auto_hop", "autohop", "hop"):
        raw_pid = _prompt_optional_with_eof(cli, "Place ID", str(_DEFAULT_PLACE_ID))
        pid_url = _detect_url_target(cli, raw_pid)
        if pid_url is not None and pid_url.get("place_id"):
            return JoinMode.AUTO_HOP, int(pid_url["place_id"]), None, None, None
        place_id = int(raw_pid)
        if place_id <= 0:
            raise ValueError(f"Place ID must be > 0, got {place_id}")
        return JoinMode.AUTO_HOP, place_id, None, None, None

    if raw_mode in ("3", "private_server_link", "vip", "svv"):
        vip_in = _prompt(cli, "Link VIP (SVV) hoặc linkCode / VIP URL or linkCode", "").strip()
        if not vip_in:
            raise ValueError("VIP link or linkCode is required")
        vip_url = _detect_url_target(cli, vip_in)
        if vip_url is not None:
            v_mode = JoinMode(str(vip_url["join_mode"]))
            if v_mode == JoinMode.SHARE_LINK:
                return JoinMode.SHARE_LINK, 0, None, None, vip_url["share_code"]
            if v_mode == JoinMode.PUBLIC:
                return JoinMode.PUBLIC, int(vip_url["place_id"]), None, None, None
            if v_mode == JoinMode.JOB_ID:
                det_pid = vip_url.get("place_id") or _DEFAULT_PLACE_ID
                return JoinMode.JOB_ID, int(det_pid), vip_url["job_id"], None, None
            parsed_pid = vip_url.get("place_id")
            ps_code = str(vip_url["private_server_code"])
        else:
            low_vip = vip_in.lower()
            if "/share" in low_vip or "share_links" in low_vip:
                share_code, _ = parse_share_link_input(vip_in)
                return JoinMode.SHARE_LINK, 0, None, None, share_code
            parsed_pid, ps_code = parse_private_server_input(vip_in)
        if parsed_pid is None or parsed_pid <= 0:
            parsed_pid = _extract_place_id_from_url_query(vip_in)
        if parsed_pid is None or parsed_pid <= 0:
            raw_pid = _prompt_optional_with_eof(cli, "Place ID", str(_DEFAULT_PLACE_ID))
            place_id = int(raw_pid)
        else:
            place_id = parsed_pid
        if place_id <= 0:
            raise ValueError(f"Place ID must be > 0, got {place_id}")
        return JoinMode.PRIVATE_SERVER_LINK, place_id, None, ps_code, None

    if raw_mode in ("4", "share_link", "share"):
        share_in = _prompt(cli, "Share Link URL hoặc code / Share URL or code", "").strip()
        if not share_in:
            raise ValueError("Share link URL or code is required")
        sh_url = _detect_url_target(cli, share_in)
        if sh_url is not None:
            if sh_url["join_mode"] == JoinMode.SHARE_LINK.value:
                return JoinMode.SHARE_LINK, 0, None, None, sh_url["share_code"]
            if sh_url["join_mode"] == JoinMode.PRIVATE_SERVER_LINK.value:
                det_pid = sh_url.get("place_id") or int(
                    _prompt_optional_with_eof(cli, "Place ID", str(_DEFAULT_PLACE_ID))
                )
                return JoinMode.PRIVATE_SERVER_LINK, int(det_pid), None, sh_url["private_server_code"], None
            if sh_url["join_mode"] == JoinMode.PUBLIC.value:
                return JoinMode.PUBLIC, int(sh_url["place_id"]), None, None, None
        share_code, _ = parse_share_link_input(share_in)
        return JoinMode.SHARE_LINK, 0, None, None, share_code

    if raw_mode in ("5", "job_id", "job"):
        raw_pid = _prompt_optional_with_eof(cli, "Place ID", str(_DEFAULT_PLACE_ID))
        place_id = int(raw_pid)
        if place_id <= 0:
            raise ValueError(f"Place ID must be > 0, got {place_id}")
        job_id = _prompt(cli, "Server Job ID (gameInstanceId)", "").strip()
        if not job_id:
            raise ValueError("Job ID is required")
        return JoinMode.JOB_ID, place_id, job_id, None, None

    raise ValueError(f"Invalid join mode selection: {raw_mode!r}")


def run_quick_setup_wizard(
    config_or_args: str | Path | argparse.Namespace = "config.json",
    *,
    config_path: Optional[str | Path] = None,
    backend: Optional[str] = None,
    adb_serial: Optional[str] = None,
    rish_path: Optional[str] = None,
    mock: bool = False,
    users_base_url: Optional[str] = None,
    no_run: bool = False,
    cli_mod: Any = None,
) -> int:
    """Commercial shop-style 3-step setup wizard: TK:MK:CK -> Game/SVV -> Farm & Deploy."""
    if isinstance(config_or_args, argparse.Namespace):
        cfg_file = str(config_path or getattr(config_or_args, "config", None) or "config.json")
        if backend is None:
            backend = getattr(config_or_args, "backend", None)
        if adb_serial is None:
            adb_serial = getattr(config_or_args, "adb_serial", None)
        if rish_path is None:
            rish_path = getattr(config_or_args, "rish_path", None)
        if not mock:
            mock = bool(getattr(config_or_args, "mock", False) or getattr(config_or_args, "top_mock", False))
        if users_base_url is None:
            users_base_url = getattr(config_or_args, "users_base_url", None)
        if not no_run:
            no_run = bool(getattr(config_or_args, "no_run", False))
    else:
        cfg_file = str(config_path if config_path is not None else config_or_args)

    cli = _resolve_cli(cli_mod)
    cfg_path = Path(cfg_file)
    existing_cfg: Optional[PotatoConfig] = None
    if cfg_path.is_file():
        try:
            existing_cfg = load_config(cfg_path)
        except (OSError, ValueError):
            existing_cfg = None

    eff_serial = adb_serial or (existing_cfg.adb_serial if existing_cfg else None)
    eff_rish = rish_path or (existing_cfg.rish_path if existing_cfg else None)

    wiz_w = get_responsive_menu_width(max_width=62, min_width=36)
    _print(cli, "")
    _print(cli, "=" * wiz_w)
    _print(cli, _truncate_line("  CÀI NHANH KIỂU SHOP / QUICK SETUP WIZARD", wiz_w))
    _print(cli, _truncate_line("  (TK:MK:CK -> Game / SVV -> Bridge -> Chạy!)", wiz_w))
    _print(cli, "=" * wiz_w)

    create_backend_fn = getattr(cli, "create_backend", create_backend)
    detect_env_fn = getattr(cli, "detect_environment", None)

    backend_inst: Optional[PrivilegeBackend] = None
    cfg_backend_mode = BackendMode.AUTO
    if mock or (backend and backend.strip().lower() == BackendMode.MOCK.value):
        backend_inst = create_backend_fn(BackendMode.MOCK)
        cfg_backend_mode = BackendMode.MOCK
    elif backend:
        try:
            backend_inst = create_backend_fn(
                backend,
                adb_serial=eff_serial,
                rish_path=eff_rish,
            )
            cfg_backend_mode = BackendMode(backend_inst.name)
        except (BackendUnavailableError, ValueError) as exc:
            print(f"Backend error: {exc}", file=sys.stderr)
            return 1
    else:
        env_report = None
        if callable(detect_env_fn):
            try:
                env_report = detect_env_fn(
                    adb_serial=eff_serial,
                    rish_path=eff_rish,
                    probe=True,
                )
            except Exception:
                env_report = None
        magisk_warn = detect_magisk_permission_warning(env_report, probed=True)
        if magisk_warn:
            _print(cli, f"[!] {magisk_warn}")
        rec_mode = getattr(env_report, "recommended_mode", BackendMode.MOCK.value) if env_report else BackendMode.MOCK.value
        if rec_mode != BackendMode.MOCK.value:
            try:
                backend_inst = create_backend_fn(
                    rec_mode,
                    adb_serial=eff_serial,
                    rish_path=eff_rish,
                )
                cfg_backend_mode = BackendMode(backend_inst.name)
            except (BackendUnavailableError, ValueError):
                backend_inst = None
                cfg_backend_mode = BackendMode.AUTO
        else:
            _print(cli, "[INFO] Chưa phát hiện Root/Shizuku/ADB; mặc định com.roblox.client (dùng --mock để giả lập).")

    existing_prefixes = (
        list(existing_cfg.package_prefixes)
        if (existing_cfg is not None and existing_cfg.package_prefixes)
        else None
    )
    packages: list[str] = []
    if backend_inst is not None:
        try:
            packages = _list_roblox_and_clone_packages(backend_inst, prefixes=existing_prefixes)
        except Exception as exc:
            _print(cli, f"[WARN] Không quét được danh sách app Roblox: {exc}")

    discovered = discover_executor_paths(backend=backend_inst, packages=packages)
    can_root = bool(backend_inst is not None and getattr(backend_inst, "can_access_appdata", False))
    pkg_desc = ", ".join(f"{p} [{_classify_package(p)}]" for p in packages) if packages else "(default com.roblox.client)"
    _print(cli, f"Backend : {backend_inst.name if backend_inst is not None else 'auto (offline)'} | Root={can_root}")
    _print(cli, f"Packages: {pkg_desc}")

    effective_users_url = users_base_url or os.environ.get("POTATO_USERS_BASE_URL")
    auth_client = AuthClient(base_url=effective_users_url) if effective_users_url else AuthClient()
    cookie_out_dir = cfg_path.resolve().parent / ".cookies"

    try:
        accounts, cancelled = _wizard_collect_accounts(
            cli,
            backend_inst=backend_inst,
            packages=packages,
            discovered=discovered,
            can_root=can_root,
            auth_client=auth_client,
            cookie_out_dir=cookie_out_dir,
        )
    except (EOFError, KeyboardInterrupt):
        _print(cli, "Đã hủy Cài Nhanh / Quick Setup cancelled.")
        return 0
    if cancelled:
        return 0
    if not accounts:
        return 1

    try:
        jmode, place_id, job_id, ps_code, share_code = _wizard_select_game_target(cli)
    except (EOFError, KeyboardInterrupt):
        _print(cli, "Đã hủy Cài Nhanh / Quick Setup cancelled.")
        return 0
    except ValueError as exc:
        print(f"Invalid game/server setting: {exc}", file=sys.stderr)
        return 1

    for acc in accounts:
        acc.join_mode = jmode
        acc.place_id = place_id
        acc.job_id = job_id
        acc.private_server_code = ps_code
        acc.share_code = share_code

    _print(cli, "")
    _print(cli, "=== BƯỚC 3/3 — TỐI ƯU FARM, DEPLOY LUA BRIDGE & CHẠY ===")
    try:
        raw_fps = _prompt_optional_with_eof(cli, "FPS_CAP (0=unchanged, 15/30)", "0")
        fps_cap = int(raw_fps)
        if fps_cap < 0:
            raise ValueError(f"FPS_CAP must be >= 0, got {fps_cap}")
        black_screen = _parse_bool_input(
            _prompt_optional_with_eof(cli, "Black Screen anti-lag? (y/N)", "n"),
            default=False,
        )
        custom_script_url = _prompt_optional_with_eof(
            cli,
            "Custom Script URL (loadstring, optional)",
            "",
        ).strip()
        if custom_script_url and not custom_script_url.lower().startswith(("http://", "https://")):
            _print(cli, "[WARN] Custom Script URL không bắt đầu bằng http:// hoặc https://; bridge sẽ bỏ qua nếu không hợp lệ.")
        enable_screen_check = _parse_bool_input(
            _prompt_optional_with_eof(cli, "Enable Screen Check? (y/N)", "n"),
            default=False,
        )
    except (EOFError, KeyboardInterrupt):
        _print(cli, "Đã hủy Cài Nhanh / Quick Setup cancelled.")
        return 0
    except ValueError as exc:
        print(f"Invalid farm option: {exc}", file=sys.stderr)
        return 1

    cfg = PotatoConfig(
        tool_name=existing_cfg.tool_name if existing_cfg else "Potato Rejoin",
        backend_mode=cfg_backend_mode,
        adb_serial=adb_serial or (existing_cfg.adb_serial if existing_cfg else getattr(backend_inst, "serial", None)),
        rish_path=rish_path or (existing_cfg.rish_path if existing_cfg else getattr(backend_inst, "rish_path", None)),
        poll_interval_sec=existing_cfg.poll_interval_sec if existing_cfg else 5.0,
        launch_stagger_sec=existing_cfg.launch_stagger_sec if existing_cfg else 5.0,
        check_foreground=existing_cfg.check_foreground if existing_cfg else True,
        startup_grace_sec=existing_cfg.startup_grace_sec if existing_cfg else 45.0,
        enable_screen_check=enable_screen_check,
        screen_check_tap_reconnect=existing_cfg.screen_check_tap_reconnect if existing_cfg else False,
        check_method=existing_cfg.check_method if existing_cfg else CheckMethod.HYBRID,
        package_prefixes=list(existing_cfg.package_prefixes) if (existing_cfg and existing_cfg.package_prefixes) else ["com.roblox", "zam.delt"],
        freeform_multi_window=existing_cfg.freeform_multi_window if existing_cfg else False,
        auto_rotate_cookie=existing_cfg.auto_rotate_cookie if existing_cfg else True,
        auto_guard=existing_cfg.auto_guard if existing_cfg else False,
        run_duration_minutes=existing_cfg.run_duration_minutes if existing_cfg else None,
        accounts=accounts,
        optimizer=existing_cfg.optimizer if existing_cfg else OptimizerConfig(apply_on_start=False, wake_lock=True),
        server=existing_cfg.server if existing_cfg else ServerConfig(host="127.0.0.1", port=8787),
        webhook=existing_cfg.webhook if existing_cfg else WebhookConfig(),
        discord_bot=existing_cfg.discord_bot if existing_cfg else DiscordBotConfig(),
    )

    saved_path = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved_path is None:
        return 1

    _print(
        cli,
        f"[OK] Đã lưu {len(cfg.accounts)} tài khoản vào {saved_path} "
        f"(mode={jmode.value}, place_id={place_id}, screen_check={enable_screen_check})",
    )

    autoexec_dirs = [str(d["autoexec"]) for d in discovered if d.get("autoexec")]
    if autoexec_dirs:
        endpoint = _format_http_endpoint(cfg.server.host, cfg.server.port)
        acc_by_pkg: dict[str, AccountProfile] = {}
        for acc in cfg.accounts:
            pkg_key = (acc.package_name or "").strip()
            if not pkg_key:
                continue
            if pkg_key not in acc_by_pkg or acc.enabled:
                acc_by_pkg[pkg_key] = acc
        package_accounts = {pkg: acc.id for pkg, acc in acc_by_pkg.items()}
        source_luau = default_bridge_source_path()
        template_arg: Optional[Path] = source_luau if source_luau.is_file() else None
        try:
            deploy_results = deploy_lua_bridge(
                template_arg,
                autoexec_dirs,
                backend=backend_inst,
                also_write_lua_ext=True,
                dry_run=False,
                http_endpoint=endpoint,
                auth_token=cfg.server.auth_token or "",
                fps_cap=fps_cap,
                black_screen=black_screen,
                low_gfx=bool(getattr(cfg.optimizer, "lua_low_gfx", False)),
                custom_script_url=custom_script_url,
                package_accounts=package_accounts or None,
            )
            for row in deploy_results:
                mark = "OK" if row.get("ok") else "WARN"
                _print(cli, f"  [{mark}] Lua Bridge -> {row.get('path')} ({row.get('bytes', 0)} bytes)")
        except Exception as exc:
            _print(cli, f"[WARN] Không triển khai được Lua Bridge (cấu hình đã lưu an toàn): {exc}")
    else:
        _print(
            cli,
            "[WARN] Chưa tìm thấy thư mục Autoexecute của Executor (Delta/Codex/...). "
            "Hãy mở Roblox + Executor 1 lần rồi chạy 'Deploy Lua Bridge' (Menu 2 / potato-rejoin deploy-bridge).",
        )

    if no_run:
        _print(cli, f"[DONE] Hoàn tất! Chạy watchdog: potato-rejoin run --config {saved_path}")
        return 0

    try:
        start_now = _parse_bool_input(
            _prompt_optional_with_eof(cli, "Start Watchdog now? (y/N)", "n"),
            default=False,
        )
    except (EOFError, KeyboardInterrupt):
        _print(cli, f"[DONE] Đã lưu {saved_path}; bỏ qua khởi chạy Watchdog.")
        return 0
    except ValueError:
        start_now = False

    if start_now:
        return int(
            cli._cmd_run(
                argparse.Namespace(
                    config=str(saved_path),
                    check_method=None,
                    mock=bool(mock or cfg.backend_mode == BackendMode.MOCK),
                    once=False,
                    no_tui=False,
                    no_dashboard=False,
                    open_browser=False,
                    backend=backend,
                    adb_serial=adb_serial or cfg.adb_serial,
                    rish_path=rish_path or cfg.rish_path,
                )
            )
        )

    _print(cli, f"[DONE] Hoàn tất! Chạy bất kỳ lúc nào: potato-rejoin run --config {saved_path}")
    return 0


def _write_text_0600(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _resolve_menu_backend(
    cli: Any,
    cfg: Optional[PotatoConfig],
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
    *,
    probe_env: bool = True,
) -> tuple[Optional[PrivilegeBackend], Optional[str]]:
    create_backend_fn = getattr(cli, "create_backend", create_backend)
    detect_fn = getattr(cli, "detect_environment", None)

    eff_serial = default_serial or (cfg.adb_serial if cfg is not None else None)
    eff_rish = default_rish or (cfg.rish_path if cfg is not None else None)

    if default_mock or (default_backend and default_backend.strip().lower() == BackendMode.MOCK.value):
        try:
            return create_backend_fn(BackendMode.MOCK), None
        except (BackendUnavailableError, ValueError) as exc:
            return None, str(exc)

    if default_backend and default_backend.strip().lower() != BackendMode.AUTO.value:
        try:
            return create_backend_fn(default_backend, adb_serial=eff_serial, rish_path=eff_rish), None
        except (BackendUnavailableError, ValueError) as exc:
            return None, str(exc)

    if cfg is not None and cfg.backend_mode != BackendMode.AUTO:
        if cfg.backend_mode == BackendMode.TERMUX_BASIC and callable(detect_fn):
            try:
                probe_report = detect_fn(
                    adb_serial=eff_serial,
                    rish_path=eff_rish,
                    probe=probe_env,
                )
                probe_rec = str(getattr(probe_report, "recommended_mode", "") or "").strip().lower()
                if probe_rec in (BackendMode.ROOT.value, BackendMode.SHIZUKU.value):
                    return create_backend_fn(probe_rec, adb_serial=eff_serial, rish_path=eff_rish), None
            except Exception:
                pass
        adb_unavailable_on_termux = (
            cfg.backend_mode == BackendMode.ADB
            and _is_termux_shell_env()
            and shutil.which("adb") is None
        )
        if not adb_unavailable_on_termux:
            try:
                return create_backend_fn(cfg.backend_mode, adb_serial=eff_serial, rish_path=eff_rish), None
            except (BackendUnavailableError, ValueError) as exc:
                return None, str(exc)

    if callable(detect_fn):
        try:
            report = detect_fn(adb_serial=eff_serial, rish_path=eff_rish, probe=probe_env)
            rec = getattr(report, "recommended_mode", BackendMode.MOCK.value)
            if rec != BackendMode.MOCK.value and not (
                rec == BackendMode.ADB.value and _is_termux_shell_env() and shutil.which("adb") is None
            ):
                return create_backend_fn(rec, adb_serial=eff_serial, rish_path=eff_rish), None
            return None, "No live Android backend detected (use --mock for simulation)."
        except (BackendUnavailableError, ValueError) as exc:
            return None, str(exc)
        except Exception:
            pass

    try:
        return create_backend_fn(BackendMode.AUTO, adb_serial=eff_serial, rish_path=eff_rish), None
    except (BackendUnavailableError, ValueError) as exc:
        return None, str(exc)


def _create_default_or_auto_config(
    cli: Any,
    cfg_target: Path,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> Optional[PotatoConfig]:
    create_backend_fn = getattr(cli, "create_backend", create_backend)
    detect_fn = getattr(cli, "detect_environment", None)
    try:
        created_via = "default_example_config"
        if default_mock or (default_backend and default_backend != BackendMode.AUTO.value):
            b_mode = BackendMode.MOCK if default_mock else default_backend
            b_inst = create_backend_fn(
                b_mode,
                adb_serial=default_serial,
                rish_path=default_rish,
            )
            new_cfg, _ = auto_setup_config(b_inst)
            if not new_cfg.accounts:
                new_cfg = cli.default_example_config()
            else:
                created_via = f"auto_setup ({b_inst.name})"
        else:
            probe = (
                detect_fn(
                    adb_serial=default_serial,
                    rish_path=default_rish,
                    probe=True,
                )
                if callable(detect_fn)
                else None
            )
            if probe is not None and getattr(probe, "recommended_mode", BackendMode.MOCK.value) != BackendMode.MOCK.value:
                b_inst = create_backend_fn(
                    probe.recommended_mode,
                    adb_serial=default_serial,
                    rish_path=default_rish,
                )
                new_cfg, _ = auto_setup_config(b_inst)
                if not new_cfg.accounts:
                    new_cfg = cli.default_example_config()
                else:
                    created_via = f"auto_setup ({b_inst.name})"
            else:
                new_cfg = cli.default_example_config()
        saved_cfg = save_config(new_cfg, cfg_target)
        _print(cli, f"Đã tạo config ({created_via}) tại / Created config at: {saved_cfg}")
        return new_cfg
    except (OSError, ValueError, BackendUnavailableError) as exc:
        print(f"Failed creating config {cfg_target}: {exc}", file=sys.stderr)
        return None


def _resolve_should_run_mock(
    cli: Any,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> bool:
    if default_mock:
        return True
    if default_backend and default_backend != BackendMode.AUTO.value:
        return default_backend.strip().lower() == BackendMode.MOCK.value
    detect_fn = getattr(cli, "detect_environment", None)
    if callable(detect_fn):
        env_report = detect_fn(
            adb_serial=default_serial,
            rish_path=default_rish,
            probe=True,
        )
        if getattr(env_report, "recommended_mode", BackendMode.MOCK.value) == BackendMode.MOCK.value:
            _print(
                cli,
                "Không phát hiện thiết bị Root/Shizuku/ADB/Termux. / "
                "No Root/Shizuku/ADB/Termux backend detected.",
            )
            mock_ans = _prompt(
                cli,
                "Chạy ở chế độ mô phỏng (--mock)? / Run in --mock simulation mode? (Y/n)",
                "y",
            ).lower()
            return mock_ans in ("", "y", "yes")
    return False


def _parse_shouko_duration_minutes(raw: str) -> Optional[int]:
    cleaned = raw.strip().lower()
    if cleaned in ("", "0", "9999", "24/7", "inf", "unlimited", "forever"):
        return None
    val = int(cleaned)
    if val <= 0:
        raise ValueError(f"Duration must be > 0 or 0/9999 for 24/7, got {raw!r}")
    return val


_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _parse_shouko_game_input(
    raw_val: str,
    cli: Any,
    *,
    existing: Optional[AccountProfile] = None,
) -> tuple[JoinMode, int, Optional[str], Optional[str], Optional[str]]:
    text = raw_val.strip()
    if not text:
        if existing is not None:
            return (
                existing.join_mode,
                existing.place_id,
                existing.job_id,
                existing.private_server_code,
                existing.share_code,
            )
        return JoinMode.PUBLIC, _DEFAULT_PLACE_ID, None, None, None

    if re.fullmatch(r"[+-]?\d+", text):
        pid = int(text)
        if pid <= 0:
            raise ValueError(f"Place ID must be > 0, got {pid}")
        return JoinMode.PUBLIC, pid, None, None, None

    detected_url = _detect_url_target(cli, text)
    if detected_url is not None:
        d_mode = JoinMode(str(detected_url["join_mode"]))
        if d_mode == JoinMode.SHARE_LINK:
            share_code = str(detected_url["share_code"])
            share_type = str(detected_url.get("share_type") or "Server").strip() or "Server"
            stored_share = (
                share_code
                if share_type == "Server"
                else str(detected_url.get("canonical_url") or text)
            )
            pid = existing.place_id if (existing and existing.place_id > 0) else 0
            return JoinMode.SHARE_LINK, pid, None, None, stored_share
        if d_mode == JoinMode.PRIVATE_SERVER_LINK:
            parsed_pid = detected_url.get("place_id")
            pid = int(parsed_pid) if (parsed_pid and int(parsed_pid) > 0) else 0
            if pid <= 0 and existing is not None and existing.place_id > 0:
                pid = existing.place_id
            if pid <= 0:
                pid = int(_prompt(cli, "Place ID", str(_DEFAULT_PLACE_ID)))
            if pid <= 0:
                raise ValueError(f"Place ID must be > 0, got {pid}")
            return JoinMode.PRIVATE_SERVER_LINK, pid, None, detected_url["private_server_code"], None
        if d_mode == JoinMode.JOB_ID:
            parsed_pid = detected_url.get("place_id")
            default_pid = existing.place_id if (existing and existing.place_id > 0) else _DEFAULT_PLACE_ID
            pid = int(parsed_pid) if (parsed_pid and int(parsed_pid) > 0) else int(
                _prompt(cli, "Place ID for JobId", str(default_pid))
            )
            if pid <= 0:
                raise ValueError(f"Place ID must be > 0, got {pid}")
            return JoinMode.JOB_ID, pid, detected_url["job_id"], None, None
        return JoinMode.PUBLIC, int(detected_url["place_id"]), None, None, None

    low = text.lower()
    if "/share" in low or "share_links" in low:
        share_code, share_type = parse_share_link_input(text)
        stored_share = share_code if share_type == "Server" else text
        pid = existing.place_id if (existing and existing.place_id > 0) else 0
        return JoinMode.SHARE_LINK, pid, None, None, stored_share

    if "privateserverlinkcode=" in low or "linkcode=" in low:
        parsed_pid, ps_code = parse_private_server_input(text)
        pid = parsed_pid if (parsed_pid and parsed_pid > 0) else (_extract_place_id_from_url_query(text) or 0)
        if pid <= 0 and existing is not None and existing.place_id > 0:
            pid = existing.place_id
        if pid <= 0:
            pid = int(_prompt(cli, "Place ID", str(_DEFAULT_PLACE_ID)))
        if pid <= 0:
            raise ValueError(f"Place ID must be > 0, got {pid}")
        return JoinMode.PRIVATE_SERVER_LINK, pid, None, ps_code, None

    if _UUID_RE.fullmatch(text):
        default_pid = existing.place_id if (existing and existing.place_id > 0) else _DEFAULT_PLACE_ID
        pid = int(_prompt(cli, "Place ID for JobId", str(default_pid)))
        if pid <= 0:
            raise ValueError(f"Place ID must be > 0, got {pid}")
        return JoinMode.JOB_ID, pid, text, None, None

    if ":" in text and "://" not in text:
        head, tail = text.split(":", 1)
        if re.fullmatch(r"[+-]?\d+", head.strip()) and tail.strip():
            pid = int(head.strip())
            if pid <= 0:
                raise ValueError(f"Place ID must be > 0, got {pid}")
            return JoinMode.JOB_ID, pid, tail.strip(), None, None

    kind = _prompt(
        cli,
        "Treat input as [1] VIP linkCode, [2] Share code, [3] JobId",
        "1",
    ).strip().lower()
    if kind in ("2", "share"):
        share_code, _ = parse_share_link_input(text)
        pid = existing.place_id if (existing and existing.place_id > 0) else 0
        return JoinMode.SHARE_LINK, pid, None, None, share_code
    if kind in ("3", "job", "job_id"):
        default_pid = existing.place_id if (existing and existing.place_id > 0) else _DEFAULT_PLACE_ID
        pid = int(_prompt(cli, "Place ID for JobId", str(default_pid)))
        if pid <= 0:
            raise ValueError(f"Place ID must be > 0, got {pid}")
        return JoinMode.JOB_ID, pid, text, None, None

    parsed_pid, ps_code = parse_private_server_input(text)
    default_pid = (
        parsed_pid
        if (parsed_pid and parsed_pid > 0)
        else (existing.place_id if (existing and existing.place_id > 0) else _DEFAULT_PLACE_ID)
    )
    pid = int(_prompt(cli, "Place ID", str(default_pid)))
    if pid <= 0:
        raise ValueError(f"Place ID must be > 0, got {pid}")
    return JoinMode.PRIVATE_SERVER_LINK, pid, None, ps_code, None


def _select_packages_loop(
    cli: Any,
    packages: Sequence[str],
    *,
    prompt_text: str = "Select package name (0 = stop)",
    allow_all: bool = True,
) -> list[str]:
    if not packages:
        _print(cli, "Không tìm thấy gói Roblox/Clone nào / No packages found.")
        return []

    _print(cli, "")
    for idx, pkg in enumerate(packages, start=1):
        _print(cli, f"  [{idx}] {pkg} [{_classify_package(pkg)}]")
    if allow_all:
        _print(cli, "  [a] Chọn tất cả / Select all")
    _print(cli, "  [0] Dừng chọn / Stop")

    selected: list[str] = []
    seen: set[str] = set()
    while True:
        try:
            raw = _prompt(cli, prompt_text, "0").strip()
        except EOFError:
            break
        low = raw.lower()
        if not raw or low in ("0", "stop", "done", "q"):
            break
        if allow_all and low in ("a", "all"):
            for pkg in packages:
                if pkg not in seen:
                    seen.add(pkg)
                    selected.append(pkg)
            break

        for token in [tok.strip() for tok in raw.split(",") if tok.strip()]:
            if token == "0":
                return selected
            if token.isdigit():
                idx = int(token)
                if 1 <= idx <= len(packages):
                    pkg = packages[idx - 1]
                    if pkg not in seen:
                        seen.add(pkg)
                        selected.append(pkg)
                        _print(cli, f"  + Đã chọn [{idx}] {pkg}")
                    continue
            if token in packages:
                if token not in seen:
                    seen.add(token)
                    selected.append(token)
                    _print(cli, f"  + Đã chọn {token}")
                continue
            _print(cli, f"  [WARN] Lựa chọn không hợp lệ / Invalid package selection: {token!r}")
    return selected


def _collect_packages_for_menu(
    backend: Optional[PrivilegeBackend],
    cfg: Optional[PotatoConfig],
) -> list[str]:
    prefixes = list(cfg.package_prefixes) if cfg is not None else ["com.roblox", "zam.delt"]
    pkgs: list[str] = []
    if backend is not None:
        try:
            pkgs = _list_roblox_and_clone_packages(backend, prefixes=prefixes)
        except Exception:
            pkgs = []
    if cfg is not None:
        for acc in cfg.accounts:
            if acc.package_name not in pkgs:
                pkgs.append(acc.package_name)
    return _sort_packages(pkgs)


def _shouko_start_auto_rejoin(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg_target = Path(default_cfg)
    if not cfg_target.is_file():
        create_ans = _prompt(
            cli,
            "File config chưa tồn tại. Tạo tự động? / Config not found. Create automatically? (Y/n)",
            "y",
        ).lower()
        if create_ans not in ("", "y", "yes"):
            print(f"Config file not found: {default_cfg}", file=sys.stderr)
            return
        cfg = _create_default_or_auto_config(
            cli,
            cfg_target,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        if cfg is None:
            return
    else:
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return

    enabled_accounts = [acc for acc in cfg.accounts if acc.enabled]
    if not enabled_accounts:
        _print(
            cli,
            "[WARN] Config hiện có 0 tài khoản đang bật (enabled=true). "
            "Hãy dùng [2] Setup Clone Tabs, [3] Shop Quick Setup hoặc [8] Login via cookie để thêm/bật tài khoản.",
        )
    else:
        unset_cookie_refs: list[str] = []
        for acc in enabled_accounts:
            ref = str(acc.cookie_env_or_ref or "").strip()
            env_name: Optional[str] = None
            if ref.startswith("env:"):
                env_name = ref[4:].strip()
            elif _ENV_NAME_RE.match(ref) and ref.startswith("ROBLOX_COOKIE"):
                env_name = ref
            if env_name and not os.environ.get(env_name, "").strip():
                unset_cookie_refs.append(f"{acc.id} ({ref})")
        if unset_cookie_refs:
            preview = ", ".join(unset_cookie_refs[:3])
            extra = f" (+{len(unset_cookie_refs) - 3} khác)" if len(unset_cookie_refs) > 3 else ""
            _print(
                cli,
                f"[WARN] {len(unset_cookie_refs)}/{len(enabled_accounts)} tài khoản đang dùng placeholder "
                f"{preview}{extra} nhưng biến môi trường chưa được gán giá trị. "
                "Hãy dùng [3] Shop Quick Setup hoặc [8] Login via cookie để nạp cookie thật.",
            )
        _warn_shared_workspace_require_heartbeat(cli, cfg)

    prev_duration = cfg.run_duration_minutes
    cur_dur = str(prev_duration) if prev_duration is not None else "0"
    raw_dur = _prompt(
        cli,
        "Check / run duration in minutes (0/Enter = 24/7)",
        cur_dur,
    )
    try:
        new_duration = _parse_shouko_duration_minutes(raw_dur)
    except ValueError as exc:
        print(f"Invalid run duration: {exc}", file=sys.stderr)
        return

    if new_duration != prev_duration:
        cfg.run_duration_minutes = new_duration
        if _save_config_or_print(cli, cfg, str(cfg_target)) is None:
            return

    mode_label = "24/7 (continuous)" if cfg.run_duration_minutes is None else f"{cfg.run_duration_minutes} min"
    _print(cli, f"[OK] Run duration set to {mode_label}; starting WatchdogEngine...")

    adb_unavailable_on_termux = (
        cfg.backend_mode == BackendMode.ADB
        and _is_termux_shell_env()
        and shutil.which("adb") is None
    )
    eff_check_backend = default_backend
    if not eff_check_backend and cfg.backend_mode != BackendMode.AUTO and not adb_unavailable_on_termux:
        eff_check_backend = cfg.backend_mode.value

    run_mock = _resolve_should_run_mock(
        cli,
        eff_check_backend,
        default_serial,
        default_rish,
        default_mock or cfg.backend_mode == BackendMode.MOCK,
    )

    eff_backend = default_backend
    if not run_mock and not eff_backend:
        if adb_unavailable_on_termux:
            resolved_b, _ = _resolve_menu_backend(
                cli,
                cfg,
                default_backend,
                default_serial,
                default_rish,
                default_mock,
                probe_env=True,
            )
            if resolved_b is not None:
                eff_backend = resolved_b.name
                _print(
                    cli,
                    f"[INFO] Config dùng backend 'adb' nhưng Termux không có adb; chuyển sang backend '{eff_backend}'.",
                )
        elif cfg.backend_mode == BackendMode.TERMUX_BASIC:
            resolved_b, _ = _resolve_menu_backend(
                cli,
                cfg,
                default_backend,
                default_serial,
                default_rish,
                default_mock,
                probe_env=True,
            )
            if resolved_b is not None and resolved_b.name.strip().lower() in (
                BackendMode.ROOT.value,
                BackendMode.SHIZUKU.value,
            ):
                eff_backend = resolved_b.name
                _print(
                    cli,
                    f"[INFO] Phát hiện '{eff_backend}' — tự nâng cấp từ 'termux_basic'.",
                )

    active_backend_name = (eff_backend or cfg.backend_mode.value).strip().lower()
    _run_watchdog_with_wakelock(
        cli,
        argparse.Namespace(
            config=str(cfg_target),
            mock=run_mock,
            once=False,
            no_tui=False,
            tui_style="shouko",
            no_dashboard=False,
            open_browser=False,
            backend=eff_backend,
            adb_serial=default_serial,
            rish_path=default_rish,
            check_method=None,
        ),
        acquire_wakelock=bool(not run_mock and active_backend_name != BackendMode.MOCK.value),
    )


def _shouko_setup_clone_tabs(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])

    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )
    if backend_inst is None and backend_err:
        _print(cli, f"[WARN] {backend_err}")

    prefixes = list(cfg.package_prefixes) or ["com.roblox", "zam.delt"]
    packages: list[str] = []
    if backend_inst is not None:
        try:
            packages = _list_roblox_and_clone_packages(backend_inst, prefixes=prefixes)
        except (OSError, BackendUnavailableError, RuntimeError) as exc:
            _print(cli, f"[WARN] Không quét được danh sách package ({backend_inst.name}): {exc}")
    if not packages:
        for acc in cfg.accounts:
            if acc.package_name not in packages:
                packages.append(acc.package_name)
    if not packages:
        _print(cli, f"Không tìm thấy package nào khớp prefix {prefixes} / No packages matched.")
        return

    picked = _select_packages_loop(
        cli,
        packages,
        prompt_text="Select package name (0 = stop)",
    )
    if not picked:
        _print(cli, "Chưa chọn tab clone nào / No packages selected.")
        return

    discovered = discover_executor_paths(backend=backend_inst, packages=picked)
    existing_ids: set[str] = {acc.id for acc in cfg.accounts}

    for idx, pkg in enumerate(picked):
        existing = next((a for a in cfg.accounts if a.package_name == pkg and a.enabled), None) or next(
            (a for a in cfg.accounts if a.package_name == pkg), None
        )
        if existing is not None:
            current_desc = _describe_account_target(existing)
            prompt_text = (
                f"Enter the game ID or private server link (or Share link / JobId) for {pkg} "
                f"(Enter=giữ: {current_desc})"
            )
            default_target = ""
        else:
            prompt_text = f"Enter the game ID or private server link (or Share link / JobId) for {pkg}"
            default_target = str(_DEFAULT_PLACE_ID)

        raw_target = _prompt(
            cli,
            prompt_text,
            default_target,
        )
        try:
            jmode, place_id, job_id, ps_code, share_code = _parse_shouko_game_input(
                raw_target,
                cli,
                existing=existing,
            )
        except ValueError as exc:
            print(f"Invalid target for {pkg}: {exc}", file=sys.stderr)
            return

        ws = (existing.executor_workspace if existing else None) or _assign_workspace_for_package(
            pkg,
            discovered,
            idx,
        )
        if existing is not None:
            existing.enabled = True
            existing.join_mode = jmode
            existing.place_id = place_id
            existing.job_id = job_id
            existing.private_server_code = ps_code
            existing.share_code = share_code
            existing.executor_workspace = ws
            _print(cli, f"  [OK] Updated {pkg} ({existing.id}) -> {_describe_account_target(existing)}")
        else:
            tag = (
                "global"
                if pkg == "com.roblox.client"
                else ("vng" if pkg == "com.roblox.client.vnggames" else "clone")
            )
            acc_id = _unique_account_id(f"acc-{tag}-{len(cfg.accounts) + 1}", existing_ids)
            existing_ids.add(acc_id)
            new_acc = AccountProfile(
                id=acc_id,
                name=f"Tab {len(cfg.accounts) + 1} ({_classify_package(pkg)})",
                package_name=pkg,
                enabled=True,
                place_id=place_id,
                join_mode=jmode,
                job_id=job_id,
                private_server_code=ps_code,
                share_code=share_code,
                executor_workspace=ws,
            )
            cfg.accounts.append(new_acc)
            _print(cli, f"  [OK] Added {pkg} ({acc_id}) -> {_describe_account_target(new_acc)}")

    if backend_inst is not None and cfg.backend_mode == BackendMode.AUTO:
        try:
            cfg.backend_mode = BackendMode(backend_inst.name)
        except ValueError:
            pass

    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is None:
        return
    _print(cli, f"[OK] Đã lưu {len(picked)} tab clone vào {saved}")

    try:
        deploy_ans = _parse_bool_input(
            _prompt(cli, "Deploy Lua Bridge now? (y/N)", "n"),
            default=False,
        )
    except (EOFError, ValueError):
        deploy_ans = False

    if deploy_ans:
        try:
            fps_cap = int(_prompt(cli, "FPS_CAP (0=unchanged, 15/30)", "0"))
            if fps_cap < 0:
                raise ValueError(f"FPS_CAP must be >= 0, got {fps_cap}")
            black_screen = _parse_bool_input(
                _prompt(cli, "Black Screen anti-lag? (y/N)", "n"),
                default=False,
            )
            script_url = _prompt(cli, "Custom Script URL (optional)", "").strip()
        except ValueError as exc:
            print(f"Invalid Lua Bridge setting: {exc}", file=sys.stderr)
            return
        cli._cmd_deploy_bridge(
            argparse.Namespace(
                config=str(saved),
                target_dir=None,
                endpoint=None,
                fps_cap=fps_cap,
                black_screen=black_screen,
                low_gfx=bool(getattr(cfg.optimizer, "lua_low_gfx", False)),
                script_url=script_url,
                both_ext=True,
                dry_run=False,
                backend=default_backend,
                mock=default_mock or (backend_inst is not None and backend_inst.name == BackendMode.MOCK.value),
                adb_serial=default_serial,
                rish_path=default_rish,
            )
        )


def _shouko_freeform_and_optimize(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
    *,
    freeform_only: bool = False,
) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])

    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )

    _print(
        cli,
        f"Hiện tại: freeform_multi_window={'ON' if cfg.freeform_multi_window else 'OFF'}, "
        f"disable_animations={cfg.optimizer.disable_animations}, "
        f"fflags={len(cfg.optimizer.fflags_allowlist_safe)}, "
        f"screen_check={cfg.enable_screen_check}",
    )

    try:
        ff_enabled = _parse_bool_input(
            _prompt(
                cli,
                "Bật Freeform Multi-Window? / Enable Freeform Multi-Window? (y/n)",
                "y" if cfg.freeform_multi_window else "n",
            ),
            default=cfg.freeform_multi_window,
        )
        cfg.freeform_multi_window = ff_enabled

        apply_ff = _parse_bool_input(
            _prompt(
                cli,
                "Áp dụng cấu hình Freeform lên Android ngay? / Apply Freeform settings now? (Y/n)",
                "y",
            ),
            default=True,
        )
    except ValueError as exc:
        print(f"Invalid Freeform input: {exc}", file=sys.stderr)
        return

    if apply_ff:
        if backend_inst is None:
            _print(cli, f"[WARN] Không áp dụng trực tiếp được lên thiết bị: {backend_err or 'no backend'}")
        else:
            step = set_freeform_multi_window(backend_inst, enabled=ff_enabled)
            mark = "OK" if step.ok else "WARN"
            _print(cli, f"[{mark}] {step.step}: {step.detail} (rc={step.returncode})")

    if not freeform_only:
        try:
            edit_opt = _parse_bool_input(
                _prompt(
                    cli,
                    "Chỉnh Animation scales / FFlags / Screen-Check? / Configure Optimizer? (y/N)",
                    "n",
                ),
                default=False,
            )
        except ValueError:
            edit_opt = False

        if edit_opt:
            opt = cfg.optimizer
            try:
                apply_start = _parse_bool_input(
                    _prompt(cli, "apply_on_start (y/n)", "y" if opt.apply_on_start else "n"),
                    default=opt.apply_on_start,
                )
                dis_anim = _parse_bool_input(
                    _prompt(cli, "disable_animations (y/n)", "y" if opt.disable_animations else "n"),
                    default=opt.disable_animations,
                )
                trim_c = _parse_bool_input(
                    _prompt(cli, "trim_caches (y/n)", "y" if opt.trim_caches else "n"),
                    default=opt.trim_caches,
                )
                w_lock = _parse_bool_input(
                    _prompt(cli, "wake_lock (y/n)", "y" if opt.wake_lock else "n"),
                    default=opt.wake_lock,
                )
                preset_choices = "/".join(["keep", *sorted(FFLAG_PRESETS.keys()), "custom", "clear"])
                preset = _prompt(cli, f"FFlags preset ({preset_choices})", "keep").strip().lower()
                if preset == "keep":
                    fflags, excluded = filter_allowlisted_fflags(opt.fflags_allowlist_safe)
                elif preset in ("clear", "none", "-"):
                    fflags, excluded = {}, []
                elif preset in FFLAG_PRESETS:
                    fflags = generate_allowlisted_fflags(preset)
                    excluded = []
                elif preset == "custom":
                    parsed_custom = _parse_custom_fflags(
                        _prompt(cli, "Nhập FFlags (JSON hoặc KEY=VAL,KEY2=VAL2)", "{}")
                    )
                    fflags, excluded = filter_allowlisted_fflags(parsed_custom)
                else:
                    print(f"Unknown FFlags preset: {preset!r}", file=sys.stderr)
                    return
                for item in excluded:
                    _print(cli, f"  [EXCLUDED FFLAG] {item['flag']}: {item['reason']}")

                enable_sc = _parse_bool_input(
                    _prompt(
                        cli,
                        "enable_screen_check (y/n)",
                        "y" if cfg.enable_screen_check else "n",
                    ),
                    default=cfg.enable_screen_check,
                )
                tap_sc = _parse_bool_input(
                    _prompt(
                        cli,
                        "screen_check_tap_reconnect (y/n)",
                        "y" if cfg.screen_check_tap_reconnect else "n",
                    ),
                    default=cfg.screen_check_tap_reconnect,
                )
            except (ValueError, json.JSONDecodeError) as exc:
                print(f"Invalid optimizer setting: {exc}", file=sys.stderr)
                return

            cfg.optimizer = _preserve_ram_cleaner_fields(
                OptimizerConfig(
                    apply_on_start=apply_start,
                    wm_size=opt.wm_size,
                    wm_density=opt.wm_density,
                    disable_animations=dis_anim,
                    trim_caches=trim_c,
                    wake_lock=w_lock,
                    fflags_allowlist_safe=fflags,
                ),
                opt,
            )
            cfg.enable_screen_check = enable_sc
            cfg.screen_check_tap_reconnect = tap_sc

    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is not None:
        _print(
            cli,
            f"[OK] Đã lưu freeform_multi_window={cfg.freeform_multi_window} vào {saved}",
        )
        if not freeform_only and backend_inst is not None:
            try:
                apply_now = _parse_bool_input(
                    _prompt(cli, "Áp dụng toàn bộ Optimizer ngay? / Apply optimizer now? (y/N)", "n"),
                    default=False,
                )
            except (EOFError, ValueError):
                apply_now = False
            if apply_now:
                pkgs = [a.package_name for a in cfg.accounts if a.enabled] or [
                    a.package_name for a in cfg.accounts
                ]
                rep = apply_optimizer(backend_inst, cfg.optimizer, package_names=pkgs)
                for step in rep.steps:
                    _print(cli, f"  [{'OK' if step.ok else 'FAIL'}] {step.step}: {step.detail}")


def _next_available_cookie_batch_prefix(
    cookie_out_dir: Path,
    count: int,
    existing_refs: Sequence[Optional[str]],
) -> str:
    """Choose a batch prefix whose ``<prefix>-1..N.cookie`` files do not collide with existing files."""
    used_paths: set[Path] = set()
    for ref in existing_refs:
        if ref and str(ref).startswith("file:"):
            try:
                used_paths.add(Path(str(ref)[len("file:") :]).resolve())
            except OSError:
                pass
    resolved_dir = cookie_out_dir.resolve()
    total = max(1, count)

    def _free(cand_prefix: str) -> bool:
        for i in range(1, total + 1):
            cand_file = resolved_dir / f"{cand_prefix}-{i}.cookie"
            if cand_file.exists() or cand_file in used_paths:
                return False
        return True

    if _free("acc"):
        return "acc"
    batch_num = 2
    while not _free(f"acc-{batch_num}"):
        batch_num += 1
    return f"acc-{batch_num}"


def _shouko_login_via_cookie(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])

    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )
    if backend_inst is None and backend_err:
        _print(cli, f"[INFO] {backend_err}")

    _print(cli, "")
    _print(cli, "--- Login via Cookie (TK:MK:CK / Cookie / .txt) ---")
    _print(cli, "Dán TK:MK:CK, TK|MK|CK, TK:CK, .ROBLOSECURITY=..., hoặc đường dẫn file .txt.")
    _print(cli, "Nhấn Enter dòng trống hoặc gõ 'done' khi nhập xong.")

    entries: list[dict[str, Optional[str]]] = []
    raw_cookies: list[str] = []
    while True:
        try:
            raw_line = _prompt(cli, f"Cookie #{len(entries) + 1} (Enter/'done'=xong)", "")
        except EOFError:
            break
        stripped = raw_line.strip()
        if not stripped or stripped.lower() == "done":
            break
        handled_file, file_entries, loaded_path = _try_read_account_file_input(cli, stripped)
        if handled_file:
            if loaded_path is not None:
                for item in file_entries:
                    entries.append(item)
                    raw_cookies.append(str(item["cookie"]))
                _print(cli, f"  [OK] Đọc {len(file_entries)} cookie từ {loaded_path}")
            continue
        try:
            ck, hint = parse_account_entry_line(stripped)
        except ValueError:
            _print(cli, "[WARN] Dòng không đúng định dạng cookie/TK:MK:CK (bỏ qua).")
            continue
        entries.append({"cookie": ck, "username_hint": hint})
        raw_cookies.append(ck)
        _print(cli, f"  + Đã nhận cookie #{len(entries)}" + (f" ({hint})" if hint else ""))

    if not entries:
        _print(cli, "Chưa nhập cookie nào / No cookie entries provided.")
        return

    effective_users_url = os.environ.get("POTATO_USERS_BASE_URL")
    auth_client = AuthClient(base_url=effective_users_url) if effective_users_url else AuthClient()
    cookie_out_dir = cfg_path.resolve().parent / ".cookies"
    batch_prefix = _next_available_cookie_batch_prefix(
        cookie_out_dir,
        len(entries),
        [a.cookie_env_or_ref for a in cfg.accounts],
    )
    try:
        results = batch_import_account_entries(
            entries,
            auth_client,
            out_dir=cookie_out_dir,
            prefix=batch_prefix,
            include_raw=False,
            allow_offline_fallback=True,
        )
    except (OSError, BackendUnavailableError, RuntimeError) as exc:
        _print(cli, f"[WARN] Không thể lưu/kiểm tra cookie: {exc}")
        return

    valid_pairs: list[tuple[dict[str, Any], str]] = []
    for idx, row in enumerate(results):
        if row.get("valid"):
            valid_pairs.append((row, raw_cookies[idx]))
        else:
            _print(
                cli,
                f"  [REJECTED] #{row['index']}: status={row.get('status')} cookie={row.get('masked_cookie')}",
            )

    if not valid_pairs:
        _print(cli, "[FAIL] Không có cookie hợp lệ để đăng nhập / No valid cookies.")
        return

    packages = _collect_packages_for_menu(backend_inst, cfg)
    if not packages:
        packages = ["com.roblox.client"]

    discovered = discover_executor_paths(backend=backend_inst, packages=packages)
    existing_ids: set[str] = {a.id for a in cfg.accounts}
    inject_map: dict[str, str] = {}

    def _assign_cookie_to_pkg(
        pkg: str,
        row: Mapping[str, Any],
        uname: Optional[str],
        ws_idx: int,
    ) -> None:
        existing = next((a for a in cfg.accounts if a.package_name == pkg and a.enabled), None) or next(
            (a for a in cfg.accounts if a.package_name == pkg), None
        )
        if existing is not None:
            existing.cookie_env_or_ref = str(row.get("cookie_ref"))
            existing.user_id = row.get("user_id")
            existing.username = str(uname) if uname else None
            has_other_enabled = any(
                a is not existing and a.package_name == pkg and a.enabled
                for a in cfg.accounts
            )
            if not has_other_enabled:
                existing.enabled = True
            return

        tag = (
            "global"
            if pkg == "com.roblox.client"
            else ("vng" if pkg == "com.roblox.client.vnggames" else "clone")
        )
        acc_id = _unique_account_id(f"acc-{tag}-{len(cfg.accounts) + 1}", existing_ids)
        existing_ids.add(acc_id)
        ws = _assign_workspace_for_package(pkg, discovered, ws_idx)
        cfg.accounts.append(
            AccountProfile(
                id=acc_id,
                name=str(uname or f"Account ({_classify_package(pkg)})"),
                package_name=pkg,
                enabled=True,
                user_id=row.get("user_id"),
                username=str(uname) if uname else None,
                place_id=_DEFAULT_PLACE_ID,
                join_mode=JoinMode.PUBLIC,
                executor_workspace=ws,
                cookie_env_or_ref=row.get("cookie_ref"),
            )
        )

    if len(valid_pairs) == 1:
        row, raw_ck = valid_pairs[0]
        picked_pkgs = _select_packages_loop(
            cli,
            packages,
            prompt_text="Select target clone [1..N] (0 = stop)",
        )
        for p_idx, pkg in enumerate(picked_pkgs):
            uname = row.get("username") or row.get("username_hint")
            _assign_cookie_to_pkg(pkg, row, str(uname) if uname else None, p_idx)
            inject_map[pkg] = raw_ck
            _print(
                cli,
                f"  [OK] {pkg} <- {uname or '-'} ({row.get('masked_cookie')}) -> {row.get('cookie_ref')}",
            )
    else:
        for idx, pkg in enumerate(packages, start=1):
            _print(cli, f"  [{idx}] {pkg} [{_classify_package(pkg)}]")
        _print(cli, "  [0] Dừng / Stop")
        assigned_in_batch: dict[str, str] = {}
        for idx, (row, raw_ck) in enumerate(valid_pairs, start=1):
            uname_opt = row.get("username") or row.get("username_hint")
            uname = str(uname_opt) if uname_opt else f"Cookie #{idx}"
            default_choice = str(idx) if idx <= len(packages) else "0"
            raw_sel = _prompt(
                cli,
                f"Select target clone for {uname} ({row.get('masked_cookie')}) (0 = stop)",
                default_choice,
            ).strip()
            if raw_sel in ("", "0", "stop"):
                break
            pkg: Optional[str] = None
            if raw_sel.isdigit() and 1 <= int(raw_sel) <= len(packages):
                pkg = packages[int(raw_sel) - 1]
            elif raw_sel in packages:
                pkg = raw_sel
            if pkg is None:
                _print(cli, f"  [WARN] Invalid clone index {raw_sel!r}; skipping.")
                continue
            if pkg in assigned_in_batch:
                _print(
                    cli,
                    f"  [WARN] {pkg} đã được gán cho {assigned_in_batch[pkg]} trong phiên này; "
                    f"đang ghi đè bằng {uname} / Overwriting earlier cookie assignment for {pkg}.",
                )
            assigned_in_batch[pkg] = uname
            _assign_cookie_to_pkg(pkg, row, str(uname_opt) if uname_opt else uname, idx - 1)
            inject_map[pkg] = raw_ck
            _print(cli, f"  [OK] {pkg} <- {uname} ({row.get('masked_cookie')}) -> {row.get('cookie_ref')}")

    inject_targets = list(inject_map.items())
    if not inject_targets:
        _print(cli, "Không có clone nào được gán cookie / No target clones assigned.")
        return

    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is None:
        return
    _print(cli, f"[OK] Đã lưu {len(inject_targets)} tài khoản vào {saved}")

    if backend_inst is not None and getattr(backend_inst, "can_access_appdata", False):
        try:
            do_inj = _parse_bool_input(
                _prompt(cli, "Tiêm cookie vào WebView SQLite ngay (Root)? / Inject into WebView SQLite? (Y/n)", "y"),
                default=True,
            )
        except (EOFError, ValueError):
            do_inj = True
        if do_inj:
            for pkg, raw_ck in inject_targets:
                try:
                    inj = inject_cookie(pkg, raw_ck, backend=backend_inst)
                    _print(cli, f"  [INJECT OK] {pkg}: {inj.action} ({inj.masked_cookie})")
                except Exception as exc:
                    _print(cli, f"  [INJECT WARN] {pkg}: {exc}")
    else:
        _print(cli, "[INFO] Non-Root backend: cookie files saved in .cookies/ (0600); SQLite inject requires Root.")


def _shouko_select_check_method(cli: Any, default_cfg: str) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])

    methods = [
        CheckMethod.HYBRID,
        CheckMethod.PRESENCE_PROCESS,
        CheckMethod.HEARTBEAT_PROCESS,
        CheckMethod.SCREEN_PROCESS,
    ]
    cur_idx = next((i for i, m in enumerate(methods, start=1) if m == cfg.check_method), 1)
    _print(cli, "")
    _print(cli, f"Phương thức kiểm tra hiện tại / Current check_method: {cfg.check_method.value}")
    for idx, m in enumerate(methods, start=1):
        _print(cli, f"  [{idx}] {m.value}")

    raw = _prompt(cli, "Select account check method [1-4]", str(cur_idx)).strip().lower()
    chosen: Optional[CheckMethod] = None
    if raw.isdigit() and 1 <= int(raw) <= len(methods):
        chosen = methods[int(raw) - 1]
    else:
        try:
            chosen = CheckMethod(raw)
        except ValueError:
            chosen = None

    if chosen is None:
        print(f"Invalid check method: {raw!r}", file=sys.stderr)
        return

    cfg.check_method = chosen
    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is not None:
        _print(cli, f"[OK] check_method -> {cfg.check_method.value} ({saved})")


def _shouko_open_all_tabs(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg = _load_config_or_print(cli, default_cfg)
    if cfg is None:
        return
    enabled_count = sum(1 for acc in cfg.accounts if acc.enabled)
    if enabled_count == 0:
        _print(cli, "Chưa có tài khoản nào đang bật trong config / No enabled accounts.")
        return

    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )
    if backend_inst is None:
        print(f"Backend error: {backend_err or 'unavailable'}", file=sys.stderr)
        return

    try:
        use_freeform = _parse_bool_input(
            _prompt(
                cli,
                "Mở ở chế độ Freeform Multi-Window? / Launch in Freeform mode? (y/n)",
                "y" if cfg.freeform_multi_window else "n",
            ),
            default=cfg.freeform_multi_window,
        )
    except ValueError as exc:
        print(f"Invalid option: {exc}", file=sys.stderr)
        return

    engine_cls = getattr(cli, "WatchdogEngine", WatchdogEngine)
    engine = engine_cls(
        cfg,
        config_path=Path(default_cfg),
        backend=backend_inst,
        post_stop_delay_sec=0.0,
    )
    results = engine.open_all_tabs(freeform=use_freeform)
    for row in results:
        mark = "OK" if row.get("ok") else "FAIL"
        wmode = row.get("windowing_mode")
        wdesc = f"windowingMode={wmode}" if wmode is not None else "standard"
        if row.get("freeform_fallback"):
            wdesc += " (fallback)"
        detail = row.get("error") or f"pid={row.get('pid') or '-'} ({wdesc})"
        _print(cli, f"  [{mark}] {row.get('package_name')} ({row.get('account_id')}): {detail}")


def _shouko_toggle_auto_rotate(cli: Any, default_cfg: str) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])

    _print(cli, f"auto_rotate_cookie hiện tại / current: {'ON' if cfg.auto_rotate_cookie else 'OFF'}")
    try:
        new_val = _parse_bool_input(
            _prompt(
                cli,
                "Bật tự đổi cookie dự phòng khi 401/610? / Enable auto_rotate_cookie? (y/n)",
                "n" if cfg.auto_rotate_cookie else "y",
            ),
            default=not cfg.auto_rotate_cookie,
        )
    except ValueError as exc:
        print(f"Invalid option: {exc}", file=sys.stderr)
        return

    cfg.auto_rotate_cookie = new_val
    if cfg.accounts:
        pools = sorted({a.backup_cookies_file for a in cfg.accounts if a.enabled and a.backup_cookies_file})
        if pools:
            _print(cli, f"Pool hiện tại (enabled) / Current pool(s): {', '.join(pools)}")
        pool_in = _prompt(
            cli,
            "Backup cookies file cho các acc đang bật (Enter=giữ, '-'/'none'/'clear'=xóa)",
            "",
        ).strip()
        if pool_in:
            new_pool = None if pool_in.lower() in ("-", "none", "clear") else pool_in
            for acc in cfg.accounts:
                if acc.enabled:
                    acc.backup_cookies_file = new_pool

    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is not None:
        _print(cli, f"[OK] auto_rotate_cookie={'ON' if cfg.auto_rotate_cookie else 'OFF'} ({saved})")


def _shouko_delay_settings(cli: Any, default_cfg: str) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])

    cur_presence = cfg.accounts[0].check_interval_sec if cfg.accounts else 15.0
    cur_hb_timeout = cfg.accounts[0].heartbeat_timeout_sec if cfg.accounts else 60.0
    cur_max_rejoins = cfg.accounts[0].max_rejoins_per_hour if cfg.accounts else 12

    _print(
        cli,
        f"Hiện tại: poll={cfg.poll_interval_sec}s, stagger={cfg.launch_stagger_sec}s, "
        f"grace={cfg.startup_grace_sec}s, presence_check={cur_presence}s, "
        f"hb_timeout={cur_hb_timeout}s, max_rejoins_per_hour={cur_max_rejoins}",
    )
    try:
        poll_sec = float((_prompt(cli, "poll_interval_sec (>0)", str(cfg.poll_interval_sec)) or str(cfg.poll_interval_sec)).strip())
        if not math.isfinite(poll_sec) or poll_sec <= 0:
            raise ValueError(f"poll_interval_sec must be > 0, got {poll_sec}")
        stagger_sec = float((_prompt(cli, "launch_stagger_sec (>=0)", str(cfg.launch_stagger_sec)) or str(cfg.launch_stagger_sec)).strip())
        if not math.isfinite(stagger_sec) or stagger_sec < 0:
            raise ValueError(f"launch_stagger_sec must be >= 0, got {stagger_sec}")
        grace_sec = float((_prompt(cli, "startup_grace_sec (>=0)", str(cfg.startup_grace_sec)) or str(cfg.startup_grace_sec)).strip())
        if not math.isfinite(grace_sec) or grace_sec < 0:
            raise ValueError(f"startup_grace_sec must be >= 0, got {grace_sec}")
        presence_sec = float((_prompt(cli, "presence_check_interval_sec (>0)", str(cur_presence)) or str(cur_presence)).strip())
        if not math.isfinite(presence_sec) or presence_sec <= 0:
            raise ValueError(f"presence_check_interval_sec must be > 0, got {presence_sec}")
        hb_timeout = float((_prompt(cli, "rejoin_cooldown_sec / heartbeat_timeout_sec (>0)", str(cur_hb_timeout)) or str(cur_hb_timeout)).strip())
        if not math.isfinite(hb_timeout) or hb_timeout <= 0:
            raise ValueError(f"heartbeat_timeout_sec must be > 0, got {hb_timeout}")
        max_rj = int((_prompt(cli, "max_rejoins_per_hour (>=1)", str(cur_max_rejoins)) or str(cur_max_rejoins)).strip())
        if max_rj < 1:
            raise ValueError(f"max_rejoins_per_hour must be >= 1, got {max_rj}")
    except ValueError as exc:
        print(f"Invalid delay value: {exc}", file=sys.stderr)
        return

    cfg.poll_interval_sec = poll_sec
    cfg.launch_stagger_sec = stagger_sec
    cfg.startup_grace_sec = grace_sec
    for acc in cfg.accounts:
        acc.check_interval_sec = presence_sec
        acc.heartbeat_timeout_sec = hb_timeout
        acc.max_rejoins_per_hour = max_rj

    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is not None:
        _print(
            cli,
            f"[OK] Đã lưu cài đặt delay vào {saved} "
            f"(poll={cfg.poll_interval_sec}s, stagger={cfg.launch_stagger_sec}s, "
            f"grace={cfg.startup_grace_sec}s, presence={presence_sec}s, "
            f"cooldown/hb={hb_timeout}s, max_rejoins={max_rj}/h)",
        )


def _shouko_logout_roblox(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg: Optional[PotatoConfig] = None
    if Path(default_cfg).is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )
    if backend_inst is None:
        print(f"Backend error: {backend_err or 'unavailable'}", file=sys.stderr)
        return
    if not getattr(backend_inst, "can_access_appdata", False):
        print(
            f"Logout Roblox requires Root (/data/data access); backend '{backend_inst.name}' is non-root.",
            file=sys.stderr,
        )
        return

    packages = _collect_packages_for_menu(backend_inst, cfg)
    picked = _select_packages_loop(cli, packages, prompt_text="Select package to logout (0 = stop)")
    if not picked:
        return

    _print(cli, f"Sẽ xóa cookie .ROBLOSECURITY khỏi {len(picked)} gói: {', '.join(picked)}")
    try:
        confirm = _parse_bool_input(
            _prompt(
                cli,
                "Xác nhận đăng xuất (xóa cookie SQLite) khỏi các gói trên? (y/N)",
                "n",
            ),
            default=False,
        )
    except ValueError as exc:
        print(f"Invalid confirmation input: {exc}", file=sys.stderr)
        return
    if not confirm:
        _print(cli, "Đã hủy đăng xuất / Logout cancelled.")
        return

    for pkg in picked:
        try:
            res = logout_cookie(pkg, backend=backend_inst)
            _print(
                cli,
                f"  [OK] Logged out {pkg}: removed={res.removed_rows}, remaining={res.remaining_rows}, "
                f"backup={res.backup_path}",
            )
        except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
            print(f"  [FAIL] {pkg}: {exc}", file=sys.stderr)


def _shouko_android_id(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg: Optional[PotatoConfig] = None
    if Path(default_cfg).is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )
    if backend_inst is None:
        print(f"Backend error: {backend_err or 'unavailable'}", file=sys.stderr)
        return

    cur_id = get_android_id(backend_inst)
    cfg_p = Path(default_cfg)
    backup_file = (
        cfg_p.resolve().parent / ".android_id_backup.txt"
        if cfg_p.parent.exists()
        else (Path.home() / ".potato_rejoin" / "android_id.bak")
    )
    if cur_id and not backup_file.is_file():
        try:
            _write_text_0600(backup_file, cur_id + "\n")
        except OSError:
            pass
    saved_backup = ""
    if backup_file.is_file():
        try:
            saved_backup = backup_file.read_text(encoding="utf-8").strip()
        except OSError:
            saved_backup = ""

    _print(cli, "")
    _print(cli, f"Android ID hiện tại / Current android_id: {cur_id or '(unset)'}")
    _print(cli, f"Backup đã lưu / Saved backup           : {saved_backup or '(none)'}")
    _print(cli, "  [1] Random Android ID (16 hex)")
    _print(cli, "  [2] Nhập Android ID tùy chỉnh / Custom 16 hex")
    _print(cli, "  [3] Khôi phục từ backup / Restore backup")
    _print(cli, "  [0] Quay lại / Back")

    choice = _prompt(cli, "Chọn thao tác Android ID / Android ID option", "0").strip().lower()
    if choice in ("0", ""):
        return

    target_id: Optional[str] = None
    if choice == "1":
        target_id = None
    elif choice == "2":
        target_id = _prompt(cli, "Nhập 16 ký tự hex / Enter 16-hex Android ID", "").strip()
    elif choice == "3":
        if not saved_backup:
            print("No backed-up Android ID found to restore.", file=sys.stderr)
            return
        target_id = saved_backup
    else:
        _print(cli, f"Lựa chọn không hợp lệ / Unknown choice: {choice!r}")
        return

    try:
        res = set_android_id(backend_inst, new_id=target_id)
    except (ValueError, RuntimeError) as exc:
        print(f"set-android-id failed: {exc}", file=sys.stderr)
        return

    if res.get("ok"):
        _print(cli, f"[OK] {res.get('detail')}")
    else:
        print(f"[FAIL] {res.get('detail')}", file=sys.stderr)


def _shouko_fix_login_cookie(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg: Optional[PotatoConfig] = None
    if Path(default_cfg).is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )
    if backend_inst is None:
        print(f"Backend error: {backend_err or 'unavailable'}", file=sys.stderr)
        return
    if not getattr(backend_inst, "can_access_appdata", False):
        print(
            f"Fix login cookie requires Root (/data/data access); backend '{backend_inst.name}' is non-root.",
            file=sys.stderr,
        )
        return

    packages = _collect_packages_for_menu(backend_inst, cfg)
    picked = _select_packages_loop(cli, packages, prompt_text="Select package to fix cookie (0 = stop)")
    if not picked:
        return

    raw_cookie = _prompt(
        cli,
        "Dán cookie hoặc TK:MK:CK (bỏ trống = sửa DB hiện có) / Cookie or blank to repair DB",
        "",
    ).strip()
    cookie_arg: Optional[str] = raw_cookie if raw_cookie else None

    for pkg in picked:
        try:
            res = fix_login_cookie(pkg, cookie=cookie_arg, backend=backend_inst)
        except (RootRequiredError, FileNotFoundError, RuntimeError, ValueError) as exc:
            print(f"  [FAIL] {pkg}: {exc}", file=sys.stderr)
            continue
        mark = "OK" if res.get("ok") else "FAIL"
        _print(
            cli,
            f"  [{mark}] {pkg}: status={res.get('status')} action={res.get('action')} "
            f"owner={res.get('owner') or '-'} cookie={res.get('masked_cookie') or '-'} "
            f"verified={res.get('readback_verified')}"
            + (f" error={res.get('error')}" if res.get("error") else ""),
        )


def _shouko_export_cookies(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])
    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )
    if backend_inst is None:
        print(f"Backend error: {backend_err or 'unavailable'}", file=sys.stderr)
        return
    if not getattr(backend_inst, "can_access_appdata", False):
        print(
            f"Export cookies requires Root (/data/data access); backend '{backend_inst.name}' is non-root.",
            file=sys.stderr,
        )
        return

    packages = _collect_packages_for_menu(backend_inst, cfg)
    picked = _select_packages_loop(
        cli,
        packages,
        prompt_text="Select package to export cookie (0 = stop)",
    )
    if not picked:
        return

    try:
        verify_api = _parse_bool_input(
            _prompt(cli, "Xác thực qua Roblox API? / Verify via API? (Y/n)", "y"),
            default=True,
        )
    except ValueError as exc:
        print(f"Invalid option: {exc}", file=sys.stderr)
        return

    raw_export_txt = _prompt(
        cli,
        "Xuất thêm ra file .txt (0600, bỏ trống=chỉ lưu .cookies/) / Export .txt path (optional)",
        "",
    )
    export_txt = _normalize_user_path_input(raw_export_txt)[0] if raw_export_txt.strip() else ""

    effective_users_url = os.environ.get("POTATO_USERS_BASE_URL")
    auth_client = (
        (AuthClient(base_url=effective_users_url) if effective_users_url else AuthClient())
        if verify_api
        else None
    )
    out_dir = cfg_path.resolve().parent / ".cookies"
    try:
        results = sync_cookies_from_device_clones(
            backend_inst,
            picked,
            auth_client=auth_client,
            out_dir=out_dir,
            verify_api=verify_api,
            include_raw=bool(export_txt),
        )
    except (RootRequiredError, OSError, ValueError) as exc:
        print(f"Export cookies failed: {exc}", file=sys.stderr)
        return

    exported_lines: list[str] = []
    ok_rows = 0
    for row in results:
        pkg = str(row.get("package_name") or "")
        if not row.get("ok"):
            _print(cli, f"  [FAIL] {pkg}: status={row.get('status')} error={row.get('error') or '-'}")
            continue
        ok_rows += 1
        _print(
            cli,
            f"  [OK] {pkg}: status={row.get('status')} user={row.get('username') or '-'} "
            f"cookie={row.get('masked_cookie')} -> {row.get('cookie_file')}",
        )
        if export_txt and row.get("cookie"):
            exported_lines.append(str(row["cookie"]))

    guest_pkgs = [
        str(row.get("package_name") or "")
        for row in results
        if _is_guest_or_missing_cookie_extract(row)
    ]
    _print_guest_clone_cookie_hint(cli, guest_pkgs, len(results))

    if export_txt and exported_lines:
        export_path = Path(export_txt).expanduser()
        try:
            _write_text_0600(export_path, "\n".join(exported_lines) + "\n")
            _print(cli, f"[OK] Đã xuất {len(exported_lines)} cookie ra {export_path} (chmod 0600)")
        except OSError as exc:
            print(f"[FAIL] Không ghi được file {export_path}: {exc}", file=sys.stderr)
    elif export_txt:
        _print(cli, "[WARN] Không có cookie hợp lệ nào để ghi ra file .txt.")

    if ok_rows > 0:
        try:
            update_cfg = _parse_bool_input(
                _prompt(cli, "Cập nhật cookie_ref vào config.json? / Update config.json? (Y/n)", "y"),
                default=True,
            )
        except (EOFError, ValueError):
            update_cfg = True
        if update_cfg:
            existing_ids: set[str] = {a.id for a in cfg.accounts}
            for idx, row in enumerate(results):
                if not row.get("ok"):
                    continue
                pkg = str(row["package_name"])
                matched = next((a for a in cfg.accounts if a.package_name == pkg and a.enabled), None) or next(
                    (a for a in cfg.accounts if a.package_name == pkg), None
                )
                if matched is not None:
                    if row.get("cookie_ref"):
                        matched.cookie_env_or_ref = str(row["cookie_ref"])
                    if row.get("user_id") is not None:
                        matched.user_id = row["user_id"]
                    if row.get("username"):
                        matched.username = row["username"]
                else:
                    tag = (
                        "global"
                        if pkg == "com.roblox.client"
                        else ("vng" if pkg == "com.roblox.client.vnggames" else "clone")
                    )
                    acc_id = _unique_account_id(f"acc-{tag}-{len(cfg.accounts) + 1}", existing_ids)
                    existing_ids.add(acc_id)
                    cfg.accounts.append(
                        AccountProfile(
                            id=acc_id,
                            name=str(row.get("username") or f"Account {idx + 1} ({_classify_package(pkg)})"),
                            package_name=pkg,
                            enabled=True,
                            user_id=row.get("user_id"),
                            username=row.get("username"),
                            place_id=_DEFAULT_PLACE_ID,
                            join_mode=JoinMode.PUBLIC,
                            cookie_env_or_ref=row.get("cookie_ref"),
                        )
                    )
            _save_config_or_print(cli, cfg, str(cfg_path))


def _shouko_edit_package_prefix(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])

    _print(cli, f"Hiện tại / Current package_prefixes: {', '.join(cfg.package_prefixes)}")
    raw_in = _prompt(
        cli,
        "Package prefixes (phân cách dấu phẩy, vd com.roblox,zam.delt)",
        ",".join(cfg.package_prefixes),
    )
    parsed, typo_hint = _split_prefixes(cli, raw_in, default=())
    if typo_hint:
        _print(cli, f"[INFO] {typo_hint}")

    if not parsed:
        print("At least one non-empty package prefix is required.", file=sys.stderr)
        return

    cfg.package_prefixes = parsed
    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is None:
        return
    _print(cli, f"[OK] package_prefixes -> {cfg.package_prefixes} ({saved})")

    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
    )
    if backend_inst is not None:
        try:
            found = backend_inst.list_packages(prefix=cfg.package_prefixes)
        except (OSError, BackendUnavailableError, RuntimeError) as exc:
            _print(cli, f"[WARN] Quét thử thất bại ({backend_inst.name}): {exc}")
        else:
            _print(cli, f"Quét ngay / Immediate scan ({backend_inst.name}): {len(found)} package(s)")
            for pkg in _sort_packages(found):
                _print(cli, f"  - {pkg} [{_classify_package(pkg)}]")
    elif backend_err:
        _print(cli, f"[INFO] Bỏ qua quét thử / Scan skipped: {backend_err}")


def _shouko_toggle_auto_guard(cli: Any, default_cfg: str) -> None:
    cfg_path = Path(default_cfg)
    if cfg_path.is_file():
        cfg = _load_config_or_print(cli, default_cfg)
        if cfg is None:
            return
    else:
        cfg = PotatoConfig(accounts=[])

    _print(
        cli,
        f"Hiện tại: auto_guard={'ON' if cfg.auto_guard else 'OFF'}, "
        f"apply_on_start={cfg.optimizer.apply_on_start}, "
        f"enable_screen_check={cfg.enable_screen_check}, "
        f"screen_check_tap_reconnect={cfg.screen_check_tap_reconnect}",
    )
    try:
        cfg.auto_guard = _parse_bool_input(
            _prompt(
                cli,
                "Bật Auto Guard? / Enable auto_guard? (y/n)",
                "n" if cfg.auto_guard else "y",
            ),
            default=not cfg.auto_guard,
        )
        cfg.optimizer.apply_on_start = _parse_bool_input(
            _prompt(
                cli,
                "Áp dụng Optimizer khi khởi động? / optimizer.apply_on_start? (y/n)",
                "y" if cfg.optimizer.apply_on_start else "n",
            ),
            default=cfg.optimizer.apply_on_start,
        )
        cfg.enable_screen_check = _parse_bool_input(
            _prompt(
                cli,
                "Bật Screen-Check? / enable_screen_check? (y/n)",
                "y" if cfg.enable_screen_check else "n",
            ),
            default=cfg.enable_screen_check,
        )
        cfg.screen_check_tap_reconnect = _parse_bool_input(
            _prompt(
                cli,
                "Tự bấm Reconnect trên màn hình? / screen_check_tap_reconnect? (y/n)",
                "y" if cfg.screen_check_tap_reconnect else "n",
            ),
            default=cfg.screen_check_tap_reconnect,
        )
    except ValueError as exc:
        print(f"Invalid auto guard input: {exc}", file=sys.stderr)
        return

    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is not None:
        _print(
            cli,
            f"[OK] Auto Guard saved to {saved}: auto_guard={cfg.auto_guard}, "
            f"apply_on_start={cfg.optimizer.apply_on_start}, "
            f"screen_check={cfg.enable_screen_check}, "
            f"tap_reconnect={cfg.screen_check_tap_reconnect}",
        )


def _shouko_config_tool(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    _print_menu_block(
        cli,
        "--- Config Tool (Accounts / 24-7 / iOS / Settings / Shizuku) ---",
        [
            ("  1", "Account Manager & Batch VIP/Map Switcher", _ANSI_CYAN, False),
            ("  2", "24/7 Wake-Lock Runner, Logs, Shortcuts & Web Dashboard", _ANSI_CYAN, False),
            ("  3", "Generate iOS Shortcuts Links", _ANSI_CYAN, False),
            ("  4", "Tools & Watchdog/Server Settings", _ANSI_CYAN, False),
            ("  0", "Quay lại / Back", _ANSI_YELLOW, False),
        ],
        use_color=_menu_color_active(),
    )
    sub_choice = _prompt(cli, "Chọn Config Tool / Select [0-4]", "0").strip()
    if sub_choice == "0":
        return
    if sub_choice == "1":
        _menu_account_manager(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return
    if sub_choice == "2":
        _menu_termux_background_and_shortcuts(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return
    if sub_choice == "3":
        cli._menu_ios_links(default_cfg)
        return
    if sub_choice == "4":
        _menu_utilities_and_settings(
            cli,
            default_cfg,
            default_backend,
            default_serial,
            default_rish,
            default_mock,
        )
        return
    _print(cli, f"Lựa chọn không hợp lệ / Unknown choice: {sub_choice!r}")


def _build_shouko_status_header(
    config_path: str | Path,
    *,
    mock: bool = False,
    backend_override: Optional[str] = None,
    cli_mod: Any = None,
    use_color: bool = False,
    env_report: Any = None,
    magisk_warning: Any = _UNSET_ARG,
    width: Optional[int] = None,
    root_confirmed: Optional[bool] = None,
    config_cache: Optional[dict[str, Any]] = None,
) -> list[str]:
    cli = _resolve_cli(cli_mod)
    if width is None:
        width = get_responsive_menu_width(max_width=64, min_width=36)
    border = "=" * width

    cfg_p = Path(config_path)
    cfg, cfg_error = _load_config_for_header(cfg_p, config_cache)

    if env_report is None:
        detect_fn = getattr(cli, "detect_environment", None)
        if callable(detect_fn):
            try:
                env_report = detect_fn(probe=False)
            except Exception:
                env_report = None

    probe_root_ok = bool(root_confirmed)
    if magisk_warning is not _UNSET_ARG:
        magisk_warn = magisk_warning
    else:
        magisk_warn, probed_root = _resolve_magisk_probe(env_report, probed=False)
        probe_root_ok = probe_root_ok or probed_root

    if mock:
        backend_label = "mock (simulation)"
    elif backend_override:
        backend_label = f"{backend_override} (override)"
    elif cfg is not None and cfg.backend_mode != BackendMode.AUTO:
        backend_label = f"{cfg.backend_mode.value} (config)"
    elif env_report is not None:
        rec = getattr(env_report, "recommended_mode", "auto")
        if probe_root_ok and not getattr(env_report, "root_available", False):
            rec = BackendMode.ROOT.value
        backend_label = f"{rec} (Termux)" if getattr(env_report, "is_termux", False) else f"{rec} (auto)"
    else:
        backend_label = "auto"

    root_flag = bool(
        probe_root_ok
        or (env_report is not None and getattr(env_report, "root_available", False))
        or (cfg is not None and cfg.backend_mode == BackendMode.ROOT)
        or backend_label.startswith("root ")
    )
    root_text = "Yes" if root_flag else "No"

    prefixes = list(cfg.package_prefixes) if cfg is not None else ["com.roblox", "zam.delt"]
    prefix_text = ", ".join(prefixes)

    max_path_len = max(14, width - 24)
    cfg_name = str(cfg_p) if len(str(cfg_p)) <= max_path_len else cfg_p.name
    if cfg is not None:
        total = len(cfg.accounts)
        enabled = sum(1 for a in cfg.accounts if a.enabled)
        cfg_text = f"{cfg_name} (found)"
        acc_text = f"{enabled}/{total} active | check={cfg.check_method.value}"
    elif cfg_error is not None:
        cfg_text = f"{cfg_name} (invalid JSON)"
        acc_text = "0/0 active"
    else:
        cfg_text = f"{cfg_name} (missing)"
        acc_text = "0/0 active"

    title_plain = _truncate_line("  [ Potato x Shouko ] — Auto Rejoin Suite", width)
    lines_plain = [
        _truncate_line(f"  Backend                : {backend_label}", width),
        _truncate_line(f"  Root                   : {root_text}", width),
        _truncate_line(f"  Detected package prefix: {prefix_text}", width),
        _truncate_line(f"  Config                 : {cfg_text}", width),
        _truncate_line(f"  Accounts               : {acc_text}", width),
    ]

    warn_lines = _wrap_warning_lines(magisk_warn, width) if magisk_warn else []

    if not use_color:
        return [border, title_plain, border, *lines_plain, *warn_lines]

    styled = [
        f"{_ANSI_CYAN}{border}{_ANSI_RESET}",
        f"{_ANSI_BOLD}{_ANSI_CYAN}{title_plain}{_ANSI_RESET}",
        f"{_ANSI_CYAN}{border}{_ANSI_RESET}",
    ]
    for line in lines_plain:
        styled.append(f"{_ANSI_BOLD}{line}{_ANSI_RESET}")
    for wline in warn_lines:
        styled.append(f"{_ANSI_BOLD}{_ANSI_YELLOW}{wline}{_ANSI_RESET}")
    return styled


def run_shouko_menu(
    args_or_config: Any = "config.json",
    *,
    config_path: Optional[str | Path] = None,
    mock: Optional[bool] = None,
    backend: Optional[str] = None,
    adb_serial: Optional[str] = None,
    rish_path: Optional[str] = None,
    cli_mod: Any = None,
) -> int:
    """Run the complete Shouko Rejoin interface (`[1]..[20, 0]`, no key/paywall)."""
    if args_or_config is None:
        args_or_config = "config.json"

    is_namespace = (
        not isinstance(args_or_config, (str, os.PathLike))
        and (
            isinstance(args_or_config, argparse.Namespace)
            or any(hasattr(args_or_config, attr) for attr in ("config", "mock", "top_mock", "backend"))
        )
    )
    if is_namespace:
        default_cfg = str(config_path or getattr(args_or_config, "config", None) or "config.json")
        default_mock = bool(
            mock
            if mock is not None
            else (
                getattr(args_or_config, "mock", False)
                or getattr(args_or_config, "top_mock", False)
            )
        )
        default_backend = backend if backend is not None else getattr(args_or_config, "backend", None)
        default_serial = adb_serial if adb_serial is not None else getattr(args_or_config, "adb_serial", None)
        default_rish = rish_path if rish_path is not None else getattr(args_or_config, "rish_path", None)
    else:
        default_cfg = str(config_path if config_path is not None else args_or_config)
        default_mock = bool(mock) if mock is not None else False
        default_backend = backend
        default_serial = adb_serial
        default_rish = rish_path

    cli = _resolve_cli(cli_mod)
    env_cache: dict[str, Any] = {}
    cfg_cache: dict[str, Any] = {}

    while True:
        color_on = _menu_color_active()
        width = get_responsive_menu_width(max_width=64, min_width=36)
        env_report, magisk_warn, root_confirmed = _get_cached_menu_env(cli, env_cache)
        _print(cli, "")
        for hline in _build_shouko_status_header(
            default_cfg,
            mock=default_mock,
            backend_override=default_backend,
            cli_mod=cli,
            use_color=color_on,
            env_report=env_report,
            magisk_warning=magisk_warn,
            width=width,
            root_confirmed=root_confirmed,
            config_cache=cfg_cache,
        ):
            _print(cli, hline)

        _print_menu_block(
            cli,
            None,
            [
                (" [1]", "Start Auto Rejoin (24/7 or timed minutes)", _ANSI_GREEN, True),
                (" [2]", "Setup Clone Tabs (select 1,2,0 -> per-tab Game/SVV)", _ANSI_CYAN, False),
                (" [3]", "Shop Quick Setup (TK:MK:CK -> Game -> SVV -> Run)", _ANSI_YELLOW, True),
                (" [4]", "Deploy Lua Bridge (FPS_CAP / BlackScreen / Script)", _ANSI_CYAN, False),
                (" [5]", "Freeform Multi-Window & Optimize", _ANSI_CYAN, False),
                (" [6]", "Doctor & Scan Packages", _ANSI_CYAN, False),
                (" [7]", "Set up webhook (Discord Webhook & 2-way Bot)", _ANSI_CYAN, False),
                (" [8]", "Login via cookie (TK:MK:CK / .txt -> Clone + SQLite)", _ANSI_CYAN, False),
                (" [9]", "Select account check method (hybrid/presence/hb/screen)", _ANSI_CYAN, False),
                ("[10]", "Open all roblox tabs", _ANSI_GREEN, False),
                ("[11]", "Toggle auto-change account (auto_rotate_cookie)", _ANSI_CYAN, False),
                ("[12]", "Delay tool settings", _ANSI_CYAN, False),
                ("[13]", "Logout roblox (Root)", _ANSI_YELLOW, False),
                ("[14]", "Auto-set Android ID", _ANSI_CYAN, False),
                ("[15]", "Fix login cookie (Root)", _ANSI_YELLOW, False),
                ("[16]", "Export cookie from package (Root)", _ANSI_CYAN, False),
                ("[17]", "Edit package prefix", _ANSI_CYAN, False),
                ("[18]", "Turn on auto guard", _ANSI_CYAN, False),
                ("[19]", "Config tool (Accounts/24-7/iOS/Settings/Dashboard)", _ANSI_CYAN, False),
                ("[20]", "Exit (or [0])", _ANSI_RED, False),
            ],
            use_color=color_on,
            max_width=width,
        )

        try:
            choice = _prompt(cli, "Select option [1-20, 0]", "0")
        except (EOFError, KeyboardInterrupt):
            _print(cli, "")
            _print(cli, "Đã thoát Shouko Mode / Exited.")
            return 0

        low = choice.strip().lower()
        if low in ("0", "20", "q", "quit", "exit"):
            _print(cli, "Tạm biệt / Goodbye!")
            return 0

        try:
            if low == "1":
                _shouko_start_auto_rejoin(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "2":
                _shouko_setup_clone_tabs(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "3":
                run_quick_setup_wizard(
                    default_cfg,
                    backend=default_backend,
                    adb_serial=default_serial,
                    rish_path=default_rish,
                    mock=default_mock,
                    cli_mod=cli,
                )
                env_cache.clear()
            elif low == "4":
                _handle_deploy_bridge(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "5":
                _shouko_freeform_and_optimize(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "6":
                cfg_loaded: Optional[PotatoConfig] = None
                cfg_prefixes = ["com.roblox", "zam.delt"]
                if Path(default_cfg).is_file():
                    cfg_loaded = _load_config_or_print(cli, default_cfg)
                    if cfg_loaded is not None and cfg_loaded.package_prefixes:
                        cfg_prefixes = list(cfg_loaded.package_prefixes)
                eff_serial = default_serial or (cfg_loaded.adb_serial if cfg_loaded is not None else None)
                eff_rish = default_rish or (cfg_loaded.rish_path if cfg_loaded is not None else None)
                cli._cmd_doctor(
                    argparse.Namespace(
                        adb_serial=eff_serial,
                        rish_path=eff_rish,
                    )
                )
                backend_inst, _ = _resolve_menu_backend(
                    cli,
                    cfg_loaded,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                    probe_env=True,
                )
                is_mock_backend = bool(
                    default_mock or (backend_inst is not None and backend_inst.name == BackendMode.MOCK.value)
                )
                if backend_inst is not None or default_mock or default_backend:
                    cli._cmd_scan_packages(
                        argparse.Namespace(
                            backend=(
                                BackendMode.MOCK.value
                                if is_mock_backend
                                else (default_backend or (backend_inst.name if backend_inst else BackendMode.AUTO.value))
                            ),
                            adb_serial=eff_serial,
                            rish_path=eff_rish,
                            prefix=",".join(cfg_prefixes),
                            mock=is_mock_backend,
                        )
                    )
                env_cache.clear()
            elif low == "7":
                menu_discord_configurator(default_cfg, cli_mod=cli)
            elif low == "8":
                _shouko_login_via_cookie(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "9":
                _shouko_select_check_method(cli, default_cfg)
            elif low == "10":
                _shouko_open_all_tabs(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "11":
                _shouko_toggle_auto_rotate(cli, default_cfg)
            elif low == "12":
                _shouko_delay_settings(cli, default_cfg)
            elif low == "13":
                _shouko_logout_roblox(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "14":
                _shouko_android_id(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "15":
                _shouko_fix_login_cookie(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "16":
                _shouko_export_cookies(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "17":
                _shouko_edit_package_prefix(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "18":
                _shouko_toggle_auto_guard(cli, default_cfg)
            elif low == "19":
                _shouko_config_tool(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
                env_cache.clear()
                cfg_cache.clear()
            else:
                _print(cli, f"Lựa chọn không hợp lệ / Invalid selection: {choice!r}")
        except (EOFError, KeyboardInterrupt):
            _print(cli, "")
            _print(cli, "Đã thoát Shouko Mode / Exited.")
            return 0


def _has_no_su_program_note(report: Any) -> bool:
    if report is None:
        return False
    notes = getattr(report, "notes", None) or ()
    return any("no su program found" in str(n).lower() for n in notes)


def _simple_parse_target_input(
    cli: Any,
    raw: str,
    *,
    existing: Optional[AccountProfile] = None,
) -> tuple[JoinMode, int, Optional[str], Optional[str], Optional[str]]:
    """Parse 1-step game target (PlaceId / Share URL / VIP URL / /games/<id> / placeId:jobId)."""
    text = raw.strip()
    if not text:
        if existing is not None:
            return (
                existing.join_mode,
                existing.place_id,
                existing.job_id,
                existing.private_server_code,
                existing.share_code,
            )
        return JoinMode.PUBLIC, _DEFAULT_PLACE_ID, None, None, None

    detected = _detect_url_target(cli, text)
    if detected is not None:
        d_mode = JoinMode(str(detected["join_mode"]))
        if d_mode == JoinMode.SHARE_LINK:
            share_code = str(detected["share_code"])
            share_type = str(detected.get("share_type") or "Server").strip() or "Server"
            stored_share = (
                share_code
                if share_type == "Server"
                else str(detected.get("canonical_url") or text)
            )
            return JoinMode.SHARE_LINK, 0, None, None, stored_share
        if d_mode == JoinMode.PRIVATE_SERVER_LINK:
            det_pid = detected.get("place_id")
            if det_pid and int(det_pid) > 0:
                pid = int(det_pid)
            elif existing is not None and existing.place_id > 0:
                pid = existing.place_id
            else:
                pid = int(_prompt(cli, "Place ID cho link VIP", str(_DEFAULT_PLACE_ID)))
            if pid <= 0:
                raise ValueError(f"Place ID must be > 0, got {pid}")
            return JoinMode.PRIVATE_SERVER_LINK, pid, None, str(detected["private_server_code"]), None
        if d_mode == JoinMode.JOB_ID:
            det_pid = detected.get("place_id")
            pid = (
                int(det_pid)
                if (det_pid and int(det_pid) > 0)
                else (
                    existing.place_id
                    if (existing is not None and existing.place_id > 0)
                    else int(_prompt(cli, "Place ID cho JobId", str(_DEFAULT_PLACE_ID)))
                )
            )
            if pid <= 0:
                raise ValueError(f"Place ID must be > 0, got {pid}")
            return JoinMode.JOB_ID, pid, str(detected["job_id"]), None, None
        return JoinMode.PUBLIC, int(detected["place_id"]), None, None, None

    if re.fullmatch(r"[+-]?\d+", text):
        pid = int(text)
        if pid <= 0:
            raise ValueError(f"Place ID must be > 0, got {pid}")
        return JoinMode.PUBLIC, pid, None, None, None

    if ":" in text and "://" not in text:
        head, tail = text.split(":", 1)
        if re.fullmatch(r"[+-]?\d+", head.strip()) and tail.strip():
            pid = int(head.strip())
            if pid <= 0:
                raise ValueError(f"Place ID must be > 0, got {pid}")
            return JoinMode.JOB_ID, pid, tail.strip(), None, None

    return _parse_shouko_game_input(text, cli, existing=existing)


_RAM_CLEANER_DEFAULT_THRESHOLD = 82.0
_RAM_CLEANER_DEFAULT_INTERVAL_SEC = 900.0
_RAM_CLEANER_MIN_MB = 256
_RAM_CLEANER_MAX_MB = 16384


def _is_ram_cleaner_active(opt: Optional[OptimizerConfig]) -> bool:
    if opt is None:
        return False
    return bool(getattr(opt, "auto_ram_cleaner", False)) or bool(getattr(opt, "lua_low_gfx", False))


def _apply_ram_cleaner_fields(
    dst: OptimizerConfig,
    *,
    auto_ram_cleaner: bool,
    lua_low_gfx: bool,
    ram_trim_threshold_percent: float = _RAM_CLEANER_DEFAULT_THRESHOLD,
    ram_trim_interval_sec: float = _RAM_CLEANER_DEFAULT_INTERVAL_SEC,
    max_account_ram_mb: int = 0,
) -> OptimizerConfig:
    dst.auto_ram_cleaner = bool(auto_ram_cleaner)
    dst.lua_low_gfx = bool(lua_low_gfx)
    dst.ram_trim_threshold_percent = float(ram_trim_threshold_percent)
    dst.ram_trim_interval_sec = float(ram_trim_interval_sec)
    dst.max_account_ram_mb = int(max_account_ram_mb)
    return dst


def _preserve_ram_cleaner_fields(dst: OptimizerConfig, src: Optional[OptimizerConfig]) -> OptimizerConfig:
    if src is None:
        return dst
    return _apply_ram_cleaner_fields(
        dst,
        auto_ram_cleaner=bool(getattr(src, "auto_ram_cleaner", False)),
        lua_low_gfx=bool(getattr(src, "lua_low_gfx", False)),
        ram_trim_threshold_percent=float(
            getattr(src, "ram_trim_threshold_percent", _RAM_CLEANER_DEFAULT_THRESHOLD)
        ),
        ram_trim_interval_sec=float(
            getattr(src, "ram_trim_interval_sec", _RAM_CLEANER_DEFAULT_INTERVAL_SEC)
        ),
        max_account_ram_mb=int(getattr(src, "max_account_ram_mb", 0)),
    )


def _parse_max_account_ram_mb(raw: str, *, default: int = 0) -> int:
    text = raw.strip()
    if not text:
        return default
    low = text.lower()
    if low in ("0", "off", "none", "tat", "tắt", "-"):
        return 0
    val = int(text)
    if val == 0:
        return 0
    if not (_RAM_CLEANER_MIN_MB <= val <= _RAM_CLEANER_MAX_MB):
        raise ValueError(
            f"max_account_ram_mb must be 0 or in [{_RAM_CLEANER_MIN_MB}, {_RAM_CLEANER_MAX_MB}], got {val}"
        )
    return val


def _run_one_shot_ram_trim(
    cli: Any,
    cfg: Optional[PotatoConfig],
    backend_inst: Optional[PrivilegeBackend],
    width: int,
) -> None:
    if backend_inst is None:
        _print(cli, _truncate_line("[WARN] Không có backend khả dụng để xả RAM.", width))
        return
    pkgs: list[str] = []
    if cfg is not None:
        pkgs = list(dict.fromkeys(a.package_name for a in cfg.accounts if a.enabled and a.package_name))
        if not pkgs:
            pkgs = list(dict.fromkeys(a.package_name for a in cfg.accounts if a.package_name))
    if not pkgs:
        prefixes = (
            list(cfg.package_prefixes)
            if (cfg is not None and cfg.package_prefixes)
            else ["com.roblox", "zam.delt"]
        )
        try:
            pkgs = _list_roblox_and_clone_packages(backend_inst, prefixes=prefixes)
        except (OSError, BackendUnavailableError, RuntimeError) as exc:
            _print(cli, _truncate_line(f"[WARN] Quét app xả RAM lỗi ({backend_inst.name}): {exc}", width))
            pkgs = []
    if not pkgs:
        _print(cli, _truncate_line("[INFO] Chưa có app Roblox/Clone để xả RAM.", width))
        return
    if not getattr(backend_inst, "can_force_stop", False):
        _print(
            cli,
            f"[INFO] Chế độ {backend_inst.name} (Non-Root): xả RAM (am send-trim-memory) cần Root/Shizuku/ADB; Lua Low-GFX vẫn hoạt động.",
        )
        return
    try:
        steps = trim_running_packages_memory(
            backend_inst,
            pkgs,
            level="RUNNING_CRITICAL",
            kill_background=True,
        )
    except Exception as exc:
        _print(cli, f"[WARN] Xả RAM thất bại: {exc}")
        return
    ok_n = sum(1 for r in steps if getattr(r, "ok", False))
    total_n = len(steps)
    if ok_n > 0:
        _print(cli, f"[OK] Đã xả RAM ({len(pkgs)} app): {ok_n}/{total_n} bước thành công.")
    else:
        first_err = next(
            (str(getattr(r, "detail", "") or "") for r in steps if not getattr(r, "ok", False)),
            "",
        )
        suffix = f" ({first_err})" if first_err else ""
        _print(cli, f"[WARN] Xả RAM: 0/{total_n} bước thành công{suffix}.")


def _bridge_supports_prompt_reconnect_click() -> bool:
    """Return True when ``render_customized_bridge_luau`` exposes ``prompt_reconnect_click``."""
    try:
        mod = sys.modules.get("potato_rejoin.setup_wizard") or importlib.import_module(
            "potato_rejoin.setup_wizard"
        )
        fn = getattr(mod, "render_customized_bridge_luau", None)
        if not callable(fn):
            return False
        return "prompt_reconnect_click" in inspect.signature(fn).parameters
    except (TypeError, ValueError, ImportError):
        return False


def _call_deploy_lua_bridge(
    template_arg: Optional[Path],
    target_dirs: Sequence[str],
    *,
    prompt_reconnect_click: bool = False,
    **kwargs: Any,
) -> list[dict[str, Any]]:
    """Invoke ``deploy_lua_bridge`` with a safe fallback for optional ``prompt_reconnect_click``."""
    if prompt_reconnect_click and _bridge_supports_prompt_reconnect_click():
        try:
            return deploy_lua_bridge(
                template_arg,
                target_dirs,
                prompt_reconnect_click=True,
                **kwargs,
            )
        except (TypeError, ValueError) as exc:
            msg = str(exc)
            if "prompt_reconnect_click" not in msg and "ENABLE_PROMPT_RECONNECT_CLICK" not in msg:
                raise
    return deploy_lua_bridge(template_arg, target_dirs, **kwargs)


def _simple_deploy_bridge_auto(
    cli: Any,
    cfg: PotatoConfig,
    discovered: Sequence[Mapping[str, Any]],
    backend_inst: Optional[PrivilegeBackend],
    *,
    black_screen: bool = False,
    fps_cap: int = 0,
    low_gfx: Optional[bool] = None,
    prompt_reconnect_click: Optional[bool] = None,
    width: int = 44,
) -> None:
    acc_by_pkg: dict[str, AccountProfile] = {}
    for acc in cfg.accounts:
        pkg_key = (acc.package_name or "").strip()
        if not pkg_key:
            continue
        if pkg_key not in acc_by_pkg or acc.enabled:
            acc_by_pkg[pkg_key] = acc

    ordered_dirs: list[str] = []
    scoped_by_dir: dict[str, tuple[str, str]] = {}
    for entry in discovered:
        raw_ae = entry.get("autoexec")
        if not raw_ae:
            continue
        ae_dir = str(raw_ae).strip()
        if not ae_dir:
            continue
        if ae_dir not in ordered_dirs:
            ordered_dirs.append(ae_dir)
        if entry.get("scoped_storage") and entry.get("package_name"):
            pkg_name = str(entry["package_name"]).strip()
            matched_acc = acc_by_pkg.get(pkg_name)
            if matched_acc is not None:
                scoped_by_dir[ae_dir] = (matched_acc.id, pkg_name)

    if not ordered_dirs:
        _print(cli, _truncate_line("[INFO] Chưa thấy thư mục Autoexecute (mở Delta 1 lần rồi cài mục 5).", width))
        return

    shared_dirs = [d for d in ordered_dirs if d not in scoped_by_dir]
    scoped_targets = [
        (d, scoped_by_dir[d][0], scoped_by_dir[d][1])
        for d in ordered_dirs
        if d in scoped_by_dir
    ]

    eff_low_gfx = bool(getattr(cfg.optimizer, "lua_low_gfx", False)) if low_gfx is None else bool(low_gfx)
    if prompt_reconnect_click is None:
        eff_prompt_reconnect = bool(
            backend_inst is not None
            and not getattr(backend_inst, "can_force_stop", True)
            and getattr(backend_inst, "name", "") != BackendMode.MOCK.value
        )
    else:
        eff_prompt_reconnect = bool(prompt_reconnect_click)

    endpoint = _format_http_endpoint(cfg.server.host, cfg.server.port)
    source_luau = default_bridge_source_path()
    template_arg: Optional[Path] = source_luau if source_luau.is_file() else None
    common_opts: dict[str, Any] = {
        "backend": backend_inst,
        "also_write_lua_ext": True,
        "dry_run": False,
        "http_endpoint": endpoint,
        "auth_token": cfg.server.auth_token or "",
        "fps_cap": fps_cap,
        "black_screen": black_screen,
        "low_gfx": eff_low_gfx,
    }
    try:
        rows: list[dict[str, Any]] = []
        if shared_dirs:
            rows.extend(
                _call_deploy_lua_bridge(
                    template_arg,
                    shared_dirs,
                    prompt_reconnect_click=eff_prompt_reconnect,
                    **common_opts,
                )
            )
        for ae_dir, acc_id, pkg_name in scoped_targets:
            rows.extend(
                _call_deploy_lua_bridge(
                    template_arg,
                    [ae_dir],
                    prompt_reconnect_click=eff_prompt_reconnect,
                    account_id=acc_id,
                    package_hint=pkg_name,
                    **common_opts,
                )
            )
        ok_n = sum(1 for r in rows if r.get("ok"))
        if eff_low_gfx:
            suffix = " [Low-GFX, FPS=0]" if fps_cap == 0 else " [Low-GFX]"
            _print(cli, _truncate_line(f"[OK] Lua Bridge: {ok_n}/{len(rows)} file{suffix}", width))
        else:
            _print(cli, _truncate_line(f"[OK] Lua Bridge: {ok_n}/{len(rows)} file -> Autoexecute", width))
        for r in rows:
            if not r.get("ok"):
                _print(cli, _truncate_line(f"  [WARN] {r.get('path')}: {r.get('error') or 'failed'}", width))
    except Exception as exc:
        _print(cli, _truncate_line(f"[WARN] Bỏ qua Lua Bridge: {exc}", width))


def _simple_launch_watchdog(
    cli: Any,
    cfg: PotatoConfig,
    cfg_path: Path,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
    *,
    resolved_backend_name: Optional[str] = None,
) -> None:
    _warn_watchdog_config_readiness(
        cli,
        cfg,
        mode_hint="Dùng [5] Cookie & Lua Bridge nếu cần nạp cookie.",
    )
    _warn_shared_workspace_require_heartbeat(cli, cfg)
    adb_unavailable_on_termux = (
        cfg.backend_mode == BackendMode.ADB
        and _is_termux_shell_env()
        and shutil.which("adb") is None
    )
    eff_check_backend = default_backend
    if not eff_check_backend and cfg.backend_mode != BackendMode.AUTO and not adb_unavailable_on_termux:
        eff_check_backend = cfg.backend_mode.value

    run_mock = _resolve_should_run_mock(
        cli,
        eff_check_backend,
        default_serial,
        default_rish,
        default_mock or cfg.backend_mode == BackendMode.MOCK,
    )
    eff_backend = default_backend
    active_backend_name = (eff_backend or resolved_backend_name or cfg.backend_mode.value).strip().lower()
    detected_is_android = False
    if not run_mock and not eff_backend:
        if adb_unavailable_on_termux:
            resolved_b, _ = _resolve_menu_backend(
                cli,
                cfg,
                default_backend,
                default_serial,
                default_rish,
                default_mock,
                probe_env=True,
            )
            if resolved_b is not None:
                eff_backend = resolved_b.name
                active_backend_name = resolved_b.name.strip().lower()
                _print(cli, f"[INFO] Chuyển backend 'adb' -> '{eff_backend}' (Termux không có adb).")
        elif cfg.backend_mode == BackendMode.TERMUX_BASIC:
            resolved_b, _ = _resolve_menu_backend(
                cli,
                cfg,
                default_backend,
                default_serial,
                default_rish,
                default_mock,
                probe_env=True,
            )
            if resolved_b is not None:
                active_backend_name = resolved_b.name.strip().lower()
                if active_backend_name in (BackendMode.ROOT.value, BackendMode.SHIZUKU.value):
                    eff_backend = resolved_b.name
                    _print(cli, f"[INFO] Phát hiện '{eff_backend}' — tự nâng cấp từ 'termux_basic'.")
        elif active_backend_name == BackendMode.AUTO.value:
            detect_fn = getattr(cli, "detect_environment", None)
            if callable(detect_fn):
                try:
                    env_rep = detect_fn(
                        adb_serial=default_serial or cfg.adb_serial,
                        rish_path=default_rish or cfg.rish_path,
                        probe=True,
                    )
                    rec_name = str(getattr(env_rep, "recommended_mode", "") or "").strip().lower()
                    if rec_name:
                        active_backend_name = rec_name
                    detected_is_android = bool(getattr(env_rep, "is_android", False))
                except Exception:
                    pass

    is_android_env = (
        _is_termux_shell_env()
        or detected_is_android
        or (os.name != "nt" and Path("/system/build.prop").is_file())
    )
    if not run_mock and active_backend_name == BackendMode.TERMUX_BASIC.value and is_android_env:
        _print(
            cli,
            '[HINT] Android 10+: cấp cho Termux quyền "Hiển thị trên các ứng dụng khác" '
            "(Display over other apps) để tự mở lại tab từ nền.",
        )

    _run_watchdog_with_wakelock(
        cli,
        argparse.Namespace(
            config=str(cfg_path),
            check_method=None,
            mock=run_mock,
            once=False,
            no_tui=False,
            tui_style="shouko",
            no_dashboard=False,
            open_browser=False,
            backend=eff_backend,
            adb_serial=default_serial or cfg.adb_serial,
            rish_path=default_rish or cfg.rish_path,
        ),
        acquire_wakelock=bool(not run_mock and active_backend_name != BackendMode.MOCK.value),
    )


def _simple_one_step_setup_and_run(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
    *,
    initial_target: Optional[str] = None,
) -> None:
    """Minimalist 1-step wizard: auto-scan clones -> 1 target paste -> optional cookie/black-screen -> deploy & run."""
    width = get_responsive_menu_width(max_width=62, min_width=32)
    cfg_path = Path(default_cfg)
    existing_cfg: Optional[PotatoConfig] = None
    if cfg_path.is_file():
        try:
            existing_cfg = load_config(cfg_path)
        except (OSError, ValueError):
            existing_cfg = None

    prefixes = (
        list(existing_cfg.package_prefixes)
        if (existing_cfg is not None and existing_cfg.package_prefixes)
        else ["com.roblox", "zam.delt"]
    )
    for req_pref in ("com.roblox", "zam.delt"):
        if req_pref not in prefixes:
            prefixes.append(req_pref)

    create_backend_fn = getattr(cli, "create_backend", create_backend)
    backend_inst, backend_err = _resolve_menu_backend(
        cli,
        existing_cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
        probe_env=True,
    )
    use_mock_now = default_mock
    if backend_inst is None:
        _print(cli, _truncate_line(f"[INFO] {backend_err or 'Không thấy Root/Shizuku/ADB/Termux.'}", width))
        mock_ans = _prompt(cli, "Dùng chế độ mô phỏng (--mock)? (Y/n)", "y").strip().lower()
        if mock_ans not in ("", "y", "yes"):
            return
        try:
            backend_inst = create_backend_fn(BackendMode.MOCK)
            use_mock_now = True
        except (BackendUnavailableError, ValueError) as exc:
            print(f"Backend error: {exc}", file=sys.stderr)
            return

    can_root = bool(getattr(backend_inst, "can_access_appdata", False))
    try:
        packages = _list_roblox_and_clone_packages(backend_inst, prefixes=prefixes)
    except (OSError, BackendUnavailableError, RuntimeError) as exc:
        _print(cli, _truncate_line(f"[WARN] Quét app lỗi ({backend_inst.name}): {exc}", width))
        packages = []
    if not packages and existing_cfg is not None:
        packages = _sort_packages([a.package_name for a in existing_cfg.accounts])
    if not packages:
        _print(cli, _truncate_line("[WARN] Chưa thấy app Roblox/Delta (tạo mẫu com.roblox.client).", width))
        packages = ["com.roblox.client"]
    else:
        _print(cli, _truncate_line(f"[OK] Quét thấy {len(packages)} app ({backend_inst.name}):", width))
        for idx, pkg in enumerate(packages[:8], start=1):
            _print(cli, _truncate_line(f"  {idx}. {pkg} [{_classify_package(pkg)}]", width))
        if len(packages) > 8:
            _print(cli, _truncate_line(f"  ... (+{len(packages) - 8} app khác)", width))

    discovered = discover_executor_paths(backend=backend_inst, packages=packages)

    ref_acc = existing_cfg.accounts[0] if (existing_cfg and existing_cfg.accounts) else None
    if initial_target is not None and initial_target.strip():
        raw_target = initial_target.strip()
        _print(cli, _truncate_line(f"[AUTO] Link/ID: {raw_target}", width))
    else:
        default_target_hint = (
            str(ref_acc.place_id)
            if (ref_acc is not None and ref_acc.join_mode == JoinMode.PUBLIC and ref_acc.place_id > 0)
            else ("" if ref_acc is not None else str(_DEFAULT_PLACE_ID))
        )
        raw_target = _prompt(
            cli,
            "Dán PlaceId / Link VIP / Share Link",
            default_target_hint,
        )

    try:
        jmode, place_id, job_id, ps_code, share_code = _simple_parse_target_input(
            cli,
            raw_target,
            existing=ref_acc,
        )
    except ValueError as exc:
        print(f"Invalid target: {exc}", file=sys.stderr)
        return

    cookie_hint = "Enter=bỏ qua, 'auto'=lấy Root, file .txt, hoặc dán cookie" if can_root else "Enter=bỏ qua, file .txt, hoặc dán cookie"
    raw_cookie_in = _prompt_optional_with_eof(cli, f"Cookie ({cookie_hint})", "").strip()

    black_screen = False
    try:
        black_screen = _parse_bool_input(
            _prompt_optional_with_eof(cli, "Bật Black Screen giảm lag/nóng? (y/N)", "n"),
            default=False,
        )
    except ValueError:
        black_screen = False

    enable_ram_cleaner = True
    try:
        enable_ram_cleaner = _parse_bool_input(
            _prompt_optional_with_eof(
                cli,
                "Bat don RAM nhe (Low-GFX + Auto Trim, giu FPS)? (Y/n)",
                "y",
            ),
            default=True,
        )
    except ValueError:
        enable_ram_cleaner = (
            _is_ram_cleaner_active(existing_cfg.optimizer) if existing_cfg is not None else True
        )

    cookie_out_dir = cfg_path.resolve().parent / ".cookies"
    synced_by_pkg: dict[str, dict[str, Any]] = {}
    pasted_entries: list[dict[str, Optional[str]]] = []

    if raw_cookie_in:
        if raw_cookie_in.lower() == "auto":
            if not can_root:
                _print(cli, _truncate_line("[WARN] 'auto' cần Root; giữ cookie hiện có.", width))
            else:
                try:
                    effective_users_url = os.environ.get("POTATO_USERS_BASE_URL")
                    auth_client = (
                        AuthClient(base_url=effective_users_url)
                        if effective_users_url
                        else AuthClient()
                    )
                    sync_rows = sync_cookies_from_device_clones(
                        backend_inst,
                        packages,
                        auth_client=auth_client,
                        out_dir=cookie_out_dir,
                        verify_api=True,
                        include_raw=False,
                    )
                    guest_pkgs: list[str] = []
                    for row in sync_rows:
                        pkg_k = str(row.get("package_name") or "")
                        if row.get("ok") and pkg_k:
                            synced_by_pkg[pkg_k] = row
                        elif _is_guest_or_missing_cookie_extract(row) and pkg_k:
                            guest_pkgs.append(pkg_k)
                    _print(cli, _truncate_line(f"[OK] Lấy cookie Root: {len(synced_by_pkg)}/{len(packages)} app.", width))
                    if guest_pkgs:
                        _print_guest_clone_cookie_hint(cli, guest_pkgs, len(sync_rows))
                except (RootRequiredError, OSError, ValueError) as exc:
                    _print(cli, _truncate_line(f"[WARN] Không lấy được cookie Root: {exc}", width))
        else:
            handled_file, file_entries, loaded_p = _try_read_account_file_input(cli, raw_cookie_in)
            if handled_file:
                if loaded_p is not None:
                    pasted_entries.extend(file_entries)
                    _print(cli, _truncate_line(f"[OK] Đọc {len(file_entries)} cookie từ {loaded_p.name}.", width))
            else:
                try:
                    ck_tok, uname_hint = parse_account_entry_line(raw_cookie_in)
                    if validate_roblosecurity(ck_tok):
                        pasted_entries.append({"cookie": ck_tok, "username_hint": uname_hint})
                    else:
                        _print(cli, _truncate_line("[WARN] Cookie sai định dạng (bỏ qua).", width))
                except ValueError:
                    _print(cli, _truncate_line("[WARN] Cookie/TK:MK:CK không hợp lệ (bỏ qua).", width))

    existing_by_pkg: dict[str, AccountProfile] = {}
    if existing_cfg is not None:
        for acc in existing_cfg.accounts:
            if acc.package_name not in existing_by_pkg or acc.enabled:
                existing_by_pkg[acc.package_name] = acc

    multi_clone = len(packages) >= 3
    default_hb_timeout = 120.0 if multi_clone else 90.0
    used_ids: set[str] = set()
    new_accounts: list[AccountProfile] = []
    for idx, pkg in enumerate(packages):
        prev = existing_by_pkg.get(pkg)
        label = _classify_package(pkg)
        tag = "global" if label == "Global" else ("vng" if label == "VNG" else "clone")
        acc_id = prev.id if (prev is not None and prev.id not in used_ids) else _unique_account_id(f"acc-{tag}-{idx + 1}", used_ids)
        used_ids.add(acc_id)

        ws = _assign_workspace_for_package(pkg, discovered, idx) or (prev.executor_workspace if prev else None)
        uid = prev.user_id if prev else None
        uname = prev.username if prev else None
        cookie_ref = prev.cookie_env_or_ref if (prev and prev.cookie_env_or_ref) else f"env:ROBLOX_COOKIE_{idx + 1}"

        if pkg in synced_by_pkg:
            srow = synced_by_pkg[pkg]
            if srow.get("cookie_ref"):
                cookie_ref = str(srow["cookie_ref"])
            if srow.get("user_id") is not None:
                uid = srow["user_id"]
            if srow.get("username"):
                uname = srow["username"]
        elif idx < len(pasted_entries):
            ck_str = str(pasted_entries[idx]["cookie"])
            hint_name = pasted_entries[idx].get("username_hint")
            ck_file = cookie_out_dir / f"{acc_id}.cookie"
            try:
                _write_text_0600(ck_file, ck_str + "\n")
            except OSError as exc:
                _print(cli, _truncate_line(f"  [WARN] Lưu cookie {pkg}: {exc}", width))
            else:
                cookie_ref = f"file:{ck_file}"
                uid = None
                uname = str(hint_name) if hint_name else None
                if can_root:
                    try:
                        inject_cookie(pkg, ck_str, backend=backend_inst)
                    except Exception as exc:
                        _print(cli, _truncate_line(f"  [WARN] Inject {pkg}: {exc}", width))

        hb_timeout = (
            max(prev.heartbeat_timeout_sec, default_hb_timeout)
            if (prev is not None and multi_clone)
            else (prev.heartbeat_timeout_sec if prev is not None else default_hb_timeout)
        )
        new_accounts.append(
            AccountProfile(
                id=acc_id,
                name=prev.name if prev else str(uname or f"Account {idx + 1} ({label})"),
                package_name=pkg,
                enabled=True,
                user_id=uid,
                username=uname,
                place_id=place_id,
                join_mode=jmode,
                job_id=job_id,
                private_server_code=ps_code,
                share_code=share_code,
                launch_data=prev.launch_data if prev else None,
                executor_workspace=ws,
                cookie_env_or_ref=cookie_ref,
                backup_cookies_file=prev.backup_cookies_file if prev else None,
                check_interval_sec=prev.check_interval_sec if prev else 30.0,
                heartbeat_timeout_sec=hb_timeout,
                max_rejoins_per_hour=prev.max_rejoins_per_hour if prev else 12,
                require_heartbeat=False,
            )
        )

    explicit_backend = (default_backend or "").strip().lower()
    if use_mock_now or getattr(backend_inst, "name", "") == BackendMode.MOCK.value:
        cfg_backend = BackendMode.MOCK
    elif explicit_backend and explicit_backend != BackendMode.AUTO.value:
        try:
            cfg_backend = BackendMode(explicit_backend)
        except ValueError:
            cfg_backend = BackendMode.AUTO
    else:
        cfg_backend = BackendMode.AUTO

    opt_cfg = (
        existing_cfg.optimizer
        if existing_cfg is not None
        else OptimizerConfig(apply_on_start=False, wake_lock=True)
    )
    opt_cfg.wake_lock = True
    _apply_ram_cleaner_fields(
        opt_cfg,
        auto_ram_cleaner=enable_ram_cleaner,
        lua_low_gfx=enable_ram_cleaner,
        ram_trim_threshold_percent=float(
            getattr(opt_cfg, "ram_trim_threshold_percent", _RAM_CLEANER_DEFAULT_THRESHOLD)
        ),
        ram_trim_interval_sec=float(
            getattr(opt_cfg, "ram_trim_interval_sec", _RAM_CLEANER_DEFAULT_INTERVAL_SEC)
        ),
        max_account_ram_mb=int(getattr(opt_cfg, "max_account_ram_mb", 0)),
    )

    multi_clone_cfg = len(new_accounts) >= 3
    default_stagger = 12.0 if multi_clone_cfg else 5.0
    default_grace = 90.0 if multi_clone_cfg else 45.0
    launch_stagger = (
        max(existing_cfg.launch_stagger_sec, default_stagger)
        if (existing_cfg is not None and multi_clone_cfg)
        else (existing_cfg.launch_stagger_sec if existing_cfg is not None else default_stagger)
    )
    startup_grace = (
        max(existing_cfg.startup_grace_sec, default_grace)
        if (existing_cfg is not None and multi_clone_cfg)
        else (existing_cfg.startup_grace_sec if existing_cfg is not None else default_grace)
    )

    cfg = PotatoConfig(
        tool_name=existing_cfg.tool_name if existing_cfg else "Potato Rejoin",
        backend_mode=cfg_backend,
        adb_serial=default_serial or (existing_cfg.adb_serial if existing_cfg else None),
        rish_path=default_rish or (existing_cfg.rish_path if existing_cfg else None),
        poll_interval_sec=existing_cfg.poll_interval_sec if existing_cfg else 5.0,
        launch_stagger_sec=launch_stagger,
        check_foreground=existing_cfg.check_foreground if existing_cfg else True,
        startup_grace_sec=startup_grace,
        check_method=existing_cfg.check_method if existing_cfg else CheckMethod.HYBRID,
        package_prefixes=prefixes,
        freeform_multi_window=existing_cfg.freeform_multi_window if existing_cfg else False,
        auto_rotate_cookie=existing_cfg.auto_rotate_cookie if existing_cfg else True,
        auto_guard=existing_cfg.auto_guard if existing_cfg else False,
        run_duration_minutes=existing_cfg.run_duration_minutes if existing_cfg else None,
        enable_screen_check=existing_cfg.enable_screen_check if existing_cfg else False,
        screen_check_tap_reconnect=existing_cfg.screen_check_tap_reconnect if existing_cfg else False,
        accounts=new_accounts,
        optimizer=opt_cfg,
        server=existing_cfg.server if existing_cfg else ServerConfig(host="127.0.0.1", port=8787),
        webhook=existing_cfg.webhook if existing_cfg else WebhookConfig(),
        discord_bot=existing_cfg.discord_bot if existing_cfg else DiscordBotConfig(),
    )

    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is None:
        return
    _print(cli, _truncate_line(f"[OK] Đã lưu {len(cfg.accounts)} nick -> {saved.name} ({jmode.value})", width))

    _simple_deploy_bridge_auto(
        cli,
        cfg,
        discovered,
        backend_inst,
        black_screen=black_screen,
        fps_cap=0,
        low_gfx=bool(getattr(cfg.optimizer, "lua_low_gfx", False)),
        width=width,
    )
    if enable_ram_cleaner and not getattr(backend_inst, "can_force_stop", False):
        _print(
            cli,
            f"[INFO] Chế độ {backend_inst.name} (Non-Root): Lua Low-GFX vẫn chạy; Auto Trim RAM cần Root/Shizuku/ADB.",
        )

    start_ans = _prompt_optional_with_eof(cli, "Chạy Auto-Rejoin ngay? (Y/n)", "y").strip().lower()
    if start_ans in ("", "y", "yes"):
        _simple_launch_watchdog(
            cli,
            cfg,
            saved,
            default_backend,
            default_serial,
            default_rish,
            bool(use_mock_now or cfg.backend_mode == BackendMode.MOCK),
            resolved_backend_name=backend_inst.name,
        )


def _simple_start_watchdog(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    cfg_path = Path(default_cfg)
    if not cfg_path.is_file():
        go_setup = _prompt(cli, "Chưa có config.json. Cài nhanh 1 bước ngay? (Y/n)", "y").strip().lower()
        if go_setup in ("", "y", "yes"):
            _simple_one_step_setup_and_run(
                cli,
                default_cfg,
                default_backend,
                default_serial,
                default_rish,
                default_mock,
            )
        return
    cfg = _load_config_or_print(cli, str(cfg_path))
    if cfg is None:
        return
    if not cfg.accounts:
        go_setup = _prompt(cli, "Config chưa có nick nào. Cài nhanh 1 bước ngay? (Y/n)", "y").strip().lower()
        if go_setup in ("", "y", "yes"):
            _simple_one_step_setup_and_run(
                cli,
                default_cfg,
                default_backend,
                default_serial,
                default_rish,
                default_mock,
            )
        return
    _simple_launch_watchdog(cli, cfg, cfg_path, default_backend, default_serial, default_rish, default_mock)


def _simple_change_game_target(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    width = get_responsive_menu_width(max_width=62, min_width=32)
    cfg_path = Path(default_cfg)
    if not cfg_path.is_file():
        _print(cli, _truncate_line("[INFO] Chưa có config.json — chuyển sang [1] Cài 1 bước.", width))
        _simple_one_step_setup_and_run(cli, default_cfg, default_backend, default_serial, default_rish, default_mock)
        return
    cfg = _load_config_or_print(cli, str(cfg_path))
    if cfg is None or not cfg.accounts:
        _print(cli, _truncate_line("[INFO] Config chưa có nick nào. Hãy chạy mục [1].", width))
        return

    _print(cli, _truncate_line(f"Hiện tại: {_describe_account_target(cfg.accounts[0])} ({len(cfg.accounts)} nick)", width))
    raw_in = _prompt(cli, "Dán PlaceId / Link VIP / Share Link (trống=hủy)", "").strip()
    if not raw_in:
        return
    try:
        jmode, new_pid, new_job, new_ps, new_share = _simple_parse_target_input(
            cli,
            raw_in,
            existing=cfg.accounts[0],
        )
    except ValueError as exc:
        print(f"Invalid target: {exc}", file=sys.stderr)
        return

    for acc in cfg.accounts:
        acc.join_mode = jmode
        acc.place_id = new_pid
        acc.job_id = new_job
        acc.private_server_code = new_ps
        acc.share_code = new_share
    saved = _save_config_or_print(cli, cfg, str(cfg_path))
    if saved is not None:
        _print(cli, _truncate_line(f"[OK] Đã đổi {len(cfg.accounts)} nick -> {_describe_account_target(cfg.accounts[0])}", width))


def _simple_doctor(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    width = get_responsive_menu_width(max_width=62, min_width=32)
    detect_fn = getattr(cli, "detect_environment", None)
    report: Any = None
    if callable(detect_fn):
        try:
            report = detect_fn(adb_serial=default_serial, rish_path=default_rish, probe=True)
        except Exception as exc:
            _print(cli, _truncate_line(f"[WARN] Doctor probe error: {exc}", width))

    _print(cli, "")
    _print(cli, "=" * width)
    _print(cli, _truncate_line(f"  Potato Rejoin Doctor (v{getattr(cli, '__version__', '0.1.0')})", width))
    _print(cli, "=" * width)
    if report is not None:
        root_txt = "CO (uid=0)" if report.root_available else "KHONG"
        shiz_txt = "CO" if report.shizuku_available else "KHONG"
        adb_txt = "CO" if report.adb_available else "KHONG"
        _print(cli, _truncate_line(f"  Mode   : {report.recommended_mode}", width))
        _print(cli, _truncate_line(f"  Root   : {root_txt} ({report.binaries.get('su') or 'none'})", width))
        _print(cli, _truncate_line(f"  Shizuku: {shiz_txt} | ADB: {adb_txt}", width))
        if report.termux_playstore_warning:
            for wline in _wrap_warning_lines(str(report.termux_playstore_warning), width):
                _print(cli, wline)
        magisk_warn, _ = _resolve_magisk_probe(report, probed=True)
        if magisk_warn:
            for wline in _wrap_warning_lines(magisk_warn, width):
                _print(cli, wline)
        elif not report.root_available and (_has_no_su_program_note(report) or (report.is_termux and not report.has_su)):
            for wline in _wrap_warning_lines(_CLOUD_PHONE_ROOT_HINT, width):
                _print(cli, wline)

    cfg_loaded: Optional[PotatoConfig] = None
    if Path(default_cfg).is_file():
        try:
            cfg_loaded = load_config(default_cfg)
        except (OSError, ValueError):
            cfg_loaded = None

    backend_inst, _ = _resolve_menu_backend(
        cli,
        cfg_loaded,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
        probe_env=True,
    )
    if backend_inst is not None:
        prefixes = list(cfg_loaded.package_prefixes) if (cfg_loaded and cfg_loaded.package_prefixes) else ["com.roblox", "zam.delt"]
        try:
            pkgs = _list_roblox_and_clone_packages(backend_inst, prefixes=prefixes)
        except (OSError, BackendUnavailableError, RuntimeError) as exc:
            _print(cli, _truncate_line(f"  [WARN] Quét clones lỗi ({backend_inst.name}): {exc}", width))
            pkgs = []
        else:
            _print(cli, _truncate_line(f"  Clones : {len(pkgs)} app ({backend_inst.name})", width))
            for pkg in pkgs:
                _print(cli, _truncate_line(f"    - {pkg} [{_classify_package(pkg)}]", width))
        try:
            execs = discover_executor_paths(backend=backend_inst, packages=pkgs)
        except (OSError, BackendUnavailableError, RuntimeError) as exc:
            _print(cli, _truncate_line(f"  [WARN] Quét Autoexec lỗi: {exc}", width))
            execs = []
        autoexecs = list(dict.fromkeys(str(e["autoexec"]) for e in execs if e.get("autoexec")))
        if autoexecs:
            _print(cli, _truncate_line(f"  Autoexec: {len(autoexecs)} thư mục", width))
            for ae in autoexecs[:4]:
                _print(cli, _truncate_line(f"    - {ae}", width))
        else:
            _print(cli, _truncate_line("  Autoexec: (chưa thấy)", width))
    else:
        _print(cli, _truncate_line("  Clones : (chưa có backend live)", width))


def _simple_cookie_and_bridge_menu(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    width = get_responsive_menu_width(max_width=62, min_width=32)
    color_on = _menu_color_active()
    _print_menu_block(
        cli,
        "--- Cookie & Lua Bridge ---",
        [
            ("  1", "Tự lấy Cookie từ app Clone (Root)", _ANSI_GREEN, False),
            ("  2", "Dán Cookie / TK:MK:CK", _ANSI_CYAN, False),
            ("  3", "Nhập Cookie từ file .txt", _ANSI_CYAN, False),
            ("  4", "Cài Lua Bridge (FPS / BlackScreen)", _ANSI_YELLOW, False),
            ("  5", "Quản lý Cookie đầy đủ", _ANSI_CYAN, False),
            ("  0", "Quay lại", _ANSI_RED, False),
        ],
        use_color=color_on,
        max_width=width,
    )
    sub = _prompt(cli, "Chọn [0-5]", "0").strip().lower()
    if sub in ("0", ""):
        return
    if sub == "1":
        cli._cmd_sync_cookies(
            argparse.Namespace(
                config=default_cfg,
                backend=default_backend,
                mock=default_mock,
                adb_serial=default_serial,
                rish_path=default_rish,
                out_dir=None,
                no_verify=False,
                users_base_url=None,
                place_id=None,
            )
        )
        return
    if sub in ("2", "3"):
        cfg_path = Path(default_cfg)
        if not cfg_path.is_file():
            _print(cli, _truncate_line("[INFO] Chưa có config.json — chạy [1] Cài 1 bước trước.", width))
            return
        cfg = _load_config_or_print(cli, str(cfg_path))
        if cfg is None or not cfg.accounts:
            _print(cli, _truncate_line("[INFO] Config chưa có nick nào.", width))
            return
        prompt_lbl = "Đường dẫn file .txt" if sub == "3" else "Dán Cookie hoặc TK:MK:CK"
        raw_val = _prompt(cli, prompt_lbl, "").strip()
        if not raw_val:
            return
        entries: list[dict[str, Optional[str]]] = []
        handled, file_entries, loaded_p = _try_read_account_file_input(cli, raw_val)
        if handled:
            if loaded_p is None:
                return
            entries.extend(file_entries)
        else:
            try:
                tok, hint = parse_account_entry_line(raw_val)
                if not validate_roblosecurity(tok):
                    print("Invalid .ROBLOSECURITY cookie format.", file=sys.stderr)
                    return
                entries.append({"cookie": tok, "username_hint": hint})
            except ValueError as exc:
                print(f"Invalid cookie input: {exc}", file=sys.stderr)
                return
        ck_dir = cfg_path.resolve().parent / ".cookies"
        backend_inst, _ = _resolve_menu_backend(
            cli, cfg, default_backend, default_serial, default_rish, default_mock, probe_env=False
        )
        can_root = bool(backend_inst is not None and getattr(backend_inst, "can_access_appdata", False))
        applied = 0
        for idx, item in enumerate(entries):
            if idx >= len(cfg.accounts):
                break
            acc = cfg.accounts[idx]
            ck_str = str(item["cookie"])
            ck_file = ck_dir / f"{acc.id}.cookie"
            try:
                _write_text_0600(ck_file, ck_str + "\n")
            except OSError as exc:
                _print(cli, _truncate_line(f"  [WARN] Lưu cookie {acc.package_name}: {exc}", width))
                continue
            acc.cookie_env_or_ref = f"file:{ck_file}"
            acc.user_id = None
            hint_name = item.get("username_hint")
            acc.username = str(hint_name) if hint_name else None
            if can_root and backend_inst is not None:
                try:
                    inject_cookie(acc.package_name, ck_str, backend=backend_inst)
                except Exception as exc:
                    _print(cli, _truncate_line(f"  [WARN] Inject {acc.package_name}: {exc}", width))
            applied += 1
        if applied > 0 and _save_config_or_print(cli, cfg, str(cfg_path)) is not None:
            _print(cli, _truncate_line(f"[OK] Đã gắn {applied} cookie (0600).", width))
        return
    if sub == "4":
        _handle_deploy_bridge(cli, default_cfg, default_backend, default_serial, default_rish, default_mock)
        return
    if sub == "5":
        menu_cookie_manager(
            default_cfg, default_backend, default_serial, default_rish, default_mock, cli_mod=cli
        )
        return
    _print(cli, _truncate_line(f"Lựa chọn không hợp lệ: {sub!r}", width))


def _simple_background_menu(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    width = get_responsive_menu_width(max_width=62, min_width=32)
    color_on = _menu_color_active()
    boot_script = Path.home() / ".termux" / "boot" / "potato_rejoin.sh"
    boot_state = "ĐANG BẬT" if boot_script.is_file() else "ĐANG TẮT"
    log_path = Path.home() / ".potato_rejoin" / "logs" / "potato_rejoin.log"

    _print_menu_block(
        cli,
        "--- Treo nền 24/7 & Log ---",
        [
            ("  1", "Bắt đầu treo nền 24/7 (tmux/wakelock)", _ANSI_GREEN, False),
            ("  2", "Xem 30 dòng log cuối", _ANSI_CYAN, False),
            ("  3", "Dừng tiến trình treo nền (tmux)", _ANSI_YELLOW, False),
            ("  4", f"Termux:Boot tự chạy ({boot_state})", _ANSI_CYAN, False),
            ("  0", "Quay lại", _ANSI_RED, False),
        ],
        use_color=color_on,
        max_width=width,
    )
    sub = _prompt(cli, "Chọn [0-4]", "0").strip().lower()
    if sub in ("0", ""):
        return
    if sub == "1":
        if not Path(default_cfg).is_file():
            print(f"Config file not found: {default_cfg}", file=sys.stderr)
            return
        tmux_bin = shutil.which("tmux")
        if os.name != "nt" and tmux_bin:
            cfg_q = shlex.quote(str(Path(default_cfg).resolve()))
            log_q = shlex.quote(str(log_path))
            extra = " --mock" if default_mock else (f" --backend {shlex.quote(default_backend)}" if default_backend else "")
            if default_serial:
                extra += f" --adb-serial {shlex.quote(default_serial)}"
            if default_rish:
                extra += f" --rish-path {shlex.quote(default_rish)}"
            script_path = _find_start_potato_script()
            if script_path is not None and shutil.which("bash"):
                inner = (
                    f"bash {shlex.quote(str(script_path))} --config {cfg_q}"
                    f" --{extra} --no-tui"
                )
            else:
                launch_base = _detect_default_launch_command()
                if _is_termux_shell_env():
                    launch_base = _normalize_termux_launch_cmd(launch_base)
                run_cmd = f"{launch_base} run --config {cfg_q}{extra} --no-tui"
                inner = (
                    "if command -v termux-wake-lock >/dev/null 2>&1; then termux-wake-lock || true; fi; "
                    "trap 'if command -v termux-wake-unlock >/dev/null 2>&1; then termux-wake-unlock || true; fi; exit 0' INT TERM EXIT; "
                    "backoff=2; "
                    "while true; do "
                    "t0=$(date +%s 2>/dev/null || echo 0); "
                    f"{run_cmd} >> {log_q} 2>&1; rc=$?; "
                    '[ "$rc" -eq 0 ] && break; '
                    "t1=$(date +%s 2>/dev/null || echo 0); "
                    '[ $((t1 - t0)) -ge 120 ] && backoff=2; '
                    f'printf "[WARN] Watchdog exited rc=%s; restarting in %ss...\\n" "$rc" "$backoff" >> {log_q}; '
                    'sleep "$backoff"; '
                    'backoff=$((backoff * 2)); [ "$backoff" -gt 60 ] && backoff=60; '
                    "done"
                )
            res: Optional[subprocess.CompletedProcess[str]] = None
            try:
                log_path.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run([tmux_bin, "kill-session", "-t", "potato_rejoin"], capture_output=True, check=False)
                res = subprocess.run(
                    [tmux_bin, "new-session", "-d", "-s", "potato_rejoin", inner],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError as exc:
                _print(cli, _truncate_line(f"[WARN] tmux lỗi ({exc}), chuyển wake-lock loop.", width))
            if res is not None and res.returncode == 0:
                _print(cli, _truncate_line("[OK] Đang chạy nền tmux: potato_rejoin", width))
                _print(cli, _truncate_line("     Xem trực tiếp: tmux attach -t potato_rejoin", width))
                return
            if res is not None:
                _print(cli, _truncate_line("[WARN] tmux lỗi, chuyển wake-lock loop.", width))
        run_builtin_wakelock_loop(
            default_cfg,
            cli_mod=cli,
            mock=default_mock,
            backend=default_backend,
            adb_serial=default_serial,
            rish_path=default_rish,
        )
        return
    if sub == "2":
        lines = read_tail_log_lines(log_path, max_lines=30)
        if not lines:
            _print(cli, _truncate_line(f"Chưa có log: {log_path}", width))
            return
        _print(cli, _truncate_line(f"--- {len(lines)} dòng cuối ---", width))
        for line in lines:
            _print(cli, line)
        return
    if sub == "3":
        tmux_bin = shutil.which("tmux")
        if os.name != "nt" and tmux_bin:
            try:
                res = subprocess.run(
                    [tmux_bin, "kill-session", "-t", "potato_rejoin"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError as exc:
                _print(cli, _truncate_line(f"[WARN] Không gọi được tmux: {exc}", width))
                return
            if res.returncode == 0:
                _print(cli, _truncate_line("[OK] Đã dừng session tmux 'potato_rejoin'.", width))
            else:
                _print(cli, _truncate_line("[INFO] Không có session tmux 'potato_rejoin' đang chạy.", width))
        else:
            _print(cli, _truncate_line("[INFO] Không có tmux. Bấm Ctrl+C ở tab đang chạy để dừng.", width))
        return
    if sub == "4":
        if boot_script.is_file():
            try:
                boot_script.unlink()
                _print(cli, _truncate_line("[OK] Đã TẮT Termux:Boot (xóa script boot).", width))
            except OSError as exc:
                print(f"Failed removing boot script: {exc}", file=sys.stderr)
        else:
            try:
                res = install_termux_boot_script(
                    config_path=default_cfg,
                    backend_mode=default_backend,
                )
                _print(cli, _truncate_line(f"[OK] Đã BẬT Termux:Boot -> {Path(res['script_path']).name}", width))
            except (OSError, ValueError) as exc:
                print(f"Failed installing Termux:Boot script: {exc}", file=sys.stderr)
        return
    _print(cli, _truncate_line(f"Lựa chọn không hợp lệ: {sub!r}", width))


def _simple_ram_cleaner_action(
    cli: Any,
    default_cfg: str,
    default_backend: Optional[str],
    default_serial: Optional[str],
    default_rish: Optional[str],
    default_mock: bool,
) -> None:
    """Minimalist 1-key Auto RAM Cleaner & Lua Low-GFX toggle / one-shot trim (`FPS_CAP = 0`)."""
    width = get_responsive_menu_width(max_width=62, min_width=32)
    cfg_path = Path(default_cfg)
    if not cfg_path.is_file():
        _print(cli, _truncate_line("[INFO] Chưa có config.json — chạy [1] Cài 1 bước trước.", width))
        return
    cfg = _load_config_or_print(cli, str(cfg_path))
    if cfg is None:
        return

    opt = cfg.optimizer
    auto_on = bool(getattr(opt, "auto_ram_cleaner", False))
    low_gfx_on = bool(getattr(opt, "lua_low_gfx", False))
    cur_thr = float(getattr(opt, "ram_trim_threshold_percent", _RAM_CLEANER_DEFAULT_THRESHOLD))
    cur_iv = float(getattr(opt, "ram_trim_interval_sec", _RAM_CLEANER_DEFAULT_INTERVAL_SEC))
    cur_mb = int(getattr(opt, "max_account_ram_mb", 0))

    backend_inst, _ = _resolve_menu_backend(
        cli,
        cfg,
        default_backend,
        default_serial,
        default_rish,
        default_mock,
        probe_env=False,
    )
    is_non_root = (
        (backend_inst is not None and not getattr(backend_inst, "can_force_stop", False))
        or (backend_inst is None and cfg.backend_mode == BackendMode.TERMUX_BASIC)
    )
    mode_name = backend_inst.name if backend_inst is not None else cfg.backend_mode.value
    pkgs = [a.package_name for a in cfg.accounts if a.package_name]

    if not auto_on and not low_gfx_on:
        raw_mb = _prompt_optional_with_eof(
            cli,
            "Gioi han RAM moi tab MB [0 = tat, vd 1400]",
            "0",
        )
        try:
            max_mb = _parse_max_account_ram_mb(raw_mb, default=0)
        except ValueError as exc:
            print(f"Invalid max_account_ram_mb: {exc}", file=sys.stderr)
            return

        _apply_ram_cleaner_fields(
            opt,
            auto_ram_cleaner=True,
            lua_low_gfx=True,
            ram_trim_threshold_percent=_RAM_CLEANER_DEFAULT_THRESHOLD,
            ram_trim_interval_sec=_RAM_CLEANER_DEFAULT_INTERVAL_SEC,
            max_account_ram_mb=max_mb,
        )
        if _save_config_or_print(cli, cfg, str(cfg_path)) is None:
            return

        discovered = discover_executor_paths(backend=backend_inst, packages=pkgs or None)
        if any(d.get("autoexec") for d in discovered):
            _simple_deploy_bridge_auto(
                cli,
                cfg,
                discovered,
                backend_inst,
                black_screen=False,
                fps_cap=0,
                low_gfx=True,
                width=width,
            )
        else:
            _print(cli, _truncate_line("[INFO] Chưa thấy Autoexecute (mở Executor rồi cài mục 5).", width))

        mb_lbl = f"{max_mb}MB" if max_mb > 0 else "0 (tat)"
        _print(
            cli,
            f"[OK] Đã bật Dọn RAM (Low-GFX + Auto Trim 82%/15p, max={mb_lbl}) — FPS giữ nguyên (0).",
        )
        if is_non_root:
            _print(
                cli,
                f"[INFO] Chế độ {mode_name} (Non-Root): Lua Low-GFX vẫn chạy; Auto Trim RAM cần Root/Shizuku/ADB.",
            )
        return

    mb_lbl = f"{cur_mb}MB" if cur_mb > 0 else "tat"
    iv_min = max(1, round(cur_iv / 60.0))
    _print(
        cli,
        f"Dọn RAM: ON | Low-GFX={'ON' if low_gfx_on else 'OFF'} | "
        f"AutoTrim={'ON' if auto_on else 'OFF'} ({cur_thr:.0f}%/{iv_min}p) | "
        f"max={mb_lbl} | FPS giữ nguyên (0)",
    )
    _print_menu_block(
        cli,
        "--- Dọn RAM (Auto Cleaner & Low-GFX) ---",
        [
            ("  1", "Tắt Auto RAM Cleaner & Lua Low-GFX", _ANSI_YELLOW, False),
            ("  2", "Đổi ngưỡng max_ram_mb / Xả RAM ngay", _ANSI_CYAN, False),
            ("  0", "Quay lại", _ANSI_RED, False),
        ],
        use_color=_menu_color_active(),
        max_width=width,
    )
    sub = _prompt(cli, "Chọn [0-2]", "0").strip().lower()
    if sub in ("0", ""):
        return
    if sub == "1":
        _apply_ram_cleaner_fields(
            opt,
            auto_ram_cleaner=False,
            lua_low_gfx=False,
            ram_trim_threshold_percent=cur_thr,
            ram_trim_interval_sec=cur_iv,
            max_account_ram_mb=cur_mb,
        )
        if _save_config_or_print(cli, cfg, str(cfg_path)) is None:
            return
        discovered = discover_executor_paths(backend=backend_inst, packages=pkgs or None)
        if any(d.get("autoexec") for d in discovered):
            _simple_deploy_bridge_auto(
                cli,
                cfg,
                discovered,
                backend_inst,
                black_screen=False,
                fps_cap=0,
                low_gfx=False,
                width=width,
            )
        _print(cli, "[OK] Đã tắt Dọn RAM & Lua Low-GFX — FPS giữ nguyên (0).")
        return
    if sub == "2":
        raw_mb = _prompt_optional_with_eof(
            cli,
            f"max_account_ram_mb [0 = tat, vd 1400, Enter=giu {cur_mb}]",
            str(cur_mb),
        )
        try:
            new_mb = _parse_max_account_ram_mb(raw_mb, default=cur_mb)
        except ValueError as exc:
            print(f"Invalid max_account_ram_mb: {exc}", file=sys.stderr)
            return
        if new_mb != cur_mb:
            _apply_ram_cleaner_fields(
                opt,
                auto_ram_cleaner=auto_on,
                lua_low_gfx=low_gfx_on,
                ram_trim_threshold_percent=cur_thr,
                ram_trim_interval_sec=cur_iv,
                max_account_ram_mb=new_mb,
            )
            if _save_config_or_print(cli, cfg, str(cfg_path)) is None:
                return
            _print(cli, f"[OK] Đã lưu max_account_ram_mb={new_mb} (FPS giữ nguyên (0)).")
        try:
            trim_now = _parse_bool_input(
                _prompt_optional_with_eof(cli, "Xả RAM ngay bây giờ? (Y/n)", "y"),
                default=True,
            )
        except ValueError:
            trim_now = False
        if trim_now:
            if backend_inst is None:
                backend_inst, _ = _resolve_menu_backend(
                    cli,
                    cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                    probe_env=True,
                )
            _run_one_shot_ram_trim(cli, cfg, backend_inst, width)
        return
    _print(cli, _truncate_line(f"Lựa chọn không hợp lệ: {sub!r}", width))


def run_simple_menu(
    args_or_config: str | Path | argparse.Namespace = "config.json",
    *,
    config_path: Optional[str | Path] = None,
    backend: Optional[str] = None,
    adb_serial: Optional[str] = None,
    rish_path: Optional[str] = None,
    mock: Optional[bool] = None,
    cli_mod: Any = None,
) -> int:
    """Run the minimalist 6-option Simple Menu with 1-step paste-URL-and-go setup."""
    is_namespace = isinstance(args_or_config, argparse.Namespace)
    pending_target: Optional[str] = None
    if is_namespace:
        default_cfg = str(config_path or getattr(args_or_config, "config", None) or "config.json")
        default_mock = bool(
            mock
            if mock is not None
            else (
                getattr(args_or_config, "mock", False)
                or getattr(args_or_config, "top_mock", False)
            )
        )
        default_backend = backend if backend is not None else getattr(args_or_config, "backend", None)
        default_serial = adb_serial if adb_serial is not None else getattr(args_or_config, "adb_serial", None)
        default_rish = rish_path if rish_path is not None else getattr(args_or_config, "rish_path", None)
        raw_t = getattr(args_or_config, "target", None)
        if raw_t and str(raw_t).strip():
            pending_target = str(raw_t).strip()
    else:
        default_cfg = str(config_path if config_path is not None else args_or_config)
        default_mock = bool(mock) if mock is not None else False
        default_backend = backend
        default_serial = adb_serial
        default_rish = rish_path

    cli = _resolve_cli(cli_mod)
    if pending_target is not None:
        try:
            _simple_one_step_setup_and_run(
                cli,
                default_cfg,
                default_backend,
                default_serial,
                default_rish,
                default_mock,
                initial_target=pending_target,
            )
        except (EOFError, KeyboardInterrupt):
            _print(cli, "")
            _print(cli, "Đã thoát Potato Rejoin / Exited.")
        return 0

    env_cache: dict[str, Any] = {}
    cfg_cache: dict[str, Any] = {}

    while True:
        color_on = _menu_color_active()
        width = get_responsive_menu_width(max_width=62, min_width=32)
        env_report, magisk_warn, root_confirmed = _get_cached_menu_env(cli, env_cache)
        version = str(getattr(cli, "__version__", "0.1.0"))
        cfg_p = Path(default_cfg)
        cfg_obj, cfg_err = _load_config_for_header(cfg_p, cfg_cache)

        if default_mock:
            mode_lbl = "mock"
        elif default_backend:
            mode_lbl = default_backend
        elif cfg_obj is not None and cfg_obj.backend_mode != BackendMode.AUTO:
            mode_lbl = cfg_obj.backend_mode.value
        elif env_report is not None:
            rec = getattr(env_report, "recommended_mode", "auto")
            if root_confirmed and not getattr(env_report, "root_available", False):
                rec = BackendMode.ROOT.value
            mode_lbl = str(rec)
        else:
            mode_lbl = "auto"

        border = "=" * width
        title_line = _truncate_line(f" Potato Rejoin v{version} (Simple)", width)
        if cfg_obj is not None:
            en = sum(1 for a in cfg_obj.accounts if a.enabled)
            ram_tag = "RAM:ON" if _is_ram_cleaner_active(cfg_obj.optimizer) else "RAM:OFF"
            stat_raw = f" Mode: {mode_lbl} | {en}/{len(cfg_obj.accounts)} nick | {ram_tag}"
            if len(stat_raw) > width:
                stat_raw = f" {mode_lbl} | {en}/{len(cfg_obj.accounts)} | {ram_tag}"
            stat_line = _truncate_line(stat_raw, width)
        elif cfg_err is not None:
            stat_line = _truncate_line(f" Mode: {mode_lbl} | config loi JSON", width)
        else:
            stat_line = _truncate_line(f" Mode: {mode_lbl} | chua cai (bam 1)", width)

        _print(cli, "")
        if color_on:
            _print(cli, f"{_ANSI_CYAN}{border}{_ANSI_RESET}")
            _print(cli, f"{_ANSI_BOLD}{_ANSI_CYAN}{title_line}{_ANSI_RESET}")
            _print(cli, f"{_ANSI_DIM}{stat_line}{_ANSI_RESET}")
            _print(cli, f"{_ANSI_CYAN}{border}{_ANSI_RESET}")
        else:
            _print(cli, border)
            _print(cli, title_line)
            _print(cli, stat_line)
            _print(cli, border)

        if magisk_warn:
            for wline in _wrap_warning_lines(magisk_warn, width):
                _print(cli, f"{_ANSI_YELLOW}{wline}{_ANSI_RESET}" if color_on else wline)
        elif (
            env_report is not None
            and not getattr(env_report, "root_available", False)
            and not root_confirmed
            and _has_no_su_program_note(env_report)
        ):
            for wline in _wrap_warning_lines("Cloud Phone: bat 'R ROOT' + reboot de dung Root.", width):
                _print(cli, f"{_ANSI_YELLOW}{wline}{_ANSI_RESET}" if color_on else wline)

        _print_menu_block(
            cli,
            None,
            [
                ("1", "Cài 1 bước & Chạy ngay", _ANSI_GREEN, True),
                ("2", "Chạy Auto-Rejoin ngay", _ANSI_GREEN, False),
                ("3", "Đổi Game / Link VIP / Share", _ANSI_CYAN, False),
                ("4", "Kiểm tra hệ thống & Root (Doctor)", _ANSI_CYAN, False),
                ("5", "Cookie & Cài Lua Bridge", _ANSI_CYAN, False),
                ("6", "Treo nền 24/7 & Xem Log / Dừng", _ANSI_CYAN, False),
            ],
            use_color=color_on,
            max_width=width,
        )
        footer_text = "r. Dọn RAM | a. Đủ | s. Shouko | 0. Thoát"
        if len(footer_text) <= width:
            _print(cli, f"{_ANSI_DIM}{footer_text}{_ANSI_RESET}" if color_on else footer_text)
        else:
            for fline in (
                _truncate_line("r. Dọn RAM | a. Đủ | s. Shouko", width),
                _truncate_line("0. Thoát", width),
            ):
                _print(cli, f"{_ANSI_DIM}{fline}{_ANSI_RESET}" if color_on else fline)

        try:
            choice = _prompt(cli, "Chọn [1-6, r, a, s, 0] / dán link", "0")
        except (EOFError, KeyboardInterrupt):
            _print(cli, "")
            _print(cli, "Đã thoát Potato Rejoin / Exited.")
            return 0

        stripped = choice.strip()
        low = stripped.lower()
        if low in ("0", "quit", "exit"):
            _print(cli, "Tạm biệt / Goodbye!")
            return 0

        try:
            pasted_url: Optional[dict[str, Any]] = None
            try:
                pasted_url = _detect_url_target(cli, stripped)
            except ValueError as exc:
                print(f"Invalid URL: {exc}", file=sys.stderr)
                continue

            if pasted_url is not None:
                _simple_one_step_setup_and_run(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                    initial_target=stripped,
                )
                cfg_cache.clear()
                env_cache.clear()
            elif low == "1":
                _simple_one_step_setup_and_run(
                    cli, default_cfg, default_backend, default_serial, default_rish, default_mock
                )
                cfg_cache.clear()
                env_cache.clear()
            elif low == "2":
                _simple_start_watchdog(
                    cli, default_cfg, default_backend, default_serial, default_rish, default_mock
                )
                cfg_cache.clear()
            elif low == "3":
                _simple_change_game_target(
                    cli, default_cfg, default_backend, default_serial, default_rish, default_mock
                )
                cfg_cache.clear()
            elif low == "4":
                _simple_doctor(
                    cli, default_cfg, default_backend, default_serial, default_rish, default_mock
                )
                env_cache.clear()
            elif low == "5":
                _simple_cookie_and_bridge_menu(
                    cli, default_cfg, default_backend, default_serial, default_rish, default_mock
                )
                cfg_cache.clear()
            elif low == "6":
                _simple_background_menu(
                    cli, default_cfg, default_backend, default_serial, default_rish, default_mock
                )
            elif low in ("r", "ram"):
                _simple_ram_cleaner_action(
                    cli, default_cfg, default_backend, default_serial, default_rish, default_mock
                )
                cfg_cache.clear()
            elif low in ("a", "all", "full", "menu"):
                run_termux_menu(
                    argparse.Namespace(
                        config=default_cfg,
                        mock=default_mock,
                        backend=default_backend,
                        adb_serial=default_serial,
                        rish_path=default_rish,
                    ),
                    cli_mod=cli,
                )
                cfg_cache.clear()
                env_cache.clear()
            elif low in ("s", "shouko", "shk"):
                run_shouko_menu(
                    default_cfg,
                    backend=default_backend,
                    adb_serial=default_serial,
                    rish_path=default_rish,
                    mock=default_mock,
                    cli_mod=cli,
                )
                cfg_cache.clear()
                env_cache.clear()
            elif low in ("q", "quick", "wizard"):
                run_quick_setup_wizard(
                    default_cfg,
                    backend=default_backend,
                    adb_serial=default_serial,
                    rish_path=default_rish,
                    mock=default_mock,
                    cli_mod=cli,
                )
                cfg_cache.clear()
                env_cache.clear()
            elif low == "7":
                cli._menu_ios_links(default_cfg)
            else:
                _print(cli, _truncate_line(f"Lựa chọn không hợp lệ: {stripped!r}", width))
        except (EOFError, KeyboardInterrupt):
            _print(cli, "")
            _print(cli, "Đã thoát Potato Rejoin / Exited.")
            return 0


def run_termux_menu(args: argparse.Namespace, cli_mod: Any = None) -> int:
    """Run the interactive Termux & Desktop control menu loop (s, 1..12, q, 0)."""
    cli = _resolve_cli(cli_mod)
    default_cfg = str(getattr(args, "config", None) or "config.json")
    default_mock = bool(getattr(args, "mock", False) or getattr(args, "top_mock", False))
    default_backend = getattr(args, "backend", None)
    default_serial = getattr(args, "adb_serial", None)
    default_rish = getattr(args, "rish_path", None)
    env_cache: dict[str, Any] = {}
    cfg_cache: dict[str, Any] = {}

    while True:
        color_on = _menu_color_active()
        width = get_responsive_menu_width()
        env_report, magisk_warn, root_confirmed = _get_cached_menu_env(cli, env_cache)

        _print(cli, "")
        for header_line in build_menu_status_header(
            default_cfg,
            mock=default_mock,
            backend_override=default_backend,
            probe=False,
            cli_mod=cli,
            use_color=color_on,
            env_report=env_report,
            include_magisk_warning=True,
            magisk_warning=magisk_warn,
            width=width,
            root_confirmed=root_confirmed,
            config_cache=cfg_cache,
        ):
            _print(cli, header_line)
        _print_menu_block(
            cli,
            None,
            [
                ("  s", "Giao diện Shouko Rejoin [1..20] (Freeform/Logout/FixCookie/Prefix)", _ANSI_CYAN, True),
                (" 12", "Cài Nhanh Kiểu Shop [q] (TK:MK:CK -> Game -> SVV -> Chạy!)", _ANSI_YELLOW, True),
            ],
            use_color=color_on,
            max_width=width,
        )
        _print_menu_block(
            cli,
            None,
            [
                ("  1", "Tự động thiết lập (Auto-Setup)", _ANSI_CYAN, False),
                ("  2", "Triển khai Lua Bridge (Deploy Lua Bridge)", _ANSI_CYAN, False),
                ("  3", "Kiểm tra hệ thống & Quét gói (Doctor & Scan)", _ANSI_CYAN, False),
                ("  4", "Chạy Watchdog + Web Dashboard (Run Watchdog)", _ANSI_GREEN, True),
                ("  5", "Quản lý Cookie (Import/Check/Extract/Inject/Rotate)", _ANSI_CYAN, False),
                ("  6", "Tối ưu, FFlags & Screen-Check (Optimize/Display)", _ANSI_CYAN, False),
                ("  7", "Tạo link iOS Shortcuts (Generate iOS Links)", _ANSI_CYAN, False),
                ("  8", "Quản lý Tài khoản & Đổi Map/VIP (Accounts)", _ANSI_CYAN, False),
                ("  9", "Test RJ, ShareLink, Cài đặt & Shizuku (Tools)", _ANSI_CYAN, False),
                (" 10", "Cấu hình Discord Webhook & Bot 2 Chiều (Discord)", _ANSI_CYAN, False),
                (" 11", "Treo nền Termux 24/7, Xem Log & Phím tắt (24/7)", _ANSI_CYAN, False),
                ("  0", "Thoát (Exit)", _ANSI_RED, False),
            ],
            use_color=color_on,
            max_width=width,
        )

        try:
            choice = _prompt(cli, "Chọn chức năng / Choose [0-12, q, s, e=simple]", "0")
        except (EOFError, KeyboardInterrupt):
            _print(cli, "")
            _print(cli, "Đã thoát Potato Rejoin / Exited.")
            return 0

        low = choice.strip().lower()
        if low in ("0", "quit", "exit"):
            _print(cli, "Tạm biệt / Goodbye!")
            return 0

        try:
            if low in ("e", "ez", "simple"):
                run_simple_menu(
                    default_cfg,
                    backend=default_backend,
                    adb_serial=default_serial,
                    rish_path=default_rish,
                    mock=default_mock,
                    cli_mod=cli,
                )
                env_cache.clear()
                cfg_cache.clear()
            elif low in ("s", "shouko", "shk"):
                run_shouko_menu(
                    default_cfg,
                    backend=default_backend,
                    adb_serial=default_serial,
                    rish_path=default_rish,
                    mock=default_mock,
                    cli_mod=cli,
                )
                env_cache.clear()
                cfg_cache.clear()
            elif low in ("12", "q", "quick", "wizard"):
                run_quick_setup_wizard(
                    default_cfg,
                    backend=default_backend,
                    adb_serial=default_serial,
                    rish_path=default_rish,
                    mock=default_mock,
                    cli_mod=cli,
                )
                env_cache.clear()
            elif low == "1":
                _handle_auto_setup(cli, default_cfg, default_backend, default_serial, default_rish, default_mock)
                env_cache.clear()
            elif low == "2":
                _handle_deploy_bridge(cli, default_cfg, default_backend, default_serial, default_rish, default_mock)
            elif low == "3":
                _handle_doctor_and_scan(
                    cli,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                    default_cfg=default_cfg,
                )
                env_cache.clear()
            elif low == "4":
                _handle_run_watchdog(cli, default_cfg, default_backend, default_serial, default_rish, default_mock)
            elif low == "5":
                menu_cookie_manager(
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                    cli_mod=cli,
                )
            elif low == "6":
                menu_display_optimizer(
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                    cli_mod=cli,
                )
            elif low == "7":
                cli._menu_ios_links(default_cfg)
            elif low == "8":
                _menu_account_manager(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            elif low == "9":
                _menu_utilities_and_settings(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
                env_cache.clear()
                cfg_cache.clear()
            elif low == "10":
                _menu_discord_config(cli, default_cfg)
            elif low == "11":
                _menu_termux_background_and_shortcuts(
                    cli,
                    default_cfg,
                    default_backend,
                    default_serial,
                    default_rish,
                    default_mock,
                )
            else:
                _print(cli, f"Lựa chọn không hợp lệ / Invalid selection: {choice!r}")
        except (EOFError, KeyboardInterrupt):
            _print(cli, "")
            _print(cli, "Đã thoát Potato Rejoin / Exited.")
            return 0


__all__ = [
    "build_menu_status_header",
    "detect_magisk_permission_warning",
    "get_responsive_menu_width",
    "install_termux_boot_script",
    "install_termux_shortcut_and_alias",
    "menu_cookie_manager",
    "menu_discord_configurator",
    "menu_display_optimizer",
    "read_tail_log_lines",
    "run_builtin_wakelock_loop",
    "run_quick_setup_wizard",
    "run_shouko_menu",
    "run_simple_menu",
    "run_termux_menu",
    "setup_shizuku_pair_in_termux",
]
