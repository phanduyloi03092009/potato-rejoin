"""Android farm optimizations (`wm`, animation scales, cache trim, wakelocks) and allowlisted FFlags."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
import math
import os
import re
import secrets
import shlex
import shutil
from typing import Any, Optional

from .launcher import validate_package_name
from .models import OptimizerConfig

_WM_SIZE_RE = re.compile(r"^(\d{3,4})x(\d{3,4})$")
_TRIM_THRESHOLD_RE = re.compile(r"^\d+[KMG]?$")
_ANDROID_ID_RE = re.compile(r"\A[0-9a-fA-F]{16}\Z")
_AM_ERROR_LINE_RE = re.compile(
    r"(?:^|\n)\s*(?:Error:|Exception occurred|java\.lang\.[A-Za-z0-9_]*Exception|SecurityException:|Permission Denial|Can't find service:)",
    re.IGNORECASE,
)

TRIM_MEMORY_LEVELS: tuple[str, ...] = (
    "RUNNING_MODERATE",
    "RUNNING_LOW",
    "RUNNING_CRITICAL",
    "UI_HIDDEN",
    "BACKGROUND",
    "MODERATE",
    "COMPLETE",
)

ANIMATION_SCALE_KEYS: tuple[str, ...] = (
    "window_animation_scale",
    "transition_animation_scale",
    "animator_duration_scale",
)

# Verified Roblox Fast Flag Allowlist entries (DevForum #3966569 / Lution allowlist).
ALLOWLIST_SAFE_FFLAGS: frozenset[str] = frozenset(
    {
        "DFIntTextureQualityOverride",
        "FFlagDebugSkyGray",
        "FFlagDebugGraphicsPreferOpenGL",
        "FFlagDebugGraphicsPreferVulkan",
        "DFIntCSGLevelOfDetailSwitchingDistance",
    }
)

# Flags explicitly excluded because Roblox's client Fast Flag Allowlist ignores them
# in ClientAppSettings.json (and forcing blocked flags in memory triggers anti-tamper).
IGNORED_NON_ALLOWLIST_FFLAGS: dict[str, str] = {
    "DFIntTaskSchedulerTargetFps": (
        "Ignored by Roblox Fast Flag Allowlist (DevForum #3966569) in ClientAppSettings.json; "
        "use executor setfpscap() in Luau instead of forcing memory FFlags."
    ),
    "FFlagDisablePostFx": (
        "Excluded from strict allowlist preset; not guaranteed active across current mobile builds."
    ),
}

FFLAG_PRESETS: dict[str, dict[str, Any]] = {
    "potato_farm": {
        "DFIntTextureQualityOverride": 1,
        "FFlagDebugSkyGray": True,
        "FFlagDebugGraphicsPreferOpenGL": True,
        "DFIntCSGLevelOfDetailSwitchingDistance": 0,
    },
    "potato_vulkan": {
        "DFIntTextureQualityOverride": 1,
        "FFlagDebugSkyGray": True,
        "FFlagDebugGraphicsPreferVulkan": True,
        "DFIntCSGLevelOfDetailSwitchingDistance": 0,
    },
    "minimal": {
        "DFIntTextureQualityOverride": 1,
        "FFlagDebugSkyGray": True,
    },
}


@dataclass(slots=True)
class OptimizationStepResult:
    """Result of a single device optimization command."""

    step: str
    ok: bool
    detail: str = ""
    returncode: int = 0


@dataclass(slots=True)
class OptimizationReport:
    """Aggregate report returned by `apply_optimizer` and `restore_optimizer`."""

    steps: list[OptimizationStepResult] = field(default_factory=list)
    excluded_fflags: list[dict[str, str]] = field(default_factory=list)

    @property
    def all_ok(self) -> bool:
        return all(step.ok for step in self.steps)


def validate_wm_size(size: str) -> str:
    """Validate `WxH` display resolution string before invoking `wm size`."""
    if not isinstance(size, str):
        raise ValueError("wm_size must be a string like '540x960'")
    cleaned = size.strip().lower()
    m = _WM_SIZE_RE.match(cleaned)
    if not m:
        raise ValueError(f"Invalid wm_size {size!r}; expected '<width>x<height>' e.g. '540x960'")
    width, height = int(m.group(1)), int(m.group(2))
    if not (240 <= width <= 4320 and 240 <= height <= 4320):
        raise ValueError(f"wm_size dimensions out of safe bounds (240..4320): {size!r}")
    return f"{width}x{height}"


def validate_wm_density(density: int) -> int:
    """Validate Android DPI density before invoking `wm density`."""
    if isinstance(density, bool) or not isinstance(density, int):
        raise ValueError(f"wm_density must be an integer, got {density!r}")
    if not (120 <= density <= 640):
        raise ValueError(f"wm_density out of safe bounds (120..640): {density}")
    return density


def _step_ok(res: Any) -> bool:
    return not getattr(res, "timed_out", False) and getattr(res, "returncode", 1) == 0


def _step_detail(res: Any, fallback: str, *, ok: Optional[bool] = None) -> str:
    stderr = (getattr(res, "stderr", "") or "").strip()
    is_ok = _step_ok(res) if ok is None else ok
    if is_ok:
        return stderr or fallback
    stdout = (getattr(res, "stdout", "") or "").strip()
    return stderr or stdout or fallback


def _is_valid_allowlisted_fflag_value(name: str, value: Any) -> bool:
    if name.startswith("FFlag"):
        return isinstance(value, bool)
    if name.startswith("DFInt"):
        return isinstance(value, int) and not isinstance(value, bool)
    if isinstance(value, float):
        return math.isfinite(value)
    return isinstance(value, (bool, int, str))


_GRAPHICS_BACKEND_FLAGS = (
    "FFlagDebugGraphicsPreferOpenGL",
    "FFlagDebugGraphicsPreferVulkan",
)


def filter_allowlisted_fflags(
    flags: Mapping[str, Any],
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Keep only allowlist-safe FFlags with valid types and report excluded flags with reasons."""
    accepted: dict[str, Any] = {}
    excluded: list[dict[str, str]] = []
    active_gfx_flag: Optional[str] = None

    for key, value in flags.items():
        name = str(key).strip()
        if name not in ALLOWLIST_SAFE_FFLAGS:
            reason = IGNORED_NON_ALLOWLIST_FFLAGS.get(
                name,
                "Not in Potato Rejoin verified Fast Flag Allowlist; excluded to avoid ignored/unsafe config.",
            )
            excluded.append({"flag": name, "reason": reason})
            continue
        if not _is_valid_allowlisted_fflag_value(name, value):
            excluded.append(
                {
                    "flag": name,
                    "reason": f"Invalid value type for {name}: got {type(value).__name__} ({value!r}).",
                }
            )
            continue
        if name in _GRAPHICS_BACKEND_FLAGS and value is True:
            if active_gfx_flag is not None and active_gfx_flag != name:
                accepted.pop(active_gfx_flag, None)
                excluded.append(
                    {
                        "flag": active_gfx_flag,
                        "reason": f"Conflicting graphics backend flag overridden by {name}=True.",
                    }
                )
            active_gfx_flag = name
        elif name == active_gfx_flag and value is False:
            active_gfx_flag = None
        accepted[name] = value

    return accepted, excluded


def generate_allowlisted_fflags(
    preset: str = "potato_farm",
    overrides: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Return an allowlist-safe FFlag dictionary for `ClientAppSettings.json`.

    Explicitly excludes non-allowlisted flags such as `DFIntTaskSchedulerTargetFps`.
    """
    if preset not in FFLAG_PRESETS:
        raise ValueError(
            f"Unknown FFlag preset {preset!r}; choose from {sorted(FFLAG_PRESETS)}"
        )

    merged: dict[str, Any] = dict(FFLAG_PRESETS[preset])
    if overrides:
        safe_overrides, _ = filter_allowlisted_fflags(overrides)
        merged.update(safe_overrides)

    # Guarantee non-allowlisted flags never slip into generated output.
    safe_final, _ = filter_allowlisted_fflags(merged)
    return safe_final


def format_client_app_settings_json(flags: Mapping[str, Any]) -> str:
    """Serialize allowlist-safe FFlags to formatted JSON."""
    safe_flags, _ = filter_allowlisted_fflags(flags)
    return json.dumps(safe_flags, indent=2, sort_keys=True, allow_nan=False) + "\n"


def client_app_settings_paths(package_name: str = "com.roblox.client") -> dict[str, str]:
    """Return verified Android ClientAppSettings.json locations for Root and Shizuku/ADB."""
    pkg = validate_package_name(package_name)
    return {
        "root_appdata": f"/data/data/{pkg}/files/exe/ClientSettings/ClientAppSettings.json",
        "shared_tmp": "/data/local/tmp/ClientAppSettings.json",
    }


def set_display_size(backend: Any, wm_size: str):
    """Apply virtual display resolution via `wm size <W>x<H>`."""
    safe_size = validate_wm_size(wm_size)
    return backend.run_shell(f"wm size {safe_size}")


def set_display_density(backend: Any, wm_density: int):
    """Apply virtual display DPI via `wm density <dpi>`."""
    safe_density = validate_wm_density(wm_density)
    return backend.run_shell(f"wm density {safe_density}")


def restore_display(backend: Any) -> list[Any]:
    """Reset `wm size` and `wm density` back to device hardware defaults."""
    return [
        backend.run_shell("wm size reset"),
        backend.run_shell("wm density reset"),
    ]


def set_animation_scales(backend: Any, scale: float = 0.0) -> list[Any]:
    """Set Android global animation scale keys (`window`, `transition`, `animator`)."""
    if (
        isinstance(scale, bool)
        or not isinstance(scale, (int, float))
        or not math.isfinite(scale)
        or scale < 0
        or scale > 10
    ):
        raise ValueError(f"Animation scale must be a finite number within 0..10, got {scale!r}")
    scale_str = "0" if scale == 0 else str(scale)
    results = []
    for key in ANIMATION_SCALE_KEYS:
        results.append(backend.run_shell(f"settings put global {key} {scale_str}"))
    return results


def disable_animations(backend: Any) -> list[Any]:
    """Disable system window/transition/animator scales (`0`) for faster tab switching."""
    return set_animation_scales(backend, 0)


def restore_animations(backend: Any) -> list[Any]:
    """Restore system window/transition/animator scales to `1`."""
    return set_animation_scales(backend, 1)


def kill_background_processes(backend: Any):
    """Safely evict background/cached Android apps via `am kill-all`."""
    return backend.run_shell("am kill-all")


def _validate_trim_memory_level(level: str) -> str:
    if not isinstance(level, str):
        raise ValueError(
            f"Invalid trim memory level {level!r}; expected one of {TRIM_MEMORY_LEVELS}"
        )
    cleaned = level.strip().upper()
    if cleaned not in TRIM_MEMORY_LEVELS:
        raise ValueError(
            f"Invalid trim memory level {level!r}; expected one of {TRIM_MEMORY_LEVELS}"
        )
    return cleaned


def _has_am_error_output(res: Any) -> bool:
    stderr = (getattr(res, "stderr", "") or "").strip()
    stdout = (getattr(res, "stdout", "") or "").strip()
    combined = f"{stderr}\n{stdout}" if (stderr and stdout) else (stderr or stdout)
    return bool(combined and _AM_ERROR_LINE_RE.search(combined))


def send_trim_memory(
    backend: Any,
    package_name: str,
    level: str = "RUNNING_CRITICAL",
) -> OptimizationStepResult:
    """Ask Android ActivityManager to trim memory for *package_name* via `am send-trim-memory`."""
    pkg = validate_package_name(package_name)
    safe_level = _validate_trim_memory_level(level)
    step_name = f"trim_memory:{pkg}"
    if not getattr(backend, "can_force_stop", False):
        return OptimizationStepResult(
            step=step_name,
            ok=False,
            detail="requires Root/Shizuku/ADB",
            returncode=1,
        )
    wire_level = "HIDDEN" if safe_level == "UI_HIDDEN" else safe_level
    cmd = f"am send-trim-memory {pkg} {wire_level}"
    res = backend.run_shell(cmd)
    base_ok = _step_ok(res)
    ok = base_ok and not _has_am_error_output(res)
    rc = getattr(res, "returncode", 1) if not base_ok else (0 if ok else 1)
    fallback = (
        f"{cmd} timed out"
        if getattr(res, "timed_out", False)
        else (cmd if ok else f"{cmd} failed")
    )
    return OptimizationStepResult(
        step=step_name,
        ok=ok,
        detail=_step_detail(res, fallback, ok=ok),
        returncode=rc,
    )


def trim_running_packages_memory(
    backend: Any,
    package_names: Sequence[str],
    *,
    level: str = "RUNNING_CRITICAL",
    kill_background: bool = True,
) -> list[OptimizationStepResult]:
    """Trim memory for each unique valid package, then optionally call `am kill-all` once."""
    if isinstance(package_names, (str, bytes, bytearray)):
        raise TypeError("package_names must be a sequence of package names, not a bare string")
    safe_level = _validate_trim_memory_level(level)

    unique_pkgs: list[str] = []
    seen: set[str] = set()
    for raw_pkg in package_names:
        if raw_pkg is None or (isinstance(raw_pkg, str) and not raw_pkg.strip()):
            continue
        pkg = validate_package_name(raw_pkg)
        if pkg not in seen:
            seen.add(pkg)
            unique_pkgs.append(pkg)

    results: list[OptimizationStepResult] = [
        send_trim_memory(backend, pkg, level=safe_level) for pkg in unique_pkgs
    ]

    if kill_background:
        if not getattr(backend, "can_force_stop", False):
            results.append(
                OptimizationStepResult(
                    step="kill_background",
                    ok=False,
                    detail="requires Root/Shizuku/ADB",
                    returncode=1,
                )
            )
        else:
            kb_res = kill_background_processes(backend)
            kb_base_ok = _step_ok(kb_res)
            kb_ok = kb_base_ok and not _has_am_error_output(kb_res)
            kb_rc = getattr(kb_res, "returncode", 1) if not kb_base_ok else (0 if kb_ok else 1)
            kb_fallback = (
                "am kill-all timed out"
                if getattr(kb_res, "timed_out", False)
                else ("am kill-all" if kb_ok else "am kill-all failed")
            )
            results.append(
                OptimizationStepResult(
                    step="kill_background",
                    ok=kb_ok,
                    detail=_step_detail(kb_res, kb_fallback, ok=kb_ok),
                    returncode=kb_rc,
                )
            )
    return results


def trim_caches(backend: Any, threshold: str = "9999999999"):
    """Trigger Android PackageManager cache trimming (`pm trim-caches <bytes>`)."""
    if not isinstance(threshold, str):
        raise ValueError(f"Invalid trim_caches threshold: {threshold!r}")
    cleaned = threshold.strip().upper()
    if not _TRIM_THRESHOLD_RE.match(cleaned):
        raise ValueError(f"Invalid trim_caches threshold: {threshold!r}")
    return backend.run_shell(f"pm trim-caches {cleaned}")


def clean_package_cache(backend: Any, package_name: str) -> OptimizationStepResult:
    """Safely clear Android app caches for `package_name` without touching WebView or prefs.

    On Root (`can_access_appdata`), clears `/data/data/<pkg>/cache` and
    `/data/data/<pkg>/code_cache` contents only (never touching `app_webview` or `shared_prefs`).
    Uses `find -mindepth 1 -exec rm -rf {} +` when available to include dotfiles and avoid
    `ARG_MAX`, falling back to `rm -rf <cache>/* <code_cache>/*`.
    On Shizuku/ADB (`can_force_stop`), falls back to `pm trim-caches`.
    """
    pkg = validate_package_name(package_name)
    if getattr(backend, "can_access_appdata", False):
        cache_dir = f"/data/data/{pkg}/cache"
        code_cache_dir = f"/data/data/{pkg}/code_cache"
        q_cache = shlex.quote(cache_dir)
        q_code_cache = shlex.quote(code_cache_dir)
        res = backend.run_shell(
            f"if command -v find >/dev/null 2>&1; then "
            f"find {q_cache} {q_code_cache} -mindepth 1 -maxdepth 1 -exec rm -rf {{}} + 2>/dev/null "
            f"|| rm -rf {q_cache}/* {q_code_cache}/*; "
            f"else rm -rf {q_cache}/* {q_code_cache}/*; fi"
        )
        ok = _step_ok(res)
        return OptimizationStepResult(
            step=f"clean_cache:{pkg}",
            ok=ok,
            detail=_step_detail(res, f"cleared {cache_dir}/* and {code_cache_dir}/*", ok=ok),
            returncode=res.returncode,
        )

    if getattr(backend, "can_force_stop", False):
        res = trim_caches(backend)
        ok = _step_ok(res)
        return OptimizationStepResult(
            step=f"clean_cache:{pkg}",
            ok=ok,
            detail=_step_detail(res, "pm trim-caches 9999999999", ok=ok),
            returncode=res.returncode,
        )

    return OptimizationStepResult(
        step=f"clean_cache:{pkg}",
        ok=False,
        detail="Backend lacks Root/Shizuku/ADB privileges to clear or trim package caches",
        returncode=1,
    )


def _is_local_termux_env() -> bool:
    """Return True when the current Python process appears to run inside Termux."""
    prefix = os.environ.get("PREFIX") or ""
    return bool(
        os.environ.get("TERMUX_VERSION")
        or os.environ.get("TERMUX_APP__PACKAGE_NAME")
        or os.environ.get("TERMUX_APP__APK_RELEASE")
        or os.environ.get("TERMUX_APK_RELEASE")
        or "com.termux" in prefix
        or os.path.isdir("/data/data/com.termux/files/usr")
    )


def _find_local_termux_bin(cmd_name: str) -> Optional[str]:
    found = shutil.which(cmd_name)
    if found:
        return found
    candidates: list[str] = []
    prefix = (os.environ.get("PREFIX") or "").strip()
    if prefix:
        candidates.append(os.path.join(prefix, "bin", cmd_name))
    candidates.append(f"/data/data/com.termux/files/usr/bin/{cmd_name}")
    for cand in candidates:
        try:
            if os.path.isfile(cand):
                return cand
        except OSError:
            continue
    return None


def _run_termux_wakelock_cmd(backend: Any, cmd_name: str):
    """Run `termux-wake-lock`/`termux-wake-unlock` directly under Termux UID when local.

    Preserves `backend.run_shell(...)` for `MockBackend`, remote PC `AdbBackend` (non-Termux),
    and custom test doubles, falling back to `backend.run_shell` if missing.
    """
    from .backends import AdbBackend, RootBackend, ShizukuBackend, TermuxNonRootBackend, _exec_argv

    if (
        isinstance(backend, (AdbBackend, RootBackend, ShizukuBackend, TermuxNonRootBackend))
        and _is_local_termux_env()
    ):
        local_bin = _find_local_termux_bin(cmd_name)
        if local_bin:
            res = _exec_argv([local_bin], timeout=10.0)
            if res.returncode not in (126, 127):
                return res
    return backend.run_shell(cmd_name)


def acquire_wake_lock(backend: Any):
    """Acquire Termux partial CPU wake lock (`termux-wake-lock`) if supported."""
    return _run_termux_wakelock_cmd(backend, "termux-wake-lock")


def release_wake_lock(backend: Any):
    """Release Termux partial CPU wake lock (`termux-wake-unlock`) if supported."""
    return _run_termux_wakelock_cmd(backend, "termux-wake-unlock")


def set_freeform_multi_window(
    backend: Any,
    enabled: bool = True,
    *,
    dry_run: bool = False,
) -> OptimizationStepResult:
    """Toggle Android global Freeform multi-window settings (`enable_freeform_support`, `force_resizable_activities`)."""
    if not isinstance(enabled, bool):
        raise ValueError(f"enabled must be a bool, got {enabled!r}")
    val = "1" if enabled else "0"

    if dry_run:
        return OptimizationStepResult(
            step="freeform_multi_window",
            ok=True,
            detail=f"dry_run: enable_freeform_support={val}, force_resizable_activities={val}",
            returncode=0,
        )

    if backend is None:
        return OptimizationStepResult(
            step="freeform_multi_window",
            ok=False,
            detail="No backend provided",
            returncode=1,
        )

    cmds = (
        f"settings put global enable_freeform_support {val}",
        f"settings put global force_resizable_activities {val}",
    )
    results = [backend.run_shell(cmd) for cmd in cmds]
    failed = [r for r in results if not _step_ok(r) or _has_am_error_output(r)]
    if failed:
        first = failed[0]
        base_ok = _step_ok(first)
        rc = getattr(first, "returncode", 1) if not base_ok else 1
        return OptimizationStepResult(
            step="freeform_multi_window",
            ok=False,
            detail=_step_detail(first, f"failed setting freeform={val}", ok=False),
            returncode=rc,
        )

    return OptimizationStepResult(
        step="freeform_multi_window",
        ok=True,
        detail=f"enable_freeform_support={val}, force_resizable_activities={val}",
        returncode=0,
    )


def get_android_id(backend: Any) -> Optional[str]:
    """Read Android `settings get secure android_id`, returning validated 16-hex or None."""
    if backend is None:
        return None
    res = backend.run_shell("settings get secure android_id")
    if getattr(res, "timed_out", False) or res.returncode != 0:
        return None
    raw = (res.stdout or "").strip()
    if not raw:
        return None
    first_line = raw.splitlines()[0].strip()
    if not _ANDROID_ID_RE.fullmatch(first_line):
        return None
    return first_line


def set_android_id(
    backend: Any,
    new_id: Optional[str] = None,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Validate/generate a 16-hex `android_id`, apply via `settings put secure android_id`, and verify readback."""
    if new_id is None:
        target_id = secrets.token_hex(8)
    else:
        if not isinstance(new_id, str):
            raise ValueError("new_id must be a 16-character hexadecimal string")
        if not _ANDROID_ID_RE.fullmatch(new_id):
            raise ValueError(
                f"Invalid android_id {new_id!r}; expected 16 hex characters [0-9a-fA-F]{{16}}"
            )
        target_id = new_id

    old_id = get_android_id(backend) if backend is not None else None

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "old_id": old_id,
            "new_id": target_id,
            "readback_id": None,
            "verified": False,
            "written": False,
            "returncode": 0,
            "detail": f"dry_run: settings put secure android_id {target_id}",
        }

    if backend is None:
        return {
            "ok": False,
            "dry_run": False,
            "old_id": None,
            "new_id": target_id,
            "readback_id": None,
            "verified": False,
            "written": False,
            "returncode": 1,
            "detail": "No backend provided",
        }

    put_res = backend.run_shell(f"settings put secure android_id {shlex.quote(target_id)}")
    if getattr(put_res, "timed_out", False) or put_res.returncode != 0:
        return {
            "ok": False,
            "dry_run": False,
            "old_id": old_id,
            "new_id": target_id,
            "readback_id": None,
            "verified": False,
            "written": False,
            "returncode": put_res.returncode,
            "detail": (
                put_res.stderr.strip()
                or put_res.stdout.strip()
                or "settings put secure android_id failed"
            ),
        }

    readback_id = get_android_id(backend)
    verified = bool(readback_id is not None and readback_id.lower() == target_id.lower())
    return {
        "ok": verified,
        "dry_run": False,
        "old_id": old_id,
        "new_id": target_id,
        "readback_id": readback_id,
        "verified": verified,
        "written": True,
        "returncode": 0 if verified else 1,
        "detail": (
            f"android_id updated ({old_id or 'unset'} -> {readback_id})"
            if verified
            else f"readback mismatch: expected {target_id}, got {readback_id!r}"
        ),
    }


def deploy_allowlisted_fflags(
    backend: Any,
    flags: Mapping[str, Any],
    *,
    package_names: Optional[Sequence[str]] = None,
) -> tuple[list[OptimizationStepResult], list[dict[str, str]]]:
    """Write allowlist-safe `ClientAppSettings.json` via Root appdata or `/data/local/tmp`."""
    if isinstance(package_names, (str, bytes, bytearray)):
        raise TypeError("package_names must be a sequence of package names, not a bare string")

    safe_flags, excluded = filter_allowlisted_fflags(flags)
    if not safe_flags:
        return [], excluded

    payload_json = json.dumps(safe_flags, indent=2, sort_keys=True, allow_nan=False) + "\n"
    q_payload = shlex.quote(payload_json)
    steps: list[OptimizationStepResult] = []

    if getattr(backend, "can_access_appdata", False) and package_names:
        for pkg in package_names:
            target = client_app_settings_paths(pkg)["root_appdata"]
            safe_pkg = validate_package_name(pkg)
            parent = target.rsplit("/", 1)[0]
            exe_dir = parent.rsplit("/", 1)[0]
            app_dir = f"/data/data/{safe_pkg}"
            q_exe = shlex.quote(exe_dir)
            q_parent = shlex.quote(parent)
            q_target = shlex.quote(target)
            q_app = shlex.quote(app_dir)
            cmd = (
                f"mkdir -p {q_parent} && printf '%s' {q_payload} > {q_target} "
                f"&& chmod 755 {q_exe} {q_parent} && chmod 644 {q_target}; "
                f"rc=$?; if [ \"$rc\" = 0 ]; then "
                f"_owner=$(stat -c '%u:%g' {q_app} 2>/dev/null || true); "
                f"[ -n \"$_owner\" ] && chown \"$_owner\" {q_exe} {q_parent} {q_target} 2>/dev/null || true; "
                f"command -v restorecon >/dev/null 2>&1 && restorecon {q_exe} {q_parent} {q_target} 2>/dev/null || true; "
                f"fi; exit $rc"
            )
            res = backend.run_shell(cmd)
            ok = _step_ok(res)
            steps.append(
                OptimizationStepResult(
                    step=f"fflags:{safe_pkg}",
                    ok=ok,
                    detail=_step_detail(res, target, ok=ok),
                    returncode=res.returncode,
                )
            )
    elif getattr(backend, "can_force_stop", False):
        target = "/data/local/tmp/ClientAppSettings.json"
        q_target = shlex.quote(target)
        res = backend.run_shell(f"printf '%s' {q_payload} > {q_target} && chmod 644 {q_target}")
        ok = _step_ok(res)
        steps.append(
            OptimizationStepResult(
                step="fflags:data_local_tmp",
                ok=ok,
                detail=_step_detail(res, target, ok=ok),
                returncode=res.returncode,
            )
        )
    else:
        steps.append(
            OptimizationStepResult(
                step="fflags:skip",
                ok=False,
                detail="Backend lacks Root/Shizuku/ADB privileges to write ClientAppSettings.json",
                returncode=1,
            )
        )

    return steps, excluded


def apply_optimizer(
    backend: Any,
    config: OptimizerConfig,
    *,
    package_names: Optional[Sequence[str]] = None,
) -> OptimizationReport:
    """Apply configured Android farm optimizations (`wm`, animations, cache trim, wakelock, FFlags)."""
    report = OptimizationReport()

    if config.wm_size:
        res = set_display_size(backend, config.wm_size)
        ok = _step_ok(res)
        report.steps.append(
            OptimizationStepResult(
                step="wm_size",
                ok=ok,
                detail=_step_detail(res, config.wm_size, ok=ok),
                returncode=res.returncode,
            )
        )

    if config.wm_density is not None:
        res = set_display_density(backend, config.wm_density)
        ok = _step_ok(res)
        report.steps.append(
            OptimizationStepResult(
                step="wm_density",
                ok=ok,
                detail=_step_detail(res, str(config.wm_density), ok=ok),
                returncode=res.returncode,
            )
        )

    if config.disable_animations:
        anim_results = disable_animations(backend)
        failed = [r for r in anim_results if not _step_ok(r)]
        report.steps.append(
            OptimizationStepResult(
                step="disable_animations",
                ok=(len(failed) == 0),
                detail=_step_detail(failed[0], "disable_animations failed", ok=False)
                if failed
                else "animation scales -> 0",
                returncode=failed[0].returncode if failed else 0,
            )
        )

    if config.trim_caches:
        res = trim_caches(backend)
        ok = _step_ok(res)
        report.steps.append(
            OptimizationStepResult(
                step="trim_caches",
                ok=ok,
                detail=_step_detail(res, "pm trim-caches", ok=ok),
                returncode=res.returncode,
            )
        )

    if config.wake_lock:
        res = acquire_wake_lock(backend)
        ok = _step_ok(res)
        report.steps.append(
            OptimizationStepResult(
                step="wake_lock",
                ok=ok,
                detail=_step_detail(res, "termux-wake-lock", ok=ok),
                returncode=res.returncode,
            )
        )

    if config.fflags_allowlist_safe:
        fflag_steps, excluded = deploy_allowlisted_fflags(
            backend,
            config.fflags_allowlist_safe,
            package_names=package_names,
        )
        report.steps.extend(fflag_steps)
        report.excluded_fflags.extend(excluded)

    return report


def restore_optimizer(
    backend: Any,
    config: Optional[OptimizerConfig] = None,
    *,
    restore_anim: bool = False,
    force_display: bool = False,
) -> OptimizationReport:
    """Restore Android display defaults and release wake locks on shutdown."""
    report = OptimizationReport()

    if config is None or force_display:
        disp_results = restore_display(backend)
        disp_detail = "wm size/density reset"
    else:
        reset_size = bool(config.wm_size)
        reset_density = config.wm_density is not None
        if reset_size and reset_density:
            disp_results = restore_display(backend)
            disp_detail = "wm size/density reset"
        elif reset_size:
            disp_results = [backend.run_shell("wm size reset")]
            disp_detail = "wm size reset"
        elif reset_density:
            disp_results = [backend.run_shell("wm density reset")]
            disp_detail = "wm density reset"
        else:
            disp_results = []
            disp_detail = ""

    if disp_results:
        disp_failed = [r for r in disp_results if not _step_ok(r)]
        report.steps.append(
            OptimizationStepResult(
                step="restore_display",
                ok=(len(disp_failed) == 0),
                detail=_step_detail(disp_failed[0], f"{disp_detail} failed", ok=False)
                if disp_failed
                else disp_detail,
                returncode=disp_failed[0].returncode if disp_failed else 0,
            )
        )

    if restore_anim or (config is not None and config.disable_animations):
        anim_results = restore_animations(backend)
        anim_failed = [r for r in anim_results if not _step_ok(r)]
        report.steps.append(
            OptimizationStepResult(
                step="restore_animations",
                ok=(len(anim_failed) == 0),
                detail=_step_detail(anim_failed[0], "restore_animations failed", ok=False)
                if anim_failed
                else "animation scales -> 1",
                returncode=anim_failed[0].returncode if anim_failed else 0,
            )
        )

    if config is None or config.wake_lock:
        res = release_wake_lock(backend)
        ok = _step_ok(res)
        report.steps.append(
            OptimizationStepResult(
                step="wake_unlock",
                ok=ok,
                detail=_step_detail(res, "termux-wake-unlock", ok=ok),
                returncode=res.returncode,
            )
        )

    return report
