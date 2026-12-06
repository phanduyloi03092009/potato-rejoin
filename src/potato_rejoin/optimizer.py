"""Android farm optimizations (`wm`, animation scales, cache trim, wakelocks) and allowlisted FFlags."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
import re
import secrets
import shlex
from typing import Any, Optional

from .launcher import validate_package_name
from .models import OptimizerConfig

_WM_SIZE_RE = re.compile(r"^(\d{3,4})x(\d{3,4})$")
_TRIM_THRESHOLD_RE = re.compile(r"^\d+[KMG]?$")
_ANDROID_ID_RE = re.compile(r"\A[0-9a-fA-F]{16}\Z")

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


def filter_allowlisted_fflags(
    flags: Mapping[str, Any],
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Keep only allowlist-safe FFlags and report ignored/excluded flags with reasons."""
    accepted: dict[str, Any] = {}
    excluded: list[dict[str, str]] = []

    for key, value in flags.items():
        name = str(key).strip()
        if name in ALLOWLIST_SAFE_FFLAGS:
            accepted[name] = value
        else:
            reason = IGNORED_NON_ALLOWLIST_FFLAGS.get(
                name,
                "Not in Potato Rejoin verified Fast Flag Allowlist; excluded to avoid ignored/unsafe config.",
            )
            excluded.append({"flag": name, "reason": reason})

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
    return json.dumps(safe_flags, indent=2, sort_keys=True) + "\n"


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
    if scale < 0 or scale > 10:
        raise ValueError(f"Animation scale must be within 0..10, got {scale}")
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


def trim_caches(backend: Any, threshold: str = "9999999999"):
    """Trigger Android PackageManager cache trimming (`pm trim-caches <bytes>`)."""
    cleaned = threshold.strip().upper()
    if not _TRIM_THRESHOLD_RE.match(cleaned):
        raise ValueError(f"Invalid trim_caches threshold: {threshold!r}")
    return backend.run_shell(f"pm trim-caches {cleaned}")


def clean_package_cache(backend: Any, package_name: str) -> OptimizationStepResult:
    """Safely clear Android app caches for `package_name` without touching WebView or prefs.

    On Root (`can_access_appdata`), clears `/data/data/<pkg>/cache/*` and
    `/data/data/<pkg>/code_cache/*` only (never touching `app_webview` or `shared_prefs`).
    On Shizuku/ADB (`can_force_stop`), falls back to `pm trim-caches`.
    """
    pkg = validate_package_name(package_name)
    if getattr(backend, "can_access_appdata", False):
        cache_dir = f"/data/data/{pkg}/cache"
        code_cache_dir = f"/data/data/{pkg}/code_cache"
        res = backend.run_shell(
            f"rm -rf {shlex.quote(cache_dir)}/* {shlex.quote(code_cache_dir)}/*"
        )
        return OptimizationStepResult(
            step=f"clean_cache:{pkg}",
            ok=(not getattr(res, "timed_out", False) and res.returncode == 0),
            detail=res.stderr.strip() or f"cleared {cache_dir}/* and {code_cache_dir}/*",
            returncode=res.returncode,
        )

    if getattr(backend, "can_force_stop", False):
        res = trim_caches(backend)
        return OptimizationStepResult(
            step=f"clean_cache:{pkg}",
            ok=(not getattr(res, "timed_out", False) and res.returncode == 0),
            detail=res.stderr.strip() or "pm trim-caches 9999999999",
            returncode=res.returncode,
        )

    return OptimizationStepResult(
        step=f"clean_cache:{pkg}",
        ok=False,
        detail="Backend lacks Root/Shizuku/ADB privileges to clear or trim package caches",
        returncode=1,
    )


def acquire_wake_lock(backend: Any):
    """Acquire Termux partial CPU wake lock (`termux-wake-lock`) if supported."""
    return backend.run_shell("termux-wake-lock")


def release_wake_lock(backend: Any):
    """Release Termux partial CPU wake lock (`termux-wake-unlock`) if supported."""
    return backend.run_shell("termux-wake-unlock")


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
    failed = [r for r in results if getattr(r, "timed_out", False) or r.returncode != 0]
    if failed:
        first = failed[0]
        return OptimizationStepResult(
            step="freeform_multi_window",
            ok=False,
            detail=first.stderr.strip() or first.stdout.strip() or f"failed setting freeform={val}",
            returncode=first.returncode,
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
    safe_flags, excluded = filter_allowlisted_fflags(flags)
    if not safe_flags:
        return [], excluded

    payload_json = json.dumps(safe_flags, indent=2, sort_keys=True) + "\n"
    q_payload = shlex.quote(payload_json)
    steps: list[OptimizationStepResult] = []

    if getattr(backend, "can_access_appdata", False) and package_names:
        for pkg in package_names:
            target = client_app_settings_paths(pkg)["root_appdata"]
            parent = target.rsplit("/", 1)[0]
            cmd = f"mkdir -p {shlex.quote(parent)} && printf '%s' {q_payload} > {shlex.quote(target)}"
            res = backend.run_shell(cmd)
            steps.append(
                OptimizationStepResult(
                    step=f"fflags:{pkg}",
                    ok=(not res.timed_out and res.returncode == 0),
                    detail=res.stderr.strip() or target,
                    returncode=res.returncode,
                )
            )
    elif getattr(backend, "can_force_stop", False):
        target = "/data/local/tmp/ClientAppSettings.json"
        res = backend.run_shell(f"printf '%s' {q_payload} > {shlex.quote(target)}")
        steps.append(
            OptimizationStepResult(
                step="fflags:data_local_tmp",
                ok=(not res.timed_out and res.returncode == 0),
                detail=res.stderr.strip() or target,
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
        report.steps.append(
            OptimizationStepResult(
                step="wm_size",
                ok=(not res.timed_out and res.returncode == 0),
                detail=res.stderr.strip() or config.wm_size,
                returncode=res.returncode,
            )
        )

    if config.wm_density is not None:
        res = set_display_density(backend, config.wm_density)
        report.steps.append(
            OptimizationStepResult(
                step="wm_density",
                ok=(not res.timed_out and res.returncode == 0),
                detail=res.stderr.strip() or str(config.wm_density),
                returncode=res.returncode,
            )
        )

    if config.disable_animations:
        anim_results = disable_animations(backend)
        failed = [r for r in anim_results if r.timed_out or r.returncode != 0]
        report.steps.append(
            OptimizationStepResult(
                step="disable_animations",
                ok=(len(failed) == 0),
                detail=failed[0].stderr.strip() if failed else "animation scales -> 0",
                returncode=failed[0].returncode if failed else 0,
            )
        )

    if config.trim_caches:
        res = trim_caches(backend)
        report.steps.append(
            OptimizationStepResult(
                step="trim_caches",
                ok=(not res.timed_out and res.returncode == 0),
                detail=res.stderr.strip() or "pm trim-caches",
                returncode=res.returncode,
            )
        )

    if config.wake_lock:
        res = acquire_wake_lock(backend)
        report.steps.append(
            OptimizationStepResult(
                step="wake_lock",
                ok=(not res.timed_out and res.returncode == 0),
                detail=res.stderr.strip() or "termux-wake-lock",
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
) -> OptimizationReport:
    """Restore Android display defaults and release wake locks on shutdown."""
    report = OptimizationReport()

    disp_results = restore_display(backend)
    disp_failed = [r for r in disp_results if r.timed_out or r.returncode != 0]
    report.steps.append(
        OptimizationStepResult(
            step="restore_display",
            ok=(len(disp_failed) == 0),
            detail=disp_failed[0].stderr.strip() if disp_failed else "wm size/density reset",
            returncode=disp_failed[0].returncode if disp_failed else 0,
        )
    )

    if restore_anim or (config is not None and config.disable_animations):
        anim_results = restore_animations(backend)
        anim_failed = [r for r in anim_results if r.timed_out or r.returncode != 0]
        report.steps.append(
            OptimizationStepResult(
                step="restore_animations",
                ok=(len(anim_failed) == 0),
                detail=anim_failed[0].stderr.strip() if anim_failed else "animation scales -> 1",
                returncode=anim_failed[0].returncode if anim_failed else 0,
            )
        )

    if config is None or config.wake_lock:
        res = release_wake_lock(backend)
        report.steps.append(
            OptimizationStepResult(
                step="wake_unlock",
                ok=(not res.timed_out and res.returncode == 0),
                detail=res.stderr.strip() or "termux-wake-unlock",
                returncode=res.returncode,
            )
        )

    return report
