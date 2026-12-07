"""Executor discovery, automatic setup wizard, and Luau bridge deployer."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import importlib.resources
import inspect
import math
import os
from pathlib import Path
import re
import shlex
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from . import cookie_vault
from .backends import PrivilegeBackend
from .config import validate_config
from .launcher import (
    _extract_place_id_from_qs,
    parse_private_server_input,
    parse_share_link_input,
)
from .models import (
    AccountProfile,
    BackendMode,
    JoinMode,
    OptimizerConfig,
    PotatoConfig,
    ServerConfig,
)

DEFAULT_ANDROID_STORAGE_ROOT = "/storage/emulated/0"
_STORAGE_PREFIX = "/storage/emulated/0/"
DEFAULT_WIZARD_PLACE_ID = 2753915549
DEFAULT_PACKAGE_PREFIXES: tuple[str, ...] = ("com.roblox", "zam.delt")
_ROBLOX_SCHEMELESS_URL_RE = re.compile(
    r"^(?:www\.|web\.|m\.)?(?:roblox\.com|ro\.blox\.com)/",
    re.IGNORECASE,
)
_SCOPED_ANDROID_DATA_RE = re.compile(
    r"(?:^|/)android/data/([^/]+)/files(?:/|$)",
    re.IGNORECASE,
)


def _extract_scoped_package_from_path(path: str) -> Optional[str]:
    """Return ``<package>`` if *path* sits under ``Android/data/<package>/files/``."""
    norm = str(path or "").replace("\\", "/")
    match = _SCOPED_ANDROID_DATA_RE.search(norm)
    if not match:
        return None
    pkg = match.group(1).strip()
    return pkg or None


def _fn_accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        p.name == kwarg_name or p.kind == inspect.Parameter.VAR_KEYWORD
        for p in params
    )


def _call_backend_write_bridge(
    backend: PrivilegeBackend,
    write_fn: Any,
    dest_str: str,
    rendered: str,
) -> tuple[bool, Optional[str]]:
    """Write a Luau Autoexecute script via backend with world-readable permissions & stderr capture."""
    passed_world_readable = _fn_accepts_kwarg(write_fn, "world_readable")
    if passed_world_readable:
        ret = write_fn(dest_str, rendered, world_readable=True)
    else:
        ret = write_fn(dest_str, rendered)

    err_detail: Optional[str] = None
    if hasattr(ret, "ok"):
        ok = bool(ret.ok)
        if not ok:
            raw_err = (getattr(ret, "stderr", "") or getattr(ret, "stdout", "") or "").strip()
            err_detail = raw_err or f"Backend {backend.name}.write_file() exited {getattr(ret, 'returncode', 1)}"
    else:
        ok = bool(ret)
        if not ok:
            for attr in ("last_write_error", "last_error", "_last_write_error", "_last_stderr"):
                val = getattr(backend, attr, None)
                if isinstance(val, str) and val.strip():
                    err_detail = val.strip()
                    break
            if not err_detail:
                err_detail = f"Backend {backend.name}.write_file() returned False for {dest_str}"

    if (
        ok
        and not passed_world_readable
        and getattr(backend, "name", "") == BackendMode.ROOT.value
        and not hasattr(backend, "_files")
    ):
        run_shell = getattr(backend, "run_shell", None)
        if callable(run_shell):
            try:
                run_shell(f"chmod 644 {shlex.quote(dest_str)} 2>/dev/null || true")
            except Exception:
                pass
    return ok, err_detail


def _canonical_dedup_path(path: Optional[str], *, use_realpath: bool) -> Optional[str]:
    if path is None or not use_realpath:
        return path
    try:
        return os.path.realpath(path)
    except OSError:
        return path


def _list_packages_safe(backend: PrivilegeBackend, prefixes: Sequence[str]) -> list[str]:
    cleaned = [p for p in dict.fromkeys(str(x).strip() for x in prefixes) if p]
    if not cleaned:
        return []
    try:
        return list(backend.list_packages(prefix=tuple(cleaned)))
    except TypeError:
        merged: list[str] = []
        seen: set[str] = set()
        for pref in cleaned:
            for pkg in backend.list_packages(prefix=pref):
                if pkg not in seen:
                    seen.add(pkg)
                    merged.append(pkg)
        return merged

EXECUTOR_PRESETS: dict[str, dict[str, Any]] = {
    "Delta": {
        "workspace": "/storage/emulated/0/Delta/Workspace",
        "autoexec": "/storage/emulated/0/Delta/Autoexecute",
        "workspace_candidates": (
            "/storage/emulated/0/Delta/Workspace",
            "/storage/emulated/0/Delta/workspace",
        ),
        "autoexec_candidates": (
            "/storage/emulated/0/Delta/Autoexecute",
            "/storage/emulated/0/Delta/autoexec",
            "/storage/emulated/0/Delta/Autoexec",
        ),
        "scoped_storage_hint": (
            "On Android 11+ builds where Delta isolates files in Scoped Storage, "
            "check /storage/emulated/0/Android/data/<package>/files/Delta/Workspace "
            "and keep ENABLE_HTTP_BRIDGE=true (with Root/Shizuku or ADB)."
        ),
    },
    "Codex": {
        "workspace": "/storage/emulated/0/Codex/Workspace",
        "autoexec": "/storage/emulated/0/Codex/autoexec",
        "workspace_candidates": (
            "/storage/emulated/0/Codex/Workspace",
            "/storage/emulated/0/Codex/workspace",
        ),
        "autoexec_candidates": (
            "/storage/emulated/0/Codex/autoexec",
            "/storage/emulated/0/Codex/Autoexec",
            "/storage/emulated/0/Codex/Autoexecute",
        ),
        "scoped_storage_hint": (
            "Codex builds using Scoped Storage may store Workspace/autoexec under "
            "/storage/emulated/0/Android/data/<package>/files/Codex/."
        ),
    },
    "Arceus X Neo": {
        "workspace": "/storage/emulated/0/Arceus X/workspace",
        "autoexec": "/storage/emulated/0/Arceus X/autoexec",
        "workspace_candidates": (
            "/storage/emulated/0/Arceus X/workspace",
            "/storage/emulated/0/Arceus X/Workspace",
            "/storage/emulated/0/ArceusX/workspace",
            "/storage/emulated/0/ArceusX/Workspace",
        ),
        "autoexec_candidates": (
            "/storage/emulated/0/Arceus X/autoexec",
            "/storage/emulated/0/Arceus X/Autoexec",
            "/storage/emulated/0/Arceus X/Autoexecute",
            "/storage/emulated/0/ArceusX/autoexec",
            "/storage/emulated/0/ArceusX/Autoexecute",
        ),
        "scoped_storage_hint": (
            "Arceus X Neo may place workspace/autoexec inside "
            "/storage/emulated/0/Android/data/<package>/files/Arceus X/ on Android 11+."
        ),
    },
    "Vega X": {
        "workspace": "/storage/emulated/0/Vega X/workspace",
        "autoexec": "/storage/emulated/0/Vega X/autoexecute",
        "workspace_candidates": (
            "/storage/emulated/0/Vega X/workspace",
            "/storage/emulated/0/Vega X/Workspace",
            "/storage/emulated/0/VegaX/workspace",
            "/storage/emulated/0/VegaX/Workspace",
        ),
        "autoexec_candidates": (
            "/storage/emulated/0/Vega X/autoexecute",
            "/storage/emulated/0/Vega X/Autoexecute",
            "/storage/emulated/0/Vega X/autoexec",
            "/storage/emulated/0/VegaX/autoexec",
        ),
        "scoped_storage_hint": (
            "Vega X Scoped Storage builds typically store files under "
            "/storage/emulated/0/Android/data/<package>/files/Vega X/."
        ),
    },
    "Cryptic": {
        "workspace": "/storage/emulated/0/Cryptic/workspace",
        "autoexec": "/storage/emulated/0/Cryptic/autoexec",
        "workspace_candidates": (
            "/storage/emulated/0/Cryptic/workspace",
            "/storage/emulated/0/Cryptic/Workspace",
        ),
        "autoexec_candidates": (
            "/storage/emulated/0/Cryptic/autoexec",
            "/storage/emulated/0/Cryptic/Autoexec",
            "/storage/emulated/0/Cryptic/Autoexecute",
        ),
        "scoped_storage_hint": (
            "Cryptic Scoped Storage builds may keep Workspace/autoexec inside "
            "/storage/emulated/0/Android/data/<package>/files/Cryptic/."
        ),
    },
    "Hydrogen": {
        "workspace": "/storage/emulated/0/Hydrogen/workspace",
        "autoexec": "/storage/emulated/0/Hydrogen/autoexec",
        "workspace_candidates": (
            "/storage/emulated/0/Hydrogen/workspace",
            "/storage/emulated/0/Hydrogen/Workspace",
        ),
        "autoexec_candidates": (
            "/storage/emulated/0/Hydrogen/autoexec",
            "/storage/emulated/0/Hydrogen/Autoexecute",
            "/storage/emulated/0/Hydrogen/Autoexec",
        ),
        "scoped_storage_hint": (
            "Hydrogen Scoped Storage builds may store folders inside "
            "/storage/emulated/0/Android/data/<package>/files/Hydrogen/."
        ),
    },
}


@dataclass(frozen=True, slots=True)
class ExecutorPreset:
    """Typed view of an executor preset entry."""

    name: str
    workspace: str
    autoexec: str
    scoped_storage_hint: str


def default_bridge_source_path() -> Path:
    """Locate bundled ``potato_bridge.luau`` relative to repo root, CWD, or package data."""
    module_path = Path(__file__).resolve()
    candidates: list[Path] = []
    if len(module_path.parents) > 2:
        candidates.append(module_path.parents[2] / "lua" / "potato_bridge.luau")
    candidates.append(Path.cwd() / "lua" / "potato_bridge.luau")
    candidates.append(module_path.parent / "data" / "potato_bridge.luau")

    for cand in candidates:
        try:
            if cand.is_file():
                return cand
        except OSError:
            continue
    return candidates[0]


def read_bridge_template_text(
    source_luau_path: Optional[str | Path] = None,
) -> tuple[str, str]:
    """Return ``(template_text, source_label)`` for ``potato_bridge.luau``.

    When *source_luau_path* is provided, it must exist on disk (raising
    ``FileNotFoundError`` otherwise). When *source_luau_path* is ``None``,
    searches repo ``lua/potato_bridge.luau``, then CWD ``lua/potato_bridge.luau``,
    then bundled package data via ``importlib.resources``.
    """
    if source_luau_path is not None:
        src_path = Path(source_luau_path)
        if not src_path.is_file():
            raise FileNotFoundError(f"Luau bridge source file not found: {src_path}")
        return src_path.read_bytes().decode("utf-8"), str(src_path)

    module_path = Path(__file__).resolve()
    disk_candidates: list[Path] = []
    if len(module_path.parents) > 2:
        disk_candidates.append(module_path.parents[2] / "lua" / "potato_bridge.luau")
    disk_candidates.append(Path.cwd() / "lua" / "potato_bridge.luau")

    for cand in disk_candidates:
        try:
            if cand.is_file():
                return cand.read_bytes().decode("utf-8"), str(cand)
        except OSError:
            continue

    try:
        resource = importlib.resources.files("potato_rejoin").joinpath(
            "data/potato_bridge.luau"
        )
        if resource.is_file():
            return resource.read_bytes().decode("utf-8"), str(resource)
    except (ModuleNotFoundError, FileNotFoundError, OSError, AttributeError):
        pass

    local_data = module_path.parent / "data" / "potato_bridge.luau"
    try:
        if local_data.is_file():
            return local_data.read_bytes().decode("utf-8"), str(local_data)
    except OSError:
        pass

    raise FileNotFoundError(
        "Luau bridge template 'potato_bridge.luau' not found in repo lua/, CWD lua/, or package data"
    )


def _relative_from_storage_root(preset_path: str) -> str:
    if preset_path.startswith(_STORAGE_PREFIX):
        return preset_path[len(_STORAGE_PREFIX) :]
    return preset_path.lstrip("/")


def _join_root_and_rel(root: str | Path, rel: str, *, prefer_posix: bool) -> str:
    root_str = str(root)
    if prefer_posix or root_str.startswith("/"):
        cleaned_root = root_str.rstrip("/")
        cleaned_rel = rel.lstrip("/")
        return f"{cleaned_root}/{cleaned_rel}" if cleaned_root else f"/{cleaned_rel}"
    return str(Path(root) / rel)


def _path_exists(path: str, backend: Optional[PrivilegeBackend]) -> bool:
    if backend is None:
        try:
            return Path(path).exists()
        except OSError:
            return False

    path_exists_fn = getattr(backend, "path_exists", None)
    if callable(path_exists_fn):
        try:
            if bool(path_exists_fn(path)):
                return True
        except Exception:
            pass
        # Defensive check for virtual file maps if MockBackend stores leaf files only
        virtual_files = getattr(backend, "_files", None)
        if isinstance(virtual_files, dict):
            prefix = path.rstrip("/") + "/"
            if any(k == path or k.startswith(prefix) for k in virtual_files):
                return True
        return False

    res = backend.run_shell(f"test -e {shlex.quote(path)}")
    return bool(getattr(res, "ok", False))


def discover_executor_paths(
    backend: Optional[PrivilegeBackend] = None,
    search_roots: Optional[Sequence[str | Path]] = None,
    *,
    packages: Optional[Sequence[str]] = None,
) -> list[dict[str, Any]]:
    """Discover existing executor Workspace and Autoexecute directories.

    Checks local filesystem when *backend* is ``None``, or uses ``backend.path_exists`` /
    ``backend.run_shell`` when targeting Android via Root, Shizuku, ADB, or MockBackend.
    """
    prefer_posix = backend is not None
    is_termux_basic = (
        backend is not None
        and getattr(backend, "name", "") == BackendMode.TERMUX_BASIC.value
    )
    is_local_termux_basic = is_termux_basic and not hasattr(backend, "_files")
    if search_roots is not None:
        effective_roots = [str(r) for r in search_roots if str(r).strip()]
    else:
        effective_roots = [DEFAULT_ANDROID_STORAGE_ROOT]
        if backend is None or is_local_termux_basic:
            termux_shared = Path.home() / "storage" / "shared"
            try:
                if termux_shared.is_dir():
                    effective_roots.append(str(termux_shared))
            except OSError:
                pass

    discovered: list[dict[str, Any]] = []
    seen_entries: set[tuple[str, Optional[str], Optional[str]]] = set()
    use_rp = backend is None or is_local_termux_basic

    for root in effective_roots:
        for exec_name, meta in EXECUTOR_PRESETS.items():
            ws_found: Optional[str] = None
            for cand in meta["workspace_candidates"]:
                mapped = _join_root_and_rel(
                    root,
                    _relative_from_storage_root(cand),
                    prefer_posix=prefer_posix,
                )
                if _path_exists(mapped, backend):
                    ws_found = mapped
                    break

            ae_found: Optional[str] = None
            for cand in meta["autoexec_candidates"]:
                mapped = _join_root_and_rel(
                    root,
                    _relative_from_storage_root(cand),
                    prefer_posix=prefer_posix,
                )
                if _path_exists(mapped, backend):
                    ae_found = mapped
                    break

            if ws_found is not None or ae_found is not None:
                key = (
                    exec_name,
                    _canonical_dedup_path(ws_found, use_realpath=use_rp),
                    _canonical_dedup_path(ae_found, use_realpath=use_rp),
                )
                if key not in seen_entries:
                    seen_entries.add(key)
                    discovered.append(
                        {
                            "executor": exec_name,
                            "workspace": ws_found,
                            "autoexec": ae_found,
                            "root": root,
                            "scoped_storage": False,
                            "package_name": None,
                            "scoped_storage_hint": meta["scoped_storage_hint"],
                        }
                    )

    # Also probe Android/data/<pkg>/files/... (including safe os.path.exists on termux_basic
    # for Android <=10 / relaxed-FUSE cloud phones).
    probe_pkgs = list(packages) if packages is not None else []
    if packages is None and backend is not None:
        try:
            probe_pkgs = _list_packages_safe(backend, DEFAULT_PACKAGE_PREFIXES)
        except Exception:
            probe_pkgs = []

    def _scoped_exists(mapped_path: str) -> bool:
        if _path_exists(mapped_path, backend):
            return True
        if is_local_termux_basic:
            try:
                return os.path.exists(mapped_path)
            except OSError:
                return False
        return False

    if probe_pkgs:
        for root in effective_roots:
            for pkg in probe_pkgs:
                scoped_base_rel = f"Android/data/{pkg}/files"
                for exec_name, meta in EXECUTOR_PRESETS.items():
                    ws_found = None
                    for cand in meta["workspace_candidates"]:
                        rel = f"{scoped_base_rel}/{_relative_from_storage_root(cand)}"
                        mapped = _join_root_and_rel(root, rel, prefer_posix=prefer_posix)
                        if _scoped_exists(mapped):
                            ws_found = mapped
                            break

                    ae_found = None
                    for cand in meta["autoexec_candidates"]:
                        rel = f"{scoped_base_rel}/{_relative_from_storage_root(cand)}"
                        mapped = _join_root_and_rel(root, rel, prefer_posix=prefer_posix)
                        if _scoped_exists(mapped):
                            ae_found = mapped
                            break

                    if ws_found is not None or ae_found is not None:
                        key = (
                            exec_name,
                            _canonical_dedup_path(ws_found, use_realpath=use_rp),
                            _canonical_dedup_path(ae_found, use_realpath=use_rp),
                        )
                        if key not in seen_entries:
                            seen_entries.add(key)
                            discovered.append(
                                {
                                    "executor": exec_name,
                                    "workspace": ws_found,
                                    "autoexec": ae_found,
                                    "root": root,
                                    "scoped_storage": True,
                                    "package_name": pkg,
                                    "scoped_storage_hint": meta["scoped_storage_hint"],
                                }
                            )

    return discovered


def _sort_roblox_packages(packages: Sequence[str]) -> list[str]:
    unique = list(dict.fromkeys(packages))

    def _key(pkg: str) -> tuple[int, str]:
        if pkg == "com.roblox.client":
            return (0, pkg)
        if pkg == "com.roblox.client.vnggames":
            return (1, pkg)
        return (2, pkg)

    return sorted(unique, key=_key)


def _classify_package(pkg: str) -> tuple[str, str]:
    if pkg == "com.roblox.client":
        return "global", "Global"
    if pkg == "com.roblox.client.vnggames":
        return "vng", "VNG"
    if "delt" in pkg.lower():
        return "clone", "Delta Clone"
    return "clone", "Clone/Mod"


def _resolve_wizard_join_target(
    *,
    default_place_id: int,
    join_mode: str | JoinMode,
    share_or_vip_url: Optional[str],
) -> tuple[JoinMode, int, Optional[str], Optional[str]]:
    requested_mode = (
        join_mode if isinstance(join_mode, JoinMode) else JoinMode(str(join_mode).strip().lower())
    )
    if isinstance(default_place_id, bool) or not isinstance(default_place_id, int):
        raise ValueError(f"default_place_id must be an integer, got {default_place_id!r}")

    if share_or_vip_url is not None and share_or_vip_url.strip():
        raw_url = share_or_vip_url.strip()
        if "://" not in raw_url and _ROBLOX_SCHEMELESS_URL_RE.match(raw_url):
            parse_url = f"https://{raw_url}"
        else:
            parse_url = raw_url
        lower_url = parse_url.lower()

        # Prioritize explicit URL markers before requested_mode so modern Roblox
        # VIP `/share?code=...&type=Server` links route to SHARE_LINK instead of crashing.
        has_vip_code_marker = (
            "privateserverlinkcode=" in lower_url or "linkcode=" in lower_url
        )
        has_share_marker = (
            "/share" in lower_url
            or "share_links" in lower_url
            or lower_url.startswith("share?")
        )
        has_games_marker = (
            "/games/" in lower_url
            or lower_url.startswith("games/")
            or "experiences/start" in lower_url
        )

        if has_vip_code_marker:
            parsed_place, ps_code = parse_private_server_input(parse_url)
            place_id = (
                parsed_place
                if (parsed_place is not None and parsed_place > 0)
                else default_place_id
            )
            if place_id <= 0:
                raise ValueError(
                    "A positive place_id is required for private_server_link when URL lacks /games/<id>"
                )
            return JoinMode.PRIVATE_SERVER_LINK, place_id, ps_code, None

        if has_share_marker:
            share_code, link_type = parse_share_link_input(parse_url)
            stored_share = share_code if link_type == "Server" else parse_url
            place_id = (
                default_place_id
                if (default_place_id > 0 and default_place_id != DEFAULT_WIZARD_PLACE_ID)
                else 0
            )
            return JoinMode.SHARE_LINK, place_id, None, stored_share

        if has_games_marker:
            extracted_place: Optional[int] = None
            game_match = re.search(r"(?:^|/)games/(\d+)", parse_url)
            if game_match and int(game_match.group(1)) > 0:
                extracted_place = int(game_match.group(1))
            else:
                parsed_game = urlparse(parse_url)
                if parsed_game.query:
                    extracted_place = _extract_place_id_from_qs(
                        parse_qs(parsed_game.query, keep_blank_values=True)
                    )
            if extracted_place is not None and extracted_place > 0:
                target_mode = (
                    requested_mode
                    if requested_mode in (JoinMode.PUBLIC, JoinMode.AUTO_HOP)
                    else JoinMode.PUBLIC
                )
                return target_mode, extracted_place, None, None

        if requested_mode == JoinMode.SHARE_LINK:
            share_code, link_type = parse_share_link_input(parse_url)
            stored_share = share_code if link_type == "Server" else parse_url
            place_id = (
                default_place_id
                if (default_place_id > 0 and default_place_id != DEFAULT_WIZARD_PLACE_ID)
                else 0
            )
            return JoinMode.SHARE_LINK, place_id, None, stored_share

        parsed_place, ps_code = parse_private_server_input(parse_url)
        place_id = parsed_place if (parsed_place is not None and parsed_place > 0) else default_place_id
        if place_id <= 0:
            raise ValueError(
                "A positive place_id is required for private_server_link when URL lacks /games/<id>"
            )
        return JoinMode.PRIVATE_SERVER_LINK, place_id, ps_code, None

    if requested_mode == JoinMode.PRIVATE_SERVER_LINK:
        raise ValueError("share_or_vip_url is required when join_mode='private_server_link'")
    if requested_mode == JoinMode.SHARE_LINK:
        raise ValueError("share_or_vip_url is required when join_mode='share_link'")
    if requested_mode == JoinMode.JOB_ID:
        raise ValueError("join_mode='job_id' requires an explicit job_id after setup")
    if default_place_id <= 0:
        raise ValueError(f"default_place_id must be > 0 (got {default_place_id!r})")

    return requested_mode, default_place_id, None, None


def auto_setup_config(
    backend: PrivilegeBackend,
    *,
    default_place_id: int = DEFAULT_WIZARD_PLACE_ID,
    join_mode: str | JoinMode = "public",
    share_or_vip_url: Optional[str] = None,
    server_port: int = 8787,
    extract_root_cookies: bool = False,
    cookie_output_dir: Optional[str | Path] = None,
    package_prefixes: Optional[Sequence[str]] = None,
    startup_grace_sec: Optional[float] = None,
    launch_stagger_sec: Optional[float] = None,
    heartbeat_timeout_sec: Optional[float] = None,
) -> tuple[PotatoConfig, dict[str, Any]]:
    """Scan device Roblox packages and executor folders to build a validated ``PotatoConfig``."""
    if isinstance(server_port, bool) or not isinstance(server_port, int) or not (1 <= server_port <= 65535):
        raise ValueError(f"server_port must be an integer in 1..65535, got {server_port!r}")
    for field_name, raw_val, allow_zero in (
        ("startup_grace_sec", startup_grace_sec, True),
        ("launch_stagger_sec", launch_stagger_sec, True),
        ("heartbeat_timeout_sec", heartbeat_timeout_sec, False),
    ):
        if raw_val is None:
            continue
        if (
            isinstance(raw_val, bool)
            or not isinstance(raw_val, (int, float))
            or not math.isfinite(float(raw_val))
        ):
            raise ValueError(f"{field_name} must be a finite number, got {raw_val!r}")
        fval = float(raw_val)
        if allow_zero:
            if fval < 0.0:
                raise ValueError(f"{field_name} must be >= 0, got {raw_val!r}")
        elif fval <= 0.0:
            raise ValueError(f"{field_name} must be > 0, got {raw_val!r}")

    if package_prefixes is None:
        eff_prefixes = list(DEFAULT_PACKAGE_PREFIXES)
    elif isinstance(package_prefixes, str):
        raise ValueError("package_prefixes must be a sequence of strings, not str")
    else:
        eff_prefixes = list(dict.fromkeys(str(p).strip() for p in package_prefixes if str(p).strip()))
        if not eff_prefixes:
            raise ValueError("package_prefixes must contain at least one non-empty prefix")

    resolved_mode, resolved_place_id, ps_code, share_code = _resolve_wizard_join_target(
        default_place_id=default_place_id,
        join_mode=join_mode,
        share_or_vip_url=share_or_vip_url,
    )

    packages = _sort_roblox_packages(_list_packages_safe(backend, eff_prefixes))
    discovered = discover_executor_paths(backend=backend, packages=packages)

    scoped_ws_by_pkg: dict[str, str] = {}
    shared_workspaces: list[str] = []
    for entry in discovered:
        ws = entry.get("workspace")
        if not ws:
            continue
        if entry.get("scoped_storage") and entry.get("package_name"):
            scoped_ws_by_pkg.setdefault(str(entry["package_name"]), str(ws))
        elif str(ws) not in shared_workspaces:
            shared_workspaces.append(str(ws))

    warnings: list[str] = []
    if not packages:
        warnings.append(
            "No installed com.roblox* or roblox:// clone packages were detected by the backend."
        )
    if packages and not discovered:
        warnings.append(
            "No executor Workspace/Autoexecute folders found yet; launch Roblox + executor once "
            "or rely on the Luau HTTP bridge (http://127.0.0.1:" + str(server_port) + ")."
        )

    cookie_summaries: list[dict[str, Any]] = []
    can_extract = bool(getattr(backend, "can_access_appdata", False))
    if extract_root_cookies and not can_extract:
        warnings.append(
            f"Skipping cookie extraction: backend '{backend.name}' lacks Root /data/data privileges."
        )

    is_multi_clone = len(packages) >= 3
    eff_startup_grace = (
        float(startup_grace_sec)
        if startup_grace_sec is not None
        else (90.0 if is_multi_clone else 45.0)
    )
    eff_launch_stagger = (
        float(launch_stagger_sec)
        if launch_stagger_sec is not None
        else (12.0 if is_multi_clone else 5.0)
    )
    eff_heartbeat_timeout = (
        float(heartbeat_timeout_sec)
        if heartbeat_timeout_sec is not None
        else (120.0 if is_multi_clone else 60.0)
    )

    accounts: list[AccountProfile] = []
    shared_ws_idx = 0
    shared_ws_usage: dict[str, int] = {}
    delta_shared_ws = next(
        (w for w in shared_workspaces if "delta" in w.lower()),
        None,
    )
    for idx, pkg in enumerate(packages):
        tag, label = _classify_package(pkg)
        acc_id = f"acc-{tag}-{idx + 1}"
        acc_name = f"Account {idx + 1} ({label})"

        workspace: Optional[str] = None
        if pkg in scoped_ws_by_pkg:
            workspace = scoped_ws_by_pkg[pkg]
        elif len(shared_workspaces) == 1:
            workspace = shared_workspaces[0]
        elif delta_shared_ws is not None and "delt" in pkg.lower():
            workspace = delta_shared_ws
        elif shared_ws_idx < len(shared_workspaces):
            workspace = shared_workspaces[shared_ws_idx]
            shared_ws_idx += 1
        elif shared_workspaces:
            warnings.append(
                f"Package {pkg} has no dedicated Workspace folder; configure PACKAGE_HINT={pkg!r} "
                "in potato_bridge.luau to report via HTTP bridge without overwriting another tab."
            )
        if workspace is not None and pkg not in scoped_ws_by_pkg:
            shared_ws_usage[workspace] = shared_ws_usage.get(workspace, 0) + 1

        cookie_ref = f"env:ROBLOX_COOKIE_{idx + 1}"
        if extract_root_cookies and can_extract:
            extract_fn = getattr(cookie_vault, "extract_cookie", None)
            if callable(extract_fn):
                try:
                    extracted = extract_fn(pkg, backend=backend)
                    entry_summary: dict[str, Any] = {
                        "account_id": acc_id,
                        "package_name": pkg,
                        "ok": True,
                        "source_path": extracted.source_path,
                        "masked_cookie": extracted.masked_cookie,
                        "is_valid_format": extracted.is_valid_format,
                    }
                    if cookie_output_dir is not None and extracted.cookie:
                        out_dir = Path(cookie_output_dir)
                        out_dir.mkdir(parents=True, exist_ok=True)
                        cookie_file = out_dir / f"{acc_id}.cookie"
                        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                        fd = os.open(str(cookie_file), flags, 0o600)
                        try:
                            handle = os.fdopen(fd, "w", encoding="utf-8")
                        except BaseException:
                            os.close(fd)
                            raise
                        try:
                            with handle:
                                handle.write(extracted.cookie + "\n")
                        finally:
                            try:
                                os.chmod(cookie_file, 0o600)
                            except OSError:
                                pass
                        cookie_ref = f"file:{cookie_file}"
                        entry_summary["cookie_file"] = str(cookie_file)
                    entry_summary["cookie_ref"] = cookie_ref
                    cookie_summaries.append(entry_summary)
                except Exception as exc:
                    cookie_summaries.append(
                        {
                            "account_id": acc_id,
                            "package_name": pkg,
                            "ok": False,
                            "error": str(exc),
                        }
                    )
                    warnings.append(f"Cookie extraction failed for {pkg}: {exc}")
            else:
                warnings.append("cookie_vault.extract_cookie is unavailable in this build.")

        accounts.append(
            AccountProfile(
                id=acc_id,
                name=acc_name,
                package_name=pkg,
                enabled=True,
                place_id=resolved_place_id,
                join_mode=resolved_mode,
                private_server_code=ps_code,
                share_code=share_code,
                executor_workspace=workspace,
                cookie_env_or_ref=cookie_ref,
                heartbeat_timeout_sec=eff_heartbeat_timeout,
            )
        )

    try:
        cfg_backend_mode = BackendMode(backend.name)
    except ValueError:
        cfg_backend_mode = BackendMode.AUTO

    adb_serial = getattr(backend, "serial", None)
    rish_path = getattr(backend, "rish_path", None)

    for shared_ws, count in shared_ws_usage.items():
        if count > 1:
            warnings.append(
                f"{count} accounts share Workspace {shared_ws}; set username/user_id (or sync cookies) "
                "so per-UserId potato_heartbeat_<UserId>.json files route to the exact clone."
            )

    cfg = PotatoConfig(
        backend_mode=cfg_backend_mode,
        adb_serial=adb_serial if isinstance(adb_serial, str) and adb_serial.strip() else None,
        rish_path=rish_path if isinstance(rish_path, str) and rish_path.strip() else None,
        launch_stagger_sec=eff_launch_stagger,
        startup_grace_sec=eff_startup_grace,
        accounts=accounts,
        optimizer=OptimizerConfig(apply_on_start=False, wake_lock=True),
        server=ServerConfig(host="127.0.0.1", port=server_port),
        package_prefixes=eff_prefixes,
    )
    validate_config(cfg)

    summary: dict[str, Any] = {
        "backend": backend.name,
        "packages_found": list(packages),
        "executors_discovered": discovered,
        "accounts_configured": len(accounts),
        "account_ids": [a.id for a in accounts],
        "join_mode": resolved_mode.value,
        "place_id": resolved_place_id,
        "server_port": server_port,
        "cookies": cookie_summaries,
        "warnings": warnings,
    }
    return cfg, summary


def _lua_string_literal(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Expected string value for Luau CONFIG field, got {type(value).__name__}")
    if "\x00" in value:
        raise ValueError("Luau CONFIG string must not contain NUL bytes")
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def render_customized_bridge_luau(
    source_luau_path: Optional[str | Path] = None,
    *,
    http_endpoint: str = "http://127.0.0.1:8787",
    auth_token: str = "",
    fps_cap: int = 0,
    account_id: str = "",
    package_hint: str = "",
    black_screen: bool = False,
    low_gfx: bool = False,
    custom_script_url: str = "",
    prompt_reconnect_click: bool = False,
) -> str:
    """Safely patch only the ``CONFIG`` table inside ``potato_bridge.luau``."""
    if isinstance(fps_cap, bool) or not isinstance(fps_cap, int) or fps_cap < 0:
        raise ValueError(f"fps_cap must be a non-negative integer, got {fps_cap!r}")
    if not isinstance(black_screen, bool):
        raise ValueError(f"black_screen must be a bool, got {black_screen!r}")
    if not isinstance(low_gfx, bool):
        raise ValueError(f"low_gfx must be a bool, got {low_gfx!r}")
    if not isinstance(prompt_reconnect_click, bool):
        raise ValueError(
            f"prompt_reconnect_click must be a bool, got {prompt_reconnect_click!r}"
        )
    if not isinstance(http_endpoint, str):
        raise ValueError(
            f"http_endpoint must be a string, got {type(http_endpoint).__name__}"
        )
    if not isinstance(custom_script_url, str):
        raise ValueError(
            f"custom_script_url must be a string, got {type(custom_script_url).__name__}"
        )

    original, src_label = read_bridge_template_text(source_luau_path)
    newline = "\r\n" if "\r\n" in original else "\n"
    normalized = original.replace("\r\n", "\n")

    block_match = re.search(
        r"(local\s+CONFIG\s*=\s*\{\n)(.*?)(\n\})",
        normalized,
        flags=re.DOTALL,
    )
    if not block_match:
        raise ValueError(f"Could not locate `local CONFIG = {{ ... }}` block in {src_label}")

    replacements: dict[str, str] = {
        "HTTP_ENDPOINT": _lua_string_literal(http_endpoint.strip()),
        "AUTH_TOKEN": _lua_string_literal(auth_token),
        "FPS_CAP": str(int(fps_cap)),
        "BLACK_SCREEN": "true" if black_screen else "false",
        "LOW_GFX_CLEANER": "true" if low_gfx else "false",
        "ENABLE_PROMPT_RECONNECT_CLICK": "true" if prompt_reconnect_click else "false",
        "CUSTOM_SCRIPT_URL": _lua_string_literal(custom_script_url.strip()),
        "ACCOUNT_ID": _lua_string_literal(account_id),
        "PACKAGE_HINT": _lua_string_literal(package_hint),
    }

    body = block_match.group(2)
    for key, lua_val in replacements.items():
        pattern = re.compile(
            rf'^([ \t]*{re.escape(key)}[ \t]*=[ \t]*)(?:"(?:[^"\\]|\\.)*"|true|false|\d+)([ \t]*,(?:[^\n]*)?)$',
            flags=re.MULTILINE,
        )
        body, count = pattern.subn(lambda m, val=lua_val: f"{m.group(1)}{val}{m.group(2)}", body, count=1)
        if count != 1:
            if key == "LOW_GFX_CLEANER" and not low_gfx:
                continue
            if key == "ENABLE_PROMPT_RECONNECT_CLICK" and not prompt_reconnect_click:
                continue
            raise ValueError(f"Failed to patch CONFIG.{key} cleanly in {src_label}")

    patched = (
        normalized[: block_match.start(2)]
        + body
        + normalized[block_match.end(2) :]
    )
    if newline != "\n":
        patched = patched.replace("\n", newline)
    return patched


def deploy_lua_bridge(
    source_luau_path: Optional[str | Path],
    target_dirs: Sequence[str | Path],
    *,
    backend: Optional[PrivilegeBackend] = None,
    also_write_lua_ext: bool = True,
    dry_run: bool = False,
    black_screen: bool = False,
    low_gfx: bool = False,
    custom_script_url: str = "",
    prompt_reconnect_click: bool = False,
    package_accounts: Optional[Mapping[str, str]] = None,
    **bridge_opts: Any,
) -> list[dict[str, Any]]:
    """Render and deploy ``potato_bridge.luau`` (and optionally ``.lua``) into Autoexecute dirs.

    When deploying into Android scoped-storage directories (``Android/data/<pkg>/files/...``)
    and explicit ``package_hint`` / ``account_id`` were not supplied, per-package identity hints
    are injected automatically (using *package_accounts* mapping ``package_name -> account_id``).
    """
    base_opts = dict(bridge_opts)
    explicit_acc_id = str(base_opts.pop("account_id", "") or "")
    explicit_pkg_hint = str(base_opts.pop("package_hint", "") or "")
    pkg_acc_lookup: dict[str, str] = {}
    if package_accounts:
        for raw_pkg, raw_aid in package_accounts.items():
            spkg = str(raw_pkg or "").strip()
            said = str(raw_aid or "").strip()
            if spkg and said:
                pkg_acc_lookup[spkg] = said
                pkg_acc_lookup.setdefault(spkg.lower(), said)

    rendered_cache: dict[tuple[str, str], str] = {}

    def _get_rendered(acc_id_val: str, pkg_hint_val: str) -> str:
        cache_key = (acc_id_val, pkg_hint_val)
        cached = rendered_cache.get(cache_key)
        if cached is not None:
            return cached
        text = render_customized_bridge_luau(
            source_luau_path,
            black_screen=black_screen,
            low_gfx=low_gfx,
            custom_script_url=custom_script_url,
            prompt_reconnect_click=prompt_reconnect_click,
            account_id=acc_id_val,
            package_hint=pkg_hint_val,
            **base_opts,
        )
        rendered_cache[cache_key] = text
        return text

    # Validate template & base options eagerly even if target_dirs is empty
    _get_rendered(explicit_acc_id, explicit_pkg_hint)

    filenames = ["potato_bridge.luau"]
    if also_write_lua_ext:
        filenames.append("potato_bridge.lua")

    seen_dirs: list[str] = []
    seen_dir_keys: set[str] = set()
    for raw_dir in target_dirs:
        s_dir = str(raw_dir).strip()
        if not s_dir:
            continue
        norm_key = s_dir.replace("\\", "/").rstrip("/") or "/"
        if norm_key not in seen_dir_keys:
            seen_dir_keys.add(norm_key)
            seen_dirs.append(s_dir)

    results: list[dict[str, Any]] = []
    prefer_posix = backend is not None

    for target_dir in seen_dirs:
        scoped_pkg = _extract_scoped_package_from_path(target_dir)
        eff_pkg_hint = explicit_pkg_hint or (scoped_pkg or "")
        eff_acc_id = explicit_acc_id
        if not eff_acc_id and scoped_pkg:
            eff_acc_id = pkg_acc_lookup.get(scoped_pkg) or pkg_acc_lookup.get(scoped_pkg.lower(), "")
        rendered = _get_rendered(eff_acc_id, eff_pkg_hint)
        byte_len = len(rendered.encode("utf-8"))

        for fname in filenames:
            dest_str = _join_root_and_rel(target_dir, fname, prefer_posix=prefer_posix)
            if dry_run:
                results.append(
                    {
                        "target_dir": target_dir,
                        "path": dest_str,
                        "filename": fname,
                        "ok": True,
                        "written": False,
                        "dry_run": True,
                        "mode": "backend" if backend is not None else "local",
                        "bytes": byte_len,
                    }
                )
                continue

            if backend is not None:
                write_fn = getattr(backend, "write_file", None)
                if not callable(write_fn):
                    results.append(
                        {
                            "target_dir": target_dir,
                            "path": dest_str,
                            "filename": fname,
                            "ok": False,
                            "written": False,
                            "dry_run": False,
                            "mode": "backend",
                            "bytes": byte_len,
                            "error": f"Backend {backend.name} does not implement write_file()",
                        }
                    )
                    continue
                try:
                    ok, err_detail = _call_backend_write_bridge(
                        backend, write_fn, dest_str, rendered
                    )
                    entry_res: dict[str, Any] = {
                        "target_dir": target_dir,
                        "path": dest_str,
                        "filename": fname,
                        "ok": ok,
                        "written": ok,
                        "dry_run": False,
                        "mode": "backend",
                        "bytes": byte_len,
                    }
                    if not ok and err_detail:
                        entry_res["error"] = err_detail
                except Exception as exc:
                    entry_res = {
                        "target_dir": target_dir,
                        "path": dest_str,
                        "filename": fname,
                        "ok": False,
                        "written": False,
                        "dry_run": False,
                        "mode": "backend",
                        "bytes": byte_len,
                        "error": str(exc),
                    }
                results.append(entry_res)
            else:
                dest_path = Path(dest_str)
                try:
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    dest_path.write_text(rendered, encoding="utf-8", newline="\n")
                    results.append(
                        {
                            "target_dir": target_dir,
                            "path": str(dest_path),
                            "filename": fname,
                            "ok": True,
                            "written": True,
                            "dry_run": False,
                            "mode": "local",
                            "bytes": byte_len,
                        }
                    )
                except OSError as exc:
                    results.append(
                        {
                            "target_dir": target_dir,
                            "path": str(dest_path),
                            "filename": fname,
                            "ok": False,
                            "written": False,
                            "dry_run": False,
                            "mode": "local",
                            "bytes": byte_len,
                            "error": str(exc),
                        }
                    )

    return results


__all__ = [
    "DEFAULT_ANDROID_STORAGE_ROOT",
    "EXECUTOR_PRESETS",
    "ExecutorPreset",
    "auto_setup_config",
    "default_bridge_source_path",
    "deploy_lua_bridge",
    "discover_executor_paths",
    "read_bridge_template_text",
    "render_customized_bridge_luau",
]
