"""Configuration loader, validator, atomic saver, and default example builder."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Mapping, Optional
from urllib.parse import urlparse

from .launcher import parse_private_server_input, parse_share_link_input
from .models import (
    CONFIG_SCHEMA_VERSION,
    MAX_LAUNCH_DATA_BYTES,
    UNSET,
    AccountProfile,
    BackendMode,
    CheckMethod,
    DiscordBotConfig,
    JoinMode,
    OptimizerConfig,
    PotatoConfig,
    ServerConfig,
    WebhookConfig,
    coalesce_unset,
    to_serializable,
)

_ANDROID_PACKAGE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
_ACCOUNT_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_WM_SIZE_RE = re.compile(r"^(\d+)x(\d+)$")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def _get_field(data: Mapping[str, Any], key: str) -> Any:
    return data[key] if key in data else UNSET


def _parse_enum(enum_cls: type, raw: Any, field_path: str) -> Any:
    if isinstance(raw, enum_cls):
        return raw
    if isinstance(raw, str):
        try:
            return enum_cls(raw)
        except ValueError:
            allowed = ", ".join(m.value for m in enum_cls)
            raise ValueError(f"{field_path}: invalid value {raw!r}; expected one of: {allowed}") from None
    allowed = ", ".join(m.value for m in enum_cls)
    raise ValueError(f"{field_path}: expected string enum ({allowed}), got {type(raw).__name__}")


def _parse_account(raw: Any, index: int) -> AccountProfile:
    prefix = f"accounts[{index}]"
    if not isinstance(raw, Mapping):
        raise ValueError(f"{prefix}: expected object, got {type(raw).__name__}")

    raw_id = _get_field(raw, "id")
    if raw_id is UNSET or raw_id is None:
        raise ValueError(f"{prefix}.id: required field is unset")
    if not isinstance(raw_id, str):
        raise ValueError(f"{prefix}.id: expected string, got {type(raw_id).__name__}")

    raw_name = _get_field(raw, "name")
    if raw_name is UNSET or raw_name is None:
        raise ValueError(f"{prefix}.name: required field is unset")
    if not isinstance(raw_name, str):
        raise ValueError(f"{prefix}.name: expected string, got {type(raw_name).__name__}")

    raw_join_mode = coalesce_unset(_get_field(raw, "join_mode"), JoinMode.PUBLIC.value)
    if raw_join_mode is None:
        raise ValueError(f"{prefix}.join_mode: cannot be null")
    join_mode = _parse_enum(JoinMode, raw_join_mode, f"{prefix}.join_mode")

    def _opt_str(field_name: str) -> Optional[str]:
        val = coalesce_unset(_get_field(raw, field_name), None)
        if val is not None and not isinstance(val, str):
            raise ValueError(f"{prefix}.{field_name}: expected string or null, got {type(val).__name__}")
        return val

    raw_ps_code = _opt_str("private_server_code")
    ps_place_id: Optional[int] = None
    norm_ps_code: Optional[str] = raw_ps_code
    if raw_ps_code is not None and raw_ps_code.strip():
        try:
            ps_place_id, norm_ps_code = parse_private_server_input(raw_ps_code)
        except ValueError as exc:
            raise ValueError(f"{prefix}.private_server_code: {exc}") from None

    raw_share_code = _opt_str("share_code")
    norm_share_code: Optional[str] = raw_share_code
    if raw_share_code is not None and raw_share_code.strip():
        try:
            parsed_share_code, link_type = parse_share_link_input(raw_share_code)
        except ValueError as exc:
            raise ValueError(f"{prefix}.share_code: {exc}") from None
        norm_share_code = (
            parsed_share_code if link_type == "Server" else raw_share_code.strip()
        )

    raw_place_id = _get_field(raw, "place_id")
    if raw_place_id is UNSET:
        if join_mode == JoinMode.SHARE_LINK:
            place_id = 0
        elif (
            join_mode == JoinMode.PRIVATE_SERVER_LINK
            and ps_place_id is not None
            and ps_place_id > 0
        ):
            place_id = ps_place_id
        else:
            raise ValueError(
                f"{prefix}.place_id: required for join_mode={join_mode.value!r} (unset)"
            )
    elif raw_place_id is None:
        if join_mode == JoinMode.SHARE_LINK:
            place_id = 0
        elif (
            join_mode == JoinMode.PRIVATE_SERVER_LINK
            and ps_place_id is not None
            and ps_place_id > 0
        ):
            place_id = ps_place_id
        else:
            raise ValueError(f"{prefix}.place_id: must be an integer, got null")
    elif not _is_strict_int(raw_place_id):
        raise ValueError(f"{prefix}.place_id: expected integer, got {type(raw_place_id).__name__}")
    else:
        place_id = raw_place_id
        if (
            place_id == 0
            and join_mode == JoinMode.PRIVATE_SERVER_LINK
            and ps_place_id is not None
            and ps_place_id > 0
        ):
            place_id = ps_place_id

    raw_pkg = coalesce_unset(_get_field(raw, "package_name"), "com.roblox.client")
    if not isinstance(raw_pkg, str):
        raise ValueError(f"{prefix}.package_name: expected string, got {type(raw_pkg).__name__}")

    raw_enabled = coalesce_unset(_get_field(raw, "enabled"), True)
    if not isinstance(raw_enabled, bool):
        raise ValueError(f"{prefix}.enabled: expected bool, got {type(raw_enabled).__name__}")

    raw_user_id = coalesce_unset(_get_field(raw, "user_id"), None)
    if raw_user_id is not None and not _is_strict_int(raw_user_id):
        raise ValueError(f"{prefix}.user_id: expected int or null, got {type(raw_user_id).__name__}")

    raw_check = coalesce_unset(_get_field(raw, "check_interval_sec"), 15.0)
    if not _is_finite_number(raw_check):
        raise ValueError(f"{prefix}.check_interval_sec: expected finite number, got {raw_check!r}")

    raw_hb = coalesce_unset(_get_field(raw, "heartbeat_timeout_sec"), 60.0)
    if not _is_finite_number(raw_hb):
        raise ValueError(f"{prefix}.heartbeat_timeout_sec: expected finite number, got {raw_hb!r}")

    raw_max_rejoins = coalesce_unset(_get_field(raw, "max_rejoins_per_hour"), 12)
    if not _is_strict_int(raw_max_rejoins):
        raise ValueError(
            f"{prefix}.max_rejoins_per_hour: expected integer, got {type(raw_max_rejoins).__name__}"
        )

    raw_require_hb = coalesce_unset(_get_field(raw, "require_heartbeat"), False)
    if not isinstance(raw_require_hb, bool):
        raise ValueError(
            f"{prefix}.require_heartbeat: expected bool, got {type(raw_require_hb).__name__}"
        )

    return AccountProfile(
        id=raw_id,
        name=raw_name,
        package_name=raw_pkg,
        enabled=raw_enabled,
        user_id=raw_user_id,
        username=_opt_str("username"),
        place_id=place_id,
        join_mode=join_mode,
        job_id=_opt_str("job_id"),
        private_server_code=norm_ps_code,
        share_code=norm_share_code,
        launch_data=_opt_str("launch_data"),
        executor_workspace=_opt_str("executor_workspace"),
        cookie_env_or_ref=_opt_str("cookie_env_or_ref"),
        backup_cookies_file=_opt_str("backup_cookies_file"),
        check_interval_sec=float(raw_check),
        heartbeat_timeout_sec=float(raw_hb),
        max_rejoins_per_hour=raw_max_rejoins,
        require_heartbeat=raw_require_hb,
    )


def _parse_optimizer(raw: Any) -> OptimizerConfig:
    if raw is UNSET or raw is None:
        return OptimizerConfig()
    if not isinstance(raw, Mapping):
        raise ValueError(f"optimizer: expected object, got {type(raw).__name__}")

    def _bool(name: str, default: bool) -> bool:
        val = coalesce_unset(_get_field(raw, name), default)
        if not isinstance(val, bool):
            raise ValueError(f"optimizer.{name}: expected bool, got {type(val).__name__}")
        return val

    raw_wm_size = coalesce_unset(_get_field(raw, "wm_size"), None)
    if raw_wm_size is not None and not isinstance(raw_wm_size, str):
        raise ValueError(f"optimizer.wm_size: expected string or null, got {type(raw_wm_size).__name__}")

    raw_wm_density = coalesce_unset(_get_field(raw, "wm_density"), None)
    if raw_wm_density is not None and not _is_strict_int(raw_wm_density):
        raise ValueError(
            f"optimizer.wm_density: expected integer or null, got {type(raw_wm_density).__name__}"
        )

    raw_fflags = coalesce_unset(_get_field(raw, "fflags_allowlist_safe"), {})
    if not isinstance(raw_fflags, Mapping):
        raise ValueError(
            f"optimizer.fflags_allowlist_safe: expected object, got {type(raw_fflags).__name__}"
        )

    raw_ram_threshold = coalesce_unset(_get_field(raw, "ram_trim_threshold_percent"), 82.0)
    if not _is_finite_number(raw_ram_threshold):
        raise ValueError(
            f"optimizer.ram_trim_threshold_percent: expected finite number, got {raw_ram_threshold!r}"
        )

    raw_ram_interval = coalesce_unset(_get_field(raw, "ram_trim_interval_sec"), 900.0)
    if not _is_finite_number(raw_ram_interval):
        raise ValueError(
            f"optimizer.ram_trim_interval_sec: expected finite number, got {raw_ram_interval!r}"
        )

    raw_max_ram_mb = coalesce_unset(_get_field(raw, "max_account_ram_mb"), 0)
    if not _is_strict_int(raw_max_ram_mb):
        raise ValueError(
            f"optimizer.max_account_ram_mb: expected integer, got {type(raw_max_ram_mb).__name__}"
        )

    return OptimizerConfig(
        apply_on_start=_bool("apply_on_start", False),
        wm_size=raw_wm_size,
        wm_density=raw_wm_density,
        disable_animations=_bool("disable_animations", False),
        trim_caches=_bool("trim_caches", False),
        wake_lock=_bool("wake_lock", False),
        fflags_allowlist_safe=dict(raw_fflags),
        auto_ram_cleaner=_bool("auto_ram_cleaner", False),
        ram_trim_threshold_percent=float(raw_ram_threshold),
        ram_trim_interval_sec=float(raw_ram_interval),
        max_account_ram_mb=raw_max_ram_mb,
        lua_low_gfx=_bool("lua_low_gfx", False),
    )


def _parse_server(raw: Any) -> ServerConfig:
    if raw is UNSET or raw is None:
        return ServerConfig()
    if not isinstance(raw, Mapping):
        raise ValueError(f"server: expected object, got {type(raw).__name__}")

    raw_host = coalesce_unset(_get_field(raw, "host"), "127.0.0.1")
    if not isinstance(raw_host, str):
        raise ValueError(f"server.host: expected string, got {type(raw_host).__name__}")

    raw_port = coalesce_unset(_get_field(raw, "port"), 8787)
    if raw_port is None or not _is_strict_int(raw_port):
        raise ValueError(f"server.port: expected integer in 1..65535, got {raw_port!r}")

    raw_token = coalesce_unset(_get_field(raw, "auth_token"), None)
    if raw_token is not None and not isinstance(raw_token, str):
        raise ValueError(f"server.auth_token: expected string or null, got {type(raw_token).__name__}")

    return ServerConfig(host=raw_host, port=raw_port, auth_token=raw_token)


def _parse_webhook(raw: Any) -> WebhookConfig:
    if raw is UNSET or raw is None:
        return WebhookConfig()
    if not isinstance(raw, Mapping):
        raise ValueError(f"webhook: expected object, got {type(raw).__name__}")

    raw_enabled = coalesce_unset(_get_field(raw, "enabled"), False)
    if not isinstance(raw_enabled, bool):
        raise ValueError(f"webhook.enabled: expected bool, got {type(raw_enabled).__name__}")

    raw_url = coalesce_unset(_get_field(raw, "url"), None)
    if raw_url is not None and not isinstance(raw_url, str):
        raise ValueError(f"webhook.url: expected string or null, got {type(raw_url).__name__}")

    raw_interval = coalesce_unset(_get_field(raw, "min_interval_sec"), 30.0)
    if not _is_finite_number(raw_interval):
        raise ValueError(f"webhook.min_interval_sec: expected finite number, got {raw_interval!r}")

    raw_role = coalesce_unset(_get_field(raw, "mention_role_id"), None)
    if raw_role is not None and not isinstance(raw_role, str):
        raise ValueError(
            f"webhook.mention_role_id: expected string or null, got {type(raw_role).__name__}"
        )

    return WebhookConfig(
        enabled=raw_enabled,
        url=raw_url,
        min_interval_sec=float(raw_interval),
        mention_role_id=raw_role,
    )


def _parse_discord_bot(raw: Any) -> DiscordBotConfig:
    if raw is UNSET or raw is None:
        return DiscordBotConfig()
    if not isinstance(raw, Mapping):
        raise ValueError(f"discord_bot: expected object, got {type(raw).__name__}")

    raw_enabled = coalesce_unset(_get_field(raw, "enabled"), False)
    if not isinstance(raw_enabled, bool):
        raise ValueError(f"discord_bot.enabled: expected bool, got {type(raw_enabled).__name__}")

    raw_token_ref = coalesce_unset(_get_field(raw, "bot_token_env_or_ref"), None)
    if raw_token_ref is not None and not isinstance(raw_token_ref, str):
        raise ValueError(
            f"discord_bot.bot_token_env_or_ref: expected string or null, got {type(raw_token_ref).__name__}"
        )

    raw_channel = coalesce_unset(_get_field(raw, "channel_id"), None)
    if raw_channel is not None and not isinstance(raw_channel, str):
        raise ValueError(
            f"discord_bot.channel_id: expected string or null, got {type(raw_channel).__name__}"
        )

    raw_allowed = coalesce_unset(_get_field(raw, "allowed_user_ids"), [])
    if not isinstance(raw_allowed, list):
        raise ValueError(
            f"discord_bot.allowed_user_ids: expected list, got {type(raw_allowed).__name__}"
        )
    allowed_ids: list[str] = []
    for idx, item in enumerate(raw_allowed):
        if not isinstance(item, str):
            raise ValueError(
                f"discord_bot.allowed_user_ids[{idx}]: expected string, got {type(item).__name__}"
            )
        allowed_ids.append(item)

    raw_poll = coalesce_unset(_get_field(raw, "poll_interval_sec"), 5.0)
    if not _is_finite_number(raw_poll):
        raise ValueError(
            f"discord_bot.poll_interval_sec: expected finite number, got {raw_poll!r}"
        )

    raw_prefix = coalesce_unset(_get_field(raw, "command_prefix"), "!")
    if not isinstance(raw_prefix, str):
        raise ValueError(
            f"discord_bot.command_prefix: expected string, got {type(raw_prefix).__name__}"
        )

    return DiscordBotConfig(
        enabled=raw_enabled,
        bot_token_env_or_ref=raw_token_ref,
        channel_id=raw_channel,
        allowed_user_ids=allowed_ids,
        poll_interval_sec=float(raw_poll),
        command_prefix=raw_prefix,
    )


def config_from_dict(raw: Mapping[str, Any]) -> PotatoConfig:
    """Deserialize a raw JSON mapping into a validated ``PotatoConfig``."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"Top-level config must be a JSON object, got {type(raw).__name__}")

    raw_schema = coalesce_unset(_get_field(raw, "schema_version"), CONFIG_SCHEMA_VERSION)
    if not _is_strict_int(raw_schema):
        raise ValueError(f"schema_version: expected integer, got {raw_schema!r}")

    raw_tool_name = coalesce_unset(_get_field(raw, "tool_name"), "Potato Rejoin")
    if not isinstance(raw_tool_name, str):
        raise ValueError(f"tool_name: expected string, got {type(raw_tool_name).__name__}")

    raw_backend = coalesce_unset(_get_field(raw, "backend_mode"), BackendMode.AUTO.value)
    if raw_backend is None:
        raise ValueError("backend_mode: cannot be null")
    backend_mode = _parse_enum(BackendMode, raw_backend, "backend_mode")

    raw_adb = coalesce_unset(_get_field(raw, "adb_serial"), None)
    if raw_adb is not None and not isinstance(raw_adb, str):
        raise ValueError(f"adb_serial: expected string or null, got {type(raw_adb).__name__}")

    raw_rish = coalesce_unset(_get_field(raw, "rish_path"), None)
    if raw_rish is not None and not isinstance(raw_rish, str):
        raise ValueError(f"rish_path: expected string or null, got {type(raw_rish).__name__}")

    raw_poll = coalesce_unset(_get_field(raw, "poll_interval_sec"), 5.0)
    if not _is_finite_number(raw_poll):
        raise ValueError(f"poll_interval_sec: expected finite number, got {raw_poll!r}")

    raw_stagger = coalesce_unset(_get_field(raw, "launch_stagger_sec"), 5.0)
    if not _is_finite_number(raw_stagger):
        raise ValueError(f"launch_stagger_sec: expected finite number, got {raw_stagger!r}")

    raw_grace = coalesce_unset(_get_field(raw, "startup_grace_sec"), 45.0)
    if not _is_finite_number(raw_grace):
        raise ValueError(f"startup_grace_sec: expected finite number, got {raw_grace!r}")

    raw_fg = coalesce_unset(_get_field(raw, "check_foreground"), True)
    if not isinstance(raw_fg, bool):
        raise ValueError(f"check_foreground: expected bool, got {type(raw_fg).__name__}")

    raw_screen_check = coalesce_unset(_get_field(raw, "enable_screen_check"), False)
    if not isinstance(raw_screen_check, bool):
        raise ValueError(
            f"enable_screen_check: expected bool, got {type(raw_screen_check).__name__}"
        )

    raw_screen_tap = coalesce_unset(_get_field(raw, "screen_check_tap_reconnect"), False)
    if not isinstance(raw_screen_tap, bool):
        raise ValueError(
            f"screen_check_tap_reconnect: expected bool, got {type(raw_screen_tap).__name__}"
        )

    raw_check_method = coalesce_unset(_get_field(raw, "check_method"), CheckMethod.HYBRID.value)
    if raw_check_method is None:
        raise ValueError("check_method: cannot be null")
    check_method = _parse_enum(CheckMethod, raw_check_method, "check_method")

    raw_pkg_prefixes = coalesce_unset(
        _get_field(raw, "package_prefixes"),
        ["com.roblox", "zam.delt"],
    )
    if not isinstance(raw_pkg_prefixes, list):
        raise ValueError(
            f"package_prefixes: expected list, got {type(raw_pkg_prefixes).__name__}"
        )
    package_prefixes: list[str] = []
    seen_pkg_prefixes: set[str] = set()
    for idx, item in enumerate(raw_pkg_prefixes):
        if not isinstance(item, str):
            raise ValueError(
                f"package_prefixes[{idx}]: expected string, got {type(item).__name__}"
            )
        if not item or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise ValueError(
                f"package_prefixes[{idx}]: must be a non-empty string without whitespace or control characters (got {item!r})"
            )
        if item not in seen_pkg_prefixes:
            seen_pkg_prefixes.add(item)
            package_prefixes.append(item)
    if not package_prefixes:
        raise ValueError("package_prefixes: must contain at least one non-empty prefix")

    raw_freeform = coalesce_unset(_get_field(raw, "freeform_multi_window"), False)
    if not isinstance(raw_freeform, bool):
        raise ValueError(
            f"freeform_multi_window: expected bool, got {type(raw_freeform).__name__}"
        )

    raw_auto_rotate = coalesce_unset(_get_field(raw, "auto_rotate_cookie"), True)
    if not isinstance(raw_auto_rotate, bool):
        raise ValueError(
            f"auto_rotate_cookie: expected bool, got {type(raw_auto_rotate).__name__}"
        )

    raw_auto_guard = coalesce_unset(_get_field(raw, "auto_guard"), False)
    if not isinstance(raw_auto_guard, bool):
        raise ValueError(f"auto_guard: expected bool, got {type(raw_auto_guard).__name__}")

    raw_run_duration = coalesce_unset(_get_field(raw, "run_duration_minutes"), None)
    if raw_run_duration is not None:
        if not _is_strict_int(raw_run_duration) or raw_run_duration <= 0:
            raise ValueError(
                f"run_duration_minutes: must be a positive integer or null (got {raw_run_duration!r})"
            )

    raw_accounts = coalesce_unset(_get_field(raw, "accounts"), [])
    if not isinstance(raw_accounts, list):
        raise ValueError(f"accounts: expected list, got {type(raw_accounts).__name__}")
    accounts = [_parse_account(item, idx) for idx, item in enumerate(raw_accounts)]

    cfg = PotatoConfig(
        schema_version=raw_schema,
        tool_name=raw_tool_name,
        backend_mode=backend_mode,
        adb_serial=raw_adb,
        rish_path=raw_rish,
        poll_interval_sec=float(raw_poll),
        launch_stagger_sec=float(raw_stagger),
        check_foreground=raw_fg,
        accounts=accounts,
        optimizer=_parse_optimizer(_get_field(raw, "optimizer")),
        server=_parse_server(_get_field(raw, "server")),
        webhook=_parse_webhook(_get_field(raw, "webhook")),
        discord_bot=_parse_discord_bot(_get_field(raw, "discord_bot")),
        startup_grace_sec=float(raw_grace),
        enable_screen_check=raw_screen_check,
        screen_check_tap_reconnect=raw_screen_tap,
        check_method=check_method,
        package_prefixes=package_prefixes,
        freeform_multi_window=raw_freeform,
        auto_rotate_cookie=raw_auto_rotate,
        auto_guard=raw_auto_guard,
        run_duration_minutes=raw_run_duration,
    )
    validate_config(cfg)
    return cfg


def config_to_dict(cfg: PotatoConfig) -> dict[str, Any]:
    """Convert a ``PotatoConfig`` instance into a plain JSON-serializable dictionary."""
    data = to_serializable(cfg)
    if not isinstance(data, dict):
        raise TypeError("Expected dict serialization for PotatoConfig")
    return data


def validate_config(cfg: PotatoConfig) -> None:
    """Validate all fields of *cfg* and raise ``ValueError`` listing exact field errors."""
    if not isinstance(cfg, PotatoConfig):
        raise ValueError(f"Expected PotatoConfig instance, got {type(cfg).__name__}")

    errors: list[str] = []

    if not _is_strict_int(cfg.schema_version) or cfg.schema_version != CONFIG_SCHEMA_VERSION:
        errors.append(
            f"schema_version: expected {CONFIG_SCHEMA_VERSION}, got {cfg.schema_version!r}"
        )

    if not isinstance(cfg.tool_name, str) or not cfg.tool_name.strip():
        errors.append("tool_name: must be a non-empty string")

    if not isinstance(cfg.backend_mode, BackendMode):
        try:
            BackendMode(cfg.backend_mode)
        except Exception:
            errors.append(f"backend_mode: invalid mode {cfg.backend_mode!r}")

    if cfg.adb_serial is not None and (
        not isinstance(cfg.adb_serial, str)
        or not cfg.adb_serial.strip()
        or "\x00" in cfg.adb_serial
        or "\n" in cfg.adb_serial
        or "\r" in cfg.adb_serial
    ):
        errors.append("adb_serial: must be null or a non-empty string without NUL/newlines")

    if cfg.rish_path is not None and (
        not isinstance(cfg.rish_path, str)
        or not cfg.rish_path.strip()
        or "\x00" in cfg.rish_path
        or "\n" in cfg.rish_path
        or "\r" in cfg.rish_path
    ):
        errors.append("rish_path: must be null or a non-empty string without NUL/newlines")

    if not _is_finite_number(cfg.poll_interval_sec) or cfg.poll_interval_sec <= 0:
        errors.append(f"poll_interval_sec: must be > 0 (got {cfg.poll_interval_sec!r})")

    if not _is_finite_number(cfg.launch_stagger_sec) or cfg.launch_stagger_sec < 0:
        errors.append(f"launch_stagger_sec: must be >= 0 (got {cfg.launch_stagger_sec!r})")

    if not _is_finite_number(cfg.startup_grace_sec) or cfg.startup_grace_sec < 0:
        errors.append(f"startup_grace_sec: must be >= 0 (got {cfg.startup_grace_sec!r})")

    if not isinstance(cfg.check_foreground, bool):
        errors.append(f"check_foreground: must be bool (got {cfg.check_foreground!r})")

    if not isinstance(cfg.enable_screen_check, bool):
        errors.append(f"enable_screen_check: must be bool (got {cfg.enable_screen_check!r})")

    if not isinstance(cfg.screen_check_tap_reconnect, bool):
        errors.append(
            f"screen_check_tap_reconnect: must be bool (got {cfg.screen_check_tap_reconnect!r})"
        )

    if not isinstance(cfg.check_method, CheckMethod):
        try:
            CheckMethod(cfg.check_method)
        except Exception:
            errors.append(f"check_method: invalid method {cfg.check_method!r}")

    if not isinstance(cfg.package_prefixes, list):
        errors.append("package_prefixes: must be a list")
    elif not cfg.package_prefixes:
        errors.append("package_prefixes: must contain at least one non-empty prefix")
    else:
        deduped_prefixes: list[str] = []
        seen_prefixes: set[str] = set()
        prefixes_valid = True
        for idx, item in enumerate(cfg.package_prefixes):
            if not isinstance(item, str) or not item or any(
                ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in item
            ):
                errors.append(
                    f"package_prefixes[{idx}]: must be a non-empty string without whitespace or control characters (got {item!r})"
                )
                prefixes_valid = False
            elif item not in seen_prefixes:
                seen_prefixes.add(item)
                deduped_prefixes.append(item)
        if prefixes_valid and not deduped_prefixes:
            errors.append("package_prefixes: must contain at least one non-empty prefix")

    if not isinstance(cfg.freeform_multi_window, bool):
        errors.append(
            f"freeform_multi_window: must be bool (got {cfg.freeform_multi_window!r})"
        )

    if not isinstance(cfg.auto_rotate_cookie, bool):
        errors.append(
            f"auto_rotate_cookie: must be bool (got {cfg.auto_rotate_cookie!r})"
        )

    if not isinstance(cfg.auto_guard, bool):
        errors.append(f"auto_guard: must be bool (got {cfg.auto_guard!r})")

    if cfg.run_duration_minutes is not None:
        if not _is_strict_int(cfg.run_duration_minutes) or cfg.run_duration_minutes <= 0:
            errors.append(
                f"run_duration_minutes: must be a positive integer when set (got {cfg.run_duration_minutes!r})"
            )

    # Validate OptimizerConfig
    opt = cfg.optimizer
    if not isinstance(opt, OptimizerConfig):
        errors.append("optimizer: must be an OptimizerConfig instance")
    else:
        for opt_bool_name in ("apply_on_start", "disable_animations", "trim_caches", "wake_lock"):
            opt_bool_val = getattr(opt, opt_bool_name)
            if not isinstance(opt_bool_val, bool):
                errors.append(f"optimizer.{opt_bool_name}: must be bool (got {opt_bool_val!r})")
        if opt.wm_size is not None:
            match = _WM_SIZE_RE.match(opt.wm_size.strip()) if isinstance(opt.wm_size, str) else None
            if not match or int(match.group(1)) <= 0 or int(match.group(2)) <= 0:
                errors.append(f"optimizer.wm_size: must match '<width>x<height>' with positive dimensions (got {opt.wm_size!r})")
        if opt.wm_density is not None:
            if not _is_strict_int(opt.wm_density) or opt.wm_density <= 0:
                errors.append(f"optimizer.wm_density: must be a positive integer when set (got {opt.wm_density!r})")
        if not isinstance(opt.fflags_allowlist_safe, dict):
            errors.append("optimizer.fflags_allowlist_safe: must be a dict")
        else:
            for k, v in opt.fflags_allowlist_safe.items():
                if not isinstance(k, str) or not k.strip():
                    errors.append(f"optimizer.fflags_allowlist_safe: invalid key {k!r}")
                elif not isinstance(v, (bool, int, float, str)):
                    errors.append(
                        f"optimizer.fflags_allowlist_safe[{k!r}]: unsupported value type {type(v).__name__}"
                    )
                elif isinstance(v, float) and not math.isfinite(v):
                    errors.append(
                        f"optimizer.fflags_allowlist_safe[{k!r}]: float value must be finite (got {v!r})"
                    )
        if not isinstance(opt.auto_ram_cleaner, bool):
            errors.append(
                f"optimizer.auto_ram_cleaner: must be bool (got {opt.auto_ram_cleaner!r})"
            )
        if (
            not _is_finite_number(opt.ram_trim_threshold_percent)
            or float(opt.ram_trim_threshold_percent) < 50.0
            or float(opt.ram_trim_threshold_percent) > 99.0
        ):
            errors.append(
                f"optimizer.ram_trim_threshold_percent: must be a finite number in [50.0, 99.0] (got {opt.ram_trim_threshold_percent!r})"
            )
        if (
            not _is_finite_number(opt.ram_trim_interval_sec)
            or float(opt.ram_trim_interval_sec) < 60.0
            or float(opt.ram_trim_interval_sec) > 86400.0
        ):
            errors.append(
                f"optimizer.ram_trim_interval_sec: must be a finite number in [60.0, 86400.0] (got {opt.ram_trim_interval_sec!r})"
            )
        if not _is_strict_int(opt.max_account_ram_mb) or (
            opt.max_account_ram_mb != 0 and not (256 <= opt.max_account_ram_mb <= 16384)
        ):
            errors.append(
                f"optimizer.max_account_ram_mb: must be 0 or an integer in [256, 16384] (got {opt.max_account_ram_mb!r})"
            )
        if not isinstance(opt.lua_low_gfx, bool):
            errors.append(
                f"optimizer.lua_low_gfx: must be bool (got {opt.lua_low_gfx!r})"
            )

    # Validate ServerConfig
    srv = cfg.server
    if not isinstance(srv, ServerConfig):
        errors.append("server: must be a ServerConfig instance")
    else:
        if not isinstance(srv.host, str) or not srv.host.strip() or any(ch.isspace() for ch in srv.host):
            errors.append(f"server.host: must be a non-empty host string without whitespace (got {srv.host!r})")
        if not _is_strict_int(srv.port) or srv.port < 1 or srv.port > 65535:
            errors.append(f"server.port: must be an integer between 1 and 65535 (got {srv.port!r})")
        if srv.auth_token is not None and (not isinstance(srv.auth_token, str) or not srv.auth_token.strip()):
            errors.append("server.auth_token: must be null or a non-empty string")

    # Validate WebhookConfig
    wh = cfg.webhook
    if not isinstance(wh, WebhookConfig):
        errors.append("webhook: must be a WebhookConfig instance")
    else:
        if not isinstance(wh.enabled, bool):
            errors.append(f"webhook.enabled: must be bool (got {wh.enabled!r})")
        if not _is_finite_number(wh.min_interval_sec) or wh.min_interval_sec < 0:
            errors.append(f"webhook.min_interval_sec: must be >= 0 (got {wh.min_interval_sec!r})")
        if wh.enabled is True and (not isinstance(wh.url, str) or not wh.url.strip()):
            errors.append("webhook.url: must be set to an http(s) URL when webhook.enabled is true")
        if wh.url is not None:
            has_bad_chars = isinstance(wh.url, str) and any(
                ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in wh.url
            )
            parsed = urlparse(wh.url) if (isinstance(wh.url, str) and not has_bad_chars) else None
            if parsed is None or parsed.scheme not in ("http", "https") or not parsed.netloc:
                errors.append(f"webhook.url: invalid http(s) URL ({wh.url!r})")
        if wh.mention_role_id is not None and (
            not isinstance(wh.mention_role_id, str) or not wh.mention_role_id.strip()
        ):
            errors.append("webhook.mention_role_id: must be null or a non-empty string")

    # Validate DiscordBotConfig
    db = cfg.discord_bot
    if not isinstance(db, DiscordBotConfig):
        errors.append("discord_bot: must be a DiscordBotConfig instance")
    else:
        if not isinstance(db.enabled, bool):
            errors.append(f"discord_bot.enabled: must be bool (got {db.enabled!r})")
        if not _is_finite_number(db.poll_interval_sec) or float(db.poll_interval_sec) < 1.0:
            errors.append(
                f"discord_bot.poll_interval_sec: must be >= 1.0 (got {db.poll_interval_sec!r})"
            )
        if not isinstance(db.command_prefix, str) or not db.command_prefix.strip():
            errors.append("discord_bot.command_prefix: must be a non-empty string")
        if db.bot_token_env_or_ref is not None and (
            not isinstance(db.bot_token_env_or_ref, str) or not db.bot_token_env_or_ref.strip()
        ):
            errors.append("discord_bot.bot_token_env_or_ref: must be null or a non-empty string")
        if db.channel_id is not None and (
            not isinstance(db.channel_id, str) or not db.channel_id.strip()
        ):
            errors.append("discord_bot.channel_id: must be null or a non-empty string")
        if not isinstance(db.allowed_user_ids, list):
            errors.append("discord_bot.allowed_user_ids: must be a list")
        else:
            for idx, uid in enumerate(db.allowed_user_ids):
                if not isinstance(uid, str) or not uid.strip():
                    errors.append(
                        f"discord_bot.allowed_user_ids[{idx}]: must be a non-empty string"
                    )
        if db.enabled is True:
            if not isinstance(db.bot_token_env_or_ref, str) or not db.bot_token_env_or_ref.strip():
                errors.append(
                    "discord_bot.bot_token_env_or_ref: required when discord_bot.enabled is true"
                )
            if not isinstance(db.channel_id, str) or not db.channel_id.strip():
                errors.append(
                    "discord_bot.channel_id: required when discord_bot.enabled is true"
                )

    # Validate AccountProfile entries
    if not isinstance(cfg.accounts, list):
        errors.append("accounts: must be a list")
    else:
        seen_ids: set[str] = set()
        seen_enabled_packages: dict[str, str] = {}
        for idx, acc in enumerate(cfg.accounts):
            prefix = f"accounts[{idx}]"
            if not isinstance(acc, AccountProfile):
                errors.append(f"{prefix}: must be an AccountProfile instance")
                continue

            if not isinstance(acc.id, str) or not acc.id.strip() or not _ACCOUNT_ID_RE.match(acc.id):
                errors.append(
                    f"{prefix}.id: must be non-empty matching [A-Za-z0-9_.-]+ (got {acc.id!r})"
                )
            elif acc.id in seen_ids:
                errors.append(f"{prefix}.id: duplicate account id {acc.id!r}")
            else:
                seen_ids.add(acc.id)

            if not isinstance(acc.name, str) or not acc.name.strip():
                errors.append(f"{prefix}.name: must be a non-empty string")

            if not isinstance(acc.package_name, str) or not _ANDROID_PACKAGE_RE.match(acc.package_name):
                errors.append(
                    f"{prefix}.package_name: invalid Android package name {acc.package_name!r}"
                )
            elif isinstance(acc.enabled, bool) and acc.enabled:
                prev_id = seen_enabled_packages.get(acc.package_name)
                if prev_id is not None:
                    errors.append(
                        f"{prefix}.package_name: duplicate enabled package_name {acc.package_name!r} "
                        f"(already used by enabled account {prev_id!r})"
                    )
                else:
                    seen_enabled_packages[acc.package_name] = acc.id

            if not isinstance(acc.enabled, bool):
                errors.append(f"{prefix}.enabled: must be bool")

            if acc.user_id is not None:
                if not _is_strict_int(acc.user_id) or acc.user_id <= 0:
                    errors.append(f"{prefix}.user_id: must be > 0 when set (got {acc.user_id!r})")

            if acc.username is not None and (not isinstance(acc.username, str) or not acc.username.strip()):
                errors.append(f"{prefix}.username: must be null or a non-empty string")

            if acc.executor_workspace is not None:
                if (
                    not isinstance(acc.executor_workspace, str)
                    or "\x00" in acc.executor_workspace
                    or "\n" in acc.executor_workspace
                    or "\r" in acc.executor_workspace
                ):
                    errors.append(
                        f"{prefix}.executor_workspace: must be null or a path string without NUL/newlines"
                    )

            if acc.cookie_env_or_ref is not None:
                if (
                    not isinstance(acc.cookie_env_or_ref, str)
                    or "\x00" in acc.cookie_env_or_ref
                    or "\n" in acc.cookie_env_or_ref
                    or "\r" in acc.cookie_env_or_ref
                ):
                    errors.append(
                        f"{prefix}.cookie_env_or_ref: must be null or a string without NUL/newlines"
                    )

            if acc.backup_cookies_file is not None:
                if (
                    not isinstance(acc.backup_cookies_file, str)
                    or not acc.backup_cookies_file.strip()
                    or "\x00" in acc.backup_cookies_file
                    or "\n" in acc.backup_cookies_file
                    or "\r" in acc.backup_cookies_file
                ):
                    errors.append(
                        f"{prefix}.backup_cookies_file: must be null or a non-empty file path without NUL/newlines"
                    )

            try:
                mode = acc.join_mode if isinstance(acc.join_mode, JoinMode) else JoinMode(acc.join_mode)
            except Exception:
                mode = None
                errors.append(f"{prefix}.join_mode: invalid JoinMode {acc.join_mode!r}")

            if not _is_strict_int(acc.place_id) or acc.place_id < 0:
                errors.append(f"{prefix}.place_id: must be a non-negative integer (got {acc.place_id!r})")
            elif mode in (
                JoinMode.PUBLIC,
                JoinMode.JOB_ID,
                JoinMode.PRIVATE_SERVER_LINK,
                JoinMode.AUTO_HOP,
            ) and acc.place_id <= 0:
                errors.append(
                    f"{prefix}.place_id: must be > 0 for join_mode={mode.value!r} (got {acc.place_id!r})"
                )

            if mode == JoinMode.JOB_ID:
                if not isinstance(acc.job_id, str) or not acc.job_id.strip():
                    errors.append(f"{prefix}.job_id: required non-empty string for join_mode='job_id'")
            elif mode == JoinMode.PRIVATE_SERVER_LINK:
                if not isinstance(acc.private_server_code, str) or not acc.private_server_code.strip():
                    errors.append(
                        f"{prefix}.private_server_code: required non-empty string for join_mode='private_server_link'"
                    )
            elif mode == JoinMode.SHARE_LINK:
                if not isinstance(acc.share_code, str) or not acc.share_code.strip():
                    errors.append(
                        f"{prefix}.share_code: required non-empty string for join_mode='share_link'"
                    )

            if acc.launch_data is not None:
                if not isinstance(acc.launch_data, str):
                    errors.append(f"{prefix}.launch_data: must be string or null")
                else:
                    byte_len = len(acc.launch_data.encode("utf-8"))
                    if byte_len > MAX_LAUNCH_DATA_BYTES:
                        errors.append(
                            f"{prefix}.launch_data: exceeds {MAX_LAUNCH_DATA_BYTES} UTF-8 bytes ({byte_len} bytes)"
                        )

            if not _is_finite_number(acc.check_interval_sec) or acc.check_interval_sec <= 0:
                errors.append(
                    f"{prefix}.check_interval_sec: must be > 0 (got {acc.check_interval_sec!r})"
                )

            if not _is_finite_number(acc.heartbeat_timeout_sec) or acc.heartbeat_timeout_sec <= 0:
                errors.append(
                    f"{prefix}.heartbeat_timeout_sec: must be > 0 (got {acc.heartbeat_timeout_sec!r})"
                )

            if not _is_strict_int(acc.max_rejoins_per_hour) or acc.max_rejoins_per_hour < 0:
                errors.append(
                    f"{prefix}.max_rejoins_per_hour: must be an integer >= 0 (got {acc.max_rejoins_per_hour!r})"
                )

            if not isinstance(acc.require_heartbeat, bool):
                errors.append(
                    f"{prefix}.require_heartbeat: must be bool (got {acc.require_heartbeat!r})"
                )

    if errors:
        raise ValueError("Invalid configuration:\n- " + "\n- ".join(errors))


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not allowed: {token!r}")


def load_config(path: str | Path) -> PotatoConfig:
    """Read, parse, and validate a JSON configuration file from *path*."""
    target = Path(path)
    raw_text = target.read_text(encoding="utf-8-sig")
    try:
        parsed = json.loads(raw_text, parse_constant=_reject_non_finite_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {target}: {exc}") from exc
    return config_from_dict(parsed)


def save_config(cfg: PotatoConfig, path: str | Path) -> Path:
    """Validate *cfg* and write it atomically to *path* via temp file + ``os.replace``."""
    validate_config(cfg)
    target = Path(path)
    payload = config_to_dict(cfg)
    if isinstance(payload.get("package_prefixes"), list):
        payload["package_prefixes"] = list(dict.fromkeys(payload["package_prefixes"]))
    encoded = (
        json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")

    try:
        if target.is_file() and target.stat().st_size == len(encoded):
            if target.read_bytes() == encoded:
                return target
    except OSError:
        pass

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return target


def default_example_config() -> PotatoConfig:
    """Return a ready-to-customize default ``PotatoConfig`` with Global and VNG examples."""
    return PotatoConfig(
        schema_version=CONFIG_SCHEMA_VERSION,
        tool_name="Potato Rejoin",
        backend_mode=BackendMode.AUTO,
        adb_serial=None,
        rish_path=None,
        poll_interval_sec=5.0,
        launch_stagger_sec=6.0,
        check_foreground=True,
        accounts=[
            AccountProfile(
                id="acc-global-1",
                name="Main Farm (Global)",
                package_name="com.roblox.client",
                enabled=True,
                user_id=None,
                username=None,
                place_id=2753915549,
                join_mode=JoinMode.PUBLIC,
                job_id=None,
                private_server_code=None,
                share_code=None,
                launch_data="mode=afk",
                executor_workspace="/storage/emulated/0/Delta/Workspace",
                cookie_env_or_ref="env:ROBLOX_COOKIE_1",
                backup_cookies_file=None,
                check_interval_sec=15.0,
                heartbeat_timeout_sec=60.0,
                max_rejoins_per_hour=12,
                require_heartbeat=False,
            ),
            AccountProfile(
                id="acc-vng-2",
                name="Alt Farm (VNG)",
                package_name="com.roblox.client.vnggames",
                enabled=False,
                user_id=None,
                username=None,
                place_id=2753915549,
                join_mode=JoinMode.AUTO_HOP,
                job_id=None,
                private_server_code=None,
                share_code=None,
                launch_data=None,
                executor_workspace="/storage/emulated/0/Codex/Workspace",
                cookie_env_or_ref="env:ROBLOX_COOKIE_2",
                backup_cookies_file=None,
                check_interval_sec=15.0,
                heartbeat_timeout_sec=60.0,
                max_rejoins_per_hour=12,
                require_heartbeat=False,
            ),
        ],
        optimizer=OptimizerConfig(
            apply_on_start=False,
            wm_size="540x960",
            wm_density=240,
            disable_animations=True,
            trim_caches=False,
            wake_lock=True,
            fflags_allowlist_safe={
                "DFIntTextureQualityOverride": 1,
                "FFlagDebugSkyGray": True,
                "FFlagDebugGraphicsPreferOpenGL": True,
            },
            auto_ram_cleaner=False,
            ram_trim_threshold_percent=82.0,
            ram_trim_interval_sec=900.0,
            max_account_ram_mb=0,
            lua_low_gfx=False,
        ),
        server=ServerConfig(
            host="127.0.0.1",
            port=8787,
            auth_token=None,
        ),
        webhook=WebhookConfig(
            enabled=False,
            url=None,
            min_interval_sec=60.0,
            mention_role_id=None,
        ),
        discord_bot=DiscordBotConfig(
            enabled=False,
            bot_token_env_or_ref=None,
            channel_id=None,
            allowed_user_ids=[],
            poll_interval_sec=5.0,
            command_prefix="!",
        ),
        startup_grace_sec=45.0,
        enable_screen_check=False,
        screen_check_tap_reconnect=False,
        check_method=CheckMethod.HYBRID,
        package_prefixes=["com.roblox", "zam.delt"],
        freeform_multi_window=False,
        auto_rotate_cookie=True,
        auto_guard=False,
        run_duration_minutes=None,
    )


__all__ = [
    "config_from_dict",
    "config_to_dict",
    "default_example_config",
    "load_config",
    "save_config",
    "validate_config",
]
