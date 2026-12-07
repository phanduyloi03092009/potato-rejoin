"""Potato Rejoin — stdlib-only Roblox Mobile watchdog and auto-rejoin orchestrator."""

from __future__ import annotations

import importlib
from typing import Any

__version__ = "0.1.0"

_LAZY_SUBMODULES: frozenset[str] = frozenset(
    {
        "backends",
        "cli",
        "config",
        "cookie_vault",
        "discord_bot",
        "engine",
        "error_policy",
        "heartbeat",
        "launcher",
        "models",
        "optimizer",
        "parsers",
        "roblox_api",
        "screen_detector",
        "server",
        "setup_wizard",
        "termux_menu",
        "webhook",
    }
)

_LAZY_EXPORTS: dict[str, str] = {
    # backends
    "get_system_memory_percent": "backends",
    # config
    "config_from_dict": "config",
    "config_to_dict": "config",
    "default_example_config": "config",
    "load_config": "config",
    "save_config": "config",
    "validate_config": "config",
    # cookie_vault
    "CookieLogoutResult": "cookie_vault",
    "NoValidBackupCookieError": "cookie_vault",
    "batch_import_account_entries": "cookie_vault",
    "batch_import_and_verify_cookies": "cookie_vault",
    "fix_login_cookie": "cookie_vault",
    "hash_cookie_token": "cookie_vault",
    "load_account_entries_from_file": "cookie_vault",
    "load_cookies_from_file": "cookie_vault",
    "logout_cookie": "cookie_vault",
    "parse_account_entry_line": "cookie_vault",
    "rotate_backup_cookie": "cookie_vault",
    "sync_cookies_from_device_clones": "cookie_vault",
    # discord_bot
    "DiscordBotController": "discord_bot",
    # engine
    "WatchdogEngine": "engine",
    "resolve_cookie_ref": "engine",
    "resolve_secret_ref": "engine",
    # error_policy
    "ERROR_POLICY_TABLE": "error_policy",
    "ErrorPolicyEntry": "error_policy",
    "HourlyCircuitBreaker": "error_policy",
    "compute_backoff_delay": "error_policy",
    "evaluate_recovery": "error_policy",
    "get_error_policy": "error_policy",
    "parse_error_code_from_message": "error_policy",
    # heartbeat
    "read_all_workspace_heartbeats": "heartbeat",
    # launcher
    "build_ios_shortcut_links": "launcher",
    # models
    "CONFIG_SCHEMA_VERSION": "models",
    "MAX_LAUNCH_DATA_BYTES": "models",
    "UNSET": "models",
    "AccountProfile": "models",
    "AccountRuntimeStatus": "models",
    "BackendMode": "models",
    "CheckMethod": "models",
    "DetectionEvent": "models",
    "DiscordBotConfig": "models",
    "HeartbeatPayload": "models",
    "JoinMode": "models",
    "OptimizerConfig": "models",
    "PotatoConfig": "models",
    "ProcessSample": "models",
    "RecoveryAction": "models",
    "RecoveryDecision": "models",
    "ServerConfig": "models",
    "UnsetType": "models",
    "WebhookConfig": "models",
    "coalesce_unset": "models",
    "is_set": "models",
    "is_unset": "models",
    "to_serializable": "models",
    # optimizer
    "get_android_id": "optimizer",
    "send_trim_memory": "optimizer",
    "set_android_id": "optimizer",
    "set_freeform_multi_window": "optimizer",
    "trim_running_packages_memory": "optimizer",
    # parsers
    "compute_host_cpu_percent": "parsers",
    "parse_host_cpu_stat": "parsers",
    "parse_meminfo_percent": "parsers",
    # screen_detector
    "ScreenAnalysisResult": "screen_detector",
    "analyze_roblox_screen": "screen_detector",
    "decode_png_rgba": "screen_detector",
    "encode_png_rgba": "screen_detector",
    # setup_wizard
    "EXECUTOR_PRESETS": "setup_wizard",
    "auto_setup_config": "setup_wizard",
    "deploy_lua_bridge": "setup_wizard",
    "discover_executor_paths": "setup_wizard",
    "read_bridge_template_text": "setup_wizard",
    "render_customized_bridge_luau": "setup_wizard",
    # termux_menu
    "build_menu_status_header": "termux_menu",
    "detect_magisk_permission_warning": "termux_menu",
    "get_responsive_menu_width": "termux_menu",
    "install_termux_boot_script": "termux_menu",
    "install_termux_shortcut_and_alias": "termux_menu",
    "read_tail_log_lines": "termux_menu",
    "run_builtin_wakelock_loop": "termux_menu",
    "run_quick_setup_wizard": "termux_menu",
    "run_shouko_menu": "termux_menu",
    "run_simple_menu": "termux_menu",
    "run_termux_menu": "termux_menu",
    "setup_shizuku_pair_in_termux": "termux_menu",
}


def __getattr__(name: str) -> Any:
    if name in _LAZY_SUBMODULES:
        mod = importlib.import_module(f".{name}", __name__)
        globals()[name] = mod
        return mod
    mod_name = _LAZY_EXPORTS.get(name)
    if mod_name is not None:
        mod = importlib.import_module(f".{mod_name}", __name__)
        val = getattr(mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "AccountProfile",
    "AccountRuntimeStatus",
    "BackendMode",
    "CONFIG_SCHEMA_VERSION",
    "CheckMethod",
    "CookieLogoutResult",
    "DetectionEvent",
    "DiscordBotConfig",
    "DiscordBotController",
    "ERROR_POLICY_TABLE",
    "EXECUTOR_PRESETS",
    "ErrorPolicyEntry",
    "HeartbeatPayload",
    "HourlyCircuitBreaker",
    "JoinMode",
    "MAX_LAUNCH_DATA_BYTES",
    "NoValidBackupCookieError",
    "OptimizerConfig",
    "PotatoConfig",
    "ProcessSample",
    "RecoveryAction",
    "RecoveryDecision",
    "ScreenAnalysisResult",
    "ServerConfig",
    "UNSET",
    "UnsetType",
    "WatchdogEngine",
    "WebhookConfig",
    "__version__",
    "analyze_roblox_screen",
    "auto_setup_config",
    "batch_import_account_entries",
    "batch_import_and_verify_cookies",
    "build_ios_shortcut_links",
    "build_menu_status_header",
    "coalesce_unset",
    "compute_backoff_delay",
    "compute_host_cpu_percent",
    "config_from_dict",
    "config_to_dict",
    "decode_png_rgba",
    "default_example_config",
    "deploy_lua_bridge",
    "detect_magisk_permission_warning",
    "discover_executor_paths",
    "encode_png_rgba",
    "evaluate_recovery",
    "fix_login_cookie",
    "get_android_id",
    "get_error_policy",
    "get_responsive_menu_width",
    "get_system_memory_percent",
    "hash_cookie_token",
    "install_termux_boot_script",
    "install_termux_shortcut_and_alias",
    "is_set",
    "is_unset",
    "load_account_entries_from_file",
    "load_config",
    "load_cookies_from_file",
    "logout_cookie",
    "parse_account_entry_line",
    "parse_error_code_from_message",
    "parse_host_cpu_stat",
    "parse_meminfo_percent",
    "read_all_workspace_heartbeats",
    "read_bridge_template_text",
    "read_tail_log_lines",
    "render_customized_bridge_luau",
    "resolve_cookie_ref",
    "resolve_secret_ref",
    "rotate_backup_cookie",
    "run_builtin_wakelock_loop",
    "run_quick_setup_wizard",
    "run_shouko_menu",
    "run_simple_menu",
    "run_termux_menu",
    "save_config",
    "screen_detector",
    "send_trim_memory",
    "set_android_id",
    "set_freeform_multi_window",
    "setup_shizuku_pair_in_termux",
    "setup_wizard",
    "sync_cookies_from_device_clones",
    "termux_menu",
    "to_serializable",
    "trim_running_packages_memory",
    "validate_config",
]
