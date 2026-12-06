"""Comprehensive unit tests for models, config schema/validation, and error policy."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from potato_rejoin.config import (
    config_from_dict,
    config_to_dict,
    default_example_config,
    load_config,
    save_config,
    validate_config,
)
from potato_rejoin.error_policy import (
    ERROR_POLICY_TABLE,
    HourlyCircuitBreaker,
    compute_backoff_delay,
    evaluate_recovery,
    get_error_policy,
    parse_error_code_from_message,
)
from potato_rejoin.models import (
    CONFIG_SCHEMA_VERSION,
    MAX_LAUNCH_DATA_BYTES,
    UNSET,
    AccountProfile,
    BackendMode,
    HeartbeatPayload,
    JoinMode,
    OptimizerConfig,
    PotatoConfig,
    RecoveryAction,
    ServerConfig,
    WebhookConfig,
    coalesce_unset,
    is_set,
    is_unset,
    to_serializable,
)


class TestUnsetSentinelAndModels(unittest.TestCase):
    """Verify UNSET vs None vs 0 distinction and model serialization."""

    def test_unset_sentinel_semantics(self) -> None:
        self.assertTrue(is_unset(UNSET))
        self.assertFalse(is_unset(None))
        self.assertFalse(is_unset(0))
        self.assertFalse(is_unset(0.0))
        self.assertFalse(is_unset(""))
        self.assertFalse(is_unset(False))

        self.assertFalse(is_set(UNSET))
        self.assertTrue(is_set(None))
        self.assertTrue(is_set(0))
        self.assertTrue(is_set(False))

        self.assertEqual(coalesce_unset(UNSET, 42), 42)
        self.assertIsNone(coalesce_unset(None, 42))
        self.assertEqual(coalesce_unset(0, 42), 0)
        self.assertEqual(coalesce_unset(False, True), False)

    def test_heartbeat_payload_preserves_zero_vs_none(self) -> None:
        payload_zero = HeartbeatPayload.from_dict(
            {
                "ts": 0,
                "accountId": "acc-1",
                "packageName": "com.roblox.client",
                "userId": 0,
                "placeId": 0,
                "fps": 0.0,
                "errorCode": 0,
                "message": "ok",
            },
            source="http",
            received_at=100.5,
        )
        self.assertEqual(payload_zero.timestamp, 0.0)
        self.assertEqual(payload_zero.user_id, 0)
        self.assertEqual(payload_zero.place_id, 0)
        self.assertEqual(payload_zero.fps, 0.0)
        self.assertEqual(payload_zero.error_code, 0)
        self.assertEqual(payload_zero.source, "http")
        self.assertEqual(payload_zero.received_at, 100.5)

        payload_omitted = HeartbeatPayload.from_dict({"timestamp": 1234.5})
        self.assertIsNone(payload_omitted.user_id)
        self.assertIsNone(payload_omitted.place_id)
        self.assertIsNone(payload_omitted.fps)
        self.assertIsNone(payload_omitted.error_code)

        with self.assertRaises(ValueError):
            HeartbeatPayload.from_dict({"timestamp": 1.0, "userId": True})

    def test_to_serializable_skips_unset_keeps_zero_and_none(self) -> None:
        raw = {
            "omitted": UNSET,
            "zero": 0,
            "none": None,
            "mode": JoinMode.PUBLIC,
            "nested": [UNSET, 0, None, BackendMode.MOCK],
        }
        serialized = to_serializable(raw)
        self.assertNotIn("omitted", serialized)
        self.assertIn("zero", serialized)
        self.assertEqual(serialized["zero"], 0)
        self.assertIn("none", serialized)
        self.assertIsNone(serialized["none"])
        self.assertEqual(serialized["mode"], "public")
        self.assertEqual(serialized["nested"], [0, None, "mock"])


class TestConfigValidationAndPersistence(unittest.TestCase):
    """Verify config loading, saving, schema constraints, and launchData checks."""

    def test_example_config_file_is_valid_and_matches_default(self) -> None:
        example_path = PROJECT_ROOT / "config.example.json"
        self.assertTrue(example_path.is_file(), "config.example.json must exist")
        loaded = load_config(example_path)
        self.assertEqual(loaded.schema_version, CONFIG_SCHEMA_VERSION)
        self.assertGreaterEqual(len(loaded.accounts), 2)
        self.assertEqual(loaded.accounts[0].package_name, "com.roblox.client")
        self.assertEqual(loaded.accounts[1].package_name, "com.roblox.client.vnggames")
        validate_config(loaded)

        default_cfg = default_example_config()
        self.assertEqual(config_to_dict(loaded), config_to_dict(default_cfg))

    def test_atomic_save_and_reload_roundtrip(self) -> None:
        cfg = default_example_config()
        cfg.backend_mode = BackendMode.MOCK
        cfg.accounts[0].max_rejoins_per_hour = 0
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "nested" / "potato.json"
            saved_path = save_config(cfg, target)
            self.assertEqual(saved_path, target)
            reloaded = load_config(target)
            self.assertEqual(reloaded.backend_mode, BackendMode.MOCK)
            self.assertEqual(reloaded.accounts[0].max_rejoins_per_hour, 0)
            leftovers = [p.name for p in target.parent.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    def test_launch_data_utf8_byte_limit(self) -> None:
        cfg = default_example_config()
        # Exactly 200 ASCII bytes is valid
        cfg.accounts[0].launch_data = "a" * MAX_LAUNCH_DATA_BYTES
        validate_config(cfg)

        # 201 ASCII bytes is rejected
        cfg.accounts[0].launch_data = "a" * (MAX_LAUNCH_DATA_BYTES + 1)
        with self.assertRaises(ValueError) as ctx:
            validate_config(cfg)
        self.assertIn("launch_data", str(ctx.exception))

        # Multi-byte UTF-8: 67 chars of 3-byte Vietnamese/Unicode = 201 bytes -> rejected
        three_byte_char = "\u1ebf"  # "ế", 3 UTF-8 bytes
        self.assertEqual(len(three_byte_char.encode("utf-8")), 3)
        cfg.accounts[0].launch_data = three_byte_char * 67
        self.assertEqual(len(cfg.accounts[0].launch_data), 67)
        with self.assertRaises(ValueError) as ctx_utf8:
            validate_config(cfg)
        self.assertIn("201 bytes", str(ctx_utf8.exception))

    def test_place_id_zero_vs_share_link_and_invalid_modes(self) -> None:
        # share_link allows omitted/0 place_id when share_code is given
        share_raw = {
            "accounts": [
                {
                    "id": "share-acc",
                    "name": "Share Link Account",
                    "join_mode": "share_link",
                    "share_code": "abc123def",
                }
            ]
        }
        share_cfg = config_from_dict(share_raw)
        self.assertEqual(share_cfg.accounts[0].place_id, 0)
        self.assertEqual(share_cfg.accounts[0].join_mode, JoinMode.SHARE_LINK)

        # public mode with place_id=0 must fail (unset vs 0 distinct from share_link)
        with self.assertRaises(ValueError):
            config_from_dict(
                {
                    "accounts": [
                        {
                            "id": "pub-zero",
                            "name": "Bad Public",
                            "join_mode": "public",
                            "place_id": 0,
                        }
                    ]
                }
            )

        # public mode with omitted place_id must fail
        with self.assertRaises(ValueError):
            config_from_dict(
                {
                    "accounts": [
                        {
                            "id": "pub-unset",
                            "name": "Missing Place",
                            "join_mode": "public",
                        }
                    ]
                }
            )

        # job_id required when join_mode='job_id'
        with self.assertRaises(ValueError):
            config_from_dict(
                {
                    "accounts": [
                        {
                            "id": "job-missing",
                            "name": "Missing Job",
                            "join_mode": "job_id",
                            "place_id": 12345,
                        }
                    ]
                }
            )

        # private_server_code required when join_mode='private_server_link'
        with self.assertRaises(ValueError):
            config_from_dict(
                {
                    "accounts": [
                        {
                            "id": "ps-missing",
                            "name": "Missing PS",
                            "join_mode": "private_server_link",
                            "place_id": 12345,
                        }
                    ]
                }
            )

    def test_invalid_configs_rejected_with_clear_errors(self) -> None:
        base_acc = AccountProfile(id="a1", name="Acc 1", place_id=123456)

        bad_cases: list[tuple[str, PotatoConfig]] = [
            ("schema_version", PotatoConfig(schema_version=99, accounts=[base_acc])),
            ("poll_interval_sec", PotatoConfig(poll_interval_sec=0.0, accounts=[base_acc])),
            ("launch_stagger_sec", PotatoConfig(launch_stagger_sec=-1.0, accounts=[base_acc])),
            ("startup_grace_sec", PotatoConfig(startup_grace_sec=float("nan"), accounts=[base_acc])),
            (
                "package_name",
                PotatoConfig(
                    accounts=[AccountProfile(id="a1", name="Acc", package_name="roblox", place_id=1)]
                ),
            ),
            (
                "duplicate account id",
                PotatoConfig(
                    accounts=[
                        AccountProfile(id="dup", name="One", place_id=1),
                        AccountProfile(id="dup", name="Two", place_id=2),
                    ]
                ),
            ),
            (
                "server.port",
                PotatoConfig(server=ServerConfig(port=0), accounts=[base_acc]),
            ),
            (
                "server.port",
                PotatoConfig(server=ServerConfig(port=70000), accounts=[base_acc]),
            ),
            (
                "webhook.url",
                PotatoConfig(webhook=WebhookConfig(enabled=True, url=None), accounts=[base_acc]),
            ),
            (
                "webhook.url",
                PotatoConfig(
                    webhook=WebhookConfig(enabled=True, url="ftp://invalid.local/hook"),
                    accounts=[base_acc],
                ),
            ),
            (
                "optimizer.wm_size",
                PotatoConfig(optimizer=OptimizerConfig(wm_size="0x720"), accounts=[base_acc]),
            ),
            (
                "optimizer.wm_density",
                PotatoConfig(optimizer=OptimizerConfig(wm_density=-10), accounts=[base_acc]),
            ),
            (
                "max_rejoins_per_hour",
                PotatoConfig(
                    accounts=[
                        AccountProfile(id="a1", name="Acc", place_id=1, max_rejoins_per_hour=-1)
                    ]
                ),
            ),
        ]
        for expected_fragment, bad_cfg in bad_cases:
            with self.subTest(expected=expected_fragment):
                with self.assertRaises(ValueError) as ctx:
                    validate_config(bad_cfg)
                self.assertIn(expected_fragment, str(ctx.exception))

        # Invalid JSON file error
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_json = Path(tmpdir) / "bad.json"
            bad_json.write_text("{broken json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(bad_json)

        # Boolean masquerading as port integer
        with self.assertRaises(ValueError):
            config_from_dict({"server": {"port": True}})

        # Duplicate enabled package_name is rejected cleanly, while disabled backups may share package_name
        with self.assertRaises(ValueError) as ctx_dup_pkg:
            validate_config(
                PotatoConfig(
                    accounts=[
                        AccountProfile(id="a1", name="Acc 1", package_name="com.roblox.client", enabled=True, place_id=1),
                        AccountProfile(id="a2", name="Acc 2", package_name="com.roblox.client", enabled=True, place_id=2),
                    ]
                )
            )
        self.assertIn("duplicate enabled package_name", str(ctx_dup_pkg.exception))

        validate_config(
            PotatoConfig(
                accounts=[
                    AccountProfile(id="a1", name="Acc 1", package_name="com.roblox.client", enabled=True, place_id=1),
                    AccountProfile(id="a2", name="Backup", package_name="com.roblox.client", enabled=False, place_id=2),
                ]
            )
        )


class TestErrorPolicyAndCircuitBreaker(unittest.TestCase):
    """Verify Roblox error code policies, backoff math, and hourly circuit breaker."""

    def test_required_roblox_error_codes_present_and_accurate(self) -> None:
        required_codes = [264, 268, 274, 277, 278, 279, 280, 524, 529, 772, 773]
        for code in required_codes:
            entry = get_error_policy(code)
            self.assertIsNotNone(entry, f"Missing policy for Roblox error code {code}")

        # Specific behavioral assertions
        self.assertEqual(get_error_policy(264).action, RecoveryAction.REJOIN_COOLDOWN)
        self.assertGreaterEqual(get_error_policy(264).base_cooldown_sec, 30.0)

        p268 = get_error_policy(268)
        self.assertEqual(p268.action, RecoveryAction.FORCE_STOP_CLEAN_WAIT)
        self.assertTrue(p268.force_stop)
        self.assertTrue(p268.clean_cache)

        p274 = get_error_policy(274)
        self.assertEqual(p274.action, RecoveryAction.SERVER_HOP)
        self.assertTrue(p274.clear_job_id)

        self.assertEqual(get_error_policy(277).action, RecoveryAction.REJOIN_SAME)
        self.assertEqual(get_error_policy(278).action, RecoveryAction.REJOIN_SAME)
        self.assertEqual(get_error_policy(279).action, RecoveryAction.BACKOFF_EXPONENTIAL)

        p280 = get_error_policy(280)
        self.assertEqual(p280.action, RecoveryAction.STOP_ALERT_OUTDATED)
        self.assertTrue(p280.halt_account)

        for restricted_code in (524, 773):
            entry = get_error_policy(restricted_code)
            self.assertEqual(entry.action, RecoveryAction.STOP_ALERT_RESTRICTED)
            self.assertTrue(entry.halt_account)

        self.assertEqual(get_error_policy(529).action, RecoveryAction.BACKOFF_EXPONENTIAL)

        p772 = get_error_policy(772)
        self.assertEqual(p772.action, RecoveryAction.SERVER_HOP)
        self.assertTrue(p772.clear_job_id)

        # Ensure all entries in ERROR_POLICY_TABLE have sane cooldown bounds
        for code, entry in ERROR_POLICY_TABLE.items():
            self.assertEqual(code, entry.code)
            self.assertGreaterEqual(entry.max_cooldown_sec, entry.base_cooldown_sec)

    def test_evaluate_recovery_for_halt_and_error_zero_distinction(self) -> None:
        # Code 280 halts auto-rejoin cleanly
        dec_280 = evaluate_recovery(error_code=280, account_id="acc1", max_rejoins_per_hour=10)
        self.assertFalse(dec_280.should_rejoin)
        self.assertTrue(dec_280.halt_account)
        self.assertTrue(dec_280.alert_required)
        self.assertEqual(dec_280.action, RecoveryAction.STOP_ALERT_OUTDATED)

        # Code 267 escalates to halt if permanent ban text is present
        dec_267_ban = evaluate_recovery(
            error_code=267,
            message="You have been permanently banned from this experience",
        )
        self.assertFalse(dec_267_ban.should_rejoin)
        self.assertTrue(dec_267_ban.halt_account)
        self.assertEqual(dec_267_ban.action, RecoveryAction.STOP_ALERT_RESTRICTED)

        # error_code=0 must NOT be treated as None (must not fall back to parsing message)
        dec_zero = evaluate_recovery(
            error_code=0,
            message="Disconnect reason received: 277",
        )
        self.assertEqual(dec_zero.error_code, 0)
        self.assertEqual(dec_zero.action, RecoveryAction.REJOIN_COOLDOWN)
        self.assertIn("Unknown Roblox error code 0", dec_zero.reason)

        # error_code=None extracts code from message
        dec_extracted = evaluate_recovery(
            error_code=None,
            message="Sending disconnect with reason: 277",
        )
        self.assertEqual(dec_extracted.error_code, 277)
        self.assertEqual(dec_extracted.action, RecoveryAction.REJOIN_SAME)
        self.assertEqual(parse_error_code_from_message("Error Code: 529"), 529)
        self.assertIsNone(parse_error_code_from_message("no code here"))

    def test_exponential_backoff_calculation(self) -> None:
        self.assertEqual(compute_backoff_delay(0, base_sec=10.0, max_sec=100.0), 10.0)
        self.assertEqual(compute_backoff_delay(1, base_sec=10.0, max_sec=100.0), 20.0)
        self.assertEqual(compute_backoff_delay(2, base_sec=10.0, max_sec=100.0), 40.0)
        self.assertEqual(compute_backoff_delay(3, base_sec=10.0, max_sec=100.0), 80.0)
        self.assertEqual(compute_backoff_delay(4, base_sec=10.0, max_sec=100.0), 100.0)
        self.assertEqual(compute_backoff_delay(99, base_sec=10.0, max_sec=100.0), 100.0)
        self.assertEqual(compute_backoff_delay(3, base_sec=0.0, max_sec=100.0), 0.0)

        with self.assertRaises(ValueError):
            compute_backoff_delay(1, base_sec=-1.0)
        with self.assertRaises(ValueError):
            compute_backoff_delay(1, factor=0.5)

        # evaluate_recovery uses exponential backoff when consecutive_failures > 0 or BACKOFF_EXPONENTIAL
        d0 = evaluate_recovery(error_code=279, consecutive_failures=0)
        d1 = evaluate_recovery(error_code=279, consecutive_failures=1)
        d2 = evaluate_recovery(error_code=279, consecutive_failures=2)
        self.assertEqual(d0.cooldown_sec, 10.0)
        self.assertEqual(d1.cooldown_sec, 20.0)
        self.assertEqual(d2.cooldown_sec, 40.0)

    def test_hourly_circuit_breaker_sliding_window(self) -> None:
        now = 1000.0
        breaker = HourlyCircuitBreaker(window_sec=3600.0, clock=lambda: now)

        self.assertTrue(breaker.can_rejoin("acc1", max_rejoins_per_hour=3))
        self.assertEqual(breaker.remaining_quota("acc1", 3), 3)

        breaker.record_rejoin("acc1", now=1000.0)
        breaker.record_rejoin("acc1", now=1200.0)
        breaker.record_rejoin("acc1", now=1500.0)

        self.assertEqual(breaker.count_in_window("acc1", now=1600.0), 3)
        self.assertFalse(breaker.can_rejoin("acc1", max_rejoins_per_hour=3, now=1600.0))
        self.assertEqual(breaker.remaining_quota("acc1", 3, now=1600.0), 0)
        self.assertAlmostEqual(
            breaker.seconds_until_next_slot("acc1", 3, now=1600.0),
            3000.0,
        )

        # Other accounts remain unaffected
        self.assertTrue(breaker.can_rejoin("acc2", max_rejoins_per_hour=3, now=1600.0))

        # Integration with evaluate_recovery trips cleanly
        tripped = evaluate_recovery(
            error_code=277,
            account_id="acc1",
            max_rejoins_per_hour=3,
            circuit_breaker=breaker,
            now=1600.0,
        )
        self.assertFalse(tripped.should_rejoin)
        self.assertTrue(tripped.circuit_breaker_tripped)
        self.assertTrue(tripped.halt_account)
        self.assertAlmostEqual(tripped.cooldown_sec, 3000.0)

        # Once oldest event expires past 3600s window, budget reopens
        self.assertTrue(breaker.can_rejoin("acc1", max_rejoins_per_hour=3, now=4600.0))
        self.assertEqual(breaker.count_in_window("acc1", now=4600.0), 2)
        self.assertFalse(breaker.can_rejoin("acc1", max_rejoins_per_hour=0, now=4600.0))

        breaker.reset("acc1")
        self.assertEqual(breaker.count_in_window("acc1", now=4600.0), 0)


if __name__ == "__main__":
    unittest.main()
