"""Comprehensive unit tests for parsers, launcher, cookie_vault, optimizer, and backends."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from potato_rejoin.backends import (
    AdbBackend,
    MockBackend,
    RootBackend,
    ShizukuBackend,
    TermuxNonRootBackend,
    create_backend,
    detect_environment,
)
from potato_rejoin.cookie_vault import (
    ROBLOX_COOKIE_HOST,
    ROBLOX_COOKIE_NAME,
    ROBLOX_COOKIE_PREFIX,
    RootRequiredError,
    inject_cookie,
    inject_cookie_sqlite,
    inspect_cookie_sqlite,
    validate_roblosecurity,
)
from potato_rejoin.launcher import (
    SequentialLaunchScheduler,
    build_am_start_args,
    build_am_start_shell,
    build_roblox_uri,
)
from potato_rejoin.models import AccountProfile, BackendMode, JoinMode, OptimizerConfig
from potato_rejoin.optimizer import (
    ALLOWLIST_SAFE_FFLAGS,
    apply_optimizer,
    filter_allowlisted_fflags,
    generate_allowlisted_fflags,
    restore_optimizer,
)
from potato_rejoin.parsers import (
    compute_cpu_percent,
    parse_logcat_events,
    parse_meminfo_kb,
    parse_pm_packages,
    parse_proc_stat,
    parse_resumed_activity,
)


def _create_chromium_cookies_db(path: Path, *, with_wal: bool = False) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            """
            CREATE TABLE cookies (
                creation_utc INTEGER NOT NULL,
                host_key TEXT NOT NULL,
                top_frame_site_key TEXT NOT NULL,
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                path TEXT NOT NULL,
                expires_utc INTEGER NOT NULL,
                is_secure INTEGER NOT NULL,
                is_httponly INTEGER NOT NULL,
                last_access_utc INTEGER NOT NULL,
                has_expires INTEGER NOT NULL,
                is_persistent INTEGER NOT NULL,
                priority INTEGER NOT NULL,
                encrypted_value BLOB NOT NULL,
                samesite INTEGER NOT NULL,
                source_scheme INTEGER NOT NULL,
                source_port INTEGER NOT NULL,
                last_update_utc INTEGER NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()

    if with_wal:
        Path(f"{path}-wal").write_bytes(b"stale-wal-bytes")
        Path(f"{path}-shm").write_bytes(b"stale-shm-bytes")


class TestParsers(unittest.TestCase):
    """Verify /proc/<pid>/stat, dumpsys, logcat, and pm list packages parsers."""

    def test_proc_stat_spaces_and_nested_parens_plus_cpu_percent(self) -> None:
        # Comm has spaces AND nested parens: "Roblox (Main) (Worker 1)"
        # Fields after ')':
        # 0:S 1:ppid 2..10(9 ints) 11:utime 12:stime 13:cutime 14:cstime 15:prio 16:nice 17:threads 18:itreal 19:starttime
        line1 = (
            "4321 (Roblox (Main) (Worker 1)) R 100 4321 100 0 -1 4194304 "
            "10 0 2 0 1500 500 0 0 20 0 42 0 98765 1000000 500"
        )
        line2 = (
            "4321 (Roblox (Main) (Worker 1)) S 100 4321 100 0 -1 4194304 "
            "10 0 2 0 1620 530 0 0 20 0 42 0 98765 1000000 500"
        )
        s1 = parse_proc_stat(line1, captured_at=10.0)
        s2 = parse_proc_stat(line2, captured_at=12.0)

        self.assertEqual(s1.pid, 4321)
        self.assertEqual(s1.comm, "Roblox (Main) (Worker 1)")
        self.assertEqual(s1.state, "R")
        self.assertEqual(s1.ppid, 100)
        self.assertEqual(s1.utime, 1500)
        self.assertEqual(s1.stime, 500)
        self.assertEqual(s1.total_ticks, 2000)
        self.assertEqual(s1.num_threads, 42)
        self.assertEqual(s1.starttime, 98765)

        # Delta ticks = (1620+530) - (1500+500) = 150 ticks over 2.0s at clk_tck=100 => 75.0%
        cpu = compute_cpu_percent(s1, s2, clk_tck=100)
        self.assertAlmostEqual(cpu, 75.0)

        # Frozen CPU (delta=0)
        s3 = parse_proc_stat(line2, captured_at=15.0)
        self.assertEqual(compute_cpu_percent(s2, s3, clk_tck=100), 0.0)

        with self.assertRaises(ValueError):
            compute_cpu_percent(s2, s1)  # non-positive dt

    def test_dumpsys_resumed_activity_and_meminfo(self) -> None:
        dumpsys_single = (
            "ACTIVITY MANAGER ACTIVITIES (dumpsys activity activities)\n"
            "  mResumedActivity: ActivityRecord{a1b2 u0 com.roblox.client.vnggames/com.roblox.client.ActivityNativeMain t42}\n"
        )
        res_vng = parse_resumed_activity(dumpsys_single, "com.roblox.client.vnggames")
        self.assertTrue(res_vng)
        self.assertEqual(res_vng.matched_package, "com.roblox.client.vnggames")
        self.assertEqual(
            res_vng.component,
            "com.roblox.client.vnggames/com.roblox.client.ActivityNativeMain",
        )
        self.assertFalse(parse_resumed_activity(dumpsys_single, "com.roblox.client"))

        dumpsys_multiline = (
            "  topResumedActivity:\n"
            "    ActivityRecord{99c u0 com.roblox.client/.startup.ActivitySplash t7}\n"
        )
        res_multi = parse_resumed_activity(dumpsys_multiline, "com.roblox.client")
        self.assertTrue(res_multi)
        self.assertEqual(res_multi.activity, ".startup.ActivitySplash")

        self.assertFalse(parse_resumed_activity("  mResumedActivity: null\n", "com.roblox.client"))

        mem_text = (
            "** MEMINFO in pid 4321 [com.roblox.client] **\n"
            "        TOTAL PSS:   712,345            TOTAL RSS:  925,100      TOTAL SWAP PSS:    12,000\n"
        )
        mem = parse_meminfo_kb(mem_text)
        self.assertEqual(mem.pid, 4321)
        self.assertEqual(mem.total_pss_kb, 712345)
        self.assertEqual(mem.total_rss_kb, 925100)
        self.assertEqual(mem.swap_pss_kb, 12000)

        mem_table = (
            "                       Pss  Private  Private  SwapPss     Rss\n"
            "                     Total    Dirty    Clean    Dirty   Total\n"
            "              TOTAL 501234   400000    50000     1000  780111\n"
        )
        mem2 = parse_meminfo_kb(mem_table)
        self.assertEqual(mem2.total_pss_kb, 501234)
        self.assertEqual(mem2.total_rss_kb, 780111)

    def test_logcat_events_lmkd_win_death_sigsegv_and_flog(self) -> None:
        logcat = "\n".join(
            [
                "12-04 12:00:01.100   500   500 I lmkd    : Kill 'com.roblox.client' (4321), uid 10200, adj 906",
                "12-04 12:00:02.200  1000  1050 W WindowManager: WIN DEATH: Window{abc123 u0 com.roblox.client/com.roblox.client.ActivityNativeMain}",
                "12-04 12:00:03.300  4321  4390 F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0",
                "12-04 12:00:03.305  4321  4390 F DEBUG   : pid: 4321, tid: 4390, name: RenderThread  >>> com.roblox.client <<<",
                "12-04 12:00:03.310  4321  4390 F DEBUG   :       #00 pc 00123456  /data/app/com.roblox.client/lib/arm64/libroblox.so",
                "12-04 12:00:04.400  4321  4350 I roblox  : [FLog::Network] Disconnect reason received: 277",
                "12-04 12:00:05.500  4321  4350 I roblox  : [FLog::Network] Sending disconnect with reason: 285",
                "12-04 12:00:06.600   500   500 I lmkd    : Kill 'com.other.app' (9999), uid 10201",
            ]
        )
        events = parse_logcat_events(logcat, package_name="com.roblox.client")
        kinds = [e.kind for e in events]
        self.assertEqual(
            kinds,
            [
                "lmkd_kill",
                "win_death",
                "native_crash",
                "network_disconnect",
                "network_disconnect",
            ],
        )
        self.assertEqual(events[0].pid, 4321)
        self.assertEqual(events[2].detail, "SIGSEGV libroblox.so")
        self.assertEqual(events[2].package_name, "com.roblox.client")
        self.assertEqual(events[3].error_code, 277)
        self.assertEqual(events[4].error_code, 285)

    def test_pm_packages_extraction(self) -> None:
        raw = (
            "package:/data/app/~~abc==/com.roblox.client-xyz/base.apk=com.roblox.client\n"
            "package:com.roblox.client.vnggames\n"
            "package:com.roblox.client\n"
            "package:com.android.settings\n"
        )
        pkgs = parse_pm_packages(raw)
        self.assertEqual(
            pkgs,
            ["com.roblox.client", "com.roblox.client.vnggames", "com.android.settings"],
        )


class TestLauncherAndScheduler(unittest.TestCase):
    """Verify deep link URI generation, `&` shell escaping, and sequential stagger."""

    def test_build_roblox_uri_all_modes_and_launch_data(self) -> None:
        public_prof = AccountProfile(
            id="p1",
            name="Pub",
            place_id=2753915549,
            join_mode=JoinMode.PUBLIC,
            launch_data="k=v&foo=bar baz",
        )
        uri_pub = build_roblox_uri(public_prof)
        self.assertEqual(
            uri_pub,
            "roblox://experiences/start?placeId=2753915549&launchData=k%3Dv%26foo%3Dbar%20baz",
        )

        job_prof = AccountProfile(
            id="j1",
            name="Job",
            place_id=2753915549,
            join_mode=JoinMode.JOB_ID,
            job_id="11111111-2222-3333-4444-555555555555",
        )
        self.assertEqual(
            build_roblox_uri(job_prof),
            "roblox://experiences/start?placeId=2753915549&gameInstanceId=11111111-2222-3333-4444-555555555555",
        )

        ps_prof = AccountProfile(
            id="ps1",
            name="PS",
            place_id=2753915549,
            join_mode=JoinMode.PRIVATE_SERVER_LINK,
            private_server_code="https://www.roblox.com/games/2753915549/Test?privateServerLinkCode=99887766",
        )
        self.assertEqual(
            build_roblox_uri(ps_prof),
            "roblox://experiences/start?placeId=2753915549&linkCode=99887766",
        )

        share_prof = AccountProfile(
            id="sh1",
            name="Share",
            place_id=0,
            join_mode=JoinMode.SHARE_LINK,
            share_code="https://www.roblox.com/share?code=deadbeef12&type=Server",
        )
        self.assertEqual(
            build_roblox_uri(share_prof),
            "roblox://navigation/share_links?code=deadbeef12&type=Server",
        )

        # >200 bytes UTF-8 launchData rejected
        bad_prof = AccountProfile(
            id="bad",
            name="Bad",
            place_id=123,
            launch_data="x" * 201,
        )
        with self.assertRaises(ValueError):
            build_roblox_uri(bad_prof)

    def test_am_start_args_and_posix_ampersand_escaping(self) -> None:
        uri = "roblox://experiences/start?placeId=2753915549&gameInstanceId=job-1"
        args = build_am_start_args("com.roblox.client.vnggames", uri=uri)
        self.assertEqual(
            args,
            [
                "am",
                "start",
                "-a",
                "android.intent.action.VIEW",
                "-d",
                uri,
                "-p",
                "com.roblox.client.vnggames",
            ],
        )

        shell_cmd = build_am_start_shell("com.roblox.client.vnggames", uri=uri)
        self.assertIn('"roblox://experiences/start?placeId=2753915549&gameInstanceId=job-1"', shell_cmd)
        self.assertNotIn(r"\&", shell_cmd)
        self.assertTrue(shell_cmd.endswith("-p com.roblox.client.vnggames"))

        monkey_args = build_am_start_args("com.roblox.client", use_monkey=True)
        self.assertEqual(
            monkey_args,
            ["monkey", "-p", "com.roblox.client", "-c", "android.intent.category.LAUNCHER", "1"],
        )

    def test_sequential_launch_scheduler_stagger(self) -> None:
        now = 100.0
        sleeps: list[float] = []

        def fake_clock() -> float:
            return now

        def fake_sleep(sec: float) -> None:
            nonlocal now
            sleeps.append(sec)
            now += sec

        sched = SequentialLaunchScheduler(stagger_sec=5.0, clock=fake_clock, sleeper=fake_sleep)
        self.assertEqual(sched.delay_needed("com.roblox.client"), 0.0)

        w1 = sched.wait_for_slot("com.roblox.client")
        self.assertEqual(w1, 0.0)
        self.assertEqual(sleeps, [])

        # Advance only 2.0s; next package must wait remaining 3.0s
        now += 2.0
        self.assertAlmostEqual(sched.delay_needed("com.roblox.client.vnggames"), 3.0)
        w2 = sched.wait_for_slot("com.roblox.client.vnggames")
        self.assertAlmostEqual(w2, 3.0)
        self.assertEqual(len(sleeps), 1)
        self.assertAlmostEqual(sleeps[0], 3.0)
        self.assertAlmostEqual(now, 105.0)


class TestCookieVaultAndOptimizerAndBackends(unittest.TestCase):
    """Verify cookie validation, SQLite injection + cleanup + backup, non-root refusal, and FFlags."""

    def test_cookie_validation(self) -> None:
        valid_cookie = (
            f"{ROBLOX_COOKIE_PREFIX}|_"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz"
        )
        self.assertTrue(validate_roblosecurity(valid_cookie))
        self.assertFalse(validate_roblosecurity(""))
        self.assertFalse(validate_roblosecurity("not-a-roblox-cookie"))
        self.assertFalse(validate_roblosecurity(f"{ROBLOX_COOKIE_PREFIX}short"))
        self.assertFalse(validate_roblosecurity(valid_cookie + " with_space"))
        self.assertFalse(validate_roblosecurity(valid_cookie + ";evil=1"))

    def test_sqlite_cookie_insert_update_wal_shm_cleanup_and_backup(self) -> None:
        cookie1 = f"{ROBLOX_COOKIE_PREFIX}|_FIRST_VALID_TOKEN_0123456789ABCDEF"
        cookie2 = f"{ROBLOX_COOKIE_PREFIX}|_SECOND_VALID_TOKEN_9876543210FEDCBA"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "Cookies"
            _create_chromium_cookies_db(db_path, with_wal=True)

            # First injection inserts row, cleans -wal/-shm, creates .bak, and verifies readback
            res1 = inject_cookie_sqlite(db_path, cookie1)
            self.assertEqual(res1.action, "inserted")
            self.assertTrue(res1.removed_wal)
            self.assertTrue(res1.removed_shm)
            self.assertTrue(res1.readback_verified)
            self.assertTrue(Path(res1.backup_path).is_file())
            self.assertFalse(Path(f"{db_path}-wal").exists())
            self.assertFalse(Path(f"{db_path}-shm").exists())

            insp1 = inspect_cookie_sqlite(db_path)
            self.assertTrue(insp1.found)
            self.assertEqual(insp1.host_key, ROBLOX_COOKIE_HOST)
            self.assertEqual(insp1.name, ROBLOX_COOKIE_NAME)
            self.assertTrue(insp1.encrypted_value_empty)
            self.assertTrue(insp1.is_valid_format)
            self.assertEqual(insp1.value_length, len(cookie1))

            # Second injection updates existing row in-place
            res2 = inject_cookie_sqlite(db_path, cookie2)
            self.assertEqual(res2.action, "updated")
            self.assertTrue(res2.readback_verified)

            conn = sqlite3.connect(str(db_path))
            try:
                rows = conn.execute(
                    "SELECT value, encrypted_value FROM cookies WHERE host_key=? AND name=?",
                    (ROBLOX_COOKIE_HOST, ROBLOX_COOKIE_NAME),
                ).fetchall()
            finally:
                conn.close()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], cookie2)
            self.assertEqual(bytes(rows[0][1]), b"")

    def test_cookie_injection_refuses_non_root_backends(self) -> None:
        valid_cookie = f"{ROBLOX_COOKIE_PREFIX}|_VALID_TOKEN_FOR_REFUSAL_CHECK_12345"
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "Cookies"
            _create_chromium_cookies_db(db_path)

            non_root_backends = [
                ShizukuBackend(),
                AdbBackend(),
                TermuxNonRootBackend(),
                MockBackend(can_access_appdata=False),
            ]
            for backend in non_root_backends:
                with self.subTest(backend=backend.name):
                    with self.assertRaises(RootRequiredError):
                        inject_cookie(
                            "com.roblox.client",
                            valid_cookie,
                            backend=backend,
                            db_path=db_path,
                        )

            # None backend without local db_path also refuses
            with self.assertRaises(RootRequiredError):
                inject_cookie("com.roblox.client", valid_cookie, backend=None, db_path=None)

            # MockBackend with root capability and local db_path succeeds
            root_mock = MockBackend(can_access_appdata=True)
            ok_res = inject_cookie(
                "com.roblox.client",
                valid_cookie,
                backend=root_mock,
                db_path=db_path,
            )
            self.assertTrue(ok_res.readback_verified)

    def test_allowlist_fflags_excludes_fps_cap_and_apply_restore_optimizer(self) -> None:
        generated = generate_allowlisted_fflags(
            preset="potato_farm",
            overrides={
                "DFIntTaskSchedulerTargetFps": 30,
                "FFlagDisablePostFx": True,
                "DFIntTextureQualityOverride": 2,
            },
        )
        self.assertNotIn("DFIntTaskSchedulerTargetFps", generated)
        self.assertNotIn("FFlagDisablePostFx", generated)
        self.assertEqual(generated["DFIntTextureQualityOverride"], 2)
        self.assertTrue(set(generated.keys()).issubset(ALLOWLIST_SAFE_FFLAGS))

        accepted, excluded = filter_allowlisted_fflags(
            {
                "DFIntTaskSchedulerTargetFps": 15,
                "FFlagDebugSkyGray": True,
            }
        )
        self.assertEqual(accepted, {"FFlagDebugSkyGray": True})
        self.assertEqual(len(excluded), 1)
        self.assertEqual(excluded[0]["flag"], "DFIntTaskSchedulerTargetFps")

        backend = MockBackend()
        opt_cfg = OptimizerConfig(
            apply_on_start=True,
            wm_size="540x960",
            wm_density=240,
            disable_animations=True,
            trim_caches=True,
            wake_lock=True,
            fflags_allowlist_safe={
                "DFIntTextureQualityOverride": 1,
                "DFIntTaskSchedulerTargetFps": 30,
            },
        )
        apply_report = apply_optimizer(backend, opt_cfg, package_names=["com.roblox.client"])
        self.assertTrue(apply_report.all_ok)
        self.assertEqual(apply_report.excluded_fflags[0]["flag"], "DFIntTaskSchedulerTargetFps")
        self.assertEqual(backend.applied_settings.get("wm_size"), "540x960")
        self.assertEqual(backend.applied_settings.get("wm_density"), "240")
        self.assertTrue(backend.wake_locked)

        restore_report = restore_optimizer(backend, opt_cfg)
        self.assertTrue(restore_report.all_ok)
        self.assertNotIn("wm_size", backend.applied_settings)
        self.assertNotIn("wm_density", backend.applied_settings)
        self.assertFalse(backend.wake_locked)

    def test_backend_factory_and_environment_report(self) -> None:
        env = detect_environment(probe=False)
        self.assertIsInstance(env.platform_system, str)
        self.assertIsInstance(create_backend(BackendMode.MOCK), MockBackend)
        self.assertIsInstance(create_backend("root"), RootBackend)

        with mock.patch.dict(
            os.environ,
            {"TERMUX_APP__APK_RELEASE": "GOOGLE_PLAY_STORE", "PREFIX": "/data/data/com.termux/files/usr"},
            clear=False,
        ):
            play_env = detect_environment(probe=False)
            self.assertTrue(play_env.is_termux)
            self.assertEqual(play_env.termux_apk_release, "GOOGLE_PLAY_STORE")
            self.assertIsNotNone(play_env.termux_playstore_warning)

        with mock.patch.dict(
            os.environ,
            {"TERMUX_APP__APK_RELEASE": "F_DROID", "TERMUX_APK_RELEASE": ""},
            clear=False,
        ):
            fdroid_env = detect_environment(probe=False)
            self.assertTrue(fdroid_env.is_termux)
            self.assertEqual(fdroid_env.termux_apk_release, "F_DROID")
            self.assertIsNone(fdroid_env.termux_playstore_warning)


if __name__ == "__main__":
    unittest.main()
