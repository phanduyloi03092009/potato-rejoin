"""End-to-end tests for WatchdogEngine (MockBackend) and real CLI subcommands."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from potato_rejoin.backends import MockBackend
from potato_rejoin.config import load_config, save_config
from potato_rejoin.engine import WatchdogEngine
from potato_rejoin.heartbeat import HeartbeatStore
from potato_rejoin.models import (
    AccountProfile,
    BackendMode,
    HeartbeatPayload,
    JoinMode,
    OptimizerConfig,
    PotatoConfig,
    ServerConfig,
    WebhookConfig,
)
from potato_rejoin.server import PotatoDashboardServer


class _WebhookCaptureHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
        self.server.captured.append(body)  # type: ignore[attr-defined]
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


class _WebhookCaptureServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.captured: list[dict[str, object]] = []
        super().__init__(("127.0.0.1", 0), _WebhookCaptureHandler)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestWatchdogEngineE2E(unittest.TestCase):
    """End-to-end WatchdogEngine scenarios using MockBackend."""

    def test_a_healthy_game_during_grace_period_no_false_rejoin(self) -> None:
        now_wall = 1_700_000_000.0
        now_mono = 100.0

        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=45.0,
            launch_stagger_sec=0.0,
            check_foreground=True,
            accounts=[
                AccountProfile(
                    id="acc-grace",
                    name="Grace Test",
                    package_name="com.roblox.client",
                    place_id=2753915549,
                    executor_workspace="/storage/emulated/0/Delta/Workspace",
                    heartbeat_timeout_sec=30.0,
                )
            ],
        )
        backend = MockBackend(initial_running=["com.roblox.client"])
        # Even if Roblox is briefly backgrounded and workspace heartbeat hasn't appeared yet during grace:
        backend.set_resumed_package(None)

        engine = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.01,
            post_stop_delay_sec=0.0,
        )

        # Tick 1 at t=100s (inside 45s grace): no false rejoin
        statuses = engine.run_once()
        self.assertEqual(statuses[0].total_rejoins, 0)
        self.assertEqual(backend.launched_intents, [])
        self.assertEqual(backend.force_stopped_packages, [])

        # Once Lua bridge comes online and sends fresh heartbeat past grace period:
        now_wall += 50.0
        now_mono += 50.0
        backend.set_resumed_package("com.roblox.client")
        engine.heartbeat_store.record_heartbeat(
            HeartbeatPayload(
                timestamp=now_wall - 2.0,
                account_id="acc-grace",
                package_name="com.roblox.client",
                place_id=2753915549,
                fps=60.0,
                source="http",
                received_at=now_wall,
            )
        )
        statuses2 = engine.run_once()
        self.assertEqual(statuses2[0].state, "running")
        self.assertEqual(statuses2[0].total_rejoins, 0)
        self.assertEqual(backend.launched_intents, [])

    def test_b_process_crash_triggers_force_stop_deeplink_and_webhook(self) -> None:
        webhook_srv = _WebhookCaptureServer()
        webhook_thread = threading.Thread(target=webhook_srv.serve_forever, daemon=True)
        webhook_thread.start()
        try:
            now_wall = 1_700_000_000.0
            now_mono = 200.0

            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                startup_grace_sec=30.0,
                launch_stagger_sec=0.0,
                accounts=[
                    AccountProfile(
                        id="acc-crash",
                        name="Crash Test",
                        package_name="com.roblox.client.vnggames",
                        place_id=2753915549,
                        join_mode=JoinMode.PUBLIC,
                        launch_data="farm=1",
                    )
                ],
                webhook=WebhookConfig(
                    enabled=True,
                    url=f"http://127.0.0.1:{webhook_srv.server_address[1]}/hook",
                    min_interval_sec=0.0,
                ),
            )
            backend = MockBackend(initial_running=["com.roblox.client.vnggames"])
            engine = WatchdogEngine(
                cfg,
                backend=backend,
                clock=lambda: now_wall,
                monotonic_clock=lambda: now_mono,
                sleeper=lambda _s: None,
                cpu_sample_interval_sec=0.01,
                post_stop_delay_sec=0.0,
            )

            # Tick 1: healthy running process recorded
            s1 = engine.run_once()
            self.assertEqual(s1[0].total_rejoins, 0)

            # Simulate process death
            now_wall += 10.0
            now_mono += 10.0
            backend.simulate_crash("com.roblox.client.vnggames", kind="process_died")

            # Tick 2: crash detected -> force-stop + deep link relaunch + webhook
            s2 = engine.run_once()
            self.assertEqual(s2[0].total_rejoins, 1)
            self.assertIn("com.roblox.client.vnggames", backend.force_stopped_packages)
            self.assertEqual(len(backend.launched_intents), 1)
            launched = backend.launched_intents[0]
            self.assertIn("am", launched)
            self.assertIn("start", launched)
            self.assertIn(
                "roblox://experiences/start?placeId=2753915549&launchData=farm%3D1",
                launched,
            )
            self.assertIn("com.roblox.client.vnggames", launched)
            self.assertGreaterEqual(len(webhook_srv.captured), 1)
            embeds = webhook_srv.captured[0].get("embeds")
            self.assertIsInstance(embeds, list)
            self.assertIn("Crash Test", str(embeds[0]["title"]))  # type: ignore[index]
        finally:
            webhook_srv.shutdown()
            webhook_srv.server_close()
            webhook_thread.join(timeout=2.0)

    def test_c_alive_frozen_cpu_and_stale_heartbeat_force_stops_and_relaunches(self) -> None:
        now_wall = 1_700_001_000.0
        now_mono = 300.0

        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=30.0,
            launch_stagger_sec=0.0,
            accounts=[
                AccountProfile(
                    id="acc-freeze",
                    name="Freeze Test",
                    package_name="com.roblox.client",
                    place_id=2753915549,
                    heartbeat_timeout_sec=20.0,
                )
            ],
        )
        backend = MockBackend(initial_running=["com.roblox.client"])
        backend.simulate_freeze("com.roblox.client", frozen=True)

        engine = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=lambda _s: None,
            cpu_sample_interval_sec=0.01,
            post_stop_delay_sec=0.0,
        )
        # Heartbeat is stale (100s old > 20s timeout)
        engine.heartbeat_store.record_heartbeat(
            HeartbeatPayload(
                timestamp=now_wall - 100.0,
                account_id="acc-freeze",
                package_name="com.roblox.client",
                place_id=2753915549,
                source="http",
                received_at=now_wall - 100.0,
            )
        )

        statuses = engine.run_once()
        self.assertEqual(statuses[0].last_event_kind, "cpu_freeze")
        self.assertEqual(statuses[0].total_rejoins, 1)
        self.assertIn("com.roblox.client", backend.force_stopped_packages)
        self.assertEqual(len(backend.launched_intents), 1)
        self.assertIn("roblox://experiences/start?placeId=2753915549", backend.launched_intents[0])

    def test_d_lua_error_280_via_http_server_halts_instead_of_looping(self) -> None:
        now_wall = 1_700_002_000.0
        now_mono = 400.0

        acc = AccountProfile(
            id="acc-280",
            name="Outdated Test",
            package_name="com.roblox.client",
            place_id=2753915549,
        )
        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=30.0,
            launch_stagger_sec=0.0,
            accounts=[acc],
        )
        backend = MockBackend(initial_running=["com.roblox.client"])
        store = HeartbeatStore([acc])

        with PotatoDashboardServer(
            host="127.0.0.1",
            port=0,
            heartbeat_store=store,
            accounts=[acc],
            backend_mode="mock",
        ) as srv:
            engine = WatchdogEngine(
                cfg,
                backend=backend,
                heartbeat_store=store,
                dashboard_server=srv,
                clock=lambda: now_wall,
                monotonic_clock=lambda: now_mono,
                sleeper=lambda _s: None,
                cpu_sample_interval_sec=0.01,
                post_stop_delay_sec=0.0,
            )

            # Real HTTP POST /api/event reporting Roblox Error 280
            req = urllib.request.Request(
                f"{srv.base_url}/api/event",
                data=json.dumps(
                    {
                        "packageName": "com.roblox.client",
                        "errorCode": 280,
                        "message": "Your version of Roblox may be out of date (Error Code: 280)",
                        "source": "GuiService.ErrorMessageChanged",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)

            s1 = engine.run_once()
            self.assertTrue(s1[0].halted)
            self.assertEqual(s1[0].state, "halted")
            self.assertEqual(s1[0].last_error_code, 280)
            self.assertEqual(s1[0].total_rejoins, 0)
            self.assertEqual(backend.launched_intents, [])

            # Subsequent ticks must stay halted and never loop-rejoin
            for _ in range(3):
                now_wall += 15.0
                now_mono += 15.0
                sn = engine.run_once()
                self.assertTrue(sn[0].halted)
                self.assertEqual(sn[0].total_rejoins, 0)
                self.assertEqual(backend.launched_intents, [])

    def test_e_multi_account_sequential_launch_stagger(self) -> None:
        now_wall = 1_700_003_000.0
        now_mono = 500.0
        sleeps: list[float] = []

        def fake_sleep(sec: float) -> None:
            nonlocal now_mono, now_wall
            sleeps.append(sec)
            now_mono += sec
            now_wall += sec

        cfg = PotatoConfig(
            backend_mode=BackendMode.MOCK,
            startup_grace_sec=30.0,
            launch_stagger_sec=6.0,
            accounts=[
                AccountProfile(
                    id="acc-1",
                    name="Global",
                    package_name="com.roblox.client",
                    place_id=2753915549,
                ),
                AccountProfile(
                    id="acc-2",
                    name="VNG",
                    package_name="com.roblox.client.vnggames",
                    place_id=2753915549,
                ),
            ],
            optimizer=OptimizerConfig(apply_on_start=True, wm_size="540x960", wake_lock=True),
        )
        backend = MockBackend(initial_running=[])
        engine = WatchdogEngine(
            cfg,
            backend=backend,
            clock=lambda: now_wall,
            monotonic_clock=lambda: now_mono,
            sleeper=fake_sleep,
            cpu_sample_interval_sec=0.0,
            post_stop_delay_sec=0.0,
        )

        engine.run_forever(max_ticks=1)
        self.assertEqual(len(backend.launched_intents), 2)
        self.assertIn("com.roblox.client", backend.launched_intents[0])
        self.assertIn("com.roblox.client.vnggames", backend.launched_intents[1])
        self.assertIn(6.0, sleeps)
        # Optimizer applied on start and restored on shutdown
        self.assertNotIn("wm_size", backend.applied_settings)
        self.assertFalse(backend.wake_locked)


class TestCliExecutionE2E(unittest.TestCase):
    """Verify real CLI subprocess invocations for init-config, doctor, run --mock --once, and helpers."""

    def _run_cli(self, *cli_args: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{SRC_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_ROOT)
        )
        return subprocess.run(
            [sys.executable, "-m", "potato_rejoin", *cli_args],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )

    def test_f_cli_init_config_doctor_and_run_mock_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "potato_test.json"

            # 1. init-config
            res_init = self._run_cli("init-config", "--output", str(cfg_path))
            self.assertEqual(res_init.returncode, 0, msg=res_init.stderr)
            self.assertTrue(cfg_path.is_file())
            cfg = load_config(cfg_path)
            self.assertGreaterEqual(len(cfg.accounts), 1)

            # 2. doctor
            res_doc = self._run_cli("doctor")
            self.assertEqual(res_doc.returncode, 0, msg=res_doc.stderr)
            self.assertIn("Potato Rejoin Doctor", res_doc.stdout)
            self.assertIn("Privilege Backends:", res_doc.stdout)

            # 3. scan-packages --backend mock
            res_scan = self._run_cli("scan-packages", "--backend", "mock")
            self.assertEqual(res_scan.returncode, 0, msg=res_scan.stderr)
            self.assertIn("com.roblox.client", res_scan.stdout)
            self.assertIn("com.roblox.client.vnggames", res_scan.stdout)

            # 4. test-rejoin --dry-run
            res_dry = self._run_cli(
                "test-rejoin",
                "--config",
                str(cfg_path),
                "--account",
                cfg.accounts[0].id,
                "--dry-run",
            )
            self.assertEqual(res_dry.returncode, 0, msg=res_dry.stderr)
            self.assertIn("roblox://experiences/start?", res_dry.stdout)

            # 5. run --mock --once (bind dashboard on a dynamically selected free port)
            cfg.backend_mode = BackendMode.MOCK
            cfg.launch_stagger_sec = 0.0
            cfg.server = ServerConfig(host="127.0.0.1", port=_find_free_port())
            save_config(cfg, cfg_path)

            res_run = self._run_cli(
                "run",
                "--config",
                str(cfg_path),
                "--mock",
                "--once",
                "--no-tui",
            )
            self.assertEqual(res_run.returncode, 0, msg=res_run.stderr)
            self.assertIn("backend=mock", res_run.stdout)
            self.assertIn("tick=1", res_run.stdout)

            # 6. optimize --mock & restore-display --mock
            res_opt = self._run_cli("optimize", "--config", str(cfg_path), "--mock")
            self.assertEqual(res_opt.returncode, 0, msg=res_opt.stderr)
            self.assertIn("Applied optimizer via mock", res_opt.stdout)

            res_rest = self._run_cli("restore-display", "--mock")
            self.assertEqual(res_rest.returncode, 0, msg=res_rest.stderr)
            self.assertIn("Restored display/wakelock via mock", res_rest.stdout)

            # 7. inject-cookie --db-path (local DB succeeds; non-root --backend shizuku fails)
            cookie_val = "_|WARNING:-DO-NOT-SHARE-THIS.|_CLI_TEST_COOKIE_0123456789ABCDEF"
            db_path = Path(tmpdir) / "Cookies"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB)"
                )
                conn.commit()
            finally:
                conn.close()

            res_inj_ok = self._run_cli(
                "inject-cookie",
                "--package",
                "com.roblox.client",
                "--cookie",
                cookie_val,
                "--db-path",
                str(db_path),
            )
            self.assertEqual(res_inj_ok.returncode, 0, msg=res_inj_ok.stderr)
            inj_json = json.loads(res_inj_ok.stdout)
            self.assertTrue(inj_json["ok"])
            self.assertTrue(inj_json["readback_verified"])

            res_inj_deny = self._run_cli(
                "inject-cookie",
                "--package",
                "com.roblox.client",
                "--cookie",
                cookie_val,
                "--db-path",
                str(db_path),
                "--backend",
                "shizuku",
            )
            self.assertNotEqual(res_inj_deny.returncode, 0)
            self.assertIn("root privileges", res_inj_deny.stderr.lower())


if __name__ == "__main__":
    unittest.main()
