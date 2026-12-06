"""Comprehensive tests for Roblox HTTP APIs, Workspace/HTTP heartbeats, Web Dashboard server, and Discord webhook."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from potato_rejoin.heartbeat import (
    DEFAULT_HEARTBEAT_FILENAME,
    HeartbeatStore,
    check_heartbeat_freshness,
    read_workspace_heartbeat,
)
from potato_rejoin.models import AccountProfile, WebhookConfig
from potato_rejoin.roblox_api import (
    AuthClient,
    AuthInvalidError,
    GamesClient,
    PresenceClient,
    PresenceType,
    ShareLinkResolver,
)
from potato_rejoin.server import PotatoDashboardServer
from potato_rejoin.webhook import DiscordWebhookNotifier


class _MockRobloxServerState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict[str, object]] = []
        self.csrf_token = "csrf-secret-xyz"
        self.valid_cookie = "_|WARNING:-DO-NOT-SHARE-THIS.|_MOCK_VALID_COOKIE_1234567890"
        self.servers_429_remaining = 1
        self.presence_batches: list[list[int]] = []
        self.webhook_payloads: list[dict[str, object]] = []


class _MockRobloxHandler(BaseHTTPRequestHandler):
    @property
    def state(self) -> _MockRobloxServerState:
        return self.server.mock_state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: object) -> None:
        return

    def _read_json(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def _send(
        self,
        status: int,
        payload: dict[str, object] | str,
        headers: dict[str, str] | None = None,
    ) -> None:
        body = (
            json.dumps(payload).encode("utf-8")
            if isinstance(payload, dict)
            else payload.encode("utf-8")
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        cookie = self.headers.get("Cookie", "")
        with self.state.lock:
            self.state.requests.append({"method": "GET", "path": self.path, "cookie": cookie})

        if self.path == "/v1/users/authenticated":
            if self.state.valid_cookie in cookie:
                self._send(200, {"id": 987654321, "name": "PotatoFarmer", "displayName": "Potato"})
            else:
                self._send(401, {"errors": [{"code": 0, "message": "Authorization has been denied"}]})
            return

        if self.path.startswith("/v1/games/") and "/servers/Public" in self.path:
            with self.state.lock:
                should_429 = self.state.servers_429_remaining > 0
                if should_429:
                    self.state.servers_429_remaining -= 1
            if should_429:
                self._send(
                    429,
                    {"errors": [{"code": 0, "message": "Too many requests"}]},
                    headers={"Retry-After": "0.05"},
                )
                return
            self._send(
                200,
                {
                    "previousPageCursor": None,
                    "nextPageCursor": None,
                    "data": [
                        {
                            "id": "job-full",
                            "maxPlayers": 12,
                            "playing": 12,
                            "fps": 59.8,
                            "ping": 45,
                        },
                        {
                            "id": "job-current",
                            "maxPlayers": 12,
                            "playing": 3,
                            "fps": 60.0,
                            "ping": 50,
                        },
                        {
                            "id": "job-best",
                            "maxPlayers": 12,
                            "playing": 5,
                            "fps": 60.0,
                            "ping": 30,
                        },
                    ],
                },
            )
            return

        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        body = self._read_json()
        cookie = self.headers.get("Cookie", "")
        csrf = self.headers.get("X-CSRF-TOKEN", "")
        with self.state.lock:
            self.state.requests.append({"method": "POST", "path": self.path, "csrf": csrf})

        if self.path == "/sharelinks/v1/resolve-link":
            if csrf != self.state.csrf_token:
                self._send(
                    403,
                    {"message": "Token Validation Failed"},
                    headers={"x-csrf-token": self.state.csrf_token},
                )
                return
            self._send(
                200,
                {
                    "privateServerInviteData": {
                        "status": "Valid",
                        "placeId": 2753915549,
                        "universeId": 994732206,
                        "privateServerAccessCode": "ps-access-code-777",
                        "gameInstanceId": "job-from-share",
                        "launchData": "slot=1",
                    }
                },
            )
            return

        if self.path == "/v1/presence/users":
            if self.state.valid_cookie not in cookie:
                self._send(401, {"errors": [{"message": "Unauthorized"}]})
                return
            user_ids = body.get("userIds", [])
            assert isinstance(user_ids, list)
            with self.state.lock:
                self.state.presence_batches.append(list(user_ids))

            presences = []
            for uid in user_ids:
                if uid == 100:
                    presences.append(
                        {
                            "userId": 100,
                            "userPresenceType": 0,
                            "lastLocation": "Offline",
                            "placeId": None,
                            "gameId": None,
                        }
                    )
                elif uid == 101:
                    presences.append(
                        {
                            "userId": 101,
                            "userPresenceType": 1,
                            "lastLocation": "Website",
                            "placeId": None,
                            "gameId": None,
                        }
                    )
                elif uid == 102:
                    # InGame (2) with privacy hiding placeId/gameId as null
                    presences.append(
                        {
                            "userId": 102,
                            "userPresenceType": 2,
                            "lastLocation": "Playing",
                            "placeId": None,
                            "gameId": None,
                        }
                    )
                else:
                    presences.append(
                        {
                            "userId": uid,
                            "userPresenceType": 2,
                            "lastLocation": "Blox Fruits",
                            "placeId": 2753915549,
                            "gameId": "job-123",
                        }
                    )
            self._send(200, {"userPresences": presences})
            return

        if self.path == "/webhook":
            with self.state.lock:
                self.state.webhook_payloads.append(body)
            self._send(204, "")
            return

        if self.path == "/webhook-fail":
            self._send(500, {"error": "internal error"})
            return

        self._send(404, {"error": "not found"})


class _MockHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.mock_state = _MockRobloxServerState()
        super().__init__(("127.0.0.1", 0), _MockRobloxHandler)


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object]]:
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            return int(err.code), json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


class TestRobloxApiClients(unittest.TestCase):
    """Test Roblox Web API clients against a real local ThreadingHTTPServer mock."""

    def setUp(self) -> None:
        self.httpd = _MockHttpServer()
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.valid_cookie = self.httpd.mock_state.valid_cookie

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2.0)

    def test_auth_client_200_vs_401(self) -> None:
        client = AuthClient(base_url=self.base_url, max_retries=0)
        user = client.check_cookie_authenticated(self.valid_cookie)
        self.assertEqual(user["id"], 987654321)
        self.assertEqual(user["name"], "PotatoFarmer")

        with self.assertRaises(AuthInvalidError) as ctx:
            client.check_cookie_authenticated("_|WARNING:-DO-NOT-SHARE-THIS.|_EXPIRED")
        self.assertEqual(ctx.exception.status_code, 401)

    def test_presence_client_types_0_1_2_privacy_null_and_chunking(self) -> None:
        client = PresenceClient(base_url=self.base_url, max_retries=0)
        # 105 user IDs verifies chunking by 100
        ids = [100, 101, 102] + list(range(200, 302))
        presences = client.get_presences(ids, cookie=self.valid_cookie)

        self.assertEqual(len(self.httpd.mock_state.presence_batches), 2)
        self.assertEqual(len(self.httpd.mock_state.presence_batches[0]), 100)
        self.assertEqual(len(self.httpd.mock_state.presence_batches[1]), 5)

        self.assertEqual(presences[100].presence_type, PresenceType.OFFLINE)
        self.assertFalse(presences[100].location_hidden)

        self.assertEqual(presences[101].presence_type, PresenceType.ONLINE)
        self.assertFalse(presences[101].location_hidden)

        self.assertEqual(presences[102].presence_type, PresenceType.IN_GAME)
        self.assertIsNone(presences[102].place_id)
        self.assertIsNone(presences[102].game_id)
        self.assertTrue(presences[102].location_hidden)

        self.assertEqual(presences[200].presence_type, PresenceType.IN_GAME)
        self.assertEqual(presences[200].place_id, 2753915549)
        self.assertEqual(presences[200].game_id, "job-123")
        self.assertFalse(presences[200].location_hidden)

    def test_games_client_429_retry_after_and_pick_best_server(self) -> None:
        slept: list[float] = []
        client = GamesClient(
            base_url=self.base_url,
            max_retries=2,
            max_retry_after_sec=5.0,
            sleep_fn=slept.append,
        )
        servers = client.get_public_servers(2753915549)
        self.assertEqual(len(servers), 3)
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 0.05)

        best = client.pick_best_server(servers, exclude_job_id="job-current")
        self.assertIsNotNone(best)
        assert best is not None
        self.assertEqual(best.id, "job-best")

    def test_share_link_resolver_403_csrf_handshake(self) -> None:
        resolver = ShareLinkResolver(base_url=self.base_url, max_retries=0)
        resolved = resolver.resolve_share_link("share-code-99", cookie=self.valid_cookie)

        self.assertEqual(resolved.place_id, 2753915549)
        self.assertEqual(resolved.private_server_access_code, "ps-access-code-777")
        self.assertEqual(resolved.game_instance_id, "job-from-share")

        # Verify two POST attempts occurred: initial without token -> 403, retry with x-csrf-token -> 200
        posts = [r for r in self.httpd.mock_state.requests if r["path"] == "/sharelinks/v1/resolve-link"]
        self.assertEqual(len(posts), 2)
        self.assertEqual(posts[0]["csrf"], "")
        self.assertEqual(posts[1]["csrf"], self.httpd.mock_state.csrf_token)

    def test_discord_webhook_notifier_cooldown_and_error_isolation(self) -> None:
        now = 100.0
        notifier = DiscordWebhookNotifier(
            WebhookConfig(
                enabled=True,
                url=f"{self.base_url}/webhook",
                min_interval_sec=30.0,
                mention_role_id="123456789",
            ),
            time_fn=lambda: now,
        )
        r1 = notifier.send_embed(account_key="acc1", title="Test 1", ping_role=True)
        self.assertTrue(r1.sent)
        self.assertEqual(r1.status_code, 204)

        # Second send within 30s is throttled
        r2 = notifier.send_embed(account_key="acc1", title="Test 2")
        self.assertFalse(r2.sent)
        self.assertTrue(r2.throttled)

        # Different account is not throttled
        r3 = notifier.send_embed(account_key="acc2", title="Test 3")
        self.assertTrue(r3.sent)
        self.assertEqual(len(self.httpd.mock_state.webhook_payloads), 2)

        # HTTP 500 error never raises and reports failure cleanly
        failing = DiscordWebhookNotifier(
            WebhookConfig(enabled=True, url=f"{self.base_url}/webhook-fail", min_interval_sec=0.0)
        )
        r_fail = failing.send_embed(account_key="acc1", title="Should not crash")
        self.assertFalse(r_fail.sent)
        self.assertEqual(r_fail.status_code, 500)


class TestWorkspaceHeartbeatAndDashboardServer(unittest.TestCase):
    """Test Workspace JSON heartbeat reading/staleness and real Dashboard server endpoints."""

    def test_workspace_heartbeat_fresh_stale_malformed_and_partial_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            hb_file = ws / DEFAULT_HEARTBEAT_FILENAME
            acc = AccountProfile(
                id="acc-1",
                name="Main",
                package_name="com.roblox.client",
                user_id=555,
                place_id=2753915549,
                executor_workspace=str(ws),
                heartbeat_timeout_sec=30.0,
            )
            store = HeartbeatStore([acc])

            # Missing file
            missing_res = read_workspace_heartbeat(ws)
            self.assertFalse(missing_res.ok)
            self.assertTrue(missing_res.missing)

            # Malformed file tolerance
            hb_file.write_text("{truncated json", encoding="utf-8")
            malformed_res = read_workspace_heartbeat(ws, retries=1, retry_delay_sec=0.0)
            self.assertFalse(malformed_res.ok)
            self.assertTrue(malformed_res.malformed)

            # Partial write succeeds on retry when reader finishes
            attempts = 0

            def flaky_reader(_path: str) -> str:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    return '{"timestamp": '
                return json.dumps(
                    {
                        "timestamp": 1000.0,
                        "accountId": "acc-1",
                        "userId": 555,
                        "placeId": 2753915549,
                        "fps": 58.5,
                    }
                )

            retry_res = read_workspace_heartbeat(
                "/storage/emulated/0/Delta/Workspace",
                retries=2,
                retry_delay_sec=0.0,
                file_reader=flaky_reader,
            )
            self.assertTrue(retry_res.ok)
            self.assertEqual(attempts, 2)
            assert retry_res.payload is not None
            self.assertEqual(retry_res.payload.fps, 58.5)

            # Valid file -> healthy now, stale later
            hb_file.write_text(
                json.dumps(
                    {
                        "timestamp": 2000.0,
                        "userId": 555,
                        "placeId": 2753915549,
                        "jobId": "job-abc",
                        "fps": 60.0,
                    }
                ),
                encoding="utf-8",
            )
            ev_fresh = store.evaluate_account(acc, now=2010.0, poll_workspace=True)
            self.assertTrue(ev_fresh.healthy)
            self.assertEqual(ev_fresh.status, "healthy")
            self.assertAlmostEqual(ev_fresh.age_sec or 0.0, 10.0)

            ev_stale = store.evaluate_account(acc, now=2045.0, poll_workspace=False)
            self.assertFalse(ev_stale.healthy)
            self.assertEqual(ev_stale.status, "stale")
            fresh_flag, _ = check_heartbeat_freshness(ev_fresh.payload, 30.0, now=2045.0)  # type: ignore[arg-type]
            self.assertFalse(fresh_flag)

    def test_dashboard_server_all_endpoints_and_bearer_auth(self) -> None:
        acc = AccountProfile(
            id="acc-main",
            name="Main Farm",
            package_name="com.roblox.client",
            place_id=2753915549,
        )
        with PotatoDashboardServer(
            host="127.0.0.1",
            port=0,
            auth_token="super-secret-token",
            accounts=[acc],
            backend_mode="mock",
        ) as srv:
            base = srv.base_url

            # 1. GET / serves HTML dashboard
            with urllib.request.urlopen(f"{base}/", timeout=5.0) as resp:
                self.assertEqual(resp.status, HTTPStatus.OK)
                html_text = resp.read().decode("utf-8")
            self.assertIn("Potato Rejoin", html_text)
            self.assertIn("/api/status", html_text)
            self.assertIn("/api/control", html_text)

            # 2. POST /api/heartbeat
            st_hb, res_hb = _http_json(
                f"{base}/api/heartbeat",
                method="POST",
                body={
                    "accountId": "acc-main",
                    "packageName": "com.roblox.client",
                    "placeId": 2753915549,
                    "jobId": "job-live-1",
                    "fps": 59.5,
                    "ts": 1700000000.0,
                },
            )
            self.assertEqual(st_hb, 200)
            self.assertTrue(res_hb["ok"])
            self.assertEqual(res_hb["account_key"], "acc-main")

            # 3. POST /api/event
            st_ev, res_ev = _http_json(
                f"{base}/api/event",
                method="POST",
                body={
                    "packageName": "com.roblox.client",
                    "errorCode": 277,
                    "message": "Lost connection to server",
                    "source": "lua_bridge",
                },
            )
            self.assertEqual(st_ev, 200)
            self.assertTrue(res_ev["ok"])
            self.assertEqual(res_ev["error_code"], 277)

            # 4. GET /api/status reflects heartbeat and event
            st_get, status_json = _http_json(f"{base}/api/status")
            self.assertEqual(st_get, 200)
            self.assertTrue(status_json["ok"])
            self.assertTrue(status_json["auth_required"])
            self.assertEqual(status_json["backend_mode"], "mock")
            accounts = status_json["accounts"]
            assert isinstance(accounts, list)
            self.assertEqual(accounts[0]["job_id"], "job-live-1")
            self.assertEqual(accounts[0]["last_error_code"], 277)

            # 5. POST /api/control enforces bearer token
            st_unauth, res_unauth = _http_json(
                f"{base}/api/control",
                method="POST",
                body={"action": "pause", "account_id": "acc-main"},
            )
            self.assertEqual(st_unauth, 401)
            self.assertFalse(res_unauth["ok"])

            st_wrong, _ = _http_json(
                f"{base}/api/control",
                method="POST",
                body={"action": "pause", "account_id": "acc-main"},
                headers={"Authorization": "Bearer wrong-token"},
            )
            self.assertEqual(st_wrong, 401)

            st_auth, res_auth = _http_json(
                f"{base}/api/control",
                method="POST",
                body={"action": "pause", "account_id": "acc-main"},
                headers={"Authorization": "Bearer super-secret-token"},
            )
            self.assertEqual(st_auth, 200)
            self.assertTrue(res_auth["ok"])
            cmds = srv.drain_control_commands()
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0].action, "pause")
            self.assertEqual(cmds[0].account_id, "acc-main")


if __name__ == "__main__":
    unittest.main()
