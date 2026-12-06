"""Tests for DiscordBotController, batch cookie import, iOS Shortcuts links, live Dashboard config/screencap/actions, and CLI menu/import-cookies/ios-link."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import potato_rejoin
from potato_rejoin import (
    DiscordBotConfig,
    DiscordBotController,
    WatchdogEngine,
    batch_import_and_verify_cookies,
    build_ios_shortcut_links,
    load_cookies_from_file,
    resolve_secret_ref,
)
from potato_rejoin.backends import MockBackend
from potato_rejoin.config import config_from_dict, load_config, save_config, validate_config
from potato_rejoin.launcher import build_ios_shortcut_links as launcher_build_ios_shortcut_links
from potato_rejoin.models import AccountProfile, BackendMode, JoinMode, PotatoConfig, ServerConfig, WebhookConfig
from potato_rejoin.roblox_api import AuthClient
from potato_rejoin.screen_detector import PNG_SIGNATURE, analyze_roblox_screen, encode_png_rgba
from potato_rejoin.server import PotatoDashboardServer, render_dashboard_html


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_healthy_gameplay_png(width: int = 200, height: int = 120) -> bytes:
    buf = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 3
            if y < height // 2:
                buf[idx] = 95
                buf[idx + 1] = 175
                buf[idx + 2] = 245
            else:
                if (x // 20 + y // 20) % 2 == 0:
                    buf[idx] = 70
                    buf[idx + 1] = 185
                    buf[idx + 2] = 85
                else:
                    buf[idx] = 225
                    buf[idx + 1] = 165
                    buf[idx + 2] = 55
    return encode_png_rgba(width, height, buf)


def _make_disconnect_modal_png(width: int = 200, height: int = 120) -> bytes:
    buf = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 3
            buf[idx] = 95 if y < height // 2 else 70
            buf[idx + 1] = 175 if y < height // 2 else 185
            buf[idx + 2] = 245 if y < height // 2 else 85

    # Dark Roblox disconnect prompt card in center ROI
    for y in range(int(height * 0.30), int(height * 0.72)):
        for x in range(int(width * 0.28), int(width * 0.72)):
            idx = (y * width + x) * 3
            buf[idx] = 54
            buf[idx + 1] = 57
            buf[idx + 2] = 63

    # Bright text strip in upper half
    for y in range(int(height * 0.36), int(height * 0.41)):
        for x in range(int(width * 0.34), int(width * 0.66)):
            idx = (y * width + x) * 3
            buf[idx] = 242
            buf[idx + 1] = 242
            buf[idx + 2] = 242

    # Bright Reconnect button in lower half
    for y in range(int(height * 0.54), int(height * 0.65)):
        for x in range(int(width * 0.35), int(width * 0.65)):
            idx = (y * width + x) * 3
            buf[idx] = 246
            buf[idx + 1] = 246
            buf[idx + 2] = 246

    return encode_png_rgba(width, height, buf)


def _http_raw(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_headers: dict[str, str] = {}
    if headers:
        req_headers.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, resp.read()
    except urllib.error.HTTPError as err:
        try:
            hdrs = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            return int(err.code), hdrs, err.read()
        finally:
            err.close()


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, object]]:
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    status, resp_headers, raw = _http_raw(url, method=method, body=body, headers=req_headers)
    return status, resp_headers, json.loads(raw.decode("utf-8"))


def _parse_multipart_form(content_type: str, body: bytes) -> dict[str, dict[str, object]]:
    """Parse multipart/form-data parts without deprecated stdlib modules."""
    boundary = ""
    for seg in content_type.split(";"):
        seg = seg.strip()
        if seg.lower().startswith("boundary="):
            boundary = seg.split("=", 1)[1].strip().strip('"')
            break
    if not boundary:
        raise ValueError(f"Missing boundary in Content-Type: {content_type!r}")

    delim = f"--{boundary}".encode("ascii")
    parts: dict[str, dict[str, object]] = {}
    for chunk in body.split(delim):
        if not chunk or chunk in (b"--\r\n", b"--", b"\r\n"):
            continue
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        if chunk == b"--" or not chunk:
            continue
        if b"\r\n\r\n" not in chunk:
            continue
        raw_hdrs, part_data = chunk.split(b"\r\n\r\n", 1)
        if part_data.endswith(b"--"):
            part_data = part_data[:-2]
        if part_data.endswith(b"\r\n"):
            part_data = part_data[:-2]

        hdr_map: dict[str, str] = {}
        for line in raw_hdrs.decode("utf-8", errors="replace").split("\r\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                hdr_map[k.strip().lower()] = v.strip()

        disp = hdr_map.get("content-disposition", "")
        field_name = ""
        filename = None
        for token in disp.split(";"):
            token = token.strip()
            if token.startswith("name="):
                field_name = token.split("=", 1)[1].strip().strip('"')
            elif token.startswith("filename="):
                filename = token.split("=", 1)[1].strip().strip('"')

        if field_name:
            parts[field_name] = {
                "filename": filename,
                "content_type": hdr_map.get("content-type"),
                "data": part_data,
            }
    return parts


class _MockDiscordState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.messages: list[dict[str, object]] = []
        self.get_requests: list[dict[str, object]] = []
        self.post_requests: list[dict[str, object]] = []
        self.rate_limit_remaining = 0
        self.force_get_status: int | None = None
        self._next_bot_msg_id = 9000

    def add_incoming(self, msg: dict[str, object]) -> None:
        with self.lock:
            self.messages.append(msg)

    def next_reply_id(self) -> str:
        with self.lock:
            self._next_bot_msg_id += 1
            return str(self._next_bot_msg_id)


class _MockDiscordHandler(BaseHTTPRequestHandler):
    @property
    def state(self) -> _MockDiscordState:
        return self.server.mock_state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status: int, payload: object, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        auth = self.headers.get("Authorization", "")
        ua = self.headers.get("User-Agent", "")

        with self.state.lock:
            self.state.get_requests.append(
                {
                    "path": parsed.path,
                    "query": {k: v[0] for k, v in qs.items()},
                    "authorization": auth,
                    "user_agent": ua,
                }
            )
            if self.state.force_get_status is not None:
                err_status = self.state.force_get_status
                self._send_json(err_status, {"message": "forced error"})
                return
            if self.state.rate_limit_remaining > 0:
                self.state.rate_limit_remaining -= 1
                self._send_json(
                    429,
                    {"message": "You are being rate limited.", "retry_after": 0.05},
                    headers={"Retry-After": "0.05"},
                )
                return

        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) == 3 and parts[0] == "channels" and parts[2] == "messages":
            after_raw = qs.get("after", [None])[0]
            after_int = int(after_raw) if after_raw and after_raw.isdigit() else None
            limit = int(qs.get("limit", ["50"])[0])
            with self.state.lock:
                snapshot = list(self.state.messages)

            filtered = []
            for msg in snapshot:
                msg_id = str(msg.get("id") or "")
                if after_int is not None and msg_id.isdigit() and int(msg_id) <= after_int:
                    continue
                filtered.append(msg)

            # Mimic Discord API returning newest-first order
            filtered.sort(key=lambda m: int(str(m.get("id") or "0")), reverse=True)
            self._send_json(200, filtered[:limit])
            return

        self._send_json(404, {"message": "Unknown channel/route"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length) if length > 0 else b""
        ctype = self.headers.get("Content-Type", "")
        auth = self.headers.get("Authorization", "")
        ua = self.headers.get("User-Agent", "")

        record: dict[str, object] = {
            "path": parsed.path,
            "authorization": auth,
            "user_agent": ua,
            "content_type": ctype,
            "json_body": None,
            "multipart_payload": None,
            "multipart_file_bytes": None,
            "multipart_file_name": None,
            "multipart_file_content_type": None,
        }

        if ctype.lower().startswith("multipart/form-data"):
            mp = _parse_multipart_form(ctype, raw_body)
            payload_part = mp.get("payload_json", {})
            if payload_part.get("data"):
                record["multipart_payload"] = json.loads(bytes(payload_part["data"]).decode("utf-8"))
            file_part = mp.get("files[0]", {})
            if file_part:
                record["multipart_file_bytes"] = file_part.get("data")
                record["multipart_file_name"] = file_part.get("filename")
                record["multipart_file_content_type"] = file_part.get("content_type")
            content_text = str((record["multipart_payload"] or {}).get("content", ""))  # type: ignore[union-attr]
        else:
            parsed_json = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            record["json_body"] = parsed_json
            content_text = str(parsed_json.get("content", ""))

        with self.state.lock:
            self.state.post_requests.append(record)

        reply_id = self.state.next_reply_id()
        parts = [p for p in parsed.path.split("/") if p]
        channel_id = parts[1] if len(parts) >= 2 else "0"
        self._send_json(
            200,
            {
                "id": reply_id,
                "channel_id": channel_id,
                "content": content_text,
                "author": {"id": "bot-self", "bot": True},
            },
        )


class _MockDiscordServer:
    def __init__(self) -> None:
        self.state = _MockDiscordState()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockDiscordHandler)
        self.httpd.mock_state = self.state  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> _MockDiscordServer:
        self.thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3.0)


class _MockAuthState:
    def __init__(self, cookie_users: dict[str, dict[str, object]]) -> None:
        self.lock = threading.Lock()
        self.cookie_users = dict(cookie_users)
        self.seen_cookies: list[str] = []


class _MockAuthHandler(BaseHTTPRequestHandler):
    @property
    def state(self) -> _MockAuthState:
        return self.server.mock_state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        cookie_hdr = self.headers.get("Cookie", "")
        with self.state.lock:
            self.state.seen_cookies.append(cookie_hdr)
            matched_user = None
            for cookie_val, user_info in self.state.cookie_users.items():
                if f".ROBLOSECURITY={cookie_val}" in cookie_hdr or cookie_val in cookie_hdr:
                    matched_user = user_info
                    break

        if self.path == "/v1/users/authenticated":
            if matched_user is not None:
                raw = json.dumps(matched_user).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                raw = json.dumps({"errors": [{"code": 0, "message": "Authorization has been denied"}]}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            return

        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class _MockAuthServer:
    def __init__(self, cookie_users: dict[str, dict[str, object]]) -> None:
        self.state = _MockAuthState(cookie_users)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockAuthHandler)
        self.httpd.mock_state = self.state  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> _MockAuthServer:
        self.thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3.0)


class TestDiscordBotController(unittest.TestCase):
    """Tests for DiscordBotController against a local mock Discord REST API server."""

    def test_seed_skips_history_and_processes_help_status_controls(self) -> None:
        with _MockDiscordServer() as discord_srv:
            # Pre-existing messages on channel before bot starts
            discord_srv.state.add_incoming(
                {
                    "id": "100",
                    "channel_id": "555",
                    "content": "!rejoin acc-1",
                    "author": {"id": "111", "bot": False},
                }
            )
            discord_srv.state.add_incoming(
                {
                    "id": "200",
                    "channel_id": "555",
                    "content": "hello world",
                    "author": {"id": "111", "bot": False},
                }
            )

            control_calls: list[tuple[str, str | None, str | None]] = []

            def _status_provider() -> dict[str, object]:
                return {
                    "tool_name": "Potato Rejoin",
                    "backend_mode": "mock",
                    "uptime_sec": 42.0,
                    "summary": {
                        "total_accounts": 2,
                        "healthy": 1,
                        "rejoining": 0,
                        "paused": 1,
                        "halted": 0,
                        "errors": 0,
                    },
                    "accounts": [
                        {
                            "account_id": "acc-1",
                            "package_name": "com.roblox.client",
                            "state": "running",
                            "pid": 1234,
                            "fps": 59.5,
                            "heartbeat_age_sec": 2.4,
                            "rejoins_last_hour": 1,
                            "total_rejoins": 3,
                        },
                        {
                            "account_id": "acc-vng",
                            "package_name": "com.roblox.client.vnggames",
                            "state": "paused",
                            "pid": None,
                            "fps": None,
                            "heartbeat_age_sec": None,
                            "rejoins_last_hour": 0,
                            "total_rejoins": 0,
                        },
                    ],
                }

            def _control_cb(action: str, *, account_id: str | None = None, package_name: str | None = None) -> dict[str, object]:
                control_calls.append((action, account_id, package_name))
                return {"ok": True, "message": f"Executed {action} ({account_id or package_name or 'device'})"}

            bot = DiscordBotController(
                "Bot fake-bot-token",
                "555",
                allowed_user_ids=["111"],
                api_base_url=discord_srv.base_url,
                status_provider=_status_provider,
                control_callback=_control_cb,
                sleep_fn=lambda _s: None,
            )

            # First poll seeds last_message_id without running old !rejoin
            seed_res = bot.poll_once()
            self.assertTrue(seed_res["ok"])
            self.assertTrue(seed_res["seeded"])
            self.assertEqual(bot.last_message_id, "200")
            self.assertEqual(control_calls, [])
            self.assertEqual(len(discord_srv.state.post_requests), 0)

            # Verify headers sent by bot
            first_req = discord_srv.state.get_requests[0]
            self.assertEqual(first_req["authorization"], "Bot fake-bot-token")
            self.assertEqual(first_req["user_agent"], "PotatoRejoinBot/1.0")

            # Push live commands in ascending snowflake IDs
            discord_srv.state.add_incoming(
                {"id": "201", "channel_id": "555", "content": "!help", "author": {"id": "111", "bot": False}}
            )
            discord_srv.state.add_incoming(
                {"id": "202", "channel_id": "555", "content": "!status", "author": {"id": "111", "bot": False}}
            )
            discord_srv.state.add_incoming(
                {"id": "203", "channel_id": "555", "content": "!rejoin acc-1", "author": {"id": "111", "bot": False}}
            )
            discord_srv.state.add_incoming(
                {
                    "id": "204",
                    "channel_id": "555",
                    "content": "!pause com.roblox.client.vnggames",
                    "author": {"id": "111", "bot": False},
                }
            )
            discord_srv.state.add_incoming(
                {"id": "205", "channel_id": "555", "content": "!resume acc-vng", "author": {"id": "111", "bot": False}}
            )
            discord_srv.state.add_incoming(
                {"id": "206", "channel_id": "555", "content": "!restore", "author": {"id": "111", "bot": False}}
            )

            poll_res = bot.poll_once()
            self.assertTrue(poll_res["ok"])
            self.assertFalse(poll_res["seeded"])
            self.assertEqual(bot.last_message_id, "206")
            self.assertEqual(poll_res["commands"], ["help", "status", "rejoin", "pause", "resume", "restore"])

            # Verify `after=200` query parameter was passed on poll
            second_get = discord_srv.state.get_requests[1]
            self.assertEqual(second_get["query"]["after"], "200")
            self.assertEqual(second_get["query"]["limit"], "50")

            self.assertEqual(
                control_calls,
                [
                    ("rejoin_now", "acc-1", None),
                    ("pause", None, "com.roblox.client.vnggames"),
                    ("resume", "acc-vng", None),
                    ("restore_display", None, None),
                ],
            )

            posts = discord_srv.state.post_requests
            self.assertEqual(len(posts), 6)
            help_body = posts[0]["json_body"]
            assert isinstance(help_body, dict)
            for expected_cmd in ("!help", "!status", "!rejoin", "!pause", "!resume", "!restore", "!screencap"):
                self.assertIn(expected_cmd, str(help_body["content"]))
            self.assertEqual(help_body["message_reference"]["message_id"], "201")

            status_body = posts[1]["json_body"]
            assert isinstance(status_body, dict)
            status_text = str(status_body["content"])
            self.assertIn("healthy=1", status_text)
            self.assertIn("acc-1", status_text)
            self.assertIn("pid=1234", status_text)
            self.assertIn("fps=59.5", status_text)
            self.assertIn("hb=2.4s", status_text)
            self.assertIn("rejoins=1/h (total 3)", status_text)

    def test_screencap_uploads_multipart_png_and_screen_analysis(self) -> None:
        modal_png = _make_disconnect_modal_png(200, 120)
        with _MockDiscordServer() as discord_srv:
            discord_srv.state.add_incoming(
                {
                    "id": "301",
                    "channel_id": "555",
                    "content": "!screencap",
                    "author": {"id": "111", "bot": False},
                }
            )
            bot = DiscordBotController(
                "bot-secret",
                "555",
                allowed_user_ids=["111"],
                api_base_url=discord_srv.base_url,
                since_id="300",
                screencap_provider=lambda: modal_png,
                sleep_fn=lambda _s: None,
            )
            res = bot.poll_once()
            self.assertTrue(res["ok"])
            self.assertEqual(res["commands"], ["screencap"])
            self.assertEqual(bot.last_message_id, "301")

            self.assertEqual(len(discord_srv.state.post_requests), 1)
            post = discord_srv.state.post_requests[0]
            self.assertIn("multipart/form-data", str(post["content_type"]).lower())
            self.assertEqual(post["multipart_file_name"], "screencap.png")
            self.assertEqual(post["multipart_file_content_type"], "image/png")
            uploaded = post["multipart_file_bytes"]
            self.assertIsInstance(uploaded, bytes)
            assert isinstance(uploaded, bytes)
            self.assertTrue(uploaded.startswith(PNG_SIGNATURE))
            self.assertEqual(uploaded, modal_png)

            payload_json = post["multipart_payload"]
            self.assertIsInstance(payload_json, dict)
            assert isinstance(payload_json, dict)
            content = str(payload_json["content"])
            self.assertIn("200x120", content)
            self.assertIn("modal_detected=`True`", content)
            self.assertIn("black_or_blank=`False`", content)
            self.assertIn("suggested_tap_xy=", content)
            self.assertEqual(payload_json["message_reference"]["message_id"], "301")

    def test_ignores_bot_wrong_channel_and_blocks_unauthorized(self) -> None:
        with _MockDiscordServer() as discord_srv:
            discord_srv.state.add_incoming(
                {
                    "id": "401",
                    "channel_id": "555",
                    "content": "!rejoin acc-1",
                    "author": {"id": "111", "bot": True},
                }
            )
            discord_srv.state.add_incoming(
                {
                    "id": "402",
                    "channel_id": "999",
                    "content": "!rejoin acc-1",
                    "author": {"id": "111", "bot": False},
                }
            )
            discord_srv.state.add_incoming(
                {
                    "id": "403",
                    "channel_id": "555",
                    "content": "!rejoin acc-1",
                    "author": {"id": "intruder-777", "bot": False},
                }
            )
            discord_srv.state.add_incoming(
                {
                    "id": "404",
                    "channel_id": "555",
                    "content": "just chatting",
                    "author": {"id": "111", "bot": False},
                }
            )

            control_calls: list[str] = []
            bot = DiscordBotController(
                "bot-secret",
                "555",
                allowed_user_ids=["111"],
                api_base_url=discord_srv.base_url,
                since_id="400",
                control_callback=lambda action, **_kw: control_calls.append(action) or {"ok": True},
                notify_unauthorized=False,
                sleep_fn=lambda _s: None,
            )

            res = bot.poll_once()
            self.assertTrue(res["ok"])
            self.assertEqual(res["processed"], 0)
            self.assertEqual(res["ignored_bot"], 1)
            self.assertEqual(res["ignored_wrong_channel"], 1)
            self.assertEqual(res["blocked_unauthorized"], 1)
            self.assertEqual(bot.last_message_id, "404")
            self.assertEqual(control_calls, [])
            self.assertEqual(discord_srv.state.post_requests, [])

            # Also verify notify_unauthorized=True sends denial notice
            discord_srv.state.add_incoming(
                {
                    "id": "405",
                    "channel_id": "555",
                    "content": "!pause acc-1",
                    "author": {"id": "intruder-777", "bot": False},
                }
            )
            bot.notify_unauthorized = True
            res2 = bot.poll_once()
            self.assertEqual(res2["blocked_unauthorized"], 1)
            self.assertEqual(bot.last_message_id, "405")
            self.assertEqual(control_calls, [])
            self.assertEqual(len(discord_srv.state.post_requests), 1)
            self.assertIn("Unauthorized", str(discord_srv.state.post_requests[0]["json_body"]["content"]))  # type: ignore[index]

    def test_rate_limit_429_and_error_isolation(self) -> None:
        with _MockDiscordServer() as discord_srv:
            discord_srv.state.rate_limit_remaining = 1
            discord_srv.state.add_incoming(
                {"id": "501", "channel_id": "555", "content": "!help", "author": {"id": "111", "bot": False}}
            )
            sleeps: list[float] = []
            bot = DiscordBotController(
                "bot-secret",
                "555",
                allowed_user_ids=["111"],
                api_base_url=discord_srv.base_url,
                since_id="500",
                sleep_fn=sleeps.append,
            )
            res = bot.poll_once()
            self.assertTrue(res["ok"])
            self.assertEqual(res["commands"], ["help"])
            self.assertEqual(sleeps, [0.05])
            self.assertEqual(bot.last_message_id, "501")

            # Simulated HTTP 500 error never raises from poll_once()
            discord_srv.state.force_get_status = 500
            err_res = bot.poll_once()
            self.assertFalse(err_res["ok"])
            self.assertIn("500", str(err_res["error"]))
            self.assertIsNotNone(bot.last_error)

    def test_watchdog_engine_discord_bot_lifecycle_and_rejoin(self) -> None:
        with _MockDiscordServer() as discord_srv:
            discord_srv.state.add_incoming(
                {"id": "600", "channel_id": "777", "content": "old chat", "author": {"id": "111", "bot": False}}
            )
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                poll_interval_sec=0.05,
                launch_stagger_sec=0.0,
                startup_grace_sec=120.0,
                accounts=[
                    AccountProfile(
                        id="acc-bot-1",
                        name="Bot Wired Acc",
                        package_name="com.roblox.client",
                        place_id=2753915549,
                        executor_workspace="/storage/emulated/0/Delta/Workspace",
                    )
                ],
                discord_bot=DiscordBotConfig(
                    enabled=True,
                    bot_token_env_or_ref="bot-live-token",
                    channel_id="777",
                    allowed_user_ids=["111"],
                    poll_interval_sec=1.0,
                    command_prefix="!",
                ),
            )
            backend = MockBackend(initial_running=["com.roblox.client"])
            backend.set_mock_screen(_make_healthy_gameplay_png())

            engine = WatchdogEngine(
                cfg,
                backend=backend,
                discord_api_base_url=discord_srv.base_url,
                sleeper=lambda _s: time.sleep(0.002),
                cpu_sample_interval_sec=0.01,
                post_stop_delay_sec=0.0,
            )

            def _feed_commands() -> None:
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if engine.discord_bot is not None and engine.discord_bot.last_message_id == "600":
                        break
                    time.sleep(0.02)
                discord_srv.state.add_incoming(
                    {
                        "id": "601",
                        "channel_id": "777",
                        "content": "!rejoin acc-bot-1",
                        "author": {"id": "111", "bot": False},
                    }
                )
                discord_srv.state.add_incoming(
                    {
                        "id": "602",
                        "channel_id": "777",
                        "content": "!screencap",
                        "author": {"id": "111", "bot": False},
                    }
                )
                # Poll directly to enqueue commands promptly, then wait for run_forever loop to execute rejoin
                assert engine.discord_bot is not None
                engine.discord_bot.poll_once()
                exec_deadline = time.monotonic() + 2.0
                while time.monotonic() < exec_deadline and not backend.launched_intents:
                    time.sleep(0.02)
                engine.stop()

            feeder = threading.Thread(target=_feed_commands, daemon=True)
            feeder.start()
            try:
                engine.run_forever(max_ticks=400)
            finally:
                feeder.join(timeout=3.0)

            self.assertIsNotNone(engine.discord_bot)
            assert engine.discord_bot is not None
            self.assertFalse(engine.discord_bot.is_running)
            self.assertGreaterEqual(len(backend.launched_intents), 1)
            self.assertGreaterEqual(len(discord_srv.state.post_requests), 2)
            self.assertTrue(
                any(
                    p.get("multipart_file_bytes") is not None
                    for p in discord_srv.state.post_requests
                )
            )


class TestCookieVaultAndIosLinks(unittest.TestCase):
    """Tests for load_cookies_from_file, batch_import_and_verify_cookies, and build_ios_shortcut_links."""

    def test_load_cookies_from_file_comments_blanks_and_prefix_strip(self) -> None:
        c1 = "_|WARNING:-DO-NOT-SHARE-THIS.|_FILE_COOKIE_ONE_1111111111111111"
        c2 = "_|WARNING:-DO-NOT-SHARE-THIS.|_FILE_COOKIE_TWO_2222222222222222"

        with tempfile.TemporaryDirectory() as tmpdir:
            cookie_file = Path(tmpdir) / "cookies.txt"
            cookie_file.write_text(
                "\n".join(
                    [
                        "# Comment header",
                        "",
                        "   # Indented comment",
                        f".ROBLOSECURITY={c1}",
                        f"  {c2}  ",
                        "",
                    ]
                ),
                encoding="utf-8-sig",
            )
            loaded = load_cookies_from_file(cookie_file)
            self.assertEqual(loaded, [c1, c2])

            bad_file = Path(tmpdir) / "bad_cookies.txt"
            bad_file.write_text("not_a_valid_roblox_cookie\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_cookies_from_file(bad_file)

            with self.assertRaises(FileNotFoundError):
                load_cookies_from_file(Path(tmpdir) / "missing.txt")

    def test_batch_import_and_verify_cookies_against_mock_auth_server(self) -> None:
        c_valid_1 = "_|WARNING:-DO-NOT-SHARE-THIS.|_VALID_ALPHA_COOKIE_1234567890"
        c_unauth = "_|WARNING:-DO-NOT-SHARE-THIS.|_EXPIRED_BETA_COOKIE_0987654321"
        c_valid_2 = "_|WARNING:-DO-NOT-SHARE-THIS.|_VALID_GAMMA_COOKIE_ABCDEF1234"

        users = {
            c_valid_1: {"id": 1001, "name": "FarmerAlpha", "displayName": "Alpha"},
            c_valid_2: {"id": 2002, "name": "FarmerGamma", "displayName": "Gamma"},
        }

        with _MockAuthServer(users) as auth_srv, tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "vault"
            client = AuthClient(base_url=auth_srv.base_url)

            with (
                mock.patch("potato_rejoin.cookie_vault.os.open", wraps=os.open) as open_spy,
                mock.patch("potato_rejoin.cookie_vault.os.chmod", wraps=os.chmod) as chmod_spy,
            ):
                results = batch_import_and_verify_cookies(
                    [f".ROBLOSECURITY={c_valid_1}", c_unauth, c_valid_2, "bad-cookie"],
                    client,
                    out_dir=out_dir,
                    prefix="farm",
                )

            self.assertEqual(len(results), 4)

            # #1 valid -> 200
            r1 = results[0]
            self.assertTrue(r1["valid"])
            self.assertEqual(r1["status"], "valid")
            self.assertEqual(r1["status_code"], 200)
            self.assertEqual(r1["user_id"], 1001)
            self.assertEqual(r1["username"], "FarmerAlpha")
            self.assertEqual(r1["display_name"], "Alpha")
            self.assertIsNotNone(r1["cookie_file"])
            self.assertEqual(r1["cookie_ref"], f"file:{r1['cookie_file']}")
            f1 = Path(str(r1["cookie_file"]))
            self.assertTrue(f1.is_file())
            self.assertEqual(f1.read_text(encoding="utf-8").strip(), c_valid_1)

            # #2 unauthorized -> 401
            r2 = results[1]
            self.assertFalse(r2["valid"])
            self.assertEqual(r2["status"], "unauthorized")
            self.assertEqual(r2["status_code"], 401)
            self.assertIsNone(r2["cookie_file"])
            self.assertIsNone(r2["cookie_ref"])

            # #3 valid -> 200
            r3 = results[2]
            self.assertTrue(r3["valid"])
            self.assertEqual(r3["user_id"], 2002)
            f3 = Path(str(r3["cookie_file"]))
            self.assertTrue(f3.is_file())
            self.assertEqual(f3.read_text(encoding="utf-8").strip(), c_valid_2)

            # #4 invalid format
            r4 = results[3]
            self.assertFalse(r4["valid"])
            self.assertEqual(r4["status"], "invalid_format")

            # Verify 0600 permissions requested & enforced
            chmod_modes = [call.args[1] for call in chmod_spy.call_args_list]
            self.assertEqual(chmod_modes, [0o600, 0o600])
            open_modes = [call.args[2] for call in open_spy.call_args_list if len(call.args) >= 3]
            self.assertEqual(open_modes, [0o600, 0o600])
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(f1.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(f3.stat().st_mode), 0o600)

            # Summary MUST NEVER leak raw cookies
            serialized = json.dumps(results)
            self.assertNotIn(c_valid_1, serialized)
            self.assertNotIn(c_unauth, serialized)
            self.assertNotIn(c_valid_2, serialized)
            for entry in results:
                self.assertNotIn("cookie", entry)

    def test_build_ios_shortcut_links_all_modes(self) -> None:
        self.assertIs(build_ios_shortcut_links, launcher_build_ios_shortcut_links)

        # Public + launchData
        pub = build_ios_shortcut_links(
            AccountProfile(
                id="ios-pub",
                name="Public",
                place_id=2753915549,
                join_mode=JoinMode.PUBLIC,
                launch_data="mode=afk",
            )
        )
        self.assertEqual(
            pub["direct_uri"],
            "roblox://experiences/start?placeId=2753915549&launchData=mode%3Dafk",
        )
        self.assertEqual(pub["legacy_uri"], "robloxmobile://placeID=2753915549")
        self.assertEqual(
            pub["web_url"],
            "https://www.roblox.com/games/start?placeId=2753915549&launchData=mode%3Dafk",
        )
        parsed_u = urllib.parse.urlparse(str(pub["universal_link"]))
        self.assertEqual(parsed_u.scheme, "https")
        self.assertEqual(parsed_u.netloc, "ro.blox.com")
        self.assertEqual(parsed_u.path, "/Ebh5")
        q = urllib.parse.parse_qs(parsed_u.query)
        self.assertEqual(q["af_dp"], [pub["direct_uri"]])
        self.assertEqual(q["af_web_dp"], [pub["web_url"]])

        # Job ID
        job = build_ios_shortcut_links(
            {
                "place_id": 2753915549,
                "join_mode": "job_id",
                "job_id": "11111111-2222-3333-4444-555555555555",
            }
        )
        self.assertIn("gameInstanceId=11111111-2222-3333-4444-555555555555", str(job["direct_uri"]))
        self.assertIn("gameInstanceId=11111111-2222-3333-4444-555555555555", str(job["web_url"]))
        self.assertEqual(job["legacy_uri"], "robloxmobile://placeID=2753915549")

        # Private server link
        vip = build_ios_shortcut_links(
            {
                "place_id": 2753915549,
                "join_mode": "private_server_link",
                "private_server_code": "https://www.roblox.com/games/2753915549/Blox-Fruits?privateServerLinkCode=VIPCODE99",
            }
        )
        self.assertEqual(
            vip["direct_uri"],
            "roblox://experiences/start?placeId=2753915549&linkCode=VIPCODE99",
        )
        self.assertEqual(
            vip["web_url"],
            "https://www.roblox.com/games/start?placeId=2753915549&linkCode=VIPCODE99",
        )
        self.assertEqual(vip["legacy_uri"], "robloxmobile://placeID=2753915549")

        # Share link
        share = build_ios_shortcut_links(
            {
                "place_id": 0,
                "join_mode": "share_link",
                "share_code": "https://www.roblox.com/share?code=abc123def&type=Server",
            }
        )
        self.assertEqual(
            share["direct_uri"],
            "roblox://navigation/share_links?code=abc123def&type=Server",
        )
        self.assertEqual(
            share["web_url"],
            "https://www.roblox.com/share?code=abc123def&type=Server",
        )
        self.assertIsNone(share["legacy_uri"])
        q_share = urllib.parse.parse_qs(urllib.parse.urlparse(str(share["universal_link"])).query)
        self.assertEqual(q_share["af_dp"], [share["direct_uri"]])
        self.assertEqual(q_share["af_web_dp"], [share["web_url"]])


class TestDashboardEngineLiveIntegration(unittest.TestCase):
    """Live HTTP + WatchdogEngine integration tests for screencap, config CRUD, actions, and UI HTML."""

    def test_live_screencap_config_crud_actions_and_html(self) -> None:
        raw_cookie_1 = "_|WARNING:-DO-NOT-SHARE-THIS.|_LIVE_DASH_COOKIE_ONE_1111111111"
        raw_cookie_2 = "_|WARNING:-DO-NOT-SHARE-THIS.|_LIVE_DASH_COOKIE_TWO_2222222222"
        raw_cookie_bad = "_|WARNING:-DO-NOT-SHARE-THIS.|_LIVE_DASH_COOKIE_BAD_9999999999"
        bearer_secret = "super-secret-dashboard-token"
        bot_secret = "discord-bot-raw-secret-token"
        webhook_secret_url = "https://discord.com/api/webhooks/1234567890/super-webhook-secret-part?wait=true"

        users = {
            raw_cookie_1: {"id": 4242, "name": "LiveFarmer1", "displayName": "LiveFarmer"},
            raw_cookie_2: {"id": 5353, "name": "LiveFarmer2", "displayName": "LiveFarmerTwo"},
        }

        with _MockAuthServer(users) as auth_srv, tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "live_config.json"
            cfg = PotatoConfig(
                backend_mode=BackendMode.MOCK,
                poll_interval_sec=1.0,
                launch_stagger_sec=0.0,
                accounts=[
                    AccountProfile(
                        id="acc-1",
                        name="Live One",
                        package_name="com.roblox.client",
                        enabled=True,
                        place_id=2753915549,
                        cookie_env_or_ref=raw_cookie_1,
                    ),
                    AccountProfile(
                        id="acc-bad",
                        name="Live Bad Cookie",
                        package_name="com.roblox.client.vnggames",
                        enabled=False,
                        place_id=2753915549,
                        cookie_env_or_ref=raw_cookie_bad,
                    ),
                ],
                server=ServerConfig(host="127.0.0.1", port=_find_free_port(), auth_token=bearer_secret),
                webhook=WebhookConfig(enabled=True, url=webhook_secret_url),
                discord_bot=DiscordBotConfig(
                    enabled=True,
                    bot_token_env_or_ref=bot_secret,
                    channel_id="88888",
                    allowed_user_ids=["111"],
                ),
            )
            save_config(cfg, cfg_path)

            backend = MockBackend(
                initial_running=["com.roblox.client"],
                installed_packages=["com.roblox.client", "com.roblox.client.vnggames"],
            )
            backend.add_mock_dir("/storage/emulated/0/Delta/Autoexecute")
            modal_png = _make_disconnect_modal_png(200, 120)
            backend.set_mock_screen(modal_png)

            server = PotatoDashboardServer(
                cfg.server,
                accounts=cfg.accounts,
                tool_name=cfg.tool_name,
                backend_mode="mock",
            )
            engine = WatchdogEngine(
                cfg,
                config_path=cfg_path,
                backend=backend,
                dashboard_server=server,
                auth_client=AuthClient(base_url=auth_srv.base_url),
                sleeper=lambda _s: None,
                cpu_sample_interval_sec=0.01,
                post_stop_delay_sec=0.0,
            )

            auth_hdr = {"Authorization": f"Bearer {bearer_secret}"}
            with server:
                base = server.base_url

                # 1. Upgraded HTML contains Screen Preview, Quick Actions, and Account Editor controls
                st_html, _, raw_html = _http_raw(f"{base}/")
                self.assertEqual(st_html, 200)
                html_text = raw_html.decode("utf-8")
                for marker in (
                    "screenPreviewPanel",
                    "/api/screencap",
                    "/api/screencap/analyze",
                    "captureScreen",
                    "accountEditorPanel",
                    "accountForm",
                    "/api/config/account",
                    "deleteAccount",
                    "/api/config",
                    "/api/actions",
                    "scan_packages",
                    "check_cookies",
                    "deploy_bridge",
                ):
                    self.assertIn(marker, html_text)

                # 2. GET /api/screencap + GET /api/screencap/analyze
                st_png, png_hdrs, png_body = _http_raw(f"{base}/api/screencap")
                self.assertEqual(st_png, 200)
                self.assertIn("image/png", png_hdrs.get("content-type", ""))
                self.assertTrue(png_body.startswith(PNG_SIGNATURE))
                self.assertEqual(png_body, modal_png)
                self.assertEqual(png_hdrs.get("x-potato-modal-detected"), "true")
                self.assertEqual(png_hdrs.get("x-potato-black"), "false")

                st_an, _, an_json = _http_json(f"{base}/api/screencap/analyze")
                self.assertEqual(st_an, 200)
                self.assertTrue(an_json["ok"])
                self.assertTrue(an_json["modal_detected"])
                self.assertFalse(an_json["black_or_blank"])
                self.assertEqual(an_json["width"], 200)
                self.assertEqual(an_json["height"], 120)
                self.assertIsNotNone(an_json["suggested_tap_xy"])

                # Corrupt / unavailable screencap error paths
                backend.set_mock_screen(b"not-a-png")
                st_bad, _, bad_an = _http_json(f"{base}/api/screencap/analyze")
                self.assertEqual(st_bad, 422)
                self.assertFalse(bad_an["ok"])

                backend.set_mock_screen(None)
                st_none, _, none_png = _http_json(f"{base}/api/screencap")
                self.assertEqual(st_none, 404)
                self.assertFalse(none_png["ok"])

                # 3. GET /api/config masks secrets cleanly
                st_cfg, _, cfg_json = _http_json(f"{base}/api/config")
                self.assertEqual(st_cfg, 200)
                self.assertTrue(cfg_json["ok"])
                cfg_dump = json.dumps(cfg_json)
                self.assertNotIn(raw_cookie_1, cfg_dump)
                self.assertNotIn(raw_cookie_bad, cfg_dump)
                self.assertNotIn(bearer_secret, cfg_dump)
                self.assertNotIn(bot_secret, cfg_dump)
                self.assertNotIn("super-webhook-secret-part", cfg_dump)
                self.assertEqual(cfg_json["server"]["auth_token"], "***")  # type: ignore[index]
                self.assertEqual(cfg_json["discord_bot"]["bot_token_env_or_ref"], "***")  # type: ignore[index]

                # 4. POST /api/config/account Bearer-protected add & update -> persisted & hot-reloaded!
                st_unauth, _, _ = _http_json(
                    f"{base}/api/config/account",
                    method="POST",
                    body={"id": "acc-2", "name": "No Auth", "package_name": "com.roblox.client.alt"},
                )
                self.assertEqual(st_unauth, 401)

                st_add, _, add_json = _http_json(
                    f"{base}/api/config/account",
                    method="POST",
                    headers=auth_hdr,
                    body={
                        "id": "acc-2",
                        "name": "Hot Added Account",
                        "package_name": "com.roblox.client.alt",
                        "enabled": True,
                        "place_id": 4442272183,
                        "join_mode": "public",
                        "cookie_env_or_ref": raw_cookie_2,
                    },
                )
                self.assertEqual(st_add, 200)
                self.assertTrue(add_json["ok"])
                self.assertTrue(add_json["persisted"])
                self.assertNotIn(raw_cookie_2, json.dumps(add_json))

                # Reflected immediately in WatchdogEngine + GET /api/status + disk config.json
                self.assertEqual([a.id for a in engine.config.accounts], ["acc-1", "acc-bad", "acc-2"])
                self.assertIn("acc-2", {s.account_id for s in engine.get_account_statuses()})
                st_status, _, status_json = _http_json(f"{base}/api/status")
                self.assertEqual(st_status, 200)
                self.assertIn("acc-2", {a["account_id"] for a in status_json["accounts"]})  # type: ignore[attr-defined]
                disk_cfg = load_config(cfg_path)
                self.assertEqual([a.id for a in disk_cfg.accounts], ["acc-1", "acc-bad", "acc-2"])
                self.assertEqual(disk_cfg.accounts[2].cookie_env_or_ref, raw_cookie_2)

                # Update acc-2 omitting cookie_env_or_ref -> preserves existing raw_cookie_2
                st_upd, _, upd_json = _http_json(
                    f"{base}/api/config/account",
                    method="POST",
                    headers=auth_hdr,
                    body={
                        "id": "acc-2",
                        "name": "Hot Updated Account",
                        "package_name": "com.roblox.client.alt",
                        "enabled": True,
                        "place_id": 7449423635,
                        "join_mode": "public",
                    },
                )
                self.assertEqual(st_upd, 200)
                self.assertTrue(upd_json["ok"])
                reloaded = load_config(cfg_path)
                acc2_disk = next(a for a in reloaded.accounts if a.id == "acc-2")
                self.assertEqual(acc2_disk.name, "Hot Updated Account")
                self.assertEqual(acc2_disk.place_id, 7449423635)
                self.assertEqual(acc2_disk.cookie_env_or_ref, raw_cookie_2)

                # Invalid payload -> 400
                st_invalid, _, _ = _http_json(
                    f"{base}/api/config/account",
                    method="POST",
                    headers=auth_hdr,
                    body={"id": "bad id !", "name": "Bad", "package_name": "com.roblox.client"},
                )
                self.assertEqual(st_invalid, 400)

                # 5. POST /api/actions (scan_packages, check_cookies)
                st_act_unauth, _, _ = _http_json(
                    f"{base}/api/actions",
                    method="POST",
                    body={"action": "scan_packages"},
                )
                self.assertEqual(st_act_unauth, 401)

                st_scan, _, scan_json = _http_json(
                    f"{base}/api/actions",
                    method="POST",
                    headers=auth_hdr,
                    body={"action": "scan_packages"},
                )
                self.assertEqual(st_scan, 200)
                self.assertTrue(scan_json["ok"])
                self.assertIn("com.roblox.client", scan_json["packages"])  # type: ignore[operator]
                self.assertIn("com.roblox.client.vnggames", scan_json["packages"])  # type: ignore[operator]

                st_chk, _, chk_json = _http_json(
                    f"{base}/api/actions",
                    method="POST",
                    headers=auth_hdr,
                    body={"action": "check_cookies"},
                )
                self.assertEqual(st_chk, 200)
                self.assertTrue(chk_json["ok"])
                self.assertEqual(chk_json["total"], 3)
                self.assertEqual(chk_json["valid_count"], 2)
                chk_dump = json.dumps(chk_json)
                self.assertNotIn(raw_cookie_1, chk_dump)
                self.assertNotIn(raw_cookie_2, chk_dump)
                self.assertNotIn(raw_cookie_bad, chk_dump)

                # 6. DELETE /api/config/account (Bearer-protected)
                st_del_unauth, _, _ = _http_json(
                    f"{base}/api/config/account?id=acc-2",
                    method="DELETE",
                )
                self.assertEqual(st_del_unauth, 401)

                st_del, _, del_json = _http_json(
                    f"{base}/api/config/account?id=acc-2",
                    method="DELETE",
                    headers=auth_hdr,
                )
                self.assertEqual(st_del, 200)
                self.assertTrue(del_json["ok"])
                self.assertEqual(del_json["deleted"], "acc-2")
                self.assertNotIn("acc-2", [a.id for a in engine.config.accounts])
                self.assertNotIn("acc-2", [a.id for a in load_config(cfg_path).accounts])

                st_del_missing, _, _ = _http_json(
                    f"{base}/api/config/account?id=does-not-exist",
                    method="DELETE",
                    headers=auth_hdr,
                )
                self.assertEqual(st_del_missing, 404)

                # Also verify POST /api/config/account/delete
                st_add3, _, _ = _http_json(
                    f"{base}/api/config/account",
                    method="POST",
                    headers=auth_hdr,
                    body={
                        "id": "acc-3",
                        "name": "Temp Delete Target",
                        "package_name": "com.roblox.client.temp",
                        "enabled": False,
                        "place_id": 2753915549,
                    },
                )
                self.assertEqual(st_add3, 200)
                st_post_del, _, post_del_json = _http_json(
                    f"{base}/api/config/account/delete",
                    method="POST",
                    headers=auth_hdr,
                    body={"id": "acc-3"},
                )
                self.assertEqual(st_post_del, 200)
                self.assertTrue(post_del_json["ok"])
                self.assertNotIn("acc-3", [a.id for a in engine.config.accounts])


class TestConfigSchemaAndCliNewCommands(unittest.TestCase):
    """Tests for exports, DiscordBotConfig validation, no-arg menu, import-cookies, and ios-link CLI."""

    def _run_cli(
        self,
        *cli_args: str,
        stdin_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{SRC_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_ROOT)
        )
        return subprocess.run(
            [sys.executable, "-m", "potato_rejoin", *cli_args],
            cwd=str(PROJECT_ROOT),
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
            check=False,
        )

    def test_exports_secret_ref_and_discord_bot_config_validation(self) -> None:
        for symbol in (
            "DiscordBotConfig",
            "DiscordBotController",
            "build_ios_shortcut_links",
            "batch_import_and_verify_cookies",
            "load_cookies_from_file",
            "resolve_secret_ref",
        ):
            self.assertTrue(hasattr(potato_rejoin, symbol), msg=f"Missing export: {symbol}")

        with tempfile.TemporaryDirectory() as tmpdir:
            tok_file = Path(tmpdir) / "bot.token"
            tok_file.write_text("file-secret-token\n", encoding="utf-8")
            self.assertEqual(resolve_secret_ref(f"file:{tok_file}"), "file-secret-token")
            with mock.patch.dict(os.environ, {"TEST_BOT_TOKEN_ENV": "env-secret-token"}):
                self.assertEqual(resolve_secret_ref("env:TEST_BOT_TOKEN_ENV"), "env-secret-token")
                self.assertEqual(resolve_secret_ref("TEST_BOT_TOKEN_ENV"), "env-secret-token")
            self.assertEqual(resolve_secret_ref("raw-tok"), "raw-tok")
            self.assertIsNone(resolve_secret_ref(None))

        # Backward compatibility when discord_bot is omitted
        cfg_no_bot = config_from_dict({"accounts": []})
        validate_config(cfg_no_bot)
        self.assertFalse(cfg_no_bot.discord_bot.enabled)

        # Enabled without token/channel fails validation
        bad_cfg = PotatoConfig(
            accounts=[],
            discord_bot=DiscordBotConfig(enabled=True, bot_token_env_or_ref=None, channel_id="123"),
        )
        with self.assertRaises(ValueError):
            validate_config(bad_cfg)

        bad_poll = PotatoConfig(
            accounts=[],
            discord_bot=DiscordBotConfig(enabled=False, poll_interval_sec=0.5),
        )
        with self.assertRaises(ValueError):
            validate_config(bad_poll)

    def test_cli_no_args_and_menu_scripted_stdin(self) -> None:
        # No arguments -> enters interactive menu cleanly
        res_no_args = self._run_cli(stdin_text="3\n7\n2753915549\n0\n")
        self.assertEqual(res_no_args.returncode, 0, msg=res_no_args.stderr)
        self.assertIn("Potato Rejoin", res_no_args.stdout)
        self.assertIn("Potato Rejoin Doctor", res_no_args.stdout)
        self.assertIn("roblox://experiences/start?placeId=2753915549", res_no_args.stdout)
        self.assertIn("robloxmobile://placeID=2753915549", res_no_args.stdout)
        self.assertIn("https://ro.blox.com/Ebh5?", res_no_args.stdout)

        # Explicit `menu --mock` -> also scans mock packages in option 3
        res_menu_mock = self._run_cli("menu", "--mock", stdin_text="3\n7\n2753915549\n0\n")
        self.assertEqual(res_menu_mock.returncode, 0, msg=res_menu_mock.stderr)
        self.assertIn("com.roblox.client", res_menu_mock.stdout)
        self.assertIn("https://ro.blox.com/Ebh5?", res_menu_mock.stdout)

    def test_cli_import_cookies_and_ios_link(self) -> None:
        c_valid = "_|WARNING:-DO-NOT-SHARE-THIS.|_CLI_IMPORT_VALID_001122334455"
        c_bad_auth = "_|WARNING:-DO-NOT-SHARE-THIS.|_CLI_IMPORT_UNAUTH_6677889900"

        with _MockAuthServer(
            {c_valid: {"id": 888999, "name": "CliCookieFarmer", "displayName": "CliFarmer"}}
        ) as auth_srv, tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cookies_txt = tmp / "cookies.txt"
            cookies_txt.write_text(
                "\n".join(
                    [
                        "# Batch import file",
                        "",
                        f".ROBLOSECURITY={c_valid}",
                        c_bad_auth,
                    ]
                ),
                encoding="utf-8",
            )
            cfg_path = tmp / "config.json"
            save_config(
                PotatoConfig(
                    accounts=[
                        AccountProfile(
                            id="acc-slot-1",
                            name="Slot 1",
                            package_name="com.roblox.client",
                            place_id=2753915549,
                        )
                    ]
                ),
                cfg_path,
            )
            out_dir = tmp / "vault"

            # Verify --dry-run does not modify config or create vault files
            dry_dir = tmp / "dry_vault"
            res_dry = self._run_cli(
                "import-cookies",
                "--file",
                str(cookies_txt),
                "--config",
                str(cfg_path),
                "--out-dir",
                str(dry_dir),
                "--users-base-url",
                auth_srv.base_url,
                "--dry-run",
            )
            self.assertEqual(res_dry.returncode, 0, msg=res_dry.stderr)
            self.assertIn("Dry-run complete", res_dry.stdout)
            self.assertFalse(dry_dir.exists())
            self.assertNotIn(c_valid, res_dry.stdout + res_dry.stderr)

            res_imp = self._run_cli(
                "import-cookies",
                "--file",
                str(cookies_txt),
                "--config",
                str(cfg_path),
                "--out-dir",
                str(out_dir),
                "--users-base-url",
                auth_srv.base_url,
            )
            self.assertEqual(res_imp.returncode, 0, msg=res_imp.stderr)
            self.assertIn("[VALID]", res_imp.stdout)
            self.assertIn("[401]", res_imp.stdout)
            self.assertIn("CliCookieFarmer", res_imp.stdout)
            # Never expose raw cookies on stdout/stderr
            self.assertNotIn(c_valid, res_imp.stdout + res_imp.stderr)
            self.assertNotIn(c_bad_auth, res_imp.stdout + res_imp.stderr)

            updated_cfg = load_config(cfg_path)
            self.assertEqual(len(updated_cfg.accounts), 1)
            acc = updated_cfg.accounts[0]
            self.assertEqual(acc.user_id, 888999)
            self.assertEqual(acc.username, "CliCookieFarmer")
            self.assertIsNotNone(acc.cookie_env_or_ref)
            assert acc.cookie_env_or_ref is not None
            self.assertTrue(acc.cookie_env_or_ref.startswith("file:"))
            saved_cookie_file = Path(acc.cookie_env_or_ref[len("file:") :])
            self.assertTrue(saved_cookie_file.is_file())
            self.assertEqual(saved_cookie_file.read_text(encoding="utf-8").strip(), c_valid)

            # `ios-link --config ... --account ...`
            res_ios_cfg = self._run_cli(
                "ios-link",
                "--config",
                str(cfg_path),
                "--account",
                "acc-slot-1",
            )
            self.assertEqual(res_ios_cfg.returncode, 0, msg=res_ios_cfg.stderr)
            self.assertIn("Account acc-slot-1", res_ios_cfg.stdout)
            self.assertIn("roblox://experiences/start?placeId=2753915549", res_ios_cfg.stdout)

        # `ios-link --place-id ...`
        res_ios = self._run_cli(
            "ios-link",
            "--place-id",
            "2753915549",
            "--job-id",
            "job-ios-999",
        )
        self.assertEqual(res_ios.returncode, 0, msg=res_ios.stderr)
        self.assertIn("roblox://experiences/start?placeId=2753915549&gameInstanceId=job-ios-999", res_ios.stdout)
        self.assertIn("robloxmobile://placeID=2753915549", res_ios.stdout)
        self.assertIn("https://ro.blox.com/Ebh5?", res_ios.stdout)

        res_ios_json = self._run_cli("ios-link", "--place-id", "2753915549", "--json")
        self.assertEqual(res_ios_json.returncode, 0, msg=res_ios_json.stderr)
        ios_data = json.loads(res_ios_json.stdout)
        self.assertTrue(ios_data["ok"])
        self.assertEqual(ios_data["direct_uri"], "roblox://experiences/start?placeId=2753915549")
        self.assertEqual(ios_data["legacy_uri"], "robloxmobile://placeID=2753915549")
        self.assertIn("https://ro.blox.com/Ebh5?", ios_data["universal_link"])


if __name__ == "__main__":
    unittest.main()
