"""OAuth rotation fault injection. Only loopback and synthetic credentials."""
import base64
import concurrent.futures
import http.client
import http.server
import io
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
import wb_accounts as accounts
import wb_proxy
import wb_upstream_pool as pool


def account(**extra):
    return accounts.Account(dict({"uid": "sample", "realm": "cn", "accessToken": "access-old",
                                  "refreshToken": "refresh-old", "expiresAt": time.time() + 60}, **extra))


class Endpoint(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.server.calls.append((self.path, self.headers.get("X-Refresh-Token")))
        status = self.server.status
        if status == "lost":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        body = json.dumps(self.server.body).encode()
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/other")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.calls.append((self.path, self.headers.get("X-Refresh-Token")))
        self.send_error(405)


class RotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Endpoint)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = tmp.name
        self.server.calls = []
        self.server.status = 200
        self.server.body = {"data": {"accessToken": "access-new", "refreshToken": "refresh-new"}}
        cfg = dict(accounts.get_realm_config("cn"),
                   chat_upstream="http://127.0.0.1:%s" % self.server.server_port)
        for patch in (mock.patch.dict(os.environ, {"WB_GO_PARENT": "0", "WB_TLS_FINGERPRINT": "python",
                                                  "WB_UPSTREAM_KEEPALIVE": "1", "NO_PROXY": "127.0.0.1"}),
                      mock.patch.object(accounts, "get_realm_config", return_value=cfg),
                      mock.patch.object(accounts.Account, "_device_token", return_value="")):
            patch.start()
            self.addCleanup(patch.stop)

    def test_connect_failure_can_retry_then_send_once(self):
        original = pool._PooledHTTPConnection.connect
        for err in (TimeoutError(), ConnectionRefusedError(), ssl.SSLEOFError("TLS EOF")):
            self.server.calls.clear()
            attempts = []

            def connect(conn):
                attempts.append(1)
                if len(attempts) == 1:
                    raise err
                return original(conn)

            with mock.patch.object(pool._PooledHTTPConnection, "connect", connect), mock.patch("time.sleep"):
                a = account()
                self.assertTrue(a.refresh())
                self.assertEqual(len(attempts), 2)
                self.assertEqual(self.server.calls, [(accounts.REFRESH_PATH, "refresh-old")])
                self.assertEqual(a.refresh_token, "refresh-new")

    def test_shared_go_python_contract(self):
        path = Path(__file__).resolve().parents[1] / "gateway/cmd/wb-gateway/testdata/refresh_contract.json"
        claims = json.dumps({"sub": "acct", "exp": int(time.time()) + 3600}).encode()
        token = "e30." + base64.urlsafe_b64encode(claims).decode().rstrip("=") + ".fake"
        cases = json.loads(path.read_text(encoding="utf-8").replace("$new", token))
        self.assertTrue(cases)
        for case in cases:
            with self.subTest(case=case["name"]):
                self.server.status = case["status"] or "lost"
                self.server.body = case["body"]
                self.server.calls.clear()
                a = account(uid="acct")
                a.save(self.directory)
                outcome = case["outcome"]
                success = outcome in ("rotated", "retained")
                self.assertEqual(a.refresh(), success)
                self.assertEqual(len(self.server.calls), 1)
                saved = accounts.AccountPool(self.directory).load()[0]
                self.assertEqual(saved.enabled, outcome != "revoked")
                self.assertEqual(saved.refresh_revocation_confirmed, outcome == "revoked")
                self.assertEqual(saved.access_token, token if success else "access-old")
                self.assertEqual(saved.refresh_token, "next" if outcome == "rotated" else "refresh-old")

    def test_exhausted_connect_budget_does_not_poison_credential(self):
        a = account()
        with mock.patch.object(pool._PooledHTTPConnection, "connect", side_effect=TimeoutError()) as connect, \
                mock.patch("time.sleep"):
            self.assertFalse(a.refresh())
            self.assertEqual(connect.call_count, 3)
        self.assertFalse(a.public()["refreshUncertain"])
        self.assertTrue(a.refresh())
        self.assertEqual(len(self.server.calls), 1)

    def test_cert_error_is_not_retried(self):
        a = account()
        with mock.patch.object(pool._PooledHTTPConnection, "connect",
                               side_effect=ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED")) as connect:
            self.assertFalse(a.refresh())
            self.assertEqual(connect.call_count, 1)
        self.assertFalse(a.public()["refreshUncertain"])

    def test_strict_bridge_retries_connect_without_falling_back(self):
        route = {"mode": "node", "route": "bridge", "transport": "test"}
        attempts = []
        original = pool._PooledHTTPConnection.connect

        def connect(conn):
            attempts.append(1)
            if len(attempts) == 1:
                raise pool.TlsBridgeConnectError("bridge_connect_timeout", False)
            return original(conn)

        with mock.patch.object(pool, "_resolve_tls_route", return_value=route), \
                mock.patch.object(pool, "_fallback_after_bridge_connect") as downgrade, \
                mock.patch.object(pool._PooledHTTPConnection, "connect", connect), mock.patch("time.sleep"):
            self.assertTrue(account().refresh())
            self.assertEqual(len(attempts), 2)
            self.assertEqual(len(self.server.calls), 1)
            downgrade.assert_not_called()

    def test_nonpooled_https_and_socks_handshake_retry(self):
        for proxy, cls in (("", http.client.HTTPSConnection),
                           ("socks5h://127.0.0.1:1080", accounts.wb_socks5.Socks5HTTPSConnection)):
            with self.subTest(proxy=proxy), mock.patch.object(pool, "enabled", return_value=False), \
                    mock.patch.object(cls, "connect", side_effect=ssl.SSLEOFError("EOF")) as connect, \
                    mock.patch("time.sleep"):
                with self.assertRaises(urllib.error.URLError):
                    accounts.http_json("https://example.invalid/refresh", data=b"{}", proxy=proxy,
                                       headers={"X-Refresh-Token": "test"})
                self.assertEqual(connect.call_count, 3)

    def test_lost_response_does_not_repeat_even_after_restart(self):
        a = account()
        a.save(self.directory)
        self.server.status = "lost"
        self.assertFalse(a.refresh())
        self.assertTrue(a.enabled and a.ready())
        self.assertFalse(a.refresh_revoked)
        self.assertTrue(a.public()["refreshUncertain"])
        a.note_success()
        self.assertTrue(a.last_auth_error)
        self.assertNotIn("refresh-old", a.last_auth_error)
        loaded = accounts.AccountPool(self.directory).load()[0]
        self.assertFalse(loaded.refresh())
        loaded.expires_at = time.time() - 1
        self.assertFalse(loaded.ready())
        self.assertFalse(loaded.ready(refresh=False))
        self.assertEqual(len(self.server.calls), 1)
        self.server.status = 200
        replacement = accounts.Account(dict(loaded.to_dict(), refreshToken="different-grant"))
        self.assertTrue(replacement.refresh())
        self.assertEqual(self.server.calls[-1][1], "different-grant")

    def test_ambiguous_failures_and_redirect_do_not_replay(self):
        for enabled in (True, False):
            for status in (302, 502, "lost"):
                with self.subTest(enabled=enabled, status=status), mock.patch.object(pool, "enabled", return_value=enabled):
                    self.server.calls.clear()
                    self.server.status = status
                    a = account()
                    self.assertFalse(a.refresh())
                    self.assertFalse(a.refresh())
                    self.assertEqual(self.server.calls, [(accounts.REFRESH_PATH, "refresh-old")])
                    self.assertFalse(a.refresh_revoked or a.token_expired)

    def test_401_then_lost_refresh_does_not_restore_rejected_access_on_restart(self):
        a = account()
        a.save(self.directory)
        a.auth_failed_401 = True
        self.server.status = "lost"
        self.assertFalse(a.refresh())
        loaded = accounts.AccountPool(self.directory).load()[0]
        self.assertFalse(loaded.ready())
        self.assertFalse(loaded.refresh_revocation_confirmed)
        self.assertEqual(len(self.server.calls), 1)

    def test_bad_success_response_never_publishes_partial_pair(self):
        for body in ([], {}, {"data": {"accessToken": "new", "refreshToken": 123}}):
            self.server.body = body
            a = account()
            self.assertFalse(a.refresh())
            self.assertTrue(a.public()["refreshUncertain"])
            self.assertEqual((a.access_token, a.refresh_token), ("access-old", "refresh-old"))

    def test_non_refresh_retry_policy_unchanged(self):
        with mock.patch.object(accounts, "urlopen", side_effect=[TimeoutError(), io.BytesIO(b'{}')]) as send, \
                mock.patch("time.sleep"):
            self.assertEqual(accounts.http_json("https://example.invalid", data=b"{}"), {})
            self.assertEqual(send.call_count, 2)

    def test_differentiate_ambiguous_and_explicit_rejection(self):
        self.server.status = 401
        for msg, confirmed in (("invalid_grant", False), ("invalid_grant: refresh token revoked", True)):
            self.server.body = {"code": 12153, "msg": msg}
            a = account()
            self.assertFalse(a.refresh())
            self.assertEqual(a.refresh_revocation_confirmed, confirmed)
            self.assertEqual(a.enabled, not confirmed)
            self.assertFalse(a.public()["refreshUncertain"])

    def test_invalid_grant_does_not_loop_across_automatic_checks(self):
        self.server.status = 400
        self.server.body = {"error": "invalid_grant"}
        a = account(expiresAt=time.time() - 1)
        a.save(self.directory)
        self.assertFalse(a.ready())
        loaded = accounts.AccountPool(self.directory).load()[0]
        self.assertTrue(loaded.enabled)
        self.assertFalse(loaded.refresh_revocation_confirmed)
        self.assertFalse(loaded.ready())
        self.assertFalse(accounts.prepare_refresh(loaded)())
        self.assertEqual(len(self.server.calls), 1)

    def test_150_seconds_not_yet_due_in_python(self):
        self.assertTrue(account(expiresAt=time.time() + 150).ready())
        self.assertFalse(self.server.calls)

    def test_concurrent_due_and_late_401_share_one_result(self):
        for status in (200, 401, "lost"):
            self.server.status = status
            self.server.calls.clear()
            a = account()
            tickets = [accounts.prepare_refresh(a) for _ in range(30)]
            barrier = threading.Barrier(len(tickets))

            def execute(ticket):
                barrier.wait(timeout=10)
                return ticket()

            with concurrent.futures.ThreadPoolExecutor(len(tickets)) as executor:
                self.assertEqual(list(executor.map(execute, tickets)), [status == 200] * len(tickets))
            self.assertEqual(len(self.server.calls), 1)
            self.assertEqual(tickets[0](), status == 200)
            self.assertEqual(len(self.server.calls), 1)

    def test_two_ready_checks_make_one_exchange(self):
        a = account()
        capture = accounts.prepare_refresh
        barrier = threading.Barrier(2)

        def prepare(acc, observed=None):
            run = capture(acc, observed)
            barrier.wait(timeout=5)
            return run

        with mock.patch.object(accounts, "prepare_refresh", side_effect=prepare), \
                concurrent.futures.ThreadPoolExecutor(2) as executor:
            self.assertEqual(list(executor.map(lambda _: a.ready(), range(2))), [True, True])
        self.assertEqual(len(self.server.calls), 1)

    def test_timer_ignores_relogin_or_intervening_refresh(self):
        for replace in (False, True):
            self.server.calls.clear()
            wb_proxy._TOKEN_REFRESH_500_PENDING.clear()
            p = accounts.AccountPool(self.directory)
            a = p.add(account())
            with mock.patch("threading.Timer") as timer, mock.patch.object(wb_proxy, "ACCOUNTS_DIR", self.directory):
                self.assertTrue(wb_proxy.schedule_500_token_refresh(a))
                if replace:
                    p.add(account(refreshToken="new-login"))
                    self.assertFalse(a.refresh())
                else:
                    self.assertTrue(a.refresh())
                timer.call_args.args[1]()
            self.assertEqual(len(self.server.calls), 0 if replace else 1)

    def test_managed_api_key_and_banned_never_rotate(self):
        with mock.patch.dict(os.environ, {"WB_GO_PARENT": "1"}):
            self.assertFalse(account().refresh())
        self.assertFalse(account(accessToken="ck_123.secret").refresh())
        self.assertFalse(account(accountBanned=True).refresh())
        self.assertFalse(self.server.calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
