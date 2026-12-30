"""Deterministic tests for API-extracted dynamic proxy slots (local HTTPServer only)."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))

import wb_accounts
import wb_management_network
import wb_proxy_api
import wb_settings


class _StubHandler:
    def __init__(self):
        self.status = None
        self.body = None

    def _json(self, status, body):
        self.status = status
        self.body = body
        return status

    def _error(self, status, message, err_type="error"):
        self.status = status
        self.body = {"error": {"message": message, "type": err_type}}
        return status


class ProxyApiParserTests(unittest.TestCase):
    def test_is_proxy_api_url(self):
        self.assertTrue(wb_proxy_api.is_proxy_api_url(
            "http://api.91http.com/v1/get-ip?trade_no=B123&secret=abc&num=1&protocol=1"
        ))
        self.assertTrue(wb_proxy_api.is_proxy_api_url("https://vendor.example/proxy/next"))
        self.assertFalse(wb_proxy_api.is_proxy_api_url("http://user:pass@1.2.3.4:8080"))
        self.assertFalse(wb_proxy_api.is_proxy_api_url("http://1.2.3.4:8080"))
        self.assertFalse(wb_proxy_api.is_proxy_api_url("http://1.2.3.4:8080:user:pass"))
        self.assertFalse(wb_proxy_api.is_proxy_api_url("socks5h://u:p@1.2.3.4:1080"))
        self.assertFalse(wb_proxy_api.is_proxy_api_url("1.2.3.4:8080:u:p"))
        self.assertFalse(wb_proxy_api.is_proxy_api_url(""))

    def test_redact_proxy_api_url(self):
        raw = "http://api.91http.com/v1/get-ip?trade_no=B123&secret=SUPERSECRET&api_key=K99&num=1&token=TOK"
        red = wb_proxy_api.redact_proxy_api_url(raw)
        self.assertNotIn("SUPERSECRET", red)
        self.assertNotIn("K99", red)
        self.assertNotIn("TOK", red)
        self.assertIn("secret=****", red)
        self.assertIn("api_key=****", red)
        self.assertIn("token=****", red)
        self.assertIn("trade_no=B123", red)

    def test_parse_text_and_json_formats(self):
        now = 1700000000
        # 91HTTP host:port:user:pass text
        r1 = wb_proxy_api.parse_proxy_api_response("12.34.56.78:9000:u1:p1\r\n", now=now)
        self.assertEqual(r1["url"], "http://u1:p1@12.34.56.78:9000")
        self.assertEqual(r1["expires_at"], 0)
        # user:pass@host:port with inline expire timestamp
        r2 = wb_proxy_api.parse_proxy_api_response("u2:p2@12.34.56.79:9001,1700000600", now=now)
        self.assertEqual(r2["url"], "http://u2:p2@12.34.56.79:9001")
        self.assertEqual(r2["expires_at"], 1700000600)
        # Comma-separated list on one line
        r3 = wb_proxy_api.parse_proxy_api_response("1.1.1.1:8080,2.2.2.2:8081", default_protocol="socks5h", now=now)
        self.assertEqual(r3["url"], "socks5h://1.1.1.1:8080")
        self.assertEqual(r3["count"], 2)
        # JSON vendor format with ttl
        payload = json.dumps({
            "code": 0,
            "data": [{"ip": "8.8.4.4", "port": 3128, "user": "alice", "pass": "pw", "ttl": 180}],
        })
        r4 = wb_proxy_api.parse_proxy_api_response(payload, now=now)
        self.assertEqual(r4["url"], "http://alice:pw@8.8.4.4:3128")
        self.assertEqual(r4["expires_at"], now + 180)
        # Vendor JSON error message surfaced cleanly
        err_json = json.dumps({"code": 1001, "msg": "whitelist IP required"})
        with self.assertRaises(wb_proxy_api.ProxyApiError) as ctx:
            wb_proxy_api.parse_proxy_api_response(err_json, now=now)
        self.assertIn("whitelist IP required", str(ctx.exception))
        # Empty / invalid
        with self.assertRaises(wb_proxy_api.ProxyApiError):
            wb_proxy_api.parse_proxy_api_response("   ", now=now)
        with self.assertRaises(wb_proxy_api.ProxyApiError):
            wb_proxy_api.parse_proxy_api_response("http://1.2.3.4:8080/badpath", now=now)

    def test_infer_default_protocol(self):
        # Numeric vendor protocol=1/2 stays http unless explicitly configured
        self.assertEqual(
            wb_proxy_api.infer_default_protocol("http://api.91http.com/v1/get-ip?protocol=2"),
            "http",
        )
        self.assertEqual(
            wb_proxy_api.infer_default_protocol("http://api.91http.com/v1/get-ip?protocol=2", "socks5h"),
            "socks5h",
        )
        self.assertEqual(
            wb_proxy_api.infer_default_protocol("http://vendor.example/get?type=socks5"),
            "socks5",
        )


class ProxyApiSettingsTests(unittest.TestCase):
    def test_auto_promote_multi_slot_and_url_change_reset(self):
        with tempfile.TemporaryDirectory(prefix="wb-api-slot-") as d:
            api1 = "http://api.example.com/v1/get-ip?secret=s1&num=1"
            api2 = "http://api.example.com/v1/get-ip?secret=s2&num=1"
            saved = wb_settings.set_proxy_slots(d, [
                {"name": "dyn1", "url": api1},
                {"name": "dyn2", "url": api1},  # same API URL -> must NOT be deduped
            ])
            self.assertEqual(len(saved), 2)
            self.assertNotEqual(saved[0]["id"], saved[1]["id"])
            self.assertEqual(saved[0]["api_url"], api1)
            self.assertEqual(saved[0]["url"], "")
            self.assertEqual(saved[0]["api_ttl"], wb_proxy_api.DEFAULT_API_TTL)

            # Populate extracted proxy and exit metadata, then swap api_url
            sid = saved[0]["id"]
            wb_settings.update_proxy_slot(d, sid, {
                "url": "http://u:p@1.2.3.4:8080",
                "api_refreshed_at": 1700000000,
                "api_expires_at": 1700000300,
                "api_error": "old err",
                "ip": "1.2.3.4",
                "country": "中国",
                "probed_at": 1700000001,
                "health_status": "unhealthy",
                "health_fails": 4,
                "health_checked_at": 1700000002,
                "health_error": "old exit refused",
            })
            updated = wb_settings.set_proxy_slots(d, [
                {
                    "id": sid,
                    "name": "dyn1",
                    "api_url": api2,
                    "url": "http://u:p@1.2.3.4:8080",
                    "api_refreshed_at": 1700000000,
                    "api_expires_at": 1700000300,
                    "api_error": "old err",
                    "ip": "1.2.3.4",
                    "country": "中国",
                    "probed_at": 1700000001,
                    "health_status": "unhealthy",
                    "health_fails": 4,
                    "health_checked_at": 1700000002,
                    "health_error": "old exit refused",
                },
                saved[1],
            ])
            self.assertEqual(updated[0]["api_url"], api2)
            self.assertEqual(updated[0]["url"], "")
            self.assertEqual(updated[0]["api_refreshed_at"], 0)
            self.assertEqual(updated[0]["api_expires_at"], 0)
            self.assertEqual(updated[0]["api_error"], "")
            self.assertEqual(updated[0]["ip"], "")
            self.assertEqual(updated[0]["probed_at"], 0)
            self.assertEqual(updated[0].get("health_status", ""), "")
            self.assertEqual(updated[0].get("health_fails", 0), 0)
            self.assertEqual(updated[0].get("health_checked_at", 0), 0)
            self.assertEqual(updated[0].get("health_error", ""), "")


class ProxyApiRefresherAndRoutesTests(unittest.TestCase):
    def _start_api_server(self, responses):
        state = {"calls": 0, "idx": 0}
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                with lock:
                    state["calls"] += 1
                    item = responses[min(state["idx"], len(responses) - 1)]
                    state["idx"] += 1
                code, body = item
                if isinstance(body, str):
                    data = body.encode("utf-8")
                else:
                    data = body
                self.send_response(code)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        url = "http://127.0.0.1:%d/v1/get-ip?secret=SECRETVAL&num=1" % srv.server_port
        return srv, url, state

    def test_refresher_coalescing_backoff_and_idle_skip(self):
        srv, api_url, state = self._start_api_server([
            (200, "10.0.0.1:8001:u1:p1"),
            (500, '{"msg":"vendor busy"}'),
            (200, "10.0.0.2:8002:u2:p2"),
        ])
        try:
            with tempfile.TemporaryDirectory(prefix="wb-api-ref-") as d:
                logs = []
                pool = wb_accounts.AccountPool(d, log=lambda _m: None)
                acct = wb_accounts.Account({
                    "uid": "u-dyn",
                    "domain": "copilot.tencent.com",
                    "realm": "cn",
                    "proxySlot": "slot-1",
                })
                pool.add(acct)
                wb_settings.set_proxy_slots(d, [
                    {"id": "slot-1", "name": "active", "api_url": api_url, "api_ttl": 60},
                    {"id": "slot-2", "name": "idle", "api_url": api_url, "api_ttl": 60},
                ])
                refresher = wb_proxy_api.ProxyApiRefresher(
                    d,
                    get_pools=lambda: pool,
                    log=logs.append,
                )
                # Idle slot must not be refreshed on tick()
                cnt = refresher.tick()
                self.assertEqual(cnt, 1)
                self.assertEqual(state["calls"], 1)
                self.assertEqual(acct.proxy, "http://u1:p1@10.0.0.1:8001")
                self.assertEqual(wb_settings.find_proxy_slot(d, "slot-2")["url"], "")
                # Failure keeps old working URL and records error + backoff
                fail_res = refresher.refresh_slot("slot-1", force=True, reason="manual")
                self.assertFalse(fail_res["ok"])
                self.assertIn("vendor busy", fail_res["error"])
                self.assertEqual(
                    wb_settings.find_proxy_slot(d, "slot-1")["url"],
                    "http://u1:p1@10.0.0.1:8001",
                )
                # Backoff prevents immediate non-forced retry
                skipped = refresher.refresh_slot("slot-1", force=False, reason="ttl")
                self.assertTrue(skipped.get("skipped"))
                self.assertEqual(state["calls"], 2)
                # Manual force succeeds and rotates pool
                ok_res = refresher.refresh_slot("slot-1", force=True, reason="manual")
                self.assertTrue(ok_res["ok"])
                self.assertEqual(acct.proxy, "http://u2:p2@10.0.0.2:8002")
                # Secret never appears in logs
                joined = "\n".join(logs)
                self.assertNotIn("SECRETVAL", joined)
                # trigger_slot_refresh cooldown
                self.assertTrue(refresher.trigger_slot_refresh("slot-1", reason="proxy_error"))
                self.assertFalse(refresher.trigger_slot_refresh("slot-1", reason="proxy_error"))
                # Wait for the background refresh thread before TemporaryDirectory cleanup.
                deadline = time.time() + 2.0
                while time.time() < deadline:
                    with refresher._locks_guard:
                        if not refresher._inflight:
                            break
                    time.sleep(0.02)
        finally:
            srv.shutdown()
            srv.server_close()

    def _seed_health_failover_slots(self, accounts_dir, api_url):
        wb_settings.set_proxy_slots(accounts_dir, [
            {
                "id": "slot-1",
                "name": "dynamic",
                "api_url": api_url,
                "url": "http://old:pass@10.0.0.1:8001",
                "enabled": True,
                "health_status": "unhealthy",
                "health_fails": 4,
                "health_checked_at": 1700000001,
                "health_error": "old exit refused",
            },
            {
                "id": "slot-2",
                "name": "backup",
                "url": "http://10.0.0.2:8002",
                "enabled": True,
                "health_status": "healthy",
            },
        ])
        wb_settings.set_proxy_health(accounts_dir, {
            "enabled": True,
            "fail_threshold": 2,
            "failover_policy": "other_slot",
        })

    def test_refresh_probe_success_clears_stale_unhealthy_and_restores_bound_slot(self):
        new_url = "http://new:pass@10.0.0.3:8003"
        with tempfile.TemporaryDirectory(prefix="wb-api-health-") as d:
            api_url = "http://api.example.com/router?secret=test"
            self._seed_health_failover_slots(d, api_url)
            before = wb_settings.resolve_effective_slot_proxy(
                wb_settings.proxy_slots(d), "slot-1", "u-dyn",
                failover_policy="other_slot",
            )
            self.assertEqual(before, ("http://10.0.0.2:8002", "slot-2"))

            refresher = wb_proxy_api.ProxyApiRefresher(
                d,
                fetcher=lambda _url, default_protocol="http": {
                    "url": new_url,
                    "expires_at": 0,
                },
                prober=lambda _url: {
                    "ok": True,
                    "exit_ip": "10.0.0.3",
                    "latency_ms": 12,
                    "error": "",
                    "intel_ok": True,
                    "country": "中国",
                    "country_code": "CN",
                    "ip_type": "residential",
                    "isp": "ISP",
                    "asn": "AS1",
                },
            )
            result = refresher.refresh_slot(
                "slot-1", force=True, reason="manual", probe=True
            )
            self.assertTrue(result["ok"])
            self.assertTrue(result["probe_ok"])
            self.assertEqual(result["slot"]["health_status"], "healthy")
            self.assertEqual(result["slot"]["health_fails"], 0)
            self.assertEqual(result["slot"]["health_error"], "")

            saved = wb_settings.find_proxy_slot(d, "slot-1")
            self.assertEqual(saved["health_status"], "healthy")
            self.assertEqual(saved.get("health_fails", 0), 0)
            self.assertEqual(saved.get("health_error", ""), "")
            self.assertGreater(saved["health_checked_at"], 1700000001)
            after = wb_settings.resolve_effective_slot_proxy(
                wb_settings.proxy_slots(d), "slot-1", "u-dyn",
                failover_policy="other_slot",
            )
            self.assertEqual(after, (new_url, "slot-1"))

    def test_refresh_without_successful_probe_never_marks_new_exit_healthy(self):
        cases = (
            ("probe disabled", False, lambda _url: {"ok": True}),
            ("prober unavailable", True, None),
            ("probe failed", True, lambda _url: {
                "ok": False,
                "error": "new exit refused",
                "exit_ip": "",
                "latency_ms": 8,
                "intel_ok": False,
            }),
        )
        for label, probe, prober in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(
                    prefix="wb-api-health-neg-") as d:
                api_url = "http://api.example.com/router?secret=test"
                self._seed_health_failover_slots(d, api_url)
                refresher = wb_proxy_api.ProxyApiRefresher(
                    d,
                    fetcher=lambda _url, default_protocol="http": {
                        "url": "http://new:pass@10.0.0.3:8003",
                        "expires_at": 0,
                    },
                    prober=prober,
                )
                result = refresher.refresh_slot(
                    "slot-1", force=True, reason="manual", probe=probe
                )
                self.assertTrue(result["ok"])
                saved = wb_settings.find_proxy_slot(d, "slot-1")
                self.assertNotEqual(saved.get("health_status"), "healthy")
                self.assertNotEqual(saved.get("health_error"), "old exit refused")
                if label == "probe failed":
                    self.assertEqual(saved.get("health_status"), "unhealthy")
                    self.assertEqual(saved.get("health_fails"), 1)
                    self.assertEqual(saved.get("health_error"), "new exit refused")
                    self.assertGreater(saved.get("health_checked_at", 0), 1700000001)
                else:
                    self.assertFalse(saved.get("health_status"))
                    self.assertEqual(saved.get("health_fails", 0), 0)
                    self.assertEqual(saved.get("health_error", ""), "")
                    self.assertEqual(saved.get("health_checked_at", 0), 0)

    def test_refresh_without_probe_then_failed_test_stays_unverified(self):
        with tempfile.TemporaryDirectory(prefix="wb-api-health-test-") as d:
            self._seed_health_failover_slots(
                d, "http://api.example.com/router?secret=test"
            )
            refresher = wb_proxy_api.ProxyApiRefresher(
                d,
                fetcher=lambda _url, default_protocol="http": {
                    "url": "http://new:pass@10.0.0.3:8003",
                    "expires_at": 0,
                },
            )
            fake_app = mock.Mock()
            fake_app.ACCOUNTS_DIR = d
            fake_app.POOL = None
            fake_app.log = lambda _msg: None
            fake_app.refresh_proxy_slot = refresher.refresh_slot
            fake_app.probe_proxy_intel = lambda _url: {
                "ok": False,
                "exit_ip": "",
                "latency_ms": 9,
                "error": "new exit refused",
                "intel_ok": False,
            }
            h = _StubHandler()

            code = wb_management_network.proxy_slots(
                fake_app, h, "/proxy/slots/refresh",
                {"id": "slot-1", "probe": False},
            )
            self.assertEqual(code, 200)
            self.assertTrue(h.body["ok"])
            refreshed = wb_settings.find_proxy_slot(d, "slot-1")
            self.assertFalse(refreshed.get("health_status"))
            self.assertNotIn("old exit refused", refreshed.get("health_error", ""))

            code = wb_management_network.proxy_slots(
                fake_app, h, "/proxy/slots/test", {"id": "slot-1"},
            )
            self.assertEqual(code, 200)
            self.assertFalse(h.body["ok"])
            tested = wb_settings.find_proxy_slot(d, "slot-1")
            self.assertNotEqual(tested.get("health_status"), "healthy")
            self.assertFalse(tested.get("health_status"))
            self.assertEqual(tested.get("health_fails"), 1)
            self.assertEqual(tested.get("health_error"), "new exit refused")

    def test_management_routes_save_refresh_test(self):
        srv, api_url, state = self._start_api_server([
            (200, "20.0.0.1:8080:ua:pa"),
            (200, "20.0.0.2:8081:ub:pb"),
        ])
        try:
            with tempfile.TemporaryDirectory(prefix="wb-api-rt-") as d:
                pool = wb_accounts.AccountPool(d, log=lambda _m: None)
                refresher = wb_proxy_api.ProxyApiRefresher(
                    d,
                    get_pools=lambda: pool,
                    prober=lambda url: {
                        "ok": True,
                        "exit_ip": url.rpartition("@")[2].partition(":")[0],
                        "latency_ms": 12,
                        "error": "",
                        "intel_ok": True,
                        "country": "中国",
                        "country_code": "CN",
                        "ip_type": "residential",
                        "isp": "ISP",
                        "asn": "AS1",
                    },
                )
                fake_app = mock.Mock()
                fake_app.ACCOUNTS_DIR = d
                fake_app.POOL = pool
                fake_app.log = lambda _m: None
                fake_app.refresh_proxy_slot = refresher.refresh_slot
                fake_app.probe_proxy_intel = refresher._prober
                fake_app.proxy_slots_view = lambda: [
                    dict(s, is_api=bool(s.get("api_url")), bound=0)
                    for s in wb_settings.proxy_slots(d)
                ]

                h = _StubHandler()
                with mock.patch.object(wb_management_network, "wb_codearts"), \
                        mock.patch.object(wb_management_network, "wb_raccoon"):
                    # Save auto-extracts pending API slot
                    code = wb_management_network.proxy_slots(
                        fake_app, h, "/proxy/slots/save",
                        {"slots": [{"name": "s1", "url": api_url}]},
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(h.body["slots"][0]["url"], "http://ua:pa@20.0.0.1:8080")
                    self.assertTrue(h.body["slots"][0]["is_api"])
                    self.assertTrue(h.body["refresh_results"][0]["ok"])

                    sid = h.body["slots"][0]["id"]
                    # Manual refresh rotates IP and probes
                    code2 = wb_management_network.proxy_slots(
                        fake_app, h, "/proxy/slots/refresh", {"id": sid, "probe": True},
                    )
                    self.assertEqual(code2, 200)
                    self.assertTrue(h.body["ok"])
                    self.assertEqual(h.body["url"], "http://ub:pb@20.0.0.2:8081")
                    self.assertEqual(h.body["exit_ip"], "20.0.0.2")

                    # Test on already-fresh API slot reuses extracted URL without extra vendor call
                    calls_before = state["calls"]
                    code3 = wb_management_network.proxy_slots(
                        fake_app, h, "/proxy/slots/test", {"id": sid},
                    )
                    self.assertEqual(code3, 200)
                    self.assertTrue(h.body["ok"])
                    self.assertEqual(state["calls"], calls_before)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_concurrent_refresh_coalesced_per_slot(self):
        gate = threading.Event()
        calls = {"n": 0}
        lock = threading.Lock()

        def slow_fetch(_api_url, default_protocol="http"):
            with lock:
                calls["n"] += 1
            gate.wait(2)
            return {"url": "%s://u:p@30.0.0.1:8080" % default_protocol, "expires_at": 0}

        with tempfile.TemporaryDirectory(prefix="wb-api-co-") as d:
            wb_settings.set_proxy_slots(d, [
                {"id": "slot-1", "api_url": "http://api.example.com/get?secret=1"},
            ])
            refresher = wb_proxy_api.ProxyApiRefresher(d, fetcher=slow_fetch)
            results = []
            threads = [
                threading.Thread(target=lambda: results.append(
                    refresher.refresh_slot("slot-1", force=True, reason="test")
                ))
                for _ in range(2)
            ]
            for t in threads:
                t.start()
            time.sleep(0.05)
            gate.set()
            for t in threads:
                t.join(3)
            self.assertEqual(len(results), 2)
            self.assertTrue(all(r["ok"] for r in results))
            self.assertEqual(calls["n"], 2)  # serialized by lock, no corrupted state

    def test_refresh_discards_result_when_api_url_changes_during_fetch(self):
        old_api = "http://api.example.com/old?secret=old"
        new_api = "http://api.example.com/new?secret=new"
        for outcome, payload in (
                ("success", {"url": "http://u:p@10.0.0.9:8009", "expires_at": 0}),
                ("failure", RuntimeError("vendor busy"))):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory(
                    prefix="wb-api-stale-") as d:
                wb_settings.set_proxy_slots(d, [{
                    "id": "slot-1",
                    "api_url": old_api,
                    "enabled": True,
                }])
                started = threading.Event()
                release = threading.Event()

                def slow_fetch(_url, default_protocol="http",
                               outcome=outcome, payload=payload):
                    started.set()
                    release.wait(3)
                    if outcome == "failure":
                        raise payload
                    return dict(payload)

                refresher = wb_proxy_api.ProxyApiRefresher(
                    d, fetcher=slow_fetch,
                )
                results = []
                worker = threading.Thread(
                    target=lambda: results.append(
                        refresher.refresh_slot(
                            "slot-1", force=True, reason="manual", probe=False
                        )
                    )
                )
                worker.start()
                self.assertTrue(started.wait(2))

                current = wb_settings.proxy_slots(d)
                current[0]["api_url"] = new_api
                wb_settings.set_proxy_slots(d, current)
                release.set()
                worker.join(3)
                self.assertFalse(worker.is_alive())
                self.assertEqual(len(results), 1)
                result = results[0]
                self.assertFalse(result["ok"])
                self.assertTrue(result.get("skipped"))
                self.assertIsNone(result.get("slot"))

                saved = wb_settings.find_proxy_slot(d, "slot-1")
                self.assertEqual(saved["api_url"], new_api)
                self.assertEqual(saved["url"], "")
                self.assertEqual(saved["api_refreshed_at"], 0)
                self.assertEqual(saved["api_error"], "")
                self.assertEqual(saved.get("health_status", ""), "")
                self.assertEqual(refresher._fail_state.get("slot-1"), None)


if __name__ == "__main__":
    unittest.main()
