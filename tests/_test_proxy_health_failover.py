"""Deterministic tests for proxy slot health check & failover (Issue #288)."""

import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))

import wb_accounts
import wb_management_network
import wb_proxy_api
import wb_proxy_health
import wb_settings


class _StubHandler:
    def __init__(self):
        self.status = None
        self.body = None

    def _json(self, status, body):
        self.status = status
        self.body = body
        return status


class ProxyHealthFailoverTests(unittest.TestCase):
    def test_config_validation_and_persistence(self):
        with tempfile.TemporaryDirectory(prefix="wb-ph-") as d:
            cfg = wb_settings.proxy_health_config(d)
            self.assertEqual(cfg, {
                "enabled": False,
                "interval_seconds": 120,
                "fail_threshold": 2,
                "probe_timeout_seconds": 5,
                "failover_policy": "none",
            })
            saved = wb_settings.set_proxy_health(d, {
                "enabled": True,
                "interval_seconds": 60,
                "fail_threshold": 3,
                "probe_timeout_seconds": 4,
                "failover_policy": "other_slot_or_direct",
            })
            self.assertTrue(saved["enabled"])
            self.assertEqual(saved["failover_policy"], "other_slot_or_direct")

            for bad in (
                {"interval_seconds": 10},
                {"fail_threshold": 0},
                {"probe_timeout_seconds": 99},
                {"failover_policy": "invalid"},
                {"enabled": "yes"},
            ):
                with self.assertRaises(ValueError):
                    wb_settings.set_proxy_health(d, bad)

    def test_health_threshold_failover_and_recovery(self):
        with tempfile.TemporaryDirectory(prefix="wb-ph-run-") as d:
            wb_settings.set_proxy_slots(d, [
                {"id": "s1", "name": "slot1", "url": "http://10.0.0.1:8080", "enabled": True},
                {"id": "s2", "name": "slot2", "url": "http://10.0.0.2:8080", "enabled": True},
            ])
            wb_settings.set_proxy_health(d, {
                "enabled": True,
                "interval_seconds": 60,
                "fail_threshold": 2,
                "probe_timeout_seconds": 3,
                "failover_policy": "other_slot_or_direct",
            })
            pool = wb_accounts.AccountPool(d, log=lambda _m: None)
            acct = wb_accounts.Account({
                "uid": "u1",
                "domain": "copilot.tencent.com",
                "realm": "cn",
                "proxySlot": "s1",
            })
            pool.add(acct)
            self.assertEqual(acct.proxy, "http://10.0.0.1:8080")

            probe_state = {"s1": ("", "connect timeout"), "s2": ("2.2.2.2", "")}
            checker = wb_proxy_health.ProxyHealthChecker(
                d,
                get_pools=lambda: pool,
                prober=lambda url, timeout=5: probe_state["s1" if "10.0.0.1" in url else "s2"],
            )

            # First failure: below threshold (1 < 2), stays on s1
            r1 = checker.check_slot("s1")
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["health_fails"], 1)
            self.assertNotEqual(r1["health_status"], "unhealthy")
            self.assertNotEqual(r1["health_status"], "healthy")
            self.assertEqual(acct.proxy, "http://10.0.0.1:8080")

            # Second failure: hits threshold -> unhealthy -> failover to s2
            r2 = checker.check_slot("s1")
            self.assertEqual(r2["health_status"], "unhealthy")
            self.assertTrue(r2["changed"])
            self.assertEqual(acct.proxy, "http://10.0.0.2:8080")
            self.assertEqual(acct.effective_proxy_slot, "s2")

            # All slots unhealthy + other_slot_or_direct -> falls back to direct
            probe_state["s2"] = ("", "dead")
            checker.check_slot("s2")
            checker.check_slot("s2")
            self.assertEqual(acct.proxy, "")

            # s1 recovers -> automatically restored back to s1!
            probe_state["s1"] = ("1.1.1.1", "")
            r_rec = checker.check_slot("s1")
            self.assertTrue(r_rec["ok"])
            self.assertEqual(r_rec["health_status"], "healthy")
            self.assertEqual(acct.proxy, "http://10.0.0.1:8080")
            self.assertEqual(acct.effective_proxy_slot, "s1")

    def test_health_check_route_and_direct_policy(self):
        with tempfile.TemporaryDirectory(prefix="wb-ph-rt-") as d:
            slots = wb_settings.set_proxy_slots(d, [
                {"id": "s1", "url": "http://10.0.0.1:8080", "enabled": True, "health_status": "unhealthy"},
            ])
            url, eff = wb_settings.resolve_effective_slot_proxy(slots, "s1", "u1", failover_policy="direct")
            self.assertEqual((url, eff), ("", ""))
            url_none, eff_none = wb_settings.resolve_effective_slot_proxy(slots, "s1", "u1", failover_policy="none")
            self.assertEqual((url_none, eff_none), ("http://10.0.0.1:8080", "s1"))

            fake_app = mock.Mock()
            fake_app.ACCOUNTS_DIR = d
            fake_app.check_proxy_slots_health.return_value = [{"id": "s1", "ok": True}]
            fake_app.proxy_slots_view.return_value = slots
            h = _StubHandler()
            code = wb_management_network.proxy_slots(fake_app, h, "/proxy/slots/health-check", {})
            self.assertEqual(code, 200)
            self.assertTrue(h.body["ok"])
            self.assertEqual(len(h.body["results"]), 1)

    def test_late_health_result_cannot_overwrite_rotated_exit(self):
        old_url = "http://10.0.0.1:8080"
        new_url = "http://10.0.0.9:8080"
        started = threading.Event()
        release = threading.Event()

        def slow_old_probe(_url, timeout=5):
            started.set()
            release.wait(3)
            return "", "old exit failed"

        with tempfile.TemporaryDirectory(prefix="wb-ph-race-") as d:
            wb_settings.set_proxy_slots(d, [{
                "id": "s1",
                "api_url": "http://api.example.com/router?secret=test",
                "url": old_url,
                "enabled": True,
                "health_status": "healthy",
            }])
            wb_settings.set_proxy_health(d, {
                "enabled": True,
                "fail_threshold": 1,
                "failover_policy": "other_slot_or_direct",
            })
            checker = wb_proxy_health.ProxyHealthChecker(
                d,
                prober=slow_old_probe,
            )
            refresher = wb_proxy_api.ProxyApiRefresher(
                d,
                fetcher=lambda _url, default_protocol="http": {
                    "url": new_url,
                    "expires_at": 0,
                },
                prober=lambda _url: {
                    "ok": True,
                    "exit_ip": "10.0.0.9",
                    "latency_ms": 10,
                    "error": "",
                    "intel_ok": False,
                },
            )
            results = []
            check_thread = threading.Thread(
                target=lambda: results.append(checker.check_slot("s1", timeout=3))
            )
            check_thread.start()
            self.assertTrue(started.wait(2))

            rotated = refresher.refresh_slot(
                "s1", force=True, reason="manual", probe=True
            )
            self.assertTrue(rotated["ok"])
            self.assertEqual(rotated["slot"]["health_status"], "healthy")

            release.set()
            check_thread.join(3)
            self.assertFalse(check_thread.is_alive())
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0].get("skipped"))
            self.assertIsNone(results[0].get("slot"))

            saved = wb_settings.find_proxy_slot(d, "s1")
            self.assertEqual(saved["url"], new_url)
            self.assertEqual(saved["health_status"], "healthy")
            self.assertEqual(saved.get("health_fails", 0), 0)
            self.assertEqual(saved.get("health_error", ""), "")

    def test_management_probe_skips_result_after_url_rotation(self):
        old_url = "http://10.0.0.1:8080"
        new_url = "http://10.0.0.9:8080"
        for probe_ok in (True, False):
            with self.subTest(probe_ok=probe_ok), tempfile.TemporaryDirectory(
                    prefix="wb-ph-test-race-") as d:
                wb_settings.set_proxy_slots(d, [{
                    "id": "s1",
                    "url": old_url,
                    "enabled": True,
                    "health_status": "healthy",
                }])
                fake_app = mock.Mock()
                fake_app.ACCOUNTS_DIR = d
                fake_app.POOL = None
                fake_app.log = lambda _msg: None

                def probe(_url, ok=probe_ok):
                    wb_settings.update_proxy_slot(d, "s1", {
                        "url": new_url,
                        "health_status": "healthy",
                        "health_fails": 0,
                        "health_checked_at": 1700000100,
                        "health_error": "",
                    })
                    return {
                        "ok": ok,
                        "exit_ip": "10.0.0.1" if ok else "",
                        "latency_ms": 10,
                        "error": "" if ok else "old exit failed",
                        "intel_ok": False,
                    }

                fake_app.probe_proxy_intel = probe
                h = _StubHandler()
                code = wb_management_network.proxy_slots(
                    fake_app, h, "/proxy/slots/test", {"id": "s1"},
                )
                self.assertEqual(code, 200)
                self.assertFalse(h.body["ok"])
                self.assertTrue(h.body.get("skipped"))
                self.assertIn("changed", h.body["error"])
                self.assertIsNone(h.body.get("slot"))

                saved = wb_settings.find_proxy_slot(d, "s1")
                self.assertEqual(saved["url"], new_url)
                self.assertEqual(saved["health_status"], "healthy")
                self.assertEqual(saved.get("health_fails", 0), 0)
                self.assertEqual(saved.get("health_error", ""), "")
                self.assertEqual(saved.get("health_checked_at"), 1700000100)


if __name__ == "__main__":
    unittest.main()
