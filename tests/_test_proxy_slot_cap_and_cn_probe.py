"""Unit and high-concurrency stress tests for proxy slot max_accounts caps and CN exit-probe fallback."""

import concurrent.futures
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import wb_accounts
import wb_management_accounts
import wb_management_pool
import wb_proxy
import wb_settings


def _make_account(uid, enabled=True, proxy_slot="", group=""):
    return wb_accounts.Account({
        "uid": uid,
        "nickname": uid,
        "domain": "copilot.tencent.com",
        "realm": "cn",
        "accessToken": "a.b.c",
        "refreshToken": "r-" + uid,
        "expiresAt": 4102444800,
        "enabled": enabled,
        "proxySlot": proxy_slot,
        "group": group,
    })


class _FakeHttpResp(object):
    def __init__(self, text):
        self._raw = text.encode("utf-8")

    def read(self, n=-1):
        return self._raw if n < 0 else self._raw[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ProxySlotMaxAccountsSettingsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_max_accounts_normalization_and_roundtrip(self):
        saved = wb_settings.set_proxy_slots(self.tmp.name, [
            {"id": "s-default", "name": "D", "url": "http://10.0.0.1:8080"},
            {"id": "s-one", "name": "One", "url": "http://10.0.0.2:8080", "max_accounts": 1},
            {"id": "s-str", "name": "Str", "url": "http://10.0.0.3:8080", "max_accounts": "3"},
            {"id": "s-neg", "name": "Neg", "url": "http://10.0.0.4:8080", "max_accounts": -5},
            {"id": "s-bool", "name": "Bool", "url": "http://10.0.0.5:8080", "max_accounts": True},
            {"id": "s-huge", "name": "Huge", "url": "http://10.0.0.6:8080", "max_accounts": 999999},
            {"id": "s-float", "name": "Flt", "url": "http://10.0.0.7:8080", "max_accounts": 1.5},
        ])
        by_id = {s["id"]: s for s in saved}
        self.assertEqual(by_id["s-default"]["max_accounts"], 0)
        self.assertEqual(by_id["s-one"]["max_accounts"], 1)
        self.assertEqual(by_id["s-str"]["max_accounts"], 3)
        self.assertEqual(by_id["s-neg"]["max_accounts"], 0)
        self.assertEqual(by_id["s-bool"]["max_accounts"], 0)
        self.assertEqual(by_id["s-huge"]["max_accounts"], 10000)
        self.assertEqual(by_id["s-float"]["max_accounts"], 0)

        reloaded = {s["id"]: s for s in wb_settings.proxy_slots(self.tmp.name)}
        self.assertEqual(reloaded["s-one"]["max_accounts"], 1)
        self.assertEqual(reloaded["s-str"]["max_accounts"], 3)


class ProxyExitProbeFallbackTest(unittest.TestCase):
    def test_primary_ipify_succeeds_without_fallback(self):
        seen = []

        class _Opener(object):
            def open(self, req, timeout=12):
                seen.append(req.full_url)
                return _FakeHttpResp("1.2.3.4\n")

        with mock.patch.object(wb_accounts, "opener_for_proxy", return_value=_Opener()):
            ip, err = wb_management_pool.probe_proxy_exit("http://127.0.0.1:8080", timeout=5)
        self.assertEqual(ip, "1.2.3.4")
        self.assertEqual(err, "")
        self.assertEqual(seen, ["https://api.ipify.org"])

    def test_falls_back_to_cn_ipip_when_ipify_blocked(self):
        seen = []

        class _Opener(object):
            def open(self, req, timeout=12):
                seen.append(req.full_url)
                if "ipify.org" in req.full_url:
                    raise ConnectionRefusedError("connection refused")
                return _FakeHttpResp("当前 IP：122.224.170.76  来自于：中国 浙江 杭州  电信")

        with mock.patch.object(wb_accounts, "opener_for_proxy", return_value=_Opener()):
            ip, err = wb_management_pool.probe_proxy_exit("http://127.0.0.1:18080", timeout=5)
        self.assertEqual(ip, "122.224.170.76")
        self.assertEqual(err, "")
        self.assertEqual(len(seen), 2)
        self.assertIn("ipip.net", seen[1])

    def test_falls_back_to_third_endpoint_and_407_fails_fast(self):
        seen = []

        class _Opener3(object):
            def open(self, req, timeout=12):
                seen.append(req.full_url)
                if "3322.net" not in req.full_url:
                    raise OSError("timeout")
                return _FakeHttpResp("58.100.166.114\n")

        with mock.patch.object(wb_accounts, "opener_for_proxy", return_value=_Opener3()):
            ip, err = wb_management_pool.probe_proxy_exit("http://127.0.0.1:18080", timeout=5)
        self.assertEqual(ip, "58.100.166.114")
        self.assertEqual(err, "")
        self.assertEqual(len(seen), 3)

        seen_407 = []

        class _Opener407(object):
            def open(self, req, timeout=12):
                seen_407.append(req.full_url)
                raise urllib.error.HTTPError(req.full_url, 407, "Proxy Auth Required", {}, None)

        with mock.patch.object(wb_accounts, "opener_for_proxy", return_value=_Opener407()):
            ip2, err2 = wb_management_pool.probe_proxy_exit("http://127.0.0.1:18080", timeout=5)
        self.assertEqual(ip2, "")
        self.assertIn("407", err2)
        self.assertEqual(len(seen_407), 1)


class ProxySlotCapBehaviorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        wb_settings.set_proxy_slots(self.tmp.name, [
            {"id": "slot-1", "name": "Exclusive", "url": "http://10.0.0.1:8080", "enabled": True, "max_accounts": 1},
            {"id": "slot-2", "name": "Two", "url": "http://10.0.0.2:8080", "enabled": True, "max_accounts": 2},
            {"id": "slot-unlim", "name": "Unlim", "url": "http://10.0.0.3:8080", "enabled": True, "max_accounts": 0},
        ])
        self.pool = wb_accounts.AccountPool(self.tmp.name)

    def test_exclusive_slot_bind_disable_rebind_and_reenable_guard(self):
        self.pool.add(_make_account("u1", enabled=True))
        self.pool.add(_make_account("u2", enabled=True))
        self.pool.add(_make_account("u3", enabled=True))

        # Unlimited slot accepts everyone.
        for uid in ("u1", "u2", "u3"):
            self.pool.set_proxy_slot(uid, "slot-unlim")
        self.assertEqual(sum(1 for a in self.pool.accounts if a.proxy_slot == "slot-unlim"), 3)

        # Exclusive slot accepts first account, idempotent re-bind succeeds, second rejected.
        self.pool.set_proxy_slot("u1", "slot-1")
        self.pool.set_proxy_slot("u1", "slot-1")
        with self.assertRaises(wb_accounts.ProxySlotFullError):
            self.pool.set_proxy_slot("u2", "slot-1")
        self.assertEqual(self.pool.get("u2").proxy_slot, "slot-unlim")

        # Disabling u1 frees slot-1 so u2 can take it; re-enabling u1 while pointing at full slot-1 is rejected.
        self.pool.set_enabled("u1", False)
        self.pool.set_proxy_slot("u2", "slot-1")
        self.assertEqual(self.pool.get("u2").proxy_slot, "slot-1")
        with self.assertRaises(wb_accounts.ProxySlotFullError):
            self.pool.set_enabled("u1", True)
        self.assertFalse(self.pool.get("u1").enabled)

        # Moving u1 to direct ("") always succeeds, and then u1 can be enabled.
        self.pool.set_proxy_slot("u1", "")
        self.pool.set_enabled("u1", True)
        self.assertTrue(self.pool.get("u1").enabled)

    def test_bulk_enable_respects_slot_cap(self):
        for i in range(5):
            self.pool.add(_make_account("b-%d" % i, enabled=False, proxy_slot="slot-2", group="g1"))
        changed = self.pool.set_enabled_many(["b-0", "b-1", "b-2", "b-3", "b-4"], True)
        self.assertEqual(len(changed), 2)
        enabled_on_slot2 = sum(1 for a in self.pool.accounts if a.proxy_slot == "slot-2" and a.enabled)
        self.assertEqual(enabled_on_slot2, 2)

        self.pool.set_all_enabled(False)
        changed_g = self.pool.set_group_enabled("g1", True)
        self.assertEqual(len(changed_g), 2)

    def test_http_routes_return_409_and_400_and_view_metadata(self):
        self.pool.add(_make_account("h1", enabled=True, proxy_slot="slot-1"))
        self.pool.add(_make_account("h2", enabled=True))

        with mock.patch.object(wb_proxy, "POOL", self.pool), \
             mock.patch.object(wb_proxy, "ACCOUNTS_DIR", self.tmp.name), \
             mock.patch.object(wb_proxy.wb_codearts, "pool_for", return_value=mock.Mock(accounts=[])):
            # proxy_slots_view exposes available / full.
            views = {s["id"]: s for s in wb_management_pool.proxy_slots_view()}
            self.assertEqual(views["slot-1"]["max_accounts"], 1)
            self.assertEqual(views["slot-1"]["bound"], 1)
            self.assertEqual(views["slot-1"]["available"], 0)
            self.assertTrue(views["slot-1"]["full"])
            self.assertIsNone(views["slot-unlim"]["available"])
            self.assertFalse(views["slot-unlim"]["full"])

            # accounts_set raises 409 proxy_slot_full.
            with self.assertRaises(wb_management_accounts.AccountRequestError) as cm:
                wb_management_accounts.accounts_set(wb_proxy, {"uid": "h2", "proxySlot": "slot-1"})
            self.assertEqual(cm.exception.args[0], 409)
            self.assertEqual(cm.exception.args[2], "proxy_slot_full")

            # accounts_login_start on full explicit slot returns 400.
            captured = []

            class _H(object):
                def _json(self, code, obj):
                    captured.append((code, obj))

                def _error(self, code, msg, err_type="server_error"):
                    captured.append((code, msg, err_type))

            wb_management_accounts.accounts_login_start(
                wb_proxy, _H(), {"realm": "cn", "proxySlot": "slot-1"}
            )
            self.assertEqual(captured[0][0], 400)
            self.assertIn("full", captured[0][1])


class ProxySlotConcurrencyStressTest(unittest.TestCase):
    """Multi-threaded barrier stress tests proving zero double-binds and zero reservation leaks."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        wb_settings.set_proxy_slots(self.tmp.name, [
            {"id": "cap-1", "name": "Cap1", "url": "http://10.0.1.1:8080", "enabled": True, "max_accounts": 1},
            {"id": "cap-2", "name": "Cap2", "url": "http://10.0.1.2:8080", "enabled": True, "max_accounts": 2},
            {"id": "cap-3", "name": "Cap3", "url": "http://10.0.1.3:8080", "enabled": True, "max_accounts": 3},
        ])
        self.pool = wb_accounts.AccountPool(self.tmp.name)

    def test_stress_40_threads_race_exclusive_slot_bind(self):
        n = 40
        for i in range(n):
            self.pool.add(_make_account("race-%02d" % i, enabled=True))

        barrier = threading.Barrier(n)
        ok_uids = []
        full_errors = []
        unexpected = []
        lock = threading.Lock()

        def worker(uid):
            barrier.wait()
            try:
                self.pool.set_proxy_slot(uid, "cap-1")
                with lock:
                    ok_uids.append(uid)
            except wb_accounts.ProxySlotFullError:
                with lock:
                    full_errors.append(uid)
            except Exception as exc:
                with lock:
                    unexpected.append(exc)

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
            list(ex.map(worker, ["race-%02d" % i for i in range(n)]))

        self.assertEqual(unexpected, [])
        self.assertEqual(len(ok_uids), 1)
        self.assertEqual(len(full_errors), n - 1)
        bound = [a.uid for a in self.pool.accounts if a.proxy_slot == "cap-1" and a.enabled]
        self.assertEqual(bound, ok_uids)

    def test_stress_30_threads_multi_round_cap3_bind_unbind_rebind(self):
        n = 30
        uids = ["m-%02d" % i for i in range(n)]
        for uid in uids:
            self.pool.add(_make_account(uid, enabled=True))

        for round_idx in range(3):
            barrier = threading.Barrier(n)
            winners = []
            wlock = threading.Lock()

            def worker(uid):
                barrier.wait()
                try:
                    self.pool.set_proxy_slot(uid, "cap-3")
                    with wlock:
                        winners.append(uid)
                except wb_accounts.ProxySlotFullError:
                    pass

            with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
                list(ex.map(worker, uids))

            bound_now = [a.uid for a in self.pool.accounts if a.proxy_slot == "cap-3" and a.enabled]
            self.assertEqual(len(bound_now), 3, "round %d bound=%r" % (round_idx, bound_now))
            # Release 2 of the 3 seats before next stress round.
            for rel_uid in bound_now[:2]:
                self.pool.set_proxy_slot(rel_uid, "")

    def test_stress_30_threads_race_set_enabled_on_cap2(self):
        n = 30
        uids = ["en-%02d" % i for i in range(n)]
        for uid in uids:
            self.pool.add(_make_account(uid, enabled=False, proxy_slot="cap-2"))

        barrier = threading.Barrier(n)
        ok_count = []
        full_count = []
        lock = threading.Lock()

        def worker(uid):
            barrier.wait()
            try:
                self.pool.set_enabled(uid, True)
                with lock:
                    ok_count.append(uid)
            except wb_accounts.ProxySlotFullError:
                with lock:
                    full_count.append(uid)

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
            list(ex.map(worker, uids))

        self.assertEqual(len(ok_count), 2)
        self.assertEqual(len(full_count), n - 2)
        self.assertEqual(sum(1 for a in self.pool.accounts if a.enabled and a.proxy_slot == "cap-2"), 2)
        self.assertEqual(self.pool._enable_slot_reserved, {})

    def test_stress_40_threads_race_start_login_with_failures_no_leak(self):
        n = 40
        barrier = threading.Barrier(n)
        counter = [0]
        peak_active = [0]
        active = [0]
        alock = threading.Lock()

        def fake_start(realm, platform, slot_id, proxy_url, auto_slot):
            with alock:
                active[0] += 1
                peak_active[0] = max(peak_active[0], active[0])
                seq = counter[0]
                counter[0] += 1
            time.sleep(0.015)
            try:
                if seq % 2 == 1:
                    raise OSError("simulated upstream hiccup")
                state = "st-%d" % seq
                with self.pool._lock:
                    self.pool.logins[state] = {
                        "created": time.time(),
                        "platform": platform,
                        "realm": realm,
                        "proxy_slot": slot_id,
                        "proxy": proxy_url,
                        "auto_slot": auto_slot,
                    }
                return {"state": state, "authUrl": "https://example/" + state,
                        "realm": realm, "platform": platform,
                        "proxySlot": slot_id, "proxy": proxy_url}
            finally:
                with alock:
                    active[0] -= 1

        self.pool._start_login = fake_start

        ok = []
        rejected = []
        upstream_err = []
        rlock = threading.Lock()

        def worker(_):
            barrier.wait()
            try:
                res = self.pool.start_login(realm="cn", proxy_slot="cap-2")
                with rlock:
                    ok.append(res["state"])
            except wb_accounts.LoginProxySlotError:
                with rlock:
                    rejected.append(1)
            except OSError:
                with rlock:
                    upstream_err.append(1)

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
            list(ex.map(worker, range(n)))

        self.assertLessEqual(peak_active[0], 2, "concurrent logins exceeded cap-2: %d" % peak_active[0])
        self.assertLessEqual(len(ok), 2)
        self.assertEqual(len(ok) + len(rejected) + len(upstream_err), n)
        # Critical: zero reservation leak after all failures & successes!
        self.assertEqual(self.pool._login_slot_cap_reserved, {})

    def test_stress_50_threads_mixed_bind_toggle_login_no_deadlock_or_overshoot(self):
        n = 50
        uids = ["mix-%02d" % i for i in range(n)]
        for i, uid in enumerate(uids):
            self.pool.add(_make_account(uid, enabled=(i % 2 == 0)))

        def quick_start(realm, platform, slot_id, proxy_url, auto_slot):
            state = "mst-%s-%d" % (slot_id, threading.get_ident())
            return {"state": state, "authUrl": "https://example/" + state,
                    "realm": realm, "platform": platform,
                    "proxySlot": slot_id, "proxy": proxy_url}

        self.pool._start_login = quick_start
        barrier = threading.Barrier(n)
        errors = []
        elock = threading.Lock()

        def worker(idx):
            uid = uids[idx]
            barrier.wait()
            for step in range(4):
                try:
                    op = (idx + step) % 4
                    if op == 0:
                        self.pool.set_proxy_slot(uid, "cap-1")
                    elif op == 1:
                        self.pool.set_enabled(uid, False)
                    elif op == 2:
                        self.pool.set_enabled(uid, True)
                    else:
                        self.pool.start_login(realm="cn", proxy_slot="cap-1")
                except (wb_accounts.ProxySlotFullError, wb_accounts.LoginProxySlotError):
                    pass
                except Exception as exc:
                    with elock:
                        errors.append(exc)

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
            list(ex.map(worker, range(n)))

        self.assertEqual(errors, [])
        enabled_on_cap1 = sum(1 for a in self.pool.accounts if a.proxy_slot == "cap-1" and a.enabled)
        self.assertLessEqual(enabled_on_cap1, 1)
        self.assertEqual(self.pool._login_slot_cap_reserved, {})
        self.assertEqual(self.pool._enable_slot_reserved, {})


if __name__ == "__main__":
    unittest.main()
