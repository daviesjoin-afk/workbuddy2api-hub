"""Unit and high-concurrency stress tests for proxy slot max_accounts caps and CN exit-probe fallback."""

import base64
import concurrent.futures
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import uuid
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import wb_accounts
import wb_management_accounts
import wb_management_pool
import wb_proxy
import wb_settings


def _fake_jwt(sub, iss="https://copilot.tencent.com", exp=4102444800):
    def _b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return "%s.%s.sig" % (_b64({"alg": "HS256"}), _b64({"sub": sub, "iss": iss, "exp": exp}))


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


class ProxyStickySessionTemplateTest(unittest.TestCase):
    """Tests for {uid}/{session} sticky-session proxy templates (Python + Go contract)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_template_detection_resolution_and_host_safety(self):
        static_url = "http://wbhome:secret@172.19.0.1:18080"
        tpl_url = "http://user-session-{uid}:secret@gate.example.com:8000"
        tpl_sess = "http://user_session-{session}_life-30:secret@gate.example.com:8000"
        host_bait = "http://user:pass@{uid}.evil.example:8000"

        self.assertFalse(wb_settings.is_proxy_template(static_url))
        self.assertTrue(wb_settings.is_proxy_template(tpl_url))
        self.assertTrue(wb_settings.is_proxy_template(tpl_sess))
        # Placeholder outside userinfo (in host) MUST NOT be treated as template or expanded.
        self.assertFalse(wb_settings.is_proxy_template(host_bait))
        self.assertEqual(wb_settings.resolve_proxy_url(host_bait, uid="u-1"), host_bait)
        self.assertEqual(wb_settings.resolve_proxy_url(static_url, uid="u-1"), static_url)

        # Vendor host:port:user:pass format normalizes cleanly with {uid} intact.
        norm = wb_settings.normalize_proxy_url("gate.example.com:8000:user-session-{uid}:pass123")
        self.assertEqual(norm, "http://user-session-{uid}:pass123@gate.example.com:8000")
        self.assertTrue(wb_settings.is_proxy_template(norm))

        # Deterministic 12-char lowercase hex token matching Go sha256("wb-sticky:" + uid)[:12].
        tok = wb_settings.sticky_session_token("u-sticky-1")
        self.assertEqual(len(tok), 12)
        self.assertTrue(all(c in "0123456789abcdef" for c in tok))
        r1 = wb_settings.resolve_proxy_url(tpl_url, uid="u-sticky-1")
        r2 = wb_settings.resolve_proxy_url(tpl_url, uid="u-sticky-1")
        r_other = wb_settings.resolve_proxy_url(tpl_url, uid="u-sticky-2")
        self.assertEqual(r1, r2)
        self.assertNotEqual(r1, r_other)
        self.assertIn("user-session-" + tok + ":secret@gate.example.com:8000", r1)
        self.assertNotIn("{uid}", r1)
        self.assertNotIn("u-sticky-1", r1)  # raw UID never leaked to proxy vendor

        # {session} alias resolves identically for bound account.
        rs = wb_settings.resolve_proxy_url(tpl_sess, uid="u-sticky-1")
        self.assertIn("user_session-" + tok + "_life-30:secret@", rs)
        self.assertNotIn("{session}", rs)

    def test_pool_25_accounts_get_25_isolated_sticky_urls_from_one_template_slot(self):
        tpl = "http://resi-session-{uid}:pw99@gate.resi.example:9000"
        wb_settings.set_proxy_slots(self.tmp.name, [
            {"id": "resi-pool", "name": "住宅池", "url": tpl, "enabled": True, "max_accounts": 0},
        ])
        pool = wb_accounts.AccountPool(self.tmp.name)
        for i in range(25):
            pool.add(_make_account("acct-%02d" % i, enabled=True, proxy_slot="resi-pool"))
        pool.apply_proxy_slots()

        resolved = [a.proxy for a in pool.accounts]
        self.assertEqual(len(set(resolved)), 25)
        for url in resolved:
            self.assertNotIn("{uid}", url)
            self.assertTrue(url.startswith("http://resi-session-"))
            self.assertTrue(url.endswith(":pw99@gate.resi.example:9000"))

        # Re-applying produces identical URLs for every account.
        pool.apply_proxy_slots()
        self.assertEqual([a.proxy for a in pool.accounts], resolved)

        # proxy_slots_view marks is_template=True.
        with mock.patch.object(wb_proxy, "POOL", pool), \
             mock.patch.object(wb_proxy, "ACCOUNTS_DIR", self.tmp.name), \
             mock.patch.object(wb_proxy.wb_codearts, "pool_for", return_value=mock.Mock(accounts=[])):
            views = wb_management_pool.proxy_slots_view()
        self.assertTrue(views[0]["is_template"])

    def test_probe_and_login_expand_template_and_stress_50_threads(self):
        tpl = "http://resi-session-{uid}:pw99@gate.resi.example:9000"
        seen_opener_urls = []

        class _Opener(object):
            def open(self, req, timeout=12):
                return _FakeHttpResp("122.224.170.76\n")

        def fake_opener(url):
            seen_opener_urls.append(url)
            return _Opener()

        with mock.patch.object(wb_accounts, "opener_for_proxy", side_effect=fake_opener):
            ip, err = wb_management_pool.probe_proxy_exit(tpl, timeout=5)
        self.assertEqual(ip, "122.224.170.76")
        self.assertEqual(err, "")
        self.assertEqual(len(seen_opener_urls), 1)
        self.assertNotIn("{uid}", seen_opener_urls[0])

        # 50 concurrent start_login calls on one template slot each get unique expanded session URL.
        wb_settings.set_proxy_slots(self.tmp.name, [
            {"id": "resi-pool", "name": "住宅池", "url": tpl, "enabled": True, "max_accounts": 0},
        ])
        pool = wb_accounts.AccountPool(self.tmp.name)
        seen_login_proxies = []
        slock = threading.Lock()

        def fake_start(realm, platform, slot_id, proxy_url, auto_slot):
            with slock:
                seen_login_proxies.append(proxy_url)
            return {"state": "s", "authUrl": "https://example", "realm": realm,
                    "platform": platform, "proxySlot": slot_id, "proxy": proxy_url}

        pool._start_login = fake_start
        n = 50
        barrier = threading.Barrier(n)

        def worker(_):
            barrier.wait()
            pool.start_login(realm="cn", proxy_slot="resi-pool")

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
            list(ex.map(worker, range(n)))

        self.assertEqual(len(seen_login_proxies), n)
        self.assertTrue(all("{uid}" not in u for u in seen_login_proxies))
        self.assertEqual(len(set(seen_login_proxies)), n)

    def test_direct_proxy_legacy_template_expansion_and_go_bind_parity(self):
        tpl = "http://resi-session-{uid}:pw99@gate.resi.example:9000"
        acct = _make_account("legacy-u1", enabled=True, proxy_slot="")
        acct.proxy_legacy = tpl
        acct.proxy = wb_settings.resolve_proxy_url(tpl, uid=acct.uid)
        self.assertNotIn("{uid}", acct.proxy)
        self.assertIn(wb_settings.sticky_session_token("legacy-u1"), acct.proxy)

        pool = wb_accounts.AccountPool(self.tmp.name)
        pool.add(wb_accounts.Account({
            "uid": "legacy-u2", "realm": "cn", "accessToken": _fake_jwt("legacy-u2"),
            "enabled": True, "proxy": tpl,
        }))
        pool.apply_proxy_slots()
        u2 = pool.get("legacy-u2")
        self.assertIn(wb_settings.sticky_session_token("legacy-u2"), u2.proxy)
        self.assertEqual(u2.proxy_legacy, tpl)

        go_path = os.path.join(ROOT, "gateway", "cmd", "wb-gateway", "autonomy_files.go")
        with open(go_path, encoding="utf-8") as fh:
            go_src = fh.read()
        self.assertIn("diskResolveProxyTemplate(strings.TrimSpace(d.Proxy), id.uid)", go_src)

    def test_probe_proxy_exit_blackhole_timeout_still_falls_back(self):
        seen_urls = []
        seen_timeouts = []

        class _Opener(object):
            def open(self, req, timeout=12):
                url = req.full_url
                seen_urls.append(url)
                seen_timeouts.append(timeout)
                if "ipify.org" in url:
                    raise TimeoutError("blackhole timeout")
                if "myip.ipip.net" in url:
                    return _FakeHttpResp("当前 IP：122.224.170.76 来自于：中国 浙江 杭州 电信")
                return _FakeHttpResp("1.1.1.1")

        with mock.patch.object(wb_accounts, "opener_for_proxy", return_value=_Opener()):
            ip, err = wb_management_pool.probe_proxy_exit("http://127.0.0.1:18080", timeout=9)
        self.assertEqual(ip, "122.224.170.76")
        self.assertEqual(err, "")
        self.assertEqual(len(seen_urls), 2)
        # First endpoint timeout must be capped well below full 9s budget.
        self.assertLessEqual(seen_timeouts[0], 3.5)

    def test_pending_login_blocks_bind_and_relogin_uid_exclusive_slot(self):
        tpl = "http://resi-session-{uid}:pw99@gate.resi.example:9000"
        wb_settings.set_proxy_slots(self.tmp.name, [
            {"id": "cap-1", "name": "独享1", "url": tpl, "enabled": True, "max_accounts": 1},
        ])
        pool = wb_accounts.AccountPool(self.tmp.name)

        def fake_start(realm, platform, slot_id, proxy_url, auto_slot):
            state = "st-" + uuid.uuid4().hex[:8]
            pool.logins[state] = {
                "created": time.time(), "platform": platform, "realm": realm,
                "proxy_slot": slot_id, "proxy": proxy_url, "auto_slot": auto_slot,
            }
            return {"state": state, "authUrl": "https://example/" + state, "realm": realm,
                    "platform": platform, "proxySlot": slot_id, "proxy": proxy_url}

        pool._start_login = fake_start

        # 1. Pending login reserves cap-1 (0 enabled + 1 pending = 1/1), blocking set_proxy_slot.
        pending = pool.start_login(realm="cn", proxy_slot="cap-1")
        pool.add(_make_account("other-u", enabled=True, proxy_slot=""))
        with self.assertRaises(wb_accounts.ProxySlotFullError):
            pool.set_proxy_slot("other-u", "cap-1")
        pool.cancel_login(pending["state"])

        # 2. Now bind owner u1 to cap-1 (1/1 enabled).
        pool.add(_make_account("u1", enabled=True, proxy_slot="cap-1"))
        # Plain login without relogin_uid MUST be rejected on full 1/1.
        with self.assertRaises(wb_accounts.LoginProxySlotError):
            pool.start_login(realm="cn", proxy_slot="cap-1")

        # Disabled account u3 cannot hijack u1's slot via relogin_uid="u3".
        pool.add(_make_account("u3", enabled=False, proxy_slot=""))
        with self.assertRaises(wb_accounts.LoginProxySlotError):
            pool.start_login(realm="cn", proxy_slot="cap-1", relogin_uid="u3")

        # 3. Owner relogin_uid="u1" succeeds and uses u1's exact sticky session token!
        rel = pool.start_login(realm="cn", proxy_slot="cap-1", relogin_uid="u1")
        self.assertEqual(rel.get("reloginUid"), "u1")
        self.assertIn(wb_settings.sticky_session_token("u1"), rel["proxy"])

        # Second concurrent relogin for u1 MUST be rejected.
        with self.assertRaises(wb_accounts.LoginProxySlotError):
            pool.start_login(realm="cn", proxy_slot="cap-1", relogin_uid="u1")

        # 4. If user scans WRONG account (u2) during u1's relogin, poll_login rejects overbook!
        def _poll_as(state, scanned_uid):
            tok = _fake_jwt(scanned_uid)
            token_resp = {"code": 0, "data": {
                "accessToken": tok, "refreshToken": "rt-" + scanned_uid,
                "domain": "copilot.tencent.com",
            }}
            with mock.patch.object(wb_accounts, "http_json", return_value=token_resp), \
                 mock.patch.object(wb_accounts, "urlopen", return_value=_FakeHttpResp('{"code":0,"data":{"nickname":"N"}}')), \
                 mock.patch.object(wb_accounts.Account, "checkin"):
                return pool.poll_login(state)

        wrong = _poll_as(rel["state"], "u2")
        self.assertEqual(wrong["status"], "error")
        self.assertEqual(wrong.get("code"), "proxy_slot_full")
        self.assertIsNone(pool.get("u2"))

        # 5. Scanning the RIGHT owner u1 succeeds cleanly at 1/1.
        rel_ok = pool.start_login(realm="cn", proxy_slot="cap-1", relogin_uid="u1")
        ok = _poll_as(rel_ok["state"], "u1")
        self.assertEqual(ok["status"], "ok")
        self.assertEqual(sum(1 for a in pool.accounts if a.proxy_slot == "cap-1" and a.enabled), 1)

    def test_cross_pool_caps_and_view_counts_raccoon(self):
        import wb_codearts
        import wb_raccoon
        import wb_management_providers

        wb_settings.set_proxy_slots(self.tmp.name, [
            {"id": "cap-1", "name": "独享1", "url": "http://127.0.0.1:18080", "enabled": True, "max_accounts": 1},
        ])
        wb_pool = wb_accounts.AccountPool(self.tmp.name)
        wb_pool.add(_make_account("wb-1", enabled=False, proxy_slot="cap-1"))

        ca_acct = mock.Mock(uid="ca-1", proxy_slot="cap-1", disabled=False, auth={})
        ca_pool = mock.Mock(accounts_dir=self.tmp.name, accounts=[ca_acct], _lock=threading.RLock())
        ca_pool.get = lambda uid: ca_acct if uid == "ca-1" else None

        rc_acct = mock.Mock(uid="rc-1", proxy_slot="", disabled=False, group="", auth={}, _lock=threading.RLock())
        rc_pool = mock.Mock(accounts_dir=self.tmp.name, accounts=[rc_acct], _lock=threading.RLock())
        rc_pool.get = lambda uid: rc_acct if uid == "rc-1" else None

        fake_app = mock.Mock(ACCOUNTS_DIR=self.tmp.name, POOL=wb_pool)
        with mock.patch.object(wb_codearts, "pool_for", return_value=ca_pool), \
             mock.patch.object(wb_raccoon, "pool_for", return_value=rc_pool), \
             mock.patch.object(wb_raccoon, "save_auth", side_effect=lambda d, a: a), \
             mock.patch.object(wb_codearts, "save_auth", side_effect=lambda d, a: a), \
             mock.patch.object(wb_proxy, "POOL", wb_pool), \
             mock.patch.object(wb_proxy, "ACCOUNTS_DIR", self.tmp.name):
            # proxy_slots_view includes CodeArts (1/1 full).
            views = wb_management_pool.proxy_slots_view()
            self.assertEqual(views[0]["bound"], 1)
            self.assertTrue(views[0]["full"])

            # WorkBuddy bulk enable respects CodeArts seat.
            ext = wb_management_accounts._external_slot_bound_counts(fake_app)
            self.assertEqual(ext, {"cap-1": 1})
            wb_pool.set_all_enabled(True, extra_counts=ext)
            self.assertFalse(wb_pool.get("wb-1").enabled)

            # Raccoon set_proxy_slot blocked when CodeArts holds 1/1.
            with self.assertRaises(wb_raccoon.RaccoonSlotFullError):
                wb_raccoon.set_proxy_slot({"accounts_dir": self.tmp.name}, "rc-1", "cap-1", extra_bound=1)

            # Raccoon auto_assign_slots skips full cap-1 cleanly.
            res_auto = wb_raccoon.auto_assign_slots({"accounts_dir": self.tmp.name}, extra_counts={"cap-1": 1})
            self.assertEqual(res_auto["assigned"], 0)
            self.assertEqual(res_auto["skipped_full"], 1)

            # Switch slot holder to Raccoon and verify proxy_slots_view counts Raccoon + blocks CodeArts.
            ca_acct.disabled = True
            rc_acct.proxy_slot = "cap-1"
            views2 = wb_management_pool.proxy_slots_view()
            self.assertEqual(views2[0]["bound"], 1)
            self.assertEqual(wb_management_providers._other_pool_slot_counts(fake_app, "codearts").get("cap-1"), 1)
            with self.assertRaises(wb_codearts.CodeArtsSlotFullError):
                wb_codearts.enable({"accounts_dir": self.tmp.name}, "ca-1", extra_bound=1)


if __name__ == "__main__":
    unittest.main()
