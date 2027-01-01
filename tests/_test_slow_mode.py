"""Deterministic tests for per-channel Slow Mode across Python backend & pools."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))

import wb_accounts
import wb_codearts
import wb_go_outbound
import wb_management_settings
import wb_proxy
import wb_raccoon
import wb_settings
import wb_upstream_pool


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


class SlowModeSettingsTests(unittest.TestCase):
    def test_defaults_validation_and_persistence(self):
        with tempfile.TemporaryDirectory(prefix="wb-slow-") as d:
            cfg = wb_settings.slow_mode_config(d)
            self.assertEqual(cfg, {
                "enabled": False,
                "realms": [],
                "max_concurrent": 1,
                "single_connection": True,
                "prefer_expiring": False,
            })
            self.assertFalse(wb_settings.slow_mode_for_realm(d, "cn")["active"])

            saved = wb_settings.set_slow_mode(d, {
                "enabled": True,
                "realms": ["CN", "codearts", "cn"],
                "max_concurrent": 5,
                "single_connection": True,
                "prefer_expiring": True,
            })
            self.assertEqual(saved["realms"], ["cn", "codearts"])
            self.assertEqual(saved["max_concurrent"], 5)
            self.assertTrue(saved["prefer_expiring"])
            self.assertTrue(wb_settings.slow_mode_for_realm(d, "cn")["active"])
            self.assertTrue(wb_settings.slow_mode_for_realm(d, "codearts")["active"])
            self.assertFalse(wb_settings.slow_mode_for_realm(d, "intl")["active"])

            # Upper boundary 100 persists cleanly.
            saved_max = wb_settings.set_slow_mode(d, {"max_concurrent": 100})
            self.assertEqual(saved_max["max_concurrent"], 100)

            for bad in (
                {"max_concurrent": 0},
                {"max_concurrent": -1},
                {"max_concurrent": 101},
                {"max_concurrent": True},
                {"max_concurrent": "3"},
                {"max_concurrent": 1.5},
                {"realms": ["bogus"]},
                {"enabled": "true"},
                {"unknown": 1},
            ):
                with self.assertRaises(ValueError):
                    wb_settings.set_slow_mode(d, bad)

            # Management apply_options returns 400 on invalid patch, 200 on valid patch
            fake_app = mock.Mock()
            fake_app.ACCOUNTS_DIR = d
            fake_app.runtime_settings_view.return_value = {}
            h = _StubHandler()
            reply = {}
            err = wb_management_settings.apply_options(
                fake_app, h, {"slow_mode": {"max_concurrent": 101}}, reply,
            )
            self.assertEqual(err, 400)
            reply2 = {}
            err2 = wb_management_settings.apply_options(
                fake_app, h, {"slow_mode": {"enabled": False, "max_concurrent": 6}}, reply2,
            )
            self.assertEqual(err2, 200)
            self.assertFalse(reply2["slow_mode"]["enabled"])
            self.assertEqual(reply2["slow_mode"]["max_concurrent"], 6)


class SlowModePoolTests(unittest.TestCase):
    def _make_acct(self, uid, realm="cn"):
        a = wb_accounts.Account({
            "uid": uid,
            "domain": "copilot.tencent.com" if realm == "cn" else "www.workbuddy.ai",
            "realm": realm,
            "accessToken": "tok-" + uid,
            "expiresAt": time.time() + 3600,
        })
        return a

    def test_account_pool_slow_mode_sticky_and_switch_on_limit(self):
        with tempfile.TemporaryDirectory(prefix="wb-slow-pool-") as d:
            pool = wb_accounts.AccountPool(d, log=lambda _m: None)
            a1 = self._make_acct("u1", "cn")
            a2 = self._make_acct("u2", "cn")
            pool.accounts = [a1, a2]

            # Always sticks to u1
            for _ in range(4):
                self.assertEqual(pool.pick_slow_mode(realm="cn").uid, "u1")

            # Simulate cooldown on u1 -> switches to u2
            a1.cooldown_until = time.time() + 120
            self.assertEqual(pool.pick_slow_mode(realm="cn").uid, "u2")
            self.assertEqual(pool.slow_active_uid("cn"), "u2")

            # Even after u1 recovers, remains locked on u2
            a1.cooldown_until = 0.0
            self.assertEqual(pool.pick_slow_mode(realm="cn").uid, "u2")

            # Excluding u2 rotates back to u1
            self.assertEqual(pool.pick_slow_mode(realm="cn", exclude={"u2"}).uid, "u1")

    def test_account_pool_slow_mode_prefers_affinity_account(self):
        with tempfile.TemporaryDirectory(prefix="wb-slow-aff-") as d:
            pool = wb_accounts.AccountPool(d, log=lambda _m: None)
            a1 = self._make_acct("u1", "cn")
            a2 = self._make_acct("u2", "cn")
            a3 = self._make_acct("u3", "cn")
            pool.accounts = [a1, a2, a3]

            # Pin is u1; a conversation bound to u2 keeps u2.
            self.assertEqual(pool.pick_slow_mode(realm="cn").uid, "u1")
            self.assertEqual(
                pool.pick_slow_mode(realm="cn", prefer_uid="u2").uid, "u2")
            self.assertEqual(pool.slow_active_uid("cn"), "u1")
            # When the bound account is busy (excluded), fall back to the pin.
            self.assertEqual(
                pool.pick_slow_mode(realm="cn", prefer_uid="u2",
                                    exclude={"u2"}).uid, "u1")
            # Excluded pin with a bound peer: rotation reaches a free peer.
            self.assertEqual(
                pool.pick_slow_mode(realm="cn", prefer_uid="u2",
                                    exclude={"u1"}).uid, "u2")

    def test_prefer_expiring_order_and_switch(self):
        with tempfile.TemporaryDirectory(prefix="wb-slow-exp-") as d:
            pool = wb_accounts.AccountPool(d, log=lambda _m: None)
            no_exp = self._make_acct("no-exp", "cn")
            later = self._make_acct("later", "cn")
            soonest = self._make_acct("soonest", "cn")
            no_exp.soonest_expiring_seconds = lambda: None
            later.soonest_expiring_seconds = lambda: 86400 * 5
            soonest.soonest_expiring_seconds = lambda: 1800
            pool.accounts = [no_exp, later, soonest]

            # Picks soonest expiring first and stays locked.
            self.assertEqual(pool.pick_slow_mode(realm="cn", prefer_expiring=True).uid, "soonest")
            self.assertEqual(pool.pick_slow_mode(realm="cn", prefer_expiring=True).uid, "soonest")
            # On cooldown -> switches to next soonest (later), not no-exp.
            soonest.cooldown_until = time.time() + 120
            self.assertEqual(pool.pick_slow_mode(realm="cn", prefer_expiring=True).uid, "later")
            # On cooldown of both expiring accounts -> falls back to no-exp.
            later.cooldown_until = time.time() + 120
            self.assertEqual(pool.pick_slow_mode(realm="cn", prefer_expiring=True).uid, "no-exp")

            # Raccoon credit_expire priority under slow mode.
            wb_settings.set_slow_mode(d, {
                "enabled": True,
                "realms": ["raccoon"],
                "max_concurrent": 1,
                "single_connection": True,
                "prefer_expiring": True,
            })
            rc = wb_raccoon.RaccoonPool(d, dict(wb_raccoon.DEFAULTS))
            r_no = wb_raccoon.RaccoonAccount({"uid": "r-no", "access_token": "t1", "expires_at": time.time() + 3600}, rc)
            r_late = wb_raccoon.RaccoonAccount({"uid": "r-late", "access_token": "t2", "expires_at": time.time() + 3600, "credit_expire": int(time.time()) + 86400 * 3, "credit_expire_points": 50}, rc)
            r_soon = wb_raccoon.RaccoonAccount({"uid": "r-soon", "access_token": "t3", "expires_at": time.time() + 3600, "credit_expire": int(time.time()) + 3600, "credit_expire_points": 20}, rc)
            for acc in (r_no, r_late, r_soon):
                acc.models = [{"id": "m1"}]
            rc.accounts = [r_no, r_late, r_soon]
            self.assertEqual(rc.pick("m1").uid, "r-soon")
            r_soon.cool_until = time.time() + 60
            self.assertEqual(rc.pick("m1").uid, "r-late")

    def test_codearts_and_raccoon_slow_mode(self):
        with tempfile.TemporaryDirectory(prefix="wb-slow-prov-") as d:
            wb_settings.set_slow_mode(d, {
                "enabled": True,
                "realms": ["codearts", "raccoon"],
                "max_concurrent": 1,
                "single_connection": True,
            })

            ca = wb_codearts.CodeArtsPool(d, dict(wb_codearts.DEFAULTS))
            c1 = wb_codearts.CodeArtsAccount({"user_id": "c1", "access_token": "t1", "expires_at": time.time() + 3600}, ca)
            c2 = wb_codearts.CodeArtsAccount({"user_id": "c2", "access_token": "t2", "expires_at": time.time() + 3600}, ca)
            c1.models = [{"id": "m1"}]
            c2.models = [{"id": "m1"}]
            c1.max_concurrent = 5
            c2.max_concurrent = 5
            ca.accounts = [c1, c2]

            p1 = ca.pick("m1")
            self.assertEqual(p1.uid, "c1")
            self.assertTrue(ca.acquire(p1))
            # While c1 is busy at cap 1, slow mode returns None (must NOT wake c2)
            self.assertIsNone(ca.pick("m1"))
            self.assertEqual(len(ca.busy_accounts()), 1)
            ca.release(p1)
            # Cooldown c1 -> switches to c2 and stays there
            c1.cool_until = time.time() + 60
            self.assertEqual(ca.pick("m1").uid, "c2")
            c1.cool_until = 0
            self.assertEqual(ca.pick("m1").uid, "c2")

            rc = wb_raccoon.RaccoonPool(d, dict(wb_raccoon.DEFAULTS))
            r1 = wb_raccoon.RaccoonAccount({"uid": "r1", "access_token": "t1", "expires_at": time.time() + 3600}, rc)
            r2 = wb_raccoon.RaccoonAccount({"uid": "r2", "access_token": "t2", "expires_at": time.time() + 3600}, rc)
            r1.models = [{"id": "m1"}]
            r2.models = [{"id": "m1"}]
            r1.max_concurrent = 5
            r2.max_concurrent = 5
            rc.accounts = [r1, r2]

            rp1 = rc.pick("m1")
            self.assertEqual(rp1.uid, "r1")
            self.assertTrue(rc.acquire(rp1))
            self.assertIsNone(rc.pick("m1"))
            self.assertEqual(len(rc.busy_accounts()), 1)
            rc.release(rp1)
            r1.cool_until = time.time() + 60
            self.assertEqual(rc.pick("m1").uid, "r2")
            r1.cool_until = 0
            self.assertEqual(rc.pick("m1").uid, "r2")

    def test_codearts_and_raccoon_slow_mode_honor_locked_model_capability(self):
        with tempfile.TemporaryDirectory(prefix="wb-slow-prov-model-") as d:
            wb_settings.set_slow_mode(d, {
                "enabled": True,
                "realms": ["codearts", "raccoon"],
                "max_concurrent": 1,
                "single_connection": True,
            })

            ca = wb_codearts.CodeArtsPool(d, dict(wb_codearts.DEFAULTS))
            c1 = wb_codearts.CodeArtsAccount(
                {"user_id": "c1", "access_token": "t1",
                 "expires_at": time.time() + 3600}, ca)
            c2 = wb_codearts.CodeArtsAccount(
                {"user_id": "c2", "access_token": "t2",
                 "expires_at": time.time() + 3600}, ca)
            c1.models = [{"id": "m1"}]
            c2.models = [{"id": "m2"}]
            ca.accounts = [c1, c2]

            self.assertEqual(ca.pick("m1").uid, "c1")
            self.assertEqual(ca.pick("m2").uid, "c2")
            self.assertEqual(ca.pick("m2").uid, "c2")
            # A healthy account recovering later must not steal the lock back.
            c1.cool_until = time.time() + 60
            c1.cool_until = 0
            self.assertEqual(ca.pick("m2").uid, "c2")
            # Missing catalogue keeps the permissive fallback used by has_model().
            catalogless_ca = wb_codearts.CodeArtsAccount(
                {"user_id": "ca-empty", "access_token": "t3",
                 "expires_at": time.time() + 3600}, ca)
            self.assertEqual(catalogless_ca.models, [])
            self.assertTrue(catalogless_ca.has_model("m2"))

            rc = wb_raccoon.RaccoonPool(d, dict(wb_raccoon.DEFAULTS))
            r1 = wb_raccoon.RaccoonAccount(
                {"uid": "r1", "access_token": "t1",
                 "expires_at": time.time() + 3600}, rc)
            r2 = wb_raccoon.RaccoonAccount(
                {"uid": "r2", "access_token": "t2",
                 "expires_at": time.time() + 3600}, rc)
            r1.models = [{"id": "m1"}]
            r2.models = [{"id": "m2"}]
            rc.accounts = [r1, r2]

            self.assertEqual(rc.pick("m1").uid, "r1")
            self.assertEqual(rc.pick("m2").uid, "r2")
            self.assertEqual(rc.pick("m2").uid, "r2")
            r1.cool_until = time.time() + 60
            r1.cool_until = 0
            self.assertEqual(rc.pick("m2").uid, "r2")
            catalogless_rc = wb_raccoon.RaccoonAccount(
                {"uid": "raccoon-empty", "access_token": "t3",
                 "expires_at": time.time() + 3600}, rc)
            self.assertEqual(catalogless_rc.models, [])
            self.assertTrue(catalogless_rc.has_model("m2"))

    def test_codearts_and_raccoon_custom_max_concurrent(self):
        with tempfile.TemporaryDirectory(prefix="wb-slow-custom-") as d:
            wb_settings.set_slow_mode(d, {
                "enabled": True,
                "realms": ["codearts", "raccoon"],
                "max_concurrent": 3,
                "single_connection": True,
            })

            ca = wb_codearts.CodeArtsPool(d, dict(wb_codearts.DEFAULTS))
            c1 = wb_codearts.CodeArtsAccount({"user_id": "c1", "access_token": "t1", "expires_at": time.time() + 3600}, ca)
            c2 = wb_codearts.CodeArtsAccount({"user_id": "c2", "access_token": "t2", "expires_at": time.time() + 3600}, ca)
            for acc in (c1, c2):
                acc.models = [{"id": "m1"}]
                acc.max_concurrent = 5
            ca.accounts = [c1, c2]

            for _ in range(3):
                picked = ca.pick("m1")
                self.assertEqual(picked.uid, "c1")
                self.assertTrue(ca.acquire(picked))
            self.assertIsNone(ca.pick("m1"))
            ca.release(c1)
            self.assertEqual(ca.pick("m1").uid, "c1")
            ca.release(c1)
            ca.release(c1)

            rc = wb_raccoon.RaccoonPool(d, dict(wb_raccoon.DEFAULTS))
            r1 = wb_raccoon.RaccoonAccount({"uid": "r1", "access_token": "t1", "expires_at": time.time() + 3600}, rc)
            r2 = wb_raccoon.RaccoonAccount({"uid": "r2", "access_token": "t2", "expires_at": time.time() + 3600}, rc)
            for acc in (r1, r2):
                acc.models = [{"id": "m1"}]
                acc.max_concurrent = 5
            rc.accounts = [r1, r2]

            for _ in range(3):
                picked = rc.pick("m1")
                self.assertEqual(picked.uid, "r1")
                self.assertTrue(rc.acquire(picked))
            self.assertIsNone(rc.pick("m1"))
            rc.release(r1)
            self.assertEqual(rc.pick("m1").uid, "r1")
            rc.release(r1)
            rc.release(r1)


class _SlowModeResponse(object):
    def __init__(self):
        self.closed = 0

    @property
    def fp(self):
        class Sock(object):
            def settimeout(self, _value):
                pass

        class Raw(object):
            _sock = Sock()

        class Fp(object):
            raw = Raw()

        return Fp()

    def close(self):
        self.closed += 1


class _SlowModeAffinity(object):
    def __init__(self):
        self.bindings = {}
        self.binds = []

    def get(self, key):
        return self.bindings.get(key)

    def recent(self, key):
        uid = self.bindings.get(key)
        return [uid] if uid else []

    def bind(self, key, uid):
        if not key or not uid:
            return
        self.bindings[key] = uid
        self.binds.append((key, uid))

    def unbind(self, key):
        self.bindings.pop(key, None)

    def demote(self, key, uid=None):
        if uid is None:
            self.bindings.pop(key, None)
        elif self.bindings.get(key) == uid:
            self.bindings.pop(key, None)


class _SlowModePool(object):
    def __init__(self, accounts):
        self.accounts = list(accounts)
        self.picked = threading.Event()
        self.pick_results = []
        self.pick_calls = []
        self.affinity = _SlowModeAffinity()

    def get(self, uid):
        for account in self.accounts:
            if account.uid == uid:
                return account
        return None

    def count_ready(self, realm=None, model=None, allowed=None, refresh=True):
        return sum(1 for a in self.accounts
                   if a.realm == realm and a.ready(model=model))

    def pick_slow_mode(self, realm=None, exclude=None, model=None, allowed=None,
                       scope=None, prefer_expiring=False, prefer_uid=None):
        excluded = set(exclude or ())
        self.pick_calls.append((realm, excluded, model))
        eligible = [account for account in self.accounts
                    if (account.realm == realm and account.uid not in excluded
                        and (allowed is None or account.uid in allowed)
                        and account.ready(model=model))]
        chosen = None
        if prefer_uid:
            for account in eligible:
                if account.uid == prefer_uid:
                    chosen = account
                    break
        if chosen is None and eligible:
            chosen = eligible[0]
        self.pick_results.append(chosen.uid if chosen is not None else None)
        self.picked.set()
        return chosen

    def list_public(self):
        return []

    def apply_daily_token_limit(self, *args, **kwargs):
        return {}

    def apply_daily_credit_limit(self, *args, **kwargs):
        return {}

    def apply_model_daily_token_limit(self, *args, **kwargs):
        return {}

    def apply_reserve_credits(self, *args, **kwargs):
        return {}

    def apply_remaining_weights(self, weights=None):
        return weights or {}


class SlowModeClassicQueueTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="wb-slow-open-")
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        os.makedirs(os.path.join(self.dir, "accounts"), exist_ok=True)

        saved = {
            "ACCOUNTS_DIR": wb_proxy.ACCOUNTS_DIR,
            "POOL": wb_proxy.POOL,
            "TEXTS": wb_proxy.TEXTS,
            "MEDIAS": wb_proxy.MEDIAS,
            "ACCOUNT_SLOT_WAIT_MAX": wb_proxy.ACCOUNT_SLOT_WAIT_MAX,
            "CHAT_SLOT_WAIT_SECONDS": wb_proxy.CHAT_SLOT_WAIT_SECONDS,
            "urlopen": wb_accounts.urlopen,
            "go_control": wb_go_outbound._control,
        }

        def restore():
            wb_proxy.ACCOUNTS_DIR = saved["ACCOUNTS_DIR"]
            wb_proxy.POOL = saved["POOL"]
            wb_proxy.TEXTS = saved["TEXTS"]
            wb_proxy.MEDIAS = saved["MEDIAS"]
            wb_proxy.ACCOUNT_SLOT_WAIT_MAX = saved["ACCOUNT_SLOT_WAIT_MAX"]
            wb_proxy.CHAT_SLOT_WAIT_SECONDS = saved["CHAT_SLOT_WAIT_SECONDS"]
            wb_accounts.urlopen = saved["urlopen"]
            wb_go_outbound._control = saved["go_control"]
            wb_proxy._ACCOUNT_INFLIGHT.clear()

        self.addCleanup(restore)
        wb_proxy.ACCOUNTS_DIR = self.dir
        wb_proxy._ACCOUNT_INFLIGHT.clear()
        wb_go_outbound._control = None
        wb_settings.set_slow_mode(self.dir, {
            "enabled": True,
            "realms": ["intl"],
            "max_concurrent": 1,
            "single_connection": True,
        })
        wb_settings.set_account_max_concurrent(self.dir, 1)

        self.a1 = wb_accounts.Account({
            "uid": "a1",
            "realm": "intl",
            "accessToken": "tok-a1",
            "expiresAt": time.time() + 3600,
        }, os.path.join(self.dir, "a1.json"))
        self.a2 = wb_accounts.Account({
            "uid": "a2",
            "realm": "intl",
            "accessToken": "tok-a2",
            "expiresAt": time.time() + 3600,
        }, os.path.join(self.dir, "a2.json"))
        self.pool = _SlowModePool([self.a1, self.a2])
        wb_proxy.POOL = self.pool
        wb_proxy.TEXTS = None
        wb_proxy.MEDIAS = None
        self.upstream_calls = []

        def fake_urlopen(req, timeout=30, proxy="", **kwargs):
            self.upstream_calls.append({
                "url": req.full_url,
                "kwargs": dict(kwargs),
            })
            return _SlowModeResponse()

        wb_accounts.urlopen = fake_urlopen

    def _request(self, session_key=None):
        return wb_proxy.open_upstream(
            {"model": "deepseek-v4.1-flash",
             "messages": [{"role": "user", "content": "hi"}]},
            session_key=session_key,
            target_realm="intl")

    def test_slow_mode_spreads_busy_account_to_free_peer(self):
        wb_proxy.ACCOUNT_SLOT_WAIT_MAX = 0.05
        wb_proxy.CHAT_SLOT_WAIT_SECONDS = 1.0
        self.assertTrue(wb_proxy.account_slot_acquire(
            self.a1, limit=1, track_unlimited=True))
        response = None
        try:
            started = time.monotonic()
            response, account, _effort = self._request(session_key="sess-2")
            self.assertLess(time.monotonic() - started, 0.8,
                            "首选账号忙时应立即换号，不该等待")
            self.assertEqual(account.uid, "a2")
            self.assertEqual(response._wb_account_uid, "a2")
            self.assertEqual(len(self.upstream_calls), 1)
            self.assertEqual(self.pool.pick_results, ["a1", "a2"])
            self.assertEqual(self.pool.pick_calls[0][1] & {"a1"}, set())
            self.assertIn("a1", self.pool.pick_calls[1][1])
            self.assertEqual(wb_proxy.account_inflight_snapshot(),
                             {"a1": 1, "a2": 1})
        finally:
            if response is not None:
                response.close()
            wb_proxy.account_slot_release(self.a1)
        self.assertEqual(wb_proxy.account_inflight_snapshot(), {})

    def test_slow_mode_wait_uses_chat_budget_then_reports_pool_busy(self):
        wb_proxy.ACCOUNT_SLOT_WAIT_MAX = 0.03
        wb_proxy.CHAT_SLOT_WAIT_SECONDS = 0.18
        self.assertTrue(wb_proxy.account_slot_acquire(
            self.a1, limit=1, track_unlimited=True))
        self.assertTrue(wb_proxy.account_slot_acquire(
            self.a2, limit=1, track_unlimited=True))
        try:
            started = time.monotonic()
            with self.assertRaises(wb_proxy.RateLimited) as caught:
                self._request()
            elapsed = time.monotonic() - started
            self.assertGreaterEqual(
                elapsed, 0.12,
                "应使用 CHAT_SLOT_WAIT_SECONDS 而非旧等待预算")
            self.assertEqual(caught.exception.error_code, "pool_busy")
            self.assertEqual(caught.exception.wait, 5)
            self.assertEqual(self.upstream_calls, [])
            self.assertEqual(self.pool.pick_results, ["a1", "a2", None])
            self.assertEqual(wb_proxy.account_inflight_snapshot(),
                             {"a1": 1, "a2": 1})
        finally:
            wb_proxy.account_slot_release(self.a1)
            wb_proxy.account_slot_release(self.a2)
        self.assertEqual(wb_proxy.account_inflight_snapshot(), {})

    def test_slow_mode_waits_when_all_accounts_busy_then_takes_freed_slot(self):
        wb_proxy.ACCOUNT_SLOT_WAIT_MAX = 0.05
        wb_proxy.CHAT_SLOT_WAIT_SECONDS = 1.0
        self.assertTrue(wb_proxy.account_slot_acquire(
            self.a1, limit=1, track_unlimited=True))
        self.assertTrue(wb_proxy.account_slot_acquire(
            self.a2, limit=1, track_unlimited=True))
        held = {"a1": True, "a2": True}
        result = {}

        def worker():
            try:
                result["value"] = self._request()
            except BaseException as exc:
                result["error"] = exc

        thread = threading.Thread(target=worker)
        thread.start()
        response = None
        try:
            self.assertTrue(self.pool.picked.wait(1.0))
            time.sleep(0.12)
            self.assertTrue(thread.is_alive(),
                            "所有可用账号都忙时应进入等待而不是直接判忙")
            wb_proxy.account_slot_release(self.a2)
            held["a2"] = False
            thread.join(1.0)
            self.assertFalse(thread.is_alive(),
                             "任一账号释放名额后应立即承接等待中的会话")
            self.assertNotIn("error", result)
            response, account, _effort = result["value"]
            self.assertEqual(account.uid, "a2")
            self.assertEqual(response._wb_account_uid, "a2")
            self.assertEqual(self.pool.pick_results, ["a1", "a2", None])
            self.assertEqual(len(self.upstream_calls), 1)
            self.assertEqual(wb_proxy.account_inflight_snapshot(),
                             {"a1": 1, "a2": 1})
        finally:
            if held["a1"]:
                wb_proxy.account_slot_release(self.a1)
            if held["a2"]:
                wb_proxy.account_slot_release(self.a2)
            if response is not None:
                response.close()
            if thread.is_alive():
                thread.join(2.0)
        self.assertEqual(wb_proxy.account_inflight_snapshot(), {})

    def test_slow_mode_binds_session_and_prefers_affinity_account(self):
        resp1, acct1, _ = self._request(session_key="sess-1")
        self.assertEqual(acct1.uid, "a1")
        self.assertEqual(self.pool.affinity.get("sess-1"), "a1")
        resp1.close()
        held = wb_proxy.account_slot_acquire(
            self.a1, limit=1, track_unlimited=True)
        self.assertTrue(held)
        try:
            # a1 is busy: a second session lands on a2, and the slow pin moves.
            resp2, acct2, _ = self._request(session_key="sess-2")
            self.assertEqual(acct2.uid, "a2")
            self.assertEqual(self.pool.affinity.get("sess-2"), "a2")
            resp2.close()
            # a1 is free again: sess-1 goes back to its own account even
            # though the new-session pin now points at a2.
            wb_proxy.account_slot_release(self.a1)
            held = False
            resp3, acct3, _ = self._request(session_key="sess-1")
            self.assertEqual(acct3.uid, "a1")
            resp3.close()
        finally:
            if held:
                wb_proxy.account_slot_release(self.a1)
        self.assertEqual(wb_proxy.account_inflight_snapshot(), {})


class SlowModeSingleConnectionTests(unittest.TestCase):
    def test_upstream_pool_serializes_single_connection(self):
        active = {"cur": 0, "max": 0}
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                with lock:
                    active["cur"] += 1
                    active["max"] = max(active["max"], active["cur"])
                time.sleep(0.08)
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)
                with lock:
                    active["cur"] -= 1

            def log_message(self, *_args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = "http://127.0.0.1:%d/ping" % srv.server_port
            created_before = wb_upstream_pool._POOL.stats["created"]
            reused_before = wb_upstream_pool._POOL.stats["reused"]
            errs = []

            def worker():
                try:
                    req = urllib.request.Request(
                        url, headers={"Authorization": "Bearer slow-single-test"})
                    with wb_upstream_pool.urlopen(req, timeout=5, single_connection=True) as resp:
                        resp.read()
                except Exception as exc:
                    errs.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(3)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(5)
            self.assertEqual(errs, [])
            self.assertEqual(active["max"], 1)
            self.assertEqual(wb_upstream_pool._POOL.stats["created"] - created_before, 1)
            self.assertGreaterEqual(wb_upstream_pool._POOL.stats["reused"] - reused_before, 2)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
