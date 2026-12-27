"""Per-account device tokens and the opt-in desktop chat compatibility profile."""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))

import wb_accounts
import wb_identity
import wb_settings


def clear_device_token_cache():
    wb_accounts.clear_device_token_cache()


class HeaderSanitizerTests(unittest.TestCase):
    def test_valid_ascii_is_trimmed(self):
        self.assertEqual(
            wb_accounts.sanitize_header_value("  device-token-1 \n"),
            "device-token-1",
        )

    def test_unicode_and_header_injection_become_empty(self):
        for value in ("设备令牌", "abc\nInjected: yes", "abc\rInjected: yes"):
            self.assertEqual(wb_accounts.sanitize_header_value(value), "")

    def test_empty_values_stay_empty(self):
        for value in (None, "", "   "):
            self.assertEqual(wb_accounts.sanitize_header_value(value), "")


def make_account(directory, **extra):
    data = {
        "uid": "uid-device",
        "accessToken": "fixture-token",
        "realm": "cn",
        "product": "workbuddy",
    }
    data.update(extra)
    return wb_accounts.Account(
        data, os.path.join(directory, data["uid"] + ".json")
    )


class AccountDeviceTokenTests(unittest.TestCase):
    def setUp(self):
        clear_device_token_cache()
        self.temp = tempfile.TemporaryDirectory(prefix="device-token-")
        self.directory = self.temp.name

    def tearDown(self):
        clear_device_token_cache()
        self.temp.cleanup()

    def test_account_token_round_trips_but_public_stays_redacted(self):
        account = make_account(self.directory, deviceToken=" account-token ")
        path = account.save(self.directory)
        with open(path, encoding="utf-8") as fh:
            stored = json.load(fh)
        self.assertEqual(stored["deviceToken"], "account-token")

        reloaded = wb_accounts.Account(stored, path)
        self.assertEqual(reloaded.device_token, "account-token")
        public = reloaded.public()
        self.assertTrue(public["hasDeviceToken"])
        self.assertNotIn("deviceToken", public)
        self.assertNotIn("device_token", public)
        self.assertNotIn("account-token", json.dumps(public, ensure_ascii=False))

    def test_export_import_preserves_device_token_only_with_secrets(self):
        account = make_account(self.directory, accessToken="aaa.bbb.ccc", deviceToken="device-fixture")
        exported = wb_accounts.build_export_document([account], include_secrets=True)["accounts"][0]
        self.assertEqual(wb_accounts.normalise_import_row(exported)["deviceToken"], "device-fixture")
        redacted = wb_accounts.build_export_document([account], include_secrets=False)["accounts"][0]
        self.assertNotIn("deviceToken", redacted)

    def test_empty_token_is_removed_from_disk(self):
        account = make_account(
            self.directory, device_token=""
        )
        self.assertEqual(account.device_token, "")
        path = account.save(self.directory)
        with open(path, encoding="utf-8") as fh:
            stored = json.load(fh)
        self.assertNotIn("deviceToken", stored)
        self.assertNotIn("device_token", stored)
        self.assertFalse(wb_accounts.Account(stored, path).public()["hasDeviceToken"])

    def test_device_token_precedence_and_identity_boundaries(self):
        token_file = os.path.join(self.directory, "device-token.txt")
        with open(token_file, "w", encoding="utf-8") as fh:
            fh.write("file-token\n")
        wb_settings.set_upstream_config(
            self.directory,
            {"device_token": "literal-token", "device_token_file": token_file},
        )

        account = make_account(self.directory, deviceToken="account-token")
        # Live non-empty device_token_file takes precedence over account token & literal.
        self.assertEqual(account._device_token(), "file-token")
        self.assertEqual(account.headers()["X-Device-Token"], "file-token")

        with open(token_file, "w", encoding="utf-8") as fh:
            fh.write("")
        wb_accounts.reload_device_token(self.directory)
        self.assertEqual(account._device_token(), "account-token")
        self.assertEqual(account.headers()["X-Device-Token"], "account-token")

        fallback = make_account(self.directory, uid="uid-fallback")
        self.assertEqual(fallback._device_token(), "literal-token")
        with open(token_file, "w", encoding="utf-8") as fh:
            fh.write("file-token\n")
        wb_accounts.reload_device_token(self.directory)
        self.assertEqual(fallback._device_token(), "file-token")

        intl = make_account(
            self.directory,
            uid="uid-intl",
            realm="intl",
            deviceToken="intl-account-token",
        )
        cli = make_account(
            self.directory,
            uid="uid-cli",
            product="cli",
            deviceToken="cli-account-token",
        )
        self.assertNotIn("X-Device-Token", intl.headers())
        # 2.192.0+ official CLI also sends X-Device-Token; CLI is no longer exempt.
        self.assertEqual(cli.headers()["X-Device-Token"], "file-token")

    def test_device_token_file_accepts_sdk_length_tokens(self):
        """#264: 官方 SDK 产出的 v3 令牌 1054-1222 字节，不能被旧 1KB 上限判空。"""
        token_file = os.path.join(self.directory, "device-token.txt")
        wb_settings.set_upstream_config(
            self.directory, {"device_token_file": token_file}
        )
        # 实测长度：Windows 桌面端 1222 字符，Linux/Wine 1054-1066 字符。
        for length in (1054, 1222):
            token = "v3:" + "A" * (length - 3)
            with open(token_file, "w", encoding="utf-8") as fh:
                fh.write(token + "\n")
            wb_accounts.reload_device_token(self.directory)
            status = wb_accounts.device_token_status(self.directory)
            self.assertTrue(status["loaded"])
            self.assertEqual(status["length"], length)
            self.assertEqual(
                wb_accounts.resolve_device_token(self.directory), token
            )
        # 超过上限（> 4096 字节）仍整份判空，不回退到半截内容。
        with open(token_file, "w", encoding="utf-8") as fh:
            fh.write("v3:" + "B" * 5000)
        wb_accounts.reload_device_token(self.directory)
        self.assertEqual(wb_accounts.resolve_device_token(self.directory), "")
        self.assertFalse(
            wb_accounts.device_token_status(self.directory)["loaded"]
        )

    def test_cli_identity_sends_token_for_chat_media_billing_and_refresh(self):
        """CLI 2.192.0+ also sends X-Device-Token; CLI is no longer exempt."""
        token_file = os.path.join(self.directory, "device-token.txt")
        with open(token_file, "w", encoding="utf-8") as fh:
            fh.write("cli-file-token\n")
        wb_settings.set_upstream_config(
            self.directory, {"device_token_file": token_file}
        )
        cli = make_account(
            self.directory,
            uid="uid-cli-promoted",
            product="cli",
            realm="cn",
            refreshToken="refresh-fixture",
        )
        for purpose in ("chat", "media", "billing"):
            headers = cli.headers(purpose=purpose)
            self.assertEqual(headers.get("X-Device-Token"), "cli-file-token", purpose)
            self.assertNotIn("X-Device-Token-Error", headers, purpose)
        with mock.patch.object(
            wb_accounts, "http_json", side_effect=RuntimeError("stop")
        ) as http_call:
            self.assertFalse(cli.refresh())
            self.assertEqual(
                http_call.call_args.kwargs["headers"].get("X-Device-Token"),
                "cli-file-token",
            )
        # Missing token on a CN CLI account: allowed identity, but not ready,
        # and no invented X-Device-Token-Error header.
        wb_settings.set_upstream_config(self.directory, {"device_token_file": ""})
        wb_accounts.clear_device_token_cache()
        missing = make_account(
            self.directory,
            uid="uid-cli-missing",
            product="cli",
            realm="cn",
        )
        headers = missing.headers(purpose="chat")
        self.assertNotIn("X-Device-Token", headers)
        self.assertNotIn("X-Device-Token-Error", headers)
        status = wb_accounts.account_device_token_status(self.directory, missing)
        self.assertTrue(status["allowed"])
        self.assertEqual(status["blocked_reason"], "")
        self.assertFalse(status["ready"])
        self.assertEqual(status["product"], "cli")

    def test_reload_and_status_are_redacted_diagnostics(self):
        token_file = os.path.join(self.directory, "device-token.txt")
        old_token = "device-secret-old-8f2c1e"
        new_token = "device-secret-new-7a4b9d"
        with open(token_file, "w", encoding="utf-8") as fh:
            fh.write(old_token)
        wb_settings.set_upstream_config(
            self.directory, {"device_token_file": token_file}
        )

        with mock.patch.object(wb_accounts.time, "time", return_value=1000.0):
            self.assertEqual(
                wb_accounts.resolve_device_token(self.directory), old_token
            )
            with open(token_file, "w", encoding="utf-8") as fh:
                fh.write(new_token)
            status = wb_accounts.device_token_status(self.directory)
        self.assertEqual(status, {
            "source": "file",
            "mode": "file",
            "configured_file": token_file,
            "loaded": True,
            "ready": True,
            "stale": False,
            "length": len(old_token),
            "token_prefix": old_token[:6] + "...",
            "updated_at": 0,
            "expires_at": 0,
            "pushed_accounts": 0,
            "intl_enabled": False,
            "cached_at": 1000,
        })
        self.assertNotIn(old_token, json.dumps(status))

        with mock.patch.object(wb_accounts.time, "time", return_value=1001.0):
            self.assertEqual(
                wb_accounts.reload_device_token(self.directory), new_token
            )
            status = wb_accounts.device_token_status(self.directory)
        self.assertEqual(status["length"], len(new_token))
        self.assertEqual(status["cached_at"], 1001)
        self.assertNotIn(new_token, json.dumps(status))

        wb_settings.set_upstream_config(
            self.directory,
            {"device_token": "literal-token", "device_token_file": token_file},
        )
        self.assertEqual(
            wb_accounts.device_token_status(self.directory)["source"], "file"
        )
        with open(token_file, "w", encoding="utf-8") as fh:
            fh.write("")
        wb_accounts.reload_device_token(self.directory)
        self.assertEqual(
            wb_accounts.device_token_status(self.directory)["source"], "literal"
        )


class DesktopChatCompatTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="desktop-compat-")
        self.directory = self.temp.name
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        os.environ.pop("WB_DESKTOP_CHAT_COMPAT", None)
        clear_device_token_cache()

    def tearDown(self):
        self.env.stop()
        clear_device_token_cache()
        self.temp.cleanup()

    def assert_compat_headers(self, headers):
        self.assertEqual(headers["X-Agent-Runtime"], "local-agent")
        self.assertEqual(headers["X-Agent-Core"], "agent-cli")
        self.assertEqual(
            headers["baggage"],
            "buddyId=,buddyName=,codebuddy.session_id=%s,"
            "codebuddy.conversation_request_id=%s" % (
                headers["X-Conversation-ID"],
                headers["X-Conversation-Request-ID"],
            ),
        )
        self.assertNotIn("x-stainless-timeout", headers)

    def test_environment_switch_adds_runtime_and_baggage(self):
        account = wb_accounts.Account({
            "uid": "uid-env",
            "accessToken": "fixture-token",
            "realm": "cn",
            "product": "workbuddy",
        })
        os.environ["WB_DESKTOP_CHAT_COMPAT"] = "1"
        self.assert_compat_headers(account.headers())

    def test_persisted_switch_reaches_account_headers(self):
        self.assertFalse(wb_settings.desktop_chat_compat(self.directory))
        self.assertFalse(
            wb_identity.desktop_chat_compat_enabled(self.directory)
        )
        self.assertTrue(
            wb_settings.set_desktop_chat_compat(self.directory, True)
        )
        self.assertTrue(
            wb_identity.desktop_chat_compat_enabled(self.directory)
        )

        account = make_account(self.directory)
        self.assert_compat_headers(account.headers())

        os.environ["WB_DESKTOP_CHAT_COMPAT"] = "0"
        self.assertNotIn("X-Agent-Runtime", account.headers())
        self.assertNotIn("baggage", account.headers())

    def test_refresh_sends_client_trace_and_device_token_headers(self):
        captured = {}

        def fake_http_json(url, data=None, method="GET", headers=None, timeout=30, proxy=None):
            captured["url"] = url
            captured["headers"] = dict(headers or {})
            return {"data": {"accessToken": "new-at", "refreshToken": "new-rt"}}

        account = wb_accounts.Account({
            "uid": "uid-ref",
            "accessToken": "old-at",
            "refreshToken": "old-rt",
            "deviceToken": "dev-tok-123",
            "realm": "cn",
            "product": "workbuddy",
        })
        with mock.patch.object(wb_accounts, "http_json", side_effect=fake_http_json):
            self.assertTrue(account.refresh())
        hdrs = captured["headers"]
        self.assertEqual(hdrs.get("X-Client-Version"), "5.13.2")
        self.assertEqual(hdrs.get("X-Client-Product"), "WorkBuddy")
        self.assertIn(hdrs.get("X-Client-Platform"), ("windows", "macos", "linux"))
        self.assertTrue(hdrs.get("X-Trace-ID"))
        self.assertEqual(hdrs.get("X-B3-TraceId"), hdrs.get("X-Trace-ID"))
        self.assertTrue(hdrs.get("b3"))
        self.assertEqual(hdrs.get("X-Device-Token"), "dev-tok-123")


class ConversationFieldInjectionTests(unittest.TestCase):
    def test_only_last_user_message_is_copied_and_updated(self):
        older_user = {"role": "user", "content": "older"}
        latest_user = {"role": "user", "content": "latest"}
        body = {
            "messages": [
                {"role": "system", "content": "system"},
                older_user,
                {"role": "assistant", "content": "answer"},
                latest_user,
                {"role": "assistant", "content": "trailing"},
            ],
            "stream": True,
        }

        out = wb_identity.inject_conversation_fields(body, " request-id ")
        self.assertIsNot(out, body)
        self.assertIsNot(out["messages"], body["messages"])
        self.assertIs(out["messages"][1], older_user)
        self.assertEqual(older_user, {"role": "user", "content": "older"})
        self.assertEqual(latest_user, {"role": "user", "content": "latest"})
        self.assertNotIn("conversationRequestId", body["messages"][3])
        self.assertEqual(
            out["messages"][3]["conversationRequestId"], "request-id"
        )
        self.assertTrue(out["messages"][3]["startsNewUserRequest"])
        self.assertEqual(out["messages"][3]["agent"], "cli")
        self.assertEqual(
            [message.get("conversationRequestId")
             for message in out["messages"] if isinstance(message, dict)],
            [None, None, None, "request-id", None],
        )

    def test_existing_request_id_is_not_overwritten(self):
        body = {"messages": [{
            "role": "user",
            "content": "latest",
            "conversationRequestId": "existing",
            "agent": "custom",
        }]}
        self.assertIs(
            wb_identity.inject_conversation_fields(body, "new-id"), body
        )
        self.assertEqual(
            body["messages"][0]["conversationRequestId"], "existing"
        )
        self.assertEqual(body["messages"][0]["agent"], "custom")

    def test_invalid_body_or_request_id_is_returned_unchanged(self):
        body = {"messages": [{"role": "user", "content": "latest"}]}
        self.assertIs(wb_identity.inject_conversation_fields(body, "  "), body)
        not_a_body = []
        self.assertIs(
            wb_identity.inject_conversation_fields(not_a_body, "id"),
            not_a_body,
        )
        no_messages = {"stream": True}
        self.assertIs(
            wb_identity.inject_conversation_fields(no_messages, "id"),
            no_messages,
        )
        no_user = {"messages": [{"role": "assistant", "content": "answer"}]}
        self.assertIs(
            wb_identity.inject_conversation_fields(no_user, "id"), no_user
        )


class LoginAndCompatV290Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="v290-devtok-")
        self.directory = self.temp.name
        clear_device_token_cache()

    def tearDown(self):
        clear_device_token_cache()
        self.temp.cleanup()

    def test_login_injects_device_token_and_persists_not_on_account_path(self):
        import io
        token_file = os.path.join(self.directory, "dt.txt")
        with open(token_file, "w", encoding="utf-8") as fh:
            fh.write("v3:live-login-token\n")
        wb_settings.set_upstream_config(self.directory, {"device_token_file": token_file})
        pool = wb_accounts.AccountPool(self.directory)
        calls = []

        def fake_http_json(url, data=None, method="GET", headers=None, timeout=30, retries=1, log=None, proxy=""):
            calls.append((url, dict(headers or {})))
            if "auth/state" in url:
                return {"code": 0, "data": {"state": "st-1", "authUrl": "https://example.invalid/auth"}}
            return {"code": 0, "data": {"accessToken": "at-1", "refreshToken": "rt-1", "domain": "copilot.tencent.com"}}

        acct_calls = []

        class FakeResp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *args): return False

        def fake_urlopen(req, timeout=15):
            acct_calls.append((req.full_url, dict(req.header_items())))
            return FakeResp(b'{"code":0,"data":{"nickname":"demo"}}')

        with mock.patch.object(wb_accounts, "http_json", side_effect=fake_http_json), \
                mock.patch.object(wb_accounts.urllib.request, "urlopen", side_effect=fake_urlopen), \
                mock.patch.object(wb_accounts, "jwt_uid", return_value="u-login-1"), \
                mock.patch.object(wb_accounts.Account, "checkin"):
            started = pool._start_login("cn", "CLI", "", "", False)
            self.assertEqual(started["state"], "st-1")
            res = pool.poll_login("st-1")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(calls[0][1].get("X-Device-Token"), "v3:live-login-token")
        self.assertEqual(calls[1][1].get("X-Device-Token"), "v3:live-login-token")
        self.assertEqual(len(acct_calls), 1)
        acct_hdrs_lower = {k.lower(): v for k, v in acct_calls[0][1].items()}
        self.assertNotIn("x-device-token", acct_hdrs_lower)
        saved = pool.get("u-login-1")
        self.assertIsNotNone(saved)
        self.assertEqual(saved.device_token, "v3:live-login-token")

    def test_desktop_compat_bearer_userinfo_and_api_key(self):
        import base64
        with mock.patch.dict(os.environ, {"WB_DESKTOP_CHAT_COMPAT": "1"}, clear=False):
            hdrs = wb_identity.build_identity_headers(
                "workbuddy", "cn", "uid-abc", "oauth-token", enterprise_id="ent-9"
            )
            self.assertEqual(hdrs["X-Auth-Method"], "bearer")
            decoded = json.loads(base64.b64decode(hdrs["X-Userinfo"]).decode("utf-8"))
            self.assertEqual(decoded, {"uin": "uid-abc", "owner_uin": "ent-9", "token_source": "bearer"})
            api_hdrs = wb_identity.build_identity_headers("workbuddy", "cn", "uid-k", "ck_key.sec")
            self.assertEqual(api_hdrs["X-Auth-Method"], "api_key")
            self.assertNotIn("X-Userinfo", api_hdrs)

    def test_python_abnormal_finish_reasons_recorded_as_upstream_aborted(self):
        import types
        import wb_classic_chat

        for reason in ("abort", "aborted", "network_error"):
            errors = []
            usages = []
            fake_app = types.SimpleNamespace(
                ACCOUNTS_DIR=self.directory,
                CHAT_PATH="/v2/chat/completions",
                StreamRequestError=RuntimeError,
                aggregate_stream=lambda u, m, cb: {
                    "id": "r1",
                    "model": m,
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": reason}],
                    "usage": {"total_tokens": 5},
                },
                client_facing_model=lambda h, m: m,
                record_error=lambda *a, **kw: errors.append((a, kw)),
                record_upstream_usage=lambda *a, **kw: usages.append((a, kw)),
            )
            wb_classic_chat.initialize(fake_app)

            class FakeHandler(wb_classic_chat.ChatRoutes):
                def __init__(self):
                    self.replies = []
                def _key_id(self): return "k1"
                def _json(self, code, body): self.replies.append((code, body))

            class FakeUpstream:
                _wb_billed_model = "deepseek-v4.1-flash"
                def close(self): pass

            acc = types.SimpleNamespace(uid="u1", proxy="", chat_base_url=lambda: "https://example.invalid")
            handler = FakeHandler()
            with mock.patch.object(wb_settings, "egress_backoff_enabled", return_value=False):
                handler._chat_nonstream_response(FakeUpstream(), "deepseek-v4.1-flash", "fp", acc, 100.0, realm="cn")
            self.assertEqual(len(handler.replies), 1)
            self.assertEqual(handler.replies[0][0], 200)
            self.assertEqual(len(usages), 0)
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0][1].get("outcome"), "upstream_aborted")


class DeviceTokenV291Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="v291-devtok-")
        self.directory = self.temp.name
        clear_device_token_cache()

    def tearDown(self):
        clear_device_token_cache()
        self.temp.cleanup()

    def test_visible_ascii_and_invalid_uid_validation(self):
        self.assertTrue(wb_accounts.valid_device_token("v3:abc#0#def"))
        self.assertFalse(wb_accounts.valid_device_token(""))
        self.assertFalse(wb_accounts.valid_device_token("v3:bad token"))
        self.assertFalse(wb_accounts.valid_device_token("v3:bad\ntoken"))
        self.assertFalse(wb_accounts.valid_device_token("v3:中文"))
        self.assertEqual(wb_accounts.sanitize_device_token_uid("uid_1-abc"), "uid_1-abc")
        self.assertEqual(wb_accounts.sanitize_device_token_uid("../escape"), "")
        self.assertEqual(wb_accounts.sanitize_device_token_uid("a/b"), "")

        tok_file = os.path.join(self.directory, "bad.txt")
        with open(tok_file, "w", encoding="utf-8") as fh:
            fh.write("v3:contains space\n")
        wb_settings.set_upstream_config(self.directory, {"device_token_file": tok_file})
        self.assertEqual(wb_accounts.resolve_device_token(self.directory), "")

    def test_directory_mode_strict_isolation_and_login_default(self):
        tok_dir = os.path.join(self.directory, "tokens")
        os.makedirs(tok_dir)
        with open(os.path.join(tok_dir, "default.txt"), "w", encoding="utf-8") as fh:
            fh.write("v3:default-login\n")
        with open(os.path.join(tok_dir, "u1.txt"), "w", encoding="utf-8") as fh:
            fh.write("v3:u1-token\n")
        with open(os.path.join(tok_dir, "u2"), "w", encoding="utf-8") as fh:
            fh.write("v3:u2-noext\n")
        wb_settings.set_upstream_config(
            self.directory,
            {"device_token_file": tok_dir, "device_token": "v3:global-literal"},
        )
        wb_accounts.set_pushed_device_token(self.directory, "v3:global-push")

        self.assertEqual(wb_accounts.resolve_device_token(self.directory, uid="u1"), "v3:u1-token")
        self.assertEqual(wb_accounts.resolve_device_token(self.directory, uid="u2"), "v3:u2-noext")
        # Missing account in directory mode MUST NOT fall back to global push/literal/default.
        self.assertEqual(
            wb_accounts.resolve_device_token(self.directory, uid="u-missing", account_token="v3:acct"),
            "",
        )
        # Empty UID (OAuth login) reads default.txt.
        self.assertEqual(wb_accounts.resolve_device_token(self.directory, uid=""), "v3:default-login")
        st = wb_accounts.device_token_status(self.directory)
        self.assertEqual(st["mode"], "directory")
        self.assertTrue(st["ready"])

    def test_five_layer_precedence_ttl_and_remove_cleanup(self):
        wb_settings.set_upstream_config(self.directory, {"device_token": "v3:literal"})
        # Per-UID push without global push suppresses global literal fallback for other UIDs.
        wb_accounts.set_pushed_device_token(self.directory, "v3:push-u1", uid="u1", ttl_seconds=60)
        self.assertEqual(wb_accounts.resolve_device_token(self.directory, uid="u1"), "v3:push-u1")
        self.assertEqual(wb_accounts.resolve_device_token(self.directory, uid="u2"), "")
        self.assertEqual(
            wb_accounts.resolve_device_token(self.directory, uid="u2", account_token="v3:acct-u2"),
            "v3:acct-u2",
        )
        # Global push applies to u2 (when no file/dir overrides).
        wb_accounts.set_pushed_device_token(self.directory, "v3:push-global", ttl_seconds=10)
        self.assertEqual(wb_accounts.resolve_device_token(self.directory, uid="u2"), "v3:push-global")
        # Expiry drops pushed global and falls back to literal.
        import time
        with mock.patch.object(wb_accounts.time, "time", return_value=time.time() + 120):
            wb_accounts.clear_device_token_cache()
            self.assertEqual(wb_accounts.resolve_device_token(self.directory, uid="u2"), "v3:literal")
        # Deleting an account clears its pushed token.
        pool = wb_accounts.AccountPool(self.directory)
        acct = wb_accounts.Account({"uid": "u1", "accessToken": "tok-u1", "realm": "cn"})
        pool.add(acct)
        self.assertTrue(pool.remove("u1"))
        self.assertEqual(wb_accounts.device_token_status(self.directory)["pushed_accounts"], 0)
        # Clear all
        wb_accounts.set_pushed_device_token(self.directory, "v3:push-x", uid="ux")
        wb_accounts.set_pushed_device_token(self.directory, "v3:push-g")
        wb_accounts.clear_pushed_device_token(self.directory, clear_all=True)
        self.assertEqual(wb_accounts.device_token_status(self.directory)["pushed_accounts"], 0)
        self.assertEqual(wb_accounts.device_token_status(self.directory)["source"], "literal")

    def test_backup_skips_pushed_device_token_state(self):
        import wb_data_backup
        self.assertTrue(wb_data_backup._skip("accounts", (".wb-device-tokens.state",)))

    def test_http_push_api_auth_and_limits(self):
        import io
        import types
        import wb_http_auth
        import wb_http_dispatch
        import wb_management_http
        import wb_management_settings
        import wb_management_storage

        wb_settings.save(self.directory, {"api_key": "push-secret-key"})
        fake_app = types.SimpleNamespace(
            ACCOUNTS_DIR=self.directory,
            USAGE_DIR=self.directory,
            MCP_PATH="/mcp",
            PANEL=types.SimpleNamespace(valid=lambda tok: tok == "panel-ok"),
            identify_key=lambda k: None,
            auth_required=lambda: True,
            cors_origin_allowed=lambda p: False,
            _ip_blacklist_networks=lambda: [],
            log=lambda *a, **kw: None,
            _panel_device_token_status=wb_management_storage._panel_device_token_status,
        )
        wb_management_storage.initialize(fake_app)
        wb_http_auth.initialize(fake_app)
        wb_http_dispatch.initialize(fake_app)
        wb_management_http.initialize(fake_app)

        class FakeHandler(wb_http_dispatch.GatewayDispatch,
                          wb_management_http.ManagementRoutes,
                          wb_http_auth.RequestAuth):
            def __init__(self, method, path, headers=None, body=b""):
                self.command = method
                self.path = path
                self.headers = dict(headers or {})
                self.rfile = io.BytesIO(body)
                self.server = types.SimpleNamespace(managed_panel=True)
                self.reply = None
                self.client_address = ("127.0.0.1", 12345)
            def _apply_pinned_route(self): return True
            def _json(self, code, data): self.reply = (code, data)
            def _error(self, code, msg, kind=""): self.reply = (code, {"error": msg, "kind": kind})

        # Unauthenticated PUT rejected (401)
        h = FakeHandler("PUT", "/settings/device-token", {"Content-Length": "20"}, b'{"token":"v3:hello"}')
        h.do_PUT()
        self.assertEqual(h.reply[0], 401)

        # Bearer API key from settings.json works even with managed_panel=True
        body = json.dumps({"token": "v3:from-api", "ttl_seconds": 600}).encode("utf-8")
        h = FakeHandler("PUT", "/settings/device-token/accounts/acct-1", {
            "Authorization": "Bearer push-secret-key",
            "Content-Length": str(len(body)),
        }, body)
        h.do_PUT()
        self.assertEqual(h.reply[0], 200)
        self.assertEqual(h.reply[1]["device_token_status"]["pushed_accounts"], 1)

        # GET redacted status with Bearer API key
        h = FakeHandler("GET", "/settings/device-token", {"Authorization": "Bearer push-secret-key"})
        h.do_GET()
        self.assertEqual(h.reply[0], 200)
        self.assertNotIn("v3:from-api", json.dumps(h.reply[1]))

        # Oversized body (> 16 KiB) rejected (400)
        big = b'{"token":"' + b"x" * (17 * 1024) + b'"}'
        h = FakeHandler("PUT", "/settings/device-token", {
            "Authorization": "Bearer push-secret-key",
            "Content-Length": str(len(big)),
        }, big)
        h.do_PUT()
        self.assertEqual(h.reply[0], 400)

        # DELETE single account clears pushed_accounts back to 0
        h = FakeHandler("DELETE", "/settings/device-token/accounts/acct-1", {
            "Authorization": "Bearer push-secret-key",
        })
        h.do_DELETE()
        self.assertEqual(h.reply[0], 200)
        self.assertEqual(h.reply[1]["device_token_status"]["pushed_accounts"], 0)

    def test_account_device_token_status_and_get_route(self):
        import io
        import types
        import wb_http_auth
        import wb_http_dispatch
        import wb_management_http
        import wb_management_storage

        acct_cn = wb_accounts.Account({
            "uid": "u-cn-1", "accessToken": "tok-1", "realm": "cn", "product": "workbuddy",
            "deviceToken": "v3:saved-secret-token",
        })
        acct_cli = wb_accounts.Account({
            "uid": "u-cli-1", "accessToken": "tok-2", "realm": "cn", "product": "cli",
        })
        acct_intl = wb_accounts.Account({
            "uid": "u-intl-1", "accessToken": "tok-3", "realm": "intl", "product": "workbuddy",
        })

        # CLI 2.192.0+ uses the same five-layer resolver and CN/Intl boundaries.
        st_cli = wb_accounts.account_device_token_status(self.directory, acct_cli)
        self.assertTrue(st_cli["allowed"])
        self.assertEqual(st_cli["blocked_reason"], "")
        self.assertFalse(st_cli["ready"])
        acct_cli_token = wb_accounts.Account({
            "uid": "u-cli-2", "accessToken": "tok-4", "realm": "cn", "product": "cli",
            "deviceToken": "v3:cli-secret-token",
        })
        st_cli_token = wb_accounts.account_device_token_status(self.directory, acct_cli_token)
        self.assertTrue(st_cli_token["allowed"])
        self.assertTrue(st_cli_token["ready"])
        self.assertEqual(st_cli_token["effective_source"], "account_saved")
        self.assertNotIn("v3:cli-secret-token", json.dumps(st_cli_token))

        # Intl default off
        st_intl = wb_accounts.account_device_token_status(self.directory, acct_intl)
        self.assertFalse(st_intl["allowed"])
        self.assertEqual(st_intl["blocked_reason"], "intl_disabled")
        self.assertFalse(st_intl["ready"])

        # Account saved fallback
        st_saved = wb_accounts.account_device_token_status(self.directory, acct_cn)
        self.assertTrue(st_saved["ready"])
        self.assertEqual(st_saved["effective_source"], "account_saved")
        self.assertNotIn("v3:saved-secret-token", json.dumps(st_saved))

        # Per-UID push beats everything
        wb_accounts.set_pushed_device_token(self.directory, "v3:per-uid-push-secret", uid="u-cn-1", ttl_seconds=600)
        st_push = wb_accounts.account_device_token_status(self.directory, acct_cn)
        self.assertEqual(st_push["effective_source"], "account_push")
        self.assertTrue(st_push["has_account_push"])
        self.assertNotIn("v3:per-uid-push-secret", json.dumps(st_push))

        # Directory strict no-fallback
        wb_accounts.clear_pushed_device_token(self.directory, clear_all=True)
        tok_dir = os.path.join(self.directory, "dt-dir")
        os.makedirs(tok_dir)
        wb_settings.set_upstream_config(self.directory, {"device_token_file": tok_dir})
        st_dir_miss = wb_accounts.account_device_token_status(self.directory, acct_cn)
        self.assertEqual(st_dir_miss["effective_source"], "directory")
        self.assertFalse(st_dir_miss["ready"])
        self.assertIn("不回退", st_dir_miss["hint"])

        # GET /settings/device-token/accounts/<uid> route
        pool = types.SimpleNamespace(get=lambda u: acct_cn if u == "u-cn-1" else None)
        wb_settings.set_api_key(self.directory, "diag-key")
        fake_app = types.SimpleNamespace(
            ACCOUNTS_DIR=self.directory,
            USAGE_DIR=self.directory,
            MCP_PATH="/mcp",
            POOL=pool,
            PANEL=types.SimpleNamespace(valid=lambda tok: tok == "panel-ok"),
            identify_key=lambda k: None,
            auth_required=lambda: True,
            cors_origin_allowed=lambda p: False,
            _ip_blacklist_networks=lambda: [],
            log=lambda *a, **kw: None,
            _panel_device_token_status=wb_management_storage._panel_device_token_status,
        )
        wb_management_storage.initialize(fake_app)
        wb_http_auth.initialize(fake_app)
        wb_http_dispatch.initialize(fake_app)
        wb_management_http.initialize(fake_app)

        class FakeHandler(wb_http_dispatch.GatewayDispatch,
                          wb_management_http.ManagementRoutes,
                          wb_http_auth.RequestAuth):
            def __init__(self, path, headers=None):
                self.command = "GET"
                self.path = path
                self.headers = dict(headers or {})
                self.rfile = io.BytesIO(b"")
                self.server = types.SimpleNamespace(managed_panel=True)
                self.reply = None
                self.client_address = ("127.0.0.1", 12345)
            def _apply_pinned_route(self): return True
            def _json(self, code, data): self.reply = (code, data)
            def _error(self, code, msg, kind=""): self.reply = (code, {"error": msg, "kind": kind})

        # 401 unauthenticated
        h = FakeHandler("/settings/device-token/accounts/u-cn-1")
        h.do_GET()
        self.assertEqual(h.reply[0], 401)
        # 404 missing account
        h = FakeHandler("/settings/device-token/accounts/nope", {"Authorization": "Bearer diag-key"})
        h.do_GET()
        self.assertEqual(h.reply[0], 404)
        # 200 redacted status
        h = FakeHandler("/settings/device-token/accounts/u-cn-1", {"Authorization": "Bearer diag-key"})
        h.do_GET()
        self.assertEqual(h.reply[0], 200)
        self.assertEqual(h.reply[1]["uid"], "u-cn-1")
        self.assertEqual(h.reply[1]["effective_source"], "directory")
        self.assertNotIn("v3:saved-secret-token", json.dumps(h.reply[1]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
