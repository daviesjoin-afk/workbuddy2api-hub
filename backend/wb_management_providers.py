"""CodeArts and Raccoon panel operations and OAuth callbacks.

The proxy supplies live application state explicitly; this module never imports the launcher.
"""

import wb_codearts
import wb_raccoon
import wb_time


def _parse_uids(payload):
    """Parse an optional bulk-scope ``uids`` field.

    Omitted (or not present) means the whole pool (None); a present field
    must be a non-empty JSON list of uid strings.  Invalid or empty explicit
    lists must never silently fall back to operating on every account.
    """
    if "uids" not in payload:
        return None
    raw = payload.get("uids")
    if not isinstance(raw, list):
        raise ValueError("uids must be a list")
    uids = []
    for item in raw:
        text = str(item).strip() if isinstance(item, (str, int, float)) else ""
        if text and text not in uids:
            uids.append(text)
    if not uids:
        raise ValueError("uids must be a non-empty list")
    return uids


def get_codearts_oauth_callback(app, handler, query):
    cfg = wb_codearts.load_config(app.ACCOUNTS_DIR)
    try:
        status, html = wb_codearts.oauth_callback_get(cfg, query)
    except Exception as exc:
        status, html = 400, "<h3>登录失败：%s</h3>" % exc
    if status in (301, 302, 303, 307, 308):
        # portal 的登录链路要求这次回调真的 3xx 跳回 redirect。用
        # 200 + meta refresh 会把链路停在半路，第二次带 code 的回调
        # 就不会来了——用户只能手工拼 URL 才能登录。
        handler.send_response(status)
        handler.send_header("Location", html)
        handler.send_header("Content-Length", "0")
        handler.send_header("Connection", "close")
        handler.end_headers()
        return
    raw = ("<!doctype html><meta charset=\"utf-8\"><body style=\"font-family:sans-serif;"
           "padding:32px;line-height:1.7\">" + html + "</body>").encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.write(raw)


def get_codearts_overview(app, handler):
    cfg = wb_codearts.load_config(app.ACCOUNTS_DIR)
    if not wb_codearts.configured_config(cfg):
        return handler._error(
            503, "CodeArts 出口未启用：请到设置页填写 Base URL 和 API Key。",
            "invalid_request_error")
    try:
        data = wb_codearts.overview(cfg)
    except wb_codearts.CodeArtsError as exc:
        return handler._error(502, str(exc), "invalid_request_error")
    out = dict(data)
    health = wb_codearts.health(cfg)
    out["online"] = health["ok"]
    out["health"] = health
    out["base_url"] = wb_codearts.SNAP_HOST
    return handler._json(200, out)


def get_codearts_accounts(app, handler):
    cfg = wb_codearts.load_config(app.ACCOUNTS_DIR)
    if not wb_codearts.configured_config(cfg):
        return handler._error(
            503, "CodeArts 出口未启用：请到设置页填写 Base URL 和 API Key。",
            "invalid_request_error")
    try:
        data = wb_codearts.overview(cfg)
    except wb_codearts.CodeArtsError as exc:
        return handler._error(502, str(exc), "invalid_request_error")
    return handler._json(200, {
        "provider": "codearts",
        "accounts": data.get("accounts") or [],
        "stats": data.get("stats") or {},
        "models": data.get("models") or [],
        "base_url": wb_codearts.SNAP_HOST,
    })


def _other_pool_slot_counts(app, exclude_pool=""):
    counts = {}
    if exclude_pool != "workbuddy" and getattr(app, "POOL", None) is not None:
        try:
            pool = app.POOL
            slot_ids = set()
            with pool._lock:
                for a in pool.accounts:
                    if a.proxy_slot:
                        slot_ids.add(str(a.proxy_slot).strip())
                if isinstance(getattr(pool, "logins", None), dict):
                    for info in pool.logins.values():
                        if isinstance(info, dict) and info.get("proxy_slot"):
                            slot_ids.add(str(info["proxy_slot"]).strip())
                for sid in slot_ids:
                    if not sid:
                        continue
                    if hasattr(pool, "_slot_used_locked"):
                        c = pool._slot_used_locked(sid)
                    else:
                        c = sum(1 for a in pool.accounts if a.proxy_slot == sid and a.enabled)
                    if c > 0:
                        counts[sid] = counts.get(sid, 0) + c
        except Exception:
            pass
    if exclude_pool != "codearts":
        try:
            for a in wb_codearts.pool_for(app.ACCOUNTS_DIR).accounts:
                sid = str(a.proxy_slot or "").strip()
                if sid and not a.disabled:
                    counts[sid] = counts.get(sid, 0) + 1
        except Exception:
            pass
    if exclude_pool != "raccoon":
        try:
            for a in wb_raccoon.pool_for(app.ACCOUNTS_DIR, trigger_auto=False).accounts:
                sid = str(a.proxy_slot or "").strip()
                if sid and not a.disabled:
                    counts[sid] = counts.get(sid, 0) + 1
        except Exception:
            pass
    return counts


def codearts_admin_error(handler, exc):
    # CodeArtsNotFound is also raised by OAuth session lookup and by a 404 from
    # the Huawei token endpoint. It is not evidence that the local delete API
    # is missing; preserve the real reason instead of the old misleading 409.
    if isinstance(exc, wb_codearts.CodeArtsSlotFullError):
        return handler._error(409, str(exc), "proxy_slot_full")
    if isinstance(exc, wb_codearts.CodeArtsNotFound):
        return handler._error(404, str(exc), "invalid_request_error")
    if isinstance(exc, wb_codearts.CodeArtsBadRequest):
        return handler._error(400, str(exc), "invalid_request_error")
    return handler._error(502, str(exc), "invalid_request_error")


def codearts(app, handler, path, payload):
    """`/codearts/*` 管理代理：只接受面板会话。"""
    if not handler._panel_ok():
        return handler._error(401, "panel password required",
                           "invalid_request_error")
    if not isinstance(payload, dict):
        return handler._error(400, "expected a JSON object",
                           "invalid_request_error")
    cfg = wb_codearts.load_config(app.ACCOUNTS_DIR)
    if not wb_codearts.configured_config(cfg):
        return handler._error(
            503, "CodeArts 出口未启用：请到设置页填写 Base URL 和 API Key。",
            "invalid_request_error")
    uid = str(payload.get("uid") or "").strip()
    try:
        if path == "/codearts/test":
            health = wb_codearts.health(cfg, force=True)
            if not health.get("ok"):
                return handler._json(502, {"ok": False, "health": health})
            data = wb_codearts.overview(cfg, force=True)
            return handler._json(200, {
                "ok": True, "health": health,
                "stats": data.get("stats") or {},
                "models": len(data.get("models") or []),
            })
        if path == "/codearts/accounts/oauth/start":
            try:
                port = int(app.Handler._public_address(handler)[1])
            except Exception:
                port = 8788
            return handler._json(200, wb_codearts.oauth_start(cfg, port))
        if path == "/codearts/accounts/oauth/poll":
            return handler._json(200, wb_codearts.oauth_poll(
                cfg, payload.get("session_id")))
        if path == "/codearts/accounts/oauth/callback":
            return handler._json(200, wb_codearts.oauth_callback(
                cfg, payload.get("session_id"),
                payload.get("callback_url")))
        if path == "/codearts/keepalive":
            result = wb_codearts.keepalive(cfg)
            wb_codearts.invalidate_overview()
            return handler._json(200, result)
        if path == "/codearts/models/refresh":
            return handler._json(200, wb_codearts.refresh_models(cfg))
        if path == "/codearts/credits/refresh":
            return handler._json(200, wb_codearts.refresh_credits(cfg))
        if path == "/codearts/accounts/checkin":
            # uid 可空：空 = 全员签到（支持可选 uids 范围）。
            try:
                uids = _parse_uids(payload)
            except ValueError as exc:
                return handler._error(400, str(exc), "invalid_request_error")
            result = wb_codearts.checkin(cfg, uid, uids=uids)
            wb_codearts.invalidate_overview()
            return handler._json(200, result)
        if not uid:
            return handler._error(400, "uid required", "invalid_request_error")
        if path == "/codearts/accounts/credits":
            # 明细积分：套餐有效期 + 积分构成 + 活动积分到期（只读）。
            return handler._json(200, wb_codearts.credit_detail(cfg, uid))
        if path == "/codearts/accounts/proxy":
            slot_id = str(payload.get("slot_id") or "").strip()
            extra = _other_pool_slot_counts(app, "codearts").get(slot_id, 0) if slot_id else 0
            result = (wb_codearts.set_proxy_slot(cfg, uid, payload.get("slot_id"), extra_bound=extra)
                      if extra > 0 else wb_codearts.set_proxy_slot(cfg, uid, payload.get("slot_id")))
        elif path == "/codearts/accounts/note":
            result = wb_codearts.set_note(cfg, uid, payload.get("note"))
        elif path == "/codearts/accounts/tasks":
            result = wb_codearts.set_tasks_enabled(
                cfg, uid, payload.get("enabled", True))
        elif path == "/codearts/accounts/test":
            result = wb_codearts.test_account(cfg, uid)
        elif path == "/codearts/accounts/enable":
            acct = wb_codearts.pool_for(app.ACCOUNTS_DIR).get(uid)
            slot_id = str(acct.proxy_slot or "").strip() if acct is not None else ""
            extra = _other_pool_slot_counts(app, "codearts").get(slot_id, 0) if slot_id else 0
            result = (wb_codearts.enable(cfg, uid, extra_bound=extra)
                      if extra > 0 else wb_codearts.enable(cfg, uid))
        elif path == "/codearts/accounts/disable":
            result = wb_codearts.disable(cfg, uid, payload.get("reason") or "")
        elif path == "/codearts/accounts/delete":
            result = wb_codearts.remove(cfg, uid)
        elif path == "/codearts/accounts/clear-cooldown":
            result = wb_codearts.clear_cooldown(cfg, uid)
        else:
            return handler._error(404, "unknown codearts endpoint",
                               "invalid_request_error")
        wb_codearts.invalidate_overview()
        return handler._json(200, result)
    except wb_codearts.CodeArtsError as exc:
        return handler._codearts_admin_error(exc)


def get_raccoon_oauth_callback(app, handler, query):
    cfg = wb_raccoon.load_config(app.ACCOUNTS_DIR)
    try:
        status, html = wb_raccoon.oauth_callback_get(cfg, query)
    except Exception as exc:
        status, html = 400, "<h3>登录失败：%s</h3>" % exc
    raw = ("<!doctype html><meta charset=\"utf-8\"><body style=\"font-family:sans-serif;"
           "padding:32px;line-height:1.7\">" + html + "</body>").encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.write(raw)


def get_raccoon_overview(app, handler):
    cfg = wb_raccoon.load_config(app.ACCOUNTS_DIR)
    if not wb_raccoon.configured_config(cfg):
        return handler._error(
            503, "小浣熊出口未启用：请到设置页打开「启用小浣熊出口」。",
            "invalid_request_error")
    try:
        data = wb_raccoon.overview(cfg)
    except wb_raccoon.RaccoonError as exc:
        return handler._error(502, str(exc), "invalid_request_error")
    out = dict(data)
    health = wb_raccoon.health(cfg)
    out["online"] = health["ok"]
    out["health"] = health
    out["base_url"] = wb_raccoon.ORIGIN
    return handler._json(200, out)


def get_raccoon_accounts(app, handler):
    cfg = wb_raccoon.load_config(app.ACCOUNTS_DIR)
    if not wb_raccoon.configured_config(cfg):
        return handler._error(
            503, "小浣熊出口未启用：请到设置页打开「启用小浣熊出口」。",
            "invalid_request_error")
    try:
        data = wb_raccoon.overview(cfg)
    except wb_raccoon.RaccoonError as exc:
        return handler._error(502, str(exc), "invalid_request_error")
    return handler._json(200, {
        "provider": "raccoon",
        "accounts": data.get("accounts") or [],
        "stats": data.get("stats") or {},
        "models": data.get("models") or [],
        "base_url": wb_raccoon.ORIGIN,
    })


def get_raccoon_desktop_scan(app, handler):
    cfg = wb_raccoon.load_config(app.ACCOUNTS_DIR)
    return handler._json(200, wb_raccoon.desktop_scan(cfg))


def get_raccoon_accounts_export(app, handler, query):
    if not handler._authorized():
        return
    cfg = wb_raccoon.load_config(app.ACCOUNTS_DIR)
    uids = []
    for raw in query.get("uid") or []:
        uids.extend(part.strip() for part in str(raw).split(",") if part.strip())
    doc = wb_raccoon.export_accounts(cfg, uids=uids or None)
    if uids and doc.get("count", 0) == 0:
        return handler._error(404, "no matching raccoon account", "invalid_request_error")
    if (query.get("download") or ["0"])[0] in ("1", "true", "yes"):
        stamp = wb_time.strftime("%Y%m%d-%H%M%S", wb_time.localtime())
        return handler._download("raccoon-accounts-%s.json" % stamp, doc)
    return handler._json(200, doc)


def raccoon_admin_error(handler, exc):
    if isinstance(exc, wb_raccoon.RaccoonSlotFullError):
        return handler._error(409, str(exc), "proxy_slot_full")
    if isinstance(exc, wb_raccoon.RaccoonNotFound):
        return handler._error(404, str(exc), "invalid_request_error")
    if isinstance(exc, wb_raccoon.RaccoonBadRequest):
        return handler._error(400, str(exc), "invalid_request_error")
    if isinstance(exc, wb_raccoon.RaccoonAuthError):
        # HTTP 401 is reserved for panel auth; returning 401 for an upstream
        # Raccoon token failure would make postJSON() call panelSessionLost().
        return handler._error(502, str(exc), "invalid_request_error")
    return handler._error(502, str(exc), "invalid_request_error")


def raccoon(app, handler, path, payload):
    """`/raccoon/*` 管理代理：只接受面板会话。"""
    if not handler._panel_ok():
        return handler._error(401, "panel password required",
                           "invalid_request_error")
    if not isinstance(payload, dict):
        return handler._error(400, "expected a JSON object",
                           "invalid_request_error")
    cfg = wb_raccoon.load_config(app.ACCOUNTS_DIR)
    uid = str(payload.get("uid") or "").strip()
    try:
        if path == "/raccoon/test":
            health = wb_raccoon.health(cfg, force=True)
            data = wb_raccoon.overview(cfg, force=True)
            return handler._json(200, {
                "ok": True,
                "health": health,
                "stats": data.get("stats") or {},
                "models": len(data.get("models") or []),
            })
        if path == "/raccoon/desktop/import":
            return handler._json(200, wb_raccoon.desktop_import(
                cfg, payload.get("paths")))
        if path == "/raccoon/accounts/import":
            return handler._json(200, wb_raccoon.import_credentials(
                cfg, payload))
        if not wb_raccoon.configured_config(cfg):
            return handler._error(
                503, "小浣熊出口未启用：请到设置页打开「启用小浣熊出口」。",
                "invalid_request_error")
        if path == "/raccoon/accounts/oauth/start":
            try:
                port = int(app.Handler._public_address(handler)[1])
            except Exception:
                port = 8788
            return handler._json(200, wb_raccoon.oauth_start(cfg, port))
        if path == "/raccoon/accounts/oauth/poll":
            return handler._json(200, wb_raccoon.oauth_poll(
                cfg, payload.get("session_id")))
        if path == "/raccoon/accounts/oauth/callback":
            return handler._json(200, wb_raccoon.oauth_callback(
                cfg, payload.get("session_id"),
                payload.get("callback_url")))
        try:
            uids = _parse_uids(payload)
        except ValueError as exc:
            return handler._error(400, str(exc), "invalid_request_error")
        if path == "/raccoon/keepalive":
            return handler._json(200, wb_raccoon.keepalive(cfg, uids=uids))
        if path == "/raccoon/models/refresh":
            return handler._json(200, wb_raccoon.refresh_models(cfg))
        if path == "/raccoon/credits/refresh":
            return handler._json(200, wb_raccoon.refresh_credits(cfg, uids=uids))
        if path == "/raccoon/accounts/checkin":
            return handler._json(200, wb_raccoon.checkin(cfg, uid, uids=uids))
        if path == "/raccoon/accounts/daily-claim":
            import wb_raccoon_claim_api as claim_api
            if str(payload.get("mode") or "").strip() == "status":
                return handler._json(200, claim_api.status(uid))
            targets = uids or ([uid] if uid else [])
            if not targets:
                return handler._error(400, "uid required", "invalid_request_error")
            return handler._json(200, {
                "ok": True,
                "jobs": [claim_api.start(cfg, target) for target in targets]})
        if path == "/raccoon/accounts/set-all":
            enabling = bool(payload.get("enabled", True))
            extra_counts = _other_pool_slot_counts(app, "raccoon") if enabling else None
            kwargs = {
                "uids": uids,
                "group": (str(payload.get("group") or "").strip() or None),
                "reason": str(payload.get("reason") or ""),
            }
            if extra_counts:
                kwargs["extra_counts"] = extra_counts
            return handler._json(200, wb_raccoon.set_all(cfg, enabling, **kwargs))
        if path == "/raccoon/accounts/delete-batch":
            if not uids:
                return handler._error(400, "uids required", "invalid_request_error")
            return handler._json(200, wb_raccoon.remove_many(cfg, uids))
        if path == "/raccoon/accounts/test-all":
            return handler._json(200, wb_raccoon.test_many(cfg, uids=uids))
        if path == "/raccoon/accounts/auto-assign-slots":
            extra_counts = _other_pool_slot_counts(app, "raccoon")
            return handler._json(
                200,
                wb_raccoon.auto_assign_slots(cfg, uids=uids, extra_counts=extra_counts)
                if extra_counts else wb_raccoon.auto_assign_slots(cfg, uids=uids),
            )
        if not uid:
            return handler._error(400, "uid required", "invalid_request_error")
        if path == "/raccoon/accounts/credits":
            return handler._json(200, wb_raccoon.credit_detail(cfg, uid))
        if path == "/raccoon/accounts/bind-device":
            return handler._json(200, wb_raccoon.bind_device(cfg, uid))
        if path == "/raccoon/accounts/proxy":
            slot_id = str(payload.get("slot_id") or "").strip()
            extra = _other_pool_slot_counts(app, "raccoon").get(slot_id, 0) if slot_id else 0
            return handler._json(
                200,
                wb_raccoon.set_proxy_slot(cfg, uid, payload.get("slot_id"), extra_bound=extra)
                if extra > 0 else wb_raccoon.set_proxy_slot(cfg, uid, payload.get("slot_id")),
            )
        if path == "/raccoon/accounts/note":
            return handler._json(200, wb_raccoon.set_note(
                cfg, uid, payload.get("note")))
        if path == "/raccoon/accounts/group":
            return handler._json(200, wb_raccoon.set_group(
                cfg, uid, payload.get("group")))
        if path == "/raccoon/accounts/weight":
            return handler._json(200, wb_raccoon.set_weight(
                cfg, uid, payload.get("weight")))
        if path == "/raccoon/accounts/reserve-credits":
            return handler._json(200, wb_raccoon.set_reserve_credits(
                cfg, uid, payload.get("reserve_credits")))
        if path == "/raccoon/accounts/disabled-models":
            return handler._json(200, wb_raccoon.set_disabled_models(
                cfg, uid, payload.get("models")))
        if path == "/raccoon/accounts/tasks":
            return handler._json(200, wb_raccoon.set_tasks_enabled(
                cfg, uid, payload.get("enabled", True)))
        if path == "/raccoon/accounts/test":
            return handler._json(200, wb_raccoon.test_account(cfg, uid))
        if path == "/raccoon/accounts/enable":
            acct = wb_raccoon.pool_for(app.ACCOUNTS_DIR, trigger_auto=False).get(uid)
            slot_id = str(acct.proxy_slot or "").strip() if acct is not None else ""
            extra = _other_pool_slot_counts(app, "raccoon").get(slot_id, 0) if slot_id else 0
            return handler._json(
                200,
                wb_raccoon.enable(cfg, uid, extra_bound=extra)
                if extra > 0 else wb_raccoon.enable(cfg, uid),
            )
        if path == "/raccoon/accounts/disable":
            return handler._json(200, wb_raccoon.disable(
                cfg, uid, payload.get("reason") or ""))
        if path == "/raccoon/accounts/delete":
            return handler._json(200, wb_raccoon.remove(cfg, uid))
        if path == "/raccoon/accounts/clear-cooldown":
            if uids is not None or not uid:
                return handler._json(200, wb_raccoon.clear_cooldown_many(
                    cfg, uids=uids))
            return handler._json(200, wb_raccoon.clear_cooldown(cfg, uid))
        return handler._error(404, "unknown raccoon endpoint",
                           "invalid_request_error")
    except wb_raccoon.RaccoonError as exc:
        return handler._raccoon_admin_error(exc)
