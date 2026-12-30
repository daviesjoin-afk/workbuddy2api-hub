"""Proxy slot configuration, discovery and subscription bridge synchronization.

The proxy supplies live application state explicitly; this module never imports the launcher.
"""

import json
import os
import sys
import time

import wb_codearts
import wb_raccoon
import wb_settings


def proxy_slots(app, handler, path, payload):
    """Proxy-slot management (panel-authenticated)."""
    if path == "/proxy/slots":
        return handler._json(200, {"slots": app.proxy_slots_view()})
    if path == "/proxy/slots/save":
        raw = payload.get("slots")
        if not isinstance(raw, list):
            return handler._error(400, "slots must be a list", "invalid_request_error")
        cleaned = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            # Normalized by the same helper the store uses, so the probed
            # exit fields the panel echoes back survive a save instead of
            # being dropped by a second, hand-written field list here.
            entry = wb_settings._clean_slot_entry(item)
            if entry is not None:
                cleaned.append(entry)
        try:
            saved = wb_settings.set_proxy_slots(app.ACCOUNTS_DIR, cleaned)
        except wb_settings.SettingsCorrupt as exc:
            return handler._error(409, str(exc), "settings_corrupt")
        refresh_results = []
        pending_api = [s for s in saved if s.get("enabled") and s.get("api_url") and not s.get("url")]
        if pending_api and hasattr(app, "refresh_proxy_slot"):
            for slot in pending_api[:5]:
                res = app.refresh_proxy_slot(
                    slot["id"], force=True, reason="save", probe=False
                )
                refresh_results.append({
                    "id": slot["id"],
                    "ok": bool(res.get("ok")),
                    "error": res.get("error", ""),
                })
            saved = wb_settings.proxy_slots(app.ACCOUNTS_DIR)
        if app.POOL:
            # A slot may have been removed: unbind anyone still naming it
            # before recomputing, so a stale id cannot survive.
            dropped = wb_settings.drop_missing_bindings(app.POOL, saved)
            app.POOL.apply_proxy_slots(saved)
            if dropped:
                app.log("proxy slots: unbound %d account(s) from removed slots"
                    % dropped)
        try:
            dropped_ca = wb_codearts.drop_missing_bindings(app.ACCOUNTS_DIR, saved)
            wb_codearts.apply_proxy_slots(app.ACCOUNTS_DIR, saved)
            if dropped_ca:
                app.log("proxy slots: unbound %d CodeArts account(s) from "
                    "removed slots" % dropped_ca)
        except Exception as exc:
            app.log("proxy slots: CodeArts rebind failed: %s" % exc)
        try:
            dropped_rc = wb_raccoon.drop_missing_bindings(app.ACCOUNTS_DIR, saved)
            wb_raccoon.apply_proxy_slots(app.ACCOUNTS_DIR, saved)
            if dropped_rc:
                app.log("proxy slots: unbound %d Raccoon account(s) from "
                    "removed slots" % dropped_rc)
        except Exception as exc:
            app.log("proxy slots: Raccoon rebind failed: %s" % exc)
        app.log("proxy slots saved: %d slot(s)" % len(saved))
        body = {"slots": app.proxy_slots_view()}
        if refresh_results:
            body["refresh_results"] = refresh_results
        return handler._json(200, body)
    if path == "/proxy/slots/refresh":
        slot_id = str(payload.get("id") or "").strip()
        slot = wb_settings.find_proxy_slot(app.ACCOUNTS_DIR, slot_id)
        if slot is None:
            return handler._error(404, "no such proxy slot")
        if not slot.get("api_url"):
            return handler._error(400, "slot is not an API dynamic proxy",
                                  "invalid_request_error")
        probe_flag = payload.get("probe", True) is not False
        res = app.refresh_proxy_slot(
            slot_id, force=True, reason="manual", probe=probe_flag
        )
        return handler._json(200, res)
    if path == "/proxy/slots/test":
        slot_id = str(payload.get("id") or "").strip()
        slot = wb_settings.find_proxy_slot(app.ACCOUNTS_DIR, slot_id)
        if slot is None:
            return handler._error(404, "no such proxy slot")
        if slot.get("api_url"):
            cur_url = str(slot.get("url") or "").strip()
            api_ttl = int(slot.get("api_ttl") or 0)
            api_exp = int(slot.get("api_expires_at") or 0)
            expired = bool(api_ttl > 0 and api_exp > 0 and time.time() >= api_exp)
            if not cur_url or expired:
                if hasattr(app, "refresh_proxy_slot"):
                    res = app.refresh_proxy_slot(
                        slot_id, force=True, reason="test", probe=False
                    )
                    if not res.get("ok"):
                        return handler._json(200, {
                            "ok": False,
                            "id": slot_id,
                            "error": res.get("error") or "API 提取失败",
                            "slot": res.get("slot"),
                        })
                    slot = wb_settings.find_proxy_slot(app.ACCOUNTS_DIR, slot_id) or slot
            if not slot.get("url"):
                return handler._json(200, {
                    "ok": False,
                    "id": slot_id,
                    "error": slot.get("api_error") or "API 提取失败",
                    "slot": slot,
                })
        probe = app.probe_proxy_intel(slot["url"])
        reply = dict(probe)
        reply["id"] = slot_id
        reply["slot"] = None
        if probe["ok"]:
            # Remember what the exit turned out to be, so the panel shows it
            # without probing again. `ok` covers the IP probe only: when the
            # geo lookup came back with nothing, the exit info already stored
            # is kept rather than overwritten with blanks - a blip at the
            # lookup must not lose what the last good probe learned.
            now_ts = int(time.time())
            old_health = str(slot.get("health_status") or "").strip().lower()
            updated_fields = {
                "ip": probe["exit_ip"],
                "probed_at": now_ts,
                "health_status": "healthy",
                "health_fails": 0,
                "health_checked_at": now_ts,
                "health_error": "",
            }
            if probe.get("intel_ok"):
                updated_fields.update({
                    "country": probe["country"],
                    "country_code": probe["country_code"],
                    "ip_type": probe["ip_type"],
                    "isp": probe["isp"],
                    "asn": probe["asn"],
                })
            else:
                app.log("proxy slots: %s probed %s but the geo lookup returned "
                    "nothing; keeping the exit info already stored"
                    % (slot_id, probe["exit_ip"] or "-"))
            # The name is deliberately left alone. An empty name is how the
            # store marks a slot as auto-named ("label this slot by its
            # exit"), and slot_label() derives that label from the country
            # and kind it shows - writing the derived text into the name
            # would freeze it to the exit it happened to have at the time.
            updated = wb_settings.update_proxy_slot(
                app.ACCOUNTS_DIR,
                slot_id,
                updated_fields,
                expected_url=slot["url"],
            )
            if updated is None:
                reply["ok"] = False
                reply["error"] = "slot URL changed during probe"
                reply["skipped"] = True
            if updated is not None and old_health == "unhealthy":
                saved_all = wb_settings.proxy_slots(app.ACCOUNTS_DIR)
                if app.POOL:
                    app.POOL.apply_proxy_slots(saved_all)
                try:
                    wb_codearts.apply_proxy_slots(app.ACCOUNTS_DIR, saved_all)
                except Exception:
                    pass
                try:
                    wb_raccoon.apply_proxy_slots(app.ACCOUNTS_DIR, saved_all)
                except Exception:
                    pass
            reply["slot"] = updated
            reply["name"] = (updated or {}).get("name", "")
        else:
            now_ts = int(time.time())
            hcfg = wb_settings.proxy_health_config(app.ACCOUNTS_DIR)
            fails = max(0, int(slot.get("health_fails") or 0)) + 1
            old_health = str(slot.get("health_status") or "").strip().lower()
            new_health = (
                "unhealthy"
                if fails >= max(1, int(hcfg.get("fail_threshold") or 2))
                else old_health
            )
            updated = wb_settings.update_proxy_slot(
                app.ACCOUNTS_DIR,
                slot_id,
                {
                    "health_status": new_health,
                    "health_fails": fails,
                    "health_checked_at": now_ts,
                    "health_error": str(probe.get("error") or "probe failed")[:200],
                },
                expected_url=slot["url"],
            )
            if updated is None:
                reply["ok"] = False
                reply["error"] = "slot URL changed during probe"
                reply["skipped"] = True
            if updated is not None and new_health != old_health:
                saved_all = wb_settings.proxy_slots(app.ACCOUNTS_DIR)
                if app.POOL:
                    app.POOL.apply_proxy_slots(saved_all)
                try:
                    wb_codearts.apply_proxy_slots(app.ACCOUNTS_DIR, saved_all)
                except Exception:
                    pass
                try:
                    wb_raccoon.apply_proxy_slots(app.ACCOUNTS_DIR, saved_all)
                except Exception:
                    pass
            reply["slot"] = updated
        return handler._json(200, reply)
    if path == "/proxy/slots/health-check":
        results = app.check_proxy_slots_health() if hasattr(app, "check_proxy_slots_health") else []
        return handler._json(200, {
            "ok": True,
            "results": results,
            "slots": app.proxy_slots_view(),
        })
    if path == "/proxy/discover":
        return handler._json(200, {"candidates": app.discover_proxy_slots()})
    if path == "/proxy/subbridge":
        return handler._handle_proxy_subbridge(payload)
    return handler._error(404, "not found", "invalid_request_error")


def proxy_subbridge(app, handler, payload):
    """Manage subscription sources and synchronize their proxy slots."""
    import subprocess

    action = str(payload.get("action") or "test").strip()
    if action not in ("test", "list", "refresh", "apply"):
        return handler._error(400, "unsupported subbridge action",
                           "invalid_request_error")
    env = dict(os.environ)
    env.setdefault("WB_SUBBRIDGE_HOST", app.SUBBRIDGE_HOST)
    env.setdefault("WB_SUBBRIDGE_PORT_START", str(app.SUBBRIDGE_PORT_START))
    env.setdefault("WB_SUBBRIDGE_PORT_COUNT", str(app.SUBBRIDGE_PORT_COUNT))
    env.setdefault("WB_SUBBRIDGE_CONTROLLER_ADDR", "172.17.0.1:19090")
    secret = ""
    try:
        with open("/etc/default/wb-sub-bridge", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("WB_SUBBRIDGE_SECRET="):
                    secret = line.strip().split("=", 1)[1]
                    break
    except OSError:
        pass

    converter = os.environ.get("WB_SUBBRIDGE_SCRIPT") or os.path.join(
        os.path.dirname(os.path.abspath(app.__file__)), "wb_subbridge.py")
    script = [sys.executable, converter, "--json"]
    wanted_subs = payload.get("subs")
    if isinstance(wanted_subs, list):
        cleaned = [str(item).strip() for item in wanted_subs
                   if str(item).strip()]
        script += ["--set-subs", json.dumps(cleaned, ensure_ascii=False)]
        if action == "test":
            action = "list"
    if action == "test":
        script += ["--probe-controller"]
    elif action == "list":
        script += ["--list"]
    elif action == "apply":
        nodes = payload.get("nodes")
        if not isinstance(nodes, list) or not nodes:
            return handler._error(400, "apply requires nodes",
                               "invalid_request_error")
        script += ["--render", "--nodes", json.dumps(nodes,
                                                    ensure_ascii=False)]
    else:
        script += ["--render"]

    try:
        proc = subprocess.run(
            script,
            env={**env, "WB_SUBBRIDGE_SECRET": secret},
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    except FileNotFoundError:
        return handler._error(503, "subbridge converter is not installed",
                           "invalid_request_error")
    except subprocess.TimeoutExpired:
        return handler._error(504, "subbridge converter timed out",
                           "invalid_request_error")

    result = None
    for line in reversed((proc.stdout or "").splitlines()):
        try:
            candidate = json.loads(line)
        except Exception:
            continue
        if isinstance(candidate, dict):
            result = candidate
            break
    if result is None:
        result = {
            "ok": False,
            "error": (proc.stderr or "converter output invalid")[:300],
        }
    result["mode"] = action
    if not result.get("ok") or action in ("test", "list"):
        return handler._json(200, result)

    # The .path unit reloads mihomo after config.yaml changes. Give the
    # controller time to bind every listener, then probe concurrently and
    # retain failed nodes as disabled slots instead of silently dropping
    # them.
    time.sleep(2)
    probes = app.probe_subbridge_listeners(result.get("listeners") or [])
    result["reachable"] = probes
    result["slots_total"] = len(probes)
    result["slots_ready"] = sum(1 for item in probes if item.get("ok"))
    result["ok"] = True
    if payload.get("import") or action == "refresh":
        current = app.proxy_slots_view()
        slots = app.reconcile_subbridge_slots(current, probes)
        saved = wb_settings.set_proxy_slots(app.ACCOUNTS_DIR, slots)
        if app.POOL:
            dropped = wb_settings.drop_missing_bindings(app.POOL, saved)
            app.POOL.apply_proxy_slots(saved)
            if dropped:
                app.log("proxy slots: unbound %d account(s) from removed "
                    "subbridge slots" % dropped)
        result["imported"] = len(probes)
        result["slots_raw"] = len(saved)
        app.log("subbridge slots synchronized: %d total, %d ready"
            % (result["slots_total"], result["slots_ready"]))
    return handler._json(200, result)
