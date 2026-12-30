"""Periodic proxy slot health checker and failover coordinator (Issue #288).

Probes enabled concrete proxy slots on a configurable interval, marks slots
`unhealthy` after `fail_threshold` consecutive failures, and recovers them to
`healthy` as soon as a probe succeeds. When health status changes, all pools
(WorkBuddy, CodeArts, Raccoon) re-resolve effective outbound proxies using the
configured `failover_policy`.
"""

import threading
import time

import wb_settings


class ProxyHealthChecker:
    """Background health prober for configured proxy slots."""

    def __init__(self, accounts_dir, get_pools=None, log=None, prober=None):
        self.accounts_dir = accounts_dir
        self._get_pools = get_pools
        self._log = log or (lambda _msg: None)
        self._prober = prober
        self._stop_event = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self._last_run_at = 0.0

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, name="wb-proxy-health", daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop_event.set()

    def is_alive(self):
        return bool(self._thread and self._thread.is_alive())

    def join(self, timeout=None):
        if self._thread is not None:
            self._thread.join(timeout)

    def _apply_slots_to_pools(self, slots=None):
        if slots is None:
            slots = wb_settings.proxy_slots(self.accounts_dir)
        wb_pool = self._get_pools() if callable(self._get_pools) else None
        pools = wb_pool if isinstance(wb_pool, (list, tuple)) else ([wb_pool] if wb_pool is not None else [])
        for pool in pools:
            try:
                pool.apply_proxy_slots(slots)
            except Exception:
                pass
        try:
            import wb_codearts
            wb_codearts.apply_proxy_slots(self.accounts_dir, slots)
        except Exception:
            pass
        try:
            import wb_raccoon
            wb_raccoon.apply_proxy_slots(self.accounts_dir, slots)
        except Exception:
            pass

    def _record_result(self, slot, ok, exit_ip="", error="", intel=None):
        cfg = wb_settings.proxy_health_config(self.accounts_dir)
        threshold = max(1, int(cfg.get("fail_threshold") or 2))
        old_status = str(slot.get("health_status") or "").strip().lower()
        now = int(time.time())
        if ok:
            new_status = "healthy"
            fields = {
                "health_status": new_status,
                "health_fails": 0,
                "health_checked_at": now,
                "health_error": "",
            }
            if exit_ip:
                fields["ip"] = exit_ip
                fields["probed_at"] = now
            if isinstance(intel, dict) and intel.get("intel_ok"):
                fields.update({
                    "country": intel.get("country", ""),
                    "country_code": intel.get("country_code", ""),
                    "ip_type": intel.get("ip_type", ""),
                    "isp": intel.get("isp", ""),
                    "asn": intel.get("asn", ""),
                })
        else:
            fails = max(0, int(slot.get("health_fails") or 0)) + 1
            new_status = "unhealthy" if fails >= threshold else old_status
            fields = {
                "health_status": new_status,
                "health_fails": fails,
                "health_checked_at": now,
                "health_error": str(error or "probe failed").strip()[:200],
            }
        expected_url = str(slot.get("url") or "").strip()
        updated = wb_settings.update_proxy_slot(
            self.accounts_dir,
            slot["id"],
            fields,
            expected_url=expected_url,
        )
        if updated is None:
            self._log(
                "%s 探活期间 URL 已变化，丢弃旧出口结果" % slot["id"]
            )
            return {
                "id": slot["id"],
                "ok": False,
                "exit_ip": "",
                "error": "slot URL changed during probe",
                "health_status": old_status,
                "health_fails": max(0, int(slot.get("health_fails") or 0)),
                "health_checked_at": max(0, int(slot.get("health_checked_at") or 0)),
                "changed": False,
                "skipped": True,
                "slot": None,
            }
        changed = (new_status != old_status)
        if changed:
            self._log(
                "%s 健康状态变更: %s -> %s%s"
                % (
                    slot["id"],
                    old_status or "unknown",
                    new_status,
                    (" (%s)" % fields["health_error"]) if fields["health_error"] else "",
                )
            )
            self._apply_slots_to_pools()
        return {
            "id": slot["id"],
            "ok": bool(ok),
            "exit_ip": exit_ip,
            "error": "" if ok else fields["health_error"],
            "health_status": new_status,
            "health_fails": fields["health_fails"],
            "health_checked_at": now,
            "changed": changed,
            "slot": updated,
        }

    def check_slot(self, slot_id, timeout=None):
        slot = wb_settings.find_proxy_slot(self.accounts_dir, slot_id)
        if slot is None:
            return {"ok": False, "id": slot_id, "error": "no such proxy slot"}
        url = str(slot.get("url") or "").strip()
        if not url:
            return {"ok": False, "id": slot_id, "error": "slot has no concrete proxy url", "skipped": True}
        cfg = wb_settings.proxy_health_config(self.accounts_dir)
        use_timeout = float(timeout if timeout is not None else cfg.get("probe_timeout_seconds", 5))
        if not callable(self._prober):
            return {"ok": False, "id": slot_id, "error": "no prober configured"}
        try:
            probe = self._prober(url, timeout=use_timeout)
        except Exception as exc:
            return self._record_result(slot, ok=False, error=str(exc))
        if isinstance(probe, tuple) and len(probe) == 2:
            exit_ip, err = probe
            return self._record_result(slot, ok=not err, exit_ip=exit_ip or "", error=err or "")
        if isinstance(probe, dict):
            return self._record_result(
                slot,
                ok=bool(probe.get("ok")),
                exit_ip=str(probe.get("exit_ip") or ""),
                error=str(probe.get("error") or ""),
                intel=probe,
            )
        return self._record_result(slot, ok=bool(probe), error="" if probe else "probe failed")

    def check_all(self, timeout=None):
        with self._lock:
            results = []
            for slot in wb_settings.proxy_slots(self.accounts_dir):
                if self._stop_event.is_set():
                    break
                if not slot.get("enabled") or not str(slot.get("url") or "").strip():
                    continue
                results.append(self.check_slot(slot["id"], timeout=timeout))
            self._last_run_at = time.time()
            return results

    def tick(self, now=None):
        cfg = wb_settings.proxy_health_config(self.accounts_dir)
        if not cfg.get("enabled"):
            return []
        cur = float(now if now is not None else time.time())
        interval = max(30.0, float(cfg.get("interval_seconds", 120)))
        if self._last_run_at > 0 and (cur - self._last_run_at) < interval:
            return []
        return self.check_all(timeout=cfg.get("probe_timeout_seconds", 5))

    def _loop(self):
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception as exc:
                self._log("后台探活异常: %s" % str(exc)[:160])
            self._stop_event.wait(10)
