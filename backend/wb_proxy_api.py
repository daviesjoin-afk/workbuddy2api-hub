"""API-extracted dynamic proxy slot support (pure stdlib).

Allows operators to paste a vendor IP-extraction URL (e.g. 91HTTP get-ip,
JSON or plain-text proxy list endpoints) directly into a proxy slot.
The extracted concrete proxy URL is persisted into the slot's ``url`` field
so both Python and Go kernels consume it uniformly without hot-path changes.
"""

from datetime import datetime, timezone
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_API_TTL = 300
MIN_API_TTL = 30
MAX_API_TTL = 86400
ERROR_REFRESH_COOLDOWN = 15
EXPIRY_LEAD_SECONDS = 15
FETCH_TIMEOUT = 12
MAX_RESPONSE_BYTES = 262144
VALID_PROTOCOLS = ("http", "https", "socks5", "socks5h")
_BACKOFF_SCHEDULE = (30, 60, 120, 300)
_SENSITIVE_PARAM_KEYS = frozenset({
    "secret", "key", "apikey", "api_key", "token", "pass", "password",
    "pwd", "passwd", "sign", "auth", "appsecret", "app_secret",
    "access_key", "secret_key",
})
_EXPIRE_KEYS = (
    "expire_time", "expire", "expired_at", "expires_at",
    "ttl", "valid_time", "outip_expire",
)
_ERR_MSG_KEYS = ("msg", "message", "error", "err_msg", "info", "detail")
_CONTAINER_KEYS = ("data", "proxy_list", "list", "proxies", "ips", "items", "result")
_HOST_KEYS = ("ip", "host", "server", "proxy_ip", "addr")
_PORT_KEYS = ("port", "proxy_port")
_USER_KEYS = ("user", "username", "account", "auth_user")
_PASS_KEYS = ("pass", "password", "pwd", "passwd", "secret", "auth_pass")
_PROTO_KEYS = ("protocol", "scheme", "type")
_SINGLE_STR_KEYS = ("proxy", "url", "endpoint", "address")
_DT_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M",
)
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_INLINE_EXPIRE_RE = re.compile(
    r"^(.*?)(?:,|\t|\|)\s*(\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?|\d{10,13})\s*$"
)
_MAX_TTL_EPOCH_HINT = 30 * 86400


class ProxyApiError(Exception):
    """Raised when extracting or parsing a proxy API endpoint fails."""


def _is_vendor_host_port_user_pass(raw):
    text = str(raw or "").strip()
    if "://" in text:
        _, _, text = text.partition("://")
    parts = text.split(":")
    return (
        len(parts) == 4
        and parts[1].isdigit()
        and "/" not in parts[0]
        and "?" not in parts[0]
    )


def is_proxy_api_url(url):
    """Return True when ``url`` looks like an HTTP(S) proxy extraction API."""
    text = str(url or "").strip()
    if not text:
        return False
    lower = text.lower()
    if not (lower.startswith("http://") or lower.startswith("https://")):
        return False
    if _is_vendor_host_port_user_pass(text):
        return False
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    try:
        host = parsed.hostname
    except ValueError:
        return False
    if not host:
        return False
    return bool(parsed.query) or parsed.path not in ("", "/")


def _mask_userinfo(netloc):
    if "@" not in netloc:
        return netloc
    userinfo, _, hostport = netloc.rpartition("@")
    if ":" in userinfo:
        user, _, _ = userinfo.partition(":")
        return "%s:****@%s" % (user, hostport)
    return "****@%s" % hostport


def redact_proxy_api_url(url):
    """Mask sensitive query parameters and userinfo passwords for logs/UI."""
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return "***"
    if not parts.scheme or not parts.netloc:
        return _mask_userinfo(text)
    netloc = _mask_userinfo(parts.netloc)
    query = parts.query
    if query:
        out_pairs = []
        for seg in query.split("&"):
            if not seg:
                continue
            if "=" in seg:
                k, _, v = seg.partition("=")
                key_decoded = urllib.parse.unquote_plus(k).strip().lower()
                if key_decoded in _SENSITIVE_PARAM_KEYS:
                    out_pairs.append("%s=****" % k)
                else:
                    out_pairs.append("%s=%s" % (k, v))
            else:
                out_pairs.append(seg)
        query = "&".join(out_pairs)
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def redact_proxy_url(url):
    """Mask password inside a concrete proxy URL for logs."""
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return "***"
    if not parts.scheme or not parts.netloc:
        return _mask_userinfo(text)
    return urllib.parse.urlunsplit((parts.scheme, _mask_userinfo(parts.netloc), parts.path, "", ""))


def infer_default_protocol(api_url, explicit=""):
    """Determine default proxy scheme from explicit setting or URL params."""
    exp = str(explicit or "").strip().lower()
    if exp in VALID_PROTOCOLS:
        return exp
    text = str(api_url or "").strip()
    if text:
        try:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(text).query)
        except ValueError:
            qs = {}
        for key in ("protocol", "scheme", "type"):
            vals = qs.get(key) or qs.get(key.upper()) or []
            for raw_val in vals:
                val = str(raw_val or "").strip().lower()
                if "socks5h" in val:
                    return "socks5h"
                if "socks" in val:
                    return "socks5"
                if val == "https":
                    return "https"
    return "http"


def _decode_body(body):
    if isinstance(body, str):
        return body.strip()
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        for enc in ("utf-8-sig", "gbk", "latin-1"):
            try:
                return raw.decode(enc).strip()
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", errors="replace").strip()
    return str(body or "").strip()


def _sanitize_snippet(text, limit=160):
    cleaned = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "..."
    return cleaned


def _valid_hostname(host):
    h = str(host or "").strip()
    if not h or any(ch.isspace() for ch in h):
        return False
    if h.startswith("[") and h.endswith("]"):
        h_inner = h[1:-1]
        try:
            ipaddress.ip_address(h_inner)
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    if h.lower() == "localhost":
        return True
    return bool(_HOSTNAME_RE.match(h))


def _normalize_proto_hint(raw, fallback):
    if isinstance(raw, str):
        val = raw.strip().lower()
        if val in VALID_PROTOCOLS:
            return val
        if "socks5h" in val:
            return "socks5h"
        if "socks" in val:
            return "socks5"
    fb = str(fallback or "http").strip().lower()
    return fb if fb in VALID_PROTOCOLS else "http"


def _validate_proxy_url(candidate):
    raw = str(candidate or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return ""
    scheme = parsed.scheme.lower()
    if scheme not in VALID_PROTOCOLS:
        return ""
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return ""
    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return ""
    if not host or not _valid_hostname(host):
        return ""
    if port is None or not (1 <= int(port) <= 65535):
        return ""
    # Reconstruct cleanly without trailing slash
    netloc = parsed.netloc
    return "%s://%s" % (scheme, netloc)


def _build_proxy_url(scheme, host, port, user="", password=""):
    scheme = _normalize_proto_hint(scheme, "http")
    host = str(host or "").strip()
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        host = "[%s]" % host
    try:
        port_int = int(str(port).strip())
    except (TypeError, ValueError):
        return ""
    if not (1 <= port_int <= 65535) or not _valid_hostname(host):
        return ""
    user = str(user or "").strip()
    password = str(password or "").strip()
    if user:
        userinfo = ("%s:%s@" % (user, password)) if password else ("%s@" % user)
    else:
        userinfo = ""
    return _validate_proxy_url("%s://%s%s:%d" % (scheme, userinfo, host, port_int))


def _parse_expire_value(value, now):
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        num = float(value)
        if num <= 0 or num != num:
            return 0
        if num >= 1e12:
            return int(num / 1000)
        if num >= 1e9:
            return int(num)
        if num <= _MAX_TTL_EPOCH_HINT:
            return int(now + num)
        return 0
    text = str(value).strip()
    if not text:
        return 0
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        return _parse_expire_value(float(text), now)
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc).astimezone() if False else dt
            return int(time.mktime(dt.timetuple()))
        return int(dt.timestamp())
    except (ValueError, OverflowError, OSError):
        pass
    for fmt in _DT_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            return int(time.mktime(dt.timetuple()))
        except (ValueError, OverflowError, OSError):
            continue
    return 0


def _parse_proxy_string(text, default_protocol="http"):
    raw = str(text or "").strip()
    if not raw:
        return ""
    proto = _normalize_proto_hint(default_protocol, "http")
    rest = raw
    if "://" in raw:
        s, _, r = raw.partition("://")
        s_low = s.strip().lower()
        if s_low not in VALID_PROTOCOLS:
            return ""
        proto = s_low
        rest = r.strip()
    if not rest or any(ch.isspace() for ch in rest):
        return ""
    # Strip trailing slash only when nothing follows
    if rest.endswith("/"):
        rest = rest[:-1]
    if "/" in rest or "?" in rest or "#" in rest:
        return ""
    # user:pass@host:port
    if "@" in rest:
        userinfo, _, hostport = rest.rpartition("@")
        if ":" not in hostport:
            return ""
        if hostport.startswith("["):
            end_br = hostport.find("]")
            if end_br < 0 or end_br + 1 >= len(hostport) or hostport[end_br + 1] != ":":
                return ""
            host = hostport[:end_br + 1]
            port = hostport[end_br + 2:]
        else:
            host, _, port = hostport.rpartition(":")
        if ":" in userinfo:
            user, _, password = userinfo.partition(":")
        else:
            user, password = userinfo, ""
        return _build_proxy_url(proto, host, port, user, password)
    parts = rest.split(":")
    # host:port:user:pass
    if len(parts) == 4 and parts[1].isdigit():
        return _build_proxy_url(proto, parts[0], parts[1], parts[2], parts[3])
    # host:port
    if len(parts) == 2 and parts[1].isdigit():
        return _build_proxy_url(proto, parts[0], parts[1])
    # [ipv6]:port
    if rest.startswith("["):
        end_br = rest.find("]")
        if end_br > 0 and end_br + 2 <= len(rest) and rest[end_br + 1] == ":":
            host = rest[:end_br + 1]
            port = rest[end_br + 2:]
            if port.isdigit():
                return _build_proxy_url(proto, host, port)
    return ""


def _extract_from_dict(obj, default_protocol, now):
    if not isinstance(obj, dict):
        return []
    out = []
    exp = 0
    for ek in _EXPIRE_KEYS:
        if ek in obj and obj[ek] not in (None, ""):
            parsed_exp = _parse_expire_value(obj[ek], now)
            if parsed_exp > 0:
                exp = parsed_exp
                break
    proto = default_protocol
    for pk in _PROTO_KEYS:
        if pk in obj and isinstance(obj[pk], str):
            proto = _normalize_proto_hint(obj[pk], default_protocol)
            break
    # host + port fields
    host = ""
    for hk in _HOST_KEYS:
        val = obj.get(hk)
        if val not in (None, "") and not isinstance(val, (dict, list, bool)):
            host = str(val).strip()
            break
    port = ""
    for pk in _PORT_KEYS:
        val = obj.get(pk)
        if val not in (None, "") and not isinstance(val, (dict, list, bool)):
            port = str(val).strip()
            break
    if host and port:
        user = ""
        for uk in _USER_KEYS:
            val = obj.get(uk)
            if val not in (None, "") and not isinstance(val, (dict, list, bool)):
                user = str(val).strip()
                break
        password = ""
        for pwk in _PASS_KEYS:
            val = obj.get(pwk)
            if val not in (None, "") and not isinstance(val, (dict, list, bool)):
                password = str(val).strip()
                break
        url = _build_proxy_url(proto, host, port, user, password)
        if url:
            out.append((url, exp))
            return out
    # single url/proxy field
    for sk in _SINGLE_STR_KEYS:
        val = obj.get(sk)
        if isinstance(val, str) and val.strip():
            url = _parse_proxy_string(val.strip(), proto)
            if url:
                out.append((url, exp))
                return out
    return out


def _collect_json_candidates(node, default_protocol, now, out, depth=0):
    if depth > 6:
        return
    if isinstance(node, list):
        for item in node:
            _collect_json_candidates(item, default_protocol, now, out, depth + 1)
        return
    if isinstance(node, str):
        for url, exp in _parse_text_lines(node, default_protocol, now):
            out.append((url, exp))
        return
    if isinstance(node, dict):
        direct = _extract_from_dict(node, default_protocol, now)
        if direct:
            out.extend(direct)
            return
        for key in _CONTAINER_KEYS:
            if key in node and node[key] is not None:
                _collect_json_candidates(node[key], default_protocol, now, out, depth + 1)


def _extract_vendor_error(obj):
    if not isinstance(obj, dict):
        return ""
    for key in _ERR_MSG_KEYS:
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return _sanitize_snippet(val)
    data = obj.get("data")
    if isinstance(data, dict):
        for key in _ERR_MSG_KEYS:
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                return _sanitize_snippet(val)
    return ""


def _parse_text_lines(text, default_protocol, now):
    candidates = []
    # First split on newlines and semicolons
    raw_lines = re.split(r"[\r\n;]+", str(text or ""))
    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line:
            continue
        exp = 0
        # Check for trailing ",expire_time" or "\texpire_time" or "|expire_time"
        m = _INLINE_EXPIRE_RE.match(line)
        if m:
            left = m.group(1).strip()
            right = m.group(2).strip()
            parsed_url = _parse_proxy_string(left, default_protocol)
            if parsed_url:
                exp = _parse_expire_value(right, now)
                candidates.append((parsed_url, exp))
                continue
        # Direct parse of whole line
        parsed_url = _parse_proxy_string(line, default_protocol)
        if parsed_url:
            candidates.append((parsed_url, exp))
            continue
        # Handle comma-separated list of ip:port tokens on a single line
        if "," in line:
            for part in line.split(","):
                p = part.strip()
                if not p:
                    continue
                u = _parse_proxy_string(p, default_protocol)
                if u:
                    candidates.append((u, 0))
    return candidates


def parse_proxy_api_response(body, default_protocol="http", now=None):
    """Parse a JSON or plain-text proxy extraction response.

    Returns ``{"url": proxy_url, "expires_at": int_epoch_or_0, "count": n}``.
    Raises :class:`ProxyApiError` when no valid concrete proxy is found.
    """
    ts = float(now if now is not None else time.time())
    text = _decode_body(body)
    if not text:
        raise ProxyApiError("代理提取接口返回为空")
    proto = _normalize_proto_hint(default_protocol, "http")
    candidates = []
    vendor_err = ""
    if text[0] in ("{", "["):
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if parsed is not None:
            _collect_json_candidates(parsed, proto, ts, candidates)
            if not candidates:
                vendor_err = _extract_vendor_error(parsed)
    if not candidates:
        candidates = _parse_text_lines(text, proto, ts)
    if not candidates:
        detail = vendor_err or _sanitize_snippet(text)
        raise ProxyApiError("代理提取接口未返回有效代理: %s" % detail)
    first_url, first_exp = candidates[0]
    return {
        "url": first_url,
        "expires_at": int(first_exp) if first_exp and first_exp > 0 else 0,
        "count": len(candidates),
    }


def _direct_opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch_proxy_from_api(api_url, default_protocol="http", timeout=FETCH_TIMEOUT, opener=None):
    """Fetch and parse one proxy from an HTTP(S) extraction API URL."""
    url = str(api_url or "").strip()
    if not is_proxy_api_url(url):
        raise ProxyApiError("无效的代理提取 API 地址")
    lower = url.lower()
    if not (lower.startswith("http://") or lower.startswith("https://")):
        raise ProxyApiError("代理提取 API 仅支持 HTTP/HTTPS 协议")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "wb-proxy/1.0", "Accept": "application/json, text/plain, */*"},
        method="GET",
    )
    use_opener = opener if opener is not None else _direct_opener()
    try:
        with use_opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        detail = "HTTP %s" % getattr(exc, "code", "error")
        try:
            err_body = exc.read(4096)
            decoded = _decode_body(err_body)
            if decoded:
                msg = ""
                if decoded.startswith("{"):
                    try:
                        msg = _extract_vendor_error(json.loads(decoded))
                    except ValueError:
                        msg = ""
                detail = "%s: %s" % (detail, msg or _sanitize_snippet(decoded))
        except Exception:
            pass
        raise ProxyApiError("代理提取接口请求失败 (%s)" % detail) from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", None) or str(exc)
        raise ProxyApiError("代理提取接口连接失败: %s" % _sanitize_snippet(reason)) from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raw = raw[:MAX_RESPONSE_BYTES]
    return parse_proxy_api_response(raw, default_protocol=default_protocol)


class ProxyApiRefresher:
    """Background refresher and on-demand rotator for API dynamic proxy slots."""

    def __init__(self, accounts_dir, get_pools=None, log=None, fetcher=None, prober=None):
        self.accounts_dir = accounts_dir
        self._get_pools = get_pools
        self._log = log or (lambda _msg: None)
        self._fetcher = fetcher or fetch_proxy_from_api
        self._prober = prober
        self._stop_event = threading.Event()
        self._thread = None
        self._locks_guard = threading.Lock()
        self._slot_locks = {}
        self._inflight = set()
        self._fail_state = {}
        self._last_error_trigger = {}

    def _slot_lock(self, slot_id):
        with self._locks_guard:
            lock = self._slot_locks.get(slot_id)
            if lock is None:
                lock = threading.Lock()
                self._slot_locks[slot_id] = lock
            return lock

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, name="wb-proxy-api", daemon=True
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
        import wb_settings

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

    def _active_slot_ids(self):
        import wb_settings

        active = set()
        wb_pool = self._get_pools() if callable(self._get_pools) else None
        pools = wb_pool if isinstance(wb_pool, (list, tuple)) else ([wb_pool] if wb_pool is not None else [])
        for pool in pools:
            for account in list(getattr(pool, "accounts", []) or []):
                if getattr(account, "enabled", False) and getattr(account, "proxy_slot", ""):
                    active.add(account.proxy_slot)
        try:
            import wb_codearts
            for account in list(getattr(wb_codearts.pool_for(self.accounts_dir), "accounts", []) or []):
                if not getattr(account, "disabled", False) and getattr(account, "proxy_slot", ""):
                    active.add(account.proxy_slot)
        except Exception:
            pass
        try:
            import wb_raccoon
            for account in list(getattr(wb_raccoon.pool_for(self.accounts_dir, trigger_auto=False), "accounts", []) or []):
                if not getattr(account, "disabled", False) and getattr(account, "proxy_slot", ""):
                    active.add(account.proxy_slot)
        except Exception:
            pass
        try:
            upd_slot = wb_settings.update_check_proxy_slot(self.accounts_dir)
            if upd_slot:
                active.add(upd_slot)
        except Exception:
            pass
        return active

    def refresh_slot(self, slot_id, force=False, reason="manual", probe=False):
        import wb_settings

        slot_id = str(slot_id or "").strip()
        if not slot_id:
            return {"ok": False, "id": "", "error": "no such proxy slot"}
        lock = self._slot_lock(slot_id)
        with lock:
            slot = wb_settings.find_proxy_slot(self.accounts_dir, slot_id)
            if slot is None:
                return {"ok": False, "id": slot_id, "error": "no such proxy slot"}
            api_url = str(slot.get("api_url") or "").strip()
            if not api_url:
                return {"ok": False, "id": slot_id, "error": "slot is not an API dynamic proxy"}
            now_f = time.time()
            if not force:
                st = self._fail_state.get(slot_id)
                if st and now_f < st.get("next_at", 0.0):
                    return {
                        "ok": False,
                        "id": slot_id,
                        "error": slot.get("api_error") or "backoff",
                        "skipped": True,
                        "slot": slot,
                    }
            proto = infer_default_protocol(api_url, slot.get("api_protocol", ""))
            try:
                fetched = self._fetcher(api_url, default_protocol=proto)
                new_url = str((fetched or {}).get("url") or "").strip()
                if not _validate_proxy_url(new_url):
                    raise ProxyApiError("代理提取接口返回了无效地址")
            except Exception as exc:
                err_msg = _sanitize_snippet(str(exc), 300)
                updated = wb_settings.update_proxy_slot(
                    self.accounts_dir,
                    slot_id,
                    {"api_error": err_msg},
                    expected_url=slot.get("url") or "",
                    expected_api_url=api_url,
                )
                if updated is None:
                    return {
                        "ok": False,
                        "id": slot_id,
                        "error": "slot configuration changed during refresh",
                        "skipped": True,
                        "slot": None,
                    }
                with self._locks_guard:
                    st = self._fail_state.get(slot_id) or {"fails": 0, "next_at": 0.0}
                    fails = int(st.get("fails", 0)) + 1
                    wait = _BACKOFF_SCHEDULE[min(fails - 1, len(_BACKOFF_SCHEDULE) - 1)]
                    self._fail_state[slot_id] = {"fails": fails, "next_at": time.time() + wait}
                self._log(
                    "%s 刷新失败 (%s): %s | api=%s"
                    % (slot_id, reason, err_msg, redact_proxy_api_url(api_url))
                )
                return {
                    "ok": False,
                    "id": slot_id,
                    "error": err_msg,
                    "slot": updated or slot,
                }

            now = int(time.time())
            with self._locks_guard:
                self._fail_state.pop(slot_id, None)
            resp_exp = int((fetched or {}).get("expires_at") or 0)
            api_ttl = int(slot.get("api_ttl", DEFAULT_API_TTL) or 0)
            if resp_exp > now + EXPIRY_LEAD_SECONDS:
                api_expires_at = resp_exp
            elif api_ttl > 0:
                api_expires_at = now + api_ttl
            else:
                api_expires_at = 0

            fields = {
                "url": new_url,
                "api_refreshed_at": now,
                "api_expires_at": api_expires_at,
                "api_error": "",
            }
            url_changed = new_url != slot.get("url")
            if url_changed:
                fields.update({
                    "ip": "",
                    "country": "",
                    "country_code": "",
                    "ip_type": "",
                    "isp": "",
                    "asn": "",
                    "probed_at": 0,
                    "health_status": "",
                    "health_fails": 0,
                    "health_checked_at": 0,
                    "health_error": "",
                })
            reply = {
                "ok": True,
                "id": slot_id,
                "url": new_url,
                "api_refreshed_at": now,
                "api_expires_at": api_expires_at,
            }
            if probe and callable(self._prober):
                try:
                    probe_res = self._prober(new_url)
                except Exception as exc:
                    probe_res = {
                        "ok": False,
                        "error": _sanitize_snippet(str(exc), 200),
                    }
                if not isinstance(probe_res, dict):
                    probe_res = {"ok": bool(probe_res)}
                probe_ok = bool(probe_res.get("ok"))
                probe_ts = int(time.time())
                if probe_ok:
                    fields["ip"] = probe_res.get("exit_ip", "")
                    fields["probed_at"] = probe_ts
                    fields.update({
                        "health_status": "healthy",
                        "health_fails": 0,
                        "health_checked_at": probe_ts,
                        "health_error": "",
                    })
                    if probe_res.get("intel_ok"):
                        fields.update({
                            "country": probe_res.get("country", ""),
                            "country_code": probe_res.get("country_code", ""),
                            "ip_type": probe_res.get("ip_type", ""),
                            "isp": probe_res.get("isp", ""),
                            "asn": probe_res.get("asn", ""),
                        })
                else:
                    try:
                        prev_fails = (0 if url_changed
                                      else max(0, int(slot.get("health_fails") or 0)))
                    except (TypeError, ValueError):
                        prev_fails = 0
                    fields.update({
                        "health_status": "unhealthy",
                        "health_fails": prev_fails + 1,
                        "health_checked_at": probe_ts,
                        "health_error": str(
                            probe_res.get("error") or "probe failed"
                        ).strip()[:200],
                    })
                for k in ("exit_ip", "latency_ms", "error", "intel_ok", "country", "country_code", "ip_type", "isp", "asn"):
                    if probe_res and k in probe_res:
                        reply[k] = probe_res[k]
                reply["probe_ok"] = probe_ok

            updated = wb_settings.update_proxy_slot(
                self.accounts_dir,
                slot_id,
                fields,
                expected_url=slot.get("url") or "",
                expected_api_url=api_url,
            )
            if updated is None:
                return {
                    "ok": False,
                    "id": slot_id,
                    "error": "slot configuration changed during refresh",
                    "skipped": True,
                    "slot": None,
                }
            self._apply_slots_to_pools()
            self._log(
                "%s 已提取新代理 (%s): %s"
                % (slot_id, reason, redact_proxy_url(new_url))
            )
            reply["slot"] = updated
            return reply

    def trigger_slot_refresh(self, slot_id, reason="proxy_error"):
        import wb_settings

        slot_id = str(slot_id or "").strip()
        if not slot_id:
            return False
        slot = wb_settings.find_proxy_slot(self.accounts_dir, slot_id)
        if not slot or not slot.get("enabled") or not slot.get("api_url"):
            return False
        now = time.time()
        with self._locks_guard:
            last = self._last_error_trigger.get(slot_id, 0.0)
            if slot_id in self._inflight or (now - last) < ERROR_REFRESH_COOLDOWN:
                return False
            self._last_error_trigger[slot_id] = now
            self._inflight.add(slot_id)

        def _worker():
            try:
                self.refresh_slot(slot_id, force=False, reason=reason, probe=False)
            finally:
                with self._locks_guard:
                    self._inflight.discard(slot_id)

        threading.Thread(target=_worker, name="wb-proxy-api-%s" % slot_id, daemon=True).start()
        return True

    def tick(self, now=None):
        import wb_settings

        cur = float(now if now is not None else time.time())
        active_ids = self._active_slot_ids()
        refreshed = 0
        for slot in wb_settings.proxy_slots(self.accounts_dir):
            if self._stop_event.is_set():
                break
            if not slot.get("enabled") or not slot.get("api_url"):
                continue
            slot_id = slot["id"]
            if slot_id not in active_ids:
                continue
            st = self._fail_state.get(slot_id)
            if st and cur < st.get("next_at", 0.0):
                continue
            cur_url = str(slot.get("url") or "").strip()
            api_ttl = int(slot.get("api_ttl", DEFAULT_API_TTL) or 0)
            api_refreshed_at = int(slot.get("api_refreshed_at") or 0)
            api_expires_at = int(slot.get("api_expires_at") or 0)
            due = False
            if not cur_url:
                due = True
            elif api_ttl > 0:
                if api_expires_at > 0:
                    due_at = api_expires_at - EXPIRY_LEAD_SECONDS
                else:
                    due_at = api_refreshed_at + api_ttl
                if api_refreshed_at > 0:
                    due_at = max(due_at, api_refreshed_at + 20)
                if cur >= due_at:
                    due = True
            if not due:
                continue
            res = self.refresh_slot(slot_id, force=False, reason="ttl", probe=False)
            if res.get("ok"):
                refreshed += 1
        return refreshed

    def _loop(self):
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception as exc:
                self._log("后台轮询异常: %s" % _sanitize_snippet(str(exc)))
            self._stop_event.wait(10)
