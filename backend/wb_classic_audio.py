"""AudioEmbeddingRoutes mixin for the public gateway. See wb_proxy for runtime composition."""

import base64
import itertools
import json
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse, parse_qs
import wb_accounts
import wb_audio
import wb_embeddings
import wb_go_outbound
import wb_media
import wb_pool_scope
import wb_pool_text
import wb_settings
import wb_watermark


def initialize(runtime):
    global app
    app = runtime


# 与 Go serveAux 的 stripSlot（容量 1、忙时立即 503）对齐：Python 去水印为纯 Python 逐像素解码，
# 大图单张耗时秒级，限制同时只跑 1 张，避免并发请求在管理 worker 内抢 GIL 与大内存缓冲拖垮面板。
_WATERMARK_STRIP_SEMAPHORE = threading.BoundedSemaphore(1)





class AudioEmbeddingRoutes:
    # ------------------------------------------------------------ 去水印（本地后处理）

    def _handle_watermark_post(self, payload):
        """`POST /v1/images/strip-watermark`：裁掉底部纯白留白。

        开关关着回 **403 而不是 404**：这条路径的存在本身不是秘密（README 里写着），
        回 403 能让调用方一眼看出「功能在，只是没开」，比一个让人怀疑拼错路径的
        404 有用。
        """
        config = wb_settings.watermark_config(app.ACCOUNTS_DIR)
        if not config["enabled"]:
            return self._error(
                403, "watermark strip is disabled (settings.watermark.enabled = false)",
                "invalid_request_error")
        if not _WATERMARK_STRIP_SEMAPHORE.acquire(blocking=False):
            return self._error(
                503, "image processor busy", "invalid_request_error")
        try:
            raw = payload.get("image")
            try:
                kind, value = wb_watermark.classify_input(raw)
                if kind == "url":
                    data = self._watermark_fetch(value)
                elif kind == "data":
                    try:
                        data = base64.b64decode(value, validate=True)
                    except Exception:
                        raise wb_watermark.NotImageError("data URL 的 base64 解不开")
                else:
                    try:
                        data = base64.b64decode(value, validate=True)
                    except Exception:
                        raise wb_watermark.NotImageError("image 既不是 URL 也不是合法 base64")
                if len(data) > wb_watermark.MAX_BYTES:
                    raise wb_watermark.TooLargeError(
                        "图片超过 %d 字节上限" % wb_watermark.MAX_BYTES)
                result, output = wb_watermark.strip(
                    data,
                    min_blank_px=payload.get("min_blank_px"),
                    keep_blank=payload.get("keep_blank"),
                    fmt=payload.get("format") or "",
                    quality=payload.get("quality"),
                    white_lum=config["white_lum"])
            except wb_watermark.StripError as exc:
                body = dict(exc.result or {})
                body["error"] = {"message": exc.message, "type": "invalid_request_error",
                                 "code": exc.code}
                return self._json(exc.status, body)
            if app._as_text(payload.get("return")) == "meta":
                return self._json(200, result)
            body = dict(result)
            mime = "image/png" if result["format"] == "png" else "image/jpeg"
            body["data_url"] = "data:%s;base64,%s" % (
                mime, base64.b64encode(output).decode("ascii"))
            return self._json(200, body)
        finally:
            _WATERMARK_STRIP_SEMAPHORE.release()

    def _watermark_fetch(self, url):
        """取 URL 上的图。**只允许上游产物域，且不跟随重定向。**

        跟随一次 302 就能把请求带去任意地址，所以这里连 3xx 都不接受：产物域本来
        就不做重定向。其它来源请调用方自己转成 data URL / base64 再传——那也顺便
        让「这张图是从哪来的」变成调用方的显式决定，而不是网关替他决定。
        """
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise wb_watermark.NotImageError("image 的 URL 只接受 http(s)")
        host = (parsed.hostname or "").lower()
        if not any(host == suffix.lstrip(".") or host.endswith(suffix)
                   for suffix in app.WATERMARK_HOST_SUFFIXES):
            raise wb_watermark.NotImageError(
                "image 的 URL 只允许上游产物域（%s）；其它来源请传 data URL 或 base64"
                % ", ".join(app.WATERMARK_HOST_SUFFIXES))

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(_NoRedirect())
        request = urllib.request.Request(url, method="GET")
        try:
            resp = opener.open(request, timeout=app.WATERMARK_FETCH_TIMEOUT)
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                raise wb_watermark.NotImageError(
                    "产物地址回了 %d 重定向，本端点不跟随" % exc.code)
            raise wb_watermark.NotImageError("下载 image 失败：HTTP %d" % exc.code)
        except Exception as exc:
            raise wb_watermark.NotImageError("下载 image 失败：%s" % exc)
        try:
            data = resp.read(wb_watermark.MAX_BYTES + 1)
        except Exception as exc:
            raise wb_watermark.NotImageError("读取 image 失败：%s" % exc)
        finally:
            try:
                resp.close()
            except Exception:
                pass
        if len(data) > wb_watermark.MAX_BYTES:
            raise wb_watermark.TooLargeError(
                "图片超过 %d 字节上限" % wb_watermark.MAX_BYTES)
        return data

    # ------------------------------------------------------------ 文本嵌入

    def _handle_embeddings_post(self, payload):
        """`POST /v1/embeddings`：OpenAI 形状的嵌入接口。

        换号与 chat 同一套：命中账号级错误就不换（换号继续打同一台设备会把同设备
        的其它账号一起送走），其余可重试错误最多换 `EMBEDDINGS_ROTATE_MAX` 个号。
        """
        config = wb_settings.embeddings_config(app.ACCOUNTS_DIR)
        if not config["enabled"]:
            return self._error(
                403, "embeddings is disabled (settings.embeddings.enabled = false)",
                "invalid_request_error")
        model = payload.get("model")
        if not isinstance(model, str) or not model.strip():
            model = config["model"]
        model, realm_hint = wb_embeddings.strip_realm_prefix(model)
        if not model:
            return self._error(400, "model 不能为空", "invalid_request_error")
        # Embedding ids live in a separate registry, but the operator's key
        # allow-list is still an authorization boundary. A key restricted to
        # chat models must not silently gain bge-m3 access through this route.
        blocked = self._key_model_error(model)
        if blocked:
            return self._error(400, blocked, "invalid_request_error")
        try:
            inputs = wb_embeddings.normalize_input(payload.get("input"))
        except wb_embeddings.EmbeddingError as exc:
            return self._error(exc.status, exc.message, "invalid_request_error")
        if len(inputs) > config["max_inputs"]:
            return self._error(
                400, "一次最多 %d 条 input（给了 %d 条）"
                % (config["max_inputs"], len(inputs)), "invalid_request_error")
        bound = self._key_realm()
        if bound and realm_hint and realm_hint != bound:
            return self._error(
                409,
                "model 前缀要求 %s 出口，但当前 API Key 绑定的是 %s 出口"
                % (realm_hint, bound),
                "invalid_request_error")
        # 与媒体同一套优先级：Key 绑定的出口 > model 前缀 > 面板默认出口。
        realm = bound or realm_hint or app.CURRENT_REALM
        excluded = set()
        tried = 0
        last = None
        started = time.time()
        guard = wb_accounts.CreditGuard(app, realm)
        while tried < app.EMBEDDINGS_ROTATE_MAX:
            try:
                account = self._pick_embedding_account(realm, model, excluded)
            except wb_embeddings.EmbeddingError as exc:
                return self._embeddings_error(exc)
            slot_ok = app.account_slot_acquire(account)
            if not slot_ok:
                excluded.add(account.uid)
                tried += 1
                continue
            try:
                try:
                    if not guard.admit(account, model, payload):
                        excluded.add(account.uid)
                        tried += 1
                        continue
                    raw = wb_embeddings.request(account, model, inputs)
                except wb_embeddings.EmbeddingError as exc:
                    last = exc
                    if exc.code == "account_restricted":
                        try:
                            account.note_restricted(detail=exc.message)
                        except Exception:
                            pass
                        try:
                            app._persist_restriction(account)
                            app.note_account_restriction(realm, account.uid)
                        except Exception:
                            pass
                        app.record_error(
                            model, exc.status, exc.message,
                            elapsed_ms=(time.time() - started) * 1000.0,
                            account=account.uid, realm=realm,
                            key=self._key_id(), kind="embedding")
                        return self._embeddings_error(exc)
                    if exc.code in ("model_not_found", "invalid_request"):
                        # 与账号无关：换号只会把同一个错误重放一遍，还白烧一次请求。
                        break
                    if exc.code == "upstream_busy":
                        break
                    try:
                        account.note_error(exc.message, model=model)
                    except Exception:
                        pass
                    excluded.add(getattr(account, "uid", ""))
                    tried += 1
                    continue
                try:
                    result = wb_embeddings.parse_response(raw, len(inputs))
                except Exception:
                    result = None
                if result is None:
                    exc = wb_embeddings.EmbeddingError(
                        "upstream_error", "上游响应格式不正确", 502)
                    app.record_error(
                        model, exc.status, exc.message,
                        elapsed_ms=(time.time() - started) * 1000.0,
                        account=account.uid, realm=realm,
                        key=self._key_id(), kind="embedding")
                    return self._embeddings_error(exc)
                try:
                    account.note_success(model=model)
                except Exception:
                    pass
                usage = raw.get("usage") if isinstance(raw, dict) else None
                app.record_usage(
                    model, usage if isinstance(usage, dict) else {},
                    stream=False,
                    elapsed_ms=(time.time() - started) * 1000.0,
                    account=account.uid, outcome="completed",
                    key=self._key_id(), realm=realm, kind="embedding")
                return self._json(200, result)
            finally:
                guard.release()
                app.account_slot_release(account)
        if last is None:
            return self._error(503, "no available account", "server_error")
        app.record_error(
            model, last.status, last.message,
            elapsed_ms=(time.time() - started) * 1000.0,
            realm=realm, key=self._key_id(), kind="embedding")
        return self._embeddings_error(last)

    def _embeddings_error(self, exc):
        return self._json(exc.status, {
            "error": {
                "message": exc.message,
                "type": ("rate_limit_error" if exc.status == 429
                         else "invalid_request_error" if exc.status < 500
                         else "server_error"),
                "code": exc.code,
            }
        })

    def _pick_embedding_account(self, realm, model_id, excluded):
        """Pick a text-pool account under the same guards as chat/audio."""
        app.apply_daily_guards()
        app.apply_reserve_credits()
        hold = app.restriction_hold_remaining(realm)
        if hold > 0:
            raise wb_embeddings.EmbeddingError(
                "restriction_hold",
                "上游账号级限制生效中（整池暂停），%d 秒后再试" % (int(hold) + 1),
                429)
        allowed = self._key_allowed_accounts()
        texts, _ = app._ensure_pools()
        if texts is None:
            raise wb_embeddings.EmbeddingError(
                "pool_unavailable", "account pool is not ready", 503)
        pinned = app.pinned_account()
        if pinned is not None:
            try:
                texts.require(pinned)
            except wb_pool_scope.ScopeViolation as exc:
                raise wb_embeddings.EmbeddingError("pool_boundary", str(exc), 403)
            except wb_pool_text.PoolBoundaryBlocked as exc:
                raise wb_embeddings.EmbeddingError("pool_boundary", str(exc), 503)
            if allowed is not None and pinned.uid not in allowed:
                raise wb_embeddings.EmbeddingError(
                    "account_not_allowed",
                    "the pinned account is not allowed by this API key",
                    403)
            if pinned.realm != realm:
                raise wb_embeddings.EmbeddingError(
                    "realm_mismatch",
                    "the pinned account belongs to a different realm",
                    409)
            if not pinned.ready(model=model_id):
                raise wb_embeddings.EmbeddingError(
                    "account_unavailable",
                    "the pinned account is unavailable: %s"
                    % pinned.unavailable_reason(model=model_id),
                    503)
            return pinned
        account = texts.pick(realm=realm, exclude=excluded, model=model_id,
                             allowed=allowed)
        if account is None:
            raise wb_embeddings.EmbeddingError(
                "no_usable_account",
                "no usable account for embeddings; " + texts.empty_detail(realm)
                + app.pool_unavailable_detail(realm, model_id, allowed),
                503)
        return account

    # ------------------------------------------------------------ 媒体（生图 / 生视频）

    def _payload_or_error_for_media(self, path="", extra_min_bytes=None):
        """媒体路由的体上限：**不小于** 24 MB，也不小于用户配置的通用上限。

        只放宽不收紧：改图的输入图是 data URL，8 MB 原图编码后约 10.7 MB，而通用
        上限默认 16 MB、还可能被 `max_payload_mb` 调小——那是给 chat 定的尺子。
        `/v1/images/edits` 同时兼容 OpenAI 标准 `multipart/form-data` 与 JSON。

        去水印传 `extra_min_bytes`：它的入参是整张图的 base64，32 MB 的图编码后
        约 43 MB，比改图还大一圈。抬上限而不是拦小图，因为这道闸的本意是防误发
        巨型载荷，不是给合法的后处理加一道尺寸税。
        """
        configured = wb_settings.max_payload_mb(app.ACCOUNTS_DIR)
        generic = configured * 1024 * 1024 if configured is not None else app.MAX_PAYLOAD_BYTES
        limit = max(generic, app.MEDIA_MAX_PAYLOAD_BYTES, extra_min_bytes or 0)
        content_type = self.headers.get("Content-Type") or ""
        if path in ("/v1/images/edits", "/images/edits") and "multipart/form-data" in content_type.lower():
            try:
                raw = self._read_raw_body(limit)
            except app.BodyTooLarge as exc:
                self._reject_body_after_reply = True
                self._error(413, "payload too large (%d bytes > %d limit)" % (exc.length, limit),
                            "invalid_request_error")
                self._drain_rejected_body(exc.length)
                self.close_connection = True
                return None
            except app.BadJSON:
                self._error(400, "invalid multipart body", "invalid_request_error")
                return None
            try:
                return self._normalize_image_payload(
                    wb_media.parse_edit_multipart(raw, content_type))
            except wb_media.MediaError as exc:
                self._media_error(exc)
                return None
        try:
            return self._normalize_image_payload(
                self._read_payload(max_bytes=limit, allow_list=False))
        except app.BodyTooLarge as exc:
            self._reject_body_after_reply = True
            self._error(413, "payload too large (%d bytes > %d limit)" % (exc.length, limit),
                        "invalid_request_error")
            self._drain_rejected_body(exc.length)
            self.close_connection = True
            return None
        except app.BadJSON:
            self._error(400, "invalid JSON body", "invalid_request_error")
            return None

    def _media_error(self, exc):
        """把 MediaError 翻成 HTTP 响应。

        状态码的分界是「谁的错」：**客户端的错回 4xx，账号 / 上游的错回 5xx**。
        把「上游账号积分不足」报成 4xx，会让客户端以为自己的请求写错了而不再重试。
        """
        mapping = {
            "INVALID_ARGS": (400, "invalid_request_error"),
            "NO_MEDIA_MODEL": (400, "invalid_request_error"),
            "REJECTED": (400, "invalid_request_error"),
            "NO_ROUTE": (404, "invalid_request_error"),
            "NO_CREDIT": (402, "insufficient_quota"),
            "RATE_LIMIT": (429, "rate_limit_error"),
            "AUTH": (502, "server_error"),
            "UPSTREAM": (502, "server_error"),
            "EMPTY_RESULT": (502, "server_error"),
            "COOLDOWN": (429, "rate_limit_error"),
            "QUEUE_FULL": (429, "rate_limit_error"),
        }
        status, err_type = mapping.get(exc.code, (502, "server_error"))
        message = exc.message or exc.code
        if exc.code in ("REJECTED", "INVALID_ARGS", "NO_MEDIA_MODEL"):
            # 这三类一分钱没花，客户端可以改完参数立刻重来——把这句话说出来，
            # 否则对方会以为要等冷却窗口。
            message += "（本次未扣积分，改完参数可立即重试）"
        # 不调 record_error()：它是按"模型名"记账的，媒体没有对应的聊天模型，
        # 塞一个假模型名会污染按模型的错误率统计。这里只写一行带 tag 的运行日志。
        app.log("media error: HTTP %d %s" % (status, message), tag="media")
        return self._error(status, message, err_type)

    def _pick_audio_account(self, realm, model_id, excluded):
        """Pick a text-pool account for TTS or ASR.

        Audio is a text-pool capability: media accounts must not receive it
        unless pool separation is disabled, and the regular account guards,
        API-key whitelist and pinned-account rules all still apply.
        """
        app.apply_daily_guards()
        app.apply_reserve_credits()
        hold = app.restriction_hold_remaining(realm)
        if hold > 0:
            raise wb_audio.AudioError(
                429, "restriction_hold",
                "upstream account restriction in effect; retry in %d seconds"
                % (int(hold) + 1), "rate_limit_error")
        allowed = self._key_allowed_accounts()
        texts, _ = app._ensure_pools()
        if texts is None:
            raise wb_audio.AudioError(
                503, "pool_unavailable", "account pool is not ready",
                "server_error")
        pinned = app.pinned_account()
        if pinned is not None:
            try:
                texts.require(pinned)
            except wb_pool_scope.ScopeViolation as exc:
                raise wb_audio.AudioError(403, "pool_boundary", str(exc),
                                          "permission_error")
            except wb_pool_text.PoolBoundaryBlocked as exc:
                raise wb_audio.AudioError(503, "pool_boundary", str(exc),
                                          "server_error")
            if allowed is not None and pinned.uid not in allowed:
                raise wb_audio.AudioError(
                    403, "account_not_allowed",
                    "the pinned account is not allowed by this API key",
                    "permission_error")
            if pinned.realm != realm:
                raise wb_audio.AudioError(
                    409, "realm_mismatch",
                    "the pinned account belongs to a different realm",
                    "invalid_request_error")
            if not pinned.ready(model=model_id):
                raise wb_audio.AudioError(
                    503, "account_unavailable",
                    "the pinned account is unavailable: %s"
                    % pinned.unavailable_reason(model=model_id),
                    "server_error")
            return pinned
        account = texts.pick(realm=realm, exclude=excluded, model=model_id,
                             allowed=allowed)
        if account is None:
            raise wb_audio.AudioError(
                503, "no_usable_account",
                "no usable account for audio; " + texts.empty_detail(realm)
                + app.pool_unavailable_detail(realm, model_id, allowed),
                "server_error")
        return account

    def _handle_audio_post(self, path, payload):
        """Serve OpenAI-compatible TTS and ASR through a WorkBuddy account."""
        is_tts = path.endswith("/speech")
        realm = self._request_realm() or app.CURRENT_REALM
        excluded = set()
        refreshed = set()
        tried = 0
        max_tries = 3
        # Raw PCM is the only container that can be handed over as it arrives:
        # a WAV header carries the clip length, which is unknown before the
        # last sample. The installation switch only permits streaming -- it
        # never forces it -- so every request that does not ask for it (no
        # stream_format, or a container that cannot be streamed) is answered
        # exactly as it was before the feature existed.
        stream_pcm = False
        if is_tts:
            try:
                body, fmt = wb_audio.normalize_tts_request(payload)
                stream_format = wb_audio.normalize_tts_stream_format(payload)
            except wb_audio.AudioError as exc:
                return self._audio_error(exc)
            model_id = wb_audio.TTS_DEFAULT_MODEL
            stream_pcm = (wb_settings.tts_stream_enabled(app.ACCOUNTS_DIR)
                          and fmt == "pcm"
                          and stream_format == "audio")
        else:
            audio = payload.get("audio") or b""
            fmt = payload.get("response_format", "json")
            model_id = "hunyuan-asr"
            filename = app._as_text(payload.get("filename")) or "audio.wav"
            mime = app._as_text(payload.get("mime")) or "audio/wav"
            upstream_body, upstream_type = wb_audio.build_asr_multipart(
                audio, filename=filename, mime=mime)
        started = time.time()
        last_error = None
        guard = wb_accounts.CreditGuard(app, realm)
        while tried < max_tries:
            try:
                account = self._pick_audio_account(realm, model_id, excluded)
            except wb_audio.AudioError as exc:
                if last_error is not None and exc.code in ("no_usable_account", "account_unavailable"):
                    break
                return self._audio_error(exc)
            slot_ok = app.account_slot_acquire(account)
            if not slot_ok:
                excluded.add(account.uid)
                tried += 1
                continue
            upstream = None
            try:
                if not guard.admit(account, model_id, payload, cost_hint=0):
                    excluded.add(account.uid)
                    tried += 1
                    continue
                renew = wb_accounts.prepare_refresh(account)
                if is_tts:
                    url = account.chat_base_url() + wb_audio.TTS_PATH
                    headers = wb_audio.tts_headers(account)
                    data = json.dumps(body).encode("utf-8")
                else:
                    url = account.chat_base_url() + wb_audio.ASR_PATH
                    headers = account.headers("chat")
                    headers["Content-Type"] = upstream_type
                    headers["Accept"] = "application/json"
                    data = upstream_body
                req = urllib.request.Request(url, data=data, method="POST",
                                             headers=headers)
                req.wb_exact_headers = list(headers.items())
                upstream = wb_go_outbound.urlopen(
                    req, kind="tts" if is_tts else "asr", timeout=120, proxy=account.proxy,
                    fallback=lambda: wb_accounts.urlopen(req, timeout=120, proxy=account.proxy))
                if is_tts and stream_pcm:
                    frames = wb_audio.iter_tts_pcm(upstream)
                    try:
                        first = next(frames)
                    except StopIteration:
                        raise wb_audio.AudioError(
                            502, "empty_tts_audio",
                            "TTS upstream returned no audio data",
                            "server_error")
                    # The first samples are on the wire from here on, so no
                    # other account can be tried any more: asking for the first
                    # chunk above is what keeps every failure that happens
                    # before any audio -- a refused account, an error frame --
                    # inside the retry loop.
                    ttft_ms = (time.time() - started) * 1000.0
                    outcome = self._send_tts_stream(first, frames)
                    account.note_success(model=model_id)
                    app.record_usage(model_id, {"credit": 0}, stream=True,
                                 elapsed_ms=(time.time() - started) * 1000.0,
                                 ttft_ms=ttft_ms,
                                 account=account.uid, outcome=outcome,
                                 key=self._key_id(), realm=realm, kind="tts")
                    return
                if is_tts:
                    pcm = wb_audio.collect_tts_pcm(upstream)
                    response, content_type = wb_audio.build_tts_response(pcm, fmt)
                else:
                    raw = upstream.read()
                    try:
                        obj = json.loads(raw.decode("utf-8", "replace"))
                    except Exception:
                        raise wb_audio.AudioError(
                            502, "invalid_asr_response",
                            "ASR upstream returned invalid JSON",
                            "server_error")
                    text = wb_audio.parse_asr_response(obj)
                account.note_success(model=model_id)
                app.record_usage(model_id, {"credit": 0}, stream=False,
                             elapsed_ms=(time.time() - started) * 1000.0,
                             account=account.uid, outcome="completed",
                             key=self._key_id(), realm=realm,
                             kind="tts" if is_tts else "asr")
                if is_tts:
                    return self._send_bytes(response, content_type)
                if fmt == "text":
                    return self._send_bytes(text.encode("utf-8"), "text/plain; charset=utf-8")
                return self._json(200, {"text": text})
            except urllib.error.HTTPError as exc:
                detail = app.read_http_error(exc, 600).decode("utf-8", "replace")
                code = app.upstream_error_code(detail)
                if exc.code == 403 and app.restriction_is_account_level(detail):
                    account.note_restricted(detail=detail)
                    app._persist_restriction(account)
                    app.note_account_restriction(realm, account.uid)
                    app.record_error(model_id, 403, detail,
                                 elapsed_ms=(time.time() - started) * 1000.0,
                                 account=account.uid, realm=realm,
                                 key=self._key_id(),
                                 kind="tts" if is_tts else "asr")
                    return self._audio_error(wb_audio.AudioError(
                        403, "account_restricted", detail,
                        "permission_error"))
                if exc.code == 401 and account.uid not in refreshed:
                    refreshed.add(account.uid)
                    try:
                        refresh_ok = renew()
                    except Exception:
                        refresh_ok = False
                    if refresh_ok:
                        continue
                    account.note_error("audio HTTP 401", cooldown=60,
                                       model=model_id, detail=detail)
                    excluded.add(account.uid)
                    tried += 1
                    last_error = wb_audio.AudioError(
                        401, code or "audio_unauthorized", detail,
                        "authentication_error", detail=detail)
                    continue
                request_scoped = wb_audio.is_request_error(code, detail)
                if exc.code == 413 or str(code) == "15052":
                    return self._audio_error(wb_audio.AudioError(
                        413, "audio_too_large", detail,
                        "invalid_request_error"))
                if request_scoped or exc.code in (400, 404):
                    status = 400 if request_scoped else exc.code
                    return self._audio_error(wb_audio.AudioError(
                        status, code or "audio_request_error", detail,
                        "invalid_request_error"))
                if exc.code in (402, 429) or exc.code >= 500:
                    account.note_error("audio HTTP %d" % exc.code,
                                       cooldown=60, model=model_id,
                                       detail=detail)
                    excluded.add(account.uid)
                    tried += 1
                    last_error = wb_audio.AudioError(
                        exc.code, code or "audio_upstream_error", detail,
                        "server_error", detail=detail)
                    continue
                return self._audio_error(wb_audio.AudioError(
                    exc.code, code or "audio_upstream_error", detail,
                    "server_error"))
            except wb_audio.AudioError as exc:
                if exc.status in (400, 413, 429):
                    return self._audio_error(exc)
                account.note_error(exc.message[:160], cooldown=60,
                                   model=model_id, detail=exc.detail)
                excluded.add(account.uid)
                tried += 1
                last_error = exc
                continue
            except Exception as exc:
                if wb_accounts.is_tls_verify_error(exc):
                    return self._audio_error(wb_audio.AudioError(
                        502, "tls_verify_failed",
                        wb_accounts.tls_verify_hint(exc), "server_error"))
                account.note_error(str(exc)[:160], cooldown=60,
                                   model=model_id)
                excluded.add(account.uid)
                tried += 1
                last_error = wb_audio.AudioError(
                    502, "audio_transport_error", str(exc) or "audio transport error",
                    "server_error")
                continue
            finally:
                guard.release()
                app.account_slot_release(account)
                if upstream is not None:
                    try:
                        upstream.close()
                    except Exception:
                        pass
        return self._audio_error(wb_audio.exhausted_error(last_error))

    def _send_tts_stream(self, first, frames):
        """Write raw PCM to the client as it arrives; return the ledger outcome.

        The body is framed as HTTP/1.1 chunked transfer encoding, which is how
        the OpenAI speech endpoint streams audio: the connection stays usable
        and the client can start playing on the first chunk instead of waiting
        for a body delimited by the connection closing. The headers go out only
        once the first chunk is in hand, so a caller that has not committed yet
        can still fail the request with a status instead of a half-sent clip.
        """
        self.send_response(200)
        self.send_header("Content-Type", "audio/pcm")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        if app.cors_origin_allowed(self.path):
            self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        try:
            for chunk in itertools.chain([first], frames):
                self.wfile.write(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
                self.wfile.flush()
            # The terminating chunk is what tells the client the clip is whole.
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return "completed"
        except wb_audio.AudioError as exc:
            # The status line is long gone, so a stream that dies mid-body can
            # only stop here. Leaving the terminating chunk out is deliberate:
            # it makes the client see a truncated body instead of a clip that
            # silently ends early.
            app.log("tts stream ended early: %s" % exc.message, tag="media")
            return "upstream_aborted"
        except (BrokenPipeError, ConnectionResetError):
            # The client stopped listening; there is nobody left to report to.
            return "client_aborted"

    def _audio_error(self, exc):
        """Translate an AudioError without losing its protocol code."""
        self._handle_expect_continue()
        self._discard_body()
        return self._json(exc.status, exc.payload())

    def _audio_payload_or_error(self, path):
        """Read and validate the audio body for TTS or ASR."""
        if path.endswith("/transcriptions"):
            try:
                raw = self._read_raw_body(wb_audio.ASR_REQUEST_MAX_BYTES)
            except app.BodyTooLarge as exc:
                self._reject_body_after_reply = True
                self._error(413, "audio too large (%d bytes > %d limit)"
                            % (exc.length, wb_audio.ASR_REQUEST_MAX_BYTES),
                            "invalid_request_error")
                self._drain_rejected_body(exc.length)
                self.close_connection = True
                return None
            except app.BadJSON:
                self._error(400, "invalid audio body", "invalid_request_error")
                return None
            try:
                audio, response_format = wb_audio.parse_asr_multipart(
                    raw, self.headers.get("Content-Type") or "")
            except wb_audio.AudioError as exc:
                self._audio_error(exc)
                return None
            if len(audio) > wb_audio.ASR_MAX_BYTES:
                self._audio_error(wb_audio.AudioError(
                    413, "audio_too_large",
                    "audio exceeds the 3 MB upstream limit",
                    "invalid_request_error"))
                return None
            return {"audio": audio, "response_format": response_format}
        try:
            return self._read_payload(max_bytes=app.MAX_PAYLOAD_BYTES, allow_list=False)
        except app.BodyTooLarge as exc:
            self._reject_body_after_reply = True
            self._error(413, "payload too large (%d bytes > %d limit)"
                        % (exc.length, app.MAX_PAYLOAD_BYTES),
                        "invalid_request_error")
            self._drain_rejected_body(exc.length)
            self.close_connection = True
            return None
        except app.BadJSON:
            self._error(400, "invalid JSON body", "invalid_request_error")
            return None
