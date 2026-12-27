package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"workbuddy2api-hub/wb-gateway/internal/dispatch"
)

const (
	mediaInputLimit = 8 << 20
	mediaASRLimit   = 3 << 20
	mediaBodyLimit  = 32 << 20
)

type mediaFailure struct {
	local   bool
	status  int
	message string
}

func (e *mediaFailure) Error() string          { return e.message }
func mediaFail(code int, message string) error { return &mediaFailure{status: code, message: message} }

// Local policy, budget and storage errors must not penalize the shared account.
func mediaLocalFail(code int, message string) error {
	return &mediaFailure{status: code, message: message, local: true}
}

type mediaResult struct {
	status int
	mime   string
	data   []byte
	usage  map[string]any
}

type mediaCall struct {
	g       *gateway
	account dispatch.Account
	origin  string
	ctx     context.Context
}

func mediaText(v any) string { s, _ := v.(string); return strings.TrimSpace(s) }

func mediaJSONResult(status int, body, usage map[string]any) (mediaResult, error) {
	b, err := json.Marshal(body)
	return mediaResult{status, "application/json; charset=utf-8", b, usage}, err
}

// deepMedia owns successful response writes only. Admission, model selection,
// endpoint switches and settlement belong to the standalone dispatcher.
func (g *gateway) deepMedia(w http.ResponseWriter, r *http.Request, account dispatch.Account, model string) (map[string]any, int, error) {
	u, err := url.Parse(account.URL)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || g.upstream == nil {
		return nil, 502, errors.New("invalid media upstream")
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	if path == r.URL.Path {
		path = strings.TrimPrefix(path, "/")
	}
	m := mediaCall{g, account, u.Scheme + "://" + u.Host, r.Context()}
	result, err := m.execute(path, model, r)
	if err != nil {
		var failure *mediaFailure
		switch {
		case errors.As(err, &failure):
			return result.usage, failure.status, err
		case errors.Is(err, context.Canceled):
			return result.usage, 499, err
		case errors.Is(err, context.DeadlineExceeded):
			return result.usage, 504, err
		default:
			return result.usage, 502, errors.New("media upstream failed")
		}
	}
	w.Header().Set("Content-Type", result.mime)
	w.Header().Set("Content-Length", strconv.Itoa(len(result.data)))
	w.WriteHeader(result.status)
	_, err = w.Write(result.data)
	return result.usage, result.status, err
}

func (m mediaCall) execute(path, model string, r *http.Request) (mediaResult, error) {
	if strings.HasPrefix(path, "videos/") {
		return m.videoStatus(r, path)
	}
	if r.Method != http.MethodPost {
		return mediaResult{}, mediaFail(405, "media requires POST")
	}
	switch path {
	case "audio/transcriptions":
		return m.asr(r)
	case "images/generations", "images/edits", "videos":
		// Route placeholders cannot be sent to a paid endpoint. Resolve the
		// actual catalogue ID before key authorization and admission.
		if model == "" || strings.EqualFold(model, "image") || strings.EqualFold(model, "video") {
			return mediaResult{}, mediaFail(400, "media model required")
		}
	case "audio/speech":
	default:
		return mediaResult{}, mediaFail(404, "unknown media route")
	}
	raw, err := mediaRead(r.Body, mediaBodyLimit, 413)
	if err != nil {
		return mediaResult{}, err
	}
	var p map[string]any
	if path == "images/edits" && strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/") {
		p, err = mediaEditForm(raw, r.Header.Get("Content-Type"))
		if err != nil {
			return mediaResult{}, err
		}
	} else if json.Unmarshal(raw, &p) != nil || p == nil {
		return mediaResult{}, mediaFail(400, "invalid media JSON")
	}
	switch path {
	case "audio/speech":
		return m.speech(p)
	case "videos":
		return m.video(model, p, r)
	default:
		price, err := m.price(model)
		if err != nil {
			return mediaResult{}, err
		}
		if price == nil {
			return m.image(path, model, p)
		}
		key, err := m.reserveBudget(r, price, price.Image, false)
		if err != nil {
			return mediaResult{}, err
		}
		result, err := m.image(path, model, p)
		m.finishBudget(key, price.Image, result.usage, false)
		return result, err
	}
}

func mediaRead(src io.Reader, max int64, code int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(src, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, mediaFail(code, "media size limit exceeded")
	}
	return data, nil
}

func mediaParts(data []byte, ct string, visit func(*multipart.Part, []byte) error) error {
	typ, params, err := mime.ParseMediaType(ct)
	if err != nil || typ != "multipart/form-data" || params["boundary"] == "" {
		return mediaFail(400, "multipart/form-data required")
	}
	reader := multipart.NewReader(bytes.NewReader(data), params["boundary"])
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return mediaFail(400, "invalid multipart body")
		}
		b, err := io.ReadAll(part)
		if err != nil {
			return mediaFail(400, "truncated multipart body")
		}
		if err = visit(part, b); err != nil {
			return err
		}
	}
}

// RoundTrip never follows redirects. A non-rewindable request body prevents
// transport retries even if an account supplies an idempotency header.
func (m mediaCall) send(ctx context.Context, transport *http.Transport, method, target, ct, accept string, body []byte, auth bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, io.NopCloser(bytes.NewReader(body)))
	if err != nil {
		return nil, mediaFail(502, "invalid media request")
	}
	req.ContentLength = int64(len(body))
	if auth {
		for k, v := range m.account.Headers {
			req.Header.Set(k, v)
		}
		if m.g != nil && m.g.deep != nil {
			if p := m.g.deep.policy.Load(); p != nil && p.AccountsDir != "" {
				freshDevTok := resolveDiskDeviceToken(p.AccountsDir, readDiskUpstreamDeviceConfig(p.AccountsDir), m.account.Realm, m.account.UID, p.AccountDeviceTokens[m.account.UID], "")
				if freshDevTok != "" {
					req.Header.Set("X-Device-Token", freshDevTok)
				} else {
					req.Header.Del("X-Device-Token")
				}
			}
		}
		cleanHeaders(req.Header)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := transport.RoundTrip(m.g.trace(req))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, mediaFail(502, "media transport failed")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		status := resp.StatusCode
		if status < 400 || status == 401 || status == 403 {
			status = 502
		}
		return nil, mediaFail(status, fmt.Sprintf("media upstream HTTP %d", resp.StatusCode))
	}
	return resp, nil
}

func (m mediaCall) accountContext(timeout time.Duration) (context.Context, context.CancelFunc, error) {
	ctx, ok := withUpstreamProxy(m.ctx, m.account.Proxy)
	if !ok {
		return nil, nil, mediaFail(502, "invalid media proxy")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	return ctx, cancel, nil
}

func (m mediaCall) post(path string, body any, timeout time.Duration) (map[string]any, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	ctx, cancel, err := m.accountContext(timeout)
	if err != nil {
		return nil, err
	}
	defer cancel()
	resp, err := m.send(ctx, m.g.upstream, "POST", m.origin+path, "application/json", "application/json", b, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := mediaRead(resp.Body, mediaBodyLimit, 502)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Code any
		Data map[string]any
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Data == nil || (envelope.Code != nil && fmt.Sprint(envelope.Code) != "0") {
		return nil, mediaFail(502, "invalid media upstream result")
	}
	return envelope.Data, nil
}

func mediaDimensions(v string) (int, int, error) {
	if v == "" || strings.EqualFold(v, "auto") {
		return 1024, 1024, nil
	}
	x, y, _ := strings.Cut(strings.ReplaceAll(strings.ToLower(v), "×", "x"), "x")
	w, e1 := strconv.Atoi(strings.TrimSpace(x))
	h, e2 := strconv.Atoi(strings.TrimSpace(y))
	if e1 != nil || e2 != nil || w < 16 || h < 16 {
		return 0, 0, mediaFail(400, "invalid image size")
	}
	return w, h, nil
}
