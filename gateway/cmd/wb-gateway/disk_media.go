package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"workbuddy2api-hub/wb-gateway/internal/dispatch"
)

type diskMediaConfig struct {
	diskAccountOptions
	TTS         bool    `json:"tts_enabled"`
	ASR         bool    `json:"asr_enabled"`
	DailyCredit float64 `json:"daily_credit_limit"`
	Media       struct {
		PerMinute   int `json:"image_max_per_minute"`
		Concurrency int `json:"video_concurrency"`
		Duration    int `json:"video_max_seconds"`
		Daily       int `json:"daily_credits_per_key"`
	}
}

func diskMediaScope(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "text", "chat", "llm", "txt", "文本", "对话":
		return "text"
	case "media", "image", "video", "img", "媒体", "图片", "视频":
		return "media"
	}
	return ""
}

// Called before publication, after diskAccounts. Never infer media permission
// from a chat model or expose a media-only credential as an unrestricted account.
func diskMedia(dir string, raw []byte, p *deepPolicy) error {
	if p == nil || !filepath.IsAbs(dir) || !localDirectory(dir) || filepath.Clean(p.AccountsDir) != filepath.Clean(dir) {
		return errDiskPolicy
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	var cfg diskMediaConfig
	cfg.Media.PerMinute, cfg.Media.Concurrency, cfg.Media.Duration = 6, 3, 15
	if len(raw) == 0 || raw[0] != '{' || !utf8.Valid(raw) || !unambiguousJSON(raw) || json.Unmarshal(raw, &cfg) != nil {
		return errDiskPolicy
	}
	m := cfg.Media
	if m.PerMinute < 1 || m.PerMinute > 60 || m.Concurrency < 1 || m.Concurrency > 8 || m.Duration < 1 || m.Duration > 60 || m.Daily < 0 || m.Daily > 100000 {
		return errDiskPolicy
	}
	boundary := strings.ToLower(strings.TrimSpace(os.Getenv("WB_POOL_SCOPE")))
	switch boundary {
	case "", "all", "*":
		boundary = ""
		if v, ok := os.LookupEnv("WB_POOL_SEPARATION"); ok {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "0", "off", "false", "no":
				cfg.Separate = false
			default:
				cfg.Separate = true
			}
		}
	default:
		boundary = diskMediaScope(boundary)
		if boundary == "" {
			return errDiskPolicy
		}
		cfg.Separate = true
	}
	slots := map[string]string{}
	for i, s := range cfg.Slots {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			id = fmt.Sprintf("slot-%d", i+1)
		}
		if _, dup := slots[id]; dup {
			return errDiskPolicy
		}
		slots[id] = ""
		if s.Enabled == nil || *s.Enabled {
			slots[id] = strings.TrimSpace(s.URL)
		}
	}
	docs := readCredentials(dir, "")
	if docs == nil {
		return errDiskPolicy
	}
	ids := make([]string, 0, len(docs))
	for id := range docs {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	catalog, err := diskMediaCatalogs(dir, boundary)
	if err != nil {
		return err
	}
	// A non-nil budget map makes an unpriced request fail closed in mediaCall.price.
	p.MediaBudgets = map[string]deepMediaBudget{}
	if p.Features == nil {
		p.Features = map[string]bool{}
	}
	for _, k := range []string{"image", "video", "tts", "asr"} {
		p.Features[k] = false
	}
	if p.Headers == nil {
		p.Headers = map[string]map[string]string{}
	}
	if p.RouteModels == nil {
		p.RouteModels = map[string]map[string][]string{}
	}
	if p.Profiles == nil {
		p.Profiles = map[string]string{}
	}
	chat := map[string]dispatch.Account{}
	var accounts []dispatch.Account
	for _, a := range p.Accounts {
		if a.Realm != "cn" && a.Realm != "intl" {
			accounts = append(accounts, a)
			continue
		}
		chat[a.UID] = a
		delete(p.Headers, a.UID)
	}
	now := time.Now().Unix()
	for _, uid := range ids {
		doc := docs[uid]
		if doc.file.path == "" || strings.Contains(filepath.Base(doc.file.path), ".tmp.") || doc.AccessToken == "" || doc.Enabled != nil && !*doc.Enabled {
			continue
		}
		data, ok := localRead(doc.file.path)
		if !ok || sha256.Sum256(data) != doc.file.sum {
			return errDiskPolicy
		}
		var info diskAccountDetails
		if json.Unmarshal(data, &info) != nil || info.AuthFailed401 || !diskKnownAccess(data) {
			continue
		}
		pool := diskMediaScope(info.PoolScope)
		if pool == "" || boundary != "" && boundary != pool {
			continue
		}
		text := !cfg.Separate || pool == "text"
		visual := !cfg.Separate || pool == "media"
		a, existing := chat[uid]
		if !existing && !(visual && len(catalog) > 0 || text && (cfg.TTS || cfg.ASR)) {
			continue
		}
		if !existing {
			var profile string
			a, profile, ok = cfg.mediaOnly(doc, info, slots)
			if !ok {
				continue
			}
			if profile != "" {
				p.Profiles[uid] = profile
			}
		}
		stamp, ok := doc.bind(localSource(p, a), a, p, now)
		if !ok {
			continue
		}
		if !existing {
			a.Guard = cfg.accountGuard(info, a.Realm, nil)
		}
		a.Expires = stamp.until
		routes := map[string][]string{}
		a.Models = nil
		if text && existing {
			routes["chat"] = p.RouteModels[uid]["chat"]
			a.Models = slices.Clone(routes["chat"])
		}
		allowed := func(model string) bool {
			return !stamp.denied[strings.ToLower(model)] && info.ModelCooldowns[model] <= float64(now) && diskAllowsModel(info.Models, model) && diskAllowsModel(info.AllowedModels, model)
		}
		add := func(kind, model string) {
			if !slices.Contains(routes[kind], model) {
				routes[kind] = append(routes[kind], model)
			}
			if !slices.Contains(a.Models, model) {
				a.Models = append(a.Models, model)
			}
			p.Features[kind] = true
		}
		if visual && len(catalog[a.Realm]) > 0 {
			var snapshot struct {
				Used *float64 `json:"dailyCreditsToday"`
			}
			if json.Unmarshal(data, &snapshot) != nil {
				continue
			}
			available, revision := cfg.balance(info, a.Realm, snapshot.Used)
			prices := deepMediaBudget{}
			for _, item := range catalog[a.Realm] {
				if !allowed(item.name) {
					continue
				}
				price := item.price
				price.Available, price.Revision = available, revision
				price.Daily, price.PerMinute, price.Concurrency, price.MaxDuration = float64(m.Daily), m.PerMinute, m.Concurrency, m.Duration
				image := price.Image > 0 && (available == nil || *available >= price.Image)
				video := len(price.Rates) > 0 && price.Generation.MinSeconds <= m.Duration && (available == nil || *available >= item.minimum)
				if image {
					add("image", item.name)
				}
				if video {
					add("video", item.name)
				}
				if image || video {
					prices[item.name] = price
				}
			}
			if len(prices) > 0 {
				p.MediaBudgets[uid] = prices
				p.Headers[uid] = diskMediaHeaders(a.Headers)
			}
		}
		if text {
			for _, audio := range []struct {
				enabled             bool
				kind, actual, alias string
			}{
				{cfg.TTS, "tts", "hunyuan-tts-2.5", "tts-1"}, {cfg.ASR, "asr", "hunyuan-asr", "whisper-1"},
			} {
				if audio.enabled && allowed(audio.actual) {
					add(audio.kind, audio.actual)
					if allowed(audio.alias) {
						add(audio.kind, audio.alias)
					}
				}
			}
		}
		for _, kind := range []string{"image", "video", "tts", "asr"} {
			if len(routes[kind]) > 0 && allowed(kind) {
				add(kind, kind)
			}
		}
		if len(a.Models) > 0 {
			p.RouteModels[uid] = routes
			delete(chat, uid)
			accounts = append(accounts, a)
		} else {
			delete(p.Profiles, uid)
		}
	}
	for uid := range chat {
		delete(p.RouteModels, uid)
		delete(p.Profiles, uid)
	}
	p.Accounts = accounts
	return nil
}

func (c *diskMediaConfig) mediaOnly(doc diskCredential, info diskAccountDetails, slots map[string]string) (dispatch.Account, string, bool) {
	var a dispatch.Account
	proxy := strings.TrimSpace(doc.Proxy)
	if doc.ProxySlot != "" {
		proxy = slots[strings.TrimSpace(doc.ProxySlot)]
		if proxy == "" {
			return a, "", false
		}
		if !strings.Contains(proxy, "://") {
			proxy = "http://" + proxy
		}
	}
	if proxy != "" {
		proxy = diskResolveProxyTemplate(proxy, doc.UID)
		u, err := url.Parse(proxy)
		if _, ok := withUpstreamProxy(context.Background(), proxy); !ok || err != nil || u.Port() == "0" || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
			return a, "", false
		}
	}
	opts := c.diskAccountOptions
	opts.Separate = false // scope was checked before looking up this credential
	realm, base, h, profile, ok := diskIdentity(doc, info, &opts)
	if !ok || !opts.permits(info, realm) {
		return a, "", false
	}
	a = dispatch.Account{UID: doc.UID, Realm: realm, Enabled: true, URL: base + "/v2/chat/completions", Headers: h, Proxy: proxy, Priority: info.Priority, Weight: max(1, min(100, doc.Weight))}
	return a, profile, true
}

func diskMediaHeaders(base map[string]string) map[string]string {
	h := maps.Clone(base)
	for _, key := range []string{"Origin", "Referer", "X-CodeBuddy-Request", "Accept-Language", "X-Device-Token-Error", "X-Model-ID"} {
		delete(h, key)
	}
	h["Accept"] = "application/json, text/plain, */*"
	h["X-Requested-With"] = "XMLHttpRequest"
	if h["X-Enterprise-Id"] == "" {
		h["X-No-Enterprise-Id"] = "1"
	}
	return h
}

// Called under the media reservation lock. Include in-flight reservations
// because the account ledger only includes settled requests.
func (m mediaCall) diskMediaDaily(policy *deepPolicy, reserved float64) error {
	limit := policy.daily[m.account.Realm].credits
	if limit <= 0 {
		return nil
	}
	d := m.g.deep
	if d.store == nil {
		return mediaLocalFail(503, "media quota unavailable")
	}
	usage, err := d.store.DailyAccounts(policy.dayStart(time.Now()), "")
	if err != nil {
		return mediaLocalFail(503, "media quota unavailable")
	}
	if usage[m.account.UID].Credit+reserved > float64(limit)+1e-9 {
		return mediaLocalFail(402, "daily account media budget exceeded")
	}
	return nil
}
