package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"workbuddy2api-hub/wb-gateway/internal/dispatch"
)

// diskProviders extends a fresh diskAccounts/diskMedia snapshot. No discovery,
// sign-in, credential renewal, or writes to provider directories.
func diskProviders(dir string, raw []byte, p *deepPolicy) error {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	var settings diskFields
	var opts diskAccountOptions
	if p == nil || !filepath.IsAbs(dir) || !localDirectory(dir) ||
		p.AccountsDir != "" && filepath.Clean(dir) != filepath.Clean(p.AccountsDir) {
		return errDiskPolicy
	}
	if !utf8.Valid(raw) || !unambiguousJSON(raw) ||
		json.Unmarshal(raw, &settings) != nil || settings == nil || json.Unmarshal(raw, &opts) != nil {
		return errDiskPolicy
	}
	slots := map[string]string{}
	for i, s := range opts.Slots {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			id = "slot-" + strconv.Itoa(i+1)
		}
		if _, dup := slots[id]; dup {
			return errDiskPolicy
		}
		slots[id] = ""
		if s.Enabled == nil || *s.Enabled {
			slots[id] = strings.TrimSpace(s.URL)
		}
	}
	// Respect the same explicit process boundary as diskMedia.
	boundary := strings.ToLower(strings.TrimSpace(os.Getenv("WB_POOL_SCOPE")))
	if boundary == "" || boundary == "all" || boundary == "*" {
		if v, ok := os.LookupEnv("WB_POOL_SEPARATION"); ok {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "0", "off", "false", "no":
				opts.Separate = false
			default:
				opts.Separate = true
			}
		}
	} else {
		boundary = diskMediaScope(boundary)
		if boundary == "" {
			return errDiskPolicy
		}
		opts.Separate = true
	}
	now := time.Now().Unix()
	var candidates []dispatch.Account
	var texts map[string]diskCredential
	for _, realm := range []string{"codearts", "raccoon", "embeddings"} {
		var cfg diskFields
		var enabled bool
		if !settings.read(realm, &cfg) || !cfg.read("enabled", &enabled) {
			return errDiskPolicy
		}
		if realm == "embeddings" && strings.TrimSpace(os.Getenv("WB_EMBEDDINGS_ENABLED")) == "1" {
			enabled = true
		}
		if !enabled || boundary == "media" {
			continue
		}
		if realm == "embeddings" {
			texts = readCredentials(dir, "")
			if texts == nil {
				return errDiskPolicy
			}
			rows, err := diskEmbeddingRows(texts, cfg, opts, slots, p, now)
			if err != nil {
				return err
			}
			candidates = append(candidates, rows...)
			continue
		}
		rows, err := diskThirdPartyRows(filepath.Join(dir, realm), realm, cfg, slots, p, now)
		if err != nil {
			return err
		}
		candidates = append(candidates, rows...)
	}

	// A collision must not let a provider inherit another account's permissions.
	counts := map[string]int{}
	for _, a := range p.Accounts {
		counts[a.UID]++
	}
	if len(candidates) > 0 {
		// Disabled and expired text credentials still own their account IDs.
		if texts == nil {
			texts = readCredentials(dir, "")
			if texts == nil {
				return errDiskPolicy
			}
		}
		for uid := range texts {
			counts[uid]++
		}
	}
	for _, a := range candidates {
		counts[a.UID]++
	}
	sources := map[string]string{}
	for _, a := range candidates {
		if counts[a.UID] != 1 {
			continue
		}
		if a.Realm == "embeddings" {
			sources[a.UID] = a.SourceRealm
		}
		p.Accounts = append(p.Accounts, a)
	}
	p.EmbeddingRealms = sources
	if p.Features == nil {
		p.Features = map[string]bool{}
	}
	p.Features["embeddings"] = len(sources) > 0
	return nil
}

func diskProviderText(s string) bool {
	return strings.TrimSpace(s) != "" && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r > 126 }) < 0
}

func diskProviderURL(raw string, proxy bool) bool {
	if !diskProviderText(raw) || strings.ContainsAny(raw, " \\?#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 {
			return false
		}
	}
	if proxy {
		_, ok := withUpstreamProxy(context.Background(), raw)
		return ok && (u.Path == "" || u.Path == "/")
	}
	if u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "localhost"
	}
	return false
}

func diskProviderProxy(d diskCredential, slots map[string]string) (string, bool) {
	proxy := d.Proxy
	if d.ProxySlot != "" {
		proxy = slots[strings.TrimSpace(d.ProxySlot)]
		if proxy == "" {
			return "", false
		}
		if !strings.Contains(proxy, "://") {
			proxy = "http://" + proxy
		}
	}
	if proxy != "" {
		proxy = diskResolveProxyTemplate(proxy, d.UID)
	}
	return proxy, proxy == "" || diskProviderURL(proxy, true)
}

func diskProviderIDs(docs map[string]diskCredential) []string {
	ids := make([]string, 0, len(docs))
	for id, d := range docs {
		if d.file.path != "" && diskProviderText(id) && !strings.Contains(filepath.Base(d.file.path), ".tmp.") {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func diskEmbeddingRows(docs map[string]diskCredential, cfg diskFields, opts diskAccountOptions, slots map[string]string, p *deepPolicy, now int64) ([]dispatch.Account, error) {
	model, maxInputs := "bge-m3", 256
	if !cfg.read("model", &model) || !cfg.read("max_inputs", &maxInputs) {
		return nil, errDiskPolicy
	}
	// The existing wire validator caps inputs at 256. Never silently relax
	// a smaller configured cap.
	model = strings.TrimSpace(model)
	if maxInputs < 256 || maxInputs > 2048 || len(model) > 128 {
		return nil, nil
	}
	var hint string
	if prefix, rest, ok := strings.Cut(model, ":"); ok {
		switch strings.ToLower(strings.TrimSpace(prefix)) {
		case "cn", "china":
			hint = "cn"
		case "intl", "global", "international":
			hint = "intl"
		}
		if hint != "" {
			model = strings.TrimSpace(rest)
		}
	}
	if !diskProviderText(model) || strings.ContainsAny(model, "*?[") {
		return nil, nil
	}
	var out []dispatch.Account
	// An embedding-only model allowlist may exclude every chat model.
	// Reuse the same text-account gates without requiring a chat route.
	for _, uid := range diskProviderIDs(docs) {
		d := docs[uid]
		raw, ok := localRead(d.file.path)
		var info diskAccountDetails
		if !ok || sha256.Sum256(raw) != d.file.sum || !diskKnownAccess(raw) || json.Unmarshal(raw, &info) != nil || info.AuthFailed401 ||
			!diskAllowsModel(info.Models, model) || !diskAllowsModel(info.AllowedModels, model) || info.ModelCooldowns[model] > float64(now) {
			continue
		}
		realm, base, h, _, ok := diskIdentity(d, info, &opts)
		if !ok || hint != "" && hint != realm || !opts.permits(info, realm) || !diskProviderURL(base, false) || d.AccessToken == "" {
			continue
		}
		proxy, ok := diskProviderProxy(d, slots)
		if !ok {
			continue
		}
		h["Content-Type"] = "application/json"
		h["Accept"] = "application/json"
		if !diskProviderHeaders(h) {
			continue
		}
		a := dispatch.Account{UID: "embeddings:" + uid, Realm: "embeddings", SourceRealm: realm, Enabled: true, Headers: h,
			URL: strings.TrimRight(base, "/") + "/v2/embeddings", Models: []string{model}, Priority: info.Priority, Weight: max(1, min(100, d.Weight)), Proxy: proxy}
		stamp, ok := d.bind(accountSource{uid: uid, realm: realm}, a, p, now)
		if !ok || stamp.denied[strings.ToLower(model)] || stamp.until != 0 && stamp.until <= now+10 {
			continue
		}
		a.Expires = stamp.until
		out = append(out, a)
	}
	return out, nil
}

func diskProviderHeaders(h map[string]string) bool {
	for k, v := range h {
		if !diskProviderText(k) || !diskProviderText(v) {
			return false
		}
	}
	return true
}
