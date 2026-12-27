package main

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"
)

func diskRealmHint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		host = strings.ToLower(raw)
	}
	for _, domain := range []string{"copilot.tencent.com", "codebuddy.cn", "workbuddy.cn", "workbuddy.ai", "codebuddy.ai"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			if strings.HasSuffix(domain, ".ai") {
				return "intl"
			}
			return "cn"
		}
	}
	return ""
}

func identityOS() string {
	if v := strings.TrimSpace(os.Getenv("WB_IDENTITY_OS")); v != "" {
		return v
	}
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "MacOS"
	case "linux":
		return "Linux"
	default:
		return "Linux"
	}
}

func identityArch() string {
	if v := strings.TrimSpace(os.Getenv("WB_IDENTITY_ARCH")); v != "" {
		return v
	}
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	case "arm64":
		return "arm64"
	case "386":
		return "ia32"
	default:
		return "x64"
	}
}

func clientPlatform() string {
	if v := strings.TrimSpace(os.Getenv("WB_IDENTITY_OS")); v != "" {
		low := strings.ToLower(v)
		switch low {
		case "macos", "darwin":
			return "macos"
		case "windows", "win32":
			return "windows"
		default:
			return low
		}
	}
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	default:
		return runtime.GOOS
	}
}

func identityVersion(opts *diskAccountOptions, key, fallback string) string {
	if opts != nil && opts.IdentityVersions != nil {
		if v := strings.TrimSpace(opts.IdentityVersions[key]); v != "" {
			return v
		}
	}
	return fallback
}

func identityNodeVersion(opts *diskAccountOptions) string {
	if opts != nil && opts.IdentityVersions != nil {
		if v := strings.TrimSpace(opts.IdentityVersions["node"]); v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(os.Getenv("WB_IDENTITY_NODE_VERSION")); v != "" {
		return v
	}
	return "v22.21.1"
}

func diskIdentity(doc diskCredential, info diskAccountDetails, opts *diskAccountOptions) (realm, base string, h map[string]string, profile string, ok bool) {
	realm = doc.Realm
	token := doc.AccessToken
	if strings.ContainsAny(token, " \r\n\t") || strings.TrimSpace(doc.UID) == "" {
		return
	}
	if staticKey(token) {
		if realm != "" && realm != "cn" || len(token) <= 3 {
			return
		}
		realm = "cn"
	} else {
		var claims struct {
			Iss          string
			EnterpriseID string `json:"enterprise_id"`
		}
		if parts := strings.Split(token, "."); len(parts) == 3 {
			raw, e := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
			if e == nil && json.Valid(raw) {
				if !unambiguousJSON(raw) || json.Unmarshal(raw, &claims) != nil {
					return
				}
				if sub, _ := tokenClaims(token); sub != "" && sub != doc.UID {
					return
				}
				if info.EnterpriseID == "" {
					info.EnterpriseID = claims.EnterpriseID
				}
			}
		}
		hint := diskRealmHint(claims.Iss)
		if hint == "" {
			hint = diskRealmHint(info.Domain)
		}
		if realm == "" {
			realm = hint
		}
		if hint != "" && hint != realm {
			return
		}
	}
	if realm != "cn" && realm != "intl" {
		return
	}
	domain, origin, lang := "www.workbuddy.ai", "https://www.workbuddy.ai", "en-US"
	if realm == "cn" {
		domain, origin, lang = "copilot.tencent.com", "https://www.codebuddy.cn", "zh-CN"
		if info.Product == "vscode" {
			domain = "www.workbuddy.cn"
		}
	}
	base = "https://" + domain
	if override := strings.TrimSpace(os.Getenv("WB_CN_CHAT_UPSTREAM")); realm == "cn" && info.Product != "vscode" && override != "" {
		u, e := url.Parse(override)
		if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
			return
		}
		// Cleartext overrides are restricted to isolated loopback deployments.
		if u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() && u.Hostname() != "localhost") {
			return
		}
		base = strings.TrimRight(override, "/")
	}
	turn, msg := newChatID("", 16), newChatID("", 16)
	conv := accountConversationID(doc.UID, info.Product != "vscode")
	h = map[string]string{
		"Content-Type": "application/json", "Accept": "application/json",
		"Authorization": "Bearer " + token, "X-User-Id": doc.UID, "X-Domain": domain,
		"X-Agent-Intent": "craft", "X-Agent-Type": "main", "X-Product": "SaaS",
		"X-Conversation-ID": conv, "X-Conversation-Request-ID": turn, "X-Conversation-Message-ID": msg, "X-Request-ID": msg,
	}
	if staticKey(token) {
		h["X-API-Key"] = token
	}
	if info.EnterpriseID != "" {
		h["X-Enterprise-Id"] = info.EnterpriseID
		h["X-Tenant-Id"] = info.EnterpriseID
	}
	switch info.Product {
	case "", "workbuddy":
		ver := identityVersion(opts, "desktop_intl", "5.13.4")
		name := "workbuddy-ai"
		cli := identityVersion(opts, "desktop_cli", "2.185.0")
		if realm == "cn" {
			ver = identityVersion(opts, "desktop_cn", "5.13.2")
			name = "WorkBuddy"
			cli = identityVersion(opts, "desktop_cli", "2.185.0")
		}
		h["X-IDE-Name"], h["X-IDE-Type"], h["X-IDE-Version"] = "WorkBuddy", "WorkBuddy", ver
		h["X-Client-Platform"], h["X-Client-Product"], h["X-Client-Version"] = clientPlatform(), name, ver
		h["User-Agent"] = "WorkBuddy/" + ver + " WorkBuddy/" + ver + " CLI/" + cli
		h["X-Private-Data"] = "true"
		if opts.Compat {
			profile = "desktop_compat"
			h["X-Agent-Runtime"] = "local-agent"
			h["X-Agent-Core"] = "agent-cli"
			if staticKey(token) {
				h["X-Auth-Method"] = "api_key"
			} else {
				h["X-Auth-Method"] = "bearer"
				ui := map[string]string{
					"uin":          doc.UID,
					"token_source": "bearer",
				}
				if info.EnterpriseID != "" {
					ui["owner_uin"] = info.EnterpriseID
				}
				if rawUI, err := json.Marshal(ui); err == nil {
					h["X-Userinfo"] = base64.StdEncoding.EncodeToString(rawUI)
				}
			}
			h["X-Feature-Module"] = "chat"
			h["baggage"] = "buddyId=,buddyName=,codebuddy.session_id=" + conv + ",codebuddy.conversation_request_id=" + turn
		}
	case "cli":
		profile = "cli"
		cliVer := identityVersion(opts, "cli", "2.191.9")
		h["X-IDE-Name"], h["X-IDE-Type"], h["X-IDE-Version"] = "CLI", "CLI", cliVer
		h["User-Agent"] = "CLI/" + cliVer + " CodeBuddy/" + cliVer
		h["X-Agent-Runtime"] = "other"
		h["X-Agent-Core"] = "agent-cli"
		h["X-Private-Data"] = "false"
		if info.EnterpriseID != "" {
			h["X-Private-Data"] = "true"
		}
	case "vscode":
		profile = "vscode"
		h["X-IDE-Name"], h["X-IDE-Type"], h["X-IDE-Version"] = "VSCode", "VSCode", "1.151.1"
		h["X-Product-Version"], h["X-Env-ID"] = "4.12.44272834", "production"
		h["User-Agent"] = "VSCode/1.151.1 CodeBuddy/4.12.44272834"
		h["X-Request-ID"], h["X-Request-Trace-Id"], h["X-Model-ID"] = turn, newChatID("", 16), "snapshot"
		if realm == "intl" {
			h["X-Private-Data"] = "true"
		}
	default:
		return
	}
	if profile != "vscode" {
		h["X-Agent-Purpose"] = "conversation"
		h["X-Root-Request-ID"] = turn
	}
	if profile == "cli" || profile == "desktop_compat" {
		h["x-stainless-lang"] = "js"
		h["x-stainless-package-version"] = identityVersion(opts, "sdk", "7.39.0")
		h["x-stainless-os"] = identityOS()
		h["x-stainless-arch"] = identityArch()
		h["x-stainless-runtime"] = "node"
		h["x-stainless-runtime-version"] = identityNodeVersion(opts)
		h["x-stainless-retry-count"] = "0"
		if profile == "cli" {
			h["x-stainless-timeout"] = "1200"
		}
	} else {
		h["Accept"] = "application/json, text/plain, */*"
		h["Origin"], h["Referer"], h["Accept-Language"] = origin, origin+"/", lang
		h["X-Requested-With"], h["X-CodeBuddy-Request"] = "XMLHttpRequest", "1"
	}
	devTok := resolveDiskDeviceToken(opts.AccountsDir, opts.Upstream, realm, doc.UID, info.DeviceToken, info.Device)
	// Since CodeBuddy CLI 2.192.0 the official CLI also sends X-Device-Token
	// (TuringShield) on model/auth requests; CLI, VSCode and WorkBuddy share the
	// same five-layer resolver and realm boundary.
	if devTok != "" {
		h["X-Device-Token"] = devTok
	} else if profile == "vscode" && info.EnterpriseID == "" {
		h["X-Device-Token-Error"] = "sdk_not_initialized"
	}
	if opts.Identity.Private == "true" || opts.Identity.Private == "false" {
		h["X-Private-Data"] = opts.Identity.Private
	}
	for _, v := range h {
		if strings.IndexFunc(v, func(r rune) bool { return r < 32 || r == 127 }) != -1 {
			return
		}
	}
	ok = true
	return
}
