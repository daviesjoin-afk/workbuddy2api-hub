package main

import (
	"strings"
	"testing"
)

func TestDiskAccountsCLIDeviceToken(t *testing.T) {
	t.Setenv("WB_CN_CHAT_UPSTREAM", "")
	dir := t.TempDir()
	diskFixtureAccount(t, dir, "cli-cn", map[string]any{
		"product":     "cli",
		"deviceToken": "v3:cli-token",
	})
	p := &deepPolicy{}
	if err := diskAccounts(dir, []byte("{}"), p); err != nil || len(p.Accounts) != 1 {
		t.Fatalf("diskAccounts: err=%v accounts=%d", err, len(p.Accounts))
	}
	a := p.Accounts[0]
	if !strings.HasPrefix(a.Headers["User-Agent"], "CLI/") {
		t.Fatalf("not CLI identity: %q", a.Headers["User-Agent"])
	}
	if a.Headers["X-Device-Token"] != "v3:cli-token" {
		t.Fatalf("CLI X-Device-Token=%q, want v3:cli-token", a.Headers["X-Device-Token"])
	}
	if a.Headers["X-Device-Token-Error"] != "" {
		t.Fatalf("CLI must not carry an invented error header: %q", a.Headers["X-Device-Token-Error"])
	}
}

func TestDiskAccountsCLIWithoutTokenHasNoInventedHeader(t *testing.T) {
	t.Setenv("WB_CN_CHAT_UPSTREAM", "")
	dir := t.TempDir()
	diskFixtureAccount(t, dir, "cli-cn-empty", map[string]any{"product": "cli"})
	p := &deepPolicy{}
	if err := diskAccounts(dir, []byte("{}"), p); err != nil || len(p.Accounts) != 1 {
		t.Fatalf("diskAccounts: err=%v accounts=%d", err, len(p.Accounts))
	}
	a := p.Accounts[0]
	if a.Headers["X-Device-Token"] != "" || a.Headers["X-Device-Token-Error"] != "" {
		t.Fatalf("missing CLI token must omit both headers: %q / %q",
			a.Headers["X-Device-Token"], a.Headers["X-Device-Token-Error"])
	}
}
