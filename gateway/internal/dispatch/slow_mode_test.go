package dispatch

import (
	"context"
	"testing"
	"time"
)

func TestSlowModeUsesNextAccountWhenPinnedIsBusy(t *testing.T) {
	pool := New()
	now := time.Unix(1700000000, 0)
	pool.now = func() time.Time { return now }

	cfg := Config{
		Limit:  10,
		WaitMS: 2000,
		Keys:   []Key{{ID: "k1", Secret: "s1", Enabled: true}},
		Accounts: []Account{
			{UID: "cn-a", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
			{UID: "cn-b", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
			{UID: "intl-a", Realm: "intl", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
			{UID: "intl-b", Realm: "intl", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
		},
		SlowMode: SlowModeConfig{
			Enabled:          true,
			Realms:           []string{"cn"},
			MaxConcurrent:    1,
			SingleConnection: true,
		},
	}

	// Sequential calls with different sessions stay strictly on cn-a.
	for i := 0; i < 3; i++ {
		l, code, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1", Session: string(rune('a' + i))}, nil)
		if err != nil || code != 200 {
			t.Fatalf("call %d failed: code=%d err=%v", i, code, err)
		}
		if l.Account.UID != "cn-a" {
			t.Fatalf("expected locked cn-a, got %s", l.Account.UID)
		}
		l.Release(200)
	}

	// Hold cn-a busy: a second concurrent cn session must go to cn-b instead
	// of queueing behind cn-a.
	first, code, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1", Session: "s1"}, nil)
	if err != nil || code != 200 || first.Account.UID != "cn-a" {
		t.Fatalf("first failed: %v %d", err, code)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel2()
	second, code, err := pool.Acquire(ctx2, cfg, Input{Secret: "s1", Realm: "cn", Model: "m1", Session: "s2"}, nil)
	if err != nil || code != 200 || second.Account.UID != "cn-b" {
		t.Fatalf("second concurrent session should use cn-b, got code=%d err=%v", code, err)
	}

	// Both cn accounts are full now: a third session queues until one frees.
	type res struct {
		uid string
		err error
	}
	done := make(chan res, 1)
	go func() {
		l, _, e := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1", Session: "s3"}, nil)
		if e != nil {
			done <- res{err: e}
			return
		}
		uid := l.Account.UID
		l.Release(200)
		done <- res{uid: uid}
	}()

	time.Sleep(60 * time.Millisecond)
	select {
	case got := <-done:
		t.Fatalf("third session should wait while both cn accounts are full, got %+v", got)
	default:
	}

	// intl is not part of slow mode and must not be blocked by the cn waiter.
	intlCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	intl1, code, err := pool.Acquire(intlCtx, cfg, Input{Secret: "s1", Realm: "intl", Model: "m1", Session: "i1"}, nil)
	if err != nil || code != 200 {
		t.Fatalf("intl blocked by slow-mode cn waiter: code=%d err=%v", code, err)
	}
	intl2, code, err := pool.Acquire(intlCtx, cfg, Input{Secret: "s1", Realm: "intl", Model: "m1", Session: "i2"}, nil)
	if err != nil || code != 200 {
		t.Fatalf("second intl blocked: code=%d err=%v", code, err)
	}
	if intl1.Account.UID == intl2.Account.UID {
		t.Fatalf("expected non-slow-mode intl to spread across accounts, both got %s", intl1.Account.UID)
	}
	intl1.Release(200)
	intl2.Release(200)

	first.Release(200)
	second.Release(200)
	got := <-done
	if got.err != nil || (got.uid != "cn-a" && got.uid != "cn-b") {
		t.Fatalf("expected queued waiter to run on a freed cn account, got uid=%q err=%v", got.uid, got.err)
	}
}

func TestSlowModeSwitchesOnlyOnLimitAndStaysOnNewAccount(t *testing.T) {
	pool := New()
	now := time.Unix(1700000000, 0)
	pool.now = func() time.Time { return now }

	cfg := Config{
		Limit:  10,
		WaitMS: 1000,
		Keys:   []Key{{ID: "k1", Secret: "s1", Enabled: true}},
		Accounts: []Account{
			{UID: "cn-a", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
			{UID: "cn-b", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
		},
		SlowMode: SlowModeConfig{
			Enabled:          true,
			Realms:           []string{"cn"},
			MaxConcurrent:    2,
			SingleConnection: true,
		},
	}

	// Start on cn-a, hit 429 -> cooldown cn-a.
	l1, _, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1"}, nil)
	if err != nil || l1.Account.UID != "cn-a" {
		t.Fatalf("expected cn-a, got %v err=%v", l1, err)
	}
	l1.Release(429)

	// Next request switches to cn-b.
	l2, _, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1"}, nil)
	if err != nil || l2.Account.UID != "cn-b" {
		t.Fatalf("expected switch to cn-b after 429, got %v err=%v", l2, err)
	}
	l2.Release(200)

	// Even after cn-a cooldown expires, pool stays locked on cn-b.
	now = now.Add(10 * time.Minute)
	l3, _, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1"}, nil)
	if err != nil || l3.Account.UID != "cn-b" {
		t.Fatalf("expected to stay locked on cn-b after recovery, got %v err=%v", l3, err)
	}
	l3.Release(200)
	if pool.SlowActive("cn") != "cn-b" {
		t.Fatalf("expected SlowActive(cn)=cn-b, got %q", pool.SlowActive("cn"))
	}
}

func TestSlowModePreferExpiringOrder(t *testing.T) {
	pool := New()
	now := time.Unix(1700000000, 0)
	pool.now = func() time.Time { return now }

	cfg := Config{
		Limit:  10,
		WaitMS: 1000,
		Keys:   []Key{{ID: "k1", Secret: "s1", Enabled: true}},
		Accounts: []Account{
			{UID: "no-exp", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
			{UID: "later", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}, Schedule: CreditSchedule{SoonestUntil: now.Unix() + 10*86400}},
			{UID: "soonest", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}, Schedule: CreditSchedule{SoonestUntil: now.Unix() + 3600}},
		},
		SlowMode: SlowModeConfig{
			Enabled:          true,
			Realms:           []string{"cn"},
			MaxConcurrent:    1,
			SingleConnection: true,
			PreferExpiring:   true,
		},
	}

	// Initial pick chooses soonest expiring account even though it's last in slice.
	l1, _, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1"}, nil)
	if err != nil || l1.Account.UID != "soonest" {
		t.Fatalf("expected soonest, got %v err=%v", l1, err)
	}
	l1.Release(200)

	// Stays locked on soonest.
	l2, _, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1"}, nil)
	if err != nil || l2.Account.UID != "soonest" {
		t.Fatalf("expected locked soonest, got %v err=%v", l2, err)
	}
	// Hit 429 on soonest -> switches to next soonest (later), not no-exp!
	l2.Release(429)

	l3, _, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1"}, nil)
	if err != nil || l3.Account.UID != "later" {
		t.Fatalf("expected switch to later, got %v err=%v", l3, err)
	}
	l3.Release(429)

	// When both expiring accounts are limited, falls back to no-exp.
	l4, _, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1"}, nil)
	if err != nil || l4.Account.UID != "no-exp" {
		t.Fatalf("expected fallback to no-exp, got %v err=%v", l4, err)
	}
	l4.Release(200)
}

func TestSlowModeCustomConcurrencyCap(t *testing.T) {
	pool := New()
	now := time.Unix(1700000000, 0)
	pool.now = func() time.Time { return now }

	cfg := Config{
		Limit:  10,
		WaitMS: 2000,
		Keys:   []Key{{ID: "k1", Secret: "s1", Enabled: true}},
		Accounts: []Account{
			{UID: "cn-a", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
			{UID: "cn-b", Realm: "cn", Enabled: true, URL: "https://example.com/v2/chat/completions", Models: []string{"m1"}},
		},
		SlowMode: SlowModeConfig{
			Enabled:          true,
			Realms:           []string{"cn"},
			MaxConcurrent:    3,
			SingleConnection: true,
		},
	}

	// First 3 concurrent leases fill cn-a to its per-account cap of 3.
	held := make([]*Lease, 0, 3)
	for i := 0; i < 3; i++ {
		l, code, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1", Session: string(rune('a' + i))}, nil)
		if err != nil || code != 200 {
			t.Fatalf("lease %d failed: code=%d err=%v", i, code, err)
		}
		if l.Account.UID != "cn-a" {
			t.Fatalf("lease %d expected cn-a, got %s", i, l.Account.UID)
		}
		held = append(held, l)
	}

	// A 4th request must use cn-b (free) instead of queueing on cn-a.
	ctx4, cancel4 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel4()
	l4, code, err := pool.Acquire(ctx4, cfg, Input{Secret: "s1", Realm: "cn", Model: "m1", Session: "d"}, nil)
	if err != nil || code != 200 || l4.Account.UID != "cn-b" {
		t.Fatalf("4th request should use cn-b, got code=%d err=%v", code, err)
	}
	l4.Release(200)

	// The pin moved to cn-b when it served the overflow session; once cn-a
	// frees a slot, the next sequential request stays on the new pin (cn-b).
	held[0].Release(200)
	l5, code, err := pool.Acquire(context.Background(), cfg, Input{Secret: "s1", Realm: "cn", Model: "m1", Session: "e"}, nil)
	if err != nil || code != 200 || l5.Account.UID != "cn-b" {
		t.Fatalf("expected next request on the new pin cn-b, got code=%d err=%v", code, err)
	}
	l5.Release(200)
	held[1].Release(200)
	held[2].Release(200)
}
