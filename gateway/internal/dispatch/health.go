package dispatch

import (
	"strings"
	"time"
)

type accountHealth struct {
	latency                time.Duration
	sampled, degradedUntil time.Time
}

type throttle struct {
	delay time.Duration
	last  time.Time
}

// ObserveHeaders measures upstream time to headers. Streaming duration includes
// the client reading the body and is deliberately excluded.
func (p *Pool) ObserveHeaders(uid string, elapsed time.Duration) {
	if uid == "" || elapsed <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	h := p.health[uid]
	if h.sampled.IsZero() || now.Sub(h.sampled) >= 2*time.Minute {
		h.latency = elapsed
	} else {
		h.latency += (elapsed - h.latency) / 4
	}
	h.sampled = now
	p.health[uid] = h
}

// Honor an explicit Retry-After immediately, even while the lease is still
// settling. Release(429) independently applies the local backoff floor.
func (p *Pool) RetryAfter(uid, model string, delay time.Duration) {
	model = strings.ToLower(strings.TrimSpace(model))
	if uid == "" || model == "" || delay <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	target := scope{uid, model}
	until := p.now().Add(min(delay, 24*time.Hour))
	if until.After(p.cooldown[target]) {
		p.cooldown[target] = until
		p.notifyLocked()
	}
}

// HoldUntil applies an upstream-provided absolute model reset deadline. Unlike
// a retry-after duration this is not clamped or extended: it is the quota
// window boundary, and callers persist it in the cooldown snapshot.
func (p *Pool) HoldUntil(uid, model string, until time.Time) {
	model = strings.ToLower(strings.TrimSpace(model))
	if uid == "" || model == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !until.After(p.now()) {
		return
	}
	target := scope{uid, model}
	if until.After(p.cooldown[target]) {
		p.cooldown[target] = until
		p.notifyLocked()
	}
}

// CooldownAccount places all models for uid on hold after an account-wide limit
// signal (such as Raccoon's [200109] risk control).
func (p *Pool) CooldownAccount(uid string, delay time.Duration) {
	if uid == "" || delay <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	target := scope{uid: uid}
	until := p.now().Add(min(delay, 24*time.Hour))
	if until.After(p.cooldown[target]) {
		p.cooldown[target] = until
		p.notifyLocked()
	}
}

func (p *Pool) backoff(target scope, now time.Time) time.Duration {
	h := p.throttles[target]
	// Several outstanding requests can fail in one throttle window. Count
	// that burst once; only a later attempt after the hold can escalate.
	if remaining := h.last.Add(h.delay).Sub(now); h.delay > 0 && remaining > 0 {
		return remaining
	}
	if now.Sub(h.last) >= 30*time.Minute || h.delay == 0 {
		h.delay = time.Minute
	} else {
		h.delay = min(h.delay*2, 15*time.Minute)
	}
	h.last = now
	p.throttles[target] = h
	return h.delay
}

func (p *Pool) sweepHealth(now time.Time) {
	for uid, h := range p.health {
		if !h.degradedUntil.After(now) && now.Sub(h.sampled) >= 2*time.Minute {
			delete(p.health, uid)
		}
	}
	for target, h := range p.throttles {
		if now.Sub(h.last) >= 30*time.Minute {
			delete(p.throttles, target)
		}
	}
}

// Avoid a recent server failure even after the short hard cooldown. A
// healthy sticky account takes precedence over latency and manual priority.
// Unsampled and stale accounts get another opportunity to prove themselves.
type preference struct {
	degraded, warming  bool
	affinity, priority int
}

func (a preference) better(b preference) bool {
	if a.degraded != b.degraded {
		return !a.degraded
	}
	if a.affinity != b.affinity {
		return a.affinity < b.affinity
	}
	if a.warming != b.warming {
		return !a.warming
	}
	return a.priority > b.priority
}

func (p *Pool) latencyBand(uid string, now time.Time) time.Duration {
	h := p.health[uid]
	if now.Sub(h.sampled) >= 2*time.Minute {
		return 0
	}
	return h.latency / (100 * time.Millisecond)
}
