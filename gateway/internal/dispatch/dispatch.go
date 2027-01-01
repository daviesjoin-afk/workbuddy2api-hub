// Package dispatch owns admission and account selection for the standalone engine.
// Callers supply an immutable config snapshot and authoritative daily usage.
package dispatch

import (
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"maps"
	"math"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

type Input struct {
	Cost             float64 `json:"cost,omitempty"`
	SkipSessionGuard bool    `json:"-"`
	SkipCreditGuard  bool    `json:"-"`
	Secret           string  `json:"secret"`
	Realm            string  `json:"realm"`
	Model            string  `json:"model"`
	// Requested is the client-facing model before alias / unified-model
	// resolution. Key model restrictions accept either spelling.
	Requested string   `json:"-"`
	Session   string   `json:"session"`
	Exclude   []string `json:"exclude"`
	// CarryFrom is the previous-scheme session key whose warm-account ranking
	// a freshly extended Session inherits (see requestSessionWithCarry).
	CarryFrom string `json:"carry_from,omitempty"`
}

// SlowModeMaxConcurrentCap is the upper bound for SlowModeConfig.MaxConcurrent.
const SlowModeMaxConcurrentCap = 100

// SlowModeConfig locks each configured realm to a single active healthy account,
// caps per-account concurrency to 1..100, and optionally forces a single upstream connection.
type SlowModeConfig struct {
	Enabled          bool     `json:"enabled"`
	Realms           []string `json:"realms"`
	MaxConcurrent    int      `json:"max_concurrent"`
	SingleConnection bool     `json:"single_connection"`
	PreferExpiring   bool     `json:"prefer_expiring,omitempty"`
}

func (s SlowModeConfig) Active(realm string) bool {
	if !s.Enabled || len(s.Realms) == 0 {
		return false
	}
	target := strings.ToLower(strings.TrimSpace(realm))
	if target == "" {
		return false
	}
	for _, r := range s.Realms {
		if strings.ToLower(strings.TrimSpace(r)) == target {
			return true
		}
	}
	return false
}

func (s SlowModeConfig) Limit() int {
	if s.MaxConcurrent < 1 {
		return 1
	}
	if s.MaxConcurrent > SlowModeMaxConcurrentCap {
		return SlowModeMaxConcurrentCap
	}
	return s.MaxConcurrent
}

func (s SlowModeConfig) EffectiveLimit(global, account int) int {
	base := effectiveAccountLimit(global, account)
	cap := s.Limit()
	if base > 0 {
		return min(base, cap)
	}
	return cap
}

func (s SlowModeConfig) SingleConnectionFor(realm string) bool {
	return s.Active(realm) && s.SingleConnection
}

type Config struct {
	KeyFallback map[string][]string `json:"-"`
	// Local admission guard, never configurable through a policy payload.
	Revalidate   func(Account) bool `json:"-"`
	Keys         []Key              `json:"keys"`
	Accounts     []Account          `json:"accounts"`
	Limit        int                `json:"limit"`
	WaitMS       int                `json:"wait_ms"`
	AccountLimit int                `json:"account_limit"`
	SlowMode     SlowModeConfig     `json:"slow_mode,omitempty"`
}

type Key struct {
	ID          string   `json:"id"`
	Secret      string   `json:"secret"`
	Realm       string   `json:"realm"`
	PoolScope   string   `json:"pool_scope,omitempty"`
	Enabled     bool     `json:"enabled"`
	Models      []string `json:"models"`
	Accounts    []string `json:"accounts"`
	Limit       int      `json:"limit"`
	DailyTokens int64    `json:"daily_tokens"`
	DailyCredit float64  `json:"daily_credit"`
}

type Account struct {
	Schedule    CreditSchedule    `json:"-"`
	Guard       *CreditGuard      `json:"guard,omitempty"`
	SourceRealm string            `json:"source_realm,omitempty"`
	Signing     map[string]string `json:"signing,omitempty"`
	UID         string            `json:"uid"`
	Realm       string            `json:"realm"`
	PoolScope   string            `json:"pool_scope,omitempty"`
	URL         string            `json:"url"`
	Proxy       string            `json:"proxy"`
	Headers     map[string]string `json:"headers"`
	Enabled     bool              `json:"enabled"`
	Models      []string          `json:"models"`
	// AllowUnlistedChat allows WorkBuddy cn/intl chat accounts to serve chat
	// model IDs omitted from the cached /v1/models catalog (e.g. hy4flash-free
	// or newly launched promo models), matching Python classic kernel behavior
	// while keeping Models clean for /v1/models and auto-routing.
	AllowUnlistedChat bool            `json:"allow_unlisted_chat,omitempty"`
	DeniedModels      map[string]bool `json:"-"`
	AllowedModels     []string        `json:"-"`
	Priority          int             `json:"priority"`
	CachedRemain      *float64        `json:"-"`
	CachedUpdated     float64         `json:"-"`
	WarmupUntil       int64           `json:"warmup_until,omitempty"`
	Expires           int64           `json:"expires"`
	Weight            int             `json:"weight,omitempty"`
	MaxConcurrent     int             `json:"max_concurrent,omitempty"`
	// HourlyLimit is a rolling 1-hour budget of *successful* upstream calls.
	// Some vendors (e.g. Raccoon) park an entire account once its rolling
	// window crosses a fixed count, so staying under it is the only safe way
	// to keep a multi-account pool from failing over into a ban. 0 disables.
	HourlyLimit int `json:"hourly_limit,omitempty"`
}

// CooldownError indicates every non-expired candidate account is currently in cooldown.
type CooldownError struct {
	RetryAfter time.Duration
}

func (e *CooldownError) Error() string {
	return "all eligible accounts are cooling down"
}

// HourlyLimitError indicates every non-expired candidate account is blocked by
// its rolling 1-hour call budget.
type HourlyLimitError struct {
	RetryAfter time.Duration
}

func (e *HourlyLimitError) Error() string {
	return "hourly limit reached"
}

func effectiveAccountLimit(global, account int) int {
	if global > 0 && account > 0 {
		return min(global, account)
	}
	if global > 0 {
		return global
	}
	return account
}

func (p *Pool) allCooling(accounts []Account, in Input, id sessionID, limit int, now time.Time, slow SlowModeConfig) bool {
	seen := false
	isSlow := slow.Active(in.Realm)
	for i := range accounts {
		a := &accounts[i]
		if a.Expires != 0 && a.Expires <= now.Unix() {
			continue
		}
		if a.Guard != nil {
			if ready, _ := p.creditReady(a, creditInput(in, id), now); !ready {
				return false
			}
		}
		accLimit := effectiveAccountLimit(limit, a.MaxConcurrent)
		if isSlow {
			accLimit = slow.EffectiveLimit(limit, a.MaxConcurrent)
		}
		if accLimit > 0 && p.accounts[a.UID] >= accLimit {
			return false
		}
		if !p.holdUntil(a.UID, in.Model).After(now) {
			return false
		}
		seen = true
	}
	return seen
}

func (p *Pool) allBlockedHourly(accounts []Account, in Input, id sessionID, limit int, now time.Time, slow SlowModeConfig) bool {
	seenHourly := false
	isSlow := slow.Active(in.Realm)
	for i := range accounts {
		a := &accounts[i]
		if a.Expires != 0 && a.Expires <= now.Unix() {
			continue
		}
		if a.Guard != nil {
			if ready, _ := p.creditReady(a, creditInput(in, id), now); !ready {
				return false
			}
		}
		accLimit := effectiveAccountLimit(limit, a.MaxConcurrent)
		if isSlow {
			accLimit = slow.EffectiveLimit(limit, a.MaxConcurrent)
		}
		if accLimit > 0 && p.accounts[a.UID] >= accLimit {
			return false
		}
		if p.holdUntil(a.UID, in.Model).After(now) {
			return false
		}
		if ok, _ := p.hourlyAvailable(a.UID, a.HourlyLimit, now); ok {
			return false
		}
		seenHourly = true
	}
	return seenHourly
}

// Pool is shared across config revisions. Counters live under stable IDs,
// including when a limit is disabled and later lowered during an active call.
type Pool struct {
	expiry         []expiryPick
	mu             sync.Mutex
	total, queued  int
	round          list.List
	revision       uint64
	keys, accounts map[string]int
	credits        map[string]*creditBalance
	changed        chan struct{}
	last           map[string]uint64
	scores         map[string]int64
	sequence       uint64
	cooldown       map[scope]time.Time
	health         map[string]accountHealth
	throttles      map[scope]throttle
	sweep          time.Time
	sessions       map[sessionID]*list.Element
	recent         list.List
	now            func() time.Time
	hourly         map[string][]time.Time
	slowActive     map[string]string
}

type scope struct{ uid, model string }
type sessionID struct {
	key, realm string
	digest     [32]byte
}
type binding struct {
	uid   string
	until time.Time
}
type history struct {
	id      sessionID
	entries []binding
}

func New() *Pool {
	return &Pool{
		keys: make(map[string]int), accounts: make(map[string]int), changed: make(chan struct{}),
		last: make(map[string]uint64), scores: make(map[string]int64), cooldown: make(map[scope]time.Time),
		health: make(map[string]accountHealth), throttles: make(map[scope]throttle),
		sessions: make(map[sessionID]*list.Element), now: time.Now, hourly: make(map[string][]time.Time),
		slowActive: make(map[string]string),
	}
}

// SlowActive returns the currently locked account UID for realm under Slow Mode.
func (p *Pool) SlowActive(realm string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.slowActive[strings.ToLower(strings.TrimSpace(realm))]
}

// SlowActiveSnapshot returns a copy of locked realm -> UID bindings.
func (p *Pool) SlowActiveSnapshot() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]string, len(p.slowActive))
	for r, uid := range p.slowActive {
		if uid != "" {
			out[r] = uid
		}
	}
	return out
}

type Lease struct {
	credit      *creditHold
	Key         Key     `json:"key"`
	Account     Account `json:"account"`
	release     func(int)
	bindSession func()
}

// Release returns all three permits together. Copies of the lease share the
// same release guard; even a late duplicate cannot affect another request.
func (l *Lease) Release(status int) {
	if l != nil && l.release != nil {
		l.release(status)
	}
}

// BindSession records session affinity once upstream has produced a successful
// response frame, without waiting for a streaming body to finish. Idempotent.
func (l *Lease) BindSession() {
	if l != nil && l.bindSession != nil {
		l.bindSession()
	}
}

// Retryable classifies explicit upstream responses only. The caller still
// checks output/usage and passes previously attempted UIDs through Exclude.
func Retryable(status int) bool {
	switch status {
	case 429, 500, 502, 503, 504:
		return true
	}
	return false
}

func (p *Pool) release(key, uid, model string, status int, hold *creditHold) {
	p.mu.Lock()
	defer p.mu.Unlock()
	hold.finish(0)
	p.total--
	decrement(p.keys, key)
	decrement(p.accounts, uid)
	now := p.now()
	// Don't turn a model throttle into a ban on the credential's other models.
	var duration time.Duration
	target := scope{uid: uid}
	switch {
	case status >= 200 && status < 300:
		p.noteHourly(uid, now)
		// A success from an older in-flight attempt must not erase a
		// concurrent failure that is still in its cooldown window.
		if m := (scope{uid, model}); !p.cooldown[m].After(now) {
			delete(p.throttles, m)
		}
		if h, ok := p.health[uid]; ok && !p.cooldown[target].After(now) {
			h.degradedUntil = time.Time{}
			p.health[uid] = h
		}
	case status == 429:
		target.model = model
		duration = p.backoff(target, now)
	case status == 401 || status == 402 || status == 403:
		duration = time.Minute
	case status >= 500 && status < 600:
		duration = 3 * time.Second
		h := p.health[uid]
		h.degradedUntil = now.Add(30 * time.Second)
		p.health[uid] = h
	}
	if duration > 0 {
		until := now.Add(duration)
		if until.After(p.cooldown[target]) {
			p.cooldown[target] = until
		}
	}
	p.notifyLocked()
}

func (p *Pool) notifyLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// Publish serializes an immutable policy swap with the grant of all three
// permits. store must only publish the prepared snapshot, never perform I/O.
func (p *Pool) Publish(store func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	store()
	p.revision++
	p.notifyLocked()
}

// Counts reports actual capacity waiters and outstanding reservations. A
// reservation remains active even if the new limit is zero (unlimited).
func (p *Pool) Counts() (queued, active int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.queued, p.total
}

func decrement(m map[string]int, id string) {
	if m[id] <= 1 {
		delete(m, id)
	} else {
		m[id]--
	}
}

// AllowsModelPattern reports whether model matches the API key allowlist patterns.
func AllowsModelPattern(patterns []string, model string) bool {
	return allows(patterns, strings.ToLower(strings.TrimSpace(model)))
}

// Match the panel's case-insensitive shell globs, including '*' across a
// provider/model slash. Account IDs never use this matcher.
func allows(patterns []string, model string) bool {
	if len(patterns) == 0 {
		return true
	}
	if model == "" || strings.ContainsRune(model, 0) {
		return false
	}
	name := strings.ReplaceAll(model, "/", "\x00")
	for _, pattern := range patterns {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" || strings.ContainsRune(pattern, 0) {
			continue
		}
		pattern = strings.ReplaceAll(pattern, "/", "\x00")
		pattern = strings.ReplaceAll(pattern, `\`, `\\`)
		pattern = strings.ReplaceAll(pattern, "[^", `[\^`)
		pattern = strings.ReplaceAll(pattern, "[!", "[^")
		if ok, err := path.Match(pattern, name); err == nil && ok {
			return true
		}
	}
	return false
}

func authenticate(keys []Key, secret string) (Key, bool) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return Key{}, false
	}
	digest := sha256.Sum256([]byte(secret))
	var selected Key
	matches := 0
	for _, k := range keys {
		if !k.Enabled {
			continue
		}
		candidate := sha256.Sum256([]byte(k.Secret))
		if subtle.ConstantTimeCompare(digest[:], candidate[:]) == 1 {
			selected = k
			matches++
		}
	}
	if matches != 1 || strings.TrimSpace(selected.ID) == "" {
		return Key{}, false
	}
	// Ambiguous IDs could charge another key's ledger or share its permits.
	count := 0
	for _, k := range keys {
		if k.Enabled && k.ID == selected.ID {
			count++
		}
	}
	return selected, count == 1
}

func validTarget(raw string, proxy bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Fragment != "" {
		return false
	}
	if !proxy && u.User != nil {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" || proxy && (u.Scheme == "socks5" || u.Scheme == "socks5h")
}

// AllowsModel reports whether this account can serve model. Cataloged models
// always pass; unlisted models pass only when AllowUnlistedChat is set and
// neither DeniedModels nor an explicit AllowedModels allowlist blocks them.
func (a Account) AllowsModel(model string) bool {
	if allows(a.Models, model) {
		return true
	}
	if !a.AllowUnlistedChat || model == "" {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(model))
	if low == "" || strings.ContainsRune(low, 0) {
		return false
	}
	if a.DeniedModels[low] {
		return false
	}
	if len(a.AllowedModels) > 0 && !allows(a.AllowedModels, low) {
		return false
	}
	return true
}

func candidates(cfg Config, k Key, in Input) []Account {
	var result []Account
	seen := make(map[string]bool)
	for _, a := range cfg.Accounts {
		if !a.Enabled {
			continue
		}
		if seen[a.UID] || strings.TrimSpace(a.UID) == "" {
			return nil
		}
		seen[a.UID] = true
		if in.Realm != "" && in.Realm != a.Realm || slices.Contains(in.Exclude, a.UID) {
			continue
		}
		if len(k.Accounts) > 0 && !slices.Contains(k.Accounts, a.UID) || !a.AllowsModel(in.Model) {
			continue
		}
		if !validTarget(a.URL, false) || a.Proxy != "" && !validTarget(a.Proxy, true) {
			continue
		}
		result = append(result, a)
	}
	return result
}

func finite(v float64) bool { return v >= 0 && !math.IsNaN(v) && !math.IsInf(v, 0) }

func checkQuota(k Key, quota func(string) (int64, float64, error)) (int, error) {
	if k.DailyTokens == 0 && k.DailyCredit == 0 {
		return 0, nil
	}
	if quota == nil {
		return http.StatusServiceUnavailable, errors.New("quota unavailable")
	}
	tokens, credit, err := quota(k.ID)
	if err != nil || tokens < 0 || !finite(credit) {
		return http.StatusServiceUnavailable, errors.New("quota unavailable")
	}
	if k.DailyTokens > 0 && tokens >= k.DailyTokens {
		return http.StatusForbidden, errors.New("daily token quota exhausted")
	}
	if k.DailyCredit > 0 && math.RoundToEven(credit*1e8)/1e8 >= k.DailyCredit {
		return http.StatusForbidden, errors.New("daily credit quota exhausted")
	}
	return 0, nil
}

// carry copies the still-warm account ranking of from to to, unless to already
// has its own history. It lets an extended session key inherit the turn-one
// binding instead of switching to a cold account on turn two.
func (p *Pool) carry(from, to sessionID, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if from == to {
		return
	}
	if _, exists := p.sessions[to]; exists {
		return
	}
	e := p.sessions[from]
	if e == nil {
		return
	}
	old := e.Value.(*history)
	var entries []binding
	for _, b := range old.entries {
		if b.until.After(now) {
			entries = append(entries, b)
		}
	}
	if len(entries) == 0 {
		return
	}
	if p.recent.Len() >= 5000 {
		if oldest := p.recent.Back(); oldest != nil {
			delete(p.sessions, oldest.Value.(*history).id)
			p.recent.Remove(oldest)
		}
	}
	p.sessions[to] = p.recent.PushFront(&history{id: to, entries: entries})
}

func (p *Pool) bind(id sessionID, uid string, now time.Time) {
	e := p.sessions[id]
	if e == nil {
		if p.recent.Len() >= 5000 {
			old := p.recent.Back()
			delete(p.sessions, old.Value.(*history).id)
			p.recent.Remove(old)
		}
		e = p.recent.PushFront(&history{id: id})
		p.sessions[id] = e
	} else {
		p.recent.MoveToFront(e)
	}
	h := e.Value.(*history)
	entries := []binding{{uid, now.Add(2 * time.Hour)}}
	for _, b := range h.entries {
		if len(entries) == 3 {
			break
		}
		if b.uid != uid && b.until.After(now) {
			entries = append(entries, b)
		}
	}
	h.entries = entries
}

// demoteSession drops only a failed account from a conversation's warm history,
// keeping peers that may still hold the prefix cache. Caller holds mu.
func (p *Pool) demoteSession(id sessionID, uid string) {
	e := p.sessions[id]
	if e == nil {
		return
	}
	now := p.now()
	h := e.Value.(*history)
	entries := make([]binding, 0, len(h.entries))
	for _, b := range h.entries {
		if b.uid != uid && b.until.After(now) {
			entries = append(entries, b)
		}
	}
	if len(entries) == 0 {
		delete(p.sessions, id)
		p.recent.Remove(e)
		return
	}
	h.entries = entries
}

// sessionFailureStatus reports statuses that represent an account or upstream
// fault (mirrors the health penalty set in release: 401/402/403, 429, 5xx).
// Client aborts (reported as 499), request-level 400 and neutral releases (0)
// must never evict warm session history or revoke bound credit-floor exemptions.
func sessionFailureStatus(status int) bool {
	if status == 401 || status == 402 || status == 403 || status == 429 {
		return true
	}
	return status >= 500 && status < 600
}

func (p *Pool) slowAccountLimited(a *Account, in Input, id sessionID, now time.Time) (limited bool, wake time.Duration, guardWaiting bool) {
	if a.Expires != 0 && a.Expires <= now.Unix() {
		return true, 0, false
	}
	if a.Guard != nil {
		ready, waiting := p.creditReady(a, creditInput(in, id), now)
		if !ready {
			return true, 0, waiting
		}
	}
	if ok, delay := p.hourlyAvailable(a.UID, a.HourlyLimit, now); !ok {
		return true, delay, true
	}
	if delay := p.holdUntil(a.UID, in.Model).Sub(now); delay > 0 {
		return true, delay, true
	}
	if p.health[a.UID].degradedUntil.After(now) {
		return true, p.health[a.UID].degradedUntil.Sub(now), true
	}
	return false, 0, false
}

func accountSoonestExpiry(a *Account, now int64) int64 {
	var best int64
	for _, ts := range []int64{a.Schedule.SoonestUntil, a.Schedule.TodayUntil, a.Schedule.Until} {
		if ts > now && (best == 0 || ts < best) {
			best = ts
		}
	}
	return best
}

func (p *Pool) pickSlow(accounts []Account, in Input, id sessionID, limit int, now time.Time, available bool, slow SlowModeConfig) (*Account, time.Duration, bool) {
	if !now.Before(p.sweep) {
		for target, until := range p.cooldown {
			if !until.After(now) {
				delete(p.cooldown, target)
			}
		}
		p.sweepHealth(now)
		p.sweep = now.Add(time.Minute)
	}
	if len(accounts) == 0 {
		return nil, 0, false
	}
	// A conversation's bound account wins over the slow-mode pin while it is
	// healthy and has a free slot: keep its prefix cache across turns.
	if available && in.Session != "" {
		if e := p.sessions[id]; e != nil {
			for _, b := range e.Value.(*history).entries {
				if !b.until.After(now) {
					continue
				}
				for i := range accounts {
					a := &accounts[i]
					if a.UID != b.uid {
						continue
					}
					limited, _, _ := p.slowAccountLimited(a, in, id, now)
					if limited {
						break
					}
					if p.accounts[a.UID] >= slow.EffectiveLimit(limit, a.MaxConcurrent) {
						break
					}
					return a, 0, true
				}
			}
		}
	}
	rkey := strings.ToLower(strings.TrimSpace(in.Realm))
	pinned := p.slowActive[rkey]
	prevIdx := -1
	for i := range accounts {
		if accounts[i].UID != pinned {
			continue
		}
		prevIdx = i
		a := &accounts[i]
		limited, _, _ := p.slowAccountLimited(a, in, id, now)
		if !limited {
			accLimit := slow.EffectiveLimit(limit, a.MaxConcurrent)
			if p.accounts[a.UID] < accLimit {
				return a, 0, true
			}
			// Healthy but already serving its session(s): one session per
			// account. Fall through to rotate to a free peer instead of
			// queueing on this one.
		}
		break
	}
	var wake time.Duration
	eligible := false
	var warmCand *Account
	var best *Account
	var bestWarm bool
	var bestExp int64
	nowUnix := now.Unix()
	for offset := 1; offset <= len(accounts); offset++ {
		idx := offset - 1
		if prevIdx >= 0 {
			idx = (prevIdx + offset) % len(accounts)
			if idx == prevIdx {
				continue
			}
		}
		a := &accounts[idx]
		limited, delay, waiting := p.slowAccountLimited(a, in, id, now)
		if limited {
			if waiting {
				eligible = true
			}
			if delay > 0 && (wake == 0 || delay < wake) {
				wake = delay
			}
			continue
		}
		eligible = true
		accLimit := slow.EffectiveLimit(limit, a.MaxConcurrent)
		if p.accounts[a.UID] >= accLimit {
			continue
		}
		if !available {
			return a, wake, true
		}
		isWarm := a.WarmupUntil > nowUnix
		if slow.PreferExpiring {
			exp := accountSoonestExpiry(a, nowUnix)
			if best == nil {
				best, bestWarm, bestExp = a, isWarm, exp
				continue
			}
			if bestWarm && !isWarm {
				best, bestWarm, bestExp = a, isWarm, exp
				continue
			}
			if bestWarm == isWarm && exp > 0 && (bestExp == 0 || exp < bestExp) {
				best, bestWarm, bestExp = a, isWarm, exp
			}
			continue
		}
		if isWarm {
			if warmCand == nil {
				warmCand = a
			}
			continue
		}
		return a, 0, true
	}
	if slow.PreferExpiring {
		return best, wake, eligible
	}
	if warmCand != nil {
		return warmCand, 0, true
	}
	return nil, wake, eligible
}

// Caller holds mu. Session history is only a ranking hint over the current
// permitted set. Among healthy peers prefer affinity, priority and latency.
func (p *Pool) pick(accounts []Account, in Input, id sessionID, limit int, now time.Time, available bool, slow ...SlowModeConfig) (*Account, time.Duration, bool) {
	if len(slow) > 0 && slow[0].Active(in.Realm) {
		return p.pickSlow(accounts, in, id, limit, now, available, slow[0])
	}
	if !now.Before(p.sweep) {
		for target, until := range p.cooldown {
			if !until.After(now) {
				delete(p.cooldown, target)
			}
		}
		p.sweepHealth(now)
		p.sweep = now.Add(time.Minute)
	}
	var warm []binding
	if in.Session != "" {
		if e := p.sessions[id]; e != nil {
			warm = e.Value.(*history).entries
		}
	}
	var best *Account
	var bestToday *Account
	var weighted, scheduled []*Account
	useWeights := false
	var wake time.Duration
	eligible := false
	var rank preference
	for i := range accounts {
		a := &accounts[i]
		if a.Expires != 0 && a.Expires <= now.Unix() {
			continue
		}
		if a.Guard != nil {
			ready, waiting := p.creditReady(a, creditInput(in, id), now)
			if !ready {
				eligible = eligible || waiting
				continue
			}
		}
		eligible = true
		accLimit := effectiveAccountLimit(limit, a.MaxConcurrent)
		if accLimit > 0 && p.accounts[a.UID] >= accLimit {
			continue
		}
		if ok, delay := p.hourlyAvailable(a.UID, a.HourlyLimit, now); !ok {
			if wake == 0 || delay < wake {
				wake = delay
			}
			continue
		}
		until := p.holdUntil(a.UID, in.Model)
		if delay := until.Sub(now); delay > 0 {
			if wake == 0 || delay < wake {
				wake = delay
			}
			continue
		}
		if !available {
			// A waiter only checks readiness. Keep scanning for the earliest
			// cooldown, but defer ranking until it can reserve a slot.
			best = a
			continue
		}
		warming := a.WarmupUntil > now.Unix()
		if a.Schedule.TodayFirst && a.Schedule.TodayUntil > now.Unix() && !warming {
			if bestToday == nil || a.Schedule.TodayUntil < bestToday.Schedule.TodayUntil ||
				(a.Schedule.TodayUntil == bestToday.Schedule.TodayUntil && a.UID < bestToday.UID) {
				bestToday = a
			}
		}
		r := len(warm)
		for j, b := range warm {
			if b.uid == a.UID && b.until.After(now) {
				r = j
				break
			}
		}
		pref := preference{degraded: p.health[a.UID].degradedUntil.After(now), affinity: r, warming: warming, priority: a.Priority}
		if best == nil || pref.better(rank) {
			best, rank = a, pref
			weighted = weighted[:0]
			scheduled = scheduled[:0]
			useWeights = false
		}
		if rank != pref {
			continue
		}
		scheduled = append(scheduled, a)
		useWeights = useWeights || a.Schedule.Weight > 1
		if a.Weight > 1 {
			weighted = append(weighted, a)
		}
		band, prior := p.latencyBand(a.UID, now), p.latencyBand(best.UID, now)
		if band < prior || band == prior && p.last[a.UID] < p.last[best.UID] {
			best = a
		}
	}
	if available && bestToday != nil {
		return bestToday, wake, eligible
	}
	// As in AccountPool._pick_weighted_first, manually weighted accounts
	// take precedence over default-weight peers. A waiter never spends a turn.
	urgent := false
	if available && len(weighted) == 0 {
		for _, a := range scheduled {
			if a.Schedule.Until > now.Unix() {
				weighted = append(weighted, a)
			}
		}
		if len(weighted) > 0 {
			urgent = true
			weighted = p.expiryCandidates(weighted, now)
		} else if useWeights {
			weighted = scheduled
		}
	}
	if available && len(weighted) > 0 {
		var total int64
		best = weighted[0]
		for _, a := range weighted {
			weight := int64(min(a.Weight, 100))
			if urgent {
				weight = int64(max(1, a.Schedule.Urgency))
			} else if a.Weight <= 1 {
				weight = int64(max(1, a.Schedule.Weight))
			}
			total += weight
			p.scores[a.UID] += weight
			if p.scores[a.UID] > p.scores[best.UID] {
				best = a
			}
		}
		p.scores[best.UID] -= total
		if urgent {
			// Bound the rolling sample even when a local client is very busy.
			if len(p.expiry) >= 4096 {
				p.expiry = p.expiry[1:]
			}
			p.expiry = append(p.expiry, expiryPick{now, best.UID, best.Realm})
		}
	}
	return best, wake, eligible
}

// ErrPolicyUpdating signals that the local settings revision is newer
// than the last published immutable policy. Never admit using stale authority.
var ErrPolicyUpdating = errors.New("waiting for updated policy")

// Acquire grants one logical attempt. Admission failures return an HTTP status
// and no lease. Never call an external quota reader while holding the pool lock.
func (p *Pool) Acquire(ctx context.Context, cfg Config, in Input, quota func(keyID string) (tokens int64, credit float64, err error)) (*Lease, int, error) {
	return p.AcquireLive(ctx, func() (Config, Input, error) { return cfg, in, nil }, quota)
}

// AcquireLive rebuilds the request's eligible accounts and key permissions on
// publication. Reloads run outside mu and cannot extend the original wait.
func (p *Pool) AcquireLive(ctx context.Context, load func() (Config, Input, error), quota func(string) (int64, float64, error)) (*Lease, int, error) {
	var deadline time.Time
	var updateDeadline time.Time
	var ticket waiter
	queued := false
	defer func() {
		if queued {
			p.mu.Lock()
			p.dequeue(&ticket, false)
			p.mu.Unlock()
		}
	}()
reload:
	for {
		if err := ctx.Err(); err != nil {
			return nil, 499, err
		}
		p.mu.Lock()
		revision, policyWake := p.revision, p.changed
		p.mu.Unlock()
		cfg, in, err := load()
		if errors.Is(err, ErrPolicyUpdating) {
			// Wait briefly for policy publication both while queued and during
			// initial admission when credential files are being refreshed.
			waitLimit := updateDeadline
			if queued {
				waitLimit = deadline
			} else if waitLimit.IsZero() {
				waitLimit = time.Now().Add(1500 * time.Millisecond)
				updateDeadline = waitLimit
			}
			left := time.Until(waitLimit)
			if left <= 0 {
				if queued {
					return nil, http.StatusTooManyRequests, errors.New("dispatch wait timed out")
				}
				return nil, http.StatusServiceUnavailable, err
			}
			waitStep := min(left, time.Second)
			if !queued {
				waitStep = min(left, 100*time.Millisecond)
			}
			timer := time.NewTimer(waitStep)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 499, ctx.Err()
			case <-policyWake:
				timer.Stop()
				continue reload
			case <-timer.C:
				if !queued {
					continue reload
				}
				return nil, http.StatusServiceUnavailable, err
			}
		}
		if err != nil {
			return nil, http.StatusServiceUnavailable, err
		}
		k, ok := authenticate(cfg.Keys, in.Secret)
		if !ok {
			return nil, http.StatusUnauthorized, errors.New("invalid api key")
		}
		if cfg.Limit < 0 || cfg.AccountLimit < 0 || cfg.WaitMS < 0 ||
			int64(cfg.WaitMS) > math.MaxInt64/int64(time.Millisecond) ||
			k.Limit < 0 || k.DailyTokens < 0 || !finite(k.DailyCredit) {
			return nil, http.StatusServiceUnavailable, errors.New("invalid dispatch policy")
		}
		// Input.Realm can be the panel default as well as a client hint.
		// Only explicitly configured fallback edges may relax a bound key.
		in.Realm = strings.TrimSpace(in.Realm)
		if k.Realm != "" && !slices.Contains(cfg.KeyFallback[k.Realm], in.Realm) {
			in.Realm = k.Realm
		}
		in.Model = strings.ToLower(strings.TrimSpace(in.Model))
		in.Requested = strings.ToLower(strings.TrimSpace(in.Requested))
		if !allows(k.Models, in.Model) && !allows(k.Models, in.Requested) {
			return nil, http.StatusForbidden, errors.New("model not permitted")
		}
		accounts := candidates(cfg, k, in)
		id := sessionID{key: k.ID, realm: in.Realm, digest: sha256.Sum256([]byte(in.Session))}
		if in.CarryFrom != "" && in.CarryFrom != in.Session {
			p.carry(sessionID{key: id.key, realm: id.realm, digest: sha256.Sum256([]byte(in.CarryFrom))}, id, p.now())
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(time.Duration(cfg.WaitMS) * time.Millisecond)
		}
		waited := false
		for {
			if err := ctx.Err(); err != nil {
				return nil, 499, err
			}
			p.mu.Lock()
			if queued && !time.Now().Before(deadline) {
				p.mu.Unlock()
				return nil, http.StatusTooManyRequests, errors.New("dispatch wait timed out")
			}
			if revision != p.revision {
				p.mu.Unlock()
				continue reload
			}
			if queued && ticket.revision != revision {
				if ticket.group.Value.(*keyQueue).id != k.ID {
					p.dequeue(&ticket, false)
					p.enqueue(&ticket, k.ID)
				}
				ticket.revision, ticket.model, ticket.candidates = revision, in.Model, accounts
				ticket.credit = creditInput(in, id)
				ticket.limit, ticket.accountLimit = k.Limit, cfg.AccountLimit
			}
			now := p.now()
			capacity := (cfg.Limit == 0 || p.total < cfg.Limit) && (k.Limit == 0 || p.keys[k.ID] < k.Limit)
			available := capacity && p.turn(&ticket, now)
			selected, wake, eligible := p.pick(accounts, in, id, cfg.AccountLimit, now, available, cfg.SlowMode)
			if !eligible {
				p.mu.Unlock()
				return nil, http.StatusServiceUnavailable, errors.New("no eligible account")
			}
			coolingOnly := selected == nil && capacity && wake > 0 && p.allCooling(accounts, in, id, cfg.AccountLimit, now, cfg.SlowMode)
			hourlyOnly := selected == nil && capacity && wake > 0 && !coolingOnly && p.allBlockedHourly(accounts, in, id, cfg.AccountLimit, now, cfg.SlowMode)
			if selected != nil && available {
				a := *selected
				if queued {
					p.dequeue(&ticket, true)
					queued = false
				}
				if cfg.SlowMode.Active(in.Realm) {
					rkey := strings.ToLower(strings.TrimSpace(in.Realm))
					p.slowActive[rkey] = a.UID
				}
				p.total++
				p.keys[k.ID]++
				p.accounts[a.UID]++
				p.sequence++
				p.last[a.UID] = p.sequence
				hold := p.reserveCredit(a, in, now)
				p.mu.Unlock()

				return p.admit(ctx, k, a, in, id, quota, cfg.Revalidate, hold)
			}
			changed := p.changed
			p.mu.Unlock()
			if !waited {
				status, err := checkQuota(k, quota)
				if ctx.Err() != nil {
					return nil, 499, ctx.Err()
				}
				if err != nil {
					return nil, status, err
				}
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				if hourlyOnly {
					return nil, http.StatusTooManyRequests, &HourlyLimitError{RetryAfter: wake}
				}
				return nil, http.StatusTooManyRequests, errors.New("dispatch capacity unavailable")
			}
			if hourlyOnly && wake > remaining {
				return nil, http.StatusTooManyRequests, &HourlyLimitError{RetryAfter: wake}
			}
			if coolingOnly && wake > remaining {
				return nil, http.StatusTooManyRequests, &CooldownError{RetryAfter: wake}
			}
			if wake > 0 && wake < remaining {
				remaining = wake
			}
			if !queued {
				p.mu.Lock()
				if changed != p.changed {
					p.mu.Unlock()
					continue
				}
				ticket = waiter{revision: revision, model: in.Model, realm: in.Realm, slowMode: cfg.SlowMode, limit: k.Limit, accountLimit: cfg.AccountLimit, candidates: accounts, credit: creditInput(in, id), input: in, session: id}
				p.enqueue(&ticket, k.ID)
				queued = true
				p.mu.Unlock()
				// A new runnable request can join a key whose earlier
				// requests are all blocked. Recheck only in that case.
				if capacity && selected != nil {
					waited = true
					continue
				}
			}
			waited = true
			timer := time.NewTimer(remaining)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 499, ctx.Err()
			case <-changed:
				timer.Stop()
			case <-timer.C:
			}
		}
	}
}

// Reserve before checking the ledger. In particular a queued caller must see
// the previous holder's settlement after Release. Roll back every failure,
// including an unexpected panic in the external reader.
func (p *Pool) admit(ctx context.Context, k Key, a Account, in Input, id sessionID, quota func(string) (int64, float64, error), revalidate func(Account) bool, hold *creditHold) (*Lease, int, error) {
	granted := false
	defer func() {
		if !granted {
			p.release(k.ID, a.UID, in.Model, 0, hold)
		}
	}()
	status, err := checkQuota(k, quota)
	if ctx.Err() != nil {
		return nil, 499, ctx.Err()
	}
	if err != nil {
		return nil, status, err
	}

	if revalidate != nil && !revalidate(a) {
		return nil, http.StatusServiceUnavailable, errors.New("account authority changed")
	}
	// A different concurrent turn may have put this account into cooldown
	// while we were reading usage.
	p.mu.Lock()
	now := p.now()
	expired := a.Expires != 0 && a.Expires <= now.Unix()
	cooling := p.holdUntil(a.UID, in.Model).After(now)
	todayHard := a.Schedule.TodayFirst && a.Schedule.TodayUntil > now.Unix()
	p.mu.Unlock()
	// Today-first borrow accounts are never written into session affinity.
	trackSession := in.Session != "" && !in.SkipSessionGuard && !in.SkipCreditGuard && !todayHard
	if expired {
		return nil, http.StatusServiceUnavailable, errors.New("account expired")
	}
	if cooling {
		return nil, http.StatusTooManyRequests, errors.New("account cooling down")
	}

	a.Headers = maps.Clone(a.Headers)
	a.Guard = a.Guard.clone()
	a.Signing = maps.Clone(a.Signing)
	a.Models = slices.Clone(a.Models)
	a.DeniedModels = maps.Clone(a.DeniedModels)
	a.AllowedModels = slices.Clone(a.AllowedModels)
	k.Accounts = slices.Clone(k.Accounts)
	k.Models = slices.Clone(k.Models)
	// Keep only the release identity and session key alive, not the client input.
	// Bind only on confirmed upstream 2xx (first response frame via BindSession,
	// or Release(2xx) fallback) and demote only on account-fault statuses, so
	// failed cold retries never displace warm history and client aborts (499) or
	// request-level 400s never evict it. Matches Python's affinity semantics.
	keyID, uid, model := k.ID, a.UID, in.Model
	var once, bindOnce sync.Once
	bindSession := func() {
		if trackSession {
			bindOnce.Do(func() {
				p.mu.Lock()
				p.bind(id, uid, p.now())
				p.mu.Unlock()
			})
		}
	}
	l := &Lease{Key: k, Account: a, credit: hold, bindSession: bindSession, release: func(status int) {
		once.Do(func() {
			p.release(keyID, uid, model, status, hold)
			if trackSession {
				if status >= 200 && status < 300 {
					bindSession()
				} else if sessionFailureStatus(status) {
					p.mu.Lock()
					p.demoteSession(id, uid)
					p.mu.Unlock()
				}
			}
		})
	}}
	granted = true
	return l, http.StatusOK, nil
}
