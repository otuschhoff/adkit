package gssapi

import (
	"errors"
	"sync"
	"time"
)

const (
	defaultReplayCacheMaxEntries = 8192
	replayWindowMultiplier       = 2
)

var (
	// ErrReplayDetected indicates that an AP-REQ authenticator with the same
	// (client, server, ctime, cusec) tuple was already accepted within the
	// replay protection window (RFC 4120 §3.2.3).
	ErrReplayDetected = errors.New("GSSAPI acceptor: authenticator replay detected")

	// ErrReplayCacheFull indicates that the bounded replay cache has no
	// expired entries to reclaim and refused admission to avoid evicting
	// unexpired replay records (fail-closed security invariant).
	ErrReplayCacheFull = errors.New("GSSAPI acceptor: replay cache capacity exhausted")
)

type replayKey struct {
	clientPrincipal string
	clientRealm     string
	serverPrincipal string
	serverRealm     string
	ctimeUnix       int64
	cusec           int
}

// ReplayCache tracks accepted Kerberos AP-REQ authenticators across sessions
// to prevent replay attacks within the clock-skew window (RFC 4120 §3.2.3, §10).
//
// The zero value is ready for use with default bounds (8,192 entries, 5-minute
// clock skew / 10-minute retention window). ReplayCache fails closed with
// [ErrReplayCacheFull] rather than evicting unexpired records when full.
type ReplayCache struct {
	mu         sync.Mutex
	maxEntries int
	window     time.Duration
	entries    map[replayKey]time.Time
}

// NewReplayCache constructs a bounded, concurrency-safe [ReplayCache].
// maxEntries <= 0 defaults to 8,192; clockSkew <= 0 defaults to 5 minutes.
// Entries are retained for 2*clockSkew beyond max(now, authTime) so no
// authenticator that could still pass clock-skew verification is forgotten.
func NewReplayCache(maxEntries int, clockSkew time.Duration) *ReplayCache {
	if maxEntries <= 0 {
		maxEntries = defaultReplayCacheMaxEntries
	}
	if clockSkew <= 0 {
		clockSkew = defaultAcceptorClockSkew
	}
	return &ReplayCache{
		maxEntries: maxEntries,
		window:     clockSkew * replayWindowMultiplier,
		entries:    make(map[replayKey]time.Time),
	}
}

// CheckAndRecord rejects duplicate (client, server, ctime, cusec) tuples and
// records unseen authenticators until max(now, authTime) + 2*clockSkew.
func (rc *ReplayCache) CheckAndRecord(
	now, authTime time.Time,
	clientPrincipal, clientRealm, serverPrincipal, serverRealm string,
	cusec int,
) error {
	if rc == nil {
		return nil
	}
	nowUTC := now.UTC()
	authUTC := authTime.UTC()
	key := replayKey{
		clientPrincipal: clientPrincipal,
		clientRealm:     clientRealm,
		serverPrincipal: serverPrincipal,
		serverRealm:     serverRealm,
		ctimeUnix:       authUTC.Unix(),
		cusec:           cusec,
	}

	rc.mu.Lock()
	defer rc.mu.Unlock()

	maxEntries := rc.maxEntries
	if maxEntries <= 0 {
		maxEntries = defaultReplayCacheMaxEntries
	}
	window := rc.window
	if window <= 0 {
		window = defaultAcceptorClockSkew * replayWindowMultiplier
	}
	if rc.entries == nil {
		rc.entries = make(map[replayKey]time.Time)
	}

	if expires, exists := rc.entries[key]; exists {
		if nowUTC.Before(expires) {
			return ErrReplayDetected
		}
		delete(rc.entries, key)
	}

	if len(rc.entries) >= maxEntries {
		rc.pruneExpiredLocked(nowUTC)
		if len(rc.entries) >= maxEntries {
			return ErrReplayCacheFull
		}
	}

	base := nowUTC
	if authUTC.After(base) {
		base = authUTC
	}
	rc.entries[key] = base.Add(window)
	return nil
}

func (rc *ReplayCache) pruneExpiredLocked(now time.Time) {
	for k, expires := range rc.entries {
		if !now.Before(expires) {
			delete(rc.entries, k)
		}
	}
}

// Len returns the current number of entries stored in rc (including any
// entries not yet pruned).
func (rc *ReplayCache) Len() int {
	if rc == nil {
		return 0
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.entries)
}
