package adcli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/otuschhoff/adkit/adclient"
	"github.com/otuschhoff/adkit/addns"
	"github.com/otuschhoff/adkit/kerberos"
)

const (
	defaultGSSAPIPoolMaxRuntimes = 8
	defaultGSSAPIPoolSPNTTL      = 5 * time.Minute
	maxCachedSPNsPerRuntime      = 32
)

// GSSAPIPoolOptions configures [NewGSSAPIPool].
type GSSAPIPoolOptions struct {
	// MaxRuntimes bounds the number of distinct credential/AD-DNS runtimes
	// cached concurrently (default 8). Least-recently-used runtimes are evicted
	// and closed once their active initiator references reach zero.
	MaxRuntimes int
	// SPNCacheTTL controls how long canonicalized SPN CNAME results are cached
	// per runtime (default 5m).
	SPNCacheTTL time.Duration
}

type cachedSPNEntry struct {
	canonical string
	expiresAt time.Time
}

type gssapiRuntime struct {
	adClient *adclient.Client
	creds    *kerberos.Credentials
	dnsCli   *addns.Client
	spnTTL   time.Duration

	spnMu      sync.Mutex
	spnCache   map[string]cachedSPNEntry
	lastUsedAt time.Time

	refMu   sync.Mutex
	refs    int
	evicted bool
	closed  bool
}

type gssapiRuntimeFlight struct {
	done chan struct{}
	rt   *gssapiRuntime
	err  error
}

// GSSAPIPool caches bounded, reference-counted AD-DNS and Kerberos credential
// owners across multiple [GSSAPIInitiator] handshakes (for example, pooled
// database/sql or HTTP client connections sharing the same credential config).
//
// Special cases and lifecycle guarantees:
//   - Singleflight coalescing: concurrent cold handshakes with identical
//     credential/routing fingerprints share one runtime open.
//   - Keytab/ccache rotation: adkit's underlying [kerberos.Credentials] detects
//     file replacement and renews expired TGTs automatically across leases.
//   - Safe eviction: evicting a runtime while handshakes hold active leases
//     defers Close until the final initiator releases its reference.
//   - SHA-256 keying: map keys hash the credential/routing fields so plaintext
//     passwords are never stored as map keys.
type GSSAPIPool struct {
	maxRuntimes int
	spnTTL      time.Duration
	openFn      func(GSSAPIPlan, time.Duration) (*gssapiRuntime, error)

	mu       sync.Mutex
	closed   bool
	runtimes map[[sha256.Size]byte]*gssapiRuntime
	inFlight map[[sha256.Size]byte]*gssapiRuntimeFlight
}

// NewGSSAPIPool constructs a [GSSAPIPool] without performing any I/O.
func NewGSSAPIPool(opts GSSAPIPoolOptions) *GSSAPIPool {
	maxRT := opts.MaxRuntimes
	if maxRT <= 0 {
		maxRT = defaultGSSAPIPoolMaxRuntimes
	}
	spnTTL := opts.SPNCacheTTL
	if spnTTL <= 0 {
		spnTTL = defaultGSSAPIPoolSPNTTL
	}
	return &GSSAPIPool{
		maxRuntimes: maxRT,
		spnTTL:      spnTTL,
		openFn:      openGSSAPIRuntime,
		runtimes:    make(map[[sha256.Size]byte]*gssapiRuntime),
		inFlight:    make(map[[sha256.Size]byte]*gssapiRuntimeFlight),
	}
}

// NewInitiator validates opts via [PlanGSSAPI] and returns a scoped
// [*GSSAPIInitiator] backed by p's shared runtime pool. Callers must call
// [GSSAPIInitiator.Close] when the handshake finishes to release the lease and
// runtime reference.
func (p *GSSAPIPool) NewInitiator(opts GSSAPIOptions) (*GSSAPIInitiator, error) {
	if p == nil {
		return NewGSSAPIInitiator(opts)
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil, kerberos.ErrClosed
	}
	plan, err := PlanGSSAPI(opts)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = defaultGSSAPITimeout
	}
	return &GSSAPIInitiator{
		plan:            plan,
		pool:            p,
		poolOpts:        opts,
		canonicalizeSPN: opts.CanonicalizeSPN,
		timeout:         timeout,
	}, nil
}

// Close stops new acquisitions, closes all idle cached runtimes, and marks
// active runtimes to close once their final in-flight initiator calls Close.
func (p *GSSAPIPool) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), defaultGSSAPICloseTimeout)
		defer cancel()
	}
	p.mu.Lock()
	p.closed = true
	toClose := make([]*gssapiRuntime, 0, len(p.runtimes))
	for k, rt := range p.runtimes {
		delete(p.runtimes, k)
		if rt.markEvictedShouldClose() {
			toClose = append(toClose, rt)
		}
	}
	p.mu.Unlock()

	var closeErr error
	for _, rt := range toClose {
		closeErr = errors.Join(closeErr, rt.closeOwned(ctx))
	}
	return closeErr
}

func (p *GSSAPIPool) acquireRuntime(ctx context.Context, opts GSSAPIOptions, plan GSSAPIPlan) (*gssapiRuntime, error) {
	key := gssapiRuntimeKey(opts, plan)
	for {
		rt, fl, isOwner, err := p.lookupOrStartFlight(key)
		if err != nil {
			return nil, err
		}
		if rt != nil {
			return rt, nil
		}
		if fl == nil {
			continue
		}
		if !isOwner {
			if err := waitGSSAPIFlight(ctx, fl); err != nil {
				return nil, err
			}
			continue
		}
		return p.openAndStoreRuntime(ctx, key, plan, fl)
	}
}

func (p *GSSAPIPool) lookupOrStartFlight(key [sha256.Size]byte) (*gssapiRuntime, *gssapiRuntimeFlight, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, nil, false, kerberos.ErrClosed
	}
	if rt, ok := p.runtimes[key]; ok {
		if rt.retain() {
			rt.touch()
			return rt, nil, false, nil
		}
		delete(p.runtimes, key)
	}
	if fl, ok := p.inFlight[key]; ok {
		return nil, fl, false, nil
	}
	fl := &gssapiRuntimeFlight{done: make(chan struct{})}
	p.inFlight[key] = fl
	return nil, fl, true, nil
}

func waitGSSAPIFlight(ctx context.Context, fl *gssapiRuntimeFlight) error {
	select {
	case <-fl.done:
		return fl.err
	case <-ctx.Done():
		return fmt.Errorf("wait for pooled GSSAPI runtime: %w", ctx.Err())
	}
}

func (p *GSSAPIPool) openAndStoreRuntime(
	ctx context.Context,
	key [sha256.Size]byte,
	plan GSSAPIPlan,
	fl *gssapiRuntimeFlight,
) (*gssapiRuntime, error) {
	rt, openErr := p.openFn(plan, p.spnTTL)

	var evicted *gssapiRuntime
	p.mu.Lock()
	delete(p.inFlight, key)
	switch {
	case openErr != nil:
		fl.err = openErr
	case p.closed:
		fl.err = kerberos.ErrClosed
		evicted = rt
	default:
		rt.touch()
		rt.retain()
		p.runtimes[key] = rt
		evicted = p.evictOldestLocked(key)
		fl.rt = rt
	}
	close(fl.done)
	p.mu.Unlock()

	if evicted != nil {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultGSSAPICloseTimeout)
		_ = evicted.closeOwned(closeCtx)
		cancel()
	}
	if fl.err != nil {
		return nil, fl.err
	}
	return rt, nil
}

func (p *GSSAPIPool) evictOldestLocked(keepKey [sha256.Size]byte) *gssapiRuntime {
	if len(p.runtimes) <= p.maxRuntimes {
		return nil
	}
	var (
		oldestKey [sha256.Size]byte
		oldestRT  *gssapiRuntime
		oldestAt  time.Time
	)
	for k, rt := range p.runtimes {
		if k == keepKey {
			continue
		}
		ts := rt.lastUsed()
		if oldestRT == nil || ts.Before(oldestAt) {
			oldestKey = k
			oldestRT = rt
			oldestAt = ts
		}
	}
	if oldestRT == nil {
		return nil
	}
	delete(p.runtimes, oldestKey)
	if oldestRT.markEvictedShouldClose() {
		return oldestRT
	}
	return nil
}

func openGSSAPIRuntime(plan GSSAPIPlan, spnTTL time.Duration) (*gssapiRuntime, error) {
	if plan.UseStaticKDCs {
		creds, err := kerberos.New(plan.StaticOptions)
		if err != nil {
			return nil, fmt.Errorf("init pooled static-KDC Kerberos credentials: %w", err)
		}
		return &gssapiRuntime{
			creds:    creds,
			spnTTL:   spnTTL,
			spnCache: make(map[string]cachedSPNEntry),
		}, nil
	}
	adClient, err := adclient.NewAD(plan.ADOptions)
	if err != nil {
		return nil, fmt.Errorf("init pooled AD client for Kerberos: %w", err)
	}
	dnsCli, _ := adClient.DNS()
	return &gssapiRuntime{
		adClient: adClient,
		creds:    adClient.Credentials(),
		dnsCli:   dnsCli,
		spnTTL:   spnTTL,
		spnCache: make(map[string]cachedSPNEntry),
	}, nil
}

func (rt *gssapiRuntime) retain() bool {
	rt.refMu.Lock()
	defer rt.refMu.Unlock()
	if rt.evicted || rt.closed {
		return false
	}
	rt.refs++
	return true
}

func (rt *gssapiRuntime) release(ctx context.Context) {
	rt.refMu.Lock()
	rt.refs--
	shouldClose := rt.refs <= 0 && rt.evicted && !rt.closed
	if shouldClose {
		rt.closed = true
	}
	rt.refMu.Unlock()
	if shouldClose {
		_ = rt.closeOwned(ctx)
	}
}

func (rt *gssapiRuntime) markEvictedShouldClose() bool {
	rt.refMu.Lock()
	defer rt.refMu.Unlock()
	rt.evicted = true
	if rt.refs <= 0 && !rt.closed {
		rt.closed = true
		return true
	}
	return false
}

func (rt *gssapiRuntime) touch() {
	rt.spnMu.Lock()
	rt.lastUsedAt = time.Now()
	rt.spnMu.Unlock()
}

func (rt *gssapiRuntime) lastUsed() time.Time {
	rt.spnMu.Lock()
	defer rt.spnMu.Unlock()
	return rt.lastUsedAt
}

func (rt *gssapiRuntime) canonicalizeSPN(ctx context.Context, rawSPN string) string {
	now := time.Now()
	rt.spnMu.Lock()
	if entry, ok := rt.spnCache[rawSPN]; ok && now.Before(entry.expiresAt) {
		rt.spnMu.Unlock()
		return entry.canonical
	}
	rt.spnMu.Unlock()

	resolved := addns.CanonicalizeSPN(ctx, rt.dnsCli, rawSPN)
	rt.spnMu.Lock()
	if len(rt.spnCache) >= maxCachedSPNsPerRuntime {
		clear(rt.spnCache)
	}
	rt.spnCache[rawSPN] = cachedSPNEntry{canonical: resolved, expiresAt: now.Add(rt.spnTTL)}
	rt.spnMu.Unlock()
	return resolved
}

func (rt *gssapiRuntime) closeOwned(ctx context.Context) error {
	if rt.adClient != nil {
		if err := rt.adClient.Close(ctx); err != nil {
			return fmt.Errorf("close pooled AD client: %w", err)
		}
		return nil
	}
	if rt.creds != nil {
		if err := rt.creds.Close(ctx); err != nil {
			return fmt.Errorf("close pooled Kerberos credentials: %w", err)
		}
	}
	return nil
}

func gssapiRuntimeKey(opts GSSAPIOptions, plan GSSAPIPlan) [sha256.Size]byte {
	h := sha256.New()
	write := func(label, val string) {
		_, _ = h.Write([]byte(label))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(val))
		_, _ = h.Write([]byte{0})
	}
	write("cfg", opts.ConfigFile)
	write("force_dns", strconv.FormatBool(opts.ForceDNSLookupKDC))
	write("static", strconv.FormatBool(plan.UseStaticKDCs))
	if plan.UseStaticKDCs {
		write("src", string(plan.StaticOptions.Source))
		write("realm", plan.StaticOptions.Realm)
		write("princ", plan.StaticOptions.Principal)
		write("kt", plan.StaticOptions.Keytab)
		write("cc", plan.StaticOptions.CCache)
		write("pw", plan.StaticOptions.Password)
	} else {
		write("dom", plan.ADOptions.DNS.Domain)
		write("src", string(plan.ADOptions.Credentials.Source))
		write("realm", plan.ADOptions.Credentials.Realm)
		write("princ", plan.ADOptions.Credentials.Principal)
		write("kt", plan.ADOptions.Credentials.Keytab)
		write("cc", plan.ADOptions.Credentials.CCache)
		write("pw", plan.ADOptions.Credentials.Password)
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}
