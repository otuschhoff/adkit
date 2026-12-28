package adclient_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/adclient"
	"github.com/otuschhoff/adkit/adtest"
	"github.com/otuschhoff/adkit/directory"
	adldap "github.com/otuschhoff/adkit/ldap"
	"github.com/otuschhoff/adkit/schema"
)

func TestBulkReadProfileValid(t *testing.T) {
	t.Parallel()

	p := adclient.BulkReadProfile()
	if _, err := adldap.ValidateReadProfile(p); err != nil {
		t.Fatalf("ValidateReadProfile(BulkReadProfile): %v", err)
	}
	if !p.IgnoreSearchReferences || p.PageSize != 500 || p.MaxEntries != 20_000 {
		t.Fatalf("unexpected BulkReadProfile: %+v", p)
	}
}

func TestUserIndexCache_ValidationCoalescingTTLBackoffPanicAndClose(t *testing.T) {
	t.Parallel()

	// Validation: require exactly one loader and non-negative durations.
	if _, err := adclient.NewUserIndexCache(adclient.UserIndexCacheOptions{}); err == nil {
		t.Fatal("expected error when no loader is configured")
	}
	if _, err := adclient.NewUserIndexCache(adclient.UserIndexCacheOptions{
		Fetch:      func(context.Context) (*directory.UserIndex, error) { return nil, nil },
		OpenClient: func() (*adclient.Client, error) { return nil, nil },
	}); err == nil {
		t.Fatal("expected error when multiple loaders are configured")
	}
	if _, err := adclient.NewUserIndexCache(adclient.UserIndexCacheOptions{
		Fetch: func(context.Context) (*directory.UserIndex, error) { return nil, nil },
		TTL:   -time.Second,
	}); err == nil {
		t.Fatal("expected error for negative TTL")
	}

	// Deterministic clock + gated fetch for singleflight coalescing, TTL, error backoff, and panic recovery.
	var mu sync.Mutex
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var calls atomic.Int32
	var mode atomic.Int32 // 0=ok(alice), 1=error, 2=panic, 3=ok(bob)
	gate := make(chan struct{})
	firstEntered := make(chan struct{})
	var enterOnce sync.Once

	cache, err := adclient.NewUserIndexCache(adclient.UserIndexCacheOptions{
		TTL:          5 * time.Minute,
		ErrorBackoff: 30 * time.Second,
		FetchTimeout: 5 * time.Second,
		Now:          clock,
		Fetch: func(_ context.Context) (*directory.UserIndex, error) {
			calls.Add(1)
			switch mode.Load() {
			case 0:
				enterOnce.Do(func() { close(firstEntered) })
				<-gate
				e := adtest.NewEntry("CN=Alice,DC=example,DC=test", map[string][]string{
					schema.AttrSAMAccountName: {"alice"},
					schema.AttrMail:           {"alice@example.test"},
				})
				return directory.NewUserIndex([]*adldap.Entry{&e}), nil
			case 1:
				return nil, errors.New("ad unreachable")
			case 2:
				panic("simulated asn1 panic")
			default:
				e := adtest.NewEntry("CN=Bob,DC=example,DC=test", map[string][]string{
					schema.AttrSAMAccountName: {"bob"},
					schema.AttrMail:           {"bob@example.test"},
				})
				return directory.NewUserIndex([]*adldap.Entry{&e}), nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewUserIndexCache: %v", err)
	}

	// 1. 12 concurrent callers coalesce into 1 fetch.
	var wg sync.WaitGroup
	results := make([]*directory.UserIndex, 12)
	for i := range results {
		wg.Go(func() {
			results[i] = cache.Get(t.Context())
		})
	}
	<-firstEntered
	close(gate)
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("coalesced fetch count = %d, want 1", got)
	}
	for i, idx := range results {
		if idx == nil || idx.Match(directory.UserMatchQuery{Email: "alice@example.test"}) != "alice" {
			t.Fatalf("caller %d got unexpected index: %v", i, idx)
		}
	}

	// 2. Warm TTL hit triggers 0 additional fetches.
	advance(4 * time.Minute)
	if idx := cache.Get(t.Context()); idx == nil || idx.Match(directory.UserMatchQuery{Login: "alice"}) != "alice" {
		t.Fatalf("warm cache miss: %v", idx)
	}
	if calls.Load() != 1 {
		t.Fatalf("warm TTL call triggered extra fetch: count=%d", calls.Load())
	}

	// 3. After TTL expires, transient failure returns retained snapshot + error and applies ErrorBackoff.
	advance(2 * time.Minute)
	mode.Store(1)
	staleIdx, ferr := cache.GetWithError(t.Context())
	if ferr == nil || staleIdx == nil || staleIdx.Match(directory.UserMatchQuery{Login: "alice"}) != "alice" {
		t.Fatalf("expected retained snapshot + error on refresh failure, got (%v, %v)", staleIdx, ferr)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
	// Within 30s error backoff, subsequent calls do NOT re-hit loader.
	advance(15 * time.Second)
	if idx := cache.Get(t.Context()); idx == nil || idx.Match(directory.UserMatchQuery{Login: "alice"}) != "alice" {
		t.Fatalf("expected cached fallback during error backoff, got %v", idx)
	}
	if calls.Load() != 2 {
		t.Fatalf("error backoff failed to suppress retry: calls=%d", calls.Load())
	}

	// 4. After backoff elapses, a panic in loader is recovered AND applies ErrorBackoff cleanly.
	advance(20 * time.Second)
	mode.Store(2)
	panicIdx, perr := cache.GetWithError(t.Context())
	if perr == nil || panicIdx == nil || panicIdx.Match(directory.UserMatchQuery{Login: "alice"}) != "alice" {
		t.Fatalf("expected panic recovery with retained snapshot, got (%v, %v)", panicIdx, perr)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls after panic = %d, want 3", calls.Load())
	}
	advance(10 * time.Second)
	_ = cache.Get(t.Context())
	if calls.Load() != 3 {
		t.Fatalf("panic did not apply error backoff: calls=%d", calls.Load())
	}

	// 5. Invalidate forces immediate refresh to new snapshot (bob).
	mode.Store(3)
	cache.Invalidate()
	fresh, err := cache.GetWithError(t.Context())
	if err != nil || fresh == nil || fresh.Match(directory.UserMatchQuery{Email: "bob@example.test"}) != "bob" {
		t.Fatalf("post-Invalidate GetWithError = (%v, %v)", fresh, err)
	}
	if calls.Load() != 4 {
		t.Fatalf("calls after Invalidate = %d, want 4", calls.Load())
	}

	// 6. Close returns cleanly and post-Close GetWithError returns ErrClosed + last snapshot.
	if err := cache.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	closedIdx, cerr := cache.GetWithError(t.Context())
	if !errors.Is(cerr, adclient.ErrClosed) || closedIdx == nil {
		t.Fatalf("post-Close GetWithError = (%v, %v), want ErrClosed + retained index", closedIdx, cerr)
	}

	// Nil receiver safety.
	var nilCache *adclient.UserIndexCache
	if nilCache.Get(t.Context()) != nil || nilCache.Close(t.Context()) != nil {
		t.Fatal("nil UserIndexCache must be no-op safe")
	}
	nilCache.Invalidate()
}

func TestUserIndexCache_EndToEndWithClientAndOpenClient(t *testing.T) {
	t.Parallel()

	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		SearchHandler: func(_ context.Context, req adtest.SearchQuery) adtest.SearchReply {
			if req.BaseDN == "" && req.Scope == adldap.ScopeBaseObject {
				return adtest.SearchReply{
					Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
						schema.RootDSEDefaultNamingContext: {"DC=example,DC=test"},
						schema.RootDSEDNSHostName:          {"dc01.example.test"},
					})},
				}
			}
			return adtest.SearchReply{
				Entries: []adldap.Entry{
					adtest.NewEntry("CN=Jane,DC=example,DC=test", map[string][]string{
						schema.AttrSAMAccountName: {"jane"},
						schema.AttrEmployeeNumber: {"0042"},
						schema.AttrProxyAddresses: {"SMTP:jane@example.test", "smtp:j@legacy.test"},
					}),
				},
			}
		},
	})

	validity, cancel := context.WithCancel(t.Context())
	defer cancel()
	auth, err := adtest.NewAuthenticator(validity, "svc@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}
	ep := adclient.Endpoint{
		Hostname:  "dc01.example.test",
		Port:      389,
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	newTestClient := func() (*adclient.Client, error) {
		return adclient.New(adclient.Options{
			Endpoint:       &ep,
			Authentication: auth,
			Realm:          "EXAMPLE.TEST",
			Trust:          srv.Trust(),
			Protection:     "tls",
			DialContext:    srv.DialContext,
			ReadProfile:    adclient.BulkReadProfile(),
		})
	}

	// 1. OpenClient factory mode (short-lived client closed after refresh).
	var opened atomic.Int32
	factoryCache, err := adclient.NewUserIndexCache(adclient.UserIndexCacheOptions{
		OpenClient: func() (*adclient.Client, error) {
			opened.Add(1)
			return newTestClient()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = factoryCache.Close(t.Context()) }()
	idx := factoryCache.Get(t.Context())
	if idx == nil || idx.Match(directory.UserMatchQuery{EmployeeID: "42"}) != "jane" ||
		idx.Match(directory.UserMatchQuery{Email: "j@legacy.test"}) != "jane" {
		t.Fatalf("factoryCache Match failed: idx=%v", idx)
	}
	if opened.Load() != 1 {
		t.Fatalf("expected 1 OpenClient call, got %d", opened.Load())
	}

	// 2. Borrowed Client mode.
	borrowed, err := newTestClient()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = borrowed.Close(t.Context()) }()
	borrowedCache, err := adclient.NewUserIndexCache(adclient.UserIndexCacheOptions{Client: borrowed})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = borrowedCache.Close(t.Context()) }()
	if got := borrowedCache.Get(t.Context()).Match(directory.UserMatchQuery{Login: `EXAMPLE\jane`}); got != "jane" {
		t.Fatalf("borrowedCache Match = %q, want jane", got)
	}
}
