package adclient_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/adclient"
	"github.com/otuschhoff/adkit/adtest"
	"github.com/otuschhoff/adkit/directory"
	"github.com/otuschhoff/adkit/discovery"
	adldap "github.com/otuschhoff/adkit/ldap"
	"github.com/otuschhoff/adkit/schema"
)

func TestClientBaseDNAndRootDSE_CoalescingCachingImmutabilityAndSearch(t *testing.T) {
	t.Parallel()

	var rootDSECount atomic.Int32
	var userSearchCount atomic.Int32
	gate := make(chan struct{})
	firstEntered := make(chan struct{})
	var enterOnce sync.Once

	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		SearchHandler: func(_ context.Context, req adtest.SearchQuery) adtest.SearchReply {
			if req.BaseDN == "" && req.Scope == adldap.ScopeBaseObject {
				rootDSECount.Add(1)
				enterOnce.Do(func() { close(firstEntered) })
				<-gate
				return adtest.SearchReply{
					Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
						schema.RootDSEDefaultNamingContext:       {"DC=example,DC=test"},
						schema.RootDSEConfigurationNamingContext: {"CN=Configuration,DC=example,DC=test"},
						schema.RootDSEDNSHostName:                {"dc01.example.test"},
						schema.RootDSESupportedControl:           {"1.2.840.113556.1.4.319"},
					})},
				}
			}
			userSearchCount.Add(1)
			return adtest.SearchReply{
				Entries: []adldap.Entry{
					adtest.NewEntry("CN=Alice,OU=Users,"+req.BaseDN, map[string][]string{
						schema.AttrObjectClass:    {"top", "person", "organizationalPerson", "user"},
						schema.AttrSAMAccountName: {"alice"},
						schema.AttrMail:           {"alice@example.test"},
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
	client, err := adclient.New(adclient.Options{
		Endpoint:       &ep,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		Trust:          srv.Trust(),
		Protection:     "tls",
		DialContext:    srv.DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	// 1. 16 concurrent cold callers coalesce into exactly 1 RootDSE wire query.
	const callers = 16
	var wg sync.WaitGroup
	bases := make([]string, callers)
	errs := make([]error, callers)
	for i := range callers {
		wg.Go(func() {
			if i%2 == 0 {
				bases[i], errs[i] = client.BaseDN(t.Context())
			} else {
				meta, rerr := client.RootDSE(t.Context())
				bases[i], errs[i] = meta.DefaultNamingContext, rerr
			}
		})
	}
	<-firstEntered
	// Also test one waiter canceling while others complete cleanly.
	cancelCtx, cancelWaiter := context.WithCancel(t.Context())
	cancelDone := make(chan error, 1)
	go func() {
		_, cerr := client.BaseDN(cancelCtx)
		cancelDone <- cerr
	}()
	time.Sleep(15 * time.Millisecond)
	cancelWaiter()
	if cerr := <-cancelDone; !errors.Is(cerr, context.Canceled) {
		t.Fatalf("canceled waiter err = %v, want context.Canceled", cerr)
	}

	close(gate)
	wg.Wait()

	for i := range callers {
		if errs[i] != nil || bases[i] != "DC=example,DC=test" {
			t.Fatalf("caller %d = (%q, %v), want DC=example,DC=test", i, bases[i], errs[i])
		}
	}
	if got := rootDSECount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 coalesced RootDSE query, got %d", got)
	}

	// 2. Subsequent RootDSE, BaseDN, SearchView.BaseDN, SearchUsers, and FindUnique
	// all hit the warm cache with 0 additional RootDSE queries.
	meta1, err := client.RootDSE(t.Context())
	if err != nil || len(meta1.SupportedControls) != 1 {
		t.Fatalf("warm RootDSE = (%+v, %v)", meta1, err)
	}
	// Mutate returned slice and verify cache immutability.
	meta1.SupportedControls[0] = "MUTATED"
	meta2, err := client.RootDSE(t.Context())
	if err != nil || meta2.SupportedControls[0] != "1.2.840.113556.1.4.319" {
		t.Fatalf("cache was mutated by caller: %+v, err=%v", meta2, err)
	}

	view := client.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true})
	if vb, verr := view.BaseDN(t.Context()); verr != nil || vb != "DC=example,DC=test" {
		t.Fatalf("SearchView.BaseDN = (%q, %v)", vb, verr)
	}
	if vm, verr := view.RootDSE(t.Context()); verr != nil || vm.DNSHostName != "dc01.example.test" {
		t.Fatalf("SearchView.RootDSE = (%+v, %v)", vm, verr)
	}

	users, err := client.SearchUsers(t.Context(), directory.UserSearchOptions{
		Attributes: []string{schema.AttrSAMAccountName, schema.AttrMail},
	})
	if err != nil || len(users) != 1 || users[0].Text(schema.AttrSAMAccountName) != "alice" {
		t.Fatalf("client.SearchUsers = (%+v, %v)", users, err)
	}
	if _, ferr := client.FindUnique(t.Context(), mustSelector(t, "alice"), []string{schema.AttrSAMAccountName}); ferr != nil {
		t.Fatalf("warm FindUnique: %v", ferr)
	}
	if got := rootDSECount.Load(); got != 1 {
		t.Fatalf("warm operations triggered extra RootDSE queries: count=%d, want 1", got)
	}
	if userSearchCount.Load() < 2 {
		t.Fatalf("expected user searches to execute, count=%d", userSearchCount.Load())
	}

	// 3. Explicit Options.BaseDN returns immediately with 0 RootDSE queries.
	var explicitRootCalls atomic.Int32
	srvExplicit := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		SearchHandler: func(_ context.Context, _ adtest.SearchQuery) adtest.SearchReply {
			explicitRootCalls.Add(1)
			return adtest.SearchReply{ResultCode: adclient.ResultUnavailable, DiagnosticMessage: "unexpected LDAP call"}
		},
	})
	explicitClient, err := adclient.New(adclient.Options{
		Endpoint:       &ep,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		BaseDN:         "OU=Configured,DC=example,DC=test",
		Trust:          srvExplicit.Trust(),
		Protection:     "tls",
		DialContext:    srvExplicit.DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = explicitClient.Close(t.Context()) }()
	if got, berr := explicitClient.BaseDN(t.Context()); berr != nil || got != "OU=Configured,DC=example,DC=test" {
		t.Fatalf("explicit BaseDN = (%q, %v)", got, berr)
	}
	if explicitRootCalls.Load() != 0 {
		t.Fatalf("explicit BaseDN performed %d LDAP queries, want 0", explicitRootCalls.Load())
	}
}

func TestClientRootDSE_NoNegativeCacheAndCloseSafety(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		SearchHandler: func(_ context.Context, req adtest.SearchQuery) adtest.SearchReply {
			if req.BaseDN == "" && req.Scope == adldap.ScopeBaseObject {
				if attempts.Add(1) == 1 {
					return adtest.SearchReply{ResultCode: adclient.ResultUnwillingToPerform, DiagnosticMessage: "transient RootDSE failure"}
				}
				return adtest.SearchReply{
					Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
						schema.RootDSEDefaultNamingContext: {"DC=recovered,DC=test"},
						schema.RootDSEDNSHostName:          {"dc01.example.test"},
					})},
				}
			}
			return adtest.SearchReply{}
		},
	})

	validity, cancel := context.WithCancel(t.Context())
	defer cancel()
	auth, err := adtest.NewAuthenticator(validity, "svc@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}

	// Use a locator (unpinned) so a transient failure on attempt 1 does not poison a pinned client.
	loc, err := discovery.New(discovery.Options{
		Domain:   "example.test",
		Resolver: staticEndpointResolver{host: "dc01.example.test", addr: netip.MustParseAddr("127.0.0.1"), port: 389},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loc.Close(t.Context()) }()

	client, err := adclient.New(adclient.Options{
		Locator:        loc,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		Trust:          srv.Trust(),
		Protection:     "tls",
		DialContext:    srv.DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}

	// First attempt fails transiently; second attempt must retry and succeed.
	if _, berr := client.BaseDN(t.Context()); berr == nil {
		t.Fatal("expected first RootDSE attempt to fail")
	}
	base, err := client.BaseDN(t.Context())
	if err != nil || base != "DC=recovered,DC=test" {
		t.Fatalf("second BaseDN after transient failure = (%q, %v)", base, err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("RootDSE attempts = %d, want 2", attempts.Load())
	}

	var nilCtx context.Context
	if _, nerr := client.BaseDN(nilCtx); nerr == nil {
		t.Fatal("expected nil context error")
	}
	if err := client.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, cerr := client.BaseDN(t.Context()); !errors.Is(cerr, adclient.ErrClosed) {
		t.Fatalf("post-Close BaseDN err = %v, want ErrClosed", cerr)
	}
	if _, cerr := client.RootDSE(t.Context()); !errors.Is(cerr, adclient.ErrClosed) {
		t.Fatalf("post-Close RootDSE err = %v, want ErrClosed", cerr)
	}
	var nilClient *adclient.Client
	if _, cerr := nilClient.BaseDN(t.Context()); !errors.Is(cerr, adclient.ErrClosed) {
		t.Fatalf("nil Client.BaseDN err = %v, want ErrClosed", cerr)
	}
	if _, cerr := nilClient.SearchUsers(t.Context(), directory.UserSearchOptions{}); !errors.Is(cerr, adclient.ErrClosed) {
		t.Fatalf("nil Client.SearchUsers err = %v, want ErrClosed", cerr)
	}
	if _, cerr := nilClient.SearchGroups(t.Context(), directory.GroupSearchOptions{}); !errors.Is(cerr, adclient.ErrClosed) {
		t.Fatalf("nil Client.SearchGroups err = %v, want ErrClosed", cerr)
	}
	var nilSession *adclient.Session
	if nilSession.BaseDN() != "" || nilSession.RootDSE().DefaultNamingContext != "" {
		t.Fatal("nil Session BaseDN/RootDSE must return zero values")
	}
}

func TestPinEndpointWarmsCachedRootDSE(t *testing.T) {
	t.Parallel()

	var rootCalls atomic.Int32
	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		SearchHandler: func(_ context.Context, req adtest.SearchQuery) adtest.SearchReply {
			if req.BaseDN == "" && req.Scope == adldap.ScopeBaseObject {
				rootCalls.Add(1)
				return adtest.SearchReply{
					Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
						schema.RootDSEDefaultNamingContext: {"DC=pinned,DC=test"},
						schema.RootDSEDNSHostName:          {"dc01.example.test"},
					})},
				}
			}
			return adtest.SearchReply{}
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
	baseClient, err := adclient.New(adclient.Options{
		Endpoint:       &ep,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		Trust:          srv.Trust(),
		Protection:     "tls",
		DialContext:    srv.DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseClient.Close(t.Context()) }()

	pinned, _, err := baseClient.PinEndpoint(t.Context(), ep, auth, adclient.PinEndpointOptions{})
	if err != nil {
		t.Fatalf("PinEndpoint: %v", err)
	}
	defer func() { _ = pinned.Close(t.Context()) }()

	// PinEndpoint already verified RootDSE; subsequent BaseDN/RootDSE must hit cache (0 extra wire calls).
	if base, berr := pinned.BaseDN(t.Context()); berr != nil || base != "DC=pinned,DC=test" {
		t.Fatalf("pinned.BaseDN = (%q, %v)", base, berr)
	}
	if meta, rerr := pinned.RootDSE(t.Context()); rerr != nil || meta.DNSHostName != "dc01.example.test" {
		t.Fatalf("pinned.RootDSE = (%+v, %v)", meta, rerr)
	}
	if got := rootCalls.Load(); got != 1 {
		t.Fatalf("expected 1 total RootDSE call (during PinEndpoint), got %d", got)
	}
}

func TestClientRootDSE_InvalidatedOnControllerFailover(t *testing.T) {
	t.Parallel()

	var currentIP atomic.Pointer[string]
	var failDC1 atomic.Bool
	dc1IP := "127.0.0.1"
	currentIP.Store(&dc1IP)

	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test", "dc02.example.test"},
		StartTLS: true,
		SearchHandler: func(_ context.Context, req adtest.SearchQuery) adtest.SearchReply {
			ip := *currentIP.Load()
			if ip == "127.0.0.1" && failDC1.Load() {
				return adtest.SearchReply{ResultCode: adclient.ResultUnavailable, DiagnosticMessage: "dc01 failed"}
			}
			if req.BaseDN == "" && req.Scope == adldap.ScopeBaseObject {
				if ip == "127.0.0.2" {
					return adtest.SearchReply{
						Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
							schema.RootDSEDefaultNamingContext: {"DC=dc2,DC=example,DC=test"},
							schema.RootDSEDNSHostName:          {"dc02.example.test"},
						})},
					}
				}
				return adtest.SearchReply{
					Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
						schema.RootDSEDefaultNamingContext: {"DC=dc1,DC=example,DC=test"},
						schema.RootDSEDNSHostName:          {"dc01.example.test"},
					})},
				}
			}
			return adtest.SearchReply{}
		},
	})

	validity, cancel := context.WithCancel(t.Context())
	defer cancel()
	auth, err := adtest.NewAuthenticator(validity, "svc@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}

	resolver := multiEndpointResolver{
		hosts: []struct {
			host string
			ip   string
			prio uint16
		}{
			{host: "dc01.example.test", ip: "127.0.0.1", prio: 10},
			{host: "dc02.example.test", ip: "127.0.0.2", prio: 20},
		},
	}
	loc, err := discovery.New(discovery.Options{Domain: "example.test", Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loc.Close(t.Context()) }()

	client, err := adclient.New(adclient.Options{
		Locator:        loc,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		Trust:          srv.Trust(),
		Protection:     "tls",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			ipCopy := host
			currentIP.Store(&ipCopy)
			return srv.DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	// 1. Cold RootDSE populates cache from dc01.
	meta1, err := client.RootDSE(t.Context())
	if err != nil || meta1.DNSHostName != "dc01.example.test" || meta1.DefaultNamingContext != "DC=dc1,DC=example,DC=test" {
		t.Fatalf("dc01 RootDSE = (%+v, %v)", meta1, err)
	}

	// 2. Make dc01 fail on a real query so discovery puts dc01 in backoff and fails over to dc02.
	failDC1.Store(true)
	_, _ = client.Query(t.Context(), adclient.SearchRequest{
		BaseDN: "DC=dc1,DC=example,DC=test",
		Scope:  adclient.ScopeBaseObject,
		Filter: "(objectClass=*)",
	})
	// Next Query switches session to dc02, which must invalidate dc01's cached RootDSE/BaseDN.
	if _, qerr := client.Query(t.Context(), adclient.SearchRequest{
		BaseDN: "DC=dc2,DC=example,DC=test",
		Scope:  adclient.ScopeBaseObject,
		Filter: "(objectClass=*)",
	}); qerr != nil {
		t.Fatalf("failover Query to dc02: %v", qerr)
	}

	// 3. RootDSE and BaseDN must now reflect dc02, not stale dc01 cache!
	meta2, err := client.RootDSE(t.Context())
	if err != nil || meta2.DNSHostName != "dc02.example.test" || meta2.DefaultNamingContext != "DC=dc2,DC=example,DC=test" {
		t.Fatalf("post-failover RootDSE = (%+v, %v), want dc02", meta2, err)
	}
	if base2, berr := client.BaseDN(t.Context()); berr != nil || base2 != "DC=dc2,DC=example,DC=test" {
		t.Fatalf("post-failover BaseDN = (%q, %v), want DC=dc2,DC=example,DC=test", base2, berr)
	}
}

func TestClientRootDSE_CloseDrainsInFlightLookup(t *testing.T) {
	t.Parallel()

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		SearchHandler: func(_ context.Context, _ adtest.SearchQuery) adtest.SearchReply {
			once.Do(func() { close(entered) })
			<-release
			return adtest.SearchReply{ResultCode: adclient.ResultUnavailable, DiagnosticMessage: "aborted"}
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
	client, err := adclient.New(adclient.Options{
		Endpoint:       &ep,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		Trust:          srv.Trust(),
		Protection:     "tls",
		DialContext:    srv.DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, berr := client.BaseDN(t.Context())
		errCh <- berr
	}()
	<-entered

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- client.Close(t.Context())
	}()
	close(release)

	select {
	case cerr := <-closeDone:
		if cerr != nil {
			t.Fatalf("Close during in-flight RootDSE returned %v", cerr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close deadlocked waiting for in-flight RootDSE")
	}
	if berr := <-errCh; berr == nil {
		t.Fatal("expected in-flight BaseDN to fail on Close")
	}
}

func mustSelector(t *testing.T, sam string) directory.Selector {
	t.Helper()
	sel, err := directory.UserBySAM(sam)
	if err != nil {
		t.Fatalf("UserBySAM(%q): %v", sam, err)
	}
	return sel
}

type staticEndpointResolver struct {
	host string
	addr netip.Addr
	port uint16
}

func (r staticEndpointResolver) LookupSRV(_ context.Context, _ string) (string, []*net.SRV, error) {
	return "", []*net.SRV{{Target: r.host + ".", Port: r.port, Priority: 10, Weight: 100}}, nil
}

func (r staticEndpointResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	return []string{r.addr.String()}, nil
}

type multiEndpointResolver struct {
	hosts []struct {
		host string
		ip   string
		prio uint16
	}
}

func (r multiEndpointResolver) LookupSRV(_ context.Context, _ string) (string, []*net.SRV, error) {
	out := make([]*net.SRV, 0, len(r.hosts))
	for _, h := range r.hosts {
		out = append(out, &net.SRV{Target: h.host + ".", Port: 389, Priority: h.prio, Weight: 100})
	}
	return "", out, nil
}

func (r multiEndpointResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	for _, h := range r.hosts {
		if host == h.host || host == h.host+"." {
			return []string{h.ip}, nil
		}
	}
	return nil, errors.New("unknown host")
}
