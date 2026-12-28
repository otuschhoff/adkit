package adcli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/addns"
	"github.com/otuschhoff/adkit/kerberos"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestGSSAPIInitiator_RejectsOversizedAndOutOfOrderServerToken(t *testing.T) {
	t.Parallel()

	g := &GSSAPIInitiator{}
	// Empty Step before InitialToken is a no-op.
	if out, err := g.Step(nil); err != nil || out != nil {
		t.Fatalf("Step(nil) before InitialToken = (%v, %v), want (nil, nil)", out, err)
	}
	// Non-empty Step before InitialToken must fail closed.
	if _, err := g.Step([]byte{0x60, 0x01}); err == nil || !strings.Contains(err.Error(), "no active security context") {
		t.Fatalf("expected fail-closed out-of-order Step rejection, got %v", err)
	}
	oversized := make([]byte, maxGSSAPITokenBytes+1)
	if _, err := g.Step(oversized); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized Step rejection, got %v", err)
	}
}

func TestGSSAPIPool_SPNCanonicalizationSingleflightCoalescing(t *testing.T) {
	t.Parallel()

	const (
		rawSPN       = "MSSQLSvc/sql-alias.corp.example.test:1433"
		canonicalSPN = "MSSQLSvc/sql01.corp.example.test:1433"
		callers      = 12
	)

	var lookups atomic.Int32
	entered := make(chan struct{})
	gate := make(chan struct{})
	var once sync.Once

	rt := &gssapiRuntime{
		spnTTL:   time.Minute,
		spnCache: make(map[string]cachedSPNEntry),
		canonicalizeFn: func(_ context.Context, _ *addns.Client, _ string) string {
			lookups.Add(1)
			once.Do(func() { close(entered) })
			<-gate
			return canonicalSPN
		},
	}

	// 1. 12 concurrent cold callers coalesce into 1 DNS lookup; a canceled
	//    waiter returns rawSPN without poisoning the shared flight for others.
	canceledCtx, cancelWaiter := context.WithCancel(t.Context())
	defer cancelWaiter()

	var wg sync.WaitGroup
	results := make([]string, callers)
	for i := range callers {
		wg.Go(func() {
			if i == callers-1 {
				<-entered
				cancelWaiter()
				results[i] = rt.canonicalizeSPN(canceledCtx, rawSPN)
				return
			}
			results[i] = rt.canonicalizeSPN(t.Context(), rawSPN)
		})
	}
	<-entered
	close(gate)
	wg.Wait()

	if got := lookups.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced SPN lookup across %d callers, got %d", callers, got)
	}
	for i := range callers - 1 {
		if results[i] != canonicalSPN {
			t.Fatalf("caller %d got %q, want %q", i, results[i], canonicalSPN)
		}
	}
	// Cached hit performs 0 additional lookups.
	if got := rt.canonicalizeSPN(t.Context(), rawSPN); got != canonicalSPN {
		t.Fatalf("cached canonicalizeSPN = %q, want %q", got, canonicalSPN)
	}
	if got := lookups.Load(); got != 1 {
		t.Fatalf("expected cached SPN lookup to perform 0 extra DNS calls, total=%d", got)
	}

	// 2. A panic inside the lookup function cleans up spnInFlight so waiters are never deadlocked.
	panicRT := &gssapiRuntime{
		spnTTL:   time.Minute,
		spnCache: make(map[string]cachedSPNEntry),
		canonicalizeFn: func(_ context.Context, _ *addns.Client, _ string) string {
			panic("simulated dns resolver panic")
		},
	}
	func() {
		defer func() { _ = recover() }()
		_ = panicRT.canonicalizeSPN(t.Context(), rawSPN)
	}()
	panicRT.spnMu.Lock()
	remaining := len(panicRT.spnInFlight)
	panicRT.spnMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected spnInFlight to be empty after panic, got %d", remaining)
	}
}

func TestGSSAPIPool_CoalescingEvictionAndEndToEndReuse(t *testing.T) {
	t.Parallel()

	ktPath := filepath.Join(t.TempDir(), "svc.keytab")
	_ = writeTestKeytab(t, ktPath, "svc_sql", "CORP.EXAMPLE.TEST")

	// 1. 12 concurrent cold acquisitions coalesce into 1 runtime open.
	var opens atomic.Int32
	gate := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once

	pool := NewGSSAPIPool(GSSAPIPoolOptions{MaxRuntimes: 4, SPNCacheTTL: time.Minute})
	pool.openFn = func(_ GSSAPIPlan, spnTTL time.Duration) (*gssapiRuntime, error) {
		opens.Add(1)
		once.Do(func() { close(entered) })
		<-gate
		return &gssapiRuntime{spnTTL: spnTTL, spnCache: make(map[string]cachedSPNEntry)}, nil
	}

	opts := GSSAPIOptions{
		Credentials: CredentialConfig{
			Keytab:               ktPath,
			InferKeytabPrincipal: true,
		},
	}
	plan, err := PlanGSSAPI(opts)
	if err != nil {
		t.Fatalf("PlanGSSAPI: %v", err)
	}

	const callers = 12
	var wg sync.WaitGroup
	rts := make([]*gssapiRuntime, callers)
	errs := make([]error, callers)
	for i := range callers {
		wg.Go(func() {
			rts[i], errs[i] = pool.acquireRuntime(t.Context(), opts, plan)
		})
	}
	<-entered
	close(gate)
	wg.Wait()

	if got := opens.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced runtime open, got %d", got)
	}
	for i := range callers {
		if errs[i] != nil || rts[i] == nil || rts[i] != rts[0] {
			t.Fatalf("caller %d = (%v, %v), want shared runtime", i, rts[i], errs[i])
		}
		rts[i].release(t.Context())
	}

	// 2. Bounded LRU eviction keeps size <= MaxRuntimes and defers close of active refs.
	pool2 := NewGSSAPIPool(GSSAPIPoolOptions{MaxRuntimes: 3})
	pool2.openFn = func(_ GSSAPIPlan, spnTTL time.Duration) (*gssapiRuntime, error) {
		return &gssapiRuntime{spnTTL: spnTTL, spnCache: make(map[string]cachedSPNEntry)}, nil
	}
	var firstRT *gssapiRuntime
	for i := range 6 {
		u := "svc" + string(rune('a'+i))
		o := GSSAPIOptions{
			Client: ClientConfig{Domain: "corp.example.test"},
			Credentials: CredentialConfig{
				Source:    "password",
				Principal: u,
				Password:  "secret",
			},
		}
		p, perr := PlanGSSAPI(o)
		if perr != nil {
			t.Fatalf("PlanGSSAPI(%s): %v", u, perr)
		}
		rt, aerr := pool2.acquireRuntime(t.Context(), o, p)
		if aerr != nil {
			t.Fatalf("acquireRuntime(%s): %v", u, aerr)
		}
		if i == 0 {
			firstRT = rt
		} else {
			rt.release(t.Context())
		}
	}
	pool2.mu.Lock()
	size := len(pool2.runtimes)
	pool2.mu.Unlock()
	if size > 3 {
		t.Fatalf("pool size = %d, exceeds MaxRuntimes=3", size)
	}
	if firstRT == nil {
		t.Fatal("firstRT was nil")
	}
	firstRT.refMu.Lock()
	openWhileRetained := !firstRT.closed
	firstRT.refMu.Unlock()
	if !openWhileRetained {
		t.Fatal("active runtime closed before final release")
	}
	firstRT.release(t.Context())
	firstRT.refMu.Lock()
	closedAfterRelease := firstRT.closed
	firstRT.refMu.Unlock()
	if !closedAfterRelease {
		t.Fatal("evicted runtime not closed on final release")
	}

	if cerr := pool2.Close(t.Context()); cerr != nil {
		t.Fatalf("pool2.Close: %v", cerr)
	}
	if _, nerr := pool2.NewInitiator(opts); !errors.Is(nerr, kerberos.ErrClosed) {
		t.Fatalf("post-Close NewInitiator err = %v, want ErrClosed", nerr)
	}
	var nilPool *GSSAPIPool
	if cerr := nilPool.Close(t.Context()); cerr != nil {
		t.Fatalf("nil pool Close: %v", cerr)
	}

	// 3. End-to-end multi-connection reuse against synthetic KDC (2 handshakes share 1 runtime & TGT).
	dir := t.TempDir()
	kdcKT := filepath.Join(dir, "pool_svc.keytab")
	clientKey := writeTestKeytab(t, kdcKT, "svc_pool", "POOL.EXAMPLE.TEST")
	serviceKey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x66}, 32)}

	var kdcRequests atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake KDC: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			kdcRequests.Add(1)
			go serveSyntheticKDCConn(conn, clientKey, serviceKey)
		}
	}()

	iniPath := filepath.Join(dir, "krb5.ini")
	iniBody := "[libdefaults]\n  default_realm = POOL.EXAMPLE.TEST\n[realms]\n  POOL.EXAMPLE.TEST = {\n    kdc = " + ln.Addr().String() + "\n  }\n"
	if werr := os.WriteFile(iniPath, []byte(iniBody), 0o600); werr != nil {
		t.Fatal(werr)
	}

	livePool := NewGSSAPIPool(GSSAPIPoolOptions{})
	defer func() { _ = livePool.Close(t.Context()) }()
	liveOpts := GSSAPIOptions{
		ConfigFile: iniPath,
		Credentials: CredentialConfig{
			Keytab:               kdcKT,
			InferKeytabPrincipal: true,
		},
		Timeout: 5 * time.Second,
	}

	const spn = "MSSQLSvc/sql01.corp.example.test:1433"
	for attempt := range 2 {
		initr, ierr := livePool.NewInitiator(liveOpts)
		if ierr != nil {
			t.Fatalf("attempt %d NewInitiator: %v", attempt, ierr)
		}
		tok, terr := initr.InitialToken(t.Context(), spn)
		if terr != nil || len(tok) == 0 {
			t.Fatalf("attempt %d InitialToken = (len=%d, %v)", attempt, len(tok), terr)
		}
		if cerr := initr.Close(t.Context()); cerr != nil {
			t.Fatalf("attempt %d Close: %v", attempt, cerr)
		}
	}
	// First handshake does AS-REQ + TGS-REQ (2 KDC round-trips); second hits cached TGT + service ticket (0 extra!).
	if got := kdcRequests.Load(); got != 2 {
		t.Fatalf("expected 2 total KDC requests across 2 pooled handshakes (1 AS + 1 TGS), got %d", got)
	}
}
