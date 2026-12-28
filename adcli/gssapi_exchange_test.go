package adcli

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/kerberos"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestGSSAPIExchange_EndToEndPooledReuseAndLifecycle(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	ktPath := filepath.Join(dir, "svc_exch.keytab")
	clientKey := writeTestKeytab(t, ktPath, "svc_exch", "EXCH.EXAMPLE.TEST")
	serviceKey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x77}, 32)}

	var kdcRequests atomic.Int32
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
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
	iniBody := "[libdefaults]\n  default_realm = EXCH.EXAMPLE.TEST\n[realms]\n  EXCH.EXAMPLE.TEST = {\n    kdc = " + ln.Addr().String() + "\n  }\n"
	if werr := os.WriteFile(iniPath, []byte(iniBody), 0o600); werr != nil {
		t.Fatal(werr)
	}

	pool := NewGSSAPIPool(GSSAPIPoolOptions{})
	defer func() { _ = pool.Close(t.Context()) }()
	opts := GSSAPIOptions{
		ConfigFile: iniPath,
		Credentials: CredentialConfig{
			Keytab:               ktPath,
			InferKeytabPrincipal: true,
		},
		Timeout: 5 * time.Second,
	}
	const spn = "MSSQLSvc/sql01.exch.example.test:1433"

	// 1. Two sequential exchanges reuse the pooled runtime (1 AS-REQ + 1 TGS-REQ total).
	for attempt := range 2 {
		ex := pool.NewExchange(opts, spn)
		tok, serr := ex.Start()
		if serr != nil || len(tok) == 0 {
			t.Fatalf("attempt %d Start() = (len=%d, %v)", attempt, len(tok), serr)
		}
		if out, stErr := ex.Step(nil); stErr != nil || out != nil {
			t.Fatalf("attempt %d Step(nil) = (%v, %v), want (nil, nil)", attempt, out, stErr)
		}
		ex.Close()
		ex.Close() // idempotent
	}
	if got := kdcRequests.Load(); got != 2 {
		t.Fatalf("expected 2 total KDC requests across 2 pooled exchanges, got %d", got)
	}

	// 2. Nil pool produces a working unpooled exchange.
	var nilPool *GSSAPIPool
	unpooled := nilPool.NewExchange(opts, spn)
	tok, serr := unpooled.Start()
	if serr != nil || len(tok) == 0 {
		t.Fatalf("unpooled Start() = (len=%d, %v)", len(tok), serr)
	}
	unpooled.Close()
}

func TestGSSAPIExchange_GuardsPasswordRetryAndPanicSanitization(t *testing.T) {
	t.Parallel()

	// 1. Nil receiver safety.
	var nilEx *GSSAPIExchange
	if _, err := nilEx.Start(); !errors.Is(err, kerberos.ErrClosed) {
		t.Fatalf("nil Start() err = %v, want ErrClosed", err)
	}
	if _, err := nilEx.Step([]byte{0x01}); !errors.Is(err, kerberos.ErrClosed) {
		t.Fatalf("nil Step() err = %v, want ErrClosed", err)
	}
	nilEx.Close()

	// 2. Out-of-order Step before Start: empty is no-op, non-empty fails closed.
	ex := (*GSSAPIPool)(nil).NewExchange(GSSAPIOptions{
		ConfigFile: filepath.Join(t.TempDir(), "missing.ini"),
		Credentials: CredentialConfig{
			Source:    "password",
			Principal: "svc_pw",
			Realm:     "CORP.EXAMPLE.TEST",
			Password:  "top-secret",
		},
	}, "MSSQLSvc/sql01.corp.example.test:1433")

	if out, err := ex.Step(nil); err != nil || out != nil {
		t.Fatalf("Step(nil) before Start = (%v, %v), want (nil, nil)", out, err)
	}
	if _, err := ex.Step([]byte{0x60, 0x01}); err == nil || !strings.Contains(err.Error(), "no active security context") {
		t.Fatalf("expected fail-closed out-of-order Step error, got %v", err)
	}

	// 3. Failed Start preserves password for retry; Close drops password and blocks subsequent calls.
	if _, err := ex.Start(); err == nil {
		t.Fatal("expected Start with missing krb5.ini to fail")
	}
	if ex.opts.Credentials.Password != "top-secret" {
		t.Fatal("failed Start must preserve password for caller retry")
	}
	ex.Close()
	if ex.opts.Credentials.Password != "" {
		t.Fatal("Close must clear plaintext password")
	}
	if _, err := ex.Start(); !errors.Is(err, kerberos.ErrClosed) {
		t.Fatalf("post-Close Start err = %v, want ErrClosed", err)
	}
	if _, err := ex.Step([]byte{0x60, 0x01}); !errors.Is(err, kerberos.ErrClosed) {
		t.Fatalf("post-Close Step(non-empty) err = %v, want ErrClosed", err)
	}
	if out, err := ex.Step(nil); err != nil || out != nil {
		t.Fatalf("post-Close Step(nil) = (%v, %v), want (nil, nil)", out, err)
	}

	// 4. Oversized server token (>1 MiB) is rejected fail-closed.
	ktPath := filepath.Join(t.TempDir(), "svc.keytab")
	_ = writeTestKeytab(t, ktPath, "svc_big", "CORP.EXAMPLE.TEST")
	initr, err := NewGSSAPIInitiator(GSSAPIOptions{
		Credentials: CredentialConfig{Keytab: ktPath, InferKeytabPrincipal: true},
	})
	if err != nil {
		t.Fatalf("NewGSSAPIInitiator: %v", err)
	}
	ex2 := &GSSAPIExchange{initiator: initr}
	defer ex2.Close()
	if _, err := ex2.Step(make([]byte, maxGSSAPITokenBytes+1)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized token rejection, got %v", err)
	}

	// 5. Panic recovery sanitizes multi-line panic values into a single line.
	if _, err := recoverGSSAPIExchangeError(func() ([]byte, error) {
		panic("boom line 1\r\nboom line 2")
	}); err == nil || !strings.Contains(err.Error(), "recovered panic") || strings.ContainsAny(err.Error(), "\r\n") {
		t.Fatalf("expected single-line sanitized panic error, got %q", err)
	}
}

// TestGSSAPIExchange_CloseCancelsInFlightStart verifies that Close() cancels
// an in-flight Start() waiting on an unresponsive KDC promptly instead of
// blocking behind e.mu for the full auth timeout.
func TestGSSAPIExchange_CloseCancelsInFlightStart(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stall KDC: %v", err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan struct{})
	releaseServer := make(chan struct{})
	defer close(releaseServer)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		close(accepted)
		<-releaseServer
		_ = conn.Close()
	}()

	dir := t.TempDir()
	ktPath := filepath.Join(dir, "svc.keytab")
	_ = writeTestKeytab(t, ktPath, "svc_stall", "STALL.EXAMPLE.TEST")
	iniPath := filepath.Join(dir, "krb5.ini")
	iniBody := "[libdefaults]\n  default_realm = STALL.EXAMPLE.TEST\n[realms]\n  STALL.EXAMPLE.TEST = {\n    kdc = " + ln.Addr().String() + "\n  }\n"
	if werr := os.WriteFile(iniPath, []byte(iniBody), 0o600); werr != nil {
		t.Fatal(werr)
	}

	pool := NewGSSAPIPool(GSSAPIPoolOptions{})
	defer func() { _ = pool.Close(t.Context()) }()
	ex := pool.NewExchange(GSSAPIOptions{
		ConfigFile:  iniPath,
		Credentials: CredentialConfig{Keytab: ktPath, InferKeytabPrincipal: true},
		Timeout:     10 * time.Second,
	}, "MSSQLSvc/sql01.stall.example.test:1433")

	errCh := make(chan error, 1)
	go func() {
		_, serr := ex.Start()
		errCh <- serr
	}()

	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not dial stall KDC in time")
	}

	started := time.Now()
	ex.Close()
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Close() blocked for %v while Start was in flight", elapsed)
	}
	select {
	case serr := <-errCh:
		if serr == nil {
			t.Fatal("expected canceled Start error after Close()")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not abort promptly after Close()")
	}
}

// TestGSSAPIExchange_ConcurrentStartPreservesCancelHandle verifies that when
// a second Start() supersedes a stalled Start(), the earlier goroutine exiting
// does not clobber the newer goroutine's cancelInFlight handle, so Close()
// still cancels the second handshake promptly.
func TestGSSAPIExchange_ConcurrentStartPreservesCancelHandle(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stall KDC: %v", err)
	}
	defer func() { _ = ln.Close() }()

	connAccepted := make(chan struct{}, 4)
	releaseServer := make(chan struct{})
	defer close(releaseServer)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			connAccepted <- struct{}{}
			go func(c net.Conn) {
				<-releaseServer
				_ = c.Close()
			}(conn)
		}
	}()

	dir := t.TempDir()
	ktPath := filepath.Join(dir, "svc.keytab")
	_ = writeTestKeytab(t, ktPath, "svc_race", "RACE.EXAMPLE.TEST")
	iniPath := filepath.Join(dir, "krb5.ini")
	iniBody := "[libdefaults]\n  default_realm = RACE.EXAMPLE.TEST\n[realms]\n  RACE.EXAMPLE.TEST = {\n    kdc = " + ln.Addr().String() + "\n  }\n"
	if werr := os.WriteFile(iniPath, []byte(iniBody), 0o600); werr != nil {
		t.Fatal(werr)
	}

	pool := NewGSSAPIPool(GSSAPIPoolOptions{})
	defer func() { _ = pool.Close(t.Context()) }()
	ex := pool.NewExchange(GSSAPIOptions{
		ConfigFile:  iniPath,
		Credentials: CredentialConfig{Keytab: ktPath, InferKeytabPrincipal: true},
		Timeout:     10 * time.Second,
	}, "MSSQLSvc/sql01.race.example.test:1433")

	errA := make(chan error, 1)
	go func() {
		_, serr := ex.Start()
		errA <- serr
	}()
	select {
	case <-connAccepted:
	case <-time.After(3 * time.Second):
		t.Fatal("Start A did not dial stall KDC")
	}

	errB := make(chan error, 1)
	go func() {
		_, serr := ex.Start()
		errB <- serr
	}()
	select {
	case aerr := <-errA:
		if aerr == nil {
			t.Fatal("expected Start A to abort when superseded by Start B")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start A did not exit promptly after being superseded")
	}

	// Wait deterministically until Start B has installed its cancelInFlight handle.
	deadline := time.Now().Add(2 * time.Second)
	for {
		ex.mu.Lock()
		ready := ex.gen >= 2 && ex.cancelInFlight != nil
		ex.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Start B did not install cancelInFlight handle in time")
		}
		time.Sleep(5 * time.Millisecond)
	}

	started := time.Now()
	ex.Close()
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Close() blocked for %v while Start B was in flight", elapsed)
	}
	select {
	case berr := <-errB:
		if berr == nil {
			t.Fatal("expected Start B to abort promptly after Close()")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start B did not abort promptly after Close() (cancelInFlight was clobbered)")
	}
}
