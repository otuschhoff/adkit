package kerberos_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/kerberos"
	"github.com/otuschhoff/adkit/kerberos/gssapi"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	vendor "github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestNewAcceptorLifecycle(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix keytab permission fixture")
	}

	if _, err := kerberos.NewAcceptor(kerberos.AcceptorOptions{}); err == nil {
		t.Fatal("expected empty keytab path to fail")
	}

	fixture := vendor.New()
	if err := fixture.AddEntry("smtp/mail.example.test", "EXAMPLE.TEST", []byte("synthetic-secret"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	defer clear(fixture.Entries[0].Key.KeyValue)
	raw, err := fixture.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	path := filepath.Join(t.TempDir(), "service.keytab")
	if writeErr := os.WriteFile(path, raw, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	acceptor, err := kerberos.NewAcceptor(kerberos.AcceptorOptions{
		Keytab:           path,
		ServicePrincipal: "smtp/mail.example.test",
	})
	if err != nil {
		t.Fatalf("NewAcceptor: %v", err)
	}
	sess, err := acceptor.NewSession(t.Context(), nil)
	if err != nil || sess == nil {
		t.Fatalf("NewSession = (%v, %v)", sess, err)
	}
	if closeErr := sess.Close(); closeErr != nil {
		t.Fatalf("session.Close: %v", closeErr)
	}
	if closeErr := acceptor.Close(); closeErr != nil {
		t.Fatalf("acceptor.Close: %v", closeErr)
	}
	if _, closedErr := acceptor.NewSession(t.Context(), nil); !errors.Is(closedErr, kerberos.ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", closedErr)
	}
}

func TestAcceptorHTTPSPNEGOPrincipalAndCrossSessionReplayProtection(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix keytab permission fixture")
	}

	now := time.Now().UTC()
	kt := vendor.New()
	if err := kt.AddEntry("HTTP/seki.example.test", "EXAMPLE.TEST", []byte("synthetic-http-keytab-secret"), now, 1, 18); err != nil {
		t.Fatal(err)
	}
	defer clear(kt.Entries[0].Key.KeyValue)
	raw, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	path := filepath.Join(t.TempDir(), "http.keytab")
	if writeErr := os.WriteFile(path, raw, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	acceptor, err := kerberos.NewAcceptor(kerberos.AcceptorOptions{
		Keytab:                path,
		ServicePrincipal:      "HTTP/seki.example.test",
		ClockSkew:             5 * time.Minute,
		ReplayCacheMaxEntries: 4,
	})
	if err != nil {
		t.Fatalf("NewAcceptor: %v", err)
	}
	t.Cleanup(func() { _ = acceptor.Close() })

	buildAPReq := func(user string) ([]byte, *gssapi.Initiator) {
		t.Helper()
		ticket, sessionKey, terr := messages.NewTicket(
			types.PrincipalName{NameType: 1, NameString: []string{user}},
			"EXAMPLE.TEST",
			types.PrincipalName{NameType: 2, NameString: []string{"HTTP", "seki.example.test"}},
			"EXAMPLE.TEST",
			types.NewKrbFlags(),
			kt,
			18,
			1,
			now.Add(-time.Minute),
			now.Add(-time.Minute),
			now.Add(time.Hour),
			now.Add(2*time.Hour),
		)
		if terr != nil {
			t.Fatalf("NewTicket: %v", terr)
		}
		krbClient, cerr := client.NewWithKeytab(user, "EXAMPLE.TEST", vendor.New(), krbconfig.New())
		if cerr != nil {
			t.Fatalf("NewWithKeytab: %v", cerr)
		}
		t.Cleanup(krbClient.Destroy)
		init := gssapi.NewInitiator(krbClient, ticket, sessionKey, nil)
		t.Cleanup(func() { _ = init.DeleteSecContext() })
		tok, _, ierr := init.InitSecContext("HTTP/seki.example.test", nil)
		if ierr != nil {
			t.Fatalf("InitSecContext: %v", ierr)
		}
		return tok, init
	}

	// Session 1: accept AP-REQ, extract principal, verify mutual auth AP-REP.
	apReq1, init1 := buildAPReq("alice")
	sess1, err := acceptor.NewSession(t.Context(), nil)
	if err != nil {
		t.Fatalf("NewSession(1): %v", err)
	}
	apRep1, established, err := sess1.Accept(apReq1)
	if err != nil || !established || len(apRep1) == 0 {
		t.Fatalf("sess1.Accept = (len=%d, established=%v, err=%v)", len(apRep1), established, err)
	}
	principal, realm, ok := sess1.Principal()
	if !ok || principal != "alice@EXAMPLE.TEST" || realm != "EXAMPLE.TEST" {
		t.Fatalf("sess1.Principal() = (%q, %q, %v), want (alice@EXAMPLE.TEST, EXAMPLE.TEST, true)", principal, realm, ok)
	}
	if init1 == nil {
		t.Fatal("nil initiator")
	}
	if cont, more, merr := init1.InitSecContext("HTTP/seki.example.test", apRep1); merr != nil || more || len(cont) != 0 {
		t.Fatalf("mutual auth AP-REP check = (len=%d, more=%v, err=%v)", len(cont), more, merr)
	}
	_ = sess1.Close()

	// Session 2: replaying apReq1 across sessions must fail closed with ErrReplayDetected.
	sess2, err := acceptor.NewSession(t.Context(), nil)
	if err != nil {
		t.Fatalf("NewSession(2): %v", err)
	}
	defer func() { _ = sess2.Close() }()
	if _, _, replayErr := sess2.Accept(apReq1); !errors.Is(replayErr, gssapi.ErrReplayDetected) {
		t.Fatalf("replayed Accept err = %v, want ErrReplayDetected", replayErr)
	}
	if p, r, ok := sess2.Principal(); ok || p != "" || r != "" {
		t.Fatalf("replayed sess2.Principal() = (%q, %q, %v), want empty/false", p, r, ok)
	}

	// Concurrent distinct users under -race all succeed up to ReplayCacheMaxEntries (4 total).
	users := []string{"bob", "carol", "dave"}
	var wg sync.WaitGroup
	for _, u := range users {
		tok, _ := buildAPReq(u)
		wg.Go(func() {
			s, serr := acceptor.NewSession(t.Context(), nil)
			if serr != nil {
				t.Errorf("concurrent NewSession(%s): %v", u, serr)
				return
			}
			defer func() { _ = s.Close() }()
			if _, est, aerr := s.Accept(tok); aerr != nil || !est {
				t.Errorf("concurrent Accept(%s) = (est=%v, err=%v)", u, est, aerr)
				return
			}
			p, r, ok := s.Principal()
			if !ok || p != u+"@EXAMPLE.TEST" || r != "EXAMPLE.TEST" {
				t.Errorf("concurrent Principal(%s) = (%q, %q, %v)", u, p, r, ok)
			}
		})
	}
	wg.Wait()

	// 5th distinct authenticator exceeds ReplayCacheMaxEntries=4 -> fail closed with ErrReplayCacheFull.
	apReq5, _ := buildAPReq("eve")
	sess5, err := acceptor.NewSession(t.Context(), nil)
	if err != nil {
		t.Fatalf("NewSession(5): %v", err)
	}
	defer func() { _ = sess5.Close() }()
	if _, _, fullErr := sess5.Accept(apReq5); !errors.Is(fullErr, gssapi.ErrReplayCacheFull) {
		t.Fatalf("5th Accept err = %v, want ErrReplayCacheFull", fullErr)
	}
}
