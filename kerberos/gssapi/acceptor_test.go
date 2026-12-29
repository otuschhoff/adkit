package gssapi

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestGSSAPIAcceptorInitiatorRoundTrip(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	kt := keytab.New()
	if err := kt.AddEntry("smtp/mail.example.test", "EXAMPLE.TEST", []byte("service-secret-fixture"), now, 1, 18); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
	}()

	ticket, sessionKey, err := messages.NewTicket(
		types.PrincipalName{NameType: 1, NameString: []string{"alice"}},
		"EXAMPLE.TEST",
		types.PrincipalName{NameType: 2, NameString: []string{"smtp", "mail.example.test"}},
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
	if err != nil {
		t.Fatalf("NewTicket: %v", err)
	}

	krbClient, err := client.NewWithKeytab("alice", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(krbClient.Destroy)

	initiator := NewInitiator(krbClient, ticket, sessionKey, nil)
	t.Cleanup(func() { _ = initiator.DeleteSecContext() })

	acceptor, err := NewAcceptor(kt, "smtp/mail.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = acceptor.Close() })

	// Step 1: Initiator -> AP-REQ -> Acceptor -> AP-REP.
	apReq, more, err := initiator.InitSecContext("smtp/mail.example.test", nil)
	if err != nil || !more {
		t.Fatalf("InitSecContext(start) = (more=%v, err=%v)", more, err)
	}
	apRep, established, err := acceptor.Accept(apReq)
	if err != nil || !established || len(apRep) == 0 {
		t.Fatalf("Acceptor.Accept = (established=%v, len=%d, err=%v)", established, len(apRep), err)
	}

	// Step 2: Initiator verifies AP-REP.
	cont, more, err := initiator.InitSecContext("smtp/mail.example.test", apRep)
	if err != nil || more || len(cont) != 0 {
		t.Fatalf("InitSecContext(reply) = (len=%d, more=%v, err=%v)", len(cont), more, err)
	}

	// Step 3: Acceptor sends RFC 4752 SASL offer -> Initiator responds -> Acceptor verifies.
	offer, _, _, err := acceptor.NegotiateSASL(nil)
	if err != nil || len(offer) == 0 {
		t.Fatalf("Acceptor.NegotiateSASL(offer) = (len=%d, err=%v)", len(offer), err)
	}
	clientResp, err := initiator.NegotiateSaslAuth(offer, "")
	if err != nil || len(clientResp) == 0 {
		t.Fatalf("Initiator.NegotiateSaslAuth = (len=%d, err=%v)", len(clientResp), err)
	}
	out, principal, realm, err := acceptor.NegotiateSASL(clientResp)
	if err != nil || len(out) != 0 || principal != "alice@EXAMPLE.TEST" || realm != "EXAMPLE.TEST" {
		t.Fatalf("Acceptor.NegotiateSASL(verify) = (len=%d, %q, %q, %v)", len(out), principal, realm, err)
	}

	// SPN mismatch is rejected.
	wrongSPN, err := NewAcceptor(kt, "http/other.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wrongSPN.Close() })
	if _, _, mismatchErr := wrongSPN.Accept(apReq); mismatchErr == nil {
		t.Fatal("expected SPN mismatch to fail Accept")
	}

	// Non-empty authzid in SASL response is rejected.
	init2 := NewInitiator(krbClient, ticket, sessionKey, nil)
	t.Cleanup(func() { _ = init2.DeleteSecContext() })
	acc2, err := NewAcceptor(kt, "smtp/mail.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = acc2.Close() })
	apReq2, _, err := init2.InitSecContext("smtp/mail.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	apRep2, _, err := acc2.Accept(apReq2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, initErr := init2.InitSecContext("smtp/mail.example.test", apRep2); initErr != nil {
		t.Fatal(initErr)
	}
	offer2, _, _, err := acc2.NegotiateSASL(nil)
	if err != nil {
		t.Fatal(err)
	}
	authzResp, err := init2.NegotiateSaslAuth(offer2, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, authzErr := acc2.NegotiateSASL(authzResp); authzErr == nil {
		t.Fatal("expected non-empty SASL authzid to be rejected")
	}
}

func TestGSSAPIAcceptorReplayCacheAndTicketFlags(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	kt := keytab.New()
	if err := kt.AddEntry("smtp/mail.example.test", "EXAMPLE.TEST", []byte("service-secret-fixture"), now, 1, 18); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
	}()

	ticket, sessionKey, err := messages.NewTicket(
		types.PrincipalName{NameType: 1, NameString: []string{"alice"}},
		"EXAMPLE.TEST",
		types.PrincipalName{NameType: 2, NameString: []string{"smtp", "mail.example.test"}},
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
	if err != nil {
		t.Fatalf("NewTicket: %v", err)
	}

	krbClient, err := client.NewWithKeytab("alice", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(krbClient.Destroy)

	init1 := NewInitiator(krbClient, ticket, sessionKey, nil)
	t.Cleanup(func() { _ = init1.DeleteSecContext() })
	apReq, _, err := init1.InitSecContext("smtp/mail.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}

	cache := NewReplayCache(16, 5*time.Minute)
	acc1, err := NewAcceptor(kt, "smtp/mail.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = acc1.Close() })
	acc1.SetReplayCache(cache)

	if _, established, acceptErr := acc1.Accept(apReq); acceptErr != nil || !established {
		t.Fatalf("first Accept failed: established=%v err=%v", established, acceptErr)
	}

	// Cross-session replay of the exact AP-REQ must fail with ErrReplayDetected.
	acc2, err := NewAcceptor(kt, "smtp/mail.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = acc2.Close() })
	acc2.SetReplayCache(cache)
	if _, _, replayErr := acc2.Accept(apReq); !errors.Is(replayErr, ErrReplayDetected) {
		t.Fatalf("replayed Accept err = %v, want ErrReplayDetected", replayErr)
	}

	// Ticket marked TKT_FLG_INVALID (RFC 4120 §3.2.3) must be rejected.
	invalidFlags := types.NewKrbFlags()
	types.SetFlag(&invalidFlags, flags.Invalid)
	invalidTicket, invalidKey, err := messages.NewTicket(
		types.PrincipalName{NameType: 1, NameString: []string{"alice"}},
		"EXAMPLE.TEST",
		types.PrincipalName{NameType: 2, NameString: []string{"smtp", "mail.example.test"}},
		"EXAMPLE.TEST",
		invalidFlags,
		kt,
		18,
		1,
		now.Add(-time.Minute),
		now.Add(-time.Minute),
		now.Add(time.Hour),
		now.Add(2*time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	initInvalid := NewInitiator(krbClient, invalidTicket, invalidKey, nil)
	t.Cleanup(func() { _ = initInvalid.DeleteSecContext() })
	invalidAPReq, _, err := initInvalid.InitSecContext("smtp/mail.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	accInvalid, err := NewAcceptor(kt, "smtp/mail.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accInvalid.Close() })
	if _, _, invErr := accInvalid.Accept(invalidAPReq); invErr == nil {
		t.Fatal("expected TKT_FLG_INVALID ticket to be rejected")
	}

	// Nil acceptor methods must not panic.
	var nilAcc *Acceptor
	nilAcc.SetReplayCache(cache)
	if p, r, ok := nilAcc.Principal(); ok || p != "" || r != "" {
		t.Fatalf("nil Acceptor.Principal() = (%q, %q, %v), want (\"\", \"\", false)", p, r, ok)
	}
	if _, _, err := nilAcc.Accept(apReq); err == nil {
		t.Fatal("expected error from nil Acceptor.Accept")
	}
	if _, _, _, err := nilAcc.NegotiateSASL(nil); err == nil {
		t.Fatal("expected error from nil Acceptor.NegotiateSASL")
	}
	if err := nilAcc.Close(); err != nil {
		t.Fatalf("nil Acceptor.Close = %v, want nil", err)
	}
}

func TestGSSAPIAcceptorPrincipalLifecycle(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	kt := keytab.New()
	if err := kt.AddEntry("HTTP/seki.example.test", "EXAMPLE.TEST", []byte("http-service-secret"), now, 1, 18); err != nil {
		t.Fatal(err)
	}
	defer clear(kt.Entries[0].Key.KeyValue)

	ticket, sessionKey, err := messages.NewTicket(
		types.PrincipalName{NameType: 1, NameString: []string{"bob"}},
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
	if err != nil {
		t.Fatalf("NewTicket: %v", err)
	}
	krbClient, err := client.NewWithKeytab("bob", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(krbClient.Destroy)

	initiator := NewInitiator(krbClient, ticket, sessionKey, nil)
	t.Cleanup(func() { _ = initiator.DeleteSecContext() })

	apReq, _, err := initiator.InitSecContext("HTTP/seki.example.test", nil)
	if err != nil {
		t.Fatalf("InitSecContext: %v", err)
	}

	// Case-insensitive SPN match (http/ vs HTTP/).
	acc, err := NewAcceptor(kt, "http/seki.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if p, r, ok := acc.Principal(); ok || p != "" || r != "" {
		t.Fatalf("pre-Accept Principal() = (%q, %q, %v), want empty/false", p, r, ok)
	}

	apRep, established, err := acc.Accept(apReq)
	if err != nil || !established || len(apRep) == 0 {
		t.Fatalf("Accept = (len=%d, established=%v, err=%v)", len(apRep), established, err)
	}
	if p, r, ok := acc.Principal(); !ok || p != "bob@EXAMPLE.TEST" || r != "EXAMPLE.TEST" {
		t.Fatalf("post-Accept Principal() = (%q, %q, %v), want (bob@EXAMPLE.TEST, EXAMPLE.TEST, true)", p, r, ok)
	}
	// Mutual auth reply validates cleanly on initiator without running SASL.
	if cont, more, merr := initiator.InitSecContext("HTTP/seki.example.test", apRep); merr != nil || more || len(cont) != 0 {
		t.Fatalf("initiator mutual auth verification = (len=%d, more=%v, err=%v)", len(cont), more, merr)
	}
	if closeErr := acc.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}
	if p, r, ok := acc.Principal(); ok || p != "" || r != "" {
		t.Fatalf("post-Close Principal() = (%q, %q, %v), want empty/false", p, r, ok)
	}

	// Failed Accept must leave Principal empty/false.
	accFail, err := NewAcceptor(kt, "HTTP/other.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accFail.Close() })
	if _, _, err := accFail.Accept(apReq); err == nil {
		t.Fatal("expected SPN mismatch to fail")
	}
	if p, r, ok := accFail.Principal(); ok || p != "" || r != "" {
		t.Fatalf("failed-Accept Principal() = (%q, %q, %v), want empty/false", p, r, ok)
	}
}

func TestReplayCacheBoundsPruningAndConcurrency(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rc := NewReplayCache(2, time.Minute) // retention window = 2m

	if err := rc.CheckAndRecord(base, base, "alice", "EXAMPLE.TEST", "smtp/a", "EXAMPLE.TEST", 1); err != nil {
		t.Fatalf("first record: %v", err)
	}
	if err := rc.CheckAndRecord(base.Add(30*time.Second), base, "alice", "EXAMPLE.TEST", "smtp/a", "EXAMPLE.TEST", 1); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("duplicate record err = %v, want ErrReplayDetected", err)
	}
	if err := rc.CheckAndRecord(base, base, "bob", "EXAMPLE.TEST", "smtp/a", "EXAMPLE.TEST", 2); err != nil {
		t.Fatalf("second record: %v", err)
	}
	// Cache is now full with 2 unexpired entries; must fail closed rather than evict.
	if err := rc.CheckAndRecord(base.Add(time.Second), base, "carol", "EXAMPLE.TEST", "smtp/a", "EXAMPLE.TEST", 3); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("full cache err = %v, want ErrReplayCacheFull", err)
	}
	// After 2*clockSkew passes, expired entries are pruned and admission succeeds.
	later := base.Add(3 * time.Minute)
	if err := rc.CheckAndRecord(later, later, "carol", "EXAMPLE.TEST", "smtp/a", "EXAMPLE.TEST", 3); err != nil {
		t.Fatalf("post-expiry record: %v", err)
	}
	if rc.Len() != 1 {
		t.Fatalf("Len() after prune = %d, want 1", rc.Len())
	}

	// Concurrent replay detection: exactly one goroutine must succeed for the same tuple.
	var zeroCache ReplayCache
	const workers = 16
	var wg sync.WaitGroup
	var accepted, rejected int
	var mu sync.Mutex
	for range workers {
		wg.Go(func() {
			err := zeroCache.CheckAndRecord(base, base, "alice", "EXAMPLE.TEST", "ldap/dc", "EXAMPLE.TEST", 42)
			mu.Lock()
			if err == nil {
				accepted++
			} else if errors.Is(err, ErrReplayDetected) {
				rejected++
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	if accepted != 1 || rejected != workers-1 {
		t.Fatalf("concurrent replay check: accepted=%d rejected=%d, want 1/%d", accepted, rejected, workers-1)
	}
}
