package kerberos

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/internal/keytabfile"
	"github.com/otuschhoff/adkit/internal/testkdc"
	"github.com/otuschhoff/adkit/kerberos/gssapi"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/kadmin"
	vendorkeytab "github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

func writeRealmKeytab(t *testing.T, dir *testkdc.RealmDirectory, path string, ts time.Time) {
	t.Helper()
	kt, err := dir.Keytab(ts)
	if err != nil {
		t.Fatalf("dir.Keytab: %v", err)
	}
	defer keytabfile.Erase(kt)
	if err := keytabfile.WriteAtomic(path, kt); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}
}

func TestPasswordRotationOptionsValidationAndZeroIOConstruction(t *testing.T) {
	t.Parallel()
	provider := KDCProviderFunc(func(context.Context, string) ([]string, error) {
		t.Error("constructor must not perform KDC discovery")
		return nil, nil
	})
	ktPath := filepath.Join(t.TempDir(), "missing.keytab")

	// Construction with Enabled+Background must do zero I/O and spawn zero goroutines.
	spns := []string{"HTTP/app.example.test"}
	owner, err := New(Options{
		Source:      SourceKeytab,
		Keytab:      ktPath,
		Principal:   "MYHOST$@EXAMPLE.TEST",
		KDCProvider: provider,
		PasswordRotation: PasswordRotationOptions{
			Enabled:              true,
			Background:           true,
			AdditionalPrincipals: spns,
		},
	})
	if err != nil {
		t.Fatalf("New with valid PasswordRotation: %v", err)
	}
	// Mutating caller slice must not alias owner state.
	spns[0] = "MUTATED/other"
	if owner.options.PasswordRotation.AdditionalPrincipals[0] != "HTTP/app.example.test" {
		t.Fatal("AdditionalPrincipals aliased caller slice")
	}
	if status := owner.RotationStatus(); !status.Enabled || status.Interval != DefaultPasswordRotationInterval {
		t.Fatalf("default RotationStatus = %+v", status)
	}
	// Idle Close with already-canceled context must succeed immediately (proving no leaked goroutines).
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if closeErr := owner.Close(canceled); closeErr != nil {
		t.Fatalf("idle Close failed: %v", closeErr)
	}
	if startErr := owner.StartPasswordRotation(); !errors.Is(startErr, ErrClosed) {
		t.Fatalf("StartPasswordRotation after Close = %v, want ErrClosed", startErr)
	}

	// Invalid option combinations must fail closed at New().
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{
			"negative interval",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Enabled: true, Interval: -time.Second}},
		},
		{
			"negative check interval",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Enabled: true, CheckInterval: -time.Second}},
		},
		{
			"negative backoff",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Enabled: true, FailureBackoff: -time.Second}},
		},
		{
			"short password length",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Enabled: true, PasswordLength: 8}},
		},
		{
			"overlong password length",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Enabled: true, PasswordLength: 200}},
		},
		{
			"conflicting kvno retention",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Enabled: true, RetainPreviousKVNOs: 2, DisableRetainPreviousKVNOs: true}},
		},
		{
			"background without enabled",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Background: true}},
		},
		{
			"strict without enabled",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Strict: true}},
		},
		{
			"empty additional principal",
			Options{Keytab: ktPath, KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Enabled: true, AdditionalPrincipals: []string{" "}}},
		},
		{
			"enabled without keytab path",
			Options{KDCProvider: provider, PasswordRotation: PasswordRotationOptions{Enabled: true}},
		},
		{
			"enabled on non-keytab source",
			Options{Source: SourceCCache, CCache: ktPath, PasswordRotation: PasswordRotationOptions{Enabled: true}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, err := New(tc.opts); err == nil {
				_ = got.Close(t.Context())
				t.Fatalf("expected New error for %s", tc.name)
			}
		})
	}

	// Verify public rotation structs expose no vendor types or secret key fields.
	for _, v := range []any{RotationResult{}, RotationEvent{}, RotationStatus{}, PasswordPolicy{}, KPasswdError{}} {
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			field := typ.Field(i)
			if field.IsExported() && (strings.Contains(field.Type.String(), "gokrb5") || strings.Contains(field.Name, "Password")) {
				t.Fatalf("unexpected exported field on %s: %s %s", typ.Name(), field.Name, field.Type)
			}
		}
	}
}

func TestShortRunningProcessLazyRotationOnAcquireAndFreshSkip(t *testing.T) {
	t.Parallel()
	const adMachineSalt = "EXAMPLE.TESThost/cronhost.example.test"
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "CRONHOST$", "Old-Cron-Secret-01!", adMachineSalt, 2)
	t.Cleanup(dir.Wait)

	baseNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	ktPath := filepath.Join(t.TempDir(), "cron.keytab")
	// Keytab is 10 days old; policy interval is 7 days -> overdue on first Acquire!
	writeRealmKeytab(t, dir, ktPath, baseNow.Add(-10*24*time.Hour))

	var events []RotationEvent
	newClient := func(now time.Time) *Credentials {
		owner, err := New(Options{
			Source:      SourceKeytab,
			Keytab:      ktPath,
			Principal:   "CRONHOST$@EXAMPLE.TEST",
			DialContext: dir.DialContext,
			KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
				return []string{"dc1.example.test:88"}, nil
			}),
			PasswordRotation: PasswordRotationOptions{
				Enabled:  true,
				Interval: 7 * 24 * time.Hour,
				Now:      func() time.Time { return now },
				OnRotated: func(ev RotationEvent) {
					events = append(events, ev)
				},
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return owner
	}

	// Short-running invocation #1: starts, acquires once, auto-rotates, exits.
	run1 := newClient(baseNow)
	lease1, err := run1.Acquire(t.Context())
	if err != nil {
		t.Fatalf("run1 Acquire: %v", err)
	}
	if _, tktErr := lease1.ServiceTicket(t.Context(), "ldap/dc1.example.test"); tktErr != nil {
		lease1.Release()
		t.Fatalf("run1 ServiceTicket: %v", tktErr)
	}
	lease1.Release()
	if closeErr := run1.Close(t.Context()); closeErr != nil {
		t.Fatalf("run1 Close: %v", closeErr)
	}

	if dir.KPasswdRequests.Load() != 1 {
		t.Fatalf("KPasswdRequests after run1 = %d, want 1", dir.KPasswdRequests.Load())
	}
	if len(events) != 1 || !events[0].Rotated || !events[0].Automatic || events[0].PreviousKVNO != 2 || events[0].NewKVNO != 3 {
		t.Fatalf("unexpected rotation events after run1: %+v", events)
	}
	_, kvno, _ := dir.Snapshot()
	if kvno != 3 {
		t.Fatalf("directory KVNO = %d, want 3", kvno)
	}

	// Short-running invocation #2 one day later: keytab is fresh (< 7d) -> zero kpasswd calls!
	run2 := newClient(baseNow.Add(24 * time.Hour))
	lease2, err := run2.Acquire(t.Context())
	if err != nil {
		t.Fatalf("run2 Acquire: %v", err)
	}
	lease2.Release()
	if closeErr := run2.Close(t.Context()); closeErr != nil {
		t.Fatalf("run2 Close: %v", closeErr)
	}
	if dir.KPasswdRequests.Load() != 1 {
		t.Fatalf("run2 unexpectedly triggered kpasswd: count=%d", dir.KPasswdRequests.Load())
	}

	// Short-running invocation #3 eight days later: overdue again -> rotates to KVNO 4!
	run3 := newClient(baseNow.Add(8 * 24 * time.Hour))
	lease3, err := run3.Acquire(t.Context())
	if err != nil {
		t.Fatalf("run3 Acquire: %v", err)
	}
	lease3.Release()
	if err := run3.Close(t.Context()); err != nil {
		t.Fatalf("run3 Close: %v", err)
	}
	if dir.KPasswdRequests.Load() != 2 {
		t.Fatalf("KPasswdRequests after run3 = %d, want 2", dir.KPasswdRequests.Load())
	}
	_, kvno, _ = dir.Snapshot()
	if kvno != 4 {
		t.Fatalf("directory KVNO after run3 = %d, want 4", kvno)
	}
}

func TestDaemonBackgroundRotationAndCleanCloseDrain(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "DAEMON$", "Daemon-Secret-01!", "", 1)
	t.Cleanup(dir.Wait)

	var clockMu sync.Mutex
	currentTime := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	now := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return currentTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		currentTime = currentTime.Add(d)
		clockMu.Unlock()
	}

	ktPath := filepath.Join(t.TempDir(), "daemon.keytab")
	writeRealmKeytab(t, dir, ktPath, currentTime)

	rotatedCh := make(chan RotationEvent, 4)
	owner, err := New(Options{
		Source:      SourceKeytab,
		Keytab:      ktPath,
		Principal:   "DAEMON$@EXAMPLE.TEST",
		DialContext: dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		PasswordRotation: PasswordRotationOptions{
			Enabled:       true,
			Background:    true,
			Interval:      24 * time.Hour,
			CheckInterval: 10 * time.Millisecond,
			Now:           now,
			OnRotated: func(ev RotationEvent) {
				rotatedCh <- ev
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Start background rotation explicitly (idempotent).
	if startErr := owner.StartPasswordRotation(); startErr != nil {
		t.Fatalf("StartPasswordRotation: %v", startErr)
	}
	if startErr := owner.StartPasswordRotation(); startErr != nil {
		t.Fatalf("second StartPasswordRotation: %v", startErr)
	}

	// Initial Acquire with fresh keytab must not rotate yet.
	lease1, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatalf("initial Acquire: %v", err)
	}
	lease1.Release()
	if dir.KPasswdRequests.Load() != 0 {
		t.Fatalf("unexpected rotation while keytab fresh: %d", dir.KPasswdRequests.Load())
	}

	// Advance fake clock past 24h without calling Acquire; background loop must rotate!
	advance(25 * time.Hour)
	select {
	case ev := <-rotatedCh:
		if ev.Err != nil || !ev.Rotated || !ev.Automatic || ev.PreviousKVNO != 1 || ev.NewKVNO != 2 {
			t.Fatalf("unexpected background RotationEvent: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("background rotation did not fire after interval elapsed")
	}

	// Subsequent Acquire seamlessly uses the newly rotated keytab generation.
	lease2, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire after background rotation: %v", err)
	}
	lease2.Release()

	status := owner.RotationStatus()
	if status.CurrentKVNO != 2 || status.LastError != nil || status.LastRotatedAt.IsZero() {
		t.Fatalf("unexpected RotationStatus: %+v", status)
	}

	// Close must cancel and join the background worker cleanly within timeout.
	closeCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := owner.Close(closeCtx); err != nil {
		t.Fatalf("Close failed to drain background worker: %v", err)
	}
}

func TestConcurrentRotateKeytabDoubleCheckedLockPreventsDoubleRotation(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "SHARED$", "Shared-Secret-01!", "", 5)
	t.Cleanup(dir.Wait)

	now := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	ktPath := filepath.Join(t.TempDir(), "shared.keytab")
	writeRealmKeytab(t, dir, ktPath, now.Add(-48*time.Hour))

	const workers = 6
	var (
		wg         sync.WaitGroup
		rotatedCnt atomic.Int32
		skippedCnt atomic.Int32
		errCh      = make(chan error, workers)
		startGate  = make(chan struct{})
	)
	for range workers {
		wg.Go(func() {
			<-startGate
			res, err := RotateKeytab(t.Context(), RotateKeytabOptions{
				Keytab:      ktPath,
				Principal:   "SHARED$@EXAMPLE.TEST",
				DialContext: dir.DialContext,
				KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
					return []string{"dc1.example.test:88"}, nil
				}),
				Interval: 24 * time.Hour,
				Now:      func() time.Time { return now },
			})
			if err != nil {
				errCh <- err
				return
			}
			if res.Rotated {
				rotatedCnt.Add(1)
			} else {
				skippedCnt.Add(1)
			}
		})
	}
	close(startGate)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent RotateKeytab error: %v", err)
	}
	if rotatedCnt.Load() != 1 || skippedCnt.Load() != workers-1 {
		t.Fatalf("rotated=%d skipped=%d, want 1 rotated and %d skipped", rotatedCnt.Load(), skippedCnt.Load(), workers-1)
	}
	if dir.KPasswdRequests.Load() != 1 {
		t.Fatalf("KPasswdRequests = %d, want exactly 1", dir.KPasswdRequests.Load())
	}
}

func TestFailureSemanticsFailOpenBackoffVsStrictAndPolicyError(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "SVC$", "Stable-Secret-01!", "", 1)
	t.Cleanup(dir.Wait)
	dir.Fault = testkdc.KPasswdFault{
		RejectCode:    client.KRB5_KPASSWD_SOFTERROR,
		RejectMessage: "minimum password age not met",
		RejectPolicy: &kadmin.PasswordPolicy{
			Version:   0,
			MinLength: 16,
			History:   12,
			MinAge:    864000000000, // 24h in 100ns ticks
		},
	}

	now := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	ktPath := filepath.Join(t.TempDir(), "svc.keytab")
	writeRealmKeytab(t, dir, ktPath, now.Add(-40*24*time.Hour))

	// Fail-open (Strict: false): Acquire succeeds with existing valid keytab and backs off.
	var lastEvent RotationEvent
	failOpenOwner, err := New(Options{
		Source:      SourceKeytab,
		Keytab:      ktPath,
		Principal:   "SVC$@EXAMPLE.TEST",
		DialContext: dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		PasswordRotation: PasswordRotationOptions{
			Enabled:        true,
			Interval:       30 * 24 * time.Hour,
			FailureBackoff: 10 * time.Minute,
			Now:            func() time.Time { return now },
			OnRotated:      func(ev RotationEvent) { lastEvent = ev },
		},
	})
	if err != nil {
		t.Fatalf("New failOpenOwner: %v", err)
	}
	t.Cleanup(func() { _ = failOpenOwner.Close(t.Context()) })

	lease, err := failOpenOwner.Acquire(t.Context())
	if err != nil {
		t.Fatalf("fail-open Acquire should continue with valid keytab, got: %v", err)
	}
	lease.Release()

	var kpErr *KPasswdError
	if !errors.As(lastEvent.Err, &kpErr) || kpErr.Code != client.KRB5_KPASSWD_SOFTERROR || kpErr.Policy == nil || kpErr.Policy.MinAge != 24*time.Hour {
		t.Fatalf("expected structured *KPasswdError with 24h MinAge policy, got %+v", lastEvent.Err)
	}
	if dir.KPasswdRequests.Load() != 1 {
		t.Fatalf("KPasswdRequests = %d, want 1", dir.KPasswdRequests.Load())
	}

	// Second Acquire during FailureBackoff must not hammer port 464.
	lease2, err := failOpenOwner.Acquire(t.Context())
	if err != nil {
		t.Fatalf("second Acquire during backoff: %v", err)
	}
	lease2.Release()
	if dir.KPasswdRequests.Load() != 1 {
		t.Fatalf("Acquire hammered kpasswd during FailureBackoff: count=%d", dir.KPasswdRequests.Load())
	}

	// Explicit RotatePassword ALWAYS returns the error even when Strict is false.
	if _, rotErr := failOpenOwner.RotatePassword(t.Context()); !errors.As(rotErr, &kpErr) {
		t.Fatalf("explicit RotatePassword = %v, want *KPasswdError", rotErr)
	}

	// Strict: true fails Acquire when due rotation fails.
	strictOwner, err := New(Options{
		Source:      SourceKeytab,
		Keytab:      ktPath,
		Principal:   "SVC$@EXAMPLE.TEST",
		DialContext: dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		PasswordRotation: PasswordRotationOptions{
			Enabled:  true,
			Interval: 30 * 24 * time.Hour,
			Strict:   true,
			Now:      func() time.Time { return now },
		},
	})
	if err != nil {
		t.Fatalf("New strictOwner: %v", err)
	}
	t.Cleanup(func() { _ = strictOwner.Close(t.Context()) })
	if _, err := strictOwner.Acquire(t.Context()); !errors.As(err, &kpErr) {
		t.Fatalf("Strict Acquire = %v, want *KPasswdError", err)
	}
}

func TestMultiPrincipalKeytabRotationWithAcceptorHotReloadAndKVNORetention(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix keytab permission fixture for acceptor")
	}

	const adSalt = "EXAMPLE.TESThost/web.example.test"
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "WEB$", "Web-Initial-01!", adSalt, 1)
	t.Cleanup(dir.Wait)

	baseNow := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	ktPath := filepath.Join(t.TempDir(), "web.keytab")

	// Build keytab with account principal, HTTP SPN, and an unrelated principal.
	kt, err := dir.Keytab(baseNow.Add(-10*24*time.Hour), "HTTP/web.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if addErr := kt.AddEntry("UNRELATED$", "EXAMPLE.TEST", []byte("do-not-touch"), baseNow.Add(-10*24*time.Hour), 9, etypeid.AES256_CTS_HMAC_SHA1_96); addErr != nil {
		t.Fatal(addErr)
	}
	if writeErr := keytabfile.WriteAtomic(ktPath, kt); writeErr != nil {
		t.Fatal(writeErr)
	}
	keytabfile.Erase(kt)

	// Start server-side Acceptor with AutoReload enabled.
	acceptor, err := NewAcceptor(AcceptorOptions{
		Keytab:           ktPath,
		ServicePrincipal: "HTTP/web.example.test",
		ClockSkew:        5 * time.Minute,
		AutoReload:       true,
	})
	if err != nil {
		t.Fatalf("NewAcceptor: %v", err)
	}
	t.Cleanup(func() { _ = acceptor.Close() })

	// Issue a KVNO 1 service ticket BEFORE rotation (simulates in-flight client ticket).
	tktV1, sessKeyV1, err := dir.ServiceTicket("alice", "HTTP/web.example.test")
	if err != nil {
		t.Fatal(err)
	}

	// Rotate password (KVNO 1 -> KVNO 2), updating both WEB$ and HTTP/web.example.test, retaining KVNO 1.
	res1, err := RotateKeytab(t.Context(), RotateKeytabOptions{
		Keytab:               ktPath,
		Principal:            "WEB$@EXAMPLE.TEST",
		AdditionalPrincipals: []string{"HTTP/web.example.test"},
		RetainPreviousKVNOs:  1,
		Force:                true,
		DialContext:          dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		Now: func() time.Time { return baseNow },
	})
	if err != nil {
		t.Fatalf("RotateKeytab v1->v2: %v", err)
	}
	if !res1.Rotated || res1.PreviousKVNO != 1 || res1.NewKVNO != 2 {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// Issue a KVNO 2 service ticket AFTER rotation (encrypted with the newly rotated account key!).
	tktV2, sessKeyV2, err := dir.ServiceTicket("bob", "HTTP/web.example.test")
	if err != nil {
		t.Fatal(err)
	}

	// Helper to run an AP-REQ GSSAPI accept against acceptor.
	verifyAccept := func(user string, tkt messages.Ticket, skeyKey []byte, skeyType int32) {
		t.Helper()
		krbCli, cerr := client.NewWithKeytab(user, "EXAMPLE.TEST", vendorkeytab.New(), krbconfig.New())
		if cerr != nil {
			t.Fatal(cerr)
		}
		defer krbCli.Destroy()
		skey := tktV1.DecryptedEncPart.Key
		skey.KeyType = skeyType
		skey.KeyValue = skeyKey
		init := gssapi.NewInitiator(krbCli, tkt, skey, nil)
		defer func() { _ = init.DeleteSecContext() }()
		tok, _, serr := init.InitSecContext("HTTP/web.example.test", nil)
		if serr != nil {
			t.Fatal(serr)
		}
		sess, aerr := acceptor.NewSession(t.Context(), nil)
		if aerr != nil {
			t.Fatalf("NewSession: %v", aerr)
		}
		defer func() { _ = sess.Close() }()
		_, est, acErr := sess.Accept(tok)
		if acErr != nil || !est {
			t.Fatalf("Acceptor failed to accept ticket for %s (kvno=%d): est=%v err=%v", user, tkt.EncPart.KVNO, est, acErr)
		}
		princ, realm, ok := sess.Principal()
		if !ok || princ != user+"@EXAMPLE.TEST" || realm != "EXAMPLE.TEST" {
			t.Fatalf("unexpected principal (%q, %q, %v)", princ, realm, ok)
		}
	}

	// Both the in-flight KVNO 1 ticket AND the new KVNO 2 ticket must succeed via AutoReload!
	verifyAccept("alice", tktV1, sessKeyV1.KeyValue, sessKeyV1.KeyType)
	verifyAccept("bob", tktV2, sessKeyV2.KeyValue, sessKeyV2.KeyType)

	// Rotate again (KVNO 2 -> KVNO 3) with RetainPreviousKVNOs=1 -> KVNO 1 must be pruned, UNRELATED$ kept.
	res2, err := RotateKeytab(t.Context(), RotateKeytabOptions{
		Keytab:               ktPath,
		Principal:            "WEB$@EXAMPLE.TEST",
		AdditionalPrincipals: []string{"HTTP/web.example.test"},
		RetainPreviousKVNOs:  1,
		Force:                true,
		DialContext:          dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		Now: func() time.Time { return baseNow.Add(time.Hour) },
	})
	if err != nil || res2.NewKVNO != 3 {
		t.Fatalf("RotateKeytab v2->v3: res=%+v err=%v", res2, err)
	}
	loaded, err := keytabfile.Load(ktPath)
	if err != nil {
		t.Fatal(err)
	}
	defer keytabfile.Erase(loaded)
	if _, err := loaded.GetEntry(vendorkeytab.Principal{Realm: "EXAMPLE.TEST", Components: []string{"UNRELATED$"}}, 9, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatalf("unrelated principal lost after rotation: %v", err)
	}
	if _, err := loaded.GetEntry(vendorkeytab.Principal{Realm: "EXAMPLE.TEST", Components: []string{"HTTP", "web.example.test"}}, 1, etypeid.AES256_CTS_HMAC_SHA1_96); !errors.Is(err, vendorkeytab.ErrKVNONotFound) {
		t.Fatalf("KVNO 1 should have been pruned on v3 rotation, got err=%v", err)
	}
	if _, err := loaded.GetEntry(vendorkeytab.Principal{Realm: "EXAMPLE.TEST", Components: []string{"HTTP", "web.example.test"}}, 3, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatalf("KVNO 3 missing for HTTP SPN: %v", err)
	}
}

func TestAcceptorExplicitReloadPreservesWorkingKeytabOnError(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix keytab permission fixture")
	}
	ktPath := filepath.Join(t.TempDir(), "svc.keytab")
	kt := vendorkeytab.New()
	if err := kt.AddEntry("smtp/mail.example.test", "EXAMPLE.TEST", []byte("secret-v1"), time.Now(), 1, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	if err := keytabfile.WriteAtomic(ktPath, kt); err != nil {
		t.Fatal(err)
	}
	acceptor, err := NewAcceptor(AcceptorOptions{Keytab: ktPath, ServicePrincipal: "smtp/mail.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	// Reload with unchanged file succeeds cleanly.
	if reloadErr := acceptor.Reload(); reloadErr != nil {
		t.Fatalf("Reload unchanged: %v", reloadErr)
	}
	// Corrupt file on disk -> Reload returns error, existing in-memory keytab remains usable!
	if writeErr := os.WriteFile(ktPath, []byte("corrupt"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if reloadErr := acceptor.Reload(); reloadErr == nil {
		t.Fatal("expected Reload error on corrupt keytab")
	}
	sess, err := acceptor.NewSession(t.Context(), nil)
	if err != nil {
		t.Fatalf("NewSession after failed Reload should still work: %v", err)
	}
	_ = sess.Close()
	if err := acceptor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := acceptor.Reload(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Reload after Close = %v, want ErrClosed", err)
	}
}

func TestMultiDCFailoverAndExplicitKPasswdProviderAndFallbackKVNO(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "APP$", "App-Initial-01!", "", 7)
	dir.OmitASRepKVNO = true // verify fallback KVNO increment (7 -> 8)
	dir.DialHook = func(_ context.Context, _, addr string) error {
		if addr == "dc1.example.test:464" {
			return errors.New("connection refused on dc1:464")
		}
		return nil
	}
	t.Cleanup(dir.Wait)

	ktPath := filepath.Join(t.TempDir(), "app.keytab")
	writeRealmKeytab(t, dir, ktPath, time.Now().Add(-10*time.Hour))

	res, err := RotateKeytab(t.Context(), RotateKeytabOptions{
		Keytab:                     ktPath,
		Principal:                  "APP$@EXAMPLE.TEST",
		Force:                      true,
		DisableRetainPreviousKVNOs: true,
		DialContext:                dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88", "dc2.example.test:88"}, nil
		}),
	})
	if err != nil {
		t.Fatalf("RotateKeytab failover: %v", err)
	}
	if !res.Rotated || res.PreviousKVNO != 7 || res.NewKVNO != 8 || res.KPasswdServer != "dc2.example.test" {
		t.Fatalf("unexpected failover result: %+v", res)
	}
	// Verify DisableRetainPreviousKVNOs dropped KVNO 7.
	loaded, err := keytabfile.Load(ktPath)
	if err != nil {
		t.Fatal(err)
	}
	defer keytabfile.Erase(loaded)
	if _, err := loaded.GetEntry(vendorkeytab.Principal{Realm: "EXAMPLE.TEST", Components: []string{"APP$"}}, 7, etypeid.AES256_CTS_HMAC_SHA1_96); !errors.Is(err, vendorkeytab.ErrKVNONotFound) {
		t.Fatalf("KVNO 7 should have been dropped with DisableRetainPreviousKVNOs=true, got err=%v", err)
	}
}

func TestStandaloneChangePasswordKeytabAndPasswordSources(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "svc-vault", "Initial-Vault-01!", "", 1)
	t.Cleanup(dir.Wait)

	// 1. Auto-generated random password with ReturnGeneratedPassword=true (for external secret store).
	res1, err := ChangePassword(t.Context(), ChangePasswordOptions{
		Principal:               "svc-vault@EXAMPLE.TEST",
		CurrentPassword:         []byte("Initial-Vault-01!"),
		PasswordLength:          48,
		ReturnGeneratedPassword: true,
		DialContext:             dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
	})
	if err != nil {
		t.Fatalf("ChangePassword 1: %v", err)
	}
	defer clear(res1.GeneratedPassword)
	if !res1.Verified || res1.KVNO != 2 || len(res1.GeneratedPassword) != 48 {
		t.Fatalf("unexpected ChangePassword 1 result: %+v (pwLen=%d)", res1, len(res1.GeneratedPassword))
	}
	gotPW, _, _ := dir.Snapshot()
	if !bytes.Equal(gotPW, res1.GeneratedPassword) {
		t.Fatal("returned GeneratedPassword does not match KDC stored password")
	}

	// 2. Subsequent rotation using the returned generated password, with ReturnGeneratedPassword=false.
	res2, err := ChangePassword(t.Context(), ChangePasswordOptions{
		Principal:       "svc-vault@EXAMPLE.TEST",
		CurrentPassword: res1.GeneratedPassword,
		DialContext:     dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
	})
	if err != nil {
		t.Fatalf("ChangePassword 2: %v", err)
	}
	if !res2.Verified || res2.KVNO != 3 || len(res2.GeneratedPassword) != 0 {
		t.Fatalf("unexpected ChangePassword 2 result: %+v", res2)
	}
}

func TestRotateKeytabZeroEntryTimestampFallsBackToFileModTime(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "MTIME$", "Mtime-Secret-01!", "", 1)
	t.Cleanup(dir.Wait)

	baseNow := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ktPath := filepath.Join(t.TempDir(), "mtime.keytab")
	// Write keytab with zero/epoch entry timestamp (common for ktutil-created keytabs).
	writeRealmKeytab(t, dir, ktPath, time.Unix(0, 0))

	// Set file mtime to 2 hours ago -> fresh under 24h interval.
	freshTime := baseNow.Add(-2 * time.Hour)
	if err := os.Chtimes(ktPath, freshTime, freshTime); err != nil {
		t.Fatal(err)
	}
	resFresh, err := RotateKeytab(t.Context(), RotateKeytabOptions{
		Keytab:      ktPath,
		Principal:   "MTIME$@EXAMPLE.TEST",
		Interval:    24 * time.Hour,
		DialContext: dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		Now: func() time.Time { return baseNow },
	})
	if err != nil || resFresh.Rotated {
		t.Fatalf("fresh mtime fallback = (%+v, %v), want Rotated=false", resFresh, err)
	}

	// Age file mtime to 48 hours ago -> overdue under 24h interval -> rotates!
	staleTime := baseNow.Add(-48 * time.Hour)
	if chtimeErr := os.Chtimes(ktPath, staleTime, staleTime); chtimeErr != nil {
		t.Fatal(chtimeErr)
	}
	resStale, err := RotateKeytab(t.Context(), RotateKeytabOptions{
		Keytab:      ktPath,
		Principal:   "MTIME$@EXAMPLE.TEST",
		Interval:    24 * time.Hour,
		DialContext: dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		Now: func() time.Time { return baseNow },
	})
	if err != nil || !resStale.Rotated || resStale.NewKVNO != 2 {
		t.Fatalf("stale mtime fallback = (%+v, %v), want Rotated=true KVNO=2", resStale, err)
	}
}

func TestExplicitKPasswdProviderOverridesDerivedPort464(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "CUSTOM$", "Custom-Secret-01!", "", 1)
	t.Cleanup(dir.Wait)

	ktPath := filepath.Join(t.TempDir(), "custom.keytab")
	writeRealmKeytab(t, dir, ktPath, time.Now().Add(-48*time.Hour))

	res, err := RotateKeytab(t.Context(), RotateKeytabOptions{
		Keytab:      ktPath,
		Principal:   "CUSTOM$@EXAMPLE.TEST",
		Force:       true,
		DialContext: dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"kdc.example.test:88"}, nil
		}),
		KPasswdProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"pdc.example.test:464"}, nil
		}),
	})
	if err != nil {
		t.Fatalf("RotateKeytab with explicit KPasswdProvider: %v", err)
	}
	if !res.Rotated || res.KPasswdServer != "pdc.example.test" {
		t.Fatalf("unexpected KPasswdProvider result: %+v", res)
	}
}

func TestExpiredKeytabRescueOnFirstAcquire(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "EXPIRED$", "Expired-Secret-01!", "", 3)
	dir.PasswordExpired = true // KDC rejects krbtgt with KDC_ERR_KEY_EXPIRED while still issuing kadmin/changepw
	t.Cleanup(dir.Wait)

	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	ktPath := filepath.Join(t.TempDir(), "expired.keytab")
	writeRealmKeytab(t, dir, ktPath, now.Add(-60*24*time.Hour))

	owner, err := New(Options{
		Source:      SourceKeytab,
		Keytab:      ktPath,
		Principal:   "EXPIRED$@EXAMPLE.TEST",
		DialContext: dir.DialContext,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		PasswordRotation: PasswordRotationOptions{
			Enabled:  true,
			Interval: 30 * 24 * time.Hour,
			Now:      func() time.Time { return now },
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = owner.Close(t.Context()) })

	// First Acquire fails krbtgt with KDC_ERR_KEY_EXPIRED, automatically rescues
	// via kadmin/changepw + kpasswd, rewrites the keytab, and succeeds!
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire failed to rescue expired keytab: %v", err)
	}
	defer lease.Release()
	_, kvno, _ := dir.Snapshot()
	if kvno != 4 || dir.KPasswdRequests.Load() != 1 {
		t.Fatalf("expected rescue rotation to KVNO 4 with 1 kpasswd call, got kvno=%d calls=%d", kvno, dir.KPasswdRequests.Load())
	}
}
