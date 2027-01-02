package adclient

import (
	"context"
	"crypto/tls"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/discovery"
	"github.com/otuschhoff/adkit/internal/keytabfile"
	"github.com/otuschhoff/adkit/internal/testkdc"
	"github.com/otuschhoff/adkit/kerberos"
	adldap "github.com/otuschhoff/adkit/ldap"
)

type stubBroker struct{}

//nolint:ireturn // Implements adclient.Authenticator for negative test coverage.
func (stubBroker) Acquire(context.Context) (AuthenticationLease, error) {
	return nil, errors.New("unused")
}

type stubLease struct{}

func (stubLease) Identity() (AuthenticationIdentity, error) { return AuthenticationIdentity{}, nil }
func (stubLease) Context() context.Context                  { return context.Background() }

//nolint:ireturn // Implements adclient.AuthenticationLease for negative test coverage.
func (stubLease) NewSecurityContext(context.Context, string, *tls.ConnectionState) (adldap.SecurityContext, error) {
	return nil, errors.New("unused")
}
func (stubLease) Release() {}

func TestClientPasswordRotationDelegationAndLifecycle(t *testing.T) {
	t.Parallel()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "APP$", "Initial-ADClient-01!", "EXAMPLE.TESThost/app.example.test", 2)
	t.Cleanup(dir.Wait)

	baseNow := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	ktPath := filepath.Join(t.TempDir(), "app.keytab")
	kt, err := dir.Keytab(baseNow.Add(-15 * 24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := keytabfile.WriteAtomic(ktPath, kt); writeErr != nil {
		t.Fatal(writeErr)
	}
	keytabfile.Erase(kt)

	creds, err := kerberos.New(kerberos.Options{
		Source:      kerberos.SourceKeytab,
		Keytab:      ktPath,
		Principal:   "APP$@EXAMPLE.TEST",
		Realm:       "EXAMPLE.TEST",
		DialContext: dir.DialContext,
		KDCProvider: kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc1.example.test:88"}, nil
		}),
		PasswordRotation: kerberos.PasswordRotationOptions{
			Enabled:  true,
			Interval: 7 * 24 * time.Hour,
			Now:      func() time.Time { return baseNow },
		},
	})
	if err != nil {
		t.Fatalf("kerberos.New: %v", err)
	}
	t.Cleanup(func() { _ = creds.Close(t.Context()) })

	locator, err := discovery.New(discovery.Options{
		Domain:     "example.test",
		DNSServers: []string{"127.0.0.1:53"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = locator.Close(t.Context()) })

	client, err := New(Options{
		Locator:     locator,
		Credentials: creds,
		Realm:       "EXAMPLE.TEST",
		Protection:  protectionGSSSeal,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// RotatePasswordIfDue rotates overdue keytab (15d > 7d).
	res1, err := client.RotatePasswordIfDue(t.Context())
	if err != nil {
		t.Fatalf("client.RotatePasswordIfDue: %v", err)
	}
	if !res1.Rotated || res1.PreviousKVNO != 2 || res1.NewKVNO != 3 {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// Second RotatePasswordIfDue skips while fresh.
	res2, err := client.RotatePasswordIfDue(t.Context())
	if err != nil || res2.Rotated {
		t.Fatalf("second RotatePasswordIfDue = (%+v, %v), want Rotated=false", res2, err)
	}

	// Explicit RotatePassword forces rotation (KVNO 3 -> 4).
	res3, err := client.RotatePassword(t.Context())
	if err != nil || !res3.Rotated || res3.NewKVNO != 4 {
		t.Fatalf("client.RotatePassword = (%+v, %v), want KVNO 4", res3, err)
	}

	status := client.RotationStatus()
	if !status.Enabled || status.CurrentKVNO != 4 || status.Interval != 7*24*time.Hour {
		t.Fatalf("unexpected client.RotationStatus: %+v", status)
	}

	// StartPasswordRotation succeeds and Close drains cleanly.
	if err := client.StartPasswordRotation(); err != nil {
		t.Fatalf("client.StartPasswordRotation: %v", err)
	}
	if err := client.Close(t.Context()); err != nil {
		t.Fatalf("client.Close: %v", err)
	}
	if _, err := client.RotatePassword(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatalf("RotatePassword after Close = %v, want ErrClosed", err)
	}
	if err := client.StartPasswordRotation(); !errors.Is(err, ErrClosed) {
		t.Fatalf("StartPasswordRotation after Close = %v, want ErrClosed", err)
	}
}

func TestKeytabOptionsForwardsPasswordRotationAndBrokerReturnsUnsupported(t *testing.T) {
	t.Parallel()
	// KeytabOptions validates PasswordRotation fail-closed at construction without I/O.
	if _, err := NewKeytab(KeytabOptions{
		Discovery:  DiscoveryOptions{Domain: "example.test", DNSServers: []string{"127.0.0.1:53"}},
		Realm:      "EXAMPLE.TEST",
		Principal:  "APP$@EXAMPLE.TEST",
		Keytab:     filepath.Join(t.TempDir(), "app.keytab"),
		Protection: protectionGSSSeal,
		PasswordRotation: kerberos.PasswordRotationOptions{
			Enabled:  true,
			Interval: -time.Second,
		},
	}); err == nil {
		t.Fatal("expected NewKeytab to reject invalid PasswordRotation")
	}

	owner, err := NewKeytab(KeytabOptions{
		Discovery:  DiscoveryOptions{Domain: "example.test", DNSServers: []string{"127.0.0.1:53"}},
		Realm:      "EXAMPLE.TEST",
		Principal:  "APP$@EXAMPLE.TEST",
		Keytab:     filepath.Join(t.TempDir(), "app.keytab"),
		Protection: protectionGSSSeal,
		PasswordRotation: kerberos.PasswordRotationOptions{
			Enabled:  true,
			Interval: 14 * 24 * time.Hour,
		},
	})
	if err != nil {
		t.Fatalf("NewKeytab valid rotation: %v", err)
	}
	if status := owner.RotationStatus(); !status.Enabled || status.Interval != 14*24*time.Hour {
		t.Fatalf("KeytabOptions did not forward PasswordRotation: %+v", status)
	}
	if closeErr := owner.Close(t.Context()); closeErr != nil {
		t.Fatalf("owner.Close: %v", closeErr)
	}

	// Broker-authenticated client (no Credentials owner) reports ErrPasswordRotationUnsupported.
	locator, err := discovery.New(discovery.Options{
		Domain:     "example.test",
		DNSServers: []string{"127.0.0.1:53"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = locator.Close(t.Context()) })

	brokerClient, err := New(Options{
		Locator:        locator,
		Authentication: stubBroker{},
		Realm:          "EXAMPLE.TEST",
		Protection:     protectionGSSSeal,
	})
	if err != nil {
		t.Fatalf("New brokerClient: %v", err)
	}
	t.Cleanup(func() { _ = brokerClient.Close(t.Context()) })

	if _, err := brokerClient.RotatePassword(t.Context()); !errors.Is(err, kerberos.ErrPasswordRotationUnsupported) {
		t.Fatalf("brokerClient.RotatePassword = %v, want ErrPasswordRotationUnsupported", err)
	}
	if status := brokerClient.RotationStatus(); status.Enabled {
		t.Fatalf("brokerClient.RotationStatus unexpectedly enabled: %+v", status)
	}
	var nilClient *Client
	if _, err := nilClient.RotatePassword(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatalf("nilClient.RotatePassword = %v, want ErrClosed", err)
	}
	_ = stubLease{}
}
