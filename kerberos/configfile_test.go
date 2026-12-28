package kerberos_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/otuschhoff/adkit/kerberos"
)

func TestLoadConfigFileAndKDCProvider(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "krb5.ini")
	const raw = `
[libdefaults]
  default_realm = corp.example.test
  dns_lookup_kdc = false

[realms]
  CORP.EXAMPLE.TEST = {
    kdc = dc01.corp.example.test
    kdc = tcp/dc02.corp.example.test:8800
    kdc = [2001:db8::1]
    kdc = dc01.corp.example.test:88
  }
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	parsed, err := kerberos.LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	if parsed.DefaultRealm != "CORP.EXAMPLE.TEST" || parsed.DNSLookupKDC {
		t.Fatalf("unexpected ConfigFile header: %+v", parsed)
	}
	want := []string{
		"dc01.corp.example.test:88",
		"dc02.corp.example.test:8800",
		"[2001:db8::1]:88",
	}
	if got := parsed.KDCs("corp.example.test"); !reflect.DeepEqual(got, want) {
		t.Fatalf("KDCs = %v, want %v", got, want)
	}

	provider := parsed.KDCProvider()
	got, err := provider.KDCs(t.Context(), "corp.example.test")
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("provider.KDCs = (%v, %v), want (%v, nil)", got, err, want)
	}
	if _, err := provider.KDCs(t.Context(), "OTHER.EXAMPLE.TEST"); err == nil {
		t.Fatal("expected error for unknown realm")
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := provider.KDCs(canceled, "CORP.EXAMPLE.TEST"); err == nil {
		t.Fatal("expected canceled context error")
	}

	for _, badPath := range []string{"", " ", "a\x00b", filepath.Join(dir, "missing.ini")} {
		if _, err := kerberos.LoadConfigFile(badPath); err == nil {
			t.Fatalf("LoadConfigFile(%q) succeeded unexpectedly", badPath)
		}
	}
}

func TestStaticKDCProvider(t *testing.T) {
	t.Parallel()

	p, err := kerberos.StaticKDCProvider("dc01.example.test", "tcp/dc02.example.test:888", "2001:db8::2")
	if err != nil {
		t.Fatalf("StaticKDCProvider: %v", err)
	}
	got, err := p.KDCs(t.Context(), "EXAMPLE.TEST")
	want := []string{"dc01.example.test:88", "dc02.example.test:888", "[2001:db8::2]:88"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("KDCs = (%v, %v), want (%v, nil)", got, err, want)
	}
	if _, err := kerberos.StaticKDCProvider(); err == nil {
		t.Fatal("expected error for empty KDC list")
	}
	if _, err := kerberos.StaticKDCProvider("dc01.example.test:99999"); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
}
