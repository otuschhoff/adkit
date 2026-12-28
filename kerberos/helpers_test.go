package kerberos_test

import (
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/otuschhoff/adkit/internal/testpki"
	"github.com/otuschhoff/adkit/kerberos"
)

func TestResolveFileCCacheFlag(t *testing.T) {
	t.Parallel()

	// Relative bare path and FILE: relative path are resolved via filepath.Abs.
	got, err := kerberos.ResolveFileCCacheFlag("rel.ccache")
	if err != nil {
		t.Fatalf("ResolveFileCCacheFlag(rel.ccache): %v", err)
	}
	want, err := filepath.Abs("rel.ccache")
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	gotFile, err := kerberos.ResolveFileCCacheFlag("FILE:sub/rel.ccache")
	if err != nil {
		t.Fatalf("ResolveFileCCacheFlag(FILE:sub/rel.ccache): %v", err)
	}
	wantSub, err := filepath.Abs("sub/rel.ccache")
	if err != nil {
		t.Fatal(err)
	}
	if gotFile != wantSub {
		t.Fatalf("got %q, want %q", gotFile, wantSub)
	}

	// Unsupported schemes and NUL bytes remain fail-closed.
	for _, bad := range []string{"DIR:/tmp/cc", "KCM:1000", "MEMORY:test", "FILE:", "bad\x00path"} {
		if _, badErr := kerberos.ResolveFileCCacheFlag(bad); !errors.Is(badErr, kerberos.ErrCCacheDestination) {
			t.Fatalf("ResolveFileCCacheFlag(%q) err = %v, want ErrCCacheDestination", bad, badErr)
		}
	}
}

func TestConfigurePKINIT(t *testing.T) {
	t.Parallel()

	ca := testpki.NewCA(t, "PKINIT Helper CA")
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	opts := kerberos.Options{ClientCertificate: &tls.Certificate{}}
	if err := kerberos.ConfigurePKINIT(&opts, "client.pem", "client.key", caPath); err != nil {
		t.Fatalf("ConfigurePKINIT: %v", err)
	}
	if !filepath.IsAbs(opts.ClientCertFile) || !filepath.IsAbs(opts.ClientKeyFile) || opts.PKINITTrust == nil || opts.ClientCertificate != nil {
		t.Fatalf("unexpected configured PKINIT options: %+v", opts)
	}

	// NUL bytes in paths are rejected without modifying opts.
	var nulOpts kerberos.Options
	if err := kerberos.ConfigurePKINIT(&nulOpts, "client\x00.pem", "client.key", ""); err == nil {
		t.Fatal("expected NUL byte in certFile to fail ConfigurePKINIT")
	}

	// Validation errors leave opts unmodified.
	var untouched kerberos.Options
	if err := kerberos.ConfigurePKINIT(&untouched, "client.pem", "client.key", filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("expected missing CA file to fail ConfigurePKINIT")
	}
	if untouched.ClientCertFile != "" || untouched.ClientKeyFile != "" || untouched.PKINITTrust != nil {
		t.Fatalf("ConfigurePKINIT mutated opts on error: %+v", untouched)
	}
	if err := kerberos.ConfigurePKINIT(nil, "a", "b", ""); err == nil {
		t.Fatal("expected nil opts to fail")
	}
	if err := kerberos.ConfigurePKINIT(&untouched, "", "b", ""); err == nil {
		t.Fatal("expected empty certFile to fail")
	}
}

func TestOptionsSourcePath(t *testing.T) {
	t.Parallel()

	opts := kerberos.Options{
		Keytab:         "/etc/app.keytab",
		CCache:         "/tmp/krb5cc_1000",
		ClientCertFile: "/etc/pkinit.pem",
	}
	cases := []struct {
		source kerberos.Source
		want   string
	}{
		{kerberos.SourceKeytab, "/etc/app.keytab"},
		{kerberos.SourceCCache, "/tmp/krb5cc_1000"},
		{kerberos.SourcePKINIT, "/etc/pkinit.pem"},
		{kerberos.SourceAuto, ""},
		{kerberos.SourceSSPI, ""},
		{kerberos.SourcePassword, ""},
		{kerberos.Source("unknown"), ""},
	}
	for _, tc := range cases {
		if got := opts.SourcePath(tc.source); got != tc.want {
			t.Fatalf("SourcePath(%q) = %q, want %q", tc.source, got, tc.want)
		}
	}
}

func TestValidateRealmAndSPN(t *testing.T) {
	t.Parallel()

	realm, err := kerberos.ValidateRealm(" example.test ")
	if err != nil || realm != "EXAMPLE.TEST" {
		t.Fatalf("ValidateRealm = (%q, %v)", realm, err)
	}
	for _, bad := range []string{"", " ", "BAD/REALM", "BAD@REALM", "BAD\nREALM", "BAD REALM"} {
		if _, badErr := kerberos.ValidateRealm(bad); badErr == nil {
			t.Fatalf("expected ValidateRealm(%q) to fail", bad)
		}
	}

	spn, err := kerberos.ValidateSPN(" smtp/mail.example.test ")
	if err != nil || spn != "smtp/mail.example.test" {
		t.Fatalf("ValidateSPN = (%q, %v)", spn, err)
	}
	for _, bad := range []string{"", " ", "smtp/bad\r\n", "smtp/bad\x00"} {
		if _, badErr := kerberos.ValidateSPN(bad); badErr == nil {
			t.Fatalf("expected ValidateSPN(%q) to fail", bad)
		}
	}

	if got, want := kerberos.SSPISupported(), runtime.GOOS == "windows"; got != want {
		t.Fatalf("SSPISupported() = %v, want %v on %s", got, want, runtime.GOOS)
	}
}

func TestNormalizePrincipalAndRealm_Conformity(t *testing.T) {
	t.Parallel()

	okCases := []struct {
		name      string
		inPrinc   string
		inRealm   string
		wantPrinc string
		wantRealm string
	}{
		{name: "both empty", inPrinc: "", inRealm: "", wantPrinc: "", wantRealm: ""},
		{name: "realm only", inPrinc: " ", inRealm: " corp.example.test ", wantPrinc: "", wantRealm: "CORP.EXAMPLE.TEST"},
		{name: "bare principal only", inPrinc: " svc_app ", inRealm: "", wantPrinc: "svc_app", wantRealm: ""},
		{name: "bare principal + explicit realm", inPrinc: "svc_app", inRealm: "corp.example.test", wantPrinc: "svc_app", wantRealm: "CORP.EXAMPLE.TEST"},
		{name: "UPN extracts realm", inPrinc: "svc_app@corp.example.test", inRealm: "", wantPrinc: "svc_app", wantRealm: "CORP.EXAMPLE.TEST"},
		{name: "matching UPN + explicit realm case-insensitive", inPrinc: "svc_app@corp.example.test", inRealm: "CORP.EXAMPLE.TEST", wantPrinc: "svc_app", wantRealm: "CORP.EXAMPLE.TEST"},
		{name: "multi-component service principal", inPrinc: "HTTP/web01.corp.example.test@corp.example.test", inRealm: "", wantPrinc: "HTTP/web01.corp.example.test", wantRealm: "CORP.EXAMPLE.TEST"},
	}
	for _, tc := range okCases {
		gotP, gotR, err := kerberos.NormalizePrincipalAndRealm(tc.inPrinc, tc.inRealm)
		if err != nil || gotP != tc.wantPrinc || gotR != tc.wantRealm {
			t.Errorf("%s: NormalizePrincipalAndRealm(%q, %q) = (%q, %q, %v), want (%q, %q, nil)",
				tc.name, tc.inPrinc, tc.inRealm, gotP, gotR, err, tc.wantPrinc, tc.wantRealm)
		}
	}

	badCases := []struct {
		name    string
		inPrinc string
		inRealm string
	}{
		{name: "trailing at with empty realm", inPrinc: "svc@", inRealm: ""},
		{name: "leading at with empty name", inPrinc: "@CORP.EXAMPLE.TEST", inRealm: ""},
		{name: "multiple at signs", inPrinc: "a@b@CORP.EXAMPLE.TEST", inRealm: ""},
		{name: "conflicting realms", inPrinc: "svc@OTHER.EXAMPLE.TEST", inRealm: "CORP.EXAMPLE.TEST"},
		{name: "invalid explicit realm", inPrinc: "svc", inRealm: "BAD REALM"},
		{name: "invalid embedded realm", inPrinc: "svc@BAD/REALM", inRealm: ""},
		{name: "whitespace in principal", inPrinc: "svc name", inRealm: "CORP.EXAMPLE.TEST"},
		{name: "control char in principal", inPrinc: "svc\nname", inRealm: "CORP.EXAMPLE.TEST"},
		{name: "NUL byte in principal", inPrinc: "svc\x00name", inRealm: "CORP.EXAMPLE.TEST"},
		{name: "backslash escape in principal", inPrinc: `svc\name`, inRealm: "CORP.EXAMPLE.TEST"},
		{name: "empty slash component", inPrinc: "HTTP//host.example.test", inRealm: "CORP.EXAMPLE.TEST"},
		{name: "leading slash", inPrinc: "/host.example.test", inRealm: "CORP.EXAMPLE.TEST"},
		{name: "trailing slash", inPrinc: "HTTP/", inRealm: "CORP.EXAMPLE.TEST"},
	}
	for _, tc := range badCases {
		if p, r, err := kerberos.NormalizePrincipalAndRealm(tc.inPrinc, tc.inRealm); err == nil {
			t.Errorf("%s: NormalizePrincipalAndRealm(%q, %q) unexpectedly succeeded: (%q, %q)",
				tc.name, tc.inPrinc, tc.inRealm, p, r)
		}
	}
}

func TestBuildServiceSPN_Conformity(t *testing.T) {
	t.Parallel()

	localHost, _ := os.Hostname()
	trimmedLocal := ""
	if localHost != "" {
		trimmedLocal = localHost
		for len(trimmedLocal) > 0 && trimmedLocal[len(trimmedLocal)-1] == '.' {
			trimmedLocal = trimmedLocal[:len(trimmedLocal)-1]
		}
	}

	okCases := []struct {
		name     string
		explicit string
		svc      string
		host     string
		endpoint string
		want     string
	}{
		{
			name:     "explicit SPN override wins and trims whitespace",
			explicit: "  MSSQLSvc/custom.example.test:5000  ",
			svc:      "MSSQLSvc",
			host:     "sql01.corp.example.test",
			endpoint: "1433",
			want:     "MSSQLSvc/custom.example.test:5000",
		},
		{
			name:     "empty explicit and empty host returns empty SPN",
			explicit: "",
			svc:      "MSSQLSvc",
			host:     "  .  ",
			endpoint: "1433",
			want:     "",
		},
		{
			name:     "FQDN trailing dot stripped with TCP port",
			svc:      "MSSQLSvc",
			host:     "sql01.corp.example.test.",
			endpoint: "1433",
			want:     "MSSQLSvc/sql01.corp.example.test:1433",
		},
		{
			name:     "FQDN with named SQL instance",
			svc:      "MSSQLSvc",
			host:     "sql01.corp.example.test",
			endpoint: "SQLEXPRESS",
			want:     "MSSQLSvc/sql01.corp.example.test:SQLEXPRESS",
		},
		{
			name: "bare HTTP SPN without endpoint",
			svc:  "HTTP",
			host: "web01.corp.example.test.",
			want: "HTTP/web01.corp.example.test",
		},
		{
			name:     "IPv6 host bracketed with port",
			svc:      "MSSQLSvc",
			host:     "2001:db8::10",
			endpoint: "1433",
			want:     "MSSQLSvc/[2001:db8::10]:1433",
		},
		{
			name:     "pre-bracketed IPv6 host is not double-bracketed",
			svc:      "MSSQLSvc",
			host:     "[2001:db8::10]",
			endpoint: "1433",
			want:     "MSSQLSvc/[2001:db8::10]:1433",
		},
		{
			name:     "pre-bracketed IPv6 host with named instance",
			svc:      "MSSQLSvc",
			host:     "[2001:db8::10]",
			endpoint: "SQLEXPRESS",
			want:     "MSSQLSvc/[2001:db8::10]:SQLEXPRESS",
		},
		{
			name:     "IPv6 host with zone ID",
			svc:      "MSSQLSvc",
			host:     "fe80::1%eth0",
			endpoint: "1433",
			want:     "MSSQLSvc/[fe80::1%eth0]:1433",
		},
		{
			name:     "literal localhost preserved verbatim (not an IP literal)",
			svc:      "MSSQLSvc",
			host:     "localhost",
			endpoint: "1433",
			want:     "MSSQLSvc/localhost:1433",
		},
	}
	if trimmedLocal != "" {
		okCases = append(okCases,
			struct {
				name     string
				explicit string
				svc      string
				host     string
				endpoint string
				want     string
			}{
				name:     "IPv4 loopback resolves to OS hostname",
				svc:      "MSSQLSvc",
				host:     "127.0.0.1",
				endpoint: "1433",
				want:     "MSSQLSvc/" + trimmedLocal + ":1433",
			},
			struct {
				name     string
				explicit string
				svc      string
				host     string
				endpoint string
				want     string
			}{
				name:     "IPv6 loopback resolves to OS hostname",
				svc:      "MSSQLSvc",
				host:     "::1",
				endpoint: "1433",
				want:     "MSSQLSvc/" + trimmedLocal + ":1433",
			},
			struct {
				name     string
				explicit string
				svc      string
				host     string
				endpoint string
				want     string
			}{
				name:     "pre-bracketed IPv6 loopback resolves to OS hostname",
				svc:      "MSSQLSvc",
				host:     "[::1]",
				endpoint: "1433",
				want:     "MSSQLSvc/" + trimmedLocal + ":1433",
			},
		)
	}
	for _, tc := range okCases {
		got, err := kerberos.BuildServiceSPN(tc.explicit, tc.svc, tc.host, tc.endpoint)
		if err != nil || got != tc.want {
			t.Errorf("%s: BuildServiceSPN(%q, %q, %q, %q) = (%q, %v), want (%q, nil)",
				tc.name, tc.explicit, tc.svc, tc.host, tc.endpoint, got, err, tc.want)
		}
	}

	badCases := []struct {
		name     string
		explicit string
		svc      string
		host     string
		endpoint string
	}{
		{name: "explicit SPN with CRLF", explicit: "MSSQLSvc/bad\r\nhost:1433", svc: "MSSQLSvc", host: "sql01"},
		{name: "explicit SPN with NUL", explicit: "MSSQLSvc/bad\x00host:1433", svc: "MSSQLSvc", host: "sql01"},
		{name: "empty service class with host", svc: "", host: "sql01.corp.example.test", endpoint: "1433"},
		{name: "service class with slash", svc: "MSSQL/Svc", host: "sql01.corp.example.test", endpoint: "1433"},
		{name: "service class with whitespace", svc: "MSSQL Svc", host: "sql01.corp.example.test", endpoint: "1433"},
		{name: "host with control char", svc: "MSSQLSvc", host: "sql01\nbad", endpoint: "1433"},
		{name: "host with NUL byte", svc: "MSSQLSvc", host: "sql01\x00bad", endpoint: "1433"},
		{name: "host with slash", svc: "MSSQLSvc", host: "sql01/evil", endpoint: "1433"},
		{name: "host with whitespace", svc: "MSSQLSvc", host: "sql01 evil", endpoint: "1433"},
		{name: "mismatched opening IPv6 bracket", svc: "MSSQLSvc", host: "[2001:db8::10", endpoint: "1433"},
		{name: "mismatched closing IPv6 bracket", svc: "MSSQLSvc", host: "2001:db8::10]", endpoint: "1433"},
		{name: "empty IPv6 brackets", svc: "MSSQLSvc", host: "[]", endpoint: "1433"},
		{name: "endpoint with slash", svc: "MSSQLSvc", host: "sql01.corp.example.test", endpoint: "1433/extra"},
		{name: "endpoint with control char", svc: "MSSQLSvc", host: "sql01.corp.example.test", endpoint: "1433\r\n"},
	}
	for _, tc := range badCases {
		if got, err := kerberos.BuildServiceSPN(tc.explicit, tc.svc, tc.host, tc.endpoint); err == nil {
			t.Errorf("%s: BuildServiceSPN(%q, %q, %q, %q) unexpectedly succeeded: %q",
				tc.name, tc.explicit, tc.svc, tc.host, tc.endpoint, got)
		}
	}
}

func TestTicketMetadataAssessStrengthAndSSPI(t *testing.T) {
	t.Parallel()

	modern := kerberos.TicketMetadata{
		TicketEncryption: kerberos.EnctypeMetadata{
			ID:             kerberos.MetadataField[int32]{Value: 18, Available: true},
			NominalKeyBits: kerberos.MetadataField[int]{Value: 256, Available: true},
		},
		SessionKey: kerberos.EnctypeMetadata{
			ID:             kerberos.MetadataField[int32]{Value: 17, Available: true},
			NominalKeyBits: kerberos.MetadataField[int]{Value: 128, Available: true},
		},
	}
	assessed := modern.AssessStrength()
	if assessed.TicketBits != 256 || assessed.SessionKeyBits != 128 || assessed.OverallBits != 128 {
		t.Fatalf("AssessStrength = %+v", assessed)
	}
	if modern.HasSSPIContext() {
		t.Fatal("expected HasSSPIContext() = false for non-SSPI metadata")
	}
	sspiMeta := kerberos.TicketMetadata{
		TicketEncryption: kerberos.EnctypeMetadata{
			ID: kerberos.MetadataField[int32]{Reason: kerberos.MetadataOSUnavailable},
		},
	}
	if !sspiMeta.HasSSPIContext() {
		t.Fatal("expected HasSSPIContext() = true for OS-unavailable ticket metadata")
	}
}
