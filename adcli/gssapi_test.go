package adcli

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/internal/testkdc"
	"github.com/otuschhoff/adkit/kerberos"
	krbkeytab "github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func writeTestKeytab(t *testing.T, path, principal, realm string) types.EncryptionKey {
	t.Helper()
	kt := krbkeytab.New()
	if err := kt.AddEntry(principal, realm, []byte("SyntheticTestPass123!"), time.Now(), 1, 18); err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	if err := kt.WriteFile(path); err != nil {
		t.Fatalf("write test keytab: %v", err)
	}
	return kt.Entries[0].Key
}

func TestResolveEnvKeytabAndInferPrincipal(t *testing.T) {
	t.Setenv("KRB5_CLIENT_KTNAME", "")
	t.Setenv("KRB5_KTNAME", "")
	if got := ResolveEnvKeytab(); got != "" {
		t.Fatalf("ResolveEnvKeytab(empty) = %q, want empty", got)
	}

	t.Setenv("KRB5_KTNAME", "FILE:/tmp/kt_fallback")
	if got := ResolveEnvKeytab(); got != "FILE:/tmp/kt_fallback" {
		t.Fatalf("ResolveEnvKeytab(KTNAME) = %q", got)
	}

	t.Setenv("KRB5_CLIENT_KTNAME", "FILE:/tmp/kt_client")
	if got := ResolveEnvKeytab(); got != "FILE:/tmp/kt_client" {
		t.Fatalf("ResolveEnvKeytab(CLIENT_KTNAME) = %q, want client precedence", got)
	}

	ktPath := filepath.Join(t.TempDir(), "svc.keytab")
	_ = writeTestKeytab(t, ktPath, "svc_sql", "CORP.EXAMPLE.TEST")

	opts, err := (CredentialConfig{
		Source:               "keytab",
		Keytab:               "FILE:" + ktPath,
		InferKeytabPrincipal: true,
	}).Build()
	if err != nil {
		t.Fatalf("Build(InferKeytabPrincipal): %v", err)
	}
	if opts.Source != kerberos.SourceKeytab || opts.Principal != "svc_sql@CORP.EXAMPLE.TEST" || opts.Realm != "CORP.EXAMPLE.TEST" {
		t.Fatalf("unexpected inferred keytab opts: %+v", opts)
	}
}

func TestPlanGSSAPI_Conformity(t *testing.T) {
	t.Parallel()

	ktPath := filepath.Join(t.TempDir(), "svc_sql.keytab")
	_ = writeTestKeytab(t, ktPath, "svc_sql", "CORP.EXAMPLE.TEST")

	// 1. Keytab with InferKeytabPrincipal infers principal, realm, and AD domain.
	plan, err := PlanGSSAPI(GSSAPIOptions{
		Credentials: CredentialConfig{
			Keytab:               "FILE:" + ktPath,
			InferKeytabPrincipal: true,
			AllowFallback:        true,
		},
	})
	if err != nil {
		t.Fatalf("PlanGSSAPI(keytab infer): %v", err)
	}
	if plan.UseStaticKDCs ||
		plan.ADOptions.DNS.Domain != "corp.example.test" ||
		plan.ADOptions.Credentials.Source != kerberos.SourceKeytab ||
		plan.ADOptions.Credentials.Principal != "svc_sql@CORP.EXAMPLE.TEST" {
		t.Fatalf("unexpected keytab plan: %+v", plan)
	}

	// 2. Password auth fills Realm from Client.Domain and normalizes short Principal.
	pwPlan, err := PlanGSSAPI(GSSAPIOptions{
		Client: ClientConfig{Domain: "corp.example.test"},
		Credentials: CredentialConfig{
			Source:    "password",
			Principal: "svc_sql",
			Password:  "secret",
		},
	})
	if err != nil {
		t.Fatalf("PlanGSSAPI(password): %v", err)
	}
	if pwPlan.UseStaticKDCs ||
		pwPlan.ADOptions.Credentials.Source != kerberos.SourcePassword ||
		pwPlan.ADOptions.Credentials.Principal != "svc_sql@CORP.EXAMPLE.TEST" {
		t.Fatalf("unexpected password plan: %+v", pwPlan)
	}

	// 3. Explicit ConfigFile selects static KDCs and applies DefaultRealm.
	iniPath := filepath.Join(t.TempDir(), "krb5.ini")
	const ini = "[libdefaults]\n  default_realm = CORP.EXAMPLE.TEST\n  dns_lookup_kdc = false\n[realms]\n  CORP.EXAMPLE.TEST = {\n    kdc = dc01.corp.example.test:88\n  }\n"
	if werr := os.WriteFile(iniPath, []byte(ini), 0o600); werr != nil {
		t.Fatal(werr)
	}
	staticPlan, err := PlanGSSAPI(GSSAPIOptions{
		ConfigFile: iniPath,
		Credentials: CredentialConfig{
			Keytab:               ktPath,
			InferKeytabPrincipal: true,
		},
	})
	if err != nil {
		t.Fatalf("PlanGSSAPI(static ConfigFile): %v", err)
	}
	if !staticPlan.UseStaticKDCs || staticPlan.StaticOptions.KDCProvider == nil {
		t.Fatalf("expected static KDC plan, got %+v", staticPlan)
	}
	kdcs, err := staticPlan.StaticOptions.KDCProvider.KDCs(t.Context(), "CORP.EXAMPLE.TEST")
	if err != nil || len(kdcs) != 1 || kdcs[0] != "dc01.corp.example.test:88" {
		t.Fatalf("static KDCProvider = (%v, %v)", kdcs, err)
	}

	// 4. ForceDNSLookupKDC switches ConfigFile back to AD DNS discovery while preserving DefaultRealm.
	dnsPlan, err := PlanGSSAPI(GSSAPIOptions{
		ConfigFile:        iniPath,
		ForceDNSLookupKDC: true,
		Credentials: CredentialConfig{
			Keytab:               ktPath,
			InferKeytabPrincipal: true,
		},
	})
	if err != nil {
		t.Fatalf("PlanGSSAPI(ForceDNSLookupKDC): %v", err)
	}
	if dnsPlan.UseStaticKDCs || dnsPlan.ADOptions.DNS.Domain != "corp.example.test" {
		t.Fatalf("expected AD DNS plan with ForceDNSLookupKDC, got %+v", dnsPlan)
	}

	// 5. DisableDNSFallback fails closed when ConfigFile lacks KDCs for the realm or conflicts with ForceDNSLookupKDC.
	emptyRealmsINI := filepath.Join(t.TempDir(), "no_kdcs.ini")
	if werr := os.WriteFile(emptyRealmsINI, []byte("[libdefaults]\n  default_realm = CORP.EXAMPLE.TEST\n  dns_lookup_kdc = false\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if _, ferr := PlanGSSAPI(GSSAPIOptions{
		ConfigFile:         emptyRealmsINI,
		DisableDNSFallback: true,
		Credentials:        CredentialConfig{Keytab: ktPath, InferKeytabPrincipal: true},
	}); ferr == nil {
		t.Fatal("expected DisableDNSFallback to fail closed when ConfigFile has no KDCs for realm")
	}
	if _, ferr := PlanGSSAPI(GSSAPIOptions{
		ConfigFile:         iniPath,
		ForceDNSLookupKDC:  true,
		DisableDNSFallback: true,
		Credentials:        CredentialConfig{Keytab: ktPath, InferKeytabPrincipal: true},
	}); ferr == nil {
		t.Fatal("expected mutually exclusive ForceDNSLookupKDC + DisableDNSFallback error")
	}
	if _, ferr := PlanGSSAPI(GSSAPIOptions{
		DisableDNSFallback: true,
		Credentials:        CredentialConfig{Keytab: ktPath, InferKeytabPrincipal: true},
	}); ferr == nil {
		t.Fatal("expected DisableDNSFallback without ConfigFile to fail closed")
	}

	// 6. Validation errors fail closed.
	if _, err := PlanGSSAPI(GSSAPIOptions{Timeout: -time.Second}); err == nil {
		t.Fatal("expected negative timeout error")
	}
	if _, err := PlanGSSAPI(GSSAPIOptions{ConfigFile: filepath.Join(t.TempDir(), "missing.ini")}); err == nil {
		t.Fatal("expected missing ConfigFile error")
	}
	if _, err := PlanGSSAPI(GSSAPIOptions{Credentials: CredentialConfig{Source: "sspi"}}); err == nil {
		t.Fatal("expected missing domain/realm error")
	}
}

func TestGSSAPIInitiator_EndToEndWithFakeKDCAndLifecycle(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	ktPath := filepath.Join(dir, "svc_sql.keytab")
	clientKey := writeTestKeytab(t, ktPath, "svc_sql", "CORP.EXAMPLE.TEST")
	serviceKey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x55}, 32)}

	// Minimal TCP Kerberos KDC backed by internal/testkdc.Reply.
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
			go serveSyntheticKDCConn(conn, clientKey, serviceKey)
		}
	}()

	iniPath := filepath.Join(dir, "krb5.ini")
	iniBody := "[libdefaults]\n  default_realm = CORP.EXAMPLE.TEST\n[realms]\n  CORP.EXAMPLE.TEST = {\n    kdc = " + ln.Addr().String() + "\n  }\n"
	if werr := os.WriteFile(iniPath, []byte(iniBody), 0o600); werr != nil {
		t.Fatal(werr)
	}

	initr, err := NewGSSAPIInitiator(GSSAPIOptions{
		ConfigFile: iniPath,
		Credentials: CredentialConfig{
			Keytab:               "FILE:" + ktPath,
			InferKeytabPrincipal: true,
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGSSAPIInitiator: %v", err)
	}
	defer func() { _ = initr.Close(t.Context()) }()

	const spn = "MSSQLSvc/sql01.corp.example.test:1433"
	tok, err := initr.InitialToken(t.Context(), spn)
	if err != nil || len(tok) == 0 {
		t.Fatalf("InitialToken = (len=%d, %v), want non-empty GSSAPI AP-REQ token", len(tok), err)
	}
	if got := initr.TargetSPN(); got != spn {
		t.Fatalf("TargetSPN() = %q, want %q", got, spn)
	}

	// Double InitialToken is rejected cleanly.
	if _, derr := initr.InitialToken(t.Context(), spn); derr == nil {
		t.Fatal("expected second InitialToken call to fail")
	}
	// Empty Step is a no-op.
	if out, serr := initr.Step(nil); serr != nil || out != nil {
		t.Fatalf("Step(nil) = (%v, %v), want (nil, nil)", out, serr)
	}

	// Close is idempotent and rejects subsequent calls with kerberos.ErrClosed.
	if err := initr.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := initr.Close(t.Context()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, cerr := initr.InitialToken(t.Context(), spn); !errors.Is(cerr, kerberos.ErrClosed) {
		t.Fatalf("post-Close InitialToken err = %v, want ErrClosed", cerr)
	}
	if _, cerr := initr.Step([]byte{0x01}); !errors.Is(cerr, kerberos.ErrClosed) {
		t.Fatalf("post-Close Step err = %v, want ErrClosed", cerr)
	}

	// Nil receiver safety.
	var nilInit *GSSAPIInitiator
	if nilInit.TargetSPN() != "" || nilInit.Close(t.Context()) != nil {
		t.Fatal("nil GSSAPIInitiator accessors/Close must be safe")
	}
	if _, cerr := nilInit.InitialToken(t.Context(), spn); !errors.Is(cerr, kerberos.ErrClosed) {
		t.Fatalf("nil InitialToken err = %v, want ErrClosed", cerr)
	}
}

func serveSyntheticKDCConn(conn net.Conn, clientKey, serviceKey types.EncryptionKey) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	reqLen := binary.BigEndian.Uint32(lenBuf[:])
	if reqLen == 0 || reqLen > 1<<20 {
		return
	}
	req := make([]byte, reqLen)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	reply, err := testkdc.Reply(req, clientKey, serviceKey, time.Hour)
	if err != nil {
		return
	}
	var outLen [4]byte
	binary.BigEndian.PutUint32(outLen[:], uint32(len(reply))) //nolint:gosec // Synthetic test reply bounded well below uint32 max.
	_, _ = conn.Write(outLen[:])
	_, _ = conn.Write(reply)
}
