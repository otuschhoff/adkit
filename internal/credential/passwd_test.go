package credential

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/internal/kdc"
	"github.com/otuschhoff/adkit/internal/testkdc"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/kadmin"
)

type testKDCTransport struct {
	mu         sync.Mutex
	ctx        context.Context
	dir        *testkdc.RealmDirectory
	pinnedHost string
	candidates []string
}

func (t *testKDCTransport) SetContext(ctx context.Context) {
	t.mu.Lock()
	t.ctx = ctx
	t.mu.Unlock()
}

func (t *testKDCTransport) ClearContext() {
	t.mu.Lock()
	t.ctx = nil
	t.mu.Unlock()
}

func (t *testKDCTransport) PinHost(host string) {
	t.mu.Lock()
	t.pinnedHost = host
	t.mu.Unlock()
}

func (t *testKDCTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	ctx := t.ctx
	pinned := t.pinnedHost
	cands := t.candidates
	t.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	return kdc.ProxyRoundTrip(ctx, req, func(context.Context, string) ([]string, error) {
		if pinned != "" {
			return []string{pinned + ":88"}, nil
		}
		return cands, nil
	}, kdc.Options{DialContext: t.dir.DialContext})
}

func newTestPasswordChangeEnv(t *testing.T, salt string) (*testkdc.RealmDirectory, *krbconfig.Config, *testKDCTransport) {
	t.Helper()
	dir := testkdc.NewRealmDirectory("EXAMPLE.TEST", "MYHOST$", "Initial-Secret-01!", salt, 3)
	t.Cleanup(dir.Wait)

	cfg := krbconfig.New()
	Configure(cfg)
	cfg.LibDefaults.DefaultRealm = "EXAMPLE.TEST"
	cfg.Realms = []krbconfig.Realm{{Realm: "EXAMPLE.TEST", KDC: []string{ContextKDCURL}}}

	transport := &testKDCTransport{
		dir:        dir,
		candidates: []string{"dc1.example.test:88", "dc2.example.test:88"},
	}
	return dir, cfg, transport
}

func TestChangePasswordKeytabWithADMachineSaltAndPinnedVerification(t *testing.T) {
	t.Parallel()
	// AD computer account salt differs from RFC 4120 default ("EXAMPLE.TESTMYHOST$").
	const adMachineSalt = "EXAMPLE.TESThost/myhost.example.test"
	dir, cfg, transport := newTestPasswordChangeEnv(t, adMachineSalt)

	kt, err := dir.Keytab(time.Now().Add(-24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	newPW := []byte("Rotated-HighEntropy-Secret-99!@#")
	res, err := ChangePassword(t.Context(), PasswordChangeRequest{
		Username:    "MYHOST$",
		Realm:       "EXAMPLE.TEST",
		Keytab:      kt,
		NewPassword: newPW,
		Config:      cfg,
		Transport:   transport,
		SendKPasswd: func(ctx context.Context, payload []byte) ([]byte, string, error) {
			return kdc.ExchangeKPasswd(ctx, payload, []string{"dc2.example.test:464"}, "EXAMPLE.TEST", kdc.Options{
				DialContext: dir.DialContext,
			})
		},
		PinVerifyHost: transport.PinHost,
	})
	if err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	defer ErasePasswordChangeResult(&res)

	if !res.Verified {
		t.Fatal("expected Verified=true")
	}
	if res.KVNO != 4 {
		t.Fatalf("KVNO = %d, want 4", res.KVNO)
	}
	if res.Salt != adMachineSalt {
		t.Fatalf("Salt = %q, want %q", res.Salt, adMachineSalt)
	}
	if res.KPasswdServer != "dc2.example.test" {
		t.Fatalf("KPasswdServer = %q, want dc2.example.test", res.KPasswdServer)
	}
	if len(res.Keys) != 2 || res.Keys[0].KeyType != etypeid.AES256_CTS_HMAC_SHA1_96 || res.Keys[1].KeyType != etypeid.AES128_CTS_HMAC_SHA1_96 {
		t.Fatalf("unexpected derived keys: %+v", res.Keys)
	}

	// Verify the directory actually updated its stored password and KVNO.
	gotPW, gotKVNO, _ := dir.Snapshot()
	if !bytes.Equal(gotPW, newPW) || gotKVNO != 4 {
		t.Fatalf("directory state mismatch: kvno=%d pwMatch=%v", gotKVNO, bytes.Equal(gotPW, newPW))
	}

	// Verify post-change verification AS-REQ was pinned to dc2.example.test:88!
	dialed := dir.Dialed()
	lastDialed := dialed[len(dialed)-1]
	if lastDialed != "dc2.example.test:88" {
		t.Fatalf("last dialed KDC = %q, want pinned dc2.example.test:88 (all: %v)", lastDialed, dialed)
	}
}

func TestChangePasswordRejectsTamperedAPRepMutualAuth(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		fault testkdc.KPasswdFault
	}{
		{"tampered CTime", testkdc.KPasswdFault{TamperAPRepTime: true}},
		{"wrong AP-REP key", testkdc.KPasswdFault{BadAPRepKey: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir, cfg, transport := newTestPasswordChangeEnv(t, "")
			dir.Fault = tc.fault
			kt, err := dir.Keytab(time.Now())
			if err != nil {
				t.Fatal(err)
			}
			_, err = ChangePassword(t.Context(), PasswordChangeRequest{
				Username:    "MYHOST$",
				Realm:       "EXAMPLE.TEST",
				Keytab:      kt,
				NewPassword: []byte("New-Secret-Should-Not-Leak-123!"),
				Config:      cfg,
				Transport:   transport,
				SendKPasswd: func(ctx context.Context, payload []byte) ([]byte, string, error) {
					return kdc.ExchangeKPasswd(ctx, payload, []string{"dc1.example.test:464"}, "EXAMPLE.TEST", kdc.Options{
						DialContext: dir.DialContext,
					})
				},
			})
			if err == nil {
				t.Fatalf("expected mutual-auth failure for %s", tc.name)
			}
			if strings.Contains(err.Error(), "New-Secret-Should-Not-Leak-123!") {
				t.Fatalf("error leaked password: %v", err)
			}
		})
	}
}

func TestChangePasswordSurfacesStructuredKPasswdPolicyErrorWithoutSecretLeak(t *testing.T) {
	t.Parallel()
	dir, cfg, transport := newTestPasswordChangeEnv(t, "")
	dir.Fault = testkdc.KPasswdFault{
		RejectCode:    client.KRB5_KPASSWD_SOFTERROR,
		RejectMessage: "password policy violation",
		RejectPolicy: &kadmin.PasswordPolicy{
			Version:   0,
			MinLength: 14,
			History:   24,
			MinAge:    864000000000,
		},
	}
	kt, err := dir.Keytab(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("Rejected-Secret-Value-XYZ!")
	_, err = ChangePassword(t.Context(), PasswordChangeRequest{
		Username:    "MYHOST$",
		Realm:       "EXAMPLE.TEST",
		Keytab:      kt,
		NewPassword: secret,
		Config:      cfg,
		Transport:   transport,
		SendKPasswd: func(ctx context.Context, payload []byte) ([]byte, string, error) {
			return kdc.ExchangeKPasswd(ctx, payload, []string{"dc1.example.test:464"}, "EXAMPLE.TEST", kdc.Options{
				DialContext: dir.DialContext,
			})
		},
	})
	var kpErr *KPasswdError
	if !errors.As(err, &kpErr) {
		t.Fatalf("expected *KPasswdError, got %v", err)
	}
	if kpErr.Code != client.KRB5_KPASSWD_SOFTERROR || kpErr.Policy == nil || kpErr.Policy.MinLength != 14 || kpErr.Policy.History != 24 {
		t.Fatalf("unexpected KPasswdError: %+v", kpErr)
	}
	if strings.Contains(err.Error(), string(secret)) {
		t.Fatalf("error leaked password: %v", err)
	}
}

func TestChangePasswordWorksWithCurrentPasswordAndOmittedKVNO(t *testing.T) {
	t.Parallel()
	dir, cfg, transport := newTestPasswordChangeEnv(t, "")
	dir.OmitASRepKVNO = true
	dir.RequirePreAuth = false

	res, err := ChangePassword(t.Context(), PasswordChangeRequest{
		Username:    "MYHOST$",
		Realm:       "EXAMPLE.TEST",
		Password:    []byte("Initial-Secret-01!"),
		NewPassword: []byte("Rotated-Secret-02!@#"),
		Config:      cfg,
		Transport:   transport,
		SendKPasswd: func(ctx context.Context, payload []byte) ([]byte, string, error) {
			return kdc.ExchangeKPasswd(ctx, payload, []string{"dc1.example.test:464"}, "EXAMPLE.TEST", kdc.Options{
				DialContext: dir.DialContext,
			})
		},
	})
	if err != nil {
		t.Fatalf("ChangePassword with current password: %v", err)
	}
	defer ErasePasswordChangeResult(&res)
	if !res.Verified || res.KVNO != 0 || len(res.Keys) != 2 {
		t.Fatalf("unexpected result when KDC omits AS-REP KVNO: %+v", res)
	}
}
