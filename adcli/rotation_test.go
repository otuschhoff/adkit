package adcli

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/kerberos"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	vendorkeytab "github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestCredentialConfigPasswordRotationValidationAndBuild(t *testing.T) {
	t.Parallel()
	ktPath := filepath.Join(t.TempDir(), "svc.keytab")

	cfg := CredentialConfig{
		Source:                      "keytab",
		Keytab:                      ktPath,
		Principal:                   "svc$",
		Realm:                       "example.test",
		AutoRotatePassword:          true,
		PasswordRotationInterval:    7 * 24 * time.Hour,
		PasswordRotationBackground:  true,
		PasswordRotationStrict:      true,
		PasswordRotationLength:      48,
		PasswordRotationRetainKVNOs: 2,
		PasswordRotationSPNs:        []string{"HTTP/svc.example.test"},
	}
	opts, err := cfg.Build()
	if err != nil {
		t.Fatalf("Build valid rotation config: %v", err)
	}
	rot := opts.PasswordRotation
	if !rot.Enabled || rot.Interval != 7*24*time.Hour || !rot.Background || !rot.Strict ||
		rot.PasswordLength != 48 || rot.RetainPreviousKVNOs != 2 || rot.DisableRetainPreviousKVNOs ||
		!slices.Equal(rot.AdditionalPrincipals, []string{"HTTP/svc.example.test"}) {
		t.Fatalf("unexpected PasswordRotationOptions: %+v", rot)
	}
	// Mutating caller slice must not mutate built options.
	cfg.PasswordRotationSPNs[0] = "MUTATED"
	if opts.PasswordRotation.AdditionalPrincipals[0] != "HTTP/svc.example.test" {
		t.Fatal("PasswordRotationSPNs aliased built options")
	}

	// FallbackAttempts propagates rotation flags to the keytab attempt only.
	autoCfg := cfg
	autoCfg.Source = ""
	attempts := autoCfg.FallbackAttempts()
	if len(attempts) == 0 || attempts[0].Source != "keytab" || !attempts[0].AutoRotatePassword ||
		attempts[0].PasswordRotationInterval != 7*24*time.Hour {
		t.Fatalf("FallbackAttempts did not preserve rotation config on keytab attempt: %+v", attempts)
	}
	for _, other := range attempts[1:] {
		if other.AutoRotatePassword {
			t.Fatalf("non-keytab fallback attempt %q unexpectedly enabled AutoRotatePassword", other.Source)
		}
	}

	for _, tc := range []struct {
		name string
		cfg  CredentialConfig
	}{
		{
			"interval without AutoRotatePassword",
			CredentialConfig{Source: "keytab", Keytab: ktPath, PasswordRotationInterval: 24 * time.Hour},
		},
		{
			"background without AutoRotatePassword",
			CredentialConfig{Source: "keytab", Keytab: ktPath, PasswordRotationBackground: true},
		},
		{
			"strict without AutoRotatePassword",
			CredentialConfig{Source: "keytab", Keytab: ktPath, PasswordRotationStrict: true},
		},
		{
			"negative interval",
			CredentialConfig{Source: "keytab", Keytab: ktPath, AutoRotatePassword: true, PasswordRotationInterval: -time.Minute},
		},
		{
			"negative retain kvno",
			CredentialConfig{Source: "keytab", Keytab: ktPath, AutoRotatePassword: true, PasswordRotationRetainKVNOs: -1},
		},
		{
			"conflicting drop and retain kvno",
			CredentialConfig{Source: "keytab", Keytab: ktPath, AutoRotatePassword: true, PasswordRotationRetainKVNOs: 1, PasswordRotationDropPreviousKVNOs: true},
		},
		{
			"password length below minimum",
			CredentialConfig{Source: "keytab", Keytab: ktPath, AutoRotatePassword: true, PasswordRotationLength: 8},
		},
		{
			"password length above maximum",
			CredentialConfig{Source: "keytab", Keytab: ktPath, AutoRotatePassword: true, PasswordRotationLength: 256},
		},
		{
			"non-keytab source ccache",
			CredentialConfig{Source: "ccache", AutoRotatePassword: true},
		},
		{
			"auto source without keytab path",
			CredentialConfig{Source: "", AutoRotatePassword: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected Validate error for %s", tc.name)
			}
		})
	}
}

func TestCredentialConfigInferKeytabPrincipalPreservesRotationOptions(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix keytab permission fixture")
	}
	ktPath := filepath.Join(t.TempDir(), "inferred.keytab")
	kt := vendorkeytab.New()
	if err := kt.AddEntry("SVC$", "EXAMPLE.TEST", []byte("secret-value"), time.Now(), 1, etypeid.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	raw, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	if writeErr := os.WriteFile(ktPath, raw, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	cfg := CredentialConfig{
		Keytab:                            ktPath,
		InferKeytabPrincipal:              true,
		AutoRotatePassword:                true,
		PasswordRotationInterval:          14 * 24 * time.Hour,
		PasswordRotationDropPreviousKVNOs: true,
	}
	opts, err := cfg.Build()
	if err != nil {
		t.Fatalf("Build InferKeytabPrincipal + rotation: %v", err)
	}
	if opts.Principal != "SVC$@EXAMPLE.TEST" || opts.Realm != "EXAMPLE.TEST" ||
		!opts.PasswordRotation.Enabled || opts.PasswordRotation.Interval != 14*24*time.Hour ||
		!opts.PasswordRotation.DisableRetainPreviousKVNOs {
		t.Fatalf("unexpected inferred rotation options: %+v", opts)
	}
}

func TestGSSAPIPoolKeyIncludesPasswordRotationSettings(t *testing.T) {
	t.Parallel()
	ktPath := filepath.Join(t.TempDir(), "pool.keytab")
	basePlan := GSSAPIPlan{
		UseStaticKDCs: true,
		StaticOptions: kerberos.Options{
			Source:    kerberos.SourceKeytab,
			Keytab:    ktPath,
			Realm:     "EXAMPLE.TEST",
			Principal: "SVC$@EXAMPLE.TEST",
		},
	}
	rotPlan := basePlan
	rotPlan.StaticOptions.PasswordRotation = kerberos.PasswordRotationOptions{
		Enabled:  true,
		Interval: 7 * 24 * time.Hour,
	}
	rotPlanOtherInterval := basePlan
	rotPlanOtherInterval.StaticOptions.PasswordRotation = kerberos.PasswordRotationOptions{
		Enabled:  true,
		Interval: 30 * 24 * time.Hour,
	}

	kBase := gssapiRuntimeKey(GSSAPIOptions{}, basePlan)
	kRot := gssapiRuntimeKey(GSSAPIOptions{}, rotPlan)
	kRotOther := gssapiRuntimeKey(GSSAPIOptions{}, rotPlanOtherInterval)
	if kBase == kRot || kRot == kRotOther || kBase == kRotOther {
		t.Fatal("GSSAPIPool runtime key collided across distinct PasswordRotation settings")
	}
}
