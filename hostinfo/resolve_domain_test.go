package hostinfo

import (
	"errors"
	"testing"
)

func TestHostDomainRejectsIPLiterals(t *testing.T) {
	t.Parallel()

	for _, ip := range []string{"192.0.2.10", "192.0.2.10.", "127.0.0.1", "2001:db8::1", "::1"} {
		if got := HostDomain(ip); got != "" {
			t.Errorf("HostDomain(%q) = %q, want empty string for IP literal", ip, got)
		}
	}
}

func TestResolveDomain_PrecedenceAndConformity(t *testing.T) {
	t.Parallel()

	failEnv := func(string) string {
		t.Error("unexpected USERDNSDOMAIN lookup when higher-precedence source matched")
		return ""
	}
	failPlatform := func() (string, error) {
		t.Error("unexpected PlatformDomain lookup when higher-precedence source matched")
		return "", errors.New("should not be called")
	}

	t.Run("explicit domain or realm takes highest precedence and short-circuits", func(t *testing.T) {
		t.Parallel()
		got, err := resolveDomain("  CORP.EXAMPLE.COM.  ", "sql01.other.example.com:1433", failEnv, failPlatform)
		if err != nil || got != "corp.example.com" {
			t.Fatalf("resolveDomain(explicit) = (%q, %v), want corp.example.com", got, err)
		}
	})

	t.Run("invalid explicit override fails closed without wrapping ErrHostDomainUnavailable", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{"192.0.2.10", "2001:db8::1", "bad domain", "corp..example.com", "-bad.example.com", "localdomain", "LOCALHOST."} {
			_, err := resolveDomain(bad, "sql01.corp.example.com", failEnv, failPlatform)
			if err == nil {
				t.Errorf("resolveDomain(explicit=%q) succeeded, want error", bad)
			}
			if errors.Is(err, ErrHostDomainUnavailable) {
				t.Errorf("resolveDomain(explicit=%q) err=%v must not wrap ErrHostDomainUnavailable", bad, err)
			}
		}
	})

	t.Run("remoteHost FQDN and host:port take precedence over env and platform", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			remote string
			want   string
		}{
			{remote: "sql01.corp.example.com", want: "corp.example.com"},
			{remote: "SQL01.Corp.Example.COM.", want: "corp.example.com"},
			{remote: "sql01.corp.example.com:1433", want: "corp.example.com"},
			{remote: "  db.sub.corp.example.test.:1433  ", want: "sub.corp.example.test"},
		}
		for _, tc := range cases {
			got, err := resolveDomain("", tc.remote, failEnv, failPlatform)
			if err != nil || got != tc.want {
				t.Errorf("resolveDomain(remote=%q) = (%q, %v), want %q", tc.remote, got, err, tc.want)
			}
		}
	})

	t.Run("non-domain remoteHost values fall through cleanly to USERDNSDOMAIN", func(t *testing.T) {
		t.Parallel()
		env := func(key string) string {
			if key == "USERDNSDOMAIN" {
				return " ENV.EXAMPLE.COM. "
			}
			return ""
		}
		for _, remote := range []string{
			"",
			"localhost",
			"localhost:1433",
			"sql01",
			"sql01:1433",
			"sql01.localdomain",
			"sql01.localhost:1433",
			"192.0.2.10",
			"192.0.2.10:1433",
			"2001:db8::1",
			"[2001:db8::1]",
			"[2001:db8::1]:1433",
		} {
			got, err := resolveDomain("", remote, env, failPlatform)
			if err != nil || got != "env.example.com" {
				t.Errorf("resolveDomain(remote=%q) = (%q, %v), want env.example.com", remote, got, err)
			}
		}
	})

	t.Run("empty or unusable USERDNSDOMAIN falls through to PlatformDomain", func(t *testing.T) {
		t.Parallel()
		for _, badEnv := range []string{"", "   ", "localdomain", "localhost", "192.0.2.5", "bad domain"} {
			env := func(string) string { return badEnv }
			got, err := resolveDomain("", "localhost", env, func() (string, error) {
				return "Platform.Example.TEST.", nil
			})
			if err != nil || got != "platform.example.test" {
				t.Errorf("resolveDomain(env=%q) = (%q, %v), want platform.example.test", badEnv, got, err)
			}
		}
	})

	t.Run("unavailable or unusable PlatformDomain returns ErrHostDomainUnavailable", func(t *testing.T) {
		t.Parallel()
		emptyEnv := func(string) string { return "" }

		boom := errors.New("no resolv.conf")
		if _, err := resolveDomain("", "localhost", emptyEnv, func() (string, error) { return "", boom }); !errors.Is(err, ErrHostDomainUnavailable) || !errors.Is(err, boom) {
			t.Fatalf("platform error = %v, want ErrHostDomainUnavailable + cause", err)
		}
		for _, badPlatform := range []string{"", "  ", "localdomain", "localhost", "192.0.2.9", "invalid..domain"} {
			if _, err := resolveDomain("", "localhost", emptyEnv, func() (string, error) { return badPlatform, nil }); !errors.Is(err, ErrHostDomainUnavailable) {
				t.Fatalf("platform=%q err = %v, want ErrHostDomainUnavailable", badPlatform, err)
			}
		}
		if _, err := resolveDomain("", "localhost", nil, nil); !errors.Is(err, ErrHostDomainUnavailable) {
			t.Fatalf("nil providers err = %v, want ErrHostDomainUnavailable", err)
		}
	})
}

func TestResolveDomain_EnvIntegration(t *testing.T) {
	t.Setenv("USERDNSDOMAIN", "LIVE-ENV.EXAMPLE.TEST.")
	got, err := ResolveDomain("", "127.0.0.1:1433")
	if err != nil || got != "live-env.example.test" {
		t.Fatalf("ResolveDomain(env) = (%q, %v), want live-env.example.test", got, err)
	}
	gotExplicit, err := ResolveDomain("EXPLICIT.EXAMPLE.TEST", "127.0.0.1:1433")
	if err != nil || gotExplicit != "explicit.example.test" {
		t.Fatalf("ResolveDomain(explicit) = (%q, %v), want explicit.example.test", gotExplicit, err)
	}
}
