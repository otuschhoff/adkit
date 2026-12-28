package addns

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestCanonicalizeSPN_Conformity(t *testing.T) {
	t.Parallel()

	t.Run("AD DNS preferred over OS fallback for service/host:port and service/host and @REALM", func(t *testing.T) {
		t.Parallel()
		var fallbackCalls atomic.Int32
		lookupAD := func(_ context.Context, host string) (string, error) {
			switch host {
			case "sql-alias.corp.example.test":
				return "sql01.corp.example.test.", nil
			case "web-alias.corp.example.test":
				return "web01.corp.example.test.", nil
			default:
				return "", errors.New("not found")
			}
		}
		lookupFallback := func(_ context.Context, _ string) (string, error) {
			fallbackCalls.Add(1)
			return "wrong.fallback.test.", nil
		}

		cases := []struct {
			in   string
			want string
		}{
			{in: "MSSQLSvc/SQL-ALIAS.corp.example.test:1433", want: "MSSQLSvc/sql01.corp.example.test:1433"},
			{in: "HTTP/web-alias.corp.example.test", want: "HTTP/web01.corp.example.test"},
			{in: "HTTP/web-alias.corp.example.test@CORP.EXAMPLE.TEST", want: "HTTP/web01.corp.example.test@CORP.EXAMPLE.TEST"},
			{in: "MSSQLSvc/sql-alias.corp.example.test:1433@CORP.EXAMPLE.TEST", want: "MSSQLSvc/sql01.corp.example.test:1433@CORP.EXAMPLE.TEST"},
		}
		for _, tc := range cases {
			got := canonicalizeSPN(t.Context(), lookupAD, lookupFallback, tc.in, time.Second)
			if got != tc.want {
				t.Errorf("canonicalizeSPN(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
		if fallbackCalls.Load() != 0 {
			t.Fatalf("expected 0 fallback calls when AD DNS succeeded, got %d", fallbackCalls.Load())
		}
	})

	t.Run("falls back to OS DNS when AD DNS errors or returns empty/unsafe value", func(t *testing.T) {
		t.Parallel()
		lookupAD := func(_ context.Context, host string) (string, error) {
			if host == "unsafe.example.test" {
				return "bad/host with space", nil
			}
			return "", errors.New("ad dns unavailable")
		}
		lookupFallback := func(_ context.Context, _ string) (string, error) {
			return "real.example.test.", nil
		}
		if got := canonicalizeSPN(t.Context(), lookupAD, lookupFallback, "MSSQLSvc/alias.example.test:1433", time.Second); got != "MSSQLSvc/real.example.test:1433" {
			t.Fatalf("fallback on AD error = %q", got)
		}
		if got := canonicalizeSPN(t.Context(), lookupAD, lookupFallback, "HTTP/unsafe.example.test", time.Second); got != "HTTP/real.example.test" {
			t.Fatalf("fallback on unsafe AD answer = %q", got)
		}
	})

	t.Run("fail-open returns original SPN when all resolvers fail", func(t *testing.T) {
		t.Parallel()
		fail := func(context.Context, string) (string, error) { return "", errors.New("timeout") }
		const orig = "MSSQLSvc/sql01.corp.example.test:1433"
		if got := canonicalizeSPN(t.Context(), fail, fail, orig, time.Second); got != orig {
			t.Fatalf("fail-open = %q, want %q", got, orig)
		}
	})

	t.Run("IP literals, malformed SPNs, and canceled contexts perform zero DNS lookups", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		deny := func(context.Context, string) (string, error) {
			calls.Add(1)
			return "should-not-be-called.test", nil
		}
		noLookup := []string{
			"",
			"   ",
			"plain-no-slash",
			"/missing-service",
			"HTTP/",
			"HTTP/host@A@B",
			"HTTP/host@",
			"MSSQLSvc/192.0.2.10:1433",
			"HTTP/192.0.2.10",
			"MSSQLSvc/[2001:db8::1]:1433",
			"HTTP/[2001:db8::1]",
			"HTTP/2001:db8::1",
		}
		for _, raw := range noLookup {
			if got := canonicalizeSPN(t.Context(), deny, deny, raw, time.Second); got != raw {
				t.Errorf("canonicalizeSPN(%q) = %q, want unchanged", raw, got)
			}
		}

		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		const spn = "MSSQLSvc/sql01.corp.example.test:1433"
		if got := canonicalizeSPN(canceled, deny, deny, spn, time.Second); got != spn {
			t.Errorf("canceled canonicalizeSPN = %q, want %q", got, spn)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 DNS calls, got %d", calls.Load())
		}
	})
}
