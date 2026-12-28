package dnsclient

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestNegativeCacheableChecksEveryCause(t *testing.T) {
	t.Parallel()

	absent := &net.DNSError{IsNotFound: true}
	temporary := &net.DNSError{IsTemporary: true, UnwrapErr: ErrNotFound}
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "wrapped sentinel", err: fmt.Errorf("lookup: %w", ErrNotFound), want: true},
		{name: "all absent", err: errors.Join(absent, ErrNotFound), want: true},
		{name: "mixed causes", err: fmt.Errorf("lookup: %w", errors.Join(absent, temporary))},
		{name: "sentinel does not override mixed causes", err: errors.Join(ErrNotFound, temporary)},
		{name: "outer DNS flags win", err: fmt.Errorf("lookup: %w", temporary)},
		{name: "nil"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := NegativeCacheable(tt.err); got != tt.want {
				t.Errorf("NegativeCacheable(%v) = %t, want %t", tt.err, got, tt.want)
			}
		})
	}
}

func TestResponseErrorHandlesNilAndEmptyQuestions(t *testing.T) {
	t.Parallel()

	var dnsErr *net.DNSError
	if err := ResponseError(nil); !errors.As(err, &dnsErr) || !dnsErr.IsTemporary {
		t.Fatalf("ResponseError(nil) = %v, want temporary DNSError", err)
	}
	if err := ResponseError(&dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeSuccess}}); err != nil {
		t.Fatalf("ResponseError(Success, no questions) = %v, want nil", err)
	}
	if err := ResponseError(&dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeNameError}}); !errors.As(err, &dnsErr) || !dnsErr.IsNotFound || dnsErr.Name != "" {
		t.Fatalf("ResponseError(NXDOMAIN, no questions) = %v", err)
	}
	if err := ResponseError(&dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}); !errors.As(err, &dnsErr) || !dnsErr.IsTemporary || dnsErr.Name != "" {
		t.Fatalf("ResponseError(SERVFAIL, no questions) = %v", err)
	}
}
