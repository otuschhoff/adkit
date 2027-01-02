package kdc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"testing"
)

func TestDeriveAndValidateKPasswdCandidates(t *testing.T) {
	t.Parallel()
	got, err := DeriveKPasswdCandidates([]string{"dc1.example.test:88", "[2001:db8::1]:88", "dc1.example.test:8888"})
	if err != nil {
		t.Fatalf("DeriveKPasswdCandidates: %v", err)
	}
	want := []string{"dc1.example.test:464", "[2001:db8::1]:464"}
	if !slices.Equal(got, want) {
		t.Fatalf("DeriveKPasswdCandidates = %v, want %v", got, want)
	}

	if _, nilErr := DeriveKPasswdCandidates(nil); nilErr == nil {
		t.Fatal("expected error for empty KDC candidates")
	}
	if _, badErr := DeriveKPasswdCandidates([]string{"bad host:88"}); badErr == nil {
		t.Fatal("expected error for invalid KDC host")
	}

	validated, err := ValidateKPasswdCandidates([]string{"dc1.example.test:464", "dc1.example.test:464", "10.0.0.2:464"}, 4)
	if err != nil || !slices.Equal(validated, []string{"dc1.example.test:464", "10.0.0.2:464"}) {
		t.Fatalf("ValidateKPasswdCandidates = %v, err=%v", validated, err)
	}
	if _, err := ValidateKPasswdCandidates([]string{"dc1.example.test:0"}, 4); err == nil {
		t.Fatal("expected error for port 0")
	}
	if _, err := ValidateKPasswdCandidates([]string{"a:464", "b:464"}, 1); err == nil {
		t.Fatal("expected error for exceeding max candidates")
	}
}

func TestExchangeKPasswdSequentialFailoverOnDialErrorOnly(t *testing.T) {
	t.Parallel()
	var dialed []string
	replyPayload := []byte("synthetic-kpasswd-reply")

	reply, host, err := ExchangeKPasswd(
		t.Context(),
		[]byte("synthetic-kpasswd-request"),
		[]string{"dc1.example.test:464", "dc2.example.test:464"},
		"EXAMPLE.TEST",
		Options{
			DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
				if network != "tcp" {
					t.Errorf("kpasswd transport = %q, want tcp", network)
				}
				dialed = append(dialed, address)
				if address == "dc1.example.test:464" {
					return nil, errors.New("connection refused")
				}
				clientConn, peerConn := net.Pipe()
				go func() {
					defer func() { _ = peerConn.Close() }()
					if _, readErr := ReadFrame(bufio.NewReader(peerConn)); readErr == nil {
						_ = WriteFrame(peerConn, replyPayload)
					}
				}()
				return clientConn, nil
			},
		},
	)
	if err != nil {
		t.Fatalf("ExchangeKPasswd: %v", err)
	}
	if host != "dc2.example.test" || !bytes.Equal(reply, replyPayload) {
		t.Fatalf("got host=%q reply=%q, want dc2.example.test / %q", host, reply, replyPayload)
	}
	if !slices.Equal(dialed, []string{"dc1.example.test:464", "dc2.example.test:464"}) {
		t.Fatalf("dialed = %v, want sequential dc1 then dc2", dialed)
	}
}

func TestExchangeKPasswdDoesNotRetryAfterSendFailure(t *testing.T) {
	t.Parallel()
	var dialed []string
	_, _, err := ExchangeKPasswd(
		t.Context(),
		[]byte("synthetic-kpasswd-request"),
		[]string{"dc1.example.test:464", "dc2.example.test:464"},
		"EXAMPLE.TEST",
		Options{
			DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
				dialed = append(dialed, address)
				clientConn, peerConn := net.Pipe()
				go func() {
					defer func() { _ = peerConn.Close() }()
					// Consume request then drop connection without replying.
					_, _ = ReadFrame(bufio.NewReader(peerConn))
				}()
				return clientConn, nil
			},
		},
	)
	if !errors.Is(err, ErrKPasswdPostSend) {
		t.Fatalf("err = %v, want ErrKPasswdPostSend", err)
	}
	// Must NOT have blindly retried dc2 after transmitting the state-mutating request to dc1!
	if !slices.Equal(dialed, []string{"dc1.example.test:464"}) {
		t.Fatalf("dialed = %v, must not fail over after post-send disconnect", dialed)
	}
}
