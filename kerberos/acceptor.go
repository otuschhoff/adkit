package kerberos

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adkit/internal/keytabfile"
	"github.com/otuschhoff/adkit/kerberos/gssapi"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// AcceptorOptions configures a server-side Kerberos GSSAPI [Acceptor].
type AcceptorOptions struct {
	// Keytab is the path to the private service keytab file (0600 on Unix).
	Keytab string
	// ServicePrincipal optionally restricts accepted service tickets to this
	// SPN (for example, "smtp/mail.example.com" or "HTTP/api.example.com@EXAMPLE.COM").
	ServicePrincipal string
	// ClockSkew is the maximum allowed clock difference for tickets and
	// authenticators (defaults to 5 minutes when zero).
	ClockSkew time.Duration
	// ReplayCacheMaxEntries bounds the shared cross-session RFC 4120 §3.2.3
	// AP-REQ replay cache attached to every session created by [Acceptor.NewSession].
	// Values <= 0 default to 8,192 entries. When full without expired entries to
	// reclaim, sessions fail closed with [gssapi.ErrReplayCacheFull].
	ReplayCacheMaxEntries int
}

// AcceptorSession handles one client's GSSAPI mutual-authentication exchange
// and optional RFC 4752 SASL security-layer negotiation.
type AcceptorSession interface {
	Accept(token []byte) (reply []byte, established bool, err error)
	// Principal returns the verified client principal ("user@REALM") and realm
	// after Accept establishes the context, or ("", "", false) before Accept or
	// after Close. This enables non-SASL server protocols such as RFC 4559 HTTP
	// Negotiate (SPNEGO) to extract the client identity directly after Accept.
	Principal() (principal, realm string, ok bool)
	NegotiateSASL(input []byte) (output []byte, principal, realm string, err error)
	Close() error
}

// Acceptor owns a private service keytab and a shared cross-session AP-REQ
// replay cache, creating concurrent-safe [AcceptorSession] instances for
// server-side GSSAPI authentication. Call [Acceptor.Close] when done to erase
// keytab key material.
type Acceptor struct {
	mu               sync.RWMutex
	closed           bool
	keytab           *keytab.Keytab
	servicePrincipal string
	clockSkew        time.Duration
	replayCache      *gssapi.ReplayCache
}

// NewAcceptor loads and validates opts.Keytab via hardened private-file checks
// and returns a server-side GSSAPI [Acceptor] with an attached cross-session
// AP-REQ replay cache.
func NewAcceptor(opts AcceptorOptions) (*Acceptor, error) {
	path := strings.TrimSpace(opts.Keytab)
	if path == "" {
		return nil, errors.New("GSSAPI acceptor requires a Keytab path")
	}
	if opts.ClockSkew < 0 {
		return nil, errors.New("GSSAPI acceptor ClockSkew must be non-negative")
	}
	spn := strings.TrimSpace(opts.ServicePrincipal)
	if spn != "" {
		var err error
		spn, err = ValidateSPN(spn)
		if err != nil {
			return nil, err
		}
	}
	kt, err := keytabfile.Load(path)
	if err != nil {
		return nil, fmt.Errorf("load GSSAPI acceptor keytab: %w", err)
	}
	return &Acceptor{
		keytab:           kt,
		servicePrincipal: spn,
		clockSkew:        opts.ClockSkew,
		replayCache:      gssapi.NewReplayCache(opts.ReplayCacheMaxEntries, opts.ClockSkew),
	}, nil
}

// NewSession creates a per-connection [AcceptorSession] wired to a's shared
// replay cache. It fails with [ErrClosed] if a has been closed.
//
//nolint:ireturn // AcceptorSession is the public per-connection GSSAPI acceptor contract.
func (a *Acceptor) NewSession(ctx context.Context, _ *tls.ConnectionState) (AcceptorSession, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("new GSSAPI acceptor session: %w", ctx.Err())
	}
	a.mu.RLock()
	if a.closed || a.keytab == nil {
		a.mu.RUnlock()
		return nil, ErrClosed
	}
	spn := a.servicePrincipal
	skew := a.clockSkew
	rc := a.replayCache
	a.mu.RUnlock()

	session, err := gssapi.NewAcceptorWithDecryptor(a.decryptTicket, spn, skew)
	if err != nil {
		return nil, fmt.Errorf("new GSSAPI acceptor session: %w", err)
	}
	session.SetReplayCache(rc)
	return session, nil
}

func (a *Acceptor) decryptTicket(ticket *messages.Ticket) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed || a.keytab == nil {
		return ErrClosed
	}
	if err := ticket.DecryptEncPart(a.keytab, nil); err != nil {
		return fmt.Errorf("decrypt ticket with acceptor keytab: %w", err)
	}
	return nil
}

// Close erases the loaded keytab key material and rejects future NewSession calls.
func (a *Acceptor) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	keytabfile.Erase(a.keytab)
	a.keytab = nil
	return nil
}
