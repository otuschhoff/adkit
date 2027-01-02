package kerberos

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adkit/internal/keytabfile"
	"github.com/otuschhoff/adkit/kerberos/gssapi"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

const minAcceptorReloadCooldown = time.Second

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
	// AutoReload enables automatic hot-reloading of Keytab when the file is
	// replaced on disk (for example after automatic or external password
	// rotation). Reload checks are triggered on NewSession and rate-limited on
	// ticket decryption failure so forged tickets cannot cause a reload DoS.
	// Reload failures preserve the last valid in-memory keytab.
	AutoReload bool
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
	reloadMu         sync.Mutex
	closed           bool
	path             string
	autoReload       bool
	keytab           *keytab.Keytab
	keytabDigest     [32]byte
	keytabModTime    time.Time
	keytabSize       int64
	lastReloadCheck  time.Time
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
	kt, digest, modTime, size, err := loadAcceptorKeytab(path)
	if err != nil {
		return nil, fmt.Errorf("load GSSAPI acceptor keytab: %w", err)
	}
	return &Acceptor{
		path:             path,
		autoReload:       opts.AutoReload,
		keytab:           kt,
		keytabDigest:     digest,
		keytabModTime:    modTime,
		keytabSize:       size,
		servicePrincipal: spn,
		clockSkew:        opts.ClockSkew,
		replayCache:      gssapi.NewReplayCache(opts.ReplayCacheMaxEntries, opts.ClockSkew),
	}, nil
}

func loadAcceptorKeytab(path string) (*keytab.Keytab, [32]byte, time.Time, int64, error) {
	info, statErr := os.Stat(path)
	kt, err := keytabfile.Load(path)
	if err != nil {
		return nil, [32]byte{}, time.Time{}, 0, err //nolint:wrapcheck // Preserve keytabfile load/policy error.
	}
	body, err := kt.Marshal()
	if err != nil {
		keytabfile.Erase(kt)
		return nil, [32]byte{}, time.Time{}, 0, fmt.Errorf("marshal loaded keytab: %w", err)
	}
	digest := sha256.Sum256(body)
	clear(body)
	var modTime time.Time
	var size int64
	if statErr == nil {
		modTime = info.ModTime()
		size = info.Size()
	}
	return kt, digest, modTime, size, nil
}

// Reload re-reads the configured private keytab from disk, atomically swaps
// the acceptor's in-memory keytab when valid, and erases the replaced key
// material. If reloading fails, the previously loaded keytab remains active.
func (a *Acceptor) Reload() error {
	if a == nil {
		return errors.New("GSSAPI acceptor is nil")
	}
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	a.mu.RLock()
	closed := a.closed
	path := a.path
	prevDigest := a.keytabDigest
	a.mu.RUnlock()
	if closed {
		return ErrClosed
	}

	kt, digest, modTime, size, err := loadAcceptorKeytab(path)
	if err != nil {
		return fmt.Errorf("reload GSSAPI acceptor keytab: %w", err)
	}
	if digest == prevDigest {
		keytabfile.Erase(kt)
		a.mu.Lock()
		a.keytabModTime = modTime
		a.keytabSize = size
		a.mu.Unlock()
		return nil
	}

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		keytabfile.Erase(kt)
		return ErrClosed
	}
	old := a.keytab
	a.keytab = kt
	a.keytabDigest = digest
	a.keytabModTime = modTime
	a.keytabSize = size
	a.mu.Unlock()
	keytabfile.Erase(old)
	return nil
}

func (a *Acceptor) maybeReloadIfChanged(forceRateLimited bool) bool {
	if !a.autoReload {
		return false
	}
	a.mu.RLock()
	if a.closed {
		a.mu.RUnlock()
		return false
	}
	path := a.path
	prevMod := a.keytabModTime
	prevSize := a.keytabSize
	lastCheck := a.lastReloadCheck
	a.mu.RUnlock()

	now := time.Now()
	if forceRateLimited && !lastCheck.IsZero() && now.Sub(lastCheck) < minAcceptorReloadCooldown {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if !forceRateLimited && info.ModTime().Equal(prevMod) && info.Size() == prevSize {
		return false
	}
	a.mu.Lock()
	a.lastReloadCheck = now
	a.mu.Unlock()
	return a.Reload() == nil
}

// NewSession creates a per-connection [AcceptorSession] wired to a's shared
// replay cache. It fails with [ErrClosed] if a has been closed.
//
//nolint:ireturn // AcceptorSession is the public per-connection GSSAPI acceptor contract.
func (a *Acceptor) NewSession(ctx context.Context, _ *tls.ConnectionState) (AcceptorSession, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("new GSSAPI acceptor session: %w", ctx.Err())
	}
	a.maybeReloadIfChanged(false)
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
	if a.closed || a.keytab == nil {
		a.mu.RUnlock()
		return ErrClosed
	}
	err := ticket.DecryptEncPart(a.keytab, nil)
	a.mu.RUnlock()
	if err == nil {
		return nil
	}
	if a.maybeReloadIfChanged(true) {
		a.mu.RLock()
		if a.closed || a.keytab == nil {
			a.mu.RUnlock()
			return ErrClosed
		}
		err = ticket.DecryptEncPart(a.keytab, nil)
		a.mu.RUnlock()
		if err == nil {
			return nil
		}
	}
	return fmt.Errorf("decrypt ticket with acceptor keytab: %w", err)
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
