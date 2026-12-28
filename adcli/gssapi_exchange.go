package adcli

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/otuschhoff/adkit/kerberos"
)

// GSSAPIExchange manages a single Kerberos GSSAPI client authentication
// exchange for contextless driver interfaces (such as go-mssqldb's
// integratedauth.IntegratedAuthenticator, PostgreSQL/libpq SSPI callbacks, or
// custom SASL/IMAP/SMTP adapters) backed by a [*GSSAPIPool].
//
// Special cases and concurrency guarantees:
//   - Lock-free KDC I/O: [GSSAPIExchange.Start] releases its mutex before
//     performing DNS/KDC network I/O so a concurrent [GSSAPIExchange.Close]
//     cancels an in-flight handshake immediately instead of blocking for the
//     auth timeout.
//   - Superseding safety: a monotonic generation counter prevents overlapping
//     [GSSAPIExchange.Start] calls from clobbering each other's cancellation
//     handle or leaking an unclosed [*GSSAPIInitiator].
//   - Non-blocking Step: [GSSAPIExchange.Step] snapshots the active initiator
//     under lock and invokes [GSSAPIInitiator.Step] unlocked so [Close] never
//     stalls behind platform SSPI IPC calls ([GSSAPIInitiator] synchronizes
//     its own Step/Close internally).
//   - Fail-closed state transitions: non-empty [Step] calls before [Start] or
//     after [Close] return an error; empty slices return (nil, nil).
//   - Password lifecycle: plaintext passwords in opts.Credentials.Password are
//     preserved across retries until [Start] succeeds or [Close] runs, then
//     cleared for GC (Go strings are immutable and cannot be zeroed in-place).
//   - Panic boundary: [Start], [Step], and [Close] recover unexpected panics
//     and return sanitized single-line errors (no multi-line stack leaks).
type GSSAPIExchange struct {
	pool      *GSSAPIPool
	opts      GSSAPIOptions
	targetSPN string

	mu             sync.Mutex
	closed         bool
	gen            uint64
	cancelInFlight context.CancelFunc
	initiator      *GSSAPIInitiator
}

// NewExchange constructs a [GSSAPIExchange] bound to p (nil-safe: a nil pool
// uses an unpooled [*GSSAPIInitiator]), opts, and targetSPN without performing
// any network or filesystem I/O.
func (p *GSSAPIPool) NewExchange(opts GSSAPIOptions, targetSPN string) *GSSAPIExchange {
	return &GSSAPIExchange{
		pool:      p,
		opts:      opts,
		targetSPN: targetSPN,
	}
}

type gssapiExchangeStart struct {
	gen       uint64
	cancel    context.CancelFunc
	opts      GSSAPIOptions
	targetSPN string
	pool      *GSSAPIPool
}

func (e *GSSAPIExchange) beginStart() (context.Context, gssapiExchangeStart, error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, gssapiExchangeStart{}, kerberos.ErrClosed
	}
	e.gen++
	gen := e.gen
	prevInitr := e.initiator
	e.initiator = nil
	prevCancel := e.cancelInFlight
	// Contextless driver interfaces supply no context; GSSAPIInitiator enforces
	// opts.Timeout internally while this cancellable context lets Close() or a
	// superseding Start() abort an in-flight KDC exchange immediately.
	authCtx, cancel := context.WithCancel(context.Background())
	e.cancelInFlight = cancel
	start := gssapiExchangeStart{
		gen:       gen,
		cancel:    cancel,
		opts:      e.opts,
		targetSPN: e.targetSPN,
		pool:      e.pool,
	}
	e.mu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}
	closeInitiatorSafe(prevInitr)
	return authCtx, start, nil
}

// Start acquires a Kerberos GSSAPI initial token (AP-REQ) without holding e's
// mutex across blocking DNS/KDC network I/O.
func (e *GSSAPIExchange) Start() ([]byte, error) {
	if e == nil {
		return nil, kerberos.ErrClosed
	}
	return recoverGSSAPIExchangeError(func() ([]byte, error) {
		authCtx, start, err := e.beginStart()
		if err != nil {
			return nil, err
		}

		var (
			initr       *GSSAPIInitiator
			transferred bool
		)
		defer func() {
			start.cancel()
			e.mu.Lock()
			if e.gen == start.gen {
				e.cancelInFlight = nil
			}
			e.mu.Unlock()
			if !transferred {
				closeInitiatorSafe(initr)
			}
		}()

		initr, err = start.pool.NewInitiator(start.opts)
		var tok []byte
		if err == nil {
			tok, err = initr.InitialToken(authCtx, start.targetSPN)
		}

		e.mu.Lock()
		closed := e.closed
		superseded := e.gen != start.gen
		if err == nil && !closed && !superseded {
			e.initiator = initr
			e.opts.Credentials.Password = ""
			transferred = true
		}
		e.mu.Unlock()

		if err != nil {
			return nil, err
		}
		if closed {
			return nil, kerberos.ErrClosed
		}
		if superseded {
			return nil, errors.New("GSSAPI exchange superseded by concurrent Start")
		}
		return tok, nil
	})
}

// Step processes a follow-up server GSSAPI token (for example, mutual-auth
// AP-REP). Empty slices are a no-op returning (nil, nil); non-empty tokens
// before [Start] or after [Close] fail closed.
func (e *GSSAPIExchange) Step(in []byte) ([]byte, error) {
	if e == nil {
		return nil, kerberos.ErrClosed
	}
	return recoverGSSAPIExchangeError(func() ([]byte, error) {
		e.mu.Lock()
		closed := e.closed
		initr := e.initiator
		e.mu.Unlock()

		if closed {
			if len(in) == 0 {
				return nil, nil
			}
			return nil, kerberos.ErrClosed
		}
		if initr == nil {
			if len(in) == 0 {
				return nil, nil
			}
			return nil, errors.New("GSSAPI exchange has no active security context")
		}
		return initr.Step(in)
	})
}

// Close cancels any in-flight [Start], releases the active [*GSSAPIInitiator],
// and drops any stored plaintext password reference. It is nil-safe,
// idempotent, and panic-safe.
func (e *GSSAPIExchange) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed = true
	e.gen++
	cancel := e.cancelInFlight
	e.cancelInFlight = nil
	initr := e.initiator
	e.initiator = nil
	e.opts.Credentials.Password = ""
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	closeInitiatorSafe(initr)
}

func closeInitiatorSafe(initr *GSSAPIInitiator) {
	if initr == nil {
		return
	}
	defer func() { _ = recover() }()
	// Pass context.Background() (zero allocation, no deadline) so pooled
	// initiators decrement refcount with zero timer allocations; Close/release
	// lazily apply defaultGSSAPICloseTimeout only on actual teardown I/O.
	_ = initr.Close(context.Background())
}

func recoverGSSAPIExchangeError(fn func() ([]byte, error)) ([]byte, error) {
	var (
		out []byte
		err error
	)
	func() {
		defer func() {
			if r := recover(); r != nil {
				out = nil
				// Quote the recovered value so embedded newlines/CRs cannot break
				// single-line CLI/log invariants or leak stack paths.
				err = fmt.Errorf("GSSAPI exchange recovered panic: %q", fmt.Sprint(r))
			}
		}()
		out, err = fn()
	}()
	return out, err
}
