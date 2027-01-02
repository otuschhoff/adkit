package kdc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	transportconn "github.com/otuschhoff/adkit/internal/conn"
	"github.com/otuschhoff/adkit/internal/operationbudget"
	"github.com/otuschhoff/adkit/observe"
)

const (
	// KPasswdPort is the standard RFC 3244 Kerberos password-change port.
	KPasswdPort = "464"

	protocolKPasswd = "kpasswd"
	reqTypeKPasswd  = "KPASSWD"
)

// ErrKPasswdPostSend indicates a transport failure occurred after bytes were
// written to a kpasswd server, so the caller cannot safely assume the password
// change was not applied and must not blindly retry on another controller.
var ErrKPasswdPostSend = errors.New("kpasswd exchange failed after sending request")

// DeriveKPasswdCandidates rewrites KDC host:port addresses to host:464,
// deduplicating entries while preserving candidate order.
func DeriveKPasswdCandidates(kdcCandidates []string) ([]string, error) {
	if len(kdcCandidates) == 0 {
		return nil, errors.New("no KDC candidates available to derive kpasswd endpoints")
	}
	out := make([]string, 0, len(kdcCandidates))
	seen := make(map[string]bool, len(kdcCandidates))
	for _, address := range kdcCandidates {
		host, _, err := net.SplitHostPort(address)
		if err != nil || host == "" || len(host) > 254 || strings.ContainsAny(host, "/\\\x00\r\n\t @") {
			return nil, fmt.Errorf("invalid KDC candidate address %q for kpasswd derivation", address)
		}
		target := net.JoinHostPort(host, KPasswdPort)
		if !seen[target] {
			seen[target] = true
			out = append(out, target)
		}
	}
	return out, nil
}

// ValidateKPasswdCandidates validates and deduplicates explicit host:port
// kpasswd server addresses.
func ValidateKPasswdCandidates(candidates []string, maxCandidates int) ([]string, error) {
	if len(candidates) == 0 {
		return nil, errors.New("kpasswd provider returned no candidates")
	}
	if maxCandidates > 0 && len(candidates) > maxCandidates {
		return nil, errors.New("kpasswd provider exceeded candidate limit")
	}
	out := make([]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, address := range candidates {
		host, port, err := net.SplitHostPort(address)
		number, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || number == 0 || host == "" || len(host) > 254 ||
			strings.ContainsAny(host, "/\\\x00\r\n\t @") {
			return nil, errors.New("invalid kpasswd provider address")
		}
		if !seen[address] {
			seen[address] = true
			out = append(out, address)
		}
	}
	return out, nil
}

// ExchangeKPasswd sends one RFC 3244 TCP-framed kpasswd request sequentially
// across candidates until one accepts the connection and returns a framed
// reply. Unlike read-only AS/TGS exchanges, kpasswd is state-mutating and is
// never raced concurrently across controllers; failover occurs only when dialing
// fails before any request bytes are transmitted.
//
// On success it returns the raw reply payload (without the 4-byte TCP length
// prefix) and the host portion of the responding candidate so callers can pin
// post-change KDC verification to the same domain controller.
func ExchangeKPasswd(
	ctx context.Context,
	payload []byte,
	candidates []string,
	realm string,
	options Options,
) ([]byte, string, error) {
	if ctx == nil {
		return nil, "", errors.New("kpasswd exchange requires context")
	}
	if len(payload) == 0 {
		return nil, "", errEmptyPayload
	}
	if len(payload) > MaxFrame {
		return nil, "", errTCPFrameTooLarge
	}
	if len(candidates) == 0 {
		return nil, "", errors.New("kpasswd exchange requires at least one candidate")
	}
	ctx, observed := options.Hooks.StartOperation(ctx, "kpasswd_exchange")
	var finalErr error
	defer func() { observed(ObserveError(finalErr)) }()

	budgetCtx, cancel := context.WithTimeout(ctx, operationbudget.Timeout(ctx, RequestTimeout))
	defer cancel()

	var dialErrs []error
	for _, candidate := range candidates {
		if err := budgetCtx.Err(); err != nil {
			finalErr = fmt.Errorf("kpasswd exchange canceled: %w", err)
			return nil, "", finalErr
		}
		reply, host, sent, err := exchangeKPasswdOnce(budgetCtx, payload, candidate, realm, options)
		if err == nil {
			return reply, host, nil
		}
		if sent {
			finalErr = fmt.Errorf("%w on %s: %w", ErrKPasswdPostSend, candidate, err)
			return nil, "", finalErr
		}
		dialErrs = append(dialErrs, fmt.Errorf("dial kpasswd %s: %w", candidate, err))
	}
	finalErr = fmt.Errorf("all kpasswd candidates unreachable: %w", errors.Join(dialErrs...))
	return nil, "", finalErr
}

func exchangeKPasswdOnce(
	ctx context.Context,
	payload []byte,
	candidate string,
	realm string,
	options Options,
) ([]byte, string, bool, error) {
	host, _, err := net.SplitHostPort(candidate)
	if err != nil || host == "" {
		return nil, "", false, fmt.Errorf("invalid kpasswd candidate %q", candidate)
	}
	attemptCtx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()

	var peer transportconn.Peer
	started := time.Now()
	event := observe.ExchangeEvent{
		Protocol:  protocolKPasswd,
		Request:   reqTypeKPasswd,
		Server:    candidate,
		Transport: transportTCP,
	}
	attemptCtx, finish := options.Hooks.StartAttempt(attemptCtx, observe.ExchangeTrace, event)

	var reply []byte
	defer func() {
		finish(peer.Address, err == nil && len(reply) > 0, ObserveError(err))
		options.Hooks.Exchanged(ctx, event, started, ObserveError(err))
	}()

	dial := options.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: DialTimeout}).DialContext
	}
	var conn net.Conn
	conn, err = transportconn.CapturePeer(dial, &peer)(attemptCtx, transportTCP, candidate)
	if err != nil {
		return nil, "", false, err
	}
	if conn == nil {
		err = errors.New("kpasswd dialer returned nil connection")
		return nil, "", false, err
	}
	defer func() { _ = conn.Close() }()
	stop := transportconn.CloseOnCancel(attemptCtx, conn)
	defer stop()
	if deadline, ok := attemptCtx.Deadline(); ok {
		if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
			err = fmt.Errorf("set kpasswd socket deadline: %w", deadlineErr)
			return nil, "", false, err
		}
	}

	_ = realm
	if err = WriteFrame(conn, payload); err != nil {
		return nil, "", true, err
	}
	reply, err = ReadFrame(conn)
	if err != nil {
		return nil, "", true, err
	}
	return reply, host, true, nil
}
