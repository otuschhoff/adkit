package kerberos

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adkit/internal/credential"
	"github.com/otuschhoff/adkit/internal/kdc"
	"github.com/otuschhoff/adkit/internal/keytabfile"
	"github.com/otuschhoff/adkit/observe"
	"github.com/otuschhoff/adkit/syntax"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/kadmin"
	vendorkeytab "github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

const (
	// DefaultPasswordRotationInterval is the default maximum key age before
	// automatic keytab password rotation triggers (30 days, matching Active
	// Directory's default machine-account password cadence).
	DefaultPasswordRotationInterval = 30 * 24 * time.Hour

	// DefaultRotatedPasswordLength is the default length in bytes of
	// cryptographically random passwords generated during rotation.
	DefaultRotatedPasswordLength = 64

	// DefaultRetainPreviousKVNOs is the default number of previous key versions
	// retained in the keytab after rotation so in-flight service tickets
	// encrypted under the prior KVNO continue to decrypt during propagation.
	DefaultRetainPreviousKVNOs = 1

	defaultRotationFailureBackoff = 5 * time.Minute
	maxBackgroundCheckInterval    = time.Hour
	adPolicyTickNanoseconds       = 100
)

// Password rotation sentinel errors.
var (
	// ErrPasswordRotationUnsupported indicates that password rotation was
	// requested for a credential source that does not support keytab rotation
	// (such as ccache, SSPI, password, or PKINIT) or lacks a KDC provider.
	ErrPasswordRotationUnsupported = errors.New("kerberos password rotation requires a keytab source and KDC provider")

	// ErrKeytabPublish indicates that the RFC 3244 kpasswd change succeeded on
	// the domain controller, but atomically publishing the updated keytab to
	// disk failed. Operators should inspect local filesystem permissions and
	// disk space; the KDC holds the new password.
	ErrKeytabPublish = errors.New("password rotated on KDC but local keytab publish failed")
)

// PasswordPolicy is the redacted Active Directory password policy payload
// optionally returned by a kpasswd server when rejecting a password change.
type PasswordPolicy struct {
	Version    uint16
	MinLength  uint32
	History    uint32
	Properties uint32
	ExpireIn   time.Duration
	MinAge     time.Duration
}

// KPasswdError represents a structured RFC 3244 kpasswd server rejection.
// Message is sanitized and never contains password material.
type KPasswdError struct {
	Code    uint16
	Message string
	Policy  *PasswordPolicy
}

// Error returns a concise, redacted description of the kpasswd rejection.
func (e *KPasswdError) Error() string {
	if e == nil {
		return "kpasswd error"
	}
	if e.Message != "" {
		return fmt.Sprintf("kpasswd rejected password change (code %d): %s", e.Code, e.Message)
	}
	return fmt.Sprintf("kpasswd rejected password change (code %d)", e.Code)
}

// PasswordRotationOptions configures automatic and on-demand RFC 3244
// (kpasswd) password rotation for keytab-backed Kerberos principals.
//
// Construction ([New]) remains strictly I/O-free and spawns zero goroutines:
//   - When Enabled is true, rotation checks run lazily on [Credentials.Acquire],
//     allowing even short-running processes and cron jobs to rotate overdue
//     keytabs based on the keytab's latest entry timestamp (falling back to
//     file mtime when unset).
//   - When Background is also true, a managed background ticker starts on the
//     first successful keytab [Credentials.Acquire] (or immediately via
//     [Credentials.StartPasswordRotation]) so long-running daemons rotate on
//     schedule even during idle periods without Acquire calls. [Credentials.Close]
//     cancels and drains the background worker cleanly.
//   - Cross-process advisory locking (<keytab>.lock) and double-checked keytab
//     age verification ensure concurrent goroutines or multiple processes
//     sharing a keytab never double-rotate.
type PasswordRotationOptions struct {
	// Enabled turns on automatic keytab password rotation when the principal's
	// current key age reaches Interval.
	Enabled bool
	// Interval is the maximum key age before automatic rotation triggers.
	// Defaults to [DefaultPasswordRotationInterval] (30 days) when Enabled is
	// true and Interval is zero.
	Interval time.Duration
	// Background enables a managed background rotation loop for long-running
	// services/daemons. Requires Enabled.
	Background bool
	// CheckInterval controls how often the background loop checks keytab age.
	// Defaults to min(Interval/4, 1h), clamped to at least 1ms.
	CheckInterval time.Duration
	// PasswordLength sets the generated random password length within
	// [syntax.MinGeneratedPasswordLength, syntax.MaxGeneratedPasswordLength]
	// (12..128). Defaults to [DefaultRotatedPasswordLength] (64).
	PasswordLength int
	// RetainPreviousKVNOs controls how many prior KVNO generations to keep in
	// the keytab for the rotated principal(s). Zero defaults to
	// [DefaultRetainPreviousKVNOs] (1) unless DisableRetainPreviousKVNOs is true.
	RetainPreviousKVNOs int
	// DisableRetainPreviousKVNOs drops all previous KVNO entries for the
	// rotated principal(s), keeping only the newly rotated KVNO. Mutually
	// exclusive with RetainPreviousKVNOs > 0.
	DisableRetainPreviousKVNOs bool
	// AdditionalPrincipals lists extra SPNs in the same keytab (for example
	// "HTTP/app.example.com@EXAMPLE.COM") belonging to the same AD account that
	// should also receive the newly derived account keys and KVNO.
	AdditionalPrincipals []string
	// KPasswdProvider optionally overrides kpasswd (port 464) server discovery.
	// When nil, kpasswd endpoints are derived from KDCProvider hosts on port 464.
	KPasswdProvider KDCProvider
	// Strict causes automatic rotation failures during Acquire to fail Acquire
	// instead of logging/reporting and continuing with the still-valid keytab.
	// Requires Enabled. Explicit [Credentials.RotatePassword] calls always
	// return errors regardless of Strict.
	Strict bool
	// FailureBackoff bounds how long automatic rotation on Acquire backs off
	// after a transient failure so callers do not hammer port 464 on every
	// Acquire. Defaults to min(5m, Interval/2).
	FailureBackoff time.Duration
	// OnRotated is an optional callback invoked after each rotation attempt
	// (automatic or manual) with redacted, non-secret diagnostics.
	OnRotated func(RotationEvent)
	// Now optionally overrides time.Now for deterministic testing.
	Now func() time.Time
}

// RotationResult reports the non-secret outcome of a keytab rotation check or
// operation. Never contains passwords or key material.
type RotationResult struct {
	Principal     string
	Realm         string
	PreviousKVNO  uint32
	NewKVNO       uint32
	RotatedAt     time.Time
	KeyAge        time.Duration
	KPasswdServer string
	Rotated       bool
}

// RotationEvent is delivered to [PasswordRotationOptions.OnRotated] after each
// rotation attempt with redacted, non-secret metadata.
type RotationEvent struct {
	Principal     string
	Realm         string
	PreviousKVNO  uint32
	NewKVNO       uint32
	RotatedAt     time.Time
	KPasswdServer string
	Rotated       bool
	Automatic     bool
	Err           error
}

// RotationStatus is a detached, non-secret snapshot returned by
// [Credentials.RotationStatus].
type RotationStatus struct {
	Enabled       bool
	Background    bool
	Interval      time.Duration
	Principal     string
	Realm         string
	CurrentKVNO   uint32
	KeyTimestamp  time.Time
	LastRotatedAt time.Time
	LastAttemptAt time.Time
	LastError     error
	BackoffUntil  time.Time
}

// RotateKeytabOptions configures a standalone one-shot [RotateKeytab] call.
type RotateKeytabOptions struct {
	Keytab                     string
	Principal                  string
	Realm                      string
	KDCProvider                KDCProvider
	KPasswdProvider            KDCProvider
	DialContext                func(context.Context, string, string) (net.Conn, error)
	Interval                   time.Duration
	Force                      bool
	PasswordLength             int
	RetainPreviousKVNOs        int
	DisableRetainPreviousKVNOs bool
	AdditionalPrincipals       []string
	Hooks                      observe.Hooks
	Now                        func() time.Time
}

// ChangePasswordOptions configures a standalone RFC 3244 [ChangePassword] call
// authenticated with either a private Keytab or CurrentPassword.
type ChangePasswordOptions struct {
	Principal               string
	Realm                   string
	Keytab                  string
	CurrentPassword         []byte
	NewPassword             []byte
	PasswordLength          int
	ReturnGeneratedPassword bool
	KDCProvider             KDCProvider
	KPasswdProvider         KDCProvider
	DialContext             func(context.Context, string, string) (net.Conn, error)
	Hooks                   observe.Hooks
}

// ChangePasswordResult holds the non-secret outcome of [ChangePassword].
// GeneratedPassword is populated only when ReturnGeneratedPassword is true and
// NewPassword was omitted; callers own zeroing GeneratedPassword with
// clear(result.GeneratedPassword) once stored.
type ChangePasswordResult struct {
	Principal         string
	Realm             string
	KVNO              uint32
	Salt              string
	KPasswdServer     string
	Verified          bool
	GeneratedPassword []byte
}

type rotationState struct {
	mu            sync.Mutex
	opMu          sync.Mutex
	currentKVNO   uint32
	keyTimestamp  time.Time
	lastRotatedAt time.Time
	lastAttemptAt time.Time
	lastError     error
	backoffUntil  time.Time
	bgStarted     bool
}

func validatePasswordRotationOptions(options *Options, methods []Source) error {
	cfg := &options.PasswordRotation
	if err := validateRotationBounds(cfg); err != nil {
		return err
	}
	if !cfg.Enabled && (cfg.Background || cfg.Strict) {
		return errors.New("password rotation Background and Strict require Enabled")
	}
	if err := cloneAndValidateAdditionalPrincipals(cfg); err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	if !slices.Contains(methods, SourceKeytab) {
		return ErrPasswordRotationUnsupported
	}
	if options.Keytab == "" || options.KDCProvider == nil {
		return fmt.Errorf("%w: absolute Keytab path and KDCProvider are required when PasswordRotation.Enabled is true", ErrPasswordRotationUnsupported)
	}
	if cfg.Interval == 0 {
		cfg.Interval = DefaultPasswordRotationInterval
	}
	return nil
}

func validateRotationBounds(cfg *PasswordRotationOptions) error {
	if cfg.Interval < 0 || cfg.CheckInterval < 0 || cfg.PasswordLength < 0 ||
		cfg.RetainPreviousKVNOs < 0 || cfg.FailureBackoff < 0 {
		return errors.New("password rotation durations and counts must be non-negative")
	}
	if cfg.PasswordLength != 0 &&
		(cfg.PasswordLength < syntax.MinGeneratedPasswordLength || cfg.PasswordLength > syntax.MaxGeneratedPasswordLength) {
		return fmt.Errorf(
			"password rotation PasswordLength must be between %d and %d",
			syntax.MinGeneratedPasswordLength, syntax.MaxGeneratedPasswordLength,
		)
	}
	if cfg.DisableRetainPreviousKVNOs && cfg.RetainPreviousKVNOs > 0 {
		return errors.New("password rotation DisableRetainPreviousKVNOs cannot be combined with RetainPreviousKVNOs > 0")
	}
	return nil
}

func cloneAndValidateAdditionalPrincipals(cfg *PasswordRotationOptions) error {
	if len(cfg.AdditionalPrincipals) == 0 {
		return nil
	}
	cfg.AdditionalPrincipals = slices.Clone(cfg.AdditionalPrincipals)
	for _, spn := range cfg.AdditionalPrincipals {
		if strings.TrimSpace(spn) == "" {
			return errors.New("password rotation AdditionalPrincipals must not contain empty entries")
		}
	}
	return nil
}

func effectivePasswordLength(length int) int {
	if length <= 0 {
		return DefaultRotatedPasswordLength
	}
	return length
}

func effectiveRetainPreviousKVNOs(retain int, disable bool) int {
	if disable {
		return 0
	}
	if retain <= 0 {
		return DefaultRetainPreviousKVNOs
	}
	return retain
}

func effectiveFailureBackoff(interval, configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	if interval > 0 && interval/2 < defaultRotationFailureBackoff {
		return max(interval/2, time.Millisecond)
	}
	return defaultRotationFailureBackoff
}

func effectiveCheckInterval(interval, configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	if interval <= 0 {
		interval = DefaultPasswordRotationInterval
	}
	check := min(interval/4, maxBackgroundCheckInterval)
	return max(check, time.Millisecond)
}

func nowFunc(fn func() time.Time) time.Time {
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

// RotatePassword forces an immediate RFC 3244 password rotation for a
// keytab-backed [Credentials] owner, verifies the new password with the KDC,
// atomically updates the keytab on disk (preserving configured previous KVNOs),
// and refreshes the owner's credential generation on the next Acquire.
func (owner *Credentials) RotatePassword(ctx context.Context) (RotationResult, error) {
	if owner == nil {
		return RotationResult{}, errors.New("kerberos credentials owner is nil")
	}
	return owner.rotateControlled(ctx, true, false)
}

// RotatePasswordIfDue checks whether the principal's current keytab key age has
// reached PasswordRotation.Interval (or [DefaultPasswordRotationInterval] if
// unset) and, if due, acquires the cross-process lock, re-checks key age, and
// rotates the password. Returns Rotated=false without network I/O when fresh.
func (owner *Credentials) RotatePasswordIfDue(ctx context.Context) (RotationResult, error) {
	if owner == nil {
		return RotationResult{}, errors.New("kerberos credentials owner is nil")
	}
	return owner.rotateControlled(ctx, false, false)
}

// StartPasswordRotation starts the managed background password-rotation loop
// for a long-running service/daemon. It is idempotent and fails closed if the
// owner is closed, rotation is disabled, or the owner is not keytab-backed.
// The background goroutine is canceled and drained by [Credentials.Close].
func (owner *Credentials) StartPasswordRotation() error {
	if owner == nil || owner.lifecycle == nil {
		return errors.New("kerberos credentials owner is not initialized")
	}
	owner.mu.Lock()
	if owner.closed {
		owner.mu.Unlock()
		return ErrClosed
	}
	enabled := owner.options.PasswordRotation.Enabled
	hasKeytab := owner.options.Keytab != "" && owner.options.KDCProvider != nil
	selectedNonKeytab := owner.selected && owner.source != SourceKeytab
	owner.mu.Unlock()

	if !enabled {
		return errors.New("password rotation is not enabled on credentials owner")
	}
	if !hasKeytab || selectedNonKeytab {
		return ErrPasswordRotationUnsupported
	}
	owner.ensureBackgroundRotation()
	return nil
}

// RotationStatus returns detached, non-secret diagnostics for password rotation.
func (owner *Credentials) RotationStatus() RotationStatus {
	if owner == nil {
		return RotationStatus{}
	}
	owner.mu.Lock()
	cfg := owner.options.PasswordRotation
	principal := owner.options.Principal
	realm := owner.options.Realm
	if owner.username != "" && owner.realm != "" {
		principal = owner.username + "@" + owner.realm
		realm = owner.realm
	}
	owner.mu.Unlock()

	owner.rotation.mu.Lock()
	status := RotationStatus{
		Enabled:       cfg.Enabled,
		Background:    cfg.Background || owner.rotation.bgStarted,
		Interval:      cfg.Interval,
		Principal:     principal,
		Realm:         realm,
		CurrentKVNO:   owner.rotation.currentKVNO,
		KeyTimestamp:  owner.rotation.keyTimestamp,
		LastRotatedAt: owner.rotation.lastRotatedAt,
		LastAttemptAt: owner.rotation.lastAttemptAt,
		LastError:     owner.rotation.lastError,
		BackoffUntil:  owner.rotation.backoffUntil,
	}
	owner.rotation.mu.Unlock()
	return status
}

func (owner *Credentials) ensureBackgroundRotation() {
	owner.rotation.mu.Lock()
	if owner.rotation.bgStarted {
		owner.rotation.mu.Unlock()
		return
	}
	owner.mu.Lock()
	if owner.closed {
		owner.mu.Unlock()
		owner.rotation.mu.Unlock()
		return
	}
	owner.bgActive++
	owner.rotation.bgStarted = true
	owner.mu.Unlock()
	owner.rotation.mu.Unlock()

	go owner.runBackgroundRotation()
}

func (owner *Credentials) runBackgroundRotation() {
	defer func() {
		owner.mu.Lock()
		owner.bgActive--
		if owner.closed {
			close(owner.changed)
			owner.changed = make(chan struct{})
		}
		owner.mu.Unlock()
	}()

	cfg := owner.options.PasswordRotation
	checkEvery := effectiveCheckInterval(cfg.Interval, cfg.CheckInterval)
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()

	for {
		select {
		case <-owner.lifecycle.Done():
			return
		case <-ticker.C:
			if owner.lifecycle.Err() != nil {
				return
			}
			_, _ = owner.rotateControlled(owner.lifecycle, false, true)
		}
	}
}

func (owner *Credentials) maybeAutoRotateOnAcquire(ctx context.Context) error {
	cfg := owner.options.PasswordRotation
	if !cfg.Enabled {
		return nil
	}
	if cfg.Background {
		owner.ensureBackgroundRotation()
	}
	now := nowFunc(cfg.Now)
	interval := cfg.Interval
	if interval <= 0 {
		interval = DefaultPasswordRotationInterval
	}

	// Fast in-memory gate: avoid disk/lock overhead on hot-path Acquire calls
	// while the cached key timestamp is known fresh or failure backoff is active.
	owner.rotation.mu.Lock()
	keyTS := owner.rotation.keyTimestamp
	backoffUntil := owner.rotation.backoffUntil
	owner.rotation.mu.Unlock()

	if !backoffUntil.IsZero() && now.Before(backoffUntil) {
		return nil
	}
	if !keyTS.IsZero() && now.Sub(keyTS) < interval {
		return nil
	}

	_, err := owner.rotateControlled(ctx, false, true)
	if err != nil && cfg.Strict {
		return err
	}
	return nil
}

func (owner *Credentials) rotateControlled(ctx context.Context, force, automatic bool) (RotationResult, error) {
	if ctx == nil {
		return RotationResult{}, errors.New("password rotation context is nil")
	}
	var resultErr error
	ctx, observed := owner.options.Hooks.StartOperation(ctx, "password_rotation")
	defer func() { observed(kerberosObserveError(resultErr)) }()

	workCtx, finish, err := owner.begin(ctx)
	if err != nil {
		resultErr = err
		return RotationResult{}, err
	}
	defer finish()

	started := time.Now()
	defer func() {
		owner.options.Hooks.Completed(workCtx, "password_rotation", started, kerberosObserveError(resultErr))
	}()

	keytabPath, principal, realm, err := owner.rotationTarget()
	if err != nil {
		resultErr = err
		return RotationResult{}, err
	}

	// Serialize concurrent in-process rotation checks/attempts cleanly while
	// honoring caller context cancellation.
	owner.rotation.opMu.Lock()
	defer owner.rotation.opMu.Unlock()

	cfg := owner.options.PasswordRotation
	interval := cfg.Interval
	if interval <= 0 {
		interval = DefaultPasswordRotationInterval
	}
	now := nowFunc(cfg.Now)

	res, err := RotateKeytab(workCtx, RotateKeytabOptions{
		Keytab:                     keytabPath,
		Principal:                  principal,
		Realm:                      realm,
		KDCProvider:                owner.options.KDCProvider,
		KPasswdProvider:            cfg.KPasswdProvider,
		DialContext:                owner.options.DialContext,
		Interval:                   interval,
		Force:                      force,
		PasswordLength:             cfg.PasswordLength,
		RetainPreviousKVNOs:        cfg.RetainPreviousKVNOs,
		DisableRetainPreviousKVNOs: cfg.DisableRetainPreviousKVNOs,
		AdditionalPrincipals:       cfg.AdditionalPrincipals,
		Hooks:                      owner.options.Hooks,
		Now:                        cfg.Now,
	})
	resultErr = err
	owner.recordRotationOutcome(now, interval, cfg, res, err, automatic)
	if err == nil && res.Rotated {
		// Retire any cached client bound to the pre-rotation keytab digest so
		// the next Acquire immediately loads the rotated keytab generation.
		owner.invalidate()
	}
	return res, err
}

func (owner *Credentials) rotationTarget() (string, string, string, error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return "", "", "", ErrClosed
	}
	if owner.selected && owner.source != SourceKeytab {
		return "", "", "", ErrPasswordRotationUnsupported
	}
	path := owner.path
	if path == "" {
		path = owner.options.Keytab
	}
	if path == "" || owner.options.KDCProvider == nil {
		return "", "", "", ErrPasswordRotationUnsupported
	}
	principal := owner.options.Principal
	realm := owner.options.Realm
	if owner.username != "" && owner.realm != "" {
		principal = owner.username + "@" + owner.realm
		realm = owner.realm
	}
	return path, principal, realm, nil
}

func (owner *Credentials) recordRotationOutcome(
	now time.Time,
	interval time.Duration,
	cfg PasswordRotationOptions,
	res RotationResult,
	err error,
	automatic bool,
) {
	owner.rotation.mu.Lock()
	owner.updateRotationStateLocked(now, interval, cfg, res, err, automatic)
	owner.rotation.mu.Unlock()

	if cfg.OnRotated != nil && (res.Rotated || err != nil) {
		cfg.OnRotated(RotationEvent{
			Principal:     res.Principal,
			Realm:         res.Realm,
			PreviousKVNO:  res.PreviousKVNO,
			NewKVNO:       res.NewKVNO,
			RotatedAt:     res.RotatedAt,
			KPasswdServer: res.KPasswdServer,
			Rotated:       res.Rotated,
			Automatic:     automatic,
			Err:           err,
		})
	}
}

func (owner *Credentials) updateRotationStateLocked(
	now time.Time,
	interval time.Duration,
	cfg PasswordRotationOptions,
	res RotationResult,
	err error,
	automatic bool,
) {
	owner.rotation.lastAttemptAt = now
	if err != nil {
		owner.rotation.lastError = err
		if automatic {
			owner.rotation.backoffUntil = now.Add(effectiveFailureBackoff(interval, cfg.FailureBackoff))
		}
		return
	}
	owner.rotation.lastError = nil
	owner.rotation.backoffUntil = time.Time{}
	if res.NewKVNO > 0 {
		owner.rotation.currentKVNO = res.NewKVNO
	}
	if res.Rotated {
		owner.rotation.lastRotatedAt = res.RotatedAt
		owner.rotation.keyTimestamp = res.RotatedAt
		return
	}
	if !res.RotatedAt.IsZero() {
		owner.rotation.keyTimestamp = res.RotatedAt
	}
}

// RotateKeytab performs a standalone, cross-process-locked RFC 3244 password
// rotation for a keytab-backed principal:
//  1. Acquires an exclusive advisory lock (<keytab>.lock) to prevent concurrent
//     rotations across goroutines or processes (such as overlapping cron jobs).
//  2. Loads the private keytab, resolves the account principal/realm, and
//     inspects its latest usable AES key timestamp (falling back to file mtime
//     when entry timestamps are unset).
//  3. When Force is false and Interval > 0 and key age < Interval, returns
//     Rotated=false without performing any network I/O.
//  4. Generates a cryptographically random password, changes it via RFC 3244
//     kpasswd (with strict AP-REP mutual authentication), verifies the new
//     password via KDC AS-REQ pinned to the same DC to capture authoritative
//     PA-ETYPE-INFO2 salt and KVNO, derives AES256/AES128 keys, merges them
//     into the keytab (retaining configured previous KVNOs and preserving
//     unrelated principals), and atomically replaces the keytab on disk.
func RotateKeytab(ctx context.Context, opts RotateKeytabOptions) (RotationResult, error) {
	if err := validateRotateKeytabOptions(ctx, opts); err != nil {
		return RotationResult{}, err
	}
	unlock, err := keytabfile.AcquireLock(ctx, opts.Keytab)
	if err != nil {
		return RotationResult{}, fmt.Errorf("acquire keytab rotation lock: %w", err)
	}
	defer func() { _ = unlock() }()

	kt, err := keytabfile.Load(opts.Keytab)
	if err != nil {
		return RotationResult{}, fmt.Errorf("load keytab for rotation: %w", err)
	}
	defer keytabfile.Erase(kt)

	username, realm, components, err := resolveRotationPrincipal(kt, opts.Principal, opts.Realm)
	if err != nil {
		return RotationResult{}, err
	}
	fullPrincipal := username + "@" + realm
	status := keytabfile.KeyStatus(kt, realm, components)
	if !status.Found {
		return RotationResult{}, fmt.Errorf("principal %q has no usable AES keys in keytab", fullPrincipal)
	}

	now := nowFunc(opts.Now)
	keyTS := effectiveKeyTimestamp(status.Timestamp, opts.Keytab)
	age := time.Duration(0)
	if !keyTS.IsZero() && now.After(keyTS) {
		age = now.Sub(keyTS)
	}

	if !opts.Force && opts.Interval > 0 && !keyTS.IsZero() && age < opts.Interval {
		return RotationResult{
			Principal:    fullPrincipal,
			Realm:        realm,
			PreviousKVNO: status.KVNO,
			NewKVNO:      status.KVNO,
			RotatedAt:    keyTS,
			KeyAge:       age,
			Rotated:      false,
		}, nil
	}

	targets, err := buildRotationTargets(components, realm, opts.AdditionalPrincipals)
	if err != nil {
		return RotationResult{}, err
	}

	newPassword, err := syntax.GeneratePassword(effectivePasswordLength(opts.PasswordLength))
	if err != nil {
		return RotationResult{}, fmt.Errorf("generate rotated password: %w", err)
	}
	defer clear(newPassword)

	changeRes, err := executePasswordChange(ctx, passwordChangeExec{
		username:        username,
		realm:           realm,
		keytab:          kt,
		newPassword:     newPassword,
		kdcProvider:     opts.KDCProvider,
		kpasswdProvider: opts.KPasswdProvider,
		dialContext:     opts.DialContext,
		hooks:           opts.Hooks,
	})
	if err != nil {
		return RotationResult{}, err
	}
	defer credential.ErasePasswordChangeResult(&changeRes)

	newKVNO := changeRes.KVNO
	if newKVNO == 0 {
		newKVNO = status.KVNO + 1
		if newKVNO == 0 {
			newKVNO = 1
		}
	}

	retain := effectiveRetainPreviousKVNOs(opts.RetainPreviousKVNOs, opts.DisableRetainPreviousKVNOs)
	merged, err := keytabfile.MergeRotatedKeys(kt, realm, targets, newKVNO, changeRes.Keys, now, retain)
	if err != nil {
		return RotationResult{}, fmt.Errorf("%w: %w", ErrKeytabPublish, err)
	}
	defer keytabfile.Erase(merged)

	if err := keytabfile.WriteAtomic(opts.Keytab, merged); err != nil {
		return RotationResult{}, fmt.Errorf("%w: %w", ErrKeytabPublish, err)
	}

	rotatedAt := now.UTC().Truncate(time.Second)
	return RotationResult{
		Principal:     fullPrincipal,
		Realm:         realm,
		PreviousKVNO:  status.KVNO,
		NewKVNO:       newKVNO,
		RotatedAt:     rotatedAt,
		KeyAge:        0,
		KPasswdServer: changeRes.KPasswdServer,
		Rotated:       true,
	}, nil
}

// ChangePassword performs a standalone RFC 3244 self-service password change
// for a Kerberos principal using either a private keytab or its current
// password, followed by KDC AS-REQ verification. When opts.NewPassword is
// empty, a cryptographically random password is generated via
// [syntax.GeneratePassword].
func ChangePassword(ctx context.Context, opts ChangePasswordOptions) (ChangePasswordResult, error) {
	if err := validateChangePasswordOptions(ctx, opts); err != nil {
		return ChangePasswordResult{}, err
	}
	kt, username, realm, err := resolveChangePasswordSource(opts)
	if err != nil {
		return ChangePasswordResult{}, err
	}
	defer keytabfile.Erase(kt)

	newPW, generated, err := prepareReplacementPassword(opts.NewPassword, opts.PasswordLength)
	if err != nil {
		return ChangePasswordResult{}, err
	}
	returnGenerated := generated && opts.ReturnGeneratedPassword
	defer func() {
		if !returnGenerated {
			clear(newPW)
		}
	}()

	res, err := executePasswordChange(ctx, passwordChangeExec{
		username:        username,
		realm:           realm,
		keytab:          kt,
		currentPassword: opts.CurrentPassword,
		newPassword:     newPW,
		kdcProvider:     opts.KDCProvider,
		kpasswdProvider: opts.KPasswdProvider,
		dialContext:     opts.DialContext,
		hooks:           opts.Hooks,
	})
	if err != nil {
		clear(newPW)
		return ChangePasswordResult{}, err
	}
	defer credential.ErasePasswordChangeResult(&res)

	out := ChangePasswordResult{
		Principal:     username + "@" + realm,
		Realm:         realm,
		KVNO:          res.KVNO,
		Salt:          res.Salt,
		KPasswdServer: res.KPasswdServer,
		Verified:      res.Verified,
	}
	if returnGenerated {
		out.GeneratedPassword = newPW
	}
	return out, nil
}

func validateChangePasswordOptions(ctx context.Context, opts ChangePasswordOptions) error {
	if ctx == nil {
		return errors.New("change password requires a non-nil context")
	}
	if opts.KDCProvider == nil {
		return errors.New("change password requires a KDCProvider")
	}
	hasKT := strings.TrimSpace(opts.Keytab) != ""
	hasPW := len(opts.CurrentPassword) > 0
	if hasKT == hasPW {
		return errors.New("change password requires exactly one of Keytab or CurrentPassword")
	}
	if opts.PasswordLength != 0 &&
		(opts.PasswordLength < syntax.MinGeneratedPasswordLength || opts.PasswordLength > syntax.MaxGeneratedPasswordLength) {
		return fmt.Errorf(
			"PasswordLength must be between %d and %d",
			syntax.MinGeneratedPasswordLength, syntax.MaxGeneratedPasswordLength,
		)
	}
	return nil
}

func resolveChangePasswordSource(opts ChangePasswordOptions) (*vendorkeytab.Keytab, string, string, error) {
	if strings.TrimSpace(opts.Keytab) != "" {
		if !filepath.IsAbs(opts.Keytab) {
			return nil, "", "", errors.New("change password requires an absolute keytab path")
		}
		kt, err := keytabfile.Load(opts.Keytab)
		if err != nil {
			return nil, "", "", fmt.Errorf("load keytab for password change: %w", err)
		}
		username, realm, _, err := resolveRotationPrincipal(kt, opts.Principal, opts.Realm)
		if err != nil {
			keytabfile.Erase(kt)
			return nil, "", "", err
		}
		return kt, username, realm, nil
	}
	username, realm, err := normalizeIdentity(opts.Principal, opts.Realm)
	if err != nil {
		return nil, "", "", err
	}
	if username == "" || realm == "" {
		return nil, "", "", errors.New("password-authenticated change requires explicit Principal and Realm")
	}
	return nil, username, realm, nil
}

func prepareReplacementPassword(explicit []byte, length int) ([]byte, bool, error) {
	if len(explicit) > 0 {
		return slices.Clone(explicit), false, nil
	}
	generated, err := syntax.GeneratePassword(effectivePasswordLength(length))
	if err != nil {
		return nil, false, fmt.Errorf("generate replacement password: %w", err)
	}
	return generated, true, nil
}

func validateRotateKeytabOptions(ctx context.Context, opts RotateKeytabOptions) error {
	if ctx == nil {
		return errors.New("rotate keytab requires a non-nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start keytab rotation: %w", err)
	}
	if strings.TrimSpace(opts.Keytab) == "" || !filepath.IsAbs(opts.Keytab) {
		return errors.New("rotate keytab requires an absolute Keytab path")
	}
	if opts.KDCProvider == nil {
		return fmt.Errorf("%w: KDCProvider is required", ErrPasswordRotationUnsupported)
	}
	if opts.Interval < 0 || opts.RetainPreviousKVNOs < 0 || opts.PasswordLength < 0 {
		return errors.New("rotate keytab options must not be negative")
	}
	if opts.DisableRetainPreviousKVNOs && opts.RetainPreviousKVNOs > 0 {
		return errors.New("DisableRetainPreviousKVNOs cannot be combined with RetainPreviousKVNOs > 0")
	}
	if opts.PasswordLength != 0 &&
		(opts.PasswordLength < syntax.MinGeneratedPasswordLength || opts.PasswordLength > syntax.MaxGeneratedPasswordLength) {
		return fmt.Errorf(
			"PasswordLength must be between %d and %d",
			syntax.MinGeneratedPasswordLength, syntax.MaxGeneratedPasswordLength,
		)
	}
	return nil
}

func resolveRotationPrincipal(kt *vendorkeytab.Keytab, explicit, realm string) (string, string, []string, error) {
	entries := keytabfile.Metadata(kt)
	if strings.TrimSpace(explicit) != "" {
		user, normRealm, err := normalizeIdentity(explicit, realm)
		if err != nil {
			return "", "", nil, err
		}
		if user == "" || normRealm == "" {
			return "", "", nil, errors.New("rotation requires a principal and realm")
		}
		comps, err := keytabfile.ParsePrincipal(user+"@"+normRealm, normRealm)
		if err != nil {
			return "", "", nil, fmt.Errorf("parse rotation principal: %w", err)
		}
		return user, normRealm, comps, nil
	}
	sel, err := keytabfile.SelectAccountPrincipal(entries, "", realm)
	if err != nil {
		return "", "", nil, fmt.Errorf("select account principal for rotation: %w", err)
	}
	user, normRealm, err := normalizeIdentity(sel.Principal, realm)
	if err != nil {
		return "", "", nil, err
	}
	comps, err := keytabfile.ParsePrincipal(user+"@"+normRealm, normRealm)
	if err != nil {
		return "", "", nil, fmt.Errorf("parse selected rotation principal: %w", err)
	}
	return user, normRealm, comps, nil
}

func buildRotationTargets(primary []string, realm string, additional []string) ([][]string, error) {
	targets := make([][]string, 0, 1+len(additional))
	targets = append(targets, slices.Clone(primary))
	for _, raw := range additional {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, errors.New("AdditionalPrincipals must not contain empty entries")
		}
		candidate := trimmed
		if !strings.Contains(candidate, "@") {
			candidate = candidate + "@" + realm
		}
		comps, err := keytabfile.ParsePrincipal(candidate, realm)
		if err != nil {
			return nil, fmt.Errorf("invalid additional principal %q: %w", raw, err)
		}
		targets = append(targets, comps)
	}
	return targets, nil
}

func effectiveKeyTimestamp(entryTS time.Time, path string) time.Time {
	if !entryTS.IsZero() && entryTS.Unix() > 0 {
		return entryTS.UTC()
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime().UTC()
}

type passwordChangeExec struct {
	username        string
	realm           string
	keytab          *vendorkeytab.Keytab
	currentPassword []byte
	newPassword     []byte
	kdcProvider     KDCProvider
	kpasswdProvider KDCProvider
	dialContext     func(context.Context, string, string) (net.Conn, error)
	hooks           observe.Hooks
}

func executePasswordChange(ctx context.Context, exec passwordChangeExec) (credential.PasswordChangeResult, error) {
	cfg := krbconfig.New()
	credential.Configure(cfg)
	cfg.LibDefaults.DefaultRealm = exec.realm
	cfg.Realms = []krbconfig.Realm{{Realm: exec.realm, KDC: []string{credential.ContextKDCURL}}}

	transport := &rotationTransport{
		kdcProvider: exec.kdcProvider,
		dialContext: exec.dialContext,
		hooks:       exec.hooks,
	}

	kpasswdSend := func(sendCtx context.Context, payload []byte) ([]byte, string, error) {
		cands, err := resolveKPasswdCandidates(sendCtx, exec.realm, exec.kdcProvider, exec.kpasswdProvider)
		if err != nil {
			return nil, "", err
		}
		kdcOpts := buildKDCOptions(exec.kdcProvider, exec.dialContext, exec.hooks)
		return kdc.ExchangeKPasswd(sendCtx, payload, cands, exec.realm, kdcOpts)
	}

	res, err := credential.ChangePassword(ctx, credential.PasswordChangeRequest{
		Username:      exec.username,
		Realm:         exec.realm,
		Keytab:        exec.keytab,
		Password:      exec.currentPassword,
		NewPassword:   exec.newPassword,
		Config:        cfg,
		Transport:     transport,
		SendKPasswd:   kpasswdSend,
		PinVerifyHost: transport.PinHost,
	})
	if err != nil {
		return credential.PasswordChangeResult{}, wrapPublicKPasswdError(err)
	}
	return res, nil
}

func resolveKPasswdCandidates(
	ctx context.Context,
	realm string,
	kdcProvider, kpasswdProvider KDCProvider,
) ([]string, error) {
	if kpasswdProvider != nil {
		raw, err := kpasswdProvider.KDCs(ctx, realm)
		if err != nil {
			return nil, fmt.Errorf("resolve kpasswd candidates: %w", err)
		}
		validated, err := kdc.ValidateKPasswdCandidates(raw, MaxKDCs)
		if err != nil {
			return nil, fmt.Errorf("validate kpasswd candidates: %w", err)
		}
		return validated, nil
	}
	rawKDCs, err := kdcProvider.KDCs(ctx, realm)
	if err != nil {
		return nil, fmt.Errorf("resolve KDC candidates for kpasswd: %w", err)
	}
	if len(rawKDCs) > MaxKDCs {
		return nil, ErrCapacity
	}
	derived, err := kdc.DeriveKPasswdCandidates(rawKDCs)
	if err != nil {
		return nil, fmt.Errorf("derive kpasswd candidates: %w", err)
	}
	return derived, nil
}

func buildKDCOptions(
	provider KDCProvider,
	dialContext func(context.Context, string, string) (net.Conn, error),
	hooks observe.Hooks,
) kdc.Options {
	options := kdc.Options{
		DialContext: dialContext,
		Hooks:       hooks,
		Classify: func(err error) (error, bool) {
			var reply messages.KRBError
			return err, errors.As(err, &reply) && reply.ErrorCode == errorcode.KDC_ERR_SVC_UNAVAILABLE
		},
	}
	if options.DialContext == nil {
		if dialer, ok := provider.(interface {
			DialContext(context.Context, string, string) (net.Conn, error)
		}); ok {
			options.DialContext = dialer.DialContext
		}
	}
	if health, ok := provider.(interface {
		BeginAttempt(string, string) (func(error), bool)
	}); ok {
		options.BeginAttempt = health.BeginAttempt
	}
	return options
}

type rotationTransport struct {
	mu          sync.RWMutex
	ctx         context.Context
	pinnedHost  string
	kdcProvider KDCProvider
	dialContext func(context.Context, string, string) (net.Conn, error)
	hooks       observe.Hooks
}

func (t *rotationTransport) SetContext(ctx context.Context) {
	t.mu.Lock()
	t.ctx = ctx
	t.mu.Unlock()
}

func (t *rotationTransport) ClearContext() {
	t.mu.Lock()
	t.ctx = nil
	t.mu.Unlock()
}

func (t *rotationTransport) PinHost(host string) {
	t.mu.Lock()
	t.pinnedHost = host
	t.mu.Unlock()
}

func (t *rotationTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	t.mu.RLock()
	ctx := t.ctx
	pinned := t.pinnedHost
	t.mu.RUnlock()
	if ctx == nil {
		_ = request.Body.Close()
		return nil, errors.New("kerberos rotation transport requires an active context")
	}
	options := buildKDCOptions(t.kdcProvider, t.dialContext, t.hooks)
	resp, err := kdc.ProxyRoundTrip(ctx, request, func(candCtx context.Context, realm string) ([]string, error) {
		return t.candidates(candCtx, realm, pinned)
	}, options)
	if err != nil {
		return nil, fmt.Errorf("exchange KDC rotation request: %w", err)
	}
	return resp, nil
}

func (t *rotationTransport) candidates(ctx context.Context, realm, pinnedHost string) ([]string, error) {
	raw, err := t.kdcProvider.KDCs(ctx, realm)
	if err != nil {
		return nil, fmt.Errorf("resolve KDC candidates: %w", err)
	}
	validated, err := kdc.ValidateKPasswdCandidates(raw, MaxKDCs)
	if err != nil {
		return nil, fmt.Errorf("validate rotation KDC candidates: %w", err)
	}
	if pinnedHost == "" {
		return validated, nil
	}
	// Prefer the exact DC host that accepted the kpasswd mutation so post-change
	// verification avoids AD replication lag. Keep matching host:port from the
	// provider if present (preserving custom ports in tests), else host:88.
	for _, addr := range validated {
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr == nil && strings.EqualFold(host, pinnedHost) {
			return []string{addr}, nil
		}
	}
	return []string{net.JoinHostPort(pinnedHost, "88")}, nil
}

func wrapPublicKPasswdError(err error) error {
	var inner *credential.KPasswdError
	if !errors.As(err, &inner) {
		return err
	}
	pub := &KPasswdError{
		Code:    inner.Code,
		Message: inner.Message,
		Policy:  convertPasswordPolicy(inner.Policy),
	}
	return errors.Join(pub, err)
}

func convertPasswordPolicy(src *kadmin.PasswordPolicy) *PasswordPolicy {
	if src == nil {
		return nil
	}
	return &PasswordPolicy{
		Version:    src.Version,
		MinLength:  src.MinLength,
		History:    src.History,
		Properties: src.Properties,
		ExpireIn:   ticksToDuration(src.ExpireIn),
		MinAge:     ticksToDuration(src.MinAge),
	}
}

func ticksToDuration(ticks uint64) time.Duration {
	const maxTicks = uint64(math.MaxInt64) / adPolicyTickNanoseconds
	if ticks >= maxTicks {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(ticks*adPolicyTickNanoseconds) * time.Nanosecond // #nosec G115 -- Bounded strictly below math.MaxInt64 above.
}
