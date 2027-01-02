// Package adcli provides opt-in, flag-library-agnostic CLI configuration
// builders for Active Directory credentials, composed [adclient.ADOptions],
// and actionable DNS failure summaries.
package adcli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/adkit/kerberos"
	"github.com/otuschhoff/adkit/kerberos/keytab"
	"github.com/otuschhoff/adkit/syntax"
)

const (
	sourceAuto          = "auto"
	sourceKeytab        = "keytab"
	sourcePKINIT        = "pkinit"
	sourceCCache        = "ccache"
	sourceSSPI          = "sspi"
	sourcePassword      = "password"
	maxFallbackAttempts = 4
)

// CredentialConfig holds plain CLI-supplied Kerberos credential settings.
// Source accepts ""/"auto", "keytab", "pkinit", "ccache", "sspi", or "password".
type CredentialConfig struct {
	Source               string
	Keytab               string
	CCache               string
	PKINITCert           string
	PKINITKey            string
	PKINITCA             string
	Password             string
	Principal            string
	Realm                string
	AllowFallback        bool
	InferKeytabPrincipal bool
	// AutoRotatePassword enables automatic RFC 3244 keytab password rotation
	// when the keytab's latest key age reaches PasswordRotationInterval
	// (defaulting to [kerberos.DefaultPasswordRotationInterval] / 30 days).
	AutoRotatePassword bool
	// PasswordRotationInterval sets the maximum key age before automatic
	// rotation triggers. Requires AutoRotatePassword.
	PasswordRotationInterval time.Duration
	// PasswordRotationBackground enables a managed background rotation ticker
	// for long-running services/daemons. Requires AutoRotatePassword.
	PasswordRotationBackground bool
	// PasswordRotationStrict fails Acquire if automatic rotation fails instead
	// of continuing with the still-valid keytab. Requires AutoRotatePassword.
	PasswordRotationStrict bool
	// PasswordRotationLength optionally sets the generated random password
	// length (12..128; 0 defaults to [kerberos.DefaultRotatedPasswordLength]).
	PasswordRotationLength int
	// PasswordRotationRetainKVNOs optionally sets how many previous KVNO
	// generations to keep in the keytab (0 defaults to 1 unless
	// PasswordRotationDropPreviousKVNOs is true).
	PasswordRotationRetainKVNOs int
	// PasswordRotationDropPreviousKVNOs prunes all prior KVNOs after rotation.
	PasswordRotationDropPreviousKVNOs bool
	// PasswordRotationSPNs lists additional SPNs in the same keytab belonging
	// to the same AD account that should also receive rotated keys.
	PasswordRotationSPNs []string
}

// ResolveEnvKeytab returns the first non-empty Kerberos client keytab path
// configured in KRB5_CLIENT_KTNAME or KRB5_KTNAME (trimmed), or "" if neither
// is set. It is opt-in and performs no filesystem I/O.
func ResolveEnvKeytab() string {
	for _, key := range []string{"KRB5_CLIENT_KTNAME", "KRB5_KTNAME"} {
		if val := strings.TrimSpace(os.Getenv(key)); val != "" {
			return val
		}
	}
	return ""
}

// Validate enforces mutual-exclusivity and paired-flag rules for c.
func (c CredentialConfig) Validate() error {
	src, err := normalizedSource(c.Source)
	if err != nil {
		return err
	}
	hasKeytab := strings.TrimSpace(c.Keytab) != ""
	hasCert := strings.TrimSpace(c.PKINITCert) != ""
	hasKey := strings.TrimSpace(c.PKINITKey) != ""
	hasPKINITCA := strings.TrimSpace(c.PKINITCA) != ""
	hasCCache := strings.TrimSpace(c.CCache) != ""
	hasPassword := c.Password != ""

	if hasCert != hasKey {
		return errors.New("PKINIT requires both PKINITCert and PKINITKey")
	}
	hasPKINIT := hasCert && hasKey
	if hasPKINITCA && !hasPKINIT {
		return errors.New("PKINITCA requires both PKINITCert and PKINITKey")
	}
	if err := validateSourceFlags(src, hasKeytab, hasPKINIT, hasCCache, hasPassword, c.AllowFallback); err != nil {
		return err
	}
	return c.validateRotationFlags(src, hasKeytab)
}

func (c CredentialConfig) validateRotationFlags(src string, hasKeytab bool) error {
	if c.PasswordRotationInterval < 0 || c.PasswordRotationLength < 0 || c.PasswordRotationRetainKVNOs < 0 {
		return errors.New("password rotation interval, length, and retained KVNO count must be non-negative")
	}
	if c.PasswordRotationDropPreviousKVNOs && c.PasswordRotationRetainKVNOs > 0 {
		return errors.New("PasswordRotationDropPreviousKVNOs cannot be combined with PasswordRotationRetainKVNOs > 0")
	}
	if c.PasswordRotationLength != 0 &&
		(c.PasswordRotationLength < syntax.MinGeneratedPasswordLength || c.PasswordRotationLength > syntax.MaxGeneratedPasswordLength) {
		return fmt.Errorf(
			"PasswordRotationLength must be between %d and %d",
			syntax.MinGeneratedPasswordLength, syntax.MaxGeneratedPasswordLength,
		)
	}
	if !c.AutoRotatePassword {
		if c.PasswordRotationInterval > 0 || c.PasswordRotationBackground || c.PasswordRotationStrict {
			return errors.New("PasswordRotationInterval, PasswordRotationBackground, and PasswordRotationStrict require AutoRotatePassword")
		}
		return nil
	}
	if src != sourceAuto && src != sourceKeytab {
		return fmt.Errorf("AutoRotatePassword is only supported with keytab credentials (source %q is unsupported)", src)
	}
	if !hasKeytab {
		return errors.New("AutoRotatePassword requires a Keytab path")
	}
	return nil
}

func (c CredentialConfig) buildRotationOptions() kerberos.PasswordRotationOptions {
	return kerberos.PasswordRotationOptions{
		Enabled:                    c.AutoRotatePassword,
		Interval:                   c.PasswordRotationInterval,
		Background:                 c.PasswordRotationBackground,
		Strict:                     c.PasswordRotationStrict,
		PasswordLength:             c.PasswordRotationLength,
		RetainPreviousKVNOs:        c.PasswordRotationRetainKVNOs,
		DisableRetainPreviousKVNOs: c.PasswordRotationDropPreviousKVNOs,
		AdditionalPrincipals:       slices.Clone(c.PasswordRotationSPNs),
	}
}

func validateSourceFlags(src string, hasKeytab, hasPKINIT, hasCCache, hasPassword, allowFallback bool) error {
	switch src {
	case sourceKeytab:
		return validateExclusiveSource(hasKeytab, hasPKINIT || hasCCache || hasPassword,
			"credential source \"keytab\" requires Keytab path",
			"credential source \"keytab\" cannot be combined with PKINIT, CCache, or Password flags")
	case sourcePKINIT:
		return validateExclusiveSource(hasPKINIT, hasKeytab || hasCCache || hasPassword,
			"credential source \"pkinit\" requires PKINITCert and PKINITKey",
			"credential source \"pkinit\" cannot be combined with Keytab, CCache, or Password flags")
	case sourceCCache:
		if hasKeytab || hasPKINIT || hasPassword {
			return errors.New("credential source \"ccache\" cannot be combined with Keytab, PKINIT, or Password flags")
		}
	case sourceSSPI:
		if hasKeytab || hasPKINIT || hasCCache || hasPassword {
			return errors.New("credential source \"sspi\" cannot be combined with Keytab, PKINIT, CCache, or Password flags")
		}
	case sourcePassword:
		return validateExclusiveSource(hasPassword, hasKeytab || hasPKINIT || hasCCache,
			"credential source \"password\" requires Password",
			"credential source \"password\" cannot be combined with Keytab, PKINIT, or CCache flags")
	case sourceAuto:
		if countTrue(hasKeytab, hasPKINIT, hasCCache, hasPassword) > 1 && !allowFallback {
			return errors.New("multiple credential backends configured; set Source explicitly or enable AllowFallback")
		}
	}
	return nil
}

func validateExclusiveSource(required, hasConflict bool, missingMsg, conflictMsg string) error {
	if !required {
		return errors.New(missingMsg)
	}
	if hasConflict {
		return errors.New(conflictMsg)
	}
	return nil
}

// Build validates c and builds [kerberos.Options] for the selected backend.
// In "auto" mode, precedence is keytab -> pkinit -> explicit ccache -> Windows
// SSPI / non-Windows default FILE ccache.
func (c CredentialConfig) Build() (kerberos.Options, error) {
	return c.buildForGOOS(runtime.GOOS)
}

func (c CredentialConfig) buildForGOOS(goos string) (kerberos.Options, error) {
	if err := c.Validate(); err != nil {
		return kerberos.Options{}, err
	}
	src, err := normalizedSource(c.Source)
	if err != nil {
		return kerberos.Options{}, err
	}
	selected := c.selectBackend(src, goos)
	realm := strings.ToUpper(strings.TrimSpace(c.Realm))
	principal, err := qualifyPrincipal(c.Principal, realm)
	if err != nil {
		return kerberos.Options{}, fmt.Errorf("normalize principal: %w", err)
	}

	opts := kerberos.Options{
		Realm:     realm,
		Principal: principal,
	}
	switch selected {
	case sourceKeytab:
		if c.InferKeytabPrincipal {
			acct, ktErr := keytab.InspectAndSelectAccount(c.Keytab, c.Principal, realm)
			if ktErr != nil {
				return kerberos.Options{}, fmt.Errorf("select keytab account principal: %w", ktErr)
			}
			opts.Source = kerberos.SourceKeytab
			opts.Keytab = acct.Path
			opts.Principal = acct.Principal
			opts.Realm = acct.Realm
			opts.PasswordRotation = c.buildRotationOptions()
			return opts, nil
		}
		absKeytab, absErr := keytab.ResolvePath(c.Keytab)
		if absErr != nil {
			return kerberos.Options{}, fmt.Errorf("resolve keytab path: %w", absErr)
		}
		opts.Source = kerberos.SourceKeytab
		opts.Keytab = absKeytab
		opts.PasswordRotation = c.buildRotationOptions()
	case sourcePKINIT:
		opts.Source = kerberos.SourcePKINIT
		if pkErr := kerberos.ConfigurePKINIT(&opts, c.PKINITCert, c.PKINITKey, c.PKINITCA); pkErr != nil {
			return kerberos.Options{}, fmt.Errorf("configure PKINIT credentials: %w", pkErr)
		}
	case sourceCCache:
		ccachePath, ccErr := kerberos.ResolveFileCCacheFlag(strings.TrimSpace(c.CCache))
		if ccErr != nil {
			return kerberos.Options{}, fmt.Errorf("resolve FILE ccache: %w", ccErr)
		}
		opts.Source = kerberos.SourceCCache
		opts.CCache = ccachePath
	case sourceSSPI:
		opts.Source = kerberos.SourceSSPI
	case sourcePassword:
		if opts.Principal == "" {
			return kerberos.Options{}, errors.New("credential source \"password\" requires Principal")
		}
		opts.Source = kerberos.SourcePassword
		opts.Password = c.Password
	default:
		return kerberos.Options{}, fmt.Errorf("unsupported credential source %q", selected)
	}
	return opts, nil
}

// FallbackAttempts returns an ordered, isolated list of single-backend
// [CredentialConfig] attempts with unrelated backend fields cleared on each
// entry. In "auto" mode, the order is keytab (if configured), pkinit (if
// configured), ccache, and sspi (on Windows). When Source selects a specific
// backend, only that isolated backend is returned. Callers should call
// [CredentialConfig.Validate] first; an invalid Source returns nil.
func (c CredentialConfig) FallbackAttempts() []CredentialConfig {
	return c.fallbackAttemptsForGOOS(runtime.GOOS)
}

func (c CredentialConfig) fallbackAttemptsForGOOS(goos string) []CredentialConfig {
	src, err := normalizedSource(c.Source)
	if err != nil {
		return nil
	}
	base := CredentialConfig{
		Principal: strings.TrimSpace(c.Principal),
		Realm:     strings.TrimSpace(c.Realm),
	}
	if src != sourceAuto {
		return []CredentialConfig{c.isolatedAttempt(base, src)}
	}
	attempts := make([]CredentialConfig, 0, maxFallbackAttempts)
	if strings.TrimSpace(c.Keytab) != "" {
		attempts = append(attempts, c.isolatedAttempt(base, sourceKeytab))
	}
	if strings.TrimSpace(c.PKINITCert) != "" && strings.TrimSpace(c.PKINITKey) != "" {
		attempts = append(attempts, c.isolatedAttempt(base, sourcePKINIT))
	}
	attempts = append(attempts, c.isolatedAttempt(base, sourceCCache))
	if goos == "windows" {
		attempts = append(attempts, c.isolatedAttempt(base, sourceSSPI))
	}
	if c.Password != "" {
		attempts = append(attempts, c.isolatedAttempt(base, sourcePassword))
	}
	return attempts
}

func (c CredentialConfig) isolatedAttempt(base CredentialConfig, src string) CredentialConfig {
	attempt := base
	attempt.Source = src
	switch src {
	case sourceKeytab:
		attempt.Keytab = strings.TrimSpace(c.Keytab)
		attempt.AutoRotatePassword = c.AutoRotatePassword
		attempt.PasswordRotationInterval = c.PasswordRotationInterval
		attempt.PasswordRotationBackground = c.PasswordRotationBackground
		attempt.PasswordRotationStrict = c.PasswordRotationStrict
		attempt.PasswordRotationLength = c.PasswordRotationLength
		attempt.PasswordRotationRetainKVNOs = c.PasswordRotationRetainKVNOs
		attempt.PasswordRotationDropPreviousKVNOs = c.PasswordRotationDropPreviousKVNOs
		attempt.PasswordRotationSPNs = slices.Clone(c.PasswordRotationSPNs)
	case sourcePKINIT:
		attempt.PKINITCert = strings.TrimSpace(c.PKINITCert)
		attempt.PKINITKey = strings.TrimSpace(c.PKINITKey)
		attempt.PKINITCA = strings.TrimSpace(c.PKINITCA)
	case sourceCCache:
		attempt.CCache = strings.TrimSpace(c.CCache)
	case sourceSSPI:
	case sourcePassword:
		attempt.Password = c.Password
	}
	return attempt
}

func (c CredentialConfig) selectBackend(src, goos string) string {
	if src != sourceAuto {
		return src
	}
	if strings.TrimSpace(c.Keytab) != "" {
		return sourceKeytab
	}
	if strings.TrimSpace(c.PKINITCert) != "" && strings.TrimSpace(c.PKINITKey) != "" {
		return sourcePKINIT
	}
	if strings.TrimSpace(c.CCache) != "" {
		return sourceCCache
	}
	if c.Password != "" {
		return sourcePassword
	}
	if goos == "windows" {
		return sourceSSPI
	}
	return sourceCCache
}

func normalizedSource(raw string) (string, error) {
	src := strings.ToLower(strings.TrimSpace(raw))
	if src == "" {
		return sourceAuto, nil
	}
	switch src {
	case sourceAuto, sourceKeytab, sourcePKINIT, sourceCCache, sourceSSPI, sourcePassword:
		return src, nil
	default:
		return "", fmt.Errorf("unsupported credential source %q", raw)
	}
}

func qualifyPrincipal(raw, upperRealm string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || upperRealm == "" {
		return p, nil
	}
	normalized, err := keytab.NormalizePrincipal(p, upperRealm)
	if err != nil {
		return "", fmt.Errorf("validate principal %q for realm %q: %w", p, upperRealm, err)
	}
	return normalized, nil
}

func countTrue(values ...bool) int {
	n := 0
	for _, v := range values {
		if v {
			n++
		}
	}
	return n
}

// IsFatalFallbackError reports whether credential fallback (across backends or
// keytab principals) must stop immediately due to context cancellation/deadline
// or non-recoverable SDK owner state ([kerberos.ErrClosed] or
// [kerberos.ErrCapacity]).
func IsFatalFallbackError(ctx context.Context, err error) bool {
	return (ctx != nil && ctx.Err() != nil) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, kerberos.ErrClosed) ||
		errors.Is(err, kerberos.ErrCapacity)
}
