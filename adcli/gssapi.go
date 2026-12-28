package adcli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adkit/adclient"
	"github.com/otuschhoff/adkit/addns"
	"github.com/otuschhoff/adkit/kerberos"
)

const (
	defaultGSSAPITimeout      = 10 * time.Second
	defaultGSSAPICloseTimeout = time.Second
	maxGSSAPITokenBytes       = 1 << 20 // 1 MiB safety bound for incoming server GSSAPI tokens
)

// GSSAPIOptions configures [PlanGSSAPI] and [NewGSSAPIInitiator] for
// non-LDAP Kerberos GSSAPI client authentication (such as SQL Server TDS,
// PostgreSQL, HTTP Negotiate, WinRM, or SMTP/IMAP).
type GSSAPIOptions struct {
	// Client configures AD-aware DNS and KDC discovery when static KDCs from
	// ConfigFile are not used.
	Client ClientConfig
	// Credentials configures how Kerberos credentials are acquired (keytab,
	// PKINIT, ccache, password, Windows SSPI, or auto).
	Credentials CredentialConfig
	// ConfigFile optionally points to an explicit krb5.conf / krb5.ini file.
	// When non-empty, its DefaultRealm fills an omitted Realm/Domain and its
	// [realms] KDCs are used directly unless ForceDNSLookupKDC is true.
	ConfigFile string
	// ForceDNSLookupKDC ignores static [realms] KDCs in ConfigFile and uses
	// AD-aware DNS KDC discovery instead. Mutually exclusive with
	// DisableDNSFallback.
	ForceDNSLookupKDC bool
	// DisableDNSFallback forbids falling back to AD-aware DNS KDC discovery
	// when ConfigFile defines no static KDCs for the target realm (failing
	// closed instead). Mutually exclusive with ForceDNSLookupKDC.
	DisableDNSFallback bool
	// CanonicalizeSPN enables DNS CNAME canonicalization of the target SPN via
	// [addns.CanonicalizeSPN] (using the owned AD-aware DNS client when
	// available, falling back to OS DNS).
	CanonicalizeSPN bool
	// Timeout bounds credential acquisition and initial token generation when
	// ctx has no shorter deadline (default 10s).
	Timeout time.Duration
}

// GSSAPIPlan is the resolved routing and credential plan produced by
// [PlanGSSAPI]. Either UseStaticKDCs is true (using StaticOptions with
// [kerberos.New]) or UseStaticKDCs is false (using ADOptions with
// [adclient.NewAD] for AD-aware DNS and KDC discovery).
type GSSAPIPlan struct {
	ADOptions     adclient.ADOptions
	StaticOptions kerberos.Options
	UseStaticKDCs bool
}

func validateGSSAPIPlanOptions(opts GSSAPIOptions, cfgPath string) error {
	if opts.Timeout < 0 {
		return errors.New("GSSAPI timeout must be non-negative")
	}
	if opts.ForceDNSLookupKDC && opts.DisableDNSFallback {
		return errors.New("ForceDNSLookupKDC and DisableDNSFallback cannot both be true")
	}
	if opts.DisableDNSFallback && cfgPath == "" {
		return errors.New("DisableDNSFallback requires ConfigFile with static KDCs")
	}
	return nil
}

// PlanGSSAPI validates opts, loads any explicit ConfigFile, resolves
// credentials, and builds either a static-KDC or AD-DNS-discovered plan.
// No network I/O is performed.
func PlanGSSAPI(opts GSSAPIOptions) (GSSAPIPlan, error) {
	cfgPath := strings.TrimSpace(opts.ConfigFile)
	if err := validateGSSAPIPlanOptions(opts, cfgPath); err != nil {
		return GSSAPIPlan{}, err
	}
	clientCfg := opts.Client
	credCfg := opts.Credentials

	var cfgFile kerberos.ConfigFile
	if cfgPath != "" {
		loaded, err := kerberos.LoadConfigFile(cfgPath)
		if err != nil {
			return GSSAPIPlan{}, fmt.Errorf("load kerberos config file: %w", err)
		}
		cfgFile = loaded
		if strings.TrimSpace(credCfg.Realm) == "" && cfgFile.DefaultRealm != "" {
			credCfg.Realm = cfgFile.DefaultRealm
		}
	}

	// Fill missing Realm from Client.Domain before credential building so short
	// usernames normalize to user@REALM cleanly.
	if strings.TrimSpace(credCfg.Realm) == "" && strings.TrimSpace(clientCfg.Domain) != "" {
		credCfg.Realm = strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(clientCfg.Domain), "."))
	}

	credOpts, err := credCfg.Build()
	if err != nil {
		return GSSAPIPlan{}, fmt.Errorf("build GSSAPI credentials: %w", err)
	}

	if cfgPath != "" && !opts.ForceDNSLookupKDC {
		if kdcs := cfgFile.KDCs(credOpts.Realm); len(kdcs) > 0 {
			credOpts.KDCProvider = cfgFile.KDCProvider()
			return GSSAPIPlan{
				StaticOptions: credOpts,
				UseStaticKDCs: true,
			}, nil
		}
		if opts.DisableDNSFallback {
			return GSSAPIPlan{}, fmt.Errorf("kerberos config file %q defines no KDCs for realm %q and DNS fallback is disabled", cfgPath, credOpts.Realm)
		}
	}

	domain := strings.ToLower(strings.TrimSpace(credOpts.Realm))
	if domain == "" {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(clientCfg.Domain), "."))
	}
	if domain == "" {
		return GSSAPIPlan{}, errors.New("kerberos realm or AD domain could not be determined")
	}
	clientCfg.Domain = domain
	adOpts, err := clientCfg.Build(credOpts)
	if err != nil {
		return GSSAPIPlan{}, fmt.Errorf("build GSSAPI AD client options: %w", err)
	}
	return GSSAPIPlan{ADOptions: adOpts}, nil
}

// GSSAPIInitiator owns the complete lifecycle of a single Kerberos GSSAPI
// client authentication exchange (either an AD-DNS-backed [*adclient.Client]
// or a static-KDC [*kerberos.Credentials], its [*kerberos.Lease], and its
// [kerberos.SecurityContext]). Call [GSSAPIInitiator.Close] when the exchange
// completes or fails to release all resources in reverse order.
type GSSAPIInitiator struct {
	plan            GSSAPIPlan
	pool            *GSSAPIPool
	poolOpts        GSSAPIOptions
	canonicalizeSPN bool
	timeout         time.Duration

	mu       sync.Mutex
	closed   bool
	pooledRT *gssapiRuntime
	adClient *adclient.Client
	creds    *kerberos.Credentials
	lease    *kerberos.Lease
	secCtx   kerberos.SecurityContext
	spn      string
}

// NewGSSAPIInitiator validates opts via [PlanGSSAPI] and constructs a
// [GSSAPIInitiator] without performing network I/O.
func NewGSSAPIInitiator(opts GSSAPIOptions) (*GSSAPIInitiator, error) {
	plan, err := PlanGSSAPI(opts)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = defaultGSSAPITimeout
	}
	return &GSSAPIInitiator{
		plan:            plan,
		canonicalizeSPN: opts.CanonicalizeSPN,
		timeout:         timeout,
	}, nil
}

// InitialToken acquires credentials, optionally canonicalizes targetSPN via
// [addns.CanonicalizeSPN], creates a [kerberos.SecurityContext], and returns
// the initial GSSAPI AP-REQ token bytes. On error, all partially acquired
// resources are cleaned up before returning.
func (g *GSSAPIInitiator) InitialToken(ctx context.Context, targetSPN string) ([]byte, error) {
	if g == nil {
		return nil, kerberos.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, kerberos.ErrClosed
	}
	if g.secCtx != nil {
		g.mu.Unlock()
		return nil, errors.New("GSSAPI initiator already initialized")
	}
	g.mu.Unlock()

	spn, err := kerberos.ValidateSPN(targetSPN)
	if err != nil {
		return nil, fmt.Errorf("validate target SPN: %w", err)
	}

	opCtx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()

	pooledRT, adClient, creds, dnsCli, err := g.acquireOwner(opCtx)
	if err != nil {
		return nil, err
	}
	cleanupOwner := func() {
		closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(opCtx), defaultGSSAPICloseTimeout)
		defer closeCancel()
		switch {
		case pooledRT != nil:
			pooledRT.release(closeCtx)
		case adClient != nil:
			_ = adClient.Close(closeCtx)
		case creds != nil:
			_ = creds.Close(closeCtx)
		}
	}

	if g.canonicalizeSPN {
		if pooledRT != nil {
			spn = pooledRT.canonicalizeSPN(opCtx, spn)
		} else {
			spn = addns.CanonicalizeSPN(opCtx, dnsCli, spn)
		}
	}

	lease, err := creds.Acquire(opCtx)
	if err != nil {
		cleanupOwner()
		return nil, fmt.Errorf("acquire Kerberos credentials: %w", err)
	}
	secCtx, err := lease.NewSecurityContext(opCtx, spn)
	if err != nil {
		lease.Release()
		cleanupOwner()
		return nil, fmt.Errorf("init GSSAPI security context for %q: %w", spn, err)
	}
	tok, _, err := secCtx.InitSecContext(spn, nil)
	if err != nil {
		_ = secCtx.DeleteSecContext()
		lease.Release()
		cleanupOwner()
		return nil, fmt.Errorf("build GSSAPI initial token for %q: %w", spn, err)
	}

	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		_ = secCtx.DeleteSecContext()
		lease.Release()
		cleanupOwner()
		return nil, kerberos.ErrClosed
	}
	g.pooledRT = pooledRT
	if pooledRT == nil {
		g.adClient = adClient
		if adClient == nil {
			g.creds = creds
		}
	}
	g.lease = lease
	g.secCtx = secCtx
	g.spn = spn
	g.mu.Unlock()
	return tok, nil
}

func (g *GSSAPIInitiator) acquireOwner(ctx context.Context) (*gssapiRuntime, *adclient.Client, *kerberos.Credentials, *addns.Client, error) {
	if g.pool != nil {
		rt, err := g.pool.acquireRuntime(ctx, g.poolOpts, g.plan)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		// Drop plaintext password reference once the pooled runtime has been acquired.
		g.mu.Lock()
		g.poolOpts.Credentials.Password = ""
		g.mu.Unlock()
		return rt, nil, rt.creds, rt.dnsCli, nil
	}
	adClient, creds, dnsCli, err := g.openCredentials()
	return nil, adClient, creds, dnsCli, err
}

func (g *GSSAPIInitiator) openCredentials() (*adclient.Client, *kerberos.Credentials, *addns.Client, error) {
	if g.plan.UseStaticKDCs {
		creds, err := kerberos.New(g.plan.StaticOptions)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("init static-KDC Kerberos credentials: %w", err)
		}
		return nil, creds, nil, nil
	}
	adClient, err := adclient.NewAD(g.plan.ADOptions)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("init AD client for Kerberos: %w", err)
	}
	dnsCli, _ := adClient.DNS()
	return adClient, adClient.Credentials(), dnsCli, nil
}

// Step processes a follow-up server GSSAPI token (e.g. mutual authentication
// AP-REP) and returns any response token bytes. An empty input slice is a
// no-op returning (nil, nil); non-empty tokens before [InitialToken] or
// exceeding 1 MiB are rejected fail-closed.
func (g *GSSAPIInitiator) Step(in []byte) ([]byte, error) {
	if g == nil {
		return nil, kerberos.ErrClosed
	}
	if len(in) > maxGSSAPITokenBytes {
		return nil, fmt.Errorf("GSSAPI server token length %d exceeds %d byte limit", len(in), maxGSSAPITokenBytes)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, kerberos.ErrClosed
	}
	if len(in) == 0 {
		return nil, nil
	}
	if g.secCtx == nil {
		return nil, errors.New("GSSAPI initiator has no active security context")
	}
	out, _, err := g.secCtx.InitSecContext(g.spn, in)
	if err != nil {
		return nil, fmt.Errorf("continue GSSAPI security context: %w", err)
	}
	return out, nil
}

// TargetSPN returns the effective (possibly canonicalized) SPN used for the
// exchange, or "" before [GSSAPIInitiator.InitialToken] succeeds.
func (g *GSSAPIInitiator) TargetSPN() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.spn
}

// Close releases the security context, credential lease, and owned Kerberos/AD
// client in reverse acquisition order. It is idempotent and nil-safe.
func (g *GSSAPIInitiator) Close(ctx context.Context) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	g.closed = true
	secCtx := g.secCtx
	lease := g.lease
	pooledRT := g.pooledRT
	adClient := g.adClient
	creds := g.creds
	g.secCtx = nil
	g.lease = nil
	g.pooledRT = nil
	g.adClient = nil
	g.creds = nil
	g.poolOpts.Credentials.Password = ""
	g.mu.Unlock()

	var closeErr error
	if secCtx != nil {
		closeErr = errors.Join(closeErr, secCtx.DeleteSecContext())
	}
	if lease != nil {
		lease.Release()
	}
	if pooledRT != nil {
		// Pass ctx directly; gssapiRuntime.release only allocates a close
		// timeout timer if this release actually closes an evicted runtime.
		pooledRT.release(ctx)
	}
	if adClient == nil && creds == nil {
		return closeErr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultGSSAPICloseTimeout)
		defer cancel()
	}
	if adClient != nil {
		closeErr = errors.Join(closeErr, adClient.Close(ctx))
	}
	if creds != nil {
		closeErr = errors.Join(closeErr, creds.Close(ctx))
	}
	return closeErr
}
