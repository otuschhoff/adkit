package adcli

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/otuschhoff/adkit/adclient"
	"github.com/otuschhoff/adkit/addns"
	"github.com/otuschhoff/adkit/discovery"
	"github.com/otuschhoff/adkit/dns"
	"github.com/otuschhoff/adkit/kerberos"
	"github.com/otuschhoff/adkit/observe"
)

const (
	protectionGSSSeal = "gss_seal"
	protectionTLS     = "tls"
)

// ClientConfig holds plain CLI-supplied Active Directory DNS, discovery,
// LDAP protection/TLS trust, read policy, and observability settings used to
// build [adclient.ADOptions].
type ClientConfig struct {
	Domain        string
	DNSServers    []string
	DNSProbeZone  string
	Protection    string // "gss_seal" (default when LDAPCA is empty) or "tls"
	LDAPCA        string
	ReadProfile   adclient.ReadProfile
	Logger        *slog.Logger
	Hooks         observe.Hooks
	DNSSummary    func(dns.SummaryEvent)
	DNSDiagnostic func(addns.DiagnosticResult)
	Inventory     func(discovery.InventoryEvent)
}

// Build validates c, parses DNS bootstrap servers, loads verified LDAP TLS
// trust when TLS protection is selected, and returns a ready-to-use
// [adclient.ADOptions] value.
func (c ClientConfig) Build(credentials kerberos.Options) (adclient.ADOptions, error) {
	domain, err := dns.NormalizeHostname(strings.TrimSpace(c.Domain))
	if err != nil {
		return adclient.ADOptions{}, fmt.Errorf("invalid AD domain: %w", err)
	}
	bootstrap, err := addns.ParseBootstrap(c.DNSServers)
	if err != nil {
		return adclient.ADOptions{}, fmt.Errorf("parse bootstrap DNS servers: %w", err)
	}
	probeZone := strings.TrimSpace(c.DNSProbeZone)
	if c.DNSDiagnostic != nil && probeZone == "" {
		return adclient.ADOptions{}, errors.New("DNSDiagnostic requires a non-empty DNSProbeZone")
	}

	protection, trust, err := resolveLDAPProtection(c.Protection, c.LDAPCA)
	if err != nil {
		return adclient.ADOptions{}, err
	}

	hooks := c.Hooks
	if c.Logger != nil && hooks.Logger == nil {
		hooks.Logger = c.Logger
	}

	dnsOpts := addns.Options{
		Domain:              domain,
		Bootstrap:           bootstrap,
		QualificationPolicy: addns.QualificationOptimistic,
		RecursionProbeZone:  probeZone,
	}
	if len(bootstrap) > 0 {
		dnsOpts.BootstrapMethods = []addns.BootstrapMethod{addns.BootstrapExplicit}
	}
	if c.DNSDiagnostic != nil {
		dnsOpts.Diagnostics = addns.DiagnosticOptions{
			Enabled: true,
			Observe: c.DNSDiagnostic,
		}
	}

	// adclient.NewAD forwards Exchange, Trace, and SecurityContext from
	// top-level ADOptions.Hooks to owned leaves. Keep leaf hooks limited to
	// Observe and Logger inheritance so diagnostics are never duplicated.
	credOpts := credentials
	if credOpts.Hooks.Observe == nil {
		credOpts.Hooks.Observe = hooks.Observe
	}
	credOpts.Hooks = credOpts.Hooks.InheritLogger(hooks, "kerberos")

	discOpts := discovery.Options{
		Domain:    domain,
		Inventory: c.Inventory,
		Hooks:     (observe.Hooks{Observe: hooks.Observe}).InheritLogger(hooks, "discovery"),
	}

	return adclient.ADOptions{
		DNS:         dnsOpts,
		Discovery:   discOpts,
		Credentials: credOpts,
		Trust:       trust,
		Protection:  protection,
		Hooks:       hooks,
		DNSSummary:  c.DNSSummary,
		ReadProfile: c.ReadProfile,
	}, nil
}

// BuildWithCredentials synchronizes Domain and credCfg.Realm when only one is
// provided, builds [kerberos.Options] via [CredentialConfig.Build], and returns
// the composed [adclient.ADOptions]. It performs no network I/O.
func (c ClientConfig) BuildWithCredentials(credCfg CredentialConfig) (adclient.ADOptions, error) {
	cfg := c
	creds := credCfg
	if strings.TrimSpace(cfg.Domain) == "" && strings.TrimSpace(creds.Realm) != "" {
		cfg.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(creds.Realm), "."))
	}
	if strings.TrimSpace(creds.Realm) == "" && strings.TrimSpace(cfg.Domain) != "" {
		creds.Realm = strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(cfg.Domain), "."))
	}
	credOpts, err := creds.Build()
	if err != nil {
		return adclient.ADOptions{}, fmt.Errorf("build AD credentials: %w", err)
	}
	return cfg.Build(credOpts)
}

// Open validates c and credCfg via [ClientConfig.BuildWithCredentials] and
// constructs an owned [*adclient.Client] via [adclient.NewAD] without I/O.
// Callers must close the returned client when done.
func (c ClientConfig) Open(credCfg CredentialConfig) (*adclient.Client, error) {
	adOpts, err := c.BuildWithCredentials(credCfg)
	if err != nil {
		return nil, err
	}
	client, err := adclient.NewAD(adOpts)
	if err != nil {
		return nil, fmt.Errorf("create AD client: %w", err)
	}
	return client, nil
}

func resolveLDAPProtection(rawProtection, rawCAFile string) (string, *adclient.Trust, error) {
	caFile := strings.TrimSpace(rawCAFile)
	protection := strings.ToLower(strings.TrimSpace(rawProtection))
	if protection == "" {
		if caFile != "" {
			protection = protectionTLS
		} else {
			protection = protectionGSSSeal
		}
	}
	switch protection {
	case protectionGSSSeal:
		if caFile != "" {
			return "", nil, errors.New(`LDAPCA requires Protection "tls" (cannot be combined with "gss_seal")`)
		}
		return protectionGSSSeal, nil, nil
	case protectionTLS:
		trust, err := adclient.NewTrust(adclient.TrustPolicy{
			Protection: protectionTLS,
			CAFile:     caFile,
		})
		if err != nil {
			return "", nil, fmt.Errorf("load LDAP TLS CA certificates: %w", err)
		}
		return protectionTLS, trust, nil
	default:
		return "", nil, fmt.Errorf("unsupported AD LDAP protection %q (expected gss_seal or tls)", rawProtection)
	}
}
