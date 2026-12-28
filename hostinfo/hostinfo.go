// Package hostinfo provides opt-in cross-platform host FQDN and Active
// Directory DNS domain discovery for CLI tools on Linux, macOS, and Windows.
// It performs no network I/O or credential storage and is not implicitly wired
// into adclient.NewAD.
package hostinfo

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/otuschhoff/adkit/internal/dnsname"
)

// ErrHostDomainUnavailable indicates that the host is not domain-joined or has
// no usable DNS domain suffix. It is distinct from invalid explicit overrides
// and context cancellation.
var ErrHostDomainUnavailable = errors.New("host DNS domain unavailable")

// HostInfo holds a validated lowercase host FQDN and its Active Directory DNS
// domain name (both without trailing dots).
type HostInfo struct {
	FQDN   string
	Domain string
}

const (
	ignoredSuffixLocaldomain = "localdomain"
	ignoredSuffixLocalhost   = "localhost"
)

// HostDomain returns the lowercase DNS domain suffix after the first dot in
// host (with surrounding whitespace and any trailing dot trimmed). It returns
// "" when host is not a valid DNS name, is an IP literal, has no dot, or its
// suffix is "localdomain" or "localhost" (case-insensitive).
func HostDomain(host string) string {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return ""
	}
	if _, err := netip.ParseAddr(strings.TrimSuffix(trimmed, ".")); err == nil {
		return ""
	}
	normalized, ok := normalizeDNSName(trimmed)
	if !ok {
		return ""
	}
	short, suffix, hasDot := strings.Cut(normalized, ".")
	if !hasDot || short == "" || suffix == "" || isIgnoredHostSuffix(suffix) {
		return ""
	}
	return suffix
}

// ResolveDomain resolves a validated lowercase Active Directory DNS domain
// name (without trailing dot) for tools connecting to a remote service. It
// performs no network I/O and is opt-in (never implicitly wired into
// adclient.NewAD).
//
// Precedence order:
//  1. explicit: an explicit domain or Kerberos realm (for example
//     "CORP.EXAMPLE.COM"). When non-empty, it is validated strictly as a DNS
//     name and rejects invalid syntax, IP literals, or ignored local suffixes
//     ("localdomain", "localhost") WITHOUT wrapping [ErrHostDomainUnavailable],
//     so callers can distinguish bad user configuration from an unjoined host.
//  2. remoteHost: optional remote target hostname or "host:port" (for example
//     "sql01.corp.example.com:1433"). IP literals, bare short hostnames, and
//     localdomain/localhost targets cleanly fall through to OS discovery.
//  3. USERDNSDOMAIN environment variable (commonly populated in Windows domain
//     user sessions even when the machine's primary DNS suffix differs). Empty,
//     malformed, or localdomain/localhost values fall through to step 4.
//  4. [PlatformDomain] (/etc/resolv.conf search/domain on Unix,
//     GetComputerNameExW ComputerNameDnsDomain on Windows).
//  5. Otherwise returns an error wrapping [ErrHostDomainUnavailable].
func ResolveDomain(explicit, remoteHost string) (string, error) {
	return resolveDomain(explicit, remoteHost, os.Getenv, PlatformDomain)
}

func resolveDomain(
	explicit, remoteHost string,
	getenv func(string) string,
	getPlatformDomain func() (string, error),
) (string, error) {
	if raw := strings.TrimSpace(explicit); raw != "" {
		if _, err := netip.ParseAddr(strings.TrimSuffix(raw, ".")); err == nil {
			return "", fmt.Errorf("invalid explicit AD domain %q: IP literal is not a DNS domain", explicit)
		}
		dom, valid := normalizeDNSName(raw)
		if !valid || isIgnoredHostSuffix(dom) {
			return "", fmt.Errorf("invalid explicit AD domain %q", explicit)
		}
		return dom, nil
	}

	if dom := remoteHostDomain(remoteHost); dom != "" {
		return dom, nil
	}

	if getenv != nil {
		if envDom, ok := usableDomainCandidate(getenv("USERDNSDOMAIN")); ok {
			return envDom, nil
		}
	}

	if getPlatformDomain == nil {
		return "", ErrHostDomainUnavailable
	}
	rawPlatform, err := getPlatformDomain()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrHostDomainUnavailable, err)
	}
	if dom, ok := usableDomainCandidate(rawPlatform); ok {
		return dom, nil
	}
	if strings.TrimSpace(rawPlatform) == "" {
		return "", ErrHostDomainUnavailable
	}
	return "", fmt.Errorf("%w: unusable platform domain %q", ErrHostDomainUnavailable, rawPlatform)
}

func remoteHostDomain(remoteHost string) string {
	raw := strings.TrimSpace(remoteHost)
	if raw == "" {
		return ""
	}
	// Strip optional :port (including bracketed IPv6 [::1]:1433) before extracting domain suffix.
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	// Strip brackets from bare bracketed IPv6 literal [::1].
	raw = strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
	return HostDomain(raw)
}

func usableDomainCandidate(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	if _, err := netip.ParseAddr(strings.TrimSuffix(trimmed, ".")); err == nil {
		return "", false
	}
	dom, valid := normalizeDNSName(trimmed)
	if !valid || isIgnoredHostSuffix(dom) {
		return "", false
	}
	return dom, true
}

func isIgnoredHostSuffix(suffix string) bool {
	return strings.EqualFold(suffix, ignoredSuffixLocaldomain) || strings.EqualFold(suffix, ignoredSuffixLocalhost)
}

// PlatformHostname returns the current host's raw hostname from the OS
// (os.Hostname on Linux/macOS, GetComputerNameExW ComputerNameDnsFullyQualified
// on Windows).
func PlatformHostname() (string, error) {
	return platformHostname()
}

// PlatformDomain returns the current host's raw DNS domain suffix from the OS
// (/etc/resolv.conf search/domain directives on Linux/macOS, GetComputerNameExW
// ComputerNameDnsDomain on Windows).
func PlatformDomain() (string, error) {
	return platformDomain()
}

// DiscoverHost discovers and validates the current host's FQDN and AD DNS
// domain:
//  1. Reads and validates the platform hostname as a DNS name.
//  2. When domainOverride is non-empty, validates it as a DNS name (returning a
//     clear error without wrapping ErrHostDomainUnavailable if invalid),
//     qualifies short/localdomain hostnames as <short>.<domainOverride>, and
//     returns without consulting /etc/resolv.conf or the OS domain suffix.
//  3. When HostDomain(host) is non-empty, returns (host, HostDomain(host)).
//  4. Checks ctx.Err() and returns it unchanged if canceled.
//  5. Falls back to PlatformDomain(), qualifying <short>.<domain>.
//  6. Otherwise returns an error wrapping ErrHostDomainUnavailable.
func DiscoverHost(ctx context.Context, domainOverride string) (HostInfo, error) {
	return discoverHost(ctx, domainOverride, PlatformHostname, PlatformDomain)
}

func discoverHost(
	ctx context.Context,
	domainOverride string,
	getHostname func() (string, error),
	getDomain func() (string, error),
) (HostInfo, error) {
	if ctx == nil {
		return HostInfo{}, errors.New("host discovery requires a non-nil context")
	}
	if err := ctx.Err(); err != nil {
		return HostInfo{}, err //nolint:wrapcheck // Preserve caller context cancellation.
	}

	rawHost, err := getHostname()
	if err != nil {
		return HostInfo{}, fmt.Errorf("read platform hostname: %w", err)
	}
	host, ok := normalizeDNSName(rawHost)
	if !ok {
		return HostInfo{}, fmt.Errorf("invalid platform hostname %q", rawHost)
	}

	if domainOverride != "" {
		return applyDomainOverride(host, domainOverride)
	}
	if dom := HostDomain(host); dom != "" {
		return HostInfo{FQDN: host, Domain: dom}, nil
	}
	if err := ctx.Err(); err != nil {
		return HostInfo{}, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	return discoverFallbackDomain(host, getDomain)
}

func applyDomainOverride(host, domainOverride string) (HostInfo, error) {
	override, valid := normalizeDNSName(domainOverride)
	if !valid {
		return HostInfo{}, fmt.Errorf("invalid domain override %q", domainOverride)
	}
	fqdn := host
	if HostDomain(host) == "" {
		qualified, err := qualifyShortHost(host, override)
		if err != nil {
			return HostInfo{}, err
		}
		fqdn = qualified
	}
	return HostInfo{FQDN: fqdn, Domain: override}, nil
}

func discoverFallbackDomain(host string, getDomain func() (string, error)) (HostInfo, error) {
	rawDomain, domErr := getDomain()
	if domErr != nil {
		return HostInfo{}, fmt.Errorf("%w: %w", ErrHostDomainUnavailable, domErr)
	}
	domain, valid := normalizeDNSName(rawDomain)
	if !valid || isIgnoredHostSuffix(domain) {
		if strings.TrimSpace(rawDomain) == "" {
			return HostInfo{}, ErrHostDomainUnavailable
		}
		return HostInfo{}, fmt.Errorf("%w: unusable platform domain %q", ErrHostDomainUnavailable, rawDomain)
	}
	fqdn, qErr := qualifyShortHost(host, domain)
	if qErr != nil {
		return HostInfo{}, fmt.Errorf("%w: %w", ErrHostDomainUnavailable, qErr)
	}
	return HostInfo{FQDN: fqdn, Domain: domain}, nil
}

func normalizeDNSName(raw string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if !dnsname.Valid(normalized) {
		return "", false
	}
	return normalized, true
}

func qualifyShortHost(host, domain string) (string, error) {
	short, _, _ := strings.Cut(host, ".")
	fqdn := short + "." + domain
	if !dnsname.Valid(fqdn) {
		return "", fmt.Errorf("qualified host FQDN %q exceeds DNS limits", fqdn)
	}
	return fqdn, nil
}
