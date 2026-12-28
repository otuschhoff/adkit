package kerberos

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/otuschhoff/adkit/adtls"
)

// ResolveFileCCacheFlag resolves an explicit CLI --ccache flag value (which
// may be a relative path such as "rel.ccache" or "FILE:rel.ccache") by
// normalizing relative FILE paths via [filepath.Abs] before delegating to
// [ResolveFileCCache]. Unsupported schemes (DIR:, KCM:, etc.), NUL bytes, and
// Windows drive letters are preserved fail-closed; when flag is empty, it
// delegates directly to [ResolveFileCCache]("") so KRB5CCNAME/krb5.conf remain
// strictly fail-closed on relative paths.
func ResolveFileCCacheFlag(flag string) (string, error) {
	if flag == "" {
		return ResolveFileCCache("")
	}
	if strings.ContainsRune(flag, 0) {
		return "", ErrCCacheDestination
	}
	windowsPaths := runtime.GOOS == "windows"
	path, reason := stripCCacheScheme(flag, windowsPaths)
	if reason != "" || path == "" {
		return "", ErrCCacheDestination
	}
	if !isAbsoluteCCachePath(path, windowsPaths) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrCCacheDestination, err)
		}
		path = abs
	}
	return ResolveFileCCache("FILE:" + path)
}

// ConfigurePKINIT validates and populates PKINIT file paths and optional KDC
// CA trust on opts. Both certFile and keyFile are required and normalized via
// [filepath.Abs]. When caFile is non-empty, its CA bundle is loaded via
// [adtls.LoadCABundle] and compiled with [adtls.RootsAppend] into
// opts.PKINITTrust. On any error, opts is left unmodified.
func ConfigurePKINIT(opts *Options, certFile, keyFile, caFile string) error {
	if opts == nil {
		return errors.New("PKINIT options must not be nil")
	}
	certFile = strings.TrimSpace(certFile)
	keyFile = strings.TrimSpace(keyFile)
	caFile = strings.TrimSpace(caFile)
	if certFile == "" || keyFile == "" {
		return errors.New("PKINIT requires both certificate and private key paths")
	}
	if strings.ContainsRune(certFile, 0) || strings.ContainsRune(keyFile, 0) || strings.ContainsRune(caFile, 0) {
		return errors.New("PKINIT file paths must not contain NUL bytes")
	}
	absCert, err := filepath.Abs(certFile)
	if err != nil {
		return fmt.Errorf("resolve PKINIT certificate path: %w", err)
	}
	absKey, err := filepath.Abs(keyFile)
	if err != nil {
		return fmt.Errorf("resolve PKINIT private key path: %w", err)
	}
	var trust *adtls.PreparedTrust
	if caFile != "" {
		certs, loadErr := adtls.LoadCABundle(caFile)
		if loadErr != nil {
			return fmt.Errorf("load PKINIT CA bundle: %w", loadErr)
		}
		trust, err = adtls.PrepareTrust(adtls.ServerTrust{
			Mode:         adtls.RootsAppend,
			Certificates: certs,
		})
		if err != nil {
			return fmt.Errorf("prepare PKINIT CA trust: %w", err)
		}
	}
	opts.ClientCertificate = nil
	opts.ClientCertFile = absCert
	opts.ClientKeyFile = absKey
	if caFile != "" {
		opts.PKINITTrust = trust
	}
	return nil
}

// SourcePath returns the configured credential file path associated with
// source (Keytab, CCache, or ClientCertFile for PKINIT), or "" for sources
// without a file path.
func (o Options) SourcePath(source Source) string {
	switch source {
	case SourceKeytab:
		return o.Keytab
	case SourceCCache:
		return o.CCache
	case SourcePKINIT:
		return o.ClientCertFile
	case SourceAuto, SourceSSPI, SourcePassword:
		return ""
	default:
		return ""
	}
}

// SSPISupported reports whether the current operating system supports native
// Windows SSPI Kerberos authentication ([SourceSSPI]). It performs no I/O and
// does not probe the LSA ticket cache; on Windows, [adcli.CredentialConfig]
// with Source ""/"auto" automatically selects SourceSSPI when no explicit
// keytab, PKINIT, ccache, or password credential is configured.
func SSPISupported() bool {
	return runtime.GOOS == "windows"
}

// ValidateRealm trims spaces around raw, rejects empty strings or forbidden
// realm characters (control characters, whitespace, '/', '@'), and returns
// the canonical uppercase Kerberos realm.
func ValidateRealm(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00/@") {
		return "", errors.New("invalid Kerberos realm")
	}
	realm := strings.TrimSpace(raw)
	if realm == "" || strings.ContainsAny(realm, " \t") {
		return "", errors.New("invalid Kerberos realm")
	}
	return strings.ToUpper(realm), nil
}

// ValidateSPN trims spaces around raw and rejects empty strings or forbidden
// control characters in a Kerberos service principal name (e.g. "smtp/mail.example.com").
func ValidateSPN(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("invalid Kerberos service principal")
	}
	spn := strings.TrimSpace(raw)
	if spn == "" {
		return "", errors.New("invalid Kerberos service principal")
	}
	return spn, nil
}

// BuildServiceSPN returns a validated Kerberos host-based Service Principal
// Name from an optional explicit SPN or (serviceClass, host, endpoint) parts.
//
// Special cases and conformity rules:
//   - Explicit override: when explicitSPN is non-empty (after trimming) or
//     contains forbidden control characters, it is validated via [ValidateSPN]
//     and returned directly without inspecting host/endpoint.
//   - Empty host: when both explicitSPN and host are empty, returns ("", nil)
//     so callers with optional target endpoints can decide whether to fail.
//   - Host normalization: strips one trailing DNS root dot and optional
//     surrounding IPv6 brackets ("[2001:db8::10]" -> "2001:db8::10") while
//     rejecting mismatched brackets or whitespace/control/separator characters.
//   - Loopback IP substitution: IPv4/IPv6 loopback literals (127.0.0.0/8, ::1,
//     including pre-bracketed "[::1]" and zoned IPv6 parsed via netip) resolve
//     to [os.Hostname] when available, matching MS-TDS and SSPI client behavior.
//     The literal hostname "localhost" is not an IP literal and is preserved
//     verbatim (matching go-mssqldb's generateSpn).
//   - Endpoint formatting: when endpoint (a TCP port such as "1433" or a named
//     instance such as "SQLEXPRESS") is non-empty, host and endpoint are joined
//     with [net.JoinHostPort] so IPv6 literals are bracketed exactly once.
func BuildServiceSPN(explicitSPN, serviceClass, host, endpoint string) (string, error) {
	return buildServiceSPN(explicitSPN, serviceClass, host, endpoint, os.Hostname)
}

func buildServiceSPN(
	explicitSPN, serviceClass, host, endpoint string,
	hostnameFn func() (string, error),
) (string, error) {
	if strings.ContainsAny(explicitSPN, "\r\n\x00") {
		return "", errors.New("invalid Kerberos service principal")
	}
	if explicit := strings.TrimSpace(explicitSPN); explicit != "" {
		return ValidateSPN(explicit)
	}
	if strings.ContainsAny(host, "\r\n\x00") {
		return "", errors.New("invalid Kerberos service host")
	}
	cleanHost := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if cleanHost == "" {
		return "", nil
	}
	svc := strings.TrimSpace(serviceClass)
	if svc == "" || strings.ContainsAny(serviceClass, "\r\n\x00/@\\ \t") {
		return "", errors.New("invalid Kerberos service class")
	}
	ep := strings.TrimSpace(endpoint)
	if strings.ContainsAny(endpoint, "\r\n\x00/@\\ \t") {
		return "", errors.New("invalid Kerberos service endpoint")
	}
	normalizedHost, err := normalizeSPNHost(cleanHost, hostnameFn)
	if err != nil {
		return "", err
	}
	hostPart := normalizedHost
	if ep != "" {
		hostPart = net.JoinHostPort(normalizedHost, ep)
	}
	return ValidateSPN(svc + "/" + hostPart)
}

func normalizeSPNHost(cleanHost string, hostnameFn func() (string, error)) (string, error) {
	if strings.HasPrefix(cleanHost, "[") || strings.HasSuffix(cleanHost, "]") {
		if !strings.HasPrefix(cleanHost, "[") || !strings.HasSuffix(cleanHost, "]") {
			return "", errors.New("invalid Kerberos service host: mismatched IPv6 brackets")
		}
		cleanHost = cleanHost[1 : len(cleanHost)-1]
	}
	if cleanHost == "" || strings.ContainsAny(cleanHost, " \t/@\\[]") {
		return "", errors.New("invalid Kerberos service host")
	}
	if addr, err := netip.ParseAddr(cleanHost); err == nil && addr.IsLoopback() && hostnameFn != nil {
		if hn, herr := hostnameFn(); herr == nil {
			trimmed := strings.TrimSuffix(strings.TrimSpace(hn), ".")
			if trimmed != "" && !strings.ContainsAny(trimmed, "\r\n\x00 \t/@\\[]") {
				cleanHost = trimmed
			}
		}
	}
	return cleanHost, nil
}

// NormalizePrincipalAndRealm parses optional principal ("user" or "user@REALM")
// and explicit realm inputs (commonly supplied together in CLI flags or SQL
// DSNs) into a trimmed bare principal name (without "@REALM") and a validated
// uppercase Kerberos realm.
//
// Special cases and fail-closed rules:
//   - Both empty ("", "") -> ("", "", nil), allowing keytab/ccache/SSPI auto-discovery.
//   - Realm-only ("", "corp.example.com") -> ("", "CORP.EXAMPLE.COM", nil).
//   - Principal with embedded realm ("svc@corp.example.com", "") -> ("svc", "CORP.EXAMPLE.COM", nil).
//   - Both provided with matching realms (case-insensitive) -> ("svc", "CORP.EXAMPLE.COM", nil).
//   - Conflicting realms ("svc@other.com", "CORP.EXAMPLE.COM") -> error.
//   - Malformed principals ("svc@", "@CORP.EXAMPLE.COM", "a@b@c", control/whitespace
//     characters, or empty slash components such as "svc//host") -> error.
func NormalizePrincipalAndRealm(rawPrincipal, rawRealm string) (string, string, error) {
	if strings.ContainsAny(rawPrincipal, "\r\n\x00\\") {
		return "", "", errors.New("invalid Kerberos principal")
	}
	principal := strings.TrimSpace(rawPrincipal)
	var realm string
	if strings.TrimSpace(rawRealm) != "" {
		validated, err := ValidateRealm(rawRealm)
		if err != nil {
			return "", "", err
		}
		realm = validated
	}
	if strings.Contains(principal, "@") {
		name, embeddedRealm, _ := strings.Cut(principal, "@")
		name = strings.TrimSpace(name)
		if name == "" || strings.Contains(embeddedRealm, "@") {
			return "", "", errors.New("invalid Kerberos principal")
		}
		validatedEmbedded, err := ValidateRealm(embeddedRealm)
		if err != nil {
			return "", "", fmt.Errorf("invalid Kerberos principal realm: %w", err)
		}
		if realm != "" && !strings.EqualFold(validatedEmbedded, realm) {
			return "", "", fmt.Errorf("kerberos principal realm %q does not match explicit realm %q", validatedEmbedded, realm)
		}
		principal = name
		realm = validatedEmbedded
	}
	if principal != "" {
		if err := validatePrincipalComponents(principal); err != nil {
			return "", "", err
		}
	}
	return principal, realm, nil
}

func validatePrincipalComponents(principal string) error {
	if strings.ContainsAny(principal, " \t") {
		return errors.New("invalid Kerberos principal")
	}
	for part := range strings.SplitSeq(principal, "/") {
		if part == "" {
			return errors.New("invalid Kerberos principal: empty component")
		}
	}
	return nil
}
