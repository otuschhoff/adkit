package addns

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
)

const spnCanonicalizeTimeout = 3 * time.Second

// CanonicalizeSPN resolves DNS CNAME aliases for the host component of a
// Kerberos Service Principal Name such as "MSSQLSvc/sql-alias.corp.example:1433",
// "HTTP/web-alias.corp.example", or "HTTP/web-alias.corp.example@CORP.EXAMPLE".
//
// Special cases and safety semantics:
//   - Split-DNS awareness: when dnsClient is non-nil, CanonicalizeSPN queries
//     the AD-aware DNS client first (using HostResult.Canonical) and falls back
//     to OS DNS (net.DefaultResolver.LookupCNAME) only if AD DNS returns an
//     error or empty canonical name.
//   - IP literals (IPv4, IPv6, and bracketed IPv6:port) and strings without a
//     "service/host" slash are returned unchanged without performing any DNS I/O.
//   - Trailing dots on resolved CNAMEs are stripped and any ":port" and
//     "@REALM" suffixes are preserved verbatim.
//   - Fail-open: DNS timeouts or errors return the original spn unchanged so
//     callers can still attempt Kerberos with the configured SPN.
func CanonicalizeSPN(ctx context.Context, dnsClient *Client, spn string) string {
	var lookupAD func(context.Context, string) (string, error)
	if dnsClient != nil {
		lookupAD = func(lookupCtx context.Context, host string) (string, error) {
			res, err := dnsClient.LookupHost(lookupCtx, host)
			if err != nil {
				return "", err
			}
			return res.Canonical, nil
		}
	}
	return canonicalizeSPN(ctx, lookupAD, net.DefaultResolver.LookupCNAME, spn, spnCanonicalizeTimeout)
}

func canonicalizeSPN(
	ctx context.Context,
	lookupAD func(context.Context, string) (string, error),
	lookupFallback func(context.Context, string) (string, error),
	spn string,
	timeout time.Duration,
) string {
	parts, ok := splitSPN(spn)
	if !ok {
		return spn
	}
	if _, err := netip.ParseAddr(strings.TrimSuffix(parts.host, ".")); err == nil {
		return spn
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return spn
	}
	queryHost := strings.ToLower(strings.TrimSuffix(parts.host, "."))
	if canonical := resolveCanonicalHost(ctx, lookupAD, lookupFallback, queryHost, timeout); canonical != "" {
		return formatSPN(parts.service, canonical, parts.port, parts.realm)
	}
	return spn
}

func resolveCanonicalHost(
	ctx context.Context,
	lookupAD func(context.Context, string) (string, error),
	lookupFallback func(context.Context, string) (string, error),
	host string,
	timeout time.Duration,
) string {
	if lookupAD != nil {
		dnsCtx, cancel := context.WithTimeout(ctx, timeout)
		cname, err := lookupAD(dnsCtx, host)
		cancel()
		if err == nil {
			if clean := cleanCanonicalHost(cname); clean != "" {
				return clean
			}
		}
	}
	if lookupFallback != nil {
		dnsCtx, cancel := context.WithTimeout(ctx, timeout)
		cname, err := lookupFallback(dnsCtx, host)
		cancel()
		if err == nil {
			if clean := cleanCanonicalHost(cname); clean != "" {
				return clean
			}
		}
	}
	return ""
}

func cleanCanonicalHost(raw string) string {
	clean := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if clean == "" || strings.ContainsAny(clean, " \t\r\n/@\\") {
		return ""
	}
	return clean
}

type spnParts struct {
	service string
	host    string
	port    string
	realm   string
}

func splitSPN(spn string) (spnParts, bool) {
	trimmed := strings.TrimSpace(spn)
	if trimmed == "" {
		return spnParts{}, false
	}
	body, rlm, hasRealm := strings.Cut(trimmed, "@")
	var realm string
	if hasRealm {
		if rlm == "" || strings.Contains(rlm, "@") {
			return spnParts{}, false
		}
		realm = rlm
	}
	svc, rest, hasSlash := strings.Cut(body, "/")
	if !hasSlash || svc == "" || rest == "" {
		return spnParts{}, false
	}
	// Preserve IPv6 literal without port (e.g. "[2001:db8::1]" or "2001:db8::1").
	if h, p, err := net.SplitHostPort(rest); err == nil {
		if h == "" || p == "" {
			return spnParts{}, false
		}
		return spnParts{service: svc, host: h, port: p, realm: realm}, true
	}
	host := strings.TrimPrefix(strings.TrimSuffix(rest, "]"), "[")
	if host == "" {
		return spnParts{}, false
	}
	return spnParts{service: svc, host: host, realm: realm}, true
}

func formatSPN(service, host, port, realm string) string {
	hostPart := host
	if port != "" {
		hostPart = net.JoinHostPort(host, port)
	}
	out := service + "/" + hostPart
	if realm != "" {
		out += "@" + realm
	}
	return out
}
