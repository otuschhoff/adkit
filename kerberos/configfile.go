package kerberos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/adkit/internal/fileguard"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
)

const (
	maxConfigFileBytes int64 = 1 << 20
	defaultKDCPort           = 88
)

// ConfigFile holds explicit Kerberos routing settings parsed from an
// application-supplied krb5.conf / krb5.ini file. It never reads ambient OS
// paths or KRB5_CONFIG implicitly.
type ConfigFile struct {
	DefaultRealm string
	DNSLookupKDC bool
	Realms       map[string][]string
}

// LoadConfigFile reads and parses a caller-supplied krb5.conf / krb5.ini file
// using bounded regular-file I/O. Relative paths are normalized via
// [filepath.Abs]. KDC entries without an explicit port default to port 88.
func LoadConfigFile(path string) (ConfigFile, error) {
	if strings.ContainsRune(path, 0) {
		return ConfigFile{}, errors.New("kerberos config path must not contain NUL bytes")
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return ConfigFile{}, errors.New("kerberos config path is required")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return ConfigFile{}, fmt.Errorf("resolve kerberos config path: %w", err)
	}
	body, err := fileguard.ReadRegularFile(absPath, maxConfigFileBytes)
	if err != nil {
		return ConfigFile{}, fmt.Errorf("read kerberos config %q: %w", absPath, err)
	}
	parsed, err := krbconfig.NewFromReader(bytes.NewReader(body))
	if err != nil {
		return ConfigFile{}, fmt.Errorf("parse kerberos config %q: %w", absPath, err)
	}
	return extractConfigFile(parsed)
}

func extractConfigFile(parsed *krbconfig.Config) (ConfigFile, error) {
	out := ConfigFile{
		DNSLookupKDC: parsed.LibDefaults.DNSLookupKDC,
		Realms:       make(map[string][]string, len(parsed.Realms)),
	}
	if rawDefault := strings.TrimSpace(parsed.LibDefaults.DefaultRealm); rawDefault != "" {
		normDefault, err := ValidateRealm(rawDefault)
		if err != nil {
			return ConfigFile{}, fmt.Errorf("default_realm %q: %w", rawDefault, err)
		}
		out.DefaultRealm = normDefault
	}
	for _, r := range parsed.Realms {
		rawRealm := strings.TrimSpace(r.Realm)
		if rawRealm == "" {
			continue
		}
		normRealm, err := ValidateRealm(rawRealm)
		if err != nil {
			return ConfigFile{}, fmt.Errorf("realm %q: %w", rawRealm, err)
		}
		kdcs, err := normalizeKDCList(r.KDC)
		if err != nil {
			return ConfigFile{}, fmt.Errorf("realm %q KDCs: %w", normRealm, err)
		}
		if len(kdcs) > 0 {
			out.Realms[normRealm] = kdcs
		}
	}
	return out, nil
}

// KDCs returns a defensive copy of normalized "host:port" KDC addresses
// configured for realm (case-insensitive), or nil when none are defined.
func (c ConfigFile) KDCs(realm string) []string {
	normRealm, err := ValidateRealm(realm)
	if err != nil || len(c.Realms) == 0 {
		return nil
	}
	return slices.Clone(c.Realms[normRealm])
}

// KDCProvider returns a [KDCProvider] that serves the explicit per-realm KDC
// addresses defined in c. Realms without explicit KDC entries return an error.
//
//nolint:ireturn // Returns the exported KDCProvider interface contract.
func (c ConfigFile) KDCProvider() KDCProvider {
	realms := make(map[string][]string, len(c.Realms))
	for r, list := range c.Realms {
		realms[r] = slices.Clone(list)
	}
	return KDCProviderFunc(func(ctx context.Context, realm string) ([]string, error) {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("resolve KDCs from config file: %w", err)
			}
		}
		normRealm, err := ValidateRealm(realm)
		if err != nil {
			return nil, fmt.Errorf("resolve KDCs from config file: %w", err)
		}
		list := realms[normRealm]
		if len(list) == 0 {
			return nil, fmt.Errorf("kerberos config file defines no KDCs for realm %q", normRealm)
		}
		return slices.Clone(list), nil
	})
}

// StaticKDCProvider validates and normalizes explicit KDC addresses ("host" or
// "host:port", defaulting to port 88) into a [KDCProvider].
//
//nolint:ireturn // Returns the exported KDCProvider interface contract.
func StaticKDCProvider(kdcs ...string) (KDCProvider, error) {
	normalized, err := normalizeKDCList(kdcs)
	if err != nil {
		return nil, err
	}
	if len(normalized) == 0 {
		return nil, errors.New("at least one KDC address is required")
	}
	return KDCProviderFunc(func(ctx context.Context, realm string) ([]string, error) {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("resolve static KDCs: %w", err)
			}
		}
		if _, err := ValidateRealm(realm); err != nil {
			return nil, fmt.Errorf("resolve static KDCs: %w", err)
		}
		return slices.Clone(normalized), nil
	}), nil
}

func normalizeKDCList(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, min(len(raw), MaxKDCs))
	for _, entry := range raw {
		addr, err := normalizeKDCAddress(entry)
		if err != nil {
			return nil, err
		}
		if addr == "" {
			continue
		}
		key := strings.ToLower(addr)
		if _, dup := seen[key]; dup {
			continue
		}
		if len(out) >= MaxKDCs {
			return nil, fmt.Errorf("KDC list exceeds maximum of %d addresses", MaxKDCs)
		}
		seen[key] = struct{}{}
		out = append(out, addr)
	}
	return out, nil
}

func normalizeKDCAddress(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.ContainsAny(s, " \t\r\n\x00") {
		return "", fmt.Errorf("invalid KDC address %q", raw)
	}
	// Strip optional MIT/gokrb5 tcp/ or udp/ transport prefix (e.g. "tcp/dc01:88").
	for _, prefix := range []string{"tcp/", "TCP/", "udp/", "UDP/"} {
		if strings.HasPrefix(s, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	host, portStr, err := splitKDCHostPort(s)
	if err != nil {
		return "", fmt.Errorf("invalid KDC address %q: %w", raw, err)
	}
	return net.JoinHostPort(host, portStr), nil
}

func splitKDCHostPort(s string) (string, string, error) {
	// Bare IPv6 literal without brackets (e.g. "2001:db8::1").
	if strings.Count(s, ":") > 1 && !strings.HasPrefix(s, "[") {
		if net.ParseIP(s) == nil {
			return "", "", errors.New("malformed IPv6 host")
		}
		return s, strconv.Itoa(defaultKDCPort), nil
	}
	if !strings.Contains(s, ":") {
		host := strings.TrimSuffix(s, ".")
		if host == "" {
			return "", "", errors.New("empty host")
		}
		return host, strconv.Itoa(defaultKDCPort), nil
	}
	return splitExplicitKDCHostPort(s)
}

func splitExplicitKDCHostPort(s string) (string, string, error) {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if net.ParseIP(inner) != nil {
			return inner, strconv.Itoa(defaultKDCPort), nil
		}
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", "", err //nolint:wrapcheck // Wrapped by caller with raw address.
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return "", "", errors.New("empty host")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", "", fmt.Errorf("invalid port %q", portStr)
	}
	return host, strconv.Itoa(port), nil
}
