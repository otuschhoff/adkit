// Package keytab inspects private keytabs without exposing their key material.
package keytab

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/otuschhoff/adkit/internal/keytabfile"
)

type (
	// EntryMetadata describes a keytab entry without exposing key material.
	EntryMetadata = keytabfile.EntryMetadata
	// Selection records the selected principal and its source.
	Selection = keytabfile.Selection
)

// Inspect returns detached metadata from a bounded, private keytab file.
func Inspect(path string) ([]EntryMetadata, error) {
	kt, err := keytabfile.Load(path)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original file policy or decode error.
	}
	defer keytabfile.Erase(kt)
	return keytabfile.Metadata(kt), nil
}

// SelectPrincipal chooses an identity with usable AES keys, preferring explicit configuration and then the hostname.
func SelectPrincipal(entries []EntryMetadata, explicit, shortName, realm string) (Selection, error) {
	return keytabfile.SelectPrincipal(entries, explicit, shortName, realm) //nolint:wrapcheck // Preserve the original selection error.
}

// Matches compares realms and ordered principal components without regard to case.
func Matches(realm string, components []string, otherRealm string, otherComponents []string) bool {
	return keytabfile.Matches(realm, components, otherRealm, otherComponents)
}

// ParsePrincipal accepts a fully qualified, unescaped principal in the given realm.
func ParsePrincipal(explicit, realm string) ([]string, error) {
	return keytabfile.ParsePrincipal(explicit, realm) //nolint:wrapcheck // Preserve the original validation error.
}

// NormalizePrincipal qualifies raw with @UPPER(realm) when raw has no '@',
// validates it via [ParsePrincipal], and returns the canonical
// "<comp1>/<comp2>@<REALM>" form.
func NormalizePrincipal(raw, realm string) (string, error) {
	raw = strings.TrimSpace(raw)
	realm = strings.TrimSpace(realm)
	if raw == "" || realm == "" {
		return "", errors.New("principal and realm are required")
	}
	upperRealm := strings.ToUpper(realm)
	candidate := raw
	if !strings.Contains(raw, "@") {
		candidate = raw + "@" + upperRealm
	}
	components, err := ParsePrincipal(candidate, upperRealm)
	if err != nil {
		return "", err
	}
	return strings.Join(components, "/") + "@" + upperRealm, nil
}

// AccountPrincipals returns deduplicated, order-preserving single-component
// user or machine account principals ("<name>@<REALM>") matching realm
// case-insensitively, excluding multi-component service principals.
func AccountPrincipals(entries []EntryMetadata, realm string) ([]string, error) {
	return keytabfile.AccountPrincipals(entries, realm) //nolint:wrapcheck // Preserve the original enumeration error.
}

// InspectAccountPrincipals inspects the private keytab at path and returns its
// deduplicated single-component account principals for realm along with the
// total number of keytab entries inspected.
func InspectAccountPrincipals(path, realm string) ([]string, int, error) {
	entries, err := Inspect(path)
	if err != nil {
		return nil, 0, fmt.Errorf("inspect keytab: %w", err)
	}
	principals, err := AccountPrincipals(entries, realm)
	if err != nil {
		return nil, len(entries), fmt.Errorf("select keytab account principals: %w", err)
	}
	return principals, len(entries), nil
}

// SelectAccountPrincipal chooses a single-component user, service, or machine
// account principal with usable AES keys from entries. When realm is empty, it
// is inferred from explicit ("user@REALM") or a unique realm in entries. Bare
// short names in explicit are qualified with the resolved realm.
func SelectAccountPrincipal(entries []EntryMetadata, explicit, realm string) (Selection, error) {
	return keytabfile.SelectAccountPrincipal(entries, explicit, realm) //nolint:wrapcheck // Preserve the original selection error.
}

// AccountKeytab holds the normalized absolute keytab path and the selected
// single-component user, service, or machine account principal and realm.
type AccountKeytab struct {
	Path      string
	Principal string
	Realm     string
	Source    string
}

// InspectAndSelectAccount normalizes rawPath (stripping optional "FILE:" or
// "WRFILE:" prefixes via [ResolvePath]), inspects the private keytab via
// [Inspect], and selects a single-component account principal with usable AES
// keys via [SelectAccountPrincipal]. When realm is omitted, it is inferred from
// explicit ("user@REALM") or a unique realm in the keytab.
func InspectAndSelectAccount(rawPath, explicit, realm string) (AccountKeytab, error) {
	absPath, err := ResolvePath(rawPath)
	if err != nil {
		return AccountKeytab{}, err
	}
	entries, err := Inspect(absPath)
	if err != nil {
		return AccountKeytab{}, fmt.Errorf("inspect keytab %q: %w", absPath, err)
	}
	sel, err := SelectAccountPrincipal(entries, explicit, realm)
	if err != nil {
		return AccountKeytab{}, fmt.Errorf("select account principal from %q: %w", absPath, err)
	}
	resolvedRealm := strings.ToUpper(strings.TrimSpace(realm))
	if resolvedRealm == "" {
		if _, rlm, ok := strings.Cut(sel.Principal, "@"); ok {
			resolvedRealm = strings.ToUpper(strings.TrimSpace(rlm))
		}
	}
	return AccountKeytab{
		Path:      absPath,
		Principal: sel.Principal,
		Realm:     resolvedRealm,
		Source:    sel.Source,
	}, nil
}

// ResolvePath normalizes a keytab path (optionally prefixed with "FILE:" or
// "WRFILE:") to a clean absolute filesystem path. Unsupported Kerberos keytab
// schemes (such as "MEMORY:" or "KCM:"), empty paths, and NUL bytes are
// rejected fail-closed.
func ResolvePath(raw string) (string, error) {
	return resolvePathForOS(raw, runtime.GOOS == "windows")
}

func resolvePathForOS(raw string, windowsPaths bool) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("keytab path must not contain NUL bytes")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("keytab path is required")
	}
	path, err := stripKeytabScheme(trimmed, windowsPaths)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve keytab path: %w", err)
	}
	return abs, nil
}

func stripKeytabScheme(trimmed string, windowsPaths bool) (string, error) {
	colon := strings.IndexByte(trimmed, ':')
	if colon < 0 {
		return trimmed, nil
	}
	// Preserve Windows drive-letter paths such as C:\path\to\svc.keytab.
	if windowsPaths && colon == 1 && isASCIIAlpha(trimmed[0]) {
		return trimmed, nil
	}
	scheme := strings.ToUpper(trimmed[:colon])
	if scheme != "FILE" && scheme != "WRFILE" {
		return "", fmt.Errorf("unsupported keytab scheme %q", trimmed[:colon])
	}
	rest := strings.TrimSpace(trimmed[colon+1:])
	if rest == "" {
		return "", errors.New("keytab path is empty after FILE: prefix")
	}
	return rest, nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
