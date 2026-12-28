// Package krbidentity shares nonsecret Kerberos identity constraint validation.
package krbidentity

import (
	"errors"
	"strings"
)

const (
	maxRealmLength     = 254
	maxPrincipalLength = 1024
	maxHostLength      = 255
)

// Normalize separates and validates a Kerberos principal and its uppercased realm.
func Normalize(principal, realm string) (string, string, error) {
	realm = strings.ToUpper(realm)
	if principal != "" {
		var err error
		principal, realm, err = normalizePrincipal(principal, realm)
		if err != nil {
			return "", "", err
		}
	}
	if !isValidRealm(realm) {
		return "", "", errors.New("invalid Kerberos realm")
	}
	return principal, realm, nil
}

func isValidRealm(realm string) bool {
	if len(realm) > maxRealmLength {
		return false
	}
	for _, character := range realm {
		if character < '!' || character > '~' || strings.ContainsRune(`/\@:`, character) {
			return false
		}
	}
	return true
}

func normalizePrincipal(principal, realm string) (string, string, error) {
	if len(principal) > maxPrincipalLength || strings.ContainsAny(principal, "\\\x00\r\n\t ") {
		return "", "", errors.New("invalid Kerberos principal")
	}
	if separator := strings.LastIndex(principal, "@"); separator >= 0 {
		supplied := strings.ToUpper(principal[separator+1:])
		if supplied == "" || (realm != "" && realm != supplied) {
			return "", "", errors.New("principal and configured realm disagree")
		}
		principal, realm = principal[:separator], supplied
	}
	if principal == "" || strings.Contains(principal, "@") {
		return "", "", errors.New("invalid Kerberos principal")
	}
	for component := range strings.SplitSeq(principal, "/") {
		if component == "" {
			return "", "", errors.New("empty Kerberos principal component")
		}
	}
	if realm == "" {
		return "", "", errors.New("explicit principal requires a realm")
	}
	return principal, realm, nil
}

// LDAPService builds a service principal for the supplied LDAP hostname and optional realm.
func LDAPService(host, realm string) (string, error) {
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || len(trimmed) > maxHostLength || !isValidSPNHost(trimmed) {
		return "", errors.New("exact LDAP hostname required")
	}
	spn := "ldap/" + trimmed
	if realm != "" {
		if !isValidRealm(realm) {
			return "", errors.New("invalid Kerberos realm")
		}
		spn += "@" + realm
	}
	return spn, nil
}

func isValidSPNHost(host string) bool {
	for _, character := range host {
		if character < '!' || character > '~' || strings.ContainsRune(`/@\`, character) {
			return false
		}
	}
	return true
}
