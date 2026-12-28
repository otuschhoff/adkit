// Package dnsname validates ASCII DNS routing identities.
package dnsname

import "strings"

// RFC 1035 §2.3.4 DNS routing name limits (without trailing root dot).
const (
	maxLabelLength = 63
	maxNameLength  = 253
)

// Label reports whether value is a lowercase ASCII DNS routing label.
func Label(value string) bool {
	if len(value) == 0 || len(value) > maxLabelLength || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}

// Valid reports whether value is a lowercase ASCII DNS routing name without a trailing dot.
func Valid(value string) bool {
	if len(value) == 0 || len(value) > maxNameLength {
		return false
	}
	for label := range strings.SplitSeq(value, ".") {
		if !Label(label) {
			return false
		}
	}
	return true
}
