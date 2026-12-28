package dnsname_test

import (
	"strings"
	"testing"

	"github.com/otuschhoff/adkit/internal/dnsname"
)

func TestLabelConformity(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		value string
		want  bool
	}{
		{name: "single letter", value: "a", want: true},
		{name: "single digit", value: "0", want: true},
		{name: "alnum with internal hyphen", value: "dc-01", want: true},
		{name: "max 63 chars", value: strings.Repeat("a", 63), want: true},
		{name: "over max 64 chars", value: strings.Repeat("a", 64), want: false},
		{name: "empty", value: "", want: false},
		{name: "leading hyphen", value: "-dc01", want: false},
		{name: "trailing hyphen", value: "dc01-", want: false},
		{name: "uppercase rejected", value: "DC01", want: false},
		{name: "underscore rejected", value: "_ldap", want: false},
		{name: "non-ascii rejected", value: "d\u00e4c01", want: false},
		{name: "dot rejected", value: "a.b", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := dnsname.Label(tc.value); got != tc.want {
				t.Fatalf("Label(%q) = %t, want %t", tc.value, got, tc.want)
			}
		})
	}
}

func TestValidConformity(t *testing.T) {
	t.Parallel()

	max253 := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	if len(max253) != 253 {
		t.Fatalf("fixture length = %d, want 253", len(max253))
	}
	over254 := max253 + "b"

	for _, tc := range []struct {
		name  string
		value string
		want  bool
	}{
		{name: "simple fqdn", value: "dc01.example.test", want: true},
		{name: "single label", value: "localhost", want: true},
		{name: "exact 253 byte limit", value: max253, want: true},
		{name: "254 byte over limit", value: over254, want: false},
		{name: "empty", value: "", want: false},
		{name: "trailing dot rejected", value: "dc01.example.test.", want: false},
		{name: "leading dot rejected", value: ".example.test", want: false},
		{name: "empty label rejected", value: "dc01..example.test", want: false},
		{name: "uppercase rejected", value: "DC01.example.test", want: false},
		{name: "invalid label inside name", value: "dc01.-bad.example.test", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := dnsname.Valid(tc.value); got != tc.want {
				t.Fatalf("Valid(%q) = %t, want %t", tc.value, got, tc.want)
			}
		})
	}
}
