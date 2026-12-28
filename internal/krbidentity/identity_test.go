package krbidentity_test

import (
	"strings"
	"testing"

	"github.com/otuschhoff/adkit/internal/krbidentity"
)

func TestNormalize(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		principal     string
		realm         string
		wantPrincipal string
		wantRealm     string
		wantErr       bool
	}{
		{name: "empty both", wantPrincipal: "", wantRealm: ""},
		{name: "realm only uppercased", realm: "example.test", wantRealm: "EXAMPLE.TEST"},
		{name: "principal with separate realm", principal: "alice", realm: "example.test", wantPrincipal: "alice", wantRealm: "EXAMPLE.TEST"},
		{name: "principal with embedded realm", principal: "alice@example.test", wantPrincipal: "alice", wantRealm: "EXAMPLE.TEST"},
		{name: "multi-component service principal", principal: "ldap/dc01.example.test@example.test", realm: "EXAMPLE.TEST", wantPrincipal: "ldap/dc01.example.test", wantRealm: "EXAMPLE.TEST"},
		{name: "realm mismatch", principal: "alice@OTHER.TEST", realm: "EXAMPLE.TEST", wantErr: true},
		{name: "missing realm for explicit principal", principal: "alice", wantErr: true},
		{name: "empty trailing realm", principal: "alice@", wantErr: true},
		{name: "double at-sign", principal: "a@b@EXAMPLE.TEST", wantErr: true},
		{name: "empty component leading slash", principal: "/dc01@EXAMPLE.TEST", wantErr: true},
		{name: "empty component trailing slash", principal: "ldap/@EXAMPLE.TEST", wantErr: true},
		{name: "empty component consecutive slashes", principal: "ldap//dc01@EXAMPLE.TEST", wantErr: true},
		{name: "backslash in principal", principal: `alice\bob@EXAMPLE.TEST`, wantErr: true},
		{name: "whitespace in principal", principal: "alice bob@EXAMPLE.TEST", wantErr: true},
		{name: "nul in principal", principal: "alice\x00@EXAMPLE.TEST", wantErr: true},
		{name: "oversized principal", principal: strings.Repeat("a", 1025) + "@EXAMPLE.TEST", wantErr: true},
		{name: "oversized realm", realm: strings.Repeat("A", 255), wantErr: true},
		{name: "invalid realm delimiter slash", realm: "EX/AMPLE.TEST", wantErr: true},
		{name: "invalid realm delimiter colon", realm: "EXAMPLE:88", wantErr: true},
		{name: "invalid realm control char", realm: "EXAMPLE\x07.TEST", wantErr: true},
		{name: "invalid realm space", realm: "EXAMPLE .TEST", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotP, gotR, err := krbidentity.Normalize(tc.principal, tc.realm)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Normalize(%q, %q) = (%q, %q, nil), want error", tc.principal, tc.realm, gotP, gotR)
				}
				return
			}
			if err != nil || gotP != tc.wantPrincipal || gotR != tc.wantRealm {
				t.Fatalf("Normalize(%q, %q) = (%q, %q, %v), want (%q, %q, nil)", tc.principal, tc.realm, gotP, gotR, err, tc.wantPrincipal, tc.wantRealm)
			}
		})
	}
}

func TestLDAPService(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		host    string
		realm   string
		want    string
		wantErr bool
	}{
		{name: "plain host", host: "dc01.example.test", want: "ldap/dc01.example.test"},
		{name: "trailing dot stripped", host: "dc01.example.test.", want: "ldap/dc01.example.test"},
		{name: "host and realm", host: "dc01.example.test.", realm: "EXAMPLE.TEST", want: "ldap/dc01.example.test@EXAMPLE.TEST"},
		{name: "empty host", host: "", wantErr: true},
		{name: "dot-only host", host: ".", wantErr: true},
		{name: "host with slash", host: "dc01/evil", wantErr: true},
		{name: "host with at", host: "dc01@evil", wantErr: true},
		{name: "host with control char", host: "dc01\x01.example.test", wantErr: true},
		{name: "host with space", host: "dc01 .example.test", wantErr: true},
		{name: "oversized host", host: strings.Repeat("a", 256), wantErr: true},
		{name: "invalid realm", host: "dc01.example.test", realm: "BAD/REALM", wantErr: true},
		{name: "realm with control char", host: "dc01.example.test", realm: "BAD\x00REALM", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := krbidentity.LDAPService(tc.host, tc.realm)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("LDAPService(%q, %q) = %q, want error", tc.host, tc.realm, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("LDAPService(%q, %q) = (%q, %v), want (%q, nil)", tc.host, tc.realm, got, err, tc.want)
			}
		})
	}
}
