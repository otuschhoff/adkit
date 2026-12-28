package keytab_test

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/kerberos/keytab"
	krbkeytab "github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestAccountPrincipals(t *testing.T) {
	t.Parallel()

	entries := []keytab.EntryMetadata{
		{Realm: "EXAMPLE.TEST", Components: []string{"HTTP", "app.example.test"}},
		{Realm: "example.test", Components: []string{"HOST01$"}},
		{Realm: "EXAMPLE.TEST", Components: []string{"host01$"}}, // duplicate differing only in case
		{Realm: "OTHER.TEST", Components: []string{"otheruser"}},
		{Realm: "EXAMPLE.TEST", Components: []string{"svc-mail"}},
		{Realm: "EXAMPLE.TEST", Components: []string{"host", "host01.example.test"}},
		{Realm: "EXAMPLE.TEST", Components: []string{"svc-mail"}}, // exact duplicate
	}

	got, err := keytab.AccountPrincipals(entries, "example.test")
	want := []string{"HOST01$@EXAMPLE.TEST", "svc-mail@EXAMPLE.TEST"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("AccountPrincipals = (%v, %v), want (%v, nil)", got, err, want)
	}

	// Only SPNs in realm -> error.
	spnOnly := []keytab.EntryMetadata{
		{Realm: "EXAMPLE.TEST", Components: []string{"HTTP", "app.example.test"}},
	}
	if _, err := keytab.AccountPrincipals(spnOnly, "EXAMPLE.TEST"); err == nil {
		t.Fatal("expected error when no single-component principals match")
	}

	// Invalid realm -> error.
	for _, badRealm := range []string{"", " ", "BAD/REALM", "BAD@REALM"} {
		if _, err := keytab.AccountPrincipals(entries, badRealm); err == nil {
			t.Fatalf("AccountPrincipals(%q) succeeded", badRealm)
		}
	}
}

func TestSelectAccountPrincipalAndResolvePath(t *testing.T) {
	t.Parallel()

	single := []keytab.EntryMetadata{
		{Realm: "EXAMPLE.TEST", Components: []string{"svc_seki"}, Enctype: 18, KeyLength: 32},
		{Realm: "EXAMPLE.TEST", Components: []string{"svc_seki"}, Enctype: 17, KeyLength: 16},
	}

	// 1. Unique service account with omitted realm & explicit principal.
	sel, err := keytab.SelectAccountPrincipal(single, "", "")
	if err != nil || sel.Principal != "svc_seki@EXAMPLE.TEST" || sel.Source != "keytab_account" {
		t.Fatalf("SelectAccountPrincipal(unique) = (%+v, %v)", sel, err)
	}

	// 2. Explicit short name qualifies with inferred realm.
	sel2, err := keytab.SelectAccountPrincipal(single, "svc_seki", "")
	if err != nil || sel2.Principal != "svc_seki@EXAMPLE.TEST" || sel2.Source != "explicit" {
		t.Fatalf("SelectAccountPrincipal(short) = (%+v, %v)", sel2, err)
	}

	// 3. Ambiguous accounts fail closed when explicit is empty, succeed when explicit is given.
	ambiguous := []keytab.EntryMetadata{
		{Realm: "EXAMPLE.TEST", Components: []string{"svc_a"}, Enctype: 18, KeyLength: 32},
		{Realm: "EXAMPLE.TEST", Components: []string{"svc_b"}, Enctype: 18, KeyLength: 32},
	}
	if _, ambErr := keytab.SelectAccountPrincipal(ambiguous, "", "EXAMPLE.TEST"); ambErr == nil {
		t.Fatal("expected ambiguity error for multiple accounts")
	}
	sel3, err := keytab.SelectAccountPrincipal(ambiguous, "svc_b", "EXAMPLE.TEST")
	if err != nil || sel3.Principal != "svc_b@EXAMPLE.TEST" {
		t.Fatalf("SelectAccountPrincipal(explicit ambiguous) = (%+v, %v)", sel3, err)
	}

	// 4. Multiple realms fail closed when realm is omitted.
	multiRealm := []keytab.EntryMetadata{
		{Realm: "ONE.TEST", Components: []string{"svc_a"}, Enctype: 18, KeyLength: 32},
		{Realm: "TWO.TEST", Components: []string{"svc_b"}, Enctype: 18, KeyLength: 32},
	}
	if _, mrErr := keytab.SelectAccountPrincipal(multiRealm, "", ""); mrErr == nil {
		t.Fatal("expected multi-realm error when realm is omitted")
	}

	// 5. Unusable key (weak/wrong-length) fails closed.
	weak := []keytab.EntryMetadata{
		{Realm: "EXAMPLE.TEST", Components: []string{"svc_a"}, Enctype: 23, KeyLength: 16},
	}
	if _, weakErr := keytab.SelectAccountPrincipal(weak, "", ""); weakErr == nil {
		t.Fatal("expected unusable key error")
	}

	// 6. ResolvePath strips FILE:/WRFILE: prefixes and rejects bad schemes/NUL.
	got, err := keytab.ResolvePath("FILE:svc.keytab")
	if err != nil || !filepath.IsAbs(got) || filepath.Base(got) != "svc.keytab" {
		t.Fatalf("ResolvePath(FILE:) = (%q, %v)", got, err)
	}
	got2, err := keytab.ResolvePath("wrfile:svc.keytab")
	if err != nil || !filepath.IsAbs(got2) || filepath.Base(got2) != "svc.keytab" {
		t.Fatalf("ResolvePath(wrfile:) = (%q, %v)", got2, err)
	}
	for _, bad := range []string{"", " ", "FILE:", "MEMORY:kt", "KCM:0", "a\x00b"} {
		if _, badErr := keytab.ResolvePath(bad); badErr == nil {
			t.Fatalf("ResolvePath(%q) succeeded unexpectedly", bad)
		}
	}
}

func TestInspectAndSelectAccount(t *testing.T) {
	t.Parallel()

	ktPath := filepath.Join(t.TempDir(), "svc.keytab")
	writePrivateKeytabFixture(t, ktPath, "svc_app", "CORP.EXAMPLE.TEST")

	// 1. FILE: prefix with omitted principal & realm infers both from unique account entry.
	acct, err := keytab.InspectAndSelectAccount("FILE:"+ktPath, "", "")
	if err != nil {
		t.Fatalf("InspectAndSelectAccount(inferred): %v", err)
	}
	if acct.Path != ktPath || acct.Principal != "svc_app@CORP.EXAMPLE.TEST" || acct.Realm != "CORP.EXAMPLE.TEST" || acct.Source != "keytab_account" {
		t.Fatalf("unexpected AccountKeytab: %+v", acct)
	}

	// 2. Explicit short name qualifies with inferred realm.
	acct2, err := keytab.InspectAndSelectAccount(ktPath, "svc_app", "")
	if err != nil || acct2.Principal != "svc_app@CORP.EXAMPLE.TEST" || acct2.Source != "explicit" {
		t.Fatalf("InspectAndSelectAccount(short): (%+v, %v)", acct2, err)
	}

	// 3. Missing file or unsupported scheme fails closed.
	if _, missErr := keytab.InspectAndSelectAccount(filepath.Join(t.TempDir(), "missing.keytab"), "", ""); missErr == nil {
		t.Fatal("expected missing keytab error")
	}
	if _, schemeErr := keytab.InspectAndSelectAccount("MEMORY:kt", "", ""); schemeErr == nil {
		t.Fatal("expected unsupported scheme error")
	}
}

func writePrivateKeytabFixture(t *testing.T, path, principal, realm string) {
	t.Helper()
	kt := krbkeytab.New()
	if err := kt.AddEntry(principal, realm, []byte("SyntheticKeytabPass!"), time.Now(), 1, 18); err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	if err := kt.WriteFile(path); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}
