package directory_test

import (
	"sync"
	"testing"

	"github.com/otuschhoff/adkit/directory"
	adldap "github.com/otuschhoff/adkit/ldap"
	"github.com/otuschhoff/adkit/schema"
)

func makeUserEntry(dn string, attrs map[string][]string) *adldap.Entry {
	out := make([]adldap.Attribute, 0, len(attrs))
	for k, vals := range attrs {
		raw := make([][]byte, 0, len(vals))
		for _, v := range vals {
			raw = append(raw, []byte(v))
		}
		out = append(out, adldap.Attribute{Name: k, Values: raw})
	}
	return &adldap.Entry{DN: dn, Attributes: out}
}

func TestUserIndex_MatchPrecedenceAmbiguityAndEdgeCases(t *testing.T) {
	t.Parallel()

	// Defensive copy check on UserIndexAttributes.
	attrs1 := directory.UserIndexAttributes()
	attrs1[0] = "MUTATED"
	if attrs2 := directory.UserIndexAttributes(); attrs2[0] != schema.AttrSAMAccountName {
		t.Fatalf("UserIndexAttributes was mutated: %v", attrs2)
	}

	entries := []*adldap.Entry{
		nil, // nil entry must be skipped safely
		makeUserEntry("CN=NoSAM,DC=example,DC=test", map[string][]string{
			schema.AttrMail: {"nosam@example.test"},
		}),
		makeUserEntry("CN=John Doe,DC=example,DC=test", map[string][]string{
			schema.AttrSAMAccountName:    {"JDoe"},
			schema.AttrMail:              {"john.doe@example.test"},
			schema.AttrUserPrincipalName: {"jdoe@corp.example.test"},
			schema.AttrProxyAddresses: {
				"SMTP:john.doe@example.test",
				"smtp:j.doe@legacy.example.test",
				"x500:/o=Org/ou=Admin/cn=jdoe",
				"sip:john.doe@example.test",
				"smtp:",
			},
			schema.AttrGivenName:      {"John"},
			schema.AttrSurname:        {"Doe"},
			schema.AttrEmployeeNumber: {"001042"},
		}),
		// Duplicate entry for same sAMAccountName (different case) must NOT mark keys ambiguous.
		makeUserEntry("CN=John Doe Dup,DC=example,DC=test", map[string][]string{
			schema.AttrSAMAccountName: {"jdoe"},
			schema.AttrMail:           {"JOHN.DOE@EXAMPLE.TEST"},
			schema.AttrGivenName:      {"John"},
			schema.AttrSurname:        {"Doe"},
		}),
		// Two distinct users sharing the same full name and colliding employee ID ("007" vs "7").
		makeUserEntry("CN=Alex Smith 1,DC=example,DC=test", map[string][]string{
			schema.AttrSAMAccountName:    {"asmith1"},
			schema.AttrMail:              {"alex.smith1@example.test"},
			schema.AttrUserPrincipalName: {"alex@sub1.example.test"},
			schema.AttrGivenName:         {"Alex"},
			schema.AttrSurname:           {"Smith"},
			schema.AttrEmployeeNumber:    {"007"},
		}),
		makeUserEntry("CN=Alex Smith 2,DC=example,DC=test", map[string][]string{
			schema.AttrSAMAccountName:    {"asmith2"},
			schema.AttrMail:              {"alex.smith2@example.test"},
			schema.AttrUserPrincipalName: {"alex@sub2.example.test"},
			schema.AttrGivenName:         {"Alex"},
			schema.AttrSurname:           {"Smith"},
			schema.AttrEmployeeID:        {"7"},
		}),
		// Unique employeeID & all-zero employeeNumber edge case.
		makeUserEntry("CN=Maria Meier,DC=example,DC=test", map[string][]string{
			schema.AttrSAMAccountName: {"mmeier"},
			schema.AttrMail:           {"maria.meier@example.test"},
			schema.AttrGivenName:      {"Maria"},
			schema.AttrSurname:        {"Meier"},
			schema.AttrEmployeeID:     {"5555"},
			schema.AttrEmployeeNumber: {"0000"},
		}),
	}

	idx := directory.NewUserIndex(entries)
	if idx.Len() != 4 {
		t.Fatalf("Len() = %d, want 4", idx.Len())
	}

	cases := []struct {
		name  string
		query directory.UserMatchQuery
		want  string
	}{
		{name: "direct sAMAccountName login", query: directory.UserMatchQuery{Login: "JDOE"}, want: "jdoe"},
		{name: "DOMAIN backslash login", query: directory.UserMatchQuery{Login: `CORP\jdoe`}, want: "jdoe"},
		{name: "UPN login", query: directory.UserMatchQuery{Login: "jdoe@corp.example.test"}, want: "jdoe"},
		{name: "ambiguous UPN local-part login rejected", query: directory.UserMatchQuery{Login: "alex"}, want: ""},
		{name: "primary mail", query: directory.UserMatchQuery{Email: "John.Doe@Example.Test"}, want: "jdoe"},
		{name: "proxy smtp address", query: directory.UserMatchQuery{Email: "j.doe@legacy.example.test"}, want: "jdoe"},
		{name: "non-smtp x500 proxy ignored", query: directory.UserMatchQuery{Email: "/o=org/ou=admin/cn=jdoe"}, want: ""},
		{name: "employeeNumber strips leading zeros on AD side", query: directory.UserMatchQuery{EmployeeID: "1042"}, want: "jdoe"},
		{name: "employeeNumber matches exact padded value", query: directory.UserMatchQuery{EmployeeID: "001042"}, want: "jdoe"},
		{name: "employeeID strips leading zeros on query side", query: directory.UserMatchQuery{EmployeeID: "0005555"}, want: "mmeier"},
		{name: "all-zero employeeNumber preserved", query: directory.UserMatchQuery{EmployeeID: "0000"}, want: "mmeier"},
		{name: "ambiguous zero-normalized employeeID rejected", query: directory.UserMatchQuery{EmployeeID: "7"}, want: ""},
		{name: "unambiguous givenName + surname", query: directory.UserMatchQuery{GivenName: "Maria", Surname: "Meier"}, want: "mmeier"},
		{name: "ambiguous givenName + surname rejected", query: directory.UserMatchQuery{GivenName: "Alex", Surname: "Smith"}, want: ""},
		{name: "ambiguous name resolved by unique email", query: directory.UserMatchQuery{Email: "alex.smith2@example.test", GivenName: "Alex", Surname: "Smith"}, want: "asmith2"},
		{name: "empty query returns empty", query: directory.UserMatchQuery{}, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := idx.Match(tc.query); got != tc.want {
				t.Fatalf("Match(%+v) = %q, want %q", tc.query, got, tc.want)
			}
		})
	}

	// Nil receiver safety.
	var nilIdx *directory.UserIndex
	if nilIdx.Len() != 0 || nilIdx.Match(directory.UserMatchQuery{Login: "jdoe"}) != "" {
		t.Fatal("nil UserIndex must return zero values")
	}

	// Concurrent reads are race-free.
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if got := idx.Match(directory.UserMatchQuery{EmployeeID: "1042"}); got != "jdoe" {
				t.Errorf("concurrent Match = %q, want jdoe", got)
			}
		})
	}
	wg.Wait()
}
