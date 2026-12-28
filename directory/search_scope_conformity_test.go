package directory_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adkit/directory"
	adldap "github.com/otuschhoff/adkit/ldap"
	"github.com/otuschhoff/adkit/schema"
)

type recordingQuerier struct {
	rootDSECalls atomic.Int32
	queryCalls   atomic.Int32
	lastReq      adldap.SearchRequest
	rootEntry    *adldap.Entry
	rootErr      error
	entries      []adldap.Entry
}

func (q *recordingQuerier) Query(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
	if req.BaseDN == "" && req.Scope == adldap.ScopeBaseObject {
		q.rootDSECalls.Add(1)
		if q.rootErr != nil {
			return nil, q.rootErr
		}
		if q.rootEntry == nil {
			return nil, nil
		}
		return []adldap.Entry{*q.rootEntry}, nil
	}
	q.queryCalls.Add(1)
	q.lastReq = req
	return q.entries, nil
}

type providerQuerier struct {
	recordingQuerier
	baseDNCalls atomic.Int32
	baseDN      string
	baseDNErr   error
}

func (p *providerQuerier) BaseDN(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p.baseDNCalls.Add(1)
	return p.baseDN, p.baseDNErr
}

func defaultRootDSEEntry(nc string) *adldap.Entry {
	attrs := []adldap.Attribute{
		{Name: schema.RootDSEDNSHostName, Values: [][]byte{[]byte("dc01.example.test")}},
	}
	if nc != "" {
		attrs = append(attrs, adldap.Attribute{
			Name:   schema.RootDSEDefaultNamingContext,
			Values: [][]byte{[]byte(nc)},
		})
	}
	return &adldap.Entry{DN: "", Attributes: attrs}
}

func TestResolveBaseDN_Conformity(t *testing.T) {
	t.Parallel()

	t.Run("explicit baseDN skips BaseDNProvider and RootDSE", func(t *testing.T) {
		t.Parallel()
		q := &providerQuerier{baseDN: "DC=default,DC=test"}
		got, err := directory.ResolveBaseDN(t.Context(), q, "OU=Users,DC=example,DC=test")
		if err != nil || got != "OU=Users,DC=example,DC=test" {
			t.Fatalf("ResolveBaseDN(explicit) = (%q, %v)", got, err)
		}
		if q.baseDNCalls.Load() != 0 || q.rootDSECalls.Load() != 0 {
			t.Fatalf("expected 0 provider/RootDSE calls, got base=%d root=%d", q.baseDNCalls.Load(), q.rootDSECalls.Load())
		}
	})

	t.Run("empty baseDN prefers BaseDNProvider over RootDSE", func(t *testing.T) {
		t.Parallel()
		q := &providerQuerier{
			baseDN:           "DC=example,DC=test",
			recordingQuerier: recordingQuerier{rootEntry: defaultRootDSEEntry("DC=unused,DC=test")},
		}
		got, err := directory.ResolveBaseDN(t.Context(), q, "")
		if err != nil || got != "DC=example,DC=test" {
			t.Fatalf("ResolveBaseDN(provider) = (%q, %v)", got, err)
		}
		if q.baseDNCalls.Load() != 1 || q.rootDSECalls.Load() != 0 {
			t.Fatalf("calls: baseDN=%d rootDSE=%d, want 1 and 0", q.baseDNCalls.Load(), q.rootDSECalls.Load())
		}
	})

	t.Run("empty baseDN falls back to RootDSE on plain Querier", func(t *testing.T) {
		t.Parallel()
		q := &recordingQuerier{rootEntry: defaultRootDSEEntry("DC=fallback,DC=test")}
		got, err := directory.ResolveBaseDN(t.Context(), q, "")
		if err != nil || got != "DC=fallback,DC=test" {
			t.Fatalf("ResolveBaseDN(fallback) = (%q, %v)", got, err)
		}
		if q.rootDSECalls.Load() != 1 {
			t.Fatalf("rootDSECalls = %d, want 1", q.rootDSECalls.Load())
		}
	})

	t.Run("validation and error cases fail closed", func(t *testing.T) {
		t.Parallel()
		if _, err := directory.ResolveBaseDN(t.Context(), nil, ""); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("nil querier err = %v, want ErrMalformed", err)
		}
		q := &recordingQuerier{rootEntry: defaultRootDSEEntry("DC=example,DC=test")}
		var nilCtx context.Context
		if _, err := directory.ResolveBaseDN(nilCtx, q, ""); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("nil ctx err = %v, want ErrMalformed", err)
		}
		if _, err := directory.ResolveBaseDN(t.Context(), q, "not-a-valid-dn"); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("invalid explicit DN err = %v, want ErrMalformed", err)
		}

		// Provider returning error, empty string, or malformed DN.
		boom := errors.New("dc unreachable")
		if _, err := directory.ResolveBaseDN(t.Context(), &providerQuerier{baseDNErr: boom}, ""); !errors.Is(err, boom) {
			t.Fatalf("provider error = %v, want %v", err, boom)
		}
		if _, err := directory.ResolveBaseDN(t.Context(), &providerQuerier{baseDN: ""}, ""); !errors.Is(err, directory.ErrMissingAttribute) {
			t.Fatalf("empty provider BaseDN err = %v, want ErrMissingAttribute", err)
		}
		if _, err := directory.ResolveBaseDN(t.Context(), &providerQuerier{baseDN: "bad-dn"}, ""); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("malformed provider BaseDN err = %v, want ErrMalformed", err)
		}

		// Plain Querier with missing defaultNamingContext in RootDSE.
		noNC := &recordingQuerier{rootEntry: defaultRootDSEEntry("")}
		if _, err := directory.ResolveBaseDN(t.Context(), noNC, ""); !errors.Is(err, directory.ErrMissingAttribute) {
			t.Fatalf("missing defaultNamingContext err = %v, want ErrMissingAttribute", err)
		}

		// Canceled context returns context.Canceled without I/O.
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := directory.ResolveBaseDN(canceled, q, ""); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
		}
		if q.rootDSECalls.Load() != 0 {
			t.Fatalf("canceled context still queried RootDSE (%d times)", q.rootDSECalls.Load())
		}
	})
}

func TestSearchUsersAndGroups_AutoBaseDNAndDirectoryScope(t *testing.T) {
	t.Parallel()

	sampleUser := adldap.Entry{
		DN: "CN=Alice,OU=Staff,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
		},
	}
	sampleGroup := adldap.Entry{
		DN: "CN=Admins,OU=Groups,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("Admins")}},
		},
	}

	t.Run("domain scope with empty baseDN uses BaseDNProvider", func(t *testing.T) {
		t.Parallel()
		q := &providerQuerier{
			baseDN:           "DC=example,DC=test",
			recordingQuerier: recordingQuerier{entries: []adldap.Entry{sampleUser}},
		}
		rows, err := directory.SearchUsers(t.Context(), q, "", directory.UserSearchOptions{
			Attributes: []string{schema.AttrSAMAccountName},
		})
		if err != nil || len(rows) != 1 || rows[0].Text(schema.AttrSAMAccountName) != "alice" {
			t.Fatalf("SearchUsers = (%+v, %v)", rows, err)
		}
		if q.lastReq.BaseDN != "DC=example,DC=test" || q.lastReq.Scope != adldap.ScopeWholeSubtree {
			t.Fatalf("unexpected SearchRequest: %+v", q.lastReq)
		}
		if q.baseDNCalls.Load() != 1 || q.rootDSECalls.Load() != 0 {
			t.Fatalf("expected 1 BaseDNProvider call and 0 RootDSE calls, got %d and %d", q.baseDNCalls.Load(), q.rootDSECalls.Load())
		}
	})

	t.Run("domain scope with empty baseDN falls back to RootDSE on plain Querier", func(t *testing.T) {
		t.Parallel()
		q := &recordingQuerier{
			rootEntry: defaultRootDSEEntry("DC=plain,DC=test"),
			entries:   []adldap.Entry{sampleGroup},
		}
		rows, err := directory.SearchGroups(t.Context(), q, "", directory.GroupSearchOptions{
			Attributes: []string{schema.AttrSAMAccountName},
		})
		if err != nil || len(rows) != 1 || rows[0].Text(schema.AttrSAMAccountName) != "Admins" {
			t.Fatalf("SearchGroups = (%+v, %v)", rows, err)
		}
		if q.lastReq.BaseDN != "DC=plain,DC=test" || q.rootDSECalls.Load() != 1 {
			t.Fatalf("unexpected fallback search: req=%+v rootDSECalls=%d", q.lastReq, q.rootDSECalls.Load())
		}
	})

	t.Run("opts.BaseDN overrides default domain base without querying RootDSE", func(t *testing.T) {
		t.Parallel()
		q := &providerQuerier{
			baseDN:           "DC=example,DC=test",
			recordingQuerier: recordingQuerier{entries: []adldap.Entry{sampleUser}},
		}
		rows, err := directory.SearchUsers(t.Context(), q, "", directory.UserSearchOptions{
			BaseDN: "OU=Contractors,DC=example,DC=test",
		})
		if err != nil || len(rows) != 1 {
			t.Fatalf("SearchUsers(opts.BaseDN) = (%+v, %v)", rows, err)
		}
		if q.lastReq.BaseDN != "OU=Contractors,DC=example,DC=test" || q.baseDNCalls.Load() != 0 {
			t.Fatalf("expected OU override without BaseDNProvider call: req=%+v calls=%d", q.lastReq, q.baseDNCalls.Load())
		}
	})

	t.Run("matching baseDN arg and opts.BaseDN accepted; conflicting bases fail closed", func(t *testing.T) {
		t.Parallel()
		q := &recordingQuerier{entries: []adldap.Entry{sampleUser}}
		if _, err := directory.SearchUsers(t.Context(), q, "OU=Staff,DC=example,DC=test", directory.UserSearchOptions{
			BaseDN: "ou=staff,dc=example,dc=test",
		}); err != nil {
			t.Fatalf("case-equivalent bases should succeed, got %v", err)
		}
		if _, err := directory.SearchUsers(t.Context(), q, "OU=Staff,DC=example,DC=test", directory.UserSearchOptions{
			BaseDN: "OU=Other,DC=example,DC=test",
		}); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("conflicting bases err = %v, want ErrMalformed", err)
		}
	})

	t.Run("forest scope sends RFC 4511 empty BaseDN with ScopeWholeSubtree and zero RootDSE calls", func(t *testing.T) {
		t.Parallel()
		q := &providerQuerier{
			baseDN:           "DC=example,DC=test",
			recordingQuerier: recordingQuerier{entries: []adldap.Entry{sampleUser}},
		}
		rows, err := directory.SearchUsers(t.Context(), q, "", directory.UserSearchOptions{
			SearchScope: directory.SearchScopeForest,
			Attributes:  []string{schema.AttrSAMAccountName, schema.AttrMail},
		})
		if err != nil || len(rows) != 1 {
			t.Fatalf("SearchUsers(forest) = (%+v, %v)", rows, err)
		}
		if q.lastReq.BaseDN != "" || q.lastReq.Scope != adldap.ScopeWholeSubtree {
			t.Fatalf("forest SearchRequest = %+v, want empty BaseDN + ScopeWholeSubtree", q.lastReq)
		}
		if q.baseDNCalls.Load() != 0 || q.rootDSECalls.Load() != 0 {
			t.Fatalf("forest scope must not query BaseDNProvider/RootDSE: base=%d root=%d", q.baseDNCalls.Load(), q.rootDSECalls.Load())
		}

		// Forest scope with explicit subtree DN validates and forwards it.
		if _, err := directory.SearchGroups(t.Context(), q, "", directory.GroupSearchOptions{
			BaseDN:      "DC=child,DC=example,DC=test",
			SearchScope: directory.SearchScopeForest,
		}); err != nil {
			t.Fatalf("SearchGroups(forest+explicit base): %v", err)
		}
		if q.lastReq.BaseDN != "DC=child,DC=example,DC=test" {
			t.Fatalf("forest explicit base = %q", q.lastReq.BaseDN)
		}
	})

	t.Run("unknown SearchScope fails closed", func(t *testing.T) {
		t.Parallel()
		q := &recordingQuerier{}
		if _, err := directory.SearchUsers(t.Context(), q, "", directory.UserSearchOptions{
			SearchScope: directory.SearchScope("trusted_domains"),
		}); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("unknown SearchScope err = %v, want ErrMalformed", err)
		}
		if _, err := directory.SearchGroups(t.Context(), q, "", directory.GroupSearchOptions{
			SearchScope: directory.SearchScope("bogus"),
		}); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("unknown GroupSearchOptions SearchScope err = %v, want ErrMalformed", err)
		}
	})
}
