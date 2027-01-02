package directory_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adkit/directory"
	adldap "github.com/otuschhoff/adkit/ldap"
	"github.com/otuschhoff/adkit/syntax"
)

type changePasswordRecorder struct {
	requests      []adldap.MutationRequest
	capturedOld   []byte
	capturedNew   []byte
	capturedOldCp []byte
	capturedNewCp []byte
}

func (r *changePasswordRecorder) Mutate(_ context.Context, req adldap.MutationRequest) (adldap.MutationResult, error) {
	r.requests = append(r.requests, req)
	for _, ch := range req.Changes {
		if ch.Attribute.Name != "unicodePwd" || len(ch.Attribute.Values) != 1 {
			continue
		}
		switch ch.Operation {
		case adldap.MutationDeleteValues:
			r.capturedOld = ch.Attribute.Values[0]
			r.capturedOldCp = bytes.Clone(ch.Attribute.Values[0])
		case adldap.MutationAddValues:
			r.capturedNew = ch.Attribute.Values[0]
			r.capturedNewCp = bytes.Clone(ch.Attribute.Values[0])
		case adldap.MutationReplaceValues:
		}
	}
	return adldap.MutationResult{Outcome: adldap.MutationApplied}, nil
}

func TestChangeUserPasswordAtomicDeleteAddAndBufferZeroing(t *testing.T) {
	t.Parallel()
	const userDN = "CN=svc-app,OU=Services,DC=example,DC=test"
	oldPW := []byte("Old-Service-Secret-01!")
	newPW := []byte("New-Service-Secret-02!@#")

	wantOld, err := syntax.EncodeUnicodePwd(oldPW)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wantOld)
	wantNew, err := syntax.EncodeUnicodePwd(newPW)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wantNew)

	rec := &changePasswordRecorder{}
	if err := directory.ChangeUserPassword(t.Context(), rec, userDN, oldPW, newPW); err != nil {
		t.Fatalf("ChangeUserPassword: %v", err)
	}
	if len(rec.requests) != 1 {
		t.Fatalf("expected 1 atomic Modify request, got %d", len(rec.requests))
	}
	req := rec.requests[0]
	if req.Operation != adldap.MutationModify || req.DN != userDN || len(req.Changes) != 2 {
		t.Fatalf("unexpected request shape: %+v", req)
	}
	if req.Changes[0].Operation != adldap.MutationDeleteValues || req.Changes[1].Operation != adldap.MutationAddValues {
		t.Fatalf("expected delete followed by add, got %v then %v", req.Changes[0].Operation, req.Changes[1].Operation)
	}
	if !bytes.Equal(rec.capturedOldCp, wantOld) || !bytes.Equal(rec.capturedNewCp, wantNew) {
		t.Fatal("encoded unicodePwd values do not match expected UTF-16LE encodings")
	}
	if !bytes.Equal(rec.capturedOld, make([]byte, len(rec.capturedOld))) {
		t.Fatalf("ChangeUserPassword did not zero old unicodePwd buffer: %x", rec.capturedOld)
	}
	if !bytes.Equal(rec.capturedNew, make([]byte, len(rec.capturedNew))) {
		t.Fatalf("ChangeUserPassword did not zero new unicodePwd buffer: %x", rec.capturedNew)
	}
}

func TestChangeUserPasswordValidationErrors(t *testing.T) {
	t.Parallel()
	const validDN = "CN=svc-app,OU=Services,DC=example,DC=test"
	rec := &changePasswordRecorder{}

	var nilCtx context.Context
	if err := directory.ChangeUserPassword(nilCtx, rec, validDN, []byte("old"), []byte("new")); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("nil context err = %v, want ErrMalformed", err)
	}
	if err := directory.ChangeUserPassword(t.Context(), nil, validDN, []byte("old"), []byte("new")); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("nil mutator err = %v, want ErrMalformed", err)
	}
	if err := directory.ChangeUserPassword(t.Context(), rec, "not-a-dn", []byte("old"), []byte("new")); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("bad DN err = %v, want ErrMalformed", err)
	}
	if err := directory.ChangeUserPassword(t.Context(), rec, validDN, nil, []byte("new")); !errors.Is(err, syntax.ErrMalformed) {
		t.Fatalf("empty old password err = %v, want syntax.ErrMalformed", err)
	}
	if err := directory.ChangeUserPassword(t.Context(), rec, validDN, []byte("old"), []byte("bad\x00pw")); !errors.Is(err, syntax.ErrMalformed) {
		t.Fatalf("NUL new password err = %v, want syntax.ErrMalformed", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := directory.ChangeUserPassword(canceled, rec, validDN, []byte("old"), []byte("new")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
	}
}
