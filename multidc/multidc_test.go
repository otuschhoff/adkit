package multidc_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	adldap "github.com/otuschhoff/adkit/ldap"
	"github.com/otuschhoff/adkit/multidc"
	"github.com/otuschhoff/adkit/schema"
)

type fakePrepared struct {
	dispatch func(context.Context) (multidc.WriteResult, error)
	closed   *atomic.Int32
}

func (f fakePrepared) Dispatch(ctx context.Context) (multidc.WriteResult, error) {
	return f.dispatch(ctx)
}

func (f fakePrepared) Close(context.Context) error {
	f.closed.Add(1)
	return nil
}

type fakeFloodTarget struct {
	prepare func(context.Context, multidc.Replica) (multidc.PreparedWrite, error)
	observe func(context.Context, multidc.Replica) (multidc.Observation, error)
}

func (f fakeFloodTarget) Prepare(ctx context.Context, r multidc.Replica) (multidc.PreparedWrite, error) { //nolint:ireturn // Implements multidc.FloodTarget test double.
	return f.prepare(ctx, r)
}

func (f fakeFloodTarget) Observe(ctx context.Context, r multidc.Replica) (multidc.Observation, error) {
	return f.observe(ctx, r)
}

func TestKeyedLocksSerializesSameHost(t *testing.T) {
	t.Parallel()
	locks := multidc.NewKeyedLocks()
	unlock, err := locks.Acquire(t.Context(), multidc.CanonicalHost("DC1.EXAMPLE.TEST."))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, acquireErr := locks.Acquire(ctx, "dc1.example.test"); !errors.Is(acquireErr, context.DeadlineExceeded) {
		t.Fatalf("second acquire err = %v, want DeadlineExceeded", acquireErr)
	}
	unlock()
	unlock2, err := locks.Acquire(t.Context(), "dc1.example.test")
	if err != nil {
		t.Fatalf("acquire after unlock: %v", err)
	}
	unlock2()
}

func TestFloodPrepareDispatchAndVerify(t *testing.T) {
	t.Parallel()
	var closed atomic.Int32
	var observes atomic.Int32

	replicas := []multidc.Replica{
		{Host: "dc1.example.test", Role: multidc.RoleWritable},
		{Host: "dc2.example.test", Role: multidc.RoleWritable},
		{Host: "rodc1.example.test", Role: multidc.RoleRODC},
	}

	target := fakeFloodTarget{
		prepare: func(_ context.Context, r multidc.Replica) (multidc.PreparedWrite, error) {
			if r.Host == "dc2.example.test" {
				return nil, multidc.ErrNoop
			}
			return fakePrepared{
				closed: &closed,
				dispatch: func(context.Context) (multidc.WriteResult, error) {
					return multidc.WriteResult{Outcome: multidc.WriteApplied, At: time.Now().UTC()}, nil
				},
			}, nil
		},
		observe: func(_ context.Context, _ multidc.Replica) (multidc.Observation, error) {
			observes.Add(1)
			return multidc.Observation{Status: multidc.VerifyVerified, ObservedAt: time.Now().UTC()}, nil
		},
	}

	rows, err := multidc.Flood(t.Context(), replicas, target, multidc.FloodOptions{
		Workers: 3,
		PerDC:   time.Second,
		Verify:  2 * time.Second,
		Gates:   multidc.NewKeyedLocks(),
	})
	if err != nil {
		t.Fatalf("Flood error = %v", err)
	}
	if closed.Load() != 1 {
		t.Fatalf("closed = %d, want 1", closed.Load())
	}
	if rows[0].Write.Outcome != multidc.WriteApplied || rows[1].Write.Outcome != multidc.WriteNoop || rows[2].Write.Outcome != multidc.WriteNotApplicable {
		t.Fatalf("outcomes = %+v", rows)
	}
}

func TestDiffAndCheckDrift(t *testing.T) {
	t.Parallel()
	a := multidc.Identity{GUID: "0001", Account: "a"}
	b := multidc.Identity{GUID: "0002", Account: "b"}
	c := multidc.Identity{GUID: "0003", Account: "c"}

	actions, adds, removes := multidc.Diff([]multidc.Identity{a, c}, []multidc.Identity{a, b})
	if adds != 1 || removes != 1 || len(actions) != 2 {
		t.Fatalf("Diff = (%+v, %d, %d)", actions, adds, removes)
	}
	if actions[0].Action != multidc.ActionRemove || actions[0].User.GUID != "0002" ||
		actions[1].Action != multidc.ActionAdd || actions[1].User.GUID != "0003" {
		t.Fatalf("unexpected actions: %+v", actions)
	}

	retained, err := multidc.CheckDrift(actions, []multidc.Action{actions[1]})
	if err != nil || len(retained) != 1 || retained[0].User.GUID != "0003" {
		t.Fatalf("CheckDrift subset = (%+v, %v)", retained, err)
	}
	if _, err := multidc.CheckDrift(actions, []multidc.Action{{Action: multidc.ActionAdd, User: a}}); !errors.Is(err, multidc.ErrDrift) {
		t.Fatalf("CheckDrift unapproved = %v, want ErrDrift", err)
	}
}

type funcQuerier func(context.Context, adldap.SearchRequest) ([]adldap.Entry, error)

func (f funcQuerier) Query(ctx context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
	return f(ctx, req)
}

func TestReadVersionedMembersDetectsUSNChange(t *testing.T) {
	t.Parallel()
	const groupDN = "CN=Grp,DC=example,DC=test"
	page := 0
	q := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		page++
		if page == 1 {
			return []adldap.Entry{{
				DN: groupDN,
				Attributes: []adldap.Attribute{
					{Name: "uSNChanged", Values: [][]byte{[]byte("100")}},
					{Name: schema.AttrMember + ";range=0-0", Values: [][]byte{[]byte("CN=Alice,DC=example,DC=test")}},
				},
			}}, nil
		}
		return []adldap.Entry{{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				{Name: "uSNChanged", Values: [][]byte{[]byte("101")}},
				{Name: schema.AttrMember + ";range=1-*", Values: [][]byte{[]byte("CN=Bob,DC=example,DC=test")}},
			},
		}}, nil
	})

	if _, _, err := multidc.ReadVersionedMembers(t.Context(), q, groupDN, 10, "", nil); !errors.Is(err, multidc.ErrUSNChanged) {
		t.Fatalf("err = %v, want ErrUSNChanged", err)
	}
}

func TestValidWritableRoster(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		replicas []multidc.Replica
		want     bool
	}{
		{name: "empty", want: false},
		{name: "rodc only", replicas: []multidc.Replica{{Host: "r1.example.test", Role: multidc.RoleRODC}}, want: false},
		{name: "writable and rodc", replicas: []multidc.Replica{
			{Host: "dc1.example.test", Role: multidc.RoleWritable},
			{Host: "r1.example.test", Role: multidc.RoleRODC},
		}, want: true},
		{name: "unknown role", replicas: []multidc.Replica{
			{Host: "dc1.example.test", Role: multidc.RoleWritable},
			{Host: "dc2.example.test", Role: "unknown"},
		}, want: false},
		{name: "duplicate canonical host", replicas: []multidc.Replica{
			{Host: "DC1.example.test.", Role: multidc.RoleWritable},
			{Host: "dc1.example.test", Role: multidc.RoleRODC},
		}, want: false},
		{name: "empty host", replicas: []multidc.Replica{{Host: " ", Role: multidc.RoleWritable}}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := multidc.ValidWritableRoster(tc.replicas); got != tc.want {
				t.Fatalf("ValidWritableRoster() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestStrictReadCanceledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	replicas := []multidc.Replica{
		{Host: "dc1.example.test", Role: multidc.RoleWritable},
		{Host: "dc2.example.test", Role: multidc.RoleWritable},
	}
	outcomes := multidc.StrictRead(ctx, replicas, 2, time.Second, func(callCtx context.Context, _ multidc.Replica) (int, error) {
		return 0, callCtx.Err()
	})
	if len(outcomes) != len(replicas) {
		t.Fatalf("len(outcomes) = %d, want %d", len(outcomes), len(replicas))
	}
	for i, outcome := range outcomes {
		if outcome.Replica.Host != replicas[i].Host {
			t.Fatalf("outcome[%d].Replica = %+v, want %+v", i, outcome.Replica, replicas[i])
		}
		if !errors.Is(outcome.Err, context.Canceled) {
			t.Fatalf("outcome[%d].Err = %v, want context.Canceled", i, outcome.Err)
		}
	}
}

func TestGatesNilInputsAndPanicSafety(t *testing.T) {
	t.Parallel()

	var nilCtx context.Context
	locks := multidc.NewKeyedLocks()
	if unlock, err := locks.Acquire(nilCtx, "dc1"); err == nil || unlock != nil {
		t.Fatalf("Acquire(nil) = (unlock!=nil:%t, %v), want error", unlock != nil, err)
	}
	var nilLocks *multidc.KeyedLocks
	if unlock, err := nilLocks.Acquire(nilCtx, "dc1"); err == nil || unlock != nil {
		t.Fatalf("nil.Acquire(nil) = (unlock!=nil:%t, %v), want error", unlock != nil, err)
	}

	// FanOut with nil ctx or nil work must be a safe no-op.
	multidc.FanOut(nilCtx, 3, 2, func(int) { t.Error("work called with nil ctx") })
	multidc.FanOut(t.Context(), 3, 2, nil)

	// FanOut re-panics worker panics on the caller's goroutine after joining workers.
	func() {
		defer func() {
			if r := recover(); r != "worker boom" {
				t.Fatalf("expected recovered panic %q, got %v", "worker boom", r)
			}
		}()
		multidc.FanOut(t.Context(), 4, 2, func(i int) {
			if i == 1 {
				panic("worker boom")
			}
		})
	}()

	// WaitBackoff with nil or already-canceled ctx returns false deterministically,
	// even when delay <= 0.
	if multidc.WaitBackoff(nilCtx, 0) {
		t.Fatal("WaitBackoff(nil, 0) = true, want false")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for range 20 {
		if multidc.WaitBackoff(canceled, 0) {
			t.Fatal("WaitBackoff(canceled, 0) = true, want false")
		}
	}
}
