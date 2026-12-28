package operationbudget_test

import (
	"context"
	"testing"
	"time"

	"github.com/otuschhoff/adkit/internal/operationbudget"
)

func TestBudgetRoundTripAndNilSafety(t *testing.T) {
	t.Parallel()

	const fallback = 5 * time.Second
	var nilCtx context.Context

	if got := operationbudget.Timeout(nilCtx, fallback); got != fallback {
		t.Fatalf("Timeout(nil) = %v, want %v", got, fallback)
	}
	if got := operationbudget.Timeout(t.Context(), fallback); got != fallback {
		t.Fatalf("Timeout(unscoped) = %v, want %v", got, fallback)
	}

	scoped := operationbudget.With(t.Context(), 2*time.Second)
	if got := operationbudget.Timeout(scoped, fallback); got != 2*time.Second {
		t.Fatalf("Timeout(scoped) = %v, want 2s", got)
	}

	// Non-positive budgets are ignored and fall back cleanly.
	if got := operationbudget.Timeout(operationbudget.With(t.Context(), 0), fallback); got != fallback {
		t.Fatalf("Timeout(0) = %v, want %v", got, fallback)
	}
	if got := operationbudget.Timeout(operationbudget.With(t.Context(), -time.Second), fallback); got != fallback {
		t.Fatalf("Timeout(-1s) = %v, want %v", got, fallback)
	}

	// Nil parent in With produces a valid non-nil context.
	fromNil := operationbudget.With(nilCtx, 3*time.Second)
	if fromNil == nil || operationbudget.Timeout(fromNil, fallback) != 3*time.Second {
		t.Fatalf("With(nil, 3s) failed: ctx=%v timeout=%v", fromNil, operationbudget.Timeout(fromNil, fallback))
	}

	// Copy transfers only the budget, and tolerates nil src or dst.
	copied := operationbudget.Copy(t.Context(), scoped)
	if got := operationbudget.Timeout(copied, fallback); got != 2*time.Second {
		t.Fatalf("Copy timeout = %v, want 2s", got)
	}
	if got := operationbudget.Copy(t.Context(), nilCtx); operationbudget.Timeout(got, fallback) != fallback {
		t.Fatalf("Copy(ctx, nil) timeout = %v, want %v", operationbudget.Timeout(got, fallback), fallback)
	}
	if got := operationbudget.Copy(nilCtx, scoped); got != nil {
		t.Fatalf("Copy(nil, scoped) = %v, want nil", got)
	}
}
