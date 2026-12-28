// Package operationbudget carries an explicitly selected SDK operation budget.
package operationbudget

import (
	"context"
	"time"
)

type key struct{}

// With attaches a producer budget without changing the context's deadline.
// Non-positive durations are ignored; a nil ctx defaults to context.Background().
func With(ctx context.Context, timeout time.Duration) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		return ctx
	}
	return context.WithValue(ctx, key{}, timeout)
}

// Timeout returns the attached positive budget, or fallback if absent or ctx is nil.
func Timeout(ctx context.Context, fallback time.Duration) time.Duration {
	if ctx == nil {
		return fallback
	}
	if timeout, ok := ctx.Value(key{}).(time.Duration); ok && timeout > 0 {
		return timeout
	}
	return fallback
}

// Copy transfers only the budget from src to dst, if present.
func Copy(dst, src context.Context) context.Context {
	if dst == nil || src == nil {
		return dst
	}
	if timeout, ok := src.Value(key{}).(time.Duration); ok && timeout > 0 {
		return With(dst, timeout)
	}
	return dst
}
