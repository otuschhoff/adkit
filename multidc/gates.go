package multidc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var errNilContext = errors.New("context must not be nil")

// KeyedLocks serializes concurrent operations per normalized string key
// (typically a canonical domain controller hostname) while respecting context
// cancellation while waiting.
type KeyedLocks struct {
	mu    sync.Mutex
	locks map[string]*keyLock
}

type keyLock struct {
	ch   chan struct{}
	refs int
}

// NewKeyedLocks returns an initialized [KeyedLocks] coordinator.
func NewKeyedLocks() *KeyedLocks {
	return &KeyedLocks{locks: make(map[string]*keyLock)}
}

// CanonicalHost normalizes a DC hostname for lock keying.
func CanonicalHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// Acquire acquires the exclusive lock for key, returning an idempotent unlock
// function. If ctx is canceled before the lock becomes available, Acquire
// returns ctx.Err().
func (k *KeyedLocks) Acquire(ctx context.Context, key string) (func(), error) {
	if ctx == nil {
		return nil, fmt.Errorf("acquire lock %q: %w", key, errNilContext)
	}
	if k == nil {
		return func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("acquire lock %q: %w", key, err)
	}
	entry := k.ref(key)
	select {
	case entry.ch <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-entry.ch
				k.unref(key, entry)
			})
		}, nil
	case <-ctx.Done():
		k.unref(key, entry)
		return nil, fmt.Errorf("acquire lock %q: %w", key, ctx.Err())
	}
}

func (k *KeyedLocks) ref(key string) *keyLock {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locks == nil {
		k.locks = make(map[string]*keyLock)
	}
	entry := k.locks[key]
	if entry == nil {
		entry = &keyLock{ch: make(chan struct{}, 1)}
		k.locks[key] = entry
	}
	entry.refs++
	return entry
}

func (k *KeyedLocks) unref(key string, entry *keyLock) {
	k.mu.Lock()
	defer k.mu.Unlock()
	entry.refs--
	if entry.refs == 0 && k.locks[key] == entry {
		delete(k.locks, key)
	}
}

// FanOut executes work(0..size-1) across up to width concurrent workers,
// stopping dispatch of new items once ctx is canceled and waiting for all
// started workers to finish before returning. It is a no-op if ctx or work is
// nil, size <= 0, or ctx is already canceled. If a worker panics, all started
// workers are joined before re-panicking the first recovered value on the
// caller's goroutine so background goroutines cannot crash the process.
func FanOut(ctx context.Context, size, width int, work func(int)) {
	if ctx == nil || work == nil || size <= 0 || ctx.Err() != nil {
		return
	}
	var (
		next       atomic.Int64
		workers    sync.WaitGroup
		panicMu    sync.Mutex
		firstPanic any
		hasPanic   bool
	)
	for range min(size, max(1, width)) {
		workers.Go(func() {
			defer recordFirstPanic(&panicMu, &firstPanic, &hasPanic)
			runFanOutWorker(ctx, size, &next, work)
		})
	}
	workers.Wait()
	if hasPanic {
		panic(firstPanic)
	}
}

func recordFirstPanic(mu *sync.Mutex, first *any, has *bool) {
	if recovered := recover(); recovered != nil {
		mu.Lock()
		if !*has {
			*first = recovered
			*has = true
		}
		mu.Unlock()
	}
}

func runFanOutWorker(ctx context.Context, size int, next *atomic.Int64, work func(int)) {
	for {
		if ctx.Err() != nil {
			return
		}
		idx := int(next.Add(1) - 1)
		if idx >= size {
			return
		}
		work(idx)
	}
}

// WaitBackoff waits for delay or until ctx is canceled. It returns true when
// the timer elapsed and false if ctx is nil or canceled first.
func WaitBackoff(ctx context.Context, delay time.Duration) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
