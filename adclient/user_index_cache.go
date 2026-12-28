package adclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/otuschhoff/adkit/directory"
	"github.com/otuschhoff/adkit/internal/flight"
	"github.com/otuschhoff/adkit/observe"
)

const (
	defaultUserIndexTTL          = 5 * time.Minute
	defaultUserIndexErrorBackoff = 30 * time.Second
	defaultUserIndexFetchTimeout = 10 * time.Second
	userIndexFlightKey           = "user_index"
)

// UserIndexCacheOptions configures [NewUserIndexCache].
//
// Exactly one loader source must be configured:
//   - Client: borrows an existing [*Client] (caller owns closing it).
//   - OpenClient: opens a short-lived [*Client] per refresh and closes it once
//     the search finishes (ideal for periodic background enrichment where idle
//     LDAP connections should not be held open).
//   - Fetch: custom loader callback (useful for testing or custom pipelines).
type UserIndexCacheOptions struct {
	Client        *Client
	OpenClient    func() (*Client, error)
	Fetch         func(context.Context) (*directory.UserIndex, error)
	SearchOptions directory.UserSearchOptions
	// TTL controls how long a successful snapshot is served from memory
	// (default 5m).
	TTL time.Duration
	// ErrorBackoff controls how long a failed refresh suppresses retries so an
	// unreachable AD does not repeatedly stall callers (default 30s). A prior
	// warm snapshot is retained and continues to be served during backoff.
	ErrorBackoff time.Duration
	// FetchTimeout bounds each refresh attempt (default 10s).
	FetchTimeout time.Duration
	Hooks        observe.Hooks
	// Now optionally supplies a clock for deterministic testing.
	Now func() time.Time
}

// UserIndexCache maintains a bounded, TTL-cached, singleflight-coalesced
// [*directory.UserIndex] snapshot with negative-error backoff and panic
// recovery. It is safe for concurrent use; call [UserIndexCache.Close] on
// shutdown to drain any in-flight refresh.
type UserIndexCache struct {
	loader       func(context.Context) (*directory.UserIndex, error)
	ttl          time.Duration
	errorBackoff time.Duration
	now          func() time.Time
	flight       *flight.Group

	mu        sync.Mutex
	closed    bool
	index     *directory.UserIndex
	expiresAt time.Time
}

// NewUserIndexCache validates opts and constructs a [UserIndexCache] without
// performing any network I/O.
func NewUserIndexCache(opts UserIndexCacheOptions) (*UserIndexCache, error) {
	loader, err := resolveUserIndexLoader(opts)
	if err != nil {
		return nil, err
	}
	if opts.TTL < 0 || opts.ErrorBackoff < 0 || opts.FetchTimeout < 0 {
		return nil, errors.New("user index cache durations must be non-negative")
	}
	ttl := opts.TTL
	if ttl == 0 {
		ttl = defaultUserIndexTTL
	}
	backoff := opts.ErrorBackoff
	if backoff == 0 {
		backoff = defaultUserIndexErrorBackoff
	}
	timeout := opts.FetchTimeout
	if timeout == 0 {
		timeout = defaultUserIndexFetchTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &UserIndexCache{
		loader:       loader,
		ttl:          ttl,
		errorBackoff: backoff,
		now:          nowFn,
		flight:       flight.NewWithTimeout(opts.Hooks, timeout),
	}, nil
}

func resolveUserIndexLoader(opts UserIndexCacheOptions) (func(context.Context) (*directory.UserIndex, error), error) {
	configured := 0
	if opts.Client != nil {
		configured++
	}
	if opts.OpenClient != nil {
		configured++
	}
	if opts.Fetch != nil {
		configured++
	}
	if configured != 1 {
		return nil, errors.New("user index cache requires exactly one of Client, OpenClient, or Fetch")
	}
	if opts.Fetch != nil {
		return opts.Fetch, nil
	}
	searchOpts := normalizeUserIndexSearchOptions(opts.SearchOptions)
	if opts.Client != nil {
		client := opts.Client
		return func(ctx context.Context) (*directory.UserIndex, error) {
			return loadUserIndexFromClient(ctx, client, searchOpts)
		}, nil
	}
	openClient := opts.OpenClient
	return func(ctx context.Context) (*directory.UserIndex, error) {
		client, err := openClient()
		if err != nil {
			return nil, fmt.Errorf("open AD client for user index: %w", err)
		}
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			_ = client.Close(closeCtx)
			cancel()
		}()
		return loadUserIndexFromClient(ctx, client, searchOpts)
	}, nil
}

func normalizeUserIndexSearchOptions(opts directory.UserSearchOptions) directory.UserSearchOptions {
	if len(opts.Attributes) == 0 {
		opts.Attributes = directory.UserIndexAttributes()
	}
	if opts.MaxEntries == 0 {
		opts.MaxEntries = bulkMaxEntries
	}
	return opts
}

func loadUserIndexFromClient(
	ctx context.Context,
	client *Client,
	opts directory.UserSearchOptions,
) (*directory.UserIndex, error) {
	entries, err := client.SearchUsers(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("search AD users for index: %w", err)
	}
	return directory.NewUserIndex(entries), nil
}

// Get returns the current cached [*directory.UserIndex], refreshing it if
// expired. Errors (including recovered panics inside the loader) degrade
// gracefully by returning any previously cached index (or nil on cold failure)
// and applying ErrorBackoff. Use [UserIndexCache.GetWithError] if you need to
// observe refresh errors.
func (c *UserIndexCache) Get(ctx context.Context) *directory.UserIndex {
	idx, _ := c.GetWithError(ctx)
	return idx
}

// GetWithError returns the cached [*directory.UserIndex] along with any refresh
// error from the current call. On refresh failure, any previously cached
// snapshot is still returned alongside the error so callers can degrade
// gracefully while logging or alerting on the failure.
func (c *UserIndexCache) GetWithError(ctx context.Context) (*directory.UserIndex, error) {
	if c == nil {
		return nil, nil
	}
	if ctx == nil {
		return nil, errNilOperationContext
	}
	c.mu.Lock()
	closed := c.closed
	cached := c.index
	fresh := !c.expiresAt.IsZero() && c.now().Before(c.expiresAt)
	c.mu.Unlock()
	if closed {
		return cached, ErrClosed
	}
	if fresh {
		return cached, nil
	}
	if err := ctx.Err(); err != nil {
		return cached, err //nolint:wrapcheck // Preserve caller context cancellation.
	}

	raw, err, _ := c.flight.Do(ctx, userIndexFlightKey, func(workCtx context.Context) (any, error) {
		return c.refresh(workCtx)
	})
	if err != nil {
		c.mu.Lock()
		fallback := c.index
		c.mu.Unlock()
		if errors.Is(err, flight.ErrClosed) {
			return fallback, ErrClosed
		}
		return fallback, fmt.Errorf("refresh AD user index: %w", err)
	}
	idx, ok := raw.(*directory.UserIndex)
	if !ok {
		return cached, errors.New("unexpected user index flight result")
	}
	return idx, nil
}

func (c *UserIndexCache) refresh(ctx context.Context) (*directory.UserIndex, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if !c.expiresAt.IsZero() && c.now().Before(c.expiresAt) {
		cached := c.index
		c.mu.Unlock()
		return cached, nil
	}
	c.mu.Unlock()

	var succeeded bool
	defer func() {
		if !succeeded {
			c.mu.Lock()
			c.expiresAt = c.now().Add(c.errorBackoff)
			c.mu.Unlock()
		}
	}()

	idx, err := c.loader(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.index = idx
	c.expiresAt = c.now().Add(c.ttl)
	succeeded = true
	c.mu.Unlock()
	return idx, nil
}

// Invalidate clears the TTL expiry so the next [UserIndexCache.Get] triggers a
// fresh directory fetch while retaining the last known snapshot until the new
// fetch succeeds.
func (c *UserIndexCache) Invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.expiresAt = time.Time{}
	c.mu.Unlock()
}

// Close permanently stops new refreshes and drains any in-flight refresh.
func (c *UserIndexCache) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	if err := c.flight.Close(ctx); err != nil {
		return fmt.Errorf("close AD user index cache: %w", err)
	}
	return nil
}
