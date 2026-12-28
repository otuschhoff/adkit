package adclient

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/otuschhoff/adkit/directory"
	"github.com/otuschhoff/adkit/internal/flight"
	adldap "github.com/otuschhoff/adkit/ldap"
)

const rootDSEFlightKey = "rootdse"

var _ directory.BaseDNProvider = (*Client)(nil)

func cloneRootDSE(meta directory.RootDSEMetadata) directory.RootDSEMetadata {
	meta.SupportedControls = slices.Clone(meta.SupportedControls)
	return meta
}

func (client *Client) cachedBaseDN() string {
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.base
}

func (client *Client) cachedRootDSE() (directory.RootDSEMetadata, bool) {
	client.mu.Lock()
	defer client.mu.Unlock()
	if !client.rootDSEValid {
		return directory.RootDSEMetadata{}, false
	}
	return cloneRootDSE(client.rootDSE), true
}

func (client *Client) storeBaseDN(base string) {
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.options.BaseDN == "" && base != "" {
		client.base = base
	}
}

func (client *Client) storeRootDSE(meta directory.RootDSEMetadata) {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.rootDSE = cloneRootDSE(meta)
	client.rootDSEValid = true
	if client.base == "" && client.options.BaseDN == "" && meta.DefaultNamingContext != "" {
		client.base = meta.DefaultNamingContext
	}
}

func (client *Client) resetCachedRootDSE(base string) {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.base = base
	client.rootDSE = directory.RootDSEMetadata{}
	client.rootDSEValid = false
}

// RootDSE returns the connected controller's verified [directory.RootDSEMetadata].
//
// Special cases and caching semantics:
//   - Caching: the verified metadata is cached per active LDAP controller
//     session so repeated lookups incur zero additional LDAP round-trips.
//     Switching to a different domain controller (failover) or closing the
//     client automatically invalidates the cached metadata.
//   - Coalescing: concurrent cold callers share a single in-flight RootDSE
//     query via an internal singleflight group; individual caller context
//     cancellation stops only that caller unless it is the last waiter.
//   - No negative caching: transient RootDSE or transport failures are never
//     cached, so a subsequent call retries cleanly once a controller is
//     reachable.
//   - Immutability: returned metadata is a caller-owned copy whose
//     SupportedControls slice may be mutated safely without affecting the cache.
func (client *Client) RootDSE(ctx context.Context) (directory.RootDSEMetadata, error) {
	if client == nil {
		return directory.RootDSEMetadata{}, ErrClosed
	}
	if ctx == nil {
		return directory.RootDSEMetadata{}, errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return directory.RootDSEMetadata{}, err //nolint:wrapcheck // Preserve the caller's exact context error.
	}
	client.mu.Lock()
	closed := client.closed
	valid := client.rootDSEValid
	cached := client.rootDSE
	client.mu.Unlock()
	if closed {
		return directory.RootDSEMetadata{}, ErrClosed
	}
	if valid {
		return cloneRootDSE(cached), nil
	}

	raw, err, _ := client.rootDSEFlight.Do(ctx, rootDSEFlightKey, func(workCtx context.Context) (any, error) {
		return client.fetchRootDSE(workCtx)
	})
	if err != nil {
		if errors.Is(err, flight.ErrClosed) {
			return directory.RootDSEMetadata{}, ErrClosed
		}
		return directory.RootDSEMetadata{}, fmt.Errorf("read directory root DSE: %w", err)
	}
	meta, ok := raw.(directory.RootDSEMetadata)
	if !ok {
		return directory.RootDSEMetadata{}, errors.New("unexpected RootDSE flight result")
	}
	return cloneRootDSE(meta), nil
}

func (client *Client) fetchRootDSE(ctx context.Context) (directory.RootDSEMetadata, error) {
	var meta directory.RootDSEMetadata
	result := client.initialReadResult()
	err := client.runRead(ctx, "ad_rootdse", func(opCtx context.Context) error {
		return client.read(opCtx, false, &result, func(search *searcher, _ string) (*adldap.Entry, error) {
			if cached, ok := client.cachedRootDSE(); ok {
				meta = cached
				return nil, nil
			}
			readMeta, readErr := directory.ReadRootDSE(opCtx, search)
			if readErr != nil {
				return nil, fmt.Errorf("read directory root DSE: %w", readErr)
			}
			client.storeRootDSE(readMeta)
			meta = readMeta
			return nil, nil
		})
	})
	if err != nil {
		return directory.RootDSEMetadata{}, err
	}
	return cloneRootDSE(meta), nil
}

// BaseDN returns the validated search base DN for the targeted Active Directory
// domain.
//
// Resolution order (zero LDAP I/O on fast paths):
//  1. Explicit [Options.BaseDN] / [ADOptions.BaseDN] if configured on the client.
//  2. Cached defaultNamingContext already verified for the active controller
//     (populated by [Client.RootDSE], [Client.FindUnique], or [Client.PinEndpoint]).
//  3. Singleflight-coalesced [Client.RootDSE] lookup against the active controller.
//
// Client implements [directory.BaseDNProvider], so callers passing client to
// [directory.SearchUsers], [directory.SearchGroups], or [directory.ResolveBaseDN]
// with an empty baseDN benefit from this caching and coalescing automatically.
func (client *Client) BaseDN(ctx context.Context) (string, error) {
	if client == nil {
		return "", ErrClosed
	}
	if ctx == nil {
		return "", errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return "", err //nolint:wrapcheck // Preserve the caller's exact context error.
	}
	client.mu.Lock()
	closed := client.closed
	explicit := client.options.BaseDN
	cached := client.base
	client.mu.Unlock()
	if closed {
		return "", ErrClosed
	}
	if explicit != "" {
		return explicit, nil
	}
	if cached != "" {
		return cached, nil
	}
	meta, err := client.RootDSE(ctx)
	if err != nil {
		return "", err
	}
	if meta.DefaultNamingContext == "" {
		return "", fmt.Errorf("read default naming context: %w", directory.ErrMissingAttribute)
	}
	return meta.DefaultNamingContext, nil
}

// SearchUsers runs a bounded structured Active Directory user search using
// [directory.SearchUsers]. When opts.BaseDN is empty, [directory.SearchScopeDomain]
// automatically uses the client's cached/coalesced [Client.BaseDN], while
// [directory.SearchScopeForest] searches with an empty base DN against a
// Global Catalog endpoint.
func (client *Client) SearchUsers(ctx context.Context, opts directory.UserSearchOptions) ([]*adldap.Entry, error) {
	if client == nil {
		return nil, ErrClosed
	}
	return directory.SearchUsers(ctx, client, "", opts) //nolint:wrapcheck // Preserve the directory package's structured search error.
}

// SearchGroups runs a bounded structured Active Directory group search using
// [directory.SearchGroups]. See [Client.SearchUsers] for empty opts.BaseDN
// auto-resolution and [directory.SearchScope] semantics.
func (client *Client) SearchGroups(ctx context.Context, opts directory.GroupSearchOptions) ([]*adldap.Entry, error) {
	if client == nil {
		return nil, ErrClosed
	}
	return directory.SearchGroups(ctx, client, "", opts) //nolint:wrapcheck // Preserve the directory package's structured search error.
}
