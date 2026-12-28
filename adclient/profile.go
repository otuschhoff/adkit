package adclient

import (
	"time"

	adldap "github.com/otuschhoff/adkit/ldap"
)

const (
	bulkPageSize         = 500
	bulkMaxEntries       = 20_000
	bulkMaxBytes         = 32 << 20
	bulkOperationTimeout = 10 * time.Second
)

type (
	// ReadProfile configures deadlines and policy for LDAP reads.
	ReadProfile = adldap.ReadProfile
	// PagingPolicy selects how LDAP search paging is handled.
	PagingPolicy = adldap.PagingPolicy
)

const (
	// PagingAutomatic lets the read engine manage paging.
	PagingAutomatic = adldap.PagingAutomatic
	// PagingUnpaged requests a search without paging.
	PagingUnpaged = adldap.PagingUnpaged
)

// ErrInvalidReadProfile indicates that a read profile failed validation.
var ErrInvalidReadProfile = adldap.ErrInvalidReadProfile

// DefaultReadProfile returns the default LDAP read policy and limits.
func DefaultReadProfile() ReadProfile { return adldap.DefaultReadProfile() }

// BulkReadProfile returns a bounded, referral-safe [ReadProfile] tuned for
// domain-wide directory scans, exports, and user-enrichment caches (500-entry
// pages, 20,000 max entries, 32 MiB max bytes, 10s operation timeout, and
// IgnoreSearchReferences: true so domain-root searches skip DomainDnsZones,
// ForestDnsZones, and Configuration search references without failing).
func BulkReadProfile() ReadProfile {
	profile := DefaultReadProfile()
	profile.PageSize = bulkPageSize
	profile.MaxEntries = bulkMaxEntries
	profile.MaxBytes = bulkMaxBytes
	profile.OperationTimeout = bulkOperationTimeout
	profile.IgnoreSearchReferences = true
	return profile
}

// ReadProfile returns the effective immutable profile without admission/I/O.
func (client *Client) ReadProfile() ReadProfile {
	if client == nil {
		return DefaultReadProfile()
	}
	return client.options.ReadProfile
}

// WithReadProfile creates a separately closed lane borrowing the same routing,
// authentication, trust and hooks. It never changes the parent's queue/profile
// or grants permission. SDK-owned parent credentials must outlive the borrower.
func (client *Client) WithReadProfile(profile ReadProfile) (*Client, error) {
	if client == nil {
		return nil, ErrClosed
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return nil, ErrClosed
	}
	options := client.options
	options.ReadProfile = profile
	return New(options)
}
