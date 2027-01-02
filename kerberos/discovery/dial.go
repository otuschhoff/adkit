package discovery

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"

	locate "github.com/otuschhoff/adkit/discovery"
	"github.com/otuschhoff/adkit/internal/endpointdial"
	"github.com/otuschhoff/adkit/internal/kdc"
)

const kpasswdPort = "464"

// DialContext uses the locator's addresses, never an ambient DNS resolver.
// Credential owners select this automatically unless given an explicit dialer.
// It admits both the SRV-advertised Kerberos KDC address and RFC 3244 kpasswd
// (port 464) on any KDC host present in the locator snapshot.
//
//nolint:nonamedreturns // Preserve the frozen public SDK declaration.
func (provider *Provider) DialContext(ctx context.Context, network, address string) (connection net.Conn, resultErr error) {
	if ctx == nil || network != "udp" && network != "tcp" {
		return nil, errors.New("bounded UDP/TCP dial context required")
	}
	snapshot, err := provider.locator.Snapshot(locate.RoleKerberos)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original snapshot error.
	}
	reqHost, reqPort, splitErr := net.SplitHostPort(address)
	normReqHost := strings.TrimSuffix(reqHost, ".")
	var addresses []string
	for _, candidate := range snapshot.Candidates {
		if candidate.Address() == address {
			for _, ip := range candidate.Addresses {
				addresses = append(addresses, net.JoinHostPort(ip.String(), strconv.Itoa(int(candidate.Port))))
			}
			break
		}
		if splitErr == nil && reqPort == kpasswdPort && strings.EqualFold(strings.TrimSuffix(candidate.FQDN, "."), normReqHost) {
			for _, ip := range candidate.Addresses {
				addresses = append(addresses, net.JoinHostPort(ip.String(), kpasswdPort))
			}
			break
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("KDC address is not in the locator snapshot")
	}
	return endpointdial.DialObserved(ctx, network, addresses, kdc.DialTimeout, nil, provider.hooks, "kerberos") //nolint:wrapcheck // Preserve socket and cancellation errors for caller classification.
}
