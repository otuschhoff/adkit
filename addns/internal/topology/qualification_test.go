package topology

import (
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adkit/dns"
)

func TestRecursionEvidenceRequiresResponse(t *testing.T) {
	t.Parallel()
	if err := RecursionEvidence(nil, "probe.example", dnsmessage.TypeA); !errors.Is(err, dns.ErrMalformed) {
		t.Fatalf("missing response: got %v, want malformed response", err)
	}
}

func TestNamespaceOnlyQualificationRetainsExactNamespaceProof(t *testing.T) {
	for _, mode := range []string{"valid", "missing", "irrelevant", "wrong-class", "alias-coowner", "refused"} {
		t.Run(mode, func(t *testing.T) {
			w := newTestWorld(t)
			address := netip.MustParseAddrPort("192.0.2.1:53")
			switch mode {
			case "refused":
				w.proof[address] = "non-dns"
			case "missing", "irrelevant", "wrong-class":
				w.proof[address] = "namespace-" + mode
			case "alias-coowner":
				w.proof[address] = "namespace-coowner"
			}
			var labels atomic.Int32
			owner := testOwner(t, w, func(options *Options) {
				options.SkipRecursionProbe, options.RecursionProbeZone = true, ""
				options.Label = func() (string, error) {
					labels.Add(1)
					return "", errors.New("must not generate a recursion label")
				}
			})
			err := owner.qualify(t.Context(), address)
			if mode == "valid" && err != nil || mode != "valid" && err == nil {
				t.Fatal("namespace proof result", mode, err)
			}
			if labels.Load() != 0 || w.count() != 1 {
				t.Fatal("namespace-only generated random names or extra wire work", labels.Load(), w.count())
			}
			for _, q := range w.requests {
				if strings.HasSuffix(q.name, "."+testProbeZone) {
					t.Fatal("external recursion probe", q)
				}
			}
			if mode != "valid" && !errors.Is(err, dns.ErrUnavailable) && !errors.Is(err, dns.ErrInconsistent) {
				t.Fatal("unclassified namespace failure", err)
			}
		})
	}
}

func TestProbeGuardAndPanicRecovery(t *testing.T) {
	t.Parallel()

	w := newTestWorld(t)
	owner := testOwner(t, w, func(options *Options) {
		options.Now = func() time.Time { panic("clock panic") }
	})
	address := netip.MustParseAddrPort("192.0.2.1:53")
	res := owner.probeOne(t.Context(), candidate{address: address}, nil)
	if res.err == nil || !strings.Contains(res.err.Error(), "panicked") {
		t.Fatalf("expected recovered panic error from probeOne, got %+v", res)
	}

	owner.options.DNS.MaxServers = 0
	if selected := owner.selectProbeCandidates(map[string]host{
		"dc1.example.test": {name: "dc1.example.test", addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
	}, nil); len(selected) != 0 {
		t.Fatalf("selectProbeCandidates(MaxServers=0) = %+v, want empty", selected)
	}
}
