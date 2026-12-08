package dns

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/config"
)

// countingResolver answers every name with a public address and counts the
// names it was asked.
type countingResolver struct {
	mu    sync.Mutex
	asked []string
}

func (c *countingResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, host)
	return []string{"203.0.113.7"}, nil
}

func (c *countingResolver) names() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.asked...)
}

// TestLocalhost_NamesAnswerLoopbackAndNeverLeaveTheBox queries the server over
// UDP as a sandbox does. RFC 6761 §6.3: localhost and every name under it are
// loopback. Before this, every *.localhost name answered the proxy's own
// address (us1, 7 Dec 2026: sbx.localhost answered 10.163.52.222).
func TestLocalhost_NamesAnswerLoopbackAndNeverLeaveTheBox(t *testing.T) {
	resolver := &countingResolver{}
	cfg := config.DNS{
		ProxyIP:     "10.16.0.1",
		Passthrough: []string{"*"},
		// An operator record cannot point a localhost name away either.
		Records: []config.DNSRecord{{Name: "pinned.localhost", Type: "A", Value: "10.9.9.9"}},
	}
	_, addr := startTestServer(t, cfg, resolver)

	for _, name := range []string{"localhost", "sbx.localhost", "gone.localhost", "a.b.app.LOCALHOST", "pinned.localhost"} {
		a := query(t, addr, name, dns.TypeA)
		require.Equal(t, dns.RcodeSuccess, a.Rcode, name)
		require.Len(t, a.Answer, 1, name)
		require.Equal(t, net.IPv4(127, 0, 0, 1).To4(), a.Answer[0].(*dns.A).A, name)

		aaaa := query(t, addr, name, dns.TypeAAAA)
		require.Equal(t, dns.RcodeSuccess, aaaa.Rcode, name)
		require.Len(t, aaaa.Answer, 1, name)
		require.Equal(t, net.IPv6loopback, aaaa.Answer[0].(*dns.AAAA).AAAA, name)

		mx := query(t, addr, name, dns.TypeMX)
		require.Equal(t, dns.RcodeSuccess, mx.Rcode, name)
		require.Empty(t, mx.Answer, name)
	}
	require.Empty(t, resolver.names(), "a localhost name is never sent upstream")

	// Names that only contain "localhost" are not under it.
	for _, name := range []string{"localhost.example.com", "notlocalhost", "mylocalhost"} {
		a := query(t, addr, name, dns.TypeA)
		require.Len(t, a.Answer, 1, name)
		require.Equal(t, net.ParseIP("203.0.113.7").To4(), a.Answer[0].(*dns.A).A, name)
	}
}
