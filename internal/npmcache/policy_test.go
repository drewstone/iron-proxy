package npmcache

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/stretchr/testify/require"
)

// A Firecracker proxy shares the host's network stack and also denies the
// host's own addresses, one entry each, so a client cannot CONNECT to the
// host's listeners. Only those exact entries are left out of the cache gate.
func TestCacheGateLeavesOutOnlyTheHostsOwnAddresses(t *testing.T) {
	guard := func(extra ...string) *dnsguard.Guard {
		g, err := dnsguard.New(append(append([]string(nil), tangleDenyList...), extra...))
		require.NoError(t, err)
		return g
	}
	local := []netip.Addr{
		netip.MustParseAddr("203.0.113.7"),
		netip.MustParseAddr("2001:db8::7"),
		netip.MustParseAddr("127.0.0.1"),
	}
	proxy := guard("203.0.113.7/32", "2001:db8::7/128")

	require.True(t, cacheKeepsPolicy(guard(), nil), "private floor and the inert mapped prefix")
	require.True(t, cacheKeepsPolicy(proxy, local), "the host's own addresses")
	require.False(t, cacheKeepsPolicy(proxy, nil), "an address this host does not hold")
	require.False(t, cacheKeepsPolicy(guard("203.0.113.0/24"), local), "a wider prefix around a host address")
	require.False(t, cacheKeepsPolicy(guard("2001:db8::/64"), local), "a wider v6 prefix around a host address")
	require.False(t, cacheKeepsPolicy(guard("203.0.113.7/32", "198.51.100.9/32"), local), "another public deny")

	// With the cache on, the proxy's own dials still refuse the host and the
	// mapped loopback; only the gate's copy dropped the host entries.
	for _, address := range []string{"203.0.113.7:3001", "[2001:db8::7]:3001", "[::ffff:127.0.0.1]:3001", "[::ffff:203.0.113.7]:3001"} {
		err := proxy.DialControl("tcp", address, nil)
		require.True(t, dnsguard.IsDenyError(err), address)
	}
	require.NoError(t, proxy.DialControl("tcp", "104.16.1.34:443", nil))
}

// us1-ovh-05's proxy denies 147.135.64.101/32 (its interface) and
// 2604:2dc0:100:1165::/128, the /64's subnet-router anycast, which no
// interface lists. Interface addresses alone left the cache off there.
func TestCacheGateTakesTheHostsAnycastAddresses(t *testing.T) {
	text := "2    eno1            26042dc0010011650000000000000000     1\n" +
		"3    br0             fe800000000000000000000000000000     2\n" +
		"too short\n" +
		"4    eno2            zz" + strings.Repeat("0", 30) + "     1\n"
	anycast := anycastAddresses(text)
	require.Equal(t, []netip.Addr{
		netip.MustParseAddr("2604:2dc0:100:1165::"),
		netip.MustParseAddr("fe80::"),
	}, anycast)

	guard, err := dnsguard.New(append(append([]string(nil), tangleDenyList...), "147.135.64.101/32", "2604:2dc0:100:1165::/128"))
	require.NoError(t, err)
	interfaces := []netip.Addr{netip.MustParseAddr("147.135.64.101")}
	require.False(t, cacheKeepsPolicy(guard, interfaces), "interface addresses alone miss the anycast deny")
	require.True(t, cacheKeepsPolicy(guard, append(interfaces, anycast...)))
	require.True(t, dnsguard.IsDenyError(guard.DialControl("tcp", "[2604:2dc0:100:1165::]:3001", nil)))
}

func TestInterfaceAddressesUnmapsAndSkipsOtherKinds(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("203.0.113.7"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::7"), Mask: net.CIDRMask(64, 128)},
		&net.IPAddr{IP: net.ParseIP("198.51.100.9")},
	}
	require.Equal(t, []netip.Addr{
		netip.MustParseAddr("203.0.113.7"),
		netip.MustParseAddr("2001:db8::7"),
	}, interfaceAddresses(addrs))
}
