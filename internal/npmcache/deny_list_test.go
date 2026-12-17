package npmcache

import (
	"testing"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/stretchr/testify/require"
)

// tangleDenyList is the upstream_deny_cidrs every Tangle sandbox proxy runs
// with since 17 Dec 2026 (agent-container DEFAULT_UPSTREAM_DENY_CIDRS),
// including the IPv4-mapped prefix that match never applies.
var tangleDenyList = []string{
	"169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8", "100.64.0.0/10",
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"::1/128", "::/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10",
}

// Before this fix the ::ffff:0:0/96 entry alone left both clients nil on
// every Tangle proxy, so every npm request went to registry.npmjs.org.
func TestCacheClientsRunUnderTheTangleDenyList(t *testing.T) {
	guard, err := dnsguard.New(tangleDenyList)
	require.NoError(t, err)
	require.NotNil(t, NewRegistry("/run/tangle-npm-registry/registry.sock", guard))
	require.NotNil(t, NewClient("/run/tangle-npm-cache/cache.sock", guard))
}
