package proxy

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/config"
	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/allowlist"
)

// TestDenyDoor_OpensOnlyItsNameAddressAndPort stands in for a host-network
// proxy: loopback is its host's own address, denied, and the door re-admits
// it for one name on one port, as a door re-admits a host's public runtime
// name on 443 while its raw :3001 stays refused.
func TestDenyDoor_OpensOnlyItsNameAddressAndPort(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	serve := func() string {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, "through the door")
		}))
		t.Cleanup(upstream.Close)
		u, err := url.Parse(upstream.URL)
		require.NoError(t, err)
		require.Equal(t, "127.0.0.1", u.Hostname())
		return u.Port()
	}
	doorPort, otherPort := serve(), serve()
	port, err := strconv.Atoi(doorPort)
	require.NoError(t, err)

	start := func(t *testing.T, doors []config.DenyDoor) string {
		t.Helper()
		al, err := allowlist.New([]string{"*"}, nil)
		require.NoError(t, err)
		pipeline := transform.NewPipeline([]transform.Transformer{al}, transform.BodyLimits{}, logger)
		guard, err := dnsguard.New([]string{"127.0.0.0/8", "::1/128"})
		require.NoError(t, err)
		rules, err := config.CompileDenyDoors(doors)
		require.NoError(t, err)
		p := New(Options{
			HTTPAddr:  "127.0.0.1:0",
			Pipeline:  transform.NewPipelineHolder(pipeline),
			Guard:     guard,
			DenyDoors: rules,
			Logger:    logger,
		})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		go func() { _ = p.httpServer.Serve(ln) }()
		t.Cleanup(func() { _ = p.httpServer.Close() })
		return ln.Addr().String()
	}
	get := func(t *testing.T, proxyAddr, target string) int {
		t.Helper()
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr})},
			Timeout:   5 * time.Second,
		}
		resp, err := client.Get(target)
		require.NoError(t, err)
		defer resp.Body.Close()
		return resp.StatusCode
	}

	door := start(t, []config.DenyDoor{{Host: "localhost", CIDRs: []string{"127.0.0.1/32"}, Ports: []int{port}}})
	require.Equal(t, http.StatusOK, get(t, door, "http://localhost:"+doorPort+"/"), "the door's name, address and port")
	require.Equal(t, http.StatusBadGateway, get(t, door, "http://127.0.0.1:"+doorPort+"/"), "the same address and port named another way")
	require.Equal(t, http.StatusBadGateway, get(t, door, "http://localhost:"+otherPort+"/"), "the door's name on another port")

	elsewhere := start(t, []config.DenyDoor{{Host: "localhost", CIDRs: []string{"127.0.0.2/32"}, Ports: []int{port}}})
	require.Equal(t, http.StatusBadGateway, get(t, elsewhere, "http://localhost:"+doorPort+"/"), "the door's name resolving outside its address")

	shut := start(t, nil)
	require.Equal(t, http.StatusBadGateway, get(t, shut, "http://localhost:"+doorPort+"/"), "no door")
}
