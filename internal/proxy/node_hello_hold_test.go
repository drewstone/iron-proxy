package proxy

import (
	"crypto/tls"
	_ "embed"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The ClientHello Node v24.22.1 sends for tls.connect({ socket, servername }),
// as https-proxy-agent calls it. Its length, less the server name, is that of
// every npm tunnel production saw reset on 24 Dec 2026.
//
//go:embed testdata/node-agent-clienthello.bin
var nodeAgentHello []byte

// neverHeld is longer than any test waits, so an answer proves no hold.
const neverHeld = time.Hour

// answerDelay replays hello through a CONNECT tunnel to target and returns how
// long the proxy took to send the first byte of its answer.
func answerDelay(t *testing.T, hold time.Duration, target string, hello []byte) time.Duration {
	t.Helper()
	p, tunnelAddr, _ := startTunnelProxy(t, nil)
	p.nodeHelloHold = hold
	conn, br := dialCONNECT(t, tunnelAddr, target)
	defer conn.Close()

	start := time.Now()
	_, err := conn.Write(hello)
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	first, err := br.ReadByte()
	require.NoError(t, err)
	require.Equal(t, byte(0x16), first, "the answer is a TLS handshake record")
	return time.Since(start)
}

func TestNodeHello_AnswerIsHeld(t *testing.T) {
	const hold = 200 * time.Millisecond
	require.GreaterOrEqual(t, answerDelay(t, hold, "registry.npmjs.org:443", nodeAgentHello), hold)
}

func TestNodeHello_HeldByDefault(t *testing.T) {
	p, _, _ := startTunnelProxy(t, nil)
	require.Equal(t, 40*time.Millisecond, p.nodeHelloHold)
}

// The sandbox's model relay sends the same ClientHello and is not affected, so
// a model call pays nothing.
func TestNodeHello_ModelRouteIsNotHeld(t *testing.T) {
	for _, target := range []string{"router.tangle.tools:443", "Router.Tangle.Tools.:443"} {
		t.Run(target, func(t *testing.T) {
			require.Less(t, answerDelay(t, neverHeld, target, nodeAgentHello), 10*time.Second)
		})
	}
}

// Go's own client stands for every client that is not a Node agent.
func TestNodeHello_OtherClientIsNotHeld(t *testing.T) {
	p, tunnelAddr, caPool := startTunnelProxy(t, nil)
	p.nodeHelloHold = neverHeld
	conn, _ := dialCONNECT(t, tunnelAddr, "mitm.example.com:443")
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	tlsConn := tls.Client(conn, &tls.Config{RootCAs: caPool, ServerName: "mitm.example.com"})
	require.NoError(t, tlsConn.Handshake())
}

func TestNodeHello_ShutdownEndsTheHold(t *testing.T) {
	p, tunnelAddr, _ := startTunnelProxy(t, nil)
	p.nodeHelloHold = neverHeld
	conn, br := dialCONNECT(t, tunnelAddr, "registry.npmjs.org:443")
	defer conn.Close()
	_, err := conn.Write(nodeAgentHello)
	require.NoError(t, err)
	p.shutdownCancel()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	_, err = br.ReadByte()
	require.NoError(t, err)
}

// Cipher lists and ALPN as each client sent them to this proxy on 24 Dec 2026.
func TestIsNodeAgentHello(t *testing.T) {
	tests := []struct {
		name    string
		ciphers []uint16
		alpn    []string
		want    bool
	}{
		{name: "https-proxy-agent, npm, pnpm", ciphers: []uint16{0x1302, 0x1303, 0x1301, 0xc02f, 0xc02b, 0xc030, 0xc02c}, want: true},
		{name: "Node fetch, undici ProxyAgent", ciphers: []uint16{0x1302, 0x1303, 0x1301, 0xc02f, 0xc02b, 0xc030, 0xc02c}, alpn: []string{"http/1.1"}},
		{name: "curl, git", ciphers: []uint16{0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0x9f}, alpn: []string{"h2", "http/1.1"}},
		{name: "OpenSSL's order with no ALPN", ciphers: []uint16{0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0x9f}},
		{name: "Python", ciphers: []uint16{0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xc02b, 0xc02f}, alpn: []string{"http/1.1"}},
		{name: "Bun", ciphers: []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c}, alpn: []string{"http/1.1"}},
		{name: "a short list", ciphers: []uint16{0x1302, 0x1303, 0x1301}},
		{name: "no ciphers"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hello := &tls.ClientHelloInfo{CipherSuites: tc.ciphers, SupportedProtos: tc.alpn}
			require.Equal(t, tc.want, isNodeAgentHello(hello))
		})
	}
}
