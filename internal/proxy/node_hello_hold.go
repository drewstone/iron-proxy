package proxy

import (
	"crypto/tls"
	"net"
	"slices"
	"strings"
	"time"
)

// defaultNodeHelloHold is how long the answer to a Node tunnel client's
// ClientHello waits. Node v22.24.0, v24.24.0 and v26.15.0 destroy a new
// request's socket when it has unread bytes (nodejs/node#68144). A CONNECT
// agent (https-proxy-agent, so npm and pnpm) hands its request a TLS socket
// that has only sent its ClientHello, and this proxy, answering from memory in
// about 1 ms, often answers before the request takes the socket: the client
// then resets the tunnel and reports "socket hang up". An origin across the
// internet answers too late to be hit.
//
// Measured with pnpm 10.33.0 on Node 22.24.0, 1,226 tunnels an install: with
// no hold 44 and 63 resets idle, 26 and 22 with the client short of CPU; at
// 20 ms none and 3-10; at 40 and 80 ms none in either. In production 0.4% of
// eu1's and 0.1% of us1's npm resets came later than 40 ms (24 Dec 2026).
//
// Remove it once no image in use carries an affected Node.
const defaultNodeHelloHold = 40 * time.Millisecond

// modelRouteHost is never held. Its Node client is the sandbox's model relay,
// which uses Node's own proxy agent: that waits for the handshake before it
// hands the socket over, so it is not affected, but its ClientHello is the same.
const modelRouteHost = "router.tangle.tools"

// nodeCipherOrder starts Node's default cipher list. OpenSSL's own order (curl,
// git, Python) differs at the fourth suite, BoringSSL's (Bun) at the first.
var nodeCipherOrder = []uint16{
	tls.TLS_AES_256_GCM_SHA384,
	tls.TLS_CHACHA20_POLY1305_SHA256,
	tls.TLS_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
}

// isNodeAgentHello reports whether hello is one a Node http agent sends over a
// tunnel: Node's cipher order and no ALPN. Node's fetch offers ALPN, and
// nothing hands its sockets over early.
func isNodeAgentHello(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) == 0 &&
		len(hello.CipherSuites) >= len(nodeCipherOrder) &&
		slices.Equal(hello.CipherSuites[:len(nodeCipherOrder)], nodeCipherOrder)
}

// holdNodeHello delays the answer to a Node agent's ClientHello for target. It
// only times the answer: the CONNECT was already admitted, and every request
// inside the tunnel still meets the pipeline. It lets go early at shutdown.
func (p *Proxy) holdNodeHello(target string, hello *tls.ClientHelloInfo) {
	if p.nodeHelloHold <= 0 || !isNodeAgentHello(hello) {
		return
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target // a target with no port is the host itself
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), modelRouteHost) {
		return
	}
	timer := time.NewTimer(p.nodeHelloHold)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-p.shutdownCtx.Done():
	}
}
