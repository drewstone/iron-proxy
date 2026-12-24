package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/allowlist"
)

// refusalSentence is what a refusal of host by the allowlist says, in the
// CONNECT status line and in X-Egress-Reject-Message.
func refusalSentence(host string) string {
	return host + " is not on this sandbox's egress allowlist (EGRESS_DOMAIN_NOT_ALLOWED); its owner can add it with: tangle sandbox egress <sandbox> --allow-domain " + host
}

// startAllowlistProxy runs the tunnel listener with one allowlist that lists
// only allowed.test.
func startAllowlistProxy(t *testing.T) string {
	t.Helper()
	allow, err := allowlist.New([]string{"allowed.test"}, nil)
	require.NoError(t, err)
	_, addr, _ := startTunnelProxy(t, []transform.Transformer{allow})
	return addr
}

// rawExchange sends request on a new connection and reads until the proxy closes it.
func rawExchange(t *testing.T, addr, request string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = io.WriteString(conn, request)
	require.NoError(t, err)
	raw, err := io.ReadAll(conn)
	require.NoError(t, err)
	return string(raw)
}

// A refused CONNECT is all a client reads of an https refusal: its status line
// says why and how to allow the host, a header carries the code, and the
// connection closes. The credential it sent is never echoed.
func TestTunnel_CONNECTRefusalNamesItsCause(t *testing.T) {
	addr := startAllowlistProxy(t)
	raw := rawExchange(t, addr, "CONNECT denied.test:443 HTTP/1.1\r\nHost: denied.test:443\r\nProxy-Authorization: Basic c2VjcmV0LXRva2Vu\r\n\r\n")

	require.True(t, strings.HasPrefix(raw, "HTTP/1.1 403 "+refusalSentence("denied.test")+"\r\n"), raw)
	require.Contains(t, raw, "\r\nX-Egress-Reject-Reason: EGRESS_DOMAIN_NOT_ALLOWED\r\n")
	require.Contains(t, raw, "\r\nX-Egress-Reject-Message: "+refusalSentence("denied.test")+"\r\n")
	require.Contains(t, raw, `"code":"EGRESS_DOMAIN_NOT_ALLOWED"`)
	require.NotContains(t, raw, "c2VjcmV0LXRva2Vu")

	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Equal(t, fmt.Sprintf("403 %s", refusalSentence("denied.test")), resp.Status)
}

// A plain http request through the proxy carries the same headers and names
// only the host: never its path, query or credential.
func TestHTTPProxyRefusalNamesOnlyTheHost(t *testing.T) {
	addr := startAllowlistProxy(t)
	raw := rawExchange(t, addr, "GET http://denied-plain.test/private/path?token=hunter2 HTTP/1.1\r\nHost: denied-plain.test\r\nAuthorization: Bearer hunter3\r\nConnection: close\r\n\r\n")

	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Equal(t, "EGRESS_DOMAIN_NOT_ALLOWED", resp.Header.Get("X-Egress-Reject-Reason"))
	require.Equal(t, refusalSentence("denied-plain.test"), resp.Header.Get("X-Egress-Reject-Message"))
	for _, secret := range []string{"private", "token", "hunter2", "hunter3"} {
		require.NotContains(t, raw, secret)
	}
}

// outsideRuleSentence is what the allowlist says of a request to host, which a
// rule lists, for a method and path that rule does not admit.
func outsideRuleSentence(host string) string {
	return host + " is on this sandbox's egress allowlist, but this method and path are outside its rule (EGRESS_REQUEST_REFUSED)"
}

// startRuleProxy runs the tunnel listener with an allowlist that admits
// listed.test only for GET /open/*.
func startRuleProxy(t *testing.T) (string, *x509.CertPool) {
	t.Helper()
	factory, err := transform.Lookup("allowlist")
	require.NoError(t, err)
	allow, err := factory(mustYAMLNode(t, "rules:\n  - host: listed.test\n    methods: [GET]\n    paths: [\"/open/*\"]\n"), testLogger())
	require.NoError(t, err)
	_, addr, pool := startTunnelProxy(t, []transform.Transformer{allow})
	return addr, pool
}

// requireOutsideRule checks the refusal of a listed host's request outside its
// rule: it says so, never that the host is missing or how to add it (that
// would not help), and never the path, query or credential the request held.
func requireOutsideRule(t *testing.T, resp *http.Response) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Equal(t, "EGRESS_REQUEST_REFUSED", resp.Header.Get("X-Egress-Reject-Reason"))
	require.Equal(t, outsideRuleSentence("listed.test"), resp.Header.Get("X-Egress-Reject-Message"))
	require.Contains(t, string(body), `"code":"EGRESS_REQUEST_REFUSED"`)
	shown := fmt.Sprint(resp.Header) + string(body)
	for _, never := range []string{"--allow-domain", "not on this sandbox", "closed", "token", "hunter2", "hunter3"} {
		require.NotContains(t, shown, never)
	}
}

// A plain http request to a listed host, outside the host's rule.
func TestHTTPProxyRequestOutsideItsRuleSaysSo(t *testing.T) {
	addr, _ := startRuleProxy(t)
	raw := rawExchange(t, addr, "POST http://listed.test/closed/path?token=hunter2 HTTP/1.1\r\nHost: listed.test\r\nAuthorization: Bearer hunter3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	require.NoError(t, err)
	requireOutsideRule(t, resp)
}

// The same request inside a CONNECT tunnel: the listed host's CONNECT is let
// through, and the proxy refuses the request it reads inside.
func TestTunnel_RequestOutsideItsRuleSaysSo(t *testing.T) {
	addr, pool := startRuleProxy(t)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = io.WriteString(conn, "CONNECT listed.test:443 HTTP/1.1\r\nHost: listed.test:443\r\n\r\n")
	require.NoError(t, err)
	connected, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, connected.StatusCode)

	tlsConn := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: "listed.test"})
	_, err = io.WriteString(tlsConn, "GET /closed/path?token=hunter2 HTTP/1.1\r\nHost: listed.test\r\nAuthorization: Bearer hunter3\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	require.NoError(t, err)
	requireOutsideRule(t, resp)
}
