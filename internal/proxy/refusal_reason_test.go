package proxy

import (
	"bufio"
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
