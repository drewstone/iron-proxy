// Package npmcache serves public npm release archives through a host-owned
// Unix socket. The sandbox's own proxy still authorizes and audits the request.
package npmcache

import (
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
)

const origin = "registry.npmjs.org"

var tarball = regexp.MustCompile("^/(?:@[A-Za-z0-9_~][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~][A-Za-z0-9._~-]*/-/[A-Za-z0-9_~][A-Za-z0-9._+~-]*\\.tgz$")

func validPath(p string) bool { return len(p) <= 512 && tarball.MatchString(p) }

func eligible(r *http.Request) bool {
	u := r.URL
	if r.Method != http.MethodGet || u.Scheme != "https" || (u.Host != origin && u.Host != origin+":443") || (r.Host != "" && r.Host != u.Host) ||
		u.User != nil || u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !validPath(u.Path) ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return false
	}
	// Only ordinary anonymous downloads. Even an unfamiliar header goes to
	// the normal upstream. Never forward caller-supplied headers to the socket.
	for name, values := range r.Header {
		switch name {
		case "User-Agent":
		case "Accept":
			if len(values) != 1 || (values[0] != "*/*" && values[0] != "application/octet-stream") {
				return false
			}
		case "Connection":
			if len(values) != 1 || (!strings.EqualFold(values[0], "keep-alive") && !strings.EqualFold(values[0], "close")) {
				return false
			}
		case "Accept-Encoding":
			if len(values) != 1 || strings.Contains(values[0], ";") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func publicGuard() (*dnsguard.Guard, error) {
	return dnsguard.New([]string{
		"169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10",
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"::1/128", "fc00::/7", "fe80::/10", "0.0.0.0/8",
		"::/128", "224.0.0.0/4", "ff00::/8",
	})
}

// cacheKeepsPolicy reports whether the cache's fixed policy refuses every
// address the proxy refuses, apart from single-address denies of the proxy
// host's own addresses. A proxy on the host's network stack denies those so a
// client cannot reach the host's listeners through it. A client cannot steer
// the cache there: it chooses only a path under https://registry.npmjs.org
// (eligible, registryPath), the client dials only the operator's socket, and
// the cache service resolves that fixed origin itself.
func cacheKeepsPolicy(guard *dnsguard.Guard, local []netip.Addr) bool {
	policy, err := publicGuard()
	return err == nil && policy.Covers(guard.WithoutAddresses(local))
}

// hostAddresses lists the addresses the proxy's network namespace answers
// for: its interface addresses and its IPv6 anycast addresses. A source that
// cannot be read adds none, which keeps the cache off for a proxy that denies
// one of its own addresses.
func hostAddresses() []netip.Addr {
	var out []netip.Addr
	if addrs, err := net.InterfaceAddrs(); err == nil {
		out = interfaceAddresses(addrs)
	}
	// A host that forwards IPv6 answers for each of its /64s' subnet-router
	// anycast address (prefix::). The host-self deny list holds it as a /128
	// (from the kernel's local table) and no interface lists it: every Tangle
	// OVH host denies one. A failed read adds none.
	if text, err := os.ReadFile("/proc/net/anycast6"); err == nil {
		out = append(out, anycastAddresses(string(text))...)
	}
	return out
}

// anycastAddresses parses /proc/net/anycast6, one "ifindex ifname address
// users" line per address, the address as 32 hex digits.
func anycastAddresses(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || len(fields[2]) != 32 {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil {
			continue
		}
		if ip, ok := netip.AddrFromSlice(raw); ok {
			out = append(out, ip)
		}
	}
	return out
}

func interfaceAddresses(addrs []net.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip, ok := netip.AddrFromSlice(n.IP); ok {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

// Client only connects to an operator-supplied local socket.
type Client struct{ transport *http.Transport }

func NewClient(path string, guard *dnsguard.Guard) *Client {
	if !filepath.IsAbs(path) || !cacheKeepsPolicy(guard, hostAddresses()) {
		return nil
	}
	dialer := net.Dialer{Timeout: 50 * time.Millisecond}
	return &Client{transport: &http.Transport{
		DialContext:           func(ctx context.Context, _, _ string) (net.Conn, error) { return dialer.DialContext(ctx, "unix", path) },
		DisableCompression:    true,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       15 * time.Second,
		ResponseHeaderTimeout: 1500 * time.Millisecond,
	}}
}

// Lookup returns nil before consuming the original request if a direct
// request is required. A returned response remains on the normal audit path.
func (c *Client) Lookup(r *http.Request) *http.Response {
	if c == nil || !eligible(r) {
		return nil
	}
	q, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://cache"+r.URL.Path, nil)
	if err != nil {
		return nil
	}
	resp, err := c.transport.RoundTrip(q)
	if err != nil {
		return nil
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 || resp.ContentLength > maxBody ||
		resp.Header.Get("Content-Type") != "application/octet-stream" || resp.Header.Get("Content-Encoding") != "" {
		resp.Body.Close()
		return nil
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body.Close()
	}
	resp.Request = r
	// The daemon returns a fixed set. Do not convey a local response cookie,
	// transfer instructions, or any socket-specific information to the client.
	headers := http.Header{}
	for _, name := range []string{"Cache-Control", "Content-Type", "Content-Length", "Date", "Age"} {
		if value := resp.Header.Get(name); value != "" {
			headers.Set(name, value)
		}
	}
	resp.Header = headers
	resp.Trailer = nil
	return resp
}
