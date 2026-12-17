package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"syscall"
	"time"

	"github.com/ironsh/iron-proxy/internal/config"
	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/secrets"
)

func (p *Proxy) dialPrivate(ctx context.Context, network, address string, req *http.Request) (net.Conn, error) {
	policy := &http.Request{Method: req.Method, URL: &url.URL{Host: req.URL.Host, Path: req.URL.Path, RawPath: req.URL.RawPath}}
	allowed := func(pipeline *transform.Pipeline, address string) bool {
		ip, err := netip.ParseAddrPort(address)
		if err != nil {
			return false
		}
		if !p.guard.IsDenied(ip.Addr()) || p.doorPermits(policy.URL.Hostname(), ip) {
			return true
		}
		permit := pipeline.PrivateIPPermission(policy)
		return permit != nil && permit(ip.Addr().Unmap().WithZone(""))
	}
	dialer := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Resolver: p.resolver,
		Control: func(network, address string, raw syscall.RawConn) error {
			err := p.guard.DialControl(network, address, raw)
			if dnsguard.IsDenyError(err) && allowed(p.pipeline.Load(), address) {
				return nil
			}
			return err
		},
	}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return conn, err
	}
	tracked, err := p.pipeline.TrackPrivateConnection(conn, func(pipeline *transform.Pipeline) bool { return allowed(pipeline, conn.RemoteAddr().String()) })
	if err != nil {
		_ = conn.Close()
	} // Failed admission must leave no live socket.
	return tracked, err
}

// doorPermits reports whether a deny door re-admits a dial the guard refused:
// the request names the door's exact host, and the dialed address and port
// are the door's own. The host is the one the proxy resolved and dialed, so a
// client cannot borrow a door by naming another host.
func (p *Proxy) doorPermits(host string, dst netip.AddrPort) bool {
	host = config.NormalizeDoorHost(host)
	addr := dst.Addr().Unmap().WithZone("")
	for _, door := range p.doors {
		if door.Host == host && slices.Contains(door.Ports, dst.Port()) &&
			slices.ContainsFunc(door.Prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) }) {
			return true
		}
	}
	return false
}

// hasDoor reports whether any deny door names host.
func (p *Proxy) hasDoor(host string) bool {
	host = config.NormalizeDoorHost(host)
	return slices.ContainsFunc(p.doors, func(door config.DenyDoorRule) bool { return door.Host == host })
}

// dialsDirect reports whether req leaves without an operator-selected
// upstream proxy.
func (p *Proxy) dialsDirect(req *http.Request) bool {
	if p.transport.Proxy == nil {
		return true
	}
	upstream, err := p.transport.Proxy(req)
	return err == nil && upstream == nil
}

// RoundTrip is the single HTTP/WebSocket send boundary, including replay.
func (p *Proxy) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := secrets.ValidateFinalDestination(req); err != nil {
		return nil, err
	}
	// A door's host takes the per-request dial below, the only dial that
	// knows which host it resolved; a door opens only on a direct dial.
	private := p.pipeline.Load().PrivateIPPermission(req) != nil ||
		(p.hasDoor(req.URL.Hostname()) && p.dialsDirect(req))
	if !private {
		// Never route around an operator-selected upstream proxy.
		if (p.npmCache != nil || p.npmRegistry != nil) && p.dialsDirect(req) {
			if resp := p.npmRegistry.Lookup(req); resp != nil {
				return resp, nil
			}
			if resp := p.npmCache.Lookup(req); resp != nil {
				return resp, nil
			}
		}
		return p.transport.RoundTrip(req)
	}
	if !p.dialsDirect(req) {
		return nil, fmt.Errorf("per-domain private IP exceptions require a direct upstream")
	}
	transport := p.transport.Clone()
	transport.Proxy, transport.DialTLS, transport.DialTLSContext = nil, nil, nil
	transport.DisableKeepAlives = true
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.dialPrivate(ctx, network, address, req)
	}
	return transport.RoundTrip(req)
}
