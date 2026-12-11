package npmcache

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func cacheable(resp *http.Response, now time.Time) bool {
	if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 || resp.ContentLength > maxBody ||
		resp.Uncompressed || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(resp.Trailer) > 0 {
		return false
	}
	h := resp.Header
	if len(h.Values("Content-Type")) != 1 || h.Get("Content-Type") != "application/octet-stream" {
		return false
	}
	// The public edge sets a bot-management cookie on static archives. It is
	// discarded before delivery. Any other cookie makes this a direct request.
	for _, value := range h.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(value)
		if err != nil || cookie.Name != "__cf_bm" {
			return false
		}
	}
	for _, name := range []string{"Content-Encoding", "Content-Range", "WWW-Authenticate", "Proxy-Authenticate", "Pragma", "CDN-Cache-Control"} {
		if len(h.Values(name)) != 0 {
			return false
		}
	}
	if len(h.Values("Cache-Control")) != 1 || len(h.Values("Vary")) > 1 || h.Get("Vary") != "" && !strings.EqualFold(h.Get("Vary"), "Accept-Encoding") {
		return false
	}
	switch h.Get("Cache-Control") {
	case "public, immutable, max-age=31557600", "public, must-revalidate, max-age=31557600":
	default:
		return false
	}
	// Both directives allow fresh use. Reserve one full local TTL plus a
	// conservative minute for the network. Never serve stale or on error.
	if len(h.Values("Date")) != 1 || len(h.Values("Age")) > 1 {
		return false
	}
	const maxAge = 31557600 * time.Second
	date, err := http.ParseTime(h.Get("Date"))
	if err != nil || date.After(now.Add(time.Minute)) || date.Add(maxAge).Before(now.Add(ttl+time.Minute)) {
		return false
	}
	if len(h.Values("Age")) == 1 {
		seconds, err := strconv.ParseUint(h.Get("Age"), 10, 32)
		if err != nil || time.Duration(seconds)*time.Second+ttl+time.Minute >= maxAge {
			return false
		}
	}
	return true
}

// Serve is a separate, unprivileged single writer. No Internet listener,
// environment proxy, TLS exception, redirect follower or token resolver.
func Serve(ctx context.Context, path, dir string) error {
	if !filepath.IsAbs(path) || !filepath.IsAbs(dir) || filepath.Dir(path) == filepath.Clean(dir) {
		return errors.New("separate absolute socket and data paths required")
	}
	guard, err := publicGuard()
	if err != nil {
		return err
	}
	dial := net.Dialer{Timeout: time.Second, Control: guard.DialControl}
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	upstream := &http.Transport{
		DialContext:           dial.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		Protocols:             protocols,
		MaxIdleConnsPerHost:   24,
		IdleConnTimeout:       45 * time.Second,
		DisableCompression:    true,
		TLSHandshakeTimeout:   time.Second,
		ResponseHeaderTimeout: time.Second,
	}
	defer upstream.CloseIdleConnections()
	handler, err := openStore(dir, upstream)
	if err != nil {
		return err
	}
	defer handler.close()
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("refusing to replace non-socket")
		}
		conn, err := net.DialTimeout("unix", path, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return errors.New("socket already in use")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return err
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       20 * time.Second,
		MaxHeaderBytes:    4096,
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		budget, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err = server.Shutdown(budget); err != nil {
			return server.Close()
		}
		return nil
	}
}
