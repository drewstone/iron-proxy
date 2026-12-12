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

// Linux requires search on the directory and write on the socket to connect.
// The operator owns the enclosing tree. In host mode its setgid mount gives
// the socket group 0 without adding the unprivileged writer to that group.
func socketMode(path string, hostClients bool) (os.FileMode, error) {
	if !hostClients {
		return 0600, nil
	}
	info, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return 0, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if os.Geteuid() == 0 || int(st.Uid) != os.Geteuid() || st.Gid != 0 ||
		info.Mode() != os.ModeDir|os.ModeSetgid|0710 {
		return 0, errors.New("host clients require a writer-owned 02710 socket directory with group 0")
	}
	return 0620, nil
}

// Serve is a separate, unprivileged single writer. No Internet listener,
// environment proxy, TLS exception, redirect follower or token resolver.
func Serve(ctx context.Context, path, dir string, hostClients bool) error {
	if !filepath.IsAbs(path) || !filepath.IsAbs(dir) || filepath.Dir(path) == filepath.Clean(dir) {
		return errors.New("separate absolute socket and data paths required")
	}
	mode, err := socketMode(path, hostClients)
	if err != nil {
		return err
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
	if hostClients {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSocket == 0 || info.Sys().(*syscall.Stat_t).Gid != 0 {
			return errors.New("host socket did not inherit group 0")
		}
	}
	if err = os.Chmod(path, mode); err != nil {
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
