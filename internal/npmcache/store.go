package npmcache

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	maxBody    int64 = 192 << 20
	ttl              = time.Hour
	headerSize       = 32 + 8 + 32 // path hash, expiry, SHA256 of the preceding fields and body
)

// Fixed slots bound live and crash-left data together. Large archives do not
// evict small ones. One writer per slot, no temporary or unlinked data files.
var tiers = []struct {
	limit int64
	count uint32
}{
	{64 << 10, 8192}, {1 << 20, 864}, {8 << 20, 96}, {48 << 20, 12}, {maxBody, 6},
}

type slot struct {
	name    string
	limit   int64
	mu      sync.RWMutex
	key     [32]byte
	expires int64
}
type store struct {
	root     *os.Root
	lock     *os.File
	mu       sync.Mutex
	slots    [][]*slot
	byKey    map[[32]byte]*slot
	next     []int
	upstream http.RoundTripper
	active   chan struct{}
	disk     chan struct{}
	requests atomic.Uint64
	hits     atomic.Uint64
	hitBytes atomic.Uint64
}

func openStore(dir string, upstream http.RoundTripper) (*store, error) {
	lock, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		lock.Close()
		return nil, err
	}
	// File operations can pin OS threads even with a fractional CPU quota.
	// Leave headroom under the writer's 64-task limit for the Go runtime
	// and network stack, without serializing TLS and origin response headers.
	s := &store{
		root: root, lock: lock, upstream: upstream,
		active: make(chan struct{}, 64), disk: make(chan struct{}, 20),
		byKey: make(map[[32]byte]*slot), next: make([]int, len(tiers)),
	}
	valid := make(map[string]*slot)
	for i, tier := range tiers {
		slots := make([]*slot, tier.count)
		for j := range slots {
			name := fmt.Sprintf("%d-%04x", i, j)
			slots[j] = &slot{name: name, limit: tier.limit}
			valid[name] = slots[j]
		}
		s.slots = append(s.slots, slots)
	}
	// Require a dedicated directory. Never delete unrelated data or follow
	// links. A partial slot after a crash counts against its own ceiling.
	entries, err := lock.ReadDir(len(valid) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		s.close()
		return nil, err
	}
	for _, ent := range entries {
		sl, ok := valid[ent.Name()]
		info, err := ent.Info()
		if !ok || err != nil || !info.Mode().IsRegular() || info.Size() > sl.limit+headerSize || info.Sys().(*syscall.Stat_t).Nlink != 1 {
			s.close()
			return nil, errors.New("npm cache needs a dedicated directory of bounded regular files")
		}
		f, err := root.Open(sl.name)
		if err != nil {
			s.close()
			return nil, err
		}
		var h [headerSize]byte
		_, err = io.ReadFull(f, h[:])
		f.Close()
		if err != nil {
			continue
		}
		sl.expires = int64(binary.BigEndian.Uint64(h[32:40]))
		copy(sl.key[:], h[:32])
		if current := s.byKey[sl.key]; current == nil || sl.expires > current.expires {
			s.byKey[sl.key] = sl
		}
	}
	// Rebuild the oldest-first ring after a restart. A hash collision
	// never evicts an archive while other slots are empty.
	for _, slots := range s.slots {
		slices.SortFunc(slots, func(a, b *slot) int { return cmp.Compare(a.expires, b.expires) })
	}
	return s, nil
}

func (s *store) close() { s.root.Close(); s.lock.Close() }

// Reserve a single slot without waiting for disk or an existing download.
// Reads recheck the key under the slot lock, even when its index raced.
func (s *store) reserve(i int, key [32]byte) *slot {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.byKey[key]
	if sl != nil && sl.limit == tiers[i].limit {
		if sl.mu.TryLock() {
			return sl
		}
		return nil
	}
	slots := s.slots[i]
	sl = slots[s.next[i]]
	s.next[i] = (s.next[i] + 1) % len(slots)
	if !sl.mu.TryLock() {
		return nil
	}
	if s.byKey[sl.key] == sl {
		delete(s.byKey, sl.key)
	}
	sl.key = key
	s.byKey[key] = sl
	return sl
}

func headers(w http.ResponseWriter, n int64, remaining int64) {
	// The host serves a fixed public representation with a one-hour lifetime.
	// Account for residence so a downstream cache cannot extend that window.
	age := int64(ttl/time.Second) - remaining
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", fmt.Sprintf("public, must-revalidate, max-age=%d", int64(ttl/time.Second)))
	w.Header().Set("Age", strconv.FormatInt(age, 10))
	w.Header().Set("Date", time.Now().UTC().Add(-time.Duration(age)*time.Second).Format(http.TimeFormat))
}

func (s *store) acquireDisk(ctx context.Context) bool {
	select {
	case s.disk <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *store) serveStored(ctx context.Context, w http.ResponseWriter, sl *slot, key [32]byte) bool {
	if !s.acquireDisk(ctx) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	defer func() { <-s.disk }()
	if !sl.mu.TryRLock() {
		return false
	}
	defer sl.mu.RUnlock()
	f, err := s.root.Open(sl.name)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [headerSize]byte
	if _, err = io.ReadFull(f, hdr[:]); err != nil || !bytes.Equal(hdr[:32], key[:]) {
		return false
	}
	left := int64(binary.BigEndian.Uint64(hdr[32:40])) - time.Now().Unix()
	if left <= 0 || left > int64(ttl/time.Second) {
		return false
	}
	h := sha256.New()
	h.Write(hdr[:40])
	n, err := io.Copy(h, io.LimitReader(f, sl.limit+1))
	if err != nil || n <= 0 || n > sl.limit || !bytes.Equal(h.Sum(nil), hdr[40:]) {
		return false
	}
	if _, err = f.Seek(headerSize, io.SeekStart); err != nil {
		return false
	}
	headers(w, n, left)
	if _, err := io.CopyN(w, f, n); err == nil {
		s.hitBytes.Add(uint64(n))
		s.hits.Add(1)
	}
	// Headers have already gone out. Never append a second response on error.
	return true
}

// Failure to store a response must not interrupt delivery to the caller.
type fill struct {
	file   *os.File
	sum    hash.Hash
	failed bool
}

func (f *fill) Write(p []byte) (int, error) {
	if !f.failed {
		if _, err := f.file.Write(p); err != nil {
			f.failed = true
		} else {
			f.sum.Write(p)
		}
	}
	return len(p), nil
}

func (s *store) stream(w http.ResponseWriter, i int, key [32]byte, resp *http.Response, expiry time.Time) {
	body := io.LimitReader(resp.Body, resp.ContentLength)
	sl := s.reserve(i, key)
	if sl == nil {
		_, _ = io.Copy(w, body)
		return
	}
	defer sl.mu.Unlock()
	f, err := s.root.OpenFile(sl.name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		_, _ = io.Copy(w, body)
		return
	}
	defer f.Close()
	var hdr [headerSize]byte
	copy(hdr[:32], key[:])
	binary.BigEndian.PutUint64(hdr[32:40], uint64(expiry.Unix()))
	if _, err = f.Write(hdr[:]); err != nil {
		_, _ = io.Copy(w, body)
		return
	}
	sink := &fill{file: f, sum: sha256.New()}
	sink.sum.Write(hdr[:40])
	n, err := io.Copy(w, io.TeeReader(body, sink))
	if err == nil && n == resp.ContentLength && !sink.failed {
		// The last write commits the slot. Readers validate even after a restart.
		_, _ = f.WriteAt(sink.sum.Sum(nil), 40)
	}
}

func (s *store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.IsAbs() || r.RequestURI != r.URL.Path || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.URL.Path == "/healthz" {
		// Only the private socket exposes counters. Never return package
		// names, paths, client identifiers or per-request hit information.
		w.Header().Set("X-Npm-Cache-Requests", strconv.FormatUint(s.requests.Load(), 10))
		w.Header().Set("X-Npm-Cache-Hits", strconv.FormatUint(s.hits.Load(), 10))
		w.Header().Set("X-Npm-Cache-Hit-Bytes", strconv.FormatUint(s.hitBytes.Load(), 10))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !validPath(r.URL.Path) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s.requests.Add(1)
	select {
	case s.active <- struct{}{}:
		defer func() { <-s.active }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	key := sha256.Sum256([]byte(r.URL.Path))
	s.mu.Lock()
	sl := s.byKey[key]
	s.mu.Unlock()
	if sl != nil && s.serveStored(r.Context(), w, sl, key) {
		return
	}
	// Fixed scheme and authority, no request credentials or arbitrary headers,
	// no redirects. The cache process never accepts a body from any proxy.
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	up, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+origin+r.URL.Path, nil)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	up.Header.Set("Accept-Encoding", "identity")
	now := time.Now()
	resp, err := s.upstream.RoundTrip(up)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if !cacheable(resp, time.Now()) {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if !s.acquireDisk(ctx) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer func() { <-s.disk }()
	headers(w, resp.ContentLength, int64(ttl/time.Second))
	for i, tier := range tiers {
		if resp.ContentLength <= tier.limit {
			s.stream(w, i, key, resp, now.Add(ttl))
			return
		}
	}
}
