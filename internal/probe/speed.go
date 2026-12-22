package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	bytesPerKiB       = 1024
	bytesPerMiB       = 1024 * 1024
	maxRateChunkBytes = 32 * 1024
)

func resolveSpeedURLs(configured string, pool []string) []string {
	if strings.EqualFold(configured, "random") {
		return pool
	}
	return []string{configured}
}

func probeSpeed(ctx context.Context, client *http.Client, c Candidate, idx int, urls []string, opts Options, subnets *subnetLimiter, globalLimiter *rate.Limiter) (int64, bool) {
	if c.IsSelf || len(urls) == 0 {
		return 0, false
	}

	release, err := subnets.acquire(ctx, subnetKey(c.ServerHost))
	if err != nil {
		return 0, false
	}
	defer release()

	maxBytes := int64(opts.DownloadMB) * bytesPerMiB
	startIdx := idx % len(urls)
	for offset := range urls {
		if ctx.Err() != nil {
			return 0, false
		}
		targetURL := urls[(startIdx+offset)%len(urls)]
		speedKBps, ok, timedOut := downloadOnce(ctx, client, targetURL, opts.DownloadTimeout, maxBytes, globalLimiter)
		if ok {
			return speedKBps, true
		}
		if timedOut {
			return 0, false
		}
	}
	return 0, false
}

func downloadOnce(ctx context.Context, client *http.Client, rawURL string, timeout time.Duration, maxBytes int64, globalLimiter *rate.Limiter) (int64, bool, bool) {
	dlCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, false, false
	}
	req.Header.Set("User-Agent", browserUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return 0, false, errors.Is(err, context.DeadlineExceeded) || errors.Is(dlCtx.Err(), context.DeadlineExceeded)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return 0, false, false
	}

	reader := io.LimitReader(resp.Body, maxBytes)
	if globalLimiter != nil {
		reader = &rateLimitedReader{
			ctx:       dlCtx,
			body:      reader,
			limiter:   globalLimiter,
			chunkSize: min(maxRateChunkBytes, globalLimiter.Burst()),
		}
	}

	start := time.Now()
	buf := make([]byte, maxRateChunkBytes)
	var bytesRead int64
	var readErr error
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			bytesRead += int64(n)
		}
		if err != nil {
			readErr = err
			break
		}
	}
	elapsed := max(time.Since(start), time.Millisecond)

	if ctx.Err() != nil {
		return 0, false, false
	}
	// Timeout with bytes received still yields sampled throughput for MinSpeedKBps.
	dlTimedOut := errors.Is(readErr, context.DeadlineExceeded) || errors.Is(dlCtx.Err(), context.DeadlineExceeded)
	if bytesRead > 0 && (readErr == nil || errors.Is(readErr, io.EOF) || dlTimedOut) {
		speedKBps := int64(float64(bytesRead) / float64(bytesPerKiB) / elapsed.Seconds())
		return speedKBps, true, false
	}
	return 0, false, dlTimedOut
}

type rateLimitedReader struct {
	ctx       context.Context
	body      io.Reader
	limiter   *rate.Limiter
	chunkSize int
}

func (r *rateLimitedReader) Read(p []byte) (int, error) {
	if len(p) > r.chunkSize {
		p = p[:r.chunkSize]
	}
	n, err := r.body.Read(p)
	if n > 0 {
		if waitErr := r.limiter.WaitN(r.ctx, n); waitErr != nil {
			// x/time/rate returns an unwrapped deadline error when the wait would exceed ctx.
			if r.ctx.Err() == nil && strings.Contains(waitErr.Error(), "exceed context deadline") {
				return n, context.DeadlineExceeded
			}
			return n, waitErr
		}
	}
	return n, err
}

type subnetLimiter struct {
	mu    sync.Mutex
	limit int
	sems  map[string]chan struct{}
}

func newSubnetLimiter(limit int) *subnetLimiter {
	return &subnetLimiter{
		limit: limit,
		sems:  make(map[string]chan struct{}),
	}
}

func (s *subnetLimiter) acquire(ctx context.Context, key string) (func(), error) {
	if s == nil || s.limit <= 0 || key == "" {
		return func() {}, nil
	}
	s.mu.Lock()
	ch, ok := s.sems[key]
	if !ok {
		ch = make(chan struct{}, s.limit)
		s.sems[key] = ch
	}
	s.mu.Unlock()

	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// subnetKey groups IPv4 addresses by /24, IPv6 addresses by /48, and domains
// by their last two DNS labels.
func subnetKey(rawHost string) string {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addrSubnetKey(addr)
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addrSubnetKey(addr)
	}
	labels := strings.Split(host, ".")
	if len(labels) >= 2 {
		return labels[len(labels)-2] + "." + labels[len(labels)-1]
	}
	return host
}

func addrSubnetKey(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is4() {
		p, err := addr.Prefix(24)
		if err == nil {
			return p.String()
		}
	}
	if addr.Is6() {
		p, err := addr.Prefix(48)
		if err == nil {
			return p.String()
		}
	}
	return addr.String()
}

// interleaveBySubnet round-robins indices across subnet buckets so a large
// subnet cannot occupy every speed worker ahead of other subnets.
func interleaveBySubnet(candidates []Candidate, indices []int) []int {
	if len(indices) <= 1 {
		return indices
	}
	var order []string
	buckets := make(map[string][]int)
	for _, idx := range indices {
		key := subnetKey(candidates[idx].ServerHost)
		if _, exists := buckets[key]; !exists {
			order = append(order, key)
		}
		buckets[key] = append(buckets[key], idx)
	}
	out := make([]int, 0, len(indices))
	for depth := 0; len(out) < len(indices); depth++ {
		for _, key := range order {
			b := buckets[key]
			if depth < len(b) {
				out = append(out, b[depth])
			}
		}
	}
	return out
}
