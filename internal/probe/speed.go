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
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

const (
	bytesPerKiB           = 1024
	bytesPerMiB           = 1024 * 1024
	maxRateChunkBytes     = 32 * 1024
	maxSpeedAttempts      = 2
	dnsResolveConcurrency = 16
	dnsResolveTimeout     = 1500 * time.Millisecond
)

func resolveSpeedURLs(configured string, pool []string) []string {
	if strings.EqualFold(configured, "random") {
		return pool
	}
	return []string{configured}
}

func probeSpeed(ctx context.Context, client *http.Client, c Candidate, idx int, urls []string, opts Options, globalLimiter *rate.Limiter) (int64, bool) {
	if c.IsSelf || len(urls) == 0 {
		return 0, false
	}

	idleTimeout := opts.DownloadTimeout
	if opts.Timeout > 0 {
		idleTimeout = min(opts.Timeout, opts.DownloadTimeout)
	}
	maxBytes := int64(opts.DownloadMB) * bytesPerMiB
	startIdx := idx % len(urls)
	for offset := range min(len(urls), maxSpeedAttempts) {
		if ctx.Err() != nil {
			return 0, false
		}
		targetURL := urls[(startIdx+offset)%len(urls)]
		speedKBps, ok, timedOut := downloadOnce(ctx, client, targetURL, opts.DownloadTimeout, idleTimeout, maxBytes, globalLimiter)
		if ok {
			return speedKBps, true
		}
		if timedOut {
			return 0, false
		}
	}
	return 0, false
}

func downloadOnce(ctx context.Context, client *http.Client, rawURL string, timeout, idleTimeout time.Duration, maxBytes int64, globalLimiter *rate.Limiter) (int64, bool, bool) {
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

	var idleTimedOut atomic.Bool
	var idleTimer *time.Timer
	if idleTimeout > 0 {
		// Guard against mid-stream 0-byte stalls before DownloadTimeout expires
		idleTimer = time.AfterFunc(idleTimeout, func() {
			idleTimedOut.Store(true)
			cancel()
		})
		defer idleTimer.Stop()
	}

	start := time.Now()
	buf := make([]byte, maxRateChunkBytes)
	var bytesRead int64
	var readErr error
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			bytesRead += int64(n)
			if idleTimer != nil {
				idleTimer.Reset(idleTimeout)
			}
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
	dlTimedOut := idleTimedOut.Load() || errors.Is(readErr, context.DeadlineExceeded) || errors.Is(dlCtx.Err(), context.DeadlineExceeded)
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

type speedQueue struct {
	ctx      context.Context
	stopFunc func() bool
	limit    int

	mu       sync.Mutex
	cond     *sync.Cond
	order    []string
	queues   map[string][]int
	inFlight map[string]int
	closed   bool
}

func newSpeedQueue(ctx context.Context, limit int) *speedQueue {
	q := &speedQueue{
		ctx:      ctx,
		limit:    limit,
		queues:   make(map[string][]int),
		inFlight: make(map[string]int),
	}
	q.cond = sync.NewCond(&q.mu)
	q.stopFunc = context.AfterFunc(ctx, func() {
		q.mu.Lock()
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	return q
}

func (q *speedQueue) stop() {
	if q.stopFunc != nil {
		q.stopFunc()
	}
}

func (q *speedQueue) push(idx int, key string) {
	q.mu.Lock()
	if _, exists := q.queues[key]; !exists {
		q.order = append(q.order, key)
	}
	q.queues[key] = append(q.queues[key], idx)
	q.cond.Signal()
	q.mu.Unlock()
}

func (q *speedQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *speedQueue) pop() (int, string, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		if q.ctx.Err() != nil {
			return 0, "", false
		}
		for i, key := range q.order {
			if q.limit > 0 && key != "" && q.inFlight[key] >= q.limit {
				continue
			}
			items := q.queues[key]
			idx := items[0]
			if len(items) == 1 {
				delete(q.queues, key)
				copy(q.order[i:], q.order[i+1:])
				q.order = q.order[:len(q.order)-1]
			} else {
				q.queues[key] = items[1:]
				// Rotate active subnet to the tail so workers share capacity across subnets
				copy(q.order[i:], q.order[i+1:])
				q.order[len(q.order)-1] = key
			}
			if key != "" {
				q.inFlight[key]++
			}
			return idx, key, true
		}
		if q.closed && len(q.order) == 0 {
			return 0, "", false
		}
		q.cond.Wait()
	}
}

func (q *speedQueue) done(key string) {
	if key == "" {
		return
	}
	q.mu.Lock()
	if q.inFlight[key] <= 1 {
		delete(q.inFlight, key)
	} else {
		q.inFlight[key]--
	}
	q.cond.Signal()
	q.mu.Unlock()
}

type subnetCache struct {
	mu       sync.RWMutex
	resolved map[string]string
}

func (c *subnetCache) key(rawHost string) string {
	host := normalizeHost(rawHost)
	if host == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addrSubnetKey(addr)
	}
	if c == nil {
		return host
	}
	c.mu.RLock()
	prefix := c.resolved[host]
	c.mu.RUnlock()
	if prefix != "" {
		return prefix
	}
	return host
}

func startSubnetResolver(ctx context.Context, candidates []Candidate) (*subnetCache, func()) {
	if len(candidates) <= 1 || ctx.Err() != nil {
		return nil, func() {}
	}
	seen := make(map[string]struct{})
	var hosts []string
	for _, c := range candidates {
		if c.IsSelf {
			continue
		}
		host := normalizeHost(c.ServerHost)
		if host == "" {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return nil, func() {}
	}

	cache := &subnetCache{resolved: make(map[string]string, len(hosts))}
	resolveCtx, cancel := context.WithCancel(ctx)
	hostIndices := make([]int, len(hosts))
	for i := range hostIndices {
		hostIndices[i] = i
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runPool(resolveCtx, hostIndices, dnsResolveConcurrency, func(idx int) {
			host := hosts[idx]
			lookupCtx, lookupCancel := context.WithTimeout(resolveCtx, dnsResolveTimeout)
			ips, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", host)
			lookupCancel()
			if err != nil || len(ips) == 0 {
				return
			}
			cache.mu.Lock()
			cache.resolved[host] = addrSubnetKey(ips[0])
			cache.mu.Unlock()
		})
	}()
	return cache, func() {
		cancel()
		<-done
	}
}

func normalizeHost(rawHost string) string {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// subnetKey groups IPv4 addresses by /24, IPv6 addresses by /48, and keeps full normalized hostnames
func subnetKey(rawHost string) string {
	return subnetKeyWithMap(rawHost, nil)
}

func subnetKeyWithMap(rawHost string, resolved map[string]string) string {
	host := normalizeHost(rawHost)
	if host == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addrSubnetKey(addr)
	}
	if prefix, ok := resolved[host]; ok && prefix != "" {
		return prefix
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
func interleaveBySubnet(candidates []Candidate, indices []int, resolved map[string]string) []int {
	if len(indices) <= 1 {
		return indices
	}
	var order []string
	buckets := make(map[string][]int)
	for _, idx := range indices {
		key := subnetKeyWithMap(candidates[idx].ServerHost, resolved)
		if _, exists := buckets[key]; !exists {
			order = append(order, key)
		}
		buckets[key] = append(buckets[key], idx)
	}
	active := order
	out := make([]int, 0, len(indices))
	for depth := 0; len(active) > 0; depth++ {
		next := active[:0]
		for _, key := range active {
			b := buckets[key]
			if depth < len(b) {
				out = append(out, b[depth])
				if depth+1 < len(b) {
					next = append(next, key)
				}
			}
		}
		active = next
	}
	return out
}
