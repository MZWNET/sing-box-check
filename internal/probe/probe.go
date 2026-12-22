// Package probe runs multi-stage liveness, speed, geo, IP risk, unlock, SSE,
// and SSH probes against proxy candidates.
package probe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultTimeout             = 5 * time.Second
	defaultLivenessConcurrency = 64
	defaultSpeedConcurrency    = 16
	defaultMediaConcurrency    = 32
	defaultSubnetConcurrency   = 2
	defaultDownloadTimeout     = 10 * time.Second
	defaultDownloadMB          = 10
	defaultSSEDuration         = 6 * time.Second
	defaultSSEMaxGap           = 3 * time.Second
	defaultSSHTarget           = "github.com:22"
)

// DialFunc dials a network address through a candidate proxy outbound.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Candidate describes one proxy outbound to probe.
type Candidate struct {
	ID         string
	IsSelf     bool
	ServerHost string
	Dial       DialFunc
}

// Options configures concurrency, thresholds, targets, and enabled platforms
// for a probe run.
type Options struct {
	Timeout             time.Duration
	LivenessConcurrency int
	SpeedConcurrency    int
	MediaConcurrency    int
	SubnetConcurrency   int
	MinSpeedKBps        int64
	DownloadTimeout     time.Duration
	DownloadMB          int
	TotalSpeedLimitMBps int
	SpeedTestURL        string
	SSEURL              string
	SSEDuration         time.Duration
	SSEMaxGap           time.Duration
	SSHTarget           string
	Platforms           map[string]bool
}

// HasPlatform reports whether name is explicitly enabled in o.Platforms.
func (o Options) HasPlatform(name string) bool {
	return o.Platforms[name]
}

// Result holds probe outcomes for a single candidate.
type Result struct {
	Alive         bool
	ColdRTTMs     int64
	ReusedRTTMs   int64
	SpeedKBps     int64
	ExitIP        string
	ExitCountry   string
	CFStatus      string
	CFCountry     string
	IPRiskPercent int
	OpenAI        string
	Claude        string
	Gemini        string
	GeminiRegion  string
	Copilot       bool
	YouTube       string
	YouTubeRegion string
	Netflix       string
	Disney        bool
	TikTokRegion  string
	SSH           bool
	SSE           bool
}

type endpoints struct {
	livenessURLs     []string
	speedURLs        []string
	cfTraceURLs      []string
	geoIPURLs        []string
	ipPureURL        string
	scamalyticsBase  string
	openaiCookieURL  string
	openaiClientURL  string
	claudeTraceURL   string
	claudeLoginURL   string
	geminiURL        string
	googleTermsURL   string
	copilotAPIURL    string
	copilotWebURL    string
	youtubeRedURL    string
	netflixTitleURLs []string
	netflixOrigURL   string
	disneyDevicesURL string
	disneyWebURL     string
	tiktokURL        string
}

func defaultEndpoints() endpoints {
	return endpoints{
		livenessURLs: []string{
			"http://www.gstatic.com/generate_204",
			"http://cp.cloudflare.com/generate_204",
			"https://cp.cloudflare.com/generate_204",
		},
		speedURLs: []string{
			"https://dl.google.com/go/go1.25.1.linux-amd64.tar.gz",
			"https://github.com/SagerNet/sing-box/releases/download/v1.11.4/sing-box-1.11.4-linux-amd64.tar.gz",
			"https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz",
			"https://speed.cloudflare.com/__down?bytes=26214400",
		},
		cfTraceURLs: []string{
			"https://1.0.0.1/cdn-cgi/trace",
			"https://www.cloudflare.com/cdn-cgi/trace",
			"https://chat.openai.com/cdn-cgi/trace",
		},
		geoIPURLs: []string{
			"https://api.ip.sb/geoip",
			"https://ipinfo.io/json",
			"https://my.ippure.com/v1/info",
		},
		ipPureURL:       "https://my.ippure.com/v1/info",
		scamalyticsBase: "https://scamalytics.com/ip/",
		openaiCookieURL: "https://api.openai.com/compliance/cookie_requirements",
		openaiClientURL: "https://ios.chat.openai.com/",
		claudeTraceURL:  "https://claude.ai/cdn-cgi/trace",
		claudeLoginURL:  "https://claude.ai/login",
		geminiURL:       "https://gemini.google.com/?hl=en",
		googleTermsURL:  "https://policies.google.com/terms?hl=en",
		copilotAPIURL:   "https://copilot.microsoft.com/c/api/user",
		copilotWebURL:   "https://copilot.microsoft.com/",
		youtubeRedURL:   "https://www.youtube.com/red",
		netflixTitleURLs: []string{
			"https://www.netflix.com/title/81280792",
			"https://www.netflix.com/title/70143836",
		},
		netflixOrigURL:   "https://www.netflix.com/title/80018499",
		disneyDevicesURL: "https://disney.api.edge.bamgrid.com/devices",
		disneyWebURL:     "https://www.disneyplus.com/",
		tiktokURL:        "https://www.tiktok.com/",
	}
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.LivenessConcurrency <= 0 {
		o.LivenessConcurrency = defaultLivenessConcurrency
	}
	if o.SpeedConcurrency <= 0 {
		o.SpeedConcurrency = defaultSpeedConcurrency
	}
	if o.MediaConcurrency <= 0 {
		o.MediaConcurrency = defaultMediaConcurrency
	}
	if o.SubnetConcurrency <= 0 {
		o.SubnetConcurrency = defaultSubnetConcurrency
	}
	if o.DownloadTimeout <= 0 {
		o.DownloadTimeout = defaultDownloadTimeout
	}
	if o.DownloadMB <= 0 {
		o.DownloadMB = defaultDownloadMB
	}
	if o.SSEDuration <= 0 {
		o.SSEDuration = defaultSSEDuration
	}
	if o.SSEMaxGap <= 0 {
		o.SSEMaxGap = defaultSSEMaxGap
	}
	if o.SSHTarget == "" {
		o.SSHTarget = defaultSSHTarget
	}
	return o
}

// Run executes the three-stage probe pipeline for candidates and returns a
// result slice aligned by index with candidates.
func Run(ctx context.Context, candidates []Candidate, opts Options) []Result {
	return run(ctx, candidates, opts, defaultEndpoints())
}

func run(ctx context.Context, candidates []Candidate, opts Options, ep endpoints) []Result {
	opts = opts.withDefaults()
	results := make([]Result, len(candidates))
	for i := range results {
		results[i].IPRiskPercent = -1
	}
	if len(candidates) == 0 {
		return results
	}

	clients := make([]*http.Client, len(candidates))
	for i, c := range candidates {
		clients[i] = newProbeClient(c.Dial, opts.Timeout)
	}
	defer func() {
		for _, client := range clients {
			closeClient(client)
		}
	}()

	allIndices := make([]int, len(candidates))
	for i := range allIndices {
		allIndices[i] = i
	}

	// Stage 1: Liveness and RTT.
	var aliveCount atomic.Int64
	runPool(ctx, allIndices, opts.LivenessConcurrency, func(idx int) {
		alive, coldMs, reusedMs := probeLiveness(ctx, clients[idx], opts.Timeout, ep.livenessURLs)
		results[idx].Alive = alive
		results[idx].ColdRTTMs = coldMs
		results[idx].ReusedRTTMs = reusedMs
		if alive {
			aliveCount.Add(1)
		} else {
			closeClient(clients[idx])
		}
	})
	fmt.Fprintf(os.Stderr, "probe: stage 1 liveness done: %d/%d alive\n", aliveCount.Load(), len(candidates))

	// Stage 2: Speed test (subscription candidates only).
	var speedTargets []int
	var selfAlive int
	for i, r := range results {
		if !r.Alive {
			continue
		}
		if candidates[i].IsSelf {
			selfAlive++
			continue
		}
		speedTargets = append(speedTargets, i)
	}

	if opts.SpeedTestURL != "" && len(speedTargets) > 0 && ctx.Err() == nil {
		speedTargets = interleaveBySubnet(candidates, speedTargets)
		subnets := newSubnetLimiter(opts.SubnetConcurrency)
		var globalLimiter *rate.Limiter
		if opts.TotalSpeedLimitMBps > 0 {
			bytesPerSec := opts.TotalSpeedLimitMBps * bytesPerMiB
			burst := max(bytesPerSec, maxRateChunkBytes)
			globalLimiter = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
		}
		speedURLs := resolveSpeedURLs(opts.SpeedTestURL, ep.speedURLs)

		var passedSpeed atomic.Int64
		runPool(ctx, speedTargets, opts.SpeedConcurrency, func(idx int) {
			speedKBps, ok := probeSpeed(ctx, clients[idx], candidates[idx], idx, speedURLs, opts, subnets, globalLimiter)
			results[idx].SpeedKBps = speedKBps
			if opts.MinSpeedKBps > 0 && (!ok || speedKBps < opts.MinSpeedKBps) {
				results[idx].Alive = false
				closeClient(clients[idx])
				return
			}
			passedSpeed.Add(1)
		})
		fmt.Fprintf(os.Stderr, "probe: stage 2 speed done: %d/%d passed (%d self skipped)\n", passedSpeed.Load(), len(speedTargets), selfAlive)
	}

	// Stage 3: Geo, IP risk, unlock, SSE, and SSH.
	var mediaTargets []int
	for i, r := range results {
		if r.Alive {
			mediaTargets = append(mediaTargets, i)
		}
	}
	if len(mediaTargets) == 0 || ctx.Err() != nil {
		return results
	}

	riskCache := newIPRiskCache()
	var probedCount atomic.Int64
	runPool(ctx, mediaTargets, opts.MediaConcurrency, func(idx int) {
		c := candidates[idx]
		r := &results[idx]
		client := clients[idx]
		defer closeClient(client)

		geo := probeGeo(ctx, client, opts.Timeout, ep)
		r.ExitIP = geo.exitIP
		r.ExitCountry = geo.exitCountry
		r.CFStatus = geo.cfStatus
		r.CFCountry = geo.cfCountry
		if ctx.Err() != nil {
			return
		}
		if opts.HasPlatform("iprisk") {
			if geo.fraudScoreValid && geo.fraudScoreIP == geo.exitIP {
				riskCache.seed(geo.exitIP, geo.fraudScore)
			}
			if r.ExitIP != "" {
				r.IPRiskPercent = riskCache.lookup(ctx, r.ExitIP, func(fctx context.Context, canonicalIP string) (int, bool) {
					return probeIPRisk(fctx, client, opts.Timeout, ep, canonicalIP)
				})
			}
		}
		if ctx.Err() != nil {
			return
		}

		probeUnlock(ctx, client, opts, ep, r)
		if ctx.Err() != nil {
			return
		}

		if opts.HasPlatform("sse") && shouldProbeSSE(c, *r) {
			r.SSE = probeSSE(ctx, client, opts.SSEURL, opts.SSEDuration, opts.SSEMaxGap)
		}
		if ctx.Err() != nil {
			return
		}
		if opts.HasPlatform("ssh") {
			r.SSH = probeSSH(ctx, c.Dial, opts.SSHTarget, opts.Timeout)
		}
		probedCount.Add(1)
	})
	fmt.Fprintf(os.Stderr, "probe: stage 3 media done: %d/%d probed\n", probedCount.Load(), len(mediaTargets))

	return results
}

func shouldProbeSSE(c Candidate, r Result) bool {
	return c.IsSelf || r.OpenAI != "" || r.Claude != "" || r.Gemini != "" || r.Copilot
}

func runPool(ctx context.Context, indices []int, concurrency int, fn func(idx int)) {
	if len(indices) == 0 {
		return
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > len(indices) {
		concurrency = len(indices)
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				fn(idx)
			}
		}()
	}

	for _, idx := range indices {
		select {
		case jobs <- idx:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return
		}
	}
	close(jobs)
	wg.Wait()
}
