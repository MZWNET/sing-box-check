// Package probe runs multi-stage liveness, speed, geo, IP risk, unlock, SSE,
// and SSH probes against proxy candidates.
package probe

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultTimeout         = 5 * time.Second
	defaultDownloadTimeout = 5 * time.Second
	defaultDownloadMB      = 4
	defaultSSEDuration     = 4 * time.Second
	defaultSSEMaxGap       = 2 * time.Second
	defaultSSHTarget       = "github.com:22"
)

// DialFunc dials a network address through a candidate proxy outbound.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Candidate describes one proxy outbound to probe.
type Candidate struct {
	ID             string
	IsSelf         bool
	FromLastResult bool
	ServerHost     string
	Dial           DialFunc
}

// ProgressEvent reports cumulative progress snapshots across the streaming pipeline
type ProgressEvent struct {
	Total       int
	SelfTotal   int
	AliveDone   int
	AlivePassed int
	SpeedTotal  int
	SpeedDone   int
	SpeedPassed int
	MediaTotal  int
	MediaDone   int
	Done        bool
}

// Options configures concurrency, thresholds, targets, and enabled platforms
// for a probe run.
type Options struct {
	Timeout             time.Duration
	Concurrent          int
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
	OnProgress          func(ProgressEvent)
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
	notebookLMURL    string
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
			"https://dl.google.com/chrome/install/ChromeStandaloneSetup64.exe",
			"https://dl.google.com/go/go1.24.1.linux-amd64.tar.gz",
			"https://updates.cdn-apple.com/2025FallFCS/fullrestores/089-12066/4F86CB11-E6FA-47CB-96A8-527A4CBD9273/iPhone18,3_26.1_23B85_Restore.ipsw",
			"https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-8.15.0-linux-x86_64.tar.gz",
			"https://update.code.visualstudio.com/1.102.0/win32-x64-user/stable",
			"https://awscli.amazonaws.com/AWSCLIV2.msi",
		},
		cfTraceURLs: []string{
			"https://1.0.0.1/cdn-cgi/trace",
			"https://www.cloudflare.com/cdn-cgi/trace",
			"https://chat.openai.com/cdn-cgi/trace",
		},
		geoIPURLs: []string{
			"https://my.ippure.com/v1/info",
			"https://api.ip.sb/geoip",
			"https://ipinfo.io/json",
		},
		ipPureURL:       "https://my.ippure.com/v1/info",
		scamalyticsBase: "https://scamalytics.com/ip/",
		openaiCookieURL: "https://api.openai.com/compliance/cookie_requirements",
		openaiClientURL: "https://ios.chat.openai.com/",
		claudeTraceURL:  "https://claude.ai/cdn-cgi/trace",
		claudeLoginURL:  "https://claude.ai/login",
		geminiURL:       "https://gemini.google.com/?hl=en",
		googleTermsURL:  "https://policies.google.com/terms?hl=en",
		notebookLMURL:   "https://notebooklm.google.com/",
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
	return runWithGuard(ctx, candidates, opts, defaultEndpoints(), defaultHealthProbe)
}

type progressTracker struct {
	mu sync.Mutex
	fn func(ProgressEvent)
	ev ProgressEvent
}

func newProgressTracker(fn func(ProgressEvent), total, selfTotal int) *progressTracker {
	return &progressTracker{
		fn: fn,
		ev: ProgressEvent{
			Total:     total,
			SelfTotal: selfTotal,
		},
	}
}

func (p *progressTracker) update(fn func(ev *ProgressEvent)) {
	if p.fn == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	fn(&p.ev)
	p.fn(p.ev)
}

func run(ctx context.Context, candidates []Candidate, opts Options, ep endpoints) []Result {
	return runWithGuard(ctx, candidates, opts, ep, nil)
}

func runWithGuard(ctx context.Context, candidates []Candidate, opts Options, ep endpoints, probeFn func(context.Context) bool) []Result {
	opts = opts.withDefaults()
	results := make([]Result, len(candidates))
	for i := range results {
		results[i].IPRiskPercent = -1
	}
	if len(candidates) == 0 {
		if opts.OnProgress != nil {
			opts.OnProgress(ProgressEvent{Done: true})
		}
		return results
	}

	var (
		selfTotal       int
		priorityIndices []int
		coldIndices     []int
	)
	clients := make([]*http.Client, len(candidates))
	for i, c := range candidates {
		if c.IsSelf {
			selfTotal++
		}
		if c.IsSelf || c.FromLastResult {
			priorityIndices = append(priorityIndices, i)
		} else {
			coldIndices = append(coldIndices, i)
		}
		clients[i] = newProbeClient(c.Dial, opts.Timeout)
	}
	defer func() {
		for _, client := range clients {
			closeClient(client)
		}
	}()

	orderedIndices := append(interleaveBySubnet(candidates, priorityIndices, nil), interleaveBySubnet(candidates, coldIndices, nil)...)
	progress := newProgressTracker(opts.OnProgress, len(candidates), selfTotal)

	nonSelfTotal := len(candidates) - selfTotal
	speedEnabled := opts.SpeedTestURL != "" && nonSelfTotal > 0
	aliveConc, speedConc, mediaConc, subnetConc := ResolveConcurrency(len(candidates), nonSelfTotal, opts)
	ng := newNetGuard(len(candidates), nonSelfTotal, aliveConc, speedConc, mediaConc, probeFn)
	stopGuard := ng.start(ctx)
	defer stopGuard()

	// Buffer downstream queues so earlier stages never block on later ones
	mediaChan := make(chan int, len(candidates))
	livenessJobs := make(chan int)

	var (
		speedQ        *speedQueue
		subnets       *subnetCache
		stopResolve   = func() {}
		globalLimiter *rate.Limiter
		speedURLs     []string
	)
	if speedEnabled {
		subnets, stopResolve = startSubnetResolver(ctx, candidates)
		defer stopResolve()
		speedQ = newSpeedQueue(ctx, subnetConc)
		defer speedQ.stop()
		limitMBps := opts.TotalSpeedLimitMBps
		if limitMBps <= 0 {
			limitMBps = defaultAutoSpeedCeilingMBps
		}
		bytesPerSec := limitMBps * bytesPerMiB
		burst := max(bytesPerSec, maxRateChunkBytes)
		globalLimiter = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
		speedURLs = resolveSpeedURLs(opts.SpeedTestURL, ep.speedURLs)
	}

	riskCache := newIPRiskCache()
	mediaCtx := withRequestGate(ctx, ng.gateMedia)

	var wg1, wg2, wg3 sync.WaitGroup

	for range mediaConc {
		wg3.Add(1)
		go func() {
			defer wg3.Done()
			for idx := range mediaChan {
				if ctx.Err() != nil {
					return
				}
				probeNodeStage3(mediaCtx, candidates[idx], clients[idx], opts, ep, riskCache, &results[idx])
				closeClient(clients[idx])
				progress.update(func(ev *ProgressEvent) {
					ev.MediaDone++
				})
			}
		}()
	}

	if speedEnabled {
		for range speedConc {
			wg2.Add(1)
			go func() {
				defer wg2.Done()
				for {
					idx, key, popped := speedQ.pop()
					if !popped {
						return
					}
					releaseSpeed, err := ng.gateSpeed.acquire(ctx)
					if err != nil {
						speedQ.done(key)
						return
					}
					speedKBps, bytesRead, ok := probeSpeed(ctx, clients[idx], candidates[idx], idx, speedURLs, opts, globalLimiter)
					passed := ok && (opts.MinSpeedKBps <= 0 || speedKBps >= opts.MinSpeedKBps)
					if ctx.Err() == nil && ng.recordSpeedOutcome(passed, bytesRead) {
						releaseSpeed()
						if releaseRetry, retryErr := ng.gateSpeed.acquire(ctx); retryErr == nil {
							speedKBps, _, ok = probeSpeed(ctx, clients[idx], candidates[idx], idx, speedURLs, opts, globalLimiter)
							passed = ok && (opts.MinSpeedKBps <= 0 || speedKBps >= opts.MinSpeedKBps)
							releaseRetry()
						}
					} else {
						releaseSpeed()
					}
					speedQ.done(key)
					results[idx].SpeedKBps = speedKBps
					if opts.MinSpeedKBps > 0 && !passed {
						results[idx].Alive = false
						closeClient(clients[idx])
						progress.update(func(ev *ProgressEvent) {
							ev.SpeedDone++
						})
						continue
					}
					if ctx.Err() == nil {
						// Increment totals before enqueueing so consumers never observe done > total
						progress.update(func(ev *ProgressEvent) {
							ev.SpeedDone++
							ev.SpeedPassed++
							ev.MediaTotal++
						})
						mediaChan <- idx
						continue
					}
					progress.update(func(ev *ProgressEvent) {
						ev.SpeedDone++
						ev.SpeedPassed++
					})
				}
			}()
		}
	}

	for range aliveConc {
		wg1.Add(1)
		go func() {
			defer wg1.Done()
			for idx := range livenessJobs {
				if ctx.Err() != nil {
					return
				}
				releaseAlive, err := ng.gateAlive.acquire(ctx)
				if err != nil {
					return
				}
				measureReused := candidates[idx].IsSelf || !speedEnabled
				alive, coldMs, reusedMs := probeLivenessMode(ctx, clients[idx], opts.Timeout, ep.livenessURLs, measureReused)
				if !alive && ctx.Err() == nil && ng.degraded.Load() && ng.takeAliveRecheck() {
					timer := time.NewTimer(aliveRecheckDelay)
					select {
					case <-timer.C:
						alive, coldMs, reusedMs = probeLivenessMode(ctx, clients[idx], opts.Timeout, ep.livenessURLs, measureReused)
					case <-ctx.Done():
						timer.Stop()
					}
				}
				releaseAlive()
				results[idx].Alive = alive
				results[idx].ColdRTTMs = coldMs
				results[idx].ReusedRTTMs = reusedMs
				if !alive {
					closeClient(clients[idx])
					progress.update(func(ev *ProgressEvent) {
						ev.AliveDone++
					})
					continue
				}
				if ctx.Err() != nil {
					progress.update(func(ev *ProgressEvent) {
						ev.AliveDone++
						ev.AlivePassed++
					})
					continue
				}
				if candidates[idx].IsSelf || !speedEnabled {
					progress.update(func(ev *ProgressEvent) {
						ev.AliveDone++
						ev.AlivePassed++
						ev.MediaTotal++
					})
					mediaChan <- idx
					continue
				}
				progress.update(func(ev *ProgressEvent) {
					ev.AliveDone++
					ev.AlivePassed++
					ev.SpeedTotal++
				})
				speedQ.push(idx, subnets.key(candidates[idx].ServerHost))
			}
		}()
	}

feedLoop:
	for _, idx := range orderedIndices {
		select {
		case livenessJobs <- idx:
		case <-ctx.Done():
			break feedLoop
		}
	}
	close(livenessJobs)

	wg1.Wait()
	if speedEnabled {
		speedQ.close()
		// Stage 1 is the only caller of subnets.key, so stop remaining lookups now
		stopResolve()
		wg2.Wait()
	}
	close(mediaChan)
	wg3.Wait()
	stopGuard()

	progress.update(func(ev *ProgressEvent) {
		ev.Done = true
	})
	return results
}

func probeNodeStage3(mediaCtx context.Context, c Candidate, client *http.Client, opts Options, ep endpoints, riskCache *ipRiskCache, r *Result) {
	var (
		geo           geoResult
		ipRisk        = -1
		openAI        string
		claude        string
		gemini        string
		geminiRegion  string
		copilot       bool
		youTube       string
		youTubeRegion string
		netflix       string
		disney        bool
		tikTokRegion  string
		sshOK         bool
		sseOK         bool
	)

	var (
		sseEnabled = opts.HasPlatform("sse")
		sseOnce    sync.Once
		sseWG      sync.WaitGroup
	)
	triggerSSE := func() {
		if !sseEnabled {
			return
		}
		sseOnce.Do(func() {
			if mediaCtx.Err() != nil {
				return
			}
			sseWG.Add(1)
			go func() {
				defer sseWG.Done()
				sseOK = probeSSE(mediaCtx, client, opts.SSEURL, opts.SSEDuration, opts.SSEMaxGap)
			}()
		})
	}
	if c.IsSelf {
		triggerSSE()
	}

	// Share one youtube.com/red fetch using mediaCtx only when both platforms run so neither cancels the other
	var fetchYT func() youtubeRedSample
	if opts.HasPlatform("gemini") && opts.HasPlatform("youtube") {
		fetchYT = sync.OnceValue(func() youtubeRedSample {
			return sampleYouTubeRed(mediaCtx, client, opts.Timeout, ep)
		})
	}

	var wg sync.WaitGroup
	spawn := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	spawn(func() {
		geo = probeGeo(mediaCtx, client, opts.Timeout, ep)
		if mediaCtx.Err() != nil || !opts.HasPlatform("iprisk") {
			return
		}
		if geo.fraudScoreValid && geo.fraudScoreIP == geo.exitIP {
			riskCache.seed(geo.exitIP, geo.fraudScore)
		}
		if geo.exitIP != "" {
			ipRisk = riskCache.lookup(mediaCtx, geo.exitIP, func(fctx context.Context, canonicalIP string) (int, bool) {
				return probeIPRisk(fctx, client, opts.Timeout, ep, canonicalIP)
			})
		}
	})

	if opts.HasPlatform("openai") {
		spawn(func() {
			openAI = probeOpenAI(mediaCtx, client, opts.Timeout, ep)
			if openAI != "" {
				triggerSSE()
			}
		})
	}
	if opts.HasPlatform("claude") {
		spawn(func() {
			claude = probeClaude(mediaCtx, client, opts.Timeout, ep)
			if claude != "" {
				triggerSSE()
			}
		})
	}
	if opts.HasPlatform("gemini") {
		spawn(func() {
			if fetchYT != nil {
				gemini, geminiRegion = probeGeminiWithYouTube(mediaCtx, client, opts.Timeout, ep, fetchYT)
			} else {
				gemini, geminiRegion = probeGemini(mediaCtx, client, opts.Timeout, ep)
			}
			if gemini != "" {
				triggerSSE()
			}
		})
	}
	if opts.HasPlatform("copilot") {
		spawn(func() {
			copilot = probeCopilot(mediaCtx, client, opts.Timeout, ep)
			if copilot {
				triggerSSE()
			}
		})
	}
	if opts.HasPlatform("youtube") {
		spawn(func() {
			if fetchYT != nil {
				youTube, youTubeRegion = evaluateYouTubeSample(fetchYT())
			} else {
				youTube, youTubeRegion = probeYouTube(mediaCtx, client, opts.Timeout, ep)
			}
		})
	}
	if opts.HasPlatform("netflix") {
		spawn(func() {
			netflix = probeNetflix(mediaCtx, client, opts.Timeout, ep)
		})
	}
	if opts.HasPlatform("disney") {
		spawn(func() {
			disney = probeDisney(mediaCtx, client, opts.Timeout, ep)
		})
	}
	if opts.HasPlatform("tiktok") {
		spawn(func() {
			tikTokRegion = probeTikTok(mediaCtx, client, opts.Timeout, ep)
		})
	}
	if opts.HasPlatform("ssh") {
		spawn(func() {
			sshOK = probeSSH(mediaCtx, c.Dial, opts.SSHTarget, opts.Timeout)
		})
	}

	wg.Wait()
	sseWG.Wait()

	r.ExitIP = geo.exitIP
	r.ExitCountry = geo.exitCountry
	r.CFStatus = geo.cfStatus
	r.CFCountry = geo.cfCountry
	r.IPRiskPercent = ipRisk
	r.OpenAI = openAI
	r.Claude = claude
	r.Gemini = gemini
	r.GeminiRegion = geminiRegion
	r.Copilot = copilot
	r.YouTube = youTube
	r.YouTubeRegion = youTubeRegion
	r.Netflix = netflix
	r.Disney = disney
	r.TikTokRegion = tikTokRegion
	r.SSH = sshOK
	r.SSE = sseOK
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
