package probe

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	healthProbeInterval    = 2 * time.Second
	healthProbeTimeout     = 2 * time.Second
	healthShrinkThreshold  = 3
	healthGrowThreshold    = 2
	speedFeedbackThreshold = 3
	aliveRecheckDelay      = 300 * time.Millisecond
)

var defaultHealthProbeTargets = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"114.114.114.114:53",
	"1.1.8.8:53",
}

type gateWaiter struct {
	ready chan struct{}
}

type adaptiveGate struct {
	mu           sync.Mutex
	currentLimit int
	minFloor     int
	maxCap       int
	inFlight     int
	waiters      []*gateWaiter
}

func newAdaptiveGate(maxCap, minFloor int) *adaptiveGate {
	maxCap = max(maxCap, 1)
	minFloor = clampInt(minFloor, 1, maxCap)
	return &adaptiveGate{
		currentLimit: maxCap,
		minFloor:     minFloor,
		maxCap:       maxCap,
	}
}

func (g *adaptiveGate) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	if len(g.waiters) == 0 && g.inFlight < g.currentLimit {
		g.inFlight++
		g.mu.Unlock()
		return g.release, nil
	}
	w := &gateWaiter{ready: make(chan struct{})}
	g.waiters = append(g.waiters, w)
	g.mu.Unlock()

	select {
	case <-w.ready:
		return g.release, nil
	case <-ctx.Done():
		g.mu.Lock()
		// Either drop w before grant or accept the granted slot and immediately release it
		if idx := slices.Index(g.waiters, w); idx >= 0 {
			g.waiters = slices.Delete(g.waiters, idx, idx+1)
			g.wakeLocked()
			g.mu.Unlock()
			return nil, ctx.Err()
		}
		g.mu.Unlock()
		<-w.ready
		g.release()
		return nil, ctx.Err()
	}
}

func (g *adaptiveGate) release() {
	g.mu.Lock()
	g.inFlight--
	g.wakeLocked()
	g.mu.Unlock()
}

func (g *adaptiveGate) wakeLocked() {
	for len(g.waiters) > 0 && g.inFlight < g.currentLimit {
		w := g.waiters[0]
		g.waiters[0] = nil
		g.waiters = g.waiters[1:]
		g.inFlight++
		close(w.ready)
	}
	if len(g.waiters) == 0 {
		g.waiters = nil
	}
}

func (g *adaptiveGate) shrinkIfAboveFloor() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.currentLimit <= g.minFloor {
		return false
	}
	g.currentLimit = max(g.minFloor, g.currentLimit-max(1, g.currentLimit/4))
	return true
}

func (g *adaptiveGate) growByPercent() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.currentLimit >= g.maxCap {
		return
	}
	g.currentLimit = min(g.maxCap, g.currentLimit+max(1, g.currentLimit/5))
	g.wakeLocked()
}

func (g *adaptiveGate) growBy(delta int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.currentLimit >= g.maxCap {
		return
	}
	g.currentLimit = min(g.maxCap, g.currentLimit+delta)
	g.wakeLocked()
}

func (g *adaptiveGate) limit() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.currentLimit
}

func (g *adaptiveGate) waiterCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.waiters)
}

type netGuard struct {
	gateAlive *adaptiveGate
	gateSpeed *adaptiveGate
	gateMedia *adaptiveGate

	probeFn       func(context.Context) bool
	probeInterval time.Duration

	degraded      atomic.Bool
	aliveRechecks atomic.Int64
	speedRechecks atomic.Int64

	mu              sync.Mutex
	failStreak      int
	okStreak        int
	speedFailStreak int
	speedPassStreak int
}

func newNetGuard(total, nonSelfTotal, aliveConc, speedConc, mediaConc int, probeFn func(context.Context) bool) *netGuard {
	aliveCap := max(aliveConc, 1)
	mediaCap := max(mediaConc*2, 96)
	var speedGate *adaptiveGate
	if speedConc > 0 {
		speedGate = newAdaptiveGate(speedConc, min(speedConc, 2))
	}
	ng := &netGuard{
		gateAlive:     newAdaptiveGate(aliveCap, min(aliveCap, max(8, aliveCap/2))),
		gateSpeed:     speedGate,
		gateMedia:     newAdaptiveGate(mediaCap, min(mediaCap, max(8, mediaCap/3))),
		probeFn:       probeFn,
		probeInterval: healthProbeInterval,
	}
	ng.aliveRechecks.Store(int64(clampInt(total/10, 4, 32)))
	ng.speedRechecks.Store(int64(clampInt(nonSelfTotal/8, 2, 16)))
	return ng
}

func (ng *netGuard) start(ctx context.Context) func() {
	if ng.probeFn == nil || ctx.Err() != nil {
		return func() {}
	}
	probeCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Auto-disable monitoring when baseline TCP targets are unreachable at startup
		if !ng.probeFn(probeCtx) || probeCtx.Err() != nil {
			return
		}
		ticker := time.NewTicker(ng.probeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-probeCtx.Done():
				return
			case <-ticker.C:
				ok := ng.probeFn(probeCtx)
				if probeCtx.Err() != nil {
					return
				}
				ng.recordHealth(ok)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func (ng *netGuard) recordHealth(ok bool) {
	ng.mu.Lock()
	if ok {
		ng.failStreak = 0
		ng.okStreak++
		shouldGrow := ng.okStreak >= healthGrowThreshold
		if shouldGrow {
			ng.okStreak = 0
			ng.degraded.Store(false)
		}
		ng.mu.Unlock()
		if shouldGrow {
			ng.growAll()
		}
		return
	}
	ng.okStreak = 0
	ng.failStreak++
	shouldShrink := ng.failStreak >= healthShrinkThreshold
	if shouldShrink {
		ng.failStreak = 0
		ng.degraded.Store(true)
	}
	ng.mu.Unlock()
	if shouldShrink {
		ng.shrinkAll()
	}
}

func (ng *netGuard) shrinkAll() {
	for _, g := range []*adaptiveGate{ng.gateAlive, ng.gateSpeed, ng.gateMedia} {
		if g != nil {
			g.shrinkIfAboveFloor()
		}
	}
}

func (ng *netGuard) growAll() {
	for _, g := range []*adaptiveGate{ng.gateAlive, ng.gateSpeed, ng.gateMedia} {
		if g != nil {
			g.growByPercent()
		}
	}
}

func (ng *netGuard) recordSpeedOutcome(passed bool, bytesRead int64) bool {
	if ng.gateSpeed == nil {
		return false
	}
	ng.mu.Lock()
	if passed {
		ng.speedFailStreak = 0
		ng.speedPassStreak++
		shouldGrow := ng.speedPassStreak >= speedFeedbackThreshold
		if shouldGrow {
			ng.speedPassStreak = 0
		}
		ng.mu.Unlock()
		if shouldGrow {
			ng.gateSpeed.growBy(1)
		}
		return false
	}
	if bytesRead <= 0 {
		ng.mu.Unlock()
		return false
	}
	ng.speedPassStreak = 0
	ng.speedFailStreak++
	if ng.speedFailStreak < speedFeedbackThreshold {
		ng.mu.Unlock()
		return false
	}
	ng.speedFailStreak = 0
	ng.mu.Unlock()
	if !ng.gateSpeed.shrinkIfAboveFloor() {
		return false
	}
	return ng.takeSpeedRecheck()
}

func (ng *netGuard) takeAliveRecheck() bool {
	return takeBudget(&ng.aliveRechecks)
}

func (ng *netGuard) takeSpeedRecheck() bool {
	return takeBudget(&ng.speedRechecks)
}

func takeBudget(remaining *atomic.Int64) bool {
	for {
		cur := remaining.Load()
		if cur <= 0 {
			return false
		}
		if remaining.CompareAndSwap(cur, cur-1) {
			return true
		}
	}
}

func defaultHealthProbe(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, healthProbeTimeout)
	defer cancel()

	var (
		ok atomic.Bool
		wg sync.WaitGroup
	)
	dialer := net.Dialer{Timeout: healthProbeTimeout}
	for _, target := range defaultHealthProbeTargets {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			conn, err := dialer.DialContext(probeCtx, "tcp", addr)
			if err != nil {
				return
			}
			_ = conn.Close()
			ok.Store(true)
			cancel()
		}(target)
	}
	wg.Wait()
	return ok.Load()
}
