package probe

import (
	"bufio"
	"context"
	"mime"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const sseLineBufferSize = 64 * 1024

func probeSSE(ctx context.Context, client *http.Client, rawURL string, duration, maxGap time.Duration) bool {
	if rawURL == "" || duration <= 0 || maxGap <= 0 {
		return false
	}

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	release, err := acquireRequestSem(reqCtx)
	if err != nil {
		return false
	}
	defer release()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")

	// Guard the initial request handshake against maxGap before streaming starts.
	handshakeTimer := time.AfterFunc(maxGap, cancel)
	resp, err := client.Do(req)
	handshakeTimer.Stop()
	if err != nil || reqCtx.Err() != nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return false
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "text/event-stream") {
		return false
	}

	start := time.Now()
	var lastActivity atomic.Int64 // nanoseconds elapsed since start (monotonic)
	var stalled atomic.Bool
	var completed atomic.Bool

	stopWatchdog := make(chan struct{})
	watchdogDone := make(chan struct{})
	go func() {
		defer close(watchdogDone)
		timer := time.NewTimer(min(maxGap, duration))
		defer timer.Stop()
		for {
			select {
			case <-stopWatchdog:
				return
			case <-timer.C:
				elapsed := time.Since(start)
				if elapsed >= duration {
					completed.Store(true)
					cancel()
					return
				}
				sinceLast := elapsed - time.Duration(lastActivity.Load())
				if sinceLast >= maxGap {
					stalled.Store(true)
					cancel()
					return
				}
				timer.Reset(min(maxGap-sinceLast, duration-elapsed))
			}
		}
	}()
	defer func() {
		close(stopWatchdog)
		<-watchdogDone
	}()

	reader := bufio.NewReaderSize(resp.Body, sseLineBufferSize)
	events := 0
	hasEventField := false
	for {
		lineBytes, err := reader.ReadSlice('\n')
		if len(lineBytes) > 0 {
			line := strings.TrimRight(string(lineBytes), "\r\n")
			switch {
			case strings.HasPrefix(line, ":"):
				events++
				lastActivity.Store(int64(time.Since(start)))
			case strings.HasPrefix(line, "data:") || strings.HasPrefix(line, "event:"):
				hasEventField = true
				lastActivity.Store(int64(time.Since(start)))
			case line == "" && hasEventField:
				events++
				hasEventField = false
			}
		}
		if err != nil {
			break
		}
	}

	return ctx.Err() == nil && completed.Load() && !stalled.Load() && events >= 2
}
