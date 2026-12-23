package probe

import (
	"bytes"
	"context"
	"net/http"
	"time"
)

const (
	livenessBodyLimit       = 64
	livenessFallbackBuffer  = 1500 * time.Millisecond
	livenessFallbackTimeout = 2500 * time.Millisecond
	livenessReusedTimeout   = 2 * time.Second
)

func probeLiveness(ctx context.Context, client *http.Client, timeout time.Duration, urls []string) (bool, int64, int64) {
	return probeLivenessMode(ctx, client, timeout, urls, true)
}

func probeLivenessMode(ctx context.Context, client *http.Client, timeout time.Duration, urls []string, measureReused bool) (bool, int64, int64) {
	deadline := time.Now().Add(timeout + livenessFallbackBuffer)
	for i, rawURL := range urls {
		attemptTimeout := timeout
		if i > 0 {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				break
			}
			attemptTimeout = min(timeout, livenessFallbackTimeout, remaining)
		}
		coldMs, ok := measureLivenessGET(ctx, client, attemptTimeout, rawURL)
		if !ok {
			if ctx.Err() != nil {
				return false, 0, 0
			}
			continue
		}
		if !measureReused {
			return true, coldMs, 0
		}
		reusedMs, reusedOK := measureLivenessGET(ctx, client, min(timeout, livenessReusedTimeout), rawURL)
		if !reusedOK {
			reusedMs = 0
		}
		return true, coldMs, reusedMs
	}
	return false, 0, 0
}

func measureLivenessGET(ctx context.Context, client *http.Client, timeout time.Duration, rawURL string) (int64, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	status, _, body, err := doGET(reqCtx, client, rawURL, nil, livenessBodyLimit+1)
	elapsedMs := time.Since(start).Milliseconds()
	if err != nil {
		return 0, false
	}
	if !validLivenessResponse(status, body) {
		return 0, false
	}
	return elapsedMs, true
}

func validLivenessResponse(status int, body []byte) bool {
	if status == http.StatusNoContent {
		return len(body) == 0
	}
	if status == http.StatusOK {
		trimmed := bytes.TrimSpace(body)
		return len(trimmed) == 0 || bytes.EqualFold(trimmed, []byte("ok"))
	}
	return false
}
