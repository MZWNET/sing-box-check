package probe

import (
	"context"
	"io"
	"net/http"
	"time"
)

const (
	browserUserAgent    = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
	iosChatGPTUserAgent = "ChatGPT/1.2025.105 (iOS 18.4; iPhone16,2; build 100)"
	defaultBodyLimit    = 256 << 10
	drainLimit          = 4 << 10 // 4 KiB
)

type requestSemKey struct{}

func withRequestGate(ctx context.Context, gate *adaptiveGate) context.Context {
	if gate == nil {
		return ctx
	}
	return context.WithValue(ctx, requestSemKey{}, gate)
}

func acquireRequestSem(ctx context.Context) (func(), error) {
	gate, ok := ctx.Value(requestSemKey{}).(*adaptiveGate)
	if !ok || gate == nil {
		return func() {}, nil
	}
	return gate.acquire(ctx)
}

func newProbeClient(dial DialFunc, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext:           dial,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       10 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     false,
	}
	// Timeout stays zero so per-request contexts govern SSE and speed budgets.
	return &http.Client{Transport: tr}
}

func closeClient(c *http.Client) {
	if c != nil {
		c.CloseIdleConnections()
	}
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}

func drainAndClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, drainLimit))
	_ = body.Close()
}

func doGETWithTimeout(ctx context.Context, client *http.Client, timeout time.Duration, rawURL string, headers map[string]string, maxBytes int64) (int, *http.Response, []byte, error) {
	status, resp, body, _, err := doGETTimed(ctx, client, timeout, rawURL, headers, maxBytes)
	return status, resp, body, err
}

func doGETTimed(ctx context.Context, client *http.Client, timeout time.Duration, rawURL string, headers map[string]string, maxBytes int64) (int, *http.Response, []byte, time.Duration, error) {
	release, err := acquireRequestSem(ctx)
	if err != nil {
		return 0, nil, nil, 0, err
	}
	defer release()

	// Start the request timeout and clock after gate admission so queue wait does not burn network budget
	start := time.Now()
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	status, resp, body, err := doGETAcquired(reqCtx, client, rawURL, headers, maxBytes)
	return status, resp, body, time.Since(start), err
}

func doGET(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, maxBytes int64) (int, *http.Response, []byte, error) {
	release, err := acquireRequestSem(ctx)
	if err != nil {
		return 0, nil, nil, err
	}
	defer release()

	return doGETAcquired(ctx, client, rawURL, headers, maxBytes)
}

func doGETAcquired(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, maxBytes int64) (int, *http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", browserUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer drainAndClose(resp.Body)

	body, err := readBounded(resp.Body, maxBytes)
	if err != nil {
		return resp.StatusCode, resp, body, err
	}
	return resp.StatusCode, resp, body, nil
}
