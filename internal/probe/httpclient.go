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
	defaultBodyLimit    = 1 << 20 // 1 MiB
	drainLimit          = 4 << 10 // 4 KiB
)

type requestSemKey struct{}

func withRequestSem(ctx context.Context, capacity int) context.Context {
	if capacity <= 0 {
		return ctx
	}
	return context.WithValue(ctx, requestSemKey{}, make(chan struct{}, capacity))
}

func acquireRequestSem(ctx context.Context) (func(), error) {
	sem, ok := ctx.Value(requestSemKey{}).(chan struct{})
	if !ok || sem == nil {
		return func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func newProbeClient(dial DialFunc, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext:           dial,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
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

func doGET(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, maxBytes int64) (int, *http.Response, []byte, error) {
	release, err := acquireRequestSem(ctx)
	if err != nil {
		return 0, nil, nil, err
	}
	defer release()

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
