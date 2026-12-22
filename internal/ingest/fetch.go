package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxSubBytes = 32 << 20
	acceptAny   = "*/*"
	browserUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
)

var (
	subUserAgents = []string{
		"clash-verge/v2.5.10",
		"mihomo/1.19.10",
		"SFA/1.14.4 (500; sing-box 1.14.4; language zh_Hans_CN)",
		"v2rayN/7.25.6",
		"Shadowrocket/3131 Darwin/25.4.0",
		browserUA,
	}
	errRedirectRejected = errors.New("redirect rejected")
)

func newDirectClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("%w: stopped after 10 redirects", errRedirectRejected)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("%w: redirect to unsupported scheme %q", errRedirectRejected, req.URL.Scheme)
			}
			if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme == "http" {
				return fmt.Errorf("%w: refusing HTTPS to HTTP redirect downgrade", errRedirectRejected)
			}
			return nil
		},
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       30 * time.Second,
		},
	}
}

func userAgentsForURL(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err == nil {
		host := strings.ToLower(u.Hostname())
		if host == "raw.githubusercontent.com" || host == "gist.githubusercontent.com" {
			out := make([]string, 0, len(subUserAgents))
			out = append(out, browserUA)
			for _, ua := range subUserAgents {
				if ua != browserUA {
					out = append(out, ua)
				}
			}
			return out
		}
	}
	return subUserAgents
}

func retryDelay(attempt int) time.Duration {
	if attempt >= 4 {
		return 5 * time.Second
	}
	d := time.Duration(1<<(attempt-1)) * time.Second
	if d > 5*time.Second {
		return 5 * time.Second
	}
	return d
}

func isRetryableStatus(code int) bool {
	return code == http.StatusForbidden ||
		code == http.StatusRequestTimeout ||
		code == http.StatusTooEarly ||
		code == http.StatusTooManyRequests ||
		code >= http.StatusInternalServerError
}

func fetchSlot(ctx context.Context, client *http.Client, candidates []string, retries int, backoff func(int) time.Duration) (string, int64, parsedPayload, error) {
	if len(candidates) == 0 {
		return "", 0, parsedPayload{}, errors.New("no candidate subscription URLs")
	}
	var errs []error
	for _, rawURL := range candidates {
		if ctx.Err() != nil {
			return "", 0, parsedPayload{}, ctx.Err()
		}
		body, parsed, err := fetchURL(ctx, client, rawURL, retries, backoff)
		if err == nil {
			return rawURL, int64(len(body)), parsed, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 1 {
		return "", 0, parsedPayload{}, errs[0]
	}
	return "", 0, parsedPayload{}, errors.Join(errs...)
}

func fetchURL(ctx context.Context, client *http.Client, rawURL string, retries int, backoff func(int) time.Duration) ([]byte, parsedPayload, error) {
	if retries < 0 {
		retries = 0
	}
	if backoff == nil {
		backoff = retryDelay
	}
	uas := userAgentsForURL(rawURL)
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(backoff(attempt))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, parsedPayload{}, ctx.Err()
			case <-timer.C:
			}
		}

		ua := uas[attempt%len(uas)]
		body, retryable, err := fetchOnce(ctx, client, rawURL, ua)
		if err != nil {
			lastErr = err
			if !retryable || ctx.Err() != nil {
				return nil, parsedPayload{}, lastErr
			}
			continue
		}

		parsed, err := parseSubscriptionPayload(body)
		if err != nil {
			// Some CDNs return an HTTP 200 HTML landing page for unrecognized User-Agents
			lastErr = fmt.Errorf("fetch %s: %w", redactURL(rawURL), err)
			if ctx.Err() != nil {
				return nil, parsedPayload{}, lastErr
			}
			continue
		}
		return body, parsed, nil
	}
	return nil, parsedPayload{}, lastErr
}

func fetchOnce(ctx context.Context, client *http.Client, rawURL, userAgent string) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("build request for %s: %w", redactURL(rawURL), unwrapURLErr(err))
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", acceptAny)

	resp, err := client.Do(req)
	if err != nil {
		retryable := !errors.Is(err, errRedirectRejected)
		return nil, retryable, fmt.Errorf("fetch %s: %w", redactURL(rawURL), unwrapURLErr(err))
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, isRetryableStatus(resp.StatusCode), fmt.Errorf("fetch %s: HTTP %d", redactURL(rawURL), resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read %s: %w", redactURL(rawURL), unwrapURLErr(err))
	}
	if len(body) > maxSubBytes {
		return nil, false, errors.New("subscription response exceeds 32 MiB limit")
	}
	return body, false, nil
}

// unwrapURLErr removes *url.Error so secret subscription query parameters never reach errors or warnings.
func unwrapURLErr(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

func redactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<invalid-url>"
	}
	return u.Scheme + "://" + u.Host
}
