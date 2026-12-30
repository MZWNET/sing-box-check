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
	maxSubBytes    = 32 << 20
	maxDialTimeout = 5 * time.Second
	acceptAny      = "*/*"
	browserUA      = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
)

type fetchFailure uint8

const (
	fetchFailureNone fetchFailure = iota
	fetchFailurePermanent
	fetchFailureTransport
	fetchFailureResponse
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
	dialTimeout := maxDialTimeout
	if timeout > 0 {
		dialTimeout = min(timeout, maxDialTimeout)
	}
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
				Timeout:   dialTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   dialTimeout,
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
	if attempt <= 0 {
		return 0
	}
	if attempt >= 4 {
		return 3 * time.Second
	}
	return (500 * time.Millisecond) << (attempt - 1)
}

func isRetryableStatus(code int) bool {
	return code == http.StatusForbidden ||
		code == http.StatusRequestTimeout ||
		code == http.StatusTooEarly ||
		code == http.StatusTooManyRequests ||
		code >= http.StatusInternalServerError
}

type payloadConverter func(context.Context, []byte) ([]byte, error)

func fetchSlot(ctx context.Context, client *http.Client, candidates []string, retries int, backoff func(int) time.Duration, convert payloadConverter) (string, int64, []byte, error) {
	if len(candidates) == 0 {
		return "", 0, nil, errors.New("no candidate subscription URLs")
	}
	var errs []error
	for _, rawURL := range candidates {
		if ctx.Err() != nil {
			return "", 0, nil, ctx.Err()
		}
		rawSize, converted, err := fetchURL(ctx, client, rawURL, retries, backoff, convert)
		if err == nil {
			return rawURL, rawSize, converted, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 1 {
		return "", 0, nil, errs[0]
	}
	return "", 0, nil, errors.Join(errs...)
}

func fetchURL(ctx context.Context, client *http.Client, rawURL string, retries int, backoff func(int) time.Duration, convert payloadConverter) (int64, []byte, error) {
	if retries < 0 {
		retries = 0
	}
	if backoff == nil {
		backoff = retryDelay
	}
	uas := userAgentsForURL(rawURL)
	maxTransportRetries := min(retries, 1)
	transportRetries := 0
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(backoff(attempt))
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, nil, ctx.Err()
			case <-timer.C:
			}
		}

		ua := uas[attempt%len(uas)]
		body, failure, err := fetchOnce(ctx, client, rawURL, ua)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return 0, nil, lastErr
			}
			switch failure {
			case fetchFailureTransport:
				if transportRetries >= maxTransportRetries {
					return 0, nil, lastErr
				}
				transportRetries++
			case fetchFailureResponse:
			default:
				return 0, nil, lastErr
			}
			continue
		}

		converted, err := convert(ctx, body)
		if err != nil {
			// Some CDNs return an HTTP 200 HTML landing page for unrecognized User-Agents.
			wrapped := fmt.Errorf("fetch %s: %w", redactURL(rawURL), err)
			if ctx.Err() != nil || errors.Is(err, errPermanentConvert) {
				return 0, nil, wrapped
			}
			lastErr = wrapped
			continue
		}
		return int64(len(body)), converted, nil
	}
	return 0, nil, lastErr
}

func fetchOnce(ctx context.Context, client *http.Client, rawURL, userAgent string) ([]byte, fetchFailure, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fetchFailurePermanent, fmt.Errorf("build request for %s: %w", redactURL(rawURL), unwrapURLErr(err))
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", acceptAny)

	resp, err := client.Do(req)
	if err != nil {
		failure := fetchFailureTransport
		if errors.Is(err, errRedirectRejected) {
			failure = fetchFailurePermanent
		}
		return nil, failure, fmt.Errorf("fetch %s: %w", redactURL(rawURL), unwrapURLErr(err))
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		failure := fetchFailurePermanent
		if isRetryableStatus(resp.StatusCode) {
			failure = fetchFailureResponse
		}
		return nil, failure, fmt.Errorf("fetch %s: HTTP %d", redactURL(rawURL), resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubBytes+1))
	if err != nil {
		return nil, fetchFailureResponse, fmt.Errorf("read %s: %w", redactURL(rawURL), unwrapURLErr(err))
	}
	if len(body) > maxSubBytes {
		return nil, fetchFailurePermanent, errors.New("subscription response exceeds 32 MiB limit")
	}
	return body, fetchFailureNone, nil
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
