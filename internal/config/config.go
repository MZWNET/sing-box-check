// Package config loads checker settings and subscription URL lists from YAML files.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds checker runtime parameters loaded from check.yaml.
type Config struct {
	UseLastResult       bool     `yaml:"use-last-result"`
	TimeoutMs           int      `yaml:"timeout-ms"`
	Concurrent          int      `yaml:"concurrent"`
	LivenessConcurrency int      `yaml:"liveness-concurrency"`
	SpeedConcurrency    int      `yaml:"speed-concurrency"`
	MediaConcurrency    int      `yaml:"media-concurrency"`
	SubnetConcurrency   int      `yaml:"subnet-concurrency"`
	MinSpeedKBps        int64    `yaml:"min-speed-kbps"`
	DownloadTimeoutSec  int      `yaml:"download-timeout-sec"`
	DownloadMB          int      `yaml:"download-mb"`
	TotalSpeedLimitMBps int      `yaml:"total-speed-limit-mbps"`
	SpeedTestURL        string   `yaml:"speed-test-url"`
	SSEURL              string   `yaml:"sse-url"`
	SSEDurationSec      int      `yaml:"sse-duration-sec"`
	SSEMaxGapSec        int      `yaml:"sse-max-gap-sec"`
	SSHTarget           string   `yaml:"ssh-target"`
	SubFetchTimeoutSec  int      `yaml:"sub-fetch-timeout-sec"`
	SubFetchRetries     int      `yaml:"sub-fetch-retries"`
	Platforms           []string `yaml:"platforms"`
}

func defaultConfig() Config {
	return Config{
		UseLastResult:       true,
		TimeoutMs:           5000,
		Concurrent:          10,
		LivenessConcurrency: 0,
		SpeedConcurrency:    0,
		MediaConcurrency:    0,
		SubnetConcurrency:   0,
		MinSpeedKBps:        512,
		DownloadTimeoutSec:  5,
		DownloadMB:          4,
		TotalSpeedLimitMBps: 0,
		SpeedTestURL:        "random",
		SSEURL:              "https://stream.wikimedia.org/v2/stream/recentchange",
		SSEDurationSec:      4,
		SSEMaxGapSec:        2,
		SSHTarget:           "github.com:22",
		SubFetchTimeoutSec:  10,
		SubFetchRetries:     2,
		Platforms: []string{
			"iprisk",
			"openai",
			"claude",
			"gemini",
			"copilot",
			"youtube",
			"netflix",
			"disney",
			"tiktok",
			"ssh",
			"sse",
		},
	}
}

// HasPlatform reports whether name is enabled in Platforms (case-insensitive).
func (c Config) HasPlatform(name string) bool {
	target := strings.TrimSpace(name)
	for _, p := range c.Platforms {
		if strings.EqualFold(strings.TrimSpace(p), target) {
			return true
		}
	}
	return false
}

// Timeout returns the per-probe timeout duration.
func (c Config) Timeout() time.Duration {
	return time.Duration(c.TimeoutMs) * time.Millisecond
}

// DownloadTimeout returns the speed-test download timeout duration.
func (c Config) DownloadTimeout() time.Duration {
	return time.Duration(c.DownloadTimeoutSec) * time.Second
}

// SSEDuration returns the minimum SSE stream observation duration.
func (c Config) SSEDuration() time.Duration {
	return time.Duration(c.SSEDurationSec) * time.Second
}

// SSEMaxGap returns the maximum allowed idle gap between SSE reads.
func (c Config) SSEMaxGap() time.Duration {
	return time.Duration(c.SSEMaxGapSec) * time.Second
}

// SubFetchTimeout returns the HTTP timeout for fetching one subscription URL.
func (c Config) SubFetchTimeout() time.Duration {
	return time.Duration(c.SubFetchTimeoutSec) * time.Second
}

// Load reads and validates a checker YAML file, filling omitted fields with defaults.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := defaultConfig()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

func (c Config) validate() error {
	const (
		maxTimeoutMs  = math.MaxInt64 / int64(time.Millisecond)
		maxTimeoutSec = math.MaxInt64 / int64(time.Second)
	)
	if c.TimeoutMs <= 0 || int64(c.TimeoutMs) > maxTimeoutMs {
		return errors.New("timeout-ms must be positive and fit in time.Duration")
	}
	if c.Concurrent <= 0 {
		return errors.New("concurrent must be positive")
	}
	if c.LivenessConcurrency < 0 {
		return errors.New("liveness-concurrency must not be negative")
	}
	if c.SpeedConcurrency < 0 {
		return errors.New("speed-concurrency must not be negative")
	}
	if c.MediaConcurrency < 0 {
		return errors.New("media-concurrency must not be negative")
	}
	if c.SubnetConcurrency < 0 {
		return errors.New("subnet-concurrency must not be negative")
	}
	if c.MinSpeedKBps < 0 {
		return errors.New("min-speed-kbps must not be negative")
	}
	if c.DownloadTimeoutSec < 0 || int64(c.DownloadTimeoutSec) > maxTimeoutSec {
		return errors.New("download-timeout-sec must be non-negative and fit in time.Duration")
	}
	if c.DownloadMB < 0 {
		return errors.New("download-mb must not be negative")
	}
	if c.TotalSpeedLimitMBps < 0 {
		return errors.New("total-speed-limit-mbps must not be negative")
	}
	if c.SubFetchTimeoutSec <= 0 || int64(c.SubFetchTimeoutSec) > maxTimeoutSec {
		return errors.New("sub-fetch-timeout-sec must be positive and fit in time.Duration")
	}
	if c.SubFetchRetries < 0 {
		return errors.New("sub-fetch-retries must not be negative")
	}
	if c.SpeedTestURL != "" {
		if c.DownloadTimeoutSec <= 0 {
			return errors.New("download-timeout-sec must be positive when speed-test-url is set")
		}
		if c.DownloadMB <= 0 {
			return errors.New("download-mb must be positive when speed-test-url is set")
		}
	}
	if c.SpeedTestURL != "" && c.SpeedTestURL != "random" {
		if err := validateHTTPURL(c.SpeedTestURL); err != nil {
			return fmt.Errorf("speed-test-url: %w", err)
		}
	}
	if c.HasPlatform("sse") {
		if c.SSEURL == "" {
			return errors.New("sse-url must be set when sse platform is enabled")
		}
		if c.SSEDurationSec <= 0 || int64(c.SSEDurationSec) > maxTimeoutSec {
			return errors.New("sse-duration-sec must be positive and fit in time.Duration")
		}
		if c.SSEMaxGapSec <= 0 || int64(c.SSEMaxGapSec) > maxTimeoutSec {
			return errors.New("sse-max-gap-sec must be positive and fit in time.Duration")
		}
		if c.SSEMaxGapSec > c.SSEDurationSec {
			return errors.New("sse-max-gap-sec must not exceed sse-duration-sec")
		}
	}
	if c.SSEURL != "" {
		if err := validateHTTPURL(c.SSEURL); err != nil {
			return fmt.Errorf("sse-url: %w", err)
		}
	}
	if c.HasPlatform("ssh") && c.SSHTarget == "" {
		return errors.New("ssh-target must be set when ssh platform is enabled")
	}
	if c.SSHTarget != "" {
		host, port, err := net.SplitHostPort(c.SSHTarget)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("ssh-target %q must be host:port", c.SSHTarget)
		}
	}
	return nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return urlErr.Err
		}
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	return nil
}

// LoadSubs reads sub-urls from a YAML file, ignoring unrelated keys and expanding date placeholders.
func LoadSubs(path string) ([]string, error) {
	rawURLs, err := readSubURLs(path)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	urls := make([]string, 0, len(rawURLs))
	for i, raw := range rawURLs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		expanded := expandDatePlaceholders(trimmed, now)
		if err := validateHTTPURL(expanded); err != nil {
			return nil, fmt.Errorf("sub-urls[%d]: %w", i, err)
		}
		urls = append(urls, expanded)
	}
	return urls, nil
}

// LoadSubCandidates reads sub-urls and expands date-templated entries to [today, yesterday] fallback candidates
func LoadSubCandidates(path string) ([][]string, error) {
	rawURLs, err := readSubURLs(path)
	if err != nil {
		return nil, err
	}
	return buildSubCandidates(rawURLs, time.Now())
}

func readSubURLs(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read subs config %s: %w", path, err)
	}
	var doc struct {
		SubURLs []string `yaml:"sub-urls"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse subs config %s: %w", path, err)
	}
	return doc.SubURLs, nil
}

func buildSubCandidates(rawURLs []string, now time.Time) ([][]string, error) {
	yesterday := now.AddDate(0, 0, -1)
	groups := make([][]string, 0, len(rawURLs))
	for i, raw := range rawURLs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		todayURL := expandDatePlaceholders(trimmed, now)
		if err := validateHTTPURL(todayURL); err != nil {
			return nil, fmt.Errorf("sub-urls[%d]: %w", i, err)
		}
		if !hasDatePlaceholder(trimmed) {
			groups = append(groups, []string{todayURL})
			continue
		}
		prevURL := expandDatePlaceholders(trimmed, yesterday)
		if err := validateHTTPURL(prevURL); err != nil {
			return nil, fmt.Errorf("sub-urls[%d]: %w", i, err)
		}
		if prevURL == todayURL {
			groups = append(groups, []string{todayURL})
			continue
		}
		groups = append(groups, []string{todayURL, prevURL})
	}
	return groups, nil
}

var datePlaceholders = []string{
	"{Ymd}",
	"{ymd}",
	"{Y}-{m}-{d}",
	"{y-m-d}",
	"{y_m_d}",
	"{mm}",
	"{dd}",
	"{m}",
	"{d}",
}

func hasDatePlaceholder(raw string) bool {
	for _, token := range datePlaceholders {
		if strings.Contains(raw, token) {
			return true
		}
	}
	return false
}

func expandDatePlaceholders(raw string, now time.Time) string {
	r := strings.NewReplacer(
		"{Ymd}", now.Format("20060102"),
		"{ymd}", now.Format("20060102"),
		"{Y}-{m}-{d}", now.Format("2006-01-02"),
		"{y-m-d}", now.Format("2006-01-02"),
		"{y_m_d}", now.Format("2006_01_02"),
		"{mm}", now.Format("01"),
		"{dd}", now.Format("02"),
		"{m}", now.Format("1"),
		"{d}", now.Format("2"),
	)
	return r.Replace(raw)
}
