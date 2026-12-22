package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var scamalyticsScoreREs = []*regexp.Regexp{
	regexp.MustCompile(`(?i)"score"\s*:\s*"?(\d{1,3})"?`),
	regexp.MustCompile(`(?i)Fraud\s+Score\s*:\s*(\d{1,3})`),
}

type ipRiskEntry struct {
	done  chan struct{}
	score int
	ok    bool
}

type ipRiskCache struct {
	mu      sync.Mutex
	entries map[string]*ipRiskEntry
}

func newIPRiskCache() *ipRiskCache {
	return &ipRiskCache{
		entries: make(map[string]*ipRiskEntry),
	}
}

func (c *ipRiskCache) seed(exitIP string, score int) {
	canonical := canonicalIP(exitIP)
	if canonical == "" || score < 0 || score > 100 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[canonical]; exists {
		return
	}
	done := make(chan struct{})
	close(done)
	c.entries[canonical] = &ipRiskEntry{
		done:  done,
		score: score,
		ok:    true,
	}
}

func (c *ipRiskCache) lookup(ctx context.Context, exitIP string, fetch func(context.Context, string) (int, bool)) int {
	canonical := canonicalIP(exitIP)
	if canonical == "" {
		return -1
	}

	c.mu.Lock()
	if entry, exists := c.entries[canonical]; exists {
		c.mu.Unlock()
		select {
		case <-entry.done:
			if entry.ok {
				return entry.score
			}
			return -1
		case <-ctx.Done():
			return -1
		}
	}
	entry := &ipRiskEntry{done: make(chan struct{})}
	c.entries[canonical] = entry
	c.mu.Unlock()

	defer func() {
		if !entry.ok {
			c.mu.Lock()
			if c.entries[canonical] == entry {
				delete(c.entries, canonical)
			}
			c.mu.Unlock()
		}
		close(entry.done)
	}()
	score, ok := fetch(ctx, canonical)
	if ok && score >= 0 && score <= 100 {
		entry.score = score
		entry.ok = true
		return score
	}
	return -1
}

func buildScamalyticsURL(base, rawIP string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return "", fmt.Errorf("invalid exit ip %q: %w", rawIP, err)
	}
	canonical := addr.Unmap().String()
	return strings.TrimRight(base, "/") + "/" + url.PathEscape(canonical), nil
}

func probeIPRisk(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints, canonicalIP string) (int, bool) {
	if ep.ipPureURL != "" {
		if score, ok := fetchIPPureRisk(ctx, client, timeout, ep.ipPureURL, canonicalIP); ok {
			return score, true
		}
	}
	if ep.scamalyticsBase != "" {
		targetURL, err := buildScamalyticsURL(ep.scamalyticsBase, canonicalIP)
		if err != nil {
			return -1, false
		}
		if score, ok := fetchScamalyticsRisk(ctx, client, timeout, targetURL); ok {
			return score, true
		}
	}
	return -1, false
}

func fetchIPPureRisk(ctx context.Context, client *http.Client, timeout time.Duration, rawURL, expectedIP string) (int, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	status, _, body, err := doGET(reqCtx, client, rawURL, nil, geoBodyLimit)
	if err != nil || status != http.StatusOK {
		return -1, false
	}
	var payload struct {
		IP         string   `json:"ip"`
		FraudScore *float64 `json:"fraudScore"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.FraudScore == nil {
		return -1, false
	}
	if canonicalIP(payload.IP) != expectedIP {
		return -1, false
	}
	score := int(math.Round(*payload.FraudScore))
	if score < 0 || score > 100 {
		return -1, false
	}
	return score, true
}

func fetchScamalyticsRisk(ctx context.Context, client *http.Client, timeout time.Duration, targetURL string) (int, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	status, _, body, err := doGET(reqCtx, client, targetURL, nil, defaultBodyLimit)
	if err != nil || status != http.StatusOK {
		return -1, false
	}
	return parseScamalyticsScore(string(body))
}

func parseScamalyticsScore(body string) (int, bool) {
	for _, re := range scamalyticsScoreREs {
		matches := re.FindStringSubmatch(body)
		if len(matches) < 2 {
			continue
		}
		score, err := strconv.Atoi(matches[1])
		if err == nil && score >= 0 && score <= 100 {
			return score, true
		}
	}
	return -1, false
}
