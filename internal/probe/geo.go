package probe

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mzwing/sing-box-check/internal/state"
)

const (
	geoBodyLimit       = 64 << 10 // 64 KiB
	geoFallbackBuffer  = 2500 * time.Millisecond
	geoFallbackTimeout = 2500 * time.Millisecond
)

type geoResult struct {
	exitIP          string
	exitCountry     string
	cfCountry       string
	cfStatus        string
	fraudScore      int
	fraudScoreIP    string
	fraudScoreValid bool
}

type geoIPPayload struct {
	IP             string   `json:"ip"`
	CountryCode    string   `json:"country_code"`
	CountryCodeAlt string   `json:"countryCode"`
	Country        string   `json:"country"`
	ASN            int      `json:"asn"`
	ASNOrg         string   `json:"asn_organization"`
	ASOrg          string   `json:"asOrganization"`
	Org            string   `json:"org"`
	ISP            string   `json:"isp"`
	FraudScore     *float64 `json:"fraudScore"`
}

// probeGeo queries Cloudflare trace and non-Cloudflare GeoIP endpoints and
// maps the result onto subs-check-pro CF status semantics:
//   - "cf-blocked" (HK⁻¹): Cloudflare trace unreachable.
//   - "cf-diff" (HK¹-US⁰): CF country and exit country both known and differ.
//   - "cf-same" (HK¹⁺): CF reachable and exit is Cloudflare-owned/anycast (or only CF geo succeeded).
//   - "non-cf" (HK²): CF reachable and exit is a non-Cloudflare IP with matching or empty CF country.
func probeGeo(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) geoResult {
	var (
		cfIP, cfLoc string
		cfOK        bool
		wg          sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cfIP, cfLoc, cfOK = fetchCFTrace(ctx, client, timeout, ep.cfTraceURLs)
	}()
	geo, isCFExit, geoOK := fetchGeoIP(ctx, client, timeout, ep.geoIPURLs)
	wg.Wait()

	res := geoResult{
		cfCountry: cfLoc,
	}
	if geoOK {
		res.exitIP = geo.exitIP
		res.exitCountry = geo.exitCountry
		res.fraudScore = geo.fraudScore
		res.fraudScoreIP = geo.fraudScoreIP
		res.fraudScoreValid = geo.fraudScoreValid
	} else if cfOK && cfIP != "" {
		res.exitIP = cfIP
		res.exitCountry = cfLoc
		isCFExit = true
	}

	switch {
	case !cfOK:
		res.cfStatus = state.CFStatusBlocked
	case res.cfCountry != "" && res.exitCountry != "" && res.cfCountry != res.exitCountry:
		res.cfStatus = state.CFStatusDiff
	case isCFExit:
		res.cfStatus = state.CFStatusSame
	default:
		res.cfStatus = state.CFStatusNonCF
	}
	return res
}

func geoAttemptTimeout(attempt int, timeout time.Duration, deadline time.Time) (time.Duration, bool) {
	if attempt == 0 {
		return timeout, true
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0, false
	}
	return min(timeout, geoFallbackTimeout, remaining), true
}

func fetchCFTrace(ctx context.Context, client *http.Client, timeout time.Duration, urls []string) (string, string, bool) {
	deadline := time.Now().Add(min(timeout*2, timeout+geoFallbackBuffer))
	for i, rawURL := range urls {
		attemptTimeout, ok := geoAttemptTimeout(i, timeout, deadline)
		if !ok {
			break
		}
		reqCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		status, _, body, err := doGET(reqCtx, client, rawURL, nil, geoBodyLimit)
		cancel()
		if err != nil || status != http.StatusOK {
			if ctx.Err() != nil {
				return "", "", false
			}
			continue
		}
		ip, loc := parseCFTrace(string(body))
		if ip != "" || loc != "" {
			return ip, loc, true
		}
	}
	return "", "", false
}

func parseCFTrace(body string) (string, string) {
	var ip, loc string
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			ip = canonicalIP(v)
		case "loc":
			loc = normalizeCountry(v)
		}
	}
	return ip, loc
}

func fetchGeoIP(ctx context.Context, client *http.Client, timeout time.Duration, urls []string) (geoResult, bool, bool) {
	deadline := time.Now().Add(min(timeout*2, timeout+geoFallbackBuffer))
	for i, rawURL := range urls {
		attemptTimeout, ok := geoAttemptTimeout(i, timeout, deadline)
		if !ok {
			break
		}
		reqCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		status, _, body, err := doGET(reqCtx, client, rawURL, nil, geoBodyLimit)
		cancel()
		if err != nil || status != http.StatusOK {
			if ctx.Err() != nil {
				return geoResult{}, false, false
			}
			continue
		}
		var payload geoIPPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			continue
		}
		ip := canonicalIP(payload.IP)
		if ip == "" {
			continue
		}
		country := normalizeCountry(firstNonEmpty(payload.CountryCode, payload.CountryCodeAlt, payload.Country))
		res := geoResult{
			exitIP:      ip,
			exitCountry: country,
		}
		if payload.FraudScore != nil {
			score := int(math.Round(*payload.FraudScore))
			if score >= 0 && score <= 100 {
				res.fraudScore = score
				res.fraudScoreIP = ip
				res.fraudScoreValid = true
			}
		}
		return res, isCloudflarePayload(payload), true
	}
	return geoResult{}, false, false
}

func isCloudflarePayload(p geoIPPayload) bool {
	if p.ASN == 13335 {
		return true
	}
	for _, field := range []string{p.ASNOrg, p.ASOrg, p.Org, p.ISP} {
		if strings.Contains(strings.ToLower(field), "cloudflare") {
			return true
		}
	}
	return false
}

func canonicalIP(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func normalizeCountry(raw string) string {
	code := strings.ToUpper(strings.TrimSpace(raw))
	if len(code) != 2 {
		return ""
	}
	if code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return ""
	}
	switch code {
	case "XX", "T1", "ZZ":
		return ""
	}
	return code
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
