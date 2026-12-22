package probe

import (
	"bytes"
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var (
	geminiRegionREs = []*regexp.Regexp{
		regexp.MustCompile(`,2,1,200,"([A-Z]{2})"`),
		regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`),
		regexp.MustCompile(`data-country="([A-Z]{2})"`),
	}
	googleTermsRegionREs = []*regexp.Regexp{
		regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`),
		regexp.MustCompile(`gl=([A-Z]{2})`),
	}
	youtubeRegionREs = []*regexp.Regexp{
		regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`),
		regexp.MustCompile(`"gl"\s*:\s*"([A-Z]{2})"`),
	}
	tiktokRegionREs = []*regexp.Regexp{
		regexp.MustCompile(`"region"\s*:\s*"([A-Z]{2})"`),
	}

	claudeBlockedRegions = map[string]bool{
		"AF": true, "BY": true, "CN": true, "CU": true, "HK": true,
		"IR": true, "KP": true, "MO": true, "RU": true, "SY": true,
	}

	claudeSupportedRegions = map[string]bool{
		"AL": true, "DZ": true, "AD": true, "AO": true, "AG": true, "AR": true, "AM": true, "AU": true, "AT": true, "AZ": true,
		"BS": true, "BH": true, "BD": true, "BB": true, "BE": true, "BZ": true, "BJ": true, "BT": true, "BO": true, "BA": true,
		"BW": true, "BR": true, "BN": true, "BG": true, "BF": true, "BI": true, "KH": true, "CM": true, "CA": true, "CV": true,
		"TD": true, "CL": true, "CO": true, "KM": true, "CG": true, "CR": true, "CI": true, "HR": true, "CY": true, "CZ": true,
		"DK": true, "DJ": true, "DM": true, "DO": true, "EC": true, "EG": true, "SV": true, "GQ": true, "ER": true, "EE": true,
		"SZ": true, "ET": true, "FJ": true, "FI": true, "FR": true, "GA": true, "GM": true, "GE": true, "DE": true, "GH": true,
		"GR": true, "GD": true, "GT": true, "GN": true, "GW": true, "GY": true, "HT": true, "HN": true, "HU": true, "IS": true,
		"IN": true, "ID": true, "IQ": true, "IE": true, "IL": true, "IT": true, "JM": true, "JP": true, "JO": true, "KZ": true,
		"KE": true, "KI": true, "KW": true, "KG": true, "LA": true, "LV": true, "LB": true, "LS": true, "LR": true, "LI": true,
		"LT": true, "LU": true, "MG": true, "MW": true, "MY": true, "MV": true, "ML": true, "MT": true, "MH": true, "MR": true,
		"MU": true, "MX": true, "FM": true, "MD": true, "MC": true, "MN": true, "ME": true, "MA": true, "MZ": true, "NA": true,
		"NR": true, "NP": true, "NL": true, "NZ": true, "NE": true, "NG": true, "MK": true, "NO": true, "OM": true, "PK": true,
		"PW": true, "PS": true, "PA": true, "PG": true, "PY": true, "PE": true, "PH": true, "PL": true, "PT": true, "QA": true,
		"RO": true, "RW": true, "KN": true, "LC": true, "VC": true, "WS": true, "SM": true, "ST": true, "SA": true, "SN": true,
		"RS": true, "SC": true, "SL": true, "SG": true, "SK": true, "SI": true, "SB": true, "ZA": true, "KR": true, "ES": true,
		"LK": true, "SR": true, "SE": true, "CH": true, "TW": true, "TJ": true, "TZ": true, "TH": true, "TL": true, "TG": true,
		"TO": true, "TT": true, "TN": true, "TR": true, "TM": true, "TV": true, "UG": true, "UA": true, "AE": true, "GB": true,
		"US": true, "UY": true, "UZ": true, "VU": true, "VA": true, "VN": true, "ZM": true, "ZW": true,
	}
)

func probeUnlock(ctx context.Context, client *http.Client, opts Options, ep endpoints, r *Result) {
	if opts.HasPlatform("openai") {
		r.OpenAI = probeOpenAI(ctx, client, opts.Timeout, ep)
	}
	if opts.HasPlatform("claude") {
		r.Claude = probeClaude(ctx, client, opts.Timeout, ep)
	}
	if opts.HasPlatform("gemini") {
		r.Gemini, r.GeminiRegion = probeGemini(ctx, client, opts.Timeout, ep)
	}
	if opts.HasPlatform("copilot") {
		r.Copilot = probeCopilot(ctx, client, opts.Timeout, ep)
	}
	if opts.HasPlatform("youtube") {
		r.YouTube, r.YouTubeRegion = probeYouTube(ctx, client, opts.Timeout, ep)
	}
	if opts.HasPlatform("netflix") {
		r.Netflix = probeNetflix(ctx, client, opts.Timeout, ep)
	}
	if opts.HasPlatform("disney") {
		r.Disney = probeDisney(ctx, client, opts.Timeout, ep)
	}
	if opts.HasPlatform("tiktok") {
		r.TikTokRegion = probeTikTok(ctx, client, opts.Timeout, ep)
	}
}

func probeOpenAI(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) string {
	cookiesOK := false
	if ep.openaiCookieURL != "" {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		status, resp, body, err := doGET(reqCtx, client, ep.openaiCookieURL, nil, geoBodyLimit)
		cancel()
		if err == nil && status == http.StatusOK && !isCFChallenge(resp, body) && !containsAnyFold(string(body), "unsupported_country") {
			cookiesOK = true
		}
	}

	clientOK := false
	if ep.openaiClientURL != "" {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		headers := map[string]string{"User-Agent": iosChatGPTUserAgent}
		status, resp, body, err := doGET(reqCtx, client, ep.openaiClientURL, headers, geoBodyLimit)
		cancel()
		if err == nil && !isCFChallenge(resp, body) {
			text := string(body)
			blocked := containsAnyFold(text, "unsupported_country", "vpn_blocked")
			if !blocked && (status == http.StatusOK || status == http.StatusUnauthorized ||
				(status == http.StatusForbidden && containsAnyFold(text, "request is not allowed", "cf_details"))) {
				clientOK = true
			}
		}
	}

	switch {
	case cookiesOK && clientOK:
		return "GPT⁺"
	case cookiesOK || clientOK:
		return "GPT"
	default:
		return ""
	}
}

func probeClaude(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) string {
	if ep.claudeTraceURL == "" || ep.claudeLoginURL == "" {
		return ""
	}

	traceCtx, traceCancel := context.WithTimeout(ctx, timeout)
	status, _, body, err := doGET(traceCtx, client, ep.claudeTraceURL, nil, geoBodyLimit)
	traceCancel()
	if err != nil || status != http.StatusOK {
		return ""
	}
	_, loc := parseCFTrace(string(body))
	if loc == "" || claudeBlockedRegions[loc] {
		return ""
	}

	loginCtx, loginCancel := context.WithTimeout(ctx, timeout)
	loginStatus, loginResp, loginBody, loginErr := doGET(loginCtx, client, ep.claudeLoginURL, nil, defaultBodyLimit)
	loginCancel()
	if loginErr != nil || loginStatus == http.StatusForbidden || loginStatus == http.StatusUnavailableForLegalReasons || loginStatus >= 500 {
		return ""
	}
	if loginResp != nil && loginResp.Request != nil && containsAnyFold(loginResp.Request.URL.Path, "app-unavailable", "unavailable") {
		return ""
	}
	if containsAnyFold(string(loginBody), "claude isn't available", "app-unavailable") {
		return ""
	}

	if claudeSupportedRegions[loc] {
		return "CL"
	}
	return "CLˀ"
}

func probeGemini(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) (string, string) {
	if ep.geminiURL == "" {
		return "", ""
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	status, _, body, err := doGET(reqCtx, client, ep.geminiURL, map[string]string{"Accept-Language": "en-US,en;q=0.9"}, largeBodyLimit)
	cancel()
	if err != nil || status != http.StatusOK {
		return "", ""
	}
	text := string(body)
	if containsAnyFold(text, "not available in your country", "isn't currently supported in your country", "gemini isn't available") {
		return "", ""
	}

	region := firstMatchCountry(text, geminiRegionREs)
	if region == "" && ep.googleTermsURL != "" {
		termsCtx, termsCancel := context.WithTimeout(ctx, timeout)
		tStatus, _, tBody, tErr := doGET(termsCtx, client, ep.googleTermsURL, map[string]string{"Accept-Language": "en-US,en;q=0.9"}, defaultBodyLimit)
		termsCancel()
		if tErr == nil && tStatus == http.StatusOK {
			region = firstMatchCountry(string(tBody), googleTermsRegionREs)
		}
	}
	if region == "CN" {
		return "", ""
	}
	return "GM", region
}

func probeCopilot(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) bool {
	if ep.copilotAPIURL != "" {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		status, resp, body, err := doGET(reqCtx, client, ep.copilotAPIURL, nil, defaultBodyLimit)
		cancel()
		if err == nil {
			if isCNBingRedirect(resp) || status == http.StatusForbidden || status == http.StatusUnavailableForLegalReasons {
				return false
			}
			if status == http.StatusOK && !containsAnyFold(string(body), "not available in your region", "copilot is not available") {
				return true
			}
		}
	}
	if ep.copilotWebURL == "" {
		return false
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	status, resp, body, err := doGET(reqCtx, client, ep.copilotWebURL, nil, defaultBodyLimit)
	cancel()
	if err != nil || isCNBingRedirect(resp) || status != http.StatusOK {
		return false
	}
	return !containsAnyFold(string(body), "not available in your region", "copilot is not available")
}

func isCNBingRedirect(resp *http.Response) bool {
	return resp != nil && resp.Request != nil && strings.Contains(strings.ToLower(resp.Request.URL.Host), "cn.bing.com")
}

func probeYouTube(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) (string, string) {
	if ep.youtubeRedURL == "" {
		return "", ""
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	headers := map[string]string{
		"Accept-Language": "en-US,en;q=0.9",
		"Cookie":          "CONSENT=YES+cb.20210328-17-p0.en+FX+417",
	}
	status, _, body, err := doGET(reqCtx, client, ep.youtubeRedURL, headers, largeBodyLimit)
	cancel()
	if err != nil || status != http.StatusOK {
		return "", ""
	}
	text := string(body)
	if containsAnyFold(text, "www.google.cn", "premium is not available") {
		return "", ""
	}
	region := firstMatchCountry(text, youtubeRegionREs)
	if region == "CN" {
		return "", ""
	}
	return "YT", region
}

func probeNetflix(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) string {
	for _, titleURL := range ep.netflixTitleURLs {
		if checkNetflixTitle(ctx, client, timeout, titleURL) {
			return "NF"
		}
	}
	if ep.netflixOrigURL != "" && checkNetflixTitle(ctx, client, timeout, ep.netflixOrigURL) {
		return "NF⁻"
	}
	return ""
}

func checkNetflixTitle(ctx context.Context, client *http.Client, timeout time.Duration, titleURL string) bool {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	status, resp, body, err := doGET(reqCtx, client, titleURL, nil, defaultBodyLimit)
	cancel()
	if err != nil || status != http.StatusOK {
		return false
	}
	if resp != nil && resp.Request != nil && containsAnyFold(resp.Request.URL.Path, "unsupported") {
		return false
	}
	return !containsAnyFold(string(body), "not available in your country", "oh no! this title")
}

func probeDisney(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) bool {
	if ep.disneyDevicesURL != "" {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		payload := []byte(`{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"macosx","attributes":{}}`)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, ep.disneyDevicesURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("User-Agent", browserUserAgent)
			req.Header.Set("Content-Type", "application/json")
			resp, doErr := client.Do(req)
			if doErr == nil {
				body, _ := readBounded(resp.Body, geoBodyLimit)
				drainAndClose(resp.Body)
				if resp.StatusCode == http.StatusForbidden || containsAnyFold(string(body), "forbidden-location", "location.banned") {
					cancel()
					return false
				}
			}
		}
		cancel()
	}

	if ep.disneyWebURL == "" {
		return false
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	status, resp, body, err := doGET(reqCtx, client, ep.disneyWebURL, nil, defaultBodyLimit)
	cancel()
	if err != nil || status != http.StatusOK {
		return false
	}
	if resp != nil && resp.Request != nil && strings.Contains(strings.ToLower(resp.Request.URL.Host), "preview.") {
		return false
	}
	return !containsAnyFold(string(body), "not available in your region", "forbidden-location", "service is not available")
}

func probeTikTok(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) string {
	if ep.tiktokURL == "" {
		return ""
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	status, _, body, err := doGET(reqCtx, client, ep.tiktokURL, nil, largeBodyLimit)
	cancel()
	if err != nil || status != http.StatusOK {
		return ""
	}
	return firstMatchCountry(string(body), tiktokRegionREs)
}

func isCFChallenge(resp *http.Response, body []byte) bool {
	if resp != nil && strings.EqualFold(resp.Header.Get("cf-mitigated"), "challenge") {
		return true
	}
	return containsAnyFold(string(body), "just a moment...", "attention required! | cloudflare")
}

func containsAnyFold(haystack string, needles ...string) bool {
	lower := strings.ToLower(haystack)
	for _, needle := range needles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func firstMatchCountry(body string, patterns []*regexp.Regexp) string {
	for _, re := range patterns {
		matches := re.FindStringSubmatch(body)
		if len(matches) >= 2 {
			if code := normalizeCountry(matches[1]); code != "" {
				return code
			}
		}
	}
	return ""
}
