package probe

import (
	"bytes"
	"context"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	unlockBodyLimit     = 256 << 10
	googleHTMLBodyLimit = 2 << 20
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
		regexp.MustCompile(`/intl/[A-Za-z-]+_([A-Za-z]{2})/`),
	}
	youtubeRegionREs = []*regexp.Regexp{
		regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`),
		regexp.MustCompile(`"gl"\s*:\s*"([A-Z]{2})"`),
	}
	tiktokRegionREs = []*regexp.Regexp{
		regexp.MustCompile(`"region"\s*:\s*"([A-Z]{2})"`),
	}

	// Regions unsupported across the shared gemini group (Gemini, Antigravity, Gemini API, and NotebookLM)
	geminiBlockedRegions = map[string]bool{
		"AF": true, "BY": true, "CN": true, "CU": true, "HK": true,
		"IR": true, "KP": true, "MO": true, "RU": true, "SY": true,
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

func probeOpenAI(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) string {
	checkCookie := func() bool {
		if ep.openaiCookieURL == "" {
			return false
		}
		status, resp, body, err := doGETWithTimeout(ctx, client, timeout, ep.openaiCookieURL, nil, geoBodyLimit)
		return err == nil && status == http.StatusOK && !isCFChallenge(resp, body) && !containsAnyFold(string(body), "unsupported_country")
	}
	checkClient := func() bool {
		if ep.openaiClientURL == "" {
			return false
		}
		headers := map[string]string{"User-Agent": iosChatGPTUserAgent}
		status, resp, body, err := doGETWithTimeout(ctx, client, timeout, ep.openaiClientURL, headers, geoBodyLimit)
		if err != nil || isCFChallenge(resp, body) {
			return false
		}
		text := string(body)
		blocked := containsAnyFold(text, "unsupported_country", "vpn_blocked")
		return !blocked && (status == http.StatusOK || status == http.StatusUnauthorized ||
			(status == http.StatusForbidden && containsAnyFold(text, "request is not allowed", "cf_details")))
	}

	var (
		cookiesOK bool
		clientOK  bool
		wg        sync.WaitGroup
	)
	if ep.openaiCookieURL != "" && ep.openaiClientURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cookiesOK = checkCookie()
		}()
		clientOK = checkClient()
		wg.Wait()
	} else {
		cookiesOK = checkCookie()
		clientOK = checkClient()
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

	loginCtx, loginCancel := context.WithCancel(ctx)
	defer loginCancel()

	var (
		loginOK bool
		wg      sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		loginStatus, loginResp, loginBody, loginErr := doGETWithTimeout(loginCtx, client, timeout, ep.claudeLoginURL, nil, defaultBodyLimit)
		if loginErr != nil || loginStatus == http.StatusForbidden || loginStatus == http.StatusUnavailableForLegalReasons || loginStatus >= 500 {
			return
		}
		if loginResp != nil && loginResp.Request != nil && containsAnyFold(loginResp.Request.URL.Path, "app-unavailable", "unavailable") {
			return
		}
		if containsAnyFold(string(loginBody), "claude isn't available", "app-unavailable") {
			return
		}
		loginOK = true
	}()

	status, _, body, err := doGETWithTimeout(ctx, client, timeout, ep.claudeTraceURL, nil, geoBodyLimit)
	var loc string
	if err == nil && status == http.StatusOK {
		_, loc = parseCFTrace(string(body))
	}
	if loc == "" || claudeBlockedRegions[loc] {
		loginCancel()
		wg.Wait()
		return ""
	}
	wg.Wait()
	if !loginOK {
		return ""
	}

	if claudeSupportedRegions[loc] {
		return "CL"
	}
	return "CLˀ"
}

func probeGemini(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) (string, string) {
	return probeGeminiWithYouTube(ctx, client, timeout, ep, nil)
}

func probeGeminiWithYouTube(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints, fetchYT func() youtubeRedSample) (string, string) {
	if ep.geminiURL == "" {
		return "", ""
	}

	subCtx, subCancel := context.WithCancel(ctx)
	defer subCancel()

	var (
		notebookOK = true
		ytOK       = true
		ytRegion   string
		wg         sync.WaitGroup
	)
	if ep.notebookLMURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			notebookOK = checkNotebookLM(subCtx, client, timeout, ep.notebookLMURL)
			if !notebookOK {
				subCancel()
			}
		}()
	}
	if ep.youtubeRedURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var yt youtubeRedSample
			if fetchYT != nil {
				yt = fetchYT()
			} else {
				yt = sampleYouTubeRed(subCtx, client, timeout, ep)
			}
			ytOK = yt.ok && !yt.isGoogleCN
			ytRegion = yt.region
			if !ytOK {
				subCancel()
			}
		}()
	}

	geminiOK := false
	var geminiRegion string
	status, resp, body, err := doGETWithTimeout(subCtx, client, timeout, ep.geminiURL, map[string]string{"Accept-Language": "en-US,en;q=0.9"}, unlockBodyLimit)
	if err == nil && status == http.StatusOK && !isGeminiUnsupportedRedirect(resp) &&
		!containsAnyFoldBytes(body, "not available in your country", "isn't currently supported in your country", "gemini isn't available") {
		geminiOK = true
		geminiRegion = firstMatchCountryBytes(body, geminiRegionREs)
	} else {
		subCancel()
	}

	wg.Wait()
	if !geminiOK || !notebookOK || !ytOK {
		return "", ""
	}

	region := geminiRegion
	if region == "" {
		region = ytRegion
	}
	if region == "" && ep.googleTermsURL != "" {
		tStatus, _, tBody, tErr := doGETWithTimeout(ctx, client, timeout, ep.googleTermsURL, map[string]string{"Accept-Language": "en-US,en;q=0.9"}, googleHTMLBodyLimit)
		if tErr == nil && tStatus == http.StatusOK {
			region = firstMatchCountryBytes(tBody, googleTermsRegionREs)
		}
	}
	if region == "" || geminiBlockedRegions[region] {
		return "", ""
	}
	return "GM", region
}

func checkNotebookLM(ctx context.Context, client *http.Client, timeout time.Duration, notebookLMURL string) bool {
	status, resp, body, err := doGETWithTimeout(ctx, client, timeout, notebookLMURL, map[string]string{"Accept-Language": "en-US,en;q=0.9"}, geoBodyLimit)
	if err != nil || status != http.StatusOK || isGeminiUnsupportedRedirect(resp) {
		return false
	}
	return !containsAnyFoldBytes(body, "not available in your country", "isn't currently supported in your country", "location=unsupported")
}

func isGeminiUnsupportedRedirect(resp *http.Response) bool {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return false
	}
	u := resp.Request.URL
	return containsAnyFold(u.Path, "/faq", "app-unavailable", "/unavailable") ||
		containsAnyFold(u.RawQuery, "location=unsupported")
}

func probeCopilot(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) bool {
	if ep.copilotAPIURL != "" {
		status, resp, body, err := doGETWithTimeout(ctx, client, timeout, ep.copilotAPIURL, nil, defaultBodyLimit)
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
	status, resp, body, err := doGETWithTimeout(ctx, client, timeout, ep.copilotWebURL, nil, defaultBodyLimit)
	if err != nil || isCNBingRedirect(resp) || status != http.StatusOK {
		return false
	}
	return !containsAnyFold(string(body), "not available in your region", "copilot is not available")
}

func isCNBingRedirect(resp *http.Response) bool {
	return resp != nil && resp.Request != nil && strings.Contains(strings.ToLower(resp.Request.URL.Host), "cn.bing.com")
}

type youtubeRedSample struct {
	ok             bool
	isGoogleCN     bool
	premiumBlocked bool
	region         string
}

func sampleYouTubeRed(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) youtubeRedSample {
	if ep.youtubeRedURL == "" {
		return youtubeRedSample{}
	}
	headers := map[string]string{
		"Accept-Language": "en-US,en;q=0.9",
		"Cookie":          "CONSENT=YES+cb.20210328-17-p0.en+FX+417",
	}
	status, _, body, err := doGETWithTimeout(ctx, client, timeout, ep.youtubeRedURL, headers, googleHTMLBodyLimit)
	if err != nil || status != http.StatusOK {
		return youtubeRedSample{}
	}
	region := firstMatchCountryBytes(body, youtubeRegionREs)
	isCN := containsAnyFoldBytes(body, "www.google.cn") || region == "CN"
	if isCN {
		region = "CN"
	}
	return youtubeRedSample{
		ok:             true,
		isGoogleCN:     isCN,
		premiumBlocked: containsAnyFoldBytes(body, "premium is not available"),
		region:         region,
	}
}

func evaluateYouTubeSample(s youtubeRedSample) (string, string) {
	if !s.ok || s.isGoogleCN || s.premiumBlocked {
		return "", ""
	}
	return "YT", s.region
}

func probeYouTube(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) (string, string) {
	return evaluateYouTubeSample(sampleYouTubeRed(ctx, client, timeout, ep))
}

func probeNetflix(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) string {
	origCtx, origCancel := context.WithCancel(ctx)
	defer origCancel()

	var (
		origOK bool
		wg     sync.WaitGroup
	)
	if ep.netflixOrigURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			origOK = checkNetflixTitle(origCtx, client, timeout, ep.netflixOrigURL)
		}()
	}

	for _, titleURL := range ep.netflixTitleURLs {
		if checkNetflixTitle(ctx, client, timeout, titleURL) {
			origCancel()
			wg.Wait()
			return "NF"
		}
	}

	wg.Wait()
	if origOK {
		return "NF⁻"
	}
	return ""
}

func checkNetflixTitle(ctx context.Context, client *http.Client, timeout time.Duration, titleURL string) bool {
	status, resp, body, err := doGETWithTimeout(ctx, client, timeout, titleURL, nil, defaultBodyLimit)
	if err != nil || status != http.StatusOK {
		return false
	}
	if resp != nil && resp.Request != nil && containsAnyFold(resp.Request.URL.Path, "unsupported") {
		return false
	}
	return !containsAnyFold(string(body), "not available in your country", "oh no! this title")
}

func probeDisney(ctx context.Context, client *http.Client, timeout time.Duration, ep endpoints) bool {
	if ep.disneyWebURL == "" {
		return false
	}
	if ep.disneyDevicesURL == "" {
		return checkDisneyWeb(ctx, client, timeout, ep.disneyWebURL)
	}

	webCtx, webCancel := context.WithCancel(ctx)
	defer webCancel()

	var (
		webOK bool
		wg    sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		webOK = checkDisneyWeb(webCtx, client, timeout, ep.disneyWebURL)
	}()

	if checkDisneyDevicesBlocked(ctx, client, timeout, ep.disneyDevicesURL) {
		webCancel()
		wg.Wait()
		return false
	}

	wg.Wait()
	return webOK
}

func checkDisneyDevicesBlocked(ctx context.Context, client *http.Client, timeout time.Duration, devicesURL string) bool {
	release, err := acquireRequestSem(ctx)
	if err != nil {
		return false
	}
	defer release()

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload := []byte(`{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"macosx","attributes":{}}`)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, devicesURL, bytes.NewReader(payload))
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer drainAndClose(resp.Body)

	body, _ := readBounded(resp.Body, geoBodyLimit)
	return resp.StatusCode == http.StatusForbidden || containsAnyFold(string(body), "forbidden-location", "location.banned")
}

func checkDisneyWeb(ctx context.Context, client *http.Client, timeout time.Duration, webURL string) bool {
	status, resp, body, err := doGETWithTimeout(ctx, client, timeout, webURL, nil, defaultBodyLimit)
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
	status, _, body, err := doGETWithTimeout(ctx, client, timeout, ep.tiktokURL, nil, unlockBodyLimit)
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
	return containsAnyFoldText(haystack, needles...)
}

func containsAnyFoldBytes(haystack []byte, needles ...string) bool {
	return containsAnyFoldText(haystack, needles...)
}

func containsAnyFoldText[T ~string | ~[]byte](haystack T, needles ...string) bool {
	for _, needle := range needles {
		if containsFoldASCII(haystack, needle) {
			return true
		}
	}
	return false
}

func containsFoldASCII[T ~string | ~[]byte](haystack T, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	if len(needle) > len(haystack) {
		return false
	}
	first := toLowerASCII(needle[0])
	limit := len(haystack) - len(needle)
	for i := 0; i <= limit; i++ {
		if toLowerASCII(haystack[i]) != first {
			continue
		}
		matched := true
		for j := 1; j < len(needle); j++ {
			if toLowerASCII(haystack[i+j]) != toLowerASCII(needle[j]) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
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

func firstMatchCountryBytes(body []byte, patterns []*regexp.Regexp) string {
	for _, re := range patterns {
		matches := re.FindSubmatch(body)
		if len(matches) >= 2 {
			if code := normalizeCountry(string(matches[1])); code != "" {
				return code
			}
		}
	}
	return ""
}
