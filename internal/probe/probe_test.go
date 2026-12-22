package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mzwing/sing-box-check/internal/state"
)

func directDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func TestProbeLiveness(t *testing.T) {
	var ok204Conns atomic.Int64
	ok204 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	ok204.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			ok204Conns.Add(1)
		}
	}
	ok204.Start()
	defer ok204.Close()

	fail500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer fail500.Close()

	ok200Empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ok200Empty.Close()

	captive200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>login</html>"))
	}))
	defer captive200.Close()

	tests := []struct {
		name      string
		urls      []string
		wantAlive bool
		checkConn bool
	}{
		{
			name:      "204 reuses keep-alive connection",
			urls:      []string{ok204.URL},
			wantAlive: true,
			checkConn: true,
		},
		{
			name:      "fallback after 500",
			urls:      []string{fail500.URL, ok200Empty.URL},
			wantAlive: true,
		},
		{
			name:      "rejects captive portal 200",
			urls:      []string{captive200.URL},
			wantAlive: false,
		},
		{
			name:      "all failing",
			urls:      []string{fail500.URL},
			wantAlive: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.checkConn {
				ok204Conns.Store(0)
			}
			client := newProbeClient(directDial, time.Second)
			defer closeClient(client)

			alive, coldMs, reusedMs := probeLiveness(context.Background(), client, time.Second, tc.urls)
			if alive != tc.wantAlive {
				t.Fatalf("alive = %v, want %v", alive, tc.wantAlive)
			}
			if tc.wantAlive && (coldMs < 0 || reusedMs < 0) {
				t.Fatalf("unexpected negative RTT: cold=%d reused=%d", coldMs, reusedMs)
			}
			if tc.checkConn && ok204Conns.Load() != 1 {
				t.Fatalf("new TCP connections = %d, want 1", ok204Conns.Load())
			}
		})
	}
}

func TestProbeSpeedAndSelfBypass(t *testing.T) {
	livenessSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer livenessSrv.Close()

	var selfHits atomic.Int64
	payload := bytes.Repeat([]byte("a"), 256*1024)
	speedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("node") == "self" {
			selfHits.Add(1)
		}
		if r.URL.Query().Get("slow") == "1" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("x"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(150 * time.Millisecond)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer speedSrv.Close()

	ep := endpoints{
		livenessURLs: []string{livenessSrv.URL},
	}

	t.Run("self skips speed even with huge threshold", func(t *testing.T) {
		selfHits.Store(0)
		opts := Options{
			Timeout:      time.Second,
			SpeedTestURL: speedSrv.URL + "?node=self",
			MinSpeedKBps: 999999,
			DownloadMB:   1,
		}
		results := run(context.Background(), []Candidate{
			{ID: "self", IsSelf: true, ServerHost: "127.0.0.1", Dial: directDial},
		}, opts, ep)
		if !results[0].Alive {
			t.Fatalf("self node dropped: %+v", results[0])
		}
		if results[0].SpeedKBps != 0 {
			t.Fatalf("self SpeedKBps = %d, want 0", results[0].SpeedKBps)
		}
		if selfHits.Load() != 0 {
			t.Fatalf("self hit download URL %d times, want 0", selfHits.Load())
		}
	})

	t.Run("subscription below min speed is dropped", func(t *testing.T) {
		opts := Options{
			Timeout:         time.Second,
			DownloadTimeout: time.Second,
			SpeedTestURL:    speedSrv.URL + "?slow=1",
			MinSpeedKBps:    1024,
			DownloadMB:      1,
		}
		results := run(context.Background(), []Candidate{
			{ID: "slow", IsSelf: false, ServerHost: "198.51.100.10", Dial: directDial},
		}, opts, ep)
		if results[0].Alive {
			t.Fatalf("slow node remained alive: %+v", results[0])
		}
	})

	t.Run("subscription above min speed survives", func(t *testing.T) {
		opts := Options{
			Timeout:         time.Second,
			DownloadTimeout: time.Second,
			SpeedTestURL:    speedSrv.URL,
			MinSpeedKBps:    1,
			DownloadMB:      1,
		}
		results := run(context.Background(), []Candidate{
			{ID: "fast", IsSelf: false, ServerHost: "198.51.100.11", Dial: directDial},
		}, opts, ep)
		if !results[0].Alive || results[0].SpeedKBps <= 0 {
			t.Fatalf("fast node unexpected result: %+v", results[0])
		}
	})

	t.Run("empty SpeedTestURL skips download", func(t *testing.T) {
		opts := Options{
			Timeout:      time.Second,
			MinSpeedKBps: 999999,
		}
		results := run(context.Background(), []Candidate{
			{ID: "nospeed", IsSelf: false, ServerHost: "198.51.100.12", Dial: directDial},
		}, opts, ep)
		if !results[0].Alive || results[0].SpeedKBps != 0 {
			t.Fatalf("nospeed node unexpected result: %+v", results[0])
		}
	})
}

func TestSubnetKey(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "192.0.2.42", want: "192.0.2.0/24"},
		{input: "192.0.2.42:443", want: "192.0.2.0/24"},
		{input: "::ffff:192.0.2.42", want: "192.0.2.0/24"},
		{input: "2001:db8:abcd:1234::1", want: "2001:db8:abcd::/48"},
		{input: "[2001:db8:abcd:1234::1]:8443", want: "2001:db8:abcd::/48"},
		{input: "A.B.Example.COM.:443", want: "a.b.example.com"},
		{input: "node1.airport.co.uk", want: "node1.airport.co.uk"},
		{input: "node2.airport.co.uk", want: "node2.airport.co.uk"},
		{input: "localhost", want: "localhost"},
		{input: "", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			if got := subnetKey(tc.input); got != tc.want {
				t.Fatalf("subnetKey(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestSubnetKeyWithMapAndInterleave(t *testing.T) {
	resolved := map[string]string{
		"a.example.com": "198.51.100.0/24",
		"b.other.net":   "198.51.100.0/24",
	}
	if gotA, gotB := subnetKeyWithMap("A.Example.COM:443", resolved), subnetKeyWithMap("b.other.net.", resolved); gotA != "198.51.100.0/24" || gotA != gotB {
		t.Fatalf("resolved domains did not share /24 bucket: a=%q b=%q", gotA, gotB)
	}
	if got1, got2 := subnetKeyWithMap("hk1.airport.example.com", resolved), subnetKeyWithMap("sg1.airport.example.com", resolved); got1 == got2 {
		t.Fatalf("unresolved subdomains collided: %q == %q", got1, got2)
	}

	candidates := []Candidate{
		{ID: "r1", ServerHost: "a.example.com"},
		{ID: "r2", ServerHost: "b.other.net"},
		{ID: "u1", ServerHost: "hk1.airport.example.com"},
		{ID: "u2", ServerHost: "sg1.airport.example.com"},
	}
	got := interleaveBySubnet(candidates, []int{0, 1, 2, 3}, resolved)
	want := []int{0, 2, 3, 1}
	if len(got) != len(want) {
		t.Fatalf("interleaveBySubnet len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("interleaveBySubnet = %v, want %v", got, want)
		}
	}
}

func TestSpeedQueueNoHeadOfLineBlocking(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	q := newSpeedQueue(ctx, 1)
	defer q.stop()
	q.push(0, "198.51.100.0/24")
	q.push(1, "198.51.100.0/24")

	idx1, key1, ok := q.pop()
	if !ok || idx1 != 0 || key1 != "198.51.100.0/24" {
		t.Fatalf("first pop = (%d, %q, %v), want (0, 198.51.100.0/24, true)", idx1, key1, ok)
	}
	// Push another subnet while the first subnet is ahead in order and saturated
	q.push(2, "203.0.113.0/24")
	q.close()

	idx2, key2, ok := q.pop()
	if !ok || idx2 != 2 || key2 != "203.0.113.0/24" {
		t.Fatalf("second pop = (%d, %q, %v), want (2, 203.0.113.0/24, true)", idx2, key2, ok)
	}
	q.done(key1)
	idx3, key3, ok := q.pop()
	if !ok || idx3 != 1 || key3 != "198.51.100.0/24" {
		t.Fatalf("third pop = (%d, %q, %v), want (1, 198.51.100.0/24, true)", idx3, key3, ok)
	}
	q.done(key2)
	q.done(key3)
	if idx, key, ok := q.pop(); ok {
		t.Fatalf("expected closed empty queue, got (%d, %q, true)", idx, key)
	}
}

func TestProbeGeo(t *testing.T) {
	tests := []struct {
		name         string
		cfBody       string
		cfStatus     int
		geoBody      string
		geoStatus    int
		wantExitIP   string
		wantExitCC   string
		wantCFStatus string
		wantCFCC     string
	}{
		{
			name:         "non-cf exit matching loc",
			cfBody:       "ip=203.0.113.10\nloc=HK\n",
			cfStatus:     http.StatusOK,
			geoBody:      `{"ip":"203.0.113.10","country_code":"HK","asn_organization":"Example ISP"}`,
			geoStatus:    http.StatusOK,
			wantExitIP:   "203.0.113.10",
			wantExitCC:   "HK",
			wantCFStatus: state.CFStatusNonCF,
			wantCFCC:     "HK",
		},
		{
			name:         "cf-same on cloudflare anycast",
			cfBody:       "ip=104.28.1.1\nloc=HK\n",
			cfStatus:     http.StatusOK,
			geoBody:      `{"ip":"104.28.1.1","country_code":"HK","asn":13335,"asn_organization":"Cloudflare, Inc."}`,
			geoStatus:    http.StatusOK,
			wantExitIP:   "104.28.1.1",
			wantExitCC:   "HK",
			wantCFStatus: state.CFStatusSame,
			wantCFCC:     "HK",
		},
		{
			name:         "cf-diff when cf country differs from exit",
			cfBody:       "ip=203.0.113.20\nloc=US\n",
			cfStatus:     http.StatusOK,
			geoBody:      `{"ip":"203.0.113.20","country_code":"HK","asn_organization":"Example ISP"}`,
			geoStatus:    http.StatusOK,
			wantExitIP:   "203.0.113.20",
			wantExitCC:   "HK",
			wantCFStatus: state.CFStatusDiff,
			wantCFCC:     "US",
		},
		{
			name:         "cf-blocked when trace fails",
			cfStatus:     http.StatusForbidden,
			geoBody:      `{"ip":"203.0.113.30","country_code":"JP","asn_organization":"Example ISP"}`,
			geoStatus:    http.StatusOK,
			wantExitIP:   "203.0.113.30",
			wantExitCC:   "JP",
			wantCFStatus: state.CFStatusBlocked,
			wantCFCC:     "",
		},
		{
			name:         "cf fallback when geoip fails",
			cfBody:       "ip=104.28.2.2\nloc=SG\n",
			cfStatus:     http.StatusOK,
			geoStatus:    http.StatusInternalServerError,
			wantExitIP:   "104.28.2.2",
			wantExitCC:   "SG",
			wantCFStatus: state.CFStatusSame,
			wantCFCC:     "SG",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.cfStatus)
				_, _ = w.Write([]byte(tc.cfBody))
			}))
			defer cfSrv.Close()

			geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.geoStatus)
				_, _ = w.Write([]byte(tc.geoBody))
			}))
			defer geoSrv.Close()

			client := newProbeClient(directDial, time.Second)
			defer closeClient(client)

			ep := endpoints{
				cfTraceURLs: []string{cfSrv.URL},
				geoIPURLs:   []string{geoSrv.URL},
			}
			got := probeGeo(context.Background(), client, time.Second, ep)
			if got.exitIP != tc.wantExitIP || got.exitCountry != tc.wantExitCC || got.cfStatus != tc.wantCFStatus || got.cfCountry != tc.wantCFCC {
				t.Fatalf("got %+v, want ip=%q cc=%q status=%q cfCC=%q", got, tc.wantExitIP, tc.wantExitCC, tc.wantCFStatus, tc.wantCFCC)
			}
		})
	}
}

func TestIPRiskCacheAndParsing(t *testing.T) {
	t.Run("rejects invalid IPs before fetch", func(t *testing.T) {
		cache := newIPRiskCache()
		var calls atomic.Int64
		for _, bad := range []string{"", "not-an-ip", "1.2.3.4/../../admin", "http://evil"} {
			if _, err := buildScamalyticsURL("https://scamalytics.com/ip/", bad); err == nil {
				t.Fatalf("buildScamalyticsURL accepted invalid IP %q", bad)
			}
			got := cache.lookup(context.Background(), bad, func(context.Context, string) (int, bool) {
				calls.Add(1)
				return 10, true
			})
			if got != -1 {
				t.Fatalf("lookup(%q) = %d, want -1", bad, got)
			}
		}
		if calls.Load() != 0 {
			t.Fatalf("fetch called %d times for invalid IPs, want 0", calls.Load())
		}
	})

	t.Run("deduplicates concurrent lookups for canonical IP", func(t *testing.T) {
		cache := newIPRiskCache()
		var calls atomic.Int64
		var wg sync.WaitGroup
		inputs := []string{"203.0.113.5", "::ffff:203.0.113.5", "203.0.113.5", " 203.0.113.5 "}
		scores := make([]int, len(inputs))

		for i, ip := range inputs {
			wg.Add(1)
			go func(idx int, rawIP string) {
				defer wg.Done()
				scores[idx] = cache.lookup(context.Background(), rawIP, func(context.Context, string) (int, bool) {
					calls.Add(1)
					time.Sleep(25 * time.Millisecond)
					return 27, true
				})
			}(i, ip)
		}
		wg.Wait()

		if calls.Load() != 1 {
			t.Fatalf("fetch called %d times, want 1", calls.Load())
		}
		for i, s := range scores {
			if s != 27 {
				t.Fatalf("scores[%d] = %d, want 27", i, s)
			}
		}
	})

	t.Run("retries after failure instead of poisoning cache", func(t *testing.T) {
		cache := newIPRiskCache()
		var calls atomic.Int64
		got := cache.lookup(context.Background(), "203.0.113.8", func(context.Context, string) (int, bool) {
			calls.Add(1)
			return -1, false
		})
		if got != -1 {
			t.Fatalf("first lookup = %d, want -1", got)
		}
		got = cache.lookup(context.Background(), "203.0.113.8", func(context.Context, string) (int, bool) {
			calls.Add(1)
			return 18, true
		})
		if got != 18 || calls.Load() != 2 {
			t.Fatalf("second lookup = %d (calls=%d), want 18 (calls=2)", got, calls.Load())
		}
	})

	t.Run("fetchIPPureRisk rejects empty or mismatched IP", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/empty" {
				_, _ = w.Write([]byte(`{"ip":"","fraudScore":12}`))
				return
			}
			_, _ = w.Write([]byte(`{"ip":"203.0.113.99","fraudScore":12}`))
		}))
		defer srv.Close()

		client := newProbeClient(directDial, time.Second)
		defer closeClient(client)
		for _, path := range []string{"/empty", "/mismatch"} {
			if score, ok := fetchIPPureRisk(context.Background(), client, time.Second, srv.URL+path, "203.0.113.8"); ok || score != -1 {
				t.Fatalf("fetchIPPureRisk(%s) = (%d, %v), want (-1, false)", path, score, ok)
			}
		}
	})

	t.Run("parses scamalytics score bounds", func(t *testing.T) {
		tests := []struct {
			body   string
			want   int
			wantOK bool
		}{
			{body: `{"score":"42","risk":"medium"}`, want: 42, wantOK: true},
			{body: `<div>Fraud Score: 0</div>`, want: 0, wantOK: true},
			{body: `<div>Fraud Score: 150</div>`, want: -1, wantOK: false},
			{body: `<div>no score here</div>`, want: -1, wantOK: false},
		}
		for _, tc := range tests {
			got, ok := parseScamalyticsScore(tc.body)
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("parseScamalyticsScore(%q) = (%d, %v), want (%d, %v)", tc.body, got, ok, tc.want, tc.wantOK)
			}
		}
	})
}

func TestProbeUnlock(t *testing.T) {
	t.Run("openai verdicts", func(t *testing.T) {
		tests := []struct {
			name         string
			cookieStatus int
			cookieBody   string
			clientStatus int
			clientBody   string
			want         string
		}{
			{name: "both ok", cookieStatus: 200, clientStatus: 200, want: "GPT⁺"},
			{name: "cookie only", cookieStatus: 200, clientStatus: 403, clientBody: "unsupported_country", want: "GPT"},
			{name: "client only", cookieStatus: 403, cookieBody: "unsupported_country", clientStatus: 200, want: "GPT"},
			{name: "client cf_details allowed", cookieStatus: 200, clientStatus: 403, clientBody: `{"cf_details":"Request is not allowed"}`, want: "GPT⁺"},
			{name: "neither ok", cookieStatus: 403, clientStatus: 451, want: ""},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/cookie":
						w.WriteHeader(tc.cookieStatus)
						_, _ = w.Write([]byte(tc.cookieBody))
					case "/client":
						w.WriteHeader(tc.clientStatus)
						_, _ = w.Write([]byte(tc.clientBody))
					}
				}))
				defer srv.Close()

				client := newProbeClient(directDial, time.Second)
				defer closeClient(client)
				ep := endpoints{openaiCookieURL: srv.URL + "/cookie", openaiClientURL: srv.URL + "/client"}
				if got := probeOpenAI(context.Background(), client, time.Second, ep); got != tc.want {
					t.Fatalf("probeOpenAI() = %q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("claude verdicts", func(t *testing.T) {
		tests := []struct {
			name        string
			loc         string
			loginStatus int
			want        string
		}{
			{name: "supported region", loc: "US", loginStatus: 200, want: "CL"},
			{name: "unlisted non-blocked region", loc: "GL", loginStatus: 200, want: "CLˀ"},
			{name: "blocked region", loc: "HK", loginStatus: 200, want: ""},
			{name: "login forbidden", loc: "US", loginStatus: 403, want: ""},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/trace":
						_, _ = fmt.Fprintf(w, "ip=203.0.113.1\nloc=%s\n", tc.loc)
					case "/login":
						w.WriteHeader(tc.loginStatus)
					}
				}))
				defer srv.Close()

				client := newProbeClient(directDial, time.Second)
				defer closeClient(client)
				ep := endpoints{claudeTraceURL: srv.URL + "/trace", claudeLoginURL: srv.URL + "/login"}
				if got := probeClaude(context.Background(), client, time.Second, ep); got != tc.want {
					t.Fatalf("probeClaude() = %q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("netflix verdicts", func(t *testing.T) {
		tests := []struct {
			name       string
			titleOK    bool
			origOK     bool
			wantResult string
		}{
			{name: "full catalog", titleOK: true, origOK: true, wantResult: "NF"},
			{name: "originals only", titleOK: false, origOK: true, wantResult: "NF⁻"},
			{name: "unavailable", titleOK: false, origOK: false, wantResult: ""},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/t1", "/t2":
						if tc.titleOK {
							w.WriteHeader(http.StatusOK)
						} else {
							w.WriteHeader(http.StatusNotFound)
						}
					case "/orig":
						if tc.origOK {
							w.WriteHeader(http.StatusOK)
						} else {
							w.WriteHeader(http.StatusNotFound)
						}
					}
				}))
				defer srv.Close()

				client := newProbeClient(directDial, time.Second)
				defer closeClient(client)
				ep := endpoints{
					netflixTitleURLs: []string{srv.URL + "/t1", srv.URL + "/t2"},
					netflixOrigURL:   srv.URL + "/orig",
				}
				if got := probeNetflix(context.Background(), client, time.Second, ep); got != tc.wantResult {
					t.Fatalf("probeNetflix() = %q, want %q", got, tc.wantResult)
				}
			})
		}
	})

	t.Run("youtube and tiktok verdicts", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/yt-ok":
				_, _ = w.Write([]byte(`{"countryCode":"JP"}`))
			case "/yt-cn":
				_, _ = w.Write([]byte(`<a href="https://www.google.cn/"></a>`))
			case "/tt-ok":
				_, _ = w.Write([]byte(`{"region":"US"}`))
			case "/tt-empty":
				_, _ = w.Write([]byte(`{"status":"ok"}`))
			}
		}))
		defer srv.Close()

		client := newProbeClient(directDial, time.Second)
		defer closeClient(client)

		yt, region := probeYouTube(context.Background(), client, time.Second, endpoints{youtubeRedURL: srv.URL + "/yt-ok"})
		if yt != "YT" || region != "JP" {
			t.Fatalf("probeYouTube(ok) = (%q, %q), want (YT, JP)", yt, region)
		}
		yt, region = probeYouTube(context.Background(), client, time.Second, endpoints{youtubeRedURL: srv.URL + "/yt-cn"})
		if yt != "" || region != "" {
			t.Fatalf("probeYouTube(cn) = (%q, %q), want empty", yt, region)
		}
		if got := probeTikTok(context.Background(), client, time.Second, endpoints{tiktokURL: srv.URL + "/tt-ok"}); got != "US" {
			t.Fatalf("probeTikTok(ok) = %q, want US", got)
		}
		if got := probeTikTok(context.Background(), client, time.Second, endpoints{tiktokURL: srv.URL + "/tt-empty"}); got != "" {
			t.Fatalf("probeTikTok(empty) = %q, want empty", got)
		}
	})
}

func TestProbeSSE(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		frames      []string
		interval    time.Duration
		earlyClose  bool
		want        bool
	}{
		{
			name:        "healthy stream passes",
			contentType: "text/event-stream; charset=utf-8",
			frames:      []string{"data: one\n\n", "data: two\n\n", "data: three\n\n"},
			interval:    50 * time.Millisecond,
			want:        true,
		},
		{
			name:        "heartbeat comment lines pass",
			contentType: "text/event-stream",
			frames:      []string{": ping\n\n", ": pong\n\n", ": keepalive\n\n"},
			interval:    50 * time.Millisecond,
			want:        true,
		},
		{
			name:        "early EOF fails",
			contentType: "text/event-stream",
			frames:      []string{"data: one\n\n", "data: two\n\n"},
			interval:    20 * time.Millisecond,
			earlyClose:  true,
			want:        false,
		},
		{
			name:        "stall exceeding maxGap fails",
			contentType: "text/event-stream",
			frames:      []string{"data: one\n\n", "data: two\n\n"},
			interval:    320 * time.Millisecond,
			want:        false,
		},
		{
			name:        "wrong content type fails",
			contentType: "application/json",
			frames:      []string{"data: one\n\n", "data: two\n\n"},
			interval:    50 * time.Millisecond,
			want:        false,
		},
		{
			name:        "fewer than two frames fails",
			contentType: "text/event-stream",
			frames:      []string{"data: only\n\n"},
			interval:    0,
			want:        false,
		},
		{
			name:        "single multiline event fails",
			contentType: "text/event-stream",
			frames:      []string{"event: message\n", "data: part1\n", "data: part2\n\n"},
			interval:    50 * time.Millisecond,
			want:        false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(http.StatusOK)
				flusher, ok := w.(http.Flusher)
				if !ok {
					return
				}
				for i, frame := range tc.frames {
					if i > 0 && tc.interval > 0 {
						select {
						case <-time.After(tc.interval):
						case <-r.Context().Done():
							return
						}
					}
					_, _ = w.Write([]byte(frame))
					flusher.Flush()
				}
				if tc.earlyClose {
					return
				}
				<-r.Context().Done()
			}))
			defer srv.Close()

			client := newProbeClient(directDial, time.Second)
			defer closeClient(client)

			got := probeSSE(context.Background(), client, srv.URL, 300*time.Millisecond, 200*time.Millisecond)
			if got != tc.want {
				t.Fatalf("probeSSE() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestProbeSSH(t *testing.T) {
	tests := []struct {
		name    string
		banners []string
		want    bool
	}{
		{name: "valid SSH-2.0 banner", banners: []string{"SSH-2.0-OpenSSH_9.9\r\n"}, want: true},
		{name: "truncated banner", banners: []string{"SSH-2.0"}, want: false},
		{name: "http response", banners: []string{"HTTP/1.1 200 OK\r\n"}, want: false},
		{name: "immediate close", banners: []string{""}, want: false},
		{name: "succeeds on second attempt", banners: []string{"", "SSH-2.0-OpenSSH_9.9\r\n"}, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = ln.Close() }()

			var attempt atomic.Int64
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					conn, acceptErr := ln.Accept()
					if acceptErr != nil {
						return
					}
					idx := int(attempt.Add(1)) - 1
					if idx < len(tc.banners) && tc.banners[idx] != "" {
						_, _ = conn.Write([]byte(tc.banners[idx]))
					}
					_ = conn.Close()
				}
			}()

			got := probeSSH(context.Background(), directDial, ln.Addr().String(), 500*time.Millisecond)
			_ = ln.Close()
			<-done

			if got != tc.want {
				t.Fatalf("probeSSH() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRunPipeline(t *testing.T) {
	var traceHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/live":
			w.WriteHeader(http.StatusNoContent)
		case "/trace":
			traceHits.Add(1)
			_, _ = w.Write([]byte("ip=203.0.113.9\nloc=US\n"))
		case "/geo":
			_, _ = w.Write([]byte(`{"ip":"203.0.113.9","country_code":"US","asn_organization":"ISP","fraudScore":42}`))
		case "/ippure":
			traceHits.Add(100)
			_, _ = w.Write([]byte(`{"ip":"203.0.113.9","fraudScore":42}`))
		case "/openai-cookie", "/openai-client":
			w.WriteHeader(http.StatusOK)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			for _, frame := range []string{"data: 1\n\n", "data: 2\n\n", "data: 3\n\n", "data: 4\n\n"} {
				_, _ = w.Write([]byte(frame))
				flusher.Flush()
				select {
				case <-time.After(70 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
			}
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	deadDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("dial refused")
	}

	ep := endpoints{
		livenessURLs:    []string{srv.URL + "/live"},
		cfTraceURLs:     []string{srv.URL + "/trace"},
		geoIPURLs:       []string{srv.URL + "/geo"},
		ipPureURL:       srv.URL + "/ippure",
		openaiCookieURL: srv.URL + "/openai-cookie",
		openaiClientURL: srv.URL + "/openai-client",
	}

	opts := Options{
		Timeout:     time.Second,
		SSEURL:      srv.URL + "/sse",
		SSEDuration: 300 * time.Millisecond,
		SSEMaxGap:   200 * time.Millisecond,
		Platforms: map[string]bool{
			"openai": true,
			"sse":    true,
		},
	}

	results := run(context.Background(), []Candidate{
		{ID: "dead", IsSelf: true, Dial: deadDial},
		{ID: "self", IsSelf: true, ServerHost: "127.0.0.1", Dial: directDial},
	}, opts, ep)

	if results[0].Alive || results[0].IPRiskPercent != -1 || results[0].OpenAI != "" || results[0].SSE {
		t.Fatalf("dead candidate got unexpected result: %+v", results[0])
	}
	if traceHits.Load() != 1 {
		t.Fatalf("trace/ippure hits = %d, want 1 (dead candidate and disabled iprisk must skip)", traceHits.Load())
	}
	if !results[1].Alive || results[1].CFStatus != state.CFStatusNonCF || results[1].OpenAI != "GPT⁺" || !results[1].SSE || results[1].IPRiskPercent != -1 {
		t.Fatalf("self candidate got unexpected result: %+v", results[1])
	}
}

func TestDownloadIdleWatchdog(t *testing.T) {
	chunk := bytes.Repeat([]byte("z"), 64*1024)

	t.Run("mid-stream stall returns sampled throughput", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(chunk)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		}))
		defer srv.Close()

		client := newProbeClient(directDial, time.Second)
		defer closeClient(client)

		start := time.Now()
		speedKBps, ok, timedOut := downloadOnce(context.Background(), client, srv.URL, 2*time.Second, 100*time.Millisecond, bytesPerMiB, nil)
		elapsed := time.Since(start)
		if !ok || timedOut || speedKBps <= 0 {
			t.Fatalf("downloadOnce() = (%d, %v, %v), want (>0, true, false)", speedKBps, ok, timedOut)
		}
		if elapsed >= 600*time.Millisecond {
			t.Fatalf("idle watchdog took %v, expected prompt cancel", elapsed)
		}
	})

	t.Run("zero-byte stall times out", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		}))
		defer srv.Close()

		client := newProbeClient(directDial, time.Second)
		defer closeClient(client)

		start := time.Now()
		speedKBps, ok, timedOut := downloadOnce(context.Background(), client, srv.URL, 2*time.Second, 100*time.Millisecond, bytesPerMiB, nil)
		elapsed := time.Since(start)
		if ok || !timedOut || speedKBps != 0 {
			t.Fatalf("downloadOnce() = (%d, %v, %v), want (0, false, true)", speedKBps, ok, timedOut)
		}
		if elapsed >= 600*time.Millisecond {
			t.Fatalf("idle watchdog took %v, expected prompt cancel", elapsed)
		}
	})
}

func TestStreamingPipelineAndProgress(t *testing.T) {
	var emptyEvents []ProgressEvent
	emptyRes := run(context.Background(), nil, Options{
		OnProgress: func(ev ProgressEvent) { emptyEvents = append(emptyEvents, ev) },
	}, endpoints{})
	if len(emptyRes) != 0 || len(emptyEvents) != 1 || !emptyEvents[0].Done {
		t.Fatalf("empty run got results=%v events=%+v", emptyRes, emptyEvents)
	}

	payload := bytes.Repeat([]byte("a"), 256*1024)
	var (
		twoMediaOnce sync.Once
		twoMediaDone = make(chan struct{})
		slowEntered  atomic.Bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/live":
			w.WriteHeader(http.StatusNoContent)
		case "/trace":
			_, _ = w.Write([]byte("ip=203.0.113.9\nloc=US\n"))
		case "/geo":
			_, _ = w.Write([]byte(`{"ip":"203.0.113.9","country_code":"US","asn_organization":"ISP"}`))
		case "/openai-cookie", "/openai-client":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	fastSpeedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer fastSpeedSrv.Close()

	slowSpeedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowEntered.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("x"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-twoMediaDone:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(payload)
	}))
	defer slowSpeedSrv.Close()

	fastSpeedAddr := fastSpeedSrv.Listener.Addr().String()
	slowSpeedAddr := slowSpeedSrv.Listener.Addr().String()
	slowSpeedDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == fastSpeedAddr {
			return directDial(ctx, network, slowSpeedAddr)
		}
		return directDial(ctx, network, addr)
	}

	var (
		eventsMu sync.Mutex
		events   []ProgressEvent
	)
	opts := Options{
		Timeout:          2 * time.Second,
		DownloadTimeout:  4 * time.Second,
		SpeedConcurrency: 2,
		MediaConcurrency: 2,
		MinSpeedKBps:     1,
		DownloadMB:       1,
		SpeedTestURL:     fastSpeedSrv.URL,
		Platforms: map[string]bool{
			"openai": true,
		},
		OnProgress: func(ev ProgressEvent) {
			eventsMu.Lock()
			events = append(events, ev)
			eventsMu.Unlock()
			if ev.MediaDone >= 2 {
				twoMediaOnce.Do(func() { close(twoMediaDone) })
			}
		},
	}
	ep := endpoints{
		livenessURLs:    []string{srv.URL + "/live"},
		cfTraceURLs:     []string{srv.URL + "/trace"},
		geoIPURLs:       []string{srv.URL + "/geo"},
		openaiCookieURL: srv.URL + "/openai-cookie",
		openaiClientURL: srv.URL + "/openai-client",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	results := run(ctx, []Candidate{
		{ID: "self", IsSelf: true, ServerHost: "127.0.0.1", Dial: directDial},
		{ID: "fast", IsSelf: false, ServerHost: "198.51.100.1", Dial: directDial},
		{ID: "slow", IsSelf: false, ServerHost: "198.51.100.2", Dial: slowSpeedDial},
	}, opts, ep)

	if !slowEntered.Load() {
		t.Fatal("slow candidate never entered Stage 2")
	}
	select {
	case <-twoMediaDone:
	default:
		t.Fatal("self and fast candidates did not finish Stage 3 while slow candidate waited in Stage 2")
	}
	for i, r := range results {
		if !r.Alive || r.OpenAI != "GPT⁺" {
			t.Fatalf("results[%d] unexpected: %+v", i, r)
		}
	}

	eventsMu.Lock()
	gotEvents := append([]ProgressEvent(nil), events...)
	eventsMu.Unlock()
	if len(gotEvents) == 0 {
		t.Fatal("expected progress events")
	}
	for i, ev := range gotEvents {
		if i > 0 {
			prev := gotEvents[i-1]
			if ev.AliveDone < prev.AliveDone || ev.AlivePassed < prev.AlivePassed ||
				ev.SpeedTotal < prev.SpeedTotal || ev.SpeedDone < prev.SpeedDone || ev.SpeedPassed < prev.SpeedPassed ||
				ev.MediaTotal < prev.MediaTotal || ev.MediaDone < prev.MediaDone {
				t.Fatalf("non-monotonic progress event %d: prev=%+v cur=%+v", i, prev, ev)
			}
		}
		if ev.AlivePassed > ev.AliveDone || ev.SpeedDone > ev.SpeedTotal || ev.SpeedPassed > ev.SpeedDone || ev.MediaDone > ev.MediaTotal {
			t.Fatalf("invalid progress invariants at event %d: %+v", i, ev)
		}
		if i < len(gotEvents)-1 && ev.Done {
			t.Fatalf("Done=true before final event %d/%d", i, len(gotEvents))
		}
	}
	last := gotEvents[len(gotEvents)-1]
	if !last.Done || last.Total != 3 || last.SelfTotal != 1 ||
		last.AliveDone != 3 || last.AlivePassed != 3 ||
		last.SpeedTotal != 2 || last.SpeedDone != 2 || last.SpeedPassed != 2 ||
		last.MediaTotal != 3 || last.MediaDone != 3 {
		t.Fatalf("unexpected final progress event: %+v", last)
	}
}

func TestParallelStage3SubProbes(t *testing.T) {
	delay := func(r *http.Request) bool {
		select {
		case <-time.After(100 * time.Millisecond):
			return true
		case <-r.Context().Done():
			return false
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/live":
			w.WriteHeader(http.StatusNoContent)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			for _, frame := range []string{"data: 1\n\n", "data: 2\n\n", "data: 3\n\n", "data: 4\n\n"} {
				_, _ = w.Write([]byte(frame))
				flusher.Flush()
				select {
				case <-time.After(70 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
			}
			<-r.Context().Done()
		default:
			if !delay(r) {
				return
			}
			switch r.URL.Path {
			case "/trace":
				_, _ = w.Write([]byte("ip=203.0.113.9\nloc=US\n"))
			case "/geo":
				_, _ = w.Write([]byte(`{"ip":"203.0.113.9","country_code":"US","asn_organization":"ISP"}`))
			case "/openai-cookie", "/openai-client", "/claude-login", "/copilot-api", "/nf-t1", "/nf-orig", "/disney-devices", "/disney-web":
				w.WriteHeader(http.StatusOK)
			case "/claude-trace":
				_, _ = w.Write([]byte("ip=203.0.113.9\nloc=US\n"))
			case "/gemini":
				_, _ = w.Write([]byte(`{"countryCode":"US"}`))
			case "/yt":
				_, _ = w.Write([]byte(`{"countryCode":"JP"}`))
			case "/tiktok":
				_, _ = w.Write([]byte(`{"region":"US"}`))
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		}
	}))
	defer srv.Close()

	ep := endpoints{
		livenessURLs:     []string{srv.URL + "/live"},
		cfTraceURLs:      []string{srv.URL + "/trace"},
		geoIPURLs:        []string{srv.URL + "/geo"},
		openaiCookieURL:  srv.URL + "/openai-cookie",
		openaiClientURL:  srv.URL + "/openai-client",
		claudeTraceURL:   srv.URL + "/claude-trace",
		claudeLoginURL:   srv.URL + "/claude-login",
		geminiURL:        srv.URL + "/gemini",
		copilotAPIURL:    srv.URL + "/copilot-api",
		youtubeRedURL:    srv.URL + "/yt",
		netflixTitleURLs: []string{srv.URL + "/nf-t1"},
		netflixOrigURL:   srv.URL + "/nf-orig",
		disneyDevicesURL: srv.URL + "/disney-devices",
		disneyWebURL:     srv.URL + "/disney-web",
		tiktokURL:        srv.URL + "/tiktok",
	}
	opts := Options{
		Timeout:     time.Second,
		SSEURL:      srv.URL + "/sse",
		SSEDuration: 280 * time.Millisecond,
		SSEMaxGap:   200 * time.Millisecond,
		Platforms: map[string]bool{
			"openai":  true,
			"claude":  true,
			"gemini":  true,
			"copilot": true,
			"youtube": true,
			"netflix": true,
			"disney":  true,
			"tiktok":  true,
			"sse":     true,
		},
	}

	start := time.Now()
	results := run(context.Background(), []Candidate{
		{ID: "node", IsSelf: false, ServerHost: "127.0.0.1", Dial: directDial},
	}, opts, ep)
	elapsed := time.Since(start)

	if elapsed >= 950*time.Millisecond {
		t.Fatalf("stage 3 sub-probes took %v, expected parallel overlap well under serial sum", elapsed)
	}
	got := results[0]
	if !got.Alive || got.ExitIP != "203.0.113.9" || got.ExitCountry != "US" || got.CFStatus != state.CFStatusNonCF || got.CFCountry != "US" || got.IPRiskPercent != -1 ||
		got.OpenAI != "GPT⁺" || got.Claude != "CL" || got.Gemini != "GM" || got.GeminiRegion != "US" || !got.Copilot ||
		got.YouTube != "YT" || got.YouTubeRegion != "JP" || got.Netflix != "NF" || !got.Disney || got.TikTokRegion != "US" || !got.SSE {
		t.Fatalf("unexpected parallel stage 3 result: %+v", got)
	}
}
