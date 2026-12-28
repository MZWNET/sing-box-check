package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mzwing/sing-box-check/internal/state"
	"golang.org/x/time/rate"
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

func TestSpeedQueueConcurrentCloseNoDeadlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	const (
		workers      = 16
		subnetItems  = 20
		emptyKeyBase = subnetItems
		emptyItems   = 4
		totalItems   = subnetItems + emptyItems
		sharedSubnet = "198.51.100.0/24"
	)

	q := newSpeedQueue(ctx, 2)
	defer q.stop()
	for i := range subnetItems {
		q.push(i, sharedSubnet)
	}
	for i := range emptyItems {
		q.push(emptyKeyBase+i, "")
	}
	q.close()

	var (
		wg          sync.WaitGroup
		processed   atomic.Int64
		inFlight    atomic.Int64
		maxInFlight atomic.Int64
	)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				_, key, ok := q.pop()
				if !ok {
					return
				}
				if key == sharedSubnet {
					cur := inFlight.Add(1)
					for {
						prev := maxInFlight.Load()
						if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(time.Millisecond)
					inFlight.Add(-1)
				} else {
					time.Sleep(time.Millisecond)
				}
				processed.Add(1)
				q.done(key)
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("speedQueue workers deadlocked or exceeded 1s deadline")
	}

	if got := processed.Load(); got != totalItems {
		t.Fatalf("processed = %d, want %d", got, totalItems)
	}
	if got := maxInFlight.Load(); got > 2 {
		t.Fatalf("max in-flight for %s = %d, want <= 2", sharedSubnet, got)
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

	t.Run("gemini verdicts", func(t *testing.T) {
		pad := bytes.Repeat([]byte(" "), 320<<10)
		tests := []struct {
			name            string
			geminiBody      string
			notebookStatus  int
			notebookLoc     string
			ytBody          []byte
			omitYT          bool
			termsBody       []byte
			wantGemini      string
			wantRegion      string
			checkYTFailAlso bool
		}{
			{
				name:           "supported region from youtube when gemini shell has no region",
				geminiBody:     "<html>shell</html>",
				notebookStatus: http.StatusMovedPermanently,
				notebookLoc:    "/notebook-ok",
				ytBody:         []byte(`{"gl":"JP"}`),
				wantGemini:     "GM",
				wantRegion:     "JP",
			},
			{
				name:           "fail closed when no source yields a country code",
				geminiBody:     "<html>shell</html>",
				notebookStatus: http.StatusOK,
				ytBody:         []byte("<html>no country</html>"),
				termsBody:      []byte("<html>no country</html>"),
				wantGemini:     "",
				wantRegion:     "",
			},
			{
				name:            "google.cn marker past 256 KiB rejects both gemini and youtube",
				geminiBody:      "<html>shell</html>",
				notebookStatus:  http.StatusOK,
				ytBody:          append(append([]byte(`{"gl":"US"}`), pad...), []byte(`<a href="https://www.google.cn/">ICP</a>`)...),
				wantGemini:      "",
				wantRegion:      "",
				checkYTFailAlso: true,
			},
			{
				name:           "notebooklm unsupported location redirect rejects gemini",
				geminiBody:     "<html>shell</html>",
				notebookStatus: http.StatusFound,
				notebookLoc:    "/notebook-ok?location=unsupported",
				ytBody:         []byte(`{"countryCode":"SG"}`),
				wantGemini:     "",
				wantRegion:     "",
			},
			{
				name:           "blocked region HK rejected",
				geminiBody:     "<html>shell</html>",
				notebookStatus: http.StatusOK,
				ytBody:         []byte(`{"gl":"HK"}`),
				wantGemini:     "",
				wantRegion:     "",
			},
			{
				name:           "blocked region MO rejected",
				geminiBody:     "<html>shell</html>",
				notebookStatus: http.StatusOK,
				ytBody:         []byte(`{"gl":"MO"}`),
				wantGemini:     "",
				wantRegion:     "",
			},
			{
				name:           "blocked region CN rejected",
				geminiBody:     "<html>shell</html>",
				notebookStatus: http.StatusOK,
				ytBody:         []byte(`{"gl":"CN"}`),
				wantGemini:     "",
				wantRegion:     "",
			},
			{
				name:           "blocked region RU rejected",
				geminiBody:     "<html>shell</html>",
				notebookStatus: http.StatusOK,
				ytBody:         []byte(`{"gl":"RU"}`),
				wantGemini:     "",
				wantRegion:     "",
			},
			{
				name:           "google terms intl/en_XX fallback past 256 KiB",
				geminiBody:     "<html>shell</html>",
				notebookStatus: http.StatusOK,
				omitYT:         true,
				termsBody:      append(append([]byte("<html>"), pad...), []byte(`href="https://about.google/intl/en_TW/how-our-business-works"`)...),
				wantGemini:     "GM",
				wantRegion:     "TW",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/gemini":
						_, _ = w.Write([]byte(tc.geminiBody))
					case "/notebooklm":
						if tc.notebookLoc != "" {
							http.Redirect(w, r, tc.notebookLoc, tc.notebookStatus)
							return
						}
						w.WriteHeader(tc.notebookStatus)
					case "/notebook-ok":
						w.WriteHeader(http.StatusOK)
					case "/yt":
						_, _ = w.Write(tc.ytBody)
					case "/terms":
						_, _ = w.Write(tc.termsBody)
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
				defer srv.Close()

				client := newProbeClient(directDial, time.Second)
				defer closeClient(client)
				ep := endpoints{
					geminiURL:      srv.URL + "/gemini",
					notebookLMURL:  srv.URL + "/notebooklm",
					googleTermsURL: srv.URL + "/terms",
				}
				if !tc.omitYT {
					ep.youtubeRedURL = srv.URL + "/yt"
				}
				got, region := probeGemini(context.Background(), client, time.Second, ep)
				if got != tc.wantGemini || region != tc.wantRegion {
					t.Fatalf("probeGemini() = (%q, %q), want (%q, %q)", got, region, tc.wantGemini, tc.wantRegion)
				}
				if tc.checkYTFailAlso {
					yt, ytRegion := probeYouTube(context.Background(), client, time.Second, ep)
					if yt != "" || ytRegion != "" {
						t.Fatalf("probeYouTube() = (%q, %q), want empty", yt, ytRegion)
					}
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
		speedKBps, _, ok, timedOut := downloadOnce(context.Background(), client, srv.URL, 2*time.Second, 100*time.Millisecond, bytesPerMiB, nil)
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
		speedKBps, _, ok, timedOut := downloadOnce(context.Background(), client, srv.URL, 2*time.Second, 100*time.Millisecond, bytesPerMiB, nil)
		elapsed := time.Since(start)
		if ok || !timedOut || speedKBps != 0 {
			t.Fatalf("downloadOnce() = (%d, %v, %v), want (0, false, true)", speedKBps, ok, timedOut)
		}
		if elapsed >= 600*time.Millisecond {
			t.Fatalf("idle watchdog took %v, expected prompt cancel", elapsed)
		}
	})
}

func TestDownloadHeaderDelayPreservesBodyBudget(t *testing.T) {
	chunk := bytes.Repeat([]byte("b"), 64*1024)

	t.Run("body receives full timeout after slow headers", func(t *testing.T) {
		var bodyCompleted atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(300 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for i := range 4 {
				if i > 0 {
					select {
					case <-time.After(80 * time.Millisecond):
					case <-r.Context().Done():
						return
					}
				}
				if _, err := w.Write(chunk); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			bodyCompleted.Store(true)
		}))
		defer srv.Close()

		client := newProbeClient(directDial, 2*time.Second)
		defer closeClient(client)

		speedKBps, _, ok, timedOut := downloadOnce(context.Background(), client, srv.URL, 450*time.Millisecond, 300*time.Millisecond, bytesPerMiB, nil)
		if !ok || timedOut || speedKBps <= 0 {
			t.Fatalf("downloadOnce() = (%d, %v, %v), want (>0, true, false)", speedKBps, ok, timedOut)
		}
		if !bodyCompleted.Load() {
			t.Fatal("server body transfer was cut short before completing")
		}
	})

	t.Run("header stall still times out", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		defer srv.Close()

		client := newProbeClient(directDial, 2*time.Second)
		defer closeClient(client)

		start := time.Now()
		speedKBps, _, ok, timedOut := downloadOnce(context.Background(), client, srv.URL, 120*time.Millisecond, 100*time.Millisecond, bytesPerMiB, nil)
		elapsed := time.Since(start)
		if ok || !timedOut || speedKBps != 0 {
			t.Fatalf("downloadOnce() = (%d, %v, %v), want (0, false, true)", speedKBps, ok, timedOut)
		}
		if elapsed >= 600*time.Millisecond {
			t.Fatalf("header timeout took %v, expected prompt cancel", elapsed)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

type trackingBody struct {
	io.ReadCloser
	bytesRead atomic.Int64
	sawEOF    atomic.Bool
}

func (b *trackingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.bytesRead.Add(int64(n))
	if errors.Is(err, io.EOF) {
		b.sawEOF.Store(true)
	}
	return n, err
}

func TestDownloadRateLimiterWaitDoesNotTriggerIdleTimeout(t *testing.T) {
	payload := bytes.Repeat([]byte("r"), 3*maxRateChunkBytes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	base := newProbeClient(directDial, 2*time.Second)
	defer closeClient(base)

	var body trackingBody
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			resp, err := base.Transport.RoundTrip(req)
			if err != nil {
				return nil, err
			}
			body.ReadCloser = resp.Body
			resp.Body = &body
			return resp, nil
		}),
	}

	// Chunks 2 and 3 each wait ~250ms at 128 KiB/s, exceeding the 100ms idle timeout before chunk 3 can be read
	limiter := rate.NewLimiter(rate.Limit(128*bytesPerKiB), maxRateChunkBytes)
	speedKBps, _, ok, timedOut := downloadOnce(context.Background(), client, srv.URL, 2*time.Second, 100*time.Millisecond, bytesPerMiB, limiter)
	if !ok || timedOut || speedKBps <= 0 {
		t.Fatalf("downloadOnce() = (%d, %v, %v), want (>0, true, false)", speedKBps, ok, timedOut)
	}
	if !body.sawEOF.Load() || body.bytesRead.Load() != int64(len(payload)) {
		t.Fatalf("read %d/%d bytes (sawEOF=%v), expected complete transfer despite limiter wait", body.bytesRead.Load(), len(payload), body.sawEOF.Load())
	}
}

func TestRateLimitedReaderWaitExceedsDeadlineReturnsZeroBytes(t *testing.T) {
	limiter := rate.NewLimiter(rate.Limit(1), 16)
	if !limiter.AllowN(time.Now(), 16) {
		t.Fatal("failed to drain initial limiter burst")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	r := &rateLimitedReader{
		ctx:       ctx,
		body:      bytes.NewReader(bytes.Repeat([]byte("x"), 16)),
		limiter:   limiter,
		chunkSize: 16,
	}
	n, err := r.Read(make([]byte, 16))
	if n != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Read() = (%d, %v), want (0, context.DeadlineExceeded)", n, err)
	}
}

func TestStreamingStage1ToStage2AndPriorityOrder(t *testing.T) {
	t.Run("fast alive streams past slow dead stage 1", func(t *testing.T) {
		payload := bytes.Repeat([]byte("a"), 256*1024)
		var (
			fastLiveHits        atomic.Int64
			slowDeadEntered     atomic.Bool
			slowDeadFinished    atomic.Bool
			slowDeadStillActive atomic.Bool
			slowDeadReadyOnce   sync.Once
			slowDeadReady       = make(chan struct{})
			fastMediaOnce       sync.Once
			fastMediaDone       = make(chan struct{})
		)

		fastLiveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-slowDeadReady:
			case <-time.After(500 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			fastLiveHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer fastLiveSrv.Close()

		slowDeadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			slowDeadEntered.Store(true)
			slowDeadReadyOnce.Do(func() { close(slowDeadReady) })
			select {
			case <-fastMediaDone:
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
				return
			}
			slowDeadFinished.Store(true)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer slowDeadSrv.Close()

		speedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer speedSrv.Close()

		mediaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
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
		defer mediaSrv.Close()

		fastLiveAddr := fastLiveSrv.Listener.Addr().String()
		slowDeadAddr := slowDeadSrv.Listener.Addr().String()
		slowDeadDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == fastLiveAddr {
				return directDial(ctx, network, slowDeadAddr)
			}
			return directDial(ctx, network, addr)
		}

		opts := Options{
			Timeout:             2 * time.Second,
			DownloadTimeout:     4 * time.Second,
			LivenessConcurrency: 2,
			SpeedConcurrency:    1,
			MediaConcurrency:    1,
			MinSpeedKBps:        1,
			DownloadMB:          1,
			SpeedTestURL:        speedSrv.URL,
			Platforms:           map[string]bool{"openai": true},
			OnProgress: func(ev ProgressEvent) {
				if ev.MediaDone >= 1 {
					fastMediaOnce.Do(func() {
						slowDeadStillActive.Store(!slowDeadFinished.Load())
						close(fastMediaDone)
					})
				}
			},
		}
		ep := endpoints{
			livenessURLs:    []string{fastLiveSrv.URL},
			cfTraceURLs:     []string{mediaSrv.URL + "/trace"},
			geoIPURLs:       []string{mediaSrv.URL + "/geo"},
			openaiCookieURL: mediaSrv.URL + "/openai-cookie",
			openaiClientURL: mediaSrv.URL + "/openai-client",
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		results := run(ctx, []Candidate{
			{ID: "fast", ServerHost: "198.51.100.1", Dial: directDial},
			{ID: "slow-dead", ServerHost: "198.51.100.2", Dial: slowDeadDial},
		}, opts, ep)

		if !slowDeadEntered.Load() || !slowDeadStillActive.Load() {
			t.Fatalf("expected fast node to finish Stage 3 while slow-dead remained in Stage 1 (entered=%v stillActive=%v)", slowDeadEntered.Load(), slowDeadStillActive.Load())
		}
		if fastLiveHits.Load() != 1 {
			t.Fatalf("non-self liveness hits with speed enabled = %d, want 1 (skip reused GET)", fastLiveHits.Load())
		}
		if !results[0].Alive || results[0].OpenAI != "GPT⁺" || results[0].ReusedRTTMs != 0 {
			t.Fatalf("fast candidate unexpected result: %+v", results[0])
		}
		if results[1].Alive {
			t.Fatalf("slow-dead candidate unexpected result: %+v", results[1])
		}
	})

	t.Run("self and FromLastResult run before cold", func(t *testing.T) {
		liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer liveSrv.Close()

		var (
			mu    sync.Mutex
			order []string
		)
		trackDial := func(id string) DialFunc {
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				mu.Lock()
				order = append(order, id)
				mu.Unlock()
				return directDial(ctx, network, addr)
			}
		}

		ep := endpoints{livenessURLs: []string{liveSrv.URL}}
		opts := Options{
			Timeout:             time.Second,
			LivenessConcurrency: 1,
		}
		run(context.Background(), []Candidate{
			{ID: "cold1", ServerHost: "198.51.100.1", Dial: trackDial("cold1")},
			{ID: "cached", FromLastResult: true, ServerHost: "198.51.100.2", Dial: trackDial("cached")},
			{ID: "cold2", ServerHost: "198.51.100.3", Dial: trackDial("cold2")},
			{ID: "self", IsSelf: true, ServerHost: "127.0.0.1", Dial: trackDial("self")},
		}, opts, ep)

		if len(order) < 4 {
			t.Fatalf("observed %d liveness dials (%v), want >= 4", len(order), order)
		}
		var seen []string
		seenSet := make(map[string]bool)
		for _, id := range order {
			if !seenSet[id] {
				seenSet[id] = true
				seen = append(seen, id)
			}
		}
		want := []string{"cached", "self", "cold1", "cold2"}
		if len(seen) != len(want) {
			t.Fatalf("priority order = %v, want %v", seen, want)
		}
		for i := range want {
			if seen[i] != want[i] {
				t.Fatalf("priority order = %v, want %v", seen, want)
			}
		}
	})
}

func TestResolveConcurrencyAutoAndOverrides(t *testing.T) {
	tests := []struct {
		name         string
		total        int
		nonSelfTotal int
		opts         Options
		wantAlive    int
		wantSpeed    int
		wantMedia    int
		wantSubnet   int
	}{
		{
			name:         "zero total",
			total:        0,
			nonSelfTotal: 0,
			opts:         Options{Concurrent: 10, SpeedTestURL: "random"},
		},
		{
			name:         "auto default concurrent 10",
			total:        100,
			nonSelfTotal: 100,
			opts:         Options{Concurrent: 10, SpeedTestURL: "random"},
			wantAlive:    100,
			wantSpeed:    10,
			wantMedia:    37,
			wantSubnet:   5,
		},
		{
			name:         "auto concurrent 20 scales below ceilings",
			total:        500,
			nonSelfTotal: 500,
			opts:         Options{Concurrent: 20, SpeedTestURL: "random"},
			wantAlive:    170,
			wantSpeed:    16,
			wantMedia:    46,
			wantSubnet:   8,
		},
		{
			name:         "auto with TotalSpeedLimitMBps",
			total:        50,
			nonSelfTotal: 50,
			opts:         Options{Concurrent: 10, SpeedTestURL: "random", TotalSpeedLimitMBps: 2, MinSpeedKBps: 512},
			wantAlive:    50,
			wantSpeed:    4,
			wantMedia:    37,
			wantSubnet:   4,
		},
		{
			name:         "self only disables speed workers",
			total:        3,
			nonSelfTotal: 0,
			opts:         Options{Concurrent: 10, SpeedTestURL: "random"},
			wantAlive:    3,
			wantSpeed:    0,
			wantMedia:    3,
			wantSubnet:   4,
		},
		{
			name:         "explicit overrides",
			total:        20,
			nonSelfTotal: 10,
			opts: Options{
				Concurrent:          10,
				LivenessConcurrency: 12,
				SpeedConcurrency:    3,
				MediaConcurrency:    8,
				SubnetConcurrency:   2,
				SpeedTestURL:        "random",
			},
			wantAlive:  12,
			wantSpeed:  3,
			wantMedia:  8,
			wantSubnet: 2,
		},
		{
			name:         "explicit overrides clamped to counts",
			total:        5,
			nonSelfTotal: 3,
			opts: Options{
				LivenessConcurrency: 99,
				SpeedConcurrency:    99,
				MediaConcurrency:    99,
				SubnetConcurrency:   2,
				SpeedTestURL:        "random",
			},
			wantAlive:  5,
			wantSpeed:  3,
			wantMedia:  5,
			wantSubnet: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			alive, speed, media, subnet := ResolveConcurrency(tc.total, tc.nonSelfTotal, tc.opts)
			if alive != tc.wantAlive || speed != tc.wantSpeed || media != tc.wantMedia || subnet != tc.wantSubnet {
				t.Fatalf("ResolveConcurrency() = (%d, %d, %d, %d), want (%d, %d, %d, %d)", alive, speed, media, subnet, tc.wantAlive, tc.wantSpeed, tc.wantMedia, tc.wantSubnet)
			}
		})
	}

	t.Run("auto scales monotonically with concurrent", func(t *testing.T) {
		var prevAlive, prevSpeed, prevMedia, prevSubnet int
		for i, conc := range []int{4, 10, 50, 100} {
			alive, speed, media, subnet := ResolveConcurrency(500, 500, Options{Concurrent: conc, SpeedTestURL: "random"})
			if i > 0 && (alive <= prevAlive || speed <= prevSpeed || media <= prevMedia || subnet <= prevSubnet) {
				t.Fatalf("concurrent=%d got (%d, %d, %d, %d), want strictly greater than (%d, %d, %d, %d)", conc, alive, speed, media, subnet, prevAlive, prevSpeed, prevMedia, prevSubnet)
			}
			prevAlive, prevSpeed, prevMedia, prevSubnet = alive, speed, media, subnet
		}
	})
}

func TestNetGuardShrinkGrowAndStarvationRecheck(t *testing.T) {
	t.Run("health probe shrinks on 3 failures and grows on 2 successes", func(t *testing.T) {
		ng := newNetGuard(100, 100, 40, 10, 40, nil)
		ng.recordHealth(false)
		ng.recordHealth(false)
		if ng.degraded.Load() || ng.gateAlive.limit() != 40 || ng.gateSpeed.limit() != 10 || ng.gateMedia.limit() != 96 {
			t.Fatalf("changed early after 2 failures: degraded=%v alive=%d speed=%d media=%d", ng.degraded.Load(), ng.gateAlive.limit(), ng.gateSpeed.limit(), ng.gateMedia.limit())
		}
		ng.recordHealth(false)
		if !ng.degraded.Load() || ng.gateAlive.limit() != 30 || ng.gateSpeed.limit() != 8 || ng.gateMedia.limit() != 72 {
			t.Fatalf("unexpected degraded shrink: degraded=%v alive=%d speed=%d media=%d", ng.degraded.Load(), ng.gateAlive.limit(), ng.gateSpeed.limit(), ng.gateMedia.limit())
		}
		ng.recordHealth(true)
		if !ng.degraded.Load() || ng.gateAlive.limit() != 30 {
			t.Fatalf("recovered early after 1 success: degraded=%v alive=%d", ng.degraded.Load(), ng.gateAlive.limit())
		}
		ng.recordHealth(true)
		if ng.degraded.Load() || ng.gateAlive.limit() != 36 || ng.gateSpeed.limit() != 9 || ng.gateMedia.limit() != 86 {
			t.Fatalf("unexpected recovery grow: degraded=%v alive=%d speed=%d media=%d", ng.degraded.Load(), ng.gateAlive.limit(), ng.gateSpeed.limit(), ng.gateMedia.limit())
		}
	})

	t.Run("starvation feedback shrinks speed gate, retries once, and grows on passes", func(t *testing.T) {
		ng := newNetGuard(16, 16, 16, 4, 16, nil)
		if ng.recordSpeedOutcome(false, 0) {
			t.Fatal("zero-byte failure should not trigger retry")
		}
		for range 2 {
			if ng.recordSpeedOutcome(false, 1024) {
				t.Fatal("should not shrink before 3 consecutive starved failures")
			}
		}
		if ng.gateSpeed.limit() != 4 {
			t.Fatalf("speed gate limit = %d, want 4", ng.gateSpeed.limit())
		}
		if !ng.recordSpeedOutcome(false, 1024) || ng.gateSpeed.limit() != 3 {
			t.Fatalf("3rd starved failure should shrink to 3 and request retry (got limit=%d)", ng.gateSpeed.limit())
		}
		for range 2 {
			_ = ng.recordSpeedOutcome(false, 1024)
		}
		if !ng.recordSpeedOutcome(false, 1024) || ng.gateSpeed.limit() != 2 {
			t.Fatalf("6th starved failure should shrink to floor 2 and request retry (got limit=%d)", ng.gateSpeed.limit())
		}
		for range 3 {
			if ng.recordSpeedOutcome(false, 1024) {
				t.Fatal("should not request retry once speed gate is at floor")
			}
		}
		for range 3 {
			ng.recordSpeedOutcome(true, 1024)
		}
		if ng.gateSpeed.limit() != 3 {
			t.Fatalf("3 passes should grow speed gate to 3, got %d", ng.gateSpeed.limit())
		}
		for range 3 {
			ng.recordSpeedOutcome(true, 1024)
		}
		if ng.gateSpeed.limit() != 4 {
			t.Fatalf("6 passes should grow speed gate back to 4, got %d", ng.gateSpeed.limit())
		}
	})

	t.Run("background probe auto-disables when initial probe fails", func(t *testing.T) {
		var calls atomic.Int64
		called := make(chan struct{})
		ng := newNetGuard(10, 10, 10, 4, 10, func(context.Context) bool {
			if calls.Add(1) == 1 {
				close(called)
			}
			return false
		})
		ng.probeInterval = 10 * time.Millisecond
		stop := ng.start(context.Background())
		<-called
		time.Sleep(40 * time.Millisecond)
		stop()
		if got := calls.Load(); got != 1 {
			t.Fatalf("health probe calls = %d, want 1 after initial failure", got)
		}
	})

	t.Run("adaptiveGate preserves FIFO across context cancellation", func(t *testing.T) {
		g := newAdaptiveGate(1, 1)
		release1, err := g.acquire(context.Background())
		if err != nil {
			t.Fatalf("acquire 1 failed: %v", err)
		}

		ctxA, cancelA := context.WithCancel(context.Background())
		doneA := make(chan error, 1)
		go func() {
			_, errA := g.acquire(ctxA)
			doneA <- errA
		}()

		doneB := make(chan error, 1)
		go func() {
			releaseB, errB := g.acquire(context.Background())
			if errB == nil {
				releaseB()
			}
			doneB <- errB
		}()

		time.Sleep(15 * time.Millisecond)
		cancelA()
		if errA := <-doneA; !errors.Is(errA, context.Canceled) {
			t.Fatalf("waiter A err = %v, want context.Canceled", errA)
		}
		release1()
		select {
		case errB := <-doneB:
			if errB != nil {
				t.Fatalf("waiter B err = %v, want nil", errB)
			}
		case <-time.After(time.Second):
			t.Fatal("waiter B deadlocked after waiter A canceled")
		}
	})
}

func waitForGateWaiters(t *testing.T, gate *adaptiveGate, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for gate.waiterCount() != want {
		if time.Now().After(deadline) {
			t.Fatalf("gate waiters = %d, want %d within 1s", gate.waiterCount(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDoGETWithTimeoutWaitsOnGateBeforeStartingTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	client := newProbeClient(directDial, time.Second)
	defer closeClient(client)

	gate := newAdaptiveGate(1, 1)
	release, err := gate.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire gate failed: %v", err)
	}

	type outcome struct {
		status int
		body   string
		err    error
	}
	resCh := make(chan outcome, 1)
	ctx, cancel := context.WithCancel(withRequestGate(context.Background(), gate))
	defer cancel()
	go func() {
		status, _, body, reqErr := doGETWithTimeout(ctx, client, 80*time.Millisecond, srv.URL, nil, defaultBodyLimit)
		resCh <- outcome{status: status, body: string(body), err: reqErr}
	}()

	waitForGateWaiters(t, gate, 1)
	// Hold the gate past the 80ms per-request timeout so queue time exceeds timeout
	time.Sleep(150 * time.Millisecond)
	release()

	select {
	case res := <-resCh:
		if res.err != nil || res.status != http.StatusOK || res.body != "ok" {
			t.Fatalf("doGETWithTimeout() = (%d, %q, %v), want (200, \"ok\", nil)", res.status, res.body, res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("doGETWithTimeout did not finish after gate release")
	}
}

func TestFetchGeoIPFallbackSurvivesGateWait(t *testing.T) {
	var firstHits, secondHits atomic.Int64
	firstSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer firstSrv.Close()

	secondSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits.Add(1)
		_, _ = w.Write([]byte(`{"ip":"203.0.113.42","country_code":"JP","asn_organization":"Example ISP"}`))
	}))
	defer secondSrv.Close()

	client := newProbeClient(directDial, time.Second)
	defer closeClient(client)

	gate := newAdaptiveGate(1, 1)
	release, err := gate.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire gate failed: %v", err)
	}

	type outcome struct {
		res  geoResult
		isCF bool
		ok   bool
	}
	resCh := make(chan outcome, 1)
	ctx, cancel := context.WithCancel(withRequestGate(context.Background(), gate))
	defer cancel()
	go func() {
		res, isCF, ok := fetchGeoIP(ctx, client, 500*time.Millisecond, []string{firstSrv.URL, secondSrv.URL})
		resCh <- outcome{res: res, isCF: isCF, ok: ok}
	}()

	waitForGateWaiters(t, gate, 1)
	time.Sleep(geoFallbackBuffer + 50*time.Millisecond)
	release()

	select {
	case got := <-resCh:
		if !got.ok || got.isCF || got.res.exitIP != "203.0.113.42" || got.res.exitCountry != "JP" {
			t.Fatalf("fetchGeoIP() = (%+v, isCF=%v, ok=%v), want JP non-CF 203.0.113.42", got.res, got.isCF, got.ok)
		}
		if firstHits.Load() != 1 || secondHits.Load() != 1 {
			t.Fatalf("hits = (%d, %d), want (1, 1)", firstHits.Load(), secondHits.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fetchGeoIP did not finish after gate release")
	}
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

	var ytHits atomic.Int64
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
				ytHits.Add(1)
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
	if ytHits.Load() != 1 {
		t.Fatalf("youtube.com/red hits = %d, want 1", ytHits.Load())
	}
	if !got.Alive || got.ExitIP != "203.0.113.9" || got.ExitCountry != "US" || got.CFStatus != state.CFStatusNonCF || got.CFCountry != "US" || got.IPRiskPercent != -1 ||
		got.OpenAI != "GPT⁺" || got.Claude != "CL" || got.Gemini != "GM" || got.GeminiRegion != "US" || !got.Copilot ||
		got.YouTube != "YT" || got.YouTubeRegion != "JP" || got.Netflix != "NF" || !got.Disney || got.TikTokRegion != "US" || !got.SSE {
		t.Fatalf("unexpected parallel stage 3 result: %+v", got)
	}
}
