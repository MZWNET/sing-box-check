package ingest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mzwing/sing-box-check/internal/state"
)

func TestNormalizeToClashYAML(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"vmess-node","add":"198.51.100.1","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"cdn.example.com"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	ssCreds := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret"))
	uriList := strings.Join([]string{
		"vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443?security=reality&pbk=pub&sid=ab12&sni=example.com&type=tcp#vl-node",
		vmessURI,
		"ss://" + ssCreds + "@198.51.100.3:8388#ss-node",
		"trojan://pass123@198.51.100.4:443?sni=trojan.example.com#tr-node",
		"hysteria2://hy2pass@198.51.100.5:443?sni=hy2.example.com&obfs=salamander&obfs-password=op#hy2-node",
		"tuic://33333333-3333-3333-3333-333333333333:tpass@198.51.100.6:443?sni=tuic.example.com&congestion_control=bbr#tuic-node",
		"anytls://apass@198.51.100.7:443?sni=any.example.com#any-node",
		"socks5://u:p@198.51.100.8:1080#s5-node",
		"https://u:p@198.51.100.9:443#http-node",
	}, "\n")

	tests := []struct {
		name      string
		payload   []byte
		wantCount int
		wantErr   bool
	}{
		{
			name:      "clash yaml passthrough",
			payload:   []byte("proxies:\n  - name: a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n    cipher: aes-128-gcm\n    password: p\n"),
			wantCount: 1,
		},
		{
			name:      "clash json passthrough",
			payload:   []byte(`{"proxies":[{"name":"a","type":"http","server":"1.1.1.1","port":8080}]}`),
			wantCount: 1,
		},
		{
			name:      "raw uri list",
			payload:   []byte(uriList),
			wantCount: 9,
		},
		{
			name:      "base64 encoded uri list",
			payload:   []byte(base64.StdEncoding.EncodeToString([]byte(uriList))),
			wantCount: 9,
		},
		{
			name:    "empty payload rejected",
			payload: []byte("   \n"),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := normalizeToClashYAML(tc.payload)
			if (err != nil) != tc.wantErr {
				t.Fatalf("normalizeToClashYAML() err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			var doc struct {
				Proxies []map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal(out, &doc); err != nil {
				t.Fatalf("unmarshal normalized yaml: %v", err)
			}
			if len(doc.Proxies) != tc.wantCount {
				t.Fatalf("got %d proxies, want %d", len(doc.Proxies), tc.wantCount)
			}
		})
	}
}

func TestSplitEntryCountry(t *testing.T) {
	tests := []struct {
		in      string
		wantTag string
		wantCC  string
	}{
		{"HK_1|IN-JP", "HK_1", "JP"},
		{"HK_1|IN-jp|IN-US", "HK_1", "US"},
		{"HK_1|IN-JP|IN-JP", "HK_1", "JP"},
		{"plain", "plain", ""},
		{"node|IN-12", "node|IN-12", ""},
		{"|IN-JP", "|IN-JP", ""},
	}
	for _, tc := range tests {
		tag, cc := splitEntryCountry(tc.in)
		if tag != tc.wantTag || cc != tc.wantCC {
			t.Errorf("splitEntryCountry(%q) = (%q, %q), want (%q, %q)", tc.in, tag, cc, tc.wantTag, tc.wantCC)
		}
	}
}

func TestParseConvertedDocSeparatesDetour(t *testing.T) {
	doc := `{
		"outbounds": [
			{"type": "selector", "tag": "proxy", "outbounds": ["urltest-proxy", "node-a|IN-JP", "direct", "block"]},
			{"type": "urltest", "tag": "urltest-proxy", "outbounds": ["node-a|IN-JP"]},
			{"type": "shadowsocks", "tag": "node-a|IN-JP", "server": "203.0.113.1", "server_port": 443, "detour": "stls-a"},
			{"type": "shadowtls", "tag": "stls-a", "server": "203.0.113.1", "server_port": 443},
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"}
		]
	}`
	cands, aux, err := parseConvertedDoc([]byte(doc), state.OriginSubscription, false)
	if err != nil {
		t.Fatalf("parseConvertedDoc() error: %v", err)
	}
	if len(cands) != 1 {
		t.Fatalf("got %d candidates, want 1", len(cands))
	}
	if cands[0].BaseTag != "node-a" || cands[0].EntryCountry != "JP" || cands[0].DetourTag != "stls-a" {
		t.Errorf("unexpected candidate: %+v", cands[0])
	}
	if len(aux) != 1 {
		t.Fatalf("got %d aux outbounds, want 1", len(aux))
	}
}

func TestDedupePriorityAndTagUniqueness(t *testing.T) {
	items := []rankedCandidate{
		{
			rank: rankCachedSub,
			candidate: Candidate{
				Origin:    state.OriginSubscription,
				Kind:      state.KindOutbound,
				BaseTag:   "shared",
				DetourTag: "old-detour",
				RawJSON:   json.RawMessage(`{"tag":"shared","type":"vless","server":"1.1.1.1","server_port":443,"uuid":"u1"}`),
			},
		},
		{
			rank: rankFreshSub,
			candidate: Candidate{
				Origin:    state.OriginSubscription,
				Kind:      state.KindOutbound,
				BaseTag:   "shared-fresh",
				DetourTag: "fresh-detour",
				RawJSON:   json.RawMessage(`{"tag":"shared-fresh","type":"vless","server":"1.1.1.1","server_port":443,"uuid":"u1"}`),
			},
		},
		{
			rank: rankSelfClash,
			candidate: Candidate{
				Origin:  state.OriginSelfClash,
				Kind:    state.KindOutbound,
				BaseTag: "dup-name",
				RawJSON: json.RawMessage(`{"tag":"dup-name","type":"trojan","server":"2.2.2.2","server_port":443,"password":"p2"}`),
				IsSelf:  true,
			},
		},
		{
			rank: rankSelfSingBox,
			candidate: Candidate{
				Origin:  state.OriginSelfSingBox,
				Kind:    state.KindOutbound,
				BaseTag: "dup-name",
				RawJSON: json.RawMessage(`{"tag":"dup-name","type":"naive","server":"3.3.3.3","server_port":443,"password":"p3"}`),
				IsSelf:  true,
			},
		},
	}
	detours := []json.RawMessage{
		json.RawMessage(`{"tag":"old-detour","type":"shadowtls"}`),
		json.RawMessage(`{"tag":"fresh-detour","type":"shadowtls"}`),
	}

	got, keptDetours, err := dedupeAndPrune(items, detours)
	if err != nil {
		t.Fatalf("dedupeAndPrune() error: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d candidates, want 3", len(got))
	}
	if got[0].BaseTag != "shared-fresh" {
		t.Errorf("expected fresh subscription to beat cached, got %q", got[0].BaseTag)
	}
	if got[2].BaseTag != "dup-name" || got[1].BaseTag != "dup-name_2" {
		t.Errorf("expected self-singbox to keep exact tag, got self-clash=%q self-singbox=%q", got[1].BaseTag, got[2].BaseTag)
	}
	if len(keptDetours) != 1 || !strings.Contains(string(keptDetours[0]), `"fresh-detour"`) {
		t.Errorf("unexpected pruned detours: %v", keptDetours)
	}
}

func TestFetchSubscriptionRetriesAndPartialFailure(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != subUserAgent {
			t.Errorf("User-Agent = %q, want %q", r.Header.Get("User-Agent"), subUserAgent)
		}
		if attempts.Add(1) == 1 {
			http.Error(w, "temporary", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("proxies: []\n"))
	}))
	defer srv.Close()

	client := newDirectClient(2 * time.Second)
	body, err := fetchSubscription(context.Background(), client, srv.URL, 1)
	if err != nil {
		t.Fatalf("fetchSubscription() error: %v", err)
	}
	if string(body) != "proxies: []\n" || attempts.Load() != 2 {
		t.Errorf("unexpected body=%q attempts=%d", string(body), attempts.Load())
	}

	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer deadSrv.Close()

	sbPath := filepath.Join(t.TempDir(), "self.json")
	if err := os.WriteFile(sbPath, []byte(`{"outbounds":[{"tag":"azure-naive","type":"naive","server":"198.51.100.10","server_port":443}]}`), 0o600); err != nil {
		t.Fatalf("write self.json: %v", err)
	}
	res, err := Run(context.Background(), Options{
		SubURLs:          []string{deadSrv.URL + "/sub?token=supersecret"},
		SelfSingBoxPaths: []string{sbPath},
		SubFetchTimeout:  2 * time.Second,
		SubFetchRetries:  0,
	})
	if err != nil {
		t.Fatalf("Run() should not abort on single sub failure: %v", err)
	}
	if len(res.Warnings) != 1 {
		t.Fatalf("got %d warnings, want 1", len(res.Warnings))
	}
	if strings.Contains(res.Warnings[0], "supersecret") {
		t.Errorf("warning leaked secret token: %q", res.Warnings[0])
	}
	if len(res.Candidates) != 1 || res.Candidates[0].BaseTag != "azure-naive" {
		t.Errorf("unexpected candidates: %+v", res.Candidates)
	}
}

func TestCheckRedirectRejectsDowngradeAndScheme(t *testing.T) {
	client := newDirectClient(time.Second)
	httpsReq, err := http.NewRequest(http.MethodGet, "https://sub.example.com/list", nil)
	if err != nil {
		t.Fatalf("new https request: %v", err)
	}
	httpReq, err := http.NewRequest(http.MethodGet, "http://sub.example.com/list", nil)
	if err != nil {
		t.Fatalf("new http request: %v", err)
	}
	fileReq, err := http.NewRequest(http.MethodGet, "file:///etc/passwd", nil)
	if err != nil {
		t.Fatalf("new file request: %v", err)
	}
	if err := client.CheckRedirect(httpReq, []*http.Request{httpsReq}); err == nil {
		t.Fatal("expected HTTPS -> HTTP downgrade redirect to be rejected")
	}
	if err := client.CheckRedirect(fileReq, []*http.Request{httpReq}); err == nil {
		t.Fatal("expected non-HTTP redirect scheme to be rejected")
	}
}

func TestDedupePreservesDetourTargetTag(t *testing.T) {
	items := []rankedCandidate{
		{
			rank: rankSelfClash,
			candidate: Candidate{
				Origin:  state.OriginSelfClash,
				Kind:    state.KindOutbound,
				BaseTag: "relay",
				RawJSON: json.RawMessage(`{"tag":"relay","type":"vless","server":"2.2.2.2","server_port":443,"uuid":"u2"}`),
				IsSelf:  true,
			},
		},
		{
			rank: rankSelfSingBox,
			candidate: Candidate{
				Origin:  state.OriginSelfSingBox,
				Kind:    state.KindOutbound,
				BaseTag: "relay",
				RawJSON: json.RawMessage(`{"tag":"relay","type":"naive","server":"3.3.3.3","server_port":443,"password":"p3"}`),
				IsSelf:  true,
			},
		},
		{
			rank: rankSelfClash,
			candidate: Candidate{
				Origin:    state.OriginSelfClash,
				Kind:      state.KindOutbound,
				BaseTag:   "exit",
				DetourTag: "relay",
				RawJSON:   json.RawMessage(`{"tag":"exit","type":"ss","server":"4.4.4.4","server_port":443,"detour":"relay"}`),
				IsSelf:    true,
			},
		},
	}
	got, _, err := dedupeAndPrune(items, nil)
	if err != nil {
		t.Fatalf("dedupeAndPrune() error: %v", err)
	}
	if got[1].BaseTag != "relay" || got[0].BaseTag != "relay_2" {
		t.Fatalf("expected detour target self-singbox relay to keep exact tag, got clash=%q singbox=%q", got[0].BaseTag, got[1].BaseTag)
	}
}

func TestRunPreviousStateRawDetourFallback(t *testing.T) {
	prev := &state.File{
		Nodes: []state.EvaluatedNode{
			{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "cached-exit",
				RawJSON: json.RawMessage(`{"tag":"cached-exit","type":"shadowsocks","server":"198.51.100.5","server_port":443,"detour":"stls-cached"}`),
			},
		},
		DetourOutbounds: []json.RawMessage{
			json.RawMessage(`{"tag":"stls-cached","type":"shadowtls","server":"198.51.100.5","server_port":443}`),
			json.RawMessage(`{"tag":"unused","type":"shadowsocks"}`),
		},
	}
	res, err := Run(context.Background(), Options{PreviousState: prev})
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if len(res.Candidates) != 1 || res.Candidates[0].DetourTag != "stls-cached" {
		t.Fatalf("unexpected candidates: %+v", res.Candidates)
	}
	if len(res.DetourOutbounds) != 1 || !strings.Contains(string(res.DetourOutbounds[0]), `"stls-cached"`) {
		t.Fatalf("unexpected detour outbounds: %s", res.DetourOutbounds)
	}
}
