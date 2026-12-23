package ingest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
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

	layer1 := base64.StdEncoding.EncodeToString([]byte(uriList))
	layer2 := "data:text/plain;charset=utf-8;base64," + base64.RawURLEncoding.EncodeToString([]byte("\xef\xbb\xbf"+layer1))
	layer3 := "\xef\xbb\xbf" + base64.StdEncoding.EncodeToString([]byte(layer2))

	sip008Obj := `{"version":1,"servers":[{"server":"198.51.100.20","server_port":8388,"method":"chacha20-ietf-poly1305","password":"pw","remarks":"sip1","plugin":"simple-obfs","plugin_opts":"obfs=http;obfs-host=a.test"}]}`
	sip008Arr := `[{"server":"198.51.100.21","server_port":8389,"method":"aes-256-gcm","password":"pw2","remarks":"sip2"}]`
	uriJSONArr := `["vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443?pbk=pub&sni=example.com#v1","https://example.com/not-a-proxy","socks5h://u:p@198.51.100.8:1080/#s5h"]`
	rootYAMLArray := "- name: a\n  type: ss\n  server: 1.1.1.1\n  port: 443\n  cipher: aes-128-gcm\n  password: p\n"
	rootJSONArray := `[{"name":"b","type":"trojan","server":"1.1.1.2","port":443,"password":"p"}]`
	xrayJSON := `{
		"outbounds": [
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{
				"tag": "xray-vl",
				"protocol": "vless",
				"settings": {"vnext": [{"address": "198.51.100.30", "port": 443, "users": [{"id": "44444444-4444-4444-4444-444444444444", "flow": "xtls-rprx-vision"}]}]},
				"streamSettings": {
					"network": "ws",
					"security": "reality",
					"realitySettings": {"serverName": "r.example.com", "fingerprint": "chrome", "publicKey": "pubk", "shortId": "ab", "spiderX": "/spx"},
					"wsSettings": {"path": "/ws", "headers": {"host": "ws.example.com"}}
				}
			},
			{
				"tag": "xray-ss",
				"protocol": "shadowsocks",
				"settings": {"servers": [{"address": "198.51.100.31", "port": 8388, "method": "aes-128-gcm", "password": "pw"}]}
			}
		]
	}`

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
			name:      "clash yaml explicit empty",
			payload:   []byte("proxies: []\n"),
			wantCount: 0,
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
			payload:   []byte(layer1),
			wantCount: 9,
		},
		{
			name:      "multi-layer base64 with bom and data uri",
			payload:   []byte(layer3),
			wantCount: 9,
		},
		{
			name:      "sip008 object",
			payload:   []byte(sip008Obj),
			wantCount: 1,
		},
		{
			name:      "sip008 array",
			payload:   []byte(sip008Arr),
			wantCount: 1,
		},
		{
			name:      "json string array of uris",
			payload:   []byte(uriJSONArr),
			wantCount: 2,
		},
		{
			name:      "root yaml proxy array",
			payload:   []byte(rootYAMLArray),
			wantCount: 1,
		},
		{
			name:      "root json proxy array",
			payload:   []byte(rootJSONArray),
			wantCount: 1,
		},
		{
			name:      "xray outbounds json",
			payload:   []byte(xrayJSON),
			wantCount: 2,
		},
		{
			name:    "html landing page rejected",
			payload: []byte(`<!DOCTYPE html><html><body>Visit https://example.com/page</body></html>`),
			wantErr: true,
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
			for i, proxy := range doc.Proxies {
				if _, ok := proxy["port"].(int); !ok {
					t.Fatalf("proxy[%d] port = %#v (%T), want int", i, proxy["port"], proxy["port"])
				}
			}
		})
	}
}

func TestParseShareURIHardening(t *testing.T) {
	t.Run("fragment split preserves unescaped percent and spaces", func(t *testing.T) {
		p, err := parseShareURI("vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443?pbk=pubk&spx=%2Fspx&headerType=http&path=/p&host=h.example.com&fp=chrome&alpn=h2,http/1.1&allowInsecure=1#HK 100% | fast")
		if err != nil {
			t.Fatalf("parseShareURI(vless) error: %v", err)
		}
		if p["name"] != "HK 100% | fast" || p["tls"] != true || p["skip-cert-verify"] != true || p["network"] != "http" {
			t.Fatalf("unexpected vless proxy: %+v", p)
		}
		reality, ok := p["reality-opts"].(map[string]any)
		if !ok || reality["public-key"] != "pubk" || reality["spider-x"] != "/spx" {
			t.Fatalf("unexpected reality-opts: %+v", p["reality-opts"])
		}
		httpOpts, ok := p["http-opts"].(map[string]any)
		if !ok {
			t.Fatalf("missing http-opts: %+v", p)
		}
		if !reflect.DeepEqual(httpOpts["path"], []string{"/p"}) {
			t.Fatalf("unexpected http-opts path: %+v", httpOpts["path"])
		}
	})

	t.Run("url style vmess", func(t *testing.T) {
		p, err := parseShareURI("vmess://11111111-1111-1111-1111-111111111111@198.51.100.5:443?security=tls&sni=vm.example.com&type=ws&path=/ws&host=cdn.example.com&aid=2&scy=aes-128-gcm#vm url 50%")
		if err != nil {
			t.Fatalf("parseShareURI(vmess url) error: %v", err)
		}
		if p["type"] != "vmess" || p["name"] != "vm url 50%" || p["cipher"] != "aes-128-gcm" || p["alterId"] != 2 || p["tls"] != true || p["network"] != "ws" {
			t.Fatalf("unexpected vmess url proxy: %+v", p)
		}
	})

	t.Run("hysteria2 mport and pinSHA256", func(t *testing.T) {
		p, err := parseShareURI("hy2://pass@198.51.100.6:443?mport=2000-3000&pinSHA256=AA:BB:CC&allowInsecure=1&obfs=salamander&obfs-password=op&up=50&down=100#hy2")
		if err != nil {
			t.Fatalf("parseShareURI(hy2) error: %v", err)
		}
		if p["ports"] != "2000-3000" || p["fingerprint"] != "AA:BB:CC" || p["skip-cert-verify"] != true || p["up"] != "50" || p["down"] != "100" {
			t.Fatalf("unexpected hy2 proxy: %+v", p)
		}
	})

	t.Run("hysteria v1", func(t *testing.T) {
		p, err := parseShareURI("hysteria://198.51.100.7:443?protocol=udp&auth=secret&peer=hy.example.com&insecure=1&upmbps=40&downmbps=80&obfs=xplus&obfsParam=ob#hy1")
		if err != nil {
			t.Fatalf("parseShareURI(hysteria) error: %v", err)
		}
		if p["type"] != "hysteria" || p["auth-str"] != "secret" || p["sni"] != "hy.example.com" || p["up"] != "40 Mbps" || p["down"] != "80 Mbps" || p["obfs"] != "ob" {
			t.Fatalf("unexpected hysteria proxy: %+v", p)
		}
	})

	t.Run("tuic omits invalid enums", func(t *testing.T) {
		p, err := parseShareURI("tuic://33333333-3333-3333-3333-333333333333:pw@198.51.100.8:443?congestion_control=reno&udp_relay_mode=bogus#tuic")
		if err != nil {
			t.Fatalf("parseShareURI(tuic) error: %v", err)
		}
		if _, exists := p["congestion-controller"]; exists {
			t.Fatalf("invalid congestion-controller should be omitted: %+v", p)
		}
		if _, exists := p["udp-relay-mode"]; exists {
			t.Fatalf("invalid udp-relay-mode should be omitted: %+v", p)
		}
	})

	t.Run("wireguard uri", func(t *testing.T) {
		p, err := parseShareURI("wireguard://privKey%3D@198.51.100.9:51820?publickey=pub+Key=&address=172.16.0.2/32,fd01::2/128&mtu=1280&reserved=1,2,3&presharedkey=psk%3D#wg1")
		if err != nil {
			t.Fatalf("parseShareURI(wireguard) error: %v", err)
		}
		if p["type"] != "wireguard" || p["private-key"] != "privKey=" || p["public-key"] != "pub+Key=" || p["ip"] != "172.16.0.2/32" || p["ipv6"] != "fd01::2/128" || p["mtu"] != 1280 {
			t.Fatalf("unexpected wireguard proxy: %+v", p)
		}
		if !reflect.DeepEqual(p["reserved"], []int{1, 2, 3}) {
			t.Fatalf("unexpected reserved: %+v", p["reserved"])
		}
	})

	t.Run("socks5h and strict port/path checks", func(t *testing.T) {
		if p, err := parseShareURI("socks5h://u:p@198.51.100.10:1080/#s5h"); err != nil || p["type"] != "socks5" {
			t.Fatalf("expected valid socks5h, got p=%+v err=%v", p, err)
		}
		for _, bad := range []string{
			"https://example.com/page",
			"https://example.com:443/page",
			"http://example.com",
			"socks5://198.51.100.10/sub",
			"socks5h://198.51.100.10:1080/sub",
		} {
			if _, err := parseShareURI(bad); err == nil {
				t.Errorf("parseShareURI(%q) expected error", bad)
			}
		}
	})
}

func TestFallbackRegexExtraction(t *testing.T) {
	mixed := `<html><body>
		<a href="https://example.com/page">Docs</a>
		<a href="wss://example.com/ws">Socket</a>
		<a href="vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443?security=tls&amp;sni=a.example.com#embedded-vl">Node 1</a>
		<p>Also try socks5h://u:p@198.51.100.3:1080,</p>
	</body></html>`
	parsed, err := parseSubscriptionPayload([]byte(mixed))
	if err != nil {
		t.Fatalf("parseSubscriptionPayload() error: %v", err)
	}
	if len(parsed.clashProxies) != 2 {
		t.Fatalf("got %d proxies, want 2: %+v", len(parsed.clashProxies), parsed.clashProxies)
	}
	first, _ := parsed.clashProxies[0].(map[string]any)
	second, _ := parsed.clashProxies[1].(map[string]any)
	if first["type"] != "vless" || first["servername"] != "a.example.com" || second["type"] != "socks5" {
		t.Fatalf("unexpected extracted proxies: %+v", parsed.clashProxies)
	}
}

func TestNativeSingBoxSubscriptionAndGeoStubs(t *testing.T) {
	payload := `{
		"outbounds": [
			{"type": "selector", "tag": "proxy", "outbounds": ["exit-ss"]},
			{"type": "urltest", "tag": "auto", "outbounds": ["exit-ss"]},
			{"type": "balancer", "tag": "bal", "outbounds": ["exit-ss"]},
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"},
			{"type": "dns", "tag": "dns-out"},
			{"type": "shadowtls", "tag": "stls-1", "server": "203.0.113.10", "server_port": 443},
			{"type": "shadowsocks", "tag": "exit-ss", "server": "203.0.113.10", "server_port": 443, "detour": "stls-1"}
		],
		"endpoints": [
			{"type": "wireguard", "tag": "wg-ep", "address": ["172.16.0.2/32"]}
		]
	}`

	parsed, err := parseSubscriptionPayload([]byte(payload))
	if err != nil {
		t.Fatalf("parseSubscriptionPayload() error: %v", err)
	}
	if parsed.singBoxDoc == nil {
		t.Fatal("expected singBoxDoc to be populated")
	}

	cands, aux, err := extractSingBoxEntries([]labeledSingBoxDoc{{label: "sub-urls[0]", doc: *parsed.singBoxDoc}}, state.OriginSubscription, false, false)
	if err != nil {
		t.Fatalf("extractSingBoxEntries() error: %v", err)
	}
	if len(cands) != 2 || cands[0].BaseTag != "exit-ss" || cands[1].BaseTag != "wg-ep" || cands[1].Kind != state.KindEndpoint {
		t.Fatalf("unexpected candidates: %+v", cands)
	}
	if cands[0].IsSelf || cands[0].Origin != state.OriginSubscription {
		t.Fatalf("unexpected candidate origin/self flags: %+v", cands[0])
	}
	if len(aux) != 1 || !strings.Contains(string(aux[0]), `"stls-1"`) {
		t.Fatalf("expected referenced shadowtls in aux, got: %s", aux)
	}

	stubs := buildGeoStubs(append(append([]Candidate{}, cands...), Candidate{BaseTag: "dup", ServerHost: "203.0.113.10"}))
	if len(stubs) != 1 {
		t.Fatalf("expected 1 deduplicated geo stub, got %d: %+v", len(stubs), stubs)
	}
	stub, _ := stubs[0].(map[string]any)
	if stub["name"] != geoStubPrefix+"203.0.113.10" || stub["type"] != "socks5" || stub["server"] != "203.0.113.10" || stub["port"] != 1080 {
		t.Fatalf("unexpected stub: %+v", stub)
	}

	filtered, geoByHost := extractGeoStubResults([]Candidate{
		{BaseTag: "real-node", EntryCountry: "US"},
		{BaseTag: geoStubPrefix + "203.0.113.10", EntryCountry: "JP"},
		{BaseTag: geoStubPrefix + "unresolved.example"},
	})
	if len(filtered) != 1 || filtered[0].BaseTag != "real-node" {
		t.Fatalf("expected all geo stubs filtered out, got %+v", filtered)
	}
	applyEntryCountries(cands, geoByHost)
	if cands[0].EntryCountry != "JP" || cands[1].EntryCountry != "" {
		t.Fatalf("unexpected entry countries after apply: %+v", cands)
	}

	emptyParsed, err := parseSubscriptionPayload([]byte(`{"outbounds":[]}`))
	if err != nil || !emptyParsed.explicitEmpty {
		t.Fatalf("expected explicitEmpty for empty outbounds, got %+v err=%v", emptyParsed, err)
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

func TestFetchSubscriptionRetriesAndUARotation(t *testing.T) {
	noWait := func(int) time.Duration { return 0 }
	if retryDelay(-1) != 0 || retryDelay(0) != 0 || retryDelay(1) != 500*time.Millisecond || retryDelay(2) != time.Second || retryDelay(3) != 2*time.Second || retryDelay(4) != 3*time.Second || retryDelay(5) != 3*time.Second {
		t.Fatalf("unexpected retryDelay progression: %v %v %v %v %v %v %v", retryDelay(-1), retryDelay(0), retryDelay(1), retryDelay(2), retryDelay(3), retryDelay(4), retryDelay(5))
	}
	for _, tc := range []struct {
		timeout time.Duration
		want    time.Duration
	}{
		{0, 5 * time.Second},
		{2 * time.Second, 2 * time.Second},
		{15 * time.Second, 5 * time.Second},
	} {
		tr := newDirectClient(tc.timeout).Transport.(*http.Transport)
		if tr.TLSHandshakeTimeout != tc.want {
			t.Fatalf("newDirectClient(%v) TLSHandshakeTimeout = %v, want %v", tc.timeout, tr.TLSHandshakeTimeout, tc.want)
		}
	}

	ghUAs := userAgentsForURL("https://raw.githubusercontent.com/org/repo/main/sub.yaml")
	if ghUAs[0] != browserUA {
		t.Fatalf("github raw URL should try browser UA first, got %q", ghUAs[0])
	}

	var mu sync.Mutex
	var seenUAs []string
	var seenAccepts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenUAs = append(seenUAs, r.Header.Get("User-Agent"))
		seenAccepts = append(seenAccepts, r.Header.Get("Accept"))
		attempt := len(seenUAs)
		mu.Unlock()

		switch attempt {
		case 1:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case 2:
			http.Error(w, "forbidden", http.StatusForbidden)
		case 3:
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>blocked</body></html>"))
		default:
			_, _ = w.Write([]byte("proxies: []\n"))
		}
	}))
	defer srv.Close()

	client := newDirectClient(2 * time.Second)
	body, parsed, err := fetchURL(context.Background(), client, srv.URL+"/sub?token=supersecret", 3, noWait)
	if err != nil {
		t.Fatalf("fetchURL() error: %v", err)
	}
	if string(body) != "proxies: []\n" || !parsed.explicitEmpty {
		t.Fatalf("unexpected body=%q parsed=%+v", string(body), parsed)
	}
	wantUAs := subUserAgents[:4]
	if !reflect.DeepEqual(seenUAs, wantUAs) {
		t.Fatalf("seenUAs = %v, want %v", seenUAs, wantUAs)
	}
	for i, acc := range seenAccepts {
		if acc != acceptAny {
			t.Fatalf("attempt %d Accept = %q, want %q", i, acc, acceptAny)
		}
	}

	// Explicit empty proxies: [] and outbounds: [] must stop immediately without retrying
	for _, emptyBody := range []string{"proxies: []\n", `{"outbounds":[]}`} {
		var hits atomic.Int32
		emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(emptyBody))
		}))
		_, _, err := fetchURL(context.Background(), client, emptySrv.URL, 3, noWait)
		emptySrv.Close()
		if err != nil || hits.Load() != 1 {
			t.Fatalf("empty body %q: hits=%d err=%v, want hits=1 err=nil", emptyBody, hits.Load(), err)
		}
	}

	// Candidate fallback: today returns 404, yesterday succeeds
	var todayHits, ydayHits atomic.Int32
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/20260307.yaml":
			todayHits.Add(1)
			http.Error(w, "not found", http.StatusNotFound)
		case "/20260306.yaml":
			ydayHits.Add(1)
			_, _ = w.Write([]byte("proxies: []\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fallbackSrv.Close()

	used, _, _, err := fetchSlot(context.Background(), client, []string{
		fallbackSrv.URL + "/20260307.yaml?token=supersecret",
		fallbackSrv.URL + "/20260306.yaml?token=supersecret",
	}, 2, noWait)
	if err != nil || !strings.HasSuffix(used, "/20260306.yaml?token=supersecret") {
		t.Fatalf("fetchSlot() used=%q err=%v, want yesterday fallback", used, err)
	}
	if todayHits.Load() != 1 || ydayHits.Load() != 1 {
		t.Fatalf("expected 1 hit each without retrying 404, got today=%d yday=%d", todayHits.Load(), ydayHits.Load())
	}

	// Token redaction when all candidates fail
	_, _, _, err = fetchSlot(context.Background(), client, []string{
		fallbackSrv.URL + "/20260307.yaml?token=secretA",
		fallbackSrv.URL + "/missing.yaml?token=secretB",
	}, 0, noWait)
	if err == nil || strings.Contains(err.Error(), "secretA") || strings.Contains(err.Error(), "secretB") {
		t.Fatalf("fetchSlot() error leaked secret token: %v", err)
	}

	// Partial failure in Run preserves self nodes and redacts token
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
	if len(res.Warnings) != 1 || strings.Contains(res.Warnings[0], "supersecret") {
		t.Fatalf("unexpected warnings: %v", res.Warnings)
	}
	if len(res.Candidates) != 1 || res.Candidates[0].BaseTag != "azure-naive" {
		t.Errorf("unexpected candidates: %+v", res.Candidates)
	}

	t.Run("transport retries capped at one", func(t *testing.T) {
		var hits atomic.Int32
		rtClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				hits.Add(1)
				return nil, errors.New("dial tcp: i/o timeout")
			}),
		}
		if _, _, err := fetchURL(context.Background(), rtClient, "https://sub.example.com/sub?token=secret", 3, noWait); err == nil {
			t.Fatal("expected transport error")
		}
		if hits.Load() != 2 {
			t.Fatalf("transport failure hits = %d, want 2 (1 initial + 1 retry)", hits.Load())
		}

		hits.Store(0)
		if _, _, err := fetchURL(context.Background(), rtClient, "https://sub.example.com/sub?token=secret", 0, noWait); err == nil {
			t.Fatal("expected transport error with retries=0")
		}
		if hits.Load() != 1 {
			t.Fatalf("transport failure hits with retries=0 = %d, want 1", hits.Load())
		}

		hits.Store(0)
		mixedClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				switch hits.Add(1) {
				case 1:
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
				default:
					return nil, errors.New("dial tcp: connection refused")
				}
			}),
		}
		if _, _, err := fetchURL(context.Background(), mixedClient, "https://sub.example.com/sub?token=secret", 3, noWait); err == nil {
			t.Fatal("expected transport error after 503")
		}
		if hits.Load() != 3 {
			t.Fatalf("503 followed by transport failures hits = %d, want 3", hits.Load())
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestRunConcurrentFetchDeterministicOrderAndProgress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/0":
			time.Sleep(80 * time.Millisecond)
			http.Error(w, "missing", http.StatusNotFound)
		case "/1":
			time.Sleep(20 * time.Millisecond)
			_, _ = w.Write([]byte(`{"outbounds":[{"tag":"node-1","type":"shadowsocks","server":"198.51.100.1","server_port":443}]}`))
		case "/2":
			time.Sleep(50 * time.Millisecond)
			http.Error(w, "missing", http.StatusNotFound)
		case "/3":
			_, _ = w.Write([]byte(`{"outbounds":[{"tag":"node-3","type":"shadowsocks","server":"198.51.100.3","server_port":443}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var (
		mu     sync.Mutex
		events []ProgressEvent
	)
	res, err := Run(context.Background(), Options{
		SubURLCandidates: [][]string{
			{srv.URL + "/0?token=tok0"},
			{srv.URL + "/1?token=tok1"},
			{srv.URL + "/2?token=tok2"},
			{srv.URL + "/3?token=tok3"},
		},
		SubFetchConcurrency: 4,
		SubFetchTimeout:     2 * time.Second,
		SubFetchRetries:     0,
		OnProgress: func(ev ProgressEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if len(res.Candidates) != 2 || res.Candidates[0].BaseTag != "node-1" || res.Candidates[1].BaseTag != "node-3" {
		t.Fatalf("expected deterministic candidate order [node-1, node-3], got %+v", res.Candidates)
	}
	if len(res.Warnings) != 2 || !strings.HasPrefix(res.Warnings[0], "sub-urls[0]:") || !strings.HasPrefix(res.Warnings[1], "sub-urls[2]:") {
		t.Fatalf("expected deterministic warning order [0, 2], got %v", res.Warnings)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "tok0") || strings.Contains(w, "tok2") {
			t.Fatalf("warning leaked token: %q", w)
		}
	}

	var fetchEvents []ProgressEvent
	for _, ev := range events {
		if ev.Phase == PhaseFetch {
			fetchEvents = append(fetchEvents, ev)
		}
	}
	if len(fetchEvents) != 4 {
		t.Fatalf("expected 4 fetch progress events, got %+v", events)
	}
	for i, ev := range fetchEvents {
		if ev.SubsDone != i+1 || ev.SubsTotal != 4 || ev.SubsOK > ev.SubsDone {
			t.Fatalf("invalid fetch progress event[%d]: %+v", i, ev)
		}
	}
	last := events[len(events)-1]
	if last.Phase != PhaseDone || last.SubsDone != 4 || last.SubsOK != 2 || last.Candidates != 2 || last.SelfCount != 0 {
		t.Fatalf("unexpected final progress event: %+v", last)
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
	if err := client.CheckRedirect(httpReq, []*http.Request{httpsReq}); err == nil || !errors.Is(err, errRedirectRejected) {
		t.Fatalf("expected HTTPS -> HTTP downgrade redirect to be rejected, got %v", err)
	}
	if err := client.CheckRedirect(fileReq, []*http.Request{httpReq}); err == nil || !errors.Is(err, errRedirectRejected) {
		t.Fatalf("expected non-HTTP redirect scheme to be rejected, got %v", err)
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

func TestDedupeSetsFromLastResult(t *testing.T) {
	items := []rankedCandidate{
		{
			rank: rankCachedSub,
			candidate: Candidate{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "shared-cached-first",
				RawJSON: json.RawMessage(`{"tag":"shared-cached-first","type":"vless","server":"1.1.1.1","server_port":443,"uuid":"u1"}`),
			},
		},
		{
			rank: rankFreshSub,
			candidate: Candidate{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "shared-fresh-wins",
				RawJSON: json.RawMessage(`{"tag":"shared-fresh-wins","type":"vless","server":"1.1.1.1","server_port":443,"uuid":"u1"}`),
			},
		},
		{
			rank: rankFreshSub,
			candidate: Candidate{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "reverse-fresh-wins",
				RawJSON: json.RawMessage(`{"tag":"reverse-fresh-wins","type":"vless","server":"2.2.2.2","server_port":443,"uuid":"u2"}`),
			},
		},
		{
			rank: rankCachedSub,
			candidate: Candidate{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "reverse-cached-second",
				RawJSON: json.RawMessage(`{"tag":"reverse-cached-second","type":"vless","server":"2.2.2.2","server_port":443,"uuid":"u2"}`),
			},
		},
		{
			rank: rankCachedSub,
			candidate: Candidate{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "cached-only",
				RawJSON: json.RawMessage(`{"tag":"cached-only","type":"trojan","server":"3.3.3.3","server_port":443,"password":"p3"}`),
			},
		},
		{
			rank: rankFreshSub,
			candidate: Candidate{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "brand-new",
				RawJSON: json.RawMessage(`{"tag":"brand-new","type":"trojan","server":"4.4.4.4","server_port":443,"password":"p4"}`),
			},
		},
	}

	got, _, err := dedupeAndPrune(items, nil)
	if err != nil {
		t.Fatalf("dedupeAndPrune() error: %v", err)
	}
	want := map[string]bool{
		"shared-fresh-wins":  true,
		"reverse-fresh-wins": true,
		"cached-only":        true,
		"brand-new":          false,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d candidates, want %d: %+v", len(got), len(want), got)
	}
	for _, c := range got {
		wantFromLast, ok := want[c.BaseTag]
		if !ok {
			t.Fatalf("unexpected candidate %q", c.BaseTag)
		}
		if c.FromLastResult != wantFromLast {
			t.Errorf("%s FromLastResult = %v, want %v", c.BaseTag, c.FromLastResult, wantFromLast)
		}
	}
}
