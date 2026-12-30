package builder

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/mzwing/sing-box-check/internal/state"
)

func TestFormatGeoTag(t *testing.T) {
	tests := []struct {
		name string
		node state.EvaluatedNode
		want string
	}{
		{
			name: "non-cf",
			node: state.EvaluatedNode{ExitCountry: "hk", CFStatus: state.CFStatusNonCF},
			want: "🇭🇰HK²",
		},
		{
			name: "cf-same",
			node: state.EvaluatedNode{ExitCountry: "SG", CFStatus: state.CFStatusSame},
			want: "🇸🇬SG¹⁺",
		},
		{
			name: "cf-diff",
			node: state.EvaluatedNode{ExitCountry: "HK", CFStatus: state.CFStatusDiff, CFCountry: "us"},
			want: "🇭🇰HK¹-US⁰",
		},
		{
			name: "cf-diff-empty-cf-country",
			node: state.EvaluatedNode{ExitCountry: "JP", CFStatus: state.CFStatusDiff},
			want: "🇯🇵JP¹-XX⁰",
		},
		{
			name: "cf-blocked",
			node: state.EvaluatedNode{ExitCountry: "TW", CFStatus: state.CFStatusBlocked},
			want: "🇹🇼TW⁻¹",
		},
		{
			name: "unknown-country-and-cf",
			node: state.EvaluatedNode{},
			want: "XXˣ",
		},
		{
			name: "invalid-country-code-no-flag",
			node: state.EvaluatedNode{ExitCountry: "1A", CFStatus: state.CFStatusNonCF},
			want: "1A²",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatGeoTag(tc.node); got != tc.want {
				t.Fatalf("formatGeoTag() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAssignTagsOriginsSortingAndCollisions(t *testing.T) {
	nodes := []state.EvaluatedNode{
		{
			Origin:        state.OriginSubscription,
			BaseTag:       "sub-slow",
			ExitCountry:   "HK",
			CFStatus:      state.CFStatusNonCF,
			SpeedKBps:     2048,
			ReusedRTTMs:   50,
			IPRiskPercent: -1,
			Gemini:        "GM",
			GeminiRegion:  "HK",
			YouTube:       "YT",
			YouTubeRegion: "US",
		},
		{
			Origin:        state.OriginSubscription,
			BaseTag:       "sub-fast-high-rtt",
			ExitCountry:   "HK",
			CFStatus:      state.CFStatusNonCF,
			SpeedKBps:     10240,
			ReusedRTTMs:   80,
			IPRiskPercent: 12,
			OpenAI:        "GPT⁺",
			Claude:        "CL",
			Gemini:        "GM",
			GeminiRegion:  "SG",
			Copilot:       true,
			SSE:           true,
			YouTube:       "YT",
			YouTubeRegion: "HK",
			Netflix:       "NF",
			Disney:        true,
			TikTokRegion:  "tw",
			SSH:           true,
			EntryCountry:  "cn",
		},
		{
			Origin:      state.OriginSubscription,
			BaseTag:     "sub-fast-low-rtt",
			ExitCountry: "HK",
			CFStatus:    state.CFStatusNonCF,
			SpeedKBps:   10240,
			ColdRTTMs:   40,
		},
		{
			Origin:        state.OriginSelf,
			BaseTag:       "my-self",
			ExitCountry:   "JP",
			CFStatus:      state.CFStatusSame,
			SpeedKBps:     99999,
			IPRiskPercent: 5,
			OpenAI:        "GPT",
			SSE:           true,
			SSH:           true,
			EntryCountry:  "hk",
		},
		{
			Origin:      state.OriginSelf,
			BaseTag:     "keep-detour-tag",
			ExitCountry: "US",
			CFStatus:    state.CFStatusNonCF,
			OpenAI:      "GPT⁺",
		},
		{
			Origin:      state.OriginSelf,
			BaseTag:     "dup",
			ExitCountry: "SG",
			CFStatus:    state.CFStatusNonCF,
		},
		{
			Origin:      state.OriginSelf,
			BaseTag:     "dup",
			ExitCountry: "SG",
			CFStatus:    state.CFStatusNonCF,
		},
		{
			Origin:  state.OriginSelf,
			BaseTag: "dup|🇸🇬SG²",
		},
		{
			Origin:      state.OriginSelf,
			BaseTag:     "dup",
			ExitCountry: "SG",
			CFStatus:    state.CFStatusNonCF,
		},
	}

	got, err := assignTags(nodes, map[string]bool{"warp": true}, map[string]bool{
		"keep-detour-tag": true,
		"dup|🇸🇬SG²":       true,
	})
	if err != nil {
		t.Fatalf("assignTags() error = %v", err)
	}

	want := []string{
		"🇭🇰HK²_3|2.0MB/s|GM|YT-US",
		"🇭🇰HK²_2|10.0MB/s|12%|GPT⁺|CL|GM-SG|CP|SSE|YT|NF|D+|TK-TW|SSH|IN-CN",
		"🇭🇰HK²_1|10.0MB/s|0%",
		"my-self|🇯🇵JP¹⁺|GPT|SSE|SSH",
		"keep-detour-tag",
		"dup|🇸🇬SG²_2",
		"dup|🇸🇬SG²_3",
		"dup|🇸🇬SG²",
		"dup|🇸🇬SG²_4",
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("assignTags() =\n%#v\nwant\n%#v", got, want)
	}
}

func TestBuildGroupsBalancersPassthroughAndDetours(t *testing.T) {
	dir := t.TempDir()
	warpPath := filepath.Join(dir, "warp.json")
	warpJSON := `{
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "warp",
      "address": ["172.16.0.2/32"],
      "detour": "detour-warp"
    }
  ]
}`
	if err := os.WriteFile(warpPath, []byte(warpJSON), 0o600); err != nil {
		t.Fatalf("write warp passthrough: %v", err)
	}

	st := state.File{
		Nodes: []state.EvaluatedNode{
			{
				Origin:        state.OriginSelf,
				Kind:          state.KindOutbound,
				BaseTag:       "self-ai-sse",
				RawJSON:       json.RawMessage(`{"type":"vless","tag":"self-ai-sse","server":"a.example","server_port":443,"detour":"detour-used"}`),
				DetourTag:     "detour-used",
				ExitCountry:   "US",
				CFStatus:      state.CFStatusNonCF,
				IPRiskPercent: -1,
				OpenAI:        "GPT⁺",
				SSE:           true,
				SSH:           true,
				Netflix:       "NF",
			},
			{
				Origin:        state.OriginSelf,
				Kind:          state.KindOutbound,
				BaseTag:       "self-relay",
				RawJSON:       json.RawMessage(`{"type":"trojan","tag":"self-relay","server":"relay.example","server_port":443}`),
				ExitCountry:   "HK",
				CFStatus:      state.CFStatusNonCF,
				IPRiskPercent: -1,
			},
			{
				Origin:        state.OriginSelf,
				Kind:          state.KindOutbound,
				BaseTag:       "self-aux-target",
				RawJSON:       json.RawMessage(`{"type":"trojan","tag":"self-aux-target","server":"aux-target.example","server_port":443}`),
				ExitCountry:   "HK",
				CFStatus:      state.CFStatusNonCF,
				IPRiskPercent: -1,
			},
			{
				Origin:        state.OriginSubscription,
				Kind:          state.KindOutbound,
				BaseTag:       "sub-openai-nosse",
				RawJSON:       json.RawMessage(`{"type":"vmess","tag":"sub-openai-nosse","server":"b.example","server_port":443,"alter_id":64}`),
				ExitCountry:   "JP",
				CFStatus:      state.CFStatusNonCF,
				SpeedKBps:     5120,
				IPRiskPercent: -1,
				OpenAI:        "GPT⁺",
				Claude:        "CL",
				Gemini:        "GM",
				GeminiRegion:  "JP",
				Netflix:       "NF⁻",
			},
			{
				Origin:        state.OriginSubscription,
				Kind:          state.KindOutbound,
				BaseTag:       "sub-openai-basic",
				RawJSON:       json.RawMessage(`{"type":"vmess","tag":"sub-openai-basic","server":"c.example","server_port":443,"alter_id":0,"detour":"self-relay"}`),
				DetourTag:     "self-relay",
				ExitCountry:   "HK",
				CFStatus:      state.CFStatusNonCF,
				SpeedKBps:     4096,
				IPRiskPercent: -1,
				OpenAI:        "GPT",
				Claude:        "CLˀ",
				YouTube:       "YT",
				YouTubeRegion: "HK",
				Disney:        true,
			},
			{
				Origin:        state.OriginSelf,
				Kind:          state.KindOutbound,
				BaseTag:       "manual-only",
				RawJSON:       json.RawMessage(`{"type":"trojan","tag":"manual-only","server":"d.example","server_port":443}`),
				ExitCountry:   "SG",
				CFStatus:      state.CFStatusNonCF,
				IPRiskPercent: -1,
				OpenAI:        "GPT⁺",
				SSE:           true,
				SSH:           true,
			},
			{
				Origin:  state.OriginSelf,
				Kind:    state.KindOutbound,
				BaseTag: "direct",
				RawJSON: json.RawMessage(`{"type":"direct","tag":"direct"}`),
			},
		},
		DetourOutbounds: []json.RawMessage{
			json.RawMessage(`{"type":"shadowtls","tag":"detour-used","server":"s1.example","server_port":443,"detour":"detour-chain"}`),
			json.RawMessage(`{"type":"shadowtls","tag":"detour-used","server":"dup.example","server_port":443}`),
			json.RawMessage(`{"type":"shadowtls","tag":"detour-chain","server":"s2.example","server_port":443,"detour":"self-aux-target"}`),
			json.RawMessage(`{"type":"shadowtls","tag":"detour-warp","server":"s3.example","server_port":443}`),
			json.RawMessage(`{"type":"shadowtls","tag":"detour-unused","server":"unused.example","server_port":443}`),
		},
	}

	out, err := Build(st, Options{
		PassthroughPaths: []string{warpPath},
		NoURLTest:        []string{"warp", "manual-only"},
	})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}

	byTag := indexObjects(t, out.Outbounds)

	// Verify deterministic group ordering at front of outbounds.
	wantOrder := []string{
		"proxy", "auto-proxy",
		"hk", "auto-hk",
		"tw",
		"jp", "auto-jp",
		"sg",
		"us", "auto-us",
		"openai", "auto-openai",
		"claude", "auto-claude",
		"gemini", "auto-gemini",
		"copilot",
		"youtube", "auto-youtube",
		"netflix", "auto-netflix",
		"disney", "auto-disney",
		"ssh", "auto-ssh",
	}
	for i, wantTag := range wantOrder {
		obj := decodeObject(t, out.Outbounds[i])
		if gotTag := obj["tag"]; gotTag != wantTag {
			t.Fatalf("outbounds[%d].tag = %v, want %q", i, gotTag, wantTag)
		}
	}

	selfAITag := "self-ai-sse|🇺🇸US²|GPT⁺|SSE|NF|SSH"
	manualOnlyTag := "manual-only|🇸🇬SG²|GPT⁺|SSE|SSH"

	// Verify warp and manual-only (matched by base tag) appear in proxy selector, never in any auto-* balancer.
	proxyOut := stringSlice(t, byTag["proxy"], "outbounds")
	for _, must := range []string{"auto-proxy", selfAITag, "self-relay", manualOnlyTag, "warp"} {
		if !contains(proxyOut, must) {
			t.Fatalf("proxy selector outbounds %v missing %q", proxyOut, must)
		}
	}
	for tag, obj := range byTag {
		if !strings.HasPrefix(tag, "auto-") {
			continue
		}
		members := stringSlice(t, obj, "outbounds")
		for _, excluded := range []string{"warp", manualOnlyTag, "manual-only", "direct", "block"} {
			if contains(members, excluded) {
				t.Fatalf("balancer %s unexpectedly contains %q: %v", tag, excluded, members)
			}
		}
	}

	// Verify OpenAI selects only GPT⁺ and auto-openai prefers SSE subset.
	jpSubTag := "🇯🇵JP²_1|5.0MB/s|GPT⁺|CL|GM|NF⁻"
	hkSubTag := "🇭🇰HK²_1|4.0MB/s|GPT|CLˀ|YT|D+"
	openaiSel := stringSlice(t, byTag["openai"], "outbounds")
	wantOpenAISel := []string{"auto-openai", selfAITag, jpSubTag, manualOnlyTag}
	if !reflect.DeepEqual(openaiSel, wantOpenAISel) {
		t.Fatalf("openai selector = %v, want %v", openaiSel, wantOpenAISel)
	}
	autoOpenAI := stringSlice(t, byTag["auto-openai"], "outbounds")
	if !reflect.DeepEqual(autoOpenAI, []string{selfAITag}) {
		t.Fatalf("auto-openai = %v, want [%s]", autoOpenAI, selfAITag)
	}
	if byTag["auto-openai"]["tolerance_ratio"] != float64(1) {
		t.Fatalf("auto-openai tolerance_ratio = %v, want 1", byTag["auto-openai"]["tolerance_ratio"])
	}

	// Verify Claude is separated from OpenAI, selects CL only, and falls back to non-SSE when none have SSE.
	claudeSel := stringSlice(t, byTag["claude"], "outbounds")
	if !reflect.DeepEqual(claudeSel, []string{"auto-claude", jpSubTag}) {
		t.Fatalf("claude selector = %v, want [auto-claude %s]", claudeSel, jpSubTag)
	}
	autoClaude := stringSlice(t, byTag["auto-claude"], "outbounds")
	if !reflect.DeepEqual(autoClaude, []string{jpSubTag}) {
		t.Fatalf("auto-claude = %v, want [%s]", autoClaude, jpSubTag)
	}
	if contains(claudeSel, selfAITag) || contains(claudeSel, hkSubTag) {
		t.Fatalf("claude selector unexpectedly includes non-CL nodes: %v", claudeSel)
	}

	// Verify empty group (tw, copilot) and only-non-raceable group (sg) fall back to auto-proxy.
	if _, exists := byTag["auto-tw"]; exists {
		t.Fatalf("expected auto-tw to be omitted")
	}
	if !reflect.DeepEqual(stringSlice(t, byTag["tw"], "outbounds"), []string{"auto-proxy"}) {
		t.Fatalf("tw selector = %v, want [auto-proxy]", byTag["tw"]["outbounds"])
	}
	if !reflect.DeepEqual(stringSlice(t, byTag["sg"], "outbounds"), []string{"auto-proxy", manualOnlyTag}) {
		t.Fatalf("sg selector = %v, want [auto-proxy %s]", byTag["sg"]["outbounds"], manualOnlyTag)
	}
	if byTag["sg"]["default"] != "auto-proxy" {
		t.Fatalf("sg default = %v, want auto-proxy", byTag["sg"]["default"])
	}

	// Verify SSH and Gemini disable interrupt_exist_connections on both selector and balancer.
	if byTag["ssh"]["interrupt_exist_connections"] != false {
		t.Fatalf("ssh interrupt_exist_connections = %v, want false", byTag["ssh"]["interrupt_exist_connections"])
	}
	if byTag["auto-ssh"]["interrupt_exist_connections"] != false {
		t.Fatalf("auto-ssh interrupt_exist_connections = %v, want false", byTag["auto-ssh"]["interrupt_exist_connections"])
	}
	if byTag["gemini"]["interrupt_exist_connections"] != false {
		t.Fatalf("gemini interrupt_exist_connections = %v, want false", byTag["gemini"]["interrupt_exist_connections"])
	}
	if byTag["auto-gemini"]["interrupt_exist_connections"] != false {
		t.Fatalf("auto-gemini interrupt_exist_connections = %v, want false", byTag["auto-gemini"]["interrupt_exist_connections"])
	}
	if byTag["auto-ssh"]["tolerance_ratio"] != float64(1) {
		t.Fatalf("auto-ssh tolerance_ratio = %v, want 1", byTag["auto-ssh"]["tolerance_ratio"])
	}

	// Verify streaming and region balancer parameters.
	if byTag["auto-proxy"]["delay_acceptable_ratio"] != float64(2) || byTag["auto-proxy"]["tolerance_ratio"] != 0.2 {
		t.Fatalf("auto-proxy ratios unexpected: %v", byTag["auto-proxy"])
	}
	if byTag["auto-youtube"]["jitter_weight"] != float64(1) || byTag["auto-youtube"]["tolerance_ratio"] != 0.3 {
		t.Fatalf("auto-youtube params unexpected: %v", byTag["auto-youtube"])
	}

	// Verify detour-referenced self tags (direct and via auxiliary detour) stay verbatim while ordinary self tag is decorated.
	if byTag["self-relay"]["server"] != "relay.example" {
		t.Fatalf("self-relay missing or modified: %v", byTag["self-relay"])
	}
	if byTag["self-aux-target"]["server"] != "aux-target.example" {
		t.Fatalf("self-aux-target missing or modified: %v", byTag["self-aux-target"])
	}
	if byTag[selfAITag]["server"] != "a.example" {
		t.Fatalf("%s missing or modified: %v", selfAITag, byTag[selfAITag])
	}

	// Verify Netflix prefers NF over NF⁻.
	if !reflect.DeepEqual(stringSlice(t, byTag["auto-netflix"], "outbounds"), []string{selfAITag}) {
		t.Fatalf("auto-netflix = %v, want [%s]", byTag["auto-netflix"]["outbounds"], selfAITag)
	}

	// Verify legacy VMess alter_id > 0 sets network: "tcp", while alter_id == 0 is left alone.
	if byTag[jpSubTag]["network"] != "tcp" {
		t.Fatalf("legacy vmess network = %v, want tcp", byTag[jpSubTag]["network"])
	}
	if _, hasNet := byTag[hkSubTag]["network"]; hasNet {
		t.Fatalf("non-legacy vmess unexpectedly gained network field: %v", byTag[hkSubTag])
	}

	// Verify detour retention (direct, chained, passthrough) and deduplication, dropping unused.
	for _, wantDetour := range []string{"detour-used", "detour-chain", "detour-warp"} {
		if _, ok := byTag[wantDetour]; !ok {
			t.Fatalf("missing retained detour %q", wantDetour)
		}
	}
	if _, ok := byTag["detour-unused"]; ok {
		t.Fatalf("detour-unused should not be retained")
	}
	detourUsedCount := 0
	for _, raw := range out.Outbounds {
		if decodeObject(t, raw)["tag"] == "detour-used" {
			detourUsedCount++
		}
	}
	if detourUsedCount != 1 {
		t.Fatalf("detour-used count = %d, want 1", detourUsedCount)
	}

	// Verify endpoints contains passthrough warp untouched.
	if len(out.Endpoints) != 1 {
		t.Fatalf("len(endpoints) = %d, want 1", len(out.Endpoints))
	}
	ep := decodeObject(t, out.Endpoints[0])
	if ep["tag"] != "warp" || ep["detour"] != "detour-warp" {
		t.Fatalf("unexpected endpoint: %v", ep)
	}
}

func TestBuildEndpointsOmittedAndFallbackPredicates(t *testing.T) {
	st := state.File{
		Nodes: []state.EvaluatedNode{
			{
				Origin:        state.OriginSubscription,
				Kind:          state.KindOutbound,
				BaseTag:       "only-basic",
				RawJSON:       json.RawMessage(`{"type":"trojan","tag":"only-basic","server":"e.example","server_port":443}`),
				ExitCountry:   "US",
				CFStatus:      state.CFStatusNonCF,
				SpeedKBps:     1024,
				IPRiskPercent: -1,
				OpenAI:        "GPT",
				Claude:        "CLˀ",
				Netflix:       "NF⁻",
			},
		},
	}

	out, err := Build(st, Options{})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if len(out.Endpoints) != 0 {
		t.Fatalf("len(endpoints) = %d, want 0", len(out.Endpoints))
	}

	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("json.Marshal(out) error = %v", err)
	}
	if strings.Contains(string(encoded), `"endpoints"`) {
		t.Fatalf("encoded JSON unexpectedly contains endpoints field: %s", encoded)
	}

	byTag := indexObjects(t, out.Outbounds)
	subTag := "🇺🇸US²_1|1.0MB/s|GPT|CLˀ|NF⁻"
	for _, group := range []string{"auto-openai", "auto-claude", "auto-netflix"} {
		if got := stringSlice(t, byTag[group], "outbounds"); !reflect.DeepEqual(got, []string{subTag}) {
			t.Fatalf("%s = %v, want [%s]", group, got, subTag)
		}
	}
}

func TestBuildZeroRaceableOmitsAutoProxy(t *testing.T) {
	st := state.File{
		Nodes: []state.EvaluatedNode{
			{
				Origin:      state.OriginSelf,
				Kind:        state.KindOutbound,
				BaseTag:     "manual",
				RawJSON:     json.RawMessage(`{"type":"trojan","tag":"manual","server":"m.example","server_port":443}`),
				ExitCountry: "HK",
				CFStatus:    state.CFStatusNonCF,
			},
		},
	}

	out, err := Build(st, Options{NoURLTest: []string{"manual"}})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	byTag := indexObjects(t, out.Outbounds)
	manualTag := "manual|🇭🇰HK²"
	if _, ok := byTag["auto-proxy"]; ok {
		t.Fatalf("auto-proxy should be omitted when no raceable nodes exist")
	}
	if got := stringSlice(t, byTag["proxy"], "outbounds"); !reflect.DeepEqual(got, []string{manualTag}) {
		t.Fatalf("proxy selector = %v, want [%s]", got, manualTag)
	}
	if byTag["proxy"]["default"] != manualTag {
		t.Fatalf("proxy default = %v, want %s", byTag["proxy"]["default"], manualTag)
	}
	if got := stringSlice(t, byTag["hk"], "outbounds"); !reflect.DeepEqual(got, []string{manualTag}) {
		t.Fatalf("hk selector = %v, want [%s]", got, manualTag)
	}
	if got := stringSlice(t, byTag["tw"], "outbounds"); !reflect.DeepEqual(got, []string{}) {
		t.Fatalf("tw selector = %v, want []", got)
	}
}

func TestBuildErrors(t *testing.T) {
	dir := t.TempDir()
	badPassthrough := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPassthrough, []byte(`{"outbounds":[{"type":"direct"}]}`), 0o600); err != nil {
		t.Fatalf("write bad passthrough: %v", err)
	}

	tests := []struct {
		name string
		st   state.File
		opts Options
	}{
		{
			name: "missing-passthrough-tag",
			opts: Options{PassthroughPaths: []string{badPassthrough}},
		},
		{
			name: "unknown-origin",
			st: state.File{
				Nodes: []state.EvaluatedNode{{
					Origin:  "other",
					RawJSON: json.RawMessage(`{"type":"direct","tag":"x"}`),
				}},
			},
		},
		{
			name: "unknown-kind",
			st: state.File{
				Nodes: []state.EvaluatedNode{{
					Origin:  state.OriginSelf,
					Kind:    "bogus",
					BaseTag: "x",
					RawJSON: json.RawMessage(`{"type":"direct","tag":"x"}`),
				}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Build(tc.st, tc.opts); err == nil {
				t.Fatalf("Build() succeeded, want error")
			}
		})
	}
}

func TestWriteJSON(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "outbounds.json")
	out := Output{
		Outbounds: []json.RawMessage{json.RawMessage(`{"type":"direct","tag":"direct"}`)},
	}

	if err := WriteJSON(target, out); err != nil {
		t.Fatalf("WriteJSON() error = %v", err)
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat %s: %v", target, err)
	}
	if runtime.GOOS != "windows" {
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("mode = %o, want 0600", mode)
		}
	}

	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read %s: %v", target, err)
	}
	if strings.Contains(string(data), `"endpoints"`) {
		t.Fatalf("output unexpectedly includes endpoints: %s", data)
	}
	if _, err := parseJSONObject(data); err != nil {
		t.Fatalf("output is not valid JSON object: %v", err)
	}
}

func indexObjects(t *testing.T, items []json.RawMessage) map[string]map[string]any {
	t.Helper()
	index := make(map[string]map[string]any, len(items))
	for _, raw := range items {
		obj := decodeObject(t, raw)
		tag, ok := obj["tag"].(string)
		if !ok {
			t.Fatalf("object missing string tag: %s", raw)
		}
		index[tag] = obj
	}
	return index
}

func decodeObject(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("decode object %s: %v", raw, err)
	}
	return obj
}

func stringSlice(t *testing.T, obj map[string]any, key string) []string {
	t.Helper()
	rawList, ok := obj[key].([]any)
	if !ok {
		t.Fatalf("field %q = %T, want []any", key, obj[key])
	}
	res := make([]string, len(rawList))
	for i, v := range rawList {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("field %q[%d] = %T, want string", key, i, v)
		}
		res[i] = s
	}
	return res
}

func contains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
