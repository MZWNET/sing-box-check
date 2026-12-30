package state

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "check-state.json")
	in := File{
		CheckedAt: time.Date(2026, time.December, 22, 3, 25, 0, 0, time.UTC),
		Nodes: []EvaluatedNode{
			{
				Origin:        OriginSubscription,
				Kind:          KindOutbound,
				BaseTag:       "node-1",
				RawJSON:       json.RawMessage(`{"tag":"node-1","type":"vless"}`),
				DetourTag:     "stls-1",
				ColdRTTMs:     120,
				ReusedRTTMs:   45,
				SpeedKBps:     2048,
				ExitIP:        "203.0.113.10",
				ExitCountry:   "HK",
				CFStatus:      CFStatusDiff,
				CFCountry:     "US",
				EntryCountry:  "JP",
				IPRiskPercent: 0,
				OpenAI:        "GPT⁺",
				Claude:        "CL",
				Gemini:        "GM",
				GeminiRegion:  "US",
				Copilot:       true,
				YouTube:       "YT",
				YouTubeRegion: "HK",
				Netflix:       "NF",
				Disney:        true,
				TikTokRegion:  "US",
				SSH:           true,
				SSE:           true,
			},
			{
				Origin:        OriginSelf,
				Kind:          KindEndpoint,
				BaseTag:       "unknown-risk",
				RawJSON:       json.RawMessage(`{"tag":"unknown-risk","type":"wireguard"}`),
				IPRiskPercent: -1,
			},
		},
		DetourOutbounds: []json.RawMessage{
			json.RawMessage(`{"tag":"stls-1","type":"shadowtls"}`),
		},
	}

	if err := Save(path, in); err != nil {
		t.Fatalf("Save() error: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("state file mode = %o, want 0600", perm)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error: %v", err)
	}
	if !strings.Contains(string(raw), `"ip_risk_percent": 0`) || !strings.Contains(string(raw), `"ip_risk_percent": -1`) {
		t.Errorf("expected ip_risk_percent to always serialize:\n%s", string(raw))
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if !reflect.DeepEqual(compactFile(t, got), compactFile(t, in)) {
		t.Errorf("Load() mismatch:\ngot:  %+v\nwant: %+v", got, in)
	}
}

func TestLoadNormalizesLegacySelfOrigins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-state.json")
	payload := `{
  "checked_at": "2026-12-22T03:25:00Z",
  "nodes": [
    {"origin": "self-clash", "kind": "outbound", "base_tag": "a", "raw_json": {"tag":"a","type":"ss"}},
    {"origin": "self-singbox", "kind": "outbound", "base_tag": "b", "raw_json": {"tag":"b","type":"naive"}},
    {"origin": "subscription", "kind": "outbound", "base_tag": "c", "raw_json": {"tag":"c","type":"vless"}}
  ]
}`
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	want := []string{OriginSelf, OriginSelf, OriginSubscription}
	for i, wantOrigin := range want {
		if got.Nodes[i].Origin != wantOrigin {
			t.Errorf("Nodes[%d].Origin = %q, want %q", i, got.Nodes[i].Origin, wantOrigin)
		}
	}
}

func compactFile(t *testing.T, f File) File {
	t.Helper()
	out := f
	out.Nodes = append([]EvaluatedNode(nil), f.Nodes...)
	for i := range out.Nodes {
		out.Nodes[i].RawJSON = compactJSON(t, out.Nodes[i].RawJSON)
	}
	if f.DetourOutbounds != nil {
		out.DetourOutbounds = make([]json.RawMessage, len(f.DetourOutbounds))
		for i, raw := range f.DetourOutbounds {
			out.DetourOutbounds[i] = compactJSON(t, raw)
		}
	}
	return out
}

func compactJSON(t *testing.T, raw json.RawMessage) json.RawMessage {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatalf("json.Compact(%q) error: %v", raw, err)
	}
	return json.RawMessage(buf.Bytes())
}
