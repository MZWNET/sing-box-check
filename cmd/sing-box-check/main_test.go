package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mzwing/sing-box-check/internal/state"
	"github.com/mzwing/sing-box-check/internal/ui"
)

func TestFlagParsing(t *testing.T) {
	var stderr bytes.Buffer
	checkOpts, err := parseCheckFlags([]string{
		"-c", "check.yaml",
		"--subs-config", "subs.yaml",
		"--self-clash", "a.yaml",
		"--self-clash", "b.yaml",
		"--self-singbox", "s1.json",
		"--self-singbox", "s2.json",
		"--state", "state.json",
		"--entry-geo-db", "geo.mmdb",
		"--sing-box-bin", "/bin/sb",
		"--clash2sing-box-bin", "/bin/c2sb",
	}, &stderr)
	if err != nil {
		t.Fatalf("parseCheckFlags returned error: %v", err)
	}
	if checkOpts.configPath != "check.yaml" || checkOpts.subsConfigPath != "subs.yaml" || checkOpts.statePath != "state.json" {
		t.Fatalf("unexpected required check flags: %+v", checkOpts)
	}
	if !reflect.DeepEqual([]string(checkOpts.selfClashPaths), []string{"a.yaml", "b.yaml"}) {
		t.Fatalf("selfClashPaths = %v, want [a.yaml b.yaml]", checkOpts.selfClashPaths)
	}
	if !reflect.DeepEqual([]string(checkOpts.selfSingBoxPaths), []string{"s1.json", "s2.json"}) {
		t.Fatalf("selfSingBoxPaths = %v, want [s1.json s2.json]", checkOpts.selfSingBoxPaths)
	}
	if checkOpts.entryGeoDB != "geo.mmdb" || checkOpts.singBoxBin != "/bin/sb" || checkOpts.clash2SingBoxBin != "/bin/c2sb" || checkOpts.progressMode != ui.ModeAuto {
		t.Fatalf("unexpected optional check flags: %+v", checkOpts)
	}

	for _, mode := range []struct {
		raw  string
		want ui.Mode
	}{
		{"tty", ui.ModeTTY},
		{"plain", ui.ModePlain},
		{"none", ui.ModeNone},
		{" AUTO ", ui.ModeAuto},
	} {
		parsed, err := parseCheckFlags([]string{
			"-c", "check.yaml",
			"--subs-config", "subs.yaml",
			"--state", "state.json",
			"--progress", mode.raw,
		}, &stderr)
		if err != nil {
			t.Fatalf("parseCheckFlags(--progress %q) returned error: %v", mode.raw, err)
		}
		if parsed.progressMode != mode.want {
			t.Fatalf("progressMode(%q) = %q, want %q", mode.raw, parsed.progressMode, mode.want)
		}
	}

	if _, err := parseCheckFlags([]string{
		"-c", "check.yaml",
		"--subs-config", "subs.yaml",
		"--state", "state.json",
		"--progress", "bogus",
	}, &stderr); err == nil || !strings.Contains(err.Error(), "invalid progress mode") {
		t.Fatalf("parseCheckFlags(--progress bogus) err = %v, want invalid progress mode", err)
	}

	buildOpts, err := parseBuildFlags([]string{
		"--state", "state.json",
		"--passthrough", "p1.json",
		"--passthrough", "p2.json",
		"--no-urltest", "warp, direct",
		"--no-urltest", "manual,,custom",
		"-o", "outbounds.json",
	}, &stderr)
	if err != nil {
		t.Fatalf("parseBuildFlags returned error: %v", err)
	}
	if !reflect.DeepEqual([]string(buildOpts.passthroughPaths), []string{"p1.json", "p2.json"}) {
		t.Fatalf("passthroughPaths = %v, want [p1.json p2.json]", buildOpts.passthroughPaths)
	}
	if !reflect.DeepEqual([]string(buildOpts.noURLTest), []string{"warp", "direct", "manual", "custom"}) {
		t.Fatalf("noURLTest = %v, want [warp direct manual custom]", buildOpts.noURLTest)
	}
	if buildOpts.outputPath != "outbounds.json" {
		t.Fatalf("outputPath = %q, want outbounds.json", buildOpts.outputPath)
	}
}

func TestRunHelpAndErrors(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{name: "no args", args: nil, wantCode: 2, wantErr: "usage:"},
		{name: "help flag", args: []string{"--help"}, wantCode: 0, wantOut: "usage:"},
		{name: "unknown cmd", args: []string{"nope"}, wantCode: 2, wantErr: "unknown command"},
		{name: "check help", args: []string{"check", "--help"}, wantCode: 0},
		{name: "build help", args: []string{"build", "--help"}, wantCode: 0},
		{name: "check missing flags", args: []string{"check"}, wantCode: 2, wantErr: "-c/--config is required"},
		{name: "check invalid progress", args: []string{"check", "-c", "c.yaml", "--subs-config", "s.yaml", "--state", "st.json", "--progress", "bogus"}, wantCode: 2, wantErr: "invalid progress mode"},
		{name: "build missing flags", args: []string{"build", "--state", "s.json"}, wantCode: 2, wantErr: "-o/--output is required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(context.Background(), tc.args, &stdout, &stderr)
			if got != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", got, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantOut != "" && !strings.Contains(stdout.String(), tc.wantOut) {
				t.Fatalf("stdout = %q, want substring %q", stdout.String(), tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(stderr.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantErr)
			}
		})
	}
}

func TestRunBuildEndToEnd(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "check-state.json")
	warpPath := filepath.Join(dir, "warp.json")
	outPath := filepath.Join(dir, "outbounds.json")

	st := state.File{
		CheckedAt: time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC),
		Nodes: []state.EvaluatedNode{
			{
				Origin:        state.OriginSubscription,
				Kind:          state.KindOutbound,
				BaseTag:       "sub-us",
				RawJSON:       json.RawMessage(`{"type":"shadowsocks","tag":"sub-us","server":"1.2.3.4","server_port":443,"method":"aes-128-gcm","password":"pw"}`),
				ColdRTTMs:     100,
				ReusedRTTMs:   50,
				SpeedKBps:     10240,
				ExitCountry:   "US",
				CFStatus:      state.CFStatusNonCF,
				IPRiskPercent: 5,
				OpenAI:        "GPT⁺",
				Claude:        "CL",
				SSH:           true,
				SSE:           true,
			},
			{
				Origin:        state.OriginSelfSingBox,
				Kind:          state.KindOutbound,
				BaseTag:       "my-naive",
				RawJSON:       json.RawMessage(`{"type":"naive","tag":"my-naive","server":"naive.example","server_port":443}`),
				ColdRTTMs:     80,
				ReusedRTTMs:   40,
				ExitCountry:   "JP",
				CFStatus:      state.CFStatusSame,
				IPRiskPercent: 0,
				SSH:           true,
			},
		},
	}
	if err := state.Save(statePath, st); err != nil {
		t.Fatalf("save state: %v", err)
	}
	warpJSON := `{
  "endpoints": [
    {
      "type": "warp",
      "tag": "warp",
      "mode": "masque"
    }
  ]
}
`
	if err := os.WriteFile(warpPath, []byte(warpJSON), 0o600); err != nil {
		t.Fatalf("write warp passthrough: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"build",
		"--state", statePath,
		"--passthrough", warpPath,
		"--no-urltest", "warp",
		"-o", outPath,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("build exited %d: stderr=%s", code, stderr.String())
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var doc struct {
		Outbounds []struct {
			Type                      string   `json:"type"`
			Tag                       string   `json:"tag"`
			Outbounds                 []string `json:"outbounds"`
			InterruptExistConnections *bool    `json:"interrupt_exist_connections"`
		} `json:"outbounds"`
		Endpoints []struct {
			Type string `json:"type"`
			Tag  string `json:"tag"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}

	byTag := make(map[string]int, len(doc.Outbounds))
	for i, ob := range doc.Outbounds {
		byTag[ob.Tag] = i
		if strings.HasPrefix(ob.Tag, "auto-") && slices.Contains(ob.Outbounds, "warp") {
			t.Fatalf("balancer %q unexpectedly contains warp: %v", ob.Tag, ob.Outbounds)
		}
	}

	for _, want := range []string{"proxy", "auto-proxy", "openai", "claude", "ssh"} {
		if _, ok := byTag[want]; !ok {
			t.Fatalf("missing outbound group %q", want)
		}
	}
	proxy := doc.Outbounds[byTag["proxy"]]
	if !slices.Contains(proxy.Outbounds, "warp") {
		t.Fatalf("proxy selector missing warp: %v", proxy.Outbounds)
	}
	ssh := doc.Outbounds[byTag["ssh"]]
	if ssh.InterruptExistConnections == nil || *ssh.InterruptExistConnections {
		t.Fatalf("ssh interrupt_exist_connections = %v, want false", ssh.InterruptExistConnections)
	}
	if len(doc.Endpoints) != 1 || doc.Endpoints[0].Tag != "warp" || doc.Endpoints[0].Type != "warp" {
		t.Fatalf("endpoints = %+v, want single warp endpoint", doc.Endpoints)
	}
}

func TestPruneDetours(t *testing.T) {
	nodes := []state.EvaluatedNode{
		{
			BaseTag:   "via-field",
			DetourTag: "d1",
			RawJSON:   json.RawMessage(`{"tag":"via-field"}`),
		},
		{
			BaseTag: "via-raw",
			RawJSON: json.RawMessage(`{"tag":"via-raw","detour":"r1"}`),
		},
	}
	rawDetours := []json.RawMessage{
		json.RawMessage(`{"tag":"unused","type":"shadowsocks"}`),
		json.RawMessage(`{"tag":"d1","detour":"d2"}`),
		json.RawMessage(`{"tag":"d1","detour":"dup-ignored"}`),
		json.RawMessage(`{"tag":"d2","detour":"d3"}`),
		json.RawMessage(`{"tag":"d3","detour":"d1"}`),
		json.RawMessage(`{"tag":"r1","type":"shadowtls"}`),
		json.RawMessage(`{invalid`),
	}

	got := pruneDetours(nodes, rawDetours)
	var tags []string
	for _, raw := range got {
		var hdr struct {
			Tag string `json:"tag"`
		}
		if err := json.Unmarshal(raw, &hdr); err != nil {
			t.Fatalf("unmarshal kept detour: %v", err)
		}
		tags = append(tags, hdr.Tag)
	}

	want := []string{"d1", "d2", "d3", "r1"}
	if !reflect.DeepEqual(tags, want) {
		t.Fatalf("kept detours = %v, want %v", tags, want)
	}
}

func TestRunCheckEmptyProgressModes(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "check.yaml")
	subsPath := filepath.Join(dir, "subs.yaml")
	statePath := filepath.Join(dir, "state.json")

	if err := os.WriteFile(cfgPath, []byte("use-last-result: false\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(subsPath, []byte("sub-urls: []\n"), 0o600); err != nil {
		t.Fatalf("write subs: %v", err)
	}

	tests := []struct {
		mode       string
		wantStderr string
		wantEmpty  bool
	}{
		{mode: "plain", wantStderr: "subscriptions: 0/0 ok, 0 candidates (0 self)"},
		{mode: "none", wantEmpty: true},
	}
	for _, tc := range tests {
		t.Run(tc.mode, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{
				"check",
				"-c", cfgPath,
				"--subs-config", subsPath,
				"--state", statePath,
				"--progress", tc.mode,
			}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("check exited %d: stderr=%q", code, stderr.String())
			}
			if stdout.String() != "check complete: 0/0 alive (0 self)\n" {
				t.Fatalf("stdout = %q, want empty check summary", stdout.String())
			}
			if tc.wantEmpty && stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", stderr.String())
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantStderr)
			}
			if strings.Contains(stderr.String(), "\r") || strings.Contains(stderr.String(), "\033[") {
				t.Fatalf("stderr contains control sequences: %q", stderr.String())
			}
		})
	}
}

func TestRunCheckAutoConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "check.yaml")
	subsPath := filepath.Join(dir, "subs.yaml")
	statePath := filepath.Join(dir, "state.json")

	cfgYAML := `use-last-result: false
concurrent: 10
liveness-concurrency: 0
speed-concurrency: 0
media-concurrency: 0
subnet-concurrency: 0
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(subsPath, []byte("sub-urls: []\n"), 0o600); err != nil {
		t.Fatalf("write subs: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"check",
		"-c", cfgPath,
		"--subs-config", subsPath,
		"--state", statePath,
		"--progress", "none",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("check exited %d: stderr=%q", code, stderr.String())
	}
	if stdout.String() != "check complete: 0/0 alive (0 self)\n" {
		t.Fatalf("stdout = %q, want empty check summary", stdout.String())
	}
	st, err := state.Load(statePath)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if len(st.Nodes) != 0 {
		t.Fatalf("saved nodes = %d, want 0", len(st.Nodes))
	}
}
