package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mzwing/sing-box-check/internal/state"
)

const fakeUniConverterBase = "fake-uniconverter"

type fakeUniConverterSpec struct {
	ArgsLogPath       string `json:"args_log_path,omitempty"`
	AlwaysFail        bool   `json:"always_fail,omitempty"`
	FailOnStdinSubstr string `json:"fail_on_stdin_substr,omitempty"`
	FailStderr        string `json:"fail_stderr,omitempty"`
	Stdout            string `json:"stdout,omitempty"`
	GeoOutput         string `json:"geo_output,omitempty"`
}

// Re-execute the compiled test binary so fake uniconverter runs on Windows without /bin/sh
func TestMain(m *testing.M) {
	if strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") == fakeUniConverterBase {
		os.Exit(runFakeUniConverter(os.Args[0]+".json", os.Args[1:]))
	}
	os.Exit(m.Run())
}

func writeFakeUniConverter(t *testing.T, spec fakeUniConverterSpec) string {
	t.Helper()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	name := fakeUniConverterBase
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), name)
	if err := os.Link(selfExe, binPath); err != nil {
		src, openErr := os.Open(selfExe)
		if openErr != nil {
			t.Fatalf("open test executable: %v", openErr)
		}
		defer func() { _ = src.Close() }()
		dst, createErr := os.OpenFile(binPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
		if createErr != nil {
			t.Fatalf("create fake uniconverter: %v", createErr)
		}
		_, copyErr := io.Copy(dst, src)
		closeErr := dst.Close()
		if copyErr != nil {
			t.Fatalf("copy fake uniconverter: %v", copyErr)
		}
		if closeErr != nil {
			t.Fatalf("close fake uniconverter: %v", closeErr)
		}
	}
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal fake uniconverter spec: %v", err)
	}
	if err := os.WriteFile(binPath+".json", data, 0o600); err != nil {
		t.Fatalf("write fake uniconverter spec: %v", err)
	}
	return binPath
}

func runFakeUniConverter(specPath string, args []string) int {
	rawSpec, err := os.ReadFile(specPath)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fake uniconverter: read spec: %v\n", err)
		return 2
	}
	var spec fakeUniConverterSpec
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fake uniconverter: decode spec: %v\n", err)
		return 2
	}
	if spec.ArgsLogPath != "" {
		f, err := os.OpenFile(spec.ArgsLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "fake uniconverter: open args log: %v\n", err)
			return 2
		}
		_, writeErr := io.WriteString(f, strings.Join(args, " ")+"\n")
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "fake uniconverter: write args log: %v\n", errors.Join(writeErr, closeErr))
			return 2
		}
	}
	if spec.AlwaysFail {
		if spec.FailStderr != "" {
			_, _ = fmt.Fprintln(os.Stderr, spec.FailStderr)
		}
		return 1
	}
	var (
		outPath string
		prev    string
		hasGeo  bool
	)
	for _, arg := range args {
		if prev == "-o" {
			outPath = arg
		}
		if strings.HasPrefix(arg, "--entry-geo-db=") {
			hasGeo = true
		}
		prev = arg
	}
	if hasGeo && spec.GeoOutput != "" {
		if outPath == "" {
			_, _ = fmt.Fprintln(os.Stderr, "fake uniconverter: missing -o output path")
			return 2
		}
		if err := os.WriteFile(outPath, []byte(spec.GeoOutput+"\n"), 0o600); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "fake uniconverter: write output: %v\n", err)
			return 2
		}
		return 0
	}
	payload, err := io.ReadAll(os.Stdin)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "fake uniconverter: read stdin: %v\n", err)
		return 2
	}
	if spec.FailOnStdinSubstr != "" && strings.Contains(string(payload), spec.FailOnStdinSubstr) {
		if spec.FailStderr != "" {
			_, _ = fmt.Fprintln(os.Stderr, spec.FailStderr)
		}
		return 1
	}
	if spec.Stdout != "" {
		_, _ = fmt.Fprintln(os.Stdout, spec.Stdout)
		return 0
	}
	_, _ = os.Stdout.Write(payload)
	return 0
}

func TestStripBOMAndExplicitEmptyPayload(t *testing.T) {
	bomDataURI := append([]byte{0xef, 0xbb, 0xbf}, []byte("data:text/plain;charset=utf-8;base64, cHJveGllczogW10K ")...)
	if got := string(stripBOMAndDataURI(bomDataURI)); got != "cHJveGllczogW10K" {
		t.Fatalf("stripBOMAndDataURI() = %q, want base64 payload", got)
	}

	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{name: "yaml empty proxies", body: "proxies: []\n", want: true},
		{name: "json empty outbounds", body: `{"outbounds":[]}`, want: true},
		{name: "json empty outbounds and endpoints", body: `{"outbounds":[],"endpoints":[]}`, want: true},
		{name: "json non-empty outbounds", body: `{"outbounds":[{"type":"ss"}]}`, want: false},
		{name: "json empty outbounds non-empty endpoints", body: `{"outbounds":[],"endpoints":[{"type":"wireguard"}]}`, want: false},
		{name: "html rejected", body: `<!DOCTYPE html><html><body>proxies: []</body></html>`, want: false},
		{name: "unrelated object", body: `{"foo":"bar"}`, want: false},
		{name: "empty body", body: "   \n", want: false},
	} {
		if got := isExplicitEmptyPayload([]byte(tc.body)); got != tc.want {
			t.Errorf("%s: isExplicitEmptyPayload(%q) = %v, want %v", tc.name, tc.body, got, tc.want)
		}
	}
}

func TestConvertPayloadToHiddifyInvokesUniConverter(t *testing.T) {
	argsLog := filepath.Join(t.TempDir(), "args.log")
	bin := writeFakeUniConverter(t, fakeUniConverterSpec{
		ArgsLogPath:       argsLog,
		FailOnStdinSubstr: "<html>",
		FailStderr:        "could not detect input format",
		Stdout:            `{"outbounds":[{"type":"shadowsocks","tag":"n1","server":"198.51.100.1","server_port":443}]}`,
	})

	got, err := convertPayloadToHiddify(context.Background(), bin, []byte("\xef\xbb\xbfproxies:\n  - name: n1\n"), maxSubBytes)
	if err != nil {
		t.Fatalf("convertPayloadToHiddify() error: %v", err)
	}
	if !strings.Contains(string(got), `"n1"`) {
		t.Fatalf("unexpected output: %s", got)
	}
	loggedArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read args log: %v", err)
	}
	if strings.TrimSpace(string(loggedArgs)) != "convert -q --from auto --to hiddify -" {
		t.Fatalf("uniconverter args = %q, want %q", strings.TrimSpace(string(loggedArgs)), "convert -q --from auto --to hiddify -")
	}

	if _, err := convertPayloadToHiddify(context.Background(), bin, []byte("<html>blocked</html>"), maxSubBytes); err == nil || !strings.Contains(err.Error(), "could not detect input format") {
		t.Fatalf("expected stderr error for html input, got %v", err)
	}

	emptyOut, err := convertPayloadToHiddify(context.Background(), "/nonexistent/uniconverter", []byte(`{"outbounds":[]}`), maxSubBytes)
	if err != nil || string(emptyOut) != `{"outbounds":[]}` {
		t.Fatalf("explicit empty should short-circuit without exec, got out=%q err=%v", emptyOut, err)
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

func TestDisambiguateDetoursAndParseHiddifyDocs(t *testing.T) {
	doc1 := []byte(`{
		"outbounds": [
			{"type": "shadowsocks", "tag": "exit-a", "detour": "stls-shared"},
			{"type": "shadowtls", "tag": "stls-shared", "server": "203.0.113.10", "server_port": 443},
			{"type": "selector", "tag": "proxy", "outbounds": ["exit-a"]},
			{"type": "direct", "tag": "direct"}
		],
		"endpoints": [
			{"type": "wireguard", "tag": "wg-1", "peers": [{"server": "198.51.100.20", "port": 51820}]}
		]
	}`)
	doc2 := []byte(`{
		"outbounds": [
			{"type": "shadowsocks", "tag": "exit-b|IN-SG", "detour": "stls-shared"},
			{"type": "shadowtls", "tag": "stls-shared", "server": "203.0.113.11", "server_port": 443}
		]
	}`)

	reserved := make(map[string]bool)
	reservedAux := make(map[string]bool)
	disambiguated, err := parseAndDisambiguateDocs([][]byte{doc1, doc2}, reserved, reservedAux)
	if err != nil {
		t.Fatalf("parseAndDisambiguateDocs() error: %v", err)
	}
	cands, aux, err := extractCandidatesFromDocs(disambiguated, state.OriginSubscription, false)
	if err != nil {
		t.Fatalf("extractCandidatesFromDocs() error: %v", err)
	}
	if len(cands) != 3 {
		t.Fatalf("got %d candidates, want 3: %+v", len(cands), cands)
	}
	if cands[0].BaseTag != "exit-a" || cands[0].DetourTag != "stls-shared" || cands[0].ServerHost != "203.0.113.10" {
		t.Errorf("unexpected exit-a: %+v", cands[0])
	}
	if cands[1].BaseTag != "wg-1" || cands[1].Kind != state.KindEndpoint || cands[1].ServerHost != "198.51.100.20" {
		t.Errorf("unexpected wg-1: %+v", cands[1])
	}
	if cands[2].BaseTag != "exit-b" || cands[2].EntryCountry != "SG" || cands[2].DetourTag != "stls-shared_2" || cands[2].ServerHost != "203.0.113.11" {
		t.Errorf("unexpected exit-b: %+v", cands[2])
	}
	if len(aux) != 2 {
		t.Fatalf("got %d aux detours, want 2", len(aux))
	}
}

func TestAuxAndCandidateTagCollisionIsOrderSafe(t *testing.T) {
	docAux := []byte(`{
		"outbounds": [
			{"type": "shadowsocks", "tag": "exit", "detour": "relay"},
			{"type": "shadowtls", "tag": "relay", "server": "203.0.113.10", "server_port": 443}
		]
	}`)
	docCand := []byte(`{
		"outbounds": [
			{"type": "trojan", "tag": "relay", "server": "203.0.113.20", "server_port": 443}
		]
	}`)
	reserved := make(map[string]bool)
	reservedAux := make(map[string]bool)
	docs, err := parseAndDisambiguateDocs([][]byte{docAux, docCand}, reserved, reservedAux)
	if err != nil {
		t.Fatalf("parseAndDisambiguateDocs() error: %v", err)
	}
	cands, aux, err := extractCandidatesFromDocs(docs, state.OriginSubscription, false)
	if err != nil {
		t.Fatalf("extractCandidatesFromDocs() error: %v", err)
	}
	ranked := make([]rankedCandidate, len(cands))
	for i, c := range cands {
		ranked[i] = rankedCandidate{candidate: c, rank: rankFreshSub}
	}
	got, keptAux, err := dedupeAndPrune(ranked, aux, reservedAux)
	if err != nil {
		t.Fatalf("dedupeAndPrune() error: %v", err)
	}
	if len(got) != 2 || len(keptAux) != 1 {
		t.Fatalf("got %d candidates and %d aux, want 2 and 1", len(got), len(keptAux))
	}
	if got[1].BaseTag != "relay_2" {
		t.Fatalf("ordinary candidate collided with aux detour tag: got %q, want relay_2", got[1].BaseTag)
	}
	if !strings.Contains(string(keptAux[0]), `"tag":"relay"`) {
		t.Fatalf("expected aux detour to keep tag relay, got %s", keptAux[0])
	}
}

func TestCachedDetourDisambiguationAndMissingBinary(t *testing.T) {
	prev := &state.File{
		Nodes: []state.EvaluatedNode{
			{
				Origin:    state.OriginSubscription,
				Kind:      state.KindOutbound,
				BaseTag:   "cached-exit",
				DetourTag: "stls",
				RawJSON:   json.RawMessage(`{"tag":"cached-exit","type":"shadowsocks","detour":"stls"}`),
			},
		},
		DetourOutbounds: []json.RawMessage{
			json.RawMessage(`{"tag":"stls","type":"shadowtls","server":"198.51.100.1","server_port":443}`),
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"outbounds":[{"type":"shadowsocks","tag":"fresh-exit","detour":"stls"},{"type":"shadowtls","tag":"stls","server":"198.51.100.2","server_port":443}]}`))
	}))
	defer srv.Close()

	passBin := writeFakeUniConverter(t, fakeUniConverterSpec{})
	res, err := Run(context.Background(), Options{
		SubURLs:         []string{srv.URL + "/sub"},
		PreviousState:   prev,
		UniConverterBin: passBin,
		SubFetchTimeout: 2 * time.Second,
		SubFetchRetries: 0,
	})
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if len(res.Candidates) != 2 || len(res.DetourOutbounds) != 2 {
		t.Fatalf("got %d candidates and %d detours, want 2 and 2", len(res.Candidates), len(res.DetourOutbounds))
	}
	if res.Candidates[0].DetourTag != "stls" || res.Candidates[1].DetourTag != "stls_2" {
		t.Fatalf("expected fresh detour=stls and cached detour=stls_2, got fresh=%q cached=%q", res.Candidates[0].DetourTag, res.Candidates[1].DetourTag)
	}
	if !strings.Contains(string(res.DetourOutbounds[0]), "198.51.100.2") || !strings.Contains(string(res.DetourOutbounds[1]), "198.51.100.1") {
		t.Fatalf("detour servers swapped: %s / %s", res.DetourOutbounds[0], res.DetourOutbounds[1])
	}

	var hits atomic.Int32
	hitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`proxies: [{name: n1, type: ss}]`))
	}))
	defer hitSrv.Close()

	_, err = Run(context.Background(), Options{
		SubURLs:         []string{hitSrv.URL + "/sub"},
		UniConverterBin: "/nonexistent/uniconverter",
		SubFetchTimeout: 2 * time.Second,
		SubFetchRetries: 3,
	})
	if !errors.Is(err, errConverterUnavailable) {
		t.Fatalf("expected errConverterUnavailable, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("missing binary should not trigger retries, got %d HTTP hits", hits.Load())
	}
}

func TestRunBatchEntryGeoAndSelfPriority(t *testing.T) {
	dir := t.TempDir()
	geoDB := filepath.Join(dir, "Country.mmdb")
	if err := os.WriteFile(geoDB, []byte("mmdb"), 0o600); err != nil {
		t.Fatalf("write fake mmdb: %v", err)
	}
	selfPath := filepath.Join(dir, "self.json")
	selfJSON := `{"outbounds":[{"type":"naive","tag":"shared-node","server":"198.51.100.50","server_port":443}]}`
	if err := os.WriteFile(selfPath, []byte(selfJSON), 0o600); err != nil {
		t.Fatalf("write self.json: %v", err)
	}
	callsLog := filepath.Join(dir, "calls.log")
	bin := writeFakeUniConverter(t, fakeUniConverterSpec{
		ArgsLogPath: callsLog,
		GeoOutput:   `{"outbounds":[{"type":"naive","tag":"shared-node|IN-JP","server":"198.51.100.50","server_port":443}]}`,
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"outbounds":[{"type":"naive","tag":"sub-alias","server":"198.51.100.50","server_port":443}]}`))
	}))
	defer srv.Close()

	res, err := Run(context.Background(), Options{
		SubURLs:         []string{srv.URL + "/sub"},
		SelfPaths:       []string{selfPath},
		EntryGeoDB:      geoDB,
		UniConverterBin: bin,
		SubFetchTimeout: 2 * time.Second,
		SubFetchRetries: 0,
	})
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if len(res.Candidates) != 1 {
		t.Fatalf("got %d candidates, want 1 deduplicated: %+v", len(res.Candidates), res.Candidates)
	}
	if res.Candidates[0].Origin != state.OriginSelf || !res.Candidates[0].IsSelf || res.Candidates[0].BaseTag != "shared-node" || res.Candidates[0].EntryCountry != "JP" {
		t.Fatalf("unexpected winning candidate: %+v", res.Candidates[0])
	}
	logBytes, err := os.ReadFile(callsLog)
	if err != nil {
		t.Fatalf("read calls log: %v", err)
	}
	geoCalls := strings.Count(string(logBytes), "--entry-geo-db="+geoDB)
	if geoCalls != 2 {
		t.Fatalf("expected 2 batch geo calls (1 sub + 1 self), got %d:\n%s", geoCalls, logBytes)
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
			rank: rankFreshSub,
			candidate: Candidate{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "dup-name",
				RawJSON: json.RawMessage(`{"tag":"dup-name","type":"trojan","server":"2.2.2.2","server_port":443,"password":"p2"}`),
			},
		},
		{
			rank: rankSelf,
			candidate: Candidate{
				Origin:  state.OriginSelf,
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

	got, keptDetours, err := dedupeAndPrune(items, detours, nil)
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
		t.Errorf("expected self to keep exact tag, got sub=%q self=%q", got[1].BaseTag, got[2].BaseTag)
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

	bin := writeFakeUniConverter(t, fakeUniConverterSpec{
		FailOnStdinSubstr: "<html>",
		Stdout:            `{"outbounds":[]}`,
	})
	convert := func(ctx context.Context, payload []byte) ([]byte, error) {
		return convertPayloadToHiddify(ctx, bin, payload, maxSubBytes)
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
	rawSize, converted, err := fetchURL(context.Background(), client, srv.URL+"/sub?token=supersecret", 3, noWait, convert)
	if err != nil {
		t.Fatalf("fetchURL() error: %v", err)
	}
	if rawSize != int64(len("proxies: []\n")) || string(converted) != `{"outbounds":[]}` {
		t.Fatalf("unexpected rawSize=%d converted=%q", rawSize, string(converted))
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

	// Explicit empty proxies: [] and outbounds: [] must stop immediately without retrying.
	for _, emptyBody := range []string{"proxies: []\n", `{"outbounds":[]}`} {
		var hits atomic.Int32
		emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(emptyBody))
		}))
		_, _, err := fetchURL(context.Background(), client, emptySrv.URL, 3, noWait, convert)
		emptySrv.Close()
		if err != nil || hits.Load() != 1 {
			t.Fatalf("empty body %q: hits=%d err=%v, want hits=1 err=nil", emptyBody, hits.Load(), err)
		}
	}

	// Candidate fallback: today returns 404, yesterday succeeds.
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
	}, 2, noWait, convert)
	if err != nil || !strings.HasSuffix(used, "/20260306.yaml?token=supersecret") {
		t.Fatalf("fetchSlot() used=%q err=%v, want yesterday fallback", used, err)
	}
	if todayHits.Load() != 1 || ydayHits.Load() != 1 {
		t.Fatalf("expected 1 hit each without retrying 404, got today=%d yday=%d", todayHits.Load(), ydayHits.Load())
	}

	// Token redaction when all candidates fail.
	_, _, _, err = fetchSlot(context.Background(), client, []string{
		fallbackSrv.URL + "/20260307.yaml?token=secretA",
		fallbackSrv.URL + "/missing.yaml?token=secretB",
	}, 0, noWait, convert)
	if err == nil || strings.Contains(err.Error(), "secretA") || strings.Contains(err.Error(), "secretB") {
		t.Fatalf("fetchSlot() error leaked secret token: %v", err)
	}

	// Partial failure in Run preserves self nodes and redacts token.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer deadSrv.Close()

	passBin := writeFakeUniConverter(t, fakeUniConverterSpec{})
	selfPath := filepath.Join(t.TempDir(), "self.json")
	if err := os.WriteFile(selfPath, []byte(`{"outbounds":[{"tag":"azure-naive","type":"naive","server":"198.51.100.10","server_port":443}]}`), 0o600); err != nil {
		t.Fatalf("write self.json: %v", err)
	}
	res, err := Run(context.Background(), Options{
		SubURLs:         []string{deadSrv.URL + "/sub?token=supersecret"},
		SelfPaths:       []string{selfPath},
		UniConverterBin: passBin,
		SubFetchTimeout: 2 * time.Second,
		SubFetchRetries: 0,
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
		if _, _, err := fetchURL(context.Background(), rtClient, "https://sub.example.com/sub?token=secret", 3, noWait, convert); err == nil {
			t.Fatal("expected transport error")
		}
		if hits.Load() != 2 {
			t.Fatalf("transport failure hits = %d, want 2 (1 initial + 1 retry)", hits.Load())
		}

		hits.Store(0)
		if _, _, err := fetchURL(context.Background(), rtClient, "https://sub.example.com/sub?token=secret", 0, noWait, convert); err == nil {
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
		if _, _, err := fetchURL(context.Background(), mixedClient, "https://sub.example.com/sub?token=secret", 3, noWait, convert); err == nil {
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

	passBin := writeFakeUniConverter(t, fakeUniConverterSpec{})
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
		UniConverterBin:     passBin,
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
			rank: rankFreshSub,
			candidate: Candidate{
				Origin:  state.OriginSubscription,
				Kind:    state.KindOutbound,
				BaseTag: "relay",
				RawJSON: json.RawMessage(`{"tag":"relay","type":"vless","server":"2.2.2.2","server_port":443,"uuid":"u2"}`),
			},
		},
		{
			rank: rankSelf,
			candidate: Candidate{
				Origin:  state.OriginSelf,
				Kind:    state.KindOutbound,
				BaseTag: "relay",
				RawJSON: json.RawMessage(`{"tag":"relay","type":"naive","server":"3.3.3.3","server_port":443,"password":"p3"}`),
				IsSelf:  true,
			},
		},
		{
			rank: rankFreshSub,
			candidate: Candidate{
				Origin:    state.OriginSubscription,
				Kind:      state.KindOutbound,
				BaseTag:   "exit",
				DetourTag: "relay",
				RawJSON:   json.RawMessage(`{"tag":"exit","type":"ss","server":"4.4.4.4","server_port":443,"detour":"relay"}`),
			},
		},
	}
	got, _, err := dedupeAndPrune(items, nil, nil)
	if err != nil {
		t.Fatalf("dedupeAndPrune() error: %v", err)
	}
	if got[1].BaseTag != "relay" || got[0].BaseTag != "relay_2" {
		t.Fatalf("expected detour target self relay to keep exact tag, got sub=%q self=%q", got[0].BaseTag, got[1].BaseTag)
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

func TestRunSelfConversionFailureIsFatal(t *testing.T) {
	selfPath := filepath.Join(t.TempDir(), "broken.yaml")
	if err := os.WriteFile(selfPath, []byte("not-a-valid-config"), 0o600); err != nil {
		t.Fatalf("write broken.yaml: %v", err)
	}
	failBin := writeFakeUniConverter(t, fakeUniConverterSpec{
		AlwaysFail: true,
		FailStderr: "bad input",
	})
	if _, err := Run(context.Background(), Options{
		SelfPaths:       []string{selfPath},
		UniConverterBin: failBin,
	}); err == nil || !strings.Contains(err.Error(), "bad input") {
		t.Fatalf("expected fatal self conversion error, got %v", err)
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

	got, _, err := dedupeAndPrune(items, nil, nil)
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
