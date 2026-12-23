package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr bool
		check   func(t *testing.T, cfg Config)
	}{
		{
			name: "defaults on empty file",
			yaml: "",
			check: func(t *testing.T, cfg Config) {
				if !cfg.UseLastResult {
					t.Error("UseLastResult = false, want true")
				}
				if cfg.Timeout() != 5*time.Second {
					t.Errorf("Timeout() = %v, want 5s", cfg.Timeout())
				}
				if cfg.Concurrent != 10 {
					t.Errorf("Concurrent = %d, want 10", cfg.Concurrent)
				}
				if cfg.LivenessConcurrency != 0 {
					t.Errorf("LivenessConcurrency = %d, want 0", cfg.LivenessConcurrency)
				}
				if cfg.SpeedConcurrency != 0 {
					t.Errorf("SpeedConcurrency = %d, want 0", cfg.SpeedConcurrency)
				}
				if cfg.MediaConcurrency != 0 {
					t.Errorf("MediaConcurrency = %d, want 0", cfg.MediaConcurrency)
				}
				if cfg.SubnetConcurrency != 0 {
					t.Errorf("SubnetConcurrency = %d, want 0", cfg.SubnetConcurrency)
				}
				if cfg.MinSpeedKBps != 512 {
					t.Errorf("MinSpeedKBps = %d, want 512", cfg.MinSpeedKBps)
				}
				if cfg.DownloadTimeout() != 5*time.Second {
					t.Errorf("DownloadTimeout() = %v, want 5s", cfg.DownloadTimeout())
				}
				if cfg.DownloadMB != 4 {
					t.Errorf("DownloadMB = %d, want 4", cfg.DownloadMB)
				}
				if cfg.SSEDuration() != 4*time.Second || cfg.SSEMaxGap() != 2*time.Second {
					t.Errorf("unexpected default SSE durations: %v / %v", cfg.SSEDuration(), cfg.SSEMaxGap())
				}
				if cfg.SubFetchTimeout() != 10*time.Second {
					t.Errorf("SubFetchTimeout() = %v, want 10s", cfg.SubFetchTimeout())
				}
				if cfg.SubFetchRetries != 2 {
					t.Errorf("SubFetchRetries = %d, want 2", cfg.SubFetchRetries)
				}
				if !cfg.HasPlatform("SSE") || !cfg.HasPlatform("claude") {
					t.Error("expected default platforms to include sse and claude")
				}
			},
		},
		{
			name: "explicit overrides including zero values",
			yaml: `
use-last-result: false
timeout-ms: 4500
concurrent: 20
liveness-concurrency: 16
speed-concurrency: 4
media-concurrency: 8
subnet-concurrency: 1
min-speed-kbps: 0
download-timeout-sec: 20
download-mb: 5
total-speed-limit-mbps: 100
speed-test-url: ""
sse-url: "https://example.com/events"
sse-duration-sec: 8
sse-max-gap-sec: 2
ssh-target: "example.com:2222"
sub-fetch-timeout-sec: 30
sub-fetch-retries: 0
platforms:
  - openai
`,
			check: func(t *testing.T, cfg Config) {
				if cfg.UseLastResult {
					t.Error("UseLastResult = true, want false")
				}
				if cfg.Concurrent != 20 {
					t.Errorf("Concurrent = %d, want 20", cfg.Concurrent)
				}
				if cfg.LivenessConcurrency != 16 || cfg.SpeedConcurrency != 4 || cfg.MediaConcurrency != 8 || cfg.SubnetConcurrency != 1 {
					t.Errorf("unexpected explicit concurrencies: live=%d speed=%d media=%d subnet=%d", cfg.LivenessConcurrency, cfg.SpeedConcurrency, cfg.MediaConcurrency, cfg.SubnetConcurrency)
				}
				if cfg.MinSpeedKBps != 0 {
					t.Errorf("MinSpeedKBps = %d, want 0", cfg.MinSpeedKBps)
				}
				if cfg.SpeedTestURL != "" {
					t.Errorf("SpeedTestURL = %q, want empty", cfg.SpeedTestURL)
				}
				if cfg.DownloadTimeout() != 20*time.Second {
					t.Errorf("DownloadTimeout() = %v, want 20s", cfg.DownloadTimeout())
				}
				if cfg.SSEDuration() != 8*time.Second || cfg.SSEMaxGap() != 2*time.Second {
					t.Errorf("unexpected SSE durations: %v / %v", cfg.SSEDuration(), cfg.SSEMaxGap())
				}
				if cfg.SubFetchTimeout() != 30*time.Second {
					t.Errorf("SubFetchTimeout() = %v, want 30s", cfg.SubFetchTimeout())
				}
				if cfg.HasPlatform("sse") || !cfg.HasPlatform("openai") {
					t.Errorf("unexpected Platforms: %v", cfg.Platforms)
				}
			},
		},
		{
			name:    "unknown field rejected",
			yaml:    "unknown-key: 1\n",
			wantErr: true,
		},
		{
			name:    "zero concurrent rejected",
			yaml:    "concurrent: 0\n",
			wantErr: true,
		},
		{
			name:    "negative liveness concurrency rejected",
			yaml:    "liveness-concurrency: -1\n",
			wantErr: true,
		},
		{
			name:    "negative speed concurrency rejected",
			yaml:    "speed-concurrency: -1\n",
			wantErr: true,
		},
		{
			name:    "negative media concurrency rejected",
			yaml:    "media-concurrency: -1\n",
			wantErr: true,
		},
		{
			name:    "negative subnet concurrency rejected",
			yaml:    "subnet-concurrency: -1\n",
			wantErr: true,
		},
		{
			name:    "negative min speed rejected",
			yaml:    "min-speed-kbps: -1\n",
			wantErr: true,
		},
		{
			name:    "sse max gap exceeding duration rejected",
			yaml:    "sse-duration-sec: 3\nsse-max-gap-sec: 4\n",
			wantErr: true,
		},
		{
			name:    "invalid speed test scheme rejected",
			yaml:    "speed-test-url: \"ftp://example.com/file\"\n",
			wantErr: true,
		},
		{
			name:    "duration overflow rejected",
			yaml:    "sub-fetch-timeout-sec: 9223372037\n",
			wantErr: true,
		},
		{
			name:    "zero download timeout rejected when speed test enabled",
			yaml:    "speed-test-url: \"random\"\ndownload-timeout-sec: 0\n",
			wantErr: true,
		},
		{
			name:    "zero download mb rejected when speed test enabled",
			yaml:    "speed-test-url: \"random\"\ndownload-mb: 0\n",
			wantErr: true,
		},
		{
			name:    "invalid ssh target rejected",
			yaml:    "ssh-target: \"github.com\"\n",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "check.yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write temp config: %v", err)
			}
			cfg, err := Load(p)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Load() err = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && tc.check != nil {
				tc.check(t, cfg)
			}
		})
	}
}

func TestExpandDatePlaceholders(t *testing.T) {
	now := time.Date(2026, time.March, 7, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		in   string
		want string
	}{
		{"https://a.test/{Ymd}.yaml", "https://a.test/20260307.yaml"},
		{"https://a.test/{ymd}.yaml", "https://a.test/20260307.yaml"},
		{"https://a.test/{Y}-{m}-{d}.yaml", "https://a.test/2026-03-07.yaml"},
		{"https://a.test/{y-m-d}.yaml", "https://a.test/2026-03-07.yaml"},
		{"https://a.test/{y_m_d}.yaml", "https://a.test/2026_03_07.yaml"},
		{"https://a.test/{mm}/{dd}/{m}/{d}", "https://a.test/03/07/3/7"},
	}

	for _, tc := range tests {
		if got := expandDatePlaceholders(tc.in, now); got != tc.want {
			t.Errorf("expandDatePlaceholders(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLoadSubs(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "subs.yaml")
	content := `
sub-store-path: "/legacy-secret-path"
github-token: "ignored"
sub-urls:
  - "https://sub.example.com/a?token=1"
  - "   "
  - "http://sub2.example.com/b"
`
	if err := os.WriteFile(validPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write subs file: %v", err)
	}
	got, err := LoadSubs(validPath)
	if err != nil {
		t.Fatalf("LoadSubs() unexpected error: %v", err)
	}
	want := []string{"https://sub.example.com/a?token=1", "http://sub2.example.com/b"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("LoadSubs() = %v, want %v", got, want)
	}

	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("sub-urls:\n  - file:///etc/passwd\n"), 0o600); err != nil {
		t.Fatalf("write bad subs file: %v", err)
	}
	if _, err := LoadSubs(badPath); err == nil {
		t.Fatal("LoadSubs() expected error for non-http scheme")
	}

	malformedPath := filepath.Join(dir, "malformed.yaml")
	if err := os.WriteFile(malformedPath, []byte("sub-urls:\n  - \"https://sub.example.com/a?token=supersecret\x7f\"\n"), 0o600); err != nil {
		t.Fatalf("write malformed subs file: %v", err)
	}
	if _, err := LoadSubs(malformedPath); err == nil {
		t.Fatal("LoadSubs() expected error for malformed URL")
	} else if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("LoadSubs() leaked secret token in error: %v", err)
	}
}

func TestLoadSubCandidates(t *testing.T) {
	now := time.Date(2026, time.March, 7, 12, 0, 0, 0, time.UTC)
	got, err := buildSubCandidates([]string{
		"https://sub.example.com/static?token=1",
		"   ",
		"https://sub.example.com/{Ymd}.yaml",
		"https://sub.example.com/{Y}-{m}-{d}.yaml",
		"https://sub.example.com/{y_m_d}.yaml",
		"https://sub.example.com/{mm}/{dd}.yaml",
		"https://sub.example.com/{m}/{d}.yaml",
		"https://sub.example.com/{ymd}.yaml",
		"https://sub.example.com/{y-m-d}.yaml",
	}, now)
	if err != nil {
		t.Fatalf("buildSubCandidates() unexpected error: %v", err)
	}
	want := [][]string{
		{"https://sub.example.com/static?token=1"},
		{"https://sub.example.com/20260307.yaml", "https://sub.example.com/20260306.yaml"},
		{"https://sub.example.com/2026-03-07.yaml", "https://sub.example.com/2026-03-06.yaml"},
		{"https://sub.example.com/2026_03_07.yaml", "https://sub.example.com/2026_03_06.yaml"},
		{"https://sub.example.com/03/07.yaml", "https://sub.example.com/03/06.yaml"},
		{"https://sub.example.com/3/7.yaml", "https://sub.example.com/3/6.yaml"},
		{"https://sub.example.com/20260307.yaml", "https://sub.example.com/20260306.yaml"},
		{"https://sub.example.com/2026-03-07.yaml", "https://sub.example.com/2026-03-06.yaml"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("buildSubCandidates() = %v, want %v", got, want)
	}

	// Dedupe when placeholders expand to the same value across today and yesterday
	deduped, err := buildSubCandidates([]string{"https://sub.example.com/{mm}/list.yaml"}, now)
	if err != nil {
		t.Fatalf("buildSubCandidates() month-only error: %v", err)
	}
	wantDeduped := [][]string{{"https://sub.example.com/03/list.yaml"}}
	if !reflect.DeepEqual(deduped, wantDeduped) {
		t.Fatalf("buildSubCandidates() deduped = %v, want %v", deduped, wantDeduped)
	}

	dir := t.TempDir()
	validPath := filepath.Join(dir, "subs.yaml")
	if err := os.WriteFile(validPath, []byte("sub-urls:\n  - \"https://sub.example.com/{Ymd}.yaml\"\n  - \"https://sub.example.com/plain\"\n"), 0o600); err != nil {
		t.Fatalf("write subs file: %v", err)
	}
	loaded, err := LoadSubCandidates(validPath)
	if err != nil {
		t.Fatalf("LoadSubCandidates() unexpected error: %v", err)
	}
	if len(loaded) != 2 || len(loaded[0]) != 2 || len(loaded[1]) != 1 {
		t.Fatalf("LoadSubCandidates() unexpected shape: %v", loaded)
	}

	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("sub-urls:\n  - \"ftp://sub.example.com/a?token=supersecret\"\n"), 0o600); err != nil {
		t.Fatalf("write bad subs file: %v", err)
	}
	if _, err := LoadSubCandidates(badPath); err == nil {
		t.Fatal("LoadSubCandidates() expected error for non-http scheme")
	} else if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("LoadSubCandidates() leaked secret token in error: %v", err)
	}

	malformedPath := filepath.Join(dir, "malformed.yaml")
	if err := os.WriteFile(malformedPath, []byte("sub-urls:\n  - \"https://sub.example.com/{Ymd}?token=supersecret\x7f\"\n"), 0o600); err != nil {
		t.Fatalf("write malformed subs file: %v", err)
	}
	if _, err := LoadSubCandidates(malformedPath); err == nil {
		t.Fatal("LoadSubCandidates() expected error for malformed URL")
	} else if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("LoadSubCandidates() leaked secret token in error: %v", err)
	}
}
