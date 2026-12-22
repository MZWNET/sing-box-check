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
				if cfg.Timeout() != 6*time.Second {
					t.Errorf("Timeout() = %v, want 6s", cfg.Timeout())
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
