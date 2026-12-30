// Package state defines and atomically persists the evaluated node state shared between check and build.
package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// OriginSubscription identifies a node loaded from a remote subscription URL.
	OriginSubscription = "subscription"
	// OriginSelf identifies a node loaded from a local self-hosted config file.
	OriginSelf = "self"

	// KindOutbound identifies a sing-box outbound entry.
	KindOutbound = "outbound"
	// KindEndpoint identifies a sing-box endpoint entry.
	KindEndpoint = "endpoint"

	// CFStatusNonCF indicates the exit IP is not behind Cloudflare and CF matches or is absent.
	CFStatusNonCF = "non-cf"
	// CFStatusSame indicates Cloudflare is reachable and matches the exit country or owns the exit IP.
	CFStatusSame = "cf-same"
	// CFStatusDiff indicates Cloudflare sees a different country than the non-CF exit IP check.
	CFStatusDiff = "cf-diff"
	// CFStatusBlocked indicates Cloudflare trace endpoints could not be reached.
	CFStatusBlocked = "cf-blocked"
)

// File stores the result of a sing-box-check run.
type File struct {
	CheckedAt       time.Time         `json:"checked_at"`
	Nodes           []EvaluatedNode   `json:"nodes"`
	DetourOutbounds []json.RawMessage `json:"detour_outbounds,omitempty"`
}

// EvaluatedNode stores a surviving candidate node and its measured probe attributes.
type EvaluatedNode struct {
	Origin        string          `json:"origin"`
	Kind          string          `json:"kind"`
	BaseTag       string          `json:"base_tag"`
	RawJSON       json.RawMessage `json:"raw_json"`
	DetourTag     string          `json:"detour_tag,omitempty"`
	ColdRTTMs     int64           `json:"cold_rtt_ms,omitempty"`
	ReusedRTTMs   int64           `json:"reused_rtt_ms,omitempty"`
	SpeedKBps     int64           `json:"speed_kbps,omitempty"`
	ExitIP        string          `json:"exit_ip,omitempty"`
	ExitCountry   string          `json:"exit_country,omitempty"`
	CFStatus      string          `json:"cf_status,omitempty"`
	CFCountry     string          `json:"cf_country,omitempty"`
	EntryCountry  string          `json:"entry_country,omitempty"`
	IPRiskPercent int             `json:"ip_risk_percent"`
	OpenAI        string          `json:"openai,omitempty"`
	Claude        string          `json:"claude,omitempty"`
	Gemini        string          `json:"gemini,omitempty"`
	GeminiRegion  string          `json:"gemini_region,omitempty"`
	Copilot       bool            `json:"copilot,omitempty"`
	YouTube       string          `json:"youtube,omitempty"`
	YouTubeRegion string          `json:"youtube_region,omitempty"`
	Netflix       string          `json:"netflix,omitempty"`
	Disney        bool            `json:"disney,omitempty"`
	TikTokRegion  string          `json:"tiktok_region,omitempty"`
	SSH           bool            `json:"ssh,omitempty"`
	SSE           bool            `json:"sse,omitempty"`
}

// Load reads and parses a state File from path.
func Load(path string) (File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, fmt.Errorf("read state %s: %w", path, err)
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return File{}, fmt.Errorf("parse state %s: %w", path, err)
	}
	for i := range f.Nodes {
		switch f.Nodes[i].Origin {
		case "self-clash", "self-singbox":
			f.Nodes[i].Origin = OriginSelf
		}
	}
	return f, nil
}

// Save writes f to path atomically with 0600 permissions.
func Save(path string, f File) error {
	return WriteJSONAtomic(path, f)
}

// WriteJSONAtomic writes v as indented JSON to path atomically with 0700 parent directories and 0600 file permissions.
func WriteJSONAtomic(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".sbc-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file %s: %w", tmpPath, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	cleanup = false
	return nil
}
