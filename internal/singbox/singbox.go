// Package singbox provides shared helpers for sing-box outbound JSON processing and bounded subprocess output capture.
package singbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// PruneDetours returns detour outbounds transitively referenced by initialNeeded, preserving input order and deduplicating by tag.
func PruneDetours(rawDetours []json.RawMessage, initialNeeded map[string]bool) []json.RawMessage {
	if len(rawDetours) == 0 || len(initialNeeded) == 0 {
		return nil
	}

	type detourEntry struct {
		detour string
		raw    json.RawMessage
	}
	byTag := make(map[string]detourEntry, len(rawDetours))
	order := make([]string, 0, len(rawDetours))
	for _, raw := range rawDetours {
		var hdr struct {
			Tag    string `json:"tag"`
			Detour string `json:"detour"`
		}
		if err := json.Unmarshal(raw, &hdr); err != nil || hdr.Tag == "" {
			continue
		}
		if _, exists := byTag[hdr.Tag]; exists {
			continue
		}
		byTag[hdr.Tag] = detourEntry{
			detour: hdr.Detour,
			raw:    raw,
		}
		order = append(order, hdr.Tag)
	}

	needed := make(map[string]bool, len(initialNeeded))
	queue := make([]string, 0, len(initialNeeded))
	enqueue := func(tag string) {
		if tag != "" && !needed[tag] {
			needed[tag] = true
			queue = append(queue, tag)
		}
	}
	for tag := range initialNeeded {
		enqueue(tag)
	}
	for len(queue) > 0 {
		tag := queue[0]
		queue = queue[1:]
		if entry, ok := byTag[tag]; ok {
			enqueue(entry.detour)
		}
	}

	var kept []json.RawMessage
	for _, tag := range order {
		if needed[tag] {
			kept = append(kept, byTag[tag].raw)
		}
	}
	return kept
}

// DefaultNaiveStreamReceiveWindow bounds naive per-stream receive buffers during concurrent probes
const DefaultNaiveStreamReceiveWindow = 8 << 20

// PinLegacyVMessTCP forces network="tcp" on alter_id > 0 VMess outbounds because legacy VMess drops non-DNS UDP.
func PinLegacyVMessTCP(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return raw, false, err
	}
	typ, err := optionalString(obj, "type")
	if err != nil || !strings.EqualFold(typ, "vmess") {
		return raw, false, err
	}
	rawAlterID, exists := obj["alter_id"]
	if !exists || isJSONNull(rawAlterID) {
		return raw, false, nil
	}
	var alterID float64
	if err := json.Unmarshal(rawAlterID, &alterID); err != nil {
		return raw, false, fmt.Errorf("invalid alter_id: %w", err)
	}
	if alterID <= 0 {
		return raw, false, nil
	}
	obj["network"] = json.RawMessage(`"tcp"`)
	out, err := json.Marshal(obj)
	if err != nil {
		return raw, false, fmt.Errorf("marshal outbound: %w", err)
	}
	return json.RawMessage(out), true, nil
}

// CapNaiveStreamWindow sets stream_receive_window to DefaultNaiveStreamReceiveWindow on naive outbounds when absent or null
func CapNaiveStreamWindow(raw json.RawMessage) (json.RawMessage, bool, error) {
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return raw, false, err
	}
	typ, err := optionalString(obj, "type")
	if err != nil || !strings.EqualFold(typ, "naive") {
		return raw, false, err
	}
	if existing, exists := obj["stream_receive_window"]; exists && !isJSONNull(existing) {
		return raw, false, nil
	}
	obj["stream_receive_window"] = json.RawMessage(strconv.Itoa(DefaultNaiveStreamReceiveWindow))
	out, err := json.Marshal(obj)
	if err != nil {
		return raw, false, fmt.Errorf("marshal outbound: %w", err)
	}
	return json.RawMessage(out), true, nil
}

func decodeJSONObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("decode json object: %w", err)
	}
	if obj == nil {
		return nil, errors.New("decode json object: expected object, got null")
	}
	return obj, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func optionalString(obj map[string]json.RawMessage, key string) (string, error) {
	raw, exists := obj[key]
	if !exists || isJSONNull(raw) {
		return "", nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("field %q must be string: %w", key, err)
	}
	return value, nil
}

// LimitedBuffer retains up to limit bytes written to it while discarding overflow.
type LimitedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

// NewLimitedBuffer creates a LimitedBuffer that keeps at most limit bytes.
func NewLimitedBuffer(limit int) *LimitedBuffer {
	return &LimitedBuffer{limit: limit}
}

func (b *LimitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *LimitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
