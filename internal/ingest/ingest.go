// Package ingest fetches subscriptions, normalizes share URIs, converts Clash inputs via clash2sing-box, loads sing-box fragments, and deduplicates candidates.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mzwing/sing-box-check/internal/singbox"
	"github.com/mzwing/sing-box-check/internal/state"
)

const (
	maxTotalSubBytes           = 128 << 20
	maxStderrBytes             = 4 << 10
	defaultSubFetchConcurrency = 8
	geoStubPrefix              = "__sbc_geo_"
)

// ProgressPhase identifies the current ingestion stage
type ProgressPhase string

const (
	PhaseFetch   ProgressPhase = "fetch"
	PhaseConvert ProgressPhase = "convert"
	PhaseDone    ProgressPhase = "done"
)

// ProgressEvent reports ingestion progress snapshots
type ProgressEvent struct {
	Phase      ProgressPhase
	SubsDone   int
	SubsTotal  int
	SubsOK     int
	Candidates int
	SelfCount  int
}

// Candidate represents one deduplicated outbound or endpoint ready for probing.
type Candidate struct {
	Origin         string
	Kind           string
	BaseTag        string
	EntryCountry   string
	ServerHost     string
	DetourTag      string
	RawJSON        json.RawMessage
	IsSelf         bool
	FromLastResult bool
}

// Result holds ingested candidates, referenced auxiliary detour outbounds, and non-fatal warnings.
type Result struct {
	Candidates      []Candidate
	DetourOutbounds []json.RawMessage
	Warnings        []string
}

// Options configures candidate ingestion across all configured sources.
type Options struct {
	SubURLs             []string
	SubURLCandidates    [][]string
	SubFetchConcurrency int
	SelfClashPaths      []string
	SelfSingBoxPaths    []string
	PreviousState       *state.File
	EntryGeoDB          string
	Clash2SingBoxBin    string
	SubFetchTimeout     time.Duration
	SubFetchRetries     int
	OnProgress          func(ProgressEvent)
}

type singBoxDoc struct {
	Outbounds []json.RawMessage `json:"outbounds"`
	Endpoints []json.RawMessage `json:"endpoints"`
}

// Run fetches, converts, merges, and deduplicates proxy candidates from all sources.
func Run(ctx context.Context, opts Options) (Result, error) {
	bin := opts.Clash2SingBoxBin
	if bin == "" {
		bin = "clash2sing-box"
	}
	timeout := opts.SubFetchTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	tmpDir, err := os.MkdirTemp("", "sbc-ingest-*")
	if err != nil {
		return Result{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	var (
		res         Result
		ranked      []rankedCandidate
		detour      []json.RawMessage
		progressMu  sync.Mutex
		convertSent bool
		subsTotal   int
		subsOK      int
	)
	emit := func(ev ProgressEvent) {
		if opts.OnProgress == nil {
			return
		}
		progressMu.Lock()
		opts.OnProgress(ev)
		progressMu.Unlock()
	}
	emitConvert := func() {
		if convertSent {
			return
		}
		convertSent = true
		emit(ProgressEvent{
			Phase:     PhaseConvert,
			SubsDone:  subsTotal,
			SubsTotal: subsTotal,
			SubsOK:    subsOK,
		})
	}

	slots := resolveSubSlots(opts)
	subsTotal = len(slots)
	if subsTotal > 0 {
		client := newDirectClient(timeout)
		defer client.CloseIdleConnections()

		slotResults := fetchSubSlots(ctx, client, slots, opts.SubFetchConcurrency, opts.SubFetchRetries, func(done, ok int) {
			emit(ProgressEvent{
				Phase:     PhaseFetch,
				SubsDone:  done,
				SubsTotal: subsTotal,
				SubsOK:    ok,
			})
		})

		var (
			subProxies      []any
			subSingBoxCands []Candidate
			totalSubBytes   int64
		)
		for i, sr := range slotResults {
			if sr.err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("sub-urls[%d]: %v", i, sr.err))
				continue
			}
			if totalSubBytes+sr.rawSize > maxTotalSubBytes {
				res.Warnings = append(res.Warnings, fmt.Sprintf("sub-urls[%d] (%s): aggregate subscription size exceeds 128 MiB limit", i, redactURL(sr.usedURL)))
				break
			}
			totalSubBytes += sr.rawSize
			subsOK++
			subProxies = append(subProxies, sr.parsed.clashProxies...)
			if sr.parsed.singBoxDoc != nil {
				cands, aux, err := extractSingBoxEntries([]labeledSingBoxDoc{{label: fmt.Sprintf("sub-urls[%d]", i), doc: *sr.parsed.singBoxDoc}}, state.OriginSubscription, false, false)
				if err != nil {
					res.Warnings = append(res.Warnings, fmt.Sprintf("sub-urls[%d] (%s): %v", i, redactURL(sr.usedURL), err))
					continue
				}
				subSingBoxCands = append(subSingBoxCands, cands...)
				detour = append(detour, aux...)
			}
		}

		var geoStubs []any
		if opts.EntryGeoDB != "" {
			geoStubs = buildGeoStubs(subSingBoxCands)
		}
		if len(subProxies) > 0 || len(geoStubs) > 0 {
			allProxies := make([]any, 0, len(subProxies)+len(geoStubs))
			allProxies = append(allProxies, subProxies...)
			allProxies = append(allProxies, geoStubs...)
			combined, err := yaml.Marshal(map[string]any{"proxies": allProxies})
			if err != nil {
				return Result{}, fmt.Errorf("marshal subscription proxies: %w", err)
			}
			emitConvert()
			cands, aux, err := convertClashYAML(ctx, bin, opts.EntryGeoDB, tmpDir, "subscription", combined, state.OriginSubscription, false)
			if err != nil {
				return Result{}, fmt.Errorf("convert subscriptions: %w", err)
			}
			if len(geoStubs) > 0 {
				var geoByHost map[string]string
				cands, geoByHost = extractGeoStubResults(cands)
				applyEntryCountries(subSingBoxCands, geoByHost)
			}
			for _, c := range cands {
				ranked = append(ranked, rankedCandidate{candidate: c, rank: rankFreshSub})
			}
			detour = append(detour, aux...)
		}
		for _, c := range subSingBoxCands {
			ranked = append(ranked, rankedCandidate{candidate: c, rank: rankFreshSub})
		}
	}

	if len(opts.SelfClashPaths) > 0 {
		var selfProxies []any
		for _, path := range opts.SelfClashPaths {
			data, err := os.ReadFile(path)
			if err != nil {
				return Result{}, fmt.Errorf("read self-clash %s: %w", path, err)
			}
			clashYAML, err := normalizeToClashYAML(data)
			if err != nil {
				return Result{}, fmt.Errorf("normalize self-clash %s: %w", path, err)
			}
			proxies, err := extractClashProxies(clashYAML)
			if err != nil {
				return Result{}, fmt.Errorf("parse self-clash %s: %w", path, err)
			}
			selfProxies = append(selfProxies, proxies...)
		}
		if len(selfProxies) > 0 {
			combined, err := yaml.Marshal(map[string]any{"proxies": selfProxies})
			if err != nil {
				return Result{}, fmt.Errorf("marshal self-clash proxies: %w", err)
			}
			emitConvert()
			cands, aux, err := convertClashYAML(ctx, bin, opts.EntryGeoDB, tmpDir, "self-clash", combined, state.OriginSelfClash, true)
			if err != nil {
				return Result{}, fmt.Errorf("convert self-clash: %w", err)
			}
			for _, c := range cands {
				ranked = append(ranked, rankedCandidate{candidate: c, rank: rankSelfClash})
			}
			detour = append(detour, aux...)
		}
	}

	if len(opts.SelfSingBoxPaths) > 0 {
		cands, aux, err := loadSelfSingBox(opts.SelfSingBoxPaths)
		if err != nil {
			return Result{}, err
		}
		for _, c := range cands {
			ranked = append(ranked, rankedCandidate{candidate: c, rank: rankSelfSingBox})
		}
		detour = append(detour, aux...)
	}

	if opts.PreviousState != nil {
		for _, n := range opts.PreviousState.Nodes {
			if n.Origin != state.OriginSubscription {
				continue
			}
			obj, err := decodeObject(n.RawJSON)
			if err != nil {
				continue
			}
			baseTag := n.BaseTag
			entryCountry := n.EntryCountry
			if entryCountry == "" {
				var stripped string
				baseTag, stripped = splitEntryCountry(baseTag)
				entryCountry = stripped
			}
			detourTag := n.DetourTag
			if detourTag == "" {
				detourTag = stringField(obj, "detour")
			}
			ranked = append(ranked, rankedCandidate{
				candidate: Candidate{
					Origin:       state.OriginSubscription,
					Kind:         n.Kind,
					BaseTag:      baseTag,
					EntryCountry: entryCountry,
					ServerHost:   stringField(obj, "server"),
					DetourTag:    detourTag,
					RawJSON:      n.RawJSON,
					IsSelf:       false,
				},
				rank: rankCachedSub,
			})
		}
		detour = append(detour, opts.PreviousState.DetourOutbounds...)
	}

	candidates, prunedDetours, err := dedupeAndPrune(ranked, detour)
	if err != nil {
		return Result{}, err
	}
	selfCount := 0
	for _, c := range candidates {
		if c.IsSelf {
			selfCount++
		}
	}
	emit(ProgressEvent{
		Phase:      PhaseDone,
		SubsDone:   subsTotal,
		SubsTotal:  subsTotal,
		SubsOK:     subsOK,
		Candidates: len(candidates),
		SelfCount:  selfCount,
	})
	res.Warnings = append(res.Warnings, missingDetourWarnings(candidates, prunedDetours)...)
	res.Candidates = candidates
	res.DetourOutbounds = prunedDetours
	return res, nil
}

type subSlotResult struct {
	usedURL string
	rawSize int64
	parsed  parsedPayload
	err     error
}

type labeledSingBoxDoc struct {
	label string
	doc   singBoxDoc
}

func resolveSubSlots(opts Options) [][]string {
	if len(opts.SubURLCandidates) > 0 {
		return opts.SubURLCandidates
	}
	if len(opts.SubURLs) == 0 {
		return nil
	}
	slots := make([][]string, len(opts.SubURLs))
	for i, u := range opts.SubURLs {
		slots[i] = []string{u}
	}
	return slots
}

func fetchSubSlots(ctx context.Context, client *http.Client, slots [][]string, concurrency, retries int, onDone func(done, ok int)) []subSlotResult {
	if concurrency <= 0 {
		concurrency = defaultSubFetchConcurrency
	}
	workers := min(len(slots), max(concurrency, 1))
	results := make([]subSlotResult, len(slots))
	jobs := make(chan int, len(slots))
	for i := range slots {
		jobs <- i
	}
	close(jobs)

	var (
		stateMu sync.Mutex
		done    int
		ok      int
		wg      sync.WaitGroup
	)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				usedURL, rawSize, parsed, err := fetchSlot(ctx, client, slots[idx], retries, nil)
				results[idx] = subSlotResult{
					usedURL: usedURL,
					rawSize: rawSize,
					parsed:  parsed,
					err:     err,
				}
				stateMu.Lock()
				done++
				if err == nil {
					ok++
				}
				curDone, curOK := done, ok
				stateMu.Unlock()
				if onDone != nil {
					onDone(curDone, curOK)
				}
			}
		}()
	}
	wg.Wait()
	return results
}

func extractClashProxies(clashYAML []byte) ([]any, error) {
	var doc struct {
		Proxies []any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(clashYAML, &doc); err != nil {
		return nil, err
	}
	return doc.Proxies, nil
}

func convertClashYAML(ctx context.Context, bin, geoDB, tmpDir, label string, yamlBytes []byte, origin string, isSelf bool) ([]Candidate, []json.RawMessage, error) {
	inPath := filepath.Join(tmpDir, label+".yaml")
	outPath := filepath.Join(tmpDir, label+".json")
	if err := os.WriteFile(inPath, yamlBytes, 0o600); err != nil {
		return nil, nil, fmt.Errorf("write %s input: %w", label, err)
	}

	args := []string{"convert", inPath, "--variant", "hiddify"}
	if geoDB != "" {
		args = append(args, "--outbound-entry-geo-db", geoDB)
	}
	args = append(args, "-o", outPath)

	cmd := exec.CommandContext(ctx, bin, args...)
	stderr := singbox.NewLimitedBuffer(maxStderrBytes)
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, nil, fmt.Errorf("%s failed: %w: %s", bin, err, msg)
		}
		return nil, nil, fmt.Errorf("%s failed: %w", bin, err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s output: %w", label, err)
	}
	return parseConvertedDoc(data, origin, isSelf)
}

func parseConvertedDoc(data []byte, origin string, isSelf bool) ([]Candidate, []json.RawMessage, error) {
	var doc singBoxDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse converted json: %w", err)
	}

	selectable := make(map[string]bool)
	var selectableOrder []string
	for _, raw := range doc.Outbounds {
		obj, err := decodeObject(raw)
		if err != nil {
			continue
		}
		if stringField(obj, "type") == "selector" && stringField(obj, "tag") == "proxy" {
			if list, ok := obj["outbounds"].([]any); ok {
				for _, item := range list {
					if tag, ok := item.(string); ok && tag != "urltest-proxy" {
						if !selectable[tag] {
							selectable[tag] = true
							selectableOrder = append(selectableOrder, tag)
						}
					}
				}
			}
			break
		}
	}

	type parsedEntry struct {
		kind   string
		obj    map[string]any
		raw    json.RawMessage
		tag    string
		detour string
	}
	byTag := make(map[string]parsedEntry)
	var aux []json.RawMessage

	addEntries := func(raws []json.RawMessage, kind string) {
		for _, raw := range raws {
			obj, err := decodeObject(raw)
			if err != nil {
				continue
			}
			tag := stringField(obj, "tag")
			typ := stringField(obj, "type")
			if tag == "" || isGroupOrBuiltinType(typ) {
				continue
			}
			entry := parsedEntry{
				kind:   kind,
				obj:    obj,
				raw:    raw,
				tag:    tag,
				detour: stringField(obj, "detour"),
			}
			if selectable[tag] {
				byTag[tag] = entry
			} else {
				aux = append(aux, raw)
			}
		}
	}
	addEntries(doc.Outbounds, state.KindOutbound)
	addEntries(doc.Endpoints, state.KindEndpoint)

	cands := make([]Candidate, 0, len(selectableOrder))
	for _, tag := range selectableOrder {
		entry, ok := byTag[tag]
		if !ok {
			continue
		}
		baseTag, entryCountry := splitEntryCountry(entry.tag)
		raw := entry.raw
		if baseTag != entry.tag {
			var err error
			raw, err = rewriteTag(entry.raw, baseTag)
			if err != nil {
				return nil, nil, err
			}
		}
		cands = append(cands, Candidate{
			Origin:       origin,
			Kind:         entry.kind,
			BaseTag:      baseTag,
			EntryCountry: entryCountry,
			ServerHost:   stringField(entry.obj, "server"),
			DetourTag:    entry.detour,
			RawJSON:      raw,
			IsSelf:       isSelf,
		})
	}
	return cands, aux, nil
}

func loadSelfSingBox(paths []string) ([]Candidate, []json.RawMessage, error) {
	docs := make([]labeledSingBoxDoc, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("read self-singbox %s: %w", path, err)
		}
		var doc singBoxDoc
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, nil, fmt.Errorf("parse self-singbox %s: %w", path, err)
		}
		docs = append(docs, labeledSingBoxDoc{label: path, doc: doc})
	}
	return extractSingBoxEntries(docs, state.OriginSelfSingBox, true, true)
}

func extractSingBoxEntries(docs []labeledSingBoxDoc, origin string, isSelf, strict bool) ([]Candidate, []json.RawMessage, error) {
	type item struct {
		kind   string
		tag    string
		typ    string
		detour string
		server string
		raw    json.RawMessage
	}
	var items []item
	detourRefs := make(map[string]bool)

	for _, ld := range docs {
		collect := func(raws []json.RawMessage, kind string) error {
			for i, raw := range raws {
				obj, err := decodeObject(raw)
				if err != nil {
					if strict {
						return fmt.Errorf("parse self-singbox %s %s[%d]: %w", ld.label, kind, i, err)
					}
					continue
				}
				typ := stringField(obj, "type")
				tag := stringField(obj, "tag")
				if tag == "" || isGroupOrBuiltinType(typ) {
					continue
				}
				d := stringField(obj, "detour")
				if d != "" {
					detourRefs[d] = true
				}
				items = append(items, item{
					kind:   kind,
					tag:    tag,
					typ:    typ,
					detour: d,
					server: stringField(obj, "server"),
					raw:    raw,
				})
			}
			return nil
		}
		if err := collect(ld.doc.Outbounds, state.KindOutbound); err != nil {
			return nil, nil, err
		}
		if err := collect(ld.doc.Endpoints, state.KindEndpoint); err != nil {
			return nil, nil, err
		}
	}

	var (
		cands []Candidate
		aux   []json.RawMessage
	)
	for _, it := range items {
		if it.typ == "shadowtls" && detourRefs[it.tag] {
			aux = append(aux, it.raw)
			continue
		}
		cands = append(cands, Candidate{
			Origin:     origin,
			Kind:       it.kind,
			BaseTag:    it.tag,
			ServerHost: it.server,
			DetourTag:  it.detour,
			RawJSON:    it.raw,
			IsSelf:     isSelf,
		})
	}
	return cands, aux, nil
}

func buildGeoStubs(cands []Candidate) []any {
	seen := make(map[string]bool)
	var stubs []any
	for _, c := range cands {
		if c.EntryCountry != "" {
			continue
		}
		host := strings.TrimSpace(c.ServerHost)
		if host == "" || strings.ContainsAny(host, " \t\r\n") {
			continue
		}
		key := strings.ToLower(host)
		if seen[key] {
			continue
		}
		seen[key] = true
		stubs = append(stubs, map[string]any{
			"name":   geoStubPrefix + host,
			"type":   "socks5",
			"server": host,
			"port":   1080,
		})
	}
	return stubs
}

func extractGeoStubResults(cands []Candidate) ([]Candidate, map[string]string) {
	filtered := make([]Candidate, 0, len(cands))
	var geoByHost map[string]string
	for _, c := range cands {
		if strings.HasPrefix(c.BaseTag, geoStubPrefix) {
			if c.EntryCountry != "" {
				if geoByHost == nil {
					geoByHost = make(map[string]string)
				}
				host := strings.TrimPrefix(c.BaseTag, geoStubPrefix)
				geoByHost[strings.ToLower(host)] = c.EntryCountry
			}
			continue
		}
		filtered = append(filtered, c)
	}
	return filtered, geoByHost
}

func applyEntryCountries(cands []Candidate, geoByHost map[string]string) {
	if len(geoByHost) == 0 {
		return
	}
	for i := range cands {
		if cands[i].EntryCountry != "" {
			continue
		}
		if cc := geoByHost[strings.ToLower(strings.TrimSpace(cands[i].ServerHost))]; cc != "" {
			cands[i].EntryCountry = cc
		}
	}
}

func isGroupOrBuiltinType(typ string) bool {
	switch typ {
	case "selector", "urltest", "balancer", "direct", "block", "dns":
		return true
	default:
		return false
	}
}

func splitEntryCountry(tag string) (string, string) {
	base := tag
	country := ""
	for len(base) > 6 && strings.HasPrefix(base[len(base)-6:], "|IN-") {
		cc := base[len(base)-2:]
		if !isASCIILetter(cc[0]) || !isASCIILetter(cc[1]) {
			break
		}
		if country == "" {
			country = strings.ToUpper(cc)
		}
		base = base[:len(base)-6]
	}
	return base, country
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func decodeObject(raw json.RawMessage) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, fmt.Errorf("expected JSON object")
	}
	return obj, nil
}

func rewriteTag(raw json.RawMessage, tag string) (json.RawMessage, error) {
	obj, err := decodeObject(raw)
	if err != nil {
		return nil, err
	}
	obj["tag"] = tag
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}
