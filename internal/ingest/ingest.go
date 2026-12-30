// Package ingest fetches subscriptions, converts inputs via uniconverter, and deduplicates candidates.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mzwing/sing-box-check/internal/singbox"
	"github.com/mzwing/sing-box-check/internal/state"
)

const (
	maxTotalSubBytes           = 128 << 20
	maxEmptyPayloadProbeBytes  = 4 << 10
	maxStderrBytes             = 4 << 10
	defaultSubFetchConcurrency = 8
)

var (
	errPermanentConvert     = errors.New("permanent conversion failure")
	errConverterUnavailable = errors.New("uniconverter unavailable")
)

// ProgressPhase identifies the current ingestion stage.
type ProgressPhase string

const (
	PhaseFetch   ProgressPhase = "fetch"
	PhaseConvert ProgressPhase = "convert"
	PhaseDone    ProgressPhase = "done"
)

// ProgressEvent reports ingestion progress snapshots.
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
	SelfPaths           []string
	PreviousState       *state.File
	EntryGeoDB          string
	UniConverterBin     string
	SubFetchTimeout     time.Duration
	SubFetchRetries     int
	OnProgress          func(ProgressEvent)
}

type parsedHiddifyDoc struct {
	outbounds []map[string]any
	endpoints []map[string]any
	raw       []byte
	dirty     bool
}

func (d *parsedHiddifyDoc) hasEntries() bool {
	return len(d.outbounds) > 0 || len(d.endpoints) > 0
}

func (d *parsedHiddifyDoc) encodedBytes() ([]byte, error) {
	if !d.dirty {
		return d.raw, nil
	}
	obj := make(map[string]any, 2)
	obj["outbounds"] = d.outbounds
	if obj["outbounds"] == nil {
		obj["outbounds"] = []map[string]any{}
	}
	if len(d.endpoints) > 0 {
		obj["endpoints"] = d.endpoints
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("marshal hiddify json: %w", err)
	}
	d.raw = encoded
	d.dirty = false
	return encoded, nil
}

// Run fetches, converts, merges, and deduplicates proxy candidates from all sources.
func Run(ctx context.Context, opts Options) (Result, error) {
	bin := opts.UniConverterBin
	if bin == "" {
		bin = "uniconverter"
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
		subBudget   atomic.Int64
	)
	reservedTags := make(map[string]bool)
	reservedAuxTags := make(map[string]bool)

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
	convertSub := func(convCtx context.Context, payload []byte) ([]byte, error) {
		used := subBudget.Add(int64(len(payload)))
		if used > maxTotalSubBytes {
			subBudget.Add(-int64(len(payload)))
			return nil, fmt.Errorf("%w: aggregate subscription size exceeds 128 MiB limit", errPermanentConvert)
		}
		remaining := maxTotalSubBytes - used
		maxOut := min(int64(maxSubBytes), remaining)
		out, err := convertPayloadToHiddify(convCtx, bin, payload, int(maxOut))
		if err != nil {
			subBudget.Add(-int64(len(payload)))
			return nil, err
		}
		if subBudget.Add(int64(len(out))) > maxTotalSubBytes {
			subBudget.Add(-int64(len(payload) + len(out)))
			return nil, fmt.Errorf("%w: aggregate subscription size exceeds 128 MiB limit", errPermanentConvert)
		}
		return out, nil
	}

	slots := resolveSubSlots(opts)
	subsTotal = len(slots)
	if subsTotal > 0 {
		client := newDirectClient(timeout)
		defer client.CloseIdleConnections()

		slotResults := fetchSubSlots(ctx, client, slots, opts.SubFetchConcurrency, opts.SubFetchRetries, convertSub, func(done, ok int) {
			emit(ProgressEvent{
				Phase:     PhaseFetch,
				SubsDone:  done,
				SubsTotal: subsTotal,
				SubsOK:    ok,
			})
		})

		subRawDocs := make([][]byte, 0, len(slotResults))
		for i, sr := range slotResults {
			if sr.err != nil {
				if errors.Is(sr.err, errConverterUnavailable) {
					return Result{}, sr.err
				}
				res.Warnings = append(res.Warnings, fmt.Sprintf("sub-urls[%d]: %v", i, sr.err))
				continue
			}
			subsOK++
			subRawDocs = append(subRawDocs, sr.converted)
		}

		subDocs, err := parseAndDisambiguateDocs(subRawDocs, reservedTags, reservedAuxTags)
		if err != nil {
			return Result{}, fmt.Errorf("disambiguate subscription detours: %w", err)
		}
		if opts.EntryGeoDB != "" {
			geoDocs, ran, err := annotateBatchWithGeo(ctx, bin, opts.EntryGeoDB, tmpDir, "subscription", subDocs, emitConvert)
			if err != nil {
				return Result{}, fmt.Errorf("annotate subscription entry geo: %w", err)
			}
			if ran {
				subDocs = geoDocs
			}
		}
		cands, aux, err := extractCandidatesFromDocs(subDocs, state.OriginSubscription, false)
		if err != nil {
			return Result{}, fmt.Errorf("parse subscription output: %w", err)
		}
		for _, c := range cands {
			ranked = append(ranked, rankedCandidate{candidate: c, rank: rankFreshSub})
		}
		detour = append(detour, aux...)
	}

	if len(opts.SelfPaths) > 0 {
		emitConvert()
		selfRawDocs := make([][]byte, 0, len(opts.SelfPaths))
		for _, path := range opts.SelfPaths {
			data, err := readFileBounded(path, maxTotalSubBytes)
			if err != nil {
				return Result{}, fmt.Errorf("read self %s: %w", path, err)
			}
			converted, err := convertPayloadToHiddify(ctx, bin, data, maxTotalSubBytes)
			if err != nil {
				return Result{}, fmt.Errorf("convert self %s: %w", path, err)
			}
			selfRawDocs = append(selfRawDocs, converted)
		}
		selfDocs, err := parseAndDisambiguateDocs(selfRawDocs, reservedTags, reservedAuxTags)
		if err != nil {
			return Result{}, fmt.Errorf("disambiguate self detours: %w", err)
		}
		if opts.EntryGeoDB != "" {
			geoDocs, ran, err := annotateBatchWithGeo(ctx, bin, opts.EntryGeoDB, tmpDir, "self", selfDocs, nil)
			if err != nil {
				return Result{}, fmt.Errorf("annotate self entry geo: %w", err)
			}
			if ran {
				selfDocs = geoDocs
			}
		}
		cands, aux, err := extractCandidatesFromDocs(selfDocs, state.OriginSelf, true)
		if err != nil {
			return Result{}, fmt.Errorf("parse self output: %w", err)
		}
		for _, c := range cands {
			ranked = append(ranked, rankedCandidate{candidate: c, rank: rankSelf})
		}
		detour = append(detour, aux...)
	}

	if opts.PreviousState != nil {
		prevCands, prevAux, err := loadPreviousStateCandidates(opts.PreviousState, reservedTags, reservedAuxTags)
		if err != nil {
			return Result{}, fmt.Errorf("load previous state detours: %w", err)
		}
		for _, c := range prevCands {
			ranked = append(ranked, rankedCandidate{candidate: c, rank: rankCachedSub})
		}
		detour = append(detour, prevAux...)
	}

	candidates, prunedDetours, err := dedupeAndPrune(ranked, detour, reservedAuxTags)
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
	usedURL   string
	rawSize   int64
	converted []byte
	err       error
}

type cappedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		b.overflow = true
		return 0, fmt.Errorf("output exceeds %d byte limit", b.limit)
	}
	return b.buf.Write(p)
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

func fetchSubSlots(ctx context.Context, client *http.Client, slots [][]string, concurrency, retries int, convert payloadConverter, onDone func(done, ok int)) []subSlotResult {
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
				usedURL, rawSize, converted, err := fetchSlot(ctx, client, slots[idx], retries, nil, convert)
				results[idx] = subSlotResult{
					usedURL:   usedURL,
					rawSize:   rawSize,
					converted: converted,
					err:       err,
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

func readFileBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
	}()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds %d byte limit", limit)
	}
	return data, nil
}

func stripBOMAndDataURI(data []byte) []byte {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) > 5 && strings.EqualFold(string(trimmed[:5]), "data:") {
		if comma := bytes.IndexByte(trimmed, ','); comma > 5 {
			meta := strings.ToLower(string(trimmed[5:comma]))
			if strings.HasSuffix(meta, ";base64") {
				return bytes.TrimSpace(trimmed[comma+1:])
			}
		}
	}
	return trimmed
}

func isExplicitEmptyPayload(data []byte) bool {
	if len(data) == 0 || len(data) > maxEmptyPayloadProbeBytes || data[0] == '<' {
		return false
	}

	var obj map[string]any
	if data[0] == '{' {
		if err := json.Unmarshal(data, &obj); err != nil {
			return false
		}
	} else {
		if err := yaml.Unmarshal(data, &obj); err != nil {
			return false
		}
	}
	if obj == nil {
		return false
	}

	found := false
	for _, key := range []string{"proxies", "outbounds", "endpoints"} {
		raw, exists := obj[key]
		if !exists {
			continue
		}
		list, ok := raw.([]any)
		if !ok || len(list) != 0 {
			return false
		}
		found = true
	}
	return found
}

func convertPayloadToHiddify(ctx context.Context, bin string, payload []byte, maxOutputBytes int) ([]byte, error) {
	cur := stripBOMAndDataURI(payload)
	if len(cur) == 0 {
		return nil, errors.New("empty proxy payload")
	}
	if isExplicitEmptyPayload(cur) {
		return []byte(`{"outbounds":[]}`), nil
	}

	cmd := exec.CommandContext(ctx, bin, "convert", "-q", "--from", "auto", "--to", "hiddify", "-")
	cmd.Stdin = bytes.NewReader(cur)
	stdout := &cappedBuffer{limit: maxOutputBytes}
	stderr := singbox.NewLimitedBuffer(maxStderrBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if stdout.overflow {
			return nil, fmt.Errorf("%w: %s output exceeds %d byte limit", errPermanentConvert, bin, maxOutputBytes)
		}
		var execErr *exec.Error
		if errors.As(err, &execErr) || errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w: %s: %w", errPermanentConvert, errConverterUnavailable, bin, err)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%s failed: %w: %s", bin, err, msg)
		}
		return nil, fmt.Errorf("%s failed: %w", bin, err)
	}
	return stdout.buf.Bytes(), nil
}

func parseHiddifyDoc(raw []byte) (parsedHiddifyDoc, error) {
	docObj, err := decodeObject(raw)
	if err != nil {
		return parsedHiddifyDoc{}, fmt.Errorf("parse hiddify json: %w", err)
	}
	return parsedHiddifyDoc{
		outbounds: decodeEntrySlice(docObj["outbounds"]),
		endpoints: decodeEntrySlice(docObj["endpoints"]),
		raw:       raw,
	}, nil
}

func parseAndDisambiguateDocs(rawDocs [][]byte, reservedTags, reservedAuxTags map[string]bool) ([]parsedHiddifyDoc, error) {
	docs := make([]parsedHiddifyDoc, 0, len(rawDocs))
	for _, raw := range rawDocs {
		doc, err := parseHiddifyDoc(raw)
		if err != nil {
			return nil, err
		}
		if doc.hasEntries() {
			disambiguateSingleDoc(&doc, reservedTags, reservedAuxTags)
		}
		docs = append(docs, doc)
	}
	return docs, nil
}

func disambiguateSingleDoc(doc *parsedHiddifyDoc, reservedTags, reservedAuxTags map[string]bool) {
	detourRefs := make(map[string]bool)
	docTags := make(map[string]bool)
	collectDocMeta := func(items []map[string]any) {
		for _, obj := range items {
			if tag := stringField(obj, "tag"); tag != "" {
				docTags[tag] = true
			}
			if ref := stringField(obj, "detour"); ref != "" {
				detourRefs[ref] = true
			}
		}
	}
	collectDocMeta(doc.outbounds)
	collectDocMeta(doc.endpoints)

	auxCount := make(map[string]int)
	for _, obj := range doc.outbounds {
		tag := stringField(obj, "tag")
		if tag != "" && stringField(obj, "type") == "shadowtls" && detourRefs[tag] {
			auxCount[tag]++
		}
	}

	renames := make(map[string]string)
	claimedNew := make(map[string]bool)
	for tag, count := range auxCount {
		if count != 1 || !reservedTags[tag] {
			continue
		}
		newTag := tag
		for suffix := 2; reservedTags[newTag] || docTags[newTag] || claimedNew[newTag]; suffix++ {
			newTag = fmt.Sprintf("%s_%d", tag, suffix)
		}
		renames[tag] = newTag
		claimedNew[newTag] = true
	}

	if len(renames) > 0 {
		doc.dirty = true
		for _, obj := range doc.outbounds {
			tag := stringField(obj, "tag")
			if newTag, ok := renames[tag]; ok && stringField(obj, "type") == "shadowtls" {
				obj["tag"] = newTag
			}
			if ref := stringField(obj, "detour"); ref != "" {
				if newRef, ok := renames[ref]; ok {
					obj["detour"] = newRef
				}
			}
		}
		for _, obj := range doc.endpoints {
			if ref := stringField(obj, "detour"); ref != "" {
				if newRef, ok := renames[ref]; ok {
					obj["detour"] = newRef
				}
			}
		}
	}

	for _, obj := range doc.outbounds {
		tag := stringField(obj, "tag")
		if tag == "" {
			continue
		}
		reservedTags[tag] = true
		if stringField(obj, "type") == "shadowtls" && isAuxTagAfterRename(tag, renames, detourRefs) {
			reservedAuxTags[tag] = true
		}
	}
	for _, obj := range doc.endpoints {
		if tag := stringField(obj, "tag"); tag != "" {
			reservedTags[tag] = true
		}
	}
}

func isAuxTagAfterRename(tag string, renames map[string]string, originalDetourRefs map[string]bool) bool {
	if originalDetourRefs[tag] {
		return true
	}
	for oldTag, newTag := range renames {
		if newTag == tag && originalDetourRefs[oldTag] {
			return true
		}
	}
	return false
}

func loadPreviousStateCandidates(prev *state.File, reservedTags, reservedAuxTags map[string]bool) ([]Candidate, []json.RawMessage, error) {
	var (
		cands     []Candidate
		detourObs []map[string]any
		detourRef = make(map[string]bool)
		docTags   = make(map[string]bool)
	)

	for _, raw := range prev.DetourOutbounds {
		obj, err := decodeObject(raw)
		if err != nil {
			continue
		}
		if tag := stringField(obj, "tag"); tag != "" {
			docTags[tag] = true
		}
		if ref := stringField(obj, "detour"); ref != "" {
			detourRef[ref] = true
		}
		detourObs = append(detourObs, obj)
	}

	type cachedEntry struct {
		node         state.EvaluatedNode
		obj          map[string]any
		baseTag      string
		entryCountry string
		detourTag    string
	}
	var cached []cachedEntry
	for _, n := range prev.Nodes {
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
		d := n.DetourTag
		if d == "" {
			d = stringField(obj, "detour")
		}
		if baseTag != "" {
			docTags[baseTag] = true
		}
		if d != "" {
			detourRef[d] = true
		}
		cached = append(cached, cachedEntry{
			node:         n,
			obj:          obj,
			baseTag:      baseTag,
			entryCountry: entryCountry,
			detourTag:    d,
		})
	}

	auxCount := make(map[string]int)
	for _, obj := range detourObs {
		tag := stringField(obj, "tag")
		if tag != "" && stringField(obj, "type") == "shadowtls" && detourRef[tag] {
			auxCount[tag]++
		}
	}
	renames := make(map[string]string)
	claimedNew := make(map[string]bool)
	for tag, count := range auxCount {
		if count != 1 || !reservedTags[tag] {
			continue
		}
		newTag := tag
		for suffix := 2; reservedTags[newTag] || docTags[newTag] || claimedNew[newTag]; suffix++ {
			newTag = fmt.Sprintf("%s_%d", tag, suffix)
		}
		renames[tag] = newTag
		claimedNew[newTag] = true
	}

	auxOut := make([]json.RawMessage, 0, len(detourObs))
	for _, obj := range detourObs {
		tag := stringField(obj, "tag")
		dirty := false
		if newTag, ok := renames[tag]; ok && stringField(obj, "type") == "shadowtls" {
			obj["tag"] = newTag
			tag = newTag
			dirty = true
		}
		if ref := stringField(obj, "detour"); ref != "" {
			if newRef, ok := renames[ref]; ok {
				obj["detour"] = newRef
				dirty = true
			}
		}
		if tag != "" {
			reservedTags[tag] = true
			if stringField(obj, "type") == "shadowtls" && isAuxTagAfterRename(tag, renames, detourRef) {
				reservedAuxTags[tag] = true
			}
		}
		raw, err := json.Marshal(obj)
		if err != nil {
			if !dirty {
				continue
			}
			return nil, nil, err
		}
		auxOut = append(auxOut, json.RawMessage(raw))
	}

	for _, entry := range cached {
		raw := entry.node.RawJSON
		detourTag := entry.detourTag
		if newRef, ok := renames[detourTag]; ok {
			detourTag = newRef
			entry.obj["detour"] = newRef
			encoded, err := json.Marshal(entry.obj)
			if err != nil {
				return nil, nil, err
			}
			raw = json.RawMessage(encoded)
		}
		if entry.baseTag != "" {
			reservedTags[entry.baseTag] = true
		}
		cands = append(cands, Candidate{
			Origin:       state.OriginSubscription,
			Kind:         entry.node.Kind,
			BaseTag:      entry.baseTag,
			EntryCountry: entry.entryCountry,
			ServerHost:   serverHostFromObject(entry.obj),
			DetourTag:    detourTag,
			RawJSON:      raw,
			IsSelf:       false,
		})
	}
	return cands, auxOut, nil
}

func decodeEntrySlice(v any) []map[string]any {
	rawList, ok := v.([]any)
	if !ok {
		return nil
	}
	items := make([]map[string]any, 0, len(rawList))
	for _, entry := range rawList {
		if obj, ok := entry.(map[string]any); ok {
			items = append(items, obj)
		}
	}
	return items
}

func annotateBatchWithGeo(ctx context.Context, bin, geoDB, tmpDir, label string, docs []parsedHiddifyDoc, onRun func()) ([]parsedHiddifyDoc, bool, error) {
	args := []string{
		"convert",
		"-q",
		"--from", "hiddify",
		"--to", "hiddify",
		"--entry-geo-db=" + geoDB,
	}
	inputCount := 0
	for i := range docs {
		if !docs[i].hasEntries() {
			continue
		}
		data, err := docs[i].encodedBytes()
		if err != nil {
			return nil, false, fmt.Errorf("encode %s[%d]: %w", label, i, err)
		}
		inPath := filepath.Join(tmpDir, fmt.Sprintf("%s-%d.json", label, i))
		if err := os.WriteFile(inPath, data, 0o600); err != nil {
			return nil, false, fmt.Errorf("write %s input: %w", label, err)
		}
		args = append(args, inPath)
		inputCount++
	}
	if inputCount == 0 {
		return docs, false, nil
	}
	if onRun != nil {
		onRun()
	}

	outPath := filepath.Join(tmpDir, label+"-geo.json")
	args = append(args, "-o", outPath)

	cmd := exec.CommandContext(ctx, bin, args...)
	stderr := singbox.NewLimitedBuffer(maxStderrBytes)
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, true, fmt.Errorf("%s failed: %w: %s", bin, err, msg)
		}
		return nil, true, fmt.Errorf("%s failed: %w", bin, err)
	}

	data, err := readFileBounded(outPath, maxTotalSubBytes)
	if err != nil {
		return nil, true, fmt.Errorf("read %s output: %w", label, err)
	}
	parsed, err := parseHiddifyDoc(data)
	if err != nil {
		return nil, true, err
	}
	return []parsedHiddifyDoc{parsed}, true, nil
}

func extractCandidatesFromDocs(docs []parsedHiddifyDoc, origin string, isSelf bool) ([]Candidate, []json.RawMessage, error) {
	type item struct {
		kind   string
		tag    string
		typ    string
		detour string
		server string
		obj    map[string]any
	}
	var items []item
	detourRefs := make(map[string]bool)
	detourServer := make(map[string]string)

	for _, doc := range docs {
		collect := func(entries []map[string]any, kind string) {
			for _, obj := range entries {
				typ := stringField(obj, "type")
				tag := stringField(obj, "tag")
				if tag == "" || isGroupOrBuiltinType(typ) {
					continue
				}
				d := stringField(obj, "detour")
				if d != "" {
					detourRefs[d] = true
				}
				server := serverHostFromObject(obj)
				if typ == "shadowtls" && server != "" {
					detourServer[tag] = server
				}
				items = append(items, item{
					kind:   kind,
					tag:    tag,
					typ:    typ,
					detour: d,
					server: server,
					obj:    obj,
				})
			}
		}
		collect(doc.outbounds, state.KindOutbound)
		collect(doc.endpoints, state.KindEndpoint)
	}

	var (
		cands []Candidate
		aux   []json.RawMessage
	)
	for _, it := range items {
		if it.typ == "shadowtls" && detourRefs[it.tag] {
			encoded, err := json.Marshal(it.obj)
			if err != nil {
				return nil, nil, err
			}
			aux = append(aux, json.RawMessage(encoded))
			continue
		}
		baseTag, entryCountry := splitEntryCountry(it.tag)
		if baseTag != it.tag {
			it.obj["tag"] = baseTag
		}
		encoded, err := json.Marshal(it.obj)
		if err != nil {
			return nil, nil, err
		}
		serverHost := it.server
		if serverHost == "" && it.detour != "" {
			serverHost = detourServer[it.detour]
		}
		cands = append(cands, Candidate{
			Origin:       origin,
			Kind:         it.kind,
			BaseTag:      baseTag,
			EntryCountry: entryCountry,
			ServerHost:   serverHost,
			DetourTag:    it.detour,
			RawJSON:      json.RawMessage(encoded),
			IsSelf:       isSelf,
		})
	}
	return cands, aux, nil
}

func serverHostFromObject(obj map[string]any) string {
	if server := stringField(obj, "server"); server != "" {
		return server
	}
	if peers, ok := obj["peers"].([]any); ok && len(peers) > 0 {
		if first, ok := peers[0].(map[string]any); ok {
			return stringField(first, "server")
		}
	}
	return ""
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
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
