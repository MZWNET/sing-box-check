package ui

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"time"
)

type Mode string

const (
	ModeAuto  Mode = "auto"
	ModeTTY   Mode = "tty"
	ModePlain Mode = "plain"
	ModeNone  Mode = "none"
)

func ParseMode(raw string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(raw))) {
	case "", ModeAuto:
		return ModeAuto, nil
	case ModeTTY:
		return ModeTTY, nil
	case ModePlain:
		return ModePlain, nil
	case ModeNone:
		return ModeNone, nil
	default:
		return "", fmt.Errorf("invalid progress mode %q (want auto, tty, plain, or none)", raw)
	}
}

func IsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
}

type IngestPhase string

const (
	IngestFetch   IngestPhase = "fetch"
	IngestConvert IngestPhase = "convert"
	IngestDone    IngestPhase = "done"
)

type IngestStatus struct {
	Phase      IngestPhase
	SubsDone   int
	SubsTotal  int
	SubsOK     int
	Candidates int
	SelfCount  int
}

type ProbeStatus struct {
	Total        int
	SelfTotal    int
	SpeedEnabled bool
	AliveDone    int
	AlivePassed  int
	SpeedTotal   int
	SpeedDone    int
	SpeedPassed  int
	MediaTotal   int
	MediaDone    int
	Done         bool
}

const (
	ttyTickInterval        = 100 * time.Millisecond
	plainHeartbeatInterval = 5 * time.Second
	barWidth               = 18
	clearLineSeq           = "\r\033[2K"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

type stage int

const (
	stageIdle stage = iota
	stageIngest
	stageSandbox
	stageProbe
)

type Reporter struct {
	w          io.Writer
	mode       Mode
	noColor    bool
	now        func() time.Time
	stopTicker func()
	stopCh     chan struct{}
	doneCh     chan struct{}
	closeOnce  sync.Once

	mu                sync.Mutex
	closed            bool
	lineActive        bool
	stage             stage
	spinnerIdx        int
	ingestStart       time.Time
	ingestDone        bool
	ingest            IngestStatus
	sandboxCandidates int
	probeStart        time.Time
	probeDone         bool
	probe             ProbeStatus
	maxProbePct       int
	lastHeartbeat     time.Time
	smoothedETA       time.Duration
	lastETAUpdate     time.Time
	lastETAPct        int
	hasETA            bool
}

func NewReporter(w io.Writer, mode Mode) *Reporter {
	resolved := resolveMode(w, mode)
	var ticks <-chan time.Time
	var stopTicker func()
	switch resolved {
	case ModeTTY:
		ticker := time.NewTicker(ttyTickInterval)
		ticks = ticker.C
		stopTicker = ticker.Stop
	case ModePlain:
		ticker := time.NewTicker(plainHeartbeatInterval)
		ticks = ticker.C
		stopTicker = ticker.Stop
	}
	return newReporter(w, resolved, time.Now, ticks, stopTicker)
}

func newReporterWithClock(w io.Writer, mode Mode, now func() time.Time, ticks <-chan time.Time) *Reporter {
	return newReporter(w, resolveMode(w, mode), now, ticks, nil)
}

func newReporter(w io.Writer, mode Mode, now func() time.Time, ticks <-chan time.Time, stopTicker func()) *Reporter {
	r := &Reporter{
		w:          w,
		mode:       mode,
		noColor:    os.Getenv("NO_COLOR") != "",
		now:        now,
		stopTicker: stopTicker,
	}
	if ticks != nil && (mode == ModeTTY || mode == ModePlain) {
		r.stopCh = make(chan struct{})
		r.doneCh = make(chan struct{})
		go r.runTicks(ticks)
	}
	return r
}

func resolveMode(w io.Writer, mode Mode) Mode {
	switch mode {
	case "", ModeAuto:
		if IsTTY(w) {
			return ModeTTY
		}
		return ModePlain
	case ModeTTY, ModePlain, ModeNone:
		return mode
	default:
		return ModePlain
	}
}

func (r *Reporter) runTicks(ticks <-chan time.Time) {
	defer close(r.doneCh)
	for {
		select {
		case <-r.stopCh:
			return
		case _, ok := <-ticks:
			if !ok {
				return
			}
			r.onTick()
		}
	}
}

func (r *Reporter) onTick() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	now := r.now()
	switch r.mode {
	case ModeTTY:
		if r.stage == stageIdle {
			return
		}
		r.spinnerIdx++
		r.renderActiveLineLocked(now)
	case ModePlain:
		if r.stage != stageProbe || r.probeDone {
			return
		}
		r.maybeEmitPlainHeartbeatLocked(now)
	}
}

func (r *Reporter) UpdateIngest(s IngestStatus) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.ingestDone {
		return
	}
	now := r.now()
	if r.ingestStart.IsZero() {
		r.ingestStart = now
	}
	r.ingest = s
	if s.Phase == IngestDone {
		r.ingestDone = true
		r.stage = stageIdle
		summary := fmt.Sprintf("subscriptions: %d/%d ok, %d candidates (%d self) [%s]", s.SubsOK, s.SubsTotal, s.Candidates, s.SelfCount, formatDuration(now.Sub(r.ingestStart)))
		switch r.mode {
		case ModeTTY:
			r.clearActiveLineLocked()
			r.write(r.colorize("32", "✓") + " " + summary + "\n")
		case ModePlain:
			r.write(summary + "\n")
		}
		return
	}
	r.stage = stageIngest
	if r.mode == ModeTTY {
		r.renderActiveLineLocked(now)
	}
}

func (r *Reporter) StartSandbox(candidates int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.stage = stageSandbox
	r.sandboxCandidates = candidates
	switch r.mode {
	case ModeTTY:
		r.renderActiveLineLocked(r.now())
	case ModePlain:
		r.write(fmt.Sprintf("sandbox: starting sing-box (%d nodes)\n", candidates))
	}
}

func (r *Reporter) UpdateProbe(s ProbeStatus) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.probeDone {
		return
	}
	now := r.now()
	if r.probeStart.IsZero() {
		r.probeStart = now
		r.lastHeartbeat = now
	}
	r.probe = s
	pct := weightedProbePercent(s)
	if pct < r.maxProbePct {
		pct = r.maxProbePct
	}
	r.maxProbePct = pct

	if s.Done {
		r.probeDone = true
		r.stage = stageIdle
		summary := formatProbeDone(s, now.Sub(r.probeStart))
		switch r.mode {
		case ModeTTY:
			r.clearActiveLineLocked()
			r.write(r.colorize("32", "✓") + " " + summary + "\n")
		case ModePlain:
			r.write(summary + "\n")
		}
		return
	}

	r.stage = stageProbe
	switch r.mode {
	case ModeTTY:
		r.renderActiveLineLocked(now)
	case ModePlain:
		r.maybeEmitPlainHeartbeatLocked(now)
	}
}

func (r *Reporter) Warn(msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if r.mode == ModeTTY {
		wasActive := r.lineActive
		r.clearActiveLineLocked()
		r.write(r.colorize("33", "warning:") + " " + msg + "\n")
		if wasActive {
			r.renderActiveLineLocked(r.now())
		}
		return
	}
	r.write("warning: " + msg + "\n")
}

func (r *Reporter) Close() {
	r.closeOnce.Do(func() {
		// Mark closed under mu before stopping the ticker so no write happens after Close returns
		r.mu.Lock()
		r.closed = true
		if r.mode == ModeTTY {
			r.clearActiveLineLocked()
		}
		r.mu.Unlock()
		if r.stopCh != nil {
			close(r.stopCh)
			<-r.doneCh
		}
		if r.stopTicker != nil {
			r.stopTicker()
		}
	})
}

func (r *Reporter) renderActiveLineLocked(now time.Time) {
	var text string
	switch r.stage {
	case stageIngest:
		text = r.formatIngestActive(now)
	case stageSandbox:
		text = r.formatSandboxActive()
	case stageProbe:
		text = r.formatProbeActive(now)
	default:
		return
	}
	r.write(clearLineSeq + text)
	r.lineActive = true
}

func (r *Reporter) clearActiveLineLocked() {
	if !r.lineActive {
		return
	}
	r.write(clearLineSeq)
	r.lineActive = false
}

func (r *Reporter) maybeEmitPlainHeartbeatLocked(now time.Time) {
	if now.Sub(r.lastHeartbeat) < plainHeartbeatInterval {
		return
	}
	r.lastHeartbeat = now
	r.write(fmt.Sprintf("probe [%s]: %s\n", formatDuration(now.Sub(r.probeStart)), formatProbeCounters(r.probe)))
}

func (r *Reporter) formatIngestActive(now time.Time) string {
	spin := r.colorize("36", spinnerFrames[r.spinnerIdx%len(spinnerFrames)])
	elapsed := formatDuration(now.Sub(r.ingestStart))
	if r.ingest.Phase == IngestConvert {
		if r.ingest.SubsTotal > 0 {
			return fmt.Sprintf("%s converting subscriptions (%d/%d ok) %s", spin, r.ingest.SubsOK, r.ingest.SubsTotal, elapsed)
		}
		return fmt.Sprintf("%s converting subscriptions... %s", spin, elapsed)
	}
	if r.ingest.SubsTotal > 0 {
		pct := clampInt(r.ingest.SubsDone*100/r.ingest.SubsTotal, 0, 100)
		bar := r.colorize("36", renderBar(pct))
		return fmt.Sprintf("%s %s %d%% subscriptions %d/%d (%d ok) %s", spin, bar, pct, r.ingest.SubsDone, r.ingest.SubsTotal, r.ingest.SubsOK, elapsed)
	}
	return fmt.Sprintf("%s fetching subscriptions %s", spin, elapsed)
}

func (r *Reporter) formatSandboxActive() string {
	spin := r.colorize("36", spinnerFrames[r.spinnerIdx%len(spinnerFrames)])
	return fmt.Sprintf("%s starting sing-box sandbox (%d nodes)...", spin, r.sandboxCandidates)
}

func (r *Reporter) formatProbeActive(now time.Time) string {
	spin := r.colorize("36", spinnerFrames[r.spinnerIdx%len(spinnerFrames)])
	pct := r.maxProbePct
	bar := r.colorize("36", renderBar(pct))
	elapsed := now.Sub(r.probeStart)
	var b strings.Builder
	b.WriteString(spin)
	b.WriteByte(' ')
	b.WriteString(bar)
	_, _ = fmt.Fprintf(&b, " %d%% ", pct)
	b.WriteString(formatProbeCounters(r.probe))
	b.WriteByte(' ')
	b.WriteString(formatDuration(elapsed))
	if eta, ok := r.updateETALocked(pct, elapsed, now); ok {
		b.WriteString(" ETA ")
		b.WriteString(formatDuration(eta))
	}
	return b.String()
}

func (r *Reporter) updateETALocked(pct int, elapsed time.Duration, now time.Time) (time.Duration, bool) {
	if r.probe.Done || pct < 5 || elapsed < time.Second {
		return 0, false
	}
	if !r.hasETA || pct > r.lastETAPct {
		raw := time.Duration(float64(elapsed) * float64(100-pct) / float64(pct))
		if raw < 0 {
			raw = 0
		}
		if !r.hasETA {
			r.smoothedETA = raw
			r.hasETA = true
		} else {
			r.smoothedETA = time.Duration(0.75*float64(r.smoothedETA) + 0.25*float64(raw))
		}
		r.lastETAUpdate = now
		r.lastETAPct = pct
	} else if dt := now.Sub(r.lastETAUpdate); dt >= 500*time.Millisecond {
		// Count down while percent stalls instead of extrapolating a rising ETA
		r.smoothedETA -= dt
		if r.smoothedETA < 0 {
			r.smoothedETA = 0
		}
		r.lastETAUpdate = now
	}
	return r.smoothedETA, true
}

func (r *Reporter) colorize(code, s string) string {
	if r.noColor {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func (r *Reporter) write(s string) {
	_, _ = io.WriteString(r.w, s)
}

func speedStageActive(s ProbeStatus) bool {
	return s.SpeedEnabled && s.Total > s.SelfTotal
}

func weightedProbePercent(s ProbeStatus) int {
	if s.Done {
		return 100
	}
	if s.Total <= 0 {
		return 0
	}
	aliveFrac := clamp01(float64(s.AliveDone) / float64(s.Total))
	if !speedStageActive(s) {
		var mediaRatio float64
		if s.MediaTotal > 0 {
			mediaRatio = clamp01(float64(s.MediaDone) / float64(s.MediaTotal))
		} else if s.AliveDone >= s.Total {
			mediaRatio = 1
		}
		mediaStage := aliveFrac * mediaRatio
		return clampInt(int(math.Round(40*aliveFrac+60*mediaStage)), 0, 99)
	}
	var speedRatio float64
	if s.SpeedTotal > 0 {
		speedRatio = clamp01(float64(s.SpeedDone) / float64(s.SpeedTotal))
	} else if s.AliveDone >= s.Total {
		speedRatio = 1
	}
	speedStage := aliveFrac * speedRatio
	var mediaRatio float64
	if s.MediaTotal > 0 {
		mediaRatio = clamp01(float64(s.MediaDone) / float64(s.MediaTotal))
	} else if s.AliveDone >= s.Total && s.SpeedDone >= s.SpeedTotal {
		mediaRatio = 1
	}
	mediaStage := speedStage * mediaRatio
	return clampInt(int(math.Round(30*aliveFrac+35*speedStage+35*mediaStage)), 0, 99)
}

func formatProbeCounters(s ProbeStatus) string {
	if speedStageActive(s) {
		return fmt.Sprintf("alive %d/%d(%d) | speed %d/%d(%d) | media %d/%d", s.AliveDone, s.Total, s.AlivePassed, s.SpeedDone, s.SpeedTotal, s.SpeedPassed, s.MediaDone, s.MediaTotal)
	}
	return fmt.Sprintf("alive %d/%d(%d) | media %d/%d", s.AliveDone, s.Total, s.AlivePassed, s.MediaDone, s.MediaTotal)
}

func formatProbeDone(s ProbeStatus, elapsed time.Duration) string {
	if speedStageActive(s) {
		selfAlive := s.MediaTotal - s.SpeedPassed
		if selfAlive < 0 {
			selfAlive = 0
		}
		return fmt.Sprintf("probe done [%s]: alive %d/%d -> speed %d/%d (+%d self) -> media %d/%d", formatDuration(elapsed), s.AlivePassed, s.Total, s.SpeedPassed, s.SpeedTotal, selfAlive, s.MediaDone, s.MediaTotal)
	}
	return fmt.Sprintf("probe done [%s]: alive %d/%d -> media %d/%d", formatDuration(elapsed), s.AlivePassed, s.Total, s.MediaDone, s.MediaTotal)
}

func renderBar(pct int) string {
	pct = clampInt(pct, 0, 100)
	if pct == 0 {
		return "[" + strings.Repeat(" ", barWidth) + "]"
	}
	if pct == 100 {
		return "[" + strings.Repeat("=", barWidth) + "]"
	}
	eq := pct * barWidth / 100
	if eq >= barWidth {
		eq = barWidth - 1
	}
	return "[" + strings.Repeat("=", eq) + ">" + strings.Repeat(" ", barWidth-eq-1) + "]"
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	tenths := int(math.Round(d.Seconds() * 10))
	if tenths < 100 {
		return fmt.Sprintf("%.1fs", float64(tenths)/10)
	}
	secs := int(math.Round(d.Seconds()))
	if secs < 60 {
		return fmt.Sprintf("%ds", secs)
	}
	return fmt.Sprintf("%dm%02ds", secs/60, secs%60)
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
