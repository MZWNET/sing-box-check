package ui

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type trackingBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *trackingBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *trackingBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *trackingBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func TestParseMode(t *testing.T) {
	cases := []struct {
		in      string
		want    Mode
		wantErr bool
	}{
		{"", ModeAuto, false},
		{"   ", ModeAuto, false},
		{"AUTO", ModeAuto, false},
		{" tty ", ModeTTY, false},
		{"Plain", ModePlain, false},
		{"NONE", ModeNone, false},
		{"json", "", true},
		{"verbose", "", true},
	}
	for _, tc := range cases {
		got, err := ParseMode(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseMode(%q): expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseMode(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseMode(%q): got %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{-time.Second, "0.0s"},
		{0, "0.0s"},
		{1200 * time.Millisecond, "1.2s"},
		{9960 * time.Millisecond, "10s"},
		{14 * time.Second, "14s"},
		{59600 * time.Millisecond, "1m00s"},
		{65 * time.Second, "1m05s"},
	}
	for _, tc := range cases {
		if got := formatDuration(tc.d); got != tc.want {
			t.Errorf("formatDuration(%v): got %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestWeightedProbePercent(t *testing.T) {
	cases := []struct {
		name string
		s    ProbeStatus
		want int
	}{
		{
			name: "zero total not done",
			s:    ProbeStatus{},
			want: 0,
		},
		{
			name: "zero total done",
			s:    ProbeStatus{Done: true},
			want: 100,
		},
		{
			name: "alive done speed enabled waiting on speed",
			s:    ProbeStatus{Total: 100, SpeedEnabled: true, AliveDone: 100, AlivePassed: 50, SpeedTotal: 50},
			want: 30,
		},
		{
			name: "speed done waiting on media",
			s:    ProbeStatus{Total: 100, SpeedEnabled: true, AliveDone: 100, AlivePassed: 50, SpeedTotal: 50, SpeedDone: 50, SpeedPassed: 20, MediaTotal: 20},
			want: 65,
		},
		{
			name: "half media done",
			s:    ProbeStatus{Total: 100, SpeedEnabled: true, AliveDone: 100, AlivePassed: 50, SpeedTotal: 50, SpeedDone: 50, SpeedPassed: 20, MediaTotal: 20, MediaDone: 10},
			want: 83,
		},
		{
			name: "cascading single node of ten done",
			s:    ProbeStatus{Total: 10, SpeedEnabled: true, AliveDone: 1, AlivePassed: 1, SpeedTotal: 1, SpeedDone: 1, SpeedPassed: 1, MediaTotal: 1, MediaDone: 1},
			want: 10,
		},
		{
			name: "speed disabled uses 40/60",
			s:    ProbeStatus{Total: 10, SpeedEnabled: false, AliveDone: 10, AlivePassed: 10, MediaTotal: 10, MediaDone: 5},
			want: 70,
		},
		{
			name: "all self nodes uses 40/60",
			s:    ProbeStatus{Total: 10, SelfTotal: 10, SpeedEnabled: true, AliveDone: 10, AlivePassed: 10, MediaTotal: 10, MediaDone: 5},
			want: 70,
		},
		{
			name: "clamped at 99 until done",
			s:    ProbeStatus{Total: 10, SpeedEnabled: true, AliveDone: 10, AlivePassed: 0},
			want: 99,
		},
		{
			name: "over-reported counts clamped",
			s:    ProbeStatus{Total: 10, SpeedEnabled: false, AliveDone: 20, AlivePassed: 20, MediaTotal: 10, MediaDone: 20},
			want: 99,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := weightedProbePercent(tc.s); got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTTYModeLifecycle(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var buf trackingBuffer
	clk := newFakeClock(time.Unix(1000, 0))
	ticks := make(chan time.Time)
	r := newReporterWithClock(&buf, ModeTTY, clk.Now, ticks)
	defer r.Close()

	r.UpdateIngest(IngestStatus{Phase: IngestFetch, SubsDone: 2, SubsTotal: 4, SubsOK: 2})
	if out := buf.String(); !strings.Contains(out, "[=========>        ] 50% subscriptions 2/4 (2 ok)") {
		t.Fatalf("missing fetch bar in %q", out)
	}

	clk.Advance(1200 * time.Millisecond)
	r.UpdateIngest(IngestStatus{Phase: IngestConvert, SubsDone: 4, SubsTotal: 4, SubsOK: 3})
	if out := buf.String(); !strings.Contains(out, "converting subscriptions (3/4 ok) 1.2s") {
		t.Fatalf("missing convert spinner in %q", out)
	}

	// Send two ticks to synchronize completion of the first spinner frame update
	ticks <- clk.Now()
	ticks <- clk.Now()
	if out := buf.String(); !strings.Contains(out, spinnerFrames[1]) {
		t.Fatalf("spinner did not advance in %q", out)
	}

	r.UpdateIngest(IngestStatus{Phase: IngestDone, SubsDone: 4, SubsTotal: 4, SubsOK: 3, Candidates: 42, SelfCount: 5})
	r.UpdateIngest(IngestStatus{Phase: IngestDone, SubsDone: 4, SubsTotal: 4, SubsOK: 3, Candidates: 42, SelfCount: 5})
	wantIngestDone := "✓ subscriptions: 3/4 ok, 42 candidates (5 self) [1.2s]\n"
	if got := strings.Count(buf.String(), wantIngestDone); got != 1 {
		t.Fatalf("expected ingest done summary once, got %d in %q", got, buf.String())
	}

	r.StartSandbox(42)
	if out := buf.String(); !strings.Contains(out, "starting sing-box sandbox (42 nodes)...") {
		t.Fatalf("missing sandbox start in %q", out)
	}

	r.UpdateProbe(ProbeStatus{Total: 10, SelfTotal: 2, SpeedEnabled: true, AliveDone: 5, AlivePassed: 4, SpeedTotal: 4, SpeedDone: 2, SpeedPassed: 2, MediaTotal: 2, MediaDone: 1})
	clk.Advance(10 * time.Second)
	// Simulate shrinking percent to verify monotonic clamping
	r.UpdateProbe(ProbeStatus{Total: 10, SelfTotal: 2, SpeedEnabled: true, AliveDone: 5, AlivePassed: 5, SpeedTotal: 5, SpeedDone: 1, SpeedPassed: 1, MediaTotal: 1, MediaDone: 0})
	if out := buf.String(); !strings.Contains(out, "28% alive 5/10(5) | speed 1/5(1) | media 0/1 10s ETA ") {
		t.Fatalf("expected monotonic 28%% with ETA in %q", out)
	}

	clk.Advance(4 * time.Second)
	r.UpdateProbe(ProbeStatus{
		Total:        10,
		SelfTotal:    2,
		SpeedEnabled: true,
		AliveDone:    10,
		AlivePassed:  6,
		SpeedTotal:   4,
		SpeedDone:    4,
		SpeedPassed:  3,
		MediaTotal:   5,
		MediaDone:    5,
		Done:         true,
	})
	wantProbeDone := "✓ probe done [14s]: alive 6/10 -> speed 3/4 (+2 self) -> media 5/5\n"
	if out := buf.String(); !strings.Contains(out, wantProbeDone) {
		t.Fatalf("missing probe done summary %q in %q", wantProbeDone, out)
	}
}

func TestTTYWarnInterleaving(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var buf trackingBuffer
	clk := newFakeClock(time.Unix(1000, 0))
	r := newReporterWithClock(&buf, ModeTTY, clk.Now, nil)
	defer r.Close()

	r.UpdateProbe(ProbeStatus{Total: 10, SpeedEnabled: false, AliveDone: 5, AlivePassed: 5, MediaTotal: 5, MediaDone: 0})
	before := buf.Len()
	r.Warn("rate limited")
	segment := buf.String()[before:]

	wantPrefix := clearLineSeq + "warning: rate limited\n" + clearLineSeq
	if !strings.HasPrefix(segment, wantPrefix) {
		t.Fatalf("warn segment %q does not start with %q", segment, wantPrefix)
	}
	if !strings.Contains(segment, "20% alive 5/10(5) | media 0/5") {
		t.Fatalf("warn segment did not redraw active bar: %q", segment)
	}
}

func TestNoColorSuppressesANSI(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var buf trackingBuffer
	clk := newFakeClock(time.Unix(1000, 0))
	r := newReporterWithClock(&buf, ModeTTY, clk.Now, nil)
	defer r.Close()

	r.UpdateIngest(IngestStatus{Phase: IngestFetch, SubsDone: 1, SubsTotal: 2, SubsOK: 1})
	r.Warn("heads up")
	r.UpdateIngest(IngestStatus{Phase: IngestDone, SubsDone: 2, SubsTotal: 2, SubsOK: 2, Candidates: 5, SelfCount: 1})
	r.StartSandbox(5)
	r.UpdateProbe(ProbeStatus{Total: 5, SpeedEnabled: false, AliveDone: 5, AlivePassed: 5, MediaTotal: 5, MediaDone: 5, Done: true})

	out := buf.String()
	stripped := strings.ReplaceAll(out, clearLineSeq, "")
	if strings.Contains(stripped, "\033[") {
		t.Fatalf("unexpected ANSI escape sequence in NO_COLOR output: %q", out)
	}
	if !strings.Contains(out, clearLineSeq) {
		t.Fatalf("expected line clear sequence in TTY NO_COLOR output: %q", out)
	}
}

func TestPlainModeHeartbeatAndCleanOutput(t *testing.T) {
	var buf trackingBuffer
	clk := newFakeClock(time.Unix(1000, 0))
	ticks := make(chan time.Time)
	r := newReporterWithClock(&buf, ModePlain, clk.Now, ticks)
	defer r.Close()

	r.UpdateIngest(IngestStatus{Phase: IngestFetch, SubsDone: 1, SubsTotal: 2, SubsOK: 1})
	if buf.Len() != 0 {
		t.Fatalf("expected no plain output during fetch, got %q", buf.String())
	}
	r.UpdateIngest(IngestStatus{Phase: IngestDone, SubsDone: 2, SubsTotal: 2, SubsOK: 2, Candidates: 8, SelfCount: 2})
	r.StartSandbox(8)

	r.UpdateProbe(ProbeStatus{Total: 8, SelfTotal: 2, SpeedEnabled: true, AliveDone: 1, AlivePassed: 1})
	clk.Advance(4 * time.Second)
	r.UpdateProbe(ProbeStatus{Total: 8, SelfTotal: 2, SpeedEnabled: true, AliveDone: 2, AlivePassed: 2})
	if strings.Contains(buf.String(), "probe [") {
		t.Fatalf("heartbeat emitted before 5s: %q", buf.String())
	}

	clk.Advance(time.Second)
	r.UpdateProbe(ProbeStatus{Total: 8, SelfTotal: 2, SpeedEnabled: true, AliveDone: 3, AlivePassed: 2, SpeedTotal: 2, SpeedDone: 1, SpeedPassed: 1})
	if !strings.Contains(buf.String(), "probe [5.0s]: alive 3/8(2) | speed 1/2(1) | media 0/0\n") {
		t.Fatalf("missing 5s heartbeat in %q", buf.String())
	}

	clk.Advance(5 * time.Second)
	ticks <- clk.Now()
	ticks <- clk.Now()
	if !strings.Contains(buf.String(), "probe [10s]: alive 3/8(2) | speed 1/2(1) | media 0/0\n") {
		t.Fatalf("missing ticker heartbeat in %q", buf.String())
	}

	r.UpdateProbe(ProbeStatus{Total: 8, SelfTotal: 2, SpeedEnabled: true, AliveDone: 8, AlivePassed: 5, SpeedTotal: 3, SpeedDone: 3, SpeedPassed: 2, MediaTotal: 4, MediaDone: 4, Done: true})
	r.Warn("final warning")

	out := buf.String()
	if strings.Contains(out, "\r") || strings.Contains(out, "\033[") {
		t.Fatalf("plain mode emitted carriage return or ANSI sequence: %q", out)
	}
	if !strings.Contains(out, "subscriptions: 2/2 ok, 8 candidates (2 self) [0.0s]\n") {
		t.Fatalf("missing plain ingest summary in %q", out)
	}
	if !strings.Contains(out, "sandbox: starting sing-box (8 nodes)\n") {
		t.Fatalf("missing plain sandbox line in %q", out)
	}
	if !strings.Contains(out, "probe done [10s]: alive 5/8 -> speed 2/3 (+2 self) -> media 4/4\n") {
		t.Fatalf("missing plain probe summary in %q", out)
	}
	if !strings.Contains(out, "warning: final warning\n") {
		t.Fatalf("missing warning in %q", out)
	}
}

func TestModeNoneWritesOnlyWarnings(t *testing.T) {
	var buf trackingBuffer
	clk := newFakeClock(time.Unix(1000, 0))
	r := newReporterWithClock(&buf, ModeNone, clk.Now, nil)
	defer r.Close()

	r.UpdateIngest(IngestStatus{Phase: IngestFetch, SubsDone: 1, SubsTotal: 1, SubsOK: 1})
	r.UpdateIngest(IngestStatus{Phase: IngestDone, SubsDone: 1, SubsTotal: 1, SubsOK: 1, Candidates: 3, SelfCount: 1})
	r.StartSandbox(3)
	r.UpdateProbe(ProbeStatus{Total: 3, AliveDone: 3, AlivePassed: 3, MediaTotal: 3, MediaDone: 3, Done: true})
	r.Warn("keep me")

	if got := buf.String(); got != "warning: keep me\n" {
		t.Fatalf("got %q, want %q", got, "warning: keep me\n")
	}
}

func TestConcurrentUpdatesAndClose(t *testing.T) {
	var buf trackingBuffer
	r := NewReporter(&buf, ModeTTY)

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 25 {
				r.UpdateProbe(ProbeStatus{
					Total:        200,
					SpeedEnabled: true,
					AliveDone:    id*25 + i,
					AlivePassed:  id*20 + i,
					SpeedTotal:   100,
					SpeedDone:    i,
					SpeedPassed:  i,
					MediaTotal:   50,
					MediaDone:    i / 2,
				})
				if i%5 == 0 {
					r.Warn("concurrent warning")
				}
			}
		}(g)
	}

	wg.Wait()
	r.Close()
	r.Close()

	lenAfterClose := buf.Len()
	r.UpdateIngest(IngestStatus{Phase: IngestDone, SubsOK: 1, SubsTotal: 1})
	r.StartSandbox(1)
	r.UpdateProbe(ProbeStatus{Total: 1, Done: true})
	r.Warn("after close")
	if buf.Len() != lenAfterClose {
		t.Fatalf("writes occurred after Close: len went from %d to %d", lenAfterClose, buf.Len())
	}
}

func TestETACountsDownWhenPercentStalls(t *testing.T) {
	var buf trackingBuffer
	clk := newFakeClock(time.Unix(1000, 0))
	r := newReporterWithClock(&buf, ModeTTY, clk.Now, nil)
	defer r.Close()

	clk.Advance(2 * time.Second)
	eta, ok := r.updateETALocked(50, 2*time.Second, clk.Now())
	if !ok || eta != 2*time.Second {
		t.Fatalf("initial ETA = (%v, %v), want (2s, true)", eta, ok)
	}

	clk.Advance(400 * time.Millisecond)
	eta, ok = r.updateETALocked(50, 2400*time.Millisecond, clk.Now())
	if !ok || eta != 2*time.Second {
		t.Fatalf("ETA before 500ms = (%v, %v), want (2s, true)", eta, ok)
	}

	clk.Advance(100 * time.Millisecond)
	eta, ok = r.updateETALocked(50, 2500*time.Millisecond, clk.Now())
	if !ok || eta != 1500*time.Millisecond {
		t.Fatalf("ETA at 500ms stall = (%v, %v), want (1.5s, true)", eta, ok)
	}

	clk.Advance(600 * time.Millisecond)
	eta, ok = r.updateETALocked(40, 3100*time.Millisecond, clk.Now())
	if !ok || eta != 900*time.Millisecond {
		t.Fatalf("ETA on lower pct stall = (%v, %v), want (900ms, true)", eta, ok)
	}

	clk.Advance(2 * time.Second)
	eta, ok = r.updateETALocked(50, 5100*time.Millisecond, clk.Now())
	if !ok || eta != 0 {
		t.Fatalf("ETA past remaining estimate = (%v, %v), want (0s, true)", eta, ok)
	}

	clk.Advance(900 * time.Millisecond)
	eta, ok = r.updateETALocked(60, 6*time.Second, clk.Now())
	if !ok || eta != time.Second {
		t.Fatalf("ETA after pct advance = (%v, %v), want (1s, true)", eta, ok)
	}
}
