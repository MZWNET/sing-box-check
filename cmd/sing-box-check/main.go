// Command sing-box-check probes proxy subscriptions and builds sing-box outbound groups.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mzwing/sing-box-check/internal/builder"
	"github.com/mzwing/sing-box-check/internal/config"
	"github.com/mzwing/sing-box-check/internal/ingest"
	"github.com/mzwing/sing-box-check/internal/probe"
	"github.com/mzwing/sing-box-check/internal/sandbox"
	"github.com/mzwing/sing-box-check/internal/singbox"
	"github.com/mzwing/sing-box-check/internal/state"
	"github.com/mzwing/sing-box-check/internal/ui"
)

const usageText = `usage: sing-box-check <command> [flags]

commands:
  check   fetch, probe, and persist surviving proxy nodes
  build   build sing-box outbounds and endpoints from check state
`

type stringListFlag []string

func (f *stringListFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *stringListFlag) Set(val string) error {
	*f = append(*f, val)
	return nil
}

type csvListFlag []string

func (f *csvListFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *csvListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*f = append(*f, trimmed)
		}
	}
	return nil
}

type checkOptions struct {
	configPath       string
	subsConfigPath   string
	selfClashPaths   stringListFlag
	selfSingBoxPaths stringListFlag
	statePath        string
	entryGeoDB       string
	singBoxBin       string
	clash2SingBoxBin string
	progressMode     ui.Mode
}

type buildOptions struct {
	statePath        string
	passthroughPaths stringListFlag
	noURLTest        csvListFlag
	outputPath       string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usageText)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		_, _ = io.WriteString(stdout, usageText)
		return 0
	case "check":
		return handleCheck(ctx, args[1:], stdout, stderr)
	case "build":
		return handleBuild(args[1:], stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usageText)
		return 2
	}
}

func handleCheck(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	opts, err := parseCheckFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := runCheck(ctx, opts, stdout, stderr); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func handleBuild(args []string, stderr io.Writer) int {
	opts, err := parseBuildFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := runBuild(opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func parseCheckFlags(args []string, stderr io.Writer) (checkOptions, error) {
	var (
		opts        checkOptions
		progressRaw string
	)
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.configPath, "c", "", "checker YAML config path")
	fs.StringVar(&opts.configPath, "config", "", "checker YAML config path")
	fs.StringVar(&opts.subsConfigPath, "subs-config", "", "subscriptions YAML config path")
	fs.Var(&opts.selfClashPaths, "self-clash", "self-hosted Clash YAML path (repeatable)")
	fs.Var(&opts.selfSingBoxPaths, "self-singbox", "self-hosted sing-box JSON fragment path (repeatable)")
	fs.StringVar(&opts.statePath, "state", "", "output check state JSON path")
	fs.StringVar(&opts.entryGeoDB, "entry-geo-db", "", "optional MMDB path for entry geo lookup")
	fs.StringVar(&opts.singBoxBin, "sing-box-bin", "sing-box", "sing-box executable path")
	fs.StringVar(&opts.clash2SingBoxBin, "clash2sing-box-bin", "clash2sing-box", "clash2sing-box executable path")
	fs.StringVar(&progressRaw, "progress", string(ui.ModeAuto), "progress output mode (auto, tty, plain, none)")
	if err := fs.Parse(args); err != nil {
		return checkOptions{}, err
	}
	if fs.NArg() != 0 {
		return checkOptions{}, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if opts.configPath == "" {
		return checkOptions{}, errors.New("-c/--config is required")
	}
	if opts.subsConfigPath == "" {
		return checkOptions{}, errors.New("--subs-config is required")
	}
	if opts.statePath == "" {
		return checkOptions{}, errors.New("--state is required")
	}
	progressMode, err := ui.ParseMode(progressRaw)
	if err != nil {
		return checkOptions{}, err
	}
	opts.progressMode = progressMode
	return opts, nil
}

func parseBuildFlags(args []string, stderr io.Writer) (buildOptions, error) {
	var opts buildOptions
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.statePath, "state", "", "check state JSON path")
	fs.Var(&opts.passthroughPaths, "passthrough", "static sing-box JSON fragment path (repeatable)")
	fs.Var(&opts.noURLTest, "no-urltest", "tag excluded from auto-* balancers (repeatable, comma-separated)")
	fs.StringVar(&opts.outputPath, "o", "", "output outbounds JSON path")
	fs.StringVar(&opts.outputPath, "output", "", "output outbounds JSON path")
	if err := fs.Parse(args); err != nil {
		return buildOptions{}, err
	}
	if fs.NArg() != 0 {
		return buildOptions{}, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if opts.statePath == "" {
		return buildOptions{}, errors.New("--state is required")
	}
	if opts.outputPath == "" {
		return buildOptions{}, errors.New("-o/--output is required")
	}
	return opts, nil
}

func runCheck(ctx context.Context, opts checkOptions, stdout, stderr io.Writer) error {
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	subCandidates, err := config.LoadSubCandidates(opts.subsConfigPath)
	if err != nil {
		return err
	}

	var prevState *state.File
	if cfg.UseLastResult {
		loaded, err := state.Load(opts.statePath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else {
			prevState = &loaded
		}
	}

	reporter := ui.NewReporter(stderr, opts.progressMode)
	defer reporter.Close()

	res, err := ingest.Run(ctx, ingest.Options{
		SubURLCandidates:    subCandidates,
		SubFetchConcurrency: min(cfg.Concurrent, 16),
		SelfClashPaths:      opts.selfClashPaths,
		SelfSingBoxPaths:    opts.selfSingBoxPaths,
		PreviousState:       prevState,
		EntryGeoDB:          opts.entryGeoDB,
		Clash2SingBoxBin:    opts.clash2SingBoxBin,
		SubFetchTimeout:     cfg.SubFetchTimeout(),
		SubFetchRetries:     cfg.SubFetchRetries,
		OnProgress: func(ev ingest.ProgressEvent) {
			reporter.UpdateIngest(ui.IngestStatus{
				Phase:      ui.IngestPhase(ev.Phase),
				SubsDone:   ev.SubsDone,
				SubsTotal:  ev.SubsTotal,
				SubsOK:     ev.SubsOK,
				Candidates: ev.Candidates,
				SelfCount:  ev.SelfCount,
			})
		},
	})
	if err != nil {
		return err
	}
	for _, w := range res.Warnings {
		reporter.Warn(w)
	}

	if len(res.Candidates) == 0 {
		empty := state.File{
			CheckedAt: time.Now().UTC(),
			Nodes:     []state.EvaluatedNode{},
		}
		if err := state.Save(opts.statePath, empty); err != nil {
			return err
		}
		reporter.Close()
		_, _ = fmt.Fprintln(stdout, "check complete: 0/0 alive (0 self)")
		return nil
	}

	entries := make([]sandbox.Entry, len(res.Candidates))
	for i, c := range res.Candidates {
		entries[i] = sandbox.Entry{
			Kind:    c.Kind,
			Tag:     c.BaseTag,
			RawJSON: c.RawJSON,
		}
	}
	reporter.StartSandbox(len(res.Candidates))
	sb, err := sandbox.Start(ctx, sandbox.Options{
		SingBoxBin:      opts.singBoxBin,
		Entries:         entries,
		DetourOutbounds: res.DetourOutbounds,
	})
	if err != nil {
		return err
	}
	defer func() {
		_ = sb.Close()
	}()

	probeCandidates := make([]probe.Candidate, len(res.Candidates))
	for i, c := range res.Candidates {
		probeCandidates[i] = probe.Candidate{
			ID:             c.BaseTag,
			IsSelf:         c.IsSelf,
			FromLastResult: c.FromLastResult,
			ServerHost:     c.ServerHost,
			Dial:           sb.DialerFor(i),
		}
	}

	platforms := make(map[string]bool, len(cfg.Platforms))
	for _, p := range cfg.Platforms {
		if norm := strings.ToLower(strings.TrimSpace(p)); norm != "" {
			platforms[norm] = true
		}
	}
	speedEnabled := cfg.SpeedTestURL != ""
	probeResults := probe.Run(ctx, probeCandidates, probe.Options{
		Timeout:             cfg.Timeout(),
		Concurrent:          cfg.Concurrent,
		LivenessConcurrency: cfg.LivenessConcurrency,
		SpeedConcurrency:    cfg.SpeedConcurrency,
		MediaConcurrency:    cfg.MediaConcurrency,
		SubnetConcurrency:   cfg.SubnetConcurrency,
		MinSpeedKBps:        cfg.MinSpeedKBps,
		DownloadTimeout:     cfg.DownloadTimeout(),
		DownloadMB:          cfg.DownloadMB,
		TotalSpeedLimitMBps: cfg.TotalSpeedLimitMBps,
		SpeedTestURL:        cfg.SpeedTestURL,
		SSEURL:              cfg.SSEURL,
		SSEDuration:         cfg.SSEDuration(),
		SSEMaxGap:           cfg.SSEMaxGap(),
		SSHTarget:           cfg.SSHTarget,
		Platforms:           platforms,
		OnProgress: func(ev probe.ProgressEvent) {
			reporter.UpdateProbe(ui.ProbeStatus{
				Total:        ev.Total,
				SelfTotal:    ev.SelfTotal,
				SpeedEnabled: speedEnabled,
				AliveDone:    ev.AliveDone,
				AlivePassed:  ev.AlivePassed,
				SpeedTotal:   ev.SpeedTotal,
				SpeedDone:    ev.SpeedDone,
				SpeedPassed:  ev.SpeedPassed,
				MediaTotal:   ev.MediaTotal,
				MediaDone:    ev.MediaDone,
				Done:         ev.Done,
			})
		},
	})
	// Avoid clobbering the previous state file with partial results on shutdown.
	if err := ctx.Err(); err != nil {
		return err
	}

	nodes := make([]state.EvaluatedNode, 0, len(res.Candidates))
	selfAlive := 0
	for i, pr := range probeResults {
		if !pr.Alive {
			continue
		}
		c := res.Candidates[i]
		if c.IsSelf {
			selfAlive++
		}
		nodes = append(nodes, state.EvaluatedNode{
			Origin:        c.Origin,
			Kind:          c.Kind,
			BaseTag:       c.BaseTag,
			RawJSON:       c.RawJSON,
			DetourTag:     c.DetourTag,
			ColdRTTMs:     pr.ColdRTTMs,
			ReusedRTTMs:   pr.ReusedRTTMs,
			SpeedKBps:     pr.SpeedKBps,
			ExitIP:        pr.ExitIP,
			ExitCountry:   pr.ExitCountry,
			CFStatus:      pr.CFStatus,
			CFCountry:     pr.CFCountry,
			EntryCountry:  c.EntryCountry,
			IPRiskPercent: pr.IPRiskPercent,
			OpenAI:        pr.OpenAI,
			Claude:        pr.Claude,
			Gemini:        pr.Gemini,
			GeminiRegion:  pr.GeminiRegion,
			Copilot:       pr.Copilot,
			YouTube:       pr.YouTube,
			YouTubeRegion: pr.YouTubeRegion,
			Netflix:       pr.Netflix,
			Disney:        pr.Disney,
			TikTokRegion:  pr.TikTokRegion,
			SSH:           pr.SSH,
			SSE:           pr.SSE,
		})
	}

	stateFile := state.File{
		CheckedAt:       time.Now().UTC(),
		Nodes:           nodes,
		DetourOutbounds: pruneDetours(nodes, res.DetourOutbounds),
	}
	if err := state.Save(opts.statePath, stateFile); err != nil {
		return err
	}
	reporter.Close()
	_, _ = fmt.Fprintf(stdout, "check complete: %d/%d alive (%d self)\n", len(nodes), len(res.Candidates), selfAlive)
	return nil
}

func runBuild(opts buildOptions) error {
	st, err := state.Load(opts.statePath)
	if err != nil {
		return err
	}
	out, err := builder.Build(st, builder.Options{
		PassthroughPaths: opts.passthroughPaths,
		NoURLTest:        opts.noURLTest,
	})
	if err != nil {
		return err
	}
	return builder.WriteJSON(opts.outputPath, out)
}

func pruneDetours(nodes []state.EvaluatedNode, rawDetours []json.RawMessage) []json.RawMessage {
	if len(rawDetours) == 0 || len(nodes) == 0 {
		return nil
	}

	needed := make(map[string]bool)
	for _, n := range nodes {
		if n.DetourTag != "" {
			needed[n.DetourTag] = true
		}
		var hdr struct {
			Detour string `json:"detour"`
		}
		if err := json.Unmarshal(n.RawJSON, &hdr); err == nil && hdr.Detour != "" {
			needed[hdr.Detour] = true
		}
	}
	return singbox.PruneDetours(rawDetours, needed)
}
