package probe

import "math"

const (
	defaultConcurrent           = 10
	defaultAutoSpeedCeilingMBps = 100
	maxAutoAliveConcurrency     = 256
	maxAutoMediaConcurrency     = 64
	minAutoSubnetConcurrency    = 4
)

// ResolveConcurrency resolves effective concurrency limits for a probe run, treating zero values in opts as auto mode based on opts.Concurrent
func ResolveConcurrency(total, nonSelfTotal int, opts Options) (aliveConc, speedConc, mediaConc, subnetConc int) {
	if total <= 0 {
		return 0, 0, 0, 0
	}
	base := defaultConcurrent
	if opts.Concurrent > 0 {
		base = clampInt(opts.Concurrent, 1, 100)
	}
	t := float64(min(max(total, 1), base))
	speedEnabled := opts.SpeedTestURL != "" && nonSelfTotal > 0

	if opts.LivenessConcurrency > 0 {
		aliveConc = min(opts.LivenessConcurrency, total)
	} else {
		ln := math.Log(1 + 0.12*t)
		aliveConc = min(total, min(int(math.Round(64+float64(maxAutoAliveConcurrency-64)*ln/(1+ln))), maxAutoAliveConcurrency))
	}

	switch {
	case nonSelfTotal <= 0:
		speedConc = 0
	case opts.SpeedConcurrency > 0:
		speedConc = min(opts.SpeedConcurrency, nonSelfTotal)
	case opts.TotalSpeedLimitMBps > 0:
		perNodeMBps := max(float64(opts.MinSpeedKBps), 256) / 1024.0
		speedConc = min(nonSelfTotal, clampInt(int(float64(opts.TotalSpeedLimitMBps)/perNodeMBps), 1, base))
	default:
		xp := math.Pow(t, 1.1)
		speedConc = min(nonSelfTotal, min(base, max(1, int(math.Round(1+32*xp/(xp+32))))))
	}

	if opts.MediaConcurrency > 0 {
		mediaConc = min(opts.MediaConcurrency, total)
	} else {
		baseMedia := 24.0
		if !speedEnabled {
			baseMedia = 36.0
		}
		amp := float64(maxAutoMediaConcurrency) - baseMedia
		mediaConc = min(total, min(int(math.Round(baseMedia+amp*(1-math.Exp(-0.04*t)))), maxAutoMediaConcurrency))
	}

	if opts.SubnetConcurrency > 0 {
		subnetConc = opts.SubnetConcurrency
	} else {
		subnetConc = max(minAutoSubnetConcurrency, speedConc/2)
	}
	return aliveConc, speedConc, mediaConc, subnetConc
}

func clampInt(v, lo, hi int) int {
	return min(max(v, lo), hi)
}
