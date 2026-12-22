package builder

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/mzwing/sing-box-check/internal/state"
)

func assignTags(nodes []state.EvaluatedNode, reserved map[string]bool) ([]string, error) {
	used := make(map[string]bool, len(reserved)+len(nodes))
	for tag := range reserved {
		used[tag] = true
	}

	tags := make([]string, len(nodes))

	// Reserve self-singbox tags first so formatted tags never force a suffix on them.
	for i, node := range nodes {
		if node.Origin != state.OriginSelfSingBox {
			continue
		}
		if node.BaseTag == "" {
			return nil, fmt.Errorf("node %d: empty base_tag for origin %s", i, node.Origin)
		}
		tags[i] = assignUniqueTag(node.BaseTag, used)
	}

	countrySeq := assignCountrySequences(nodes)

	for i, node := range nodes {
		switch node.Origin {
		case state.OriginSelfSingBox:
			continue
		case state.OriginSelfClash:
			if node.BaseTag == "" {
				return nil, fmt.Errorf("node %d: empty base_tag for origin %s", i, node.Origin)
			}
			tags[i] = assignUniqueTag(formatSelfClashTag(node), used)
		case state.OriginSubscription:
			tags[i] = assignUniqueTag(formatSubscriptionTag(node, countrySeq[i]), used)
		default:
			return nil, fmt.Errorf("node %d: unknown origin %q", i, node.Origin)
		}
	}

	return tags, nil
}

func assignCountrySequences(nodes []state.EvaluatedNode) map[int]int {
	byCountry := make(map[string][]int)
	for i, node := range nodes {
		if node.Origin != state.OriginSubscription {
			continue
		}
		cc := normalizedCountry(node.ExitCountry)
		if cc == "" {
			cc = "XX"
		}
		byCountry[cc] = append(byCountry[cc], i)
	}

	seq := make(map[int]int)
	for _, indices := range byCountry {
		sort.SliceStable(indices, func(a, b int) bool {
			na, nb := nodes[indices[a]], nodes[indices[b]]
			if na.SpeedKBps != nb.SpeedKBps {
				return na.SpeedKBps > nb.SpeedKBps
			}
			la, lb := effectiveRTTMs(na), effectiveRTTMs(nb)
			if la != lb {
				return la < lb
			}
			if na.BaseTag != nb.BaseTag {
				return na.BaseTag < nb.BaseTag
			}
			return indices[a] < indices[b]
		})
		for pos, idx := range indices {
			seq[idx] = pos + 1
		}
	}

	return seq
}

func effectiveRTTMs(node state.EvaluatedNode) int64 {
	if node.ReusedRTTMs > 0 {
		return node.ReusedRTTMs
	}
	if node.ColdRTTMs > 0 {
		return node.ColdRTTMs
	}
	return math.MaxInt64
}

func formatSelfClashTag(node state.EvaluatedNode) string {
	parts := make([]string, 0, 12)
	parts = append(parts, node.BaseTag, formatGeoTag(node))
	parts = append(parts, formatBadges(node)...)
	return strings.Join(parts, "|")
}

func formatSubscriptionTag(node state.EvaluatedNode, seq int) string {
	parts := make([]string, 0, 13)
	parts = append(parts, fmt.Sprintf("%s_%d", formatGeoTag(node), seq))
	if speed := formatSpeed(node.SpeedKBps); speed != "" {
		parts = append(parts, speed)
	}
	if node.IPRiskPercent >= 0 {
		parts = append(parts, fmt.Sprintf("%d%%", node.IPRiskPercent))
	}
	parts = append(parts, formatBadges(node)...)
	if entry := normalizedCountry(node.EntryCountry); entry != "" {
		parts = append(parts, "IN-"+entry)
	}
	return strings.Join(parts, "|")
}

func formatSpeed(kbps int64) string {
	if kbps <= 0 {
		return ""
	}
	mb := float64(kbps) / 1024.0
	if kbps < 52 {
		return fmt.Sprintf("%.2fMB/s", mb)
	}
	return fmt.Sprintf("%.1fMB/s", mb)
}

func formatGeoTag(node state.EvaluatedNode) string {
	cc := normalizedCountry(node.ExitCountry)
	flag := ""
	if isASCIICountryCode(cc) {
		flag = flagEmoji(cc)
	} else if cc == "" {
		cc = "XX"
	}
	return flag + cc + cfSuffix(node)
}

func cfSuffix(node state.EvaluatedNode) string {
	switch node.CFStatus {
	case state.CFStatusNonCF:
		return "²"
	case state.CFStatusSame:
		return "¹⁺"
	case state.CFStatusDiff:
		cfCC := normalizedCountry(node.CFCountry)
		if cfCC == "" {
			cfCC = "XX"
		}
		return "¹-" + cfCC + "⁰"
	case state.CFStatusBlocked:
		return "⁻¹"
	default:
		return "ˣ"
	}
}

func formatBadges(node state.EvaluatedNode) []string {
	exitCC := normalizedCountry(node.ExitCountry)
	var badges []string

	if node.OpenAI != "" {
		badges = append(badges, node.OpenAI)
	}
	if node.Claude != "" {
		badges = append(badges, node.Claude)
	}
	if node.Gemini != "" {
		badges = append(badges, formatRegionBadge("GM", node.GeminiRegion, exitCC))
	}
	if node.Copilot {
		badges = append(badges, "CP")
	}
	if node.SSE {
		badges = append(badges, "SSE")
	}
	if node.YouTube != "" {
		badges = append(badges, formatRegionBadge("YT", node.YouTubeRegion, exitCC))
	}
	if node.Netflix != "" {
		badges = append(badges, node.Netflix)
	}
	if node.Disney {
		badges = append(badges, "D+")
	}
	if tk := normalizedCountry(node.TikTokRegion); tk != "" {
		badges = append(badges, "TK-"+tk)
	}
	if node.SSH {
		badges = append(badges, "SSH")
	}

	return badges
}

func formatRegionBadge(prefix, region, exitCC string) string {
	rc := normalizedCountry(region)
	if rc == "" || rc == exitCC {
		return prefix
	}
	return prefix + "-" + rc
}

func normalizedCountry(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

func isASCIICountryCode(code string) bool {
	return len(code) == 2 &&
		code[0] >= 'A' && code[0] <= 'Z' &&
		code[1] >= 'A' && code[1] <= 'Z'
}

func flagEmoji(cc string) string {
	return string([]rune{
		rune(0x1F1E6) + rune(cc[0]-'A'),
		rune(0x1F1E6) + rune(cc[1]-'A'),
	})
}

func assignUniqueTag(base string, used map[string]bool) string {
	if !used[base] {
		used[base] = true
		return base
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s_%d", base, i)
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}
