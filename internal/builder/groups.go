package builder

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mzwing/sing-box-check/internal/state"
)

type selectorOutbound struct {
	Type                      string   `json:"type"`
	Tag                       string   `json:"tag"`
	Outbounds                 []string `json:"outbounds"`
	Default                   string   `json:"default,omitempty"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections"`
}

type balancerOutbound struct {
	Type                      string   `json:"type"`
	Tag                       string   `json:"tag"`
	Outbounds                 []string `json:"outbounds"`
	Strategy                  string   `json:"strategy"`
	Tolerance                 int      `json:"tolerance"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections"`
	DelayAcceptableRatio      float64  `json:"delay_acceptable_ratio,omitempty"`
	ToleranceRatio            float64  `json:"tolerance_ratio,omitempty"`
	JitterWeight              float64  `json:"jitter_weight,omitempty"`
}

type groupSpec struct {
	name                 string
	match                func(n state.EvaluatedNode) bool
	fallback             func(n state.EvaluatedNode) bool
	preferSSE            bool
	interruptConnections bool
	delayAcceptableRatio float64
	toleranceRatio       float64
	jitterWeight         float64
}

func regionSpec(name, country string) groupSpec {
	return groupSpec{
		name:                 name,
		match:                func(n state.EvaluatedNode) bool { return strings.EqualFold(n.ExitCountry, country) },
		interruptConnections: true,
		delayAcceptableRatio: 2,
		toleranceRatio:       0.2,
	}
}

var extraGroupSpecs = []groupSpec{
	regionSpec("hk", "HK"),
	regionSpec("tw", "TW"),
	regionSpec("jp", "JP"),
	regionSpec("sg", "SG"),
	regionSpec("us", "US"),
	{
		name:                 "openai",
		match:                func(n state.EvaluatedNode) bool { return n.OpenAI == "GPT⁺" },
		fallback:             func(n state.EvaluatedNode) bool { return n.OpenAI != "" },
		preferSSE:            true,
		interruptConnections: true,
		toleranceRatio:       1,
	},
	{
		name:                 "claude",
		match:                func(n state.EvaluatedNode) bool { return n.Claude == "CL" },
		fallback:             func(n state.EvaluatedNode) bool { return n.Claude != "" },
		preferSSE:            true,
		interruptConnections: true,
		toleranceRatio:       1,
	},
	{
		name:                 "gemini",
		match:                func(n state.EvaluatedNode) bool { return n.Gemini != "" },
		preferSSE:            true,
		interruptConnections: false,
		toleranceRatio:       1,
	},
	{
		name:                 "copilot",
		match:                func(n state.EvaluatedNode) bool { return n.Copilot },
		preferSSE:            true,
		interruptConnections: true,
		toleranceRatio:       1,
	},
	{
		name:                 "youtube",
		match:                func(n state.EvaluatedNode) bool { return n.YouTube != "" },
		interruptConnections: true,
		toleranceRatio:       0.3,
		jitterWeight:         1,
	},
	{
		name:                 "netflix",
		match:                func(n state.EvaluatedNode) bool { return n.Netflix == "NF" },
		fallback:             func(n state.EvaluatedNode) bool { return n.Netflix != "" },
		interruptConnections: true,
		toleranceRatio:       0.3,
		jitterWeight:         1,
	},
	{
		name:                 "disney",
		match:                func(n state.EvaluatedNode) bool { return n.Disney },
		interruptConnections: true,
		toleranceRatio:       0.3,
		jitterWeight:         1,
	},
	{
		name:                 "ssh",
		match:                func(n state.EvaluatedNode) bool { return n.SSH },
		interruptConnections: false,
		toleranceRatio:       1,
	},
}

func makeSelector(tag, preferredDefault string, members []string, interrupt bool) selectorOutbound {
	outbounds := make([]string, 0, len(members)+1)
	selectedDefault := ""
	if preferredDefault != "" {
		outbounds = append(outbounds, preferredDefault)
		selectedDefault = preferredDefault
	}
	outbounds = append(outbounds, members...)
	if selectedDefault == "" && len(members) > 0 {
		selectedDefault = members[0]
	}
	return selectorOutbound{
		Type:                      "selector",
		Tag:                       tag,
		Outbounds:                 outbounds,
		Default:                   selectedDefault,
		InterruptExistConnections: interrupt,
	}
}

func buildGroupOutbounds(taggedNodes []taggedNode, allSelectable, allRaceable []string, noURLTest map[string]bool) ([]json.RawMessage, error) {
	result := make([]json.RawMessage, 0, 2+len(extraGroupSpecs)*2)
	hasAutoProxy := len(allRaceable) > 0

	proxyDefault := ""
	if hasAutoProxy {
		proxyDefault = "auto-proxy"
	}
	raw, err := marshalOutbound(makeSelector("proxy", proxyDefault, allSelectable, true))
	if err != nil {
		return nil, err
	}
	result = append(result, raw)

	if hasAutoProxy {
		raw, err = marshalOutbound(balancerOutbound{
			Type:                      "balancer",
			Tag:                       "auto-proxy",
			Outbounds:                 append([]string(nil), allRaceable...),
			Strategy:                  "lowest-delay",
			Tolerance:                 30,
			InterruptExistConnections: true,
			DelayAcceptableRatio:      2,
			ToleranceRatio:            0.2,
		})
		if err != nil {
			return nil, err
		}
		result = append(result, raw)
	}

	for _, spec := range extraGroupSpecs {
		groupRaw, err := buildSingleGroup(spec, taggedNodes, hasAutoProxy, noURLTest)
		if err != nil {
			return nil, err
		}
		result = append(result, groupRaw...)
	}

	return result, nil
}

func buildSingleGroup(spec groupSpec, taggedNodes []taggedNode, hasAutoProxy bool, noURLTest map[string]bool) ([]json.RawMessage, error) {
	matched := matchEntries(spec, taggedNodes)

	selectable := make([]string, 0, len(matched))
	raceable := make([]string, 0, len(matched))
	sseRaceable := make([]string, 0, len(matched))

	for _, entry := range matched {
		selectable = append(selectable, entry.tag)
		if !isNodeRaceable(entry.tag, entry.node.BaseTag, noURLTest) {
			continue
		}
		raceable = append(raceable, entry.tag)
		if spec.preferSSE && entry.node.SSE {
			sseRaceable = append(sseRaceable, entry.tag)
		}
	}

	if len(raceable) == 0 {
		fallbackDefault := ""
		if hasAutoProxy {
			fallbackDefault = "auto-proxy"
		}
		selRaw, err := marshalOutbound(makeSelector(spec.name, fallbackDefault, selectable, spec.interruptConnections))
		if err != nil {
			return nil, err
		}
		return []json.RawMessage{selRaw}, nil
	}

	autoTag := "auto-" + spec.name
	balancerTargets := raceable
	if spec.preferSSE && len(sseRaceable) > 0 {
		balancerTargets = sseRaceable
	}

	selRaw, err := marshalOutbound(makeSelector(spec.name, autoTag, selectable, spec.interruptConnections))
	if err != nil {
		return nil, err
	}

	balRaw, err := marshalOutbound(balancerOutbound{
		Type:                      "balancer",
		Tag:                       autoTag,
		Outbounds:                 balancerTargets,
		Strategy:                  "lowest-delay",
		Tolerance:                 30,
		InterruptExistConnections: spec.interruptConnections,
		DelayAcceptableRatio:      spec.delayAcceptableRatio,
		ToleranceRatio:            spec.toleranceRatio,
		JitterWeight:              spec.jitterWeight,
	})
	if err != nil {
		return nil, err
	}

	return []json.RawMessage{selRaw, balRaw}, nil
}

func matchEntries(spec groupSpec, taggedNodes []taggedNode) []taggedNode {
	var matched []taggedNode
	for _, entry := range taggedNodes {
		if spec.match(entry.node) {
			matched = append(matched, entry)
		}
	}
	if len(matched) > 0 || spec.fallback == nil {
		return matched
	}
	for _, entry := range taggedNodes {
		if spec.fallback(entry.node) {
			matched = append(matched, entry)
		}
	}
	return matched
}

func isNodeRaceable(tag, baseTag string, noURLTest map[string]bool) bool {
	if tag == "direct" || tag == "block" || baseTag == "direct" || baseTag == "block" {
		return false
	}
	return !noURLTest[tag] && (baseTag == "" || !noURLTest[baseTag])
}

func marshalOutbound(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal outbound: %w", err)
	}
	return json.RawMessage(b), nil
}
