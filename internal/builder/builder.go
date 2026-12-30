// Package builder transforms evaluated node state into sing-box outbounds and endpoints.
package builder

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/mzwing/sing-box-check/internal/singbox"
	"github.com/mzwing/sing-box-check/internal/state"
)

// Options configures how Build produces sing-box outbounds and endpoints.
type Options struct {
	PassthroughPaths []string
	NoURLTest        []string
}

// Output holds generated sing-box outbounds and optional endpoints.
type Output struct {
	Outbounds []json.RawMessage `json:"outbounds"`
	Endpoints []json.RawMessage `json:"endpoints,omitempty"`
}

type taggedNode struct {
	tag  string
	node state.EvaluatedNode
}

type passthroughItem struct {
	tag       string
	detourRef string
	raw       json.RawMessage
}

type passthroughFragment struct {
	outbounds []passthroughItem
	endpoints []passthroughItem
}

type parsedNode struct {
	kind      string
	obj       map[string]json.RawMessage
	detourRef string
}

// Build constructs sing-box selectors, Hiddify balancers, formatted nodes, passthrough entries, and referenced detour outbounds from evaluated state.
func Build(st state.File, opts Options) (Output, error) {
	passthrough, err := loadPassthroughs(opts.PassthroughPaths)
	if err != nil {
		return Output{}, err
	}

	reserved := make(map[string]bool, len(passthrough.outbounds)+len(passthrough.endpoints))
	detourTargets := make(map[string]bool)
	for _, item := range passthrough.outbounds {
		reserved[item.tag] = true
		if item.detourRef != "" {
			detourTargets[item.detourRef] = true
		}
	}
	for _, item := range passthrough.endpoints {
		reserved[item.tag] = true
		if item.detourRef != "" {
			detourTargets[item.detourRef] = true
		}
	}

	parsedNodes := make([]parsedNode, len(st.Nodes))
	for i, node := range st.Nodes {
		kind := node.Kind
		if kind == "" {
			kind = state.KindOutbound
		}
		if kind != state.KindOutbound && kind != state.KindEndpoint {
			return Output{}, fmt.Errorf("node %d (%s): unknown kind %q", i, node.BaseTag, node.Kind)
		}
		obj, err := parseJSONObject(node.RawJSON)
		if err != nil {
			return Output{}, fmt.Errorf("node %d (%s): %w", i, node.BaseTag, err)
		}
		if node.DetourTag != "" {
			detourTargets[node.DetourTag] = true
		}
		detourRef, err := optionalStringField(obj, "detour")
		if err != nil {
			return Output{}, fmt.Errorf("node %d (%s): %w", i, node.BaseTag, err)
		}
		if detourRef != "" {
			detourTargets[detourRef] = true
		}
		parsedNodes[i] = parsedNode{kind: kind, obj: obj, detourRef: detourRef}
	}

	validatedDetours, detourRefsFromAux, err := validateDetours(st.DetourOutbounds)
	if err != nil {
		return Output{}, err
	}
	for _, ref := range detourRefsFromAux {
		detourTargets[ref] = true
	}

	finalTags, err := assignTags(st.Nodes, reserved, detourTargets)
	if err != nil {
		return Output{}, err
	}

	noURLTest := make(map[string]bool, len(opts.NoURLTest))
	for _, tag := range opts.NoURLTest {
		noURLTest[tag] = true
	}

	taggedNodes := make([]taggedNode, len(st.Nodes))
	nodeOutbounds := make([]json.RawMessage, 0, len(st.Nodes))
	nodeEndpoints := make([]json.RawMessage, 0)
	allSelectable := make([]string, 0, len(st.Nodes)+len(passthrough.outbounds)+len(passthrough.endpoints))
	allRaceable := make([]string, 0, len(st.Nodes)+len(passthrough.outbounds)+len(passthrough.endpoints))
	neededDetours := make(map[string]bool)

	for i, node := range st.Nodes {
		tag := finalTags[i]
		pn := parsedNodes[i]

		if node.DetourTag != "" {
			neededDetours[node.DetourTag] = true
		}
		if pn.detourRef != "" {
			neededDetours[pn.detourRef] = true
		}

		changed := false
		raw := node.RawJSON
		obj := pn.obj
		if pn.kind == state.KindOutbound {
			pinned, vmessChanged, err := singbox.PinLegacyVMessTCP(raw)
			if err != nil {
				return Output{}, fmt.Errorf("node %d (%s): %w", i, tag, err)
			}
			if vmessChanged {
				raw = pinned
				obj, err = parseJSONObject(raw)
				if err != nil {
					return Output{}, fmt.Errorf("node %d (%s): %w", i, tag, err)
				}
			}
		}

		existingTag, err := optionalStringField(obj, "tag")
		if err != nil {
			return Output{}, fmt.Errorf("node %d (%s): %w", i, tag, err)
		}
		if existingTag != tag {
			tagBytes, err := json.Marshal(tag)
			if err != nil {
				return Output{}, fmt.Errorf("marshal tag %q: %w", tag, err)
			}
			obj["tag"] = json.RawMessage(tagBytes)
			changed = true
		}

		if changed {
			raw, err = json.Marshal(obj)
			if err != nil {
				return Output{}, fmt.Errorf("marshal node %s: %w", tag, err)
			}
		}

		taggedNodes[i] = taggedNode{tag: tag, node: node}
		allSelectable = append(allSelectable, tag)
		if isNodeRaceable(tag, node.BaseTag, noURLTest) {
			allRaceable = append(allRaceable, tag)
		}

		if pn.kind == state.KindEndpoint {
			nodeEndpoints = append(nodeEndpoints, raw)
		} else {
			nodeOutbounds = append(nodeOutbounds, raw)
		}
	}

	passthroughOutbounds := make([]json.RawMessage, 0, len(passthrough.outbounds))
	for _, item := range passthrough.outbounds {
		if item.detourRef != "" {
			neededDetours[item.detourRef] = true
		}
		passthroughOutbounds = append(passthroughOutbounds, item.raw)
		allSelectable = append(allSelectable, item.tag)
		if isNodeRaceable(item.tag, "", noURLTest) {
			allRaceable = append(allRaceable, item.tag)
		}
	}

	passthroughEndpoints := make([]json.RawMessage, 0, len(passthrough.endpoints))
	for _, item := range passthrough.endpoints {
		if item.detourRef != "" {
			neededDetours[item.detourRef] = true
		}
		passthroughEndpoints = append(passthroughEndpoints, item.raw)
		allSelectable = append(allSelectable, item.tag)
		if isNodeRaceable(item.tag, "", noURLTest) {
			allRaceable = append(allRaceable, item.tag)
		}
	}

	detours := singbox.PruneDetours(validatedDetours, neededDetours)

	groups, err := buildGroupOutbounds(taggedNodes, allSelectable, allRaceable, noURLTest)
	if err != nil {
		return Output{}, err
	}

	outbounds := make([]json.RawMessage, 0, len(groups)+len(nodeOutbounds)+len(passthroughOutbounds)+len(detours))
	outbounds = append(outbounds, groups...)
	outbounds = append(outbounds, nodeOutbounds...)
	outbounds = append(outbounds, passthroughOutbounds...)
	outbounds = append(outbounds, detours...)

	var endpoints []json.RawMessage
	if len(nodeEndpoints)+len(passthroughEndpoints) > 0 {
		endpoints = make([]json.RawMessage, 0, len(nodeEndpoints)+len(passthroughEndpoints))
		endpoints = append(endpoints, nodeEndpoints...)
		endpoints = append(endpoints, passthroughEndpoints...)
	}

	return Output{
		Outbounds: outbounds,
		Endpoints: endpoints,
	}, nil
}

// WriteJSON writes out as formatted JSON atomically with mode 0600.
func WriteJSON(path string, out Output) error {
	return state.WriteJSONAtomic(path, out)
}

func loadPassthroughs(paths []string) (passthroughFragment, error) {
	var merged passthroughFragment
	seen := make(map[string]bool)

	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return passthroughFragment{}, fmt.Errorf("read passthrough %s: %w", path, err)
		}
		top, err := parseJSONObject(data)
		if err != nil {
			return passthroughFragment{}, fmt.Errorf("parse passthrough %s: %w", path, err)
		}

		obs, err := extractTaggedItems(top, "outbounds", seen)
		if err != nil {
			return passthroughFragment{}, fmt.Errorf("passthrough %s outbounds: %w", path, err)
		}
		merged.outbounds = append(merged.outbounds, obs...)

		eps, err := extractTaggedItems(top, "endpoints", seen)
		if err != nil {
			return passthroughFragment{}, fmt.Errorf("passthrough %s endpoints: %w", path, err)
		}
		merged.endpoints = append(merged.endpoints, eps...)
	}

	return merged, nil
}

func extractTaggedItems(top map[string]json.RawMessage, field string, seen map[string]bool) ([]passthroughItem, error) {
	rawSlice, exists := top[field]
	if !exists || string(rawSlice) == "null" {
		return nil, nil
	}

	var entries []json.RawMessage
	if err := json.Unmarshal(rawSlice, &entries); err != nil {
		return nil, fmt.Errorf("decode array: %w", err)
	}

	items := make([]passthroughItem, 0, len(entries))
	for i, entry := range entries {
		obj, err := parseJSONObject(entry)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		tag, err := optionalStringField(obj, "tag")
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		if tag == "" {
			return nil, fmt.Errorf("entry %d: missing string tag", i)
		}
		if seen[tag] {
			return nil, fmt.Errorf("entry %d: duplicate passthrough tag %q", i, tag)
		}
		detourRef, err := optionalStringField(obj, "detour")
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		seen[tag] = true
		items = append(items, passthroughItem{tag: tag, detourRef: detourRef, raw: entry})
	}
	return items, nil
}

func validateDetours(rawDetours []json.RawMessage) ([]json.RawMessage, []string, error) {
	if len(rawDetours) == 0 {
		return nil, nil, nil
	}

	seen := make(map[string]bool, len(rawDetours))
	validated := make([]json.RawMessage, 0, len(rawDetours))
	var refs []string
	for i, raw := range rawDetours {
		obj, err := parseJSONObject(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("detour outbound %d: %w", i, err)
		}
		tag, err := optionalStringField(obj, "tag")
		if err != nil {
			return nil, nil, fmt.Errorf("detour outbound %d: %w", i, err)
		}
		if tag == "" {
			return nil, nil, fmt.Errorf("detour outbound %d: missing string tag", i)
		}
		if seen[tag] {
			continue
		}
		seen[tag] = true
		ref, err := optionalStringField(obj, "detour")
		if err != nil {
			return nil, nil, fmt.Errorf("detour outbound %s: %w", tag, err)
		}
		if ref != "" {
			refs = append(refs, ref)
		}
		pinned, changed, err := singbox.PinLegacyVMessTCP(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("detour outbound %s: %w", tag, err)
		}
		if changed {
			raw = pinned
		}
		validated = append(validated, raw)
	}

	return validated, refs, nil
}

func parseJSONObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("decode json object: %w", err)
	}
	if obj == nil {
		return nil, fmt.Errorf("expected json object, got null")
	}
	return obj, nil
}

func optionalStringField(obj map[string]json.RawMessage, key string) (string, error) {
	raw, exists := obj[key]
	if !exists || string(raw) == "null" {
		return "", nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("field %q must be string: %w", key, err)
	}
	return value, nil
}
