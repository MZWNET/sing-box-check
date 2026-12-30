package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mzwing/sing-box-check/internal/singbox"
)

const (
	rankCachedSub = 1
	rankFreshSub  = 2
	rankSelf      = 3
)

type rankedCandidate struct {
	candidate Candidate
	rank      int
}

func dedupeAndPrune(items []rankedCandidate, rawDetours []json.RawMessage, reservedAuxTags map[string]bool) ([]Candidate, []json.RawMessage, error) {
	winners := make([]rankedCandidate, 0, len(items))
	indexByFP := make(map[string]int, len(items))

	for _, item := range items {
		if item.rank == rankCachedSub {
			item.candidate.FromLastResult = true
		}
		fp := fingerprintCandidate(item.candidate)
		if idx, exists := indexByFP[fp]; exists {
			seenCached := winners[idx].candidate.FromLastResult || item.candidate.FromLastResult
			if item.rank > winners[idx].rank {
				winners[idx] = item
			}
			winners[idx].candidate.FromLastResult = seenCached
			continue
		}
		indexByFP[fp] = len(winners)
		winners = append(winners, item)
	}

	detourTargets := make(map[string]bool)
	for _, w := range winners {
		if w.candidate.DetourTag != "" {
			detourTargets[w.candidate.DetourTag] = true
		}
		if obj, err := decodeObject(w.candidate.RawJSON); err == nil {
			if ref := stringField(obj, "detour"); ref != "" {
				detourTargets[ref] = true
			}
		}
	}

	usedTags := make(map[string]bool, len(winners)+len(reservedAuxTags))
	for tag := range reservedAuxTags {
		usedTags[tag] = true
	}
	assigned := make([]bool, len(winners))
	assignPass := func(detourOnly bool) error {
		for targetRank := rankSelf; targetRank >= rankCachedSub; targetRank-- {
			for i := range winners {
				if assigned[i] || winners[i].rank != targetRank {
					continue
				}
				origTag := winners[i].candidate.BaseTag
				if detourTargets[origTag] != detourOnly {
					continue
				}
				assigned[i] = true
				tag := origTag
				for suffix := 2; usedTags[tag]; suffix++ {
					tag = fmt.Sprintf("%s_%d", origTag, suffix)
				}
				usedTags[tag] = true
				if tag != origTag {
					rewritten, err := rewriteTag(winners[i].candidate.RawJSON, tag)
					if err != nil {
						return err
					}
					winners[i].candidate.BaseTag = tag
					winners[i].candidate.RawJSON = rewritten
				}
			}
		}
		return nil
	}
	// Assign detour targets before ordinary candidates so references keep matching their intended tag.
	if err := assignPass(true); err != nil {
		return nil, nil, err
	}
	if err := assignPass(false); err != nil {
		return nil, nil, err
	}

	out := make([]Candidate, len(winners))
	needed := make(map[string]bool)
	for i, w := range winners {
		out[i] = w.candidate
		if w.candidate.DetourTag != "" {
			needed[w.candidate.DetourTag] = true
		}
	}
	return out, singbox.PruneDetours(rawDetours, needed), nil
}

func missingDetourWarnings(candidates []Candidate, detours []json.RawMessage) []string {
	known := map[string]bool{"direct": true, "block": true}
	for _, c := range candidates {
		if c.BaseTag != "" {
			known[c.BaseTag] = true
		}
	}
	for _, raw := range detours {
		if obj, err := decodeObject(raw); err == nil {
			if tag := stringField(obj, "tag"); tag != "" {
				known[tag] = true
			}
		}
	}
	var warnings []string
	for _, c := range candidates {
		if c.DetourTag != "" && !known[c.DetourTag] {
			warnings = append(warnings, fmt.Sprintf("candidate %q references missing detour %q", c.BaseTag, c.DetourTag))
		}
	}
	return warnings
}

func fingerprintCandidate(c Candidate) string {
	obj, err := decodeObject(c.RawJSON)
	if err != nil {
		sum := sha256.Sum256(c.RawJSON)
		return hex.EncodeToString(sum[:])
	}

	key := map[string]any{
		"kind":        c.Kind,
		"type":        strings.ToLower(stringField(obj, "type")),
		"server":      strings.ToLower(strings.TrimSpace(stringField(obj, "server"))),
		"server_port": obj["server_port"],
		"uuid":        stringField(obj, "uuid"),
		"password":    stringField(obj, "password"),
		"username":    stringField(obj, "username"),
		"user":        stringField(obj, "user"),
		"method":      strings.ToLower(stringField(obj, "method")),
		"alter_id":    obj["alter_id"],
		"flow":        stringField(obj, "flow"),
		"auth":        stringField(obj, "auth"),
		"auth_str":    stringField(obj, "auth_str"),
		"network":     strings.ToLower(stringField(obj, "network")),
		"transport":   obj["transport"],
		"plugin":      stringField(obj, "plugin"),
		"plugin_opts": stringField(obj, "plugin_opts"),
		"obfs":        obj["obfs"],
		"detour":      stringField(obj, "detour"),
		"peers":       obj["peers"],
		"private_key": stringField(obj, "private_key"),
		"address":     obj["address"],
		"control_url": stringField(obj, "control_url"),
		"exit_node":   stringField(obj, "exit_node"),
	}
	if tlsObj, ok := obj["tls"].(map[string]any); ok {
		key["sni"] = strings.ToLower(stringField(tlsObj, "server_name"))
		if realityObj, ok := tlsObj["reality"].(map[string]any); ok {
			key["reality_pk"] = stringField(realityObj, "public_key")
			key["reality_sid"] = stringField(realityObj, "short_id")
		}
	}

	canonical, err := json.Marshal(key)
	if err != nil {
		sum := sha256.Sum256(c.RawJSON)
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}
