package ingest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

type parsedPayload struct {
	clashProxies  []any
	singBoxDoc    *singBoxDoc
	explicitEmpty bool
}

var embeddedShareURIRegex = regexp.MustCompile(`(?i)\b(?:vless|vmess|ss|trojan|hysteria2|hy2|hysteria|hy|tuic|anytls|wireguard|wg|socks5h?|socks)://[^\s<>"'` + "`" + `]+`)

func normalizeToClashYAML(payload []byte) ([]byte, error) {
	parsed, err := parseSubscriptionPayload(payload)
	if err != nil {
		return nil, err
	}
	if len(parsed.clashProxies) == 0 && !parsed.explicitEmpty {
		return nil, errors.New("no supported Clash proxies found in payload")
	}
	return marshalProxiesYAML(parsed.clashProxies)
}

func parseSubscriptionPayload(payload []byte) (parsedPayload, error) {
	cur := stripBOMAndDataURI(payload)
	if len(cur) == 0 {
		return parsedPayload{}, errors.New("empty subscription payload")
	}

	var fallbackTexts []string
	if utf8.Valid(cur) {
		fallbackTexts = append(fallbackTexts, string(cur))
	}

	for layer := 0; layer <= 3; layer++ {
		if parsed, ok := parseStructuredPayload(cur); ok {
			return parsed, nil
		}
		if utf8.Valid(cur) {
			text := string(cur)
			if proxies := parseShareURILines(text); len(proxies) > 0 {
				return parsedPayload{clashProxies: toAnySlice(proxies)}, nil
			}
			if layer > 0 {
				fallbackTexts = append(fallbackTexts, text)
			}
		}
		if layer == 3 {
			break
		}
		next, ok := decodeBase64Payload(cur)
		if !ok {
			break
		}
		cur = stripBOMAndDataURI(next)
		if len(cur) == 0 {
			break
		}
	}

	for i := len(fallbackTexts) - 1; i >= 0; i-- {
		if proxies := extractEmbeddedShareURIs(fallbackTexts[i]); len(proxies) > 0 {
			return parsedPayload{clashProxies: toAnySlice(proxies)}, nil
		}
	}
	return parsedPayload{}, errors.New("no supported proxies found in subscription payload")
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

func parseStructuredPayload(data []byte) (parsedPayload, bool) {
	if len(data) == 0 {
		return parsedPayload{}, false
	}
	switch data[0] {
	case '{':
		if parsed, ok := parseJSONObjectPayload(data); ok {
			return parsed, true
		}
	case '[':
		if parsed, ok := parseJSONArrayPayload(data); ok {
			return parsed, true
		}
	case '<':
		// Avoid running YAML unmarshal on HTML/XML landing pages
		return parsedPayload{}, false
	}

	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil || doc == nil {
		return parsedPayload{}, false
	}
	switch v := doc.(type) {
	case map[string]any:
		if rawProxies, ok := v["proxies"]; ok {
			if list, isSlice := rawProxies.([]any); isSlice {
				return parsedPayload{clashProxies: list, explicitEmpty: len(list) == 0}, true
			}
		}
	case []any:
		if proxies := filterClashProxyMaps(v); len(proxies) > 0 {
			return parsedPayload{clashProxies: proxies}, true
		}
	}
	return parsedPayload{}, false
}

func parseJSONObjectPayload(data []byte) (parsedPayload, bool) {
	// Avoid UseNumber here because yaml.v3 quotes json.Number as a string, breaking numeric Clash ports
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return parsedPayload{}, false
	}

	if rawProxies, ok := obj["proxies"]; ok {
		if list, isSlice := rawProxies.([]any); isSlice {
			return parsedPayload{clashProxies: list, explicitEmpty: len(list) == 0}, true
		}
	}

	if rawServers, ok := obj["servers"]; ok {
		if list, isSlice := rawServers.([]any); isSlice {
			if len(list) == 0 {
				return parsedPayload{explicitEmpty: true}, true
			}
			if proxies := parseSIP008Servers(list); len(proxies) > 0 {
				return parsedPayload{clashProxies: toAnySlice(proxies)}, true
			}
		}
	}

	rawOutbounds, hasOutbounds := obj["outbounds"].([]any)
	rawEndpoints, hasEndpoints := obj["endpoints"].([]any)
	if hasOutbounds || hasEndpoints {
		if hasOutbounds && isXrayOutbounds(rawOutbounds) {
			if proxies := parseXrayOutbounds(rawOutbounds); len(proxies) > 0 {
				return parsedPayload{clashProxies: toAnySlice(proxies)}, true
			}
		}
		if len(rawOutbounds) == 0 && len(rawEndpoints) == 0 {
			return parsedPayload{explicitEmpty: true}, true
		}
		if hasTypedObjects(rawOutbounds) || hasTypedObjects(rawEndpoints) {
			var doc singBoxDoc
			if err := json.Unmarshal(data, &doc); err == nil {
				return parsedPayload{singBoxDoc: &doc}, true
			}
		}
	}
	return parsedPayload{}, false
}

func parseJSONArrayPayload(data []byte) (parsedPayload, bool) {
	var arr []any
	if err := json.Unmarshal(data, &arr); err != nil || len(arr) == 0 {
		return parsedPayload{}, false
	}

	if allStrings(arr) {
		var proxies []map[string]any
		for _, item := range arr {
			s, _ := item.(string)
			p, err := parseShareURI(strings.TrimSpace(s))
			if err == nil && p != nil {
				proxies = append(proxies, p)
			}
		}
		if len(proxies) > 0 {
			return parsedPayload{clashProxies: toAnySlice(proxies)}, true
		}
		return parsedPayload{}, false
	}

	if proxies := parseSIP008Servers(arr); len(proxies) > 0 {
		return parsedPayload{clashProxies: toAnySlice(proxies)}, true
	}

	if looksLikeSingBoxOutboundSlice(arr) {
		var raws []json.RawMessage
		if err := json.Unmarshal(data, &raws); err == nil {
			return parsedPayload{singBoxDoc: &singBoxDoc{Outbounds: raws}}, true
		}
	}

	if proxies := filterClashProxyMaps(arr); len(proxies) > 0 {
		return parsedPayload{clashProxies: proxies}, true
	}
	return parsedPayload{}, false
}

func allStrings(items []any) bool {
	for _, item := range items {
		if _, ok := item.(string); !ok {
			return false
		}
	}
	return true
}

func hasTypedObjects(items []any) bool {
	for _, item := range items {
		if m, ok := item.(map[string]any); ok && stringField(m, "type") != "" {
			return true
		}
	}
	return false
}

func isXrayOutbounds(items []any) bool {
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if stringField(m, "protocol") != "" && stringField(m, "type") == "" {
			return true
		}
	}
	return false
}

func looksLikeSingBoxOutboundSlice(items []any) bool {
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok || stringField(m, "type") == "" {
			continue
		}
		if _, hasServerPort := m["server_port"]; hasServerPort {
			if _, hasPort := m["port"]; !hasPort {
				if stringField(m, "tag") != "" && stringField(m, "name") == "" {
					return true
				}
			}
		}
	}
	return false
}

func filterClashProxyMaps(items []any) []any {
	var out []any
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok || stringField(m, "type") == "" {
			continue
		}
		out = append(out, m)
	}
	return out
}

func parseSIP008Servers(items []any) []map[string]any {
	var proxies []map[string]any
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		server := stringField(m, "server")
		method := stringField(m, "method")
		password := stringField(m, "password")
		port, err := parseFlexInt(m["server_port"])
		if err != nil || server == "" || method == "" || password == "" || port < 1 || port > 65535 {
			continue
		}
		name := stringField(m, "remarks")
		if name == "" {
			name = fmt.Sprintf("%s:%d", server, port)
		}
		p := map[string]any{
			"name":     name,
			"type":     "ss",
			"server":   server,
			"port":     port,
			"cipher":   method,
			"password": password,
			"udp":      true,
		}
		if plugin := stringField(m, "plugin"); plugin != "" {
			spec := plugin
			if opts := stringField(m, "plugin_opts"); opts != "" {
				spec += ";" + opts
			}
			applySSPlugin(p, spec)
		}
		proxies = append(proxies, p)
	}
	return proxies
}

func parseXrayOutbounds(items []any) []map[string]any {
	var proxies []map[string]any
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		protocol := strings.ToLower(stringField(m, "protocol"))
		switch protocol {
		case "", "freedom", "blackhole", "dns", "loopback":
			continue
		}
		settings, _ := m["settings"].(map[string]any)
		stream, _ := m["streamSettings"].(map[string]any)
		baseTag := stringField(m, "tag")

		switch protocol {
		case "vless", "vmess":
			vnext, _ := settings["vnext"].([]any)
			for _, rawNode := range vnext {
				node, ok := rawNode.(map[string]any)
				if !ok {
					continue
				}
				server := stringField(node, "address")
				port, err := parseFlexInt(node["port"])
				users, _ := node["users"].([]any)
				if err != nil || server == "" || port < 1 || port > 65535 || len(users) == 0 {
					continue
				}
				user, ok := users[0].(map[string]any)
				if !ok {
					continue
				}
				uuid := stringField(user, "id")
				if uuid == "" {
					continue
				}
				name := baseTag
				if name == "" {
					name = fmt.Sprintf("%s:%d", server, port)
				}
				p := map[string]any{
					"name":   name,
					"type":   protocol,
					"server": server,
					"port":   port,
					"uuid":   uuid,
					"udp":    true,
				}
				if protocol == "vless" {
					if flow := stringField(user, "flow"); flow != "" {
						p["flow"] = flow
					}
					if enc := stringField(user, "encryption"); enc != "" && enc != "none" {
						p["encryption"] = enc
					}
				} else {
					aid, err := parseFlexInt(user["alterId"])
					if err != nil {
						aid = 0
					}
					p["alterId"] = aid
					p["cipher"] = normalizeVMessCipher(stringField(user, "security"))
				}
				applyXrayStreamSettings(p, stream)
				proxies = append(proxies, p)
			}
		case "shadowsocks", "trojan", "socks", "http":
			servers, _ := settings["servers"].([]any)
			for _, rawSrv := range servers {
				srv, ok := rawSrv.(map[string]any)
				if !ok {
					continue
				}
				server := stringField(srv, "address")
				port, err := parseFlexInt(srv["port"])
				if err != nil || server == "" || port < 1 || port > 65535 {
					continue
				}
				name := baseTag
				if name == "" {
					name = fmt.Sprintf("%s:%d", server, port)
				}
				switch protocol {
				case "shadowsocks":
					method := stringField(srv, "method")
					pass := stringField(srv, "password")
					if method == "" || pass == "" {
						continue
					}
					proxies = append(proxies, map[string]any{
						"name":     name,
						"type":     "ss",
						"server":   server,
						"port":     port,
						"cipher":   method,
						"password": pass,
						"udp":      true,
					})
				case "trojan":
					pass := stringField(srv, "password")
					if pass == "" {
						continue
					}
					p := map[string]any{
						"name":     name,
						"type":     "trojan",
						"server":   server,
						"port":     port,
						"password": pass,
						"udp":      true,
					}
					applyXrayStreamSettings(p, stream)
					proxies = append(proxies, p)
				case "socks", "http":
					typ := protocol
					if typ == "socks" {
						typ = "socks5"
					}
					p := map[string]any{
						"name":   name,
						"type":   typ,
						"server": server,
						"port":   port,
					}
					if typ == "socks5" {
						p["udp"] = true
					}
					if users, ok := srv["users"].([]any); ok && len(users) > 0 {
						if u, ok := users[0].(map[string]any); ok {
							if user := stringField(u, "user"); user != "" {
								p["username"] = user
								if pass := stringField(u, "pass"); pass != "" {
									p["password"] = pass
								}
							}
						}
					}
					if typ == "http" {
						applyXrayStreamSettings(p, stream)
					}
					proxies = append(proxies, p)
				}
			}
		}
	}
	return proxies
}

func applyXrayStreamSettings(p, stream map[string]any) {
	if stream == nil {
		return
	}
	isTrojan := stringField(p, "type") == "trojan"
	sniKey := "servername"
	if isTrojan || stringField(p, "type") == "http" {
		sniKey = "sni"
	}

	security := strings.ToLower(stringField(stream, "security"))
	switch security {
	case "tls":
		p["tls"] = true
		if tlsSet, ok := stream["tlsSettings"].(map[string]any); ok {
			if sni := stringField(tlsSet, "serverName"); sni != "" {
				p[sniKey] = sni
			}
			if fp := stringField(tlsSet, "fingerprint"); fp != "" {
				p["client-fingerprint"] = fp
			}
			if alpn := anyStringSlice(tlsSet["alpn"]); len(alpn) > 0 {
				p["alpn"] = alpn
			}
			if insecure, ok := tlsSet["allowInsecure"].(bool); ok && insecure {
				p["skip-cert-verify"] = true
			}
		}
	case "reality":
		p["tls"] = true
		if rSet, ok := stream["realitySettings"].(map[string]any); ok {
			if sni := stringField(rSet, "serverName"); sni != "" {
				p[sniKey] = sni
			}
			if fp := stringField(rSet, "fingerprint"); fp != "" {
				p["client-fingerprint"] = fp
			}
			reality := make(map[string]any)
			if pbk := stringField(rSet, "publicKey"); pbk != "" {
				reality["public-key"] = pbk
			}
			if sid := stringField(rSet, "shortId"); sid != "" {
				reality["short-id"] = sid
			}
			if spx := stringField(rSet, "spiderX"); spx != "" {
				reality["spider-x"] = spx
			}
			if len(reality) > 0 {
				p["reality-opts"] = reality
			}
		}
	}

	switch strings.ToLower(stringField(stream, "network")) {
	case "ws":
		p["network"] = "ws"
		if ws, ok := stream["wsSettings"].(map[string]any); ok {
			opts := make(map[string]any)
			if path := stringField(ws, "path"); path != "" {
				opts["path"] = path
			}
			if headers, ok := ws["headers"].(map[string]any); ok {
				if host := headerStringCI(headers, "host"); host != "" {
					opts["headers"] = map[string]any{"Host": host}
				}
			}
			if len(opts) > 0 {
				p["ws-opts"] = opts
			}
		}
	case "grpc":
		p["network"] = "grpc"
		if grpc, ok := stream["grpcSettings"].(map[string]any); ok {
			if svc := stringField(grpc, "serviceName"); svc != "" {
				p["grpc-opts"] = map[string]any{"grpc-service-name": svc}
			}
		}
	case "h2", "http":
		p["network"] = "h2"
		if h2, ok := stream["httpSettings"].(map[string]any); ok {
			opts := make(map[string]any)
			if path := stringField(h2, "path"); path != "" {
				opts["path"] = path
			}
			if hosts := anyStringSlice(h2["host"]); len(hosts) > 0 {
				opts["host"] = hosts
			} else if host := stringField(h2, "host"); host != "" {
				opts["host"] = splitComma(host)
			}
			if len(opts) > 0 {
				p["h2-opts"] = opts
			}
		}
	case "xhttp":
		p["network"] = "xhttp"
		if xh, ok := stream["xhttpSettings"].(map[string]any); ok {
			opts := make(map[string]any)
			if path := stringField(xh, "path"); path != "" {
				opts["path"] = path
			}
			if host := stringField(xh, "host"); host != "" {
				opts["host"] = host
			}
			if mode := stringField(xh, "mode"); mode != "" {
				opts["mode"] = mode
			}
			if len(opts) > 0 {
				p["xhttp-opts"] = opts
			}
		}
	case "tcp":
		tcp, _ := stream["tcpSettings"].(map[string]any)
		header, _ := tcp["header"].(map[string]any)
		if strings.EqualFold(stringField(header, "type"), "http") {
			p["network"] = "http"
			opts := make(map[string]any)
			if req, ok := header["request"].(map[string]any); ok {
				if paths := anyStringSlice(req["path"]); len(paths) > 0 {
					opts["path"] = paths
				} else if path := stringField(req, "path"); path != "" {
					opts["path"] = splitComma(path)
				}
				if headers, ok := req["headers"].(map[string]any); ok {
					if hosts := headerStringSliceCI(headers, "host"); len(hosts) > 0 {
						opts["headers"] = map[string]any{"Host": hosts}
					}
				}
			}
			if len(opts) > 0 {
				p["http-opts"] = opts
			}
		}
	}
}

func anyStringSlice(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range list {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func headerStringCI(headers map[string]any, key string) string {
	for k, v := range headers {
		if strings.EqualFold(k, key) {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func headerStringSliceCI(headers map[string]any, key string) []string {
	for k, v := range headers {
		if strings.EqualFold(k, key) {
			if list := anyStringSlice(v); len(list) > 0 {
				return list
			}
			if s, ok := v.(string); ok {
				return splitComma(s)
			}
		}
	}
	return nil
}

func toAnySlice(items []map[string]any) []any {
	out := make([]any, len(items))
	for i, item := range items {
		out[i] = item
	}
	return out
}

func marshalProxiesYAML(proxies []any) ([]byte, error) {
	if proxies == nil {
		proxies = []any{}
	}
	out, err := yaml.Marshal(map[string]any{"proxies": proxies})
	if err != nil {
		return nil, fmt.Errorf("marshal proxies yaml: %w", err)
	}
	return out, nil
}

func decodeBase64Payload(data []byte) ([]byte, bool) {
	hasContent := false
	for _, b := range data {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		if !isBase64Byte(b) {
			return nil, false
		}
		hasContent = true
	}
	if !hasContent {
		return nil, false
	}
	var buf strings.Builder
	buf.Grow(len(data))
	for _, b := range data {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			buf.WriteByte(b)
		}
	}
	compact := buf.String()
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(compact)
		if err == nil && len(decoded) > 0 {
			return decoded, true
		}
	}
	return nil, false
}

func isBase64Byte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '+' || b == '/' || b == '=' || b == '-' || b == '_'
}

func parseShareURILines(text string) []map[string]any {
	var proxies []map[string]any
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := parseShareURI(line)
		if err != nil || p == nil {
			continue
		}
		proxies = append(proxies, p)
	}
	return proxies
}

func extractEmbeddedShareURIs(text string) []map[string]any {
	matches := embeddedShareURIRegex.FindAllString(text, -1)
	if len(matches) == 0 {
		return nil
	}
	var proxies []map[string]any
	for _, match := range matches {
		candidate := html.UnescapeString(match)
		if !strings.Contains(candidate, "#") {
			candidate = strings.TrimRight(candidate, ".,;")
		}
		p, err := parseShareURI(candidate)
		if err != nil || p == nil {
			continue
		}
		proxies = append(proxies, p)
	}
	return proxies
}

func splitFragment(raw string) (string, string) {
	mainPart, frag, hasFrag := strings.Cut(raw, "#")
	if !hasFrag {
		return raw, ""
	}
	if unescaped, err := url.PathUnescape(frag); err == nil {
		return mainPart, unescaped
	}
	return mainPart, frag
}

func parseShareURI(raw string) (map[string]any, error) {
	mainPart, frag := splitFragment(strings.TrimSpace(raw))
	scheme, _, ok := strings.Cut(mainPart, "://")
	if !ok {
		return nil, errors.New("missing URI scheme")
	}
	switch strings.ToLower(scheme) {
	case "vless":
		return parseVLESS(mainPart, frag)
	case "vmess":
		return parseVMess(mainPart, frag)
	case "ss":
		return parseShadowsocks(mainPart, frag)
	case "trojan":
		return parseTrojan(mainPart, frag)
	case "hysteria2", "hy2":
		return parseHysteria2(mainPart, frag)
	case "hysteria", "hy":
		return parseHysteria(mainPart, frag)
	case "tuic":
		return parseTUIC(mainPart, frag)
	case "anytls":
		return parseAnyTLS(mainPart, frag)
	case "wireguard", "wg":
		return parseWireGuard(mainPart, frag)
	case "socks5", "socks5h", "socks":
		return parseSOCKS5(mainPart, frag)
	case "http", "https":
		return parseHTTP(mainPart, frag, strings.EqualFold(scheme, "https"))
	default:
		return nil, fmt.Errorf("unsupported scheme %q", scheme)
	}
}

func parseVLESS(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" {
		return nil, errors.New("missing vless uuid")
	}
	q := u.Query()
	p := map[string]any{
		"name":   uriName(frag, server, port),
		"type":   "vless",
		"server": server,
		"port":   port,
		"uuid":   uuid,
		"udp":    true,
	}
	if flow := q.Get("flow"); flow != "" {
		p["flow"] = flow
	}
	if enc := q.Get("encryption"); enc != "" && enc != "none" {
		p["encryption"] = enc
	}
	security := strings.ToLower(q.Get("security"))
	pbk := q.Get("pbk")
	isReality := security == "reality" || pbk != ""
	if security == "tls" || isReality {
		p["tls"] = true
		applyTLSParams(p, q, "sni", "allowInsecure")
		if isReality {
			reality := make(map[string]any)
			if pbk != "" {
				reality["public-key"] = pbk
			}
			if sid := q.Get("sid"); sid != "" {
				reality["short-id"] = sid
			}
			if spx := q.Get("spx"); spx != "" {
				reality["spider-x"] = spx
			}
			if len(reality) > 0 {
				p["reality-opts"] = reality
			}
		}
	}
	applyTransportParams(p, q)
	return p, nil
}

func parseVMess(mainPart, frag string) (map[string]any, error) {
	encoded := mainPart[len("vmess://"):]
	if strings.Contains(encoded, "@") {
		return parseVMessURL(mainPart, frag)
	}
	decoded, ok := decodeBase64Payload([]byte(encoded))
	if !ok {
		return nil, errors.New("invalid vmess base64 payload")
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(decoded))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse vmess json: %w", err)
	}
	server := stringField(m, "add")
	uuid := stringField(m, "id")
	port, err := parseFlexInt(m["port"])
	if err != nil || server == "" || uuid == "" || port < 1 || port > 65535 {
		return nil, errors.New("invalid vmess endpoint fields")
	}
	aid, err := parseFlexInt(m["aid"])
	if err != nil {
		aid = 0
	}
	name := stringField(m, "ps")
	if name == "" {
		name = uriName(frag, server, port)
	}
	p := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  server,
		"port":    port,
		"uuid":    uuid,
		"alterId": aid,
		"cipher":  normalizeVMessCipher(stringField(m, "scy")),
		"udp":     true,
	}
	if strings.EqualFold(stringField(m, "tls"), "tls") {
		p["tls"] = true
		if sni := stringField(m, "sni"); sni != "" {
			p["servername"] = sni
		} else if host := stringField(m, "host"); host != "" {
			p["servername"] = host
		}
		if fp := stringField(m, "fp"); fp != "" {
			p["client-fingerprint"] = fp
		}
		if alpn := splitComma(stringField(m, "alpn")); len(alpn) > 0 {
			p["alpn"] = alpn
		}
	}
	netType := strings.ToLower(stringField(m, "net"))
	host := stringField(m, "host")
	path := stringField(m, "path")
	switch netType {
	case "ws":
		p["network"] = "ws"
		wsOpts := make(map[string]any)
		if path != "" {
			wsOpts["path"] = path
		}
		if host != "" {
			wsOpts["headers"] = map[string]any{"Host": host}
		}
		if len(wsOpts) > 0 {
			p["ws-opts"] = wsOpts
		}
	case "grpc":
		p["network"] = "grpc"
		if path != "" {
			p["grpc-opts"] = map[string]any{"grpc-service-name": path}
		}
	case "h2", "http":
		p["network"] = "h2"
		h2Opts := make(map[string]any)
		if path != "" {
			h2Opts["path"] = path
		}
		if host != "" {
			h2Opts["host"] = splitComma(host)
		}
		if len(h2Opts) > 0 {
			p["h2-opts"] = h2Opts
		}
	}
	return p, nil
}

func parseVMessURL(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" {
		return nil, errors.New("missing vmess uuid")
	}
	q := u.Query()
	aidStr := q.Get("aid")
	if aidStr == "" {
		aidStr = q.Get("alterId")
	}
	aid, err := parseFlexInt(aidStr)
	if err != nil {
		aid = 0
	}
	cipher := q.Get("scy")
	if cipher == "" {
		cipher = q.Get("encryption")
	}
	if cipher == "" {
		cipher = q.Get("cipher")
	}
	p := map[string]any{
		"name":    uriName(frag, server, port),
		"type":    "vmess",
		"server":  server,
		"port":    port,
		"uuid":    uuid,
		"alterId": aid,
		"cipher":  normalizeVMessCipher(cipher),
		"udp":     true,
	}
	tlsVal := strings.ToLower(q.Get("tls"))
	security := strings.ToLower(q.Get("security"))
	if security == "tls" || tlsVal == "tls" || parseBoolParam(tlsVal) {
		p["tls"] = true
		applyTLSParams(p, q, "sni", "allowInsecure")
		if _, hasSNI := p["servername"]; !hasSNI {
			if host := q.Get("host"); host != "" {
				p["servername"] = host
			}
		}
	}
	applyTransportParams(p, q)
	return p, nil
}

func normalizeVMessCipher(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "auto"
	}
}

func parseShadowsocks(mainPart, frag string) (map[string]any, error) {
	rest := mainPart[len("ss://"):]
	var u *url.URL
	var cipher, password, server string
	var port int
	var err error
	if strings.Contains(rest, "@") {
		u, server, port, err = parseURIHostPort("ss://" + rest)
		if err != nil {
			return nil, err
		}
		creds := userinfoRaw(u)
		if method, pass, ok := strings.Cut(creds, ":"); ok {
			cipher, password = method, pass
		} else if decoded, ok := decodeBase64Payload([]byte(creds)); ok {
			if method, pass, ok := strings.Cut(string(decoded), ":"); ok {
				cipher, password = method, pass
			}
		}
	} else {
		hostPart, queryPart, hasQuery := strings.Cut(rest, "?")
		decoded, ok := decodeBase64Payload([]byte(hostPart))
		if !ok {
			return nil, errors.New("invalid legacy ss payload")
		}
		synth := "ss://" + string(decoded)
		if hasQuery {
			synth += "?" + queryPart
		}
		u, server, port, err = parseURIHostPort(synth)
		if err != nil {
			return nil, err
		}
		cipher, password, _ = strings.Cut(userinfoRaw(u), ":")
	}

	if cipher == "" || password == "" {
		return nil, errors.New("missing ss cipher or password")
	}
	p := map[string]any{
		"name":     uriName(frag, server, port),
		"type":     "ss",
		"server":   server,
		"port":     port,
		"cipher":   cipher,
		"password": password,
		"udp":      true,
	}
	if pluginStr := u.Query().Get("plugin"); pluginStr != "" {
		applySSPlugin(p, pluginStr)
	}
	return p, nil
}

func applySSPlugin(p map[string]any, raw string) {
	parts := strings.Split(raw, ";")
	plugin := strings.TrimSpace(parts[0])
	opts := make(map[string]any)
	for _, kv := range parts[1:] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "obfs":
			opts["mode"] = v
		case "obfs-host":
			opts["host"] = v
		case "mode", "host", "path":
			opts[k] = v
		case "tls":
			opts["tls"] = parseBoolParam(v)
		}
	}
	switch plugin {
	case "obfs-local", "simple-obfs":
		p["plugin"] = "obfs"
		if len(opts) > 0 {
			p["plugin-opts"] = opts
		}
	case "v2ray-plugin":
		p["plugin"] = "v2ray-plugin"
		if len(opts) > 0 {
			p["plugin-opts"] = opts
		}
	}
}

func parseTrojan(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	password := userinfoRaw(u)
	if password == "" {
		return nil, errors.New("missing trojan password")
	}
	q := u.Query()
	p := map[string]any{
		"name":     uriName(frag, server, port),
		"type":     "trojan",
		"server":   server,
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		p["client-fingerprint"] = fp
	}
	if alpn := splitComma(q.Get("alpn")); len(alpn) > 0 {
		p["alpn"] = alpn
	}
	if parseBoolParam(q.Get("allowInsecure")) || parseBoolParam(q.Get("insecure")) {
		p["skip-cert-verify"] = true
	}
	applyTransportParams(p, q)
	return p, nil
}

func parseHysteria2(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	p := map[string]any{
		"name":     uriName(frag, server, port),
		"type":     "hysteria2",
		"server":   server,
		"port":     port,
		"password": userinfoRaw(u),
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if alpn := splitComma(q.Get("alpn")); len(alpn) > 0 {
		p["alpn"] = alpn
	}
	if parseBoolParam(q.Get("insecure")) || parseBoolParam(q.Get("allowInsecure")) {
		p["skip-cert-verify"] = true
	}
	if pin := strings.TrimSpace(q.Get("pinSHA256")); pin != "" {
		p["fingerprint"] = pin
	}
	ports := q.Get("ports")
	if ports == "" {
		ports = q.Get("mport")
	}
	if ports != "" {
		p["ports"] = ports
	}
	if obfs := q.Get("obfs"); obfs != "" {
		p["obfs"] = obfs
		if obfsPass := q.Get("obfs-password"); obfsPass != "" {
			p["obfs-password"] = obfsPass
		}
	}
	if up := q.Get("up"); up != "" {
		p["up"] = up
	}
	if down := q.Get("down"); down != "" {
		p["down"] = down
	}
	return p, nil
}

func parseHysteria(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	protocol := strings.ToLower(q.Get("protocol"))
	switch protocol {
	case "udp", "wechat-video", "faketcp":
	default:
		protocol = "udp"
	}
	up := q.Get("upmbps")
	if up == "" {
		up = q.Get("up")
	}
	down := q.Get("downmbps")
	if down == "" {
		down = q.Get("down")
	}
	p := map[string]any{
		"name":     uriName(frag, server, port),
		"type":     "hysteria",
		"server":   server,
		"port":     port,
		"protocol": protocol,
		"up":       normalizeMbps(up, "100 Mbps"),
		"down":     normalizeMbps(down, "100 Mbps"),
	}
	auth := q.Get("auth")
	if auth == "" {
		auth = userinfoRaw(u)
	}
	if auth != "" {
		p["auth-str"] = auth
	}
	obfs := q.Get("obfsParam")
	if obfs == "" {
		if o := q.Get("obfs"); o != "" && !strings.EqualFold(o, "none") {
			obfs = o
		}
	}
	if obfs != "" {
		p["obfs"] = obfs
	}
	sni := q.Get("peer")
	if sni == "" {
		sni = q.Get("sni")
	}
	if sni != "" {
		p["sni"] = sni
	}
	if alpn := splitComma(q.Get("alpn")); len(alpn) > 0 {
		p["alpn"] = alpn
	}
	if parseBoolParam(q.Get("insecure")) || parseBoolParam(q.Get("allowInsecure")) {
		p["skip-cert-verify"] = true
	}
	return p, nil
}

func normalizeMbps(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	allDigits := true
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return trimmed + " Mbps"
	}
	return trimmed
}

func parseTUIC(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	uuid := ""
	password := ""
	if u.User != nil {
		uuid = u.User.Username()
		password, _ = u.User.Password()
	}
	if uuid == "" {
		return nil, errors.New("missing tuic uuid")
	}
	q := u.Query()
	p := map[string]any{
		"name":     uriName(frag, server, port),
		"type":     "tuic",
		"server":   server,
		"port":     port,
		"uuid":     uuid,
		"password": password,
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if alpn := splitComma(q.Get("alpn")); len(alpn) > 0 {
		p["alpn"] = alpn
	}
	if parseBoolParam(q.Get("allow_insecure")) || parseBoolParam(q.Get("insecure")) {
		p["skip-cert-verify"] = true
	}
	switch cc := strings.ToLower(strings.TrimSpace(q.Get("congestion_control"))); cc {
	case "cubic", "new_reno", "bbr":
		p["congestion-controller"] = cc
	}
	switch mode := strings.ToLower(strings.TrimSpace(q.Get("udp_relay_mode"))); mode {
	case "native", "quic":
		p["udp-relay-mode"] = mode
	}
	if parseBoolParam(q.Get("reduce_rtt")) {
		p["reduce-rtt"] = true
	}
	if parseBoolParam(q.Get("disable_sni")) {
		p["disable-sni"] = true
	}
	return p, nil
}

func parseAnyTLS(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	password := userinfoRaw(u)
	if password == "" {
		return nil, errors.New("missing anytls password")
	}
	q := u.Query()
	p := map[string]any{
		"name":     uriName(frag, server, port),
		"type":     "anytls",
		"server":   server,
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		p["client-fingerprint"] = fp
	}
	if alpn := splitComma(q.Get("alpn")); len(alpn) > 0 {
		p["alpn"] = alpn
	}
	if parseBoolParam(q.Get("insecure")) || parseBoolParam(q.Get("allowInsecure")) {
		p["skip-cert-verify"] = true
	}
	return p, nil
}

func parseWireGuard(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	privateKey := userinfoRaw(u)
	if privateKey == "" {
		return nil, errors.New("missing wireguard private key")
	}
	q := u.Query()
	publicKey := strings.ReplaceAll(firstQuery(q, "publickey", "public-key", "peer_public_key"), " ", "+")
	if publicKey == "" {
		return nil, errors.New("missing wireguard public key")
	}
	var ip, ipv6 string
	for _, addr := range splitComma(firstQuery(q, "address", "ip")) {
		if strings.Contains(addr, ":") {
			if ipv6 == "" {
				ipv6 = addr
			}
		} else if ip == "" {
			ip = addr
		}
	}
	if ip == "" && ipv6 == "" {
		return nil, errors.New("missing wireguard interface address")
	}
	p := map[string]any{
		"name":        uriName(frag, server, port),
		"type":        "wireguard",
		"server":      server,
		"port":        port,
		"private-key": privateKey,
		"public-key":  publicKey,
		"udp":         true,
	}
	if ip != "" {
		p["ip"] = ip
	}
	if ipv6 != "" {
		p["ipv6"] = ipv6
	}
	if psk := strings.ReplaceAll(firstQuery(q, "presharedkey", "pre-shared-key", "psk"), " ", "+"); psk != "" {
		p["pre-shared-key"] = psk
	}
	if mtuStr := q.Get("mtu"); mtuStr != "" {
		if mtu, err := strconv.Atoi(strings.TrimSpace(mtuStr)); err == nil && mtu > 0 {
			p["mtu"] = mtu
		}
	}
	if reserved := strings.TrimSpace(q.Get("reserved")); reserved != "" {
		if nums, ok := parseIntCSV(reserved); ok {
			p["reserved"] = nums
		} else {
			p["reserved"] = reserved
		}
	}
	return p, nil
}

func firstQuery(q url.Values, keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(q.Get(key)); v != "" {
			return v
		}
	}
	return ""
}

func parseIntCSV(raw string) ([]int, bool) {
	parts := splitComma(raw)
	if len(parts) == 0 {
		return nil, false
	}
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func parseSOCKS5(mainPart, frag string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("unexpected path in socks proxy URI")
	}
	p := map[string]any{
		"name":   uriName(frag, server, port),
		"type":   "socks5",
		"server": server,
		"port":   port,
		"udp":    true,
	}
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			p["username"] = user
			if pass, ok := u.User.Password(); ok {
				p["password"] = pass
			}
		}
	}
	return p, nil
}

func parseHTTP(mainPart, frag string, tls bool) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(mainPart)
	if err != nil {
		return nil, err
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("unexpected path in http proxy URI")
	}
	p := map[string]any{
		"name":   uriName(frag, server, port),
		"type":   "http",
		"server": server,
		"port":   port,
	}
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			p["username"] = user
			if pass, ok := u.User.Password(); ok {
				p["password"] = pass
			}
		}
	}
	if tls {
		p["tls"] = true
		q := u.Query()
		if sni := q.Get("sni"); sni != "" {
			p["sni"] = sni
		}
		if parseBoolParam(q.Get("insecure")) || parseBoolParam(q.Get("allowInsecure")) {
			p["skip-cert-verify"] = true
		}
	}
	return p, nil
}

func applyTLSParams(p map[string]any, q url.Values, sniKey, insecureKey string) {
	if sni := q.Get(sniKey); sni != "" {
		p["servername"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		p["client-fingerprint"] = fp
	}
	if alpn := splitComma(q.Get("alpn")); len(alpn) > 0 {
		p["alpn"] = alpn
	}
	if parseBoolParam(q.Get(insecureKey)) || parseBoolParam(q.Get("insecure")) {
		p["skip-cert-verify"] = true
	}
}

func applyTransportParams(p map[string]any, q url.Values) {
	netType := strings.ToLower(q.Get("type"))
	if netType == "" {
		netType = strings.ToLower(q.Get("net"))
	}
	path := q.Get("path")
	host := q.Get("host")
	switch netType {
	case "", "tcp":
		if strings.EqualFold(q.Get("headerType"), "http") {
			p["network"] = "http"
			httpOpts := make(map[string]any)
			if path != "" {
				httpOpts["path"] = splitComma(path)
			}
			if host != "" {
				httpOpts["headers"] = map[string]any{"Host": splitComma(host)}
			}
			if len(httpOpts) > 0 {
				p["http-opts"] = httpOpts
			}
		}
	case "ws":
		p["network"] = "ws"
		wsOpts := make(map[string]any)
		if path != "" {
			wsOpts["path"] = path
		}
		if host != "" {
			wsOpts["headers"] = map[string]any{"Host": host}
		}
		if len(wsOpts) > 0 {
			p["ws-opts"] = wsOpts
		}
	case "grpc":
		p["network"] = "grpc"
		if svc := q.Get("serviceName"); svc != "" {
			p["grpc-opts"] = map[string]any{"grpc-service-name": svc}
		}
	case "h2", "http":
		p["network"] = "h2"
		h2Opts := make(map[string]any)
		if path != "" {
			h2Opts["path"] = path
		}
		if host != "" {
			h2Opts["host"] = splitComma(host)
		}
		if len(h2Opts) > 0 {
			p["h2-opts"] = h2Opts
		}
	case "xhttp":
		p["network"] = "xhttp"
		xhttpOpts := make(map[string]any)
		if path != "" {
			xhttpOpts["path"] = path
		}
		if host != "" {
			xhttpOpts["host"] = host
		}
		if mode := q.Get("mode"); mode != "" {
			xhttpOpts["mode"] = mode
		}
		if len(xhttpOpts) > 0 {
			p["xhttp-opts"] = xhttpOpts
		}
	}
}

func parseURIHostPort(mainPart string) (*url.URL, string, int, error) {
	u, err := url.Parse(mainPart)
	if err != nil {
		return nil, "", 0, err
	}
	server := u.Hostname()
	portStr := u.Port()
	if server == "" || portStr == "" {
		return nil, "", 0, errors.New("missing server or port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return u, server, port, nil
}

func uriName(frag, server string, port int) string {
	if frag != "" {
		return frag
	}
	return fmt.Sprintf("%s:%d", server, port)
}

func userinfoRaw(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	user := u.User.Username()
	if pass, ok := u.User.Password(); ok {
		return user + ":" + pass
	}
	return user
}

func splitComma(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseBoolParam(s string) bool {
	return s == "1" || strings.EqualFold(s, "true")
}

func parseFlexInt(v any) (int, error) {
	switch val := v.(type) {
	case nil:
		return 0, nil
	case json.Number:
		n, err := val.Int64()
		return int(n), err
	case float64:
		return int(val), nil
	case int:
		return val, nil
	case string:
		trimmed := strings.TrimSpace(val)
		if trimmed == "" {
			return 0, nil
		}
		return strconv.Atoi(trimmed)
	default:
		return 0, fmt.Errorf("unexpected numeric type %T", v)
	}
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}
