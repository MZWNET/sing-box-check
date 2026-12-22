package ingest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

func normalizeToClashYAML(payload []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(payload, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) == 0 {
		return nil, errors.New("empty subscription payload")
	}
	if hasClashProxies(trimmed) {
		return trimmed, nil
	}

	if decoded, ok := decodeBase64Payload(trimmed); ok {
		decoded = bytes.TrimSpace(bytes.TrimPrefix(decoded, []byte{0xef, 0xbb, 0xbf}))
		if hasClashProxies(decoded) {
			return decoded, nil
		}
		if proxies := parseShareURILines(string(decoded)); len(proxies) > 0 {
			return marshalProxiesYAML(proxies)
		}
	}

	if proxies := parseShareURILines(string(trimmed)); len(proxies) > 0 {
		return marshalProxiesYAML(proxies)
	}
	return nil, errors.New("no supported proxies found in subscription payload")
}

func hasClashProxies(data []byte) bool {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil || doc == nil {
		return false
	}
	raw, ok := doc["proxies"]
	if !ok {
		return false
	}
	_, isSlice := raw.([]any)
	return isSlice
}

func marshalProxiesYAML(proxies []map[string]any) ([]byte, error) {
	out, err := yaml.Marshal(map[string]any{"proxies": proxies})
	if err != nil {
		return nil, fmt.Errorf("marshal proxies yaml: %w", err)
	}
	return out, nil
}

func decodeBase64Payload(data []byte) ([]byte, bool) {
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
	if compact == "" {
		return nil, false
	}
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

func parseShareURI(raw string) (map[string]any, error) {
	scheme, _, ok := strings.Cut(raw, "://")
	if !ok {
		return nil, errors.New("missing URI scheme")
	}
	switch strings.ToLower(scheme) {
	case "vless":
		return parseVLESS(raw)
	case "vmess":
		return parseVMess(raw)
	case "ss":
		return parseShadowsocks(raw)
	case "trojan":
		return parseTrojan(raw)
	case "hysteria2", "hy2":
		return parseHysteria2(raw)
	case "tuic":
		return parseTUIC(raw)
	case "anytls":
		return parseAnyTLS(raw)
	case "socks5", "socks":
		return parseSOCKS5(raw)
	case "http", "https":
		return parseHTTP(raw, strings.EqualFold(scheme, "https"))
	default:
		return nil, fmt.Errorf("unsupported scheme %q", scheme)
	}
}

func parseVLESS(raw string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(raw)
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
		"name":   uriName(u, server, port),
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
	if security == "tls" || security == "reality" {
		p["tls"] = true
		applyTLSParams(p, q, "sni", "allowInsecure")
		if security == "reality" {
			reality := make(map[string]any)
			if pbk := q.Get("pbk"); pbk != "" {
				reality["public-key"] = pbk
			}
			if sid := q.Get("sid"); sid != "" {
				reality["short-id"] = sid
			}
			if len(reality) > 0 {
				p["reality-opts"] = reality
			}
		}
	}
	applyTransportParams(p, q)
	return p, nil
}

func parseVMess(raw string) (map[string]any, error) {
	encoded := raw[len("vmess://"):]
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
	cipher := stringField(m, "scy")
	if cipher == "" {
		cipher = "auto"
	}
	name := stringField(m, "ps")
	if name == "" {
		name = fmt.Sprintf("%s:%d", server, port)
	}
	p := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  server,
		"port":    port,
		"uuid":    uuid,
		"alterId": aid,
		"cipher":  cipher,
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

func parseShadowsocks(raw string) (map[string]any, error) {
	rest := raw[len("ss://"):]
	name := ""
	if mainPart, frag, hasFrag := strings.Cut(rest, "#"); hasFrag {
		rest = mainPart
		if unescaped, err := url.PathUnescape(frag); err == nil {
			name = unescaped
		} else {
			name = frag
		}
	}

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
	if name == "" {
		name = fmt.Sprintf("%s:%d", server, port)
	}
	p := map[string]any{
		"name":     name,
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

func parseTrojan(raw string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(raw)
	if err != nil {
		return nil, err
	}
	password := userinfoRaw(u)
	if password == "" {
		return nil, errors.New("missing trojan password")
	}
	q := u.Query()
	p := map[string]any{
		"name":     uriName(u, server, port),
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
	if parseBoolParam(q.Get("allowInsecure")) {
		p["skip-cert-verify"] = true
	}
	applyTransportParams(p, q)
	return p, nil
}

func parseHysteria2(raw string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(raw)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	p := map[string]any{
		"name":     uriName(u, server, port),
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
	if parseBoolParam(q.Get("insecure")) {
		p["skip-cert-verify"] = true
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

func parseTUIC(raw string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(raw)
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
		"name":     uriName(u, server, port),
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
	if cc := q.Get("congestion_control"); cc != "" {
		p["congestion-controller"] = cc
	}
	if mode := q.Get("udp_relay_mode"); mode != "" {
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

func parseAnyTLS(raw string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(raw)
	if err != nil {
		return nil, err
	}
	password := userinfoRaw(u)
	if password == "" {
		return nil, errors.New("missing anytls password")
	}
	q := u.Query()
	p := map[string]any{
		"name":     uriName(u, server, port),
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

func parseSOCKS5(raw string) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(raw)
	if err != nil {
		return nil, err
	}
	p := map[string]any{
		"name":   uriName(u, server, port),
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

func parseHTTP(raw string, tls bool) (map[string]any, error) {
	u, server, port, err := parseURIHostPort(raw)
	if err != nil {
		return nil, err
	}
	p := map[string]any{
		"name":   uriName(u, server, port),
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
		if parseBoolParam(q.Get("insecure")) {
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
	path := q.Get("path")
	host := q.Get("host")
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

func parseURIHostPort(raw string) (*url.URL, string, int, error) {
	u, err := url.Parse(raw)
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

func uriName(u *url.URL, server string, port int) string {
	if u.Fragment != "" {
		return u.Fragment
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
