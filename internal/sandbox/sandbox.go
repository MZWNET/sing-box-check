// Package sandbox manages a temporary local sing-box process exposing per-candidate SOCKS5 auth users.
package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mzwing/sing-box-check/internal/singbox"
	"github.com/mzwing/sing-box-check/internal/state"
)

const (
	readyTimeout     = 10 * time.Second
	shutdownTimeout  = 3 * time.Second
	maxStderrBytes   = 64 << 10
	sandboxInboundID = "probe-in"
)

// Entry describes one outbound or endpoint routed through the sandbox.
type Entry struct {
	Kind    string
	Tag     string
	RawJSON json.RawMessage
}

// Options configures a temporary sing-box sandbox instance.
type Options struct {
	SingBoxBin      string
	Entries         []Entry
	DetourOutbounds []json.RawMessage
}

// Sandbox owns a running sing-box child process and its temporary config directory.
type Sandbox struct {
	cmd       *exec.Cmd
	dir       string
	addr      string
	password  string
	done      chan struct{}
	waitErr   error
	stderr    *singbox.LimitedBuffer
	closeOnce sync.Once
	closeErr  error
}

type sandboxConfig struct {
	Log       sandboxLog        `json:"log"`
	DNS       sandboxDNS        `json:"dns"`
	Inbounds  []sandboxInbound  `json:"inbounds"`
	Outbounds []json.RawMessage `json:"outbounds"`
	Endpoints []json.RawMessage `json:"endpoints,omitempty"`
	Route     sandboxRoute      `json:"route"`
}

type sandboxLog struct {
	Level string `json:"level"`
}

type sandboxDNS struct {
	Servers []sandboxDNSServer `json:"servers"`
}

type sandboxDNSServer struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
}

type sandboxInbound struct {
	Type       string        `json:"type"`
	Tag        string        `json:"tag"`
	Listen     string        `json:"listen"`
	ListenPort int           `json:"listen_port"`
	Users      []sandboxUser `json:"users"`
}

type sandboxUser struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type sandboxRoute struct {
	DefaultDomainResolver string      `json:"default_domain_resolver"`
	Rules                 []routeRule `json:"rules"`
}

type routeRule struct {
	AuthUser []string `json:"auth_user"`
	Action   string   `json:"action"`
	Outbound string   `json:"outbound"`
}

// Start writes a private temporary sing-box configuration, launches sing-box, and waits until it accepts TCP connections.
func Start(ctx context.Context, opts Options) (*Sandbox, error) {
	if len(opts.Entries) == 0 {
		return nil, errors.New("sandbox requires at least one entry")
	}
	bin := opts.SingBoxBin
	if bin == "" {
		bin = "sing-box"
	}

	port, err := freeLoopbackPort()
	if err != nil {
		return nil, fmt.Errorf("allocate sandbox port: %w", err)
	}
	password, err := randomHexPassword()
	if err != nil {
		return nil, fmt.Errorf("generate sandbox password: %w", err)
	}
	cfgBytes, err := buildConfig(opts, port, password)
	if err != nil {
		return nil, fmt.Errorf("build sandbox config: %w", err)
	}

	dir, err := os.MkdirTemp("", "sbc-sandbox-*")
	if err != nil {
		return nil, fmt.Errorf("create sandbox temp dir: %w", err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("write sandbox config: %w", err)
	}

	stderr := singbox.NewLimitedBuffer(maxStderrBytes)
	cmd := exec.Command(bin, "run", "--disable-color", "-c", cfgPath, "-D", dir)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("start %s: %w", bin, err)
	}

	s := &Sandbox{
		cmd:      cmd,
		dir:      dir,
		addr:     net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		password: password,
		done:     make(chan struct{}),
		stderr:   stderr,
	}
	go func() {
		s.waitErr = cmd.Wait()
		close(s.done)
	}()

	if err := s.waitReady(ctx, readyTimeout); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// Addr returns the local TCP address of the sandbox mixed inbound.
func (s *Sandbox) Addr() string {
	return s.addr
}

// DialerFor returns a SOCKS5 dialer authenticated as the user routed to candidate index.
func (s *Sandbox) DialerFor(index int) func(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyAddr := s.addr
	username := fmt.Sprintf("u%d", index)
	password := s.password
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialSOCKS5(ctx, proxyAddr, username, password, network, addr)
	}
}

// Close stops the sing-box process (SIGTERM, bounded wait, SIGKILL) and deletes its temp directory.
func (s *Sandbox) Close() error {
	s.closeOnce.Do(func() {
		if s.cmd != nil && s.cmd.Process != nil {
			select {
			case <-s.done:
			default:
				if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil {
					_ = s.cmd.Process.Kill()
				}
				timer := time.NewTimer(shutdownTimeout)
				select {
				case <-s.done:
					timer.Stop()
				case <-timer.C:
					_ = s.cmd.Process.Kill()
					<-s.done
				}
			}
		}
		if s.dir != "" {
			if err := os.RemoveAll(s.dir); err != nil {
				s.closeErr = fmt.Errorf("remove sandbox dir %s: %w", s.dir, err)
			}
		}
	})
	return s.closeErr
}

func (s *Sandbox) waitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.done:
			msg := strings.TrimSpace(s.stderr.String())
			if msg != "" {
				return fmt.Errorf("sing-box exited early: %v: %s", s.waitErr, msg)
			}
			return fmt.Errorf("sing-box exited early: %v", s.waitErr)
		default:
		}

		dialer := net.Dialer{Timeout: 100 * time.Millisecond}
		conn, err := dialer.DialContext(ctx, "tcp", s.addr)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			msg := strings.TrimSpace(s.stderr.String())
			if msg != "" {
				return fmt.Errorf("sing-box did not become ready within %v: %s", timeout, msg)
			}
			return fmt.Errorf("sing-box did not become ready within %v", timeout)
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-s.done:
			timer.Stop()
			msg := strings.TrimSpace(s.stderr.String())
			if msg != "" {
				return fmt.Errorf("sing-box exited early: %v: %s", s.waitErr, msg)
			}
			return fmt.Errorf("sing-box exited early: %v", s.waitErr)
		case <-timer.C:
		}
	}
}

func buildConfig(opts Options, port int, password string) ([]byte, error) {
	users := make([]sandboxUser, 0, len(opts.Entries))
	rules := make([]routeRule, 0, len(opts.Entries))
	outbounds := make([]json.RawMessage, 0, len(opts.Entries)+len(opts.DetourOutbounds)+1)
	var endpoints []json.RawMessage
	seenTags := make(map[string]bool, len(opts.Entries)+len(opts.DetourOutbounds))

	for i, entry := range opts.Entries {
		if entry.Tag == "" {
			return nil, fmt.Errorf("entry[%d] missing tag", i)
		}
		if seenTags[entry.Tag] {
			return nil, fmt.Errorf("duplicate entry tag %q", entry.Tag)
		}
		seenTags[entry.Tag] = true

		user := fmt.Sprintf("u%d", i)
		users = append(users, sandboxUser{Username: user, Password: password})
		rules = append(rules, routeRule{
			AuthUser: []string{user},
			Action:   "route",
			Outbound: entry.Tag,
		})

		if entry.Kind == state.KindEndpoint {
			endpoints = append(endpoints, entry.RawJSON)
		} else {
			outbounds = append(outbounds, prepareSandboxOutbound(entry.RawJSON))
		}
	}

	for _, raw := range opts.DetourOutbounds {
		tag := rawTag(raw)
		if tag == "" || seenTags[tag] {
			continue
		}
		seenTags[tag] = true
		outbounds = append(outbounds, prepareSandboxOutbound(raw))
	}
	if !seenTags["direct"] {
		outbounds = append(outbounds, json.RawMessage(`{"type":"direct","tag":"direct"}`))
	}

	cfg := sandboxConfig{
		Log: sandboxLog{Level: "error"},
		DNS: sandboxDNS{
			Servers: []sandboxDNSServer{{Type: "local", Tag: "local"}},
		},
		Inbounds: []sandboxInbound{{
			Type:       "mixed",
			Tag:        sandboxInboundID,
			Listen:     "127.0.0.1",
			ListenPort: port,
			Users:      users,
		}},
		Outbounds: outbounds,
		Endpoints: endpoints,
		Route: sandboxRoute{
			DefaultDomainResolver: "local",
			Rules:                 rules,
		},
	}
	return json.Marshal(cfg)
}

func prepareSandboxOutbound(raw json.RawMessage) json.RawMessage {
	if pinned, changed, err := singbox.PinLegacyVMessTCP(raw); err == nil && changed {
		return pinned
	}
	if capped, changed, err := singbox.CapNaiveStreamWindow(raw); err == nil && changed {
		return capped
	}
	return raw
}

func rawTag(raw json.RawMessage) string {
	var hdr struct {
		Tag string `json:"tag"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return ""
	}
	return hdr.Tag
}

func freeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = ln.Close()
	}()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("unexpected listener address type")
	}
	return tcpAddr.Port, nil
}

func randomHexPassword() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
