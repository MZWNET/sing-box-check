package sandbox

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mzwing/sing-box-check/internal/singbox"
	"github.com/mzwing/sing-box-check/internal/state"
)

func TestBuildConfig(t *testing.T) {
	naiveDefaultRaw := json.RawMessage(`{"tag":"naive-default","type":"naive","server":"3.3.3.3","server_port":443}`)
	origNaiveDefault := string(naiveDefaultRaw)
	raw, err := buildConfig(Options{
		Entries: []Entry{
			{
				Kind:    state.KindOutbound,
				Tag:     "legacy-vmess",
				RawJSON: json.RawMessage(`{"tag":"legacy-vmess","type":"vmess","server":"1.1.1.1","server_port":443,"alter_id":16}`),
			},
			{
				Kind:    state.KindOutbound,
				Tag:     "naive-default",
				RawJSON: naiveDefaultRaw,
			},
			{
				Kind:    state.KindOutbound,
				Tag:     "naive-null",
				RawJSON: json.RawMessage(`{"tag":"naive-null","type":"NAIVE","server":"4.4.4.4","server_port":443,"stream_receive_window":null}`),
			},
			{
				Kind:    state.KindOutbound,
				Tag:     "naive-explicit",
				RawJSON: json.RawMessage(`{"tag":"naive-explicit","type":"naive","server":"5.5.5.5","server_port":443,"stream_receive_window":1048576}`),
			},
			{
				Kind:    state.KindEndpoint,
				Tag:     "wg-1",
				RawJSON: json.RawMessage(`{"tag":"wg-1","type":"wireguard"}`),
			},
		},
		DetourOutbounds: []json.RawMessage{
			json.RawMessage(`{"tag":"stls-1","type":"shadowtls"}`),
			json.RawMessage(`{"tag":"legacy-detour","type":"vmess","server":"2.2.2.2","server_port":443,"alter_id":8}`),
			json.RawMessage(`{"tag":"naive-detour","type":"naive","server":"6.6.6.6","server_port":443}`),
		},
	}, 12345, "secretpw")
	if err != nil {
		t.Fatalf("buildConfig() error: %v", err)
	}

	var doc struct {
		Log       sandboxLog       `json:"log"`
		DNS       sandboxDNS       `json:"dns"`
		Inbounds  []sandboxInbound `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Endpoints []map[string]any `json:"endpoints"`
		Route     sandboxRoute     `json:"route"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if doc.Log.Level != "error" {
		t.Errorf("log.level = %q, want error", doc.Log.Level)
	}
	if len(doc.DNS.Servers) != 1 || doc.DNS.Servers[0].Tag != "local" {
		t.Errorf("unexpected dns servers: %+v", doc.DNS.Servers)
	}
	if len(doc.Inbounds) != 1 || doc.Inbounds[0].Listen != "127.0.0.1" || doc.Inbounds[0].ListenPort != 12345 || len(doc.Inbounds[0].Users) != 5 {
		t.Errorf("unexpected inbounds: %+v", doc.Inbounds)
	}
	if doc.Route.DefaultDomainResolver != "local" || len(doc.Route.Rules) != 5 {
		t.Errorf("unexpected route: %+v", doc.Route)
	}
	if len(doc.Endpoints) != 1 || doc.Endpoints[0]["tag"] != "wg-1" {
		t.Errorf("unexpected endpoints: %+v", doc.Endpoints)
	}
	if len(doc.Outbounds) != 8 {
		t.Fatalf("got %d outbounds, want 8 (vmess, 3 naive, 3 detours, direct)", len(doc.Outbounds))
	}
	if doc.Outbounds[0]["network"] != "tcp" {
		t.Errorf("legacy vmess network = %v, want tcp", doc.Outbounds[0]["network"])
	}
	wantDefaultWindow := float64(singbox.DefaultNaiveStreamReceiveWindow)
	if doc.Outbounds[1]["tag"] != "naive-default" || doc.Outbounds[1]["stream_receive_window"] != wantDefaultWindow {
		t.Errorf("naive-default stream_receive_window = %v, want %v", doc.Outbounds[1]["stream_receive_window"], wantDefaultWindow)
	}
	if doc.Outbounds[2]["tag"] != "naive-null" || doc.Outbounds[2]["stream_receive_window"] != wantDefaultWindow {
		t.Errorf("naive-null stream_receive_window = %v, want %v", doc.Outbounds[2]["stream_receive_window"], wantDefaultWindow)
	}
	if doc.Outbounds[3]["tag"] != "naive-explicit" || doc.Outbounds[3]["stream_receive_window"] != float64(1048576) {
		t.Errorf("naive-explicit stream_receive_window = %v, want 1048576", doc.Outbounds[3]["stream_receive_window"])
	}
	if doc.Outbounds[4]["tag"] != "stls-1" || doc.Outbounds[5]["tag"] != "legacy-detour" || doc.Outbounds[5]["network"] != "tcp" || doc.Outbounds[6]["tag"] != "naive-detour" || doc.Outbounds[6]["stream_receive_window"] != wantDefaultWindow || doc.Outbounds[7]["tag"] != "direct" {
		t.Errorf("unexpected auxiliary outbounds: %+v", doc.Outbounds[4:])
	}
	if string(naiveDefaultRaw) != origNaiveDefault {
		t.Errorf("caller naive RawJSON was mutated: got %s, want %s", naiveDefaultRaw, origNaiveDefault)
	}
}

func TestDialSOCKS5(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		wantATYP byte
		wantUser string
		wantPass string
		authOK   bool
		replyOK  bool
		wantErr  bool
	}{
		{
			name:     "ipv4 ok",
			target:   "198.51.100.1:443",
			wantATYP: 0x01,
			wantUser: "u0",
			wantPass: "pw",
			authOK:   true,
			replyOK:  true,
		},
		{
			name:     "ipv6 ok",
			target:   "[2001:db8::1]:443",
			wantATYP: 0x04,
			wantUser: "u1",
			wantPass: "pw",
			authOK:   true,
			replyOK:  true,
		},
		{
			name:     "domain ok",
			target:   "example.com:80",
			wantATYP: 0x03,
			wantUser: "u2",
			wantPass: "pw",
			authOK:   true,
			replyOK:  true,
		},
		{
			name:     "auth rejected",
			target:   "example.com:443",
			wantATYP: 0x03,
			wantUser: "u3",
			wantPass: "wrong",
			authOK:   false,
			replyOK:  true,
			wantErr:  true,
		},
		{
			name:     "connect rejected",
			target:   "example.com:443",
			wantATYP: 0x03,
			wantUser: "u4",
			wantPass: "pw",
			authOK:   true,
			replyOK:  false,
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() {
				_ = ln.Close()
			}()

			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() {
					_ = conn.Close()
				}()

				var greet [3]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x02})

				var authHdr [2]byte
				if _, err := io.ReadFull(conn, authHdr[:]); err != nil {
					return
				}
				u := make([]byte, authHdr[1])
				_, _ = io.ReadFull(conn, u)
				var pLen [1]byte
				_, _ = io.ReadFull(conn, pLen[:])
				p := make([]byte, pLen[0])
				_, _ = io.ReadFull(conn, p)
				if !tc.authOK || string(u) != tc.wantUser || string(p) != tc.wantPass {
					_, _ = conn.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = conn.Write([]byte{0x01, 0x00})

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					return
				}
				if reqHdr[3] != tc.wantATYP {
					_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				var tailLen int
				switch reqHdr[3] {
				case 0x01:
					tailLen = 4 + 2
				case 0x04:
					tailLen = 16 + 2
				case 0x03:
					var dLen [1]byte
					_, _ = io.ReadFull(conn, dLen[:])
					tailLen = int(dLen[0]) + 2
				}
				_, _ = io.CopyN(io.Discard, conn, int64(tailLen))
				if !tc.replyOK {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				_, _ = conn.Write([]byte("ok"))
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := dialSOCKS5(ctx, ln.Addr().String(), tc.wantUser, tc.wantPass, "tcp", tc.target)
			if (err != nil) != tc.wantErr {
				t.Fatalf("dialSOCKS5() err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil {
				var buf [2]byte
				if _, err := io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "ok" {
					t.Errorf("read tunnel payload = %q, %v; want ok", string(buf[:]), err)
				}
				_ = conn.Close()
			}
			<-done
		})
	}
}

func TestDialSOCKS5ContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() {
		_ = ln.Close()
	}()

	accepted := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		close(accepted)
		defer func() {
			_ = conn.Close()
		}()
		_, _ = io.Copy(io.Discard, conn)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-accepted
		cancel()
	}()
	start := time.Now()
	_, err = dialSOCKS5(ctx, ln.Addr().String(), "u0", "pw", "tcp", "example.com:443")
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("cancellation took too long: %v", time.Since(start))
	}
	<-done
}

func TestStartAbortsOnEarlyExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test skipped on windows")
	}
	script := filepath.Join(t.TempDir(), "fake-sing-box.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'boom config error' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}
	_, err := Start(context.Background(), Options{
		SingBoxBin: script,
		Entries: []Entry{{
			Kind:    state.KindOutbound,
			Tag:     "n1",
			RawJSON: json.RawMessage(`{"tag":"n1","type":"direct"}`),
		}},
	})
	if err == nil {
		t.Fatal("expected early exit error")
	}
	if !strings.Contains(err.Error(), "boom config error") {
		t.Errorf("error %q missing stderr output", err.Error())
	}
}
