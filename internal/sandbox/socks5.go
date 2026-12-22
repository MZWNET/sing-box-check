package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

func dialSOCKS5(ctx context.Context, proxyAddr, username, password, network, targetAddr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("socks5 unsupported network %q", network)
	}
	if len(username) > 255 || len(password) > 255 {
		return nil, errors.New("socks5 credentials exceed 255 bytes")
	}

	reqPayload, err := buildConnectRequest(targetAddr)
	if err != nil {
		return nil, err
	}

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = conn.Close()
		}
	}()

	// Closing conn unblocks blocking Read/Write immediately when ctx is canceled.
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	if err := socks5Auth(conn, username, password); err != nil {
		stop()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if err := socks5Connect(conn, reqPayload); err != nil {
		stop()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if !stop() {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, errors.New("socks5 handshake canceled")
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	keep = true
	return conn, nil
}

func socks5Auth(conn net.Conn, username, password string) error {
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}
	var choice [2]byte
	if _, err := io.ReadFull(conn, choice[:]); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if choice[0] != 0x05 || choice[1] != 0x02 {
		return fmt.Errorf("socks5 unsupported auth method: ver=%d method=%d", choice[0], choice[1])
	}

	authBuf := make([]byte, 0, 3+len(username)+len(password))
	authBuf = append(authBuf, 0x01, byte(len(username)))
	authBuf = append(authBuf, username...)
	authBuf = append(authBuf, byte(len(password)))
	authBuf = append(authBuf, password...)
	if _, err := conn.Write(authBuf); err != nil {
		return fmt.Errorf("socks5 auth write: %w", err)
	}

	var status [2]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return fmt.Errorf("socks5 auth read: %w", err)
	}
	if status[0] != 0x01 || status[1] != 0x00 {
		return fmt.Errorf("socks5 auth rejected: ver=%d status=%d", status[0], status[1])
	}
	return nil
}

func buildConnectRequest(targetAddr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 invalid target %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks5 invalid port %q", portStr)
	}

	buf := make([]byte, 0, 262)
	buf = append(buf, 0x05, 0x01, 0x00)
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4() {
			ip4 := addr.As4()
			buf = append(buf, 0x01)
			buf = append(buf, ip4[:]...)
		} else {
			ip6 := addr.As16()
			buf = append(buf, 0x04)
			buf = append(buf, ip6[:]...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("socks5 invalid domain length %d", len(host))
		}
		buf = append(buf, 0x03, byte(len(host)))
		buf = append(buf, host...)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(port))
	return buf, nil
}

func socks5Connect(conn net.Conn, reqPayload []byte) error {
	if _, err := conn.Write(reqPayload); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 connect reply read: %w", err)
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("socks5 unexpected reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed with code %d", hdr[1])
	}

	var discardLen int
	switch hdr[3] {
	case 0x01:
		discardLen = 4 + 2
	case 0x04:
		discardLen = 16 + 2
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return fmt.Errorf("socks5 reply domain len read: %w", err)
		}
		discardLen = int(lenBuf[0]) + 2
	default:
		return fmt.Errorf("socks5 unknown reply address type %d", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discardLen)); err != nil {
		return fmt.Errorf("socks5 reply address read: %w", err)
	}
	return nil
}
