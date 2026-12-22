package probe

import (
	"context"
	"io"
	"time"
)

const (
	sshBanner        = "SSH-2.0-"
	sshRetryAttempts = 2
	sshRetryBackoff  = 200 * time.Millisecond
)

func probeSSH(ctx context.Context, dial DialFunc, target string, timeout time.Duration) bool {
	for attempt := range sshRetryAttempts {
		if attempt > 0 {
			timer := time.NewTimer(sshRetryBackoff)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return false
			}
		}
		if checkSSHBanner(ctx, dial, target, timeout) {
			return true
		}
	}
	return false
}

func checkSSHBanner(ctx context.Context, dial DialFunc, target string, timeout time.Duration) bool {
	attemptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	release, err := acquireRequestSem(attemptCtx)
	if err != nil {
		return false
	}
	defer release()

	conn, err := dial(attemptCtx, "tcp", target)
	if err != nil {
		return false
	}
	stop := context.AfterFunc(attemptCtx, func() {
		_ = conn.Close()
	})
	defer func() {
		stop()
		_ = conn.Close()
	}()

	if deadline, ok := attemptCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	var buf [len(sshBanner)]byte
	if _, err := io.ReadFull(conn, buf[:]); err != nil {
		return false
	}
	return string(buf[:]) == sshBanner
}
