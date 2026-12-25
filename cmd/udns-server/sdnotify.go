package main

import (
	"fmt"
	"net"
	"strings"
	"time"
)

const sdNotifyTimeout = time.Second

// sdNotify sends a systemd readiness/lifecycle state notification (e.g. "READY=1", "STOPPING=1")
// over the Unix datagram socket named by NOTIFY_SOCKET in pure Go without libsystemd
// (F17, specs/003, specs/016, D-0064). It is a no-op when NOTIFY_SOCKET is unset or empty.
func sdNotify(lookupEnv func(string) (string, bool), state string) error {
	if lookupEnv == nil {
		return nil
	}
	sock, ok := lookupEnv("NOTIFY_SOCKET")
	if !ok {
		return nil
	}
	return sdNotifySocket(sock, state)
}

func sdNotifySocket(sock, state string) error {
	if sock == "" || state == "" {
		return nil
	}
	switch {
	case strings.HasPrefix(sock, "@"):
		// Linux abstract namespace socket: replace leading '@' with NUL byte.
		sock = "\x00" + sock[1:]
	case strings.HasPrefix(sock, "/"):
		// Filesystem Unix socket path.
	default:
		return fmt.Errorf("sd_notify: unsupported NOTIFY_SOCKET %q", sock)
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("sd_notify: dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(sdNotifyTimeout))
	if _, err := conn.Write([]byte(state)); err != nil {
		return fmt.Errorf("sd_notify: write: %w", err)
	}
	return nil
}
