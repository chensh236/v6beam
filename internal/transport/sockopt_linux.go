//go:build linux

package transport

import (
	"syscall"
)

func tuneTCPConn(raw syscall.RawConn) {
	_ = raw.Control(func(fd uintptr) {
		// Request BBR congestion control if available on the host kernel;
		// silently falls back to kernel default (e.g. cubic) if unavailable.
		_ = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, "bbr")
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 16*1024*1024)
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 16*1024*1024)
	})
}
