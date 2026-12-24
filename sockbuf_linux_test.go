package main

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// Both ends of a tunnel conn run BBR, a visitor's conn keeps the system's
// setting, and "system" leaves the tunnel's alone too.
func TestTunnelSocketsUseBBR(t *testing.T) {
	avail, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	def, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if !strings.Contains(string(avail), "bbr") {
		t.Skip("no bbr in this kernel")
	}
	cc := func(c any) string {
		b := make([]byte, 16)
		n := uint32(len(b))
		rc, _ := tcpOf(c).SyscallConn()
		rc.Control(func(fd uintptr) {
			syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_CONGESTION,
				uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0)
		})
		return strings.TrimRight(string(b[:n]), "\x00")
	}
	system := strings.TrimSpace(string(def))
	for _, want := range []string{"bbr", "system"} {
		cm := defaultCommon()
		if want == "system" {
			cm.Congestion, want = "system", system
		}
		a, b := tcpPair(t)
		tuneTunnel(a, &cm)
		tuneTCP(b, &cm)
		if got := cc(a); got != want {
			t.Errorf("tunnel conn runs %q, want %q", got, want)
		}
		if got := cc(b); got != system {
			t.Errorf("visitor conn runs %q, want the system's %q", got, system)
		}
		a.Close()
		b.Close()
	}
}
