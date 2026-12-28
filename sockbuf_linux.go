//go:build linux

package main

import (
	"net"
	"syscall"
	"unsafe"
)

// Linux caps SO_RCVBUF / SO_SNDBUF at net.core.rmem_max / wmem_max, about
// 200 KB by default: a few hundred packets, which a burst overruns at once.
// The *FORCE variants let root go past the cap, so the tunnel gets the
// buffer it asked for without the operator having to tune sysctls.
const (
	soSndBufForce = 32
	soRcvBufForce = 33
)

func forceSockBuf(fd int, size int) {
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, size)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, size)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvBufForce, size) // fails quietly when not root
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soSndBufForce, size)
}

// bigBuffers gives a UDP socket send and receive buffers of size bytes.
func bigBuffers(c *net.UDPConn, size int) {
	c.SetReadBuffer(size)
	c.SetWriteBuffer(size)
	if rc, err := c.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) { forceSockBuf(int(fd), size) })
	}
}

// tcpUnsent is how many written bytes the peer has not acknowledged yet.
func tcpUnsent(c *net.TCPConn) int {
	n := int32(0)
	if rc, err := c.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) {
			syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCOUTQ, uintptr(unsafe.Pointer(&n)))
		})
	}
	return int(n)
}

// tcpStalled reports whether the kernel is retransmitting the same data over
// and over: at least two timeouts in a row without an acknowledgement.
func tcpStalled(c *net.TCPConn) bool {
	info, ok := tcpInfo(c)
	return ok && info.Retransmits >= 2
}

// tcpClosed reports whether the connection is over for the kernel: it was
// reset, or its other end stopped answering.
func tcpClosed(c *net.TCPConn) bool {
	const stateClose = 7 // TCP_CLOSE
	info, ok := tcpInfo(c)
	return ok && info.State == stateClose
}

func tcpInfo(c *net.TCPConn) (info syscall.TCPInfo, ok bool) {
	if rc, err := c.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) {
			size := uint32(unsafe.Sizeof(info))
			_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO,
				uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&size)), 0)
			ok = errno == 0
		})
	}
	return info, ok
}

// setCongestion picks the TCP congestion control of one socket. For root the
// kernel loads the module by itself when it is not there yet.
func setCongestion(c *net.TCPConn, name string) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, name)
	})
	if err != nil {
		return err
	}
	return serr
}
