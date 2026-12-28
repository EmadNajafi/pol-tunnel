//go:build !linux

package main

import "net"

// bigBuffers gives a UDP socket send and receive buffers of size bytes.
func bigBuffers(c *net.UDPConn, size int) {
	c.SetReadBuffer(size)
	c.SetWriteBuffer(size)
}

// Not available here: no unread tail to wait for, and no early warning.
func tcpUnsent(c *net.TCPConn) int                    { return 0 }
func tcpStalled(c *net.TCPConn) bool                  { return false }
func setCongestion(c *net.TCPConn, name string) error { return nil }
func tcpClosed(c *net.TCPConn) bool                   { return false }
