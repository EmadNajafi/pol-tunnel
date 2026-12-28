package main

import (
	"crypto/tls"
	"io"
	"net"
	"sync"
	"time"
)

// Ending a forwarded connection that failed.
//
// A finished transfer ends with FIN (CloseWrite). A broken one must not look
// the same: a visitor whose download was cut by a lost tunnel used to get a
// normal end of file and keep half a file as if it were complete. So when
// either side of a pipe fails, both ends are reset instead, the way a direct
// connection to the service would have ended.

// tcpOf digs out the TCP socket under a tunnel conn's layers (encryption,
// WebSocket, TLS); nil when there is none (ARQ, mux streams, tests).
func tcpOf(c any) *net.TCPConn {
	for {
		switch x := c.(type) {
		case *net.TCPConn:
			return x
		case *aeadConn:
			c = x.Conn
		case *wsConn:
			c = x.Conn
		case *tls.Conn:
			c = x.NetConn()
		default:
			return nil
		}
	}
}

// resetConn ends c so that the other end sees an error, not a normal end.
// Data already written is still delivered first where that is possible.
func resetConn(c io.Closer) {
	tc := tcpOf(c)
	if tc == nil {
		// a mux stream closed without FIN sends RST after its data; an ARQ
		// conn closed without FIN does the same once its queue has drained
		c.Close()
		return
	}
	tc.SetReadDeadline(time.Now()) // unblock the other direction's reader
	if tcpUnsent(tc) == 0 {
		tc.SetLinger(0) // close with RST
		tc.Close()
		return
	}
	// RST throws away what the kernel has not delivered yet. Bytes that
	// arrived before the failure are good, so let a slow reader have them.
	go func() {
		last, since := tcpUnsent(tc), time.Now()
		for last > 0 && time.Since(since) < resetDrain {
			time.Sleep(50 * time.Millisecond)
			if n := tcpUnsent(tc); n != last {
				last, since = n, time.Now()
			}
		}
		tc.SetLinger(0)
		tc.Close()
	}()
}

// resetDrain is how long an unread tail may make no progress before it is
// dropped.
const resetDrain = 15 * time.Second

// livePipes are the forwarded connections in progress. When the process is
// told to stop they are reset, since the kernel would otherwise end each of
// them with a normal FIN: every download running during a restart or an
// update would look finished.
var livePipes sync.Map // *[2]io.Closer -> struct{}

func resetLivePipes() {
	livePipes.Range(func(k, _ any) bool {
		for _, c := range k.(*[2]io.Closer) {
			if tc := tcpOf(c); tc != nil {
				tc.SetLinger(0)
				tc.Close()
			}
		}
		return true
	})
}

// connStalled reports whether an idle tunnel conn looks dead: something was
// sent on it and the peer does not acknowledge it. The conn itself may not
// know yet (TCP goes on retransmitting for many minutes).
func connStalled(c net.Conn) bool {
	if tc := tcpOf(c); tc != nil {
		return tcpStalled(tc)
	}
	if a, ok := c.(*aeadConn); ok {
		return connStalled(a.Conn)
	}
	s, ok := c.(interface{ stalled() bool })
	return ok && s.stalled()
}

// goneCheck is how often a connection with one direction finished is checked.
var goneCheck = 15 * time.Second

// peerGone reports whether the other end of c no longer exists at all, as
// opposed to having finished sending. For TCP the keepalive finds out: an end
// that is really gone answers it with a reset, or not at all.
func peerGone(c any) bool {
	if tc := tcpOf(c); tc != nil {
		return tcpClosed(tc)
	}
	if a, ok := c.(*aeadConn); ok {
		return peerGone(a.Conn)
	}
	g, ok := c.(interface{ gone() bool })
	return ok && g.gone()
}
