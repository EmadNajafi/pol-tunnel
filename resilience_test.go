package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func tcpPair(t *testing.T) (a, b *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return c.(*net.TCPConn), (<-ch).(*net.TCPConn)
}

// ---- a cut transfer must not look like a finished one ----

// The tunnel dies in the middle of a download: the visitor must get what
// arrived and then an error. A finished one must still end normally.
func TestCutDownloadIsAnError(t *testing.T) {
	const part = 100 << 10
	kinds := map[string]func() (iran, kharej io.ReadWriteCloser, cut func()){
		"mux": func() (io.ReadWriteCloser, io.ReadWriteCloser, func()) {
			x, y := net.Pipe()
			srv := NewSession(x, 32<<10, 512<<10, 20*time.Second)
			cli := NewSession(y, 32<<10, 512<<10, 20*time.Second)
			t.Cleanup(func() { srv.Close(); cli.Close() })
			st, err := srv.Open(protoTCP, "x:1", "")
			if err != nil {
				t.Fatal(err)
			}
			far, err := cli.Accept()
			if err != nil {
				t.Fatal(err)
			}
			return st, far, func() { cli.Close() }
		},
		"tcp": func() (io.ReadWriteCloser, io.ReadWriteCloser, func()) {
			a, b := tcpPair(t)
			return a, b, func() { b.SetLinger(0); b.Close() }
		},
		"ws": func() (io.ReadWriteCloser, io.ReadWriteCloser, func()) {
			a, b := tcpPair(t)
			// closed without a close frame: even a plain TCP FIN is a cut here
			return newTestWS(a), newTestWS(b), func() { b.Close() }
		},
		"arq": func() (io.ReadWriteCloser, io.ReadWriteCloser, func()) {
			l := newLink(0)
			return l.a, l.b, func() { l.b.Close() }
		},
	}
	for name, mk := range kinds {
		for _, finish := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/finished=%v", name, finish), func(t *testing.T) {
				iran, kharej, cut := mk()
				vis, inner := tcpPair(t)
				defer vis.Close()
				go pipe(inner, iran, nil)
				go func() {
					kharej.Write(make([]byte, part))
					if finish {
						kharej.(closeWriter).CloseWrite()
						return
					}
					time.Sleep(100 * time.Millisecond)
					cut()
				}()
				vis.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := io.Copy(io.Discard, vis)
				if n != part {
					t.Errorf("visitor got %d bytes, want %d", n, part)
				}
				if finish && err != nil {
					t.Errorf("a finished download ended with an error: %v", err)
				}
				if !finish && err == nil {
					t.Error("a cut download looked like a finished one")
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					t.Error("the visitor was left hanging")
				}
			})
		}
	}
}

func newTestWS(c net.Conn) net.Conn { return &wsConn{Conn: c, br: bufio.NewReader(c)} }

// A visitor that resets its connection must release the service behind it,
// even one that does not react to a half-close.
func TestResetVisitorReleasesBackend(t *testing.T) {
	vis, inner := tcpPair(t)
	out, backend := tcpPair(t)
	defer backend.Close()
	done := make(chan struct{})
	go func() { pipe(inner, out, nil); close(done) }()
	time.Sleep(50 * time.Millisecond)
	vis.SetLinger(0)
	vis.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("still held 3s after the visitor was reset")
	}
}

// A stopping process resets the connections in progress.
func TestResetLivePipes(t *testing.T) {
	vis, inner := tcpPair(t)
	out, backend := tcpPair(t)
	defer backend.Close()
	go pipe(inner, out, nil)
	time.Sleep(50 * time.Millisecond)
	resetLivePipes()
	vis.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := vis.Read(make([]byte, 1)); err == nil || err == io.EOF {
		t.Errorf("visitor saw %v, want a reset", err)
	}
}

// The end of a download over spoof must reach a visitor on a slow line. (Close
// used to give up after 5 seconds.)
func TestARQSlowVisitorGetsEverything(t *testing.T) {
	ab := newSimPath(20*time.Millisecond, 0, 0, 1)
	ba := newSimPath(20*time.Millisecond, 0, 0, 2)
	kharej, iran := newARQ(ab.send, nil, nil), newARQ(ba.send, nil, nil)
	go ab.deliver(iran)
	go ba.deliver(kharej)
	defer func() { ab.close(); ba.close() }()
	const total = 3 << 20
	closeTook := make(chan time.Duration, 1)
	go func() { // what pipe() does when the service has sent everything
		kharej.Write(make([]byte, total))
		kharej.CloseWrite()
		t0 := time.Now()
		kharej.Close()
		closeTook <- time.Since(t0)
	}()
	got, buf := 0, make([]byte, 32<<10)
	for {
		n, err := iran.Read(buf)
		got += n
		if err != nil {
			if err != io.EOF || got != total {
				t.Errorf("got %d of %d bytes, then %v", got, total, err)
			}
			break
		}
		time.Sleep(100 * time.Millisecond) // about 2.5 Mbit/s
	}
	if d := <-closeTook; d > time.Second {
		t.Errorf("Close blocked for %v", d)
	}
}

// ---- dead links ----

// blackhole is a net.Conn whose traffic can be silently swallowed.
type blackhole struct {
	net.Conn
	dead atomic.Bool
}

func (b *blackhole) Write(p []byte) (int, error) {
	if b.dead.Load() {
		return len(p), nil
	}
	return b.Conn.Write(p)
}
func (b *blackhole) stalled() bool { return b.dead.Load() }

// A mux session whose path went silent must not get new visitors while another
// one answers, although it looks the least loaded; and when none answers a
// visitor is still tried on one.
func TestSilentSessionGetsNoNewVisitors(t *testing.T) {
	cfg := &ServerConfig{Common: defaultCommon()}
	cfg.Transport = "tcpmux"
	s, _ := NewServer(cfg)
	mk := func() (*Session, *blackhole) {
		a, b := net.Pipe()
		bh := &blackhole{Conn: a}
		srv, cli := NewSession(bh, 32<<10, 512<<10, 20*time.Second), NewSession(b, 32<<10, 512<<10, 20*time.Second)
		t.Cleanup(func() { srv.Close(); cli.Close() })
		go func() {
			for {
				st, err := cli.Accept()
				if err != nil {
					return
				}
				go func() { io.Copy(st, st); st.Close() }()
			}
		}()
		return srv, bh
	}
	good, goodPath := mk()
	bad, badPath := mk()
	s.sessions = []*Session{good, bad}
	for i := 0; i < 3; i++ {
		good.Open(protoTCP, "x:1", "")
	}
	time.Sleep(100 * time.Millisecond) // the first pings are answered
	badPath.dead.Store(true)
	bad.ping() // the periodic one, without waiting for it
	time.Sleep(sessionSuspect + 200*time.Millisecond)
	for i := 0; i < 20; i++ {
		c, err := s.open(protoTCP, "x:1", "")
		if err != nil {
			t.Fatal(err)
		}
		if c.(*Stream).sess == bad {
			t.Fatal("a new visitor was sent to the silent session")
		}
		c.Close()
	}
	goodPath.dead.Store(true)
	good.ping()
	time.Sleep(100 * time.Millisecond)
	if s.pickSession() == nil {
		t.Error("no session offered although one may still recover")
	}
}

// Pooled data conns with a dead path are dropped, not handed to a visitor.
func TestDeadPooledConnIsNotUsed(t *testing.T) {
	cfg := &ServerConfig{Common: defaultCommon()}
	cfg.Transport = "tcp"
	cfg.DialTimeout = 300 * time.Millisecond
	s, _ := NewServer(cfg)
	a, _ := net.Pipe()
	dead := &blackhole{Conn: a}
	dead.dead.Store(true)
	live, far := net.Pipe()
	defer far.Close()
	s.pool <- dead
	s.pool <- live
	c, err := s.takeDataConn()
	if err != nil || c != live {
		t.Fatalf("got %v, %v; want the live conn", c, err)
	}
	if _, err := s.takeDataConn(); err == nil {
		t.Error("the dead conn was still in the pool")
	}
}

// A control channel whose path died is given up within seconds, one that
// recovers from a short stall is kept.
func TestDeadControlChannelIsReplaced(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ctl := &blackhole{Conn: a}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { watchControl(ctx, ctl, func() {}); close(done) }()
	ctl.dead.Store(true)
	time.Sleep((controlDead - 4) * time.Second)
	ctl.dead.Store(false)
	time.Sleep(1500 * time.Millisecond)
	ctl.dead.Store(true)
	time.Sleep((controlDead - 3) * time.Second)
	select {
	case <-done:
		t.Fatal("closed although it had recovered in between")
	default:
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a dead control channel was kept")
	}
}

// A restarted direct server knows no keys: the client must notice and be back
// within seconds. While the server answers, no new handshake is started.
func TestDirectServerRestartRecovers(t *testing.T) {
	srv, cli, sdev, cdev := startPair(t, 1, false)
	go srv.run()
	go cli.run()
	pkt := ipv4UDP("10.0.0.2", "10.0.0.1", 1, 2, []byte("x"))
	pass := func(limit time.Duration) time.Duration {
		for t0 := time.Now(); time.Since(t0) < limit; {
			select {
			case cdev.in <- pkt:
			default:
			}
			select {
			case <-sdev.out:
				return time.Since(t0)
			case <-time.After(100 * time.Millisecond):
			}
		}
		return limit
	}
	if pass(5*time.Second) == 5*time.Second {
		t.Fatal("tunnel never came up")
	}
	// idle and healthy for longer than directRehandshake: same session
	key := func(e *directEngine) *directKeys { e.mu.RLock(); defer e.mu.RUnlock(); return e.keys }
	before := key(cli)
	time.Sleep(directRehandshake + 2*time.Second)
	if key(cli) != before {
		t.Error("an idle but healthy tunnel was re-keyed")
	}
	srv.mu.Lock()
	srv.keys, srv.replay, srv.pending, srv.pendingReplay, srv.up = nil, nil, nil, nil, false
	srv.lastResp, srv.seenInit = nil, map[[x25519Len]byte]time.Time{}
	srv.peers[0] = nil
	srv.mu.Unlock()
	for len(sdev.out) > 0 {
		<-sdev.out
	}
	d := pass(30 * time.Second)
	t.Logf("traffic back %v after the restart", d.Round(100*time.Millisecond))
	if d > 15*time.Second {
		t.Errorf("tunnel down for %v after a server restart", d)
	}
}

// ---- ARQ housekeeping ----

func TestARQIdleIsQuiet(t *testing.T) {
	var n atomic.Int64
	c := newARQ(func([]byte) error { n.Add(1); return nil }, nil, nil)
	defer c.Close()
	time.Sleep(arqPingEvery + 500*time.Millisecond)
	if got := n.Load(); got < 1 || got > 3 {
		t.Errorf("an idle conn sent %d packets in %v, want a single keepalive", got, arqPingEvery+500*time.Millisecond)
	}
}

func TestARQSurvivesFailedSend(t *testing.T) {
	l := newLink(0)
	defer l.a.Close()
	defer l.b.Close()
	var n atomic.Int64
	l.a.mu.Lock()
	inner := l.a.send
	l.a.send = func(b []byte) error {
		if n.Add(1) <= 3 {
			return errors.New("sendto: no buffer space available")
		}
		return inner(b)
	}
	l.a.mu.Unlock()
	l.a.Write([]byte("hello"))
	got := make([]byte, 5)
	l.b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(l.b, got); err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A segment beyond the window is dropped, so it must not be acknowledged; the
// peer is told what we do have.
func TestARQDroppedSegmentNotAcked(t *testing.T) {
	var mu sync.Mutex
	acked := map[uint32]bool{}
	c := newARQ(func(b []byte) error {
		mu.Lock()
		defer mu.Unlock()
		for ; len(b) >= arqHeader; b = b[arqHeader:] {
			if b[0] == arqAck {
				acked[uint32(b[4])<<24|uint32(b[5])<<16|uint32(b[6])<<8|uint32(b[7])] = true
			}
		}
		return nil
	}, nil, nil)
	defer c.Close()
	seq := uint32(c.t.recvWnd + 5)
	c.mu.Lock()
	b := c.appendSeg(nil, arqPush, 0, seq, 1024, nil)
	c.mu.Unlock()
	c.input(b)
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if acked[seq] || !acked[0] {
		t.Errorf("acks sent: %v; want only the cumulative one (0)", acked)
	}
}

// A spoof server that does not know a conn says so, and a client can dial
// again after its socket was closed.
func TestSpoofUnknownConnAndRedial(t *testing.T) {
	cfg := &ServerConfig{Common: defaultCommon(), BindAddr: "127.0.0.1:0"}
	ln, err := listenSpoof(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ep := ln.(*spoofEndpoint)
	u, _ := net.DialUDP("udp", nil, ep.sock.LocalAddr().(*net.UDPAddr))
	defer u.Close()
	msg := make([]byte, spOuter+arqHeader)
	msg[0], msg[4], msg[spOuter] = spTypeARQ, 9, arqPing
	u.Write(msg)
	buf := make([]byte, 100)
	u.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := u.Read(buf)
	if err != nil || n > len(msg) || buf[4] != 9 || buf[spOuter] != arqRST {
		t.Fatalf("got % x, %v; want a RST for conn 9", buf[:n], err)
	}
	ep.mu.Lock()
	if len(ep.conns) != 0 {
		t.Error("a stray packet created a conn")
	}
	ep.mu.Unlock()

	d := &spoofDialer{cfg: &ClientConfig{Common: defaultCommon(), RemoteAddr: ep.sock.LocalAddr().String()}}
	for i := 0; i < 2; i++ {
		c, err := d.dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		far, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		far.Write([]byte("hi"))
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(c, buf[:2]); err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		c.Close()
		far.Close()
		d.cur.Close() // the next dial needs a new socket
	}
}

// ---- UDP ----

// A new UDP visitor that has to wait for the tunnel must not hold up others.
func TestUDPNewVisitorDoesNotBlockOthers(t *testing.T) {
	setLogLevel("error")
	defer setLogLevel("info")
	cfg := &ServerConfig{Common: defaultCommon()}
	cfg.Transport = "tcp"
	cfg.DialTimeout = 2 * time.Second
	s, _ := NewServer(cfg)
	port := freePort(t)
	pm, _ := ParsePorts([]string{fmt.Sprintf("127.0.0.1:%d", port)})
	a, b := net.Pipe()
	s.pool <- a // one tunnel conn: the second visitor has to wait
	var last atomic.Int64
	go func() {
		readOpenHeader(b)
		buf := make([]byte, 2048)
		for {
			if _, err := readDatagram(b, buf); err != nil {
				return
			}
			last.Store(time.Now().UnixNano())
		}
	}()
	if err := s.listenUDP(pm[0]); err != nil {
		t.Fatal(err)
	}
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	u1, _ := net.DialUDP("udp", nil, dst)
	u2, _ := net.DialUDP("udp", nil, dst)
	defer u1.Close()
	defer u2.Close()
	var gap time.Duration
	prev := int64(0)
	for i := 0; i < 250; i++ {
		u1.Write([]byte("game"))
		if i == 30 {
			u2.Write([]byte("new visitor"))
		}
		time.Sleep(10 * time.Millisecond)
		if l := last.Load(); l != 0 {
			if prev != 0 && time.Duration(l-prev) > gap {
				gap = time.Duration(l - prev)
			}
			prev = l
		}
	}
	if prev == 0 || time.Since(time.Unix(0, prev)) > time.Second || gap > time.Second {
		t.Errorf("the first visitor's packets stopped for %v", gap)
	}
}

// ---- ports, UDP sessions, sockets ----

func testServer(t *testing.T, ports string, edit func(*ServerConfig)) (*Server, string) {
	t.Helper()
	setLogLevel("error")
	t.Cleanup(func() { setLogLevel("info") })
	tunnel := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	cfg := &ServerConfig{Common: defaultCommon(), BindAddr: tunnel, Ports: []string{ports}}
	cfg.Transport, cfg.Token = "tcpmux", "port-test-token"
	if edit != nil {
		edit(cfg)
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s, tunnel
}

// A public port held by another program must not take the tunnel's other ports
// down, and it opens once the other program lets go.
func TestBusyPortDoesNotStopTheTunnel(t *testing.T) {
	portRetry = 200 * time.Millisecond
	defer func() { portRetry = 5 * time.Second }()
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	busy, good := hold.Addr().String(), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	s, _ := testServer(t, busy+"=127.0.0.1:1", nil)
	pm, _ := ParsePorts([]string{busy + "=127.0.0.1:1", good + "=127.0.0.1:1"})
	s.ports = pm
	failed := make(chan error, 1)
	go func() { failed <- s.Run() }()
	open := func(addr string) bool {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-failed:
		t.Fatalf("the tunnel stopped: %v", err)
	default:
	}
	if !open(good) {
		t.Error("the free port is not open")
	}
	if d := s.portsDown(); len(d) != 1 || d[0] != busy+"/tcp" {
		t.Errorf("ports down: %v, want %s/tcp", d, busy)
	}
	hold.Close()
	for i := 0; i < 50 && len(s.portsDown()) > 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if len(s.portsDown()) > 0 || !open(busy) {
		t.Error("the port did not open after it was released")
	}
}

// Traffic in one direction only keeps a UDP session alive, and an idle one is
// still dropped.
func TestOneWayUDPKeepsItsSession(t *testing.T) {
	public := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	svc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	s, tunnel := testServer(t, public+"="+svc.LocalAddr().String(), func(c *ServerConfig) {
		c.AcceptUDP, c.UDPIdle = true, time.Second
	})
	go s.Run()
	cc := &ClientConfig{Common: s.cfg.Common, RemoteAddr: tunnel, ConnectionPool: 1, RetryInterval: 100 * time.Millisecond}
	go NewClient(cc).Run()
	for i := 0; i < 100 && s.pickSession() == nil; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	buf := make([]byte, 100)

	up, _ := net.Dial("udp", public)
	defer up.Close()
	from := map[string]bool{}
	for t0 := time.Now(); time.Since(t0) < 3500*time.Millisecond; time.Sleep(100 * time.Millisecond) {
		up.Write([]byte("only sending"))
		svc.SetReadDeadline(time.Now().Add(time.Second))
		_, a, err := svc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		from[a.String()] = true
	}
	if len(from) != 1 {
		t.Errorf("a visitor that only sends got %d sessions, want 1", len(from))
	}

	down, _ := net.Dial("udp", public)
	defer down.Close()
	down.Write([]byte("hello"))
	var peer net.Addr
	for peer == nil || from[peer.String()] {
		svc.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, peer, err = svc.ReadFrom(buf); err != nil {
			t.Fatal(err)
		}
	}
	for t0 := time.Now(); time.Since(t0) < 3500*time.Millisecond; time.Sleep(100 * time.Millisecond) {
		svc.WriteTo([]byte("only receiving"), peer)
		down.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := down.Read(buf); err != nil {
			t.Fatalf("cut off after %v: %v", time.Since(t0).Round(100*time.Millisecond), err)
		}
	}
	time.Sleep(3 * time.Second)
	for _, st := range s.stats.snapshot() {
		if st.Active != 0 {
			t.Errorf("%s: %d sessions left after the idle limit", st.Name, st.Active)
		}
	}
}

// failingListener fails its first Accepts the way a process out of file
// descriptors does.
type failingListener struct {
	net.Listener
	left atomic.Int32
}

func (l *failingListener) Accept() (net.Conn, error) {
	if l.left.Add(-1) >= 0 {
		return nil, errors.New("accept4: too many open files")
	}
	return l.Listener.Accept()
}

func TestAcceptErrorDoesNotEndTheTunnel(t *testing.T) {
	s, _ := testServer(t, fmt.Sprintf("127.0.0.1:%d", freePort(t)), nil)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &failingListener{Listener: raw}
	ln.left.Store(1)
	done := make(chan error, 1)
	go func() { done <- s.acceptTunnel(ln) }()
	c, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 4)); err != nil { // the server speaks first
		t.Fatalf("no handshake after a failed accept: %v", err)
	}
	raw.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("still running after its listener was closed")
	}
}
