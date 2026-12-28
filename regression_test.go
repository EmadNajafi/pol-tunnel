package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Each end is driven by the test. A flush sends its datagrams in order to
// the other endpoint. No timers, packet loss, or network sockets are needed.
func orderedARQPair() (*arqConn, *arqConn) {
	tune := *arqTuning.Load()
	tune.recvWnd = 4
	makeEnd := func() *arqConn {
		c := &arqConn{t: &tune, rmtWnd: uint32(tune.recvWnd), lastWndSent: uint16(tune.recvWnd),
			cwnd: tune.initCwnd, ssthresh: 1 << 20, tokens: float64(tune.initCwnd),
			lastSentAt: time.Now(), rcvBuf: make(map[uint32]*seg), wk: make(chan struct{}, 1)}
		c.rc = sync.NewCond(&c.mu)
		return c
	}
	a, b := makeEnd(), makeEnd()
	a.send = func(p []byte) error { b.input(append([]byte(nil), p...)); return nil }
	b.send = func(p []byte) error { a.input(append([]byte(nil), p...)); return nil }
	return a, b
}

func TestARQZeroWindow(t *testing.T) {
	a, b := orderedARQPair()
	capacity := b.t.recvWnd * arqMTU
	if _, err := a.Write(make([]byte, 4*capacity)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		a.flush()
		b.flush()
	}
	if len(b.rStream) != capacity || a.sendWindow() != 0 {
		t.Fatalf("unread backlog %d bytes, configured receive window %d bytes, no application reads", len(b.rStream), capacity)
	}
	next := b.rcvNext
	b.onPush(next+1, 0, make([]byte, arqMTU))
	if len(b.rcvBuf) != 0 {
		t.Fatal("a segment past the window was kept")
	}
	b.flush()
	if b.rcvNext != next || len(b.rStream) != capacity || a.pending() != 3*b.t.recvWnd {
		t.Fatal("a current peer sent into a closed window")
	}
	if _, err := b.Read(make([]byte, arqMTU)); err != nil {
		t.Fatal(err)
	}
	b.flush()
	a.flush()
	if b.rcvNext != next+1 || len(b.rStream) != capacity {
		t.Fatal("transmission did not resume after a one-segment read")
	}
}

// A peer up to v0.7.0 keeps sending into a closed window, one segment at a
// time. Those are taken, up to one more window and no further.
func TestARQOldPeerProbesAreBounded(t *testing.T) {
	_, b := orderedARQPair()
	for i := 0; i < 20*b.t.recvWnd; i++ {
		b.onPush(b.rcvNext, 0, make([]byte, arqMTU))
	}
	if got, want := len(b.rStream), 2*b.t.recvWnd*arqMTU; got != want {
		t.Fatalf("the backlog of a reader that stopped is %d bytes, want %d", got, want)
	}
	if b.recvWindow() != 0 {
		t.Fatal("a full receiver advertises room")
	}
}

func TestARQInOrderRTT(t *testing.T) {
	a, b := orderedARQPair()
	for i := 0; i < 8; i++ {
		if _, err := a.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		a.flush()
		time.Sleep(time.Millisecond)
		b.flush()
		if a.pending() != 0 {
			t.Fatal("expected a complete in-order acknowledgement")
		}
	}
	if a.srtt == 0 {
		t.Fatalf("no RTT samples after 8 acknowledged writes, RTO still %v", a.rto())
	}
}

func TestARQSelectiveACKBatchLoss(t *testing.T) {
	a, b := orderedARQPair()
	// Lose segment zero. The other three must be acknowledged independently
	// of it, even if the first datagram carrying those ACKs is lost.
	push := a.send
	a.send = func(p []byte) error {
		a.send = push
		return nil
	}
	if _, err := a.Write(make([]byte, 4*arqMTU)); err != nil {
		t.Fatal(err)
	}
	a.flush()
	var lost []byte
	ack := b.send
	b.send = func(p []byte) error {
		lost = append([]byte(nil), p...)
		b.send = ack
		return nil
	}
	b.flush()
	if a.unacked() != 1 || a.sndBuf[0].seq != 0 {
		t.Fatal("one lost ACK datagram caused extra missing segments")
	}
	hits := a.sndBuf[0].fastHits
	a.input(lost)
	if hits != 3 || a.sndBuf[0].fastHits != hits {
		t.Fatal("fast retransmit must count each acknowledged sequence once")
	}
}

func TestARQAmbiguousACKDoesNotSampleRTT(t *testing.T) {
	for _, tc := range []struct {
		cmd  byte
		seq  uint32
		xmit int
	}{{arqAck, 1, 1}, {arqPush, 0, 1}, {arqAck, 0, 2}} {
		a, b := orderedARQPair()
		a.sndBuf = []*seg{{seq: 0, xmit: tc.xmit, sentAt: time.Now().Add(-time.Second)}}
		b.rcvNext = 1
		a.input(b.appendSeg(nil, tc.cmd, 0, tc.seq, 4, nil))
		if a.srtt != 0 || a.pending() != 0 {
			t.Errorf("ambiguous ACK %+v: srtt=%v pending=%d", tc, a.srtt, a.pending())
		}
	}
}

func TestConfigDuplicateListener(t *testing.T) {
	p := filepath.Join(t.TempDir(), "server.toml")
	body := "[server]\ntoken = \"test-token\"\nports = [\"443\", \"443\"]\n"
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfig(p); err == nil {
		_, startErr := NewServer(cfg.Server)
		t.Fatalf("LoadConfig accepted duplicate listeners, NewServer returned %v", startErr)
	}
}

func TestOpenTargetLength(t *testing.T) {
	host := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 58)
	want := host + ":1234"
	if _, err := ParsePorts([]string{"8080=" + want}); err != nil {
		t.Fatal(err)
	}
	_, got, _, ok := decodeOpen(encodeOpen(protoTCP, want, ""))
	if !ok || got != want {
		t.Fatalf("accepted target %q decoded as %q", want, got)
	}
	tooLong := want + "5"
	if _, err := ParsePorts([]string{"8080=" + tooLong}); err == nil {
		t.Fatal("accepted a 256-byte target")
	}
	if err := writeOpenHeader(io.Discard, protoTCP, tooLong, ""); err == nil {
		t.Fatal("pooled transport truncated a target")
	}
	if _, err := new(Session).Open(protoTCP, tooLong, ""); err == nil {
		t.Fatal("mux transport truncated a target")
	}
}

func TestControlFailoverAndMuxRotation(t *testing.T) {
	var remotes []string
	for i := 0; i < 2; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		remotes = append(remotes, l.Addr().String())
	}
	cfg := &ClientConfig{Common: defaultCommon(), RemoteAddrs: remotes}
	cfg.Congestion = "system"
	for _, kind := range []byte{connControl, connMux} {
		dial := newClientDialer(cfg)
		for i := 0; i < 3; i++ {
			kinds := []byte{kind}
			if kind == connControl {
				kinds = append(kinds, connData, connData, connData)
			}
			for _, k := range kinds {
				c, err := dial(context.Background(), k)
				if err != nil {
					t.Fatal(err)
				}
				got := c.RemoteAddr().String()
				c.Close()
				if want := remotes[i%2]; got != want {
					t.Fatalf("kind %d dialed %s, want %s", k, got, want)
				}
			}
		}
	}
}

func TestPooledServerAffinity(t *testing.T) {
	cm := defaultCommon()
	cm.Token = "local-test"
	cm.Congestion = "system"
	var servers []*Server
	var addrs []string
	for i := 0; i < 2; i++ {
		s, err := NewServer(&ServerConfig{Common: cm, BindAddr: "127.0.0.1:0"})
		if err != nil {
			t.Fatal(err)
		}
		l, err := Listen(s.cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		defer s.drainPool()
		go s.acceptTunnel(l)
		servers = append(servers, s)
		addrs = append(addrs, l.(*tcpListener).Addr().String())
	}
	c := NewClient(&ClientConfig{Common: cm, RemoteAddr: addrs[0], RemoteAddrs: addrs[1:], ConnectionPool: 1, RetryInterval: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctl, err := c.connect(ctx, connControl)
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	ctl.SetReadDeadline(time.Now().Add(3 * time.Second))
	var msg [3]byte
	if _, err := io.ReadFull(ctl, msg[:]); err != nil || msg[0] != ctlConfig {
		t.Fatalf("control config %v, error %v", msg, err)
	}
	done := make(chan struct{})
	go func() { defer close(done); c.dataWorker(ctx, cm.Heartbeat, true) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("idle worker did not stop")
		}
	}()
	until := time.Now().Add(3 * time.Second)
	for len(servers[0].pool)+len(servers[1].pool) == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(servers[0].pool) != 1 || len(servers[1].pool) != 0 {
		t.Fatalf("control on %v, primary %v has %d idle connections, backup %v has %d", ctl.RemoteAddr(), addrs[0], len(servers[0].pool), addrs[1], len(servers[1].pool))
	}
}
