package main

import (
	"bufio"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseDirectPorts(t *testing.T) {
	got, err := ParseDirectPorts([]string{"443", "8080=80", "2000-2001", "444=10.200.0.2:443|10.200.1.2:8443", "127.0.0.1:53=5353"}, "10.200.0.2")
	want := []DirectPort{
		{"0.0.0.0:443", []string{"10.200.0.2:443"}},
		{"0.0.0.0:8080", []string{"10.200.0.2:80"}},
		{"0.0.0.0:2000", []string{"10.200.0.2:2000"}},
		{"0.0.0.0:2001", []string{"10.200.0.2:2001"}},
		{"0.0.0.0:444", []string{"10.200.0.2:443", "10.200.1.2:8443"}},
		{"127.0.0.1:53", []string{"10.200.0.2:5353"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range [][]string{{"443=a:1|"}, {"443", "443=80"}, {"0"}, {"443=x|y"}} {
		if _, err := ParseDirectPorts(bad, "10.200.0.2"); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestDirectPortConfig(t *testing.T) {
	load := func(extra string) (*DirectConfig, error) {
		f := filepath.Join(t.TempDir(), "d.toml")
		os.WriteFile(f, []byte("[direct]\nrole = \"server\"\nbind_addr = \"0.0.0.0:3090\"\ntoken = \"t\"\nlocal_ip = \"10.200.0.1\"\npeer_ip = \"10.200.0.2\"\n"+extra), 0o600)
		c, err := LoadConfig(f)
		if err != nil {
			return nil, err
		}
		return c.Direct, nil
	}
	d, err := load("")
	if err != nil || len(d.Ports) != 0 || d.Congestion != "bbr" || d.FECData != 0 {
		t.Fatalf("defaults: %+v, %v", d, err)
	}
	for extra, want := range map[string][2]bool{
		"":                           {true, false},
		"accept_udp = true\n":        {true, true},
		"port_protocol = \"udp\"\n":  {false, true},
		"port_protocol = \"both\"\n": {true, true},
		"port_protocol = \"tcp\"\n":  {true, false},
	} {
		d, err := load(extra + "ports = [\"443\"]\n")
		if err != nil || [2]bool{d.TCP, d.UDP} != want {
			t.Errorf("%q: tcp %v udp %v (%v)", extra, d.TCP, d.UDP, err)
		}
	}
	for _, bad := range []string{
		"fec_data = 10\n", "fec_data = 10\nfec_parity = 99\n", "mss_clamp = 7\n", "port_protocol = \"x\"\n",
		"ports = [\"3090\"]\naccept_udp = true\n",                                  // the tunnel's own UDP port
		"ports = [\"3091\"]\ncarrier = \"pck\"\npaths = 2\n",                       // pck: its TCP ports
		"ports = [\"3000-3100\"]\ncarrier = \"sni\"\nsni_domain = \"a.example\"\n", // inside a range
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
	if _, err := load("ports = [\"3090\"]\n"); err != nil { // TCP next to a UDP tunnel is fine
		t.Error(err)
	}
}

// namedService answers every TCP connection and UDP datagram with its name.
func namedService(t *testing.T, name string) (addr string, conns *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); uc.Close() })
	conns = new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() { fmt.Fprintln(c, name); io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	go func() {
		b := make([]byte, 2048)
		for {
			_, a, err := uc.ReadFrom(b)
			if err != nil {
				return
			}
			uc.WriteTo([]byte(name), a)
		}
	}()
	return ln.Addr().String(), conns
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestDirectForwardTCP(t *testing.T) {
	a, na := namedService(t, "a")
	b, nb := namedService(t, "b")
	dead := freeAddr(t) // nobody listens there
	var up atomic.Bool
	f := newDirectForwarder("192.0.2.1", up.Load, NewStats())
	shared, own := freeAddr(t), freeAddr(t)
	f.start([]DirectPort{{shared, []string{dead, a, b}}, {own, []string{"192.0.2.1:1"}}}, true, false)

	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for i := 0; i < 10; i++ {
		c, err := net.Dial("tcp", shared)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if l, err := bufio.NewReader(c).ReadString('\n'); err != nil || (l != "a\n" && l != "b\n") {
			t.Fatalf("user %d got %q, %v", i, l, err)
		}
	}
	if na.Load() != 5 || nb.Load() != 5 {
		t.Errorf("10 users were split %d / %d", na.Load(), nb.Load())
	}

	// the tunnel is down: refused at once, not left hanging
	c, err := net.Dial("tcp", own)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("a user of a dead tunnel got %v", err)
	}
}

func TestDirectForwardUDPMovesOffDeadServer(t *testing.T) {
	old := backendUDPSilent
	backendUDPSilent = 300 * time.Millisecond
	defer func() { backendUDPSilent = old }()
	hole, err := net.ListenPacket("udp", "127.0.0.1:0") // takes everything, answers nothing
	if err != nil {
		t.Fatal(err)
	}
	defer hole.Close()
	good, _ := namedService(t, "good")
	f := newDirectForwarder("192.0.2.1", func() bool { return true }, NewStats())
	port := freeAddr(t)
	f.start([]DirectPort{{port, []string{hole.LocalAddr().String(), good}}}, false, true)

	c, err := net.Dial("udp", port) // one source port, like a VPN client
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 100)
	for i := 0; i < 40; i++ {
		c.Write([]byte("hi"))
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := c.Read(b); err == nil {
			if string(b[:n]) != "good" {
				t.Fatalf("answer %q", b[:n])
			}
			return
		}
	}
	t.Fatal("the user stayed with the dead server")
}

// lossy drops a share of the datagrams of one path.
type lossy struct {
	pathIO
	percent atomic.Int32
	drop    func(b []byte) bool
}

func (l *lossy) send(b []byte, dst *net.UDPAddr) error {
	if l.drop != nil && l.drop(b) || rand.Intn(100) < int(l.percent.Load()) {
		return nil
	}
	return l.pathIO.send(b, dst)
}

// The setting is on one side only; the other one follows it.
func TestDirectFECEndToEnd(t *testing.T) {
	srv, cli, sdev, cdev := startPair(t, 2, false)
	srv.cfg.FECData, srv.cfg.FECParity = 10, 3
	var lines []*lossy
	for _, e := range []*directEngine{srv, cli} {
		for _, p := range e.paths {
			d := p.io.(*dropBig)
			l := &lossy{pathIO: d.inner}
			d.inner, lines = l, append(lines, l)
		}
	}
	go srv.run()
	go cli.run()
	ready := func(e *directEngine) bool {
		e.mu.RLock()
		defer e.mu.RUnlock()
		return e.keys != nil && e.keys.enc.Load() != nil
	}
	waitFor(t, "recovery on both sides", 8*time.Second, func() bool { return ready(srv) && ready(cli) })
	if got, want := cdev.lastMTU(), 1400-fecOverhead; got != want {
		t.Errorf("mtu %d, want %d", got, want)
	}
	for _, l := range lines {
		l.percent.Store(5)
	}
	const n = 2000
	run := func(in, out *fakeDev) (got int) {
		seen := map[string]bool{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case p := <-out.out:
					if len(p) != 28+4+300 || seen[string(p[28:32])] {
						t.Errorf("a damaged or repeated packet (%d bytes)", len(p))
						return
					}
					seen[string(p[28:32])] = true
				case <-time.After(700 * time.Millisecond):
					return
				}
			}
		}()
		for i := 0; i < n; i++ {
			in.in <- ipv4UDP("10.200.0.1", "10.200.0.2", uint16(i%7), 9, append([]byte{byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}, make([]byte, 300)...))
			if i%20 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
		<-done
		return len(seen)
	}
	for name, got := range map[string]int{"iran->kharej": run(sdev, cdev), "kharej->iran": run(cdev, sdev)} {
		if lost := n - got; lost > n*15/1000 { // 5% without recovery
			t.Errorf("%s: %d of %d packets lost", name, lost, n)
		}
	}
	if srv.rebuilt.Load() == 0 || cli.rebuilt.Load() == 0 {
		t.Error("nothing was rebuilt")
	}
}

// A peer that does not know recovery gets no recovery packets, and works.
func TestDirectFECOldPeer(t *testing.T) {
	srv, cli, sdev, cdev := startPair(t, 1, false)
	cli.cfg.FECData, cli.cfg.FECParity = 10, 3
	d := srv.paths[0].io.(*dropBig)
	d.inner = &lossy{pathIO: d.inner, drop: func(b []byte) bool { // the old one never talks about itself
		return b[0] == dirDATA && len(b) == directOverhead+ctlHdr
	}}
	go srv.run()
	go cli.run()
	waitFor(t, "handshake", 5*time.Second, func() bool { return srv.isUp() && cli.isUp() })
	time.Sleep(1500 * time.Millisecond)
	cdev.in <- ipv4UDP("10.200.0.2", "10.200.0.1", 1, 2, []byte("hello"))
	select {
	case p := <-sdev.out:
		if string(p[28:]) != "hello" {
			t.Errorf("got %q", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing came through")
	}
	if cli.keys.enc.Load() != nil {
		t.Error("recovery packets for a peer that does not know them")
	}
}
