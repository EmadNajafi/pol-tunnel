package main

import (
	"bytes"
	"math/rand"
	"net"
	"testing"
	"time"
)

func TestGRERoundTrip(t *testing.T) {
	for car := range greCarriers {
		a := newGRECodec(car, 3090, "10.200.0.1", "10.200.0.2")
		b := newGRECodec(car, 3090, "10.200.0.2", "10.200.0.1")
		for i := 0; i < 200; i++ {
			p := make([]byte, 1+rand.Intn(1430))
			rand.Read(p)
			w := a.wrap(nil, p)
			if len(w) != a.overhead()+len(p) {
				t.Fatalf("%s: overhead is %d, said %d", car, len(w)-len(p), a.overhead())
			}
			if got, ok := b.unwrap(append(w, 0, 0, 0)); !ok || !bytes.Equal(got, p) { // padding on the way is cut off
				t.Fatalf("%s: %d bytes did not come back", car, len(p))
			}
			for n := range w[:min(len(w), 80)] {
				if _, ok := b.unwrap(w[:n]); ok && n < len(w) {
					t.Fatalf("%s: took a packet cut to %d of %d bytes", car, n, len(w))
				}
			}
		}
		// the inner header is a valid one: routers and network cards look at it
		w := a.wrap(nil, []byte("x"))
		if h := w[len(w)-21 : len(w)-1]; checksum(h) != 0 || h[0] != 0x45 || !bytes.Equal(h[12:16], []byte{10, 200, 0, 1}) {
			t.Errorf("%s: inner header % x", car, h)
		}
	}
}

// Raw sockets see every packet of their protocol on the server, so carriers
// must leave each other's alone.
func TestGRECarriersAreToldApart(t *testing.T) {
	gre := []string{"gre", "grekey", "gretap"}
	for _, x := range gre {
		w := newGRECodec(x, 1, "10.0.0.1", "10.0.0.2").wrap(nil, []byte("hello"))
		for _, y := range gre {
			if _, ok := newGRECodec(y, 1, "10.0.0.2", "10.0.0.1").unwrap(w); ok != (x == y) {
				t.Errorf("a %s packet at a %s path: taken = %v", x, y, ok)
			}
		}
	}
	w := newGRECodec("grekey", 1, "10.0.0.1", "10.0.0.2").wrap(nil, []byte("hello"))
	if _, ok := newGRECodec("grekey", 2, "10.0.0.2", "10.0.0.1").unwrap(w); ok {
		t.Error("another path's key was taken")
	}
	// a kernel tunnel's packet: GRE around a ping
	kernel := append([]byte{0, 0, 8, 0, 0x45, 0, 0, 84}, make([]byte, 80)...)
	kernel[4+9] = ipProtoICMP
	if _, ok := newGRECodec("gre", 0, "10.0.0.2", "10.0.0.1").unwrap(kernel); ok {
		t.Error("a kernel tunnel's packet was taken")
	}
	for i := 0; i < 200000; i++ { // whatever arrives, it must not crash
		b := make([]byte, rand.Intn(70))
		rand.Read(b)
		if len(b) > 4 && i%2 == 0 {
			copy(b, []byte{byte(rand.Intn(4)) << 4 & 0xb0, 0, 8, 0, 0x45})
		}
		for car := range greCarriers {
			newGRECodec(car, 1, "10.0.0.2", "10.0.0.1").unwrap(b)
		}
	}
}

// fou and gue need no raw socket, so the whole engine can run over them here.
func TestDirectOverFouAndGue(t *testing.T) {
	for _, car := range []string{"fou", "gue"} {
		srv, cli, sdev, cdev := startPair(t, 2, false)
		for i, e := range []*directEngine{srv, cli} {
			ips := [2]string{"10.200.0.1", "10.200.0.2"}
			for _, p := range e.paths {
				d := p.io.(*dropBig)
				d.inner = &greUDP{d.inner.(*udpIO), newGRECodec(car, 0, ips[i], ips[1-i])}
			}
		}
		go srv.run()
		go cli.run()
		waitFor(t, car+" handshake", 5*time.Second, func() bool { return srv.isUp() && cli.isUp() })
		cdev.in <- ipv4UDP("10.200.0.2", "10.200.0.1", 1, 2, []byte("hello"))
		sdev.in <- ipv4UDP("10.200.0.1", "10.200.0.2", 2, 1, []byte("there"))
		for want, d := range map[string]*fakeDev{"hello": sdev, "there": cdev} {
			select {
			case p := <-d.out:
				if string(p[28:]) != want {
					t.Errorf("%s: got %q", car, p[28:])
				}
			case <-time.After(3 * time.Second):
				t.Errorf("%s: %q did not arrive", car, want)
			}
		}
	}
}

func TestGREConfig(t *testing.T) {
	base := "[direct]\nrole = \"client\"\nremote_addr = \"192.0.2.1:3090\"\ntoken = \"t\"\nlocal_ip = \"10.200.0.2\"\npeer_ip = \"10.200.0.1\"\n"
	for car, many := range greCarriers {
		if _, err := loadCfgString(t, base+"carrier = \""+car+"\"\n"); err != nil {
			t.Errorf("%s: %v", car, err)
		}
		if _, err := loadCfgString(t, base+"paths = 4\ncarrier = \""+car+"\"\n"); (err == nil) != many {
			t.Errorf("%s with 4 paths: %v", car, err)
		}
	}
	// each address family belongs to its carriers
	for _, c := range []struct {
		car, addr string
		ok        bool
	}{{"gre", "192.0.2.1:1", true}, {"gre", "[2001:db8::1]:1", false}, {"gre6", "[2001:db8::1]:1", true}, {"gre6", "192.0.2.1:1", false}} {
		peers, _, err := rawPeers(&DirectConfig{Role: "client", Carrier: c.car, RemoteAddr: c.addr, Paths: 1})
		if (err == nil) != c.ok {
			t.Errorf("%s to %s: %v", c.car, c.addr, err)
		} else if c.ok && !peers[0].IP.Equal(net.ParseIP(map[bool]string{true: "2001:db8::1", false: "192.0.2.1"}[c.car == "gre6"])) {
			t.Errorf("%s to %s: peer %v", c.car, c.addr, peers[0])
		}
	}
}

func TestCTCarrierFamily(t *testing.T) {
	for _, c := range []struct {
		car, host string
		runs      bool
	}{{"gre", "192.0.2.1", true}, {"gre6", "192.0.2.1", false}, {"gre", "2001:db8::1", false}, {"gre6", "2001:db8::1", true},
		{"udp", "2001:db8::1", true}, {"fou", "2001:db8::1", true}, {"icmp", "2001:db8::1", false}, {"gre6", "a.example", true}} {
		if why := ctWrongFamily(c.car, c.host); (why == "") != c.runs {
			t.Errorf("%s to %s: %q", c.car, c.host, why)
		}
	}
	for _, car := range ctDirectCarriers {
		if ctName(car) == car {
			t.Errorf("%s has no name in the table", car)
		}
		if len("polct-"+car) > 15 {
			t.Errorf("%s: interface name too long", car)
		}
	}
}
