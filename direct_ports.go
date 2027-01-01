package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Port forwarding over a direct tunnel: users connect to a port of this server
// and reach a service behind the tunnel, with no firewall rules to write.
//
//	"443"                                     :443  -> peer_ip:443
//	"8080=80"                                 :8080 -> peer_ip:80
//	"443=10.200.0.2:443|10.200.1.2:443"       :443  -> two servers, shared
//
// The syntax is the reverse tunnel's (see ParsePorts), except that a target
// without an address is the peer's tunnel address, and that several targets
// can share one port.

// DirectPort is one public port and the services behind it.
type DirectPort struct {
	Listen  string
	Targets []string // "host:port"
}

// ParseDirectPorts reads the ports of a [direct] section.
func ParseDirectPorts(entries []string, peerIP string) ([]DirectPort, error) {
	var out []DirectPort
	seen := map[string]bool{}
	for _, raw := range entries {
		e := strings.TrimSpace(raw)
		if e == "" {
			continue
		}
		lhs, rhs, shared := strings.Cut(e, "=")
		alts := []string{e}
		if shared {
			alts = nil
			for _, a := range strings.Split(rhs, "|") {
				if a = strings.TrimSpace(a); a == "" {
					return nil, fmt.Errorf("ports entry %q: empty target", raw)
				}
				alts = append(alts, lhs+"="+a)
			}
		}
		var ports []DirectPort
		for i, a := range alts {
			maps, err := parsePortEntry(a, peerIP)
			if err != nil {
				return nil, fmt.Errorf("ports entry %q: %v", raw, err)
			}
			for j, m := range maps {
				if i == 0 {
					ports = append(ports, DirectPort{Listen: m.Listen})
				}
				ports[j].Targets = append(ports[j].Targets, m.Target)
			}
		}
		for _, p := range ports {
			if seen[p.Listen] {
				return nil, fmt.Errorf("listen address %s used twice", p.Listen)
			}
			seen[p.Listen] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// loadDirectPorts reads the port settings of a [direct] section.
func loadDirectPorts(d *DirectConfig, sec section) error {
	switch p := strings.ToLower(sec.str("port_protocol", "")); p {
	case "", "tcp":
		d.TCP, d.UDP = true, sec.boolean("accept_udp", false) && p == ""
	case "udp":
		d.UDP = true
	case "both":
		d.TCP, d.UDP = true, true
	default:
		return fmt.Errorf("direct.port_protocol must be tcp, udp or both; got %q", p)
	}
	entries, _ := sec["ports"].([]string)
	var err error
	d.Ports, err = ParseDirectPorts(entries, d.PeerIP)
	return err
}

// checkDirectPorts refuses a public port that the tunnel itself needs.
func checkDirectPorts(d *DirectConfig) error {
	own := d.BindAddr
	if d.Role == "client" {
		own = d.RemoteAddr // pck and sni use the same port number on both ends
	}
	_, ps, _ := net.SplitHostPort(own)
	first, err := strconv.Atoi(ps)
	if err != nil {
		return nil
	}
	clash := false
	switch d.Carrier {
	case "udp", "spoof", "fou", "gue":
		clash = d.UDP && d.Role == "server"
	case "pck", "sni":
		clash = d.TCP
	}
	for _, p := range d.Ports {
		_, ps, _ := net.SplitHostPort(p.Listen)
		if n, _ := strconv.Atoi(ps); clash && n >= first && n < first+d.Paths {
			return fmt.Errorf("direct: port %d is the tunnel's own port, it cannot be forwarded too", n)
		}
	}
	return nil
}

const (
	backendPause    = 20 * time.Second // a server that does not answer gets no new users for this long
	backendDial     = 10 * time.Second // wait for a connection when there is no other server to try
	backendDialNext = 3 * time.Second  // and when there is
)

// backendUDPSilent is how long a UDP user may go without any answer before
// another server is tried (only when a port has several).
var backendUDPSilent = 10 * time.Second

// backend is one service behind a public port.
type backend struct {
	addr   string
	host   string
	active atomic.Int64
	paused atomic.Int64 // unix nanos until which it is passed over
}

func (b *backend) pause() { b.paused.Store(time.Now().Add(backendPause).UnixNano()) }

// orderBackends lists the servers to try for a new user: the ones that answer
// first, and among those the one with the fewest users.
func orderBackends(bs []*backend) []*backend {
	if len(bs) == 1 {
		return bs
	}
	now := time.Now().UnixNano()
	type entry struct {
		b      *backend
		paused bool
		active int64
	}
	es := make([]entry, len(bs)) // a snapshot: the counters move while we sort
	for i, b := range bs {
		es[i] = entry{b, b.paused.Load() > now, b.active.Load()}
	}
	less := func(a, b entry) bool {
		if a.paused != b.paused {
			return b.paused
		}
		return a.active < b.active
	}
	for i := 1; i < len(es); i++ { // a handful of entries: insertion sort, stable
		for j := i; j > 0 && less(es[j], es[j-1]); j-- {
			es[j], es[j-1] = es[j-1], es[j]
		}
	}
	out := make([]*backend, len(es))
	for i, e := range es {
		out[i] = e.b
	}
	return out
}

// directForwarder serves the public ports of a direct tunnel.
type directForwarder struct {
	portKeeper
	peerIP string
	alive  func() bool // whether the tunnel to peerIP works right now
	stats  *Stats
	idle   time.Duration // UDP
	warned sync.Map      // what was warned about -> when, so a busy port does not flood the log
}

func newDirectForwarder(peerIP string, alive func() bool, stats *Stats) *directForwarder {
	return &directForwarder{peerIP: peerIP, alive: alive, stats: stats, idle: 60 * time.Second}
}

func (f *directForwarder) start(ports []DirectPort, tcp, udp bool) {
	for _, p := range ports {
		p := p
		if tcp {
			f.keepOpen(p.Listen, "tcp", func() error { return f.listenTCP(p) })
		}
		if udp {
			f.keepOpen(p.Listen, "udp", func() error { return f.listenUDP(p) })
		}
	}
}

func (f *directForwarder) backends(p DirectPort) []*backend {
	var bs []*backend
	for _, t := range p.Targets {
		host, _, _ := net.SplitHostPort(t)
		bs = append(bs, &backend{addr: t, host: host})
	}
	return bs
}

// usable reports whether there is any point in trying b now. Only our own
// tunnel's state is known here; another tunnel's server is found out by trying.
func (f *directForwarder) usable(b *backend) bool { return b.host != f.peerIP || f.alive() }

var errTunnelDown = errors.New("the tunnel is not up")

// dial connects a new user to one of the servers. The caller owns one count of
// the returned backend's active.
func (f *directForwarder) dial(bs []*backend) (net.Conn, *backend, error) {
	err := errTunnelDown
	order := orderBackends(bs)
	for i, b := range order {
		if !f.usable(b) {
			continue
		}
		wait := backendDial
		if i < len(order)-1 {
			wait = backendDialNext
		}
		b.active.Add(1) // counted from here on, so a burst of users is spread
		c, derr := (&net.Dialer{Timeout: wait, KeepAlive: 30 * time.Second}).DialContext(context.Background(), "tcp", b.addr)
		if derr == nil {
			b.paused.Store(0)
			return c, b, nil
		}
		b.active.Add(-1)
		b.pause()
		if errors.Is(derr, syscall.ECONNREFUSED) {
			f.hintRefused(b)
		}
		err = derr
	}
	return nil, nil, err
}

// hintRefused explains the usual first mistake: over a reverse tunnel the
// service may listen on 127.0.0.1 only, over a direct one it may not.
func (f *directForwarder) hintRefused(b *backend) {
	f.warnOnce(b.addr, 10*time.Minute, "%s refused the connection: is the service running there, and listening on 0.0.0.0 or %s (not only on 127.0.0.1)?", b.addr, b.host)
}

func (f *directForwarder) warnOnce(what string, every time.Duration, format string, args ...any) {
	if v, ok := f.warned.Load(what); ok && time.Since(v.(time.Time)) < every {
		return
	}
	f.warned.Store(what, time.Now())
	logf("warn", format, args...)
}

func (f *directForwarder) listenTCP(p DirectPort) error {
	ln, err := net.Listen("tcp", p.Listen)
	if err != nil {
		return err
	}
	bs := f.backends(p)
	st := f.stats.Get(p.Listen + "/tcp")
	logf("info", "forwarding tcp %s -> %s", p.Listen, strings.Join(p.Targets, " | "))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				logf("error", "accept %s: %v", p.Listen, err)
				time.Sleep(acceptPause)
				continue
			}
			go func() {
				t, b, err := f.dial(bs)
				if err != nil {
					f.warnOnce(p.Listen, 10*time.Second, "%s: user refused: %v", p.Listen, err)
					resetConn(c)
					return
				}
				defer b.active.Add(-1)
				pipe(c, t, st)
			}()
		}
	}()
	return nil
}

// udpFlow is one UDP user of a public port.
type udpFlow struct {
	key  string
	user *net.UDPAddr

	mu    sync.Mutex
	conn  *net.UDPConn // to the chosen server
	b     *backend
	ended bool

	last    atomic.Int64 // unix nanos of the last datagram, either way
	waiting atomic.Int64 // unix nanos since which the user has had no answer; 0 = answered
}

func (f *directForwarder) listenUDP(p DirectPort) error {
	laddr, err := net.ResolveUDPAddr("udp", p.Listen)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return err
	}
	bigBuffers(uc, 4<<20)
	bs := f.backends(p)
	st := f.stats.Get(p.Listen + "/udp")
	logf("info", "forwarding udp %s -> %s", p.Listen, strings.Join(p.Targets, " | "))

	var mu sync.Mutex
	flows := map[string]*udpFlow{}
	end := func(fl *udpFlow) {
		mu.Lock()
		if flows[fl.key] == fl {
			delete(flows, fl.key)
		}
		mu.Unlock()
		fl.mu.Lock()
		if !fl.ended {
			fl.ended = true
			st.Active.Add(-1)
			if fl.conn != nil {
				fl.conn.Close()
				fl.b.active.Add(-1)
			}
		}
		fl.mu.Unlock()
	}

	// connect points a flow at a server; called with fl.mu held. Opening a UDP
	// socket asks nobody, so it cannot block the port's other users.
	connect := func(fl *udpFlow) bool {
		if fl.conn != nil {
			fl.conn.Close()
			fl.b.active.Add(-1)
			fl.conn, fl.b = nil, nil
		}
		for _, b := range orderBackends(bs) {
			if !f.usable(b) {
				continue
			}
			c, err := net.Dial("udp", b.addr)
			if err != nil {
				b.pause()
				continue
			}
			conn := c.(*net.UDPConn)
			bigBuffers(conn, 1<<20)
			fl.conn, fl.b = conn, b
			b.active.Add(1)
			go func() { // answers
				buf := make([]byte, 65535)
				for {
					n, err := conn.Read(buf)
					if errors.Is(err, net.ErrClosed) {
						return
					}
					if err != nil { // "refused": the service may be restarting
						time.Sleep(50 * time.Millisecond)
						continue
					}
					fl.last.Store(time.Now().UnixNano())
					fl.waiting.Store(0)
					st.BytesOut.Add(int64(n))
					uc.WriteToUDP(buf[:n], fl.user)
				}
			}()
			return true
		}
		return false
	}

	go func() { // idle users
		for range time.Tick(f.idle / 2) {
			var idle []*udpFlow
			mu.Lock()
			for _, fl := range flows {
				if time.Since(time.Unix(0, fl.last.Load())) > f.idle {
					idle = append(idle, fl)
				}
			}
			mu.Unlock()
			for _, fl := range idle {
				end(fl)
			}
		}
	}()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := uc.ReadFromUDP(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					logf("error", "udp %s: %v", p.Listen, err)
					return
				}
				time.Sleep(10 * time.Millisecond) // a passing socket error
				continue
			}
			key := addr.String()
			mu.Lock()
			fl := flows[key]
			if fl == nil {
				if len(flows) >= maxUDPPeers {
					mu.Unlock()
					logf("debug", "udp %s: %d peers already, dropping a new one", p.Listen, maxUDPPeers)
					continue
				}
				fl = &udpFlow{key: key, user: addr}
				flows[key] = fl
				st.Active.Add(1)
				st.Total.Add(1)
			}
			mu.Unlock()
			now := time.Now().UnixNano()
			fl.last.Store(now)
			since := fl.waiting.Load()
			if since == 0 {
				fl.waiting.Store(now)
			}
			fl.mu.Lock()
			switch {
			case fl.ended:
			case fl.conn == nil:
				connect(fl)
			case len(bs) > 1 && since != 0 && now-since > int64(backendUDPSilent):
				// many programs keep one source port for good, so the user would
				// stay with a dead server for as long as they keep trying
				fl.b.pause()
				connect(fl)
				fl.waiting.Store(now)
			}
			if fl.conn != nil && !fl.ended {
				fl.conn.Write(buf[:n])
				st.BytesIn.Add(int64(n))
			}
			fl.mu.Unlock()
		}
	}()
	return nil
}
