package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Server is the Iran side: it owns the public ports and waits for the client
// (kharej side) to dial in. Visitors hit a public port, and their traffic is
// sent to the client over a pooled data conn (tcp/ws) or a mux stream (*mux).
type Server struct {
	cfg   *ServerConfig
	ports []PortMap
	stats *Stats

	// non-mux mode
	ctlMu sync.Mutex
	ctl   net.Conn
	pool  chan net.Conn

	// mux mode
	sessMu   sync.Mutex
	sessions []*Session
	rr       int

	downMu sync.Mutex
	down   map[string]bool // public ports that could not be opened yet
}

func NewServer(cfg *ServerConfig) (*Server, error) {
	ports, err := ParsePorts(cfg.Ports)
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, ports: ports, stats: NewStats(), down: map[string]bool{}, pool: make(chan net.Conn, cfg.ChannelSize)}, nil
}

func (s *Server) Run() error {
	ln, err := Listen(s.cfg)
	if err != nil {
		return err
	}
	logf("info", "server listening on %s (transport=%s)", s.cfg.BindAddr, s.cfg.Transport)

	for _, pm := range s.ports {
		s.keepListening(pm, "tcp", s.listenTCP)
		if s.cfg.AcceptUDP {
			s.keepListening(pm, "udp", s.listenUDP)
		}
	}
	s.stats.Info = func() map[string]any {
		s.sessMu.Lock()
		n := len(s.sessions)
		s.sessMu.Unlock()
		s.ctlMu.Lock()
		connected := s.ctl != nil || n > 0
		s.ctlMu.Unlock()
		return map[string]any{"transport": s.cfg.Transport, "client_connected": connected, "pooled_conns": len(s.pool), "mux_sessions": n,
			"ports_down": s.portsDown()}
	}
	s.stats.Serve(s.cfg.WebPort)
	if !isMux(s.cfg.Transport) {
		go s.poolPinger()
	}

	return s.acceptTunnel(ln)
}

// acceptTunnel takes the client's conns until the listener is closed.
func (s *Server) acceptTunnel(ln TransportListener) error {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil {
			// out of file descriptors, or a conn that was gone before we took
			// it: ending the process would cut every user of the tunnel
			logf("error", "accept on the tunnel port: %v", err)
			time.Sleep(acceptPause)
			continue
		}
		go s.handleTunnelConn(c)
	}
}

func (s *Server) handleTunnelConn(raw net.Conn) {
	kind, c, err := serverHandshake(raw, s.cfg.Token, s.cfg.Encryption)
	if err != nil {
		logf("debug", "handshake from %s failed: %v", raw.RemoteAddr(), err)
		time.Sleep(time.Second) // don't give probers a fast oracle
		raw.Close()
		return
	}
	mux := isMux(s.cfg.Transport)
	switch {
	case kind == connMux && mux:
		sess := NewSessionTuned(c, s.cfg.MuxFrameSize, s.cfg.MuxWindow, s.cfg.MuxMaxWindow, s.cfg.Heartbeat)
		s.sessMu.Lock()
		s.sessions = append(s.sessions, sess)
		total := len(s.sessions)
		s.sessMu.Unlock()
		logf("info", "mux session up from %s (%d total)", c.RemoteAddr(), total)
		<-sess.Done()
		s.sessMu.Lock()
		for i, x := range s.sessions {
			if x == sess {
				s.sessions = append(s.sessions[:i], s.sessions[i+1:]...)
				break
			}
		}
		s.sessMu.Unlock()
		logf("info", "mux session from %s closed", c.RemoteAddr())
	case kind == connControl && !mux:
		s.runControl(c)
	case kind == connData && !mux:
		select {
		case s.pool <- c:
		default:
			logf("warn", "data pool full (channel_size=%d), dropping conn", cap(s.pool))
			c.Close()
		}
	default:
		logf("warn", "client %s uses a different transport mode, closing", c.RemoteAddr())
		c.Close()
	}
}

// ---- control channel (non-mux) ----

func (s *Server) runControl(c net.Conn) {
	s.ctlMu.Lock()
	if s.ctl != nil {
		logf("warn", "new control channel from %s replaces the old one", c.RemoteAddr())
		s.ctl.Close()
	}
	s.ctl = c
	s.ctlMu.Unlock()
	logf("info", "client connected from %s", c.RemoteAddr())
	// Pooled conns still here belong to the previous client instance and are
	// dead on its side; visitors handed one would fail. The new client only
	// dials its data conns after it reads the config message below, so
	// nothing of its own can be in the pool yet.
	s.drainPool()

	hb := s.cfg.Heartbeat
	cfgMsg := []byte{ctlConfig, 0, 0}
	binary.BigEndian.PutUint16(cfgMsg[1:], uint16(hb/time.Second))
	s.ctlWrite(c, cfgMsg)

	done := make(chan struct{})
	go func() { // heartbeat sender
		t := time.NewTicker(hb)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if s.ctlWrite(c, []byte{ctlHeartbeat}) != nil {
					c.Close()
					return
				}
			}
		}
	}()
	b := make([]byte, 1)
	for {
		c.SetReadDeadline(time.Now().Add(3 * hb))
		if _, err := io.ReadFull(c, b); err != nil {
			break
		}
	}
	close(done)
	c.Close()
	s.ctlMu.Lock()
	current := s.ctl == c
	if current {
		s.ctl = nil
	}
	s.ctlMu.Unlock()
	if current {
		s.drainPool() // the client is gone (not replaced): so are its data conns
	}
	logf("warn", "control channel from %s lost", c.RemoteAddr())
}

// drainPool closes every idle pooled data conn.
func (s *Server) drainPool() {
	for {
		select {
		case c := <-s.pool:
			c.Close()
		default:
			return
		}
	}
}

func (s *Server) ctlWrite(c net.Conn, b []byte) error {
	s.ctlMu.Lock()
	defer s.ctlMu.Unlock()
	c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.Write(b)
	return err
}

func (s *Server) requestConns(n int) {
	s.ctlMu.Lock()
	c := s.ctl
	s.ctlMu.Unlock()
	if c == nil {
		return
	}
	msg := []byte{ctlNeed, 0, 0}
	binary.BigEndian.PutUint16(msg[1:], uint16(n))
	s.ctlWrite(c, msg)
}

// poolPinger keeps idle pooled conns warm and weeds out dead ones.
func (s *Server) poolPinger() {
	// often enough that a conn whose path died is known to be bad (its last
	// ping is not acknowledged, see connStalled) before a visitor gets it
	t := time.NewTicker(min(s.cfg.Heartbeat, sessionPing))
	defer t.Stop()
	for range t.C {
		for i, n := 0, len(s.pool); i < n; i++ {
			var c net.Conn
			select {
			case c = <-s.pool:
			default:
			}
			if c == nil {
				break
			}
			if connStalled(c) {
				c.Close()
				continue
			}
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, err := c.Write([]byte{protoPing})
			c.SetWriteDeadline(time.Time{})
			if err != nil {
				c.Close()
				continue
			}
			select {
			case s.pool <- c:
			default:
				c.Close()
			}
		}
	}
}

func (s *Server) takeDataConn() (net.Conn, error) {
	for {
		select {
		case c := <-s.pool:
			if connStalled(c) {
				c.Close() // its path is dead; the visitor would only hang on it
				continue
			}
			return c, nil
		default:
		}
		break
	}
	s.requestConns(1) // ask the client for exactly one more (1:1, no request storms)
	select {
	case c := <-s.pool:
		return c, nil
	case <-time.After(s.cfg.DialTimeout):
		return nil, errNoConn
	}
}

// pickSession chooses the mux session for a new visitor: the least loaded one
// that answers. A session whose path went silent loses its users one by one,
// so by load alone it soon looked like the best choice and got every new
// visitor until it was finally closed, a minute or more later.
func (s *Server) pickSession() *Session {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	n := len(s.sessions)
	if n == 0 {
		return nil
	}
	s.rr++ // rotate the start, so ties are spread
	var best *Session
	var bestSilent time.Duration
	for i := 0; i < n; i++ {
		x := s.sessions[(s.rr+i)%n]
		if x.IsClosed() {
			continue
		}
		silent := x.silentFor()
		if silent < sessionSuspect {
			silent = 0 // answering
		}
		if best == nil || silent < bestSilent || (silent == bestSilent && x.NumStreams() < best.NumStreams()) {
			best, bestSilent = x, silent
		}
	}
	return best
}

// open returns a tunnel stream to the client that will forward to target.
func (s *Server) open(proto byte, target, src string) (io.ReadWriteCloser, error) {
	if isMux(s.cfg.Transport) {
		for attempt := 0; attempt < 3; attempt++ {
			best := s.pickSession()
			if best == nil {
				break
			}
			if st, err := best.Open(proto, target, src); err == nil {
				return st, nil
			} // it closed under us: try another
		}
		return nil, errNoConn
	}
	for attempt := 0; attempt < 3; attempt++ {
		c, err := s.takeDataConn()
		if err != nil {
			return nil, err
		}
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		err = writeOpenHeader(c, proto, target, src)
		c.SetWriteDeadline(time.Time{})
		if err == nil {
			return c, nil
		}
		c.Close()
	}
	return nil, errNoConn
}

// ---- public ports ----

const acceptPause = time.Second

// portRetry is how often a public port that could not be opened is tried again.
var portRetry = 5 * time.Second

// keepListening opens a public port, and keeps trying when it cannot (usually
// because another program holds it). One such port used to stop the whole
// tunnel, and every other port with it.
func (s *Server) keepListening(pm PortMap, proto string, listen func(PortMap) error) {
	err := listen(pm)
	if err == nil {
		return
	}
	name := pm.Listen + "/" + proto
	logf("error", "port %s cannot be opened: %v — the other ports work; trying again every %v", name, err, portRetry)
	s.downMu.Lock()
	s.down[name] = true
	s.downMu.Unlock()
	go func() {
		for {
			time.Sleep(portRetry)
			if listen(pm) == nil {
				break
			}
		}
		s.downMu.Lock()
		delete(s.down, name)
		s.downMu.Unlock()
		logf("info", "port %s is open now", name)
	}()
}

// portsDown lists the public ports that are not open right now.
func (s *Server) portsDown() []string {
	s.downMu.Lock()
	defer s.downMu.Unlock()
	out := make([]string, 0, len(s.down))
	for name := range s.down {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (s *Server) listenTCP(pm PortMap) error {
	ln, err := net.Listen("tcp", pm.Listen)
	if err != nil {
		return err
	}
	st := s.stats.Get(pm.Listen + "/tcp")
	logf("info", "forwarding tcp %s -> client %s", pm.Listen, pm.Target)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				logf("error", "accept %s: %v", pm.Listen, err)
				time.Sleep(time.Second)
				continue
			}
			tuneTCP(c, &s.cfg.Common)
			go func() {
				t, err := s.open(protoTCP, pm.Target, c.RemoteAddr().String())
				if err != nil {
					logf("warn", "%s: %v", pm.Listen, err)
					resetConn(c)
					return
				}
				pipe(c, t, st)
			}()
		}
	}()
	return nil
}

// maxUDPPeers bounds the visitors one forwarded UDP port tracks at a time
// (each holds a tunnel stream, a queue and two goroutines until it goes idle).
const maxUDPPeers = 4096

type udpPeer struct {
	stream io.ReadWriteCloser // nil until the tunnel stream is open
	out    chan []byte
	gone   chan struct{} // closed when the peer is dropped
	last   atomic.Int64  // unix nanos of the last datagram, in either direction
}

func (s *Server) listenUDP(pm PortMap) error {
	laddr, err := net.ResolveUDPAddr("udp", pm.Listen)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return err
	}
	st := s.stats.Get(pm.Listen + "/udp")
	logf("info", "forwarding udp %s -> client %s", pm.Listen, pm.Target)
	var mu sync.Mutex
	peers := map[string]*udpPeer{}
	drop := func(key string, p *udpPeer) { // safe to call more than once
		mu.Lock()
		if peers[key] != p {
			mu.Unlock()
			return
		}
		delete(peers, key)
		close(p.gone)
		st.Active.Add(-1)
		stream := p.stream
		mu.Unlock()
		if stream != nil {
			stream.Close()
		}
	}

	go func() { // idle reaper
		for range time.Tick(s.cfg.UDPIdle / 2) {
			idle := map[string]*udpPeer{}
			mu.Lock()
			for k, p := range peers {
				if time.Since(time.Unix(0, p.last.Load())) > s.cfg.UDPIdle {
					idle[k] = p
				}
			}
			mu.Unlock()
			for k, p := range idle {
				drop(k, p)
			}
		}
	}()

	// serve opens one visitor's tunnel stream and carries its datagrams. It has
	// its own goroutine: opening can wait for the client, and doing that in the
	// socket's read loop froze every other visitor on the port meanwhile.
	serve := func(key string, p *udpPeer, addr *net.UDPAddr) {
		defer drop(key, p)
		stream, err := s.open(protoUDP, pm.Target, key)
		if err != nil {
			logf("warn", "udp %s: %v", pm.Listen, err)
			return
		}
		mu.Lock()
		if peers[key] != p { // went idle while we waited
			mu.Unlock()
			stream.Close()
			return
		}
		p.stream = stream
		mu.Unlock()
		go func() { // tunnel -> visitor
			defer drop(key, p)
			rb := make([]byte, 65535)
			for {
				n, err := readDatagram(stream, rb)
				if err != nil {
					return
				}
				p.last.Store(time.Now().UnixNano())
				st.BytesOut.Add(int64(n))
				uc.WriteToUDP(rb[:n], addr)
			}
		}()
		for { // visitor -> tunnel
			select {
			case pkt := <-p.out:
				if writeDatagram(stream, pkt) != nil {
					return
				}
				st.BytesIn.Add(int64(len(pkt)))
			case <-p.gone:
				return
			}
		}
	}

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := uc.ReadFromUDP(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					logf("error", "udp %s: %v", pm.Listen, err)
					return
				}
				time.Sleep(10 * time.Millisecond) // a passing socket error
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			key := addr.String()
			mu.Lock()
			p := peers[key]
			if p == nil {
				if len(peers) >= maxUDPPeers {
					// a flood of datagrams from made-up sources must not grow state without bound
					mu.Unlock()
					logf("debug", "udp %s: %d peers already, dropping a new one", pm.Listen, maxUDPPeers)
					continue
				}
				p = &udpPeer{out: make(chan []byte, s.cfg.ChannelSize), gone: make(chan struct{})}
				peers[key] = p
				st.Active.Add(1)
				st.Total.Add(1)
				go serve(key, p, addr)
			}
			p.last.Store(time.Now().UnixNano())
			mu.Unlock()
			select {
			case p.out <- pkt:
			default: // queue full: drop, like a real UDP link would
			}
		}
	}()
	return nil
}
