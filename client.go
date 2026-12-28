package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Client is the kharej side: it dials out to the server, keeps a warm pool of
// data conns (or a few mux sessions), and forwards whatever the server sends
// to the target address named in each open header.
type Client struct {
	cfg   *ClientConfig
	dial  func(context.Context, byte) (net.Conn, error)
	stats *Stats
	links atomic.Int32 // live links to the server: mux sessions, or 1 for the control channel
}

func NewClient(cfg *ClientConfig) *Client {
	return &Client{cfg: cfg, dial: newClientDialer(cfg), stats: NewStats()}
}

func (c *Client) Run() error {
	c.stats.Info = func() map[string]any {
		n := c.links.Load()
		return map[string]any{"transport": c.cfg.Transport, "remote": c.cfg.RemoteAddr,
			"server_connected": n > 0, "links": n, "encryption_differs": encryptionDiffers.Load()}
	}
	c.stats.Serve(c.cfg.WebPort)
	if isMux(c.cfg.Transport) {
		for i := 0; i < c.cfg.ConnectionPool; i++ {
			go c.muxLoop(i)
		}
		select {}
	}
	c.controlLoop()
	return nil
}

func (c *Client) connect(ctx context.Context, kind byte) (net.Conn, error) {
	conn, err := c.dial(ctx, kind)
	if err != nil {
		return nil, err
	}
	wrapped, err := clientHandshake(conn, c.cfg.Token, kind, c.cfg.Encryption)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return wrapped, nil
}

// ---- mux mode ----

func (c *Client) muxLoop(i int) {
	for {
		conn, err := c.connect(context.Background(), connMux)
		if err != nil {
			logf("warn", "mux #%d: %v (retry in %v)", i, err, c.cfg.RetryInterval)
			time.Sleep(c.cfg.RetryInterval)
			continue
		}
		sess := NewSessionTuned(conn, c.cfg.MuxFrameSize, c.cfg.MuxWindow, c.cfg.MuxMaxWindow, c.cfg.Heartbeat)
		logf("info", "mux #%d connected to %s", i, conn.RemoteAddr())
		c.links.Add(1)
		for {
			st, err := sess.Accept()
			if err != nil {
				break
			}
			go c.handle(st, st.openProto, st.openAddr, st.openSrc)
		}
		sess.Close()
		c.links.Add(-1)
		logf("warn", "mux #%d disconnected", i)
		time.Sleep(c.cfg.RetryInterval)
	}
}

// ---- pooled mode (tcp / ws / wss) ----

// controlDead is how many seconds in a row the control channel must look dead
// before it is replaced. A short stall is left alone: reconnecting costs more.
const controlDead = 8

// watchControl returns true once the control channel's path has died, or false
// when ctx ends first. The server can only ask for new data conns through this
// channel, and waiting for its heartbeats to be overdue (three of them, a
// minute) could leave visitors without a tunnel meanwhile.
// The client sends something regularly itself, and looks whether that is
// acknowledged (see connStalled); any server version just reads it.
func watchControl(ctx context.Context, ctl net.Conn, beat func()) bool {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	bad := 0
	for i := 1; ; i++ {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
		if connStalled(ctl) {
			if bad++; bad >= controlDead {
				return true
			}
			continue
		}
		bad = 0
		if i%int(sessionPing/time.Second) == 0 {
			beat()
		}
	}
}

func (c *Client) controlLoop() {
	for {
		ctx, cancel := context.WithCancel(context.Background())
		ctl, err := c.connect(ctx, connControl)
		if err != nil {
			cancel()
			logf("warn", "control: %v (retry in %v)", err, c.cfg.RetryInterval)
			time.Sleep(c.cfg.RetryInterval)
			continue
		}
		hb := c.cfg.Heartbeat
		ctl.SetReadDeadline(time.Now().Add(15 * time.Second))
		msg := make([]byte, 3)
		if _, err := io.ReadFull(ctl, msg); err == nil && msg[0] == ctlConfig {
			if v := binary.BigEndian.Uint16(msg[1:]); v > 0 {
				hb = time.Duration(v) * time.Second
			}
		}
		logf("info", "connected to %s (pool=%d, heartbeat=%v)", ctl.RemoteAddr(), c.cfg.ConnectionPool, hb)
		c.links.Add(1)

		for i := 0; i < c.cfg.ConnectionPool; i++ {
			go c.dataWorker(ctx, hb, true)
		}
		var wmu sync.Mutex
		beat := func() {
			wmu.Lock()
			defer wmu.Unlock()
			ctl.SetWriteDeadline(time.Now().Add(10 * time.Second))
			ctl.Write([]byte{ctlHeartbeat})
		}
		var stalled atomic.Bool
		go func() {
			if watchControl(ctx, ctl, beat) {
				stalled.Store(true)
				ctl.Close()
			}
		}()
		b := make([]byte, 1)
	loop:
		for {
			ctl.SetReadDeadline(time.Now().Add(3 * hb))
			if _, err := io.ReadFull(ctl, b); err != nil {
				break
			}
			switch b[0] {
			case ctlHeartbeat:
				beat()
			case ctlNeed:
				nb := make([]byte, 2)
				if _, err := io.ReadFull(ctl, nb); err != nil {
					break loop
				}
				n := int(binary.BigEndian.Uint16(nb))
				if n > 64 {
					n = 64
				}
				for i := 0; i < n; i++ {
					go c.dataWorker(ctx, hb, false)
				}
			}
		}
		cancel()
		ctl.Close()
		c.links.Add(-1)
		if stalled.Load() {
			// only this conn's path is known to be dead: a new one may work at
			// once, and visitors have no pooled conns until then
			logf("warn", "control channel gets no answer, reconnecting now")
			continue
		}
		logf("warn", "control channel lost, reconnecting in %v", c.cfg.RetryInterval)
		time.Sleep(c.cfg.RetryInterval)
	}
}

// dataWorker holds one idle data conn in the server's pool. Persistent workers
// redial as soon as their conn is used or dies; one-shot workers serve one visitor.
func (c *Client) dataWorker(ctx context.Context, hb time.Duration, persistent bool) {
	for ctx.Err() == nil {
		conn, err := c.connect(ctx, connData)
		if err != nil {
			if !persistent {
				return
			}
			logf("debug", "data conn: %v", err)
			select {
			case <-time.After(c.cfg.RetryInterval):
			case <-ctx.Done():
			}
			continue
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		proto, addr, src, err := waitHeader(conn, hb)
		if !stop() || err != nil { // ctx cancelled or conn died while idle
			conn.Close()
			if !persistent {
				return
			}
			continue
		}
		go c.handle(conn, proto, addr, src)
		if !persistent {
			return
		}
	}
}

func waitHeader(conn net.Conn, hb time.Duration) (proto byte, target, src string, err error) {
	defer conn.SetReadDeadline(time.Time{})
	b := make([]byte, 1)
	for {
		conn.SetReadDeadline(time.Now().Add(3 * hb))
		if _, err = io.ReadFull(conn, b); err != nil {
			return
		}
		if b[0] != protoPing {
			break
		}
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	proto = b[0]
	readStr := func() (string, error) {
		if _, e := io.ReadFull(conn, b); e != nil {
			return "", e
		}
		a := make([]byte, b[0])
		if _, e := io.ReadFull(conn, a); e != nil {
			return "", e
		}
		return string(a), nil
	}
	if target, err = readStr(); err != nil {
		return
	}
	if src, err = readStr(); err != nil {
		return
	}
	return proto, target, src, nil
}

// ---- forwarding to the real service ----

func (c *Client) handle(t io.ReadWriteCloser, proto byte, addr, src string) {
	switch proto {
	case protoTCP:
		dst, err := net.DialTimeout("tcp", addr, c.cfg.DialTimeout)
		if err != nil {
			logf("warn", "dial %s: %v", addr, err)
			resetConn(t) // the visitor sees a failed connection, not an empty answer
			return
		}
		tuneTCP(dst, &c.cfg.Common)
		if c.cfg.ProxyProtocol && src != "" {
			// the dialed conn's address, not addr: a hostname target
			// ("backend:443") has no IP, and the header would be skipped
			if hdr := buildProxyV2(src, dst.RemoteAddr().String()); hdr != nil {
				if _, err := dst.Write(hdr); err != nil {
					logf("warn", "proxy-protocol write %s: %v", addr, err)
					dst.Close()
					resetConn(t)
					return
				}
			}
		}
		pipe(t, dst, c.stats.Get(addr+"/tcp"))
	case protoUDP:
		c.handleUDP(t, addr)
	default:
		t.Close()
	}
}

func (c *Client) handleUDP(t io.ReadWriteCloser, addr string) {
	uc, err := net.Dial("udp", addr)
	if err != nil {
		logf("warn", "dial udp %s: %v", addr, err)
		t.Close()
		return
	}
	st := c.stats.Get(addr + "/udp")
	st.Active.Add(1)
	st.Total.Add(1)
	defer st.Active.Add(-1)
	// Traffic in either direction keeps the session: a visitor that only sends
	// (or a service that only sends) used to be cut off in the middle.
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	go func() { // service -> tunnel
		buf := make([]byte, 65535)
		for {
			until := time.Unix(0, last.Load()).Add(c.cfg.UDPIdle)
			uc.SetReadDeadline(until)
			n, err := uc.Read(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) && time.Unix(0, last.Load()).Add(c.cfg.UDPIdle).After(until) {
				continue // the visitor sent something meanwhile
			}
			if err != nil || writeDatagram(t, buf[:n]) != nil {
				t.Close()
				uc.Close()
				return
			}
			last.Store(time.Now().UnixNano())
			st.BytesOut.Add(int64(n))
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, err := readDatagram(t, buf)
		if err != nil {
			break
		}
		last.Store(time.Now().UnixNano())
		st.BytesIn.Add(int64(n))
		uc.Write(buf[:n])
	}
	t.Close()
	uc.Close()
}
