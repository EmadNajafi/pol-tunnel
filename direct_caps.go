package main

import (
	"fmt"
	"time"
)

// What the two ends tell each other about themselves (see fec.go), and what
// follows from it: whether recovery packets are sent, and the room they need.

const (
	capsTries   = 10 // questions sent to a peer that does not answer (one a second)
	capsVersion = 1
)

// fecScheme is what one side is set to; the zero value is off.
type fecScheme struct{ data, parity int }

func (s fecScheme) on() bool { return s.data > 0 && s.parity > 0 }
func (s fecScheme) valid() bool {
	return s.data >= 1 && s.data <= fecMaxData && s.parity >= 1 && s.parity <= fecMaxParity
}

func (e *directEngine) ownFEC() fecScheme { return fecScheme{e.cfg.FECData, e.cfg.FECParity} }

func (e *directEngine) sendCaps(path int, wantAnswer bool) {
	s := e.ownFEC()
	msg := []byte{ctlMarker, ctlCaps, 0, capsVersion, byte(s.data), byte(s.parity)}
	if wantAnswer {
		msg[2] = 1
	}
	e.sendData(msg, path)
}

// askCaps runs once a second while the tunnel is up.
func (e *directEngine) askCaps() {
	e.mu.RLock()
	k := e.keys
	e.mu.RUnlock()
	if k == nil || k.capsKnown.Load() || k.capsAsked.Load() >= capsTries {
		return
	}
	if k.capsAsked.Add(1) == capsTries && e.ownFEC().on() {
		logf("warn", "direct: the other server runs an older pol that does not know lost-packet recovery (fec_data); the tunnel works without it — update pol there")
	}
	e.sendCaps(0, true)
}

func (e *directEngine) handleCaps(rx rxPacket, path int) {
	if rx.plain[2] == 1 {
		e.sendCaps(path, false)
	}
	if !rx.keys.capsKnown.CompareAndSwap(false, true) {
		return
	}
	s := e.ownFEC()
	if !s.on() {
		if s = (fecScheme{int(rx.plain[4]), int(rx.plain[5])}); !s.valid() {
			return
		}
	}
	e.reserveFEC()
	k := rx.keys
	k.enc.Store(newFECEncoder(s.data, s.parity, func(msg []byte) {
		// its own choice of path, so a path that loses everything does not
		// take a group's packets and their recovery packets together
		e.sendWith(k, msg, int(e.fecPath.Add(1))%len(e.paths), false)
	}))
	logf("info", "direct: lost-packet recovery on: %d extra for every %d packets", s.parity, s.data)
}

// reserveFEC makes room for the header of recovery packets. It stays reserved
// when a session ends, so the MTU does not jump at every new handshake.
func (e *directEngine) reserveFEC() {
	e.mu.Lock()
	was := e.fecRoom
	e.fecRoom = true
	e.mu.Unlock()
	if !was {
		e.applyMTU()
	}
}

// applyMTU sets the interface MTU from the datagram size the route carries.
func (e *directEngine) applyMTU() {
	e.mtuMu.Lock()
	defer e.mtuMu.Unlock()
	e.mu.RLock()
	mtu, old := e.routeSize-directOverhead, e.mtu
	if e.fecRoom {
		mtu -= fecOverhead
	}
	e.mu.RUnlock()
	if mtu == old {
		return
	}
	if err := e.dev.setMTU(mtu); err != nil {
		logf("warn", "direct: set mtu %d: %v", mtu, err)
		return
	}
	e.mu.Lock()
	e.mtu = mtu
	e.mu.Unlock()
	logf("info", "direct: interface mtu %d -> %d", old, mtu)
}

// peerAlive reports whether the other server was heard from recently. Each
// side sends something at least every directKeepalive.
func (e *directEngine) peerAlive() bool {
	return e.isUp() && time.Since(time.Unix(0, e.lastRecvNs.Load())) < directRehandshakeOld
}

// info is the direct tunnel's part of the status panel.
func (e *directEngine) info() map[string]any {
	in, out := e.tunIn.Load(), e.tunOut.Load() // Iran to Kharej, Kharej to Iran
	if e.cfg.Role != "server" {
		in, out = out, in
	}
	m := map[string]any{"carrier": e.cfg.Carrier, "peer_connected": e.peerAlive(), "mtu": e.currentMTU(),
		"bytes_in": in, "bytes_out": out, "rebuilt_packets": e.rebuilt.Load(), "fec": ""}
	e.mu.RLock()
	k := e.keys
	e.mu.RUnlock()
	if k != nil {
		if enc := k.enc.Load(); enc != nil {
			m["fec"] = fmt.Sprintf("%d+%d", enc.data, enc.parity)
		}
	}
	return m
}
