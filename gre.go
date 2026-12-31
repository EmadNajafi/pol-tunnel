package main

import (
	"encoding/binary"
	"net"
	"sync/atomic"
)

// The GRE family of direct carriers. A tunnel datagram travels the way a
// packet of an ordinary kernel tunnel does (ip link add ... type gre), so
// routes that let such tunnels through let this one through as well:
//
//	gre     IPv4 | GRE | inner IPv4 | datagram          IP protocol 47
//	grekey  the same, with a GRE key (one per path)
//	gretap  IPv4 | GRE | Ethernet | inner IPv4 | datagram
//	ipip    IPv4 | inner IPv4 | datagram                IP protocol 4
//	fou     IPv4 | UDP | GRE | inner IPv4 | datagram
//	gue     IPv4 | UDP | GUE | GRE | inner IPv4 | datagram
//	gre6    IPv6 | GRE | inner IPv4 | datagram
//
// Unlike the kernel's tunnels the content is encrypted: the datagram is the
// same sealed one every carrier moves. That also means both ends must be pol.
//
// This file only builds and takes apart the bytes, without any I/O. The raw
// sockets are in gre_linux.go; fou and gue use ordinary UDP sockets.

const (
	ipProtoIPIP  = 4
	ipProtoGRE   = 47
	ipProtoInner = 253 // "for experimentation" (RFC 3692): what the inner packet carries

	greTypeIPv4 = 0x0800
	greTypeEth  = 0x6558 // transparent Ethernet bridging
	greFlagC    = 0x8000
	greFlagK    = 0x2000
	greFlagS    = 0x1000

	ethHeader = 14
)

// greCarriers are the carriers above; true: several paths are possible,
// because something in the packet tells them apart.
var greCarriers = map[string]bool{
	"gre": false, "grekey": true, "gretap": false, "ipip": false, "gre6": false, "fou": true, "gue": true,
}

// greCodec wraps and unwraps the datagrams of one path.
type greCodec struct {
	gue, gre, key, eth bool
	keyVal             uint32
	src, dst           [4]byte // the inner packet's addresses: the tunnel's own
	id                 atomic.Uint32
}

func newGRECodec(carrier string, key uint32, localIP, peerIP string) *greCodec {
	g := &greCodec{
		gue: carrier == "gue", gre: carrier != "ipip", key: carrier == "grekey", eth: carrier == "gretap", keyVal: key,
	}
	copy(g.src[:], net.ParseIP(localIP).To4())
	copy(g.dst[:], net.ParseIP(peerIP).To4())
	return g
}

// overhead is what wrap adds in front of a datagram.
func (g *greCodec) overhead() int {
	n := 20
	if g.gue {
		n += 4
	}
	if g.gre {
		n += 4
	}
	if g.key {
		n += 4
	}
	if g.eth {
		n += ethHeader
	}
	return n
}

// wrap appends the headers and payload to b.
func (g *greCodec) wrap(b, payload []byte) []byte {
	if g.gue {
		b = append(b, 0, ipProtoGRE, 0, 0) // version 0, a data message, no options
	}
	if g.gre {
		var flags uint16
		typ := uint16(greTypeIPv4)
		if g.key {
			flags = greFlagK
		}
		if g.eth {
			typ = greTypeEth
		}
		b = appendU16(appendU16(b, flags), typ)
		if g.key {
			b = binary.BigEndian.AppendUint32(b, g.keyVal)
		}
	}
	if g.eth {
		// locally administered addresses made of the tunnel's IPs
		b = append(b, 0x02, 0, g.dst[0], g.dst[1], g.dst[2], g.dst[3], 0x02, 0, g.src[0], g.src[1], g.src[2], g.src[3], 0x08, 0x00)
	}
	at := len(b)
	b = append(b, 0x45, 0)
	b = appendU16(b, uint16(20+len(payload)))
	b = appendU16(b, uint16(g.id.Add(1)))
	b = append(b, 0, 0, 64, ipProtoInner, 0, 0)
	b = append(append(b, g.src[:]...), g.dst[:]...)
	binary.BigEndian.PutUint16(b[at+10:], checksum(b[at:]))
	return append(b, payload...)
}

// unwrap returns the datagram in p, which starts after the outer IP (and UDP)
// header; false when it is not one of this path's.
func (g *greCodec) unwrap(p []byte) ([]byte, bool) {
	if g.gue {
		if len(p) < 4 || p[0]&0xe0 != 0 || p[1] != ipProtoGRE {
			return nil, false
		}
		n := 4 + int(p[0]&0x1f)*4 // options are skipped
		if len(p) < n {
			return nil, false
		}
		p = p[n:]
	}
	if g.gre {
		if len(p) < 4 {
			return nil, false
		}
		flags, typ := binary.BigEndian.Uint16(p), binary.BigEndian.Uint16(p[2:])
		want := uint16(greTypeIPv4)
		if g.eth {
			want = greTypeEth
		}
		// only the fields of RFC 2890, version 0; the key must be there or not
		// as this carrier has it, so gre and grekey do not take each other's
		if flags&^(greFlagC|greFlagK|greFlagS) != 0 || typ != want || (flags&greFlagK != 0) != g.key {
			return nil, false
		}
		n := 4
		if flags&greFlagC != 0 {
			n += 4
		}
		if g.key {
			if len(p) < n+4 || binary.BigEndian.Uint32(p[n:]) != g.keyVal {
				return nil, false
			}
			n += 4
		}
		if flags&greFlagS != 0 {
			n += 4
		}
		if len(p) < n {
			return nil, false
		}
		p = p[n:]
	}
	if g.eth {
		if len(p) < ethHeader || p[12] != 0x08 || p[13] != 0x00 {
			return nil, false
		}
		p = p[ethHeader:]
	}
	if len(p) < 20 || p[0] != 0x45 || p[9] != ipProtoInner {
		return nil, false
	}
	total := int(binary.BigEndian.Uint16(p[2:]))
	if total <= 20 || total > len(p) {
		return nil, false
	}
	return p[20:total], true
}

// greUDP is the fou and gue carriers: the wrapped packet in a UDP datagram.
type greUDP struct {
	*udpIO
	g *greCodec
}

func (u *greUDP) send(p []byte, dst *net.UDPAddr) error {
	bp := directPktPool.Get().(*[]byte)
	b := u.g.wrap((*bp)[:0], p)
	err := u.udpIO.send(b, dst)
	*bp = b[:0]
	directPktPool.Put(bp)
	return err
}

func (u *greUDP) recv(buf []byte) (int, *net.UDPAddr, error) {
	for {
		n, src, err := u.udpIO.recv(buf)
		if err != nil {
			return 0, nil, err
		}
		if p, ok := u.g.unwrap(buf[:n]); ok {
			return copy(buf, p), src, nil
		}
	}
}
