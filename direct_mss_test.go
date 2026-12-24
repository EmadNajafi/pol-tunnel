package main

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

// tcpPacket builds a TCP packet with correct checksums.
func tcpPacket(v6 bool, flags byte, opts []byte, payload int) []byte {
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	seg := make([]byte, 20+len(opts)+payload)
	rand.Read(seg[:12])
	seg[12], seg[13] = byte((20+len(opts))/4)<<4, flags
	copy(seg[20:], opts)
	rand.Read(seg[20+len(opts):])
	var ip []byte
	if v6 {
		ip = make([]byte, 40)
		ip[0], ip[6] = 0x60, 6
		binary.BigEndian.PutUint16(ip[4:], uint16(len(seg)))
		rand.Read(ip[8:40])
	} else {
		ip = make([]byte, 20)
		ip[0], ip[9] = 0x45, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(seg)))
		rand.Read(ip[12:20])
	}
	pkt := append(ip, seg...)
	binary.BigEndian.PutUint16(pkt[len(ip)+16:], ^tcpSum(pkt))
	return pkt
}

// tcpSum is the ones-complement sum of a packet's TCP part and pseudo header;
// 0xffff when the checksum in it is right.
func tcpSum(pkt []byte) uint16 {
	addrs, l4 := pkt[12:20], pkt[20:]
	if pkt[0]>>4 == 6 {
		addrs, l4 = pkt[8:40], pkt[40:]
	}
	s := uint32(6 + len(l4))
	for _, b := range [][]byte{addrs, l4} {
		for i := 0; i < len(b); i += 2 {
			s += uint32(b[i]) << 8
			if i+1 < len(b) {
				s += uint32(b[i+1])
			}
		}
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

func TestClampMSS(t *testing.T) {
	mss := func(v uint16) []byte { return []byte{2, 4, byte(v >> 8), byte(v)} }
	for _, c := range []struct {
		name         string
		v6           bool
		flags        byte
		opts         []byte
		at           int // where the MSS value is, inside the options
		mtu, fixed   int
		want         uint16
		untouchedToo bool
	}{
		{"syn", false, 2, mss(1460), 2, 1400, 0, 1360, false},
		{"syn-ack", false, 0x12, mss(1460), 2, 1400, 0, 1360, false},
		{"ipv6", true, 2, mss(1440), 2, 1400, 0, 1340, false},
		{"odd offset", false, 2, append([]byte{1}, mss(1460)...), 3, 1400, 0, 1360, false},
		{"after other options", false, 2, append([]byte{4, 2, 3, 3, 7}, mss(8960)...), 7, 1443, 0, 1403, false},
		{"fixed", false, 2, mss(1460), 2, 1400, 1200, 1200, false},
		{"already small", false, 2, mss(536), 2, 1400, 0, 536, true},
		{"not a syn", false, 0x10, mss(1460), 2, 1400, 0, 1460, true},
	} {
		pkt := tcpPacket(c.v6, c.flags, append([]byte(nil), c.opts...), 5)
		before := append([]byte(nil), pkt...)
		clampMSS(pkt, c.mtu, c.fixed)
		off := 20 + 20 + c.at
		if c.v6 {
			off += 20
		}
		if got := binary.BigEndian.Uint16(pkt[off:]); got != c.want {
			t.Errorf("%s: mss %d, want %d", c.name, got, c.want)
		}
		if tcpSum(pkt) != 0xffff {
			t.Errorf("%s: checksum is wrong afterwards", c.name)
		}
		if c.untouchedToo && !bytes.Equal(pkt, before) {
			t.Errorf("%s: the packet was changed", c.name)
		}
	}
	// whatever arrives, it must not crash
	for i := 0; i < 200000; i++ {
		b := make([]byte, rand.Intn(90))
		rand.Read(b)
		if len(b) > 13 {
			b[0] = []byte{0x45, 0x46, 0x4f, 0x60}[rand.Intn(4)]
			b[6], b[7], b[9] = byte(rand.Intn(2)*6), 0, 6
		}
		clampMSS(b, 1400, 0)
	}
}
