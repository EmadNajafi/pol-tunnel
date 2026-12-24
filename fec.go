package main

import (
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

// Lost-packet recovery (FEC) for direct tunnels.
//
// After every group of fec_data packets the sender adds up to fec_parity
// recovery packets, and the receiver rebuilds that many lost ones without
// asking for them again: games and calls on a lossy route lose far fewer
// packets, for fec_parity/fec_data more traffic. Off by default.
//
// Data packets do not change at all. They are sent at once and look as they
// always did; a group is named by the AEAD counters of its packets. Recovery
// packets are control messages inside sealed DATA packets, so they are
// authenticated like everything else, and a rebuilt packet goes through the
// same replay check as one that arrived:
//
//	0x00 | 0x04 | row | 0 | first counter[8] | which of the 64 from it[8] | parity
//
// The parity covers "length[2] | packet", padded with zeros to the longest of
// the group. The code is Reed-Solomon over GF(256) with a Cauchy matrix scaled
// so that the first row is all ones: a plain XOR, enough for a single loss.
//
// The two ends agree with a capability message sent when a session starts:
//
//	0x00 | 0x03 | answer wanted | version | data | parity
//
// A side that has no setting of its own uses what the other one announced, so
// the setting is needed on one server only. A peer that never answers is an
// older pol: nothing is added for it.

const (
	ctlCaps byte = 0x03
	ctlFEC  byte = 0x04

	fecHdr       = 20
	fecOverhead  = fecHdr + 2 // what a recovery packet is larger than the largest packet it covers
	fecMaxData   = 32
	fecMaxParity = 16
	fecSpan      = 64  // counters one group may span
	fecKeep      = 512 // received packets kept for rebuilding others
	fecGroups    = 16  // incomplete groups kept

	fecFlush = 8 * time.Millisecond // a group that does not fill up is closed after this
)

// ---- GF(256), polynomial x^8+x^4+x^3+x^2+1 ----

var (
	gfExp [510]byte
	gfLog [256]byte
	gfTab [256][256]byte // products
	// fecCoef[row][column] of the parity matrix
	fecCoef [fecMaxParity][fecMaxData]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i], gfExp[i+255] = byte(x), byte(x)
		gfLog[x] = byte(i)
		if x <<= 1; x > 255 {
			x ^= 0x11d
		}
	}
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			gfTab[a][b] = gfExp[int(gfLog[a])+int(gfLog[b])]
		}
	}
	// Cauchy: 1/(x_r + y_c) with all x and y different. Every square part of
	// it can be inverted, also after scaling the columns.
	for c := 0; c < fecMaxData; c++ {
		first := gfInv(byte(fecMaxParity ^ (c + 2*fecMaxParity) ^ fecMaxParity))
		for r := 0; r < fecMaxParity; r++ {
			fecCoef[r][c] = gfTab[gfInv(byte(r^(c+2*fecMaxParity)))][gfInv(first)]
		}
	}
}

func gfInv(a byte) byte { return gfExp[255-int(gfLog[a])] }

// gfMulAdd adds c*src to dst, which is at least as long.
func gfMulAdd(dst, src []byte, c byte) {
	if c == 0 {
		return
	}
	dst = dst[:len(src)]
	if c == 1 {
		subtle.XORBytes(dst, dst, src)
		return
	}
	t := &gfTab[c]
	for len(src) >= 8 && len(dst) >= 8 {
		v := uint64(t[src[0]]) | uint64(t[src[1]])<<8 | uint64(t[src[2]])<<16 | uint64(t[src[3]])<<24 |
			uint64(t[src[4]])<<32 | uint64(t[src[5]])<<40 | uint64(t[src[6]])<<48 | uint64(t[src[7]])<<56
		binary.LittleEndian.PutUint64(dst, binary.LittleEndian.Uint64(dst)^v)
		src, dst = src[8:], dst[8:]
	}
	for i, s := range src {
		dst[i] ^= t[s]
	}
}

// addShard adds c*(length | p) to dst.
func addShard(dst, p []byte, c byte) {
	dst[0] ^= gfTab[c][byte(len(p)>>8)]
	dst[1] ^= gfTab[c][byte(len(p))]
	gfMulAdd(dst[2:], p, c)
}

// ---- sending ----

// fecEncoder builds the parity while the packets go out, so it keeps none of
// them and delays none of them. One belongs to one session's sending key.
type fecEncoder struct {
	data, parity int
	flush        time.Duration
	emit         func(msg []byte)

	mu    sync.Mutex
	n     int    // packets in the open group
	base  uint64 // counter of the first
	mask  uint64
	size  int // longest shard so far
	acc   [][]byte
	timer *time.Timer
	group uint64 // counts groups, so a late timer does not close the next one
}

func newFECEncoder(data, parity int, emit func([]byte)) *fecEncoder {
	f := &fecEncoder{data: data, parity: parity, flush: fecFlush, emit: emit, acc: make([][]byte, parity)}
	for i := range f.acc {
		f.acc[i] = make([]byte, fecHdr+2+2048)
	}
	return f
}

// add records packet p, which was just sent with counter ctr.
func (f *fecEncoder) add(ctr uint64, p []byte) {
	if len(p) > 0xffff {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n > 0 && (ctr < f.base || ctr-f.base >= fecSpan) {
		f.closeLocked()
	}
	if f.n == 0 {
		f.base = ctr
		if f.data > 1 {
			g := f.group
			f.timer = time.AfterFunc(f.flush, func() {
				f.mu.Lock()
				if f.group == g && f.n > 0 {
					f.closeLocked()
				}
				f.mu.Unlock()
			})
		}
	}
	need := fecHdr + 2 + len(p)
	for r := range f.acc {
		if len(f.acc[r]) < need {
			f.acc[r] = append(f.acc[r], make([]byte, need-len(f.acc[r]))...)
		}
		addShard(f.acc[r][fecHdr:], p, fecCoef[r][f.n])
	}
	f.size = max(f.size, 2+len(p))
	f.mask |= 1 << (ctr - f.base)
	f.n++
	if f.n == f.data {
		f.closeLocked()
	}
}

// closeLocked sends the open group's recovery packets: all of them for a full
// group, in proportion (but at least one) for a partial one.
func (f *fecEncoder) closeLocked() {
	if f.timer != nil {
		f.timer.Stop()
	}
	rows := (f.parity*f.n + f.data - 1) / f.data
	for r := range f.acc {
		msg := f.acc[r][:fecHdr+f.size]
		if r < rows {
			msg[0], msg[1], msg[2], msg[3] = ctlMarker, ctlFEC, byte(r), 0
			binary.BigEndian.PutUint64(msg[4:], f.base)
			binary.BigEndian.PutUint64(msg[12:], f.mask)
			f.emit(msg)
		}
		clear(msg)
	}
	f.n, f.mask, f.size = 0, 0, 0
	f.group++
}

// ---- receiving ----

type fecPacket struct {
	ctr uint64 // 0 = empty
	b   []byte
}

type fecGroup struct {
	mask uint64
	rows []byte
	par  [][]byte
}

// fecDecoder rebuilds lost packets of one session. The packets are kept only
// once the first recovery packet has shown that the peer sends them.
type fecDecoder struct {
	on     atomic.Bool
	mu     sync.Mutex
	ring   []fecPacket
	groups map[uint64]*fecGroup // incomplete ones, by first counter
}

// data records a received packet and returns packets that can be rebuilt now
// that it is here.
func (d *fecDecoder) data(ctr uint64, p []byte) []fecPacket {
	if !d.on.Load() || len(p) == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keepLocked(ctr, p)
	for base, g := range d.groups {
		if off := ctr - base; ctr >= base && off < fecSpan && g.mask>>off&1 == 1 {
			return d.solveLocked(base, g)
		}
	}
	return nil
}

func (d *fecDecoder) keepLocked(ctr uint64, p []byte) {
	s := &d.ring[ctr%fecKeep]
	if s.ctr < ctr {
		s.ctr, s.b = ctr, append(s.b[:0], p...)
	}
}

// parity takes a recovery packet and returns the packets it brings back.
func (d *fecDecoder) parity(msg []byte) []fecPacket {
	if len(msg) < fecHdr+2 || msg[2] >= fecMaxParity {
		return nil
	}
	base, mask := binary.BigEndian.Uint64(msg[4:]), binary.BigEndian.Uint64(msg[12:])
	if mask&1 == 0 || bits.OnesCount64(mask) > fecMaxData || base > 1<<62 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ring == nil {
		d.ring = make([]fecPacket, fecKeep)
		d.groups = map[uint64]*fecGroup{}
		d.on.Store(true)
		return nil // the packets it covers were not kept
	}
	if d.missingLocked(base, mask) == 0 {
		delete(d.groups, base)
		return nil
	}
	g := d.groups[base]
	if g == nil {
		if len(d.groups) >= fecGroups { // forget the oldest
			old := base
			for b := range d.groups {
				old = min(old, b)
			}
			if old == base {
				return nil
			}
			delete(d.groups, old)
		}
		g = &fecGroup{mask: mask}
		d.groups[base] = g
	}
	for _, r := range g.rows {
		if r == msg[2] {
			return nil
		}
	}
	if g.mask != mask {
		return nil
	}
	g.rows = append(g.rows, msg[2])
	g.par = append(g.par, append([]byte(nil), msg[fecHdr:]...))
	return d.solveLocked(base, g)
}

func (d *fecDecoder) missingLocked(base, mask uint64) int {
	n := 0
	for m := mask; m != 0; m &= m - 1 {
		c := base + uint64(bits.TrailingZeros64(m))
		if d.ring[c%fecKeep].ctr != c {
			n++
		}
	}
	return n
}

// solveLocked rebuilds the group's missing packets when enough recovery
// packets are here: as many equations as unknowns.
func (d *fecDecoder) solveLocked(base uint64, g *fecGroup) []fecPacket {
	e := d.missingLocked(base, g.mask)
	if e > len(g.par) {
		return nil
	}
	delete(d.groups, base)
	if e == 0 {
		return nil
	}
	par, rows := g.par[:e], g.rows[:e]
	var lost []uint64
	var cols []int
	col := 0
	for m := g.mask; m != 0; m &= m - 1 {
		c := base + uint64(bits.TrailingZeros64(m))
		if s := &d.ring[c%fecKeep]; s.ctr != c {
			lost, cols = append(lost, c), append(cols, col)
		} else {
			for i := range par {
				if len(par[i]) < 2+len(s.b) {
					return nil // does not belong together
				}
				addShard(par[i], s.b, fecCoef[rows[i]][col])
			}
		}
		col++
	}
	for i := range par {
		if len(par[i]) != len(par[0]) {
			return nil
		}
	}
	// Gauss-Jordan on the small matrix, doing the same to the shards
	a := make([][]byte, e)
	for i := range a {
		a[i] = make([]byte, e)
		for j := range a[i] {
			a[i][j] = fecCoef[rows[i]][cols[j]]
		}
	}
	for i := 0; i < e; i++ {
		p := i
		for p < e && a[p][i] == 0 {
			p++
		}
		if p == e {
			return nil // cannot happen with this matrix
		}
		a[i], a[p], par[i], par[p] = a[p], a[i], par[p], par[i]
		if inv := gfInv(a[i][i]); inv != 1 {
			for j := range a[i] {
				a[i][j] = gfTab[inv][a[i][j]]
			}
			t := &gfTab[inv]
			for j, v := range par[i] {
				par[i][j] = t[v]
			}
		}
		for r := 0; r < e; r++ {
			if c := a[r][i]; r != i && c != 0 {
				gfMulAdd(a[r], a[i], c)
				gfMulAdd(par[r], par[i], c)
			}
		}
	}
	out := make([]fecPacket, 0, e)
	for i, c := range lost {
		n := int(binary.BigEndian.Uint16(par[i]))
		if n == 0 || n > len(par[i])-2 {
			return nil
		}
		out = append(out, fecPacket{c, par[i][2 : 2+n]})
		d.keepLocked(c, par[i][2:2+n])
	}
	return out
}
