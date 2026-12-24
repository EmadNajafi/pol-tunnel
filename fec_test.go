package main

import (
	"bytes"
	"math/rand"
	"testing"
	"time"
)

// Every loss of up to `parity` packets of a group is repaired exactly, for
// groups of every size, whatever subset of the recovery packets arrives.
func TestFECRecoversAnyLoss(t *testing.T) {
	for _, s := range [][2]int{{1, 1}, {10, 3}, {20, 5}, {5, 5}, {32, 16}} {
		k, m := s[0], s[1]
		for round := 0; round < 150; round++ {
			var parity [][]byte
			enc := newFECEncoder(k, m, func(b []byte) { parity = append(parity, append([]byte(nil), b...)) })
			enc.flush = time.Hour // closed by hand below
			dec := &fecDecoder{}
			dec.parity(append([]byte{ctlMarker, ctlFEC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 0, 0)) // switches it on
			ctr := uint64(1000 + rand.Intn(5000))
			n := k
			if round%3 == 0 {
				n = 1 + rand.Intn(k) // a group that never filled up
			}
			sent := map[uint64][]byte{}
			var order []uint64
			for i := 0; i < n; i++ {
				p := make([]byte, 1+rand.Intn(1400))
				rand.Read(p)
				enc.add(ctr, p)
				sent[ctr], order = p, append(order, ctr)
				ctr += uint64(1 + rand.Intn(2)) // keepalives take counters too
			}
			enc.mu.Lock()
			if enc.n > 0 {
				enc.closeLocked()
			}
			enc.mu.Unlock()
			want := (m*n + k - 1) / k
			if len(parity) != want {
				t.Fatalf("%d+%d: %d recovery packets for %d packets, want %d", k, m, len(parity), n, want)
			}
			// lose e packets in all, some of them recovery packets
			e := rand.Intn(min(n, want) + 1)
			lost := map[uint64]bool{}
			for _, i := range rand.Perm(n)[:e] {
				lost[order[i]] = true
			}
			rand.Shuffle(len(parity), func(i, j int) { parity[i], parity[j] = parity[j], parity[i] })
			parity = parity[:e+rand.Intn(want-e+1)]

			got := map[uint64][]byte{}
			take := func(ps []fecPacket) {
				for _, p := range ps {
					got[p.ctr] = append([]byte(nil), p.b...)
				}
			}
			// arrival in any order, recovery packets among the data
			type ev struct {
				ctr uint64
				par []byte
			}
			var evs []ev
			for _, c := range order {
				if !lost[c] {
					evs = append(evs, ev{ctr: c})
				}
			}
			for _, p := range parity {
				evs = append(evs, ev{par: p})
			}
			if round%2 == 0 {
				rand.Shuffle(len(evs), func(i, j int) { evs[i], evs[j] = evs[j], evs[i] })
			}
			arrived := map[uint64]bool{}
			for _, x := range evs {
				if x.par != nil {
					take(dec.parity(x.par))
				} else {
					arrived[x.ctr] = true
					take(dec.data(x.ctr, sent[x.ctr]))
				}
			}
			for c := range lost {
				if !bytes.Equal(got[c], sent[c]) {
					t.Fatalf("%d+%d, %d of %d lost: packet %d not rebuilt correctly", k, m, e, n, c)
				}
			}
			for c, b := range got {
				if !bytes.Equal(b, sent[c]) {
					t.Fatalf("%d+%d: wrong packet %d", k, m, c)
				}
			}
			if len(dec.groups) != 0 {
				t.Fatalf("%d groups left behind", len(dec.groups))
			}
		}
	}
}

// A lone packet (a game's update) is covered soon, not when nine more came.
func TestFECFlushesPartialGroup(t *testing.T) {
	got := make(chan int, 4)
	enc := newFECEncoder(10, 3, func(b []byte) { got <- len(b) })
	enc.add(7, make([]byte, 100))
	select {
	case n := <-got:
		if n != 100+fecOverhead {
			t.Errorf("recovery packet of %d bytes, want %d", n, 100+fecOverhead)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no recovery packet for a partial group")
	}
}

// Damaged or foreign recovery packets do no harm.
func TestFECDecoderGarbage(t *testing.T) {
	d := &fecDecoder{}
	for i := 0; i < 100000; i++ {
		b := make([]byte, rand.Intn(80))
		rand.Read(b)
		if len(b) > fecHdr {
			copy(b, []byte{ctlMarker, ctlFEC, byte(rand.Intn(18)), 0, 0, 0, 0, 0, 0, 0, 0, byte(rand.Intn(40))})
			b[19] |= 1
			if i%2 == 0 {
				copy(b[12:19], make([]byte, 7))
			}
		}
		d.parity(b)
		d.data(uint64(1+rand.Intn(100)), make([]byte, 1+rand.Intn(60)))
	}
	if len(d.groups) > fecGroups {
		t.Errorf("%d groups kept", len(d.groups))
	}
}

func BenchmarkFECEncode10x3(b *testing.B) {
	enc := newFECEncoder(10, 3, func([]byte) {})
	p := make([]byte, 1400)
	rand.Read(p)
	b.SetBytes(1400)
	for i := 0; i < b.N; i++ {
		enc.add(uint64(i+1), p)
	}
}
