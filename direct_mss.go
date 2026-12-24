package main

import "encoding/binary"

// TCP segment size through a direct tunnel.
//
// The tunnel's MTU is smaller than the 1500 bytes of the networks around it.
// Connections that start or end on the two servers know that, but traffic
// routed through the tunnel (iptables, a VPN's clients) does not: its two ends
// agree on segments that do not fit, and rely on an ICMP message that many
// networks drop. Ping works, small pages load, downloads hang.
//
// So the segment size named in every SYN that crosses the tunnel is lowered to
// what fits. It is done here and not with an iptables rule: a rule would keep
// an old size when auto MTU finds a new one, and would stay behind when the
// process is killed.

// clampMSS lowers the MSS option of a TCP SYN in pkt (an IP packet) to fit mtu,
// or to fixed when that is positive. Anything else is left as it is.
func clampMSS(pkt []byte, mtu, fixed int) {
	l4, ipHdr := synPart(pkt)
	if l4 == nil {
		return
	}
	limit := fixed
	if limit <= 0 {
		limit = mtu - ipHdr - 20
	}
	if limit < 64 || limit > 0xffff {
		return
	}
	hdr := int(l4[12]>>4) * 4
	if hdr < 20 || hdr > len(l4) {
		return
	}
	for i := 20; i < hdr; {
		switch l4[i] {
		case 0: // end of options
			return
		case 1: // padding
			i++
			continue
		}
		if i+1 >= hdr || l4[i+1] < 2 || i+int(l4[i+1]) > hdr {
			return // malformed
		}
		if l4[i] == 2 && l4[i+1] == 4 {
			old := binary.BigEndian.Uint16(l4[i+2:])
			if int(old) <= limit {
				return
			}
			binary.BigEndian.PutUint16(l4[i+2:], uint16(limit))
			fixChecksum(l4[16:18], old, uint16(limit), i%2 == 1)
			return
		}
		i += int(l4[i+1])
	}
}

// synPart returns the TCP part of pkt when it is a SYN (or SYN-ACK), and the
// size of a plain IP header of its version.
func synPart(pkt []byte) (l4 []byte, ipHdr int) {
	if len(pkt) < 40 {
		return nil, 0
	}
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if pkt[9] != 6 || ihl < 20 || len(pkt) < ihl+20 || binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
			return nil, 0
		}
		l4, ipHdr = pkt[ihl:], 20
	case 6:
		if pkt[6] != 6 || len(pkt) < 60 {
			return nil, 0
		}
		l4, ipHdr = pkt[40:], 40
	default:
		return nil, 0
	}
	if l4[13]&0x02 == 0 {
		return nil, 0
	}
	return l4, ipHdr
}

// fixChecksum updates an Internet checksum for one changed 16-bit value (RFC
// 1624). odd: the value starts at an odd offset, so its bytes sit in two words.
func fixChecksum(sum []byte, from, to uint16, odd bool) {
	if odd {
		from, to = from<<8|from>>8, to<<8|to>>8
	}
	c := uint32(^binary.BigEndian.Uint16(sum)) + uint32(^from) + uint32(to)
	c = c&0xffff + c>>16
	c = c&0xffff + c>>16
	binary.BigEndian.PutUint16(sum, ^uint16(c))
}
