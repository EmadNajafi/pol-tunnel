//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// greIO is gre, grekey, gretap and ipip: whole IPv4 packets through the raw
// sockets the other raw carriers use as well. A raw socket gets every packet
// of its protocol, so each path picks out its own.
type greIO struct {
	raw  *rawIO
	port uint16 // names the path in addresses; on the wire only grekey has it, as its key
	g    *greCodec
}

func (c *greIO) send(payload []byte, dst *net.UDPAddr) error {
	src := c.raw.srcFor(dst.IP)
	bp := directPktPool.Get().(*[]byte)
	pkt := append((*bp)[:0], ipv4Header(src, dst.IP, c.raw.proto, c.g.overhead()+len(payload), c.raw.df.Load())...)
	pkt = c.g.wrap(pkt, payload)
	err := c.raw.sendIP(pkt, dst.IP)
	*bp = pkt[:0]
	directPktPool.Put(bp)
	return err
}

func (c *greIO) recv(buf []byte) (int, *net.UDPAddr, error) {
	for {
		n, _, err := syscall.Recvfrom(c.raw.recvFd, buf, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		proto, src, l4, ok := parseIPv4(buf[:n])
		if !ok || proto != c.raw.proto {
			continue
		}
		if p, ok := c.g.unwrap(l4); ok {
			return copy(buf, p), &net.UDPAddr{IP: src, Port: int(c.port)}, nil
		}
	}
}

func (c *greIO) setDF(on bool)  { c.raw.setDF(on) }
func (c *greIO) localPort() int { return int(c.port) }
func (c *greIO) Close() error   { return c.raw.Close() }

// gre6IO is gre over IPv6. The kernel builds and strips the outer header here:
// an IPv6 raw socket hands over what follows it.
type gre6IO struct {
	fd   int
	port uint16
	g    *greCodec
}

const (
	ipv6MTUDiscover   = 23 // IPV6_MTU_DISCOVER
	ipv6PMTUDiscWant  = 1
	ipv6PMTUDiscProbe = 3
)

func openGRE6(port uint16, g *greCodec) (*gre6IO, error) {
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("raw carrier needs root / CAP_NET_RAW")
	}
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, ipProtoGRE)
	if err != nil {
		return nil, fmt.Errorf("raw IPv6 socket: %w", err)
	}
	forceSockBuf(fd, 8<<20)
	return &gre6IO{fd: fd, port: port, g: g}, nil
}

func (c *gre6IO) send(payload []byte, dst *net.UDPAddr) error {
	var sa syscall.SockaddrInet6
	copy(sa.Addr[:], dst.IP.To16())
	bp := directPktPool.Get().(*[]byte)
	pkt := c.g.wrap((*bp)[:0], payload)
	err := syscall.Sendto(c.fd, pkt, 0, &sa)
	*bp = pkt[:0]
	directPktPool.Put(bp)
	return err
}

func (c *gre6IO) recv(buf []byte) (int, *net.UDPAddr, error) {
	for {
		n, from, err := syscall.Recvfrom(c.fd, buf, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		sa, ok := from.(*syscall.SockaddrInet6)
		if !ok {
			continue
		}
		if p, ok := c.g.unwrap(buf[:n]); ok {
			return copy(buf, p), &net.UDPAddr{IP: append(net.IP(nil), sa.Addr[:]...), Port: int(c.port)}, nil
		}
	}
}

func (c *gre6IO) setDF(on bool) {
	v := ipv6PMTUDiscWant
	if on {
		v = ipv6PMTUDiscProbe
	}
	syscall.SetsockoptInt(c.fd, syscall.IPPROTO_IPV6, ipv6MTUDiscover, v)
}
func (c *gre6IO) localPort() int { return int(c.port) }
func (c *gre6IO) Close() error   { return syscall.Close(c.fd) }

// openGREPath opens path i of a raw GRE-family carrier.
func openGREPath(cfg *DirectConfig, port uint16) (pathIO, error) {
	g := newGRECodec(cfg.Carrier, uint32(port), cfg.LocalIP, cfg.PeerIP)
	if cfg.Carrier == "gre6" {
		return openGRE6(port, g)
	}
	proto := byte(ipProtoGRE)
	if cfg.Carrier == "ipip" {
		proto = ipProtoIPIP
	}
	raw, err := openRawIO(proto)
	if err != nil {
		return nil, err
	}
	return &greIO{raw: raw, port: port, g: g}, nil
}
