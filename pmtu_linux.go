//go:build linux

package main

import (
	"net"
	"sync"
	"syscall"
)

const ipPMTUDiscProbe = 3 // IP_PMTUDISC_PROBE: set DF, ignore the cached path MTU, never fragment

// savedPMTU remembers each socket's original IP_MTU_DISCOVER mode, so turning
// probe mode off restores whatever the system default was.
var savedPMTU sync.Map // *net.UDPConn -> int

// setPMTUProbe switches a UDP socket into (or back out of) path-MTU probe mode.
func setPMTUProbe(c *net.UDPConn, on bool) error {
	var original any
	if !on {
		// During shutdown the socket may already be closed, in which
		// case Control never runs. Release the map key either way.
		var ok bool
		original, ok = savedPMTU.LoadAndDelete(c)
		if !ok {
			return nil
		}
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = rc.Control(func(fd uintptr) {
		if on {
			if _, ok := savedPMTU.Load(c); !ok {
				if v, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER); err == nil {
					savedPMTU.Store(c, v)
				}
			}
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, ipPMTUDiscProbe)
			// The socket serves both IP versions. Without this a probe too large
			// for IPv6 left in fragments, arrived, and the MTU came out so large
			// that every full packet was sent in two. (Fails on an IPv4 socket.)
			syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6MTUDiscover, ipv6PMTUDiscProbe)
			return
		}
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, original.(int))
		syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6MTUDiscover, ipv6PMTUDiscWant)
	})
	if err != nil {
		return err
	}
	return serr
}
