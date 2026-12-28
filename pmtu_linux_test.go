package main

import (
	"net"
	"testing"
)

func TestClosedProbeSocketReleased(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer savedPMTU.Delete(c)
	if err := setPMTUProbe(c, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := savedPMTU.Load(c); !ok {
		t.Fatal("original socket setting was not recorded")
	}
	c.Close()
	// A cancelled measurement restores probe mode after the socket closes.
	setPMTUProbe(c, false)
	if _, ok := savedPMTU.Load(c); ok {
		t.Fatal("probe map retained a closed socket")
	}
}
