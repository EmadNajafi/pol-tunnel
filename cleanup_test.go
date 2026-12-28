package main

import (
	"net"
	"testing"
	"time"
)

func TestARQDeadlineCleanup(t *testing.T) {
	for _, mode := range []string{"idle", "draining", "peer reset"} {
		t.Run(mode, func(t *testing.T) {
			c, _ := orderedARQPair()
			deadline := time.Now().Add(time.Hour)
			c.SetDeadline(deadline)
			read, write := c.rdTmr, c.wrTmr
			if read == nil || write == nil {
				t.Fatal("deadlines were not armed")
			}
			switch mode {
			case "draining":
				if _, err := c.Write([]byte("queued")); err != nil {
					t.Fatal(err)
				}
				c.Close()
				if c.closed || c.pending() != 1 {
					t.Fatal("Close did not preserve the pending write")
				}
			case "peer reset":
				c.input(c.appendSeg(nil, arqRST, 0, 0, 0, nil))
			default:
				c.Close()
			}
			if read.Stop() || write.Stop() {
				t.Fatal("deadline timer still running")
			}
			c.SetDeadline(deadline)
			if c.rdTmr != nil || c.wrTmr != nil {
				t.Fatal("closed connection retained or rearmed a deadline")
			}
		})
	}
}

func TestDirectStopWorkers(t *testing.T) {
	srv, cli, _, _ := startPair(t, 1, true)
	cli.close()
	if err := cli.run(); err != net.ErrClosed {
		t.Fatalf("run after close: %v", err)
	}
	// With no peer, both loops wait for their next one-second tick.
	finished := make(chan struct{}, 2)
	go func() { srv.maintain(); finished <- struct{}{} }()
	go func() { srv.autoMTULoop(); finished <- struct{}{} }()
	srv.close()
	srv.close()
	for i := 0; i < 2; i++ {
		select {
		case <-finished:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("worker survived shutdown")
		}
	}
}

func TestDirectCancelActiveProbe(t *testing.T) {
	srv, cli, _, _ := startPair(t, 1, true)
	// No server read loop: the client must cancel an unanswered probe.
	cli.keys, _ = deriveKeys("tok", make([]byte, 32), true)
	cli.up = true
	finished := make(chan bool, 1)
	go func() { finished <- cli.probe(mtuProbeMin) }()
	waitFor(t, "outgoing probe", time.Second, func() bool {
		return cli.paths[0].lastSent.Load() != 0
	})
	cli.close()
	select {
	case ok := <-finished:
		if ok {
			t.Fatal("cancelled probe succeeded")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("shutdown waited for the probe timeout")
	}
	srv.close()
}
