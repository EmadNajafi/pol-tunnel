package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

// leakPair returns the two ends of a loopback connection.
func leakPair(t *testing.T) (near, far *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close(); n.Close() })
	return n.(*net.TCPConn), f.(*net.TCPConn)
}

// A user leaves; the service behind the tunnel never closes. The pair must
// not stay open for as long as the service runs.
func TestPipeEndsWhenUserIsGone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs TCP_INFO")
	}
	old := goneCheck
	goneCheck = 50 * time.Millisecond
	defer func() { goneCheck = old }()
	visitor, user := leakPair(t)
	backend, service := leakPair(t)
	done := make(chan struct{})
	go func() { pipe(visitor, backend, nil); close(done) }()

	user.CloseWrite() // finished sending, still there: must be left alone
	select {
	case <-done:
		t.Fatal("a user that only finished sending was cut off")
	case <-time.After(300 * time.Millisecond):
	}
	service.Write([]byte("late answer"))
	b := make([]byte, 20)
	user.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := user.Read(b); err != nil || string(b[:n]) != "late answer" {
		t.Fatalf("got %q, %v", b[:n], err)
	}
	user.SetLinger(0) // gone: what the keepalive of a closed connection brings
	user.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the pair is still open")
	}
}

// The service has answered and closed; a slow user is still reading. The check
// for users who are gone must not take that for a dead connection.
func TestPipeSlowTailIsNotCut(t *testing.T) {
	for _, halfClose := range []bool{true, false} {
		t.Run(fmt.Sprintf("user finished sending %v", halfClose), func(t *testing.T) { slowTail(t, halfClose) })
	}
}

func slowTail(t *testing.T, halfClose bool) {
	old := goneCheck
	goneCheck = 20 * time.Millisecond
	defer func() { goneCheck = old }()
	visitor, user := leakPair(t)
	backend, service := leakPair(t)
	user.SetReadBuffer(8 << 10)
	visitor.SetWriteBuffer(1 << 20) // the whole answer waits here for the user
	want := bytes.Repeat([]byte("0123456789abcdef"), 12000)
	done := make(chan struct{})
	go func() { pipe(visitor, backend, nil); close(done) }()
	if halfClose {
		user.CloseWrite()
	}
	go func() {
		service.Write(want)
		service.CloseWrite()
		time.Sleep(200 * time.Millisecond)
		service.SetLinger(0) // and later its end is gone for good
		service.Close()
	}()
	if !halfClose {
		select {
		case <-done:
			t.Fatal("the pair was ended while its user was still reading")
		case <-time.After(500 * time.Millisecond):
		}
	}
	var got []byte
	buf := make([]byte, 4<<10)
	for {
		n, err := user.Read(buf)
		got = append(got, buf[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("after %d of %d bytes: %v", len(got), len(want), err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	user.Close()
	<-done
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d of %d bytes", len(got), len(want))
	}
}

// A scanner that asks a ws tunnel's port for a page and stays is let go.
func TestWSListenerDropsIdleHTTP(t *testing.T) {
	cm := defaultCommon()
	cm.Transport, cm.Congestion = "ws", "system"
	l, err := Listen(&ServerConfig{Common: cm, BindAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if srv := l.(*wsListener).srv; srv.IdleTimeout <= 0 || srv.IdleTimeout > time.Minute {
		t.Errorf("idle timeout %v", srv.IdleTimeout)
	}
}

// One side with encryption, one without: the tunnel works as it always did,
// but says that it is not encrypted.
func TestEncryptionMismatchIsNoticed(t *testing.T) {
	defer encryptionDiffers.Store(false)
	shake := func(server, client bool) {
		a, b := net.Pipe()
		res := make(chan error, 1)
		go func() {
			_, _, err := serverHandshake(a, "secret", server)
			res <- err
		}()
		if _, err := clientHandshake(b, "secret", connControl, client); err != nil {
			t.Fatalf("server %v client %v: %v", server, client, err)
		}
		if err := <-res; err != nil {
			t.Fatal(err)
		}
		a.Close()
		b.Close()
	}
	for _, c := range [][2]bool{{true, false}, {true, true}, {false, true}, {false, false}} {
		shake(c[0], c[1])
		if got, want := encryptionDiffers.Load(), c[0] != c[1]; got != want {
			t.Errorf("server %v client %v: noticed = %v", c[0], c[1], got)
		}
	}
}

func TestConfigWarnings(t *testing.T) {
	c := &Config{Client: &ClientConfig{Common: Common{Transport: "wss", TLSInsecure: true, Token: "change_me"}}}
	if n := len(configWarnings(c)); n != 2 {
		t.Errorf("%d warnings, want 2", n)
	}
	if w := configWarnings(&Config{Server: &ServerConfig{Common: Common{TLSCert: "a.pem", Token: "x"}}}); len(w) != 1 {
		t.Errorf("half a certificate: %v", w)
	}
	c.Client.Encryption, c.Client.Token = true, "a-real-one"
	if w := configWarnings(c); len(w) != 0 {
		t.Errorf("unexpected: %v", w)
	}
}
