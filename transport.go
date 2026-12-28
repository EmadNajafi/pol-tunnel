package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func tuneTCP(c net.Conn, cm *Common) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(cm.Nodelay)
		if cm.Keepalive > 0 {
			tc.SetKeepAlive(true)
			tc.SetKeepAlivePeriod(cm.Keepalive)
		}
	}
}

// tuneTunnel prepares a socket between the two servers. On top of tuneTCP it
// asks for BBR: the usual default (cubic) halves its speed at every lost
// packet, so a long route that loses even 0.3% carries a few Mbit/s, whatever
// its capacity. Only the tunnel's own sockets are changed, not the system's
// setting and not the visitors' connections.
func tuneTunnel(c net.Conn, cm *Common) {
	tuneTCP(c, cm)
	tc, ok := c.(*net.TCPConn)
	if !ok || cm.Congestion == "" || cm.Congestion == "system" {
		return
	}
	if err := setCongestion(tc, cm.Congestion); err != nil {
		congestionWarn.Do(func() {
			logf("warn", "congestion control %q is not available here (%v), using the system's", cm.Congestion, err)
		})
	}
}

var congestionWarn sync.Once

// ---- server side ----

type TransportListener interface {
	Accept() (net.Conn, error)
	Close() error
}

type tcpListener struct {
	net.Listener
	cm *Common
}

func (l *tcpListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		tuneTunnel(c, l.cm)
	}
	return c, err
}

type wsListener struct {
	ln   net.Listener
	srv  *http.Server
	out  chan net.Conn
	done chan struct{}
}

func (l *wsListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.out:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *wsListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return l.srv.Close()
}

type tuningListener struct {
	net.Listener
	cm *Common
}

func (l tuningListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		tuneTunnel(c, l.cm)
	}
	return c, err
}

func Listen(cfg *ServerConfig) (TransportListener, error) {
	if strings.HasPrefix(cfg.Transport, "spoof") {
		return listenSpoof(cfg)
	}
	raw, err := net.Listen("tcp", cfg.BindAddr)
	if err != nil {
		return nil, err
	}
	t := cfg.Transport
	if t == "tcp" || t == "tcpmux" {
		return &tcpListener{raw, &cfg.Common}, nil
	}
	var ln net.Listener = tuningListener{raw, &cfg.Common}
	if strings.HasPrefix(t, "wss") {
		tc, err := serverTLS(&cfg.Common)
		if err != nil {
			raw.Close()
			return nil, err
		}
		ln = tls.NewListener(ln, tc)
	}
	wl := &wsListener{ln: ln, out: make(chan net.Conn, 64), done: make(chan struct{})}
	wl.srv = &http.Server{
		Handler:           wsServerHandler(cfg.Path, wl.out),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second, // a browser or scanner that asked for a page and stayed
		ErrorLog:          nil,
	}
	go wl.srv.Serve(ln)
	return wl, nil
}

func serverTLS(cm *Common) (*tls.Config, error) {
	if cm.TLSCert != "" && cm.TLSKey != "" {
		cert, err := tls.LoadX509KeyPair(cm.TLSCert, cm.TLSKey)
		if err != nil {
			return nil, err
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	logf("warn", "no tls_cert/tls_key given: using an in-memory self-signed certificate")
	cert, err := selfSigned()
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// ---- client side ----

type Dialer func(ctx context.Context) (net.Conn, error)

// NewDialer makes standalone connections, rotating on each attempt.
func NewDialer(cfg *ClientConfig) Dialer {
	dial := newClientDialer(cfg)
	return func(ctx context.Context) (net.Conn, error) { return dial(ctx, connControl) }
}

func newClientDialer(cfg *ClientConfig) func(context.Context, byte) (net.Conn, error) {
	if strings.HasPrefix(cfg.Transport, "spoof") {
		dial := newSpoofDialer(cfg)
		return func(ctx context.Context, _ byte) (net.Conn, error) { return dial(ctx) }
	}
	addrs := cfg.allRemotes()
	cm := &cfg.Common
	var attempt atomic.Uint32
	return func(ctx context.Context, kind byte) (net.Conn, error) {
		// Only a new control channel or independent mux session selects a
		// server. Both persistent and on-demand workers belong to that
		// control channel; its context is cancelled before the next attempt.
		var n uint32
		if kind == connData {
			n = attempt.Load()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		} else {
			n = attempt.Add(1)
		}
		remote := addrs[(n-1)%uint32(len(addrs))]
		c, err := dialOne(ctx, cm, remote, cfg.EdgeIP)
		if err != nil {
			if len(addrs) > 1 && kind != connData {
				logf("debug", "dial %s failed, will try the next address: %v", remote, err)
			}
			return nil, err
		}
		return c, nil
	}
}

// dialOne connects once to a single server address, applying the transport
// (tcp / ws / wss) and edge-IP / SNI handling.
func dialOne(ctx context.Context, cm *Common, remote, edgeIP string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	dialAddr := remote
	if edgeIP != "" { // connect to a CDN edge, keep Host/SNI of the real domain
		_, port, _ := net.SplitHostPort(remote)
		dialAddr = net.JoinHostPort(edgeIP, port)
	}
	d := net.Dialer{Timeout: cm.DialTimeout}
	c, err := d.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, err
	}
	tuneTunnel(c, cm)
	t := cm.Transport
	if t == "tcp" || t == "tcpmux" {
		return c, nil
	}
	c.SetDeadline(time.Now().Add(cm.DialTimeout))
	if strings.HasPrefix(t, "wss") {
		sni := cm.TLSSNI
		if sni == "" {
			sni = host
		}
		tc := tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: cm.TLSInsecure, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		c = tc
	}
	hostHeader := remote
	if cm.TLSSNI != "" {
		hostHeader = cm.TLSSNI
	}
	wc, err := wsClientUpgrade(c, hostHeader, cm.Path)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return wc, nil
}

var errNoConn = errors.New("no tunnel connection available")
