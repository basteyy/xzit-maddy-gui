package web

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/basteyy/xzit-maddy-gui/internal/helper"
	"github.com/basteyy/xzit-maddy-gui/internal/util"
)

// certSource delivers the certificate and picks up renewals.
type certSource struct {
	s      *Server
	mu     sync.Mutex
	cert   *tls.Certificate
	loaded time.Time
	kind   string // maddy, files, selfsigned
}

func (c *certSource) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Since(c.loaded) < 10*time.Minute {
		return c.cert, nil
	}
	cert, kind, err := c.load()
	if err != nil {
		if c.cert != nil {
			log.Printf("web: certificate not reloaded: %v", err)
			c.loaded = time.Now()
			return c.cert, nil
		}
		return nil, err
	}
	if kind != c.kind {
		log.Printf("web: using certificate: %s", kind)
	}
	c.cert, c.kind, c.loaded = cert, kind, time.Now()
	return cert, nil
}

func (c *certSource) load() (*tls.Certificate, string, error) {
	cfg := c.s.set.Get()
	switch cfg.TLS {
	case "files":
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err == nil {
			return &cert, "files", nil
		}
		log.Printf("web: %v, falling back to a self-signed certificate", err)
	case "auto":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var p helper.TLSPair
		err := c.s.h.Call(ctx, "tls.pair", nil, &p)
		if err == nil {
			var cert tls.Certificate
			if cert, err = tls.X509KeyPair([]byte(p.Cert), []byte(p.Key)); err == nil {
				return &cert, "maddy", nil
			}
		}
		log.Printf("web: certificate of maddy not usable (%v), falling back to a self-signed one", err)
	}
	cert, err := selfSigned(filepath.Join(cfg.DataDir, "selfsigned.pem"))
	return cert, "selfsigned", err
}

func selfSigned(path string) (*tls.Certificate, error) {
	if b, err := os.ReadFile(path); err == nil {
		if cert, err := tls.X509KeyPair(b, b); err == nil {
			if l, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && time.Until(l.NotAfter) > 24*time.Hour {
				return &cert, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: host, Organization: []string{"xzit maddy gui"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 820),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{host, "localhost"}}
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				t.IPAddresses = append(t.IPAddresses, n.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	b := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})...)
	if err := util.WriteFile(path, b, 0o600, -1, -1); err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(b, b)
	return &cert, err
}

// sniffListener lets people who type http:// by mistake reach the page: plain
// requests get a redirect, everything else is handed to TLS.
type sniffListener struct {
	net.Listener
	conf *tls.Config
	out  chan net.Conn
	done chan struct{}
	once sync.Once
}

func newSniffListener(l net.Listener, conf *tls.Config) *sniffListener {
	s := &sniffListener{Listener: l, conf: conf, out: make(chan net.Conn), done: make(chan struct{})}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					s.once.Do(func() { close(s.done) })
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go s.sort(c)
		}
	}()
	return s
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (s *sniffListener) sort(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	b, err := r.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	if b[0] != 0x16 { // not a TLS handshake
		defer c.Close()
		req, err := http.ReadRequest(r)
		if err != nil || strings.ContainsAny(req.Host, "\r\n /\\") || req.Host == "" {
			return
		}
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://%s/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", req.Host)
		return
	}
	c.SetReadDeadline(time.Time{})
	select {
	case s.out <- tls.Server(&peekConn{c, r}, s.conf):
	case <-s.done:
		c.Close()
	}
}

func (s *sniffListener) Accept() (net.Conn, error) {
	select {
	case c := <-s.out:
		return c, nil
	case <-s.done:
		return nil, net.ErrClosed
	}
}
