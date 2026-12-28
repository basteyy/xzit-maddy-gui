package web

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"xzit.de/maddy-xzitgui/internal/acme"
	"xzit.de/maddy-xzitgui/internal/dnscheck"
	"xzit.de/maddy-xzitgui/internal/helper"
	"xzit.de/maddy-xzitgui/internal/mtasts"
	"xzit.de/maddy-xzitgui/internal/util"
)

// stsPath is where other mail servers fetch the policy, at mta-sts.DOMAIN.
const stsPath = "/.well-known/mta-sts.txt"

// stsAddr is fixed by RFC 8461. The variable is for the tests.
var stsAddr = ":443"

// stsTry remembers failed attempts to get a certificate. Let's Encrypt allows
// five of them per hour and name.
type stsTry struct {
	Code   string      `json:"code"`
	Detail string      `json:"detail"`
	Time   time.Time   `json:"time"`
	Fails  []time.Time `json:"fails"`
}

type stsData struct {
	Policies map[string]mtasts.Policy `json:"policies"`
	Tries    map[string]stsTry        `json:"tries"`
}

// sts publishes the MTA-STS policies: it serves the files on port 443 and
// keeps the certificates for that up to date.
type sts struct {
	s    *Server
	poke chan struct{}

	mu        sync.Mutex
	data      stsData
	broken    error                       // the file is unreadable and must not be overwritten
	certs     map[string]*tls.Certificate // by domain
	challenge map[string]*tls.Certificate // by host name, while Let's Encrypt checks
	busy      string                      // domain that gets a certificate right now
	srv       *http.Server
	listenErr string
}

func newSTS(s *Server) *sts {
	x := &sts{s: s, poke: make(chan struct{}, 1), certs: map[string]*tls.Certificate{}, challenge: map[string]*tls.Certificate{}}
	x.data = stsData{Policies: map[string]mtasts.Policy{}, Tries: map[string]stsTry{}}
	if err := util.LoadJSON(x.file(), &x.data); err != nil {
		log.Printf("web: %v", err)
		x.broken = err
	}
	for d := range x.data.Policies {
		if c, err := x.loadCert(d); err == nil {
			x.certs[d] = c
		}
	}
	return x
}

func (x *sts) dir() string              { return x.s.set.Get().DataDir }
func (x *sts) file() string             { return filepath.Join(x.dir(), "mta-sts.json") }
func (x *sts) certFile(d string) string { return filepath.Join(x.dir(), "sts", d+".pem") }
func (x *sts) wake() {
	select {
	case x.poke <- struct{}{}:
	default:
	}
}

// change edits the stored data.
func (x *sts) change(f func(*stsData)) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.broken != nil {
		return x.broken
	}
	f(&x.data)
	return util.SaveJSON(x.file(), x.data, 0o600)
}

func (x *sts) policy(d string) (mtasts.Policy, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	p, ok := x.data.Policies[d]
	return p, ok
}

func (x *sts) loadCert(d string) (*tls.Certificate, error) {
	b, err := os.ReadFile(x.certFile(d))
	if err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair(b, b)
	return &c, err
}

// --- serving ---

// serve answers requests for a policy and reports whether r was one.
func (x *sts) serve(w http.ResponseWriter, r *http.Request) bool {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	d, ok := strings.CutPrefix(host, "mta-sts.")
	if !ok || r.URL.Path != stsPath || r.Method != "GET" && r.Method != "HEAD" {
		return false
	}
	p, ok := x.policy(d)
	if !ok {
		return false
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")
	io.WriteString(w, p.Text())
	return true
}

// tlsConfig adds the policy hosts to other. Without other, only they exist.
func (x *sts) tlsConfig(other func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	conf := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	conf.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if d, ok := strings.CutPrefix(strings.ToLower(h.ServerName), "mta-sts."); ok {
			x.mu.Lock()
			c := x.certs[d]
			x.mu.Unlock()
			if c != nil {
				return c, nil
			}
		}
		if other == nil {
			return nil, errors.New("unknown name")
		}
		return other(h)
	}
	conf.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if !slices.Contains(h.SupportedProtos, acme.ALPNProto) {
			return nil, nil
		}
		x.mu.Lock()
		c := x.challenge[strings.ToLower(h.ServerName)]
		x.mu.Unlock()
		if c == nil {
			return nil, nil
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*c}, NextProtos: []string{acme.ALPNProto}}, nil
	}
	return conf
}

// onMain reports whether the interface itself uses the port for policies.
func onMain(c Config) bool { return c.TLS != "off" && ":"+fmt.Sprint(c.Port) == stsAddr }

// listen opens or closes port 443. It is only open while there is a policy.
func (x *sts) listen() {
	c := x.s.set.Get()
	x.mu.Lock()
	defer x.mu.Unlock()
	want := len(x.data.Policies) > 0 && !c.STSProxy && !onMain(c)
	if !want {
		x.listenErr = ""
		if x.srv != nil {
			x.srv.Close()
			x.srv = nil
			log.Print("web: stopped serving MTA-STS policies")
		}
		return
	}
	if x.srv != nil {
		return
	}
	l, err := net.Listen("tcp", stsAddr)
	if err != nil {
		code := "sts_listen"
		if errors.Is(err, syscall.EADDRINUSE) {
			code = "sts_port_used"
		}
		if x.listenErr != code {
			log.Printf("web: MTA-STS: %v", err)
		}
		x.listenErr = code
		return
	}
	x.listenErr = ""
	srv := &http.Server{ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
		ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Nothing else is reachable here, above all not the interface.
			if !x.serve(w, r) {
				http.Error(w, "not found", http.StatusNotFound)
			}
		})}
	x.srv = srv
	log.Printf("web: serving MTA-STS policies on %s", l.Addr())
	go srv.Serve(tls.NewListener(l, x.tlsConfig(nil)))
}

func (x *sts) run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		x.listen()
		x.renew(ctx)
		select {
		case <-ctx.Done():
			x.mu.Lock()
			if x.srv != nil {
				x.srv.Close()
			}
			x.mu.Unlock()
			return
		case <-t.C:
		case <-x.poke:
		}
	}
}

// --- certificates ---

// due reports whether a certificate is missing or in the last third of its
// life. The lifetime itself keeps getting shorter over the years.
func due(c *tls.Certificate, now time.Time) bool {
	if c == nil || c.Leaf == nil {
		return true
	}
	return c.Leaf.NotAfter.Sub(now) < c.Leaf.NotAfter.Sub(c.Leaf.NotBefore)/3
}

// recent keeps the failures of the last hour.
func (t stsTry) recent(now time.Time) []time.Time {
	return slices.DeleteFunc(slices.Clone(t.Fails), func(f time.Time) bool { return now.Sub(f) > time.Hour })
}

func (x *sts) renew(ctx context.Context) {
	c := x.s.set.Get()
	if c.STSProxy || !c.ACMEAgreed {
		return
	}
	x.mu.Lock()
	var todo []string
	if x.srv != nil || onMain(c) {
		for d := range x.data.Policies {
			t := x.data.Tries[d]
			wait := time.Hour
			if t.Code == "sts_c_dns" {
				wait = 5 * time.Minute // our own check, Let's Encrypt was not asked
			}
			if due(x.certs[d], time.Now()) && (t.Code == "" || time.Since(t.Time) > wait) {
				todo = append(todo, d)
			}
		}
	}
	x.mu.Unlock()
	slices.Sort(todo)
	for _, d := range todo {
		x.obtain(ctx, d)
	}
}

func (x *sts) obtain(ctx context.Context, d string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	x.mu.Lock()
	x.busy = d
	x.mu.Unlock()
	code, detail := "", ""
	if it := x.s.checker().STSName(ctx, x.s.dnsInput(d)); it.State == dnscheck.Fail {
		code, detail = "sts_c_dns", strings.Join(it.Found, ", ")
	} else if cert, err := x.order(ctx, d); err != nil {
		code, detail = "sts_c_acme", err.Error()
		log.Printf("web: certificate for mta-sts.%s: %v", d, err)
	} else {
		x.mu.Lock()
		x.certs[d] = cert
		x.mu.Unlock()
		log.Printf("web: got a certificate for mta-sts.%s, valid until %s", d, cert.Leaf.NotAfter.Format("2006-01-02"))
	}
	x.mu.Lock()
	x.busy = ""
	x.mu.Unlock()
	x.change(func(s *stsData) {
		now := time.Now().UTC()
		if code == "" {
			delete(s.Tries, d)
			return
		}
		t := stsTry{Code: code, Detail: detail, Time: now, Fails: s.Tries[d].recent(now)}
		if code == "sts_c_acme" {
			t.Fails = append(t.Fails, now)
		}
		s.Tries[d] = t
	})
}

// accountKey is the identity towards Let's Encrypt.
func (x *sts) accountKey() (crypto.Signer, error) {
	p := filepath.Join(x.dir(), "sts", "account.pem")
	if b, err := os.ReadFile(p); err == nil {
		if bl, _ := pem.Decode(b); bl != nil {
			if k, err := x509.ParsePKCS8PrivateKey(bl.Bytes); err == nil {
				if s, ok := k.(crypto.Signer); ok {
					return s, nil
				}
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	b, err := keyPEM(k)
	if err != nil {
		return nil, err
	}
	return k, x.write(p, b)
}

func keyPEM(k *ecdsa.PrivateKey) ([]byte, error) {
	b, err := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), err
}

func (x *sts) write(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return util.WriteFile(p, b, 0o600, -1, -1)
}

// order gets a certificate. Let's Encrypt proves the control over the name
// with a connection to port 443 (RFC 8737), so port 80 can stay closed.
func (x *sts) order(ctx context.Context, d string) (*tls.Certificate, error) {
	host := "mta-sts." + d
	key, err := x.accountKey()
	if err != nil {
		return nil, err
	}
	cl := &acme.Client{Key: key, DirectoryURL: x.s.set.Get().ACMEDirectory, UserAgent: "maddy-xzitgui/" + util.Version, HTTPClient: &http.Client{Timeout: 30 * time.Second}}
	if _, err := cl.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}
	o, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return nil, err
	}
	defer func() {
		x.mu.Lock()
		delete(x.challenge, host)
		x.mu.Unlock()
	}()
	for _, u := range o.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return nil, err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		i := slices.IndexFunc(z.Challenges, func(c *acme.Challenge) bool { return c.Type == "tls-alpn-01" })
		if i < 0 {
			return nil, errors.New("the certificate authority does not offer tls-alpn-01")
		}
		c, err := cl.TLSALPN01ChallengeCert(z.Challenges[i].Token, host)
		if err != nil {
			return nil, err
		}
		x.mu.Lock()
		x.challenge[host] = &c
		x.mu.Unlock()
		if _, err := cl.Accept(ctx, z.Challenges[i]); err != nil {
			return nil, err
		}
		if _, err := cl.WaitAuthorization(ctx, z.URI); err != nil {
			return nil, err
		}
	}
	uri := o.URI
	if o, err = cl.WaitOrder(ctx, uri); err != nil {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{}, DNSNames: []string{host}}, k)
	if err != nil {
		return nil, err
	}
	chain, _, err := cl.CreateOrderCert(ctx, o.FinalizeURL, csr, true)
	if err != nil {
		// While the certificate is still being made, the client looks for the
		// address of the order in this answer, but servers may leave it out.
		if o, werr := cl.WaitOrder(ctx, uri); werr == nil && o.CertURL != "" {
			chain, err = cl.FetchCert(ctx, o.CertURL, true)
		}
	}
	if err != nil {
		return nil, err
	}
	var b []byte
	for _, c := range chain {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	kb, err := keyPEM(k)
	if err != nil {
		return nil, err
	}
	b = append(b, kb...)
	cert, err := tls.X509KeyPair(b, b)
	if err != nil {
		return nil, err
	}
	return &cert, x.write(x.certFile(d), b)
}

// --- interface ---

type stsDomain struct {
	Name    string         `json:"name"`
	Policy  *mtasts.Policy `json:"policy"`
	Text    string         `json:"text"` // the file, or a suggestion for it
	Record  string         `json:"record"`
	Until   *time.Time     `json:"until"` // certificate
	Problem string         `json:"problem"`
	Detail  string         `json:"detail,omitempty"`
}

func (s *Server) stsList(c *reqCtx) (any, error) {
	if s.sts.broken != nil {
		return nil, s.sts.broken
	}
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	s.remember(st.Conf.Domains, nil)
	var fw helper.Firewall
	open := s.h.Call(c.ctx(), "fw.show", nil, &fw) != nil || !fw.Active || fw.HTTPS
	cfg, x := s.set.Get(), s.sts
	x.mu.Lock()
	defer x.mu.Unlock()
	out := []stsDomain{}
	for _, d := range st.Conf.Domains {
		e := stsDomain{Name: d, Text: mtasts.Policy{Mode: mtasts.Testing, MX: []string{st.Conf.Hostname}, MaxAge: 86400}.Text()}
		if p, ok := x.data.Policies[d]; ok {
			e.Policy, e.Text, e.Record = &p, p.Text(), p.Record()
			if !cfg.STSProxy {
				if cr := x.certs[d]; cr != nil && cr.Leaf != nil {
					e.Until = &cr.Leaf.NotAfter
				}
				t := x.data.Tries[d]
				switch {
				case x.busy == d:
					e.Problem = "sts_c_busy"
				case t.Code != "":
					e.Problem, e.Detail = t.Code, t.Detail
				case e.Until == nil && !cfg.ACMEAgreed:
					e.Problem = "sts_c_agree"
				case e.Until == nil && x.listenErr != "":
					e.Problem = "sts_c_port"
				case e.Until == nil:
					e.Problem = "sts_c_busy"
				}
			}
		}
		out = append(out, e)
	}
	ip, scheme := cfg.Listen, "https"
	if a, err := netip.ParseAddr(ip); err != nil || a.IsUnspecified() {
		ip = "127.0.0.1"
	}
	if cfg.TLS == "off" {
		scheme = "http"
	}
	return map[string]any{"backend": scheme + "://" + net.JoinHostPort(ip, fmt.Sprint(cfg.Port)), "domains": out, "hostname": st.Conf.Hostname, "proxy": cfg.STSProxy, "agreed": cfg.ACMEAgreed, "error": x.listenErr, "port_open": open}, nil
}

// stsProblems lists what would keep mail away once a policy is enforced.
func (s *Server) stsProblems(ctx context.Context, d string, p mtasts.Policy, host string) []apiError {
	out := []apiError{}
	if !p.Covers(host) {
		out = append(out, apiError{Code: "sts_p_host", Detail: host})
	}
	in := s.dnsInput(d)
	in.Hostname = host
	rs, err := s.checker().DNS.Lookup(ctx, d, dnscheck.TypeMX)
	if err != nil {
		out = append(out, apiError{Code: "sts_p_dns"})
	}
	for _, r := range rs {
		if h := strings.TrimSuffix(r.Data, "."); !p.Covers(h) && !strings.EqualFold(h, host) {
			out = append(out, apiError{Code: "sts_p_mx", Detail: h})
		}
	}
	var pair helper.TLSPair
	s.h.Call(ctx, "tls.pair", nil, &pair)
	in.Cert = []byte(pair.Cert)
	if dnscheck.Trusted(in.Cert, host) != nil {
		out = append(out, apiError{Code: "sts_p_cert"})
	}
	return out
}

func (s *Server) stsSave(c *reqCtx) (any, error) {
	var q struct {
		Domain, Text string
		Force        bool
	}
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	if !slices.Contains(st.Conf.Domains, q.Domain) {
		return nil, errCode(404, "not_found")
	}
	p, err := mtasts.Parse(q.Text)
	if err != nil {
		code, detail, _ := strings.Cut(err.Error(), ": ")
		return nil, &apiError{status: 422, Code: code, Detail: detail}
	}
	if p.Mode == mtasts.Enforce && !q.Force {
		if l := s.stsProblems(c.ctx(), q.Domain, p, st.Conf.Hostname); len(l) > 0 {
			return map[string]any{"saved": false, "problems": l}, nil
		}
	}
	changed := false
	err = s.sts.change(func(x *stsData) {
		old, ok := x.Policies[q.Domain]
		if ok && old.Text() == p.Text() {
			return
		}
		changed = true
		p.Changed = time.Now().UTC().Truncate(time.Second)
		p.ID = mtasts.NewID(old.ID, p.Changed)
		if s.sts.certs[q.Domain] == nil {
			if c, err := s.sts.loadCert(q.Domain); err == nil {
				s.sts.certs[q.Domain] = c // left from an earlier policy
			}
		}
		x.Policies[q.Domain] = p
	})
	if err != nil {
		return nil, err
	}
	if changed {
		c.log("sts.save", q.Domain+" ("+p.Mode+")")
		s.sts.wake()
	}
	return map[string]any{"saved": true, "changed": changed}, nil
}

func (s *Server) stsDelete(c *reqCtx) (any, error) {
	var q struct{ Domain string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if _, ok := s.sts.policy(q.Domain); !ok {
		return nil, errCode(404, "not_found")
	}
	if err := s.stsDrop(q.Domain, false); err != nil {
		return nil, err
	}
	c.log("sts.delete", q.Domain)
	return done, nil
}

// stsDrop removes the policy of a domain. The certificate stays unless the
// domain itself is gone, because Let's Encrypt limits how many it issues for
// the same name.
func (s *Server) stsDrop(d string, cert bool) error {
	x := s.sts
	if cert {
		if err := os.Remove(x.certFile(d)); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("web: %v", err)
		}
	}
	if _, ok := x.policy(d); !ok {
		return nil
	}
	err := x.change(func(s *stsData) { delete(s.Policies, d); delete(s.Tries, d) })
	if err != nil {
		return err
	}
	x.mu.Lock()
	delete(x.certs, d)
	x.mu.Unlock()
	x.wake()
	return nil
}

// stsCert tries to get a certificate now.
func (s *Server) stsCert(c *reqCtx) (any, error) {
	var q struct{ Domain string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if _, ok := s.sts.policy(q.Domain); !ok {
		return nil, errCode(404, "not_found")
	}
	slow := false
	err := s.sts.change(func(x *stsData) {
		t := x.Tries[q.Domain]
		if slow = len(t.recent(time.Now())) >= 4; !slow {
			t.Time = time.Time{}
			if t.Code != "" {
				x.Tries[q.Domain] = t
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if slow {
		return nil, errCode(429, "sts_slow")
	}
	s.sts.wake()
	return done, nil
}

// stsCheck looks at one domain from outside.
func (s *Server) stsCheck(c *reqCtx) (any, error) {
	d := c.r.FormValue("domain")
	p, ok := s.sts.policy(d)
	if !ok {
		return nil, errCode(404, "not_found")
	}
	ctx, cancel := context.WithTimeout(c.ctx(), 25*time.Second)
	defer cancel()
	var st helper.Status
	if err := s.h.Call(ctx, "status", nil, &st); err != nil {
		return nil, err
	}
	ch, in := s.checker(), s.dnsInput(d)
	in.STS, in.Hostname = p.Record(), st.Conf.Hostname
	items := make([]dnscheck.Item, 4)
	var wg sync.WaitGroup
	wg.Go(func() { items[0] = ch.STSName(ctx, in) })
	wg.Go(func() { items[1] = ch.STSFile(ctx, in, p.Text()) })
	wg.Go(func() { items[2] = ch.STSRecord(ctx, in) })
	wg.Go(func() { items[3] = ch.TLSRPT(ctx, in) })
	wg.Wait()
	if s.set.Get().STSProxy && items[0].Code == "wrong_ip" {
		items[0].State = dnscheck.Warn // the other web server may run elsewhere
	}
	if items[0].State != dnscheck.Fail {
		// The name was missing before, so there is a certificate to get now.
		now := false
		if err := s.sts.change(func(x *stsData) {
			if t := x.Tries[d]; t.Code == "sts_c_dns" {
				t.Time, now = time.Time{}, true
				x.Tries[d] = t
			}
		}); err != nil {
			return nil, err
		}
		if now {
			s.sts.wake()
		}
	}
	return map[string]any{"items": items}, nil
}

// checker returns the DNS checks with the configured resolvers.
func (s *Server) checker() *dnscheck.Checker {
	cl := &dnscheck.Client{Timeout: 4 * time.Second}
	for _, r := range s.set.Get().Resolvers {
		if _, err := netip.ParseAddrPort(r); err != nil {
			r = net.JoinHostPort(r, "53")
		}
		cl.Servers = append(cl.Servers, r)
	}
	return &dnscheck.Checker{DNS: cl, HTTP: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: cl.DialSTS, DisableKeepAlives: true, TLSHandshakeTimeout: 6 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Dial: (&net.Dialer{}).DialContext}
}

func (s *Server) dnsInput(d string) dnscheck.Input {
	return dnscheck.Input{Domain: d, IPs: PublicIPs(s.set.Get().PublicIPs)}
}
