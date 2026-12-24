package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/basteyy/xzit-maddy-gui/internal/dnscheck"
	"github.com/basteyy/xzit-maddy-gui/internal/helper"
	"github.com/basteyy/xzit-maddy-gui/internal/util"
)

type dnsResult struct {
	Domain string          `json:"domain"` // empty for the server itself
	Time   time.Time       `json:"time"`
	Items  []dnscheck.Item `json:"items"`
}

func (s *Server) dnsFile() string { return filepath.Join(s.set.Get().DataDir, "dns.json") }

func (s *Server) loadDNS() { util.LoadJSON(s.dnsFile(), &s.dnsLast) }

// PublicIPs returns the configured addresses or the public ones of the
// network interfaces.
func PublicIPs(conf []string) []netip.Addr {
	var out []netip.Addr
	for _, p := range conf {
		if a, err := netip.ParseAddr(p); err == nil {
			out = append(out, a.Unmap())
		}
	}
	if len(out) > 0 {
		return out
	}
	as, _ := net.InterfaceAddrs()
	var v6 netip.Addr
	for _, x := range as {
		n, ok := x.(*net.IPNet)
		if !ok {
			continue
		}
		a, _ := netip.AddrFromSlice(n.IP)
		a = a.Unmap()
		if !a.IsGlobalUnicast() || a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
			continue
		}
		if a.Is4() {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		} else if !v6.IsValid() {
			v6 = a // temporary addresses would only confuse the check
		}
	}
	if v6.IsValid() {
		out = append(out, v6)
	}
	return out
}

func (s *Server) dnsShow(*reqCtx) (any, error) {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	res := []dnsResult{}
	s.domMu.RLock()
	for k, r := range s.dnsLast {
		if k == "" || s.domains[k] {
			res = append(res, r)
		}
	}
	s.domMu.RUnlock()
	ips := []string{}
	for _, a := range PublicIPs(s.set.Get().PublicIPs) {
		ips = append(ips, a.String())
	}
	return map[string]any{"results": res, "ips": ips}, nil
}

func (s *Server) dnsRun(c *reqCtx) (any, error) {
	var q struct{ Domains []string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(c.ctx(), 90*time.Second)
	defer cancel()
	var st helper.Status
	if err := s.h.Call(ctx, "status", nil, &st); err != nil {
		return nil, err
	}
	s.remember(st.Conf.Domains, nil)
	var keys []helper.DKIM
	if err := s.h.Call(ctx, "dkim.list", nil, &keys); err != nil {
		return nil, err
	}
	var pair helper.TLSPair
	s.h.Call(ctx, "tls.pair", nil, &pair)
	cfg := s.set.Get()
	cl := &dnscheck.Client{Timeout: 4 * time.Second}
	for _, r := range cfg.Resolvers {
		if _, err := netip.ParseAddrPort(r); err != nil {
			r = net.JoinHostPort(r, "53")
		}
		cl.Servers = append(cl.Servers, r)
	}
	ch := &dnscheck.Checker{DNS: cl, HTTP: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Dial: (&net.Dialer{}).DialContext}
	base := dnscheck.Input{Hostname: st.Conf.Hostname, IPs: PublicIPs(cfg.PublicIPs), Selector: st.Conf.Selector, Cert: []byte(pair.Cert)}

	var mu sync.Mutex
	var wg sync.WaitGroup
	results := []dnsResult{}
	add := func(d string, items []dnscheck.Item) {
		mu.Lock()
		defer mu.Unlock()
		results = append(results, dnsResult{d, time.Now().UTC(), items})
	}
	slots := make(chan struct{}, 4)
	run := func(d string, f func() []dnscheck.Item) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			add(d, f())
		}()
	}
	run("", func() []dnscheck.Item { return ch.Server(ctx, base) })
	for _, d := range st.Conf.Domains {
		if len(q.Domains) > 0 && !slices.Contains(q.Domains, d) {
			continue
		}
		in := base
		in.Domain = d
		for _, k := range keys {
			if k.Domain == d {
				in.DKIM = k.Record
			}
		}
		run(d, func() []dnscheck.Item { return ch.Domain(ctx, in) })
	}
	wg.Wait()
	s.dnsMu.Lock()
	for _, r := range results {
		s.dnsLast[r.Domain] = r
	}
	util.SaveJSON(s.dnsFile(), s.dnsLast, 0o600)
	s.dnsMu.Unlock()
	return s.dnsShow(c)
}

// dnsSummary counts problems for the overview.
func (s *Server) dnsSummary() map[string]any {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	s.domMu.RLock()
	defer s.domMu.RUnlock()
	n := map[string]int{}
	var last time.Time
	for k, r := range s.dnsLast {
		if k != "" && !s.domains[k] {
			continue
		}
		if r.Time.After(last) {
			last = r.Time
		}
		for _, i := range r.Items {
			n[i.State]++
		}
	}
	return map[string]any{"time": last, "ok": n["ok"], "warn": n["warn"], "fail": n["fail"]}
}
