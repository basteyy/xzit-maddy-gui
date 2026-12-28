package dnscheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"xzit.de/maddy-xzitgui/internal/mtasts"
)

// States of a check.
const (
	OK   = "ok"
	Warn = "warn"
	Fail = "fail"
	Info = "info"
)

// Item is the result for one record.
type Item struct {
	ID       string   `json:"id"`
	State    string   `json:"state"`
	Code     string   `json:"code"` // explanation, translated by the interface
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Expected string   `json:"expected"`
	Found    []string `json:"found"`
	Detail   string   `json:"detail,omitempty"`
}

// Input describes the server.
type Input struct {
	Hostname string
	Domain   string
	IPs      []netip.Addr // public addresses of this server
	Selector string
	DKIM     string // expected record
	Cert     []byte // PEM chain
	STS      string // record for the MTA-STS policy of this server
}

// Checker runs the checks.
type Checker struct {
	DNS  *Client
	HTTP *http.Client
	// Dial opens the test connection to port 25 of a foreign server.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func texts(rs []RR) []string {
	out := []string{}
	for _, r := range rs {
		if r.Type == TypeMX {
			out = append(out, fmt.Sprintf("%d %s", r.Pref, r.Data))
		} else {
			out = append(out, r.Data)
		}
	}
	return out
}

func withPrefix(rs []RR, p string) []string {
	out := []string{}
	for _, r := range rs {
		if len(r.Data) >= len(p) && strings.EqualFold(r.Data[:len(p)], p) {
			out = append(out, r.Data)
		}
	}
	return out
}

// dnsFail fills in an item when the lookup itself failed.
func dnsFail(it *Item, err error) bool {
	if err == nil || errors.Is(err, ErrNX) {
		return false
	}
	it.State, it.Code, it.Detail = Warn, "dns_error", err.Error()
	return true
}

func eq(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// Server checks everything that concerns the host name, once per server.
func (c *Checker) Server(ctx context.Context, in Input) []Item {
	items := make([]Item, 0, 8)
	var v4, v6 []netip.Addr
	for _, a := range in.IPs {
		if a.Unmap().Is4() {
			v4 = append(v4, a.Unmap())
		} else {
			v6 = append(v6, a)
		}
	}
	host := func(id, name string, typ uint16, mine []netip.Addr) Item {
		it := Item{ID: id, Name: in.Hostname, Type: name, Found: []string{}}
		if len(mine) > 0 {
			it.Expected = mine[0].String()
		}
		rs, err := c.DNS.Lookup(ctx, in.Hostname, typ)
		if dnsFail(&it, err) {
			return it
		}
		it.Found = texts(rs)
		match := 0
		for _, f := range it.Found {
			if a, err := netip.ParseAddr(f); err == nil && slices.Contains(mine, a) {
				match++
			}
		}
		switch {
		case len(it.Found) == 0 && len(mine) == 0 && typ == TypeAAAA:
			it.State, it.Code = Info, "no_ipv6"
		case len(it.Found) == 0 && typ == TypeAAAA:
			it.State, it.Code = Warn, "missing"
		case len(it.Found) == 0:
			it.State, it.Code = Fail, "missing"
		case len(mine) == 0:
			it.State, it.Code = Warn, "ip_unknown"
		case match == len(it.Found):
			it.State, it.Code = OK, "ok"
		default:
			it.State, it.Code = Fail, "wrong_ip"
		}
		return it
	}
	items = append(items, host("a", "A", TypeA, v4), host("aaaa", "AAAA", TypeAAAA, v6))

	for _, a := range append(slices.Clone(v4), v6...) {
		it := Item{ID: "ptr", Name: a.String(), Type: "PTR", Expected: in.Hostname, Found: []string{}}
		rs, err := c.DNS.Lookup(ctx, ReverseName(a), TypePTR)
		if !dnsFail(&it, err) {
			it.Found = texts(rs)
			switch {
			case len(rs) == 0:
				it.State, it.Code = Fail, "ptr_missing"
			case slices.ContainsFunc(it.Found, func(f string) bool { return eq(f, in.Hostname) }):
				it.State, it.Code = OK, "ok"
			default:
				it.State, it.Code = Fail, "ptr_wrong"
			}
		}
		items = append(items, it)
	}

	tlsa := Item{ID: "tlsa", Name: "_25._tcp." + in.Hostname, Type: "TLSA", Expected: TLSA(in.Cert), Found: []string{}}
	rs, err := c.DNS.Lookup(ctx, tlsa.Name, TypeTLSA)
	if !dnsFail(&tlsa, err) {
		tlsa.Found = texts(rs)
		switch {
		case len(rs) == 0:
			tlsa.State, tlsa.Code = Info, "tlsa_optional"
		case tlsa.Expected != "" && slices.Contains(tlsa.Found, tlsa.Expected):
			tlsa.State, tlsa.Code = OK, "ok"
		case slices.ContainsFunc(tlsa.Found, func(f string) bool { return matchTLSA(f, in.Cert) }):
			tlsa.State, tlsa.Code = OK, "ok"
		default:
			tlsa.State, tlsa.Code = Fail, "tlsa_wrong"
		}
	}
	items = append(items, tlsa, Cert(in, time.Now()), c.outbound(ctx))
	return items
}

// Domain checks the records of one mail domain.
func (c *Checker) Domain(ctx context.Context, in Input) []Item {
	checks := []func(context.Context, Input) Item{c.mx, c.spf, c.dkim, c.dmarc, c.mtasts, c.TLSRPT}
	items := make([]Item, len(checks))
	var wg sync.WaitGroup
	for i, f := range checks {
		wg.Add(1)
		go func() { defer wg.Done(); items[i] = f(ctx, in) }()
	}
	wg.Wait()
	return items
}

func (c *Checker) mx(ctx context.Context, in Input) Item {
	it := Item{ID: "mx", Name: in.Domain, Type: "MX", Expected: "10 " + in.Hostname + ".", Found: []string{}}
	rs, err := c.DNS.Lookup(ctx, in.Domain, TypeMX)
	if dnsFail(&it, err) {
		return it
	}
	it.Found = texts(rs)
	best, mine := 1<<30, -1
	for _, r := range rs {
		best = min(best, r.Pref)
		if eq(r.Data, in.Hostname) && (mine < 0 || r.Pref < mine) {
			mine = r.Pref
		}
	}
	switch {
	case len(rs) == 0:
		it.State, it.Code = Fail, "missing"
	case mine < 0:
		it.State, it.Code = Fail, "mx_wrong"
	case mine > best:
		it.State, it.Code = Warn, "mx_backup"
	default:
		it.State, it.Code = OK, "ok"
	}
	return it
}

func (c *Checker) spf(ctx context.Context, in Input) Item {
	it := Item{ID: "spf", Name: in.Domain, Type: "TXT", Expected: "v=spf1 mx ~all", Found: []string{}}
	rs, err := c.DNS.Lookup(ctx, in.Domain, TypeTXT)
	if dnsFail(&it, err) {
		return it
	}
	it.Found = withPrefix(rs, "v=spf1")
	switch {
	case len(it.Found) == 0:
		it.State, it.Code = Fail, "missing"
		return it
	case len(it.Found) > 1:
		it.State, it.Code = Fail, "spf_multiple"
		return it
	}
	if len(in.IPs) == 0 {
		it.State, it.Code = Warn, "ip_unknown"
		return it
	}
	for _, ip := range in.IPs {
		e := &spfEval{c: c.DNS}
		switch q, err := e.eval(ctx, in.Domain, it.Found[0], ip.Unmap(), 0); {
		case err != nil:
			it.State, it.Code, it.Detail = Fail, "spf_error", err.Error()
			return it
		case q != '+':
			it.State, it.Code, it.Detail = Fail, "spf_denied", ip.String()
			return it
		}
	}
	it.State, it.Code = OK, "ok"
	if strings.Contains(it.Found[0]+" ", "+all ") || strings.HasSuffix(it.Found[0], " all") {
		it.State, it.Code = Warn, "spf_open"
	}
	return it
}

// spfEval is a compact SPF evaluation without macros.
type spfEval struct {
	c       *Client
	lookups int
}

func (e *spfEval) eval(ctx context.Context, domain, rec string, ip netip.Addr, depth int) (byte, error) {
	if depth > 10 {
		return 0, errors.New("too many includes")
	}
	redirect := ""
	for _, t := range strings.Fields(rec)[1:] {
		if v, ok := strings.CutPrefix(strings.ToLower(t), "redirect="); ok {
			redirect = v
			continue
		}
		if i := strings.IndexByte(t, '='); i > 0 && !strings.ContainsAny(t[:i], ":/") {
			continue // other modifiers
		}
		q := byte('+')
		if strings.IndexByte("+-~?", t[0]) >= 0 {
			q, t = t[0], t[1:]
		}
		mech, arg, _ := strings.Cut(t, ":")
		mech = strings.ToLower(mech)
		var cidr string
		if mech != "ip4" && mech != "ip6" {
			if arg != "" {
				arg, cidr, _ = strings.Cut(arg, "/")
			} else {
				mech, cidr, _ = strings.Cut(mech, "/")
			}
		}
		if arg == "" {
			arg = domain
		}
		inNet := func(addr string) bool {
			a, err := netip.ParseAddr(addr)
			if err != nil || a.Is4() != ip.Is4() {
				return false
			}
			bits := a.BitLen()
			v4, v6, _ := strings.Cut(cidr, "//")
			if a.Is6() {
				v4 = v6
			}
			if v4 != "" {
				fmt.Sscan(v4, &bits)
			}
			p, err := a.Prefix(bits)
			return err == nil && p.Contains(ip)
		}
		count := func() error {
			if e.lookups++; e.lookups > 10 { // limit of RFC 7208
				return errors.New("more than 10 DNS lookups")
			}
			return nil
		}
		hosts := func(name string) (bool, error) {
			typ := uint16(TypeA)
			if ip.Is6() {
				typ = TypeAAAA
			}
			rs, err := e.c.Lookup(ctx, name, typ)
			if err != nil && !errors.Is(err, ErrNX) {
				return false, err
			}
			return slices.ContainsFunc(rs, func(r RR) bool { return inNet(r.Data) }), nil
		}
		hit := false
		var err error
		switch mech {
		case "all":
			hit = true
		case "ip4", "ip6":
			if !strings.Contains(arg, "/") {
				a, perr := netip.ParseAddr(arg)
				hit = perr == nil && a == ip
			} else {
				p, perr := netip.ParsePrefix(arg)
				hit = perr == nil && p.Masked().Contains(ip)
			}
		case "a":
			if err = count(); err == nil {
				hit, err = hosts(arg)
			}
		case "mx":
			if err = count(); err == nil {
				var rs []RR
				rs, err = e.c.Lookup(ctx, arg, TypeMX)
				if errors.Is(err, ErrNX) {
					err = nil
				}
				for _, r := range rs {
					if hit || err != nil {
						break
					}
					hit, err = hosts(r.Data)
				}
			}
		case "include":
			if err = count(); err == nil {
				var sub string
				if sub, err = e.record(ctx, arg); err == nil {
					var r byte
					r, err = e.eval(ctx, arg, sub, ip, depth+1)
					hit = r == '+'
				}
			}
		case "exists", "ptr":
			err = count()
		default:
			err = fmt.Errorf("unknown term %q", t)
		}
		if err != nil {
			return 0, err
		}
		if hit {
			return q, nil
		}
	}
	if redirect != "" {
		sub, err := e.record(ctx, redirect)
		if err != nil {
			return 0, err
		}
		return e.eval(ctx, redirect, sub, ip, depth+1)
	}
	return '?', nil
}

func (e *spfEval) record(ctx context.Context, d string) (string, error) {
	rs, err := e.c.Lookup(ctx, d, TypeTXT)
	if err != nil {
		return "", fmt.Errorf("%s: %w", d, err)
	}
	s := withPrefix(rs, "v=spf1")
	if len(s) != 1 {
		return "", fmt.Errorf("%s has %d SPF records", d, len(s))
	}
	return s[0], nil
}

func tagValue(rec, tag string) string {
	for _, p := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(p, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.Join(strings.Fields(v), "")
		}
	}
	return ""
}

func (c *Checker) dkim(ctx context.Context, in Input) Item {
	it := Item{ID: "dkim", Name: in.Selector + "._domainkey." + in.Domain, Type: "TXT", Expected: in.DKIM, Found: []string{}}
	if in.DKIM == "" {
		it.State, it.Code = Warn, "dkim_nokey"
		return it
	}
	rs, err := c.DNS.Lookup(ctx, it.Name, TypeTXT)
	if dnsFail(&it, err) {
		return it
	}
	it.Found = texts(rs)
	want := tagValue(in.DKIM, "p")
	switch {
	case len(rs) == 0:
		it.State, it.Code = Fail, "missing"
	case len(rs) > 1:
		it.State, it.Code = Fail, "dkim_multiple"
	case tagValue(rs[0].Data, "p") == want:
		it.State, it.Code = OK, "ok"
	default:
		it.State, it.Code = Fail, "dkim_wrong"
	}
	return it
}

func (c *Checker) dmarc(ctx context.Context, in Input) Item {
	it := Item{ID: "dmarc", Name: "_dmarc." + in.Domain, Type: "TXT",
		Expected: "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + in.Domain, Found: []string{}}
	rs, err := c.DNS.Lookup(ctx, it.Name, TypeTXT)
	if dnsFail(&it, err) {
		return it
	}
	it.Found = withPrefix(rs, "v=DMARC1")
	switch {
	case len(it.Found) == 0:
		it.State, it.Code = Fail, "missing"
	case len(it.Found) > 1:
		it.State, it.Code = Fail, "dmarc_multiple"
	case strings.EqualFold(tagValue(it.Found[0], "p"), "none"):
		it.State, it.Code = Warn, "dmarc_none"
	case tagValue(it.Found[0], "p") == "":
		it.State, it.Code = Fail, "dmarc_invalid"
	default:
		it.State, it.Code = OK, "ok"
	}
	return it
}

// STSName checks where mta-sts.DOMAIN points to. The suggestion is a CNAME for
// the mail server, which never has to change. An address works too, but is
// not what was suggested, so it does not count as correct.
func (c *Checker) STSName(ctx context.Context, in Input) Item {
	it := Item{ID: "stsname", Name: "mta-sts." + in.Domain, Type: "CNAME", Expected: in.Hostname + ".", Found: []string{}}
	alias, err := c.DNS.Fresh(ctx, it.Name, TypeCNAME)
	if dnsFail(&it, err) {
		return it
	}
	name := it.Name
	for _, r := range alias {
		name = strings.TrimSuffix(r.Data, ".")
		it.Found = append(it.Found, name+".")
	}
	n, other := 0, ""
	for _, typ := range []uint16{TypeA, TypeAAAA} {
		rs, err := c.DNS.Fresh(ctx, name, typ)
		if dnsFail(&it, err) {
			return it
		}
		for _, r := range rs {
			n++
			it.Found = append(it.Found, r.Data)
			if a, err := netip.ParseAddr(r.Data); err != nil || !slices.Contains(in.IPs, a.Unmap()) {
				other = map[uint16]string{TypeA: "wrong_ip", TypeAAAA: "sts_ip6"}[typ]
			}
		}
	}
	switch {
	case n == 0 && len(alias) > 0:
		it.State, it.Code = Fail, "sts_alias"
	case n == 0:
		it.State, it.Code = Fail, "missing"
	case len(in.IPs) == 0:
		it.State, it.Code = Info, "ip_unknown"
	case other == "sts_ip6":
		it.State, it.Code = Warn, other // the server may have several
	case other != "":
		it.State, it.Code = Fail, other
	case len(alias) == 0:
		it.State, it.Code = Info, "sts_direct"
	case !eq(name, in.Hostname):
		it.State, it.Code = Info, "sts_detour"
	default:
		it.State, it.Code = OK, "ok"
	}
	return it
}

// STSRecord checks the TXT record that announces a policy. in.STS is the
// record that belongs to the policy of this server, if there is one.
func (c *Checker) STSRecord(ctx context.Context, in Input) Item {
	it := Item{ID: "mtasts", Name: "_mta-sts." + in.Domain, Type: "TXT", Expected: in.STS, Found: []string{}}
	rs, err := c.DNS.Fresh(ctx, it.Name, TypeTXT)
	if dnsFail(&it, err) {
		return it
	}
	it.Found = withPrefix(rs, "v=STSv1")
	id := func(rec string) string {
		for _, t := range strings.Split(rec, ";") {
			if k, v, _ := strings.Cut(t, "="); strings.TrimSpace(k) == "id" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	switch {
	case len(it.Found) == 0 && in.STS == "":
		it.State, it.Code = Info, "mtasts_optional"
	case len(it.Found) == 0:
		it.State, it.Code = Warn, "mtasts_txt"
	case len(it.Found) > 1:
		it.State, it.Code = Fail, "mtasts_multiple"
	case in.STS != "" && id(it.Found[0]) != id(in.STS):
		it.State, it.Code = Warn, "mtasts_id"
	default:
		it.State, it.Code = OK, "ok"
	}
	return it
}

// DialSTS connects to mta-sts.DOMAIN by asking the DNS like the other checks,
// because the system might remember that the name did not exist.
func (c *Client) DialSTS(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	host, port, _ := net.SplitHostPort(addr)
	name := host
	if al, _ := c.Fresh(ctx, host, TypeCNAME); len(al) > 0 {
		name = strings.TrimSuffix(al[0].Data, ".")
	}
	err := errors.New("no address for " + host)
	for _, typ := range []uint16{TypeA, TypeAAAA} {
		rs, lerr := c.Fresh(ctx, name, typ)
		if lerr != nil && !errors.Is(lerr, ErrNX) {
			err = lerr
		}
		for _, r := range rs {
			var conn net.Conn
			if conn, err = d.DialContext(ctx, network, net.JoinHostPort(r.Data, port)); err == nil {
				return conn, nil
			}
		}
	}
	return nil, err
}

func (c *Checker) stsFetch(ctx context.Context, d string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://mta-sts."+d+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		return "", err
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		if u := (*url.Error)(nil); errors.As(err, &u) {
			err = u.Err // the address is shown anyway
		}
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", errors.New(res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	return string(b), err
}

// STSFile fetches the policy the way other mail servers do and compares it.
func (c *Checker) STSFile(ctx context.Context, in Input, want string) Item {
	it := Item{ID: "stsfile", Name: "https://mta-sts." + in.Domain + "/.well-known/mta-sts.txt", Type: "HTTPS", Found: []string{}}
	got, err := c.stsFetch(ctx, in.Domain)
	flat := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }
	switch {
	case err != nil:
		it.State, it.Code, it.Detail = Fail, "sts_fetch", err.Error()
	case flat(got) != flat(want):
		it.State, it.Code = Fail, "sts_other"
	default:
		it.State, it.Code = OK, "ok"
	}
	return it
}

func (c *Checker) mtasts(ctx context.Context, in Input) Item {
	it := c.STSRecord(ctx, in)
	if len(it.Found) != 1 {
		return it
	}
	text, err := c.stsFetch(ctx, in.Domain)
	if err != nil {
		it.State, it.Code, it.Detail = Fail, "mtasts_file", err.Error()
		return it
	}
	p, err := mtasts.Parse(text)
	switch {
	case err != nil:
		it.State, it.Code, it.Detail = Fail, "mtasts_bad", err.Error()
	case p.Mode == mtasts.None:
		it.State, it.Code = Info, "mtasts_none"
	case !p.Covers(in.Hostname):
		it.State, it.Code = Fail, "mtasts_mx"
	case it.State != OK:
	case p.Mode != mtasts.Enforce:
		it.State, it.Code, it.Detail = Warn, "mtasts_mode", p.Mode
	}
	return it
}

// TLSRPT checks the record that asks for reports about failed encryption.
func (c *Checker) TLSRPT(ctx context.Context, in Input) Item {
	it := Item{ID: "tlsrpt", Name: "_smtp._tls." + in.Domain, Type: "TXT",
		Expected: "v=TLSRPTv1; rua=mailto:postmaster@" + in.Domain, Found: []string{}}
	rs, err := c.DNS.Fresh(ctx, it.Name, TypeTXT)
	if dnsFail(&it, err) {
		return it
	}
	it.Found = withPrefix(rs, "v=TLSRPTv1")
	if len(it.Found) == 0 {
		it.State, it.Code = Info, "tlsrpt_optional"
	} else {
		it.State, it.Code = OK, "ok"
	}
	return it
}

func leaf(pemChain []byte) *x509.Certificate {
	b, _ := pem.Decode(pemChain)
	if b == nil {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return c
}

// TLSA returns the "3 1 1" record for the certificate.
func TLSA(pemChain []byte) string {
	c := leaf(pemChain)
	if c == nil {
		return ""
	}
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "3 1 1 " + hex.EncodeToString(h[:])
}

func matchTLSA(rec string, pemChain []byte) bool {
	c := leaf(pemChain)
	if c == nil {
		return false
	}
	h := sha256.Sum256(c.Raw)
	return rec == "3 0 1 "+hex.EncodeToString(h[:])
}

// Cert checks the certificate of the mail server.
func Cert(in Input, now time.Time) Item {
	it := Item{ID: "cert", Name: in.Hostname, Type: "TLS", Found: []string{}}
	c := leaf(in.Cert)
	if c == nil {
		it.State, it.Code = Warn, "cert_missing"
		return it
	}
	it.Found = []string{c.NotAfter.UTC().Format("2006-01-02")}
	it.Detail = c.Issuer.CommonName
	switch {
	case now.After(c.NotAfter):
		it.State, it.Code = Fail, "cert_expired"
	case c.VerifyHostname(in.Hostname) != nil:
		it.State, it.Code = Fail, "cert_name"
	case bytes.Equal(c.RawIssuer, c.RawSubject):
		it.State, it.Code = Warn, "cert_self"
	case c.NotAfter.Sub(now) < 14*24*time.Hour:
		it.State, it.Code = Warn, "cert_soon"
	default:
		it.State, it.Code = OK, "ok"
	}
	return it
}

// outbound tests whether the provider lets us connect to port 25.
func (c *Checker) outbound(ctx context.Context) Item {
	const target = "gmail.com"
	it := Item{ID: "port25", Name: target, Type: "TCP 25", Found: []string{}}
	rs, err := c.DNS.Lookup(ctx, target, TypeMX)
	if err != nil || len(rs) == 0 {
		it.State, it.Code = Warn, "dns_error"
		if err != nil {
			it.Detail = err.Error()
		}
		return it
	}
	slices.SortFunc(rs, func(a, b RR) int { return a.Pref - b.Pref })
	dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ips, err := c.DNS.Lookup(dctx, rs[0].Data, TypeA)
	if err != nil || len(ips) == 0 {
		it.State, it.Code = Warn, "dns_error"
		return it
	}
	conn, err := c.Dial(dctx, "tcp", net.JoinHostPort(ips[0].Data, "25"))
	if err != nil {
		it.State, it.Code, it.Detail = Fail, "port25_blocked", err.Error()
		return it
	}
	conn.Close()
	it.State, it.Code = OK, "ok"
	return it
}

// Trusted reports whether other servers accept the certificate for host.
// Unlike for ordinary mail, MTA-STS makes this a condition.
func Trusted(pemChain []byte, host string) error {
	var certs []*x509.Certificate
	for b, rest := pem.Decode(pemChain); b != nil; b, rest = pem.Decode(rest) {
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		return errors.New("no certificate")
	}
	pool := x509.NewCertPool()
	for _, c := range certs[1:] {
		pool.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool})
	return err
}
