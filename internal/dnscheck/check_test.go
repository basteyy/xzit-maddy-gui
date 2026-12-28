package dnscheck

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

type zone map[string][]RR

func (z zone) answer(q []byte) []byte {
	name, off, _ := unpackName(q, 12)
	typ := binary.BigEndian.Uint16(q[off:])
	var rs []RR
	exists := false
	for k, v := range z { // follow an alias like a resolver does
		if strings.EqualFold(k, name) && len(v) == 1 && v[0].Type == TypeCNAME && typ != TypeCNAME {
			rs, name, exists = append(rs, v[0]), v[0].Data, true
			break
		}
	}
	for k, v := range z {
		if strings.EqualFold(k, name) {
			exists = true
			for _, r := range v {
				if r.Type == typ {
					rs = append(rs, r)
				}
			}
		}
	}
	m := append([]byte{}, q[:off+4]...)
	m[2], m[3] = 0x81, 0x80
	if !exists {
		m[3] |= 3
	}
	binary.BigEndian.PutUint16(m[6:], uint16(len(rs)))
	binary.BigEndian.PutUint16(m[10:], 0)
	for _, r := range rs {
		var d []byte
		switch r.Type {
		case TypeA, TypeAAAA:
			d = netip.MustParseAddr(r.Data).AsSlice()
		case TypePTR, TypeCNAME, TypeNS:
			d, _ = packName(r.Data)
		case TypeMX:
			n, _ := packName(r.Data)
			d = append([]byte{0, byte(r.Pref)}, n...)
		case TypeTXT:
			for s := r.Data; len(s) > 0; {
				k := min(255, len(s))
				d = append(append(d, byte(k)), s[:k]...)
				s = s[k:]
			}
		}
		m = append(m, 0xc0, 12) // compressed owner name
		m = binary.BigEndian.AppendUint16(m, r.Type)
		m = append(m, 0, 1, 0, 0, 0, 60)
		m = append(binary.BigEndian.AppendUint16(m, uint16(len(d))), d...)
	}
	return m
}

func (z zone) serve(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); pc.Close() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			m := z.answer(b[:n])
			if len(m) > 512 {
				m = m[:n-11]
				m[2] |= 2 // truncated
			}
			pc.WriteTo(m, a)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var n [2]byte
			io.ReadFull(c, n[:])
			b := make([]byte, binary.BigEndian.Uint16(n[:]))
			io.ReadFull(c, b)
			m := z.answer(b)
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
			c.Close()
		}
	}()
	return l.Addr().String()
}

func states(items []Item) map[string]string {
	m := map[string]string{}
	for _, i := range items {
		m[i.ID] = i.State + ":" + i.Code
	}
	return m
}

func TestChecks(t *testing.T) {
	key := "v=DKIM1; k=rsa; p=" + strings.Repeat("MIIB", 150)
	z := zone{
		"mail.example.org":               {{Type: TypeA, Data: "192.0.2.10"}, {Type: TypeAAAA, Data: "2001:db8::10"}},
		"10.2.0.192.in-addr.arpa":        {{Type: TypePTR, Data: "mail.example.org"}},
		"example.org":                    {{Type: TypeMX, Pref: 10, Data: "mail.example.org"}, {Type: TypeTXT, Data: "v=spf1 mx include:_spf.example.net -all"}, {Type: TypeTXT, Data: "other"}},
		"default._domainkey.example.org": {{Type: TypeTXT, Data: strings.Replace(key, "; k=", ";k=", 1)}},
		"_dmarc.example.org":             {{Type: TypeTXT, Data: "v=DMARC1; p=none"}},
		"bad.example":                    {{Type: TypeMX, Pref: 10, Data: "mx.other.example"}, {Type: TypeTXT, Data: "v=spf1 a:www.bad.example ip4:198.51.100.0/24 ~all"}},
		"www.bad.example":                {{Type: TypeA, Data: "198.51.100.7"}},
		"gmail.com":                      {{Type: TypeMX, Pref: 5, Data: "mx.google.test"}},
		"mx.google.test":                 {{Type: TypeA, Data: "198.51.100.25"}},
	}
	c := &Checker{DNS: &Client{Servers: []string{z.serve(t)}, Timeout: time.Second}, HTTP: http.DefaultClient,
		Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("timeout") }}
	in := Input{Hostname: "mail.example.org", Domain: "example.org", Selector: "default", DKIM: key,
		IPs: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}}
	ctx := context.Background()

	s := states(c.Domain(ctx, in))
	want := map[string]string{"mx": "ok:ok", "spf": "ok:ok", "dkim": "ok:ok", "dmarc": "warn:dmarc_none", "mtasts": "info:mtasts_optional", "tlsrpt": "info:tlsrpt_optional"}
	for k, v := range want {
		if s[k] != v {
			t.Errorf("%s: got %s, want %s", k, s[k], v)
		}
	}
	srv := c.Server(ctx, in)
	got := states(srv)
	if got["a"] != "ok:ok" || got["aaaa"] != "ok:ok" || got["port25"] != "fail:port25_blocked" || got["tlsa"] != "info:tlsa_optional" {
		t.Errorf("server: %v", got)
	}
	var ptr []string
	for _, i := range srv {
		if i.ID == "ptr" {
			ptr = append(ptr, i.Code)
		}
	}
	if !slices.Equal(ptr, []string{"ok", "ptr_missing"}) {
		t.Errorf("ptr: %v", ptr)
	}

	in.Domain, in.IPs = "bad.example", in.IPs[:1]
	s = states(c.Domain(ctx, in))
	if s["mx"] != "fail:mx_wrong" || s["spf"] != "fail:spf_denied" || s["dkim"] != "fail:missing" || s["dmarc"] != "fail:missing" {
		t.Errorf("bad domain: %v", s)
	}
	in.IPs = []netip.Addr{netip.MustParseAddr("198.51.100.7")}
	if s = states([]Item{c.spf(ctx, in)}); s["spf"] != "ok:ok" {
		t.Errorf("spf a:/ip4: %v", s)
	}
	c.DNS.Servers = []string{"127.0.0.1:1"}
	if s = states([]Item{c.mx(ctx, in)}); s["mx"] != "warn:dns_error" {
		t.Errorf("dead resolver: %v", s)
	}
}

func TestSTS(t *testing.T) {
	const policy = "version: STSv1\nmode: enforce\nmx: mail.example.org\nmax_age: 86400\n"
	a := func(s string) RR { return RR{Type: TypeA, Data: s} }
	txt := func(s string) RR { return RR{Type: TypeTXT, Data: s} }
	alias := func(s string) []RR { return []RR{{Type: TypeCNAME, Data: s}} }
	z := zone{
		"mail.example.org":     {a("192.0.2.1"), {Type: TypeAAAA, Data: "2001:db8::1"}},
		"mta-sts.cname.org":    alias("mail.example.org"),
		"mta-sts.detour.org":   alias("www.example.org"),
		"www.example.org":      {a("192.0.2.1")},
		"mta-sts.a.org":        {a("192.0.2.1")},
		"mta-sts.other.org":    {a("192.0.2.9")},
		"mta-sts.old6.org":     {a("192.0.2.1"), {Type: TypeAAAA, Data: "2001:db8::9"}},
		"mta-sts.dangling.org": alias("nowhere.example.org"),
		"_mta-sts.cname.org":   {txt("v=STSv1; id=5;")},
		"_mta-sts.a.org":       {txt("v=STSv1; id=4")},
		"_mta-sts.other.org":   {txt("v=STSv1; id=5"), txt("v=STSv1; id=6")},
	}
	files := map[string]string{"cname.org": strings.ReplaceAll(policy, "\n", "\r\n"), "a.org": strings.Replace(policy, "enforce", "testing", 1)}
	c := &Checker{DNS: &Client{Servers: []string{z.serve(t)}, Timeout: time.Second}, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		f, ok := files[strings.TrimPrefix(r.URL.Host, "mta-sts.")]
		if !ok {
			return nil, errors.New("connection refused")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(f))}, nil
	})}}
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	for d, want := range map[string]string{
		"cname.org": "ok/ok ok/ok ok/ok ok/ok", "a.org": "info/sts_direct fail/sts_other warn/mtasts_id warn/mtasts_id", "other.org": "fail/wrong_ip fail/sts_fetch fail/mtasts_multiple fail/mtasts_multiple",
		"old6.org": "warn/sts_ip6 fail/sts_fetch warn/mtasts_txt warn/mtasts_txt", "dangling.org": "fail/sts_alias fail/sts_fetch warn/mtasts_txt warn/mtasts_txt", "detour.org": "info/sts_detour fail/sts_fetch warn/mtasts_txt warn/mtasts_txt", "none.org": "fail/missing fail/sts_fetch warn/mtasts_txt warn/mtasts_txt",
	} {
		in := Input{Hostname: "mail.example.org", Domain: d, IPs: ips, STS: "v=STSv1; id=5"}
		got := []string{}
		for _, i := range []Item{c.STSName(t.Context(), in), c.STSFile(t.Context(), in, policy), c.STSRecord(t.Context(), in), c.mtasts(t.Context(), in)} {
			got = append(got, i.State+"/"+i.Code)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %s", d, got)
		}
	}
	in := Input{Hostname: "mail.example.org", Domain: "cname.org", IPs: ips}
	if i := c.STSName(t.Context(), in); i.Expected != "mail.example.org." || strings.Join(i.Found, " ") != "mail.example.org. 192.0.2.1 2001:db8::1" {
		t.Error(i)
	}
	in.Domain = "none.org"
	if i := c.mtasts(t.Context(), in); i.Code != "mtasts_optional" || i.Expected != "" {
		t.Error("without a policy no record may be suggested", i)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Right after a record was created, the resolver still says it does not exist.
func TestFresh(t *testing.T) {
	txt := func(s string) []RR { return []RR{{Type: TypeTXT, Data: s}} }
	own := zone{"_mta-sts.example.org": txt("v=STSv1; id=2"), "mta-sts.example.org": {{Type: TypeCNAME, Data: "mail.example.net"}}, "empty.example.org": nil}
	addr := own.serve(t)
	_, port, _ := net.SplitHostPort(addr)
	stale := zone{
		"example.org": {{Type: TypeNS, Data: "ns1.dns.example"}, {Type: TypeNS, Data: "ns2.dns.example"}}, "ns1.dns.example": {{Type: TypeA, Data: "127.0.0.9"}}, "ns2.dns.example": {{Type: TypeA, Data: "127.0.0.1"}},
		"_mta-sts.example.org": txt("v=STSv1; id=1"), "deleted.example.org": txt("old"), "empty.example.org": txt("from the resolver"), "mail.example.net": {{Type: TypeA, Data: "192.0.2.1"}},
		"_mta-sts.example.com": txt("v=STSv1; id=3"),
	}
	c := &Client{Servers: []string{stale.serve(t)}, Timeout: time.Second, nsPort: port}
	for n, want := range map[string]string{"_mta-sts.example.org": "v=STSv1; id=2", "deleted.example.org": "", "empty.example.org": "from the resolver", "_mta-sts.example.com": "v=STSv1; id=3"} {
		rs, err := c.Fresh(t.Context(), n, TypeTXT)
		got := ""
		if len(rs) > 0 {
			got = rs[0].Data
		}
		if got != want || err != nil && !errors.Is(err, ErrNX) {
			t.Errorf("%s: %q %v", n, got, err)
		}
	}
	it := (&Checker{DNS: c}).STSName(t.Context(), Input{Hostname: "mail.example.net", Domain: "example.org", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}})
	if it.Code != "ok" || strings.Join(it.Found, " ") != "mail.example.net. 192.0.2.1" {
		t.Error("alias into another domain", it)
	}
}
