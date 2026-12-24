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
		case TypePTR:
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
