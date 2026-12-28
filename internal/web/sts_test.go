package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xzit.de/maddy-xzitgui/internal/auth"
)

func stsPEM(t *testing.T, host string, from, until time.Time) []byte {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: from, NotAfter: until}
	b, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := keyPEM(k)
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}), kb...)
}

func TestSTSPolicy(t *testing.T) {
	s, _, _ := testServer(t)
	s.set.c.Resolvers = []string{"127.0.0.1:1"} // nobody answers
	for _, a := range []auth.Admin{{Name: "root", Role: auth.RoleSuper}, {Name: "chef", Role: auth.RoleAdmin}} {
		if _, err := s.admins.Create(a, "ein-langes-passwort"); err != nil {
			t.Fatal(err)
		}
	}
	c := &client{h: s.Handler()}
	if n := c.login("chef", "ein-langes-passwort"); n != 200 {
		t.Fatal("login", n)
	}
	send := func(route, text string, force bool) (int, map[string]any) {
		b, _ := json.Marshal(map[string]any{"domain": "example.org", "text": text, "force": force})
		return c.do(route, string(b))
	}
	fetch := func(host, path string) (int, string) {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = host
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	const testing = "version: STSv1\nmode: testing\nmx: mail.example.org\nmax_age: 86400\n"
	if _, v := fetch("mta-sts.example.org", stsPath); strings.Contains(v, "STSv1") {
		t.Error("a policy before there is one")
	}
	if n, v := send("POST mta-sts", "version: STSv1\nmode: strict\n", false); n != 422 || v["error"] != "sts_mode" || v["detail"] != "mode: strict" {
		t.Error("typo", n, v)
	}
	if n, v := send("POST mta-sts", testing, false); n != 200 || v["saved"] != true || v["changed"] != true {
		t.Fatal("save", n, v)
	}
	p, _ := s.sts.policy("example.org")
	if n, v := send("POST mta-sts", strings.ReplaceAll(testing, "\n", "\r\n"), false); n != 200 || v["changed"] != false {
		t.Error("the same file", n, v)
	}
	if q, _ := s.sts.policy("example.org"); q.ID != p.ID {
		t.Error("a new id without a change")
	}
	for _, h := range []string{"mta-sts.example.org", "MTA-STS.Example.org:443"} {
		if n, v := fetch(h, stsPath); n != 200 || v != testing {
			t.Error(h, n, v)
		}
	}
	for _, x := range [][2]string{{"mail.example.org", stsPath}, {"mta-sts.example.net", stsPath}, {"mta-sts.example.org", "/"}} {
		if _, v := fetch(x[0], x[1]); strings.Contains(v, "STSv1") {
			t.Error("policy at", x)
		}
	}

	// Enforcing needs a second confirmation while something is in the way.
	enforce := strings.Replace(testing, "mode: testing\nmx: mail.", "mode: enforce\nmx: mx.", 1)
	n, v := send("POST mta-sts", enforce, false)
	b, _ := json.Marshal(v["problems"])
	if n != 200 || v["saved"] != false || !strings.Contains(string(b), "sts_p_host") || !strings.Contains(string(b), "sts_p_dns") || !strings.Contains(string(b), "sts_p_cert") {
		t.Error("problems", n, v)
	}
	if q, _ := s.sts.policy("example.org"); q.Mode != "testing" {
		t.Error("saved without confirmation")
	}
	if n, v := send("POST mta-sts", enforce, true); n != 200 || v["saved"] != true {
		t.Error("force", n, v)
	}
	if q, _ := s.sts.policy("example.org"); q.Mode != "enforce" || q.ID == p.ID {
		t.Error("the id must change with the file", q)
	}
	if q, ok := newSTS(s).policy("example.org"); !ok || q.Mode != "enforce" {
		t.Error("not stored", q)
	}
	if n, v := c.do("GET mta-sts", ""); n != 200 || v["backend"] != "http://127.0.0.1:8088" {
		t.Error("list", n, v)
	}
	if n, _ := c.do("POST mta-sts", `{"domain":"example.net","text":""}`); n != 404 {
		t.Error("foreign domain", n)
	}

	// Removing keeps the certificate, removing the domain does not.
	pemFile := s.sts.certFile("example.org")
	if err := s.sts.write(pemFile, stsPEM(t, "mta-sts.example.org", time.Now(), time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if n, _ := send("POST mta-sts/delete", "", false); n != 200 {
		t.Error("delete", n)
	}
	if _, v := fetch("mta-sts.example.org", stsPath); strings.Contains(v, "STSv1") {
		t.Error("still served")
	}
	send("POST mta-sts", testing, false)
	if s.sts.certs["example.org"] == nil {
		t.Error("certificate not used again")
	}
	if err := s.stsDrop("example.org", true); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(pemFile); err == nil {
		t.Error("certificate of a removed domain left")
	}
	if _, ok := s.sts.policy("example.org"); ok {
		t.Error("policy of a removed domain left")
	}

	// A broken file must not be overwritten.
	f := filepath.Join(s.set.c.DataDir, "mta-sts.json")
	os.WriteFile(f, []byte("{"), 0o600)
	s.sts = newSTS(s)
	if n, _ := send("POST mta-sts", testing, false); n < 400 {
		t.Error("broken file", n)
	}
	if b, _ := os.ReadFile(f); string(b) != "{" {
		t.Error("overwritten")
	}
}

func TestSTSListener(t *testing.T) {
	s, _, _ := testServer(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	old := stsAddr
	stsAddr = l.Addr().String()
	defer func() { stsAddr = old }()
	host := "mta-sts.example.org"
	now := time.Now()
	s.sts.write(s.sts.certFile("example.org"), stsPEM(t, host, now, now.Add(time.Hour)))
	s.sts.listen()
	if s.sts.srv != nil || s.sts.listenErr != "" {
		t.Error("port open without a policy")
	}
	os.WriteFile(s.sts.file(), []byte(`{"policies":{"example.org":{"mode":"testing","mx":["mail.example.org"],"max_age":5,"id":"1"}}}`), 0o600)
	s.sts = newSTS(s)
	s.sts.listen()
	if s.sts.listenErr != "sts_port_used" {
		t.Error("occupied port", s.sts.listenErr)
	}
	l.Close()
	s.sts.listen()
	if s.sts.listenErr != "" || s.sts.srv == nil {
		t.Fatal("listen", s.sts.listenErr)
	}
	get := func(sni, hostHeader, path string) (int, error) {
		cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}}}
		r, _ := http.NewRequest("GET", "https://"+stsAddr+path, nil)
		r.Host = hostHeader
		res, err := cl.Do(r)
		if err != nil {
			return 0, err
		}
		res.Body.Close()
		return res.StatusCode, nil
	}
	if n, err := get(host, host, stsPath); n != 200 {
		t.Error(n, err)
	}
	// The interface must not be reachable here.
	for _, p := range []string{"/", "/api/me", "/js/app.js"} {
		if n, err := get(host, "mail.example.org", p); n != 404 {
			t.Error(p, n, err)
		}
	}
	if _, err := get("mail.example.org", host, stsPath); err == nil {
		t.Error("a certificate for a name without a policy")
	}
	s.set.c.STSProxy = true
	s.sts.listen()
	if _, err := net.DialTimeout("tcp", stsAddr, time.Second); err == nil {
		t.Error("port still open")
	}
}

func TestDue(t *testing.T) {
	now := time.Now()
	c := func(from, until time.Duration) *tls.Certificate {
		return &tls.Certificate{Leaf: &x509.Certificate{NotBefore: now.Add(from), NotAfter: now.Add(until)}}
	}
	const d = 24 * time.Hour
	for _, x := range []struct {
		c    *tls.Certificate
		want bool
	}{{nil, true}, {c(-d, 89*d), false}, {c(-59*d, 31*d), false}, {c(-61*d, 29*d), true}, {c(-3*d, 3*d), false}, {c(-5*d, d), true}, {c(-90*d, -d), true}} {
		if due(x.c, now) != x.want {
			t.Error(x)
		}
	}
}
