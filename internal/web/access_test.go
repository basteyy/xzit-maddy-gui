package web

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xzit.de/maddy-xzitgui/internal/auth"
	"xzit.de/maddy-xzitgui/internal/helper"
	"xzit.de/maddy-xzitgui/internal/maddyconf"
)

// testServer has a stand-in for the helper that knows one mailbox and records
// what it is asked to do.
func testServer(t *testing.T) (*Server, *string, *[]string) {
	dir := t.TempDir()
	print, calls := "p1", []string{}
	rules := &maddyconf.Rules{Aliases: []maddyconf.Alias{
		{Address: "info@example.org", Targets: []string{"anna@example.org", "bob@example.org"}, Enabled: true},
		{Address: "bob@example.org", Targets: []string{"bob@web.de", "bob@example.org"}, Enabled: true},
	}}
	l, err := net.Listen("unix", filepath.Join(dir, "h.sock"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := strings.TrimPrefix(r.URL.Path, "/op/")
		var q map[string]any
		json.NewDecoder(r.Body).Decode(&q)
		b, _ := json.Marshal(q)
		calls = append(calls, op+" "+string(b))
		w.Header().Set("Content-Type", "application/json")
		switch op {
		case "account.verify":
			ok := q["address"] == "anna@example.org" && q["password"] == "richtig-1"
			json.NewEncoder(w).Encode(helper.AccountPrint{OK: ok, Print: map[bool]string{true: print}[ok]})
		case "account.print":
			json.NewEncoder(w).Encode(helper.AccountPrint{Print: print})
		case "app.list":
			w.Write([]byte("[]"))
		case "status":
			w.Write([]byte(`{"conf":{"domains":["example.org"],"hostname":"mail.example.org","integrated":true,"senders":true,"filters":true,"plus":true}}`))
		case "accounts.list":
			w.Write([]byte(`{"usage":true,"accounts":[{"address":"anna@example.org","bytes":5,"messages":2},{"address":"bob@example.org","bytes":77}]}`))
		case "rules.get":
			json.NewEncoder(w).Encode(helper.RulesInfo{Rules: *rules})
		case "rules.set":
			*rules = maddyconf.Rules{}
			json.Unmarshal(b, rules)
		default:
			w.Write([]byte("{}"))
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	c := DefaultConfig()
	c.Socket, c.DataDir, c.TLS = filepath.Join(dir, "h.sock"), dir, "off"
	return NewServer(&Settings{path: filepath.Join(dir, "config.json"), c: c}), &print, &calls
}

type client struct {
	h            http.Handler
	cookie, csrf string
}

func (c *client) do(route, body string) (int, map[string]any) {
	m, p, _ := strings.Cut(route, " ")
	r := httptest.NewRequest(m, "/api/"+strings.NewReplacer("{op}", "on", "{name}", "x").Replace(p), strings.NewReader(body))
	r.Header.Set("X-CSRF-Token", c.csrf)
	if c.cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: c.cookie})
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	for _, k := range w.Result().Cookies() {
		c.cookie = k.Value
	}
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	if s, ok := v["csrf"].(string); ok {
		c.csrf = s
	}
	return w.Code, v
}

func (c *client) login(name, pw string) int {
	b, _ := json.Marshal(map[string]string{"name": name, "password": pw})
	n, _ := c.do("POST login", string(b))
	return n
}

// The most important rule of the own area: whatever is added to the interface
// later, a signed-in mailbox reaches exactly the routes listed here.
func TestMailboxReachesOnlyItsOwnArea(t *testing.T) {
	s, _, _ := testServer(t)
	allowed := []string{"POST login", "POST login/send", "POST login/verify", "GET me", "POST logout",
		"GET me/sessions", "POST me/sessions/drop",
		"GET box", "POST box/password", "POST box/apps", "POST box/apps/delete", "POST box/forward", "GET box/filters", "POST box/filters",
		"GET box/history", "POST box/2fa/start", "POST box/2fa/confirm", "POST box/2fa/off", "POST box/2fa/recovery"}
	var routes []string
	s.routes(func(r string, _ access, _ handler) { routes = append(routes, r) })
	if len(routes) < 50 {
		t.Fatal("routes missing")
	}
	b := &client{h: s.Handler()}
	if n := b.login("Anna@Example.org", "richtig-1"); n != 200 {
		t.Fatal("login", n)
	}
	for _, r := range routes {
		if slices.Contains(allowed, r) {
			continue
		}
		if n, v := b.do(r, "{}"); n != 403 || v["error"] != "forbidden" {
			t.Errorf("%s: %d %v", r, n, v)
		}
	}
	if n, v := b.do("GET me", ""); n != 200 || v["role"] != "mailbox" || v["name"] != "anna@example.org" {
		t.Error("me", n, v)
	}
	if n, _ := b.do("GET box", ""); n != 200 {
		t.Error("box", n)
	}
}

// Both spellings of a domain with umlauts are the same mailbox.
func TestUmlautLogin(t *testing.T) {
	s, _, calls := testServer(t)
	c := &client{h: s.Handler()}
	for _, n := range []string{" Info@MÜLLER.de ", "info@xn--mller-kva.de"} {
		*calls = nil
		if c.login(n, "falsch"); !slices.Contains(*calls, `account.verify {"address":"info@xn--mller-kva.de","password":"falsch"}`) {
			t.Errorf("%q: %q", n, *calls)
		}
	}
}

func TestAdministratorIsNoMailbox(t *testing.T) {
	s, _, _ := testServer(t)
	if _, err := s.admins.Create(auth.Admin{Name: "root", Role: auth.RoleSuper}, "ein-langes-passwort"); err != nil {
		t.Fatal(err)
	}
	a := &client{h: s.Handler()}
	if n := a.login("root", "ein-langes-passwort"); n != 200 {
		t.Fatal("login", n)
	}
	s.routes(func(r string, _ access, _ handler) {
		if _, p, _ := strings.Cut(r, " "); p == "box" || strings.HasPrefix(p, "box/") {
			if n, _ := a.do(r, "{}"); n != 403 {
				t.Errorf("%s: %d", r, n)
			}
		}
	})
}

func TestMailboxSession(t *testing.T) {
	s, print, calls := testServer(t)
	b := &client{h: s.Handler()}
	for _, x := range [][2]string{{"anna@example.org", "falsch"}, {"anna@example.org", ""}, {"anna", "richtig-1"}, {"bob@example.org", "richtig-1"}} {
		if n := b.login(x[0], x[1]); n != 401 {
			t.Errorf("%v: %d", x, n)
		}
	}
	if b.login("anna@example.org", "richtig-1") != 200 {
		t.Fatal("login")
	}
	// The address always comes from the session.
	*calls = nil
	b.do("POST box/apps", `{"name":"Handy","address":"bob@example.org","by":"root"}`)
	b.do("POST box/apps/delete", `{"id":"x1","address":"bob@example.org"}`)
	b.do("POST box/filters", `{"address":"bob@example.org","blocked":["x.example"],"rules":[]}`)
	b.do("GET box/filters?address=bob@example.org", "")
	b.do("POST box/password", `{"current":"richtig-1","new":"neu-neu-neu","address":"bob@example.org"}`)
	if l := strings.Join(*calls, "\n"); strings.Contains(l, "bob@") || strings.Contains(l, "root") || strings.Count(l, `"address":"anna@example.org"`) != len(*calls) {
		t.Errorf("calls:\n%s", l)
	}
	if n, v := b.do("POST box/password", `{"current":"falsch","new":"neu-neu-neu"}`); n != 422 || v["error"] != "password_wrong" {
		t.Error("wrong current password", n, v)
	}
	// Without the token of the page nothing changes.
	x := *b
	x.csrf = "x"
	if n, _ := x.do("POST box/apps", `{"name":"y"}`); n != 403 {
		t.Error("csrf", n)
	}
	// A password changed elsewhere ends the session.
	*print = "p2"
	if n, _ := b.do("GET box", ""); n != 401 {
		t.Error("session survives a changed password", n)
	}
	if b.login("anna@example.org", "richtig-1") != 200 {
		t.Fatal("login 2")
	}
	s.set.c.MailboxLogin = false
	if n, _ := b.do("GET box", ""); n != 401 {
		t.Error("session survives the switch", n)
	}
	if n := b.login("anna@example.org", "richtig-1"); n != 401 {
		t.Error("login although switched off", n)
	}
}

func TestMailboxForward(t *testing.T) {
	s, _, _ := testServer(t)
	b := &client{h: s.Handler()}
	if b.login("anna@example.org", "richtig-1") != 200 {
		t.Fatal("login")
	}
	state := func() string {
		_, v := b.do("GET box", "")
		f := v["forward"].(map[string]any)
		return fmt.Sprint(f["targets"], f["keep"], f["enabled"], f["admin"], v["senders"], v["usage"])
	}
	const rest = " false [info@example.org] map[bytes:5 messages:2]"
	if x := state(); x != "[] true false"+rest {
		t.Fatal(x)
	}
	for _, x := range []struct {
		body, code, state string
		n                 int
	}{
		{`{"password":"falsch","targets":["a@web.de"],"keep":true}`, "password_wrong", "[] true false", 422},
		{`{"password":"richtig-1","targets":["a b@web.de"],"keep":true}`, "bad_target", "[] true false", 422},
		{`{"password":"richtig-1","targets":["weg@example.org"],"keep":true}`, "target_unknown", "[] true false", 422},
		{`{"password":"richtig-1","targets":["1@a.de","2@a.de","3@a.de","4@a.de","5@a.de","6@a.de"]}`, "forward_limit", "[] true false", 422},
		{`{"password":"richtig-1","targets":["A@web.de","anna@example.org","a@web.de"],"keep":true}`, "", "[a@web.de] true true", 200},
		{`{"password":"richtig-1","targets":["bob@example.org"],"keep":false}`, "", "[bob@example.org] false true", 200},
		{`{"password":"richtig-1","targets":[],"keep":false}`, "", "[] true false", 200},
		{`{"password":"richtig-1","targets":["a@web.de"],"keep":true}`, "", "[a@web.de] true true", 200},
	} {
		n, v := b.do("POST box/forward", x.body)
		if code, _ := v["error"].(string); n != x.n || code != x.code {
			t.Error(x.body, n, v)
		}
		if got := state(); got != x.state+rest {
			t.Error(x.body, got)
		}
	}
	// The administrator forbids foreign targets: the forwarding stops.
	if _, err := s.admins.Create(auth.Admin{Name: "root", Role: auth.RoleSuper}, "ein-langes-passwort"); err != nil {
		t.Fatal(err)
	}
	a := &client{h: s.Handler()}
	a.login("root", "ein-langes-passwort")
	if n, v := a.do("POST settings", `{"forward_external":false}`); n != 200 {
		t.Fatal(n, v)
	}
	if got := state(); got != "[a@web.de] true false"+rest {
		t.Error(got)
	}
	if n, v := b.do("POST box/forward", `{"password":"richtig-1","targets":["a@web.de"],"keep":true}`); n != 422 || v["error"] != "forward_foreign" {
		t.Error(n, v)
	}
	// What an administrator set up is read-only.
	a.do("POST aliases", `{"old":"anna@example.org","address":"anna@example.org","targets":["bob@example.org"],"enabled":true}`)
	if got := state(); got != "[bob@example.org] false true"+rest {
		t.Error("edited by the administrator", got)
	}
	a.do("POST aliases/delete", `{"address":"anna@example.org"}`)
	a.do("POST aliases", `{"address":"anna@example.org","targets":["bob@example.org"],"enabled":true,"own":true}`)
	if n, v := b.do("POST box/forward", `{"password":"richtig-1","targets":[]}`); n != 422 || v["error"] != "forward_admin" {
		t.Error(n, v)
	}
}

// appCode does what the app on the phone does (RFC 6238).
func appCode(secret string, at time.Time) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	m := hmac.New(sha1.New, key)
	binary.Write(m, binary.BigEndian, at.Unix()/30)
	h := m.Sum(nil)
	o := h[19] & 15
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(h[o:])&0x7fffffff%1_000_000)
}

func TestMailboxSecondFactor(t *testing.T) {
	s, _, _ := testServer(t)
	b, other := &client{h: s.Handler()}, &client{h: s.Handler()}
	b.login("anna@example.org", "richtig-1")
	other.login("anna@example.org", "richtig-1")
	if n, v := b.do("POST box/2fa/start", `{"password":"falsch"}`); n != 422 || v["error"] != "password_wrong" {
		t.Error("start", n, v)
	}
	_, v := b.do("POST box/2fa/start", `{"password":"richtig-1"}`)
	secret := v["secret"].(string)
	code := func(offset int) string {
		return appCode(secret, time.Now().Add(time.Duration(offset)*30*time.Second))
	}
	if n, v := b.do("POST box/2fa/confirm", `{"code":"000000"}`); n != 422 || v["error"] != "code_wrong" {
		t.Error("confirm", n, v)
	}
	if n, _ := other.do("GET box", ""); n != 200 {
		t.Error("nothing may change before the code is confirmed", n)
	}
	n, v := b.do("POST box/2fa/confirm", `{"code":"`+code(-1)+`"}`)
	codes := v["codes"].([]any)
	if n != 200 || len(codes) != 10 {
		t.Fatal("confirm", n, v)
	}
	if n, _ := other.do("GET box", ""); n != 401 {
		t.Error("other sessions stay", n)
	}
	// The password alone is no longer enough.
	c := &client{h: s.Handler()}
	step := func() string {
		n, v := c.do("POST login", `{"name":"anna@example.org","password":"richtig-1"}`)
		if n != 200 || v["step"] != "2fa" || fmt.Sprint(v["methods"]) != "[totp recovery]" || c.cookie != "" {
			t.Fatal("login", n, v)
		}
		return v["token"].(string)
	}
	verify := func(tok, method, code string) (int, map[string]any) {
		return c.do("POST login/verify", `{"token":"`+tok+`","method":"`+method+`","code":"`+code+`"}`)
	}
	unlimited := func() { s.limit = &limiter{m: map[string]*attempts{}} }
	unlimited()
	tok := step()
	if n, _ := c.do("POST login/send", `{"token":"`+tok+`"}`); n != 400 {
		t.Error("codes by e-mail do not exist here", n)
	}
	for _, x := range [][2]string{{"totp", "000000"}, {"totp", code(-1)}, {"email", ""}, {"", code(0)}, {"recovery", "aaaa-aaaa-aaaa-aaaa"}} {
		if n, v := verify(tok, x[0], x[1]); n != 401 || c.cookie != "" {
			t.Error(x, n, v)
		}
	}
	if n, v := c.do("POST login", `{"name":"anna@example.org","password":"richtig-1"}`); n != 429 {
		t.Error("guessing codes is not slowed down", n, v)
	}
	unlimited()
	if n, v := verify(tok, "totp", code(0)); n != 401 || v["error"] != "login_expired" {
		t.Error("too many tries", n, v)
	}
	if n, v := verify(step(), "totp", code(0)); n != 200 || v["role"] != "mailbox" {
		t.Error("totp", n, v)
	}
	c.cookie = ""
	if n, _ := verify(step(), "totp", code(0)); n != 401 {
		t.Error("code used twice", n)
	}
	if n, v := verify(step(), "recovery", codes[3].(string)); n != 200 || v["role"] != "mailbox" {
		t.Error("recovery", n, v)
	}
	if _, v := c.do("GET box", ""); v["totp"] != true || v["recovery"] != 9.0 {
		t.Error(v)
	}
	// An unreadable file must not open the door.
	p := filepath.Join(s.set.c.DataDir, "mailboxes.json")
	good, _ := os.ReadFile(p)
	os.WriteFile(p, []byte("{"), 0o600)
	c.cookie = ""
	if n, _ := c.do("POST login", `{"name":"anna@example.org","password":"richtig-1"}`); n != 500 || c.cookie != "" {
		t.Error("unreadable file", n)
	}
	os.WriteFile(p, good, 0o600)
	// A lost phone: the administrator helps.
	s.admins.Create(auth.Admin{Name: "root", Role: auth.RoleSuper}, "ein-langes-passwort")
	s.admins.Create(auth.Admin{Name: "helfer", Role: auth.RoleAdmin}, "ein-langes-passwort")
	a := &client{h: s.Handler()}
	a.login("helfer", "ein-langes-passwort")
	if n, v := a.do("POST mailboxes/2fa-off", `{"address":"anna@example.org"}`); n != 200 {
		t.Error("reset", n, v)
	}
	if n := c.login("anna@example.org", "richtig-1"); n != 200 || c.cookie == "" {
		t.Error("login after the reset", n)
	}
	if n, v := c.do("POST box/2fa/recovery", `{"password":"richtig-1"}`); n != 422 || v["error"] != "no_2fa" {
		t.Error("recovery without a second factor", n, v)
	}
}
