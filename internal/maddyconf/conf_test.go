package maddyconf

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func load(t *testing.T) *File {
	b, err := os.ReadFile("testdata/maddy-0.9.8.conf")
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestDescribe(t *testing.T) {
	in := Describe(load(t))
	if in.Hostname != "example.org" || in.Primary != "example.org" || !slices.Equal(in.Domains, []string{"example.org"}) ||
		in.CertFile != "/etc/maddy/certs/example.org/fullchain.pem" || in.Selector != "default" ||
		!slices.Equal(in.QueueDirs, []string{"/var/lib/maddy/remote_queue"}) || in.StorageDSN != "/var/lib/maddy/imapsql.db" ||
		in.AuthDSN != "/var/lib/maddy/credentials.db" || !slices.Equal(in.SubmPorts, []string{"465", "587"}) || in.ManualAliases != "/etc/maddy/aliases" ||
		in.DKIMPath != "/var/lib/maddy/dkim_keys/{domain}_{selector}.key" || in.Integrated {
		t.Fatalf("%+v", in)
	}
}

func TestSetDomains(t *testing.T) {
	s, err := SetDomains(load(t), []string{"example.org", "shop.example.com"})
	if err != nil || !strings.Contains(s, "\n$(local_domains) = $(primary_domain) shop.example.com\n\ntls file") {
		t.Fatal(err, s[:700])
	}
}

func TestIntegrate(t *testing.T) {
	f := load(t)
	s, err := Integrate(f, Dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Parse(s)
	if err != nil || !IsIntegrated(g) {
		t.Fatal("not integrated", err)
	}
	if again, err := Integrate(g, Dir); err != nil || again != s {
		t.Fatal("second run changed the file")
	}
	// Everything the administrator wrote is still there, in the same order.
	rest := strings.Split(s, "\n")
	for _, l := range strings.Split(f.Src, "\n") {
		if strings.TrimSpace(l) == "deliver_to &local_mailboxes" {
			continue
		}
		i := slices.Index(rest, l)
		if !strings.Contains(l, "prepare_email") && i < 0 {
			t.Fatalf("line lost: %q", l)
		}
		rest = rest[i+1:]
	}
	if !HasAppPasswords(g) || strings.Index(s, "auth &xzit_app_passwords") > strings.Index(s, "auth &local_authdb") {
		t.Fatal("app passwords missing or asked too late")
	}
	// A file without app passwords only gets the missing part.
	old, _ := integrateRules(f, Dir)
	h, _ := Parse(old)
	if !IsIntegrated(h) || HasAppPasswords(h) {
		t.Fatal("wrong starting point")
	}
	if up, err := Integrate(h, Dir); err != nil || up != s {
		t.Fatal("update differs from a new installation", err)
	}
	// Other password sources keep working, without app passwords.
	pam, _ := Parse(strings.ReplaceAll(f.Src, "auth &local_authdb", "auth pam"))
	if p, err := Integrate(pam, Dir); err != nil || strings.Contains(p, appName) {
		t.Fatal("pam", err)
	}
	broken, _ := Parse(strings.Replace(f.Src, "msgpipeline local_routing", "msgpipeline other", 1))
	if _, err := Integrate(broken, Dir); err != ErrLayout {
		t.Fatalf("unknown layout accepted: %v", err)
	}
}

func TestAppPasswords(t *testing.T) {
	var l []AppPassword
	for i := 0; i < AppSlots; i++ {
		l = append(l, AppPassword{ID: string(rune('a' + i)), Address: "anna@a.de", Slot: FreeSlot(l, "anna@a.de"), Hash: "bcrypt:x"})
	}
	if FreeSlot(l, "anna@a.de") != 0 || FreeSlot(l, "bob@a.de") != 1 {
		t.Fatal("slots")
	}
	l = slices.Delete(l, 3, 4)
	if FreeSlot(l, "anna@a.de") != 4 || l[3].Slot != 5 {
		t.Fatal("slot not reused or moved")
	}
	l = append(l, AppPassword{Address: "bob@a.de", Slot: 1, Hash: "bcrypt:y"})
	if f := AppFiles(l); f[0] != fileHead+"anna@a.de: bcrypt:x\nbob@a.de: bcrypt:y\n" || f[3] != fileHead {
		t.Fatalf("%q", f)
	}
}

func TestFiles(t *testing.T) {
	r := Rules{
		Aliases: []Alias{
			{Address: "info@a.de", Targets: []string{"anna@a.de", "bob@a.de"}, Enabled: true},
			{Address: "all@a.de", Targets: []string{"info@a.de", "x@gmail.com"}, Enabled: true},
			{Address: "only@a.de", Targets: []string{"bob@a.de"}, Enabled: true},
			{Address: "loop1@a.de", Targets: []string{"loop2@a.de"}, Enabled: true},
			{Address: "loop2@a.de", Targets: []string{"loop1@a.de"}, Enabled: true},
			{Address: "old@a.de", Targets: []string{"anna@a.de"}},
		},
		RecvBlocked: []string{"bob@a.de"}, SendBlocked: []string{"anna@a.de"},
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	al, recv, send := r.Files(map[string][]string{"sales": {"anna"}, "bobby@a.de": {"bob@a.de"}}, []string{"a.de"})
	for _, w := range []string{"info@a.de: anna@a.de\n", "all@a.de: anna@a.de, x@gmail.com\n", "only@a.de: bob@a.de\n"} {
		if !strings.Contains(al, w) {
			t.Errorf("aliases lack %q:\n%s", w, al)
		}
	}
	if strings.Contains(al, "old@") {
		t.Error("disabled alias written")
	}
	for _, w := range []string{"bob@a.de: off", "only@a.de: off", "bobby@a.de: off"} {
		if !strings.Contains(recv, w) {
			t.Errorf("recv lacks %q:\n%s", w, recv)
		}
	}
	if strings.Contains(recv, "info@") {
		t.Error("alias with a reachable target blocked")
	}
	for _, w := range []string{"anna@a.de", "info@a.de", "all@a.de", "sales@a.de"} {
		if !strings.Contains(send, w+": off") {
			t.Errorf("send lacks %q:\n%s", w, send)
		}
	}
	for _, bad := range []Rules{{RecvBlocked: []string{"a@b.de\nx: y"}}, {Aliases: []Alias{{Address: "a@b.de", Targets: []string{"x@y.de, z"}}}}, {Aliases: []Alias{{Address: "a@b.de"}}}} {
		if bad.Validate() == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}
