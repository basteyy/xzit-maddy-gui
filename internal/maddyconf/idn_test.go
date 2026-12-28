package maddyconf

import (
	"slices"
	"strings"
	"testing"
)

// maddy looks up müller.de, never xn--mller-kva.de.
func TestUmlautTables(t *testing.T) {
	r := Rules{Aliases: []Alias{{Address: "info@müller.de", Targets: []string{"anna@müller.de", "x@öl.de"}, Enabled: true}},
		RecvBlocked: []string{"müller.de"}, SendBlocked: []string{"bob@xn--mller-kva.de"}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if a := r.Aliases[0]; a.Address != "info@xn--mller-kva.de" || a.Targets[1] != "x@xn--l-0ga.de" {
		t.Fatal("not converted", a)
	}
	r.RecvBlocked = []string{"other@xn--mller-kva.de", "xn--bcher-kva.de"}
	al, recv, send := r.Files(ParseAliases("team@müller.de: bob@müller.de\nkäse: anna\n"), []string{"xn--mller-kva.de"})
	for _, x := range [][2]string{{al, "\ninfo@müller.de: "}, {recv, "\nother@müller.de: off\n"}, {recv, "\nbücher.de: off\n"}, {send, "\nbob@müller.de: off\n"}, {send, "\nteam@müller.de: off\n"},
		{r.SendersFile(), "\ninfo@müller.de: info@müller.de, anna@müller.de, x@öl.de\n"},
		{AppFiles([]AppPassword{{Address: "anna@xn--mller-kva.de", Slot: 1, Hash: "bcrypt:x"}})[0], "\nanna@müller.de: bcrypt:x\n"}} {
		if !strings.Contains(x[0], x[1]) {
			t.Errorf("%q is missing in\n%s", x[1], x[0])
		}
	}
}

// The DKIM key of a domain is named after its spelling in maddy.conf. Another
// spelling would mean a new key that is not in the DNS.
func TestUmlautSpelling(t *testing.T) {
	f, err := Parse("$(primary_domain) = example.org\n$(local_domains) = $(primary_domain) müller.de\n")
	if err != nil {
		t.Fatal(err)
	}
	in := Describe(f)
	if !slices.Equal(in.Domains, []string{"example.org", "xn--mller-kva.de"}) || in.Spelled("xn--mller-kva.de") != "müller.de" || in.Spelled("new.de") != "new.de" {
		t.Fatal(in.Domains, in.spelled)
	}
	s, err := SetDomains(f, append(in.Domains, "xn--bcher-kva.de"))
	if err != nil || !strings.Contains(s, "= $(primary_domain) müller.de xn--bcher-kva.de\n") {
		t.Fatal(s, err)
	}
}
