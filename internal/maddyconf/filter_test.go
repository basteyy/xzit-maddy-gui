package maddyconf

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFilter(t *testing.T) {
	f := Filter{Junk: "Junk", Blocked: []string{" Spam@Example.net", "@werbung.example", "spam@example.net"}, Rules: []Sort{
		{Field: "subject", Value: "Rechnung", Folder: "Rechnungen", Seen: true},
		{Field: "from", Value: "@verein.example", Folder: "Verein.2026"},
		{Field: "to", Value: "+shop", Folder: "Einkauf"},
		{Field: "subject", Value: "müller", Folder: "Müller"},
	}}
	if err := f.Validate(); err != nil || len(f.Blocked) != 2 {
		t.Fatal(err, f.Blocked)
	}
	for _, x := range []struct{ name, sender, mail, folder string }{
		{"nothing", "a@b.example", "From: a@b.example\nSubject: Hallo\n\nRechnung", ""},
		{"blocked address", "bounce@x.example", "From: \"Rechnung\" <SPAM@example.net>\nSubject: Rechnung\n\n", "Junk"},
		{"blocked envelope", "spam@example.net", "From: a@b.example\n\n", "Junk"},
		{"blocked domain", "", "From: x@news.werbung.example\n\n", "Junk"},
		{"similar domain", "", "From: x@keinewerbung.example\n\n", ""},
		{"blocked, broken header", "", "From: Super, Angebot <x@werbung.example>\n\n", "Junk"},
		{"subject", "", "From: a@b.example\nsubject: Ihre RECHNUNG 12\n\n", "Rechnungen"},
		{"folded and encoded", "", "From: a@b.example\r\nSubject: =?UTF-8?Q?Ihre_Rech?=\r\n =?UTF-8?B?bnVuZyDDvGJlcg==?=\r\n\r\n", "Rechnungen"},
		{"latin1", "", "From: a@b.example\nSubject: =?iso-8859-1?Q?Gru=DF_von_M=FCller?=\n\n", "Müller"},
		{"windows", "", "From: a@b.example\nSubject: =?windows-1252?Q?=84M=FCller=93?=\n\n", "Müller"},
		{"unknown charset", "", "From: a@b.example\nSubject: =?koi8-r?Q?=D2=C5=DE?=\n\n", ""},
		{"sender", "", "From: Kasse <kasse@verein.example>\n\n", "Verein.2026"},
		{"to header", "", "From: a@b.example\nTo: Anna <anna+shop@example.org>\n\n", "Einkauf"},
		{"copy", "", "From: a@b.example\nTo: liste@example.net\nCC: x@example.net,\n anna+shop@example.org\n\n", "Einkauf"},
		{"body does not count", "", "From: a@b.example\n\nSubject: Rechnung\n", ""},
		{"junk line in header", "", "garbage\nFrom: a@b.example\nSubject: Rechnung\n\n", "Rechnungen"},
		{"bounce", "", "From: <>\nSubject: x\n\n", ""},
		{"empty", "", "", ""},
	} {
		folder, flags := f.Apply(x.sender, readHeader(strings.NewReader(x.mail)))
		if folder != x.folder || (folder == "Rechnungen") != slices.Equal(flags, []string{`\Seen`}) {
			t.Errorf("%s: %q %v, want %q", x.name, folder, flags, x.folder)
		}
	}
	for _, n := range []string{"", " a", "a\nb", "a..b", ".a", "a.", "-x", "a*", "a%", `a\b`, strings.Repeat("x", 101)} {
		g := Filter{Rules: []Sort{{Field: "to", Value: "x", Folder: n}}}
		if n != " a" && g.Validate() == nil {
			t.Errorf("folder %q accepted", n)
		}
	}
	for _, b := range []string{"a b", "x@", "a\nb", "*"} {
		if g := (Filter{Blocked: []string{b}}); g.Validate() == nil {
			t.Errorf("sender %q accepted", b)
		}
	}
}

func TestRunFilter(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(FilterDir(dir), 0o755)
	os.WriteFile(filepath.Join(FilterDir(dir), "anna@example.org.json"), []byte(`{"junk":"Spam","blocked":["b.example"],"rules":[{"field":"subject","value":"x","folder":"X","seen":true}]}`), 0o600)
	os.WriteFile(filepath.Join(dir, "secret.json"), []byte(`{"rules":[{"field":"from","value":"a","folder":"LEAK"}]}`), 0o600)
	run := func(args ...string) string {
		var b strings.Builder
		if err := RunFilter(dir, args, strings.NewReader("From: a@c.example\nSubject: xy\n\n"), &b); err != nil {
			return "error"
		}
		return b.String()
	}
	for want, args := range map[string][]string{
		"X\n\\Seen\n": {"anna@example.org", "a@c.example"},
		"Spam\n":      {"anna@example.org", "q@b.example"},
		"":            {"bob@example.org", ""},
		"error":       {"../secret", ""},
	} {
		if got := run(args...); got != want {
			t.Errorf("%v: %q", args, got)
		}
	}
}

func TestSenders(t *testing.T) {
	r := Rules{Aliases: []Alias{
		{Address: "info@a.de", Targets: []string{"anna@a.de", "bob@a.de", "x@gmail.com"}, Enabled: true},
		{Address: "team@a.de", Targets: []string{"info@a.de", "carl@a.de"}, Enabled: true},
		{Address: "noreply@a.de", Targets: []string{"anna@a.de"}, Enabled: true, NoSendAs: true},
		{Address: "alt@a.de", Targets: []string{"anna@a.de"}},
		{Address: "anna@a.de", Targets: []string{"privat@web.de", "bob@a.de"}, Enabled: true, Own: true},
	}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	s := ParseAliases(r.SendersFile())
	for addr, want := range map[string][]string{
		// bob gets anna's mail, but must not write in her name.
		"anna@a.de":    {"anna@a.de"},
		"info@a.de":    {"info@a.de", "anna@a.de", "bob@a.de", "x@gmail.com"},
		"team@a.de":    {"team@a.de", "info@a.de", "anna@a.de", "bob@a.de", "x@gmail.com", "carl@a.de"},
		"noreply@a.de": {"noreply@a.de"},
		"alt@a.de":     nil,
	} {
		if !slices.Equal(s[addr], want) {
			t.Errorf("%s: %v", addr, s[addr])
		}
	}
	manual := map[string][]string{"verkauf": {"anna"}, "chef@a.de": {"bob@a.de"}}
	if l := r.SenderAddresses(manual, "anna@a.de"); !slices.Equal(l, []string{"info@a.de", "team@a.de"}) {
		t.Error("anna", l)
	}
	if l := r.SenderAddresses(manual, "bob@a.de"); !slices.Equal(l, []string{"chef@a.de", "info@a.de", "team@a.de"}) {
		t.Error("bob", l)
	}
	// Forwarding does not get anybody around a block.
	r.SendBlocked = []string{"anna@a.de"}
	if _, _, send := r.Files(manual, []string{"a.de"}); !strings.Contains(send, "info@a.de: off") || !strings.Contains(send, "verkauf@a.de: off") {
		t.Error(send)
	}
}

// See filterCmd.
func TestFilterCommandAvoidsMaddysLoop(t *testing.T) {
	if strings.Contains(filterCmd(Dir), "original_rcpt") {
		t.Error("placeholder that can block maddy")
	}
}
