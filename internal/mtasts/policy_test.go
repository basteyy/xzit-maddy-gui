package mtasts

import (
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	p, err := Parse("version: STSv1\r\nmode: enforce\r\nmx: Mail.Example.org.\r\nmx: *.example.net\r\nmx: mail.example.org\r\n\r\nmax_age: 604800\r\n")
	if err != nil || p.Text() != "version: STSv1\nmode: enforce\nmx: mail.example.org\nmx: *.example.net\nmax_age: 604800\n" {
		t.Fatal(err, p.Text())
	}
	for host, want := range map[string]bool{"mail.example.org": true, "MAIL.example.org.": true, "example.org": false, "a.mail.example.org": false, "mx.example.net": true, "a.b.example.net": false, "example.net": false} {
		if p.Covers(host) != want {
			t.Error(host)
		}
	}
	if q, err := Parse("version: STSv1\nmode: none\nmax_age: 86400"); err != nil || q.Covers("x.example.org") {
		t.Error("switched off", err)
	}
	const ok = "version: STSv1\nmode: testing\nmx: a.example.org\nmax_age: 86400\n"
	for text, code := range map[string]string{
		"": "sts_need: version", "version: STSv1\nmode: testing\nmax_age: 1": "sts_need: mx", ok + "mod: enforce": "sts_line: mod: enforce", ok + "mode: enforce": "sts_twice: mode: enforce",
		strings.Replace(ok, "STSv1", "STSv2", 1): "sts_version: version: STSv2", strings.Replace(ok, "testing", "Enforce", 1): "sts_mode: mode: Enforce", ok + "mx: a b": "sts_mx: mx: a b", ok + "mx: *": "sts_mx: mx: *", ok + "mx: a.*.org": "sts_mx: mx: a.*.org",
		strings.Replace(ok, "86400", "1w", 1): "sts_age: max_age: 1w", strings.Replace(ok, "86400", "31557601", 1): "sts_age: max_age: 31557601", ok + "mx:": "sts_line: mx:", ok + "hello": "sts_line: hello", strings.Repeat("x", 20000): "sts_long",
	} {
		if _, err := Parse(text); err == nil || err.Error() != code {
			t.Errorf("%.40q: %v, want %s", text, err, code)
		}
	}
	now := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	if a := NewID("", now); a != "20261228170000" || NewID(a, now) != "20261228170001" {
		t.Error("id", a)
	}
}
