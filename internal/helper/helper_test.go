package helper

import (
	"testing"
	"time"
)

func TestParseRule(t *testing.T) {
	for raw, want := range map[string]FWRule{
		"ufw allow 25/tcp comment 'maddy mail'": {Action: "allow", Port: "25", Proto: "tcp", Comment: "maddy mail"},
		"ufw allow OpenSSH":                     {Action: "allow", App: "OpenSSH"},
		"ufw limit 22":                          {Action: "limit", Port: "22"},
		"ufw allow from 192.0.2.0/24 to any port 80,443 proto tcp": {Action: "allow", From: "192.0.2.0/24", Port: "80,443", Proto: "tcp"},
		"ufw deny out 25/tcp":                   {Action: "deny", Other: "out 25/tcp"},
		"ufw allow in on eth1 to any port 3306": {Action: "allow", Port: "3306", Other: "on eth1"},
		"ufw route allow in on wg0 out on eth0": {Action: "route", Other: "allow in on wg0 out on eth0"},
		"ufw allow from 192.0.2.5":              {Action: "allow", From: "192.0.2.5"},
	} {
		want.Raw = raw
		if got := parseRule(raw); got != want {
			t.Errorf("%s\n got %+v\nwant %+v", raw, got, want)
		}
	}
	for raw, ok := range map[string]bool{"ufw allow 22/tcp": true, "ufw allow OpenSSH": true, "ufw allow 22/udp": false, "ufw deny 22/tcp": false,
		"ufw allow 20:30/tcp": true, "ufw allow in on eth1 to any port 22": false, "ufw allow from 192.0.2.5": true, "ufw deny out 22/tcp": false} {
		if parseRule(raw).covers(22) != ok {
			t.Errorf("covers: %s", raw)
		}
	}
}

func TestSmallThings(t *testing.T) {
	time.Local, _ = time.LoadLocation("Europe/Berlin")
	if s := parseStamp("Thu 2026-12-24 09:15:00 CET"); s != "2026-12-24T08:15:00Z" {
		t.Errorf("stamp: %q", s)
	}
	if s := parseStamp("Wed 2026-07-01 09:15:00 CEST"); s != "2026-07-01T07:15:00Z" {
		t.Errorf("summer stamp: %q", s)
	}
	for v, ok := range map[string]bool{"0.9.8": true, "0.10.0": true, "1.0.0": true, "0.8.2": false, "go-build": false} {
		if canReload(v) != ok {
			t.Errorf("canReload(%s)", v)
		}
	}
	for n, ok := range map[string]bool{"conf/maddy.conf": true, "state/messages/a": true, "conf/../../etc/passwd": false, "/etc/passwd": false, "etc/passwd": false, "state/remote_queue/x": false} {
		if allowed(n) != ok {
			t.Errorf("allowed(%s)", n)
		}
	}
}
