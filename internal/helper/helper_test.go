package helper

import (
	"os"
	"path/filepath"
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
	conf := filepath.Join(t.TempDir(), "maddy.conf")
	os.WriteFile(conf, nil, 0o600)
	now := time.Now()
	for since, want := range map[time.Time]bool{now.Add(-time.Minute): true, now.Add(time.Second): false, now: false} {
		if confNewer(conf, since.UTC().Format(time.RFC3339)) != want {
			t.Errorf("confNewer(%s)", since)
		}
	}
	for n, ok := range map[string]bool{"conf/maddy.conf": true, "state/messages/a": true, "conf/../../etc/passwd": false, "/etc/passwd": false, "etc/passwd": false, "state/remote_queue/x": false} {
		if allowed(n) != ok {
			t.Errorf("allowed(%s)", n)
		}
	}
}

func TestWebOpen(t *testing.T) {
	for raw, want := range map[string]bool{
		"ufw allow 443/tcp": true, "ufw allow 80,443/tcp": true, "ufw allow 443": true, "ufw allow 'Nginx Full'": true, "ufw allow 'Nginx HTTP'": false, "ufw limit 443/tcp comment 'MTA-STS'": true,
		"ufw allow 443/udp": false, "ufw deny 443/tcp": false, "ufw deny 'Nginx Full'": false, "ufw allow from 192.0.2.1 to any port 443 proto tcp": false, "ufw allow out 443/tcp": false, "ufw allow 22/tcp": false,
	} {
		if webOpen([]FWRule{parseRule(raw)}) != want {
			t.Errorf("web: %s", raw)
		}
	}
}
