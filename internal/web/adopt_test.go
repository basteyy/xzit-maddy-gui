package web

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdopt(t *testing.T) {
	d := t.TempDir()
	put := func(p, s string) {
		p = filepath.Join(d, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(s), 0o600)
	}
	get := func(p string) string { b, _ := os.ReadFile(filepath.Join(d, p)); return string(b) }
	put("old/config.json", `{"port":9443,"require_2fa":true,"smtp":{"host":"smtp.example.org","port":587,"security":"starttls","username":"u","password":"geheim","from":"a@example.org"},"data_dir":"`+d+`/old","web_dir":"/opt/xzit-maddy-gui/web","socket":"/run/xzit-maddy-gui/helper.sock"}`)
	put("old/admins.json", `[{"id":"1","name":"sebastian","role":"superadmin","password":"hash","totp":"KEY","created":"2026-12-24T17:00:00Z"}]`)
	put("old/audit.jsonl", `{"t":"2026-12-25T10:00:00Z","admin":"sebastian","ip":"","action":"login"}`+"\n")
	put("old/stats/history-2026-12-25.jsonl", "x\n")
	put("old/user.css", "body{}")
	put("new/data/audit.jsonl", `{"t":"2026-12-24T10:00:00Z","admin":"a","ip":"","action":"first"}`+"\n"+`{"t":"2026-12-26T10:00:00Z","admin":"a","ip":"","action":"last"}`+"\n")
	put("new/config.json", `{"port":8088}`)
	conf := filepath.Join(d, "new/config.json")
	run := func() Config {
		t.Helper()
		// data_dir of the new installation is a default, set it for the test
		if _, err := adopt(conf, filepath.Join(d, "old/config.json"), "/nowhere"); err != nil {
			t.Fatal(err)
		}
		s, err := OpenSettings(conf)
		if err != nil {
			t.Fatal(err)
		}
		return s.Get()
	}
	old := defaultDataDir
	defaultDataDir = filepath.Join(d, "new/data")
	defer func() { defaultDataDir = old }()
	c := run()
	if c.Port != 9443 || !c.Require2FA || c.SMTP.Password != "geheim" || !c.MailboxLogin {
		t.Errorf("settings %+v", c)
	}
	if strings.Contains(get("new/config.json"), "xzit-maddy-gui") {
		t.Error("old paths were taken over")
	}
	if !strings.Contains(get("new/data/admins.json"), `"KEY"`) || get("new/data/user.css") == "" || get("new/data/stats/history-2026-12-25.jsonl") != "x\n" {
		t.Error("data is missing")
	}
	// Changes made here survive a second run.
	var m map[string]any
	json.Unmarshal([]byte(get("new/config.json")), &m)
	m["port"], m["require_2fa"] = 8443, false
	b, _ := json.Marshal(m)
	put("new/config.json", string(b))
	if c := run(); c.Port != 8443 || c.Require2FA {
		t.Errorf("second run changed the settings: %+v", c)
	}
	a := get("new/data/audit.jsonl")
	if strings.Count(a, "\n") != 3 || !(strings.Index(a, "first") < strings.Index(a, "login") && strings.Index(a, "login") < strings.Index(a, "last")) {
		t.Error("change log", a)
	}
}
