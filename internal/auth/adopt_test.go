package auth

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"xzit.de/maddy-xzitgui/internal/util"
)

func TestAdopt(t *testing.T) {
	day := time.Date(2026, 11, 24, 17, 0, 0, 0, time.UTC) // long ago: every run touches the file
	acc := func(name, pw string, created, login time.Time) Admin {
		return Admin{ID: name + pw, Name: name, Role: RoleSuper, Password: pw, TOTP: "key" + pw, Created: created, LastLogin: login}
	}
	none := time.Time{}
	for _, x := range []struct {
		name     string
		old, cur []Admin
		edited   time.Time
		want     map[string]string
	}{
		{"new one never used", []Admin{acc("sebastian", "old", day, day.Add(90*time.Hour))}, []Admin{acc("sebastian", "new", day.Add(80*time.Hour), none)}, day.Add(80 * time.Hour), map[string]string{"sebastian": "old"}},
		{"old one never used either", []Admin{acc("sebastian", "old", day, none)}, []Admin{acc("sebastian", "new", day.Add(80*time.Hour), none)}, day.Add(80 * time.Hour), map[string]string{"sebastian": "old"}},
		{"already switched over", []Admin{acc("sebastian", "old", day, day.Add(90*time.Hour))}, []Admin{acc("sebastian", "new", day.Add(80*time.Hour), day.Add(95*time.Hour))}, day.Add(95 * time.Hour), map[string]string{"sebastian": "new"}},
		{"password set on the command line", []Admin{acc("sebastian", "old", day, day.Add(90*time.Hour))}, []Admin{acc("sebastian", "new", day.Add(80*time.Hour), none)}, day.Add(95 * time.Hour), map[string]string{"sebastian": "new"}},
		{"old one used after that", []Admin{acc("sebastian", "old", day, day.Add(96*time.Hour))}, []Admin{acc("sebastian", "new", day.Add(80*time.Hour), none)}, day.Add(95 * time.Hour), map[string]string{"sebastian": "old"}},
		{"different names", []Admin{acc("sebastian", "old", day, day)}, []Admin{acc("admin", "new", day, none)}, day, map[string]string{"sebastian": "old", "admin": "new"}},
		{"nothing there yet", []Admin{acc("sebastian", "old", day, day)}, nil, none, map[string]string{"sebastian": "old"}},
		{"no old accounts", nil, []Admin{acc("admin", "new", day, none)}, day, map[string]string{"admin": "new"}},
	} {
		a, b := t.TempDir(), t.TempDir()
		if x.old != nil {
			util.SaveJSON(filepath.Join(a, "admins.json"), x.old, 0o600)
		}
		p := filepath.Join(b, "admins.json")
		if x.cur != nil {
			util.SaveJSON(p, x.cur, 0o600)
			os.Chtimes(p, x.edited, x.edited)
		}
		for run := range 2 { // a second run must not change anything
			if _, err := Open(b).Adopt(a); err != nil {
				t.Fatal(x.name, err)
			}
			l, _ := Open(b).List()
			if len(l) != len(x.want) {
				t.Errorf("%s: %d accounts", x.name, len(l))
			}
			for _, c := range l {
				if c.Password != x.want[c.Name] || c.TOTP != "key"+c.Password {
					t.Errorf("%s, run %d: %s has %q", x.name, run, c.Name, c.Password)
				}
			}
		}
	}
}
