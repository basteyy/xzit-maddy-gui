package web

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"xzit.de/maddy-xzitgui/internal/auth"
	"xzit.de/maddy-xzitgui/internal/util"
)

// Paths of the first release, which was called xzit maddy gui.
const (
	firstConf = "/etc/xzit-maddy-gui/web/config.json"
	firstData = "/var/lib/xzit-maddy-gui"
)

// Adopt takes over accounts, settings, statistics and change log of the first
// release. It never overwrites anything that was changed in this one, so it can
// run again after a failure. Aliases and switches follow with the integration
// into maddy.conf.
func Adopt(conf string) ([]auth.Adopted, error) { return adopt(conf, firstConf, firstData) }

func adopt(conf, oldConf, oldData string) ([]auth.Adopted, error) {
	old, cur := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	if err := errors.Join(util.LoadJSON(oldConf, &old), util.LoadJSON(conf, &cur)); err != nil {
		return nil, err
	}
	var d string
	if json.Unmarshal(old["data_dir"], &d) == nil && d != "" {
		oldData = d
	}
	// The installer only writes the port. In that case nobody has used these
	// settings yet, and the address of the interface must not change.
	if len(cur) == 1 && old["port"] != nil {
		delete(cur, "port")
	}
	for k, v := range old {
		if _, ok := cur[k]; !ok && !slices.Contains([]string{"socket", "data_dir", "web_dir", "journalctl", "maddy_unit"}, k) {
			cur[k] = v
		}
	}
	if len(cur) > 0 {
		if err := os.MkdirAll(filepath.Dir(conf), 0o700); err != nil {
			return nil, err
		}
		if err := util.SaveJSON(conf, cur, 0o600); err != nil {
			return nil, err
		}
	}
	s, err := OpenSettings(conf)
	if err != nil {
		return nil, err
	}
	data := s.Get().DataDir
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, err
	}
	names, err := auth.Open(data).Adopt(oldData)
	if err != nil {
		return nil, err
	}
	for _, n := range []string{userCSS, "selfsigned.pem", "dns.json", "last-backup"} {
		if err := copyNew(filepath.Join(oldData, n), filepath.Join(data, n)); err != nil {
			return names, err
		}
	}
	// Statistics of two installations would count every mail twice.
	if _, err := os.Stat(filepath.Join(data, "stats")); errors.Is(err, os.ErrNotExist) {
		err := filepath.WalkDir(filepath.Join(oldData, "stats"), func(p string, e fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil || !e.Type().IsRegular() {
				return err
			}
			rel, err := filepath.Rel(oldData, p)
			if err != nil {
				return err
			}
			return copyNew(p, filepath.Join(data, rel))
		})
		if err != nil {
			return names, err
		}
	}
	return names, adoptAudit(filepath.Join(oldData, "audit.jsonl"), filepath.Join(data, "audit.jsonl"))
}

func copyNew(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return nil
	}
	b, err := os.ReadFile(from)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	return util.WriteFile(to, b, 0o600, -1, -1)
}

// adoptAudit merges both change logs by time.
func adoptAudit(old, cur string) error {
	type line struct {
		text string
		e    auditEntry
	}
	var all []line
	seen := map[string]bool{}
	for _, p := range []string{old + ".1", old, cur} {
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, l := range strings.Split(string(b), "\n") {
			x := line{text: l}
			if l != "" && !seen[l] && json.Unmarshal([]byte(l), &x.e) == nil {
				seen[l] = true
				all = append(all, x)
			}
		}
	}
	if len(all) == 0 {
		return nil
	}
	slices.SortStableFunc(all, func(a, b line) int { return a.e.Time.Compare(b.e.Time) })
	var out strings.Builder
	for _, l := range all {
		out.WriteString(l.text + "\n")
	}
	return util.WriteFile(cur, []byte(out.String()), 0o600, -1, -1)
}
