package auth

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"xzit.de/maddy-xzitgui/internal/util"
)

// Adopted says which password counts for an account that was taken over.
type Adopted struct {
	Name string
	Old  bool // the one of the other installation
}

// Adopt takes over the accounts of another installation. Nobody loses an
// account. If both know a name, the account that was used last stays as it is,
// with password and second factor.
func (s *Store) Adopt(dir string) ([]Adopted, error) {
	var old []Admin
	if err := util.LoadJSON(filepath.Join(dir, "admins.json"), &old); err != nil {
		return nil, err
	}
	if len(old) == 0 {
		return nil, nil
	}
	// A password set on the command line leaves no trace in the account, but
	// it changes the file long after the account was created.
	var edited time.Time
	st, err := os.Stat(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		edited = st.ModTime()
	}
	var out []Adopted
	err = s.change(func(l []Admin) ([]Admin, error) {
		var last time.Time
		for _, a := range l {
			for _, t := range []time.Time{a.Created, a.LastLogin} {
				if t.After(last) {
					last = t
				}
			}
		}
		byHand := edited.Sub(last) > time.Minute
		out = nil
		for _, o := range old {
			i := -1
			for k := range l {
				if l[k].Name == o.Name {
					i = k
				}
			}
			if i < 0 {
				l = append(l, o)
				out = append(out, Adopted{o.Name, true})
				continue
			}
			used := l[i].LastLogin
			if byHand && edited.After(used) {
				used = edited
			}
			take := !used.After(o.LastLogin)
			if take {
				l[i] = o
			}
			out = append(out, Adopted{o.Name, take})
		}
		return l, nil
	})
	return out, err
}
