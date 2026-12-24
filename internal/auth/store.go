package auth

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/basteyy/xzit-maddy-gui/internal/util"
)

// Roles of administrator accounts.
const (
	RoleSuper = "superadmin"
	RoleAdmin = "admin"
)

// Admin is an account of the web interface. It has nothing to do with the
// mailboxes in maddy.
type Admin struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Email      string    `json:"email"`
	Role       string    `json:"role"`
	Password   string    `json:"password"`
	MustChange bool      `json:"must_change,omitempty"`
	Disabled   bool      `json:"disabled,omitempty"`
	TOTP       string    `json:"totp,omitempty"`
	TOTPLast   int64     `json:"totp_last,omitempty"`
	EmailCode  bool      `json:"email_code,omitempty"`
	Recovery   []string  `json:"recovery,omitempty"`
	Lang       string    `json:"lang,omitempty"`
	Theme      string    `json:"theme,omitempty"`
	Created    time.Time `json:"created"`
	LastLogin  time.Time `json:"last_login,omitzero"`
	LastIP     string    `json:"last_ip,omitempty"`
}

// HasSecond reports whether a second factor is active.
func (a *Admin) HasSecond() bool { return a.TOTP != "" || a.EmailCode }

// Clear2FA removes all second factors.
func (a *Admin) Clear2FA() { a.TOTP, a.TOTPLast, a.EmailCode, a.Recovery = "", 0, false, nil }

// UseRecovery consumes a recovery code.
func (a *Admin) UseRecovery(code string) bool {
	i := slices.Index(a.Recovery, recoveryHash(code))
	if i < 0 {
		return false
	}
	a.Recovery = slices.Delete(a.Recovery, i, i+1)
	return true
}

// Errors of the store. The texts are stable codes for the interface.
var (
	ErrNotFound  = errors.New("not_found")
	ErrExists    = errors.New("exists")
	ErrLastSuper = errors.New("last_superadmin")
	ErrName      = errors.New("bad_name")
	ErrEmail     = errors.New("bad_address")
	ErrRole      = errors.New("bad_role")
	ErrShort     = errors.New("admin_password_short")
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{1,63}$`)

// Store keeps the accounts in one JSON file. The command line may change the
// file while the service runs, so it is re-read whenever it changed.
type Store struct {
	path  string
	mu    sync.Mutex
	list  []Admin
	stamp time.Time
	size  int64
}

// Open returns the store in dir.
func Open(dir string) *Store { return &Store{path: filepath.Join(dir, "admins.json")} }

func (s *Store) load() error {
	st, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.list, s.stamp, s.size = nil, time.Time{}, 0
		return nil
	}
	if err != nil {
		return err
	}
	if st.ModTime().Equal(s.stamp) && st.Size() == s.size {
		return nil
	}
	var l []Admin
	if err := util.LoadJSON(s.path, &l); err != nil {
		return err
	}
	s.list, s.stamp, s.size = l, st.ModTime(), st.Size()
	return nil
}

// List returns copies of all accounts.
func (s *Store) List() ([]Admin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, err
	}
	return slices.Clone(s.list), nil
}

// Get finds an account by ID or name.
func (s *Store) Get(key string) (Admin, error) {
	l, err := s.List()
	if err != nil {
		return Admin{}, err
	}
	for _, a := range l {
		if a.ID == key || a.Name == strings.ToLower(key) {
			return a, nil
		}
	}
	return Admin{}, ErrNotFound
}

// change runs f on the list under a file lock and saves the result.
func (s *Store) change(f func(l []Admin) ([]Admin, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := util.Lock(s.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return err
	}
	l := make([]Admin, len(s.list))
	for i, a := range s.list {
		a.Recovery = slices.Clone(a.Recovery)
		l[i] = a
	}
	if l, err = f(l); err != nil {
		return err
	}
	supers := 0
	for _, a := range l {
		if a.Role == RoleSuper && !a.Disabled {
			supers++
		}
	}
	if supers == 0 {
		return ErrLastSuper
	}
	if err := util.SaveJSON(s.path, l, 0o600); err != nil {
		return err
	}
	s.stamp = time.Time{}
	return s.load()
}

// CheckNewPassword enforces the password rule for administrators.
func CheckNewPassword(pw string) error {
	if utf8.RuneCountInString(pw) < 12 || len(pw) > 256 {
		return ErrShort
	}
	return nil
}

func validate(a *Admin) error {
	a.Name = strings.ToLower(strings.TrimSpace(a.Name))
	a.Email = util.NormAddr(a.Email)
	if !nameRe.MatchString(a.Name) {
		return ErrName
	}
	if a.Email != "" && !util.ValidTarget(a.Email) {
		return ErrEmail
	}
	if a.Role != RoleSuper && a.Role != RoleAdmin {
		return ErrRole
	}
	return nil
}

// Create adds an account with a clear-text password.
func (s *Store) Create(a Admin, pw string) (Admin, error) {
	if err := validate(&a); err != nil {
		return a, err
	}
	if err := CheckNewPassword(pw); err != nil {
		return a, err
	}
	a.ID, a.Created, a.Password = util.RandomToken(8), time.Now().UTC(), HashPassword(pw)
	return a, s.change(func(l []Admin) ([]Admin, error) {
		for _, x := range l {
			if x.Name == a.Name {
				return nil, ErrExists
			}
		}
		return append(l, a), nil
	})
}

// Update applies f to one account.
func (s *Store) Update(id string, f func(*Admin) error) (Admin, error) {
	var out Admin
	err := s.change(func(l []Admin) ([]Admin, error) {
		for i := range l {
			if l[i].ID != id {
				continue
			}
			if err := f(&l[i]); err != nil {
				return nil, err
			}
			if err := validate(&l[i]); err != nil {
				return nil, err
			}
			for j := range l {
				if j != i && l[j].Name == l[i].Name {
					return nil, ErrExists
				}
			}
			out = l[i]
			return l, nil
		}
		return nil, ErrNotFound
	})
	return out, err
}

// Delete removes an account.
func (s *Store) Delete(id string) error {
	return s.change(func(l []Admin) ([]Admin, error) {
		i := slices.IndexFunc(l, func(a Admin) bool { return a.ID == id })
		if i < 0 {
			return nil, ErrNotFound
		}
		return slices.Delete(l, i, i+1), nil
	})
}
