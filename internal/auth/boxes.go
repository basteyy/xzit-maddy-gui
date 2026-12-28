package auth

import (
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"xzit.de/maddy-xzitgui/internal/util"
)

// Box is what the web interface knows about a mailbox. maddy knows nothing
// about the second factor: mail programs sign in with a password only.
type Box struct {
	TOTP     string   `json:"totp,omitempty"`
	TOTPLast int64    `json:"totp_last,omitempty"`
	Recovery []string `json:"recovery,omitempty"`
	// From is when the mailbox was created. Its owner must not see the
	// history of somebody who had the address before.
	From time.Time `json:"from,omitzero"`
}

// Boxes keeps the data of all mailboxes in one file.
type Boxes struct {
	path string
	mu   sync.Mutex
}

// OpenBoxes returns the store in dir.
func OpenBoxes(dir string) *Boxes { return &Boxes{path: filepath.Join(dir, "mailboxes.json")} }

func (b *Boxes) load() (map[string]Box, error) {
	m := map[string]Box{}
	err := util.LoadJSON(b.path, &m)
	return m, err
}

// All returns the data of all mailboxes by address.
func (b *Boxes) All() (map[string]Box, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.load()
}

// Get returns the data of a mailbox. An unreadable file is an error and never
// looks like a missing second factor.
func (b *Boxes) Get(addr string) (Box, error) {
	m, err := b.All()
	return m[addr], err
}

// Start forgets everything about an address, because the mailbox was created
// or deleted.
func (b *Boxes) Start(addr string) error {
	return b.change(func(m map[string]Box) bool { m[addr] = Box{From: time.Now().UTC()}; return true })
}

func (b *Boxes) change(f func(map[string]Box) bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	m, err := b.load()
	if err != nil {
		return err
	}
	if !f(m) {
		return nil
	}
	return util.SaveJSON(b.path, m, 0o600)
}

// Set switches the second factor on and returns new recovery codes.
func (b *Boxes) Set(addr, secret string, step int64) ([]string, error) {
	codes, hashes := NewRecoveryCodes()
	return codes, b.change(func(m map[string]Box) bool {
		m[addr] = Box{TOTP: secret, TOTPLast: step, Recovery: hashes, From: m[addr].From}
		return true
	})
}

// NewCodes replaces the recovery codes.
func (b *Boxes) NewCodes(addr string) ([]string, error) {
	codes, hashes := NewRecoveryCodes()
	err := ErrNotFound
	if e := b.change(func(m map[string]Box) bool {
		s := m[addr]
		if s.TOTP == "" {
			return false
		}
		s.Recovery, err = hashes, nil
		m[addr] = s
		return true
	}); e != nil {
		return nil, e
	}
	return codes, err
}

// Clear switches the second factor off and reports whether there was one.
func (b *Boxes) Clear(addr string) (bool, error) {
	had := false
	err := b.change(func(m map[string]Box) bool {
		had = m[addr].TOTP != ""
		m[addr] = Box{From: m[addr].From}
		return had
	})
	return had, err
}

// Check verifies a code and consumes it, so that it never works twice.
func (b *Boxes) Check(addr, method, code string) (bool, error) {
	good := false
	err := b.change(func(m map[string]Box) bool {
		s := m[addr]
		if s.TOTP == "" {
			return false
		}
		switch method {
		case "totp":
			var step int64
			if step, good = CheckTOTP(s.TOTP, strings.ReplaceAll(code, " ", ""), s.TOTPLast, time.Now()); good {
				s.TOTPLast = step
			}
		case "recovery":
			if i := slices.Index(s.Recovery, recoveryHash(code)); i >= 0 {
				s.Recovery, good = slices.Delete(slices.Clone(s.Recovery), i, i+1), true
			}
		}
		if good {
			m[addr] = s
		}
		return good
	})
	return good && err == nil, err
}
