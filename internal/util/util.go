// Package util contains small helpers shared by the web service, the root
// helper and the command line.
package util

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Version is set at build time (-ldflags "-X .../util.Version=...").
var Version = "dev"

// Build is the time the program was built, set the same way.
var Build = ""

var (
	domainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])$`)
	// "+" is reserved for sub-addressing (user+tag@domain) in maddy's default
	// configuration, so it is not accepted in account names.
	localRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9_-])?$`)
	// Forwarding targets may live on foreign servers and may contain "+".
	targetLocalRe = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9._+=-]{0,62}[a-z0-9_+=-])?$`)
)

// NormDomain lowercases a domain, strips a trailing dot and converts umlauts.
func NormDomain(d string) string {
	return ASCIIDomain(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."))
}

// ValidDomain reports whether d is a plain ASCII/punycode domain name.
func ValidDomain(d string) bool { return len(d) <= 253 && domainRe.MatchString(d) }

// NormAddr lowercases and trims an e-mail address and converts umlauts in its
// domain.
func NormAddr(a string) string { return ASCIIAddr(strings.ToLower(strings.TrimSpace(a))) }

// SplitAddr splits local part and domain.
func SplitAddr(a string) (local, domain string, ok bool) {
	i := strings.LastIndexByte(a, '@')
	if i <= 0 || i == len(a)-1 {
		return "", "", false
	}
	return a[:i], a[i+1:], true
}

// ValidAddr checks an address that is hosted here (mailbox or alias).
func ValidAddr(a string) bool {
	l, d, ok := SplitAddr(a)
	return ok && localRe.MatchString(l) && !strings.Contains(l, "..") && ValidDomain(d)
}

// ValidTarget checks an address mail may be forwarded to.
func ValidTarget(a string) bool {
	l, d, ok := SplitAddr(a)
	return ok && targetLocalRe.MatchString(l) && !strings.Contains(l, "..") && ValidDomain(d)
}

// WriteFile replaces path atomically. If uid/gid are >= 0 the new file is
// chowned before it becomes visible.
func WriteFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil && (uid >= 0 || gid >= 0) {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SaveJSON writes v atomically and keeps the owner of the directory, so the
// command line (run as root) does not take files away from the service user.
func SaveJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		if st, err := os.Stat(filepath.Dir(path)); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok {
				uid, gid = int(s.Uid), int(s.Gid)
			}
		}
	}
	return WriteFile(path, append(b, '\n'), mode, uid, gid)
}

// LoadJSON reads path into v. A missing file is not an error.
func LoadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// RandomToken returns n random bytes as lowercase base32.
func RandomToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

// RandomPassword returns a password without characters that are easy to mix up.
func RandomPassword(n int) string {
	const set = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	for i := range b {
		k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		b[i] = set[k.Int64()]
	}
	return string(b)
}

// Lock takes an exclusive advisory lock and returns the unlock function.
func Lock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if os.Geteuid() == 0 {
		if st, err := os.Stat(filepath.Dir(path)); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok {
				f.Chown(int(s.Uid), int(s.Gid))
			}
		}
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}
