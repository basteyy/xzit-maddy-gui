package util

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDomain(t *testing.T) {
	for d, want := range map[string]string{
		"EXAMPLE.ORG": "example.org",
		" example.org.": "example.org",
	} {
		if got := NormDomain(d); got != want {
			t.Errorf("NormDomain(%q) = %q, want %q", d, got, want)
		}
	}
	for d, want := range map[string]bool{
		"example.org": true,
		"a.b.c":       true,
		"xn--fsqu00a.xn--0zwm56d": true,
		"-a.b":        false,
		"a..b":        false,
		"toolong":     false,
	} {
		if got := ValidDomain(d); got != want {
			t.Errorf("ValidDomain(%q) = %v, want %v", d, got, want)
		}
	}
}

func TestAddr(t *testing.T) {
	for a, want := range map[string]string{
		" ADMIN@example.org ": "admin@example.org",
	} {
		if got := NormAddr(a); got != want {
			t.Errorf("NormAddr(%q) = %q, want %q", a, got, want)
		}
	}
	if l, d, ok := SplitAddr("admin@example.org"); !ok || l != "admin" || d != "example.org" {
		t.Errorf("SplitAddr failed: %q, %q, %v", l, d, ok)
	}
	if _, _, ok := SplitAddr("no-at"); ok {
		t.Error("SplitAddr accepted address without @")
	}

	for a, want := range map[string]bool{
		"admin@example.org": true,
		"a.b@example.org":   true,
		"a+b@example.org":   false,
		"a..b@example.org":  false,
	} {
		if got := ValidAddr(a); got != want {
			t.Errorf("ValidAddr(%q) = %v, want %v", a, got, want)
		}
	}
	for a, want := range map[string]bool{
		"a+b@example.org": true,
	} {
		if got := ValidTarget(a); got != want {
			t.Errorf("ValidTarget(%q) = %v, want %v", a, got, want)
		}
	}
}

func TestJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")
	type data struct {
		A int
		B string
	}
	want := data{1, "test"}
	if err := SaveJSON(path, want, 0o644); err != nil {
		t.Fatal(err)
	}
	var got data
	if err := LoadJSON(path, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if err := LoadJSON(filepath.Join(dir, "none"), &got); err != nil {
		t.Errorf("LoadJSON of missing file: %v", err)
	}
}

func TestRandom(t *testing.T) {
	if s := RandomToken(16); len(s) == 0 {
		t.Error("empty token")
	}
	if s := RandomPassword(16); len(s) != 16 {
		t.Errorf("wrong password length: %d", len(s))
	}
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	// Testing that another lock fails is hard because it's the same process
	// and flock LOCK_EX is per process in some implementations, but here
	// it should be per file descriptor.
}
