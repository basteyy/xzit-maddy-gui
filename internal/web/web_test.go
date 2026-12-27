package web

import (
	"net/http"
	"testing"

	"xzit.de/maddy-xzitgui/internal/auth"
)

func TestApiError(t *testing.T) {
	err := &apiError{status: 400, Code: "bad_request"}
	if err.Error() != "bad_request" {
		t.Errorf("wrong error string: %s", err.Error())
	}
}

func TestMustDo(t *testing.T) {
	s := &Server{set: &Settings{}}
	// We need to set a config to avoid nil pointer
	s.set.Update(func(c *Config) {
		c.Require2FA = true
	})

	a := auth.Admin{Name: "test", MustChange: true}
	if got := s.mustDo(a); got != "password" {
		t.Errorf("mustDo(MustChange) = %q, want %q", got, "password")
	}

	a = auth.Admin{Name: "test", MustChange: false, TOTP: ""}
	if got := s.mustDo(a); got != "2fa" {
		t.Errorf("mustDo(Require2FA) = %q, want %q", got, "2fa")
	}
}

func TestPut(t *testing.T) {
	var s string = "old"
	v := "new"
	put(&s, &v)
	if s != "new" {
		t.Errorf("put failed: %s", s)
	}
	put(&s, nil)
	if s != "new" {
		t.Errorf("put(nil) changed value: %s", s)
	}
}
