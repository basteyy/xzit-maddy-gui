package main

import (
	"os"
	"testing"

	"xzit.de/maddy-xzitgui/internal/auth"
)

func TestEnvOr(t *testing.T) {
	os.Setenv("TEST_ENV_OR", "value")
	defer os.Unsetenv("TEST_ENV_OR")

	if got := envOr("TEST_ENV_OR", "default"); got != "value" {
		t.Errorf("envOr(existing) = %q, want %q", got, "value")
	}
	if got := envOr("NON_EXISTENT", "default"); got != "default" {
		t.Errorf("envOr(missing) = %q, want %q", got, "default")
	}
}

func TestFriendly(t *testing.T) {
	if err := friendly(auth.ErrNotFound); err.Error() != "no such account" {
		t.Errorf("friendly(ErrNotFound) = %v", err)
	}
	if err := friendly(os.ErrNotExist); err != os.ErrNotExist {
		t.Errorf("friendly(unknown) = %v", err)
	}
}
