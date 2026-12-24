package auth

import (
	"os"
	"testing"
	"time"
)

func TestTOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA-1 (last six digits)
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for ts, code := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		step, ok := CheckTOTP(secret, code, 0, time.Unix(ts, 0))
		if !ok {
			t.Fatalf("code for %d refused", ts)
		}
		if _, ok := CheckTOTP(secret, code, step, time.Unix(ts, 0)); ok {
			t.Fatalf("code for %d accepted twice", ts)
		}
	}
	if _, ok := CheckTOTP(secret, "000000", 0, time.Unix(59, 0)); ok {
		t.Fatal("wrong code accepted")
	}
}

func TestStore(t *testing.T) {
	s := Open(t.TempDir())
	a, err := s.Create(Admin{Name: "Root", Role: RoleSuper}, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(a.Password, "correct horse battery") || CheckPassword(a.Password, "wrong") {
		t.Fatal("password check broken")
	}
	if err := s.Delete(a.ID); err != ErrLastSuper {
		t.Fatalf("last superadmin deleted: %v", err)
	}
	if _, err := s.Update(a.ID, func(a *Admin) error { a.Role = RoleAdmin; return nil }); err != ErrLastSuper {
		t.Fatalf("last superadmin demoted: %v", err)
	}
	if _, err := s.Create(Admin{Name: "root", Role: RoleAdmin}, "correct horse battery"); err != ErrExists {
		t.Fatalf("duplicate name: %v", err)
	}
	codes, hashes := NewRecoveryCodes()
	a, _ = s.Update(a.ID, func(a *Admin) error { a.Recovery = hashes; return nil })
	if !a.UseRecovery(codes[3]) || a.UseRecovery(codes[3]) || len(a.Recovery) != 9 {
		t.Fatal("recovery codes broken")
	}
	// a second process changes the file
	time.Sleep(10 * time.Millisecond)
	if _, err := Open(s.path[:len(s.path)-len("/admins.json")]).Update(a.ID, func(a *Admin) error { a.Email = "a@b.de"; return nil }); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.Get("root"); b.Email != "a@b.de" {
		t.Fatal("change of another process not seen")
	}
}

func TestQRFiles(t *testing.T) {
	dir := os.Getenv("QR_OUT")
	if dir == "" {
		t.Skip("QR_OUT not set")
	}
	for name, s := range map[string]string{
		"short": "HELLO", "uri": TOTPURI("xzit maddy gui", "admin@mail.example.org", NewTOTPSecret()),
		"long": TOTPURI("xzit maddy gui mail.a-very-long-hostname.example.org", "administrator-with-a-long-name@example.org", NewTOTPSecret()) + "&algorithm=SHA1&digits=6&period=30&x=012345678901234567890123456789012345678901234567890123456789",
	} {
		svg, err := QRSVG(s)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(dir+"/"+name+".svg", []byte(svg), 0o644)
		os.WriteFile(dir+"/"+name+".txt", []byte(s), 0o644)
	}
}
