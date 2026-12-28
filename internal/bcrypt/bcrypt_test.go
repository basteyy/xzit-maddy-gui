package bcrypt

import "testing"

func TestCompare(t *testing.T) {
	// The first one is a published test vector, the second one was made by maddy 0.9.8.
	for hash, pw := range map[string]string{
		"$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW": "U*U",
		"$2a$10$IOzZJxuvfopkJ44psbL09eo7oc277sW6EIjJP1MMCbTtf4XiQSLQW": "irgendein-zufall-9f3k2",
	} {
		if err := CompareHashAndPassword([]byte(hash), []byte(pw)); err != nil {
			t.Errorf("%s: %v", pw, err)
		}
		if CompareHashAndPassword([]byte(hash), []byte(pw+"x")) == nil || CompareHashAndPassword([]byte(hash), nil) == nil {
			t.Errorf("%s: wrong password accepted", pw)
		}
	}
}
