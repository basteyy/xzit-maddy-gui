package maddyconf

import (
	"fmt"
	"testing"
)

func TestHasAppPasswords(t *testing.T) {
	src := `
submission tls://0.0.0.0:465 {
    auth &local_authdb
}

imap tls://0.0.0.0:993 {
    auth &local_authdb
}

auth.pass_table local_authdb {
    table sql_table {
        driver sqlite3
        dsn credentials.db
    }
}
`
	f, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}

	if HasAppPasswords(f) {
		t.Error("HasAppPasswords should be false before integration")
	}

	integrated, err := integrateApp(f, "/etc/maddy/xzitgui")
	if err != nil {
		t.Fatal(err)
	}

	f2, err := Parse(integrated)
	if err != nil {
		t.Fatal(err)
	}

	if !HasAppPasswords(f2) {
		t.Error("HasAppPasswords should be true after integration")
	}
    
    fmt.Println("Integration result:")
    fmt.Println(integrated)
}
