package stats

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCollector(t *testing.T) {
	c := &Collector{Dir: t.TempDir(), Local: func(d string) bool { return d == "example.org" }, KeepDays: func() int { return 30 }, open: map[string]*pending{}}
	now := time.Now().Add(-time.Minute)
	n := 0
	feed := func(msg string) {
		n++
		// journalctl prints messages with a tab as an array of bytes
		var raw any = msg
		if n%2 == 0 {
			nums := []int{}
			for _, b := range []byte(msg) {
				nums = append(nums, int(b))
			}
			raw = nums
		}
		b, _ := json.Marshal(map[string]any{"__CURSOR": fmt.Sprint("c", n), "__REALTIME_TIMESTAMP": fmt.Sprint(now.UnixMicro() + int64(n)), "MESSAGE": raw})
		c.journalLine(b)
	}
	// texts and fields as written by maddy 0.9.8
	feed(`smtp: incoming message` + "\t" + `{"msg_id":"a1","sender":"Bob@web.de","src_host":"mx.web.de","src_ip":"203.0.113.9:4242"}`)
	feed(`smtp: RCPT ok` + "\t" + `{"msg_id":"a1","rcpt":"anna@example.org"}`)
	feed(`smtp: RCPT ok` + "\t" + `{"msg_id":"a1","rcpt":"info@example.org"}`)
	feed(`smtp: accepted` + "\t" + `{"msg_id":"a1"}`)
	feed(`submission: incoming message` + "\t" + `{"msg_id":"b1","sender":"anna@example.org","src_host":"laptop","src_ip":"[2001:db8::5]:999","username":"anna@example.org"}`)
	feed(`submission: RCPT ok` + "\t" + `{"msg_id":"b1","rcpt":"bob@web.de"}`)
	feed(`submission: accepted` + "\t" + `{"msg_id":"b1"}`)
	feed(`target.queue: delivery attempt failed` + "\t" + `{"msg_id":"b1","rcpt":"bob@web.de","reason":"greylisted","smtp_code":451,"smtp_msg":"try later"}`)
	feed(`target.queue: will retry` + "\t" + `{"msg_id":"b1"}`)
	feed(`target.queue: delivered` + "\t" + `{"attempt":2,"msg_id":"b1","rcpt":"bob@web.de"}`)
	feed(`smtp: incoming message` + "\t" + `{"msg_id":"c1","sender":"x@spam.test","src_host":"h","src_ip":"198.51.100.1:1"}`)
	feed(`smtp: RCPT error` + "\t" + `{"msg_id":"c1","rcpt":"nobody@example.org","reason":"reject directive used","smtp_code":550,"smtp_msg":"User doesn't exist"}`)
	feed(`smtp: aborted` + "\t" + `{"msg_id":"c1"}`)
	feed(`imap: authentication failed` + "\t" + `{"reason":"x","src_ip":"198.51.100.1:1","username":"anna@example.org"}`)
	feed(`server started` + "\t" + `{"version":"0.9.8"}`)

	all := c.Report(7, "*").Total
	want := Counter{Recv: 1, Sent: 1, Delivered: 1, Deferred: 1, Rejected: 1, AuthFail: 1}
	if all != want {
		t.Fatalf("total %+v, want %+v", all, want)
	}
	if b := c.Report(7, "*").Boxes["anna@example.org"]; b.Recv != 1 || b.Sent != 1 || b.AuthFail != 1 {
		t.Fatalf("mailbox %+v", b)
	}
	if d := c.Report(7, "example.org").Total; d.Recv != 2 {
		t.Fatalf("domain %+v", d)
	}
	h := c.History("", "", 50)
	if len(h) != 3 || h[1].State != "delivered" || h[1].IP != "2001:db8::5" || h[2].State != "received" || h[0].State != "rejected" || h[0].From != "x@spam.test" {
		t.Fatalf("history %+v", h)
	}
	if len(c.History("web.de", "delivered", 50)) != 1 {
		t.Fatal("filter")
	}
	// numbers and cursor survive a restart
	c.Flush()
	c2 := &Collector{Dir: c.Dir, Local: c.Local, KeepDays: c.KeepDays}
	c2.switchTo(now)
	if c2.cur.Cursor != fmt.Sprint("c", n) || c2.Report(7, "*").Total != want {
		t.Fatal("state lost")
	}
}

// A delivery that breaks off is not a refused mail.
func TestInterrupted(t *testing.T) {
	c := &Collector{Dir: t.TempDir(), Local: func(d string) bool { return d == "example.org" }, KeepDays: func() int { return 30 }, open: map[string]*pending{}}
	now := time.Now()
	c.switchTo(now)
	for _, l := range []string{
		`smtp: incoming message	{"msg_id":"a1","sender":"bob@example.net","src_host":"mx.example.net","src_ip":"203.0.113.4:50080"}`,
		`smtp: RCPT ok	{"msg_id":"a1","rcpt":"anna@example.org"}`,
		`smtp: DATA error	{"msg_id":"a1","reason":"I/O error while parsing header: read tcp 192.0.2.1:25-\u003e203.0.113.4:50080: i/o timeout"}`,
		`smtp: aborted	{"msg_id":"a1"}`,
		`smtp: incoming message	{"msg_id":"a2","sender":"bob@example.net","src_host":"mx.example.net","src_ip":"203.0.113.4:50081"}`,
		`smtp: RCPT ok	{"msg_id":"a2","rcpt":"anna@example.org"}`,
		`smtp: DATA error	{"msg_id":"a2","reason":"I/O error while writing buffer: write /var/lib/maddy/x: no space left on device"}`,
	} {
		c.handle(now, l)
	}
	c.Flush()
	if n := c.cur.Days[now.Format(dayFmt)]["*"].Rejected; n != 1 {
		t.Errorf("rejected %d, want 1", n)
	}
	a, r := c.History("", "aborted", 50), c.History("", "rejected", 50)
	if len(a) != 1 || a[0].State != "aborted" || a[0].From != "bob@example.net" || len(a[0].To) != 1 || len(r) != 1 || r[0].ID != "a2" {
		t.Errorf("aborted %+v, rejected %+v", a, r)
	}
}

// A mail program that falls back to a second method on the same connection
// counts once, every further attempt counts again.
func TestAuthFallback(t *testing.T) {
	c := &Collector{Dir: t.TempDir(), Local: func(string) bool { return false }, KeepDays: func() int { return 0 }, open: map[string]*pending{}}
	now := time.Now()
	c.switchTo(now)
	for i, x := range []struct {
		mod, src, user string
		after          time.Duration
		want           int64
	}{
		{"imap/sasl", "203.0.113.4:14622", "anna@example.org", 0, 1},
		{"imap", "203.0.113.4:14622", "anna@example.org", 0, 1},
		{"imap/sasl", "203.0.113.4:14635", "anna", time.Second, 2},
		{"imap", "203.0.113.4:14635", "anna", time.Second, 2},
		{"imap/sasl", "203.0.113.4:14635", "anna", 2 * time.Second, 3},
		{"imap", "203.0.113.4:14635", "anna", time.Minute, 4},
		{"submission/sasl", "203.0.113.4:20000", "anna", time.Minute, 5},
		{"submission/sasl", "203.0.113.4:20000", "anna", time.Minute, 6},
	} {
		c.handle(now.Add(x.after), fmt.Sprintf("%s: authentication failed\t{\"reason\":\"x\",\"src_ip\":%q,\"username\":%q}", x.mod, x.src, x.user))
		if n := c.cur.Days[now.Format(dayFmt)]["*"].AuthFail; n != x.want && now.Add(time.Minute).Day() == now.Day() {
			t.Errorf("line %d: counted %d, want %d", i, n, x.want)
		}
	}
}

// A lost journal cursor must not count old messages twice.
func TestLostCursor(t *testing.T) {
	dir := t.TempDir()
	line := func(n int, us int64) string {
		return fmt.Sprintf(`{"__CURSOR":"c%d","__REALTIME_TIMESTAMP":"%d","MESSAGE":"imap: authentication failed\t{\"username\":\"x\"}"}`, n, us)
	}
	base := time.Now().Add(-time.Hour).UnixMicro()
	script := filepath.Join(dir, "journalctl")
	write := func(body string) {
		if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$*\" >> "+dir+"/args\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := &Collector{Dir: dir, Journalctl: script, Unit: "u", Local: func(string) bool { return false }, KeepDays: func() int { return 0 }, open: map[string]*pending{}}
	c.switchTo(time.Now())
	write("cat <<'X'\n" + line(1, base) + "\n" + line(2, base+1) + "\nX\n")
	c.follow(context.Background())
	write("echo 'Failed to seek to cursor: Invalid argument' >&2; exit 1\n")
	c.follow(context.Background())
	write("cat <<'X'\n" + line(1, base) + "\n" + line(2, base+1) + "\n" + line(3, base+2) + "\nX\n")
	c.follow(context.Background())
	if n := c.Report(2, "*").Total.AuthFail; n != 3 {
		args, _ := os.ReadFile(filepath.Join(dir, "args"))
		t.Fatalf("counted %d instead of 3\n%s", n, args)
	}
}
