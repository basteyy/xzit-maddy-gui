// Package stats reads maddy's messages from the systemd journal and turns them
// into counters and a short mail history.
package stats

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"xzit.de/maddy-xzitgui/internal/util"
)

// Counter holds the numbers of one day and one scope.
type Counter struct {
	Recv      int64 `json:"recv,omitempty"`      // accepted for a local mailbox
	Sent      int64 `json:"sent,omitempty"`      // submitted by a local user
	Delivered int64 `json:"delivered,omitempty"` // handed over to a foreign server
	Bounced   int64 `json:"bounced,omitempty"`   // finally undeliverable
	Deferred  int64 `json:"deferred,omitempty"`  // failed attempts that are repeated
	Rejected  int64 `json:"rejected,omitempty"`  // refused incoming mail
	Spam      int64 `json:"spam,omitempty"`      // quarantined
	AuthFail  int64 `json:"auth_fail,omitempty"` // failed logins
}

func (c *Counter) add(o *Counter) {
	c.Recv += o.Recv
	c.Sent += o.Sent
	c.Delivered += o.Delivered
	c.Bounced += o.Bounced
	c.Deferred += o.Deferred
	c.Rejected += o.Rejected
	c.Spam += o.Spam
	c.AuthFail += o.AuthFail
}

// month is the content of one counter file. Scopes are "*", a domain or an
// address. The journal cursor is saved together with the numbers, so nothing
// is counted twice after a restart.
type month struct {
	Cursor string                         `json:"cursor"`
	Last   int64                          `json:"last"` // microseconds, used if the cursor is lost
	Days   map[string]map[string]*Counter `json:"days"`
}

// Event is one line of the mail history.
type Event struct {
	Time   time.Time `json:"t"`
	ID     string    `json:"id,omitempty"`
	Kind   string    `json:"k"` // in, out, delivered, bounced, deferred, rejected, spam
	From   string    `json:"from,omitempty"`
	To     []string  `json:"to,omitempty"`
	IP     string    `json:"ip,omitempty"`
	Reason string    `json:"why,omitempty"`
	User   string    `json:"user,omitempty"` // signed-in mailbox, outgoing mail only
}

type pending struct {
	at    time.Time
	from  string
	user  string
	ip    string
	subm  bool
	spam  bool
	rcpts []string
}

// Collector follows the journal.
type Collector struct {
	Dir        string
	Journalctl string
	Unit       string
	// Local tells whether a domain is hosted here.
	Local func(domain string) bool
	// Known tells whether an address exists. Failed logins and refused mail
	// for invented addresses must not fill the counter file. nil: all.
	Known func(addr string) bool
	// KeepDays is the lifetime of the history; 0 switches it off.
	KeepDays func() int

	mu     sync.Mutex
	key    string // month in memory, "2006-01"
	cur    month
	dirty  bool
	open   map[string]*pending
	tries  map[string]authTry // failed logins by connection and user name
	skip   int64
	hist   []Event // not yet written
	online bool
	lastEv time.Time
}

type authTry struct {
	mod string
	at  time.Time
}

const dayFmt = "2006-01-02"

func (c *Collector) file(key string) string { return filepath.Join(c.Dir, "stats-"+key+".json") }

func (c *Collector) switchTo(t time.Time) {
	key := t.Format("2006-01")
	if key == c.key {
		return
	}
	cursor, last := c.cur.Cursor, c.cur.Last
	if c.key != "" {
		c.flushLocked()
	}
	c.key, c.cur = key, month{}
	if err := util.LoadJSON(c.file(key), &c.cur); err != nil {
		log.Printf("stats: %v", err)
	}
	if c.cur.Days == nil {
		c.cur.Days = map[string]map[string]*Counter{}
	}
	if cursor != "" {
		c.cur.Cursor = cursor
	}
	c.cur.Last = max(c.cur.Last, last)
}

// Run follows the journal until ctx ends and restarts journalctl if needed.
func (c *Collector) Run(ctx context.Context) {
	os.MkdirAll(c.Dir, 0o700)
	c.mu.Lock()
	c.open = map[string]*pending{}
	// Continue where the newest file ended.
	if files, _ := filepath.Glob(filepath.Join(c.Dir, "stats-????-??.json")); len(files) > 0 {
		slices.Sort(files)
		k := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(files[len(files)-1]), "stats-"), ".json")
		if t, err := time.Parse("2006-01", k); err == nil {
			c.switchTo(t)
		}
	}
	if c.key == "" {
		c.switchTo(time.Now())
	}
	c.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		n := 0
		for {
			select {
			case <-ctx.Done():
				c.Flush()
				return
			case <-t.C:
				c.Flush()
				if n%240 == 0 {
					c.expire()
				}
				n++
			}
		}
	}()
	for ctx.Err() == nil {
		start := time.Now()
		err := c.follow(ctx)
		if ctx.Err() != nil {
			break
		}
		log.Printf("stats: journalctl ended: %v", err)
		wait := 5 * time.Second
		if time.Since(start) < 10*time.Second {
			wait = 30 * time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	<-done
}

func (c *Collector) follow(ctx context.Context) error {
	c.mu.Lock()
	cursor, last := c.cur.Cursor, c.cur.Last
	c.skip = 0
	if cursor == "" {
		c.skip = last // do not count known messages again
	}
	c.mu.Unlock()
	args := []string{"-u", c.Unit, "-o", "json", "--output-fields=MESSAGE", "--no-pager", "-f"}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor, "-n", "all")
	} else if last > 0 {
		args = append(args, "--since=@"+strconv.FormatInt(last/1_000_000, 10), "-n", "all")
	} else {
		args = append(args, "--since=-30 days", "-n", "all")
	}
	cmd := exec.CommandContext(ctx, c.Journalctl, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	c.setOnline(true)
	defer c.setOnline(false)
	rd := bufio.NewReaderSize(out, 256<<10)
	for {
		line, err := rd.ReadBytes('\n')
		if len(line) > 1 {
			c.journalLine(line)
		}
		if err != nil {
			werr := cmd.Wait()
			if s := strings.TrimSpace(stderr.String()); s != "" {
				// An expired cursor must not stop the statistics forever.
				if strings.Contains(s, "cursor") {
					c.mu.Lock()
					c.cur.Cursor = ""
					c.mu.Unlock()
				}
				return errors.New(s)
			}
			if err != io.EOF {
				return err
			}
			return werr
		}
	}
}

func (c *Collector) setOnline(v bool) { c.mu.Lock(); c.online = v; c.mu.Unlock() }

// Message decodes the MESSAGE field, which journalctl writes as an array of
// numbers if it contains unprintable characters such as the tab maddy uses.
func Message(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var nums []int
	if json.Unmarshal(raw, &nums) == nil {
		b := make([]byte, len(nums))
		for i, n := range nums {
			b[i] = byte(n)
		}
		return string(b)
	}
	return ""
}

func (c *Collector) journalLine(line []byte) {
	var e struct {
		Cursor  string          `json:"__CURSOR"`
		Stamp   string          `json:"__REALTIME_TIMESTAMP"`
		Message json.RawMessage `json:"MESSAGE"`
	}
	if json.Unmarshal(line, &e) != nil {
		return
	}
	us, err := strconv.ParseInt(e.Stamp, 10, 64)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if us <= c.skip {
		return
	}
	t := time.UnixMicro(us)
	c.switchTo(t)
	c.handle(t, Message(e.Message))
	c.cur.Cursor, c.cur.Last = e.Cursor, us
	c.dirty = true
}

// logFields are the JSON fields maddy appends to its messages.
type logFields struct {
	MsgID    string `json:"msg_id"`
	Sender   string `json:"sender"`
	Username string `json:"username"`
	SrcIP    string `json:"src_ip"`
	Rcpt     string `json:"rcpt"`
	Reason   string `json:"reason"`
	SMTPMsg  string `json:"smtp_msg"`
	SMTPCode int    `json:"smtp_code"`
}

// Split separates "module: text\t{json}".
func Split(msg string) (module, text, fields string) {
	text, fields, _ = strings.Cut(msg, "\t")
	if i := strings.Index(text, ": "); i > 0 && !strings.ContainsAny(text[:i], " ") {
		module, text = text[:i], text[i+2:]
	}
	return
}

func hostOnly(s string) string {
	if i := strings.LastIndexByte(s, ':'); i > 0 {
		s = s[:i]
	}
	return strings.Trim(s, "[]")
}

func (c *Collector) count(t time.Time, addr string, f func(*Counter)) {
	day := c.cur.Days[t.Format(dayFmt)]
	if day == nil {
		day = map[string]*Counter{}
		c.cur.Days[t.Format(dayFmt)] = day
	}
	scopes := []string{"*"}
	if _, d, ok := util.SplitAddr(addr); ok && c.Local(d) {
		scopes = append(scopes, d)
		if c.Known == nil || c.Known(addr) {
			scopes = append(scopes, addr)
		}
	}
	for _, s := range scopes {
		if day[s] == nil {
			day[s] = &Counter{}
		}
		f(day[s])
	}
}

func (c *Collector) event(e Event) {
	c.lastEv = e.Time
	if keep := c.KeepDays(); keep > 0 && time.Since(e.Time) < time.Duration(keep)*24*time.Hour {
		c.hist = append(c.hist, e)
	}
}

func (c *Collector) local(addr string) bool {
	_, d, ok := util.SplitAddr(addr)
	return ok && c.Local(d)
}

// handle interprets one log message. The caller holds the lock.
func (c *Collector) handle(t time.Time, msg string) {
	mod, text, raw := Split(msg)
	if raw == "" {
		return
	}
	var f logFields
	if json.Unmarshal([]byte(raw), &f) != nil {
		return
	}
	why := f.SMTPMsg
	if why == "" {
		why = f.Reason
	}
	if f.SMTPCode != 0 {
		why = strconv.Itoa(f.SMTPCode) + " " + why
	}
	f.Rcpt = util.NormAddr(f.Rcpt)
	p := c.open[f.MsgID]

	switch text {
	case "incoming message":
		if len(c.open) > 5000 {
			for id, o := range c.open {
				if t.Sub(o.at) > time.Hour {
					delete(c.open, id)
				}
			}
		}
		c.open[f.MsgID] = &pending{at: t, from: util.NormAddr(f.Sender), user: util.NormAddr(f.Username),
			ip: hostOnly(f.SrcIP), subm: strings.HasPrefix(mod, "submission") || f.Username != ""}
	case "RCPT ok":
		if p != nil {
			p.rcpts = append(p.rcpts, f.Rcpt)
		}
	case "accepted":
		if p == nil {
			return
		}
		delete(c.open, f.MsgID)
		kind := "in"
		if p.subm {
			kind = "out"
			who := p.user
			if who == "" {
				who = p.from
			}
			c.count(t, who, func(x *Counter) { x.Sent++ })
		}
		total := false
		for _, r := range p.rcpts {
			if !c.local(r) {
				continue
			}
			// "*" counts messages, the narrower scopes count recipients.
			first := !total
			total = true
			c.count(t, r, func(x *Counter) { x.Recv++ })
			if !first {
				c.cur.Days[t.Format(dayFmt)]["*"].Recv--
			}
		}
		c.event(Event{Time: t, ID: f.MsgID, Kind: kind, From: p.from, To: p.rcpts, IP: p.ip, User: p.user})
	case "aborted":
		delete(c.open, f.MsgID)
	case "RCPT error", "MAIL FROM error", "MAIL FROM error (deferred)", "DATA error":
		if p == nil {
			p = &pending{}
		}
		to := []string{}
		if f.Rcpt != "" {
			to = append(to, f.Rcpt)
		} else {
			to = append(to, p.rcpts...)
		}
		if !p.subm && !strings.HasPrefix(mod, "submission") && !interrupted(why) {
			target := ""
			if len(to) > 0 {
				target = to[0]
			}
			c.count(t, target, func(x *Counter) { x.Rejected++ })
		}
		from := p.from
		if from == "" {
			from = util.NormAddr(f.Sender)
		}
		c.event(Event{Time: t, ID: f.MsgID, Kind: "rejected", From: from, To: to, IP: p.ip, Reason: why, User: p.user})
	case "quarantined":
		if p != nil {
			if p.spam {
				return // a second check found the same
			}
			p.spam = true
		}
		c.count(t, "", func(x *Counter) { x.Spam++ })
		c.event(Event{Time: t, ID: f.MsgID, Kind: "spam", Reason: why})
	case "delivered":
		if strings.Contains(mod, "queue") {
			c.count(t, "", func(x *Counter) { x.Delivered++ })
			c.event(Event{Time: t, ID: f.MsgID, Kind: "delivered", To: []string{f.Rcpt}})
		}
	case "not delivered, permanent error":
		c.count(t, "", func(x *Counter) { x.Bounced++ })
		c.event(Event{Time: t, ID: f.MsgID, Kind: "bounced", To: []string{f.Rcpt}})
	case "delivery attempt failed":
		c.count(t, "", func(x *Counter) { x.Deferred++ })
		c.event(Event{Time: t, ID: f.MsgID, Kind: "deferred", To: []string{f.Rcpt}, Reason: why})
	case "authentication failed":
		if !c.fallback(t, mod, f.SrcIP+" "+f.Username) {
			c.count(t, util.NormAddr(f.Username), func(x *Counter) { x.AuthFail++ })
		}
	}
}

// interrupted reports whether a mail was not refused, but the connection broke
// or fell silent while the other server was sending the content.
func interrupted(why string) bool {
	return strings.Contains(why, "I/O error while ") && (strings.Contains(why, ": read tcp ") || strings.HasSuffix(why, "EOF"))
}

// fallback reports whether a failed login repeats the previous one with another
// method. Many mail programs send AUTHENTICATE and, if that fails, LOGIN on the
// same connection. maddy logs both ("imap/sasl", "imap"), it counts as one.
func (c *Collector) fallback(t time.Time, mod, key string) bool {
	last, ok := c.tries[key]
	if ok && last.mod != mod && t.Sub(last.at) < 10*time.Second {
		delete(c.tries, key)
		return true
	}
	if c.tries == nil || len(c.tries) > 1000 {
		c.tries = map[string]authTry{}
	}
	c.tries[key] = authTry{mod, t}
	return false
}

// Flush writes counters and history.
func (c *Collector) Flush() { c.mu.Lock(); defer c.mu.Unlock(); c.flushLocked() }

func (c *Collector) flushLocked() {
	if len(c.hist) > 0 {
		byDay := map[string][]byte{}
		for _, e := range c.hist {
			b, _ := json.Marshal(e)
			d := e.Time.Format(dayFmt)
			byDay[d] = append(append(byDay[d], b...), '\n')
		}
		for d, b := range byDay {
			f, err := os.OpenFile(filepath.Join(c.Dir, "history-"+d+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err == nil {
				_, err = f.Write(b)
				err = errors.Join(err, f.Close())
			}
			if err != nil {
				log.Printf("stats: %v", err)
			}
		}
		c.hist = nil
	}
	if c.dirty {
		if err := util.SaveJSON(c.file(c.key), c.cur, 0o600); err != nil {
			log.Printf("stats: %v", err)
			return
		}
		c.dirty = false
	}
}

func (c *Collector) expire() {
	keep := c.KeepDays()
	limit := time.Now().AddDate(0, 0, -keep).Format(dayFmt)
	files, _ := filepath.Glob(filepath.Join(c.Dir, "history-*.jsonl"))
	for _, f := range files {
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "history-"), ".jsonl")
		if d < limit || keep == 0 {
			os.Remove(f)
		}
	}
}

// Day is one point of a time series.
type Day struct {
	Date string `json:"date"`
	Counter
}

// Report is the data of the statistics page.
type Report struct {
	Days    []Day          `json:"days"`
	Total   Counter        `json:"total"`
	Domains map[string]Day `json:"domains"`
	Boxes   map[string]Day `json:"mailboxes"`
	Online  bool           `json:"online"`
}

// Report sums up the last n days for a scope ("*", domain or address).
func (c *Collector) Report(n int, scope string) Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := Report{Domains: map[string]Day{}, Boxes: map[string]Day{}, Online: c.online}
	cache := map[string]*month{c.key: &c.cur}
	now := time.Now()
	for i := n - 1; i >= 0; i-- {
		d := now.AddDate(0, 0, -i)
		k := d.Format("2006-01")
		if cache[k] == nil {
			m := &month{}
			if err := util.LoadJSON(c.file(k), m); err != nil {
				log.Printf("stats: %v", err)
			}
			cache[k] = m
		}
		day := Day{Date: d.Format(dayFmt)}
		for s, x := range cache[k].Days[day.Date] {
			if s == scope {
				day.Counter = *x
				r.Total.add(x)
			}
			if s == "*" {
				continue
			}
			m := r.Domains
			if strings.Contains(s, "@") {
				m = r.Boxes
			}
			sum := m[s]
			sum.add(x)
			m[s] = sum
		}
		r.Days = append(r.Days, day)
	}
	return r
}

// Mail is a message of the history with its latest state.
type Mail struct {
	Event
	State string `json:"state"`
	// Each lists the recipients of outgoing mail if their states differ, and
	// the foreign targets incoming mail was forwarded to.
	Each []Rcpt `json:"each,omitempty"`
}

// Rcpt is the state of one recipient.
type Rcpt struct {
	To     string `json:"to"`
	State  string `json:"state"`
	Reason string `json:"why,omitempty"`
}

// later collects what happened to a mail after it was accepted.
type later struct {
	spam  bool
	why   string // reason for spam
	rcpts map[string]Rcpt
}

func (l *later) add(e Event) {
	if e.Kind == "spam" {
		l.spam, l.why = true, e.Reason
		return
	}
	for _, to := range e.To {
		// Newest first: the first state counts. maddy names the reason of a
		// final failure in the message before it.
		old, ok := l.rcpts[to]
		if !ok {
			l.rcpts[to] = Rcpt{to, e.Kind, e.Reason}
		} else if old.State == "bounced" && old.Reason == "" && e.Reason != "" {
			old.Reason = e.Reason
			l.rcpts[to] = old
		}
	}
}

// walk calls f for every message, newest first, until it returns false.
func (c *Collector) walk(f func(Event, *later) bool) {
	c.Flush()
	files, _ := filepath.Glob(filepath.Join(c.Dir, "history-*.jsonl"))
	slices.Sort(files)
	slices.Reverse(files)
	after := map[string]*later{}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		// The states of a whole day come first, because maddy reports spam
		// before it reports the mail itself.
		mails := []Event{}
		ls := strings.Split(string(b), "\n")
		for i := len(ls) - 1; i >= 0; i-- {
			var e Event
			if ls[i] == "" || json.Unmarshal([]byte(ls[i]), &e) != nil {
				continue
			}
			switch e.Kind {
			case "delivered", "bounced", "deferred", "spam":
				if after[e.ID] == nil {
					after[e.ID] = &later{rcpts: map[string]Rcpt{}}
				}
				after[e.ID].add(e)
				continue
			case "rejected":
				if interrupted(e.Reason) {
					e.Kind = "aborted"
				}
			}
			mails = append(mails, e)
		}
		for _, e := range mails {
			l := after[e.ID]
			if l == nil || e.ID == "" || e.Kind == "rejected" || e.Kind == "aborted" {
				l = &later{}
			}
			if !f(e, l) {
				return
			}
		}
	}
}

// states from bad to good; the worst one stands for the whole mail.
var states = []string{"bounced", "deferred", "sent", "received", "delivered"}

// settle fills in the state. to are the addresses the mail went to, base is
// the state of those nothing more is known about.
func (m *Mail) settle(l *later, to []string, base string) {
	if l.spam {
		m.State, m.Reason = "spam", l.why
		return
	}
	m.State = base
	each, best := []Rcpt{}, len(states)
	for _, a := range to {
		x, ok := l.rcpts[a]
		if !ok {
			x = Rcpt{To: a, State: base}
		}
		if x.State == "delivered" {
			x.Reason = "" // of an attempt before
		}
		each = append(each, x)
		if i := slices.Index(states, x.State); i >= 0 && i < best {
			best, m.State, m.Reason = i, x.State, x.Reason
		}
	}
	if slices.ContainsFunc(each, func(x Rcpt) bool { return x.State != m.State }) {
		m.Each = each
	}
}

// History returns the newest messages that match the filter.
func (c *Collector) History(q, kind string, limit int) []Mail {
	q = strings.ToLower(strings.TrimSpace(q))
	out := []Mail{}
	c.walk(func(e Event, l *later) bool {
		m := Mail{Event: e, State: e.Kind}
		switch e.Kind {
		case "in":
			m.settle(l, nil, "received")
			for _, x := range l.rcpts {
				if x.State == "delivered" {
					x.Reason = ""
				}
				m.Each = append(m.Each, x)
			}
			slices.SortFunc(m.Each, func(a, b Rcpt) int { return strings.Compare(a.To, b.To) })
		case "out":
			m.settle(l, e.To, "sent")
		}
		if kind != "" && kind != m.Kind && kind != m.State && !slices.ContainsFunc(m.Each, func(x Rcpt) bool { return x.State == kind }) {
			return true
		}
		if q == "" || strings.Contains(m.From+" "+strings.Join(m.To, " ")+" "+m.ID+" "+m.IP, q) {
			out = append(out, m)
		}
		return len(out) < limit
	})
	return out
}

// OwnMail is a message as its sender or recipient may see it: without other
// recipients of incoming mail, IP addresses and internal errors.
type OwnMail struct {
	Time   time.Time `json:"t"`
	Out    bool      `json:"out"`
	From   string    `json:"from"`
	To     []string  `json:"to"`
	State  string    `json:"state"`
	Reason string    `json:"why,omitempty"`
	Each   []Rcpt    `json:"each,omitempty"`
	Failed []Rcpt    `json:"failed,omitempty"` // own forwarding that did not work
}

// Own returns the newest messages of one mailbox since from. mine tells
// whether a mail to addr at that time belongs to it, forward are the targets of
// its own forwarding.
func (c *Collector) Own(box string, mine func(addr string, at time.Time) bool, forward []string, from time.Time, limit int) []OwnMail {
	out := []OwnMail{}
	c.walk(func(e Event, l *later) bool {
		if e.Time.Before(from) {
			return false
		}
		o := OwnMail{Time: e.Time, From: e.From, State: e.Kind, Reason: e.Reason}
		if e.User == box || (e.User == "" && e.Kind == "out" && e.From == box) {
			o.Out, o.To = true, e.To
			if e.Kind == "out" {
				m := Mail{}
				m.settle(l, e.To, "sent")
				o.State, o.Reason, o.Each = m.State, m.Reason, m.Each
			}
		} else if e.User == "" && e.Kind != "out" {
			for _, a := range e.To {
				if mine(a, e.Time) {
					o.To = append(o.To, a)
				}
			}
			if len(o.To) == 0 {
				return true
			}
			if e.Kind == "in" {
				o.State = "received"
				if l.spam {
					o.State, o.Reason = "spam", l.why
				}
				for _, a := range forward {
					if x, ok := l.rcpts[a]; ok && x.State != "delivered" {
						o.Failed = append(o.Failed, Rcpt{a, x.State, public(x.Reason)})
					}
				}
			}
		} else {
			return true
		}
		o.Reason = public(o.Reason)
		for i := range o.Each {
			o.Each[i].Reason = public(o.Each[i].Reason)
		}
		out = append(out, o)
		return len(out) < limit
	})
	return out
}

// public keeps SMTP answers, which the other side saw as well, and drops
// internal errors.
func public(why string) string {
	if len(why) > 4 && why[3] == ' ' && strings.Trim(why[:3], "0123456789") == "" {
		return why
	}
	return ""
}

// Online reports whether the journal can be read.
func (c *Collector) Online() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.online }
