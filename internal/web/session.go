package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"xzit.de/maddy-xzitgui/internal/util"
)

const cookieName = "mxg_session"

type session struct {
	Key     string    `json:"key"` // public handle, not the token
	Admin   string    `json:"-"`   // ID of the administrator or "box:" and the address
	Box     string    `json:"-"`   // address, if a mailbox is signed in
	Print   string    `json:"-"`   // fingerprint of the mailbox password
	CSRF    string    `json:"-"`
	IP      string    `json:"ip"`
	Agent   string    `json:"agent"`
	Created time.Time `json:"created"`
	Seen    time.Time `json:"seen"`
}

// pendingLogin waits for the second factor.
type pendingLogin struct {
	admin   string
	ip      string
	expires time.Time
	tries   int
	code    string
	codeAt  time.Time
	codeN   int
	print   string // fingerprint of the mailbox password
}

type sessions struct {
	mu      sync.Mutex
	m       map[string]*session // by hash of the token
	pending map[string]*pendingLogin
	enroll  map[string]*enrolment // by admin ID
}

type enrolment struct {
	totp    string
	code    string
	email   string
	expires time.Time
	tries   int
}

func newSessions() *sessions {
	return &sessions{m: map[string]*session{}, pending: map[string]*pendingLogin{}, enroll: map[string]*enrolment{}}
}

func hashToken(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

// boxID is the owner of the sessions of a mailbox. IDs of administrators never
// contain a colon.
func boxID(addr string) string { return "box:" + addr }

func (s *sessions) create(se session, ip, agent string) (string, session) {
	token := util.RandomToken(32)
	if len(agent) > 200 {
		agent = agent[:200]
	}
	se.Key, se.CSRF, se.IP, se.Agent = util.RandomToken(8), util.RandomToken(20), ip, agent
	se.Created, se.Seen = time.Now(), time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[hashToken(token)] = &se
	return token, se
}

func (s *sessions) get(token string, idle, max time.Duration) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hashToken(token)
	se := s.m[k]
	if se == nil {
		return session{}, false
	}
	if time.Since(se.Seen) > idle || time.Since(se.Created) > max {
		delete(s.m, k)
		return session{}, false
	}
	return *se, true
}

// touch extends the idle time. Background polling does not call it.
func (s *sessions) touch(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if se := s.m[hashToken(token)]; se != nil {
		se.Seen = time.Now()
	}
}

// setPrint keeps a session alive after its owner changed the password.
func (s *sessions) setPrint(key, print string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, se := range s.m {
		if se.Key == key {
			se.Print = print
		}
	}
}

// drop removes sessions of an admin. key limits it to one session, except
// keeps one.
func (s *sessions) drop(admin, key, except string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, se := range s.m {
		if se.Admin == admin && (key == "" || se.Key == key) && se.Key != except {
			delete(s.m, k)
		}
	}
	if key == "" {
		for k, p := range s.pending {
			if p.admin == admin {
				delete(s.pending, k)
			}
		}
	}
}

func (s *sessions) list(admin string) []session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []session{}
	for _, se := range s.m {
		if se.Admin == admin {
			out = append(out, *se)
		}
	}
	return out
}

func (s *sessions) sweep(idle time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, se := range s.m {
		if now.Sub(se.Seen) > idle {
			delete(s.m, k)
		}
	}
	for k, p := range s.pending {
		if now.After(p.expires) {
			delete(s.pending, k)
		}
	}
	for k, e := range s.enroll {
		if now.After(e.expires) {
			delete(s.enroll, k)
		}
	}
}

// limiter slows down password guessing.
type limiter struct {
	mu sync.Mutex
	m  map[string]*attempts
}

type attempts struct {
	n     int
	first time.Time
	until time.Time
}

const (
	limitWindow = 15 * time.Minute
	limitIP     = 20 // failures per address
	limitUserIP = 5  // failures per account and address
	limitUser   = 50 // failures per account, all addresses
)

func (l *limiter) keys(ip, user string) map[string]int {
	k := map[string]int{"ip:" + ipBlock(ip): limitIP}
	if user != "" {
		k["ui:"+user+"|"+ipBlock(ip)] = limitUserIP
		k["us:"+user] = limitUser
	}
	return k
}

// ipBlock groups IPv6 clients by /64, since one user owns the whole range.
func ipBlock(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

func (l *limiter) blocked(ip, user string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	var wait time.Duration
	for k := range l.keys(ip, user) {
		if a := l.m[k]; a != nil {
			wait = max(wait, time.Until(a.until))
		}
	}
	return wait
}

func (l *limiter) fail(ip, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.m) > 10000 {
		for k, a := range l.m {
			if now.Sub(a.first) > limitWindow && now.After(a.until) {
				delete(l.m, k)
			}
		}
	}
	for k, limit := range l.keys(ip, user) {
		a := l.m[k]
		if a == nil || now.Sub(a.first) > limitWindow {
			a = &attempts{first: now}
			l.m[k] = a
		}
		if a.n++; a.n >= limit {
			a.until = now.Add(limitWindow)
		}
	}
}

func (l *limiter) ok(ip, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, "ui:"+user+"|"+ipBlock(ip))
}

// clientIP honours X-Forwarded-For only if the request came from a trusted
// proxy.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	trusted := s.set.Get().TrustedProxies
	isTrusted := func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return false
		}
		for _, t := range trusted {
			if p, err := netip.ParsePrefix(t); err == nil && p.Contains(a.Unmap()) {
				return true
			}
			if x, err := netip.ParseAddr(t); err == nil && x == a.Unmap() {
				return true
			}
		}
		return false
	}
	if !isTrusted(host) {
		return host
	}
	xff := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(xff) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(xff[i])
		a, err := netip.ParseAddr(ip)
		if err != nil {
			break
		}
		if !isTrusted(ip) || i == 0 {
			return a.Unmap().String()
		}
	}
	return host
}
