package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"xzit.de/maddy-xzitgui/internal/auth"
	"xzit.de/maddy-xzitgui/internal/helper"
	"xzit.de/maddy-xzitgui/internal/stats"
)

// Server is the web service.
type Server struct {
	set    *Settings
	h      *helper.Client
	admins *auth.Store
	boxes  *auth.Boxes
	sess   *sessions
	limit  *limiter
	stats  *stats.Collector
	certs  *certSource
	sts    *sts
	rules  sync.Mutex // read-modify-write of the rules

	domMu    sync.RWMutex
	domains  map[string]bool
	accounts map[string]bool

	auditMu sync.Mutex
	dnsMu   sync.Mutex
	dnsLast map[string]dnsResult
}

// NewServer prepares the service.
func NewServer(set *Settings) *Server {
	c := set.Get()
	s := &Server{set: set, h: helper.NewClient(c.Socket), admins: auth.Open(c.DataDir), boxes: auth.OpenBoxes(c.DataDir), sess: newSessions(),
		limit: &limiter{m: map[string]*attempts{}}, domains: map[string]bool{}, accounts: map[string]bool{}, dnsLast: map[string]dnsResult{}}
	s.certs = &certSource{s: s}
	s.stats = &stats.Collector{Dir: filepath.Join(c.DataDir, "stats"), Journalctl: c.Journalctl, Unit: c.MaddyUnit,
		Local:    func(d string) bool { s.domMu.RLock(); defer s.domMu.RUnlock(); return s.domains[d] },
		Known:    func(a string) bool { s.domMu.RLock(); defer s.domMu.RUnlock(); return s.accounts[a] },
		KeepDays: func() int { return set.Get().HistoryDays }}
	s.loadDNS()
	s.sts = newSTS(s)
	return s
}

// refresh keeps the names of local domains and mailboxes at hand.
func (s *Server) refresh(ctx context.Context) error {
	var st helper.Status
	if err := s.h.Call(ctx, "status", nil, &st); err != nil {
		return err
	}
	var ac helper.Accounts
	err := s.h.Call(ctx, "accounts.list", nil, &ac)
	s.remember(st.Conf.Domains, ac.List)
	return err
}

func (s *Server) remember(domains []string, accts []helper.Account) {
	s.domMu.Lock()
	defer s.domMu.Unlock()
	if domains != nil {
		s.domains = map[string]bool{}
		for _, d := range domains {
			s.domains[d] = true
		}
	}
	if accts != nil {
		s.accounts = map[string]bool{}
		for _, a := range accts {
			s.accounts[a.Address] = true
		}
	}
}

// Run serves until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	c := s.set.Get()
	if _, ok := buildInfo(c.DataDir); !ok {
		if _, err := Build(c.WebDir, c.DataDir); err != nil {
			log.Printf("web: minify: %v", err)
		}
	}
	l, err := net.Listen("tcp", net.JoinHostPort(c.Listen, strconv.Itoa(c.Port)))
	if err != nil {
		return err
	}
	if c.TLS != "off" {
		l = newSniffListener(l, s.sts.tlsConfig(s.certs.get))
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return ctx }}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		// The statistics need the list of domains before they start.
		for ctx.Err() == nil {
			if err := s.refresh(ctx); err == nil {
				break
			} else {
				s.domMu.RLock()
				n := len(s.domains)
				s.domMu.RUnlock()
				if n > 0 {
					break
				}
				log.Printf("web: waiting for helper: %v", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
		}
		if ctx.Err() == nil {
			s.stats.Run(ctx)
		}
	}()
	go func() { defer wg.Done(); s.housekeeping(ctx) }()
	go func() { defer wg.Done(); s.sts.run(ctx) }()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	scheme := "https"
	if c.TLS == "off" {
		scheme = "http"
	}
	log.Printf("web: listening on %s://%s", scheme, l.Addr())
	err = srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		err = nil
	}
	wg.Wait()
	return err
}

func (s *Server) housekeeping(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c := s.set.Get()
		s.sess.sweep(time.Duration(c.IdleMinutes) * time.Minute)
		if n%10 == 0 {
			s.refresh(ctx)
		}
		s.autoBackup(ctx, c)
	}
}

// autoBackup starts the scheduled backup once per night after 02:30.
func (s *Server) autoBackup(ctx context.Context, c Config) {
	now := time.Now()
	if c.BackupAuto == "off" || now.Hour() != 2 || now.Minute() < 30 || c.BackupAuto == "weekly" && now.Weekday() != time.Sunday {
		return
	}
	mark := filepath.Join(c.DataDir, "last-backup")
	if b, _ := os.ReadFile(mark); string(b) == now.Format("2006-01-02") {
		return
	}
	if err := s.h.Call(ctx, "backup.create", helper.BackupReq{WithMail: c.BackupMail, Auto: true, Keep: c.BackupKeep}, nil); err != nil {
		log.Printf("web: automatic backup: %v", err)
		return
	}
	os.WriteFile(mark, []byte(now.Format("2006-01-02")), 0o600)
}

// --- request handling ---

type apiError struct {
	status int
	Code   string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

func (e *apiError) Error() string { return e.Code }

func errCode(status int, code string) error { return &apiError{status: status, Code: code} }

type reqCtx struct {
	s     *Server
	w     http.ResponseWriter
	r     *http.Request
	admin auth.Admin
	sess  session
	ip    string
}

func (c *reqCtx) ctx() context.Context { return c.r.Context() }

// bind decodes the JSON body.
func (c *reqCtx) bind(v any) error {
	d := json.NewDecoder(http.MaxBytesReader(c.w, c.r.Body, 1<<20))
	if err := d.Decode(v); err != nil {
		return errCode(400, "bad_request")
	}
	return nil
}

func sendJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func sendErr(w http.ResponseWriter, err error) {
	var a *apiError
	var h *helper.Error
	switch {
	case errors.As(err, &a):
	case errors.As(err, &h):
		a = &apiError{status: 422, Code: h.Code, Detail: h.Detail}
		if h.Code == "helper_down" {
			a.status = 502
		}
	case errors.Is(err, auth.ErrNotFound), errors.Is(err, auth.ErrExists), errors.Is(err, auth.ErrLastSuper), errors.Is(err, auth.ErrName),
		errors.Is(err, auth.ErrEmail), errors.Is(err, auth.ErrRole), errors.Is(err, auth.ErrShort):
		a = &apiError{status: 422, Code: err.Error()}
	case strings.HasPrefix(err.Error(), "bad_setting:"):
		a = &apiError{status: 422, Code: "bad_setting", Detail: strings.TrimPrefix(err.Error(), "bad_setting:")}
	default:
		log.Printf("web: %v", err)
		a = &apiError{status: 500, Code: "internal", Detail: err.Error()}
	}
	sendJSON(w, a.status, a)
}

type access int

const (
	open   access = iota // no session
	anyone               // every session, administrator or mailbox
	owner                // a mailbox, only for its own settings
	self                 // any administrator, even if a password change is due
	admin                // regular administrator
	super                // superadmin only
)

type handler func(*reqCtx) (any, error)

// mustDo names a step that blocks everything else.
func (s *Server) mustDo(a auth.Admin) string {
	if a.MustChange {
		return "password"
	}
	if s.set.Get().Require2FA && !a.HasSecond() {
		return "2fa"
	}
	return ""
}

func (s *Server) wrap(need access, f handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := &reqCtx{s: s, w: w, r: r, ip: s.clientIP(r)}
		if r.Method != "GET" {
			// Browsers always send Origin with such requests.
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					sendErr(w, errCode(403, "bad_origin"))
					return
				}
			}
		}
		if need != open {
			ck, err := r.Cookie(cookieName)
			if err != nil {
				sendErr(w, errCode(401, "login_required"))
				return
			}
			cfg := s.set.Get()
			se, ok := s.sess.get(ck.Value, time.Duration(cfg.IdleMinutes)*time.Minute, time.Duration(cfg.MaxHours)*time.Hour)
			if !ok {
				sendErr(w, errCode(401, "login_required"))
				return
			}
			var a auth.Admin
			if se.Box != "" {
				// A mailbox never gets past this point for anything else.
				if need != anyone && need != owner {
					sendErr(w, errCode(403, "forbidden"))
					return
				}
				if valid, err := s.boxValid(r.Context(), se); err != nil {
					sendErr(w, err)
					return
				} else if !valid {
					s.sess.drop(se.Admin, se.Key, "")
					sendErr(w, errCode(401, "login_required"))
					return
				}
			} else {
				if need == owner {
					sendErr(w, errCode(403, "forbidden"))
					return
				}
				var err error
				if a, err = s.admins.Get(se.Admin); err != nil || a.Disabled {
					s.sess.drop(se.Admin, "", "")
					sendErr(w, errCode(401, "login_required"))
					return
				}
			}
			if r.Method != "GET" && r.Header.Get("X-CSRF-Token") != se.CSRF {
				sendErr(w, errCode(403, "bad_csrf"))
				return
			}
			if need > self && s.mustDo(a) != "" {
				sendErr(w, errCode(403, "setup_required"))
				return
			}
			if need == super && a.Role != auth.RoleSuper {
				sendErr(w, errCode(403, "forbidden"))
				return
			}
			if r.Header.Get("X-Background") == "" {
				s.sess.touch(ck.Value)
			}
			c.admin, c.sess = a, se
		}
		res, err := f(c)
		if err != nil {
			sendErr(w, err)
			return
		}
		if res != nil {
			sendJSON(w, 200, res)
		}
	}
}

type okRes struct {
	OK bool `json:"ok"`
}

var done = okRes{true}

// Handler returns all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.index)
	mux.HandleFunc("GET /dist/{hash}/{name}", s.dist)
	mux.HandleFunc("GET /src/{path...}", s.src)
	mux.HandleFunc("GET /img/{path...}", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("path", "img/"+r.PathValue("path"))
		s.src(w, r)
	})
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/img/favicon.svg", http.StatusFound)
	})
	api := func(route string, need access, f handler) {
		m, p, _ := strings.Cut(route, " ")
		mux.HandleFunc(m+" /api/"+p, s.wrap(need, f))
	}
	s.routes(api)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { sendErr(w, errCode(404, "not_found")) })

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// For another web server that passes on requests for policies.
		if s.sts.serve(w, r) {
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		mux.ServeHTTP(w, r)
	})
}
