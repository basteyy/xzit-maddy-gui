package web

import (
	"crypto/subtle"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"xzit.de/maddy-xzitgui/internal/auth"
	"xzit.de/maddy-xzitgui/internal/util"
)

const (
	pendingTTL = 10 * time.Minute
	codeTTL    = 10 * time.Minute
	codeGap    = 60 * time.Second
	codeMax    = 4
	codeTries  = 5
)

// dummyHash keeps the answer time equal for unknown accounts. It is not
// computed at the start, because maddy starts this program for every mail.
var dummyHash = sync.OnceValue(func() string { return auth.HashPassword(util.RandomPassword(20)) })

func (s *Server) login(c *reqCtx) (any, error) {
	var q struct{ Name, Password, Lang string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.Name = strings.ToLower(strings.TrimSpace(q.Name))
	if strings.Contains(q.Name, "@") {
		q.Name = util.NormAddr(q.Name) // a mailbox with umlauts in its domain
	}
	if len(q.Name) > 100 || len(q.Password) > 256 {
		return nil, errCode(400, "bad_request")
	}
	if s.limit.blocked(c.ip, q.Name) > 0 {
		return nil, errCode(429, "too_many")
	}
	a, err := s.admins.Get(q.Name)
	hash := a.Password
	if err != nil || q.Name == "" || a.Name != q.Name {
		hash, err = dummyHash(), auth.ErrNotFound
	}
	if !auth.CheckPassword(hash, q.Password) || err != nil || a.Disabled {
		if res, ok, err := s.boxLogin(c, q.Name, q.Password); ok || err != nil {
			return res, err
		}
		s.limit.fail(c.ip, q.Name)
		log.Printf("web: failed login user=%q ip=%s", q.Name, c.ip)
		s.audit(q.Name, c.ip, "login.failed", "")
		return nil, errCode(401, "login_failed")
	}
	if !a.HasSecond() {
		return s.startSession(c, a, "")
	}
	tok := util.RandomToken(24)
	s.sess.mu.Lock()
	s.sess.pending[tok] = &pendingLogin{admin: a.ID, ip: c.ip, expires: time.Now().Add(pendingTTL)}
	s.sess.mu.Unlock()
	methods := []string{}
	if a.TOTP != "" {
		methods = append(methods, "totp")
	}
	if a.EmailCode {
		methods = append(methods, "email")
	}
	if len(a.Recovery) > 0 {
		methods = append(methods, "recovery")
	}
	return map[string]any{"step": "2fa", "token": tok, "methods": methods, "email": maskMail(a.Email)}, nil
}

func maskMail(m string) string {
	l, d, ok := util.SplitAddr(m)
	if !ok {
		return ""
	}
	return l[:1] + "•••@" + d
}

func (s *Server) startSession(c *reqCtx, a auth.Admin, method string) (any, error) {
	s.limit.ok(c.ip, a.Name)
	a, err := s.admins.Update(a.ID, func(a *auth.Admin) error { a.LastLogin, a.LastIP = time.Now().UTC(), c.ip; return nil })
	if err != nil {
		return nil, err
	}
	se := s.openSession(c, session{Admin: a.ID})
	s.audit(a.Name, c.ip, "login", method)
	c.admin, c.sess = a, se
	return s.meData(c), nil
}

// openSession creates a session and sends its cookie.
func (s *Server) openSession(c *reqCtx, se session) session {
	tok, se := s.sess.create(se, c.ip, c.r.UserAgent())
	cfg := s.set.Get()
	http.SetCookie(c.w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: cfg.TLS != "off" || c.r.Header.Get("X-Forwarded-Proto") == "https", MaxAge: cfg.MaxHours * 3600})
	return se
}

func (s *Server) logout(c *reqCtx) (any, error) {
	s.sess.drop(c.sess.Admin, c.sess.Key, "")
	http.SetCookie(c.w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return done, nil
}

// withPending runs f on a waiting login under the lock.
func (s *Server) withPending(tok, ip string, f func(*pendingLogin) error) (string, error) {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	p := s.sess.pending[tok]
	if p == nil || time.Now().After(p.expires) || p.ip != ip {
		return "", errCode(401, "login_expired")
	}
	return p.admin, f(p)
}

func (s *Server) loginSend(c *reqCtx) (any, error) {
	var q struct{ Token string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	code := auth.NewCode()
	id, err := s.withPending(q.Token, c.ip, func(p *pendingLogin) error {
		if p.codeN >= codeMax {
			return errCode(429, "code_limit")
		}
		if time.Since(p.codeAt) < codeGap {
			return errCode(429, "code_wait")
		}
		p.code, p.codeAt = code, time.Now()
		p.codeN++
		return nil
	})
	if err != nil {
		return nil, err
	}
	a, err := s.admins.Get(id)
	if err != nil || !a.EmailCode {
		return nil, errCode(400, "bad_request")
	}
	if err := s.sendCode(c.ctx(), a, a.Email, code); err != nil {
		log.Printf("web: login code for %s not sent: %v", a.Name, err)
		// Allow an immediate second attempt.
		s.withPending(q.Token, c.ip, func(p *pendingLogin) error { p.codeAt = time.Time{}; return nil })
		return nil, errCode(502, "mail_failed")
	}
	return done, nil
}

func (s *Server) loginVerify(c *reqCtx) (any, error) {
	var q struct{ Token, Method, Code string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.Code = strings.TrimSpace(q.Code)
	if q.Method != "recovery" {
		q.Code = strings.ReplaceAll(q.Code, " ", "")
	}
	mail := ""
	id, err := s.withPending(q.Token, c.ip, func(p *pendingLogin) error {
		if p.tries++; p.tries > codeTries {
			delete(s.sess.pending, q.Token)
			return errCode(401, "login_expired")
		}
		if time.Since(p.codeAt) < codeTTL {
			mail = p.code
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if addr, is := strings.CutPrefix(id, boxID("")); is {
		return s.boxVerify(c, addr, q.Token, q.Method, q.Code)
	}
	ok := false
	a, err := s.admins.Get(id)
	if err != nil || a.Disabled {
		return nil, errCode(401, "login_expired")
	}
	if s.limit.blocked(c.ip, a.Name) > 0 {
		return nil, errCode(429, "too_many")
	}
	switch q.Method {
	case "email":
		ok = a.EmailCode && mail != "" && subtle.ConstantTimeCompare([]byte(mail), []byte(q.Code)) == 1
	case "totp", "recovery":
		// Checked inside Update, so a code cannot be used twice in parallel.
		_, err := s.admins.Update(id, func(a *auth.Admin) error {
			if q.Method == "recovery" {
				ok = a.UseRecovery(q.Code)
			} else if a.TOTP != "" {
				var step int64
				if step, ok = auth.CheckTOTP(a.TOTP, q.Code, a.TOTPLast, time.Now()); ok {
					a.TOTPLast = step
				}
			}
			if !ok {
				return errCode(401, "code_wrong")
			}
			return nil
		})
		if err != nil && ok {
			return nil, err
		}
	}
	if !ok {
		s.limit.fail(c.ip, a.Name)
		s.audit(a.Name, c.ip, "login.code_failed", q.Method)
		return nil, errCode(401, "code_wrong")
	}
	s.sess.mu.Lock()
	delete(s.sess.pending, q.Token)
	s.sess.mu.Unlock()
	return s.startSession(c, a, q.Method)
}

// --- own account ---

func (s *Server) meData(c *reqCtx) map[string]any {
	a, cfg := c.admin, s.set.Get()
	return map[string]any{
		"id": a.ID, "name": a.Name, "email": a.Email, "role": a.Role, "lang": a.Lang, "theme": a.Theme,
		"totp": a.TOTP != "", "email_code": a.EmailCode, "recovery": len(a.Recovery), "must": s.mustDo(a),
		"csrf": c.sess.CSRF, "mail_ready": cfg.SMTP.Host != "", "version": util.Version, "build": util.Build, "require_2fa": cfg.Require2FA,
	}
}

func (s *Server) me(c *reqCtx) (any, error) {
	if c.sess.Box != "" {
		return boxMe(c.sess), nil
	}
	return s.meData(c), nil
}

// confirm asks for the current password before sensitive changes.
func (s *Server) confirm(c *reqCtx, pw string) error {
	if s.limit.blocked(c.ip, c.admin.Name) > 0 {
		return errCode(429, "too_many")
	}
	if !auth.CheckPassword(c.admin.Password, pw) {
		s.limit.fail(c.ip, c.admin.Name)
		return errCode(422, "password_wrong")
	}
	return nil
}

func (s *Server) meUpdate(c *reqCtx) (any, error) {
	var q struct{ Lang, Theme *string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	a, err := s.admins.Update(c.admin.ID, func(a *auth.Admin) error {
		if q.Lang != nil && slices.Contains([]string{"", "de", "en"}, *q.Lang) {
			a.Lang = *q.Lang
		}
		if q.Theme != nil && slices.Contains([]string{"", "light", "dark"}, *q.Theme) {
			a.Theme = *q.Theme
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.admin = a
	return s.meData(c), nil
}

func (s *Server) mePassword(c *reqCtx) (any, error) {
	var q struct{ Current, New string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.confirm(c, q.Current); err != nil {
		return nil, err
	}
	if q.Current == q.New {
		return nil, errCode(422, "password_same")
	}
	if err := auth.CheckNewPassword(q.New); err != nil {
		return nil, err
	}
	h := auth.HashPassword(q.New)
	a, err := s.admins.Update(c.admin.ID, func(a *auth.Admin) error { a.Password, a.MustChange = h, false; return nil })
	if err != nil {
		return nil, err
	}
	s.sess.drop(a.ID, "", c.sess.Key)
	s.audit(a.Name, c.ip, "me.password", "")
	c.admin = a
	return s.meData(c), nil
}

func (s *Server) enrolment(id string, f func(*enrolment) error) error {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	e := s.sess.enroll[id]
	if e == nil || time.Now().After(e.expires) {
		return errCode(422, "enroll_expired")
	}
	if e.tries++; e.tries > 10 {
		delete(s.sess.enroll, id)
		return errCode(422, "enroll_expired")
	}
	return f(e)
}

func (s *Server) totpStart(c *reqCtx) (any, error) {
	var q struct{ Password string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.confirm(c, q.Password); err != nil {
		return nil, err
	}
	host, _, _ := strings.Cut(c.r.Host, ":")
	return s.enrolTOTP(c.admin.ID, c.admin.Name+"@"+host)
}

// enrolTOTP shows a new key. It counts only after confirmTOTP.
func (s *Server) enrolTOTP(id, label string) (any, error) {
	secret := auth.NewTOTPSecret()
	s.sess.mu.Lock()
	s.sess.enroll[id] = &enrolment{totp: secret, expires: time.Now().Add(15 * time.Minute)}
	s.sess.mu.Unlock()
	svg, err := auth.QRSVG(auth.TOTPURI("maddy xzitgui", label, secret))
	if err != nil {
		return nil, err
	}
	return map[string]string{"secret": secret, "svg": svg}, nil
}

func (s *Server) confirmTOTP(c *reqCtx, id string) (secret string, step int64, err error) {
	var q struct{ Code string }
	if err = c.bind(&q); err != nil {
		return
	}
	err = s.enrolment(id, func(e *enrolment) error {
		ok := false
		if e.totp != "" {
			step, ok = auth.CheckTOTP(e.totp, strings.ReplaceAll(q.Code, " ", ""), 0, time.Now())
		}
		if !ok {
			return errCode(422, "code_wrong")
		}
		secret = e.totp
		delete(s.sess.enroll, id)
		return nil
	})
	return
}

func (s *Server) totpConfirm(c *reqCtx) (any, error) {
	secret, step, err := s.confirmTOTP(c, c.admin.ID)
	if err != nil {
		return nil, err
	}
	return s.enable2FA(c, "totp", func(a *auth.Admin) { a.TOTP, a.TOTPLast = secret, step })
}

// enable2FA activates a factor and hands out recovery codes the first time.
func (s *Server) enable2FA(c *reqCtx, what string, f func(*auth.Admin)) (any, error) {
	var codes []string
	a, err := s.admins.Update(c.admin.ID, func(a *auth.Admin) error {
		f(a)
		if len(a.Recovery) == 0 {
			codes, a.Recovery = auth.NewRecoveryCodes()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.audit(a.Name, c.ip, "me.2fa_on", what)
	s.sess.drop(a.ID, "", c.sess.Key)
	c.admin = a
	return map[string]any{"me": s.meData(c), "codes": codes}, nil
}

func (s *Server) emailStart(c *reqCtx) (any, error) {
	var q struct{ Password, Email string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if s.set.Get().SMTP.Host == "" {
		return nil, errCode(422, "mail_not_ready")
	}
	if err := s.confirm(c, q.Password); err != nil {
		return nil, err
	}
	q.Email = util.NormAddr(q.Email)
	if !util.ValidTarget(q.Email) {
		return nil, errCode(422, "bad_address")
	}
	code := auth.NewCode()
	s.sess.mu.Lock()
	s.sess.enroll[c.admin.ID] = &enrolment{code: code, email: q.Email, expires: time.Now().Add(15 * time.Minute)}
	s.sess.mu.Unlock()
	if err := s.sendCode(c.ctx(), c.admin, q.Email, code); err != nil {
		return nil, &apiError{status: 502, Code: "mail_failed", Detail: err.Error()}
	}
	return done, nil
}

func (s *Server) emailConfirm(c *reqCtx) (any, error) {
	var q struct{ Code string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	var mail string
	err := s.enrolment(c.admin.ID, func(e *enrolment) error {
		if e.code == "" || subtle.ConstantTimeCompare([]byte(e.code), []byte(strings.ReplaceAll(q.Code, " ", ""))) != 1 {
			return errCode(422, "code_wrong")
		}
		mail = e.email
		delete(s.sess.enroll, c.admin.ID)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.enable2FA(c, "email", func(a *auth.Admin) { a.EmailCode, a.Email = true, mail })
}

func (s *Server) meDisable2FA(c *reqCtx) (any, error) {
	var q struct{ Password, Method string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.confirm(c, q.Password); err != nil {
		return nil, err
	}
	a, err := s.admins.Update(c.admin.ID, func(a *auth.Admin) error {
		switch q.Method {
		case "totp":
			a.TOTP, a.TOTPLast = "", 0
		case "email":
			a.EmailCode = false
		default:
			return errCode(400, "bad_request")
		}
		if !a.HasSecond() {
			a.Recovery = nil
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.audit(a.Name, c.ip, "me.2fa_off", q.Method)
	c.admin = a
	return s.meData(c), nil
}

func (s *Server) meRecovery(c *reqCtx) (any, error) {
	var q struct{ Password string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.confirm(c, q.Password); err != nil {
		return nil, err
	}
	if !c.admin.HasSecond() {
		return nil, errCode(422, "no_2fa")
	}
	return s.enable2FA(c, "recovery", func(a *auth.Admin) { a.Recovery = nil })
}

func (s *Server) meSessions(c *reqCtx) (any, error) {
	l := s.sess.list(c.sess.Admin)
	slices.SortFunc(l, func(a, b session) int { return b.Seen.Compare(a.Seen) })
	return map[string]any{"sessions": l, "current": c.sess.Key}, nil
}

func (s *Server) meSessionDrop(c *reqCtx) (any, error) {
	var q struct{ Key string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	s.sess.drop(c.sess.Admin, q.Key, c.sess.Key)
	return done, nil
}
