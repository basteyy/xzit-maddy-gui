package web

import (
	"context"
	"errors"
	"log"
	"slices"
	"strings"
	"time"

	"xzit.de/maddy-xzitgui/internal/auth"
	"xzit.de/maddy-xzitgui/internal/helper"
	"xzit.de/maddy-xzitgui/internal/maddyconf"
	"xzit.de/maddy-xzitgui/internal/util"
)

// The own area of a mailbox. Its owner signs in with the address and the
// password of the mailbox and only ever acts on this one address, which always
// comes from the session and never from the request.

// boxLogin tries the sign-in of a mailbox after no administrator matched.
func (s *Server) boxLogin(c *reqCtx, name, pw string) (any, bool, error) {
	addr := util.NormAddr(name)
	if !s.set.Get().MailboxLogin || !strings.Contains(addr, "@") || pw == "" {
		return nil, false, nil
	}
	var p helper.AccountPrint
	if err := s.h.Call(c.ctx(), "account.verify", helper.AccountReq{Address: addr, Password: pw}, &p); err != nil {
		log.Printf("web: sign-in of mailbox %q: %v", addr, err)
		return nil, false, nil
	}
	if !p.OK || p.Print == "" {
		return nil, false, nil
	}
	b, err := s.boxes.Get(addr)
	if err != nil {
		return nil, false, err
	}
	if b.TOTP == "" {
		s.limit.ok(c.ip, name)
		return s.boxStart(c, addr, p.Print, ""), true, nil
	}
	tok := util.RandomToken(24)
	s.sess.mu.Lock()
	s.sess.pending[tok] = &pendingLogin{admin: boxID(addr), print: p.Print, ip: c.ip, expires: time.Now().Add(pendingTTL)}
	s.sess.mu.Unlock()
	methods := []string{"totp"}
	if len(b.Recovery) > 0 {
		methods = append(methods, "recovery")
	}
	return map[string]any{"step": "2fa", "token": tok, "methods": methods, "email": ""}, true, nil
}

// boxVerify finishes a sign-in with the second factor.
func (s *Server) boxVerify(c *reqCtx, addr, token, method, code string) (any, error) {
	if s.limit.blocked(c.ip, addr) > 0 {
		return nil, errCode(429, "too_many")
	}
	ok, err := s.boxes.Check(addr, method, code)
	if err != nil {
		return nil, err
	}
	if !ok {
		s.limit.fail(c.ip, addr)
		s.audit(addr, c.ip, "login.code_failed", method)
		return nil, errCode(401, "code_wrong")
	}
	s.sess.mu.Lock()
	p := s.sess.pending[token]
	delete(s.sess.pending, token)
	s.sess.mu.Unlock()
	if p == nil {
		return nil, errCode(401, "login_expired")
	}
	s.limit.ok(c.ip, addr)
	return s.boxStart(c, addr, p.print, ", "+method), nil
}

func (s *Server) boxStart(c *reqCtx, addr, print, how string) any {
	c.sess = s.openSession(c, session{Admin: boxID(addr), Box: addr, Print: print})
	c.log("login", "mailbox"+how)
	return boxMe(c.sess)
}

// boxValid ends sessions when the sign-in is switched off, the mailbox is
// deleted or its password changes, no matter who did it.
func (s *Server) boxValid(ctx context.Context, se session) (bool, error) {
	if !s.set.Get().MailboxLogin {
		return false, nil
	}
	var p helper.AccountPrint
	err := s.h.Call(ctx, "account.print", helper.AccountReq{Address: se.Box}, &p)
	return err == nil && p.Print != "" && p.Print == se.Print, err
}

func boxMe(se session) map[string]any {
	return map[string]any{"name": se.Box, "role": "mailbox", "csrf": se.CSRF, "must": "", "version": util.Version, "build": util.Build}
}

// ownForward is the forwarding of a mailbox as its owner sees it.
type ownForward struct {
	Ready   bool     `json:"ready"`   // maddy.conf is prepared
	Foreign bool     `json:"foreign"` // foreign targets are allowed
	Admin   bool     `json:"admin"`   // set up by an administrator, read-only
	Enabled bool     `json:"enabled"`
	Targets []string `json:"targets"`
	Keep    bool     `json:"keep"`
}

func forwardOf(r *maddyconf.Rules, addr string) (f ownForward) {
	f.Targets, f.Keep = []string{}, true
	for _, a := range r.Aliases {
		if a.Address == addr {
			f.Admin, f.Enabled = !a.Own, a.Enabled
			f.Targets = slices.DeleteFunc(slices.Clone(a.Targets), func(t string) bool { return t == addr })
			f.Keep = len(f.Targets) < len(a.Targets)
		}
	}
	return
}

func (s *Server) box(c *reqCtx) (any, error) {
	addr := c.sess.Box
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	var all []maddyconf.AppPassword
	if err := s.h.Call(c.ctx(), "app.list", nil, &all); err != nil {
		return nil, err
	}
	var r helper.RulesInfo
	if err := s.h.Call(c.ctx(), "rules.get", nil, &r); err != nil {
		return nil, err
	}
	var ac helper.Accounts
	if err := s.h.Call(c.ctx(), "accounts.list", nil, &ac); err != nil {
		return nil, err
	}
	b, err := s.boxes.Get(addr)
	if err != nil {
		return nil, err
	}
	apps := []maddyconf.AppPassword{}
	for _, p := range all {
		if p.Address == addr {
			if p.By != addr {
				p.By = "" // names of administrators are nobody else's business
			}
			apps = append(apps, p)
		}
	}
	off := func(l []string, a string) bool {
		_, d, _ := util.SplitAddr(a)
		return slices.Contains(l, "*") || slices.Contains(l, d) || slices.Contains(l, a)
	}
	senders := []string{}
	if st.Conf.Senders {
		senders = r.SenderAddresses(r.Manual, addr)
		senders = slices.DeleteFunc(senders, func(a string) bool { return off(r.SendBlocked, a) })
	}
	f, cfg := forwardOf(&r.Rules, addr), s.set.Get()
	f.Ready, f.Foreign = st.Conf.Integrated && st.Conf.Senders, cfg.ForwardOut
	res := map[string]any{"address": addr, "hostname": st.Conf.Hostname, "apps_ready": st.Conf.AppPasswords, "apps": apps,
		"filters_ready": st.Conf.Filters, "forward": f, "senders": senders, "plus": st.Conf.Plus,
		"recv": !off(r.RecvBlocked, addr), "send": !off(r.SendBlocked, addr),
		"totp": b.TOTP != "", "recovery": len(b.Recovery), "history_days": cfg.HistoryDays, "usage": nil}
	for _, a := range ac.List {
		if a.Address == addr && ac.Usage {
			res["usage"] = map[string]int64{"messages": a.Messages, "bytes": a.Bytes}
		}
	}
	return res, nil
}

// confirmBox asks for the current password before sensitive changes.
func (s *Server) confirmBox(c *reqCtx, pw, what string) error {
	addr := c.sess.Box
	if len(pw) > 256 {
		return errCode(400, "bad_request")
	}
	if s.limit.blocked(c.ip, addr) > 0 {
		return errCode(429, "too_many")
	}
	var p helper.AccountPrint
	if err := s.h.Call(c.ctx(), "account.verify", helper.AccountReq{Address: addr, Password: pw}, &p); err != nil {
		return err
	}
	if !p.OK {
		s.limit.fail(c.ip, addr)
		c.log(what+"_failed", addr)
		return errCode(422, "password_wrong")
	}
	return nil
}

func (s *Server) boxPassword(c *reqCtx) (any, error) {
	var q struct{ Current, New string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	addr := c.sess.Box
	if err := s.confirmBox(c, q.Current, "mailbox.password"); err != nil {
		return nil, err
	}
	if err := s.h.Call(c.ctx(), "account.password", helper.AccountReq{Address: addr, Password: q.New}, nil); err != nil {
		return nil, err
	}
	c.log("mailbox.password", addr)
	var p helper.AccountPrint
	if err := s.h.Call(c.ctx(), "account.print", helper.AccountReq{Address: addr}, &p); err != nil {
		return nil, err
	}
	s.sess.setPrint(c.sess.Key, p.Print)
	s.sess.drop(c.sess.Admin, "", c.sess.Key)
	return done, nil
}

func (s *Server) boxAppCreate(c *reqCtx) (any, error) {
	var q struct{ Name string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	return s.createApp(c, helper.AppReq{Address: c.sess.Box, Name: q.Name, By: c.sess.Box})
}

func (s *Server) boxAppDelete(c *reqCtx) (any, error) {
	var q struct{ ID string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	return s.deleteApp(c, helper.AppReq{ID: q.ID, Address: c.sess.Box})
}

// --- forwarding ---

const maxForward = 5

func (s *Server) boxForward(c *reqCtx) (any, error) {
	var q struct {
		Password string
		Targets  []string
		Keep     bool
	}
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	addr := c.sess.Box
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	if !st.Conf.Integrated || !st.Conf.Senders {
		return nil, errCode(422, "not_integrated")
	}
	if err := s.confirmBox(c, q.Password, "forward"); err != nil {
		return nil, err
	}
	var r helper.RulesInfo
	if err := s.h.Call(c.ctx(), "rules.get", nil, &r); err != nil {
		return nil, err
	}
	var ac helper.Accounts
	if err := s.h.Call(c.ctx(), "accounts.list", nil, &ac); err != nil {
		return nil, err
	}
	exists := func(a string) bool {
		l, _, _ := util.SplitAddr(a)
		return slices.ContainsFunc(ac.List, func(x helper.Account) bool { return x.Address == a }) ||
			slices.ContainsFunc(r.Aliases, func(x maddyconf.Alias) bool { return x.Address == a && x.Enabled }) || r.Manual[a] != nil || r.Manual[l] != nil
	}
	targets := []string{}
	for _, t := range q.Targets {
		t = util.NormAddr(t)
		if t == "" || t == addr || slices.Contains(targets, t) {
			continue
		}
		if !util.ValidTarget(t) {
			return nil, &apiError{status: 422, Code: "bad_target", Detail: t}
		}
		_, d, _ := util.SplitAddr(t)
		if slices.Contains(st.Conf.Domains, d) {
			if !exists(t) {
				return nil, &apiError{status: 422, Code: "target_unknown", Detail: t}
			}
		} else if !s.set.Get().ForwardOut {
			return nil, &apiError{status: 422, Code: "forward_foreign", Detail: t}
		}
		targets = append(targets, t)
	}
	if len(targets) > maxForward {
		return nil, errCode(422, "forward_limit")
	}
	what := "removed"
	err := s.editRules(c.ctx(), func(r *maddyconf.Rules) error {
		i := slices.IndexFunc(r.Aliases, func(a maddyconf.Alias) bool { return a.Address == addr })
		if i >= 0 {
			if !r.Aliases[i].Own {
				return errCode(422, "forward_admin")
			}
			r.Aliases = slices.Delete(r.Aliases, i, i+1)
		}
		if len(targets) == 0 {
			return nil
		}
		what = strings.Join(targets, ", ")
		if q.Keep {
			targets = append(targets, addr)
		}
		r.Aliases = append(r.Aliases, maddyconf.Alias{Address: addr, Targets: targets, Enabled: true, Own: true, Since: time.Now().UTC().Truncate(time.Second)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.log("forward", addr+" → "+what)
	return done, nil
}

// stopForeign switches off the forwardings mailboxes set up to foreign
// addresses.
func (s *Server) stopForeign(ctx context.Context) error {
	var st helper.Status
	if err := s.h.Call(ctx, "status", nil, &st); err != nil {
		return err
	}
	var r helper.RulesInfo
	if err := s.h.Call(ctx, "rules.get", nil, &r); err != nil {
		return err
	}
	foreign := func(a maddyconf.Alias) bool {
		return a.Own && a.Enabled && slices.ContainsFunc(a.Targets, func(t string) bool {
			_, d, _ := util.SplitAddr(t)
			return !slices.Contains(st.Conf.Domains, d)
		})
	}
	if !slices.ContainsFunc(r.Aliases, foreign) {
		return nil
	}
	return s.editRules(ctx, func(r *maddyconf.Rules) error {
		for i := range r.Aliases {
			if foreign(r.Aliases[i]) {
				r.Aliases[i].Enabled = false
			}
		}
		return nil
	})
}

// --- filters ---

func (s *Server) boxFilters(c *reqCtx) (any, error) {
	var f helper.FilterInfo
	return &f, s.h.Call(c.ctx(), "filter.get", helper.FilterReq{Address: c.sess.Box}, &f)
}

func (s *Server) boxFiltersSave(c *reqCtx) (any, error) {
	var q maddyconf.Filter
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.Junk = ""
	if err := s.h.Call(c.ctx(), "filter.set", helper.FilterReq{Address: c.sess.Box, Filter: q}, nil); err != nil {
		return nil, err
	}
	c.log("filters", c.sess.Box)
	return s.boxFilters(c)
}

// --- history ---

func (s *Server) boxHistory(c *reqCtx) (any, error) {
	addr := c.sess.Box
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	var r helper.RulesInfo
	if err := s.h.Call(c.ctx(), "rules.get", nil, &r); err != nil {
		return nil, err
	}
	b, err := s.boxes.Get(addr)
	if err != nil {
		return nil, err
	}
	since := r.Arriving(r.Manual, st.Conf.Domains, addr)
	mine := func(a string, at time.Time) bool {
		if l, d, ok := util.SplitAddr(a); ok && st.Conf.Plus {
			if name, _, tag := strings.Cut(l, "+"); tag && name != "" {
				a = name + "@" + d
			}
		}
		t, ok := since[a]
		return a == addr || ok && at.After(t)
	}
	fwd := []string{}
	if f := forwardOf(&r.Rules, addr); f.Enabled && !f.Admin {
		fwd = f.Targets
	}
	days := s.set.Get().HistoryDays
	return map[string]any{"mails": s.stats.Own(addr, mine, fwd, b.From, 200), "days": days}, nil
}

// --- second factor ---

func (s *Server) boxTOTPStart(c *reqCtx) (any, error) {
	var q struct{ Password string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.confirmBox(c, q.Password, "mailbox.2fa"); err != nil {
		return nil, err
	}
	return s.enrolTOTP(c.sess.Admin, c.sess.Box)
}

func (s *Server) boxTOTPConfirm(c *reqCtx) (any, error) {
	secret, step, err := s.confirmTOTP(c, c.sess.Admin)
	if err != nil {
		return nil, err
	}
	codes, err := s.boxes.Set(c.sess.Box, secret, step)
	if err != nil {
		return nil, err
	}
	c.log("mailbox.2fa_on", c.sess.Box)
	s.sess.drop(c.sess.Admin, "", c.sess.Key)
	return map[string]any{"codes": codes}, nil
}

func (s *Server) boxTOTPOff(c *reqCtx) (any, error) {
	var q struct{ Password string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.confirmBox(c, q.Password, "mailbox.2fa"); err != nil {
		return nil, err
	}
	return done, s.resetBox2FA(c, c.sess.Box)
}

func (s *Server) boxRecovery(c *reqCtx) (any, error) {
	var q struct{ Password string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.confirmBox(c, q.Password, "mailbox.2fa"); err != nil {
		return nil, err
	}
	codes, err := s.boxes.NewCodes(c.sess.Box)
	if errors.Is(err, auth.ErrNotFound) {
		return nil, errCode(422, "no_2fa")
	}
	if err != nil {
		return nil, err
	}
	c.log("mailbox.recovery", c.sess.Box)
	return map[string]any{"codes": codes}, nil
}

// resetBox2FA switches the second factor off, for its owner or for an
// administrator who helps after a lost phone.
func (s *Server) resetBox2FA(c *reqCtx, addr string) error {
	had, err := s.boxes.Clear(addr)
	if err != nil {
		return err
	}
	if !had {
		return errCode(422, "no_2fa")
	}
	c.log("mailbox.2fa_off", addr)
	return nil
}

func (s *Server) mailboxReset2FA(c *reqCtx) (any, error) {
	var q struct{ Address string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	return done, s.resetBox2FA(c, util.NormAddr(q.Address))
}
