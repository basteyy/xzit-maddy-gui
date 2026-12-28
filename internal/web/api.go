package web

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"xzit.de/maddy-xzitgui/internal/auth"
	"xzit.de/maddy-xzitgui/internal/helper"
	"xzit.de/maddy-xzitgui/internal/maddyconf"
	"xzit.de/maddy-xzitgui/internal/stats"
	"xzit.de/maddy-xzitgui/internal/util"
)

func (s *Server) routes(api func(string, access, handler)) {
	api("POST login", open, s.login)
	api("POST login/send", open, s.loginSend)
	api("POST login/verify", open, s.loginVerify)
	api("POST logout", anyone, s.logout)

	api("GET me", anyone, s.me)
	api("GET box", owner, s.box)
	api("POST box/password", owner, s.boxPassword)
	api("POST box/apps", owner, s.boxAppCreate)
	api("POST box/apps/delete", owner, s.boxAppDelete)
	api("POST box/forward", owner, s.boxForward)
	api("GET box/filters", owner, s.boxFilters)
	api("POST box/filters", owner, s.boxFiltersSave)
	api("GET box/history", owner, s.boxHistory)
	api("POST box/2fa/start", owner, s.boxTOTPStart)
	api("POST box/2fa/confirm", owner, s.boxTOTPConfirm)
	api("POST box/2fa/off", owner, s.boxTOTPOff)
	api("POST box/2fa/recovery", owner, s.boxRecovery)

	api("POST me", self, s.meUpdate)
	api("POST me/password", self, s.mePassword)
	api("POST me/totp/start", self, s.totpStart)
	api("POST me/totp/confirm", self, s.totpConfirm)
	api("POST me/email/start", self, s.emailStart)
	api("POST me/email/confirm", self, s.emailConfirm)
	api("POST me/2fa/off", self, s.meDisable2FA)
	api("POST me/recovery", self, s.meRecovery)
	api("GET me/sessions", anyone, s.meSessions)
	api("POST me/sessions/drop", anyone, s.meSessionDrop)

	api("GET overview", admin, s.overview)
	api("POST service", admin, s.service)
	api("GET mailboxes", admin, s.mailboxes)
	api("POST mailboxes", admin, s.mailboxCreate)
	api("POST mailboxes/password", admin, s.mailboxPassword)
	api("POST mailboxes/delete", admin, s.mailboxDelete)
	api("POST mailboxes/2fa-off", admin, s.mailboxReset2FA)
	api("POST mailboxes/apps", admin, s.appCreate)
	api("POST mailboxes/apps/delete", admin, s.appDelete)
	api("POST switch", admin, s.setSwitch)
	api("GET aliases", admin, s.aliases)
	api("POST aliases", admin, s.aliasSave)
	api("POST aliases/delete", admin, s.aliasDelete)
	api("GET domains", admin, s.domainList)
	api("POST domains", admin, s.domainAdd)
	api("POST domains/delete", admin, s.domainDelete)
	api("POST domains/dkim", admin, s.dkimRotate)
	api("GET mta-sts", admin, s.stsList)
	api("GET mta-sts/check", admin, s.stsCheck)
	api("POST mta-sts", admin, s.stsSave)
	api("POST mta-sts/delete", admin, s.stsDelete)
	api("POST mta-sts/cert", admin, s.stsCert)
	api("GET stats", admin, s.statsReport)
	api("GET history", admin, s.history)
	api("GET dns", admin, s.dnsShow)
	api("POST dns", admin, s.dnsRun)
	api("GET queue", admin, s.queue)
	api("POST queue/retry", admin, s.queueAction("queue.retry"))
	api("POST queue/delete", admin, s.queueAction("queue.delete"))
	api("GET log", admin, s.logStream)
	api("GET integration", admin, s.integration)

	api("POST integration", super, s.integrate)
	api("GET firewall", super, s.firewall)
	api("POST firewall/{op}", super, s.firewallAction)
	api("GET backups", super, s.backups)
	api("POST backups", super, s.backupCreate)
	api("POST backups/delete", super, s.backupDelete)
	api("POST backups/restore", super, s.backupRestore)
	api("PUT backups", super, s.backupUpload)
	api("GET backups/{name}", super, s.backupDownload)
	api("GET admins", super, s.adminList)
	api("POST admins", super, s.adminCreate)
	api("POST admins/update", super, s.adminUpdate)
	api("POST admins/delete", super, s.adminDelete)
	api("GET audit", super, s.auditList)
	api("GET settings", super, s.settings)
	api("POST settings", super, s.settingsSave)
	api("POST settings/restart", super, s.restartGUI)
	api("POST settings/smtp-test", super, s.smtpTest)
	api("POST settings/smtp-auto", super, s.smtpAuto)
	api("POST settings/minify", super, s.minify)
	api("GET settings/css", super, s.cssGet)
	api("POST settings/css", super, s.cssSave)
}

// --- overview and service ---

func (s *Server) overview(c *reqCtx) (any, error) {
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	var r helper.RulesInfo
	s.h.Call(c.ctx(), "rules.get", nil, &r)
	var q []helper.QueueItem
	s.h.Call(c.ctx(), "queue.list", nil, &q)
	s.domMu.RLock()
	boxes := len(s.accounts)
	s.domMu.RUnlock()
	s.remember(st.Conf.Domains, nil)
	return map[string]any{
		"status": st, "mailboxes": boxes, "queue": len(q),
		"recv_off": slices.Contains(r.RecvBlocked, "*"), "send_off": slices.Contains(r.SendBlocked, "*"),
		"blocked": len(r.RecvBlocked) + len(r.SendBlocked), "aliases": len(r.Aliases),
		"stats": s.stats.Report(14, "*"), "dns": s.dnsSummary(), "email_2fa": s.anyEmail2FA(), "time": time.Now().UTC(),
	}, nil
}

// anyEmail2FA lets the interface warn before outgoing mail is switched off.
func (s *Server) anyEmail2FA() bool {
	l, _ := s.admins.List()
	return slices.ContainsFunc(l, func(a auth.Admin) bool { return a.EmailCode && a.TOTP == "" && !a.Disabled })
}

func (s *Server) service(c *reqCtx) (any, error) {
	var q struct{ Action string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.h.Call(c.ctx(), "service", map[string]string{"action": q.Action}, nil); err != nil {
		return nil, err
	}
	c.log("service."+q.Action, "")
	return done, nil
}

// --- mailboxes ---

type mailbox struct {
	helper.Account
	Recv    bool                    `json:"recv"`
	Send    bool                    `json:"send"`
	Aliases []string                `json:"aliases"`
	Apps    []maddyconf.AppPassword `json:"apps"`
	Forward *ownForward             `json:"forward"`
	TOTP    bool                    `json:"totp"`
}

func (s *Server) mailboxes(c *reqCtx) (any, error) {
	var ac helper.Accounts
	if err := s.h.Call(c.ctx(), "accounts.list", nil, &ac); err != nil {
		return nil, err
	}
	var r helper.RulesInfo
	if err := s.h.Call(c.ctx(), "rules.get", nil, &r); err != nil {
		return nil, err
	}
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	var apps []maddyconf.AppPassword
	if err := s.h.Call(c.ctx(), "app.list", nil, &apps); err != nil {
		return nil, err
	}
	extra, err := s.boxes.All()
	if err != nil {
		return nil, err
	}
	s.remember(st.Conf.Domains, ac.List)
	out := []mailbox{}
	for _, a := range ac.List {
		m := mailbox{Account: a, Recv: !slices.Contains(r.RecvBlocked, a.Address), Send: !slices.Contains(r.SendBlocked, a.Address), Aliases: []string{}, Apps: []maddyconf.AppPassword{},
			TOTP: extra[a.Address].TOTP != ""}
		if f := forwardOf(&r.Rules, a.Address); len(f.Targets) > 0 {
			m.Forward = &f
		}
		for _, p := range apps {
			if p.Address == a.Address {
				m.Apps = append(m.Apps, p)
			}
		}
		for _, x := range r.Aliases {
			if x.Address != a.Address && !x.Own && slices.Contains(x.Targets, a.Address) {
				m.Aliases = append(m.Aliases, x.Address)
			}
		}
		out = append(out, m)
	}
	return map[string]any{"mailboxes": out, "usage": ac.Usage, "domains": st.Conf.Domains, "integrated": st.Conf.Integrated, "apps_ready": st.Conf.AppPasswords,
		"recv_blocked": r.RecvBlocked, "send_blocked": r.SendBlocked, "email_2fa": s.anyEmail2FA(), "hostname": st.Conf.Hostname}, nil
}

func (s *Server) mailboxCreate(c *reqCtx) (any, error) {
	var q helper.AccountReq
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.Address = util.NormAddr(q.Address)
	var r helper.RulesInfo
	if err := s.h.Call(c.ctx(), "rules.get", nil, &r); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(r.Aliases, func(a maddyconf.Alias) bool { return a.Address == q.Address && !slices.Contains(a.Targets, a.Address) }) {
		return nil, errCode(422, "alias_exists")
	}
	if err := s.h.Call(c.ctx(), "account.create", q, nil); err != nil {
		return nil, err
	}
	// Only now, because this also forgets the second factor.
	if err := s.boxes.Start(q.Address); err != nil {
		return nil, err
	}
	s.domMu.Lock()
	s.accounts[q.Address] = true
	s.domMu.Unlock()
	c.log("mailbox.create", q.Address)
	return done, nil
}

func (s *Server) mailboxPassword(c *reqCtx) (any, error) {
	var q helper.AccountReq
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.h.Call(c.ctx(), "account.password", q, nil); err != nil {
		return nil, err
	}
	c.log("mailbox.password", q.Address)
	return done, nil
}

func (s *Server) appCreate(c *reqCtx) (any, error) {
	var q helper.AppReq
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.ID, q.By = "", c.admin.Name
	return s.createApp(c, q)
}

func (s *Server) createApp(c *reqCtx, q helper.AppReq) (any, error) {
	var a helper.AppCreated
	if err := s.h.Call(c.ctx(), "app.create", q, &a); err != nil {
		return nil, err
	}
	c.log("app_password.create", a.Address+" ("+a.Name+")")
	return a, nil
}

func (s *Server) appDelete(c *reqCtx) (any, error) {
	var q helper.AppReq
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	return s.deleteApp(c, helper.AppReq{ID: q.ID})
}

func (s *Server) deleteApp(c *reqCtx, q helper.AppReq) (any, error) {
	var a maddyconf.AppPassword
	if err := s.h.Call(c.ctx(), "app.delete", q, &a); err != nil {
		return nil, err
	}
	c.log("app_password.delete", a.Address+" ("+a.Name+")")
	return done, nil
}

func (s *Server) mailboxDelete(c *reqCtx) (any, error) {
	var q helper.AccountReq
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.Address = util.NormAddr(q.Address)
	if err := s.h.Call(c.ctx(), "account.delete", q, nil); err != nil {
		return nil, err
	}
	c.log("mailbox.delete", q.Address)
	if err := s.boxes.Start(q.Address); err != nil {
		return nil, err
	}
	// Switches and alias targets of the mailbox are useless now.
	return done, s.editRules(c.ctx(), func(r *maddyconf.Rules) error {
		r.Aliases = slices.DeleteFunc(r.Aliases, func(a maddyconf.Alias) bool { return a.Own && a.Address == q.Address })
		is := func(x string) bool { return x == q.Address }
		r.RecvBlocked = slices.DeleteFunc(r.RecvBlocked, is)
		r.SendBlocked = slices.DeleteFunc(r.SendBlocked, is)
		for i := range r.Aliases {
			r.Aliases[i].Targets = slices.DeleteFunc(r.Aliases[i].Targets, is)
		}
		// An own forwarding that lost its target delivers to the mailbox again.
		r.Aliases = slices.DeleteFunc(r.Aliases, func(a maddyconf.Alias) bool {
			return len(a.Targets) == 0 || a.Own && slices.Equal(a.Targets, []string{a.Address})
		})
		return nil
	})
}

// --- rules ---

func (s *Server) editRules(ctx context.Context, f func(*maddyconf.Rules) error) error {
	s.rules.Lock()
	defer s.rules.Unlock()
	var r helper.RulesInfo
	if err := s.h.Call(ctx, "rules.get", nil, &r); err != nil {
		return err
	}
	if err := f(&r.Rules); err != nil {
		return err
	}
	return s.h.Call(ctx, "rules.set", r.Rules, nil)
}

func (s *Server) setSwitch(c *reqCtx) (any, error) {
	var q struct {
		Dir string // recv or send
		Key string // "*", domain or address
		On  bool
	}
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if q.Dir != "recv" && q.Dir != "send" {
		return nil, errCode(400, "bad_request")
	}
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	if !st.Conf.Integrated {
		return nil, errCode(422, "not_integrated")
	}
	err := s.editRules(c.ctx(), func(r *maddyconf.Rules) error {
		l := &r.RecvBlocked
		if q.Dir == "send" {
			l = &r.SendBlocked
		}
		*l = slices.DeleteFunc(*l, func(x string) bool { return x == q.Key })
		if !q.On {
			*l = append(*l, q.Key)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.log(q.Dir+map[bool]string{true: ".on", false: ".off"}[q.On], q.Key)
	return done, nil
}

func (s *Server) aliases(c *reqCtx) (any, error) {
	var r helper.RulesInfo
	if err := s.h.Call(c.ctx(), "rules.get", nil, &r); err != nil {
		return nil, err
	}
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	s.remember(st.Conf.Domains, nil)
	s.domMu.RLock()
	boxes := []string{}
	for a := range s.accounts {
		boxes = append(boxes, a)
	}
	s.domMu.RUnlock()
	slices.Sort(boxes)
	return map[string]any{"aliases": r.Aliases, "manual": r.Manual, "manual_file": r.ManualFile,
		"domains": st.Conf.Domains, "mailboxes": boxes, "integrated": st.Conf.Integrated, "senders": st.Conf.Senders}, nil
}

func (s *Server) aliasSave(c *reqCtx) (any, error) {
	var q struct {
		maddyconf.Alias
		Old string `json:"old"`
	}
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.Address = util.NormAddr(q.Address)
	if !util.ValidAddr(q.Address) {
		return nil, errCode(422, "bad_address")
	}
	for i, t := range q.Targets {
		if q.Targets[i] = util.NormAddr(t); !util.ValidTarget(q.Targets[i]) {
			return nil, &apiError{status: 422, Code: "bad_target", Detail: t}
		}
	}
	if len(q.Targets) == 0 {
		return nil, errCode(422, "no_target")
	}
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	_, d, _ := util.SplitAddr(q.Address)
	if !slices.Contains(st.Conf.Domains, d) {
		return nil, &apiError{status: 422, Code: "domain_unknown", Detail: d}
	}
	if !st.Conf.Integrated {
		return nil, errCode(422, "not_integrated")
	}
	if q.Address != q.Old && slices.Equal(q.Targets, []string{q.Address}) {
		return nil, errCode(422, "alias_self")
	}
	err := s.editRules(c.ctx(), func(r *maddyconf.Rules) error {
		q.Own, q.Since = false, time.Now().UTC().Truncate(time.Second)
		r.Aliases = slices.DeleteFunc(r.Aliases, func(a maddyconf.Alias) bool {
			if q.Old == "" || a.Address != q.Old {
				return false
			}
			if a.Address == q.Address {
				q.Own = a.Own
				if slices.Equal(a.Targets, q.Targets) && a.Enabled {
					q.Since = a.Since
				}
			}
			return true
		})
		if slices.ContainsFunc(r.Aliases, func(a maddyconf.Alias) bool { return a.Address == q.Address }) {
			return errCode(422, "exists")
		}
		r.Aliases = append(r.Aliases, q.Alias)
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.log("alias.save", q.Address)
	return done, nil
}

func (s *Server) aliasDelete(c *reqCtx) (any, error) {
	var q struct{ Address string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	err := s.editRules(c.ctx(), func(r *maddyconf.Rules) error {
		n := len(r.Aliases)
		if r.Aliases = slices.DeleteFunc(r.Aliases, func(a maddyconf.Alias) bool { return a.Address == q.Address }); len(r.Aliases) == n {
			return errCode(404, "not_found")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.log("alias.delete", q.Address)
	return done, nil
}

// --- domains ---

type domain struct {
	Name      string `json:"name"`
	Primary   bool   `json:"primary"`
	Mailboxes int    `json:"mailboxes"`
	Aliases   int    `json:"aliases"`
	Recv      bool   `json:"recv"`
	Send      bool   `json:"send"`
	Selector  string `json:"selector"`
	DKIM      string `json:"dkim"`
}

func (s *Server) domainList(c *reqCtx) (any, error) {
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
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
	var keys []helper.DKIM
	if err := s.h.Call(c.ctx(), "dkim.list", nil, &keys); err != nil {
		return nil, err
	}
	s.remember(st.Conf.Domains, ac.List)
	out := []domain{}
	for _, d := range st.Conf.Domains {
		x := domain{Name: d, Primary: d == st.Conf.Primary, Recv: !slices.Contains(r.RecvBlocked, d), Send: !slices.Contains(r.SendBlocked, d)}
		for _, a := range ac.List {
			if strings.HasSuffix(a.Address, "@"+d) {
				x.Mailboxes++
			}
		}
		for _, a := range r.Aliases {
			if strings.HasSuffix(a.Address, "@"+d) {
				x.Aliases++
			}
		}
		for _, k := range keys {
			if k.Domain == d {
				x.Selector, x.DKIM = k.Selector, k.Record
			}
		}
		out = append(out, x)
	}
	return map[string]any{"domains": out, "hostname": st.Conf.Hostname, "can_edit": st.Conf.CanDomains, "integrated": st.Conf.Integrated, "email_2fa": s.anyEmail2FA()}, nil
}

func (s *Server) domainAdd(c *reqCtx) (any, error) {
	var q struct{ Name string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.Name = util.NormDomain(q.Name)
	if !util.ValidDomain(q.Name) {
		return nil, errCode(422, "bad_domain")
	}
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	if slices.Contains(st.Conf.Domains, q.Name) {
		return nil, errCode(422, "exists")
	}
	if err := s.h.Call(c.ctx(), "domains.set", helper.DomainsReq{Domains: append(st.Conf.Domains, q.Name)}, nil); err != nil {
		return nil, err
	}
	s.refresh(c.ctx())
	c.log("domain.add", q.Name)
	return done, nil
}

func (s *Server) domainDelete(c *reqCtx) (any, error) {
	var q struct{ Name string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	if !slices.Contains(st.Conf.Domains, q.Name) {
		return nil, errCode(404, "not_found")
	}
	if q.Name == st.Conf.Primary {
		return nil, errCode(422, "domain_primary")
	}
	var ac helper.Accounts
	if err := s.h.Call(c.ctx(), "accounts.list", nil, &ac); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(ac.List, func(a helper.Account) bool { return strings.HasSuffix(a.Address, "@"+q.Name) }) {
		return nil, errCode(422, "domain_in_use")
	}
	left := slices.DeleteFunc(st.Conf.Domains, func(d string) bool { return d == q.Name })
	if err := s.h.Call(c.ctx(), "domains.set", helper.DomainsReq{Domains: left}, nil); err != nil {
		return nil, err
	}
	s.refresh(c.ctx())
	c.log("domain.delete", q.Name)
	if err := s.stsDrop(q.Name, true); err != nil {
		return nil, err
	}
	return done, s.editRules(c.ctx(), func(r *maddyconf.Rules) error {
		in := func(x string) bool { return x == q.Name || strings.HasSuffix(x, "@"+q.Name) }
		r.RecvBlocked = slices.DeleteFunc(r.RecvBlocked, in)
		r.SendBlocked = slices.DeleteFunc(r.SendBlocked, in)
		r.Aliases = slices.DeleteFunc(r.Aliases, func(a maddyconf.Alias) bool { return in(a.Address) })
		return nil
	})
}

func (s *Server) dkimRotate(c *reqCtx) (any, error) {
	var q struct{ Name string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.h.Call(c.ctx(), "dkim.rotate", helper.IDReq{ID: q.Name}, nil); err != nil {
		return nil, err
	}
	c.log("domain.dkim", q.Name)
	return done, nil
}

// --- statistics ---

func (s *Server) statsReport(c *reqCtx) (any, error) {
	n, _ := strconv.Atoi(c.r.URL.Query().Get("days"))
	n = min(max(n, 1), 366)
	scope := c.r.URL.Query().Get("scope")
	if scope == "" {
		scope = "*"
	}
	return struct {
		stats.Report
		Keep int `json:"history_days"`
	}{s.stats.Report(n, scope), s.set.Get().HistoryDays}, nil
}

func (s *Server) history(c *reqCtx) (any, error) {
	q := c.r.URL.Query()
	return map[string]any{"mails": s.stats.History(q.Get("q"), q.Get("kind"), 200), "days": s.set.Get().HistoryDays}, nil
}

// --- queue ---

func (s *Server) queue(c *reqCtx) (any, error) {
	q := []helper.QueueItem{}
	if err := s.h.Call(c.ctx(), "queue.list", nil, &q); err != nil {
		return nil, err
	}
	return map[string]any{"queue": q}, nil
}

func (s *Server) queueAction(op string) handler {
	return func(c *reqCtx) (any, error) {
		var q helper.IDReq
		if err := c.bind(&q); err != nil {
			return nil, err
		}
		if err := s.h.Call(c.ctx(), op, q, nil); err != nil {
			return nil, err
		}
		c.log(op, q.ID)
		return done, nil
	}
}

// --- integration ---

func (s *Server) integration(c *reqCtx) (any, error) {
	var i helper.Integration
	return &i, s.h.Call(c.ctx(), "integrate.show", nil, &i)
}

func (s *Server) integrate(c *reqCtx) (any, error) {
	if err := s.h.Call(c.ctx(), "integrate.apply", nil, nil); err != nil {
		return nil, err
	}
	c.log("integration", "")
	return done, nil
}

// --- firewall ---

func (s *Server) firewall(c *reqCtx) (any, error) {
	var f helper.Firewall
	return &f, s.h.Call(c.ctx(), "fw.show", nil, &f)
}

func (s *Server) firewallAction(c *reqCtx) (any, error) {
	op := c.r.PathValue("op")
	if !slices.Contains([]string{"enable", "disable", "add", "delete"}, op) {
		return nil, errCode(404, "not_found")
	}
	var q helper.FWReq
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.ClientIP = c.ip
	if err := s.h.Call(c.ctx(), "fw."+op, q, nil); err != nil {
		return nil, err
	}
	t := q.Raw
	if op == "add" {
		t = strings.TrimSpace(q.Action + " " + q.Port + "/" + q.Proto + " " + q.From)
	}
	c.log("firewall."+op, t)
	return done, nil
}

// --- backups ---

func (s *Server) backups(c *reqCtx) (any, error) {
	var b helper.Backups
	if err := s.h.Call(c.ctx(), "backup.list", nil, &b); err != nil {
		return nil, err
	}
	cfg := s.set.Get()
	return map[string]any{"backups": b.List, "job": b.Job, "job_error": b.JobError, "job_done": b.JobDone, "supported": b.Supported, "free": b.Free,
		"auto": cfg.BackupAuto, "keep": cfg.BackupKeep, "mail": cfg.BackupMail}, nil
}

func (s *Server) backupCreate(c *reqCtx) (any, error) {
	var q helper.BackupReq
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.Auto = false
	s.stats.Flush()
	if err := s.h.Call(c.ctx(), "backup.create", q, nil); err != nil {
		return nil, err
	}
	c.log("backup.create", "")
	return done, nil
}

func (s *Server) backupDelete(c *reqCtx) (any, error) {
	var q helper.IDReq
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.h.Call(c.ctx(), "backup.delete", q, nil); err != nil {
		return nil, err
	}
	c.log("backup.delete", q.ID)
	return done, nil
}

func (s *Server) backupRestore(c *reqCtx) (any, error) {
	var q struct {
		Name     string
		GUI      bool
		Password string
	}
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if err := s.confirm(c, q.Password); err != nil {
		return nil, err
	}
	if err := s.h.Call(c.ctx(), "backup.restore", helper.RestoreReq{Name: q.Name, GUI: q.GUI}, nil); err != nil {
		return nil, err
	}
	c.log("backup.restore", q.Name)
	return done, nil
}

func (s *Server) backupUpload(c *reqCtx) (any, error) {
	var out map[string]string
	if err := s.h.Upload(c.ctx(), c.r.Body, &out); err != nil {
		return nil, err
	}
	c.log("backup.upload", out["name"])
	return out, nil
}

func (s *Server) backupDownload(c *reqCtx) (any, error) {
	name := c.r.PathValue("name")
	b, n, err := s.h.Download(c.ctx(), name)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	c.log("backup.download", name)
	h := c.w.Header()
	h.Set("Content-Type", "application/gzip")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	if n >= 0 {
		h.Set("Content-Length", strconv.FormatInt(n, 10))
	}
	io.Copy(c.w, b)
	return nil, nil
}

// --- administrators ---

type adminView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Email      string    `json:"email"`
	Role       string    `json:"role"`
	Disabled   bool      `json:"disabled"`
	MustChange bool      `json:"must_change"`
	TOTP       bool      `json:"totp"`
	EmailCode  bool      `json:"email_code"`
	Created    time.Time `json:"created"`
	LastLogin  time.Time `json:"last_login"`
	LastIP     string    `json:"last_ip"`
	Sessions   int       `json:"sessions"`
}

func (s *Server) adminList(*reqCtx) (any, error) {
	l, err := s.admins.List()
	if err != nil {
		return nil, err
	}
	out := []adminView{}
	for _, a := range l {
		out = append(out, adminView{a.ID, a.Name, a.Email, a.Role, a.Disabled, a.MustChange, a.TOTP != "", a.EmailCode, a.Created, a.LastLogin, a.LastIP, len(s.sess.list(a.ID))})
	}
	return map[string]any{"admins": out}, nil
}

func (s *Server) adminCreate(c *reqCtx) (any, error) {
	var q struct {
		Name, Email, Role, Password string
		MustChange                  bool `json:"must_change"`
	}
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	a, err := s.admins.Create(auth.Admin{Name: q.Name, Email: q.Email, Role: q.Role, MustChange: q.MustChange}, q.Password)
	if err != nil {
		return nil, err
	}
	c.log("admin.create", a.Name+" ("+a.Role+")")
	return done, nil
}

func (s *Server) adminUpdate(c *reqCtx) (any, error) {
	var q struct {
		ID       string
		Name     *string
		Email    *string
		Role     *string
		Disabled *bool
		Password string
		Reset2FA bool `json:"reset_2fa"`
	}
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	own := q.ID == c.admin.ID
	if own && (q.Role != nil && *q.Role != c.admin.Role || q.Disabled != nil && *q.Disabled || q.Password != "" || q.Reset2FA) {
		return nil, errCode(422, "own_account")
	}
	hash := ""
	if q.Password != "" {
		if err := auth.CheckNewPassword(q.Password); err != nil {
			return nil, err
		}
		hash = auth.HashPassword(q.Password)
	}
	var what []string
	a, err := s.admins.Update(q.ID, func(a *auth.Admin) error {
		what = nil
		if q.Name != nil && *q.Name != a.Name {
			a.Name = *q.Name
			what = append(what, "name")
		}
		if q.Email != nil && util.NormAddr(*q.Email) != a.Email {
			if a.EmailCode {
				return errCode(422, "email_in_use")
			}
			a.Email = *q.Email
			what = append(what, "email")
		}
		if q.Role != nil && *q.Role != a.Role {
			a.Role = *q.Role
			what = append(what, "role="+a.Role)
		}
		if q.Disabled != nil && *q.Disabled != a.Disabled {
			a.Disabled = *q.Disabled
			what = append(what, "disabled="+strconv.FormatBool(a.Disabled))
		}
		if hash != "" {
			a.Password, a.MustChange = hash, true
			what = append(what, "password")
		}
		if q.Reset2FA {
			a.Clear2FA()
			what = append(what, "2fa reset")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !own && len(what) > 0 {
		s.sess.drop(a.ID, "", "")
	}
	c.log("admin.update", a.Name+": "+strings.Join(what, ", "))
	return done, nil
}

func (s *Server) adminDelete(c *reqCtx) (any, error) {
	var q struct{ ID string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	if q.ID == c.admin.ID {
		return nil, errCode(422, "own_account")
	}
	a, err := s.admins.Get(q.ID)
	if err != nil {
		return nil, err
	}
	if err := s.admins.Delete(a.ID); err != nil {
		return nil, err
	}
	s.sess.drop(a.ID, "", "")
	c.log("admin.delete", a.Name)
	return done, nil
}

// --- settings ---

func (s *Server) settings(*reqCtx) (any, error) {
	c := s.set.Get()
	hasPw := c.SMTP.Password != ""
	c.SMTP.Password = ""
	info, built := buildInfo(c.DataDir)
	s.certs.mu.Lock()
	kind := s.certs.kind
	s.certs.mu.Unlock()
	return map[string]any{"config": c, "smtp_has_password": hasPw, "cert_kind": kind,
		"build": info, "built": built, "stale": built && stale(c.WebDir, c.DataDir, info), "version": util.Version}, nil
}

func (s *Server) settingsSave(c *reqCtx) (any, error) {
	var q struct {
		Listen         *string
		Port           *int
		TLS            *string
		CertFile       *string   `json:"cert_file"`
		KeyFile        *string   `json:"key_file"`
		TrustedProxies *[]string `json:"trusted_proxies"`
		IdleMinutes    *int      `json:"idle_minutes"`
		MaxHours       *int      `json:"max_hours"`
		Require2FA     *bool     `json:"require_2fa"`
		MailboxLogin   *bool     `json:"mailbox_login"`
		ForwardOut     *bool     `json:"forward_external"`
		HistoryDays    *int      `json:"history_days"`
		STSProxy       *bool     `json:"sts_proxy"`
		ACMEAgreed     *bool     `json:"acme_agreed"`
		Resolvers      *[]string
		PublicIPs      *[]string `json:"public_ips"`
		SMTP           *SMTP
		Minified       *bool
		BackupAuto     *string `json:"backup_auto"`
		BackupKeep     *int    `json:"backup_keep"`
		BackupMail     *bool   `json:"backup_mail"`
	}
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	old := s.set.Get()
	err := s.set.Update(func(x *Config) {
		put(&x.Listen, q.Listen)
		put(&x.Port, q.Port)
		put(&x.TLS, q.TLS)
		put(&x.CertFile, q.CertFile)
		put(&x.KeyFile, q.KeyFile)
		put(&x.TrustedProxies, q.TrustedProxies)
		put(&x.IdleMinutes, q.IdleMinutes)
		put(&x.MaxHours, q.MaxHours)
		put(&x.Require2FA, q.Require2FA)
		put(&x.MailboxLogin, q.MailboxLogin)
		put(&x.ForwardOut, q.ForwardOut)
		put(&x.HistoryDays, q.HistoryDays)
		put(&x.STSProxy, q.STSProxy)
		put(&x.ACMEAgreed, q.ACMEAgreed)
		put(&x.Resolvers, q.Resolvers)
		put(&x.PublicIPs, q.PublicIPs)
		put(&x.Minified, q.Minified)
		put(&x.BackupAuto, q.BackupAuto)
		put(&x.BackupKeep, q.BackupKeep)
		put(&x.BackupMail, q.BackupMail)
		if q.SMTP != nil {
			pw := x.SMTP.Password
			keepName := q.SMTP.Host == x.SMTP.Host
			name := x.SMTP.ServerName
			x.SMTP = *q.SMTP
			if x.SMTP.Password == "" && x.SMTP.Username != "" {
				x.SMTP.Password = pw
			}
			if x.SMTP.ServerName == "" && keepName {
				x.SMTP.ServerName = name
			}
		}
	})
	if err != nil {
		return nil, err
	}
	now := s.set.Get()
	if old.SMTP.Host != "" && now.SMTP.Host == "" && s.anyEmail2FA() {
		s.set.Update(func(x *Config) { x.SMTP = old.SMTP })
		return nil, errCode(422, "smtp_needed")
	}
	c.log("settings", "")
	if old.ForwardOut && !now.ForwardOut {
		if err := s.stopForeign(c.ctx()); err != nil {
			return nil, err
		}
	}
	if old.STSProxy != now.STSProxy || old.ACMEAgreed != now.ACMEAgreed {
		s.sts.wake()
	}
	restart := old.Listen != now.Listen || old.Port != now.Port || (old.TLS == "off") != (now.TLS == "off")
	if old.TLS != now.TLS || old.CertFile != now.CertFile || old.KeyFile != now.KeyFile {
		s.certs.mu.Lock()
		s.certs.loaded = time.Time{}
		s.certs.mu.Unlock()
	}
	return map[string]any{"ok": true, "restart": restart}, nil
}

func put[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

func (s *Server) restartGUI(c *reqCtx) (any, error) {
	if err := s.h.Call(c.ctx(), "gui.restart", nil, nil); err != nil {
		return nil, err
	}
	c.log("settings.restart", "")
	return done, nil
}

func (s *Server) smtpTest(c *reqCtx) (any, error) {
	var q struct{ To string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	q.To = util.NormAddr(q.To)
	if !util.ValidTarget(q.To) {
		return nil, errCode(422, "bad_address")
	}
	if err := s.sendCode(c.ctx(), c.admin, q.To, "123456"); err != nil {
		return nil, &apiError{status: 502, Code: "mail_failed", Detail: err.Error()}
	}
	return done, nil
}

// smtpAuto creates a mailbox for login codes on the local maddy and uses it.
func (s *Server) smtpAuto(c *reqCtx) (any, error) {
	var st helper.Status
	if err := s.h.Call(c.ctx(), "status", nil, &st); err != nil {
		return nil, err
	}
	if st.Conf.Primary == "" || !slices.Contains(st.Conf.SubmPorts, "587") {
		return nil, errCode(422, "smtp_auto_impossible")
	}
	addr, pw := "xzitgui-noreply@"+st.Conf.Primary, util.RandomPassword(28)
	var ac helper.Accounts
	if err := s.h.Call(c.ctx(), "accounts.list", nil, &ac); err != nil {
		return nil, err
	}
	op := "account.create"
	if slices.ContainsFunc(ac.List, func(a helper.Account) bool { return a.Address == addr }) {
		op = "account.password"
	}
	if err := s.h.Call(c.ctx(), op, helper.AccountReq{Address: addr, Password: pw}, nil); err != nil {
		return nil, err
	}
	err := s.set.Update(func(x *Config) {
		x.SMTP = SMTP{Host: "127.0.0.1", Port: 587, Security: "starttls", Username: addr, Password: pw, From: addr, ServerName: st.Conf.Hostname}
	})
	if err != nil {
		return nil, err
	}
	c.log("settings.smtp_auto", addr)
	return map[string]string{"address": addr}, nil
}

func (s *Server) minify(c *reqCtx) (any, error) {
	cfg := s.set.Get()
	i, err := Build(cfg.WebDir, cfg.DataDir)
	if err != nil {
		return nil, err
	}
	c.log("settings.minify", "")
	return i, nil
}

func (s *Server) cssGet(*reqCtx) (any, error) {
	b, _ := os.ReadFile(filepath.Join(s.set.Get().DataDir, userCSS))
	return map[string]string{"css": string(b)}, nil
}

func (s *Server) cssSave(c *reqCtx) (any, error) {
	var q struct{ CSS string }
	if err := c.bind(&q); err != nil {
		return nil, err
	}
	cfg := s.set.Get()
	if err := util.WriteFile(filepath.Join(cfg.DataDir, userCSS), []byte(q.CSS), 0o644, -1, -1); err != nil {
		return nil, err
	}
	c.log("settings.css", "")
	return Build(cfg.WebDir, cfg.DataDir)
}
